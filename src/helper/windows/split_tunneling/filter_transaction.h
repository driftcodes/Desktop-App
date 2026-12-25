#pragma once

#include <optional>
#include <utility>

#include "../../common/udp_redirect_exemption.h"

// How the split tunnel filters (CalloutFilter) are changed in Windows, kept free of the WFP API so that
// a failure at any step can be tested. Every change is one transaction, and what is recorded as
// installed follows what Windows confirmed, never what was asked for.
namespace filter_transaction {

enum class Result {
    kDone,       // committed, and read back as wanted
    kUnchanged,  // nothing was changed: what was in place before still is
    kUnknown     // a commit or rollback that failed, or a read-back that did not confirm the change
};

// begin(), change(), commit(), abort() and verify() return whether they succeeded. No delete or add is
// made without a transaction: it would take effect at once, on its own.
template <typename Begin, typename Change, typename Commit, typename Abort, typename Verify>
inline Result run(Begin begin, Change change, Commit commit, Abort abort, Verify verify)
{
    if (!begin()) {
        return Result::kUnchanged;
    }
    if (!change()) {
        return abort() ? Result::kUnchanged : Result::kUnknown;
    }
    if (!commit()) {
        // A commit that reports an error may have landed. The abort only ends a transaction left open.
        abort();
        return Result::kUnknown;
    }
    return verify() ? Result::kDone : Result::kUnknown;
}

// Begins a transaction. One still open from a rollback that failed would refuse every later one: it is
// ended first. Transactions never nest (FwpmWrapper's lock is held from begin to end).
enum class BeginResult { kBegun, kAlreadyOpen, kFailed };
template <typename Begin, typename Abort>
inline bool beginEndingLeftover(Begin begin, Abort abort)
{
    BeginResult result = begin();
    if (result == BeginResult::kAlreadyOpen && abort()) {
        result = begin();
    }
    return result == BeginResult::kBegun;
}

// The split tunnel objects (sublayer, callouts, filters), the per-destination list inside them, and the
// UDP redirect exemption (udp_redirect_exemption.h), which is in the same transaction as the redirect it
// exempts from whenever that is rebuilt.
//
// Backend:
//   types Request (the parameters, compared with ==), List (the destinations, compared with ==),
//   Exemption (the programs, compared with ==; empty()) and
//   Installed: { Request request; List list; bool isListActive; Ids listIds; Exemption exemption;
//                Ids exemptionIds; ... the other ids }
//   bool begin(), commit(), abort();
//   bool removeAll();                                    everything there, by enumeration
//   bool build(Installed &);                             from its request and list; fills in the rest
//   bool replaceList(Installed &, const List &);         deletes listIds, adds the new ones
//   bool isInstalled(const Installed &), isAllRemoved(); read back from Windows (not the exemption)
//   bool mayKeep(const Request &previous, const Request &next);  whether the previous filters may stay
//                                                        when the next ones could not replace them
//   bool mayExempt(const Request &, const Exemption &);  only excluded programs, only in Exclusive mode
//   bool addExemption(const Installed &, const Exemption &, Ids &);  false: some may have been added
//   bool deleteFilters(const Ids &);                     false: one could not be deleted
//   bool areInstalled(const Ids &), areGone(const Ids &); read back from Windows
template <typename Backend>
class FilterKeeper
{
public:
    using Request = typename Backend::Request;
    using List = typename Backend::List;
    using Installed = typename Backend::Installed;
    using Exemption = typename Backend::Exemption;
    using ExemptionState = udp_redirect_exemption::State;

    explicit FilterKeeper(Backend &backend) : backend_(backend) {}

    // Puts the request in place, replacing what is there in the same transaction: a separate removal
    // would commit a moment with no redirect, and a socket an excluded app opens then keeps the tunnel
    // source for its lifetime (#2048). false: not in place. If nothing was changed, the filters of the
    // request before stay, unless they are stale (Backend::mayKeep); otherwise everything is removed, if
    // possible. The next call tries again, with the same request too. The exemption alone missing does
    // not count: see exemptionState().
    bool enable(const Request &request)
    {
        const bool wasWanted = wanted_.has_value();
        wanted_ = request;
        // A removal that failed before was of filters nobody wanted. What is there from here on is
        // wanted, or replaced, or removed below.
        isRemovalPending_ = false;
        if (isInPlace(request)) {
            // An exemption that failed before is tried again.
            syncExemption();
            if (isInPlace(request)) {
                return true;
            }
        }
        if (installOrReconcile(request)) {
            return true;
        }
        if (knowledge_ == Knowledge::kNothing) {
            wanted_.reset();
        } else if (knowledge_ == Knowledge::kInstalled && wasWanted && backend_.mayKeep(installed_.request, request)) {
            // An exemption no longer wanted does not stay with them.
            syncExemption();
        } else {
            disable();
        }
        return isInPlace(request);
    }

    // Always runs, whatever is recorded. false: not confirmed gone; see retryPendingRemoval().
    bool disable()
    {
        wanted_.reset();
        Result result = remove();
        if (result == Result::kUnknown) {
            result = remove();
        }
        isRemovalPending_ = result != Result::kDone;
        return !isRemovalPending_;
    }

    // Called periodically: removes what should be gone, and settles an outcome that is not known by
    // building what is wanted again. Never removes filters that are wanted.
    void retryPendingRemoval()
    {
        if (!wanted_) {
            if (isRemovalPending_) {
                disable();
            }
        } else if (knowledge_ == Knowledge::kUnknown || !isExemptionKnown_) {
            syncExemption();
        }
    }

    // The latest list asked for: kept for the next enable(), and put in place now if a request is.
    // false: not in place yet; the next call tries again, with the same list too.
    bool setList(const List &list)
    {
        list_ = list;
        if (!wanted_) {
            return true;
        }
        if (knowledge_ == Knowledge::kInstalled) {
            if (!installed_.isListActive || installed_.list == list) {
                return true;
            }
            Installed next = installed_;
            const Result result = run([this]() { return backend_.begin(); },
                                      [&]() { return backend_.replaceList(next, list); },
                                      [this]() { return backend_.commit(); }, [this]() { return backend_.abort(); },
                                      [&]() { return backend_.isInstalled(next); });
            if (result == Result::kDone) {
                next.list = list;
                installed_ = next;
                return true;
            }
            if (result == Result::kUnchanged) {
                return false;
            }
            knowledge_ = Knowledge::kUnknown;
        }
        const Request request = *wanted_;
        return installOrReconcile(request);
    }

    // The programs to exempt while the redirect is installed; empty: none. Kept until the next call or
    // forgetExemption(), whatever the answer: a redirect installed later is built with it.
    ExemptionState setExemption(const Exemption &exemption)
    {
        wantedExemption_ = exemption;
        syncExemption();
        return exemptionState();
    }

    // For the next build; what is in place stays until then.
    void forgetExemption() { wantedExemption_ = Exemption(); }

    // Read back from Windows, against the exemption asked for last.
    ExemptionState exemptionState()
    {
        if (knowledge_ == Knowledge::kNothing) {
            return wantedExemption_.empty() ? ExemptionState::kCleared : ExemptionState::kNotActive;
        }
        if (knowledge_ == Knowledge::kUnknown || !isExemptionKnown_) {
            return ExemptionState::kUnknown;
        }
        if (!(installed_.exemption == exemptionFor(installed_.request)) || !wanted_) {
            return ExemptionState::kFailed;
        }
        if (installed_.exemption.empty()) {
            return wantedExemption_.empty() ? ExemptionState::kCleared : ExemptionState::kNotExcluded;
        }
        isExemptionKnown_ = backend_.areInstalled(installed_.exemptionIds);
        return isExemptionKnown_ ? ExemptionState::kApplied : ExemptionState::kUnknown;
    }

    bool isUnknown() const { return knowledge_ == Knowledge::kUnknown; }
    // Null unless known.
    const Installed *installed() const { return knowledge_ == Knowledge::kInstalled ? &installed_ : nullptr; }

private:
    enum class Knowledge { kUnknown, kNothing, kInstalled };

    bool isInPlace(const Request &request) const
    {
        return knowledge_ == Knowledge::kInstalled && installed_.request == request &&
               (!installed_.isListActive || installed_.list == list_);
    }

    Exemption exemptionFor(const Request &request) const
    {
        return !wantedExemption_.empty() && backend_.mayExempt(request, wantedExemption_) ? wantedExemption_ : Exemption();
    }

    // In a build: a failure of the exemption alone keeps the rest, without it, but never one address
    // family of it. false: that is not possible either; the whole build is rolled back, and made again
    // without the exemption (installOrReconcile).
    bool addExemptionToBuild(Installed &next)
    {
        const Exemption exemption = exemptionFor(next.request);
        if (exemption.empty()) {
            return true;
        }
        if (!backend_.addExemption(next, exemption, next.exemptionIds)) {
            isExemptionBlocking_ = !backend_.deleteFilters(next.exemptionIds);
            next.exemptionIds.clear();
            return !isExemptionBlocking_;
        }
        next.exemption = exemption;
        return true;
    }

    // Brings the exemption in place to the one wanted, in its own transaction. When what is there is not
    // known, everything is removed and built again instead.
    void syncExemption()
    {
        if (knowledge_ == Knowledge::kNothing) {
            return;
        }
        if (!wanted_) {
            // Left by a removal that failed.
            disable();
            return;
        }
        if (knowledge_ == Knowledge::kUnknown || !isExemptionKnown_) {
            const Request request = *wanted_;
            installOrReconcile(request);
            return;
        }
        const Exemption exemption = exemptionFor(installed_.request);
        if (installed_.exemption == exemption) {
            return;
        }
        Installed next = installed_;
        next.exemption = exemption;
        next.exemptionIds.clear();
        const Result result = run([this]() { return backend_.begin(); },
                                  [&]() {
                                      return backend_.deleteFilters(installed_.exemptionIds) &&
                                             (exemption.empty() || backend_.addExemption(next, exemption, next.exemptionIds));
                                  },
                                  [this]() { return backend_.commit(); }, [this]() { return backend_.abort(); },
                                  [&]() {
                                      return backend_.areGone(installed_.exemptionIds) && backend_.areInstalled(next.exemptionIds);
                                  });
        if (result == Result::kDone) {
            installed_ = next;
        } else if (result == Result::kUnknown) {
            isExemptionKnown_ = false;
        }
    }

    // One more build if the first is not done. After an unknown outcome it removes whatever is there
    // first; after one that changed nothing it is a plain second try.
    bool installOrReconcile(const Request &request)
    {
        isExemptionBlocking_ = false;
        return install(request, true) == Result::kDone || install(request, !isExemptionBlocking_) == Result::kDone;
    }

    Result install(const Request &request, bool isWithExemption)
    {
        Installed next;
        next.request = request;
        next.list = list_;
        const Result result = run([this]() { return backend_.begin(); },
                                  [&]() {
                                      return (knowledge_ == Knowledge::kNothing || backend_.removeAll()) && backend_.build(next) &&
                                             (!isWithExemption || addExemptionToBuild(next));
                                  },
                                  [this]() { return backend_.commit(); }, [this]() { return backend_.abort(); },
                                  [&]() { return backend_.isInstalled(next); });
        if (result == Result::kDone) {
            installed_ = next;
            knowledge_ = Knowledge::kInstalled;
            isExemptionKnown_ = backend_.areInstalled(next.exemptionIds);
        } else if (result == Result::kUnknown) {
            knowledge_ = Knowledge::kUnknown;
        }
        return result;
    }

    Result remove()
    {
        const Result result = run([this]() { return backend_.begin(); }, [this]() { return backend_.removeAll(); },
                                  [this]() { return backend_.commit(); }, [this]() { return backend_.abort(); },
                                  [this]() { return backend_.isAllRemoved(); });
        if (result == Result::kDone) {
            knowledge_ = Knowledge::kNothing;
        } else if (result == Result::kUnknown) {
            knowledge_ = Knowledge::kUnknown;
        }
        return result;
    }

    Backend &backend_;
    // Unknown at start: a helper that was killed leaves its objects behind.
    Knowledge knowledge_ = Knowledge::kUnknown;
    Installed installed_;
    // false: the filters of installed_.exemption alone are in doubt.
    bool isExemptionKnown_ = true;
    // The last build was rolled back because of the exemption alone.
    bool isExemptionBlocking_ = false;
    std::optional<Request> wanted_;
    List list_;
    Exemption wantedExemption_;
    bool isRemovalPending_ = false;
};

} // namespace filter_transaction
