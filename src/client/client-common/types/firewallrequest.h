#pragma once

#include <cstdint>

// The firewall as the app shows it and acts on it: the state the engine established, and whether a
// request this client made still waits for the helper to confirm it (Windows): an off (review round 4,
// A1) or an on the helper did not confirm as applied completely (review round 5, 1). Meanwhile the
// state shown is what was last established. A click or a CLI acknowledgement changes nothing: only the
// engine's reports do. A request is never taken for "already" done while the opposite one, or the same
// one unconfirmed, waits: an on waiting is sent again (a genuine retry); an off that already waits is
// not sent again.
namespace firewall_request {

// The app's IPC server, for a CLI firewall command: whether it goes to the engine.
inline bool shouldForward(bool wantOn, bool isOn, bool isOffPending, bool isOnPending, bool isAlwaysOn)
{
    if (wantOn) {
        return !isOn || isOffPending || isOnPending;
    }
    if (isOffPending) {
        return false;
    }
    return (isOn || isOnPending) && !isAlwaysOn;
}

// Run #32, N3. The engine reports a request's outcome asynchronously (its state and pending signals are
// queued to the frontend). Until they arrive, the frontend's view is the state before the request, so a
// second command read it stale: "firewall on" right after "off" was answered "already on" and dropped
// (the firewall ended off), and "off" right after "on" likewise (it ended on); status and disconnect
// claimed the old state. A request is therefore tracked from the moment the frontend accepts it until
// the engine says it has handled it (by its sequence number, after the reports it made for it). While
// one is outstanding the latest request is what the app is going to: it is shown and decided on as
// pending in its direction, whatever was established before. A report for an older request does not
// end a newer one.
class RequestTracker
{
public:
    // A request accepted (GUI click or CLI command forwarded to the engine): its sequence number.
    uint64_t onRequest(bool wantOn)
    {
        latest_ = ++sequence_;
        isLatestOn_ = wantOn;
        return latest_;
    }
    // The engine handled request `sequence` (its state and pending reports for it arrived before this).
    void onProcessed(uint64_t sequence)
    {
        if (latest_ != 0 && sequence >= latest_) {
            latest_ = 0;
        }
    }
    bool isOutstanding() const { return latest_ != 0; }
    // The view the app shows and decides on: the engine's pending flags, overridden by an outstanding
    // request (the latest one wins).
    bool isOffPending(bool engineOffPending) const { return isOutstanding() ? !isLatestOn_ : engineOffPending; }
    bool isOnPending(bool engineOnPending) const { return isOutstanding() ? isLatestOn_ : engineOnPending; }

private:
    uint64_t sequence_ = 0;
    uint64_t latest_ = 0;  // 0: none outstanding
    bool isLatestOn_ = false;
};

enum class CliAction { kSend, kAlreadyOn, kAlreadyOff, kOffPending, kAlwaysOn };

// windscribe-cli firewall on/off, from the app's state before sending (the command does not wait: its
// acknowledgement says the request was received; "windscribe-cli status" shows what is confirmed).
inline CliAction cliAction(bool wantOn, bool isOn, bool isOffPending, bool isOnPending, bool isAlwaysOn)
{
    if (wantOn) {
        return isOn && !isOffPending && !isOnPending ? CliAction::kAlreadyOn : CliAction::kSend;
    }
    if (isOffPending) {
        return CliAction::kOffPending;
    }
    if (!isOn && !isOnPending) {
        return CliAction::kAlreadyOff;
    }
    if (isAlwaysOn) {
        return CliAction::kAlwaysOn;
    }
    return CliAction::kSend;
}

} // namespace firewall_request
