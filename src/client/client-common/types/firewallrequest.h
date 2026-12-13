#pragma once

// The firewall as the app shows it and acts on it (review round 4, A1): the state the engine
// established, and whether an off this client asked for still waits for the helper to confirm it
// (Windows; the firewall is reported on meanwhile). A click or a CLI acknowledgement changes neither:
// only the engine's reports do. An on request is never taken for "already on" while an off waits, and
// an off that already waits is not sent again.
namespace firewall_request {

// The app's IPC server, for a CLI firewall command: whether it goes to the engine.
inline bool shouldForward(bool wantOn, bool isOn, bool isOffPending, bool isAlwaysOn)
{
    if (wantOn) {
        return !isOn || isOffPending;  // an on supersedes an off still waiting
    }
    return isOn && !isOffPending && !isAlwaysOn;
}

enum class CliAction { kSend, kAlreadyOn, kAlreadyOff, kOffPending, kAlwaysOn };

// windscribe-cli firewall on/off, from the app's state (before sending, and while waiting after).
inline CliAction cliAction(bool wantOn, bool isOn, bool isOffPending, bool isAlwaysOn)
{
    if (wantOn) {
        return isOn && !isOffPending ? CliAction::kAlreadyOn : CliAction::kSend;
    }
    if (!isOn) {
        return CliAction::kAlreadyOff;
    }
    if (isAlwaysOn) {
        return CliAction::kAlwaysOn;
    }
    return isOffPending ? CliAction::kOffPending : CliAction::kSend;
}

// How long a blocking windscribe-cli firewall off waits for the helper to confirm the removal before
// it says so and exits with an error (the request stays; the app keeps checking).
constexpr int kCliOffWaitMs = 30000;

} // namespace firewall_request
