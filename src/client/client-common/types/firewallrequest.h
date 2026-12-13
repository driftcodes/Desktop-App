#pragma once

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
