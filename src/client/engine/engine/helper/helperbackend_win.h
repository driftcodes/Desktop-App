#pragma once

#include "ihelperbackend.h"
#include "../../../../helper/common/protection_report.h"
#include "utils/servicecontrolmanager.h"
#include "utils/win32handle.h"
#include <QMutex>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>

// Windows implementation of IHelperBackend, thread safe
class HelperBackend_win : public IHelperBackend
{
    Q_OBJECT
public:
    explicit HelperBackend_win(QObject *parent = NULL);
    ~HelperBackend_win() override;

    void startInstallHelper(bool bForceDeleteOld = false) override;
    State currentState() const override;
    bool reinstallHelper() override;

    std::string sendCmd(int cmdId, const std::string &data) override;
    std::string sendCmdUnlessCancelled(int cmdId, const std::string &data, const std::function<bool()> &isCancelled,
                                       bool &outIsCancelled) override;
    bool onInstanceRestored(const std::string &instanceId) override;
    bool isRestoreRequired() const override;
    std::string restoredInstanceId() const override;
    // What a command is to the instance gate (protection_report::isSentBeforeRestore).
    static protection_report::CommandClass commandClass(int cmdId);

    // How long a command may block on the pipe before the watchdog cancels its I/O (the helper hung,
    // or holds a lock): the call then fails like a broken pipe, the handle is discarded and the next
    // command connects anew. A cancel is not taken for the end of the call: the watchdog repeats it
    // until the call has returned.
    static std::chrono::milliseconds commandTimeout(int cmdId);

protected:
    void run() override;

private:
    enum {MAX_WAIT_TIME_FOR_PIPE = 10000};
    State curState_;
    wsl::ServiceControlManager scm_;
    wsl::Win32Handle helperPipe_;
    mutable QMutex mutex_;


    // Set when a connection breaks; the next one made is to a restarted helper.
    bool hadConnection_ = false;
    // The first pipe of this client is opened: its instance is asked before the first command.
    bool isFirstConnectionOpened_ = false;
    bool isConnectionBroken_ = false;

    // The command in flight, for the watchdog.
    std::mutex watchdogMutex_;
    std::condition_variable watchdogCondition_;
    HANDLE callThread_ = nullptr;
    std::chrono::steady_clock::time_point callDeadline_;
    bool isCallActive_ = false;
    bool isWatchdogStopping_ = false;
    std::thread watchdog_;

    void initVariables();
    bool readAllFromPipe(HANDLE hPipe, char *buf, DWORD len);
    bool writeAllToPipe(HANDLE hPipe, const char *buf, DWORD len);
    // reconnected: set when this made a new connection after a broken one.
    bool connectToHelper(bool *reconnected = nullptr);
    std::string sendCmdLocked(int cmdId, const std::string &data, const std::function<bool()> &isCancelled, bool &isLost,
                              bool &isReconnected, bool &outIsCancelled);
    // One command and its answer over the connected pipe.
    std::string exchangeLocked(int cmdId, const std::string &data, bool &isLost);
    // The instance probe's answer (getHelperInstanceId) into the gate.
    void onProbeAnswer(const std::string &answer, bool isLost);
    protection_report::InstanceGate gate_;
    void watchdogLoop();
    void beginCall(int cmdId);
    void endCall();
};
