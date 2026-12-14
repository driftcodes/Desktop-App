#include "ws_branding.h"
#include "helperbackend_win.h"
#include <QCoreApplication>
#include <QMutexLocker>
#include "../../../../helper/common/helper_commands.h"
#include "utils/executable_signature/executable_signature.h"
#include "utils/log/categories.h"
#include "installhelper_win.h"


#define SERVICE_PIPE_NAME  (L"\\\\.\\pipe\\" WS_APP_IDENTIFIER_W L"Service")

//  the program to connect to the helper socket without starting the service (uncomment for debug purpose)
//  #define DEBUG_DONT_USE_SERVICE

HelperBackend_win::HelperBackend_win(QObject *parent) : IHelperBackend(parent)
{
    initVariables();
    watchdog_ = std::thread([this]() { watchdogLoop(); });
}

HelperBackend_win::~HelperBackend_win()
{
    scm_.blockStartStopRequests();
    wait();
    {
        std::lock_guard<std::mutex> lock(watchdogMutex_);
        isWatchdogStopping_ = true;
    }
    watchdogCondition_.notify_all();
    if (watchdog_.joinable()) {
        watchdog_.join();
    }
}

std::chrono::milliseconds HelperBackend_win::commandTimeout(int cmdId)
{
    switch (static_cast<HelperCommand>(cmdId)) {
    case HelperCommand::getHelperInstanceId:
    case HelperCommand::getProtectionReport:
        return std::chrono::seconds(5);
    case HelperCommand::restoreClientState:
        return std::chrono::seconds(60);
    default:
        return std::chrono::seconds(120);
    }
}

void HelperBackend_win::beginCall(int cmdId)
{
    std::lock_guard<std::mutex> lock(watchdogMutex_);
    HANDLE thread = nullptr;
    ::DuplicateHandle(::GetCurrentProcess(), ::GetCurrentThread(), ::GetCurrentProcess(), &thread,
                      THREAD_TERMINATE, FALSE, 0);
    callThread_ = thread;
    callDeadline_ = std::chrono::steady_clock::now() + commandTimeout(cmdId);
    isCallActive_ = true;
    watchdogCondition_.notify_all();
}

void HelperBackend_win::endCall()
{
    std::lock_guard<std::mutex> lock(watchdogMutex_);
    isCallActive_ = false;
    if (callThread_ != nullptr) {
        ::CloseHandle(callThread_);
        callThread_ = nullptr;
    }
}

void HelperBackend_win::watchdogLoop()
{
    std::unique_lock<std::mutex> lock(watchdogMutex_);
    while (!isWatchdogStopping_) {
        if (!isCallActive_) {
            watchdogCondition_.wait(lock);
            continue;
        }
        if (std::chrono::steady_clock::now() < callDeadline_) {
            watchdogCondition_.wait_until(lock, callDeadline_);
            continue;
        }
        // Overdue: cancel the call's blocking pipe I/O, again every 500 ms until it has returned
        // (a cancel that lands between two ReadFile calls cancels nothing).
        if (callThread_ != nullptr && !::CancelSynchronousIo(callThread_) && ::GetLastError() != ERROR_NOT_FOUND) {
            qCCritical(LOG_IPC) << "Helper watchdog: CancelSynchronousIo failed:" << ::GetLastError();
        }
        watchdogCondition_.wait_for(lock, std::chrono::milliseconds(500));
    }
}

void HelperBackend_win::startInstallHelper(bool /*bForceDeleteOld*/)
{
    QMutexLocker locker(&mutex_);
    initVariables();

    QString serviceExePath = QCoreApplication::applicationDirPath() + "/" WS_APP_IDENTIFIER "Service.exe";
    ExecutableSignature sigCheck;
    if (!sigCheck.verify(serviceExePath.toStdWString())) {
        qCCritical(LOG_BASIC) << WS_APP_IDENTIFIER "Service signature incorrect: " << QString::fromStdString(sigCheck.lastError());
        curState_ = State::kUserCanceled;
        return;
    }

    start(QThread::LowPriority);
}

HelperBackend_win::State HelperBackend_win::currentState() const
{
    QMutexLocker locker(&mutex_);
    return curState_;
}

bool HelperBackend_win::reinstallHelper()
{
    QMutexLocker locker(&mutex_);
    return InstallHelper_win::executeInstallHelperCmd();
}

void HelperBackend_win::run()
{
    QMutexLocker locker(&mutex_);
#ifndef DEBUG_DONT_USE_SERVICE
    try {
        scm_.openSCM(SC_MANAGER_CONNECT);
        scm_.openService(WS_APP_IDENTIFIER_W L"Service", SERVICE_QUERY_STATUS | SERVICE_START);
        auto status = scm_.queryServiceStatus();
        if (status != SERVICE_RUNNING) {
            scm_.startService();
        }

        // The SCM reports the service as running.  Verify we can connect to the helper pipe.
        if (connectToHelper()) {
            curState_ = State::kConnected;
        } else {
            curState_ = State::kFailedConnect;
        }
    }
    catch (std::system_error& ex) {
        qCCritical(LOG_BASIC) << "Helper_win::run -" << ex.what();
        curState_ = State::kFailedConnect;
    }

    scm_.closeSCM();
#else
    curState_ = State::kConnected;
#endif
}

std::string HelperBackend_win::sendCmd(int cmdId, const std::string &data)
{
    bool isCancelled = false;
    return sendCmdUnlessCancelled(cmdId, data, std::function<bool()>(), isCancelled);
}

std::string HelperBackend_win::sendCmdUnlessCancelled(int cmdId, const std::string &data,
                                                      const std::function<bool()> &isCancelled, bool &outIsCancelled)
{
    bool isLost = false;
    bool isReconnected = false;
    std::string answer;
    outIsCancelled = false;
    {
        QMutexLocker locker(&mutex_);
        answer = sendCmdLocked(cmdId, data, isCancelled, isLost, isReconnected, outIsCancelled);
    }
    // Outside the lock: a receiver that talks to the helper again must not find it held (the
    // signals are connected queued as well).
    if (isReconnected) {
        emit helperReconnected();
    }
    if (isLost) {
        emit lostConnectionToHelper();
    }
    return answer;
}

protection_report::CommandClass HelperBackend_win::commandClass(int cmdId)
{
    switch (static_cast<HelperCommand>(cmdId)) {
    case HelperCommand::getHelperVersion:
    case HelperCommand::firewallActualState:
    case HelperCommand::getWireGuardStatus:
    case HelperCommand::isWanIkev2AdapterDisabled:
    case HelperCommand::isIcsSupported:
    case HelperCommand::queryBFEStatus:
    case HelperCommand::queryRASStatus:
    case HelperCommand::getProcessesList:
    case HelperCommand::ssidFromInterfaceGUID:
    case HelperCommand::getHelperInstanceId:
    case HelperCommand::getProtectionReport:
        return protection_report::CommandClass::kQuery;
    case HelperCommand::restoreClientState:
        return protection_report::CommandClass::kRestore;
    case HelperCommand::firewallOff:
        return protection_report::CommandClass::kFirewallOff;
    default:
        return protection_report::CommandClass::kMutating;
    }
}

bool HelperBackend_win::onInstanceRestored(const std::string &instanceId)
{
    // Under the lock the probes take: checked against the instance the pipe was last found on.
    QMutexLocker locker(&mutex_);
    const bool isAccepted = gate_.onRestored(instanceId);
    if (!isAccepted) {
        qCWarning(LOG_IPC) << "HelperBackend_win: a restore acknowledgement for instance" << QString::fromStdString(instanceId)
                           << "is stale (another instance answers now); commands stay held";
    }
    return isAccepted;
}

bool HelperBackend_win::isRestoreRequired() const
{
    QMutexLocker locker(&mutex_);
    return gate_.isRestoreRequired();
}

std::string HelperBackend_win::restoredInstanceId() const
{
    QMutexLocker locker(&mutex_);
    return gate_.restoredInstanceId();
}

void HelperBackend_win::onProbeAnswer(const std::string &answer, bool isLost)
{
    std::string id;
    bool isKeeping = false;
    bool isAnswered = false;
    if (!isLost && !answer.empty()) {
        try {
            deserializePars(answer, id, isKeeping);
            isAnswered = !id.empty();
        } catch (const std::exception &ex) {
            qCCritical(LOG_IPC) << "HelperBackend_win: malformed instance answer:" << ex.what();
        }
    }
    gate_.onProbed(isAnswered, id, isKeeping);
    if (isAnswered && gate_.isRestoreRequired()) {
        qCWarning(LOG_IPC) << "HelperBackend_win: the helper restarted (instance" << QString::fromStdString(id)
                           << ", keeping" << isKeeping << "); commands that change state wait for this client's restore";
    }
}

std::string HelperBackend_win::sendCmdLocked(int cmdId, const std::string &data, const std::function<bool()> &isCancelled,
                                             bool &isLost, bool &isReconnected, bool &outIsCancelled)
{
    // The decisions are protection_report::dispatchCommand (tested in scopedpermits): connect, the
    // handshake or probe of a reopened pipe, the gate, and (review of 59c7e723) a caller's stop checked
    // last, immediately before the command is written.
    protection_report::Dispatch result = protection_report::Dispatch::kLost;
    const std::string answer = protection_report::dispatchCommand(
        gate_, isFirstConnectionOpened_, cmdId == static_cast<int>(HelperCommand::getHelperInstanceId), commandClass(cmdId),
        [this](bool &reconnected) { return connectToHelper(&reconnected); },
        [&](bool isProbe, bool &lost) {
            return isProbe ? exchangeLocked(static_cast<int>(HelperCommand::getHelperInstanceId), std::string(), lost)
                           : exchangeLocked(cmdId, data, lost);
        },
        [this](const std::string &probeAnswer, bool lost) { onProbeAnswer(probeAnswer, lost); },
        [&]() { return isCancelled && isCancelled(); }, isLost, isReconnected, result);
    if (result == protection_report::Dispatch::kRefused) {
        // An explicit refusal (logged; the caller gets no answer, as for a refusal by the helper): the
        // engine restores its state first, which carries this command's latest parameters if it is one
        // a restore replays.
        qCWarning(LOG_IPC) << "HelperBackend_win: command" << cmdId << "not sent: the helper restarted and this client's state "
                              "is not restored into it yet";
    } else if (result == protection_report::Dispatch::kCancelled) {
        outIsCancelled = true;
        qCInfo(LOG_IPC) << "HelperBackend_win: command" << cmdId << "not sent: its caller stopped";
    }
    return answer;
}

std::string HelperBackend_win::exchangeLocked(int cmdId, const std::string &data, bool &isLost)
{
    beginCall(cmdId);
    try {
        // first 4 bytes - cmdId
        if (!writeAllToPipe(helperPipe_.getHandle(), (char *)&cmdId, sizeof(cmdId))) {
            throw 1;
        }

        // second 4 bytes - size of buffer
        unsigned long sizeOfBuf = data.size();
        if (!writeAllToPipe(helperPipe_.getHandle(), (char *)&sizeOfBuf, sizeof(sizeOfBuf))) {
            throw 1;
        }

        // body of message
        if (sizeOfBuf > 0) {
            if (!writeAllToPipe(helperPipe_.getHandle(), data.c_str(), sizeOfBuf)) {
                throw 1;
            }
        }
    } catch (...) {
        endCall();
        qCCritical(LOG_BASIC) << "HelperBackend_win::sendCmd, writeAllToPipe() call failed";
        helperPipe_.closeHandle();
        isConnectionBroken_ = true;
        curState_ = State::kFailedConnect;
        isLost = true;
        return std::string();
    }

    // read answer
    std::string answer;
    try {
        unsigned long sizeOfBuf;
        if (!readAllFromPipe(helperPipe_.getHandle(), (char *)&sizeOfBuf, sizeof(sizeOfBuf))) {
            throw 1;
        }

        // Reject malformed or oversized lengths before allocation. Defends the engine
        // against a compromised/spoofed helper sending a bogus reply length.
        if (sizeOfBuf > kMaxHelperFrameSize) {
            qCCritical(LOG_BASIC) << "HelperBackend_win::sendCmd, invalid length:" << sizeOfBuf;
            throw 1;
        }

        if (sizeOfBuf > 0) {
            QScopedArrayPointer<char> buf(new char[sizeOfBuf]);
            if (!readAllFromPipe(helperPipe_.getHandle(), buf.data(), sizeOfBuf)) {
                throw 1;
            }
            answer = std::string(buf.data(), sizeOfBuf);
        }
    } catch (...) {
        endCall();
        // Also a call the watchdog cancelled: the rest of its answer may still come, so the handle is
        // discarded rather than read from again (a late answer must not be taken for the next one's).
        qCCritical(LOG_BASIC) << "HelperBackend_win::sendCmd, readAllFromPipe() call failed";
        helperPipe_.closeHandle();
        isConnectionBroken_ = true;
        curState_ = State::kFailedConnect;
        isLost = true;
        return std::string();
    }
    endCall();
    return answer;
}

void HelperBackend_win::initVariables()
{
    curState_= State::kInit;
    scm_.unblockStartStopRequests();
}

bool HelperBackend_win::readAllFromPipe(HANDLE hPipe, char *buf, DWORD len)
{
    bool result = true;
    char *ptr = buf;
    DWORD dwRead = 0;
    DWORD lenCopy = len;
    while (lenCopy > 0) {
        if (::ReadFile(hPipe, ptr, lenCopy, &dwRead, 0) == FALSE) {
            qCWarning(LOG_IPC) << "Failed to read from the helper pipe:" << ::GetLastError();
            result = false;
            break;
        }
        ptr += dwRead;
        lenCopy -= dwRead;
    }
    return result;
}

bool HelperBackend_win::writeAllToPipe(HANDLE hPipe, const char *buf, DWORD len)
{
    bool result = true;
    const char *ptr = buf;
    DWORD dwWrite = 0;
    while (len > 0) {
        if (::WriteFile(hPipe, ptr, len, &dwWrite, 0) == FALSE) {
            qCWarning(LOG_IPC) << "Failed to write to the helper pipe:" << ::GetLastError();
            result = false;
            break;
        }
        ptr += dwWrite;
        len -= dwWrite;
    }
    return result;
}

bool HelperBackend_win::connectToHelper(bool *reconnected)
{
    if (helperPipe_.isValid()) {
        // Check if our IPC connection has become invalid (e.g. the helper is restarted while the app is running).
        DWORD flags;
        BOOL result = ::GetNamedPipeInfo(helperPipe_.getHandle(), &flags, NULL, NULL, NULL);
        if (result == FALSE) {
            qCCritical(LOG_IPC) << "Reconnecting helper pipe as existing connection is invalid:" << ::GetLastError();
            helperPipe_.closeHandle();
            isConnectionBroken_ = true;
        }
    }

    if (!helperPipe_.isValid()) {
        HANDLE hPipe = ::CreateFileW(SERVICE_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
        if (hPipe == INVALID_HANDLE_VALUE) {
            if (::WaitNamedPipe(SERVICE_PIPE_NAME, MAX_WAIT_TIME_FOR_PIPE) == FALSE) {
                qCCritical(LOG_IPC) << "Wait for helper pipe to become available failed:" << ::GetLastError();
                return false;
            }

            hPipe = ::CreateFileW(SERVICE_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
            if (hPipe == INVALID_HANDLE_VALUE) {
                qCCritical(LOG_IPC) << "Failed to connect to the helper pipe:" << ::GetLastError();
                return false;
            }
        }

        helperPipe_.setHandle(hPipe);
        if (hadConnection_ && isConnectionBroken_) {
            // The same helper may also have only dropped this pipe; the engine tells by its instance id.
            qCWarning(LOG_IPC) << "Reconnected to the helper after a broken connection";
            if (reconnected != nullptr) {
                *reconnected = true;
            }
        }
        if (!hadConnection_) {
            isFirstConnectionOpened_ = true;
        }
        hadConnection_ = true;
        isConnectionBroken_ = false;
        curState_ = State::kConnected;
    }

    return true;
}
