#pragma once

#include <QThread>
#include <functional>
#include <string>

// Basic backend interface of the helper
// Allows to connect to the helper, track its status, send root commands, and receive a response
class IHelperBackend : public QThread
{
    Q_OBJECT
public:
    enum class State { kInit, kConnected, kFailedConnect, kUserCanceled, kInstallFailed };

    explicit IHelperBackend(QObject *parent = 0) : QThread(parent) {}
    virtual ~IHelperBackend() {}

    virtual void startInstallHelper(bool bForceDeleteOld = false) = 0;
    virtual State currentState() const = 0;
    virtual bool reinstallHelper() = 0;

    virtual std::string sendCmd(int cmdId, const std::string &data) = 0;
    // A command a stopping caller must not deliver (review of 59c7e723: the OpenVPN launch). Not sent, and
    // outIsCancelled set, when isCancelled() is true at the last point before it would be written: on
    // Windows under the backend's lock, after any reconnect and instance probe. A command already written
    // is answered as by sendCmd. This default checks once, before sendCmd.
    virtual std::string sendCmdUnlessCancelled(int cmdId, const std::string &data, const std::function<bool()> &isCancelled,
                                               bool &outIsCancelled)
    {
        outIsCancelled = isCancelled && isCancelled();
        return outIsCancelled ? std::string() : sendCmd(cmdId, data);
    }

    // Windows: this client's state was restored into (or first found in) helper instance id; commands
    // that change state go to it again (see protection_report::InstanceGate).
    // false: refused (instanceId is not the instance the pipe is connected to now).
    virtual bool onInstanceRestored(const std::string &instanceId) { (void)instanceId; return true; }
    // Windows: a helper instance this client has not restored its state into answers: commands that
    // change state are refused (not sent) until it has.
    virtual bool isRestoreRequired() const { return false; }
    // The instance the first connection's handshake found (or the last restore went to); empty if none.
    virtual std::string restoredInstanceId() const { return std::string(); }

signals:
    void lostConnectionToHelper();
    // Windows: the pipe to the helper broke and a new connection was made (the helper restarted).
    // Its state may be another instance's: the engine checks it and restores its own. Queued.
    void helperReconnected();
};
