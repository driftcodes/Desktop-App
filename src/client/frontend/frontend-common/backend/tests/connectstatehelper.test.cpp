#include "connectstatehelper.test.h"

#include <functional>

#include <QCoreApplication>
#include <QtTest>

#include "../connectstatehelper.h"
#include "windscribe-cli/clidisconnectgate.h"

namespace {

types::ConnectState engineState(CONNECT_STATE state, DISCONNECT_REASON reason = DISCONNECTED_ITSELF,
                                ConnectError err = ConnectError::kNoError)
{
    types::ConnectState s;
    s.connectState = state;
    s.disconnectReason = reason;
    s.connectError = err;
    return s;
}

types::ConnectState failed()
{
    return engineState(CONNECT_STATE_DISCONNECTED, DISCONNECTED_WITH_ERROR, ConnectError::kLocationUnavailable);
}

struct App
{
    ConnectStateHelper helper;
    QObject window;
    QObject commandLine;
    int replacements = 1;              // how many times the window starts another connection
    QVector<CONNECT_STATE> windowHeard;
    QVector<CONNECT_STATE> commandLineHeard;
    types::ConnectState commandLineState;  // LocalIPCServer::connectState_: what "status" and the CLI get

    App()
    {
        // MainWindow first (it is constructed first and connects before it creates the IPC server).
        QObject::connect(&helper, &ConnectStateHelper::connectStateChanged, &window, [this](const types::ConnectState &s) {
            windowHeard << s.connectState;
            if (s.connectState == CONNECT_STATE_DISCONNECTED && s.disconnectReason == DISCONNECTED_WITH_ERROR && replacements > 0) {
                --replacements;
                connectClick();  // MainWindow::handleDisconnectWithError: the best location instead
            }
        });
        QObject::connect(&helper, &ConnectStateHelper::connectStateChanged, &commandLine, [this](const types::ConnectState &s) {
            commandLineHeard << s.connectState;
            commandLineState = s;
        });
    }
    // Backend::startConnect: the state at once, then the engine's own report of it.
    void connectClick()
    {
        helper.connectClickFromUser();
        helper.setConnectStateFromEngine(engineState(CONNECT_STATE_CONNECTING));
    }
    // "windscribe-cli disconnect": whether the command is sent, and then whether the app acts on it.
    bool disconnectReachesTheApp() const
    {
        return cli_disconnect::decide(true, commandLineState.connectState == CONNECT_STATE_DISCONNECTED) ==
                   cli_disconnect::Action::kSendDisconnect && !helper.isDisconnected();
    }
};

} // namespace

void TestConnectStateHelper::testListenersHearTheStatesInOrder()
{
    App app;
    app.connectClick();
    app.windowHeard.clear();
    app.commandLineHeard.clear();
    app.helper.setConnectStateFromEngine(failed());

    // The old order for the command line: connecting, connecting, disconnected.
    const QVector<CONNECT_STATE> expected{CONNECT_STATE_DISCONNECTED, CONNECT_STATE_CONNECTING, CONNECT_STATE_CONNECTING};
    QCOMPARE(app.commandLineHeard, expected);
    QCOMPARE(app.windowHeard, expected);
}

void TestConnectStateHelper::testDisconnectOfAReplacementConnectionIsSent()
{
    App app;
    app.connectClick();
    app.helper.setConnectStateFromEngine(failed());
    // the replacement connection is running: "status" says so, without the old error
    QCOMPARE(app.commandLineState.connectState, CONNECT_STATE_CONNECTING);
    QCOMPARE(app.commandLineState.connectError, ConnectError::kNoError);
    QVERIFY(app.disconnectReachesTheApp());

    app.helper.disconnectClickFromUser();
    app.helper.setConnectStateFromEngine(engineState(CONNECT_STATE_DISCONNECTED, DISCONNECTED_BY_USER));
    QCOMPARE(app.commandLineState.connectState, CONNECT_STATE_DISCONNECTED);
    QVERIFY(app.helper.isDisconnected());
    QVERIFY(!app.disconnectReachesTheApp());
}

void TestConnectStateHelper::testRepeatedFailuresInsideTheHandling()
{
    // The replacement fails as well, reported while the first failure is still being delivered.
    App app;
    app.replacements = 2;
    app.connectClick();
    QObject engine;
    int failures = 1;
    QObject::connect(&app.helper, &ConnectStateHelper::connectStateChanged, &engine, [&](const types::ConnectState &s) {
        if (s.connectState == CONNECT_STATE_CONNECTING && failures > 0) {
            --failures;
            app.helper.setConnectStateFromEngine(failed());
        }
    });
    app.helper.setConnectStateFromEngine(failed());
    QCOMPARE(app.windowHeard, app.commandLineHeard);
    QCOMPARE(app.commandLineState.connectState, app.helper.currentConnectState().connectState);
    QCOMPARE(app.commandLineState.connectState, CONNECT_STATE_CONNECTING);
    QVERIFY(app.disconnectReachesTheApp());
}

void TestConnectStateHelper::testStateIsCurrentInsideTheHandling()
{
    // What the helper answers changes at once, also before the listeners have heard it.
    ConnectStateHelper helper;
    QObject window;
    bool isChecked = false;
    QObject::connect(&helper, &ConnectStateHelper::connectStateChanged, &window, [&](const types::ConnectState &s) {
        if (s.connectState == CONNECT_STATE_DISCONNECTED && !isChecked) {
            QVERIFY(helper.isDisconnected());
            helper.connectClickFromUser();
            QVERIFY(!helper.isDisconnected());
            QCOMPARE(helper.currentConnectState().connectState, CONNECT_STATE_CONNECTING);
            isChecked = true;
        }
    });
    helper.setConnectStateFromEngine(failed());
    QVERIFY(isChecked);
}

void TestConnectStateHelper::testPlainStatesAreDeliveredAtOnce()
{
    App app;
    app.replacements = 0;
    app.connectClick();
    QCOMPARE(app.commandLineHeard.size(), 2);
    app.helper.setConnectStateFromEngine(engineState(CONNECT_STATE_CONNECTED));
    QCOMPARE(app.commandLineState.connectState, CONNECT_STATE_CONNECTED);
    app.helper.disconnect(DISCONNECTED_BY_USER);
    QCOMPARE(app.commandLineState.connectState, CONNECT_STATE_DISCONNECTING);
    QCOMPARE(app.commandLineHeard.size(), 4);
}

void TestConnectStateHelper::testHelperDeletedByAListener()
{
    auto *helper = new ConnectStateHelper();
    QObject window;
    int heard = 0;
    QObject::connect(helper, &ConnectStateHelper::connectStateChanged, &window, [&](const types::ConnectState &) {
        if (++heard == 1) {
            helper->connectClickFromUser();
            delete helper;
        }
    });
    helper->setConnectStateFromEngine(failed());
    QVERIFY(heard >= 1);
}

QTEST_GUILESS_MAIN(TestConnectStateHelper)
