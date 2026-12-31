#include "loginpreferences.test.h"

#include <QApplication>
#include <QFile>
#include <QProcess>
#include <QScreen>
#include <QSettings>
#include <QTemporaryDir>
#include <QtTest>

#include <cmath>
#include <memory>
#include <vector>

#include "backend/preferences/accountinfo.h"
#include "backend/preferences/preferences.h"
#include "backend/preferences/preferenceshelper.h"
#include "dpiscalemanager.h"
#include "locations/locationsmodel_manager.h"
#include "locationswindow/locationswindow.h"
#include "mainwindowcontroller.h"
#include "sounds/soundmanager.h"

// Finding F2 of build #43's live test: a login error that arrived while the preferences were open over the welcome window
// left the connect window and the login page mixed, until the app was started again. Here with the real windows, off
// screen, at several display scales (see main()).

namespace {

using W = MainWindowController;

constexpr const char *kDpiVariable = "LOGINPREFERENCES_TEST_DPI";

class Rig
{
public:
    Rig() : locations_(&window_, &preferences_, &model_), sounds_(nullptr, &preferences_),
            controller_(&window_, &locations_, &helper_, &preferences_, &account_, &sounds_)
    {
        window_.show();
        controller_.changeWindow(W::WINDOW_ID_INITIALIZATION);
        controller_.changeWindow(W::WINDOW_ID_WELCOME);
    }

    W &controller() { return controller_; }
    QSize size() const { return window_.size(); }

    // The windows that can be seen now.
    QStringList shown()
    {
        const QList<std::pair<QString, QGraphicsItem *>> windows = {
            {"init", controller_.getInitWindow()}, {"welcome", controller_.getWelcomeWindow()}, {"login", controller_.getLoginWindow()},
            {"signup", controller_.getSignupWindow()}, {"logging in", controller_.getLoggingInWindow()}, {"connect", controller_.getConnectWindow()},
            {"preferences", controller_.getPreferencesWindow()}, {"message", controller_.getGeneralMessageWindow()}, {"exit", controller_.getExitWindow()}};
        QStringList result;
        for (const auto &w : windows) {
            if (w.second->isVisible() && w.second->opacity() > 0.0) {
                result << w.first;
            }
        }
        return result;
    }
    // In the end, and it stays so.
    QStringList settled(const QStringList &expected)
    {
        QStringList last = shown();
        QElapsedTimer timer;
        for (timer.start(); timer.elapsed() < 4000 && last != expected; last = shown()) {
            QTest::qWait(10);
        }
        QTest::qWait(400);
        return shown();
    }
    void openPreferences()
    {
        QCOMPARE(settled({"welcome"}), QStringList{"welcome"});
        controller_.expandPreferences();
        QCOMPARE(settled({"preferences"}), QStringList{"preferences"});
    }

private:
    Preferences preferences_;
    PreferencesHelper helper_;
    AccountInfo account_;
    gui_locations::LocationsModelManager model_{nullptr};
    QWidget window_;
    LocationsWindow locations_;
    SoundManager sounds_;
    W controller_;
};

} // namespace

void TestLoginPreferences::initTestCase()
{
    // As on Windows with the app's rounding: Qt takes the whole number, the app the rest.
    const double scale = qEnvironmentVariableIntValue(kDpiVariable) / 96.0;
    QCOMPARE(qApp->primaryScreen()->devicePixelRatio(), std::floor(scale));
    QCOMPARE(G_SCALE, scale / std::floor(scale));
}

void TestLoginPreferences::testLoginErrorWhilePreferencesAreOpen_data()
{
    QTest::addColumn<int>("errors");
    QTest::addColumn<int>("userClosesAfterMs");  // -1: not
    QTest::addColumn<bool>("isBeforeOpened");
    QTest::newRow("open") << 1 << -1 << false;
    QTest::newRow("open, the error twice") << 2 << -1 << false;
    QTest::newRow("while they open") << 1 << -1 << true;
    QTest::newRow("while they open, three errors") << 3 << -1 << true;
    QTest::newRow("the user closes them at the same time") << 1 << 0 << false;
    QTest::newRow("the user closes them a little later") << 2 << 60 << false;
}

void TestLoginPreferences::testLoginErrorWhilePreferencesAreOpen()
{
    QFETCH(int, errors);
    QFETCH(int, userClosesAfterMs);
    QFETCH(bool, isBeforeOpened);

    static QSize usualSize;     // of the login page, without all this
    if (usualSize.isEmpty()) {
        Rig usual;
        QCOMPARE(usual.settled({"welcome"}), QStringList{"welcome"});
        usual.controller().changeWindow(W::WINDOW_ID_LOGIN);
        QCOMPARE(usual.settled({"login"}), QStringList{"login"});
        usualSize = usual.size();
    }

    Rig rig;
    if (isBeforeOpened) {
        QCOMPARE(rig.settled({"welcome"}), QStringList{"welcome"});
        rig.controller().expandPreferences();
    } else {
        rig.openPreferences();
    }
    QStringList seen;
    for (int i = 0; i < errors; ++i) {
        rig.controller().changeWindow(W::WINDOW_ID_LOGIN);
    }
    if (userClosesAfterMs >= 0) {
        QTest::qWait(userClosesAfterMs);
        rig.controller().collapsePreferences();
    }
    QElapsedTimer timer;
    for (timer.start(); timer.elapsed() < 2000; QTest::qWait(5)) {
        seen << rig.shown();
    }
    QVERIFY(!seen.contains("connect"));  // not for a moment either
    QCOMPARE(rig.settled({"login"}), QStringList{"login"});
    QCOMPARE(rig.controller().currentWindowAfterAnimation(), W::WINDOW_ID_LOGIN);
    QVERIFY(!rig.controller().isPreferencesVisible());
    QCOMPARE(rig.size(), usualSize);
}

void TestLoginPreferences::testRetryAfterTheError()
{
    Rig rig;
    for (int i = 0; i < 2; ++i) {
        rig.openPreferences();
        rig.controller().changeWindow(W::WINDOW_ID_LOGIN);
        QCOMPARE(rig.settled({"login"}), QStringList{"login"});
        // The next attempt fails as well, then the user goes back and opens them again.
        rig.controller().changeWindow(W::WINDOW_ID_LOGGING_IN);
        QCOMPARE(rig.settled({"logging in"}), QStringList{"logging in"});
        rig.controller().changeWindow(W::WINDOW_ID_LOGIN);
        QCOMPARE(rig.settled({"login"}), QStringList{"login"});
        rig.controller().changeWindow(W::WINDOW_ID_WELCOME);
    }
    // The login page's link to the proxy settings: goes to the welcome window and opens them there.
    QCOMPARE(rig.settled({"welcome"}), QStringList{"welcome"});
    rig.controller().changeWindow(W::WINDOW_ID_LOGIN);
    rig.controller().changeWindow(W::WINDOW_ID_WELCOME);
    rig.controller().changeWindow(W::WINDOW_CMD_EXPAND_PREFERENCES);
    QCOMPARE(rig.settled({"preferences"}), QStringList{"preferences"});
    rig.controller().collapsePreferences();
    QCOMPARE(rig.settled({"welcome"}), QStringList{"welcome"});
}

void TestLoginPreferences::testOtherChangesWhilePreferencesAreOpen_data()
{
    QTest::addColumn<int>("window");
    QTest::addColumn<QStringList>("expected");
    QTest::newRow("signup error") << int(W::WINDOW_ID_SIGNUP) << QStringList{"signup"};
    QTest::newRow("another attempt") << int(W::WINDOW_ID_LOGGING_IN) << QStringList{"logging in"};
    QTest::newRow("the question before exit") << int(W::WINDOW_ID_EXIT) << QStringList{"welcome", "exit"};
}

void TestLoginPreferences::testOtherChangesWhilePreferencesAreOpen()
{
    QFETCH(int, window);
    QFETCH(QStringList, expected);
    Rig rig;
    rig.openPreferences();
    rig.controller().changeWindow(static_cast<W::WINDOW_ID>(window));
    QCOMPARE(rig.settled(expected), expected);
    QVERIFY(!rig.controller().isPreferencesVisible());
    if (window == W::WINDOW_ID_EXIT) {  // answered with no: the welcome window, as before, and they open again
        rig.controller().changeWindow(W::WINDOW_CMD_CLOSE_EXIT_FROM_PREFS);
        rig.openPreferences();
    }
}

void TestLoginPreferences::testMessageThenLogin()
{
    // A message, then the login error, as with the question about certificates.
    Rig rig;
    rig.openPreferences();
    rig.controller().changeWindow(W::WINDOW_ID_GENERAL_MESSAGE);
    QCOMPARE(rig.settled({"welcome", "message"}), (QStringList{"welcome", "message"}));
    rig.controller().changeWindow(W::WINDOW_ID_LOGIN);
    QCOMPARE(rig.settled({"login"}), QStringList{"login"});
}

void TestLoginPreferences::testOverTheConnectWindowAsBefore()
{
    Rig rig;
    QCOMPARE(rig.settled({"welcome"}), QStringList{"welcome"});
    rig.controller().changeWindow(W::WINDOW_ID_LOGIN);
    rig.controller().changeWindow(W::WINDOW_ID_LOGGING_IN);
    QCOMPARE(rig.settled({"logging in"}), QStringList{"logging in"});
    rig.controller().changeWindow(W::WINDOW_ID_CONNECT);
    QCOMPARE(rig.settled({"connect"}), QStringList{"connect"});
    rig.controller().expandPreferences();
    QCOMPARE(rig.settled({"preferences"}), QStringList{"preferences"});
    rig.controller().collapsePreferences();
    QCOMPARE(rig.settled({"connect"}), QStringList{"connect"});
    rig.controller().expandPreferences();
    QCOMPARE(rig.settled({"preferences"}), QStringList{"preferences"});
    rig.controller().changeWindow(W::WINDOW_ID_LOGIN);  // the session is not valid any more
    QCOMPARE(rig.settled({"login"}), QStringList{"login"});
}

int main(int argc, char *argv[])
{
    // The app reads its scale once, from the screen: a process for each.
    if (!qEnvironmentVariableIsSet(kDpiVariable)) {
        QCoreApplication app(argc, argv);
        QTemporaryDir screens;
        std::vector<std::unique_ptr<QProcess>> runs;
        for (const char *dpi : {"96", "120", "144", "192"}) {
            QFile screen(screens.filePath(QString("%1.json").arg(dpi)));
            if (!screen.open(QIODevice::WriteOnly)) {
                return 1;
            }
            screen.write(QString(R"({"screens":[{"name":"s","x":0,"y":0,"width":2560,"height":2560,"logicalDpi":%1,"logicalBaseDpi":96,"dpr":1}]})").arg(dpi).toUtf8());
            screen.close();
            QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
            environment.insert(kDpiVariable, dpi);
            environment.insert("QT_QPA_PLATFORM", QString("offscreen:configfile=%1.json").arg(dpi));
            environment.insert("QT_FORCE_STDERR_LOGGING", "1");
            runs.push_back(std::make_unique<QProcess>());
            runs.back()->setProcessEnvironment(environment);
            runs.back()->setWorkingDirectory(screens.path());   // a path with a colon ends at it
            runs.back()->setProcessChannelMode(QProcess::MergedChannels);
            runs.back()->start(QCoreApplication::applicationFilePath(), {"-o", "-,txt"});
        }
        int failures = 0;
        for (const auto &run : runs) {
            if (!run->waitForFinished(180000) || run->exitStatus() != QProcess::NormalExit || run->exitCode() != 0) {
                ++failures;
            }
            fputs(run->readAll().constData(), stdout);
        }
        return failures;
    }

    QGuiApplication::setHighDpiScaleFactorRoundingPolicy(Qt::HighDpiScaleFactorRoundingPolicy::Floor);   // as main.cpp
    QApplication app(argc, argv);
    Q_INIT_RESOURCE(images);
    Q_INIT_RESOURCE(windscribe);
    // Nothing of an installed app is read or written.
    QTemporaryDir settings;
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
    QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settings.path());
    QCoreApplication::setOrganizationName("loginpreferences-test");
    QCoreApplication::setApplicationName("loginpreferences-test");
    TestLoginPreferences test;
    return QTest::qExec(&test, argc, argv);
}
