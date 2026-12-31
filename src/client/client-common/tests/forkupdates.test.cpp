#include "forkupdates.test.h"

#include <QtTest>

#include "api_responses/checkupdate.h"
#include "blockconnect.h"
#include "utils/forkupdates.h"

using api_responses::CheckUpdate;

namespace {

CheckUpdate answer(int isNeeded, int isSupported)
{
    return CheckUpdate(QString(R"({"data":{"update_needed_flag":%1,"latest_version":"2.99","latest_build":7,"is_beta":0,)"
                               R"("supported":%2,"update_url":"https://dl.example.com/installer.exe","sha256":"00ff"}})")
                           .arg(isNeeded).arg(isSupported).toStdString());
}

} // namespace

void TestForkUpdates::testSupportedNewerVersion()
{
    const CheckUpdate received = answer(1, 1);
    QVERIFY(received.isAvailable() && received.isSupported());
    QVERIFY(!received.url().isEmpty());

    // What the rest of the app gets on Windows: all but where the official installer is.
    const CheckUpdate passedOn = received.withoutInstaller();
    QVERIFY(passedOn.url().isEmpty() && passedOn.sha256().isEmpty());
    QVERIFY(passedOn.isAvailable() && passedOn.isSupported());
    QCOMPARE(passedOn.version(), received.version());
    QCOMPARE(passedOn.latestBuild(), received.latestBuild());
#ifdef Q_OS_WIN
    QVERIFY(!fork_updates::kIsOfficialUpdaterEnabled);
#else
    QVERIFY(fork_updates::kIsOfficialUpdaterEnabled);
#endif
}

void TestForkUpdates::testUnsupportedVersion()
{
    const CheckUpdate passedOn = answer(1, 0).withoutInstaller();
    QVERIFY(passedOn.isAvailable() && !passedOn.isSupported());

    BlockConnect block;
    QVERIFY(!block.isBlocked());
    block.setNeedUpgrade();
    QVERIFY(block.isBlocked());
    block.setNotBlocking();  // the account being fine does not lift it
    QVERIFY(block.isBlocked());
    const QString text = block.message();
#ifdef Q_OS_WIN
    QVERIFY(text.contains("compatible build of the fork") && text.contains("by hand"));
    QVERIFY(!text.contains("Please update to continue"));
#else
    QVERIFY(text.contains("Please update to continue"));
#endif
    QVERIFY(!text.contains("%1"));
}

void TestForkUpdates::testNoUpdate()
{
    const CheckUpdate none = answer(0, 0);
    QVERIFY(!none.isAvailable());
    QVERIFY(none.url().isEmpty());
    QVERIFY(!none.withoutInstaller().isAvailable());
    QVERIFY(!CheckUpdate(std::string("not json")).isAvailable());
}

void TestForkUpdates::testOtherBlocksAreUnchanged()
{
    BlockConnect block;
    block.setBlockedBannedUser();
    QVERIFY(block.isBlocked() && block.message().contains("disabled"));
    block.setBlockedExceedTraffic();
    QVERIFY(block.isBlockedExceedTraffic() && block.message().contains("Pro"));
    block.setNotBlocking();
    QVERIFY(!block.isBlocked() && block.message().isEmpty());
}

QTEST_MAIN(TestForkUpdates)
