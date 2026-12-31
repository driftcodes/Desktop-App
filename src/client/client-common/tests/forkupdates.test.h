#pragma once

#include <QObject>

class TestForkUpdates : public QObject
{
    Q_OBJECT

private slots:
    void testSupportedNewerVersion();
    void testUnsupportedVersion();
    void testNoUpdate();
    void testOtherBlocksAreUnchanged();
};
