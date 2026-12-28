#pragma once

#include <QObject>
#include <QTest>

// The advanced parameters as the engine reads them, from a file in a directory of the test's own.
class TestExtraConfig : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void cleanupTestCase();
    void testOpenVpnUdpOverSocks_data();
    void testOpenVpnUdpOverSocks();
};
