#pragma once

#include <QObject>

class TestInternalDns : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void cleanupTestCase();

    void testChangedInAnyState();
    void testServerAskedAfterReconnect_data();
    void testServerAskedAfterReconnect();
    void testIncompleteCustomServer();
    void testNamesOfImportedProfilesAreAskedAgain();
};
