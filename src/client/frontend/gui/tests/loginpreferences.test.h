#pragma once

#include <QObject>

class TestLoginPreferences : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();

    void testLoginErrorWhilePreferencesAreOpen_data();
    void testLoginErrorWhilePreferencesAreOpen();
    void testRetryAfterTheError();
    void testOtherChangesWhilePreferencesAreOpen_data();
    void testOtherChangesWhilePreferencesAreOpen();
    void testMessageThenLogin();
    void testOverTheConnectWindowAsBefore();
};
