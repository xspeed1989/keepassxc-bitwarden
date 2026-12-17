/*
 *  Copyright (C) 2026 KeePassXC Team <team@keepassxc.org>
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 2 or (at your option)
 *  version 3 of the License.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef KEEPASSXC_TESTGUIBITWARDEN_H
#define KEEPASSXC_TESTGUIBITWARDEN_H

#include <QObject>
#include <QScopedPointer>

#include "gui/MainWindow.h"

class DatabaseTabWidget;
class DatabaseWidget;
class MockBitwardenServer;

class TestGuiBitwarden : public QObject
{
    Q_OBJECT

public:
    ~TestGuiBitwarden() override;

private slots:
    void initTestCase();
    void cleanupTestCase();
    void init();
    void cleanup();

    void testUnlockWrongAndCorrectPassword();
    void testMenuAndGroupActionGating();
    void testEntryCrudCopySearchAndTotpUi();
    void testGroupCrudAndRecycleUi();
    void testRecycleBinRestoreAfterLockAndEmptyUi();
    void testPasskeyRemovalUi();
    void testAttachmentsRoundTripUi();
    void testFaviconDownloadAutosaveAndRestartPersistenceUi();
    void testMoveToCollectionSettingsReportsAndExportUi();
    void testRestartRestoresBitwardenUnlockAndRecent();

private:
    DatabaseWidget* unlockViaUi(const QString& password = QString());
    void selectGroupByName(DatabaseWidget* dbWidget, const QString& name);
    void selectEntryByTitle(DatabaseWidget* dbWidget, const QString& title);
    QAction* findAction(const QString& name) const;

    MockBitwardenServer* m_server = nullptr;
    QScopedPointer<MainWindow> m_mainWindow;
    DatabaseTabWidget* m_tabWidget = nullptr;
};

#endif // KEEPASSXC_TESTGUIBITWARDEN_H
