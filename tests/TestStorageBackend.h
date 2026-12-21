/*
 *  Copyright (C) 2026 KeePassXC Team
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

#ifndef KEEPASSX_TESTSTORAGEBACKEND_H
#define KEEPASSX_TESTSTORAGEBACKEND_H

#include <QObject>
#include <QTemporaryDir>

class TestStorageBackend : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void testFactory();
    void testConfigValidation();
    void testNativeLifecycle();
    void testReadOnly();
    void testBitwardenCrypto();
    void testBitwardenDescriptor();
    void testBitwardenOfflineSafety();
    void testBitwardenUiOpenPath();
    void testBitwardenIconPersistence();
    void testBitwardenCipherKeyFormatAndRepair();
    void testBitwardenDeleteGroupAndRestore();
    void testBitwardenDeviceIdentifierPersistence();

private:
    QTemporaryDir m_configDir;
};

#endif // KEEPASSX_TESTSTORAGEBACKEND_H
