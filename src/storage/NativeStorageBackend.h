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

#ifndef KEEPASSXC_NATIVESTORAGEBACKEND_H
#define KEEPASSXC_NATIVESTORAGEBACKEND_H

#include "storage/StorageBackend.h"

class NativeStorageBackend : public StorageBackend
{
    Q_OBJECT

public:
    explicit NativeStorageBackend(QObject* parent = nullptr);
    ~NativeStorageBackend() override;

    static StorageBackendDescriptor backendDescriptor();

    StorageBackendType type() const override;
    StorageBackendDescriptor descriptor() const override;
    StorageBackendConfig config() const override;

    bool open(const StorageBackendConfig& config,
              const StorageCredentials& credentials,
              QString* error = nullptr) override;
    void close() override;
    bool isOpen() const override;
    bool isReadOnly() const override;
    QSharedPointer<Database> database() const override;

    bool save(const StorageCommitOptions& options, QString* error = nullptr) override;
    bool reload(QString* error = nullptr) override;
    bool sync(StorageSyncStats* stats = nullptr, QString* error = nullptr) override;

    bool entryHistory(Entry* entry,
                      QList<StorageEntryRevision>* revisions,
                      QString* error = nullptr) override;
    bool restoreEntryRevision(Entry* entry,
                              const QString& revisionId,
                              QString* error = nullptr) override;

private:
    QSharedPointer<const CompositeKey> buildKey(const StorageCredentials& credentials, QString* error) const;

    StorageBackendConfig m_config;
    QSharedPointer<const CompositeKey> m_key;
    QSharedPointer<Database> m_database;
    bool m_open = false;
    QDateTime m_lastSyncTime;
};

#endif // KEEPASSXC_NATIVESTORAGEBACKEND_H
