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

#include "storage/NativeStorageBackend.h"

#include "core/Database.h"
#include "core/Entry.h"
#include "core/EntryAttributes.h"
#include "core/Group.h"
#include "keys/CompositeKey.h"
#include "keys/FileKey.h"
#include "keys/PasswordKey.h"

#include <QBuffer>
#include <QFileInfo>

NativeStorageBackend::NativeStorageBackend(QObject* parent)
    : StorageBackend(parent)
{
}

NativeStorageBackend::~NativeStorageBackend()
{
    close();
}

StorageBackendDescriptor NativeStorageBackend::backendDescriptor()
{
    StorageBackendDescriptor descriptor;
    descriptor.type = StorageBackendType::KeePassXC;
    descriptor.id = QStringLiteral("keepassxc");
    descriptor.displayName = QStringLiteral("KeePassXC");
    descriptor.requiresNetwork = false;
    descriptor.capabilities =
        StorageCapability::LocalFile | StorageCapability::HierarchicalGroups
        | StorageCapability::Attachments | StorageCapability::Totp | StorageCapability::CustomFields
        | StorageCapability::MultipleUrls | StorageCapability::Passkeys | StorageCapability::Trash
        | StorageCapability::RevisionHistory | StorageCapability::Import | StorageCapability::Export
        | StorageCapability::OfflineAccess | StorageCapability::KeyFile
        | StorageCapability::HardwareKey | StorageCapability::BiometricUnlock
        | StorageCapability::ConflictResolution;
    return descriptor;
}

StorageBackendType NativeStorageBackend::type() const
{
    return StorageBackendType::KeePassXC;
}

StorageBackendDescriptor NativeStorageBackend::descriptor() const
{
    return backendDescriptor();
}

StorageBackendConfig NativeStorageBackend::config() const
{
    return m_config;
}

QSharedPointer<const CompositeKey> NativeStorageBackend::buildKey(const StorageCredentials& credentials,
                                                                   QString* error) const
{
    if (credentials.compositeKey) {
        return credentials.compositeKey;
    }

    auto compositeKey = QSharedPointer<CompositeKey>::create();
    bool hasComponent = false;

    if (!credentials.password.isEmpty()) {
        compositeKey->addKey(QSharedPointer<PasswordKey>::create(credentials.password));
        hasComponent = true;
    }

    QString keyFilePath = credentials.keyFilePath;
    if (keyFilePath.isEmpty()) {
        keyFilePath = m_config.keyFilePath;
    }
    if (!keyFilePath.isEmpty()) {
        auto fileKey = QSharedPointer<FileKey>::create();
        QString keyError;
        if (!fileKey->load(keyFilePath, &keyError)) {
            if (error) {
                *error = keyError;
            }
            return {};
        }
        compositeKey->addKey(fileKey);
        hasComponent = true;
    } else if (!credentials.keyFileData.isEmpty()) {
        QByteArray data = credentials.keyFileData;
        QBuffer buffer(&data);
        buffer.open(QIODevice::ReadOnly);
        auto fileKey = QSharedPointer<FileKey>::create();
        QString keyError;
        if (!fileKey->load(&buffer, &keyError)) {
            if (error) {
                *error = keyError;
            }
            return {};
        }
        compositeKey->addKey(fileKey);
        hasComponent = true;
    }

    if (!hasComponent) {
        if (error) {
            *error = tr("No credentials were provided to unlock the database.");
        }
        return {};
    }

    return compositeKey;
}

bool NativeStorageBackend::open(const StorageBackendConfig& config,
                                const StorageCredentials& credentials,
                                QString* error)
{
    close();

    if (!config.isValid(error)) {
        return false;
    }
    if (!QFileInfo::exists(config.location)) {
        return setError(error, tr("File %1 does not exist.").arg(config.location));
    }
    if (config.type != StorageBackendType::KeePassXC) {
        return setError(error, tr("Invalid backend type for KeePassXC storage backend."));
    }

    m_config = config;
    auto key = buildKey(credentials, error);
    if (!key) {
        return false;
    }

    auto database = QSharedPointer<Database>::create(config.location);
    QString openError;
    if (!database->open(key, &openError)) {
        return setError(error, openError.isEmpty() ? tr("Unable to open database.") : openError);
    }

    m_key = key;
    m_database = database;
    m_open = true;
    m_lastError.clear();
    if (error) {
        error->clear();
    }
    emit opened();
    return true;
}

void NativeStorageBackend::close()
{
    if (!m_open && !m_database) {
        return;
    }
    if (m_database) {
        m_database->releaseData();
        m_database.reset();
    }
    m_key.reset();
    m_open = false;
    emit closed();
}

bool NativeStorageBackend::isOpen() const
{
    return m_open && m_database;
}

bool NativeStorageBackend::isReadOnly() const
{
    return m_config.readOnly;
}

QSharedPointer<Database> NativeStorageBackend::database() const
{
    return m_database;
}

bool NativeStorageBackend::save(const StorageCommitOptions& options, QString* error)
{
    if (!checkWritable(error)) {
        return false;
    }
    if (m_database->isSaving()) {
        return setError(error, tr("Database save is already in progress."));
    }

    const QString backupPath = options.createBackup ? options.backupFilePath : QString();
    QString saveError;
    if (!m_database->save(Database::Atomic, backupPath, &saveError)) {
        return setError(error, saveError.isEmpty() ? tr("Unable to save database.") : saveError);
    }

    if (error) {
        error->clear();
    }
    m_lastError.clear();
    emit saved();
    return true;
}

bool NativeStorageBackend::reload(QString* error)
{
    if (!isOpen()) {
        return setError(error, tr("Storage backend is not open."));
    }
    m_database->releaseData();
    QString openError;
    if (!m_database->open(m_config.location, m_key, &openError)) {
        m_database.reset();
        m_open = false;
        return setError(error, openError.isEmpty() ? tr("Unable to reload database.") : openError);
    }
    if (error) {
        error->clear();
    }
    return true;
}

bool NativeStorageBackend::sync(StorageSyncStats* stats, QString* error)
{
    if (!isOpen()) {
        return setError(error, tr("Storage backend is not open."));
    }
    m_lastSyncTime = QDateTime::currentDateTimeUtc();
    if (stats) {
        *stats = StorageSyncStats();
        stats->success = true;
        stats->syncTime = m_lastSyncTime;
    }
    if (error) {
        error->clear();
    }
    emit synced(true);
    return true;
}

bool NativeStorageBackend::entryHistory(Entry* entry,
                                        QList<StorageEntryRevision>* revisions,
                                        QString* error)
{
    if (!checkEntry(entry, error)) {
        return false;
    }
    if (revisions) {
        revisions->clear();
        const auto& items = entry->historyItems();
        for (int i = 0; i < items.size(); ++i) {
            const Entry* item = items.at(i);
            StorageEntryRevision revision;
            revision.id = QString::number(i);
            revision.timestamp = item->timeInfo().lastModificationTime();
            revision.title = item->title();
            revision.username = item->username();
            revision.password = item->password();
            revision.notes = item->notes();
            const auto keys = item->attributes()->keys();
            for (const QString& key : keys) {
                revision.fields.insert(key, item->attributes()->value(key));
            }
            revisions->append(revision);
        }
    }
    return true;
}

bool NativeStorageBackend::restoreEntryRevision(Entry* entry,
                                                const QString& revisionId,
                                                QString* error)
{
    if (!checkWritable(error) || !checkEntry(entry, error)) {
        return false;
    }
    bool ok = false;
    const int index = revisionId.toInt(&ok);
    const auto& items = entry->historyItems();
    if (!ok || index < 0 || index >= items.size()) {
        return setError(error, tr("Revision \"%1\" does not exist.").arg(revisionId));
    }
    entry->copyDataFrom(items.at(index));
    database()->markAsModified();
    return true;
}
