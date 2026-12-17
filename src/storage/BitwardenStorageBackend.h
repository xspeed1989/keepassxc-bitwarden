/*
 *  Copyright (C) 2026 KeePassXC Team <keepassxc.org/>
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

#ifndef KEEPASSXC_BITWARDENSTORAGEBACKEND_H
#define KEEPASSXC_BITWARDENSTORAGEBACKEND_H

#include "storage/BitwardenApiClient.h"
#include "storage/StorageBackend.h"

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>

/**
 * StorageBackend backed by a Bitwarden vault (official cloud or a
 * self-hosted Bitwarden/Vaultwarden server).
 *
 * The working copy is an ordinary KeePassXC Database:
 *   - Bitwarden folders become groups (nested paths separated by '/').
 *   - Bitwarden collections become groups tagged with their collection id.
 *   - Bitwarden ciphers are mapped onto Entry exactly like
 *     src/format/BitwardenReader.cpp does (login / card / identity / fields /
 *     urls / passkeys / passwordHistory / favorite tag).
 *   - Attachments are downloaded on sync and uploaded on save.
 *
 * save() diffs the in-memory Database against the last known remote state
 * and pushes folder, cipher, attachment, favorite, history, restore/delete
 * changes to the server.
 */
class BitwardenStorageBackend : public StorageBackend
{
    Q_OBJECT

public:
    explicit BitwardenStorageBackend(QObject* parent = nullptr);
    ~BitwardenStorageBackend() override;

    static StorageBackendDescriptor backendDescriptor();
    static StorageBackendConfig defaultsForConfig();
    static constexpr const char* FolderIdDataKey = "bitwarden.folderId";
    static constexpr const char* CollectionIdDataKey = "bitwarden.collectionId";
    static constexpr const char* FieldNamesDataKey = "bitwarden.fieldNames";
    static constexpr const char* CreatedLocallyDataKey = "bitwarden.createdLocally";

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
    bool lock(QString* error = nullptr) override;
    bool unlock(const StorageCredentials& credentials, QString* error = nullptr) override;

    bool save(const StorageCommitOptions& options, QString* error = nullptr) override;
    bool reload(QString* error = nullptr) override;
    bool sync(StorageSyncStats* stats = nullptr, QString* error = nullptr) override;
    bool refreshSession(QString* error = nullptr) override;
    QDateTime lastSyncTime() const override;

    Group* createGroup(Group* parent, const QString& name, QString* error = nullptr) override;
    bool deleteGroup(Group* group, bool permanent = false, QString* error = nullptr) override;
    Entry* createEntry(Group* parent, const QString& title, QString* error = nullptr) override;
    bool deleteEntry(Entry* entry, bool permanent = false, QString* error = nullptr) override;
    bool restoreEntry(Entry* entry, Group* destination = nullptr, QString* error = nullptr) override;

    bool addAttachment(Entry* entry,
                       const QString& name,
                       const QByteArray& data,
                       QString* error = nullptr) override;
    bool deleteAttachment(Entry* entry, const QString& name, QString* error = nullptr) override;

    bool setFavorite(Entry* entry, bool favorite, QString* error = nullptr) override;
    bool entryHistory(Entry* entry,
                      QList<StorageEntryRevision>* revisions,
                      QString* error = nullptr) override;
    bool restoreEntryRevision(Entry* entry,
                              const QString& revisionId,
                              QString* error = nullptr) override;

    bool listCollections(QList<StorageCollectionInfo>* collections, QString* error = nullptr) override;
    bool shareEntry(Entry* entry, const QString& collectionId, QString* error = nullptr) override;
    bool moveEntryToCollection(Entry* entry, const QString& collectionId, QString* error = nullptr) override;
    bool listOrganizations(QVariantList* organizations, QString* error = nullptr) override;

    bool listSends(QList<StorageSendInfo>* sends, QString* error = nullptr) override;
    bool saveSend(StorageSendInfo* send, QString* error = nullptr) override;
    bool deleteSend(const QString& sendId, QString* error = nullptr) override;

    bool exportVault(const QString& path, const QString& format, QString* error = nullptr) override;
    bool importVault(const QString& path, const QString& format, QString* error = nullptr) override;

private:
    struct EntryState
    {
        QString id;                 // remote cipher id
        QUuid uuid;
        QJsonObject plain;          // decrypted canonical cipher
        QByteArray cipherKey;       // 64-byte key used to encrypt the cipher
        QString organizationId;
        QStringList collectionIds;
        bool deleted = false;
        QHash<QString, QByteArray> attachmentData; // plaintext snapshot at sync
        QSet<QString> downloadFailed;              // attachment names whose download failed during the last sync
    };

    struct SendState
    {
        QString id;
        QByteArray key;      // 64-byte derived send encryption key
        QByteArray material; // 16-byte Send key material (stored encrypted in "key" on the server)
        QJsonObject plain;
    };

    bool ensureClient(QString* error);
    bool pullVault(StorageSyncStats* stats, QString* error);
    void resetWorkingCopy();

    // Endpoint / crypto helpers
    QByteArray privateKeyDer() const;
    QByteArray userPublicKeyDer() const;
    bool decryptCipher(const QJsonObject& raw,
                       QJsonObject* plain,
                       QByteArray* cipherKey,
                       QString* error,
                       bool* keyNeedsRepair = nullptr) const;
    QJsonObject encryptCipher(const QJsonObject& plain,
                              const QByteArray& cipherKey,
                              const QString& organizationId,
                              const QStringList& collectionIds,
                              QString* error) const;
    bool decryptOrgKeys(const QJsonObject& profile);

    // Entry mapping
    void applyPlainToEntry(Entry* entry,
                           const QJsonObject& plain,
                           EntryState* state,
                           bool isNew);
    QJsonObject plainFromEntry(Entry* entry, const QJsonObject& basePlain, EntryState* state) const;
    Entry* insertEntryFromPlain(const QJsonObject& plain, EntryState* state, Group* group);
    Group* groupForFolder(const QString& folderId, const QString& path, bool create);
    Group* groupForCollection(const QString& collectionId, const QString& orgId, const QString& name, bool create);
    Group* recycleBinGroup(bool create);
    QString groupPath(Group* group) const;
    Group* ensureGroupPath(const QString& path, Group* parent = nullptr);
    void clearRemoteFields(Entry* entry);
    void setFavoriteTag(Entry* entry, bool favorite);

    // Sync / save helpers
    bool syncFolders(const QJsonArray& folders, int* changed, QString* error);
    bool syncCollections(const QJsonArray& collections);
    bool syncCiphers(const QJsonArray& ciphers, StorageSyncStats* stats, QString* error);
    bool downloadEntryAttachments(Entry* entry,
                                  EntryState* state,
                                  const QJsonObject& previousPlain,
                                  QString* error);
    bool pushFolders(QString* error);
    bool pushEntry(Entry* entry, EntryState* state, QString* error);
    bool pushAttachments(Entry* entry, EntryState* state, QString* error);
    bool deleteRemoteEntry(const EntryState& state, QString* error);
    bool ensureCollectionGroup(const QString& collectionId, QString* error);

    // Encrypted local state (custom icons, icon assignments, browser metadata)
    QString localStateFilePath() const;
    QJsonObject captureLocalState() const;
    QJsonObject loadLocalStateFromDisk() const;
    bool persistLocalState() const;
    void applyLocalState(const QJsonObject& state);

    // Sends
    bool decryptSend(const QJsonObject& raw, QJsonObject* plain, QByteArray* key, QByteArray* material, QString* error) const;

    QSharedPointer<Database> m_database;
    BitwardenApiClient* m_client = nullptr;
    StorageBackendConfig m_config;
    StorageBackendConfig m_pendingConfig;
    bool m_open = false;
    bool m_readOnly = false;
    bool m_busy = false;
    QDateTime m_lastSyncTime;

    QHash<QUuid, EntryState> m_entries;
    QHash<QString, QUuid> m_idToUuid;
    QHash<QString, QString> m_folderPaths;     // folder id -> decrypted path
    QHash<QString, QString> m_collectionNames; // collection id -> decrypted name
    QHash<QString, QString> m_collectionOrg;   // collection id -> organization id
    QHash<QString, QByteArray> m_orgKeys;      // organization id -> 64-byte key
    QJsonObject m_profile;
    QJsonArray m_organizations;
    QJsonArray m_collections;
    QHash<QString, SendState> m_sends;
    QByteArray m_publicKey;
};

#endif // KEEPASSXC_BITWARDENSTORAGEBACKEND_H
