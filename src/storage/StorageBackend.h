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

#ifndef KEEPASSXC_STORAGEBACKEND_H
#define KEEPASSXC_STORAGEBACKEND_H

#include "storage/StorageTypes.h"

#include <QObject>
#include <QSharedPointer>

class Database;
class Entry;
class Group;

/**
 * Unified storage backend abstraction.
 *
 * KeePassXC's existing UI and core code operate on the in-memory Database /
 * Group / Entry model. A StorageBackend owns one such Database as its working
 * copy and is responsible for persisting it:
 *
 *   - KeePassXC (NativeStorageBackend): a local KDBX file, save() writes KDBX.
 *   - Bitwarden: a remote Bitwarden vault (cloud or self-hosted), sync()
 *     pulls/merges remote state and save() pushes local changes.
 *
 * Callers should:
 *   1. Ask StorageBackendFactory for a backend.
 *   2. Call open(config, credentials) (and unlock() if it was locked).
 *   3. Read/modify database() using the existing KeePassXC model, or use the
 *      higher level operations below (which have portable default
 *      implementations that mutate the working Database).
 *   4. Call save() to persist changes and sync() to exchange remote state.
 *
 * Backend-specific features (sends, collections, sharing, ...) are exposed as
 * virtual methods with a default "unsupported" result; capability flags tell
 * the UI whether to enable the corresponding actions.
 */
class StorageBackend : public QObject
{
    Q_OBJECT

public:
    explicit StorageBackend(QObject* parent = nullptr);
    ~StorageBackend() override;

    // ---- Identity / capabilities -------------------------------------
    virtual StorageBackendType type() const = 0;
    virtual StorageBackendDescriptor descriptor() const = 0;
    virtual StorageBackendConfig config() const = 0;
    virtual StorageCapabilities capabilities() const;
    bool supports(StorageCapability capability) const;

    // ---- Lifecycle ---------------------------------------------------
    /**
     * Open the vault and prepare the working Database. For remote backends
     * this authenticates and performs the initial sync. On success isOpen()
     * returns true and database() is non-null.
     */
    virtual bool open(const StorageBackendConfig& config,
                      const StorageCredentials& credentials,
                      QString* error = nullptr) = 0;

    /**
     * Close the vault and discard the in-memory working copy. Pending changes
     * are not saved.
     */
    virtual void close() = 0;

    virtual bool isOpen() const = 0;
    virtual bool isLocked() const;
    virtual bool isReadOnly() const = 0;
    virtual bool isModified() const;
    virtual QSharedPointer<Database> database() const = 0;

    /**
     * Lock the vault but keep the session (remote backends may keep the
     * authentication token). The working copy is discarded.
     */
    virtual bool lock(QString* error = nullptr);
    /**
     * Re-unlock a locked vault. Default implementation is equivalent to
     * open(config(), credentials, error).
     */
    virtual bool unlock(const StorageCredentials& credentials, QString* error = nullptr);

    // ---- Persistence / synchronisation -------------------------------
    /**
     * Persist the working Database. For local backends this writes the file;
     * for remote backends this pushes pending changes.
     */
    virtual bool save(const StorageCommitOptions& options, QString* error = nullptr) = 0;

    /**
     * Discard the working copy and re-read from the backing store.
     */
    virtual bool reload(QString* error = nullptr);

    /**
     * Exchange state with the backing store. Local backends are a no-op.
     * Remote backends pull remote changes, merge them with the working copy
     * and report counts in stats.
     */
    virtual bool sync(StorageSyncStats* stats = nullptr, QString* error = nullptr);

    /**
     * Refresh authentication/session tokens if the backend uses them.
     */
    virtual bool refreshSession(QString* error = nullptr);

    virtual QDateTime lastSyncTime() const;
    virtual QString lastError() const;

    // ---- Groups / entries (portable defaults mutate database()) ------
    virtual Group* createGroup(Group* parent, const QString& name, QString* error = nullptr);
    virtual bool updateGroup(Group* group, QString* error = nullptr);
    virtual bool deleteGroup(Group* group, bool permanent = false, QString* error = nullptr);
    virtual bool moveGroup(Group* group, Group* newParent, QString* error = nullptr);

    virtual Entry* createEntry(Group* parent, const QString& title, QString* error = nullptr);
    virtual Entry* cloneEntry(Entry* source, Group* parent, QString* error = nullptr);
    virtual bool updateEntry(Entry* entry, QString* error = nullptr);
    virtual bool deleteEntry(Entry* entry, bool permanent = false, QString* error = nullptr);
    virtual bool restoreEntry(Entry* entry, Group* destination = nullptr, QString* error = nullptr);
    virtual bool moveEntry(Entry* entry, Group* newParent, QString* error = nullptr);

    // ---- Attachments -------------------------------------------------
    virtual bool addAttachment(Entry* entry,
                               const QString& name,
                               const QByteArray& data,
                               QString* error = nullptr);
    virtual bool downloadAttachment(Entry* entry,
                                    const QString& name,
                                    QByteArray* data,
                                    QString* error = nullptr);
    virtual bool deleteAttachment(Entry* entry, const QString& name, QString* error = nullptr);
    virtual QStringList listAttachments(Entry* entry, QString* error = nullptr);

    // ---- Entry metadata / extensions ---------------------------------
    virtual bool setFavorite(Entry* entry, bool favorite, QString* error = nullptr);
    virtual bool entryHistory(Entry* entry,
                              QList<StorageEntryRevision>* revisions,
                              QString* error = nullptr);
    virtual bool restoreEntryRevision(Entry* entry,
                                      const QString& revisionId,
                                      QString* error = nullptr);

    // ---- Sharing / organizations / collections (Bitwarden) ----------
    virtual bool listCollections(QList<StorageCollectionInfo>* collections, QString* error = nullptr);
    virtual bool shareEntry(Entry* entry, const QString& collectionId, QString* error = nullptr);
    virtual bool moveEntryToCollection(Entry* entry,
                                       const QString& collectionId,
                                       QString* error = nullptr);
    virtual bool listOrganizations(QVariantList* organizations, QString* error = nullptr);

    // ---- Sends (Bitwarden) -------------------------------------------
    virtual bool listSends(QList<StorageSendInfo>* sends, QString* error = nullptr);
    virtual bool saveSend(StorageSendInfo* send, QString* error = nullptr);
    virtual bool deleteSend(const QString& sendId, QString* error = nullptr);

    // ---- Import / export ---------------------------------------------
    /**
     * Export the vault. format is a backend independent hint such as "json",
     * "csv" or "kdbx"; returns false if unsupported.
     */
    virtual bool exportVault(const QString& path, const QString& format, QString* error = nullptr);
    /**
     * Import entries into the vault from a file. format is a backend
     * independent hint such as "json"; returns false if unsupported.
     */
    virtual bool importVault(const QString& path, const QString& format, QString* error = nullptr);

signals:
    void opened();
    void closed();
    void locked();
    void unlocked();
    void modifiedChanged(bool modified);
    void saved();
    void synced(bool success);
    void errorOccurred(const QString& message);

protected:
    bool setError(QString* error, const QString& message) const;
    bool setUnsupported(QString* error) const;
    bool checkWritable(QString* error) const;
    bool checkEntry(Entry* entry, QString* error) const;
    bool checkGroup(Group* group, QString* error) const;

    mutable QString m_lastError;
};

#endif // KEEPASSXC_STORAGEBACKEND_H
