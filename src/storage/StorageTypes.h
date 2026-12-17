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

#ifndef KEEPASSXC_STORAGETYPES_H
#define KEEPASSXC_STORAGETYPES_H

#include <QDateTime>
#include <QFlags>
#include <QMetaType>
#include <QSharedPointer>
#include <QString>
#include <QStringList>
#include <QUrl>
#include <QVariantMap>

class CompositeKey;

/**
 * Built-in storage backend types.
 *
 * New backends may be added here; the string identifiers used by the factory
 * are stable regardless of enum ordering (see StorageBackendFactory::typeId).
 */
enum class StorageBackendType
{
    KeePassXC = 0,
    Bitwarden = 1
};

/**
 * Optional features a backend may implement. Callers must query capabilities
 * before exposing backend specific UI/actions.
 */
enum class StorageCapability : quint64
{
    None = 0,
    LocalFile = 1ULL << 0,             // KDBX file on the local filesystem
    RemoteServer = 1ULL << 1,          // Networked storage
    SelfHosted = 1ULL << 2,            // Custom / self-hosted server URL
    HierarchicalGroups = 1ULL << 3,    // Nested folders / groups
    Attachments = 1ULL << 4,           // Binary attachments on entries
    Totp = 1ULL << 5,                  // TOTP / authenticator codes
    CustomFields = 1ULL << 6,          // Arbitrary entry fields
    MultipleUrls = 1ULL << 7,          // More than one URL per entry
    Passkeys = 1ULL << 8,              // FIDO2 / WebAuthn credentials
    Trash = 1ULL << 9,                 // Soft delete + restore
    RevisionHistory = 1ULL << 10,      // Previous versions of an entry
    Organizations = 1ULL << 11,        // Shared organizations / vaults
    ItemSharing = 1ULL << 12,          // Moving/sharing items into collections
    Collections = 1ULL << 13,          // Organization collections
    Sends = 1ULL << 14,                // Bitwarden Sends
    Import = 1ULL << 15,
    Export = 1ULL << 16,
    OfflineAccess = 1ULL << 17,        // Vault usable without network
    KeyFile = 1ULL << 18,              // Key file as part of the composite key
    HardwareKey = 1ULL << 19,          // YubiKey / challenge-response
    BiometricUnlock = 1ULL << 20,
    ConflictResolution = 1ULL << 21,   // Merge / conflict handling
};
Q_DECLARE_FLAGS(StorageCapabilities, StorageCapability)
Q_DECLARE_OPERATORS_FOR_FLAGS(StorageCapabilities)

/**
 * Backend independent classification for an item. KeePassXC treats all items
 * as generic entries; Bitwarden has explicit item types. Backends map these
 * onto entry attributes without requiring callers to know the wire format.
 */
enum class StorageItemKind
{
    Login = 0,
    SecureNote,
    Card,
    Identity,
    SshKey,
    Generic
};

/**
 * Describes a registered backend. Capabilities are static for a backend type.
 */
struct StorageBackendDescriptor
{
    StorageBackendType type = StorageBackendType::KeePassXC;
    QString id;                // stable machine readable id, e.g. "keepassxc"
    QString displayName;       // human readable, shown in UI (translatable by caller)
    StorageCapabilities capabilities = StorageCapability::None;
    bool requiresNetwork = false;
};

/**
 * Connection / vault configuration. Secrets are kept out of this structure
 * and passed separately through StorageCredentials.
 *
 * - KeePassXC: location is the KDBX file path, keyFilePath is optional.
 * - Bitwarden: location or serverUrl is the server base URL (empty selects
 *   the official cloud endpoint); username is the account email.
 */
struct StorageBackendConfig
{
    StorageBackendType type = StorageBackendType::KeePassXC;
    QString connectionId;      // unique id of this saved connection, optional
    QString displayName;
    QString location;          // file path for native backends, URL for remote backends
    QUrl serverUrl;            // optional explicit server URL (self-hosted Bitwarden)
    QString username;          // account identifier (e.g. Bitwarden email)
    bool selfHosted = false;
    bool ignoreSslErrors = false;
    bool readOnly = false;
    QString keyFilePath;
    int syncIntervalSeconds = 0;
    QVariantMap options;       // backend specific, non-secret options

    QString effectiveServerUrl() const
    {
        if (serverUrl.isValid() && !serverUrl.isEmpty()) {
            return serverUrl.toString(QUrl::StripTrailingSlash);
        }
        const QString trimmedLocation = location.trimmed();
        if (trimmedLocation.contains(QStringLiteral("://"))) {
            return trimmedLocation;
        }
        // For cloud accounts location may hold the email/display name; an
        // empty URL means the official Bitwarden cloud default.
        return {};
    }

    bool isValid(QString* error = nullptr) const;

    static bool isBitwardenUri(const QString& uri);
    QString toBitwardenUri() const;
    static bool fromBitwardenUri(const QString& uri, StorageBackendConfig& outConfig);
    static QString bitwardenDisplayLabel(const QString& uri);
};

/**
 * Secrets / unlock material. Never log or persist this structure in plaintext.
 */
struct StorageCredentials
{
    QString password;                          // master password / account password
    QString username;                         // account identifier (Bitwarden email)
    QString keyFilePath;                      // key file for KDBX
    QByteArray keyFileData;                   // in-memory key file contents
    QSharedPointer<const CompositeKey> compositeKey; // prebuilt KeePassXC key
    QString clientId;                         // Bitwarden API key client_id
    QString clientSecret;                    // Bitwarden API key client_secret
    QString deviceId;                        // Bitwarden device identifier
    QString twoFactorToken;                  // 2FA/OTP token for login
    QString twoFactorProvider;               // Bitwarden 2FA provider id (string)
    bool rememberDevice = true;
    QVariantMap options;                     // backend specific unlock data
};

/**
 * Behavior for save/commit operations.
 */
struct StorageCommitOptions
{
    bool createBackup = false;
    QString backupFilePath;
    bool force = false;       // overwrite / ignore conflict checks where supported
    bool syncAfterSave = false;
};

/**
 * Statistics returned by pull operations (sync/reload). Counts are backend
 * specific but follow add/update/delete semantics.
 */
struct StorageSyncStats
{
    bool success = false;
    int itemsAdded = 0;
    int itemsUpdated = 0;
    int itemsDeleted = 0;
    int foldersChanged = 0;
    int attachmentsChanged = 0;
    QDateTime syncTime;
    QString message;
};

/**
 * A previous version of an entry, e.g. KeePassXC history item or Bitwarden
 * passwordHistory entry.
 */
struct StorageEntryRevision
{
    QString id;                // backend revision identifier
    QDateTime timestamp;
    QString title;
    QString username;
    QString password;
    QString notes;
    QVariantMap fields;        // custom fields at that revision
};

/**
 * Organization collection (Bitwarden) or equivalent shared folder.
 */
struct StorageCollectionInfo
{
    QString id;
    QString organizationId;
    QString name;
    QString externalId;
    bool canEdit = false;
    bool canManage = false;
};

/**
 * Bitwarden Send / ephemeral secure share.
 */
struct StorageSendInfo
{
    QString id;
    QString name;
    QString notes;
    QString text;
    QString filePath;
    QByteArray fileData;
    QDateTime deletionDate;
    QDateTime expirationDate;
    int maxAccessCount = -1;
    int accessCount = 0;
    bool hasPassword = false;
    QString sendPassword; // optional plaintext password to set when saving a Send
    bool disabled = false;
    bool hideEmail = false;
};

Q_DECLARE_METATYPE(StorageBackendType)
Q_DECLARE_METATYPE(StorageCapabilities)
Q_DECLARE_METATYPE(StorageItemKind)

#endif // KEEPASSXC_STORAGETYPES_H
