/*
 *  Copyright (C) 2026 KeePassXC Team <https://keepassxc.org/>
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

#include "storage/BitwardenStorageBackend.h"

#include "core/CustomData.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/EntryAttachments.h"
#include "core/EntryAttributes.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "core/Totp.h"
#include "format/BitwardenReader.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSet>
#include <QStandardPaths>
#include <QUrl>
#include <QUuid>

#include <botan/pkcs8.h>
#include <botan/pwdhash.h>
#include <botan/x509_key.h>

namespace
{
    constexpr const char* OrganizationIdDataKey = "bitwarden.organizationId";
    constexpr const char* RecycleBinDataKey = "bitwarden.recycleBin";

    QString favoriteTagText()
    {
        return QCoreApplication::translate("BitwardenStorageBackend", "Favorite", "Tag for favorite entries");
    }

    QString passkeyTagText()
    {
        return QCoreApplication::translate("BitwardenStorageBackend", "Passkey");
    }

    QString trashGroupName()
    {
        return QCoreApplication::translate("BitwardenStorageBackend", "Bitwarden Trash");
    }


    // Mirrors Bitwarden's CryptoService.makeSendKey(): HKDF-SHA256 over the
    // 16-byte Send key material with salt "bitwarden-send" and info "send".
    QByteArray deriveSendKey(const QByteArray& material)
    {
        return BitwardenCrypto::deriveSendKey(material);
    }

    // Mirrors Bitwarden's SendService.encrypt(): PBKDF2-SHA256 (100000 iterations)
    // using the 16-byte Send key material as salt, returned as base64.
    QByteArray deriveSendPasswordHash(const QString& sendPassword, const QByteArray& material)
    {
        if (sendPassword.isEmpty() || material.size() != 16) {
            return {};
        }
        try {
            QByteArray out(32, 0);
            const QByteArray pw = sendPassword.toUtf8();
            auto family = Botan::PasswordHashFamily::create_or_throw("PBKDF2(SHA-256)");
            auto hash = family->from_params(100000);
            hash->derive_key(reinterpret_cast<uint8_t*>(out.data()),
                             out.size(),
                             pw.constData(),
                             pw.size(),
                             reinterpret_cast<const uint8_t*>(material.constData()),
                             material.size());
            return out.toBase64();
        } catch (...) {
            return {};
        }
    }

    QDateTime parseBitwardenDate(const QJsonValue& value)
    {
        if (value.isString()) {
            const auto text = value.toString();
            if (text.isEmpty()) {
                return {};
            }
            auto dt = QDateTime::fromString(text, Qt::ISODateWithMs);
            if (!dt.isValid()) {
                dt = QDateTime::fromString(text, Qt::ISODate);
            }
            return dt;
        }
        if (value.isDouble()) {
            return QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(value.toDouble()));
        }
        return {};
    }

    QString isoDate(const QDateTime& dt)
    {
        return dt.toUTC().toString(Qt::ISODateWithMs);
    }

    bool isBitwardenGuid(const QString& value)
    {
        static const QRegularExpression guidRe(
            QStringLiteral("^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$"));
        return guidRe.match(value).hasMatch();
    }

    QByteArray bitwardenCredIdToRawBytes(const QString& value)
    {
        if (value.isEmpty()) {
            return {};
        }
        if (value.startsWith(QLatin1String("b64."))) {
            return QByteArray::fromBase64(value.mid(4).toLatin1(), QByteArray::Base64UrlEncoding);
        }
        if (isBitwardenGuid(value)) {
            const QUuid parsedUuid = QUuid::fromString(value);
            if (!parsedUuid.isNull()) {
                return parsedUuid.toRfc4122();
            }
        }
        static const QRegularExpression hexRe(QStringLiteral("^[0-9a-fA-F]+$"));
        if ((value.size() % 2) == 0 && hexRe.match(value).hasMatch()) {
            return QByteArray::fromHex(value.toLatin1());
        }
        return QByteArray::fromBase64(value.toLatin1(), QByteArray::Base64UrlEncoding);
    }

    QString rawBytesToBitwardenCredId(const QByteArray& raw)
    {
        if (raw.isEmpty()) {
            return {};
        }
        if (raw.size() == 16) {
            return QUuid::fromRfc4122(raw).toString(QUuid::WithoutBraces);
        }
        // Official Bitwarden parseCredentialId() requires a "b64." prefix for any
        // non-GUID (e.g. 32-byte KeePassXC) credentialId; bare base64url fails
        // guidToRawFormat() and returns undefined.
        return QStringLiteral("b64.")
               + QString::fromLatin1(raw.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
    }

    void detectFido2KeyParams(const QString& keyValueBase64Url, QString* algorithmOut, QString* curveOut)
    {
        QString alg = QStringLiteral("ECDSA");
        QString curve = QStringLiteral("P-256");
        if (!keyValueBase64Url.isEmpty()) {
            const QByteArray der =
                QByteArray::fromBase64(keyValueBase64Url.toLatin1(), QByteArray::Base64UrlEncoding);
            if (!der.isEmpty()) {
                try {
                    auto key = Botan::PKCS8::load_key(
                        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(der.constData()), der.size()));
                    if (key) {
                        const QString algoName = QString::fromStdString(key->algo_name());
                        if (algoName.compare(QLatin1String("RSA"), Qt::CaseInsensitive) == 0) {
                            alg = QStringLiteral("RSA");
                            curve = QString();
                        } else if (algoName.compare(QLatin1String("Ed25519"), Qt::CaseInsensitive) == 0) {
                            alg = QStringLiteral("EdDSA");
                            curve = QStringLiteral("Ed25519");
                        } else if (algoName.startsWith(QLatin1String("EC"), Qt::CaseInsensitive)) {
                            alg = QStringLiteral("ECDSA");
                            const size_t bits = key->key_length();
                            if (bits >= 500) {
                                curve = QStringLiteral("P-521");
                            } else if (bits >= 350) {
                                curve = QStringLiteral("P-384");
                            } else {
                                curve = QStringLiteral("P-256");
                            }
                        }
                    }
                } catch (...) {
                }
            }
        }
        if (algorithmOut) {
            *algorithmOut = alg;
        }
        if (curveOut) {
            *curveOut = curve;
        }
    }

    bool ensureFido2RequiredFields(QJsonObject* cred, const QString& fallbackCreationDate)
    {
        if (!cred) {
            return false;
        }
        bool modified = false;
        const QString credId = cred->value(QStringLiteral("credentialId")).toString();
        if (!credId.isEmpty() && !credId.startsWith(QLatin1String("b64.")) && !isBitwardenGuid(credId)) {
            const QByteArray raw = bitwardenCredIdToRawBytes(credId);
            const QString normalized = rawBytesToBitwardenCredId(raw);
            if (!normalized.isEmpty() && normalized != credId) {
                cred->insert(QStringLiteral("credentialId"), normalized);
                modified = true;
            }
        }
        if (cred->value(QStringLiteral("keyType")).toString().isEmpty()) {
            cred->insert(QStringLiteral("keyType"), QStringLiteral("public-key"));
            modified = true;
        }
        if (cred->value(QStringLiteral("keyAlgorithm")).toString().isEmpty()
            || !cred->contains(QStringLiteral("keyCurve")) || cred->value(QStringLiteral("keyCurve")).isNull()) {
            QString alg;
            QString curve;
            detectFido2KeyParams(cred->value(QStringLiteral("keyValue")).toString(), &alg, &curve);
            if (cred->value(QStringLiteral("keyAlgorithm")).toString().isEmpty()) {
                cred->insert(QStringLiteral("keyAlgorithm"), alg);
                modified = true;
            }
            if (!cred->contains(QStringLiteral("keyCurve")) || cred->value(QStringLiteral("keyCurve")).isNull()) {
                cred->insert(QStringLiteral("keyCurve"), curve);
                modified = true;
            }
        }
        if (cred->value(QStringLiteral("counter")).toString().isEmpty()) {
            cred->insert(QStringLiteral("counter"), QStringLiteral("0"));
            modified = true;
        }
        if (cred->value(QStringLiteral("discoverable")).toString().isEmpty()) {
            cred->insert(QStringLiteral("discoverable"), QStringLiteral("true"));
            modified = true;
        }
        if (cred->value(QStringLiteral("creationDate")).toString().isEmpty()) {
            const QString created = !fallbackCreationDate.isEmpty()
                                        ? fallbackCreationDate
                                        : isoDate(QDateTime::currentDateTimeUtc());
            cred->insert(QStringLiteral("creationDate"), created);
            modified = true;
        }
        if (modified) {
            if (!cred->contains(QStringLiteral("rpName")) && !cred->value(QStringLiteral("rpId")).toString().isEmpty()) {
                cred->insert(QStringLiteral("rpName"), cred->value(QStringLiteral("rpId")).toString());
            }
            if (!cred->contains(QStringLiteral("userDisplayName"))
                && !cred->value(QStringLiteral("userName")).toString().isEmpty()) {
                cred->insert(QStringLiteral("userDisplayName"), cred->value(QStringLiteral("userName")).toString());
            }
        }
        return modified;
    }

    bool looksLikeEncString(const QString& value)
    {
        static const QRegularExpression re(QStringLiteral("^\\d+\\.[A-Za-z0-9+/=]+\\|[A-Za-z0-9+/=]+\\|[A-Za-z0-9+/=]*$"));
        return value.contains('|') && re.match(value).hasMatch();
    }

    QString decryptRequired(const QString& enc, const QByteArray& key, bool* ok = nullptr)
    {
        if (enc.isEmpty()) {
            if (ok) {
                *ok = true;
            }
            return {};
        }
        QString err;
        const auto plain = BitwardenCrypto::decryptString(enc, key, &err);
        if (ok) {
            *ok = err.isEmpty();
        }
        return plain;
    }

    QString decryptRequired(const QString& enc, const QByteArray& key, QString* error)
    {
        if (enc.isEmpty()) {
            if (error) {
                error->clear();
            }
            return {};
        }
        QString err;
        const auto plain = BitwardenCrypto::decryptString(enc, key, &err);
        if (error) {
            *error = err;
        }
        return plain;
    }

    QString decryptOptional(const QJsonValue& value, const QByteArray& key, bool* ok = nullptr)
    {
        if (value.isNull() || value.isUndefined()) {
            if (ok) {
                *ok = true;
            }
            return {};
        }
        return decryptRequired(value.toString(), key, ok);
    }

    QJsonValue encryptNullable(const QString& plain, const QByteArray& key, bool* ok = nullptr)
    {
        if (plain.isEmpty()) {
            if (ok) {
                *ok = true;
            }
            return QJsonValue::Null;
        }
        QString err;
        const auto enc = BitwardenCrypto::encryptString(plain, key, &err);
        if (ok) {
            *ok = err.isEmpty();
        }
        return enc.isEmpty() ? QJsonValue(QStringLiteral("")) : QJsonValue(enc);
    }

    QByteArray normalizeKey(const QByteArray& raw)
    {
        return BitwardenCrypto::normalizeSymmetricKey(raw);
    }

    QString attrKey(int index)
    {
        return QStringLiteral("%1_%2").arg(EntryAttributes::AdditionalUrlAttribute).arg(index);
    }

    QString recomposeIdentityName(const QJsonObject& idMap)
    {
        QStringList attrs{idMap.value(QStringLiteral("title")).toString(),
                          idMap.value(QStringLiteral("firstName")).toString(),
                          idMap.value(QStringLiteral("middleName")).toString(),
                          idMap.value(QStringLiteral("lastName")).toString()};
        attrs.removeAll(QString());
        return attrs.join(' ');
    }

    QString recomposeIdentityAddress(const QJsonObject& idMap)
    {
        QStringList attrs{idMap.value(QStringLiteral("address1")).toString(),
                          idMap.value(QStringLiteral("address2")).toString(),
                          idMap.value(QStringLiteral("address3")).toString()};
        attrs.removeAll(QString());
        return attrs.join('\n') + "\n" + idMap.value(QStringLiteral("city")).toString() + ", "
               + idMap.value(QStringLiteral("state")).toString() + " "
               + idMap.value(QStringLiteral("postalCode")).toString() + "\n"
               + idMap.value(QStringLiteral("country")).toString();
    }

    QJsonObject comparablePlain(QJsonObject plain)
    {
        plain.remove(QStringLiteral("id"));
        plain.remove(QStringLiteral("attachments"));
        plain.remove(QStringLiteral("creationDate"));
        plain.remove(QStringLiteral("revisionDate"));
        plain.remove(QStringLiteral("deletedDate"));
        if (plain.value(QStringLiteral("passwordHistory")).toArray().isEmpty()) {
            plain.remove(QStringLiteral("passwordHistory"));
        }
        if (plain.value(QStringLiteral("login")).isObject()) {
            auto login = plain.value(QStringLiteral("login")).toObject();
            if (login.value(QStringLiteral("fido2Credentials")).toArray().isEmpty()) {
                login.remove(QStringLiteral("fido2Credentials"));
                plain.insert(QStringLiteral("login"), login);
            }
        }
        return plain;
    }

    QString groupStateKey(const Group* group, const Group* root)
    {
        if (!group) {
            return {};
        }
        if (group == root) {
            return QStringLiteral("root");
        }
        if (group->customData()->hasKey(QString::fromLatin1(RecycleBinDataKey))) {
            return QStringLiteral("recycleBin");
        }
        if (group->customData()->hasKey(QString::fromLatin1(BitwardenStorageBackend::CollectionIdDataKey))) {
            const auto id = group->customData()->value(QString::fromLatin1(BitwardenStorageBackend::CollectionIdDataKey));
            if (!id.isEmpty()) {
                return QStringLiteral("collection:") + id;
            }
        }
        if (group->customData()->hasKey(QString::fromLatin1(BitwardenStorageBackend::FolderIdDataKey))) {
            const auto id = group->customData()->value(QString::fromLatin1(BitwardenStorageBackend::FolderIdDataKey));
            if (!id.isEmpty()) {
                return QStringLiteral("folder:") + id;
            }
        }
        return {};
    }

    bool plainsEqual(const QJsonObject& a, const QJsonObject& b)
    {
        return QJsonDocument(comparablePlain(a)).toJson(QJsonDocument::Compact)
               == QJsonDocument(comparablePlain(b)).toJson(QJsonDocument::Compact);
    }

    void collectGroups(Group* group, QList<Group*>* out)
    {
        for (auto* child : group->children()) {
            out->append(child);
            collectGroups(child, out);
        }
    }

    Group* findGroupByData(Group* root, const QString& key, const QString& value)
    {
        if (root->customData()->hasKey(key) && root->customData()->value(key) == value) {
            return root;
        }
        for (auto* child : root->children()) {
            if (auto* found = findGroupByData(child, key, value)) {
                return found;
            }
        }
        return nullptr;
    }
} // namespace

BitwardenStorageBackend::BitwardenStorageBackend(QObject* parent)
    : StorageBackend(parent)
    , m_client(new BitwardenApiClient(this))
{
}

BitwardenStorageBackend::~BitwardenStorageBackend()
{
    close();
}

StorageBackendDescriptor BitwardenStorageBackend::backendDescriptor()
{
    StorageBackendDescriptor d;
    d.type = StorageBackendType::Bitwarden;
    d.id = QStringLiteral("bitwarden");
    d.displayName = QCoreApplication::translate("BitwardenStorageBackend", "Bitwarden");
    d.capabilities = StorageCapability::RemoteServer | StorageCapability::SelfHosted
                     | StorageCapability::HierarchicalGroups | StorageCapability::Attachments
                     | StorageCapability::Totp | StorageCapability::CustomFields
                     | StorageCapability::MultipleUrls | StorageCapability::Passkeys | StorageCapability::Trash
                     | StorageCapability::RevisionHistory | StorageCapability::Organizations
                     | StorageCapability::ItemSharing | StorageCapability::Collections | StorageCapability::Sends
                     | StorageCapability::Import | StorageCapability::Export;
    d.requiresNetwork = true;
    return d;
}

StorageBackendConfig BitwardenStorageBackend::defaultsForConfig()
{
    StorageBackendConfig c;
    c.type = StorageBackendType::Bitwarden;
    c.displayName = QCoreApplication::translate("BitwardenStorageBackend", "Bitwarden");
    c.selfHosted = false;
    return c;
}

StorageBackendType BitwardenStorageBackend::type() const
{
    return StorageBackendType::Bitwarden;
}

StorageBackendDescriptor BitwardenStorageBackend::descriptor() const
{
    return backendDescriptor();
}

StorageBackendConfig BitwardenStorageBackend::config() const
{
    return m_config;
}

bool BitwardenStorageBackend::ensureClient(QString* error)
{
    Q_UNUSED(error);
    return m_client != nullptr && m_client->hasSession();
}

bool BitwardenStorageBackend::open(const StorageBackendConfig& config,
                                   const StorageCredentials& credentials,
                                   QString* error)
{
    if (m_busy) {
        return setError(error, tr("A vault operation is already in progress."));
    }
    if (m_open) {
        close();
    }

    StorageBackendConfig effective = config;
    if (effective.type != StorageBackendType::Bitwarden) {
        effective.type = StorageBackendType::Bitwarden;
    }
    if (effective.serverUrl.isEmpty() && effective.location.trimmed().contains(QStringLiteral("://"))) {
        effective.serverUrl = QUrl(effective.location.trimmed());
    }
    if (effective.username.trimmed().isEmpty() && !credentials.username.trimmed().isEmpty()) {
        effective.username = credentials.username.trimmed();
    }
    QString validationError;
    if (!effective.isValid(&validationError)) {
        return setError(error, validationError.isEmpty() ? tr("Invalid Bitwarden configuration.") : validationError);
    }

    StorageCredentials creds = credentials;
    if (creds.username.trimmed().isEmpty()) {
        creds.username = effective.username;
    }
    if (creds.username.trimmed().isEmpty()) {
        return setError(error, tr("An email address is required to log in to Bitwarden."));
    }

    m_client->setIgnoreSslErrors(effective.ignoreSslErrors);
    QString opError;
    if (!m_client->configure(effective, &opError)) {
        return setError(error, opError.isEmpty() ? tr("Unable to connect to the Bitwarden server.") : opError);
    }
    if (!m_client->login(creds, &opError)) {
        return setError(error, opError.isEmpty() ? tr("Bitwarden login failed.") : opError);
    }

    m_config = effective;
    m_config.username = creds.username;
    m_readOnly = effective.readOnly;

    StorageSyncStats stats;
    if (!pullVault(&stats, &opError)) {
        m_client->clearSession();
        return setError(error, opError.isEmpty() ? tr("Unable to download the Bitwarden vault.") : opError);
    }

    m_open = true;
    emit opened();
    return true;
}

void BitwardenStorageBackend::close()
{
    if (!m_open && !m_database) {
        if (m_client) {
            m_client->clearSession();
        }
        return;
    }
    const bool wasOpen = m_open;
    m_open = false;
    m_database.clear();
    m_entries.clear();
    m_idToUuid.clear();
    m_folderPaths.clear();
    m_collectionNames.clear();
    m_collectionOrg.clear();
    m_orgKeys.clear();
    m_profile = {};
    m_organizations = {};
    m_collections = {};
    m_sends.clear();
    m_publicKey.clear();
    if (m_client) {
        m_client->clearSession();
    }
    if (wasOpen) {
        emit closed();
    }
}

bool BitwardenStorageBackend::isOpen() const
{
    return m_open && m_database;
}

bool BitwardenStorageBackend::isReadOnly() const
{
    return m_readOnly;
}

QSharedPointer<Database> BitwardenStorageBackend::database() const
{
    return m_database;
}

bool BitwardenStorageBackend::lock(QString* error)
{
    Q_UNUSED(error);
    if (!isOpen()) {
        return true;
    }
    close();
    emit locked();
    return true;
}

bool BitwardenStorageBackend::unlock(const StorageCredentials& credentials, QString* error)
{
    if (isOpen()) {
        return true;
    }
    StorageCredentials creds = credentials;
    if (creds.username.trimmed().isEmpty()) {
        creds.username = m_config.username;
    }
    if (!open(m_config, creds, error)) {
        return false;
    }
    emit unlocked();
    return true;
}

QDateTime BitwardenStorageBackend::lastSyncTime() const
{
    return m_lastSyncTime;
}

bool BitwardenStorageBackend::refreshSession(QString* error)
{
    if (!m_client->hasSession()) {
        return setError(error, tr("Not logged in to Bitwarden."));
    }
    QString opError;
    if (!m_client->refresh(&opError)) {
        return setError(error, opError.isEmpty() ? tr("Unable to refresh the Bitwarden session.") : opError);
    }
    return true;
}

bool BitwardenStorageBackend::exportVault(const QString& path, const QString& format, QString* error)
{
    if (!isOpen()) {
        return setError(error, tr("Vault is not open."));
    }
    if (format.compare(QLatin1String("json"), Qt::CaseInsensitive) != 0) {
        return setError(error, tr("Only JSON export is supported by the Bitwarden backend."));
    }
    QJsonArray folders;
    for (auto it = m_folderPaths.constBegin(); it != m_folderPaths.constEnd(); ++it) {
        folders.append(QJsonObject{{QStringLiteral("id"), it.key()}, {QStringLiteral("name"), it.value()}});
    }
    QJsonArray items;
    for (auto it = m_entries.constBegin(); it != m_entries.constEnd(); ++it) {
        if (it->deleted) {
            continue;
        }
        QJsonObject plain = it->plain;
        plain.insert(QStringLiteral("id"), it->id);
        items.append(plain);
    }
    QJsonObject root{{QStringLiteral("encrypted"), false},
                     {QStringLiteral("folders"), folders},
                     {QStringLiteral("items"), items}};
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        return setError(error, tr("Unable to open export file: %1").arg(file.errorString()));
    }
    file.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
    if (!file.commit()) {
        return setError(error, tr("Unable to write export file: %1").arg(file.errorString()));
    }
    return true;
}

bool BitwardenStorageBackend::importVault(const QString& path, const QString& format, QString* error)
{
    if (!isOpen() || !database()) {
        return setError(error, tr("The Bitwarden vault is not open."));
    }
    if (isReadOnly()) {
        return setError(error, tr("The Bitwarden vault is opened read-only."));
    }
    if (m_busy) {
        return setError(error, tr("The Bitwarden vault is busy."));
    }
    if (format.compare(QLatin1String("json"), Qt::CaseInsensitive) != 0) {
        return setError(error, tr("Only JSON import is supported by the Bitwarden backend."));
    }

    BitwardenReader reader;
    const auto imported = reader.convert(path);
    if (!imported) {
        return setError(error, reader.errorString());
    }

    auto* targetRoot = database()->rootGroup();
    int importedCount = 0;

    std::function<Group*(Group*)> ensureGroup = [&](Group* source) -> Group* {
        if (!source || !source->parentGroup()) {
            return targetRoot;
        }
        Group* parent = ensureGroup(source->parentGroup());
        for (auto* child : parent->children()) {
            if (child->name() == source->name()) {
                return child;
            }
        }
        auto* group = new Group();
        group->setUuid(QUuid::createUuid());
        group->setName(source->name());
        group->setParent(parent);
        return group;
    };

    std::function<void(Group*)> copyGroup = [&](Group* source) {
        Group* destination = ensureGroup(source);
        for (auto* entry : source->entries()) {
            if (!entry) {
                continue;
            }
            Entry* copy = entry->clone(Entry::CloneCopy);
            copy->setUpdateTimeinfo(false);
            copy->setGroup(destination);
            copy->setUpdateTimeinfo(true);
            ++importedCount;
        }
        for (auto* child : source->children()) {
            copyGroup(child);
        }
    };
    copyGroup(imported->rootGroup());

    if (importedCount > 0) {
        database()->markAsModified();
        emit modifiedChanged(true);
    }
    return true;
}

// ----------------------------------------------------------------------------
// Crypto / endpoint helpers
// ----------------------------------------------------------------------------

QByteArray BitwardenStorageBackend::privateKeyDer() const
{
    const QString pk = m_client ? m_client->session().privateKey : QString();
    if (pk.isEmpty()) {
        return {};
    }
    if (pk.contains(QStringLiteral("-----BEGIN"))) {
        QByteArray b64;
        const auto lines = pk.toUtf8().split('\n');
        for (const auto& line : lines) {
            const auto trimmed = line.trimmed();
            if (trimmed.startsWith("-----")) {
                continue;
            }
            b64 += trimmed;
        }
        return QByteArray::fromBase64(b64);
    }
    return QByteArray::fromBase64(pk.toLatin1());
}

QByteArray BitwardenStorageBackend::userPublicKeyDer() const
{
    if (!m_publicKey.isEmpty()) {
        return m_publicKey;
    }
    const auto der = privateKeyDer();
    if (der.isEmpty()) {
        return {};
    }
    try {
        auto key = Botan::PKCS8::load_key(
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(der.constData()), der.size()));
        if (!key) {
            return {};
        }
        auto pub = key->public_key();
        if (!pub) {
            return {};
        }
        const auto spki = Botan::X509::BER_encode(*pub);
        return QByteArray(reinterpret_cast<const char*>(spki.data()), static_cast<int>(spki.size()));
    } catch (...) {
        return {};
    }
}

bool BitwardenStorageBackend::decryptOrgKeys(const QJsonObject& profile)
{
    m_organizations = profile.value(QStringLiteral("organizations")).toArray();
    const auto pub = profile.value(QStringLiteral("publicKey")).toString();
    if (!pub.isEmpty()) {
        if (pub.contains(QStringLiteral("-----BEGIN"))) {
            QByteArray b64;
            for (const auto& line : pub.toUtf8().split('\n')) {
                if (!line.trimmed().startsWith("-----")) {
                    b64 += line.trimmed();
                }
            }
            m_publicKey = QByteArray::fromBase64(b64);
        } else {
            m_publicKey = QByteArray::fromBase64(pub.toLatin1());
        }
    }
    bool ok = true;
    for (const auto& value : m_organizations) {
        const auto org = value.toObject();
        const QString id = org.value(QStringLiteral("id")).toString();
        const QString keyEnc = org.value(QStringLiteral("key")).toString();
        if (id.isEmpty() || keyEnc.isEmpty()) {
            continue;
        }
        QString err;
        QByteArray raw;
        if (keyEnc.startsWith(QStringLiteral("4."))) {
            raw = BitwardenCrypto::rsaDecrypt(keyEnc, privateKeyDer(), &err);
        } else {
            raw = BitwardenCrypto::decryptToBytes(keyEnc, m_client->session().userKey, &err);
        }
        if (err.isEmpty()) {
            const auto key = normalizeKey(raw);
            if (key.size() == 64) {
                m_orgKeys.insert(id, key);
            } else {
                ok = false;
            }
        } else {
            ok = false;
        }
    }
    return ok;
}

bool BitwardenStorageBackend::decryptCipher(const QJsonObject& raw,
                                            QJsonObject* plainOut,
                                            QByteArray* cipherKeyOut,
                                            QString* error,
                                            bool* keyNeedsRepairOut) const
{
    if (keyNeedsRepairOut) {
        *keyNeedsRepairOut = false;
    }
    const auto& userKey = m_client->session().userKey;
    if (userKey.size() != 64) {
        if (error) {
            *error = tr("The Bitwarden vault is locked.");
        }
        return false;
    }
    const QString organizationId = raw.value(QStringLiteral("organizationId")).toString();
    const QString keyEnc = raw.value(QStringLiteral("key")).toString();
    QByteArray cipherKey;
    QString err;
    if (!keyEnc.isEmpty()) {
        QByteArray rawKey;
        if (keyEnc.startsWith(QStringLiteral("4."))) {
            // Legacy key wrapping (rare); kept for vaults written by older clients.
            rawKey = BitwardenCrypto::rsaDecrypt(keyEnc, privateKeyDer(), &err);
        } else {
            // Current Bitwarden clients wrap the per-item key with the
            // organization key (organization items) or the user key
            // (personal items) as a regular AES EncString.
            QString orgErr;
            if (!organizationId.isEmpty()) {
                const QByteArray orgKey = m_orgKeys.value(organizationId);
                if (orgKey.size() == 64) {
                    rawKey = BitwardenCrypto::decryptToBytes(keyEnc, orgKey, &orgErr);
                }
            }
            if (rawKey.isEmpty()) {
                rawKey = BitwardenCrypto::decryptToBytes(keyEnc, userKey, &err);
            }
        }
        if (!err.isEmpty() || rawKey.isEmpty()) {
            if (error) {
                *error = err.isEmpty() ? tr("Unable to decrypt the key for a Bitwarden item.") : err;
            }
            return false;
        }
        const bool rawKeyWasBase64Encoded = (rawKey.size() != 64 && rawKey.size() != 32);
        cipherKey = normalizeKey(rawKey);
        if (keyNeedsRepairOut && rawKeyWasBase64Encoded && cipherKey.size() == 64
            && !keyEnc.startsWith(QStringLiteral("4."))) {
            *keyNeedsRepairOut = true;
        }
    } else if (!organizationId.isEmpty()) {
        cipherKey = m_orgKeys.value(organizationId);
    } else {
        cipherKey = userKey;
    }
    if (cipherKey.size() != 64) {
        if (error) {
            *error = tr("Unable to decrypt the key for a Bitwarden item.");
        }
        return false;
    }

    bool ok = true;
    QJsonObject plain;
    plain.insert(QStringLiteral("type"), raw.value(QStringLiteral("type")).toInt(1));
    plain.insert(QStringLiteral("organizationId"), organizationId);
    plain.insert(QStringLiteral("folderId"), raw.value(QStringLiteral("folderId")).toString());
    plain.insert(QStringLiteral("favorite"), raw.value(QStringLiteral("favorite")).toBool());
    plain.insert(QStringLiteral("name"), decryptRequired(raw.value(QStringLiteral("name")).toString(), cipherKey, &ok));
    plain.insert(QStringLiteral("notes"), decryptRequired(raw.value(QStringLiteral("notes")).toString(), cipherKey, &ok));
    if (!ok) {
        if (error) {
            *error = tr("Unable to decrypt a Bitwarden item.");
        }
        return false;
    }

    QJsonArray collectionIds;
    for (const auto& c : raw.value(QStringLiteral("collectionIds")).toArray()) {
        collectionIds.append(c.toString());
    }
    plain.insert(QStringLiteral("collectionIds"), collectionIds);
    plain.insert(QStringLiteral("creationDate"), raw.value(QStringLiteral("creationDate")));
    plain.insert(QStringLiteral("revisionDate"), raw.value(QStringLiteral("revisionDate")));
    plain.insert(QStringLiteral("deletedDate"), raw.value(QStringLiteral("deletedDate")));

    // Login
    if (raw.contains(QStringLiteral("login")) && raw.value(QStringLiteral("login")).isObject()) {
        const auto login = raw.value(QStringLiteral("login")).toObject();
        QJsonObject out;
        out.insert(QStringLiteral("username"), decryptOptional(login.value(QStringLiteral("username")), cipherKey));
        out.insert(QStringLiteral("password"), decryptOptional(login.value(QStringLiteral("password")), cipherKey));
        out.insert(QStringLiteral("totp"), decryptOptional(login.value(QStringLiteral("totp")), cipherKey));
        QJsonArray uris;
        for (const auto& uriVal : login.value(QStringLiteral("uris")).toArray()) {
            const auto uriObj = uriVal.toObject();
            const auto encUri = uriObj.value(QStringLiteral("uri")).toString();
            QJsonObject uriOut = uriObj;
            uriOut.insert(QStringLiteral("uri"), looksLikeEncString(encUri) ? decryptRequired(encUri, cipherKey, &ok) : encUri);
            if (!uriOut.contains(QStringLiteral("match"))) {
                uriOut.insert(QStringLiteral("match"), QJsonValue::Null);
            }
            uris.append(uriOut);
        }
        out.insert(QStringLiteral("uris"), uris);
        if (login.contains(QStringLiteral("fido2Credentials"))) {
            QJsonArray creds;
            for (const auto& credVal : login.value(QStringLiteral("fido2Credentials")).toArray()) {
                QJsonObject credOut = credVal.toObject();
                for (auto it = credOut.begin(); it != credOut.end(); ++it) {
                    if (it.value().isString() && looksLikeEncString(it.value().toString())) {
                        it.value() = decryptRequired(it.value().toString(), cipherKey, &ok);
                    }
                }
                creds.append(credOut);
            }
            out.insert(QStringLiteral("fido2Credentials"), creds);
        }
        plain.insert(QStringLiteral("login"), out);
    }

    // Card
    if (raw.contains(QStringLiteral("card")) && raw.value(QStringLiteral("card")).isObject()) {
        const auto card = raw.value(QStringLiteral("card")).toObject();
        QJsonObject out;
        for (auto it = card.begin(); it != card.end(); ++it) {
            out.insert(it.key(),
                       it.value().isString() ? QJsonValue(decryptRequired(it.value().toString(), cipherKey, &ok))
                                             : it.value());
        }
        plain.insert(QStringLiteral("card"), out);
    }

    // Identity
    if (raw.contains(QStringLiteral("identity")) && raw.value(QStringLiteral("identity")).isObject()) {
        const auto identity = raw.value(QStringLiteral("identity")).toObject();
        QJsonObject out;
        for (auto it = identity.begin(); it != identity.end(); ++it) {
            out.insert(it.key(),
                       it.value().isString() ? QJsonValue(decryptRequired(it.value().toString(), cipherKey, &ok))
                                             : it.value());
        }
        plain.insert(QStringLiteral("identity"), out);
    }

    // SSH key
    if (raw.contains(QStringLiteral("sshKey")) && raw.value(QStringLiteral("sshKey")).isObject()) {
        const auto sshKey = raw.value(QStringLiteral("sshKey")).toObject();
        QJsonObject out;
        for (auto it = sshKey.begin(); it != sshKey.end(); ++it) {
            out.insert(it.key(),
                       it.value().isString() ? QJsonValue(decryptRequired(it.value().toString(), cipherKey, &ok))
                                             : it.value());
        }
        plain.insert(QStringLiteral("sshKey"), out);
    }

    // Custom fields
    QJsonArray fields;
    for (const auto& fieldVal : raw.value(QStringLiteral("fields")).toArray()) {
        const auto field = fieldVal.toObject();
        QJsonObject out;
        out.insert(QStringLiteral("name"),
                   decryptRequired(field.value(QStringLiteral("name")).toString(), cipherKey, &ok));
        out.insert(QStringLiteral("value"),
                   decryptRequired(field.value(QStringLiteral("value")).toString(), cipherKey, &ok));
        out.insert(QStringLiteral("type"), field.value(QStringLiteral("type")).toInt(0));
        out.insert(QStringLiteral("linkedId"),
                   field.contains(QStringLiteral("linkedId")) ? field.value(QStringLiteral("linkedId"))
                                                             : QJsonValue::Null);
        fields.append(out);
    }
    plain.insert(QStringLiteral("fields"), fields);

    // Password history
    QJsonArray history;
    for (const auto& histVal : raw.value(QStringLiteral("passwordHistory")).toArray()) {
        const auto hist = histVal.toObject();
        history.append(QJsonObject{
            {QStringLiteral("password"),
             decryptRequired(hist.value(QStringLiteral("password")).toString(), cipherKey, &ok)},
            {QStringLiteral("lastUsedDate"), hist.value(QStringLiteral("lastUsedDate"))}});
    }
    if (!history.isEmpty()) {
        plain.insert(QStringLiteral("passwordHistory"), history);
    }

    // Attachment metadata (decrypted name + key)
    QJsonArray attachments;
    for (const auto& attVal : raw.value(QStringLiteral("attachments")).toArray()) {
        const auto att = attVal.toObject();
        QJsonObject out;
        out.insert(QStringLiteral("id"), att.value(QStringLiteral("id")).toString());
        out.insert(QStringLiteral("fileName"),
                   decryptRequired(att.value(QStringLiteral("fileName")).toString(), cipherKey, &ok));
        QString keyErr;
        const auto rawKey = BitwardenCrypto::decryptToBytes(att.value(QStringLiteral("key")).toString(), cipherKey, &keyErr);
        if (keyErr.isEmpty()) {
            const auto attKey = normalizeKey(rawKey);
            if (attKey.size() == 64) {
                out.insert(QStringLiteral("key"), QString::fromLatin1(attKey.toBase64()));
            }
        }
        out.insert(QStringLiteral("size"), att.value(QStringLiteral("size")).toVariant().toString());
        attachments.append(out);
    }
    plain.insert(QStringLiteral("attachments"), attachments);

    if (!ok) {
        if (error) {
            *error = tr("Unable to decrypt Bitwarden item fields.");
        }
        return false;
    }

    if (plainOut) {
        *plainOut = plain;
    }
    if (cipherKeyOut) {
        *cipherKeyOut = cipherKey;
    }
    return true;
}

QJsonObject BitwardenStorageBackend::encryptCipher(const QJsonObject& plain,
                                                   const QByteArray& cipherKey,
                                                   const QString& organizationId,
                                                   const QStringList& collectionIds,
                                                   QString* error) const
{
    bool ok = true;
    auto enc = [&](const QString& value) { return encryptNullable(value, cipherKey, &ok); };

    QJsonObject body;
    body.insert(QStringLiteral("type"), plain.value(QStringLiteral("type")).toInt(1));
    // Vaultwarden 1.37.x (and Bitwarden web >= 2025.6) requires the account
    // id in every cipher payload; missing it is a hard 422 on create/update.
    const QString encryptedFor = m_client ? m_client->session().userId : QString();
    if (!encryptedFor.isEmpty()) {
        body.insert(QStringLiteral("encryptedFor"), encryptedFor);
    }
    // The server requires a non-null name (an entry with an empty title must
    // be sent as an encrypted empty string, not null).
    {
        QString nameErr;
        const auto encName = BitwardenCrypto::encryptString(plain.value(QStringLiteral("name")).toString(), cipherKey, &nameErr);
        ok = ok && nameErr.isEmpty();
        body.insert(QStringLiteral("name"), encName);
    }
    body.insert(QStringLiteral("notes"), enc(plain.value(QStringLiteral("notes")).toString()));
    body.insert(QStringLiteral("favorite"), plain.value(QStringLiteral("favorite")).toBool());
    const QString folderId = plain.value(QStringLiteral("folderId")).toString();
    body.insert(QStringLiteral("folderId"), folderId.isEmpty() ? QJsonValue(QJsonValue::Null) : QJsonValue(folderId));

    if (!organizationId.isEmpty()) {
        body.insert(QStringLiteral("organizationId"), organizationId);
        QJsonArray collections;
        for (const auto& c : collectionIds) {
            collections.append(c);
        }
        body.insert(QStringLiteral("collectionIds"), collections);
    }

    // Bitwarden wraps a per-item cipher key with the organization key
    // (organization items) or the user key (personal items) as raw 64 bytes
    // encrypted in a regular AES EncString. When the item is encrypted
    // directly with that base key (legacy vaults and items created here) no
    // "key" field is emitted.
    const QByteArray baseKey =
        organizationId.isEmpty() ? m_client->session().userKey : m_orgKeys.value(organizationId);
    if (baseKey.size() == 64 && cipherKey.size() == 64 && cipherKey != baseKey) {
        QString keyErr;
        const QString wrapped =
            QString::fromLatin1(BitwardenCrypto::encryptBytes(cipherKey, baseKey, &keyErr));
        if (!keyErr.isEmpty() || wrapped.isEmpty()) {
            if (error) {
                *error = keyErr.isEmpty() ? tr("Unable to encrypt the Bitwarden item key.") : keyErr;
            }
            return {};
        }
        body.insert(QStringLiteral("key"), wrapped);
    }

    const int bodyType = plain.value(QStringLiteral("type")).toInt(1);
    if ((bodyType == 1 || plain.contains(QStringLiteral("login"))) && plain.value(QStringLiteral("login")).isObject()) {
        const auto login = plain.value(QStringLiteral("login")).toObject();
        QJsonObject out;
        out.insert(QStringLiteral("username"), enc(login.value(QStringLiteral("username")).toString()));
        out.insert(QStringLiteral("password"), enc(login.value(QStringLiteral("password")).toString()));
        out.insert(QStringLiteral("totp"), enc(login.value(QStringLiteral("totp")).toString()));
        QJsonArray uris;
        for (const auto& uriVal : login.value(QStringLiteral("uris")).toArray()) {
            const auto uriObj = uriVal.toObject();
            QJsonObject uriOut = uriObj;
            uriOut.insert(QStringLiteral("uri"), enc(uriObj.value(QStringLiteral("uri")).toString()));
            if (!uriObj.contains(QStringLiteral("match"))) {
                uriOut.insert(QStringLiteral("match"), QJsonValue::Null);
            }
            uris.append(uriOut);
        }
        out.insert(QStringLiteral("uris"), uris);
        if (login.contains(QStringLiteral("fido2Credentials"))) {
            static const QSet<QString> requiredFido2EncFields{QStringLiteral("credentialId"),
                                                              QStringLiteral("keyType"),
                                                              QStringLiteral("keyAlgorithm"),
                                                              QStringLiteral("keyCurve"),
                                                              QStringLiteral("keyValue"),
                                                              QStringLiteral("rpId"),
                                                              QStringLiteral("counter"),
                                                              QStringLiteral("discoverable")};
            QJsonArray creds;
            for (const auto& credVal : login.value(QStringLiteral("fido2Credentials")).toArray()) {
                QJsonObject credOut;
                QJsonObject cred = credVal.toObject();
                ensureFido2RequiredFields(&cred, plain.value(QStringLiteral("creationDate")).toString());
                for (auto it = cred.begin(); it != cred.end(); ++it) {
                    if (it.key() == QStringLiteral("creationDate")) {
                        // creationDate is a plain ISO-8601 timestamp in Bitwarden.
                        credOut.insert(it.key(), it.value());
                    } else if (requiredFido2EncFields.contains(it.key())) {
                        QString fErr;
                        const auto encVal =
                            BitwardenCrypto::encryptString(it.value().toString(), cipherKey, &fErr);
                        ok = ok && fErr.isEmpty();
                        credOut.insert(it.key(), encVal);
                    } else if (it.value().isString()) {
                        const auto s = it.value().toString();
                        credOut.insert(it.key(), s.isEmpty() ? QJsonValue::Null : enc(s));
                    } else {
                        credOut.insert(it.key(), it.value());
                    }
                }
                creds.append(credOut);
            }
            out.insert(QStringLiteral("fido2Credentials"), creds);
        }
        body.insert(QStringLiteral("login"), out);
    }

    auto encObject = [&](const QString& name) {
        if (!plain.contains(name) || !plain.value(name).isObject()) {
            return;
        }
        const auto src = plain.value(name).toObject();
        QJsonObject out;
        for (auto it = src.begin(); it != src.end(); ++it) {
            if (it.value().isString()) {
                out.insert(it.key(), enc(it.value().toString()));
            } else {
                out.insert(it.key(), it.value());
            }
        }
        body.insert(name, out);
    };
    encObject(QStringLiteral("card"));
    encObject(QStringLiteral("identity"));
    encObject(QStringLiteral("sshKey"));
    // Vaultwarden/Bitwarden validate that the payload matching the item type
    // is present; a secure note requires a (plain) secureNote object and a
    // login item always needs a login object (even if all fields are empty).
    if (bodyType == 2 && !body.contains(QStringLiteral("secureNote"))) {
        body.insert(QStringLiteral("secureNote"), QJsonObject{{QStringLiteral("type"), 0}});
    } else if (bodyType == 1 && !body.contains(QStringLiteral("login"))) {
        body.insert(QStringLiteral("login"), QJsonObject{{QStringLiteral("username"), QJsonValue::Null},
                                            {QStringLiteral("password"), QJsonValue::Null},
                                            {QStringLiteral("totp"), QJsonValue::Null},
                                            {QStringLiteral("uris"), QJsonArray()}});
    }

    QJsonArray fields;
    for (const auto& fieldVal : plain.value(QStringLiteral("fields")).toArray()) {
        const auto field = fieldVal.toObject();
        QJsonObject out;
        out.insert(QStringLiteral("name"), enc(field.value(QStringLiteral("name")).toString()));
        out.insert(QStringLiteral("value"), enc(field.value(QStringLiteral("value")).toString()));
        out.insert(QStringLiteral("type"), field.value(QStringLiteral("type")).toInt(0));
        out.insert(QStringLiteral("linkedId"),
                   field.contains(QStringLiteral("linkedId")) ? field.value(QStringLiteral("linkedId"))
                                                             : QJsonValue::Null);
        fields.append(out);
    }
    body.insert(QStringLiteral("fields"), fields);

    QJsonArray history;
    for (const auto& histVal : plain.value(QStringLiteral("passwordHistory")).toArray()) {
        const auto hist = histVal.toObject();
        history.append(QJsonObject{
            {QStringLiteral("password"), enc(hist.value(QStringLiteral("password")).toString())},
            {QStringLiteral("lastUsedDate"), hist.value(QStringLiteral("lastUsedDate"))}});
    }
    if (!history.isEmpty()) {
        body.insert(QStringLiteral("passwordHistory"), history);
    }

    if (!ok) {
        if (error) {
            *error = tr("Unable to encrypt the Bitwarden item.");
        }
        return {};
    }
    return body;
}

// ----------------------------------------------------------------------------
// Working copy / mapping
// ----------------------------------------------------------------------------

namespace
{
    QUuid deterministicVaultUuid(const QString& server, const QString& account, const QString& kind)
    {
        static const QUuid kNs(QStringLiteral("{8c92a4c7-5b3f-4e11-9d2a-6f7a8b9c0d1e}"));
        const QString key =
            QStringLiteral("%1\n%2\n%3").arg(server.trimmed().toLower(), account.trimmed().toLower(), kind);
        return QUuid::createUuidV5(kNs, key);
    }

    QUuid deterministicRemoteUuid(const QString& remoteId, const QString& kind)
    {
        const QUuid parsed = QUuid::fromString(remoteId);
        if (!parsed.isNull()) {
            return parsed;
        }
        static const QUuid kNs(QStringLiteral("{8c92a4c7-5b3f-4e11-9d2a-6f7a8b9c0d1e}"));
        return QUuid::createUuidV5(kNs, QStringLiteral("%1\n%2").arg(kind, remoteId));
    }
} // namespace

void BitwardenStorageBackend::resetWorkingCopy()
{
    m_entries.clear();
    m_idToUuid.clear();
    m_folderPaths.clear();
    m_collectionNames.clear();
    m_collectionOrg.clear();
    m_sends.clear();
    m_organizations = {};
    m_collections = {};
    m_profile = {};
    m_publicKey.clear();
    m_orgKeys.clear();

    m_database = QSharedPointer<Database>::create();
    QObject::connect(m_database.data(), &Database::modified, this, [this] {
        if (m_open) {
            emit modifiedChanged(true);
        }
    });
    auto* root = m_database->rootGroup();
    const QString serverKey = m_config.effectiveServerUrl().isEmpty() ? QStringLiteral("https://vault.bitwarden.com")
                                                                      : m_config.effectiveServerUrl();
    const QString accountKey = m_config.username.trimmed();
    if (!accountKey.isEmpty()) {
        root->setUuid(deterministicVaultUuid(serverKey, accountKey, QStringLiteral("root")));
    }
    root->setName(QStringLiteral("Bitwarden"));
    m_database->metadata()->setName(QStringLiteral("Bitwarden"));
    recycleBinGroup(true);
}

Group* BitwardenStorageBackend::recycleBinGroup(bool create)
{
    auto* root = m_database ? m_database->rootGroup() : nullptr;
    if (!root) {
        return nullptr;
    }
    if (auto* existing = findGroupByData(root, QString::fromLatin1(RecycleBinDataKey), QStringLiteral("1"))) {
        return existing;
    }
    if (!create) {
        return nullptr;
    }
    auto* bin = new Group();
    const QString serverKey = m_config.effectiveServerUrl().isEmpty() ? QStringLiteral("https://vault.bitwarden.com")
                                                                      : m_config.effectiveServerUrl();
    const QString accountKey = m_config.username.trimmed();
    bin->setUuid(!accountKey.isEmpty() ? deterministicVaultUuid(serverKey, accountKey, QStringLiteral("trash"))
                                       : QUuid::createUuid());
    bin->setName(trashGroupName());
    bin->setParent(root, -1, false);
    bin->customData()->set(QString::fromLatin1(RecycleBinDataKey), QStringLiteral("1"));
    m_database->metadata()->setRecycleBinEnabled(true);
    m_database->metadata()->setRecycleBin(bin);
    return bin;
}

QString BitwardenStorageBackend::groupPath(Group* group) const
{
    if (!group || !m_database) {
        return {};
    }
    auto* root = m_database->rootGroup();
    if (group == root) {
        return {};
    }
    QStringList parts;
    Group* current = group;
    int guard = 0;
    while (current && current != root && guard++ < 128) {
        if (current->customData()->hasKey(QString::fromLatin1(CollectionIdDataKey))
            || current->customData()->hasKey(QString::fromLatin1(RecycleBinDataKey))
            || current->customData()->hasKey(QString::fromLatin1(OrganizationIdDataKey))) {
            return {};
        }
        parts.prepend(current->name());
        current = current->parentGroup();
    }
    return parts.join('/');
}

Group* BitwardenStorageBackend::ensureGroupPath(const QString& path, Group* parent)
{
    auto* root = parent ? parent : (m_database ? m_database->rootGroup() : nullptr);
    if (!root) {
        return nullptr;
    }
    const auto parts = path.split('/', Qt::SkipEmptyParts);
    Group* current = root;
    for (const auto& part : parts) {
        Group* next = nullptr;
        for (auto* child : current->children()) {
            if (child->name() == part && !child->customData()->hasKey(QString::fromLatin1(CollectionIdDataKey))
                && !child->customData()->hasKey(QString::fromLatin1(RecycleBinDataKey))) {
                next = child;
                break;
            }
        }
        if (!next) {
            next = new Group();
            next->setUuid(QUuid::createUuid());
            next->setName(part);
            next->setEmitModified(false);
            next->setUpdateTimeinfo(false);
            next->setParent(current, -1, false);
            next->setUpdateTimeinfo(true);
            next->setEmitModified(true);
        }
        current = next;
    }
    return current;
}

Group* BitwardenStorageBackend::groupForFolder(const QString& folderId, const QString& path, bool create)
{
    if (folderId.isEmpty()) {
        return m_database ? m_database->rootGroup() : nullptr;
    }
    auto* root = m_database->rootGroup();
    if (auto* existing = findGroupByData(root, QString::fromLatin1(FolderIdDataKey), folderId)) {
        return existing;
    }
    if (!create) {
        return nullptr;
    }
    QString folderPath = path;
    if (folderPath.isEmpty()) {
        folderPath = m_folderPaths.value(folderId);
    }
    if (folderPath.isEmpty()) {
        folderPath = folderId;
    }
    auto* group = ensureGroupPath(folderPath);
    if (group) {
        if (!folderId.isEmpty()) {
            const QUuid folderUuid = deterministicRemoteUuid(folderId, QStringLiteral("folder"));
            if (!root->findGroupByUuid(folderUuid)) {
                group->setUuid(folderUuid);
            }
        }
        group->customData()->set(QString::fromLatin1(FolderIdDataKey), folderId);
    }
    return group;
}

Group* BitwardenStorageBackend::groupForCollection(const QString& collectionId,
                                                   const QString& orgId,
                                                   const QString& name,
                                                   bool create)
{
    if (collectionId.isEmpty()) {
        return nullptr;
    }
    auto* root = m_database->rootGroup();
    if (auto* existing = findGroupByData(root, QString::fromLatin1(CollectionIdDataKey), collectionId)) {
        return existing;
    }
    if (!create) {
        return nullptr;
    }
    auto* group = new Group();
    const QUuid colUuid = deterministicRemoteUuid(collectionId, QStringLiteral("collection"));
    group->setUuid(root->findGroupByUuid(colUuid) ? QUuid::createUuid() : colUuid);
    group->setName(name.isEmpty() ? tr("Collection") : name);
    group->setEmitModified(false);
    group->setParent(root, -1, false);
    group->customData()->set(QString::fromLatin1(CollectionIdDataKey), collectionId);
    if (!orgId.isEmpty()) {
        group->customData()->set(QString::fromLatin1(OrganizationIdDataKey), orgId);
    }
    group->setEmitModified(true);
    return group;
}

void BitwardenStorageBackend::setFavoriteTag(Entry* entry, bool favorite)
{
    if (!entry) {
        return;
    }
    const QString tag = favoriteTagText();
    if (favorite) {
        if (!entry->tagList().contains(tag)) {
            entry->addTag(tag);
        }
    } else if (entry->tagList().contains(tag)) {
        entry->removeTag(tag);
    }
}

void BitwardenStorageBackend::clearRemoteFields(Entry* entry)
{
    const auto keys = entry->attributes()->keys();
    for (const auto& key : keys) {
        if (!EntryAttributes::isDefaultAttribute(key)) {
            entry->attributes()->remove(key);
        }
    }
}

void BitwardenStorageBackend::applyPlainToEntry(Entry* entry,
                                                const QJsonObject& plain,
                                                EntryState* state,
                                                bool isNew)
{
    Q_UNUSED(state);
    Q_UNUSED(isNew);
    if (!entry) {
        return;
    }
    entry->setEmitModified(false);
    entry->setUpdateTimeinfo(false);

    const int type = plain.value(QStringLiteral("type")).toInt(1);
    const QString title = plain.value(QStringLiteral("name")).toString();
    entry->setTitle(title);
    entry->setNotes(plain.value(QStringLiteral("notes")).toString());

    setFavoriteTag(entry, plain.value(QStringLiteral("favorite")).toBool());
    clearRemoteFields(entry);
    // Reset the standard fields as well: clearRemoteFields() keeps default
    // attributes, so an update would otherwise retain stale values (for
    // example the first URL being appended as an extra URL, or an old TOTP).
    entry->setUsername(QString());
    entry->setPassword(QString());
    entry->setUrl(QString());
    entry->setTotp(QSharedPointer<Totp::Settings>());
    entry->removeTag(passkeyTagText());

    const auto login = plain.value(QStringLiteral("login")).toObject();
    if (type == 1 || !plain.value(QStringLiteral("login")).isUndefined()) {
        if (!login.isEmpty()) {
            entry->setUsername(login.value(QStringLiteral("username")).toString());
            entry->setPassword(login.value(QStringLiteral("password")).toString());

            const QString totp = login.value(QStringLiteral("totp")).toString();
            if (!totp.isEmpty()) {
                QString totpUrl = totp;
                if (!totpUrl.startsWith(QStringLiteral("otpauth://"))) {
                    totpUrl = QStringLiteral("otpauth://totp/%1:%2?secret=%3")
                                  .arg(QString(QUrl::toPercentEncoding(entry->title())),
                                       QString(QUrl::toPercentEncoding(entry->username())),
                                       QString(QUrl::toPercentEncoding(totp)));
                }
                entry->setTotp(Totp::parseSettings(totpUrl));
            }

            if (login.contains(QStringLiteral("fido2Credentials"))) {
                for (const auto& credVal : login.value(QStringLiteral("fido2Credentials")).toArray()) {
                    const auto passkey = credVal.toObject();
                    const QString credentialIdValue = passkey.value(QStringLiteral("credentialId")).toString();
                    if (!credentialIdValue.isEmpty()) {
                        const auto credentialIdArray = bitwardenCredIdToRawBytes(credentialIdValue);
                        const auto credentialId =
                            credentialIdArray.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
                        entry->attributes()->set(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID, credentialId, true);
                    }
                    const QString keyValue = passkey.value(QStringLiteral("keyValue")).toString();
                    if (!keyValue.isEmpty()) {
                        const auto keyValueArray = QByteArray::fromBase64(keyValue.toUtf8(), QByteArray::Base64UrlEncoding);
                        auto privateKey = keyValueArray.toBase64(QByteArray::Base64Encoding);
                        privateKey.insert(0, EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_START.toUtf8());
                        privateKey.append(EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_END.toUtf8());
                        entry->attributes()->set(EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_PEM, privateKey, true);
                    }
                    entry->attributes()->set(EntryAttributes::KPEX_PASSKEY_USERNAME,
                                             passkey.value(QStringLiteral("userName")).toString());
                    entry->attributes()->set(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY,
                                             passkey.value(QStringLiteral("rpId")).toString());
                    entry->attributes()->set(EntryAttributes::KPEX_PASSKEY_USER_HANDLE,
                                             passkey.value(QStringLiteral("userHandle")).toString(),
                                             true);
                    entry->addTag(passkeyTagText());
                }
            }

            int i = 1;
            for (const auto& urlVal : login.value(QStringLiteral("uris")).toArray()) {
                const auto url = urlVal.toObject().value(QStringLiteral("uri")).toString();
                if (url.isEmpty()) {
                    continue;
                }
                if (entry->url().isEmpty()) {
                    entry->setUrl(url);
                } else {
                    entry->attributes()->set(attrKey(i), url);
                    ++i;
                }
            }
        }
    }

    if (plain.contains(QStringLiteral("identity")) && plain.value(QStringLiteral("identity")).isObject()) {
        const auto idMap = plain.value(QStringLiteral("identity")).toObject();
        entry->attributes()->set(QStringLiteral("identity_name"), recomposeIdentityName(idMap));
        entry->attributes()->set(QStringLiteral("identity_address"), recomposeIdentityAddress(idMap));
        const QStringList attrs({QStringLiteral("company"),
                                 QStringLiteral("email"),
                                 QStringLiteral("phone"),
                                 QStringLiteral("ssn"),
                                 QStringLiteral("passportNumber"),
                                 QStringLiteral("licenseNumber")});
        const QStringList sensitive({QStringLiteral("ssn"),
                                     QStringLiteral("passportNumber"),
                                     QStringLiteral("licenseNumber")});
        for (const auto& attr : attrs) {
            const auto value = idMap.value(attr).toString();
            if (!value.isEmpty()) {
                entry->attributes()->set(QStringLiteral("identity_") + attr, value, sensitive.contains(attr));
            }
        }
        const auto username = idMap.value(QStringLiteral("username")).toString();
        if (!username.isEmpty()) {
            if (entry->username().isEmpty()) {
                entry->setUsername(username);
            } else {
                entry->attributes()->set(QStringLiteral("identity_username"), username);
            }
        }
    }

    if (plain.contains(QStringLiteral("card")) && plain.value(QStringLiteral("card")).isObject()) {
        const auto cardMap = plain.value(QStringLiteral("card")).toObject();
        const QStringList attrs({QStringLiteral("cardholderName"),
                                 QStringLiteral("brand"),
                                 QStringLiteral("number"),
                                 QStringLiteral("expMonth"),
                                 QStringLiteral("expYear"),
                                 QStringLiteral("code")});
        const QStringList sensitive({QStringLiteral("code")});
        for (const auto& attr : attrs) {
            const auto value = cardMap.value(attr).toString();
            if (!value.isEmpty()) {
                entry->attributes()->set(QStringLiteral("card_") + attr, value, sensitive.contains(attr));
            }
        }
    }

    if (plain.contains(QStringLiteral("sshKey")) && plain.value(QStringLiteral("sshKey")).isObject()) {
        const auto sshMap = plain.value(QStringLiteral("sshKey")).toObject();
        for (auto it = sshMap.begin(); it != sshMap.end(); ++it) {
            entry->attributes()->set(QStringLiteral("sshKey_") + it.key(),
                                     it.value().toString(),
                                     it.key() == QStringLiteral("privateKey") || it.key() == QStringLiteral("passphrase"));
        }
    }

    QJsonObject fieldNames;
    for (const auto& fieldVal : plain.value(QStringLiteral("fields")).toArray()) {
        const auto field = fieldVal.toObject();
        QString name = field.value(QStringLiteral("name")).toString();
        if (name.isEmpty()) {
            continue;
        }
        QString originalName = name;
        if (entry->attributes()->hasKey(name)) {
            name = QStringLiteral("%1_%2").arg(name, QUuid::createUuid().toString().mid(1, 5));
        }
        const auto value = field.value(QStringLiteral("value")).toString();
        const int fieldType = field.value(QStringLiteral("type")).toInt(0);
        entry->attributes()->set(name, value, fieldType == 1);
        fieldNames.insert(name, originalName);
    }
    if (!fieldNames.isEmpty()) {
        entry->customData()->set(QString::fromLatin1(FieldNamesDataKey),
                                 QString::fromUtf8(QJsonDocument(fieldNames).toJson(QJsonDocument::Compact)));
    } else if (entry->customData()->hasKey(QString::fromLatin1(FieldNamesDataKey))) {
        entry->customData()->remove(QString::fromLatin1(FieldNamesDataKey));
    }

    TimeInfo timeInfo = entry->timeInfo();
    if (plain.contains(QStringLiteral("creationDate"))) {
        const auto creationDate = parseBitwardenDate(plain.value(QStringLiteral("creationDate")));
        if (creationDate.isValid()) {
            timeInfo.setCreationTime(creationDate);
        }
    }
    if (plain.contains(QStringLiteral("revisionDate"))) {
        const auto revisionDate = parseBitwardenDate(plain.value(QStringLiteral("revisionDate")));
        if (revisionDate.isValid()) {
            timeInfo.setLastModificationTime(revisionDate);
            timeInfo.setLastAccessTime(revisionDate);
        }
    }
    entry->setTimeInfo(timeInfo);

    entry->removeHistoryItems(entry->historyItems());
    for (const auto& histVal : plain.value(QStringLiteral("passwordHistory")).toArray()) {
        const auto histData = histVal.toObject();
        const QString histPwd = histData.value(QStringLiteral("password")).toString();
        const auto lastUsed = parseBitwardenDate(histData.value(QStringLiteral("lastUsedDate")));
        if (histPwd.isEmpty() || !lastUsed.isValid()) {
            continue;
        }
        auto* hist = new Entry();
        hist->setEmitModified(false);
        hist->setUpdateTimeinfo(false);
        hist->setUuid(entry->uuid());
        hist->setTitle(entry->title());
        hist->setUsername(entry->username());
        hist->setPassword(histPwd);
        hist->setUrl(entry->url());
        hist->setNotes(entry->notes());
        TimeInfo histTime = hist->timeInfo();
        histTime.setCreationTime(entry->timeInfo().creationTime().isValid() ? entry->timeInfo().creationTime()
                                                                            : lastUsed);
        histTime.setLastModificationTime(lastUsed);
        histTime.setLastAccessTime(lastUsed);
        hist->setTimeInfo(histTime);
        entry->addHistoryItem(hist);
    }

    entry->setUpdateTimeinfo(true);
    entry->setEmitModified(true);
}

QJsonObject BitwardenStorageBackend::plainFromEntry(Entry* entry,
                                                    const QJsonObject& basePlain,
                                                    EntryState* state) const
{
    QJsonObject plain = basePlain;
    const QString title = entry->title();
    plain.insert(QStringLiteral("name"), title);
    plain.insert(QStringLiteral("notes"), entry->notes());
    plain.insert(QStringLiteral("favorite"), entry->tagList().contains(favoriteTagText()));

    QString organizationId;
    QStringList collectionIds;
    QString folderId;
    if (auto* group = entry->group()) {
        if (group->customData()->hasKey(QString::fromLatin1(CollectionIdDataKey))) {
            const auto collectionId = group->customData()->value(QString::fromLatin1(CollectionIdDataKey));
            if (!collectionId.isEmpty()) {
                collectionIds.append(collectionId);
                organizationId = m_collectionOrg.value(collectionId,
                                                      group->customData()->value(QString::fromLatin1(OrganizationIdDataKey)));
            }
        } else if (group->customData()->hasKey(QString::fromLatin1(FolderIdDataKey))) {
            folderId = group->customData()->value(QString::fromLatin1(FolderIdDataKey));
        }
    }
    if (collectionIds.isEmpty()) {
        // Entries inside a sub-group of a collection group belong to that collection.
        auto* current = entry->group();
        int guard = 0;
        while (current && current != m_database->rootGroup() && guard++ < 64) {
            if (current->customData()->hasKey(QString::fromLatin1(CollectionIdDataKey))) {
                const auto collectionId = current->customData()->value(QString::fromLatin1(CollectionIdDataKey));
                collectionIds.append(collectionId);
                organizationId = m_collectionOrg.value(collectionId,
                                                      current->customData()->value(QString::fromLatin1(OrganizationIdDataKey)));
                break;
            }
            current = current->parentGroup();
        }
    }
    plain.insert(QStringLiteral("folderId"), folderId);
    plain.insert(QStringLiteral("organizationId"), organizationId);
    QJsonArray collectionArray;
    for (const auto& c : collectionIds) {
        collectionArray.append(c);
    }
    plain.insert(QStringLiteral("collectionIds"), collectionArray);

    int type = basePlain.value(QStringLiteral("type")).toInt(0);
    const auto allKeys = entry->attributes()->keys();
    bool hasCard = false;
    bool hasIdentity = false;
    bool hasSsh = false;
    for (const auto& key : allKeys) {
        if (key.startsWith(QStringLiteral("card_"))) {
            hasCard = true;
        } else if (key.startsWith(QStringLiteral("identity_"))) {
            hasIdentity = true;
        } else if (key.startsWith(QStringLiteral("sshKey_"))) {
            hasSsh = true;
        }
    }
    if (type == 0) {
        if (hasCard) {
            type = 3;
        } else if (hasIdentity) {
            type = 4;
        } else if (hasSsh) {
            type = 5;
        } else {
            type = 1;
        }
    }
    plain.insert(QStringLiteral("type"), type);

    if (type == 1 || basePlain.contains(QStringLiteral("login"))) {
        QJsonObject login = basePlain.value(QStringLiteral("login")).toObject();
        login.insert(QStringLiteral("username"), entry->username());
        login.insert(QStringLiteral("password"), entry->password());
        login.insert(QStringLiteral("totp"), entry->totpSettingsString());

        const QJsonArray baseUris = login.value(QStringLiteral("uris")).toArray();
        QJsonArray uris;
        int i = 1;
        auto addUri = [&](const QString& url, int index) {
            if (url.isEmpty()) {
                return;
            }
            QJsonObject uriObj;
            if (index < baseUris.size()) {
                uriObj = baseUris.at(index).toObject();
            }
            uriObj.insert(QStringLiteral("uri"), url);
            if (!uriObj.contains(QStringLiteral("match"))) {
                uriObj.insert(QStringLiteral("match"), QJsonValue::Null);
            }
            uris.append(uriObj);
        };
        addUri(entry->url(), 0);
        while (entry->attributes()->hasKey(attrKey(i))) {
            addUri(entry->attributes()->value(attrKey(i)), i);
            ++i;
        }
        login.insert(QStringLiteral("uris"), uris);

        // Passkeys stored by applyPlainToEntry (KPEX_* attributes).
        QJsonArray creds;
        QJsonObject cred;
        bool hasCred = false;
        const QJsonArray baseCreds = login.value(QStringLiteral("fido2Credentials")).toArray();
        const QString baseCredId =
            !baseCreds.isEmpty() ? baseCreds.at(0).toObject().value(QStringLiteral("credentialId")).toString()
                                 : QString();
        const auto credId = entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID);
        if (!credId.isEmpty()) {
            const auto raw = QByteArray::fromBase64(credId.toUtf8(), QByteArray::Base64UrlEncoding);
            if (!baseCredId.isEmpty() && bitwardenCredIdToRawBytes(baseCredId) == raw) {
                cred.insert(QStringLiteral("credentialId"), baseCredId);
            } else {
                cred.insert(QStringLiteral("credentialId"), rawBytesToBitwardenCredId(raw));
            }
            hasCred = true;
        }
        const auto pem = entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_PEM);
        if (!pem.isEmpty()) {
            QByteArray b64 = pem.toUtf8();
            b64.replace(EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_START.toUtf8(), QByteArray());
            b64.replace(EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_END.toUtf8(), QByteArray());
            b64 = b64.trimmed();
            const auto pkcs8 = QByteArray::fromBase64(b64);
            cred.insert(QStringLiteral("keyValue"),
                        QString::fromLatin1(pkcs8.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals)));
            hasCred = true;
        }
        const auto userName = entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_USERNAME);
        const auto rpId = entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY);
        const auto userHandle = entry->attributes()->value(EntryAttributes::KPEX_PASSKEY_USER_HANDLE);
        if (!userName.isEmpty() || !rpId.isEmpty() || !userHandle.isEmpty()) {
            cred.insert(QStringLiteral("userName"), userName);
            cred.insert(QStringLiteral("rpId"), rpId);
            cred.insert(QStringLiteral("userHandle"), userHandle);
            hasCred = true;
        }
        if (hasCred) {
            if (!baseCreds.isEmpty()) {
                QJsonObject merged = baseCreds.at(0).toObject();
                for (auto it = cred.begin(); it != cred.end(); ++it) {
                    merged.insert(it.key(), it.value());
                }
                cred = merged;
            }
            ensureFido2RequiredFields(&cred, basePlain.value(QStringLiteral("creationDate")).toString());
            creds.append(cred);
            for (int c = 1; c < baseCreds.size(); ++c) {
                creds.append(baseCreds.at(c));
            }
            login.insert(QStringLiteral("fido2Credentials"), creds);
        } else if (!login.value(QStringLiteral("fido2Credentials")).toArray().isEmpty()) {
            // Passkey attributes were removed locally; clear remote fido2Credentials
            // so the deleted passkey does not resurrect on save.
            login.insert(QStringLiteral("fido2Credentials"), QJsonArray());
        }
        plain.insert(QStringLiteral("login"), login);
    }

    if (type == 3 || hasCard) {
        QJsonObject card = basePlain.value(QStringLiteral("card")).toObject();
        const QStringList attrs({QStringLiteral("cardholderName"),
                                 QStringLiteral("brand"),
                                 QStringLiteral("number"),
                                 QStringLiteral("expMonth"),
                                 QStringLiteral("expYear"),
                                 QStringLiteral("code")});
        for (const auto& attr : attrs) {
            if (entry->attributes()->hasKey(QStringLiteral("card_") + attr)) {
                card.insert(attr, entry->attributes()->value(QStringLiteral("card_") + attr));
            }
        }
        plain.insert(QStringLiteral("card"), card);
    }

    if (type == 4 || hasIdentity) {
        QJsonObject identity = basePlain.value(QStringLiteral("identity")).toObject();
        const QString idName = entry->attributes()->value(QStringLiteral("identity_name"));
        if (!idName.isEmpty() && idName != recomposeIdentityName(identity)) {
            const auto parts = idName.split(' ', Qt::SkipEmptyParts);
            identity.insert(QStringLiteral("title"), QString());
            identity.insert(QStringLiteral("firstName"), parts.value(0));
            identity.insert(QStringLiteral("middleName"), QString());
            identity.insert(QStringLiteral("lastName"), parts.size() > 1 ? parts.mid(1).join(' ') : QString());
        }
        const QString idAddress = entry->attributes()->value(QStringLiteral("identity_address"));
        if (!idAddress.isEmpty() && idAddress != recomposeIdentityAddress(identity)) {
            identity.insert(QStringLiteral("address1"), idAddress);
            identity.insert(QStringLiteral("address2"), QString());
            identity.insert(QStringLiteral("address3"), QString());
            identity.insert(QStringLiteral("city"), QString());
            identity.insert(QStringLiteral("state"), QString());
            identity.insert(QStringLiteral("postalCode"), QString());
            identity.insert(QStringLiteral("country"), QString());
        }
        const QStringList attrs({QStringLiteral("company"),
                                 QStringLiteral("email"),
                                 QStringLiteral("phone"),
                                 QStringLiteral("ssn"),
                                 QStringLiteral("passportNumber"),
                                 QStringLiteral("licenseNumber")});
        for (const auto& attr : attrs) {
            if (entry->attributes()->hasKey(QStringLiteral("identity_") + attr)) {
                identity.insert(attr, entry->attributes()->value(QStringLiteral("identity_") + attr));
            }
        }
        if (entry->attributes()->hasKey(QStringLiteral("identity_username"))) {
            identity.insert(QStringLiteral("username"), entry->attributes()->value(QStringLiteral("identity_username")));
        } else if (type == 4 && !entry->username().isEmpty()) {
            identity.insert(QStringLiteral("username"), entry->username());
        }
        plain.insert(QStringLiteral("identity"), identity);
    }

    if (type == 5 || hasSsh) {
        QJsonObject sshKey = basePlain.value(QStringLiteral("sshKey")).toObject();
        static const QStringList attrs({QStringLiteral("privateKey"),
                                        QStringLiteral("publicKey"),
                                        QStringLiteral("fingerprint"),
                                        QStringLiteral("passphrase")});
        for (const auto& attr : attrs) {
            if (entry->attributes()->hasKey(QStringLiteral("sshKey_") + attr)) {
                sshKey.insert(attr, entry->attributes()->value(QStringLiteral("sshKey_") + attr));
            }
        }
        plain.insert(QStringLiteral("sshKey"), sshKey);
    }

    // Custom fields
    QJsonObject fieldNames;
    if (entry->customData()->hasKey(QString::fromLatin1(FieldNamesDataKey))) {
        const auto doc = QJsonDocument::fromJson(
            entry->customData()->value(QString::fromLatin1(FieldNamesDataKey)).toUtf8());
        if (doc.isObject()) {
            fieldNames = doc.object();
        }
    }
    QHash<QString, QJsonObject> baseFields;
    for (const auto& f : basePlain.value(QStringLiteral("fields")).toArray()) {
        const auto obj = f.toObject();
        baseFields.insert(obj.value(QStringLiteral("name")).toString(), obj);
    }
    QJsonArray fields;
    QHash<QString, int> nameCount;
    for (const auto& key : allKeys) {
        if (EntryAttributes::isDefaultAttribute(key)) {
            continue;
        }
        if (key.startsWith(EntryAttributes::AdditionalUrlAttribute + QLatin1Char('_'))
            || key.startsWith(QStringLiteral("identity_")) || key.startsWith(QStringLiteral("card_"))
            || key.startsWith(QStringLiteral("sshKey_"))
            || key.startsWith(QStringLiteral("KPEX_PASSKEY"))) {
            continue;
        }
        const QString originalName = fieldNames.contains(key) ? fieldNames.value(key).toString() : key;
        QJsonObject field = baseFields.value(originalName);
        if (nameCount.contains(originalName)) {
            // Keep duplicate names distinct by index.
            field = QJsonObject();
        }
        field.insert(QStringLiteral("name"), originalName);
        field.insert(QStringLiteral("value"), entry->attributes()->value(key));
        field.insert(QStringLiteral("type"), entry->attributes()->isProtected(key) ? 1 : 0);
        if (!field.contains(QStringLiteral("linkedId"))) {
            field.insert(QStringLiteral("linkedId"), QJsonValue::Null);
        }
        fields.append(field);
        nameCount[originalName] += 1;
    }
    plain.insert(QStringLiteral("fields"), fields);

    // Password history: preserve remote entries and merge local KeePassXC history.
    QJsonArray history;
    QSet<QString> seenPasswords;
    const QJsonArray baseHistory = basePlain.value(QStringLiteral("passwordHistory")).toArray();
    for (const auto& histVal : baseHistory) {
        const auto hist = histVal.toObject();
        const auto pwd = hist.value(QStringLiteral("password")).toString();
        if (!pwd.isEmpty() && !seenPasswords.contains(pwd)) {
            history.append(hist);
            seenPasswords.insert(pwd);
        }
    }
    const auto localHistory = entry->historyItems();
    for (auto* hist : localHistory) {
        if (!hist) {
            continue;
        }
        const auto pwd = hist->password();
        if (pwd.isEmpty() || seenPasswords.contains(pwd)) {
            continue;
        }
        auto lastUsed = hist->timeInfo().lastModificationTime();
        if (!lastUsed.isValid()) {
            lastUsed = hist->timeInfo().lastAccessTime();
        }
        if (!lastUsed.isValid()) {
            lastUsed = entry->timeInfo().lastModificationTime();
        }
        history.append(QJsonObject{{QStringLiteral("password"), pwd},
                                   {QStringLiteral("lastUsedDate"), isoDate(lastUsed)}});
        seenPasswords.insert(pwd);
    }
    const auto basePwd = basePlain.value(QStringLiteral("login")).toObject().value(QStringLiteral("password")).toString();
    if (!basePwd.isEmpty() && basePwd != entry->password() && !seenPasswords.contains(basePwd)) {
        // Password changed: prepend the previous password, like the official clients.
        history.prepend(QJsonObject{{QStringLiteral("password"), basePwd},
                                    {QStringLiteral("lastUsedDate"), isoDate(QDateTime::currentDateTimeUtc())}});
        seenPasswords.insert(basePwd);
    }
    while (history.size() > 5) {
        history.removeLast();
    }
    // Only include password history when non-empty: the server accepts the
    // field as optional and an empty array adds noise (and older servers
    // reject it).
    if (!history.isEmpty()) {
        plain.insert(QStringLiteral("passwordHistory"), history);
    } else {
        plain.remove(QStringLiteral("passwordHistory"));
    }

    if (state) {
        // attachments metadata is maintained by pushAttachments
        plain.insert(QStringLiteral("attachments"), basePlain.value(QStringLiteral("attachments")).toArray());
    }
    return plain;
}

// ----------------------------------------------------------------------------
// Pull / sync
// ----------------------------------------------------------------------------

bool BitwardenStorageBackend::syncFolders(const QJsonArray& folders, int* changed, QString* error)
{
    const auto userKey = m_client->session().userKey;
    QHash<QString, QString> names;
    QHash<QString, QString> parents;
    QStringList order;
    for (const auto& value : folders) {
        const auto folder = value.toObject();
        const QString id = folder.value(QStringLiteral("id")).toString();
        if (id.isEmpty()) {
            continue;
        }
        bool ok = false;
        QString name = decryptRequired(folder.value(QStringLiteral("name")).toString(), userKey, &ok);
        if (!ok) {
            if (error && error->isEmpty()) {
                *error = tr("Unable to decrypt a Bitwarden folder name.");
            }
            name = folder.value(QStringLiteral("name")).toString();
        }
        names.insert(id, name);
        parents.insert(id, folder.value(QStringLiteral("parentId")).toString());
        order.append(id);
    }

    for (const auto& id : order) {
        QStringList parts{names.value(id)};
        QString parent = parents.value(id);
        int guard = 0;
        while (!parent.isEmpty() && names.contains(parent) && guard++ < 64) {
            const auto parentName = names.value(parent);
            if (!parentName.isEmpty()) {
                parts.prepend(parentName);
            }
            parent = parents.value(parent);
        }
        QString path = parts.join('/');
        path.remove(QRegularExpression(QStringLiteral("^/+")));
        while (path.contains(QStringLiteral("//"))) {
            path.replace(QStringLiteral("//"), QStringLiteral("/"));
        }
        if (path.endsWith('/')) {
            path.chop(1);
        }
        if (path.isEmpty()) {
            continue;
        }
        auto* group = groupForFolder(id, path, true);
        if (group && group->customData()->value(QString::fromLatin1(FolderIdDataKey)) == id) {
            const QString leafName = path.section('/', -1);
            const QString parentPath = path.section('/', 0, -2);
            Group* expectedParent = parentPath.isEmpty() ? m_database->rootGroup() : ensureGroupPath(parentPath);
            if (expectedParent && (group->name() != leafName || group->parentGroup() != expectedParent)) {
                group->setEmitModified(false);
                group->setUpdateTimeinfo(false);
                group->setName(leafName);
                group->setParent(expectedParent, -1, false);
                group->setUpdateTimeinfo(true);
                group->setEmitModified(true);
            }
            if (!m_folderPaths.contains(id)) {
                if (changed) {
                    ++(*changed);
                }
            }
        }
        m_folderPaths.insert(id, path);
    }
    return true;
}

bool BitwardenStorageBackend::syncCollections(const QJsonArray& collections)
{
    const auto userKey = m_client->session().userKey;
    for (const auto& value : collections) {
        const auto col = value.toObject();
        const QString id = col.value(QStringLiteral("id")).toString();
        if (id.isEmpty()) {
            continue;
        }
        const QString orgId = col.value(QStringLiteral("organizationId")).toString();
        QByteArray key = m_orgKeys.value(orgId);
        if (key.size() != 64) {
            key = userKey;
        }
        bool ok = false;
        QString name = decryptRequired(col.value(QStringLiteral("name")).toString(), key, &ok);
        if (!ok || name.isEmpty()) {
            name = tr("Collection");
        }
        m_collectionNames.insert(id, name);
        m_collectionOrg.insert(id, orgId);
        QJsonObject plainCol = col;
        plainCol.insert(QStringLiteral("name"), name);
        m_collections.append(plainCol);
        Group* group = groupForCollection(id, orgId, name, true);
        if (group && group->name() != name) {
            group->setEmitModified(false);
            group->setUpdateTimeinfo(false);
            group->setName(name);
            group->setUpdateTimeinfo(true);
            group->setEmitModified(true);
        }
    }
    return true;
}

bool BitwardenStorageBackend::downloadEntryAttachments(Entry* entry,
                                                        EntryState* state,
                                                        const QJsonObject& previousPlain,
                                                        QString* error)
{
    Q_UNUSED(error);
    if (!entry || !state) {
        return true;
    }
    const QString cipherId = state->id;
    if (cipherId.isEmpty()) {
        return true;
    }

    QHash<QString, QString> previousIds;
    for (const auto& prevVal : previousPlain.value(QStringLiteral("attachments")).toArray()) {
        const auto prev = prevVal.toObject();
        previousIds.insert(prev.value(QStringLiteral("fileName")).toString(),
                           prev.value(QStringLiteral("id")).toString());
    }

    for (const auto& attVal : state->plain.value(QStringLiteral("attachments")).toArray()) {
        const auto att = attVal.toObject();
        const QString attId = att.value(QStringLiteral("id")).toString();
        const QString fileName = att.value(QStringLiteral("fileName")).toString();
        const auto attKey = normalizeKey(QByteArray::fromBase64(att.value(QStringLiteral("key")).toString().toLatin1()));
        if (attId.isEmpty() || fileName.isEmpty() || attKey.size() != 64) {
            state->downloadFailed.insert(fileName);
            continue;
        }
        if (previousIds.value(fileName) == attId && entry->attachments()->hasKey(fileName)
            && state->attachmentData.contains(fileName)) {
            // Unchanged attachment from the previous sync; keep the cached copy.
            state->downloadFailed.remove(fileName);
            continue;
        }
        QJsonObject meta;
        QString opError;
        if (!m_client->getAttachment(cipherId, attId, &meta, &opError)) {
            state->downloadFailed.insert(fileName);
            continue;
        }
        QByteArray blob;
        if (!m_client->downloadAttachment(meta, &blob, &opError)) {
            state->downloadFailed.insert(fileName);
            continue;
        }
        const QByteArray data = BitwardenCrypto::decryptArray(blob, attKey, &opError);
        if (!opError.isEmpty()) {
            state->downloadFailed.insert(fileName);
            continue;
        }
        entry->attachments()->set(fileName, data);
        state->attachmentData.insert(fileName, data);
        state->downloadFailed.remove(fileName);
    }
    return true;
}

bool BitwardenStorageBackend::syncCiphers(const QJsonArray& ciphers, StorageSyncStats* stats, QString* error)
{
    auto* root = m_database->rootGroup();
    const auto userKey = m_client->session().userKey;
    int added = 0;
    int updated = 0;
    int deleted = 0;
    int attachmentsChanged = 0;
    QStringList warnings;

    for (const auto& value : ciphers) {
        const auto raw = value.toObject();
        const QString id = raw.value(QStringLiteral("id")).toString();
        if (id.isEmpty()) {
            continue;
        }
        QJsonObject plain;
        QByteArray cipherKey;
        QString itemError;
        bool keyNeedsRepair = false;
        if (!decryptCipher(raw, &plain, &cipherKey, &itemError, &keyNeedsRepair)) {
            qWarning() << "BitwardenStorageBackend: decryptCipher failed for" << id << ":" << itemError;
            warnings.append(itemError);
            continue;
        }

        // Auto-repair ciphers whose per-item "key" was previously wrapped as
        // base64 ASCII text instead of raw 64 bytes, or whose fido2Credentials
        // are missing required Bitwarden fields (keyType, keyAlgorithm,
        // keyCurve, counter, discoverable, creationDate).
        bool fido2NeedsRepair = false;
        QJsonArray repairedRawFido2;
        QJsonArray repairedPlainFido2;
        if (raw.value(QStringLiteral("login")).isObject()) {
            const auto rawF2 = raw.value(QStringLiteral("login")).toObject().value(QStringLiteral("fido2Credentials")).toArray();
            const auto plainF2 = plain.value(QStringLiteral("login")).toObject().value(QStringLiteral("fido2Credentials")).toArray();
            if (!rawF2.isEmpty() && rawF2.size() == plainF2.size()) {
                for (int i = 0; i < rawF2.size(); ++i) {
                    QJsonObject rawCred = rawF2.at(i).toObject();
                    QJsonObject plainCred = plainF2.at(i).toObject();
                    const QString origCredId = plainCred.value(QStringLiteral("credentialId")).toString();
                    if (ensureFido2RequiredFields(&plainCred, raw.value(QStringLiteral("creationDate")).toString())) {
                        fido2NeedsRepair = true;
                        const QString newCredId = plainCred.value(QStringLiteral("credentialId")).toString();
                        if (newCredId != origCredId && !newCredId.isEmpty()) {
                            QString fErr;
                            const QString encCredId = BitwardenCrypto::encryptString(newCredId, cipherKey, &fErr);
                            if (fErr.isEmpty() && !encCredId.isEmpty()) {
                                rawCred.insert(QStringLiteral("credentialId"), encCredId);
                            }
                        }
                        static const QStringList encKeys{QStringLiteral("keyType"),
                                                         QStringLiteral("keyAlgorithm"),
                                                         QStringLiteral("keyCurve"),
                                                         QStringLiteral("counter"),
                                                         QStringLiteral("discoverable"),
                                                         QStringLiteral("rpName"),
                                                         QStringLiteral("userDisplayName")};
                        for (const auto& ek : encKeys) {
                            if ((!rawCred.contains(ek) || rawCred.value(ek).isNull()) && plainCred.contains(ek)) {
                                QString fErr;
                                const QString encVal =
                                    BitwardenCrypto::encryptString(plainCred.value(ek).toString(), cipherKey, &fErr);
                                if (fErr.isEmpty() && !encVal.isEmpty()) {
                                    rawCred.insert(ek, encVal);
                                }
                            }
                        }
                        if (!rawCred.contains(QStringLiteral("creationDate"))
                            || rawCred.value(QStringLiteral("creationDate")).toString().isEmpty()) {
                            rawCred.insert(QStringLiteral("creationDate"), plainCred.value(QStringLiteral("creationDate")));
                        }
                    }
                    repairedRawFido2.append(rawCred);
                    repairedPlainFido2.append(plainCred);
                }
                if (fido2NeedsRepair) {
                    auto loginPlain = plain.value(QStringLiteral("login")).toObject();
                    loginPlain.insert(QStringLiteral("fido2Credentials"), repairedPlainFido2);
                    plain.insert(QStringLiteral("login"), loginPlain);
                }
            }
        }

        if ((keyNeedsRepair || fido2NeedsRepair) && !m_readOnly && m_client && m_client->hasSession()) {
            const QString repairOrgId = plain.value(QStringLiteral("organizationId")).toString();
            const QByteArray baseKey = repairOrgId.isEmpty() ? userKey : m_orgKeys.value(repairOrgId);
            QJsonObject repairBody = raw;
            static const QStringList readOnlyKeys{QStringLiteral("id"),
                                                  QStringLiteral("object"),
                                                  QStringLiteral("attachments"),
                                                  QStringLiteral("creationDate"),
                                                  QStringLiteral("revisionDate"),
                                                  QStringLiteral("deletedDate"),
                                                  QStringLiteral("edit"),
                                                  QStringLiteral("viewPassword"),
                                                  QStringLiteral("permissions"),
                                                  QStringLiteral("organizationUseTotp"),
                                                  QStringLiteral("data")};
            for (const auto& k : readOnlyKeys) {
                repairBody.remove(k);
            }
            bool canRepair = true;
            if (keyNeedsRepair) {
                if (baseKey.size() == 64 && cipherKey.size() == 64 && cipherKey != baseKey) {
                    QString keyErr;
                    const QString fixedKey =
                        QString::fromLatin1(BitwardenCrypto::encryptBytes(cipherKey, baseKey, &keyErr));
                    if (keyErr.isEmpty() && !fixedKey.isEmpty()) {
                        repairBody.insert(QStringLiteral("key"), fixedKey);
                    } else {
                        canRepair = false;
                    }
                } else {
                    canRepair = false;
                }
            }
            if (fido2NeedsRepair) {
                QJsonObject loginObj = repairBody.value(QStringLiteral("login")).toObject();
                loginObj.insert(QStringLiteral("fido2Credentials"), repairedRawFido2);
                repairBody.insert(QStringLiteral("login"), loginObj);
                // Also update plain so local state stays in sync with server.
                QJsonObject plainLogin = plain.value(QStringLiteral("login")).toObject();
                QJsonArray fixedPlainF2;
                for (const auto& v : plainLogin.value(QStringLiteral("fido2Credentials")).toArray()) {
                    QJsonObject c = v.toObject();
                    ensureFido2RequiredFields(&c, raw.value(QStringLiteral("creationDate")).toString());
                    fixedPlainF2.append(c);
                }
                plainLogin.insert(QStringLiteral("fido2Credentials"), fixedPlainF2);
                plain.insert(QStringLiteral("login"), plainLogin);
            }
            if (canRepair) {
                const QString encryptedFor = m_client->session().userId;
                if (!encryptedFor.isEmpty()) {
                    repairBody.insert(QStringLiteral("encryptedFor"), encryptedFor);
                }
                QJsonObject repairResp;
                QString repairErr;
                bool repaired =
                    m_client->putJson(QStringLiteral("/ciphers/%1").arg(id), repairBody, &repairResp, &repairErr);
                if (!repaired) {
                    QStringList repairCollections;
                    for (const auto& c : plain.value(QStringLiteral("collectionIds")).toArray()) {
                        repairCollections.append(c.toString());
                    }
                    const QJsonObject fallbackBody =
                        encryptCipher(plain, cipherKey, repairOrgId, repairCollections, &repairErr);
                    if (!fallbackBody.isEmpty()) {
                        repaired = m_client->putJson(
                            QStringLiteral("/ciphers/%1").arg(id), fallbackBody, &repairResp, &repairErr);
                    }
                }
                if (repaired) {
                    if (repairResp.contains(QStringLiteral("revisionDate"))) {
                        plain.insert(QStringLiteral("revisionDate"), repairResp.value(QStringLiteral("revisionDate")));
                    }
                    qInfo() << "BitwardenStorageBackend: repaired cipher" << id
                            << "key=" << keyNeedsRepair << "fido2=" << fido2NeedsRepair;
                } else {
                    qWarning() << "BitwardenStorageBackend: failed to repair cipher" << id << ":" << repairErr;
                }
            }
        }
        const bool remoteDeleted = !parseBitwardenDate(raw.value(QStringLiteral("deletedDate"))).isNull();
        const QString folderId = plain.value(QStringLiteral("folderId")).toString();
        const QJsonArray collectionArray = plain.value(QStringLiteral("collectionIds")).toArray();

        QString organizationId = plain.value(QStringLiteral("organizationId")).toString();
        QStringList collectionIds;
        Group* targetGroup = nullptr;
        if (remoteDeleted) {
            targetGroup = recycleBinGroup(true);
        } else if (!collectionArray.isEmpty()) {
            const QString collectionId = collectionArray.at(0).toString();
            collectionIds.append(collectionId);
            const QString orgId = m_collectionOrg.value(collectionId, organizationId);
            organizationId = orgId;
            targetGroup = groupForCollection(collectionId, orgId, m_collectionNames.value(collectionId), false);
        }
        if (!targetGroup) {
            targetGroup = groupForFolder(folderId, m_folderPaths.value(folderId), false);
        }
        if (!targetGroup) {
            targetGroup = root;
        }

        QUuid uuid = m_idToUuid.value(id);
        Entry* entry = uuid.isNull() ? nullptr : root->findEntryByUuid(uuid);
        bool isNew = entry == nullptr;
        if (isNew) {
            uuid = deterministicRemoteUuid(id, QStringLiteral("cipher"));
            if (root->findEntryByUuid(uuid)) {
                uuid = QUuid::createUuid();
            }
            entry = new Entry();
            entry->setUuid(uuid);
            entry->setEmitModified(false);
            entry->setUpdateTimeinfo(false);
        }

        EntryState state;
        state.id = id;
        state.uuid = uuid;
        state.cipherKey = cipherKey;
        state.organizationId = organizationId;
        state.collectionIds = collectionIds;
        state.deleted = remoteDeleted;
        QJsonObject previousPlain;
        if (!isNew) {
            const auto old = m_entries.value(uuid);
            state.attachmentData = old.attachmentData;
            state.downloadFailed = old.downloadFailed;
            previousPlain = old.plain;
        }

        applyPlainToEntry(entry, plain, &state, isNew);
        if (entry->group() != targetGroup) {
            entry->setGroup(targetGroup, false);
        }
        state.plain = plain;
        m_entries.insert(uuid, state);
        m_idToUuid.insert(id, uuid);

        EntryState* stored = &m_entries[uuid];
        // Attachments: drop local copies that no longer exist remotely, then
        // download new/changed ones. Failures are remembered so that a later
        // save does not interpret the missing local copy as a deletion.
        QSet<QString> remoteAttachmentNames;
        for (const auto& attVal : plain.value(QStringLiteral("attachments")).toArray()) {
            const QString name = attVal.toObject().value(QStringLiteral("fileName")).toString();
            if (!name.isEmpty()) {
                remoteAttachmentNames.insert(name);
            }
        }
        const auto existingLocal = entry->attachments()->keys();
        for (const auto& key : existingLocal) {
            if (!remoteAttachmentNames.contains(key)) {
                entry->attachments()->remove(key);
                stored->attachmentData.remove(key);
                stored->downloadFailed.remove(key);
            }
        }
        const int beforeAttachments = entry->attachments()->keys().size();
        downloadEntryAttachments(entry, stored, previousPlain, nullptr);
        const int afterAttachments = entry->attachments()->keys().size();
        if (afterAttachments != beforeAttachments || (!isNew && !stored->attachmentData.isEmpty())) {
            ++attachmentsChanged;
        }

        if (isNew) {
            ++added;
        } else {
            ++updated;
        }
    }

    // Any cipher known locally but absent from the server response was deleted remotely.
    const QSet<QString> remoteIds = [&] {
        QSet<QString> ids;
        for (const auto& v : ciphers) {
            ids.insert(v.toObject().value(QStringLiteral("id")).toString());
        }
        return ids;
    }();
    for (auto it = m_entries.begin(); it != m_entries.end();) {
        if (!remoteIds.contains(it->id)) {
            auto* entry = root->findEntryByUuid(it.key());
            if (entry) {
                if (entry->group()) {
                    entry->group()->removeEntry(entry);
                }
                delete entry;
            }
            m_idToUuid.remove(it->id);
            it = m_entries.erase(it);
            ++deleted;
        } else {
            ++it;
        }
    }

    if (stats) {
        stats->itemsAdded = added;
        stats->itemsUpdated = updated;
        stats->itemsDeleted = deleted;
        stats->attachmentsChanged = attachmentsChanged;
        if (!warnings.isEmpty() && stats->message.isEmpty()) {
            stats->message = warnings.join(QStringLiteral("; "));
        }
    }
    if (!warnings.isEmpty() && error && !stats) {
        *error = warnings.join(QStringLiteral("; "));
    }
    return true;
}

QString BitwardenStorageBackend::localStateFilePath() const
{
    QString baseDir = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    if (baseDir.isEmpty()) {
        baseDir = QStandardPaths::writableLocation(QStandardPaths::CacheLocation);
    }
    if (baseDir.isEmpty()) {
        return {};
    }

    QString server = m_config.effectiveServerUrl().trimmed().toLower();
    if (server.isEmpty()) {
        server = QStringLiteral("https://vault.bitwarden.com");
    }
    QString account = m_client ? m_client->session().userId.trimmed().toLower() : QString();
    if (account.isEmpty()) {
        account = m_profile.value(QStringLiteral("id")).toString().trimmed().toLower();
    }
    if (account.isEmpty()) {
        account = m_config.username.trimmed().toLower();
    }
    if (account.isEmpty()) {
        return {};
    }

    const QByteArray keyHash =
        QCryptographicHash::hash((server + QLatin1Char('\n') + account).toUtf8(), QCryptographicHash::Sha256).toHex();
    return QDir(baseDir).filePath(QStringLiteral("bitwarden-state/%1.bwstate").arg(QString::fromLatin1(keyHash)));
}

QJsonObject BitwardenStorageBackend::captureLocalState() const
{
    if (!m_database) {
        return {};
    }

    QJsonArray customIcons;
    const auto* metadata = m_database->metadata();
    for (const auto& uuid : metadata->customIconsOrder()) {
        if (!metadata->hasCustomIcon(uuid)) {
            continue;
        }
        const auto& icon = metadata->customIcon(uuid);
        if (icon.data.isEmpty()) {
            continue;
        }
        QJsonObject obj;
        obj.insert(QStringLiteral("uuid"), uuid.toString(QUuid::WithoutBraces));
        obj.insert(QStringLiteral("data"), QString::fromLatin1(icon.data.toBase64()));
        if (!icon.name.isEmpty()) {
            obj.insert(QStringLiteral("name"), icon.name);
        }
        if (icon.lastModified.isValid()) {
            obj.insert(QStringLiteral("lastModified"), isoDate(icon.lastModified));
        }
        customIcons.append(obj);
    }

    QJsonObject entryIcons;
    QJsonObject browserEntries;
    auto* root = m_database->rootGroup();
    for (auto it = m_entries.constBegin(); it != m_entries.constEnd(); ++it) {
        if (it->id.isEmpty()) {
            continue;
        }
        auto* entry = root->findEntryByUuid(it.key());
        if (!entry) {
            continue;
        }
        if (!entry->iconUuid().isNull()) {
            entryIcons.insert(it->id,
                              QJsonObject{{QStringLiteral("iconUuid"), entry->iconUuid().toString(QUuid::WithoutBraces)}});
        } else if (entry->iconNumber() != Entry::DefaultIconNumber) {
            entryIcons.insert(it->id, QJsonObject{{QStringLiteral("iconNumber"), entry->iconNumber()}});
        }
        if (entry->customData()->hasKey(QStringLiteral("KeePassXC-Browser Settings"))) {
            const auto settings = entry->customData()->value(QStringLiteral("KeePassXC-Browser Settings"));
            if (!settings.isEmpty()) {
                browserEntries.insert(it->id, settings);
            }
        }
    }

    QJsonObject groupIcons;
    QList<Group*> allGroups{root};
    collectGroups(root, &allGroups);
    for (auto* group : allGroups) {
        const QString key = groupStateKey(group, root);
        if (key.isEmpty()) {
            continue;
        }
        const int defaultIcon =
            (key == QStringLiteral("recycleBin")) ? Group::RecycleBinIconNumber : Group::DefaultIconNumber;
        if (!group->iconUuid().isNull()) {
            groupIcons.insert(key,
                              QJsonObject{{QStringLiteral("iconUuid"), group->iconUuid().toString(QUuid::WithoutBraces)}});
        } else if (group->iconNumber() != defaultIcon) {
            groupIcons.insert(key, QJsonObject{{QStringLiteral("iconNumber"), group->iconNumber()}});
        }
    }

    QJsonObject browserMetadata;
    const auto* mdCustom = metadata->customData();
    for (const auto& key : mdCustom->keys()) {
        if (key.startsWith(CustomData::BrowserKeyPrefix) || key == CustomData::Created) {
            browserMetadata.insert(key, mdCustom->value(key));
        }
    }

    if (customIcons.isEmpty() && entryIcons.isEmpty() && groupIcons.isEmpty() && browserMetadata.isEmpty()
        && browserEntries.isEmpty()) {
        return {};
    }

    QJsonObject state;
    state.insert(QStringLiteral("version"), 1);
    state.insert(QStringLiteral("customIcons"), customIcons);
    state.insert(QStringLiteral("entryIcons"), entryIcons);
    state.insert(QStringLiteral("groupIcons"), groupIcons);
    state.insert(QStringLiteral("browserMetadata"), browserMetadata);
    state.insert(QStringLiteral("browserEntries"), browserEntries);
    return state;
}

QJsonObject BitwardenStorageBackend::loadLocalStateFromDisk() const
{
    if (!m_client || m_client->session().userKey.size() != 64) {
        return {};
    }
    const QString path = localStateFilePath();
    if (path.isEmpty()) {
        return {};
    }
    QFile file(path);
    if (!file.exists() || !file.open(QIODevice::ReadOnly)) {
        return {};
    }
    const QByteArray encrypted = file.readAll();
    file.close();
    if (encrypted.isEmpty()) {
        return {};
    }
    QString err;
    const QByteArray decrypted =
        BitwardenCrypto::decryptToBytes(QString::fromLatin1(encrypted), m_client->session().userKey, &err);
    if (!err.isEmpty() || decrypted.isEmpty()) {
        return {};
    }
    const auto doc = QJsonDocument::fromJson(decrypted);
    return doc.isObject() ? doc.object() : QJsonObject{};
}

bool BitwardenStorageBackend::persistLocalState() const
{
    if (!m_client || m_client->session().userKey.size() != 64 || !m_database) {
        return true;
    }
    const QString path = localStateFilePath();
    if (path.isEmpty()) {
        return true;
    }

    const QJsonObject state = captureLocalState();
    if (state.isEmpty()) {
        if (QFile::exists(path)) {
            QFile::remove(path);
        }
        return true;
    }

    QString err;
    const QByteArray encrypted = BitwardenCrypto::encryptBytes(
        QJsonDocument(state).toJson(QJsonDocument::Compact), m_client->session().userKey, &err);
    if (!err.isEmpty() || encrypted.isEmpty()) {
        return false;
    }

    QDir().mkpath(QFileInfo(path).absolutePath());
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        return false;
    }
    if (file.write(encrypted) != encrypted.size()) {
        file.cancelWriting();
        return false;
    }
    if (!file.commit()) {
        return false;
    }
    QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    return true;
}

void BitwardenStorageBackend::applyLocalState(const QJsonObject& state)
{
    if (!m_database || state.isEmpty()) {
        return;
    }

    auto* metadata = m_database->metadata();
    const bool prevMetaEmit = metadata->modifiedSignalEnabled();
    metadata->setEmitModified(false);

    for (const auto& iconVal : state.value(QStringLiteral("customIcons")).toArray()) {
        const auto obj = iconVal.toObject();
        const QUuid uuid = QUuid::fromString(obj.value(QStringLiteral("uuid")).toString());
        const QByteArray data = QByteArray::fromBase64(obj.value(QStringLiteral("data")).toString().toLatin1());
        if (uuid.isNull() || data.isEmpty() || metadata->hasCustomIcon(uuid)) {
            continue;
        }
        const QString name = obj.value(QStringLiteral("name")).toString();
        const QDateTime lastModified = parseBitwardenDate(obj.value(QStringLiteral("lastModified")));
        metadata->addCustomIcon(uuid, data, name, lastModified);
    }

    const QJsonObject browserMetadata = state.value(QStringLiteral("browserMetadata")).toObject();
    for (auto it = browserMetadata.constBegin(); it != browserMetadata.constEnd(); ++it) {
        metadata->customData()->set(it.key(), it.value().toString());
    }
    metadata->setEmitModified(prevMetaEmit);

    const QJsonObject entryIcons = state.value(QStringLiteral("entryIcons")).toObject();
    const QJsonObject browserEntries = state.value(QStringLiteral("browserEntries")).toObject();
    auto* root = m_database->rootGroup();
    for (auto it = m_entries.constBegin(); it != m_entries.constEnd(); ++it) {
        if (it->id.isEmpty()) {
            continue;
        }
        auto* entry = root->findEntryByUuid(it.key());
        if (!entry) {
            continue;
        }
        const bool prevEmit = entry->modifiedSignalEnabled();
        entry->setEmitModified(false);
        entry->setUpdateTimeinfo(false);

        if (entryIcons.contains(it->id)) {
            const auto iconObj = entryIcons.value(it->id).toObject();
            const QUuid iconUuid = QUuid::fromString(iconObj.value(QStringLiteral("iconUuid")).toString());
            if (!iconUuid.isNull() && metadata->hasCustomIcon(iconUuid)) {
                entry->setIcon(iconUuid);
            } else if (iconObj.contains(QStringLiteral("iconNumber"))) {
                entry->setIcon(iconObj.value(QStringLiteral("iconNumber")).toInt(Entry::DefaultIconNumber));
            }
        }

        const QString browserSaved = browserEntries.value(it->id).toString();
        if (!browserSaved.isEmpty()) {
            entry->customData()->set(QStringLiteral("KeePassXC-Browser Settings"), browserSaved);
        }

        entry->setUpdateTimeinfo(true);
        entry->setEmitModified(prevEmit);
    }

    const QJsonObject groupIcons = state.value(QStringLiteral("groupIcons")).toObject();
    if (!groupIcons.isEmpty()) {
        QList<Group*> allGroups{root};
        collectGroups(root, &allGroups);
        for (auto* group : allGroups) {
            const QString key = groupStateKey(group, root);
            if (key.isEmpty() || !groupIcons.contains(key)) {
                continue;
            }
            const auto iconObj = groupIcons.value(key).toObject();
            const bool prevEmit = group->modifiedSignalEnabled();
            group->setEmitModified(false);
            group->setUpdateTimeinfo(false);
            const QUuid iconUuid = QUuid::fromString(iconObj.value(QStringLiteral("iconUuid")).toString());
            if (!iconUuid.isNull() && metadata->hasCustomIcon(iconUuid)) {
                group->setIcon(iconUuid);
            } else if (iconObj.contains(QStringLiteral("iconNumber"))) {
                group->setIcon(iconObj.value(QStringLiteral("iconNumber")).toInt(Group::DefaultIconNumber));
            }
            group->setUpdateTimeinfo(true);
            group->setEmitModified(prevEmit);
        }
    }
}

bool BitwardenStorageBackend::pullVault(StorageSyncStats* stats, QString* error)
{
    if (!m_client->hasSession()) {
        return setError(error, tr("Not logged in to Bitwarden."));
    }
    QJsonObject response;
    QString opError;
    if (!m_client->sync(&response, &opError)) {
        return setError(error, opError.isEmpty() ? tr("Unable to download the Bitwarden vault.") : opError);
    }

    // Preserve local-only metadata (custom icons, entry/group icon assignments,
    // browser integration metadata) across sync rebuilds and restarts.
    QJsonObject localState = (m_open && m_database) ? captureLocalState() : QJsonObject{};

    resetWorkingCopy();
    StorageSyncStats localStats;
    m_profile = response.value(QStringLiteral("profile")).toObject();
    if (m_client->session().userId.isEmpty()) {
        const auto profileId = m_profile.value(QStringLiteral("id")).toString();
        if (!profileId.isEmpty()) {
            m_client->session().userId = profileId;
        }
    }
    decryptOrgKeys(m_profile);

    syncFolders(response.value(QStringLiteral("folders")).toArray(), &localStats.foldersChanged, &opError);
    syncCollections(response.value(QStringLiteral("collections")).toArray());
    const QJsonArray ciphers = response.contains(QStringLiteral("ciphers"))
                                   ? response.value(QStringLiteral("ciphers")).toArray()
                                   : response.value(QStringLiteral("items")).toArray();
    syncCiphers(ciphers, &localStats, &opError);

    if (localState.isEmpty()) {
        localState = loadLocalStateFromDisk();
    }
    applyLocalState(localState);
    if (m_database) {
        m_database->setRemoteInitialized(true);
    }

    // Cache sends (best effort, no need to fail the sync)
    for (const auto& sendVal : response.value(QStringLiteral("sends")).toArray()) {
        const auto raw = sendVal.toObject();
        QJsonObject plain;
        QByteArray key;
        QByteArray material;
        if (decryptSend(raw, &plain, &key, &material, nullptr)) {
            SendState state;
            state.id = raw.value(QStringLiteral("id")).toString();
            state.key = key;
            state.material = material;
            state.plain = plain;
            m_sends.insert(state.id, state);
        }
    }

    m_database->markAsClean();
    m_lastSyncTime = QDateTime::currentDateTimeUtc();
    if (stats) {
        *stats = localStats;
        stats->success = true;
        stats->syncTime = m_lastSyncTime;
    }
    return true;
}

bool BitwardenStorageBackend::sync(StorageSyncStats* stats, QString* error)
{
    if (!isOpen()) {
        return setError(error, tr("Vault is not open."));
    }
    if (m_busy) {
        return setError(error, tr("A vault operation is already in progress."));
    }
    m_busy = true;
    const bool ok = pullVault(stats, error);
    m_busy = false;
    if (!ok) {
        emit synced(false);
        return false;
    }
    emit synced(true);
    return true;
}

bool BitwardenStorageBackend::reload(QString* error)
{
    StorageSyncStats stats;
    return sync(&stats, error);
}

// ----------------------------------------------------------------------------
// Local mutation helpers
// ----------------------------------------------------------------------------

Group* BitwardenStorageBackend::createGroup(Group* parent, const QString& name, QString* error)
{
    return StorageBackend::createGroup(parent, name, error);
}

Entry* BitwardenStorageBackend::createEntry(Group* parent, const QString& title, QString* error)
{
    return StorageBackend::createEntry(parent, title, error);
}

bool BitwardenStorageBackend::deleteGroup(Group* group, bool permanent, QString* error)
{
    if (!checkWritable(error)) {
        return false;
    }
    if (!checkGroup(group, error)) {
        return false;
    }
    auto* root = m_database->rootGroup();
    if (group == root) {
        return setError(error, tr("The vault root group cannot be deleted."));
    }
    if (group->customData()->hasKey(QString::fromLatin1(CollectionIdDataKey))) {
        return setError(error, tr("Bitwarden collections cannot be deleted from the vault."));
    }
    if (group->customData()->hasKey(QString::fromLatin1(RecycleBinDataKey))) {
        return setError(error, tr("The Bitwarden recycle bin cannot be deleted."));
    }

    const QString folderId = group->customData()->value(QString::fromLatin1(FolderIdDataKey));
    // Recursively delete child groups and entries so both permanent and
    // non-permanent deletes match KeePassXC's recycle bin semantics:
    //   - permanent == false: soft-delete entries (PUT /ciphers/{id}/delete)
    //     and move them into the recycle bin, then delete the folder(s).
    //   - permanent == true: permanently delete entries (DELETE /ciphers/{id}),
    //     then delete the folder(s).
    const auto childGroups = group->children();
    for (auto* child : childGroups) {
        if (!deleteGroup(child, permanent, error)) {
            return false;
        }
    }
    const auto childEntries = group->entries();
    for (auto* entry : childEntries) {
        if (!deleteEntry(entry, permanent, error)) {
            return false;
        }
    }

    if (!folderId.isEmpty()) {
        QString opError;
        if (!m_client->deleteJson(QStringLiteral("/folders/%1").arg(folderId), &opError)) {
            return setError(error, opError.isEmpty() ? tr("Unable to delete the Bitwarden folder.") : opError);
        }
        m_folderPaths.remove(folderId);
    }
    delete group;
    m_database->markAsModified();
    emit modifiedChanged(true);
    return true;
}

bool BitwardenStorageBackend::deleteEntry(Entry* entry, bool permanent, QString* error)
{
    if (!checkWritable(error)) {
        return false;
    }
    if (!checkEntry(entry, error)) {
        return false;
    }
    const QUuid uuid = entry->uuid();
    auto state = m_entries.value(uuid);
    if (!state.id.isEmpty()) {
        QString opError;
        bool ok = true;
        if (permanent) {
            ok = m_client->deleteJson(QStringLiteral("/ciphers/%1").arg(state.id), &opError);
        } else {
            ok = m_client->putJson(QStringLiteral("/ciphers/%1/delete").arg(state.id), QJsonObject{}, nullptr, &opError);
        }
        if (!ok) {
            return setError(error, opError.isEmpty() ? tr("Unable to delete the Bitwarden item.") : opError);
        }
    }
    if (permanent) {
        if (entry->group()) {
            entry->group()->removeEntry(entry);
        }
        m_entries.remove(uuid);
        if (!state.id.isEmpty()) {
            m_idToUuid.remove(state.id);
        }
        delete entry;
    } else {
        auto* bin = recycleBinGroup(true);
        if (bin && entry->group() != bin) {
            entry->setGroup(bin, false);
        }
        if (!state.id.isEmpty()) {
            state.deleted = true;
            state.plain.insert(QStringLiteral("deletedDate"), isoDate(QDateTime::currentDateTimeUtc()));
            m_entries.insert(uuid, state);
        }
    }
    m_database->markAsModified();
    emit modifiedChanged(true);
    return true;
}

bool BitwardenStorageBackend::restoreEntry(Entry* entry, Group* destination, QString* error)
{
    if (!checkWritable(error)) {
        return false;
    }
    if (!checkEntry(entry, error)) {
        return false;
    }
    const QUuid uuid = entry->uuid();
    auto state = m_entries.value(uuid);
    Group* target = destination;
    if (!target || target->isRecycled()) {
        // When previousParentGroup() is unavailable (e.g. after lock/unlock or
        // sync), restore back to the item's original Bitwarden folder/collection
        // if it still exists, otherwise fall back to the root group.
        const QString folderId = state.plain.value(QStringLiteral("folderId")).toString();
        if (!folderId.isEmpty()) {
            target = groupForFolder(folderId, m_folderPaths.value(folderId), false);
        }
        if (!target && !state.collectionIds.isEmpty()) {
            const QString colId = state.collectionIds.first();
            target = groupForCollection(colId, state.organizationId, m_collectionNames.value(colId), false);
        }
        if (!target) {
            target = m_database->rootGroup();
        }
    }
    if (!state.id.isEmpty() && state.deleted) {
        QString opError;
        if (!m_client->putJson(QStringLiteral("/ciphers/%1/restore").arg(state.id), QJsonObject{}, nullptr, &opError)) {
            return setError(error, opError.isEmpty() ? tr("Unable to restore the Bitwarden item.") : opError);
        }
        state.deleted = false;
        state.plain.remove(QStringLiteral("deletedDate"));
        m_entries.insert(uuid, state);
    }
    entry->setGroup(target, false);
    entry->setUpdateTimeinfo(true);
    m_database->markAsModified();
    emit modifiedChanged(true);
    return true;
}

bool BitwardenStorageBackend::addAttachment(Entry* entry,
                                            const QString& name,
                                            const QByteArray& data,
                                            QString* error)
{
    if (!checkWritable(error)) {
        return false;
    }
    if (!checkEntry(entry, error)) {
        return false;
    }
    if (name.trimmed().isEmpty()) {
        return setError(error, tr("The attachment name cannot be empty."));
    }
    entry->attachments()->set(name, data);
    entry->setUpdateTimeinfo(true);
    m_database->markAsModified();
    emit modifiedChanged(true);
    return true;
}

bool BitwardenStorageBackend::deleteAttachment(Entry* entry, const QString& name, QString* error)
{
    if (!checkWritable(error)) {
        return false;
    }
    if (!checkEntry(entry, error)) {
        return false;
    }
    if (!entry->attachments()->hasKey(name)) {
        return setError(error, tr("The attachment does not exist."));
    }
    entry->attachments()->remove(name);
    entry->setUpdateTimeinfo(true);
    m_database->markAsModified();
    emit modifiedChanged(true);
    return true;
}

bool BitwardenStorageBackend::setFavorite(Entry* entry, bool favorite, QString* error)
{
    if (!checkWritable(error)) {
        return false;
    }
    if (!checkEntry(entry, error)) {
        return false;
    }
    auto state = m_entries.value(entry->uuid());
    setFavoriteTag(entry, favorite);
    entry->setUpdateTimeinfo(true);
    if (state.id.isEmpty()) {
        m_database->markAsModified();
        emit modifiedChanged(true);
        return true;
    }
    QJsonObject plain = plainFromEntry(entry, state.plain, &state);
    plain.insert(QStringLiteral("favorite"), favorite);
    QString opError;
    const auto body = encryptCipher(plain, state.cipherKey, state.organizationId, state.collectionIds, &opError);
    if (body.isEmpty()) {
        return setError(error, opError);
    }
    if (!m_client->putJson(QStringLiteral("/ciphers/%1").arg(state.id), body, nullptr, &opError)) {
        m_database->markAsModified();
        emit modifiedChanged(true);
        return setError(error, opError.isEmpty() ? tr("Unable to update the favorite flag.") : opError);
    }
    state.plain = plain;
    m_entries.insert(entry->uuid(), state);
    m_database->markAsModified();
    emit modifiedChanged(true);
    return true;
}

bool BitwardenStorageBackend::entryHistory(Entry* entry,
                                           QList<StorageEntryRevision>* revisions,
                                           QString* error)
{
    if (!isOpen()) {
        return setError(error, tr("Vault is not open."));
    }
    if (!revisions) {
        return setError(error, tr("No output list was provided."));
    }
    if (!checkEntry(entry, error)) {
        return false;
    }
    revisions->clear();
    const auto history = entry->historyItems();
    for (int i = 0; i < history.size(); ++i) {
        auto* item = history.at(i);
        if (!item) {
            continue;
        }
        StorageEntryRevision rev;
        auto ts = item->timeInfo().lastModificationTime();
        if (!ts.isValid()) {
            ts = item->timeInfo().lastAccessTime();
        }
        // KeePassXC history entries share the parent entry UUID, so derive a
        // stable per-revision identifier from the timestamp and position.
        rev.id = QStringLiteral("%1-%2").arg(ts.toMSecsSinceEpoch()).arg(i);
        rev.timestamp = ts;
        rev.title = item->title();
        rev.username = item->username();
        rev.password = item->password();
        rev.notes = item->notes();
        revisions->append(rev);
    }
    std::sort(revisions->begin(), revisions->end(), [](const StorageEntryRevision& a, const StorageEntryRevision& b) {
        return a.timestamp > b.timestamp;
    });
    return true;
}

bool BitwardenStorageBackend::restoreEntryRevision(Entry* entry,
                                                   const QString& revisionId,
                                                   QString* error)
{
    if (!checkWritable(error)) {
        return false;
    }
    if (!checkEntry(entry, error)) {
        return false;
    }
    Entry* found = nullptr;
    const auto history = entry->historyItems();
    for (int i = 0; i < history.size(); ++i) {
        auto* item = history.at(i);
        if (!item) {
            continue;
        }
        auto ts = item->timeInfo().lastModificationTime();
        if (!ts.isValid()) {
            ts = item->timeInfo().lastAccessTime();
        }
        const QString id = QStringLiteral("%1-%2").arg(ts.toMSecsSinceEpoch()).arg(i);
        if (id == revisionId) {
            found = item;
            break;
        }
    }
    if (!found) {
        return setError(error, tr("The selected revision does not exist."));
    }
    entry->setTitle(found->title());
    entry->setUsername(found->username());
    entry->setPassword(found->password());
    entry->setUrl(found->url());
    entry->setNotes(found->notes());
    entry->setUpdateTimeinfo(true);
    entry->removeHistoryItems({found});
    m_database->markAsModified();
    emit modifiedChanged(true);
    return true;
}

bool BitwardenStorageBackend::listCollections(QList<StorageCollectionInfo>* collections, QString* error)
{
    if (!isOpen()) {
        return setError(error, tr("Vault is not open."));
    }
    if (!collections) {
        return setError(error, tr("No output list was provided."));
    }
    collections->clear();
    for (const auto& value : m_collections) {
        const auto col = value.toObject();
        StorageCollectionInfo info;
        info.id = col.value(QStringLiteral("id")).toString();
        info.organizationId = col.value(QStringLiteral("organizationId")).toString();
        info.name = col.value(QStringLiteral("name")).toString();
        info.externalId = col.value(QStringLiteral("externalId")).toString();
        const bool readOnly = col.value(QStringLiteral("readOnly")).toBool();
        info.canEdit = !readOnly;
        info.canManage = col.value(QStringLiteral("manage")).toBool();
        collections->append(info);
    }
    return true;
}

bool BitwardenStorageBackend::listOrganizations(QVariantList* organizations, QString* error)
{
    if (!isOpen()) {
        return setError(error, tr("Vault is not open."));
    }
    if (!organizations) {
        return setError(error, tr("No output list was provided."));
    }
    organizations->clear();
    for (const auto& value : m_organizations) {
        const auto org = value.toObject();
        QVariantMap map;
        map.insert(QStringLiteral("id"), org.value(QStringLiteral("id")).toString());
        map.insert(QStringLiteral("name"), org.value(QStringLiteral("name")).toString());
        map.insert(QStringLiteral("enabled"), true);
        map.insert(QStringLiteral("status"), org.value(QStringLiteral("status")).toInt());
        map.insert(QStringLiteral("type"), org.value(QStringLiteral("type")).toInt());
        organizations->append(map);
    }
    return true;
}

bool BitwardenStorageBackend::ensureCollectionGroup(const QString& collectionId, QString* error)
{
    if (collectionId.isEmpty() || !m_collectionNames.contains(collectionId)) {
        return setError(error, tr("The selected collection does not exist."));
    }
    const QString orgId = m_collectionOrg.value(collectionId);
    QByteArray orgKey = m_orgKeys.value(orgId);
    if (orgKey.size() != 64) {
        return setError(error, tr("The organization key for this collection is not available."));
    }
    if (!groupForCollection(collectionId, orgId, m_collectionNames.value(collectionId), true)) {
        return setError(error, tr("Unable to create the collection group."));
    }
    return true;
}

bool BitwardenStorageBackend::shareEntry(Entry* entry, const QString& collectionId, QString* error)
{
    if (!checkWritable(error)) {
        return false;
    }
    if (!checkEntry(entry, error)) {
        return false;
    }
    if (!ensureCollectionGroup(collectionId, error)) {
        return false;
    }
    const QUuid uuid = entry->uuid();
    auto state = m_entries.value(uuid);
    if (state.id.isEmpty()) {
        return setError(error, tr("Save the item before sharing it with a collection."));
    }
    const QString orgId = m_collectionOrg.value(collectionId);
    const QByteArray orgKey = m_orgKeys.value(orgId);
    if (orgKey.size() != 64 || orgId.isEmpty()) {
        return setError(error, tr("The organization key for this collection is not available."));
    }
    Group* collectionGroup = groupForCollection(collectionId, orgId, m_collectionNames.value(collectionId), false);
    if (!collectionGroup) {
        return setError(error, tr("Unable to create the collection group."));
    }

    QJsonObject plain = plainFromEntry(entry, state.plain, &state);
    plain.insert(QStringLiteral("organizationId"), orgId);
    plain.insert(QStringLiteral("collectionIds"), QJsonArray{collectionId});
    plain.insert(QStringLiteral("folderId"), QString());
    QString opError;

    if (!state.organizationId.isEmpty()) {
        if (state.organizationId != orgId) {
            return setError(error, tr("Moving an item between organizations is not supported."));
        }
        if (!m_client->putJson(QStringLiteral("/ciphers/%1/collections").arg(state.id),
                               QJsonObject{{QStringLiteral("collectionIds"), QJsonArray{collectionId}}},
                               nullptr,
                               &opError)) {
            return setError(error, opError.isEmpty() ? tr("Unable to move the item to the collection.") : opError);
        }
        // Keep the item's existing per-item key if it has one, otherwise use
        // the organization key (legacy compatible representation).
        const QByteArray itemKey = state.cipherKey.size() == 64 ? state.cipherKey : orgKey;
        const auto body = encryptCipher(plain, itemKey, orgId, {collectionId}, &opError);
        if (body.isEmpty()) {
            return setError(error, opError);
        }
        if (!m_client->putJson(QStringLiteral("/ciphers/%1").arg(state.id), body, nullptr, &opError)) {
            return setError(error, opError.isEmpty() ? tr("Unable to update the shared item.") : opError);
        }
        state.cipherKey = itemKey;
    } else {
        const auto body = encryptCipher(plain, orgKey, orgId, {collectionId}, &opError);
        if (body.isEmpty()) {
            return setError(error, opError);
        }
        const QJsonObject requestBody{{QStringLiteral("cipher"), body},
                                      {QStringLiteral("collectionIds"), QJsonArray{collectionId}}};
        if (!m_client->postJson(QStringLiteral("/ciphers/%1/share").arg(state.id), requestBody, nullptr, &opError)) {
            return setError(error, opError.isEmpty() ? tr("Unable to share the item with the collection.") : opError);
        }
        state.cipherKey = orgKey;
    }

    state.organizationId = orgId;
    state.collectionIds = {collectionId};
    state.plain = plain;
    m_entries.insert(uuid, state);
    entry->setGroup(collectionGroup, false);
    entry->setUpdateTimeinfo(true);
    m_database->markAsModified();
    emit modifiedChanged(true);
    return true;
}

bool BitwardenStorageBackend::moveEntryToCollection(Entry* entry, const QString& collectionId, QString* error)
{
    if (collectionId.isEmpty()) {
        return setError(error, tr("Bitwarden items cannot be moved out of an organization."));
    }
    return shareEntry(entry, collectionId, error);
}

bool BitwardenStorageBackend::deleteRemoteEntry(const EntryState& state, QString* error)
{
    if (state.id.isEmpty()) {
        return true;
    }
    QString opError;
    if (state.deleted) {
        if (!m_client->deleteJson(QStringLiteral("/ciphers/%1").arg(state.id), &opError)) {
            return setError(error, opError.isEmpty() ? tr("Unable to delete the Bitwarden item.") : opError);
        }
    } else {
        if (!m_client->putJson(QStringLiteral("/ciphers/%1/delete").arg(state.id), QJsonObject{}, nullptr, &opError)) {
            return setError(error, opError.isEmpty() ? tr("Unable to delete the Bitwarden item.") : opError);
        }
    }
    return true;
}

// ----------------------------------------------------------------------------
// Save / push
// ----------------------------------------------------------------------------

bool BitwardenStorageBackend::pushFolders(QString* error)
{
    const auto userKey = m_client->session().userKey;
    QStringList warnings;
    QList<Group*> allGroups;
    collectGroups(m_database->rootGroup(), &allGroups);

    QHash<QString, QString> localFolderIds; // folder id -> local path
    for (auto* group : allGroups) {
        if (group->customData()->hasKey(QString::fromLatin1(RecycleBinDataKey))
            || group->customData()->hasKey(QString::fromLatin1(CollectionIdDataKey))
            || group->customData()->hasKey(QString::fromLatin1(OrganizationIdDataKey))) {
            continue;
        }
        const QString path = groupPath(group);
        if (path.isEmpty()) {
            continue;
        }
        localFolderIds.insert(group->customData()->value(QString::fromLatin1(FolderIdDataKey)), path);
    }
    // Groups that have no remote id yet are new folders (their key is empty).
    for (auto* group : allGroups) {
        if (group->customData()->hasKey(QString::fromLatin1(RecycleBinDataKey))
            || group->customData()->hasKey(QString::fromLatin1(CollectionIdDataKey))
            || group->customData()->hasKey(QString::fromLatin1(OrganizationIdDataKey))) {
            continue;
        }
        const QString path = groupPath(group);
        if (path.isEmpty()) {
            continue;
        }
        const QString folderId = group->customData()->value(QString::fromLatin1(FolderIdDataKey));
        if (!folderId.isEmpty()) {
            // Existing folder: only rename when the local path changed (e.g. group renamed/moved).
            if (!m_folderPaths.contains(folderId) || m_folderPaths.value(folderId) != path) {
                QString opError;
                const auto encName = BitwardenCrypto::encryptString(path, userKey, &opError);
                if (encName.isEmpty()) {
                    return setError(error, opError);
                }
                QJsonObject resp;
                if (!m_client->putJson(QStringLiteral("/folders/%1").arg(folderId),
                                       QJsonObject{{QStringLiteral("name"), encName}},
                                       &resp,
                                       &opError)) {
                    return setError(error, opError.isEmpty() ? tr("Unable to update the Bitwarden folder.") : opError);
                }
                m_folderPaths.insert(folderId, path);
            }
            continue;
        }
        QString opError;
        const auto encName = BitwardenCrypto::encryptString(path, userKey, &opError);
        if (encName.isEmpty()) {
            return setError(error, opError);
        }
        QJsonObject resp;
        if (!m_client->postJson(QStringLiteral("/folders"),
                                QJsonObject{{QStringLiteral("name"), encName}},
                                &resp,
                                &opError)) {
            return setError(error, opError.isEmpty() ? tr("Unable to create the Bitwarden folder.") : opError);
        }
        const QString newId = resp.value(QStringLiteral("id")).toString();
        if (newId.isEmpty()) {
            return setError(error, tr("The server did not return a folder id."));
        }
        group->customData()->set(QString::fromLatin1(FolderIdDataKey), newId);
        m_folderPaths.insert(newId, path);
        localFolderIds.insert(newId, path);
    }

    // Folders removed locally.
    const auto remoteIds = m_folderPaths.keys();
    for (const auto& folderId : remoteIds) {
        if (localFolderIds.contains(folderId)) {
            continue;
        }
        // Only delete folders that are not referenced by any local group anymore.
        QString opError;
        if (!m_client->deleteJson(QStringLiteral("/folders/%1").arg(folderId), &opError)) {
            warnings.append(opError);
            continue;
        }
        m_folderPaths.remove(folderId);
    }
    if (!warnings.isEmpty() && error && error->isEmpty()) {
        *error = warnings.join(QStringLiteral("; "));
    }
    return true;
}

bool BitwardenStorageBackend::pushAttachments(Entry* entry, EntryState* state, QString* error)
{
    if (!entry || !state || state->id.isEmpty()) {
        return true;
    }
    const auto localKeys = entry->attachments()->keys();

    // Deleted attachments
    const auto plainAttachments = state->plain.value(QStringLiteral("attachments")).toArray();
    QJsonArray remaining;
    for (const auto& attVal : plainAttachments) {
        const auto att = attVal.toObject();
        const QString fileName = att.value(QStringLiteral("fileName")).toString();
        const QString attId = att.value(QStringLiteral("id")).toString();
        if (localKeys.contains(fileName) || state->downloadFailed.contains(fileName)) {
            remaining.append(att);
            continue;
        }
        if (!attId.isEmpty()) {
            QString opError;
            if (!m_client->deleteAttachment(state->id, attId, &opError)) {
                return setError(error, opError.isEmpty() ? tr("Unable to delete the Bitwarden attachment.") : opError);
            }
        }
        state->attachmentData.remove(fileName);
    }
    QJsonArray finalAttachments = remaining;

    for (const auto& fileName : localKeys) {
        const QByteArray data = entry->attachments()->value(fileName);
        if (state->attachmentData.contains(fileName) && state->attachmentData.value(fileName) == data) {
            continue;
        }
        QString opError;
        const auto attKey = BitwardenCrypto::randomBytes(64);
        if (attKey.size() != 64) {
            return setError(error, opError);
        }
        const auto blob = BitwardenCrypto::encryptArray(data, attKey, &opError);
        if (blob.isEmpty()) {
            return setError(error, opError);
        }
        const auto encFileName = BitwardenCrypto::encryptString(fileName, state->cipherKey, &opError);
        const auto encKey = QString::fromLatin1(BitwardenCrypto::encryptBytes(attKey, state->cipherKey, &opError));
        if (encFileName.isEmpty() || encKey.isEmpty()) {
            return setError(error, opError);
        }
        QJsonObject updatedCipher;
        QJsonObject attResponse;
        if (!m_client->uploadAttachment(state->id,
                                        encKey,
                                        encFileName,
                                        blob,
                                        &updatedCipher,
                                        &attResponse,
                                        &opError)) {
            return setError(error, opError.isEmpty() ? tr("Unable to upload the Bitwarden attachment.") : opError);
        }
        QString newAttId = attResponse.value(QStringLiteral("id")).toString();
        if (newAttId.isEmpty()) {
            newAttId = attResponse.value(QStringLiteral("attachmentId")).toString();
        }
        if (newAttId.isEmpty() && updatedCipher.contains(QStringLiteral("attachments"))) {
            for (const auto& a : updatedCipher.value(QStringLiteral("attachments")).toArray()) {
                const auto obj = a.toObject();
                if (decryptRequired(obj.value(QStringLiteral("fileName")).toString(), state->cipherKey) == fileName) {
                    newAttId = obj.value(QStringLiteral("id")).toString();
                    break;
                }
            }
        }
        // Remove any existing metadata with the same name before appending the new one.
        QJsonArray replaced;
        for (const auto& a : finalAttachments) {
            if (a.toObject().value(QStringLiteral("fileName")).toString() != fileName) {
                replaced.append(a);
            }
        }
        QJsonObject meta;
        meta.insert(QStringLiteral("id"), newAttId);
        meta.insert(QStringLiteral("fileName"), fileName);
        meta.insert(QStringLiteral("key"), QString::fromLatin1(attKey.toBase64()));
        meta.insert(QStringLiteral("size"), data.size());
        replaced.append(meta);
        finalAttachments = replaced;
        state->attachmentData.insert(fileName, data);
        state->downloadFailed.remove(fileName);
    }

    state->plain.insert(QStringLiteral("attachments"), finalAttachments);
    return true;
}

bool BitwardenStorageBackend::pushEntry(Entry* entry, EntryState* state, QString* error)
{
    if (!entry || !state) {
        return setError(error, tr("Invalid item."));
    }
    const auto userKey = m_client->session().userKey;
    const bool isNew = state->id.isEmpty();

    // Deleted locally? (entry sits in the recycle bin)
    bool inTrash = false;
    {
        Group* current = entry->group();
        int guard = 0;
        while (current && current != m_database->rootGroup() && guard++ < 64) {
            if (current->customData()->hasKey(QString::fromLatin1(RecycleBinDataKey))) {
                inTrash = true;
                break;
            }
            current = current->parentGroup();
        }
    }

    QJsonObject plain = plainFromEntry(entry, state->plain, state);

    // Organization / collection resolution
    QString organizationId = plain.value(QStringLiteral("organizationId")).toString();
    QStringList collectionIds;
    for (const auto& c : plain.value(QStringLiteral("collectionIds")).toArray()) {
        collectionIds.append(c.toString());
    }
    if (!collectionIds.isEmpty() && organizationId.isEmpty()) {
        organizationId = m_collectionOrg.value(collectionIds.first());
    }
    if (inTrash) {
        plain.insert(QStringLiteral("folderId"), QString());
        organizationId.clear();
        collectionIds.clear();
        plain.insert(QStringLiteral("organizationId"), QString());
        plain.insert(QStringLiteral("collectionIds"), QJsonArray());
    }

    QString opError;
    QString newCipherKeyBase64;
    QByteArray cipherKey = state->cipherKey;

    if (isNew) {
        if (!organizationId.isEmpty()) {
            cipherKey = m_orgKeys.value(organizationId);
            if (cipherKey.size() != 64) {
                return setError(error, tr("The organization key is not available for this item."));
            }
        } else {
            cipherKey = userKey;
        }
        const auto body = encryptCipher(plain, cipherKey, organizationId, collectionIds, &opError);
        if (body.isEmpty()) {
            return setError(error, opError);
        }
        QJsonObject resp;
        if (!m_client->postJson(QStringLiteral("/ciphers"), body, &resp, &opError)) {
            return setError(error, opError.isEmpty() ? tr("Unable to create the Bitwarden item.") : opError);
        }
        const QString id = resp.value(QStringLiteral("id")).toString();
        if (id.isEmpty()) {
            return setError(error, tr("The server did not return an item id."));
        }
        state->id = id;
        state->uuid = entry->uuid();
        state->cipherKey = cipherKey;
        state->organizationId = organizationId;
        state->collectionIds = collectionIds;
        state->deleted = false;
        if (resp.contains(QStringLiteral("creationDate"))) {
            plain.insert(QStringLiteral("creationDate"), resp.value(QStringLiteral("creationDate")));
        }
        if (resp.contains(QStringLiteral("revisionDate"))) {
            plain.insert(QStringLiteral("revisionDate"), resp.value(QStringLiteral("revisionDate")));
        }
        state->plain = plain;
        m_entries.insert(state->uuid, *state);
        m_idToUuid.insert(id, state->uuid);
        if (!pushAttachments(entry, state, &opError)) {
            m_entries.insert(state->uuid, *state);
            return setError(error, opError);
        }
        m_entries.insert(state->uuid, *state);
        return true;
    }

    // Existing remote item.
    if (inTrash) {
        if (!state->deleted) {
            if (!m_client->putJson(QStringLiteral("/ciphers/%1/delete").arg(state->id), QJsonObject{}, nullptr, &opError)) {
                return setError(error, opError.isEmpty() ? tr("Unable to move the item to the trash.") : opError);
            }
            state->deleted = true;
            state->plain.insert(QStringLiteral("deletedDate"), isoDate(QDateTime::currentDateTimeUtc()));
        }
        state->plain = plain;
        m_entries.insert(state->uuid, *state);
        return true;
    }
    if (state->deleted) {
        if (!m_client->putJson(QStringLiteral("/ciphers/%1/restore").arg(state->id), QJsonObject{}, nullptr, &opError)) {
            return setError(error, opError.isEmpty() ? tr("Unable to restore the Bitwarden item.") : opError);
        }
        state->deleted = false;
        state->plain.remove(QStringLiteral("deletedDate"));
    }

    const QString oldOrg = state->organizationId;
    if (oldOrg != organizationId) {
        if (oldOrg.isEmpty() && !organizationId.isEmpty()) {
            const auto orgKey = m_orgKeys.value(organizationId);
            if (orgKey.size() != 64) {
                return setError(error, tr("The organization key is not available for this item."));
            }
            const auto body = encryptCipher(plain, orgKey, organizationId, collectionIds, &opError);
            if (body.isEmpty()) {
                return setError(error, opError);
            }
            QJsonObject req{{QStringLiteral("cipher"), body},
                            {QStringLiteral("collectionIds"), QJsonArray::fromStringList(collectionIds)}};
            if (!m_client->postJson(QStringLiteral("/ciphers/%1/share").arg(state->id), req, nullptr, &opError)) {
                return setError(error, opError.isEmpty() ? tr("Unable to share the Bitwarden item.") : opError);
            }
            state->cipherKey = orgKey;
            state->organizationId = organizationId;
            state->collectionIds = collectionIds;
        } else if (!oldOrg.isEmpty() && organizationId.isEmpty()) {
            return setError(error, tr("Moving an item out of an organization is not supported."));
        } else {
            return setError(error, tr("Moving an item between organizations is not supported."));
        }
    } else if (!organizationId.isEmpty() && state->collectionIds != collectionIds) {
        if (!m_client->putJson(QStringLiteral("/ciphers/%1/collections").arg(state->id),
                               QJsonObject{{QStringLiteral("collectionIds"), QJsonArray::fromStringList(collectionIds)}},
                               nullptr,
                               &opError)) {
            return setError(error, opError.isEmpty() ? tr("Unable to move the item to the collection.") : opError);
        }
        state->collectionIds = collectionIds;
    }

    if (!plainsEqual(plain, state->plain)) {
        const auto body = encryptCipher(plain, state->cipherKey, organizationId, collectionIds, &opError);
        if (body.isEmpty()) {
            return setError(error, opError);
        }
        QJsonObject resp;
        if (!m_client->putJson(QStringLiteral("/ciphers/%1").arg(state->id), body, &resp, &opError)) {
            return setError(error, opError.isEmpty() ? tr("Unable to update the Bitwarden item.") : opError);
        }
        if (resp.contains(QStringLiteral("revisionDate"))) {
            plain.insert(QStringLiteral("revisionDate"), resp.value(QStringLiteral("revisionDate")));
        }
    }
    state->plain = plain;
    m_entries.insert(state->uuid, *state);

    if (!pushAttachments(entry, state, &opError)) {
        return setError(error, opError);
    }
    m_entries.insert(state->uuid, *state);
    return true;
}

bool BitwardenStorageBackend::save(const StorageCommitOptions& options, QString* error)
{
    Q_UNUSED(options);
    if (!isOpen()) {
        return setError(error, tr("Vault is not open."));
    }
    if (m_busy) {
        return setError(error, tr("A vault operation is already in progress."));
    }
    if (m_readOnly) {
        if (!m_database->isModified()) {
            return true;
        }
        return setError(error, tr("The Bitwarden vault is opened read-only."));
    }

    m_busy = true;
    QString opError;
    bool ok = true;

    if (m_database->isModified()) {
        ok = pushFolders(&opError);

        QSet<QUuid> localUuids;
        if (ok) {
            const auto entries = m_database->rootGroup()->entriesRecursive(false);
            for (auto* entry : entries) {
                if (!entry) {
                    continue;
                }
                localUuids.insert(entry->uuid());
                auto state = m_entries.value(entry->uuid());
                state.uuid = entry->uuid();
                if (!pushEntry(entry, &state, &opError)) {
                    m_entries.insert(entry->uuid(), state);
                    ok = false;
                    break;
                }
            }
        }

        if (ok) {
            const auto uuids = m_entries.keys();
            for (const auto& uuid : uuids) {
                if (localUuids.contains(uuid)) {
                    continue;
                }
                const auto state = m_entries.value(uuid);
                if (!deleteRemoteEntry(state, &opError)) {
                    ok = false;
                    break;
                }
                if (!state.id.isEmpty()) {
                    m_idToUuid.remove(state.id);
                }
                m_entries.remove(uuid);
            }
        }

        if (ok && !persistLocalState()) {
            ok = false;
            opError = tr("Unable to save local Bitwarden icon and metadata cache.");
        }
    }

    m_busy = false;
    if (!ok) {
        m_database->markAsModified();
        emit modifiedChanged(true);
        return setError(error, opError.isEmpty() ? tr("Unable to save to Bitwarden.") : opError);
    }
    m_database->markAsClean();
    m_lastSyncTime = QDateTime::currentDateTimeUtc();
    emit modifiedChanged(false);
    emit saved();
    return true;
}

Entry* BitwardenStorageBackend::insertEntryFromPlain(const QJsonObject& plain, EntryState* state, Group* group)
{
    if (!m_database) {
        return nullptr;
    }
    auto* target = group ? group : m_database->rootGroup();
    auto* entry = new Entry();
    const QUuid uuid = state && !state->uuid.isNull() ? state->uuid : QUuid::createUuid();
    entry->setUuid(uuid);
    applyPlainToEntry(entry, plain, state, true);
    entry->setGroup(target, false);
    if (state) {
        state->uuid = uuid;
        state->plain = plain;
        m_entries.insert(uuid, *state);
        if (!state->id.isEmpty()) {
            m_idToUuid.insert(state->id, uuid);
        }
    }
    return entry;
}

// ----------------------------------------------------------------------------
// Sends
// ----------------------------------------------------------------------------

bool BitwardenStorageBackend::decryptSend(const QJsonObject& raw,
                                          QJsonObject* plainOut,
                                          QByteArray* keyOut,
                                          QByteArray* materialOut,
                                          QString* error) const
{
    const auto userKey = m_client->session().userKey;
    if (userKey.size() != 64) {
        return setError(error, tr("The Bitwarden vault is locked."));
    }
    QString err;
    const QString keyEnc = raw.value(QStringLiteral("key")).toString();
    if (keyEnc.isEmpty()) {
        return setError(error, tr("The Bitwarden Send is missing its key."));
    }
    // Official Bitwarden clients encrypt the raw 16-byte Send key material
    // with the user key. Older versions of this backend stored the base64
    // representation of a 32/64-byte key as an EncString string; accept both.
    const QByteArray keyBytes = BitwardenCrypto::decryptToBytes(keyEnc, userKey, &err);
    if (keyBytes.isEmpty() || !err.isEmpty()) {
        return setError(error, err.isEmpty() ? tr("Unable to decrypt the Bitwarden Send key.") : err);
    }
    QByteArray sendKey;
    QByteArray material;
    if (keyBytes.size() == 16) {
        material = keyBytes;
        sendKey = deriveSendKey(material);
    } else if (keyBytes.size() == 32 || keyBytes.size() == 64) {
        sendKey = normalizeKey(keyBytes);
        material = sendKey;
    } else {
        // Legacy base64 text payload (ASCII bytes, possibly with whitespace).
        sendKey = normalizeKey(keyBytes);
        material = sendKey;
    }
    if (sendKey.size() != 64) {
        return setError(error, tr("Unable to decrypt the Bitwarden Send key."));
    }

    QJsonObject plain;
    plain.insert(QStringLiteral("id"), raw.value(QStringLiteral("id")).toString());
    plain.insert(QStringLiteral("type"), raw.value(QStringLiteral("type")).toInt(0));
    plain.insert(QStringLiteral("authType"), raw.value(QStringLiteral("authType")).toInt(0));
    plain.insert(QStringLiteral("name"), decryptRequired(raw.value(QStringLiteral("name")).toString(), sendKey, &err));
    plain.insert(QStringLiteral("notes"), decryptRequired(raw.value(QStringLiteral("notes")).toString(), sendKey, &err));
    plain.insert(QStringLiteral("disabled"), raw.value(QStringLiteral("disabled")).toBool());
    plain.insert(QStringLiteral("hideEmail"), raw.value(QStringLiteral("hideEmail")).toBool());
    plain.insert(QStringLiteral("maxAccessCount"),
                 raw.contains(QStringLiteral("maxAccessCount")) ? raw.value(QStringLiteral("maxAccessCount"))
                                                               : QJsonValue(QJsonValue::Null));
    plain.insert(QStringLiteral("accessCount"), raw.value(QStringLiteral("accessCount")).toInt(0));
    plain.insert(QStringLiteral("deletionDate"), raw.value(QStringLiteral("deletionDate")));
    plain.insert(QStringLiteral("expirationDate"), raw.value(QStringLiteral("expirationDate")));
    plain.insert(QStringLiteral("password"), raw.value(QStringLiteral("password")).toString());

    if (raw.value(QStringLiteral("text")).isObject()) {
        const auto text = raw.value(QStringLiteral("text")).toObject();
        QJsonObject out;
        out.insert(QStringLiteral("text"), decryptRequired(text.value(QStringLiteral("text")).toString(), sendKey, &err));
        out.insert(QStringLiteral("hidden"), text.value(QStringLiteral("hidden")).toBool());
        plain.insert(QStringLiteral("text"), out);
    } else {
        plain.insert(QStringLiteral("text"), QJsonValue::Null);
    }
    if (raw.value(QStringLiteral("file")).isObject()) {
        const auto file = raw.value(QStringLiteral("file")).toObject();
        QJsonObject out;
        out.insert(QStringLiteral("id"), file.value(QStringLiteral("id")).toString());
        out.insert(QStringLiteral("fileName"),
                   decryptRequired(file.value(QStringLiteral("fileName")).toString(), sendKey, &err));
        out.insert(QStringLiteral("size"), file.value(QStringLiteral("size")).toVariant().toString());
        out.insert(QStringLiteral("sizeName"), file.value(QStringLiteral("sizeName")).toString());
        plain.insert(QStringLiteral("file"), out);
    } else {
        plain.insert(QStringLiteral("file"), QJsonValue::Null);
    }
    if (!err.isEmpty()) {
        return setError(error, err);
    }
    if (plainOut) {
        *plainOut = plain;
    }
    if (keyOut) {
        *keyOut = sendKey;
    }
    if (materialOut) {
        *materialOut = material;
    }
    return true;
}

bool BitwardenStorageBackend::listSends(QList<StorageSendInfo>* sends, QString* error)
{
    if (!isOpen()) {
        return setError(error, tr("Vault is not open."));
    }
    if (!sends) {
        return setError(error, tr("No output list was provided."));
    }
    QJsonArray rawSends;
    QString opError;
    if (!m_client->listSends(&rawSends, &opError)) {
        return setError(error, opError.isEmpty() ? tr("Unable to list Bitwarden Sends.") : opError);
    }
    sends->clear();
    m_sends.clear();
    for (const auto& value : rawSends) {
        const auto raw = value.toObject();
        QJsonObject plain;
        QByteArray key;
        QByteArray material;
        if (!decryptSend(raw, &plain, &key, &material, &opError)) {
            continue;
        }
        SendState state;
        state.id = plain.value(QStringLiteral("id")).toString();
        state.key = key;
        state.material = material;
        state.plain = plain;
        m_sends.insert(state.id, state);

        StorageSendInfo info;
        info.id = state.id;
        info.name = plain.value(QStringLiteral("name")).toString();
        info.notes = plain.value(QStringLiteral("notes")).toString();
        const auto type = plain.value(QStringLiteral("type")).toInt(0);
        if (type == 0) {
            info.text = plain.value(QStringLiteral("text")).toObject().value(QStringLiteral("text")).toString();
        } else {
            info.filePath = plain.value(QStringLiteral("file")).toObject().value(QStringLiteral("fileName")).toString();
        }
        info.deletionDate = parseBitwardenDate(plain.value(QStringLiteral("deletionDate")));
        info.expirationDate = parseBitwardenDate(plain.value(QStringLiteral("expirationDate")));
        const auto maxAccess = plain.value(QStringLiteral("maxAccessCount"));
        info.maxAccessCount = maxAccess.isDouble() ? maxAccess.toInt() : -1;
        info.accessCount = plain.value(QStringLiteral("accessCount")).toInt(0);
        info.hasPassword = !plain.value(QStringLiteral("password")).toString().isEmpty()
                            || plain.value(QStringLiteral("authType")).toInt(0) == 1;
        info.sendPassword.clear();
        info.disabled = plain.value(QStringLiteral("disabled")).toBool();
        info.hideEmail = plain.value(QStringLiteral("hideEmail")).toBool();
        sends->append(info);
    }
    return true;
}

bool BitwardenStorageBackend::saveSend(StorageSendInfo* send, QString* error)
{
    if (!checkWritable(error)) {
        return false;
    }
    if (!send) {
        return setError(error, tr("Invalid Send."));
    }
    if (send->name.trimmed().isEmpty()) {
        return setError(error, tr("A Send name is required."));
    }
    const auto userKey = m_client->session().userKey;
    QString opError;

    const QString existingId = send->id;
    SendState existing;
    bool isNew = existingId.isEmpty() || !m_sends.contains(existingId);
    if (!isNew) {
        existing = m_sends.value(existingId);
    }

    QByteArray material = existing.material;
    QByteArray sendKey = existing.key;
    bool legacyDirectKey = false;
    if (material.size() == 16) {
        sendKey = deriveSendKey(material);
    } else if (!isNew && sendKey.size() == 64) {
        // Preserve the direct key used by early versions of this backend so
        // existing file Sends are not invalidated.
        legacyDirectKey = true;
    } else {
        material = BitwardenCrypto::randomBytes(16);
        if (material.size() != 16) {
            return setError(error, tr("Unable to decrypt the Bitwarden Send key."));
        }
        sendKey = deriveSendKey(material);
    }

    int type = existing.plain.value(QStringLiteral("type")).toInt(-1);
    if (type < 0) {
        const bool hasFile = !send->fileData.isEmpty() || !send->filePath.isEmpty();
        type = hasFile ? 1 : 0;
    }
    const int authType = existing.plain.value(QStringLiteral("authType")).toInt(0);

    QJsonObject plain;
    plain.insert(QStringLiteral("type"), type);
    plain.insert(QStringLiteral("authType"), authType);
    plain.insert(QStringLiteral("name"), send->name);
    plain.insert(QStringLiteral("notes"), send->notes);
    plain.insert(QStringLiteral("disabled"), send->disabled);
    plain.insert(QStringLiteral("hideEmail"), send->hideEmail);
    plain.insert(QStringLiteral("maxAccessCount"),
                 send->maxAccessCount >= 0 ? QJsonValue(send->maxAccessCount) : QJsonValue(QJsonValue::Null));
    plain.insert(QStringLiteral("expirationDate"),
                 send->expirationDate.isValid() ? QJsonValue(isoDate(send->expirationDate)) : QJsonValue(QJsonValue::Null));
    auto deletionDate = send->deletionDate;
    if (!deletionDate.isValid()) {
        deletionDate = QDateTime::currentDateTimeUtc().addDays(30);
    }
    const auto now = QDateTime::currentDateTimeUtc();
    const auto maxDeletion = now.addDays(31);
    if (deletionDate > maxDeletion) {
        deletionDate = maxDeletion;
    }
    if (deletionDate < now) {
        deletionDate = now.addSecs(300);
    }
    plain.insert(QStringLiteral("deletionDate"), isoDate(deletionDate));
    QString passwordHash = existing.plain.value(QStringLiteral("password")).toString();
    if (!send->sendPassword.isEmpty()) {
        if (!legacyDirectKey && material.size() == 16) {
            passwordHash = QString::fromLatin1(deriveSendPasswordHash(send->sendPassword, material));
        }
        if (passwordHash.isEmpty()) {
            return setError(error, tr("Unable to encrypt the Bitwarden Send key."));
        }
    }
    plain.insert(QStringLiteral("password"), passwordHash);
    plain.insert(QStringLiteral("accessCount"), existing.plain.value(QStringLiteral("accessCount")).toInt(0));

    QString fileName;
    if (type == 0) {
        QJsonObject text;
        text.insert(QStringLiteral("text"), send->text);
        text.insert(QStringLiteral("hidden"), false);
        plain.insert(QStringLiteral("text"), text);
        plain.insert(QStringLiteral("file"), QJsonValue::Null);
    } else {
        fileName = existing.plain.value(QStringLiteral("file")).toObject().value(QStringLiteral("fileName")).toString();
        if (fileName.isEmpty()) {
            fileName = send->filePath.isEmpty() ? QStringLiteral("file") : QFileInfo(send->filePath).fileName();
        }
        plain.insert(QStringLiteral("text"), QJsonValue::Null);
        plain.insert(QStringLiteral("file"),
                     QJsonObject{{QStringLiteral("fileName"), fileName},
                                 {QStringLiteral("id"), existing.plain.value(QStringLiteral("file")).toObject().value(QStringLiteral("id")).toString()}});
    }

    // Build server SendData (camelCase, encrypted)
    if (send->expirationDate.isValid() && send->expirationDate <= now) {
        return setError(error, tr("The Send expiration date must be in the future."));
    }
    QJsonObject data;
    data.insert(QStringLiteral("type"), type);
    data.insert(QStringLiteral("authType"), authType);
    auto setEnc = [&](const QString& key, const QString& value, bool nullable) -> bool {
        if (value.isEmpty()) {
            if (nullable) {
                data.insert(key, QJsonValue(QJsonValue::Null));
                return true;
            }
            return setError(error, tr("A required Send field is empty."));
        }
        // Send name and notes are encrypted with the Send key, not the user key.
        const auto enc = BitwardenCrypto::encryptString(value, sendKey, &opError);
        if (enc.isEmpty()) {
            return setError(error, opError);
        }
        data.insert(key, enc);
        return true;
    };
    if (!setEnc(QStringLiteral("name"), send->name, false)) {
        return false;
    }
    if (!setEnc(QStringLiteral("notes"), send->notes, true)) {
        return false;
    }
    if (legacyDirectKey) {
        // Keep early-backend Sends readable by storing the direct key as before.
        const auto encKey = BitwardenCrypto::encryptString(QString::fromLatin1(sendKey.toBase64()), userKey, &opError);
        if (encKey.isEmpty()) {
            return setError(error, opError);
        }
        data.insert(QStringLiteral("key"), encKey);
    } else {
        // Official format: raw 16-byte key material encrypted as an EncString.
        const auto encKey = BitwardenCrypto::encryptBytes(material, userKey, &opError);
        if (encKey.isEmpty()) {
            return setError(error, opError.isEmpty() ? tr("Unable to encrypt the Bitwarden Send key.") : opError);
        }
        data.insert(QStringLiteral("key"), QString::fromLatin1(encKey));
    }
    data.insert(QStringLiteral("authType"), passwordHash.isEmpty() ? 0 : 1);
    data.insert(QStringLiteral("password"),
                passwordHash.isEmpty() ? QJsonValue(QJsonValue::Null) : QJsonValue(passwordHash));
    data.insert(QStringLiteral("deletionDate"), isoDate(deletionDate));
    data.insert(QStringLiteral("expirationDate"),
                send->expirationDate.isValid() ? QJsonValue(isoDate(send->expirationDate)) : QJsonValue(QJsonValue::Null));
    data.insert(QStringLiteral("maxAccessCount"),
                send->maxAccessCount >= 0 ? QJsonValue(send->maxAccessCount) : QJsonValue(QJsonValue::Null));
    data.insert(QStringLiteral("disabled"), send->disabled);
    data.insert(QStringLiteral("hideEmail"), send->hideEmail);

    QByteArray fileBlob;
    if (type == 0) {
        data.insert(QStringLiteral("text"),
                    QJsonObject{{QStringLiteral("text"), BitwardenCrypto::encryptString(send->text, sendKey, &opError)},
                                {QStringLiteral("hidden"), false}});
        data.insert(QStringLiteral("file"), QJsonValue(QJsonValue::Null));
    } else {
        const auto encFileName = BitwardenCrypto::encryptString(fileName, sendKey, &opError);
        if (encFileName.isEmpty()) {
            return setError(error, opError);
        }
        data.insert(QStringLiteral("text"), QJsonValue(QJsonValue::Null));
        data.insert(QStringLiteral("file"),
                    QJsonObject{{QStringLiteral("fileName"), encFileName}});
    }

    if (isNew && type == 1) {
        QByteArray fileData = send->fileData;
        if (fileData.isEmpty() && !send->filePath.isEmpty()) {
            QFile f(send->filePath);
            if (!f.open(QIODevice::ReadOnly)) {
                return setError(error, tr("Unable to read Send file: %1").arg(f.errorString()));
            }
            fileData = f.readAll();
        }
        if (fileData.isEmpty()) {
            return setError(error, tr("A file Send requires file data."));
        }
        fileBlob = BitwardenCrypto::encryptArray(fileData, sendKey, &opError);
        if (fileBlob.isEmpty()) {
            return setError(error, opError);
        }
        data.insert(QStringLiteral("fileLength"), fileBlob.size());
    }

    QJsonObject resp;
    if (isNew) {
        if (!m_client->createSend(data, fileBlob, &resp, &opError)) {
            return setError(error, opError.isEmpty() ? tr("Unable to create the Bitwarden Send.") : opError);
        }
    } else {
        if (!m_client->updateSend(existingId, data, &resp, &opError)) {
            return setError(error, opError.isEmpty() ? tr("Unable to update the Bitwarden Send.") : opError);
        }
    }

    QString newId = resp.value(QStringLiteral("id")).toString();
    if (newId.isEmpty()) {
        newId = existingId;
    }
    if (newId.isEmpty()) {
        return setError(error, tr("The server did not return a Send id."));
    }
    send->id = newId;
    send->deletionDate = deletionDate;
    if (type == 1) {
        send->filePath = fileName;
    }
    const auto fileObj = resp.value(QStringLiteral("file")).toObject();
    if (fileObj.contains(QStringLiteral("size"))) {
        plain.insert(QStringLiteral("file"),
                     QJsonObject{{QStringLiteral("id"), fileObj.value(QStringLiteral("id")).toString()},
                                 {QStringLiteral("fileName"), fileName},
                                 {QStringLiteral("size"), fileObj.value(QStringLiteral("size")).toVariant().toString()}});
    }
    SendState state;
    state.id = newId;
    state.key = sendKey;
    state.material = material;
    state.plain = plain;
    m_sends.insert(newId, state);
    return true;
}

bool BitwardenStorageBackend::deleteSend(const QString& sendId, QString* error)
{
    if (!checkWritable(error)) {
        return false;
    }
    if (sendId.isEmpty()) {
        return setError(error, tr("No Send id was provided."));
    }
    QString opError;
    if (!m_client->deleteSend(sendId, &opError)) {
        return setError(error, opError.isEmpty() ? tr("Unable to delete the Bitwarden Send.") : opError);
    }
    m_sends.remove(sendId);
    return true;
}
