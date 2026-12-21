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

#include "storage/BitwardenApiClient.h"

#include "core/Config.h"
#include "crypto/CryptoHash.h"
#include "crypto/SymmetricCipher.h"
#include "crypto/kdf/Argon2Kdf.h"

#include <botan/auto_rng.h>
#include <botan/kdf.h>
#include <botan/pkcs8.h>
#include <botan/pubkey.h>
#include <botan/pwdhash.h>
#include <botan/x509_key.h>

#include <QCoreApplication>
#include <QEventLoop>
#include <QHttpMultiPart>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QTimer>
#include <QUrlQuery>
#include <QUuid>

namespace
{
    constexpr int EncTypeAes256CbcHmac = 2;
    constexpr int AttachEncTypeRsa2048OaepSha256HmacSha256 = 7;

    template <typename Alloc>
    QByteArray toBotanBytes(const std::vector<uint8_t, Alloc>& vec)
    {
        return QByteArray(reinterpret_cast<const char*>(vec.data()), static_cast<int>(vec.size()));
    }

    QByteArray hmacSha256(const QByteArray& key, const QByteArray& data)
    {
        CryptoHash hash(CryptoHash::Sha256, true);
        hash.setKey(key);
        hash.addData(data);
        return hash.result();
    }

    QByteArray encryptAesCbc(const QByteArray& plaintext, const QByteArray& key, const QByteArray& iv, QString* error)
    {
        // KeePassXC's SymmetricCipher wraps Botan's CBC mode with PKCS#7 padding,
        // which is applied/finalized by finish().
        SymmetricCipher cipher;
        if (!cipher.init(SymmetricCipher::Aes256_CBC, SymmetricCipher::Encrypt, key, iv)) {
            if (error) {
                *error = QCoreApplication::translate("BitwardenCrypto", "Unable to initialize AES-256-CBC encryption");
            }
            return {};
        }
        QByteArray data = plaintext;
        if (!cipher.finish(data)) {
            if (error) {
                *error = QCoreApplication::translate("BitwardenCrypto", "Unable to encrypt data with AES-256-CBC");
            }
            return {};
        }
        return data;
    }

    QByteArray decryptAesCbc(const QByteArray& ciphertext, const QByteArray& key, const QByteArray& iv, QString* error)
    {
        if (ciphertext.isEmpty() || (ciphertext.size() % 16) != 0) {
            if (error) {
                *error = QCoreApplication::translate("BitwardenCrypto", "Invalid AES-256-CBC ciphertext length");
            }
            return {};
        }
        SymmetricCipher cipher;
        if (!cipher.init(SymmetricCipher::Aes256_CBC, SymmetricCipher::Decrypt, key, iv)) {
            if (error) {
                *error = QCoreApplication::translate("BitwardenCrypto", "Unable to initialize AES-256-CBC decryption");
            }
            return {};
        }
        QByteArray data = ciphertext;
        if (!cipher.finish(data)) {
            if (error) {
                *error = QCoreApplication::translate("BitwardenCrypto", "Unable to decrypt data with AES-256-CBC");
            }
            return {};
        }
        return data;
    }

    void splitSymmetricKey(const QByteArray& key, QByteArray* encKey, QByteArray* macKey)
    {
        *encKey = key.left(32);
        *macKey = key.mid(32, 32);
    }

    QUrl endpointUrl(const QString& base, const QString& path)
    {
        QString b = base;
        while (b.endsWith('/')) {
            b.chop(1);
        }
        QString p = path;
        if (!p.startsWith('/')) {
            p.prepend('/');
        }
        return QUrl(b + p);
    }

    // QUrlQuery::toString(QUrl::FullyEncoded) leaves '+' unencoded, which
    // x-www-form-urlencoded servers decode as a space (breaking base64
    // master password hashes). Encode every form item explicitly.
    QByteArray encodeForm(const QUrlQuery& query)
    {
        QByteArray out;
        const auto items = query.queryItems(QUrl::FullyDecoded);
        for (const auto& item : items) {
            if (!out.isEmpty()) {
                out.append('&');
            }
            out.append(QUrl::toPercentEncoding(item.first));
            out.append('=');
            out.append(QUrl::toPercentEncoding(item.second));
        }
        return out;
    }

    QString persistentDeviceId()
    {
        const QString stored = config()->get(Config::Bitwarden_DeviceId).toString().trimmed();
        const QUuid parsed = QUuid::fromString(stored);
        if (!parsed.isNull()) {
            const QString normalized = parsed.toString(QUuid::WithoutBraces).toLower();
            if (normalized != stored) {
                config()->set(Config::Bitwarden_DeviceId, normalized);
                config()->sync();
            }
            return normalized;
        }
        const QString generated = QUuid::createUuid().toString(QUuid::WithoutBraces).toLower();
        config()->set(Config::Bitwarden_DeviceId, generated);
        config()->sync();
        return generated;
    }

    QString resolveDeviceId(const QString& explicitDeviceId)
    {
        const QString trimmed = explicitDeviceId.trimmed();
        if (!trimmed.isEmpty()) {
            return trimmed;
        }
        return persistentDeviceId();
    }

    QString platformDeviceType()
    {
#if defined(Q_OS_WIN)
        return QStringLiteral("6");
#elif defined(Q_OS_MACOS)
        return QStringLiteral("7");
#else
        return QStringLiteral("8");
#endif
    }

    void applyClientHeaders(QNetworkRequest& request)
    {
        // ponytail: advertises a v1-compatible Bitwarden semver (>=2024.12.0 for SSH keys,
        // <2026.10.1 until v2 encryption is implemented) required by Vaultwarden/Bitwarden.
        request.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral("KeePassXC"));
        request.setRawHeader("Accept", "application/json");
        request.setRawHeader("Bitwarden-Client-Name", "desktop");
        request.setRawHeader("Bitwarden-Client-Version", "2026.4.0");
        request.setRawHeader("Device-Type", platformDeviceType().toLatin1());
    }
} // namespace

// ============================================================================
// BitwardenCrypto
// ============================================================================

QByteArray BitwardenCrypto::randomBytes(int size)
{
    Botan::AutoSeeded_RNG rng;
    auto vec = rng.random_vec(static_cast<size_t>(size));
    return toBotanBytes(vec);
}

QByteArray BitwardenCrypto::deriveMasterKey(const QString& password,
                                            const QString& email,
                                            const BitwardenKdfInfo& kdf,
                                            QString* error)
{
    QByteArray masterKey(32, '\0');
    const QByteArray salt = email.trimmed().toLower().toUtf8();
    const QByteArray pw = password.toUtf8();

    try {
        if (kdf.type == 0) {
            if (kdf.iterations <= 0) {
                if (error) {
                    *error = QCoreApplication::translate("BitwardenCrypto", "Invalid KDF iterations");
                }
                return {};
            }
            auto family = Botan::PasswordHashFamily::create_or_throw("PBKDF2(SHA-256)");
            auto hash = family->from_params(static_cast<size_t>(kdf.iterations));
            hash->derive_key(reinterpret_cast<uint8_t*>(masterKey.data()),
                             masterKey.size(),
                             pw.constData(),
                             pw.size(),
                             reinterpret_cast<const uint8_t*>(salt.constData()),
                             salt.size());
        } else if (kdf.type == 1) {
            CryptoHash saltHash(CryptoHash::Sha256);
            saltHash.addData(salt);
            const QByteArray hashedSalt = saltHash.result();

            Argon2Kdf argon2(Argon2Kdf::Type::Argon2id);
            argon2.setSeed(hashedSalt);
            argon2.setRounds(kdf.iterations);
            argon2.setMemory(kdf.memory * 1024); // MiB -> KiB
            argon2.setParallelism(kdf.parallelism);
            if (!argon2.transform(pw, masterKey)) {
                if (error) {
                    *error = QCoreApplication::translate("BitwardenCrypto", "Argon2 key derivation failed");
                }
                return {};
            }
        } else {
            if (error) {
                *error = QCoreApplication::translate("BitwardenCrypto", "Unsupported KDF type: %1").arg(kdf.type);
            }
            return {};
        }
    } catch (const std::exception& e) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Key derivation failed: %1").arg(QString::fromUtf8(e.what()));
        }
        return {};
    }
    return masterKey;
}

QByteArray BitwardenCrypto::hashMasterPassword(const QByteArray& masterKey, const QString& password, QString* error)
{
    try {
        auto family = Botan::PasswordHashFamily::create_or_throw("PBKDF2(SHA-256)");
        auto hash = family->from_params(1);
        const QByteArray salt = password.toUtf8();
        QByteArray out(32, '\0');
        hash->derive_key(reinterpret_cast<uint8_t*>(out.data()),
                         out.size(),
                         masterKey.constData(),
                         masterKey.size(),
                         reinterpret_cast<const uint8_t*>(salt.constData()),
                         salt.size());
        return out;
    } catch (const std::exception& e) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Master password hashing failed: %1").arg(QString::fromUtf8(e.what()));
        }
        return {};
    }
}

QByteArray BitwardenCrypto::stretchMasterKey(const QByteArray& masterKey, QString* error)
{
    if (masterKey.size() != 32) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Invalid master key size");
        }
        return {};
    }
    // HKDF-Expand(SHA-256) with 32-byte output: T(1) = HMAC(PRK, info || 0x01).
    const QByteArray enc = hmacSha256(masterKey, QByteArrayLiteral("enc") + char(1));
    const QByteArray mac = hmacSha256(masterKey, QByteArrayLiteral("mac") + char(1));
    if (enc.size() != 32 || mac.size() != 32) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Key stretching failed");
        }
        return {};
    }
    return enc + mac;
}

QByteArray BitwardenCrypto::normalizeSymmetricKey(const QByteArray& raw)
{
    if (raw.size() == 64) {
        return raw;
    }
    if (raw.size() == 32) {
        // Legacy 32-byte key: derive the MAC half from it.
        try {
            const QByteArray mac = hmacSha256(raw, QByteArrayLiteral("mac") + char(1));
            return raw + mac;
        } catch (const std::exception&) {
            return {};
        }
    }
    // Some fields store the key base64-encoded inside the encrypted payload.
    const QByteArray trimmed = raw.trimmed();
    if (trimmed.size() >= 40 && trimmed.size() <= 100) {
        const QByteArray decoded = QByteArray::fromBase64(trimmed);
        if (decoded.size() == 64 || decoded.size() == 32) {
            return normalizeSymmetricKey(decoded);
        }
    }
    return {};
}

QString BitwardenCrypto::encryptString(const QString& plaintext, const QByteArray& key, QString* error)
{
    if (key.size() != 64) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Invalid encryption key size");
        }
        return {};
    }
    QByteArray encKey;
    QByteArray macKey;
    splitSymmetricKey(key, &encKey, &macKey);
    const QByteArray iv = randomBytes(16);
    const QByteArray ct = encryptAesCbc(plaintext.toUtf8(), encKey, iv, error);
    if (ct.isEmpty() && !plaintext.isEmpty()) {
        return {};
    }
    QByteArray macData = iv + ct;
    const QByteArray mac = hmacSha256(macKey, macData);
    return QStringLiteral("%1.%2|%3|%4")
        .arg(EncTypeAes256CbcHmac)
        .arg(QString::fromLatin1(iv.toBase64()),
             QString::fromLatin1(ct.toBase64()),
             QString::fromLatin1(mac.toBase64()));
}

QByteArray BitwardenCrypto::encryptBytes(const QByteArray& data, const QByteArray& key, QString* error)
{
    if (key.size() != 64) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Invalid encryption key size");
        }
        return {};
    }
    QByteArray encKey;
    QByteArray macKey;
    splitSymmetricKey(key, &encKey, &macKey);
    const QByteArray iv = randomBytes(16);
    const QByteArray ct = encryptAesCbc(data, encKey, iv, error);
    if (ct.isEmpty() && !data.isEmpty()) {
        return {};
    }
    const QByteArray mac = hmacSha256(macKey, iv + ct);
    return QStringLiteral("%1.%2|%3|%4")
        .arg(EncTypeAes256CbcHmac)
        .arg(QString::fromLatin1(iv.toBase64()),
             QString::fromLatin1(ct.toBase64()),
             QString::fromLatin1(mac.toBase64()))
        .toLatin1();
}

QByteArray BitwardenCrypto::deriveSendKey(const QByteArray& material, QString* error)
{
    if (material.isEmpty()) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Invalid Send key material");
        }
        return {};
    }
    // HKDF-SHA256 with salt "bitwarden-send" and info "send" (64-byte output),
    // matching Bitwarden clients' deriveKeyFromMaterial(material, "bitwarden-send", "send").
    try {
        const QByteArray prk = hmacSha256(QByteArrayLiteral("bitwarden-send"), material);
        const QByteArray info = QByteArrayLiteral("send");
        const QByteArray t1 = hmacSha256(prk, info + char(1));
        const QByteArray t2 = hmacSha256(prk, t1 + info + char(2));
        if (t1.size() != 32 || t2.size() != 32) {
            if (error) {
                *error = QCoreApplication::translate("BitwardenCrypto", "Send key derivation failed");
            }
            return {};
        }
        return t1 + t2;
    } catch (const std::exception& e) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Send key derivation failed: %1")
                         .arg(QString::fromUtf8(e.what()));
        }
        return {};
    }
}

QByteArray BitwardenCrypto::decryptToBytes(const QString& encString, const QByteArray& key, QString* error)
{
    if (encString.isEmpty()) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Empty encrypted string");
        }
        return {};
    }
    if (key.size() != 64) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Invalid encryption key size");
        }
        return {};
    }
    const auto dot = encString.indexOf('.');
    if (dot <= 0) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Invalid encrypted string format");
        }
        return {};
    }
    const int encType = encString.left(dot).toInt();
    const auto parts = encString.mid(dot + 1).split('|');
    if (parts.size() < 3) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Invalid encrypted string format");
        }
        return {};
    }
    const QByteArray iv = QByteArray::fromBase64(parts[0].toLatin1());
    const QByteArray ct = QByteArray::fromBase64(parts[1].toLatin1());
    const QByteArray mac = QByteArray::fromBase64(parts[2].toLatin1());

    if (encType == AttachEncTypeRsa2048OaepSha256HmacSha256) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Unsupported encrypted string type: %1").arg(encType);
        }
        return {};
    }
    if (encType != EncTypeAes256CbcHmac && encType != 0) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Unsupported encrypted string type: %1").arg(encType);
        }
        return {};
    }

    QByteArray encKey;
    QByteArray macKey;
    splitSymmetricKey(key, &encKey, &macKey);
    if (encType == EncTypeAes256CbcHmac) {
        const QByteArray expected = hmacSha256(macKey, iv + ct);
        if (expected != mac) {
            if (error) {
                *error = QCoreApplication::translate("BitwardenCrypto", "MAC verification failed for encrypted string");
            }
            return {};
        }
    }
    return decryptAesCbc(ct, encKey, iv, error);
}

QString BitwardenCrypto::decryptString(const QString& encString, const QByteArray& key, QString* error)
{
    return QString::fromUtf8(decryptToBytes(encString, key, error));
}

QByteArray BitwardenCrypto::encryptArray(const QByteArray& data, const QByteArray& key, QString* error)
{
    if (key.size() != 64) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Invalid encryption key size");
        }
        return {};
    }
    QByteArray encKey;
    QByteArray macKey;
    splitSymmetricKey(key, &encKey, &macKey);
    const QByteArray iv = randomBytes(16);
    const QByteArray ct = encryptAesCbc(data, encKey, iv, error);
    if (ct.isEmpty() && !data.isEmpty()) {
        return {};
    }
    const QByteArray mac = hmacSha256(macKey, iv + ct);

    QByteArray out;
    out.reserve(1 + iv.size() + mac.size() + ct.size());
    out.append(static_cast<char>(EncTypeAes256CbcHmac));
    out.append(iv);
    out.append(mac);
    out.append(ct);
    return out;
}

QByteArray BitwardenCrypto::decryptArray(const QByteArray& data, const QByteArray& key, QString* error)
{
    if (key.size() != 64) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Invalid encryption key size");
        }
        return {};
    }
    if (data.size() < 1 + 16 + 32) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Encrypted attachment is too short");
        }
        return {};
    }
    const int encType = static_cast<unsigned char>(data.at(0));
    if (encType != EncTypeAes256CbcHmac && encType != 0) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Unsupported encrypted attachment type: %1").arg(encType);
        }
        return {};
    }
    const QByteArray iv = data.mid(1, 16);
    const QByteArray mac = data.mid(17, 32);
    const QByteArray ct = data.mid(49);

    QByteArray encKey;
    QByteArray macKey;
    splitSymmetricKey(key, &encKey, &macKey);
    if (encType == EncTypeAes256CbcHmac) {
        const QByteArray expected = hmacSha256(macKey, iv + ct);
        if (expected != mac) {
            if (error) {
                *error = QCoreApplication::translate("BitwardenCrypto", "MAC verification failed for encrypted attachment");
            }
            return {};
        }
    }
    return decryptAesCbc(ct, encKey, iv, error);
}

QByteArray BitwardenCrypto::rsaDecrypt(const QString& encString, const QByteArray& privateKeyDer, QString* error)
{
    if (!encString.startsWith("4.")) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "Unsupported RSA encrypted string type");
        }
        return {};
    }
    QByteArray der = privateKeyDer;
    if (der.contains("-----BEGIN")) {
        const auto lines = der.split('\n');
        QByteArray b64;
        for (const auto& line : lines) {
            const QByteArray t = line.trimmed();
            if (t.isEmpty() || t.startsWith("-----")) {
                continue;
            }
            b64.append(t);
        }
        der = QByteArray::fromBase64(b64);
    }
    try {
        const QByteArray ct = QByteArray::fromBase64(encString.mid(2).toLatin1());
        Botan::AutoSeeded_RNG rng;
        auto key = Botan::PKCS8::load_key(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(der.constData()),
                                                                 der.size()));
        if (!key) {
            if (error) {
                *error = QCoreApplication::translate("BitwardenCrypto", "Unable to load RSA private key");
            }
            return {};
        }
        Botan::PK_Decryptor_EME decryptor(*key, rng, "EME-OAEP(SHA-1)");
        const auto plain = decryptor.decrypt(std::vector<uint8_t>(ct.begin(), ct.end()));
        return toBotanBytes(plain);
    } catch (const std::exception& e) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "RSA decryption failed: %1").arg(QString::fromUtf8(e.what()));
        }
        return {};
    }
}

QString BitwardenCrypto::rsaEncrypt(const QByteArray& data, const QByteArray& publicKeyDer, QString* error)
{
    try {
        Botan::AutoSeeded_RNG rng;
        auto key = Botan::X509::load_key(
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(publicKeyDer.constData()), publicKeyDer.size()));
        if (!key) {
            if (error) {
                *error = QCoreApplication::translate("BitwardenCrypto", "Unable to load RSA public key");
            }
            return {};
        }
        Botan::PK_Encryptor_EME encryptor(*key, rng, "EME-OAEP(SHA-1)");
        const auto ct = encryptor.encrypt(std::vector<uint8_t>(data.begin(), data.end()), rng);
        return QStringLiteral("4.") + QString::fromLatin1(toBotanBytes(ct).toBase64());
    } catch (const std::exception& e) {
        if (error) {
            *error = QCoreApplication::translate("BitwardenCrypto", "RSA encryption failed: %1").arg(QString::fromUtf8(e.what()));
        }
        return {};
    }
}

// ============================================================================
// BitwardenApiClient
// ============================================================================

BitwardenApiClient::BitwardenApiClient(QObject* parent)
    : QObject(parent)
{
    m_manager.setRedirectPolicy(QNetworkRequest::NoLessSafeRedirectPolicy);
}

BitwardenApiClient::~BitwardenApiClient() = default;

QString BitwardenApiClient::normalizeServerUrl(const QString& raw)
{
    QString s = raw.trimmed();
    if (s.isEmpty()) {
        return QString::fromLatin1(DefaultCloudUrl);
    }
    if (!s.contains(QStringLiteral("://"))) {
        s.prepend(QStringLiteral("https://"));
    }
    while (s.endsWith('/')) {
        s.chop(1);
    }
    if (s.endsWith(QStringLiteral("/api"), Qt::CaseInsensitive)) {
        s.chop(4);
    } else if (s.endsWith(QStringLiteral("/identity"), Qt::CaseInsensitive)) {
        s.chop(9);
    }
    while (s.endsWith('/')) {
        s.chop(1);
    }
    return s;
}

bool BitwardenApiClient::isOfficialCloud(const QUrl& url)
{
    const QString host = url.host().toLower();
    return host == QStringLiteral("bitwarden.com") || host.endsWith(QStringLiteral(".bitwarden.com"))
           || host == QStringLiteral("bitwarden.eu") || host.endsWith(QStringLiteral(".bitwarden.eu"));
}

void BitwardenApiClient::setIgnoreSslErrors(bool ignore)
{
    m_ignoreSslErrors = ignore;
}

bool BitwardenApiClient::configure(const StorageBackendConfig& config, QString* error)
{
    QString raw;
    if (config.serverUrl.isValid() && !config.serverUrl.toString().isEmpty()) {
        raw = config.serverUrl.toString();
    } else if (config.location.trimmed().contains(QStringLiteral("://"))) {
        raw = config.location;
    } else if (!config.selfHosted) {
        raw = QString::fromLatin1(DefaultCloudUrl);
    } else {
        raw = config.location;
    }
    if (raw.trimmed().isEmpty() && !config.selfHosted) {
        raw = QString::fromLatin1(DefaultCloudUrl);
    }
    const QString normalized = normalizeServerUrl(raw);
    const QUrl vault(normalized);
    if (!vault.isValid() || vault.host().isEmpty()
        || (vault.scheme() != QStringLiteral("http") && vault.scheme() != QStringLiteral("https"))) {
        if (error) {
            *error = tr("Invalid Bitwarden server URL: %1").arg(raw);
        }
        return false;
    }
    m_ignoreSslErrors = config.ignoreSslErrors;
    m_vaultUrl = vault;
    m_apiUrl = QUrl();
    m_identityUrl = QUrl();
    return discoverEndpoints(error);
}

bool BitwardenApiClient::discoverEndpoints(QString* error)
{
    // Official cloud (and most self-hosted servers) expose /api/config with
    // the canonical API and identity endpoints.
    const QUrl configUrl = endpointUrl(m_vaultUrl.toString(), QStringLiteral("/api/config"));
    Response r = perform(QByteArrayLiteral("GET"), configUrl, {}, {}, false, 8000);
    if (r.status == 200 && !r.json.isEmpty()) {
        const QJsonObject env = r.json.value(QStringLiteral("environment")).toObject();
        const QUrl api(env.value(QStringLiteral("api")).toString());
        const QUrl identity(env.value(QStringLiteral("identity")).toString());
        QUrl vault(env.value(QStringLiteral("vault")).toString());
        if (api.isValid() && !api.host().isEmpty() && identity.isValid() && !identity.host().isEmpty()) {
            m_apiUrl = api;
            m_identityUrl = identity;
            if (vault.isValid() && !vault.host().isEmpty()) {
                m_vaultUrl = vault;
            }
            return true;
        }
    }

    // Fallback: derive endpoints from the vault URL.
    const QString host = m_vaultUrl.host().toLower();
    if (host == QStringLiteral("vault.bitwarden.com") || host == QStringLiteral("bitwarden.com")
        || host == QStringLiteral("www.bitwarden.com")) {
        m_apiUrl = QUrl(QStringLiteral("https://api.bitwarden.com"));
        m_identityUrl = QUrl(QStringLiteral("https://identity.bitwarden.com"));
        return true;
    }
    if (host == QStringLiteral("vault.bitwarden.eu") || host == QStringLiteral("bitwarden.eu")
        || host == QStringLiteral("www.bitwarden.eu")) {
        m_apiUrl = QUrl(QStringLiteral("https://api.bitwarden.eu"));
        m_identityUrl = QUrl(QStringLiteral("https://identity.bitwarden.eu"));
        return true;
    }
    if (host.startsWith(QStringLiteral("api."))) {
        const QString region = host.mid(4);
        m_apiUrl = m_vaultUrl;
        m_vaultUrl = QUrl(QStringLiteral("%1://vault.%2").arg(m_vaultUrl.scheme(), region));
        m_identityUrl = QUrl(QStringLiteral("%1://identity.%2").arg(m_vaultUrl.scheme(), region));
        return true;
    }
    if (host.startsWith(QStringLiteral("identity."))) {
        const QString region = host.mid(9);
        m_identityUrl = m_vaultUrl;
        m_vaultUrl = QUrl(QStringLiteral("%1://vault.%2").arg(m_vaultUrl.scheme(), region));
        m_apiUrl = QUrl(QStringLiteral("%1://api.%2").arg(m_vaultUrl.scheme(), region));
        return true;
    }
    if (host.startsWith(QStringLiteral("vault."))) {
        const QString region = host.mid(6);
        m_apiUrl = QUrl(QStringLiteral("%1://api.%2").arg(m_vaultUrl.scheme(), region));
        m_identityUrl = QUrl(QStringLiteral("%1://identity.%2").arg(m_vaultUrl.scheme(), region));
        return true;
    }

    // Self-hosted: <base>/api and <base>/identity
    QString base = m_vaultUrl.toString();
    while (base.endsWith('/')) {
        base.chop(1);
    }
    m_apiUrl = QUrl(base + QStringLiteral("/api"));
    m_identityUrl = QUrl(base + QStringLiteral("/identity"));
    Q_UNUSED(error);
    return true;
}

QUrl BitwardenApiClient::vaultUrl() const
{
    return m_vaultUrl;
}

QUrl BitwardenApiClient::apiUrl() const
{
    return m_apiUrl;
}

QUrl BitwardenApiClient::identityUrl() const
{
    return m_identityUrl;
}

const BitwardenSession& BitwardenApiClient::session() const
{
    return m_session;
}

BitwardenSession& BitwardenApiClient::session()
{
    return m_session;
}

void BitwardenApiClient::clearSession()
{
    m_session = BitwardenSession();
    m_twoFactorRequired = false;
    m_twoFactorProviders = QJsonObject();
    m_lastHttpError.clear();
}

bool BitwardenApiClient::hasSession() const
{
    return m_session.isValid();
}

bool BitwardenApiClient::twoFactorRequired() const
{
    return m_twoFactorRequired;
}

QJsonObject BitwardenApiClient::twoFactorProviders() const
{
    return m_twoFactorProviders;
}

QString BitwardenApiClient::lastHttpError() const
{
    return m_lastHttpError;
}

// ----------------------------------------------------------------------------
// HTTP plumbing
// ----------------------------------------------------------------------------

QUrl BitwardenApiClient::apiUrlFor(const QString& path) const
{
    const QString base = (m_apiUrl.isValid() && !m_apiUrl.host().isEmpty()) ? m_apiUrl.toString() : m_vaultUrl.toString();
    return endpointUrl(base, path);
}

QString BitwardenApiClient::errorMessageFrom(const Response& response) const
{
    if (!response.networkError.isEmpty()) {
        return response.networkError;
    }
    QString message;
    if (!response.json.isEmpty()) {
        const QJsonObject obj = response.json;
        message = obj.value(QStringLiteral("Message")).toString();
        if (message.isEmpty()) {
            message = obj.value(QStringLiteral("error_description")).toString();
        }
        if (message.isEmpty()) {
            message = obj.value(QStringLiteral("error")).toString();
        }
        if (message.isEmpty()) {
            const auto errors = obj.value(QStringLiteral("Errors")).toArray();
            if (!errors.isEmpty()) {
                message = errors.first().toObject().value(QStringLiteral("Message")).toString();
            }
        }
    }
    if (message.isEmpty() && !response.body.isEmpty()) {
        message = QString::fromUtf8(response.body.left(200)).trimmed();
    }
    if (message.isEmpty()) {
        message = tr("HTTP %1").arg(response.status);
    } else if (response.status > 0) {
        message = tr("HTTP %1: %2").arg(response.status).arg(message);
    }
    return message;
}

BitwardenApiClient::Response BitwardenApiClient::perform(const QByteArray& method,
                                                          const QUrl& url,
                                                          const QByteArray& body,
                                                          const QByteArray& contentType,
                                                          bool authenticate,
                                                          int timeoutMs,
                                                          const QString& rawFileName)
{
    Response response;
    if (!url.isValid()) {
        response.networkError = tr("Invalid URL");
        return response;
    }

    QNetworkRequest request(url);
    request.setTransferTimeout(timeoutMs);
    applyClientHeaders(request);
    if (!contentType.isEmpty()) {
        request.setHeader(QNetworkRequest::ContentTypeHeader, QString::fromLatin1(contentType));
    }
    if (authenticate && !m_session.accessToken.isEmpty()) {
        request.setRawHeader("Authorization",
                             QByteArray(m_session.tokenType.toLatin1() + ' ' + m_session.accessToken.toLatin1()));
        if (!rawFileName.isEmpty()) {
            // Send file uploads expect the encrypted file name as file name.
            request.setRawHeader("Content-Disposition",
                                 QByteArray("attachment; filename=\"") + rawFileName.toUtf8() + "\"");
        }
    }
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
    QNetworkReply* reply = nullptr;
    if (method == QByteArrayLiteral("GET")) {
        reply = m_manager.get(request);
    } else if (method == QByteArrayLiteral("POST")) {
        reply = m_manager.post(request, body);
    } else if (method == QByteArrayLiteral("PUT")) {
        reply = m_manager.put(request, body);
    } else if (method == QByteArrayLiteral("DELETE")) {
        reply = m_manager.deleteResource(request);
    } else {
        reply = m_manager.sendCustomRequest(request, method, body);
    }
#else
    QNetworkReply* reply = m_manager.sendCustomRequest(request, method, body);
#endif
    if (!reply) {
        response.networkError = tr("Unable to create network request");
        return response;
    }
    if (m_ignoreSslErrors) {
        reply->ignoreSslErrors();
    }

    QEventLoop loop;
    QTimer timer;
    timer.setSingleShot(true);
    connect(&timer, &QTimer::timeout, reply, &QNetworkReply::abort);
    connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    if (timeoutMs > 0) {
        timer.start(timeoutMs);
    }
    if (!reply->isFinished()) {
        loop.exec();
    }
    timer.stop();

    response.status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    response.contentType = reply->header(QNetworkRequest::ContentTypeHeader).toString();
    response.body = reply->readAll();
    if (reply->error() != QNetworkReply::NoError && response.status == 0) {
        response.networkError = reply->errorString();
    }
    reply->deleteLater();

    if (!response.body.isEmpty()) {
        QJsonParseError parseError;
        const QJsonDocument doc = QJsonDocument::fromJson(response.body, &parseError);
        if (parseError.error == QJsonParseError::NoError) {
            if (doc.isObject()) {
                response.json = doc.object();
            } else if (doc.isArray()) {
                response.json = QJsonObject{{QStringLiteral("data"), doc.array()}};
            }
        }
    }
    if (response.status == 0 && response.networkError.isEmpty()) {
        response.networkError = tr("Network request failed");
    }
    return response;
}

bool BitwardenApiClient::request(const QByteArray& method,
                                 const QUrl& url,
                                 const QByteArray& body,
                                 const QByteArray& contentType,
                                 QByteArray* rawResponse,
                                 QJsonObject* jsonResponse,
                                 QString* error,
                                 bool authenticate,
                                 const QString& rawFileName)
{
    if (authenticate && !m_session.accessToken.isEmpty() && m_session.isExpired()) {
        QString refreshError;
        if (!refresh(&refreshError)) {
            if (error) {
                *error = refreshError;
            }
            return false;
        }
    }

    Response r = perform(method, url, body, contentType, authenticate, 30000, rawFileName);

    if (authenticate && r.status == 401) {
        QString refreshError;
        if (refresh(&refreshError)) {
            r = perform(method, url, body, contentType, authenticate, 30000, rawFileName);
        } else {
            m_lastHttpError = errorMessageFrom(r);
            if (error) {
                *error = m_lastHttpError;
            }
            return false;
        }
    }

    if (r.status < 200 || r.status >= 300) {
        m_lastHttpError = errorMessageFrom(r);
        if (error) {
            *error = m_lastHttpError;
        }
        return false;
    }
    if (rawResponse) {
        *rawResponse = r.body;
    }
    if (jsonResponse) {
        *jsonResponse = r.json;
    }
    return true;
}

bool BitwardenApiClient::uploadMultipart(const QUrl& url,
                                         const QMap<QString, QString>& fields,
                                         const QString& fileField,
                                         const QString& fileName,
                                         const QByteArray& fileData,
                                         bool authenticate,
                                         QByteArray* rawResponse,
                                         QJsonObject* jsonResponse,
                                         QString* error)
{
    QNetworkRequest request(url);
    request.setTransferTimeout(60000);
    applyClientHeaders(request);
    if (authenticate && !m_session.accessToken.isEmpty()) {
        request.setRawHeader("Authorization",
                             QByteArray(m_session.tokenType.toLatin1() + ' ' + m_session.accessToken.toLatin1()));
    }

    auto* multiPart = new QHttpMultiPart(QHttpMultiPart::FormDataType);
    for (auto it = fields.constBegin(); it != fields.constEnd(); ++it) {
        QHttpPart part;
        part.setHeader(QNetworkRequest::ContentDispositionHeader,
                       QStringLiteral("form-data; name=\"%1\"").arg(it.key()));
        part.setBody(it.value().toUtf8());
        multiPart->append(part);
    }
    QHttpPart filePart;
    filePart.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/octet-stream"));
    filePart.setHeader(QNetworkRequest::ContentDispositionHeader,
                       QStringLiteral("form-data; name=\"%1\"; filename=\"%2\"").arg(fileField, fileName));
    filePart.setBody(fileData);
    multiPart->append(filePart);

    QNetworkReply* reply = m_manager.post(request, multiPart);
    multiPart->setParent(reply);
    if (m_ignoreSslErrors) {
        reply->ignoreSslErrors();
    }

    QEventLoop loop;
    QTimer timer;
    timer.setSingleShot(true);
    connect(&timer, &QTimer::timeout, reply, &QNetworkReply::abort);
    connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    timer.start(60000);
    if (!reply->isFinished()) {
        loop.exec();
    }
    timer.stop();

    Response r;
    r.status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    r.body = reply->readAll();
    if (reply->error() != QNetworkReply::NoError && r.status == 0) {
        r.networkError = reply->errorString();
    }
    reply->deleteLater();

    if (!r.body.isEmpty()) {
        QJsonParseError parseError;
        const QJsonDocument doc = QJsonDocument::fromJson(r.body, &parseError);
        if (parseError.error == QJsonParseError::NoError) {
            r.json = doc.object();
        }
    }
    if (r.status < 200 || r.status >= 300) {
        m_lastHttpError = errorMessageFrom(r);
        if (error) {
            *error = m_lastHttpError;
        }
        return false;
    }
    if (rawResponse) {
        *rawResponse = r.body;
    }
    if (jsonResponse) {
        *jsonResponse = r.json;
    }
    return true;
}

// ----------------------------------------------------------------------------
// Identity / authentication
// ----------------------------------------------------------------------------

bool BitwardenApiClient::prelogin(const QString& email, BitwardenKdfInfo* kdf, QString* error)
{
    if (m_identityUrl.isEmpty() || !m_identityUrl.isValid()) {
        if (error) {
            *error = tr("Bitwarden identity server URL is not configured");
        }
        return false;
    }
    QJsonObject body{{QStringLiteral("email"), email.trimmed().toLower()}};
    Response r = perform(QByteArrayLiteral("POST"),
                         endpointUrl(m_identityUrl.toString(), QStringLiteral("/accounts/prelogin")),
                         QJsonDocument(body).toJson(QJsonDocument::Compact),
                         QByteArrayLiteral("application/json"),
                         false);
    if (r.status < 200 || r.status >= 300) {
        m_lastHttpError = errorMessageFrom(r);
        if (error) {
            *error = m_lastHttpError;
        }
        return false;
    }
    if (kdf) {
        kdf->type = r.json.value(QStringLiteral("kdf")).toInt(0);
        kdf->iterations = r.json.value(QStringLiteral("kdfIterations")).toInt(600000);
        kdf->memory = r.json.value(QStringLiteral("kdfMemory")).toInt(64);
        kdf->parallelism = r.json.value(QStringLiteral("kdfParallelism")).toInt(4);
        if (kdf->iterations <= 0) {
            kdf->iterations = 600000;
        }
        if (kdf->memory <= 0) {
            kdf->memory = 64;
        }
        if (kdf->parallelism <= 0) {
            kdf->parallelism = 4;
        }
    }
    return true;
}

bool BitwardenApiClient::tokenRequest(const QByteArray& form, QJsonObject* tokenResponse, QString* error)
{
    m_twoFactorRequired = false;
    m_twoFactorProviders = QJsonObject();
    const QUrl url = endpointUrl(m_identityUrl.toString(), QStringLiteral("/connect/token"));
    Response r = perform(QByteArrayLiteral("POST"),
                         url,
                         form,
                         QByteArrayLiteral("application/x-www-form-urlencoded"),
                         false);
    if (r.status < 200 || r.status >= 300) {
        // Detect 2FA requirement (HTTP 400 with TwoFactorProviders)
        const QJsonObject obj = r.json;
        const bool hasProviders = obj.contains(QStringLiteral("TwoFactorProviders"))
                                  || obj.contains(QStringLiteral("TwoFactorProviders2"));
        QString description = obj.value(QStringLiteral("error_description")).toString();
        if (description.isEmpty()) {
            description = obj.value(QStringLiteral("Message")).toString();
        }
        if (hasProviders || description.contains(QStringLiteral("two factor"), Qt::CaseInsensitive)
            || description.contains(QStringLiteral("2FA"), Qt::CaseInsensitive)) {
            m_twoFactorRequired = true;
            m_twoFactorProviders = obj;
            emit twoFactorRequired(obj);
            if (error) {
                *error = tr("Two-factor authentication required");
            }
            m_lastHttpError = *error;
            return false;
        }
        m_lastHttpError = errorMessageFrom(r);
        if (error) {
            *error = m_lastHttpError;
        }
        return false;
    }
    if (tokenResponse) {
        *tokenResponse = r.json;
    }
    return true;
}

bool BitwardenApiClient::applyTokenResponse(const QJsonObject& tokenResponse, const QString& masterForLog, QString* error)
{
    Q_UNUSED(masterForLog);
    const QString access = tokenResponse.value(QStringLiteral("access_token")).toString();
    if (access.isEmpty()) {
        if (error) {
            *error = tr("Identity server did not return an access token");
        }
        return false;
    }
    m_session.accessToken = access;
    // JWT access tokens carry the account UUID in their "sub" claim.
    const QStringList jwtParts = access.split('.');
    if (m_session.userId.isEmpty() && jwtParts.size() >= 2) {
        const auto payload = QByteArray::fromBase64(jwtParts.at(1).toLatin1(), QByteArray::Base64UrlEncoding);
        const auto doc = QJsonDocument::fromJson(payload);
        if (doc.isObject()) {
            const auto sub = doc.object().value(QStringLiteral("sub")).toString();
            if (!sub.isEmpty()) {
                m_session.userId = sub;
            }
        }
    }
    const QString refreshToken = tokenResponse.value(QStringLiteral("refresh_token")).toString();
    if (!refreshToken.isEmpty()) {
        m_session.refreshToken = refreshToken;
    }
    const QString tokenType = tokenResponse.value(QStringLiteral("token_type")).toString();
    if (!tokenType.isEmpty()) {
        m_session.tokenType = tokenType;
    }
    m_session.expiresIn = tokenResponse.value(QStringLiteral("expires_in")).toInt(3600);
    m_session.obtainedAt = QDateTime::currentDateTimeUtc();

    // KDF may be supplied in the token response; keep the prelogin values
    // otherwise.
    if (tokenResponse.contains(QStringLiteral("Kdf"))) {
        const int type = tokenResponse.value(QStringLiteral("Kdf")).toInt(m_session.kdf.type);
        if (tokenResponse.contains(QStringLiteral("KdfIterations"))
            && tokenResponse.value(QStringLiteral("KdfIterations")).toInt() > 0) {
            m_session.kdf.type = type;
            m_session.kdf.iterations = tokenResponse.value(QStringLiteral("KdfIterations")).toInt();
            if (tokenResponse.contains(QStringLiteral("KdfMemory"))
                && tokenResponse.value(QStringLiteral("KdfMemory")).toInt() > 0) {
                m_session.kdf.memory = tokenResponse.value(QStringLiteral("KdfMemory")).toInt();
            }
            if (tokenResponse.contains(QStringLiteral("KdfParallelism"))
                && tokenResponse.value(QStringLiteral("KdfParallelism")).toInt() > 0) {
                m_session.kdf.parallelism = tokenResponse.value(QStringLiteral("KdfParallelism")).toInt();
            }
        }
    }
    return true;
}

bool BitwardenApiClient::decryptUserKeys(const QByteArray& masterKey, const QJsonObject& tokenResponse, QString* error)
{
    const QString keyEnc = tokenResponse.value(QStringLiteral("Key")).toString();
    if (keyEnc.isEmpty()) {
        // Refresh token / client_credentials responses usually omit Key; the
        // existing session key stays valid.
        if (m_session.hasUserKey()) {
            return true;
        }
        if (error) {
            *error = tr("Identity server did not return the account encryption key");
        }
        return false;
    }
    if (masterKey.size() != 32) {
        if (error) {
            *error = tr("Master key is not available");
        }
        return false;
    }
    const QByteArray stretched = BitwardenCrypto::stretchMasterKey(masterKey, error);
    if (stretched.size() != 64) {
        return false;
    }
    QString decError;
    // The account key is a raw 64-byte symmetric key encrypted as bytes, not
    // necessarily UTF-8 text (newer Bitwarden/Vaultwarden servers). Decrypt
    // bytes first so binary key material is not corrupted by a UTF-8 round trip.
    const QByteArray rawKeyBytes = BitwardenCrypto::decryptToBytes(keyEnc, stretched, &decError);
    if (rawKeyBytes.isEmpty()) {
        if (error) {
            *error = tr("Unable to decrypt account key: %1").arg(decError);
        }
        return false;
    }
    QByteArray normalized = BitwardenCrypto::normalizeSymmetricKey(rawKeyBytes);
    if (normalized.size() != 64) {
        normalized = BitwardenCrypto::normalizeSymmetricKey(rawKeyBytes.trimmed());
    }
    if (normalized.size() != 64) {
        if (error) {
            *error = tr("Decrypted account key has an invalid size");
        }
        return false;
    }
    m_session.userKey = normalized;

    // Private key (for organization key decryption) is stored encrypted with
    // the user key. Official Bitwarden/Vaultwarden encrypt raw binary PKCS#8
    // DER bytes; older/test vaults may store PEM or base64 text. Decrypt as
    // raw bytes first so binary DER is never corrupted by UTF-8 conversion.
    const QString privateKeyEnc = tokenResponse.value(QStringLiteral("PrivateKey")).toString();
    if (!privateKeyEnc.isEmpty()) {
        QString pkError;
        const QByteArray rawPk = BitwardenCrypto::decryptToBytes(privateKeyEnc, m_session.userKey, &pkError);
        if (!rawPk.isEmpty()) {
            const QByteArray trimmed = rawPk.trimmed();
            bool looksLikeText = trimmed.startsWith("-----BEGIN");
            if (!looksLikeText) {
                looksLikeText = true;
                for (unsigned char ch : trimmed) {
                    if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
                          || ch == '+' || ch == '/' || ch == '=' || ch == '\r' || ch == '\n')) {
                        looksLikeText = false;
                        break;
                    }
                }
            }
            m_session.privateKey =
                looksLikeText ? QString::fromLatin1(trimmed) : QString::fromLatin1(rawPk.toBase64());
        }
    }
    return true;
}

bool BitwardenApiClient::doApiKeyLogin(const StorageCredentials& credentials,
                                       QJsonObject* tokenResponse,
                                       QString* error)
{
    QString clientId = credentials.clientId.trimmed();
    if (!clientId.startsWith(QStringLiteral("user.")) && !clientId.startsWith(QStringLiteral("organization."))) {
        clientId.prepend(QStringLiteral("user."));
    }
    m_session.clientId = clientId;
    m_session.clientSecret = credentials.clientSecret;

    const QString deviceId = resolveDeviceId(credentials.deviceId);
    m_session.deviceId = deviceId;
    QUrlQuery query;
    query.addQueryItem(QStringLiteral("grant_type"), QStringLiteral("client_credentials"));
    query.addQueryItem(QStringLiteral("client_id"), clientId);
    query.addQueryItem(QStringLiteral("client_secret"), credentials.clientSecret);
    query.addQueryItem(QStringLiteral("scope"),
                       clientId.startsWith(QStringLiteral("organization.")) ? QStringLiteral("api.organization")
                                                                            : QStringLiteral("api"));
    query.addQueryItem(QStringLiteral("deviceType"), platformDeviceType());
    query.addQueryItem(QStringLiteral("deviceIdentifier"), deviceId);
    query.addQueryItem(QStringLiteral("deviceName"), QStringLiteral("KeePassXC"));
    const QByteArray form = encodeForm(query);
    return tokenRequest(form, tokenResponse, error);
}

bool BitwardenApiClient::doPasswordLogin(const StorageCredentials& credentials,
                                         QJsonObject* tokenResponse,
                                         QString* error)
{
    const QString email = credentials.username.trimmed().toLower();
    if (email.isEmpty()) {
        if (error) {
            *error = tr("Bitwarden email address is required");
        }
        return false;
    }
    BitwardenKdfInfo kdf;
    if (!prelogin(email, &kdf, error)) {
        return false;
    }
    m_session.kdf = kdf;
    if (credentials.password.isEmpty()) {
        if (error) {
            *error = tr("Master password is required");
        }
        return false;
    }
    const QByteArray masterKey = BitwardenCrypto::deriveMasterKey(credentials.password, email, kdf, error);
    if (masterKey.size() != 32) {
        return false;
    }
    const QByteArray masterHash = BitwardenCrypto::hashMasterPassword(masterKey, credentials.password, error);
    if (masterHash.isEmpty()) {
        return false;
    }
    m_session.masterKey = masterKey;
    m_session.email = email;

    const QString deviceId = resolveDeviceId(credentials.deviceId);
    m_session.deviceId = deviceId;
    QUrlQuery query;
    query.addQueryItem(QStringLiteral("grant_type"), QStringLiteral("password"));
    query.addQueryItem(QStringLiteral("username"), email);
    query.addQueryItem(QStringLiteral("password"), QString::fromLatin1(masterHash.toBase64()));
    query.addQueryItem(QStringLiteral("scope"), QStringLiteral("api offline_access"));
    query.addQueryItem(QStringLiteral("client_id"), QStringLiteral("cli"));
    query.addQueryItem(QStringLiteral("deviceType"), platformDeviceType());
    query.addQueryItem(QStringLiteral("deviceIdentifier"), deviceId);
    query.addQueryItem(QStringLiteral("deviceName"), QStringLiteral("KeePassXC"));
    if (!credentials.twoFactorToken.isEmpty()) {
        query.addQueryItem(QStringLiteral("twoFactorToken"), credentials.twoFactorToken);
        const int provider = credentials.twoFactorProvider.isEmpty() ? 0 : credentials.twoFactorProvider.toInt();
        query.addQueryItem(QStringLiteral("twoFactorProvider"), QString::number(provider));
        query.addQueryItem(QStringLiteral("twoFactorRemember"), credentials.rememberDevice ? QStringLiteral("1")
                                                                                              : QStringLiteral("0"));
    }
    return tokenRequest(encodeForm(query), tokenResponse, error);
}

bool BitwardenApiClient::login(const StorageCredentials& credentials, QString* error)
{
    m_twoFactorRequired = false;
    m_twoFactorProviders = QJsonObject();
    m_lastHttpError.clear();

    if (m_identityUrl.isEmpty() || !m_identityUrl.isValid()) {
        if (error) {
            *error = tr("Bitwarden server is not configured");
        }
        return false;
    }

    const bool useApiKey = !credentials.clientId.trimmed().isEmpty() && !credentials.clientSecret.isEmpty();
    QString email = credentials.username.trimmed().toLower();
    if (!email.isEmpty()) {
        m_session.email = email;
    }

    if (useApiKey) {
        // An API key can produce an access token, but decrypting vault data
        // still requires the master password unless the token includes the
        // key directly (it normally does not).
        QJsonObject tokenResponse;
        if (!doApiKeyLogin(credentials, &tokenResponse, error)) {
            return false;
        }
        // Determine the KDF used for the account. Prefer token response
        // values; otherwise ask prelogin using the supplied email.
        BitwardenKdfInfo kdf = m_session.kdf;
        if (email.isEmpty()) {
            // API key login without email: try to read email from token
            email = tokenResponse.value(QStringLiteral("Email")).toString().toLower();
        }
        if (tokenResponse.contains(QStringLiteral("Kdf"))) {
            kdf.type = tokenResponse.value(QStringLiteral("Kdf")).toInt();
            kdf.iterations = tokenResponse.value(QStringLiteral("KdfIterations")).toInt(kdf.iterations);
            kdf.memory = tokenResponse.value(QStringLiteral("KdfMemory")).toInt(kdf.memory);
            kdf.parallelism = tokenResponse.value(QStringLiteral("KdfParallelism")).toInt(kdf.parallelism);
        } else if (!email.isEmpty() && !tokenResponse.contains(QStringLiteral("Key"))
                   && credentials.password.isEmpty()) {
            // Nothing to decrypt without a master password; prelogin is not
            // required here.
        } else if (!email.isEmpty()) {
            BitwardenKdfInfo pre;
            QString preError;
            if (prelogin(email, &pre, &preError)) {
                kdf = pre;
            }
        }
        if (kdf.iterations <= 0) {
            kdf.iterations = 600000;
        }
        if (kdf.memory <= 0) {
            kdf.memory = 64;
        }
        if (kdf.parallelism <= 0) {
            kdf.parallelism = 4;
        }
        m_session.kdf = kdf;

        if (!applyTokenResponse(tokenResponse, QString(), error)) {
            return false;
        }
        if (tokenResponse.contains(QStringLiteral("Key"))) {
            if (credentials.password.isEmpty()) {
                if (error) {
                    *error = tr("Master password is required to decrypt the vault when logging in with an API key");
                }
                m_session.accessToken.clear();
                return false;
            }
            if (email.isEmpty()) {
                if (error) {
                    *error = tr("Email address is required with an API key login");
                }
                m_session.accessToken.clear();
                return false;
            }
            const QByteArray masterKey = BitwardenCrypto::deriveMasterKey(credentials.password, email, kdf, error);
            if (masterKey.size() != 32) {
                m_session.accessToken.clear();
                return false;
            }
            m_session.masterKey = masterKey;
            if (!decryptUserKeys(masterKey, tokenResponse, error)) {
                m_session.accessToken.clear();
                return false;
            }
        }
        if (!m_session.hasUserKey()) {
            if (error) {
                *error = tr("Master password is required to decrypt the vault when logging in with an API key");
            }
            m_session.accessToken.clear();
            return false;
        }
        return true;
    }

    QJsonObject tokenResponse;
    if (!doPasswordLogin(credentials, &tokenResponse, error)) {
        return false;
    }
    if (!applyTokenResponse(tokenResponse, QString(), error)) {
        return false;
    }
    if (!decryptUserKeys(m_session.masterKey, tokenResponse, error)) {
        m_session.accessToken.clear();
        return false;
    }
    return true;
}

bool BitwardenApiClient::refresh(QString* error)
{
    if (m_session.clientId.isEmpty() || m_session.clientSecret.isEmpty()) {
        if (m_session.refreshToken.isEmpty()) {
            if (error) {
                *error = tr("No refresh token available");
            }
            return false;
        }
        QUrlQuery query;
        query.addQueryItem(QStringLiteral("grant_type"), QStringLiteral("refresh_token"));
        query.addQueryItem(QStringLiteral("refresh_token"), m_session.refreshToken);
        query.addQueryItem(QStringLiteral("client_id"), QStringLiteral("cli"));
        QJsonObject tokenResponse;
        if (!tokenRequest(encodeForm(query), &tokenResponse, error)) {
            return false;
        }
        if (!applyTokenResponse(tokenResponse, QString(), error)) {
            return false;
        }
        return true;
    }

    QString clientId = m_session.clientId;
    QUrlQuery query;
    query.addQueryItem(QStringLiteral("grant_type"), QStringLiteral("client_credentials"));
    query.addQueryItem(QStringLiteral("client_id"), clientId);
    query.addQueryItem(QStringLiteral("client_secret"), m_session.clientSecret);
    query.addQueryItem(QStringLiteral("scope"),
                       clientId.startsWith(QStringLiteral("organization.")) ? QStringLiteral("api.organization")
                                                                            : QStringLiteral("api"));
    const QString deviceId = resolveDeviceId(m_session.deviceId);
    m_session.deviceId = deviceId;
    query.addQueryItem(QStringLiteral("deviceType"), platformDeviceType());
    query.addQueryItem(QStringLiteral("deviceIdentifier"), deviceId);
    query.addQueryItem(QStringLiteral("deviceName"), QStringLiteral("KeePassXC"));
    QJsonObject tokenResponse;
    if (!tokenRequest(encodeForm(query), &tokenResponse, error)) {
        return false;
    }
    if (!applyTokenResponse(tokenResponse, QString(), error)) {
        return false;
    }
    return true;
}

// ----------------------------------------------------------------------------
// JSON API wrappers
// ----------------------------------------------------------------------------

bool BitwardenApiClient::performJson(const QByteArray& method,
                                     const QUrl& url,
                                     const QByteArray& body,
                                     const QByteArray& contentType,
                                     bool authenticate,
                                     QJsonObject* out,
                                     QString* error)
{
    return request(method, url, body, contentType, nullptr, out, error, authenticate);
}

bool BitwardenApiClient::getJson(const QString& path, const QJsonObject& query, QJsonObject* out, QString* error)
{
    QUrl url = apiUrlFor(path);
    if (!query.isEmpty()) {
        QUrlQuery q;
        for (auto it = query.constBegin(); it != query.constEnd(); ++it) {
            q.addQueryItem(it.key(), it.value().toString());
        }
        url.setQuery(q);
    }
    return performJson(QByteArrayLiteral("GET"), url, {}, {}, true, out, error);
}

bool BitwardenApiClient::postJson(const QString& path, const QJsonObject& body, QJsonObject* out, QString* error)
{
    return performJson(QByteArrayLiteral("POST"),
                       apiUrlFor(path),
                       QJsonDocument(body).toJson(QJsonDocument::Compact),
                       QByteArrayLiteral("application/json"),
                       true,
                       out,
                       error);
}

bool BitwardenApiClient::putJson(const QString& path, const QJsonObject& body, QJsonObject* out, QString* error)
{
    return performJson(QByteArrayLiteral("PUT"),
                       apiUrlFor(path),
                       QJsonDocument(body).toJson(QJsonDocument::Compact),
                       QByteArrayLiteral("application/json"),
                       true,
                       out,
                       error);
}

bool BitwardenApiClient::deleteJson(const QString& path, QString* error)
{
    QJsonObject ignored;
    return performJson(QByteArrayLiteral("DELETE"), apiUrlFor(path), {}, {}, true, &ignored, error);
}

bool BitwardenApiClient::sync(QJsonObject* response, QString* error)
{
    return getJson(QStringLiteral("/sync"), {}, response, error);
}

// ----------------------------------------------------------------------------
// Attachments
// ----------------------------------------------------------------------------

bool BitwardenApiClient::uploadAttachment(const QString& cipherId,
                                          const QString& encryptedKey,
                                          const QString& encryptedFileName,
                                          const QByteArray& data,
                                          QJsonObject* updatedCipher,
                                          QJsonObject* attachmentResponse,
                                          QString* error)
{
    QJsonObject body{{QStringLiteral("key"), encryptedKey},
                     {QStringLiteral("fileName"), encryptedFileName},
                     {QStringLiteral("fileSize"), data.size()}};
    QJsonObject resp;
    if (!postJson(QStringLiteral("/ciphers/%1/attachment/v2").arg(cipherId), body, &resp, error)) {
        return false;
    }
    const QString attachmentId = resp.value(QStringLiteral("attachmentId")).toString();
    QString uploadUrl = resp.value(QStringLiteral("url")).toString();
    if (attachmentId.isEmpty()) {
        // Legacy servers (pre v2 API): use the v1 endpoint.
        QJsonObject legacyBody{{QStringLiteral("key"), encryptedKey},
                               {QStringLiteral("fileName"), encryptedFileName},
                               {QStringLiteral("fileSize"), data.size()}};
        Q_UNUSED(legacyBody);
        if (error) {
            *error = tr("Attachment upload response did not include an attachment id");
        }
        return false;
    }
    if (uploadUrl.isEmpty()) {
        uploadUrl = QStringLiteral("/ciphers/%1/attachment/%2").arg(cipherId, attachmentId);
    }
    QUrl url(uploadUrl);
    if (url.isRelative()) {
        // Relative upload URLs are relative to the API base (or vault root).
        QString base = m_apiUrl.toString();
        while (base.endsWith('/')) {
            base.chop(1);
        }
        if (!uploadUrl.startsWith('/')) {
            base += '/';
        }
        url = QUrl(base + uploadUrl);
    }
    QJsonObject uploadResp;
    if (!uploadMultipart(url,
                          QMap<QString, QString>{},
                          QStringLiteral("data"),
                          QStringLiteral("data"),
                          data,
                          true,
                          nullptr,
                          &uploadResp,
                          error)) {
        return false;
    }
    if (attachmentResponse) {
        *attachmentResponse = uploadResp;
        if (!attachmentResponse->contains(QStringLiteral("id"))) {
            attachmentResponse->insert(QStringLiteral("id"), attachmentId);
        }
    }
    if (updatedCipher) {
        if (resp.contains(QStringLiteral("cipherResponse"))) {
            *updatedCipher = resp.value(QStringLiteral("cipherResponse")).toObject();
        } else if (!uploadResp.isEmpty() && uploadResp.contains(QStringLiteral("cipherResponse"))) {
            *updatedCipher = uploadResp.value(QStringLiteral("cipherResponse")).toObject();
        } else if (uploadResp.contains(QStringLiteral("id"))) {
            *updatedCipher = uploadResp;
        }
    }
    return true;
}

bool BitwardenApiClient::getAttachment(const QString& cipherId,
                                       const QString& attachmentId,
                                       QJsonObject* attachment,
                                       QString* error)
{
    return getJson(QStringLiteral("/ciphers/%1/attachment/%2").arg(cipherId, attachmentId), {}, attachment, error);
}

bool BitwardenApiClient::downloadAttachment(const QJsonObject& attachment, QByteArray* data, QString* error)
{
    QString urlString = attachment.value(QStringLiteral("url")).toString();
    if (urlString.isEmpty()) {
        if (error) {
            *error = tr("Attachment does not contain a download URL");
        }
        return false;
    }
    QUrl url(urlString);
    if (url.isRelative()) {
        QString base = m_apiUrl.toString();
        while (base.endsWith('/')) {
            base.chop(1);
        }
        if (!urlString.startsWith('/')) {
            base += '/';
        }
        url = QUrl(base + urlString);
    }
    QByteArray raw;
    if (!request(QByteArrayLiteral("GET"), url, {}, {}, &raw, nullptr, error, true)) {
        return false;
    }
    if (data) {
        *data = raw;
    }
    return true;
}

bool BitwardenApiClient::deleteAttachment(const QString& cipherId, const QString& attachmentId, QString* error)
{
    return deleteJson(QStringLiteral("/ciphers/%1/attachment/%2").arg(cipherId, attachmentId), error);
}

// ----------------------------------------------------------------------------
// Sends
// ----------------------------------------------------------------------------

bool BitwardenApiClient::createSend(const QJsonObject& sendData,
                                    const QByteArray& fileData,
                                    QJsonObject* response,
                                    QString* error)
{
    const bool isFile = sendData.value(QStringLiteral("type")).toInt() == 1;
    QJsonObject resp;
    bool ok = false;
    if (isFile) {
        QJsonObject body = sendData;
        body.insert(QStringLiteral("fileLength"), fileData.size());
        ok = postJson(QStringLiteral("/sends/file/v2"), body, &resp, error);
    } else {
        ok = postJson(QStringLiteral("/sends"), sendData, &resp, error);
    }
    if (!ok) {
        return false;
    }
    QJsonObject sendObj = resp.contains(QStringLiteral("sendResponse"))
                              ? resp.value(QStringLiteral("sendResponse")).toObject()
                              : resp;
    QString uploadUrl = resp.value(QStringLiteral("url")).toString();
    QString fileName = sendData.value(QStringLiteral("file")).toObject().value(QStringLiteral("fileName")).toString();
    if (isFile) {
        if (fileName.isEmpty()) {
            fileName = sendObj.value(QStringLiteral("file")).toObject().value(QStringLiteral("fileName")).toString();
        }
        if (uploadUrl.isEmpty() && !resp.value(QStringLiteral("id")).toString().isEmpty()) {
            uploadUrl = QStringLiteral("/sends/%1/file/%2").arg(sendObj.value(QStringLiteral("id")).toString(), fileName);
        }
        if (!uploadUrl.isEmpty()) {
            QUrl url(uploadUrl);
            if (url.isRelative()) {
                QString base = m_apiUrl.toString();
                while (base.endsWith('/')) {
                    base.chop(1);
                }
                if (!uploadUrl.startsWith('/')) {
                    base += '/';
                }
                url = QUrl(base + uploadUrl);
            }
            QJsonObject uploadResp;
            if (!uploadMultipart(url,
                                  QMap<QString, QString>{},
                                  QStringLiteral("data"),
                                  fileName,
                                  fileData,
                                  true,
                                  nullptr,
                                  &uploadResp,
                                  error)) {
                return false;
            }
            if (uploadResp.contains(QStringLiteral("id"))) {
                sendObj = uploadResp;
            }
        }
    }
    if (response) {
        *response = sendObj;
    }
    return true;
}

bool BitwardenApiClient::updateSend(const QString& sendId, const QJsonObject& sendData, QJsonObject* response, QString* error)
{
    QJsonObject body = sendData;
    QJsonObject resp;
    if (!putJson(QStringLiteral("/sends/%1").arg(sendId), body, &resp, error)) {
        return false;
    }
    if (response) {
        *response = resp;
    }
    return true;
}

bool BitwardenApiClient::deleteSend(const QString& sendId, QString* error)
{
    return deleteJson(QStringLiteral("/sends/%1").arg(sendId), error);
}

bool BitwardenApiClient::listSends(QJsonArray* sends, QString* error)
{
    QJsonObject resp;
    if (!getJson(QStringLiteral("/sends"), {}, &resp, error)) {
        return false;
    }
    if (sends) {
        if (resp.contains(QStringLiteral("data"))) {
            *sends = resp.value(QStringLiteral("data")).toArray();
        } else if (resp.contains(QStringLiteral("Data"))) {
            *sends = resp.value(QStringLiteral("Data")).toArray();
        } else {
            *sends = QJsonArray();
        }
    }
    return true;
}

bool BitwardenApiClient::getSend(const QString& sendId, QJsonObject* send, QString* error)
{
    return getJson(QStringLiteral("/sends/%1").arg(sendId), {}, send, error);
}
