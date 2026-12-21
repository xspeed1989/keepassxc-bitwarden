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

#ifndef KEEPASSXC_BITWARDENAPICLIENT_H
#define KEEPASSXC_BITWARDENAPICLIENT_H

#include "storage/StorageTypes.h"

#include <QByteArray>
#include <QDateTime>
#include <QHash>
#include <QMap>
#include <QJsonArray>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QObject>
#include <QString>
#include <QUrl>

/**
 * Bitwarden KDF parameters returned by /identity/accounts/prelogin and in
 * identity token responses.
 */
struct BitwardenKdfInfo
{
    int type = 0;            // 0 = PBKDF2-SHA256, 1 = Argon2id
    int iterations = 600000;
    int memory = 64;         // MiB (Argon2)
    int parallelism = 4;     // Argon2
};

/**
 * Bitwarden client-side cryptography helpers.
 *
 * Strings and attachment blobs are protected with the user's 64-byte
 * symmetric key (32-byte AES-256-CBC encryption key || 32-byte HMAC-SHA256
 * key):
 *   - EncString: "2.<base64 iv>|<base64 ciphertext>|<base64 mac>"
 *   - EncArrayBuffer: [encType=2][iv 16][mac 32][ciphertext]
 */
namespace BitwardenCrypto
{
    QByteArray randomBytes(int size);

    QByteArray deriveMasterKey(const QString& password,
                               const QString& email,
                               const BitwardenKdfInfo& kdf,
                               QString* error = nullptr);
    QByteArray hashMasterPassword(const QByteArray& masterKey, const QString& password, QString* error = nullptr);
    // Stretch a 32-byte master key into the 64-byte user key (enc || mac).
    QByteArray stretchMasterKey(const QByteArray& masterKey, QString* error = nullptr);

    // Decode base64 raw key material; accepts 32-byte keys (stretched to mac)
    // and 64-byte keys. Returns an empty array on invalid input.
    QByteArray normalizeSymmetricKey(const QByteArray& raw);

    QString encryptString(const QString& plaintext, const QByteArray& key, QString* error = nullptr);
    QByteArray encryptBytes(const QByteArray& data, const QByteArray& key, QString* error = nullptr);
    QByteArray deriveSendKey(const QByteArray& material, QString* error = nullptr);
    QString decryptString(const QString& encString, const QByteArray& key, QString* error = nullptr);
    QByteArray decryptToBytes(const QString& encString, const QByteArray& key, QString* error = nullptr);

    // Attachment / file blob encryption (EncArrayBuffer format).
    QByteArray encryptArray(const QByteArray& data, const QByteArray& key, QString* error = nullptr);
    QByteArray decryptArray(const QByteArray& data, const QByteArray& key, QString* error = nullptr);

    // RSA-OAEP helpers used for organization keys and cipher keys.
    QByteArray rsaDecrypt(const QString& encString, const QByteArray& privateKeyDer, QString* error = nullptr);
    QString rsaEncrypt(const QByteArray& data, const QByteArray& publicKeyDer, QString* error = nullptr);
} // namespace BitwardenCrypto

struct BitwardenSession
{
    QString email;
    QString accessToken;
    QString refreshToken;
    QString tokenType = QStringLiteral("Bearer");
    QDateTime obtainedAt;
    int expiresIn = 3600;

    QByteArray masterKey;  // 32 bytes, only when authenticated with master password
    QByteArray userKey;    // 64 bytes (enc || mac)
    bool hasUserKey() const
    {
        return userKey.size() == 64;
    }

    // Account UUID (JWT "sub" / sync profile id). Required by Vaultwarden
    // 1.37.x as the per-cipher "encryptedFor" field.
    QString userId;

    // Encrypted private key (EncString under userKey) and decrypted PKCS#8 DER.
    QString privateKey;
    QString publicKey;

    BitwardenKdfInfo kdf;
    QString clientId;
    QString clientSecret;
    QString deviceId;

    bool isValid() const
    {
        return !accessToken.isEmpty();
    }
    bool isExpired() const
    {
        return obtainedAt.addSecs(qMax(30, expiresIn - 60)) <= QDateTime::currentDateTimeUtc();
    }
};

/**
 * Minimal Bitwarden HTTP API client built only on Qt Network / JSON.
 *
 * All calls are synchronous from the caller's point of view (they run a
 * local event loop) which matches StorageBackend's synchronous API and the
 * existing KeePassXC UI flow.
 *
 * Supports:
 *   - official Bitwarden cloud (US/EU) and self-hosted servers (Vaultwarden)
 *   - /api/config endpoint discovery
 *   - prelogin KDF, master password + 2FA login, user API key login, refresh
 *   - sync, ciphers, folders, attachments, sends
 */
class BitwardenApiClient : public QObject
{
    Q_OBJECT

public:
    explicit BitwardenApiClient(QObject* parent = nullptr);
    ~BitwardenApiClient() override;

    static constexpr const char* DefaultCloudUrl = "https://vault.bitwarden.com";

    // Normalizes a user supplied server URL (removes trailing slash and a
    // trailing /api or /identity suffix). Empty input yields the cloud URL.
    static QString normalizeServerUrl(const QString& raw);
    static bool isOfficialCloud(const QUrl& url);

    void setIgnoreSslErrors(bool ignore);
    bool configure(const StorageBackendConfig& config, QString* error = nullptr);

    QUrl vaultUrl() const;
    QUrl apiUrl() const;
    QUrl identityUrl() const;

    const BitwardenSession& session() const;
    BitwardenSession& session();
    void clearSession();
    bool hasSession() const;

    bool prelogin(const QString& email, BitwardenKdfInfo* kdf, QString* error = nullptr);

    // Authenticates. Uses API key (clientId + clientSecret) when present,
    // otherwise username/email + master password. The master password is
    // still used to decrypt the user key when API key auth has one.
    bool login(const StorageCredentials& credentials, QString* error = nullptr);

    // Re-run client_credentials or refresh_token grant.
    bool refresh(QString* error = nullptr);

    bool twoFactorRequired() const;
    QJsonObject twoFactorProviders() const;
    QString lastHttpError() const;

    // ---- Generic JSON API --------------------------------------------
    bool getJson(const QString& path,
                 const QJsonObject& query,
                 QJsonObject* out,
                 QString* error = nullptr);
    bool postJson(const QString& path,
                  const QJsonObject& body,
                  QJsonObject* out,
                  QString* error = nullptr);
    bool putJson(const QString& path,
                 const QJsonObject& body,
                 QJsonObject* out,
                 QString* error = nullptr);
    bool deleteJson(const QString& path, QString* error = nullptr);

    // ---- Vault ------------------------------------------------------
    bool sync(QJsonObject* response, QString* error = nullptr);

    // ---- Attachments -------------------------------------------------
    // Uploads attachment bytes using the v2 attachment API. The created
    // attachment key and file name must already be encrypted with the
    // cipher key. Returns the updated cipher (if provided by the server).
    bool uploadAttachment(const QString& cipherId,
                          const QString& encryptedKey,
                          const QString& encryptedFileName,
                          const QByteArray& data,
                          QJsonObject* updatedCipher,
                          QJsonObject* attachmentResponse,
                          QString* error = nullptr);
    bool getAttachment(const QString& cipherId,
                       const QString& attachmentId,
                       QJsonObject* attachment,
                       QString* error = nullptr);
    bool downloadAttachment(const QJsonObject& attachment, QByteArray* data, QString* error = nullptr);
    bool deleteAttachment(const QString& cipherId, const QString& attachmentId, QString* error = nullptr);

    // ---- Sends --------------------------------------------------------
    // Creates or updates a send. For new file sends sendData must contain
    // "type":1, "file": {"fileName": <enc>} and fileLength; fileData is the
    // encrypted enc-array blob.
    bool createSend(const QJsonObject& sendData,
                    const QByteArray& fileData,
                    QJsonObject* response,
                    QString* error = nullptr);
    bool updateSend(const QString& sendId,
                    const QJsonObject& sendData,
                    QJsonObject* response,
                    QString* error = nullptr);
    bool deleteSend(const QString& sendId, QString* error = nullptr);
    bool listSends(QJsonArray* sends, QString* error = nullptr);
    bool getSend(const QString& sendId, QJsonObject* send, QString* error = nullptr);

    // Raw request helper exposed for tests / special cases.
    bool request(const QByteArray& method,
                 const QUrl& url,
                 const QByteArray& body,
                 const QByteArray& contentType,
                 QByteArray* rawResponse,
                 QJsonObject* jsonResponse,
                 QString* error,
                 bool authenticate = true,
                 const QString& rawFileName = {});

signals:
    void twoFactorRequired(const QJsonObject& providers);

private:
    struct Response
    {
        int status = 0;
        QByteArray body;
        QJsonObject json;
        QString contentType;
        QString networkError;
        QByteArray errorBody;
    };

    Response perform(const QByteArray& method,
                     const QUrl& url,
                     const QByteArray& body,
                     const QByteArray& contentType,
                     bool authenticate,
                     int timeoutMs = 30000,
                     const QString& rawFileName = {});
    bool performJson(const QByteArray& method,
                     const QUrl& url,
                     const QByteArray& body,
                     const QByteArray& contentType,
                     bool authenticate,
                     QJsonObject* out,
                     QString* error);
    QUrl apiUrlFor(const QString& path) const;
    QString errorMessageFrom(const Response& response) const;
    bool tokenRequest(const QByteArray& form, QJsonObject* tokenResponse, QString* error);
    bool applyTokenResponse(const QJsonObject& tokenResponse, const QString& masterForLog, QString* error);
    bool unlockUserKeyWithMaster(const QJsonObject& tokenResponse, QString* error);
    bool discoverEndpoints(QString* error);
    bool ensureToken(QString* error);
    bool doPasswordLogin(const StorageCredentials& credentials, QJsonObject* tokenResponse, QString* error);
    bool doApiKeyLogin(const StorageCredentials& credentials, QJsonObject* tokenResponse, QString* error);
    bool uploadMultipart(const QUrl& url,
                         const QMap<QString, QString>& fields,
                         const QString& fileField,
                         const QString& fileName,
                         const QByteArray& fileData,
                         bool authenticate,
                         QByteArray* rawResponse,
                         QJsonObject* jsonResponse,
                         QString* error);
    bool decryptUserKeys(const QByteArray& masterKey, const QJsonObject& tokenResponse, QString* error);

    bool m_ignoreSslErrors = false;
    QNetworkAccessManager m_manager;
    QUrl m_vaultUrl;
    QUrl m_apiUrl;
    QUrl m_identityUrl;
    BitwardenSession m_session;
    bool m_twoFactorRequired = false;
    QJsonObject m_twoFactorProviders;
    QString m_lastHttpError;
};

#endif // KEEPASSXC_BITWARDENAPICLIENT_H
