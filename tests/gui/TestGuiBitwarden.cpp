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

#include "TestGuiBitwarden.h"

#include <QAction>
#include <QBuffer>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QImage>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QStandardPaths>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryFile>
#include <QTest>
#include <QTimer>
#include <QUrlQuery>

#include <botan/auto_rng.h>
#include <botan/ecdsa.h>
#include <botan/ec_group.h>
#include <botan/pkcs8.h>
#include <botan/rsa.h>
#include <botan/x509_key.h>

#include "config-keepassx-tests.h"
#include "core/Config.h"
#include "core/CustomData.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/EntryAttachments.h"
#include "core/EntryAttributes.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "core/Totp.h"
#include "crypto/Crypto.h"
#include "gui/Application.h"
#include "gui/CloneDialog.h"
#include "gui/DatabaseOpenDialog.h"
#include "gui/DatabaseOpenWidget.h"
#include "gui/DatabaseTabWidget.h"
#include "gui/DatabaseWidget.h"
#include "gui/IconDownloaderDialog.h"
#include "gui/MessageBox.h"
#include "gui/MessageWidget.h"
#include "gui/PasswordWidget.h"
#include "gui/SearchWidget.h"
#include "gui/TotpSetupDialog.h"
#include "gui/dbsettings/DatabaseSettingsDialog.h"
#include "gui/entry/EditEntryWidget.h"
#include "gui/entry/EntryView.h"
#include "gui/group/EditGroupWidget.h"
#include "gui/group/GroupView.h"
#include "gui/reports/ReportsDialog.h"
#include "storage/BitwardenApiClient.h"
#include "storage/BitwardenStorageBackend.h"
#include "util/TemporaryFile.h"

namespace
{
    QByteArray makeTestPng()
    {
        QImage img(16, 16, QImage::Format_ARGB32);
        img.fill(QColor(0x22, 0x88, 0xEE));
        QByteArray bytes;
        QBuffer buf(&bytes);
        buf.open(QIODevice::WriteOnly);
        img.save(&buf, "PNG");
        return bytes;
    }
} // namespace

/**
 * Stateful in-process Vaultwarden 1.37.5 mock HTTP server with strict payload
 * validation (encryptedFor, raw 64-byte cipher/attachment keys, required
 * FIDO2 credential fields, type-specific payloads) plus a local /favicon.ico.
 */
class MockBitwardenServer : public QObject
{
public:
    QString email = QStringLiteral("gui-test@example.com");
    QString password = QStringLiteral("GuiMasterPass!2026");
    QString userId = QStringLiteral("aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb");
    QString orgId = QStringLiteral("org-1111-2222-3333-444444444444");
    QString collectionId = QStringLiteral("col-1111-2222-3333-444444444444");

    BitwardenKdfInfo kdf;
    QByteArray masterPasswordHash;
    QByteArray userKey;
    QByteArray orgKey;
    QByteArray privateKeyDer;
    QByteArray publicKeyDer;
    QString encUserKey;
    QString encPrivateKey;
    QString encOrgKey;
    QString accessToken;
    QByteArray faviconPng;

    QMap<QString, QJsonObject> folders;
    QMap<QString, QJsonObject> ciphers;
    QMap<QString, QByteArray> attachmentBlobs; // cipherId/attId -> encrypted blob
    int nextId = 100;

    // Request counters & validation errors
    int postFolderCount = 0;
    int putFolderCount = 0;
    int deleteFolderCount = 0;
    int postCipherCount = 0;
    int putCipherCount = 0;
    int softDeleteCipherCount = 0;
    int restoreCipherCount = 0;
    int permanentDeleteCipherCount = 0;
    int shareCipherCount = 0;
    int uploadAttachmentCount = 0;
    int deleteAttachmentCount = 0;
    QStringList validationErrors;

    QTcpServer tcpServer;

    explicit MockBitwardenServer(QObject* parent = nullptr)
        : QObject(parent)
    {
        kdf.type = 0;
        kdf.iterations = 1000;
        faviconPng = makeTestPng();

        QString err;
        const QByteArray masterKey = BitwardenCrypto::deriveMasterKey(password, email, kdf, &err);
        Q_ASSERT(err.isEmpty() && masterKey.size() == 32);
        masterPasswordHash = BitwardenCrypto::hashMasterPassword(masterKey, password, &err).toBase64();
        const QByteArray stretched = BitwardenCrypto::stretchMasterKey(masterKey, &err);
        Q_ASSERT(err.isEmpty() && stretched.size() == 64);

        userKey = BitwardenCrypto::randomBytes(64);
        orgKey = BitwardenCrypto::randomBytes(64);
        encUserKey = QString::fromLatin1(BitwardenCrypto::encryptBytes(userKey, stretched, &err));

        // Generate RSA keypair for org key wrapping
        Botan::AutoSeeded_RNG rng;
        Botan::RSA_PrivateKey rsaKey(rng, 2048);
        const auto pkcs8Vec = Botan::PKCS8::BER_encode(rsaKey);
        const auto pubVec = Botan::X509::BER_encode(rsaKey);
        privateKeyDer = QByteArray(reinterpret_cast<const char*>(pkcs8Vec.data()), static_cast<int>(pkcs8Vec.size()));
        publicKeyDer = QByteArray(reinterpret_cast<const char*>(pubVec.data()), static_cast<int>(pubVec.size()));
        encPrivateKey = QString::fromLatin1(BitwardenCrypto::encryptBytes(privateKeyDer, userKey, &err));
        encOrgKey = BitwardenCrypto::rsaEncrypt(orgKey, publicKeyDer, &err);

        const QByteArray jwtHeader =
            QByteArrayLiteral("{\"alg\":\"HS256\"}").toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
        const QByteArray jwtPayload =
            QJsonDocument(QJsonObject{{QStringLiteral("sub"), userId}})
                .toJson(QJsonDocument::Compact)
                .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
        accessToken = QStringLiteral("%1.%2.sig").arg(QString::fromLatin1(jwtHeader), QString::fromLatin1(jwtPayload));

        Q_ASSERT(tcpServer.listen(QHostAddress::LocalHost, 0));
        connect(&tcpServer, &QTcpServer::newConnection, this, &MockBitwardenServer::handleNewConnection);
        resetData();
    }

    QString baseUrl() const
    {
        return QStringLiteral("http://127.0.0.1:%1").arg(tcpServer.serverPort());
    }

    void resetCounters()
    {
        postFolderCount = 0;
        putFolderCount = 0;
        deleteFolderCount = 0;
        postCipherCount = 0;
        putCipherCount = 0;
        softDeleteCipherCount = 0;
        restoreCipherCount = 0;
        permanentDeleteCipherCount = 0;
        shareCipherCount = 0;
        uploadAttachmentCount = 0;
        deleteAttachmentCount = 0;
        validationErrors.clear();
    }

    void resetData()
    {
        resetCounters();
        folders.clear();
        ciphers.clear();
        attachmentBlobs.clear();

        folders.insert(QStringLiteral("f-work"),
                       QJsonObject{{QStringLiteral("id"), QStringLiteral("f-work")},
                                   {QStringLiteral("name"), BitwardenCrypto::encryptString(QStringLiteral("Work"), userKey)}});

        // Personal login cipher with per-item 64-byte key pointing at local favicon URL
        const QByteArray itemKey = BitwardenCrypto::randomBytes(64);
        const QString wrappedItemKey = QString::fromLatin1(BitwardenCrypto::encryptBytes(itemKey, userKey));
        ciphers.insert(
            QStringLiteral("c-login-1"),
            QJsonObject{
                {QStringLiteral("id"), QStringLiteral("c-login-1")},
                {QStringLiteral("type"), 1},
                {QStringLiteral("key"), wrappedItemKey},
                {QStringLiteral("folderId"), QStringLiteral("f-work")},
                {QStringLiteral("favorite"), false},
                {QStringLiteral("name"), BitwardenCrypto::encryptString(QStringLiteral("Portal Login"), itemKey)},
                {QStringLiteral("notes"), BitwardenCrypto::encryptString(QStringLiteral("initial note"), itemKey)},
                {QStringLiteral("login"),
                 QJsonObject{
                     {QStringLiteral("username"), BitwardenCrypto::encryptString(QStringLiteral("alice"), itemKey)},
                     {QStringLiteral("password"), BitwardenCrypto::encryptString(QStringLiteral("OldPass#1"), itemKey)},
                     {QStringLiteral("totp"), QJsonValue::Null},
                     {QStringLiteral("uris"),
                      QJsonArray{QJsonObject{
                          {QStringLiteral("uri"), BitwardenCrypto::encryptString(baseUrl() + QStringLiteral("/app"), itemKey)},
                          {QStringLiteral("match"), QJsonValue::Null},
                      }}},
                 }},
                {QStringLiteral("fields"), QJsonArray{}},
                {QStringLiteral("passwordHistory"), QJsonArray{}},
                {QStringLiteral("attachments"), QJsonArray{}},
            });

        // Personal passkey cipher
        ciphers.insert(
            QStringLiteral("c-passkey-1"),
            QJsonObject{
                {QStringLiteral("id"), QStringLiteral("c-passkey-1")},
                {QStringLiteral("type"), 1},
                {QStringLiteral("creationDate"), QStringLiteral("2026-01-01T00:00:00.000Z")},
                {QStringLiteral("favorite"), false},
                {QStringLiteral("name"), BitwardenCrypto::encryptString(QStringLiteral("Passkey Account"), userKey)},
                {QStringLiteral("notes"), QJsonValue::Null},
                {QStringLiteral("login"),
                 QJsonObject{
                     {QStringLiteral("username"), BitwardenCrypto::encryptString(QStringLiteral("pkuser"), userKey)},
                     {QStringLiteral("password"), QJsonValue::Null},
                     {QStringLiteral("totp"), QJsonValue::Null},
                     {QStringLiteral("uris"),
                      QJsonArray{QJsonObject{
                          {QStringLiteral("uri"), BitwardenCrypto::encryptString(baseUrl() + QStringLiteral("/pk"), userKey)},
                          {QStringLiteral("match"), QJsonValue::Null},
                      }}},
                     {QStringLiteral("fido2Credentials"),
                      QJsonArray{QJsonObject{
                          {QStringLiteral("credentialId"), BitwardenCrypto::encryptString(QStringLiteral("0011223344556677"), userKey)},
                          {QStringLiteral("keyType"), BitwardenCrypto::encryptString(QStringLiteral("public-key"), userKey)},
                          {QStringLiteral("keyAlgorithm"), BitwardenCrypto::encryptString(QStringLiteral("ECDSA"), userKey)},
                          {QStringLiteral("keyCurve"), BitwardenCrypto::encryptString(QStringLiteral("P-256"), userKey)},
                          {QStringLiteral("keyValue"), BitwardenCrypto::encryptString(QStringLiteral("AQIDBA"), userKey)},
                          {QStringLiteral("rpId"), BitwardenCrypto::encryptString(QStringLiteral("example.com"), userKey)},
                          {QStringLiteral("userHandle"), BitwardenCrypto::encryptString(QStringLiteral("dXNlcg"), userKey)},
                          {QStringLiteral("userName"), BitwardenCrypto::encryptString(QStringLiteral("pkuser"), userKey)},
                          {QStringLiteral("counter"), BitwardenCrypto::encryptString(QStringLiteral("0"), userKey)},
                          {QStringLiteral("discoverable"), BitwardenCrypto::encryptString(QStringLiteral("true"), userKey)},
                          {QStringLiteral("creationDate"), QStringLiteral("2026-01-01T00:00:00.000Z")},
                      }}},
                 }},
                {QStringLiteral("fields"), QJsonArray{}},
                {QStringLiteral("attachments"), QJsonArray{}},
            });

        // Organization shared cipher in Team Shared collection
        ciphers.insert(
            QStringLiteral("c-org-1"),
            QJsonObject{
                {QStringLiteral("id"), QStringLiteral("c-org-1")},
                {QStringLiteral("type"), 1},
                {QStringLiteral("organizationId"), orgId},
                {QStringLiteral("collectionIds"), QJsonArray{collectionId}},
                {QStringLiteral("favorite"), false},
                {QStringLiteral("name"), BitwardenCrypto::encryptString(QStringLiteral("Shared Infra"), orgKey)},
                {QStringLiteral("notes"), QJsonValue::Null},
                {QStringLiteral("login"),
                 QJsonObject{
                     {QStringLiteral("username"), BitwardenCrypto::encryptString(QStringLiteral("ops"), orgKey)},
                     {QStringLiteral("password"), BitwardenCrypto::encryptString(QStringLiteral("OrgSecret!"), orgKey)},
                     {QStringLiteral("totp"), QJsonValue::Null},
                     {QStringLiteral("uris"), QJsonArray{}},
                 }},
                {QStringLiteral("fields"), QJsonArray{}},
                {QStringLiteral("attachments"), QJsonArray{}},
            });
    }

private:
    bool validateCipherPayload(const QJsonObject& obj, QString* errOut)
    {
        if (obj.value(QStringLiteral("encryptedFor")).toString() != userId) {
            *errOut = QStringLiteral("Missing or mismatched encryptedFor (Vaultwarden 1.37.5 422)");
            return false;
        }
        const QString nameEnc = obj.value(QStringLiteral("name")).toString();
        if (nameEnc.isEmpty()) {
            *errOut = QStringLiteral("Cipher name must be non-empty EncString");
            return false;
        }
        const QString itemOrg = obj.value(QStringLiteral("organizationId")).toString();
        const QByteArray baseKey = itemOrg.isEmpty() ? userKey : orgKey;
        QByteArray effectiveKey = baseKey;
        if (!obj.value(QStringLiteral("key")).isNull() && !obj.value(QStringLiteral("key")).toString().isEmpty()) {
            QString kErr;
            const QByteArray raw = BitwardenCrypto::decryptToBytes(obj.value(QStringLiteral("key")).toString(), baseKey, &kErr);
            if (!kErr.isEmpty() || raw.size() != 64) {
                *errOut = QStringLiteral("cipher.key must decrypt directly to raw 64 bytes (got len=%1, err=%2)")
                              .arg(raw.size())
                              .arg(kErr);
                return false;
            }
            effectiveKey = raw;
        }
        const int type = obj.value(QStringLiteral("type")).toInt(0);
        if (type == 1 && !obj.value(QStringLiteral("login")).isObject()) {
            *errOut = QStringLiteral("type=1 cipher missing login object");
            return false;
        }
        if (type == 1) {
            const auto f2 = obj.value(QStringLiteral("login")).toObject().value(QStringLiteral("fido2Credentials")).toArray();
            for (const auto& v : f2) {
                const auto c = v.toObject();
                for (const auto& req : {QStringLiteral("credentialId"),
                                        QStringLiteral("keyType"),
                                        QStringLiteral("keyAlgorithm"),
                                        QStringLiteral("keyCurve"),
                                        QStringLiteral("keyValue"),
                                        QStringLiteral("rpId"),
                                        QStringLiteral("counter"),
                                        QStringLiteral("discoverable")}) {
                    if (c.value(req).toString().isEmpty()) {
                        *errOut = QStringLiteral("fido2Credential missing required field %1").arg(req);
                        return false;
                    }
                }
                if (c.value(QStringLiteral("creationDate")).toString().isEmpty()) {
                    *errOut = QStringLiteral("fido2Credential missing creationDate");
                    return false;
                }
                // Enforce official Bitwarden parseCredentialId() contract:
                // either "b64.<base64url>" or canonical GUID (RFC 4122).
                QString cidErr;
                const QString plainCredId =
                    BitwardenCrypto::decryptString(c.value(QStringLiteral("credentialId")).toString(), effectiveKey, &cidErr);
                static const QRegularExpression guidRe(
                    QStringLiteral("^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$"));
                if (!cidErr.isEmpty()
                    || (!plainCredId.startsWith(QLatin1String("b64.")) && !guidRe.match(plainCredId).hasMatch())) {
                    *errOut = QStringLiteral("fido2Credential credentialId '%1' is neither b64.<b64url> nor GUID")
                                  .arg(plainCredId);
                    return false;
                }
            }
        }
        QString nErr;
        BitwardenCrypto::decryptToBytes(nameEnc, effectiveKey, &nErr);
        if (!nErr.isEmpty()) {
            *errOut = QStringLiteral("name failed to decrypt with effective key: %1").arg(nErr);
            return false;
        }
        return true;
    }

    QByteArray extractMultipartPart(const QByteArray& body, const QByteArray& contentType, const QByteArray& fieldName)
    {
        const int bIdx = contentType.indexOf("boundary=");
        if (bIdx < 0) {
            return {};
        }
        QByteArray boundary = contentType.mid(bIdx + 9).trimmed();
        if (boundary.startsWith('"') && boundary.endsWith('"')) {
            boundary = boundary.mid(1, boundary.size() - 2);
        }
        const QByteArray delim = "--" + boundary;
        const auto parts = body.split('\n'); // simple fallback below
        Q_UNUSED(parts);
        int pos = body.indexOf(delim);
        while (pos >= 0) {
            int next = body.indexOf(delim, pos + delim.size());
            if (next < 0) {
                break;
            }
            const QByteArray chunk = body.mid(pos + delim.size(), next - pos - delim.size());
            const int hdrEnd = chunk.indexOf("\r\n\r\n");
            if (hdrEnd >= 0) {
                const QByteArray hdr = chunk.left(hdrEnd);
                if (hdr.contains("name=\"" + fieldName + "\"")) {
                    QByteArray val = chunk.mid(hdrEnd + 4);
                    if (val.endsWith("\r\n")) {
                        val.chop(2);
                    }
                    return val;
                }
            }
            pos = next;
        }
        return {};
    }

    void handleNewConnection()
    {
        while (auto* socket = tcpServer.nextPendingConnection()) {
            auto buffer = QSharedPointer<QByteArray>::create();
            connect(socket, &QTcpSocket::readyRead, socket, [this, socket, buffer]() {
                buffer->append(socket->readAll());
                const int headerEnd = buffer->indexOf("\r\n\r\n");
                if (headerEnd < 0) {
                    return;
                }
                const QList<QByteArray> lines = buffer->left(headerEnd).split('\n');
                if (lines.isEmpty()) {
                    return;
                }
                int contentLength = 0;
                QByteArray contentType;
                for (int i = 1; i < lines.size(); ++i) {
                    const auto line = lines.at(i).trimmed();
                    if (line.toLower().startsWith("content-length:")) {
                        contentLength = line.mid(15).trimmed().toInt();
                    } else if (line.toLower().startsWith("content-type:")) {
                        contentType = line.mid(13).trimmed();
                    }
                }
                const QByteArray reqBody = buffer->mid(headerEnd + 4);
                if (reqBody.size() < contentLength) {
                    return;
                }

                const QList<QByteArray> reqLine = lines.first().trimmed().split(' ');
                const QByteArray method = reqLine.value(0);
                const QByteArray fullPath = reqLine.value(1);
                const int qIdx = fullPath.indexOf('?');
                const QByteArray path = qIdx >= 0 ? fullPath.left(qIdx) : fullPath;
                const QByteArray bodySlice = reqBody.left(contentLength);

                int status = 200;
                QByteArray respContentType = "application/json";
                QByteArray respBody = QByteArrayLiteral("{}");

                if (path == "/favicon.ico" || path.endsWith("/favicon.ico")) {
                    respContentType = "image/png";
                    respBody = faviconPng;
                } else if (path.endsWith("/accounts/prelogin")) {
                    respBody = QJsonDocument(QJsonObject{{QStringLiteral("kdf"), kdf.type},
                                                         {QStringLiteral("kdfIterations"), kdf.iterations}})
                                   .toJson(QJsonDocument::Compact);
                } else if (path.endsWith("/connect/token")) {
                    QUrlQuery form(QString::fromUtf8(bodySlice));
                    const QString reqUser = form.queryItemValue(QStringLiteral("username"), QUrl::FullyDecoded);
                    const QString reqPass = form.queryItemValue(QStringLiteral("password"), QUrl::FullyDecoded);
                    if (reqUser.compare(email, Qt::CaseInsensitive) != 0 || reqPass.toUtf8() != masterPasswordHash) {
                        status = 400;
                        respBody = QByteArrayLiteral("{\"error\":\"invalid_grant\",\"error_description\":\"Invalid username or password\"}");
                    } else {
                        respBody = QJsonDocument(QJsonObject{{QStringLiteral("access_token"), accessToken},
                                                             {QStringLiteral("token_type"), QStringLiteral("Bearer")},
                                                             {QStringLiteral("expires_in"), 3600},
                                                             {QStringLiteral("Key"), encUserKey},
                                                             {QStringLiteral("PrivateKey"), encPrivateKey},
                                                             {QStringLiteral("Kdf"), kdf.type},
                                                             {QStringLiteral("KdfIterations"), kdf.iterations}})
                                       .toJson(QJsonDocument::Compact);
                    }
                } else if (path.endsWith("/sync")) {
                    QJsonArray fArr;
                    for (const auto& f : folders) {
                        fArr.append(f);
                    }
                    QJsonArray cArr;
                    for (const auto& c : ciphers) {
                        cArr.append(c);
                    }
                    const QJsonObject syncResp{
                        {QStringLiteral("profile"),
                         QJsonObject{
                             {QStringLiteral("id"), userId},
                             {QStringLiteral("email"), email},
                             {QStringLiteral("key"), encUserKey},
                             {QStringLiteral("privateKey"), encPrivateKey},
                             {QStringLiteral("organizations"),
                              QJsonArray{QJsonObject{
                                  {QStringLiteral("id"), orgId},
                                  {QStringLiteral("name"), QStringLiteral("Acme Org")},
                                  {QStringLiteral("key"), encOrgKey},
                              }}},
                         }},
                        {QStringLiteral("folders"), fArr},
                        {QStringLiteral("collections"),
                         QJsonArray{QJsonObject{
                             {QStringLiteral("id"), collectionId},
                             {QStringLiteral("organizationId"), orgId},
                             {QStringLiteral("name"), BitwardenCrypto::encryptString(QStringLiteral("Team Shared"), orgKey)},
                             {QStringLiteral("readOnly"), false},
                         }}},
                        {QStringLiteral("ciphers"), cArr},
                        {QStringLiteral("sends"), QJsonArray{}},
                    };
                    respBody = QJsonDocument(syncResp).toJson(QJsonDocument::Compact);
                } else if (method == "POST" && path.endsWith("/folders")) {
                    ++postFolderCount;
                    auto obj = QJsonDocument::fromJson(bodySlice).object();
                    const QString fid = QStringLiteral("f-%1").arg(nextId++);
                    obj.insert(QStringLiteral("id"), fid);
                    folders.insert(fid, obj);
                    respBody = QJsonDocument(obj).toJson(QJsonDocument::Compact);
                } else if (method == "PUT" && path.contains("/folders/")) {
                    ++putFolderCount;
                    const QString fid = QString::fromUtf8(path.mid(path.lastIndexOf('/') + 1));
                    auto obj = QJsonDocument::fromJson(bodySlice).object();
                    obj.insert(QStringLiteral("id"), fid);
                    folders.insert(fid, obj);
                    respBody = QJsonDocument(obj).toJson(QJsonDocument::Compact);
                } else if (method == "DELETE" && path.contains("/folders/")) {
                    ++deleteFolderCount;
                    const QString fid = QString::fromUtf8(path.mid(path.lastIndexOf('/') + 1));
                    folders.remove(fid);
                } else if (method == "POST" && path.endsWith("/ciphers")) {
                    ++postCipherCount;
                    auto obj = QJsonDocument::fromJson(bodySlice).object();
                    QString vErr;
                    if (!validateCipherPayload(obj, &vErr)) {
                        validationErrors.append(QStringLiteral("POST /ciphers: ") + vErr);
                        status = 422;
                        respBody = QJsonDocument(QJsonObject{{QStringLiteral("message"), vErr}}).toJson(QJsonDocument::Compact);
                    } else {
                        const QString cid = QStringLiteral("c-%1").arg(nextId++);
                        obj.insert(QStringLiteral("id"), cid);
                        obj.insert(QStringLiteral("creationDate"), QStringLiteral("2026-12-17T00:00:00.000Z"));
                        obj.insert(QStringLiteral("revisionDate"), QStringLiteral("2026-12-17T00:00:00.000Z"));
                        obj.insert(QStringLiteral("attachments"), QJsonArray{});
                        ciphers.insert(cid, obj);
                        respBody = QJsonDocument(obj).toJson(QJsonDocument::Compact);
                    }
                } else if (method == "POST" && path.contains("/ciphers/") && path.endsWith("/share")) {
                    ++shareCipherCount;
                    const QString p = QString::fromUtf8(path);
                    const QString cid = p.section('/', -2, -2);
                    const auto reqObj = QJsonDocument::fromJson(bodySlice).object();
                    auto cipherObj = reqObj.value(QStringLiteral("cipher")).toObject();
                    QString vErr;
                    if (!validateCipherPayload(cipherObj, &vErr)) {
                        validationErrors.append(QStringLiteral("POST /share: ") + vErr);
                        status = 422;
                        respBody = QJsonDocument(QJsonObject{{QStringLiteral("message"), vErr}}).toJson(QJsonDocument::Compact);
                    } else {
                        cipherObj.insert(QStringLiteral("id"), cid);
                        cipherObj.insert(QStringLiteral("collectionIds"), reqObj.value(QStringLiteral("collectionIds")).toArray());
                        cipherObj.insert(QStringLiteral("attachments"), ciphers.value(cid).value(QStringLiteral("attachments")).toArray());
                        ciphers.insert(cid, cipherObj);
                        respBody = QJsonDocument(cipherObj).toJson(QJsonDocument::Compact);
                    }
                } else if (method == "POST" && path.contains("/ciphers/") && path.endsWith("/attachment/v2")) {
                    const QString p = QString::fromUtf8(path);
                    const QString cid = p.section('/', -3, -3);
                    const auto reqObj = QJsonDocument::fromJson(bodySlice).object();
                    const QString attId = QStringLiteral("att-%1").arg(nextId++);
                    const QString attKeyEnc = reqObj.value(QStringLiteral("key")).toString();
                    const QString fileNameEnc = reqObj.value(QStringLiteral("fileName")).toString();
                    // Validate attachment key decrypts directly to raw 64 bytes
                    auto cipherObj = ciphers.value(cid);
                    QByteArray effKey = cipherObj.value(QStringLiteral("organizationId")).toString().isEmpty() ? userKey : orgKey;
                    if (!cipherObj.value(QStringLiteral("key")).toString().isEmpty()) {
                        effKey = BitwardenCrypto::decryptToBytes(cipherObj.value(QStringLiteral("key")).toString(), effKey);
                    }
                    QString kErr;
                    const QByteArray rawAttKey = BitwardenCrypto::decryptToBytes(attKeyEnc, effKey, &kErr);
                    if (!kErr.isEmpty() || rawAttKey.size() != 64) {
                        const QString msg = QStringLiteral("attachment.key must be raw 64 bytes (got %1)").arg(rawAttKey.size());
                        validationErrors.append(msg);
                        status = 422;
                        respBody = QJsonDocument(QJsonObject{{QStringLiteral("message"), msg}}).toJson(QJsonDocument::Compact);
                    } else {
                        auto atts = cipherObj.value(QStringLiteral("attachments")).toArray();
                        atts.append(QJsonObject{
                            {QStringLiteral("id"), attId},
                            {QStringLiteral("fileName"), fileNameEnc},
                            {QStringLiteral("key"), attKeyEnc},
                            {QStringLiteral("size"), reqObj.value(QStringLiteral("fileSize")).toVariant().toString()},
                            {QStringLiteral("url"), baseUrl() + QStringLiteral("/api/ciphers/%1/attachment/%2/download").arg(cid, attId)},
                        });
                        cipherObj.insert(QStringLiteral("attachments"), atts);
                        ciphers.insert(cid, cipherObj);
                        respBody = QJsonDocument(QJsonObject{
                                                     {QStringLiteral("attachmentId"), attId},
                                                     {QStringLiteral("fileUploadType"), 0},
                                                     {QStringLiteral("url"), QStringLiteral("/ciphers/%1/attachment/%2").arg(cid, attId)},
                                                     {QStringLiteral("cipherResponse"), cipherObj},
                                                 })
                                       .toJson(QJsonDocument::Compact);
                    }
                } else if (method == "POST" && path.contains("/attachment/")) {
                    ++uploadAttachmentCount;
                    const QString p = QString::fromUtf8(path);
                    const QString attId = p.section('/', -1, -1);
                    const QString cid = p.section('/', -3, -3);
                    const QByteArray data = extractMultipartPart(bodySlice, contentType, "data");
                    attachmentBlobs.insert(cid + "/" + attId, data.isEmpty() ? bodySlice : data);
                    respBody = QJsonDocument(ciphers.value(cid)).toJson(QJsonDocument::Compact);
                } else if (method == "GET" && path.contains("/attachment/") && path.endsWith("/download")) {
                    const QString p = QString::fromUtf8(path);
                    const QString attId = p.section('/', -2, -2);
                    const QString cid = p.section('/', -4, -4);
                    respContentType = "application/octet-stream";
                    respBody = attachmentBlobs.value(cid + "/" + attId);
                } else if (method == "GET" && path.contains("/attachment/")) {
                    const QString p = QString::fromUtf8(path);
                    const QString attId = p.section('/', -1, -1);
                    const QString cid = p.section('/', -3, -3);
                    QJsonObject attObj;
                    for (const auto& a : ciphers.value(cid).value(QStringLiteral("attachments")).toArray()) {
                        if (a.toObject().value(QStringLiteral("id")).toString() == attId) {
                            attObj = a.toObject();
                            break;
                        }
                    }
                    respBody = QJsonDocument(attObj).toJson(QJsonDocument::Compact);
                } else if (method == "DELETE" && path.contains("/attachment/")) {
                    ++deleteAttachmentCount;
                    const QString p = QString::fromUtf8(path);
                    const QString attId = p.section('/', -1, -1);
                    const QString cid = p.section('/', -3, -3);
                    auto cipherObj = ciphers.value(cid);
                    QJsonArray kept;
                    for (const auto& a : cipherObj.value(QStringLiteral("attachments")).toArray()) {
                        if (a.toObject().value(QStringLiteral("id")).toString() != attId) {
                            kept.append(a);
                        }
                    }
                    cipherObj.insert(QStringLiteral("attachments"), kept);
                    ciphers.insert(cid, cipherObj);
                    attachmentBlobs.remove(cid + "/" + attId);
                } else if (method == "PUT" && path.contains("/ciphers/") && path.endsWith("/delete")) {
                    ++softDeleteCipherCount;
                    const QString p = QString::fromUtf8(path);
                    const QString cid = p.section('/', -2, -2);
                    auto obj = ciphers.value(cid);
                    obj.insert(QStringLiteral("deletedDate"), QStringLiteral("2026-12-17T00:00:00.000Z"));
                    ciphers.insert(cid, obj);
                } else if (method == "PUT" && path.contains("/ciphers/") && path.endsWith("/restore")) {
                    ++restoreCipherCount;
                    const QString p = QString::fromUtf8(path);
                    const QString cid = p.section('/', -2, -2);
                    auto obj = ciphers.value(cid);
                    obj.remove(QStringLiteral("deletedDate"));
                    ciphers.insert(cid, obj);
                } else if (method == "PUT" && path.contains("/ciphers/")) {
                    ++putCipherCount;
                    const QString cid = QString::fromUtf8(path.mid(path.lastIndexOf('/') + 1));
                    auto obj = QJsonDocument::fromJson(bodySlice).object();
                    QString vErr;
                    if (!validateCipherPayload(obj, &vErr)) {
                        validationErrors.append(QStringLiteral("PUT /ciphers/%1: %2").arg(cid, vErr));
                        status = 422;
                        respBody = QJsonDocument(QJsonObject{{QStringLiteral("message"), vErr}}).toJson(QJsonDocument::Compact);
                    } else {
                        obj.insert(QStringLiteral("id"), cid);
                        obj.insert(QStringLiteral("revisionDate"), QStringLiteral("2026-12-17T00:01:00.000Z"));
                        obj.insert(QStringLiteral("attachments"), ciphers.value(cid).value(QStringLiteral("attachments")).toArray());
                        ciphers.insert(cid, obj);
                        respBody = QJsonDocument(obj).toJson(QJsonDocument::Compact);
                    }
                } else if (method == "DELETE" && path.contains("/ciphers/")) {
                    ++permanentDeleteCipherCount;
                    const QString cid = QString::fromUtf8(path.mid(path.lastIndexOf('/') + 1));
                    ciphers.remove(cid);
                }

                const QByteArray statusLine =
                    status == 200 ? "HTTP/1.1 200 OK"
                                  : (status == 422 ? "HTTP/1.1 422 Unprocessable Entity" : "HTTP/1.1 400 Bad Request");
                QByteArray response = statusLine + "\r\nContent-Type: " + respContentType
                                      + "\r\nConnection: close\r\nContent-Length: " + QByteArray::number(respBody.size())
                                      + "\r\n\r\n" + respBody;
                socket->write(response);
                socket->flush();
                socket->disconnectFromHost();
                socket->deleteLater();
            });
        }
    }
};

int main(int argc, char* argv[])
{
    QStandardPaths::setTestModeEnabled(true);
    Application app(argc, argv);
    app.setApplicationName("KeePassXC");
    app.setApplicationVersion(KEEPASSXC_VERSION);
    app.setQuitOnLastWindowClosed(false);
    app.applyTheme();
    TestGuiBitwarden tc;
    QTEST_SET_MAIN_SOURCE_PATH
    return QTest::qExec(&tc, argc, argv);
}

TestGuiBitwarden::~TestGuiBitwarden() = default;

void TestGuiBitwarden::initTestCase()
{
    QVERIFY(Crypto::init());
    const auto configFile = TemporaryFile::createTempConfigFile();
    Config::createConfigFromFile(configFile, configFile);
    config()->set(Config::GUI_CheckForUpdates, false);
    config()->set(Config::UpdateCheckMessageShown, true);
    config()->set(Config::Messages_HidePreReleaseWarning, true);
    QLocale::setDefault(QLocale::c());
    Application::bootstrap();

    m_server = new MockBitwardenServer();
    m_mainWindow.reset(new MainWindow());
    m_tabWidget = m_mainWindow->findChild<DatabaseTabWidget*>("tabWidget");
    QVERIFY(m_tabWidget);
    m_mainWindow->show();
    m_mainWindow->resize(1024, 768);
}

void TestGuiBitwarden::cleanupTestCase()
{
    m_mainWindow.reset();
    delete m_server;
    m_server = nullptr;
}

void TestGuiBitwarden::init()
{
    config()->resetToDefaults();
    config()->set(Config::GUI_CheckForUpdates, false);
    config()->set(Config::UpdateCheckMessageShown, true);
    config()->set(Config::Messages_HidePreReleaseWarning, true);
    config()->set(Config::AutoSaveAfterEveryChange, false);
    config()->set(Config::AutoSaveOnExit, false);
    config()->set(Config::Security_IconDownloadFallback, false);
    m_server->resetData();

    while (m_tabWidget->count() > 0) {
        auto* dbw = m_tabWidget->databaseWidgetFromIndex(0);
        if (dbw && dbw->database()) {
            dbw->database()->markAsClean();
        }
        m_tabWidget->closeDatabaseTab(0);
    }
}

void TestGuiBitwarden::cleanup()
{
    QVERIFY2(m_server->validationErrors.isEmpty(), qPrintable(m_server->validationErrors.join("\n")));
    while (m_tabWidget->count() > 0) {
        auto* dbw = m_tabWidget->databaseWidgetFromIndex(0);
        if (dbw && dbw->database()) {
            dbw->database()->markAsClean();
        }
        m_tabWidget->closeDatabaseTab(0);
    }
}

QAction* TestGuiBitwarden::findAction(const QString& name) const
{
    return m_mainWindow->findChild<QAction*>(name);
}

DatabaseWidget* TestGuiBitwarden::unlockViaUi(const QString& passwordOverride)
{
    if (m_tabWidget->count() == 0) {
        m_tabWidget->openBitwardenDatabase();
        QApplication::processEvents();
    }
    auto* dbWidget = m_tabWidget->currentDatabaseWidget();
    if (!dbWidget) {
        return nullptr;
    }
    DatabaseOpenWidget* openWidget = nullptr;
    if (auto* dlg = m_tabWidget->findChild<DatabaseOpenDialog*>()) {
        if (dlg->isVisible()) {
            openWidget = dlg->findChild<DatabaseOpenWidget*>();
        }
    }
    if (!openWidget) {
        openWidget = dbWidget->findChild<DatabaseOpenWidget*>();
    }
    if (!openWidget) {
        return nullptr;
    }
    auto* selfHostedBox = openWidget->findChild<QCheckBox*>("bitwardenSelfHostedCheckBox");
    auto* serverUrlEdit = openWidget->findChild<QLineEdit*>("bitwardenServerUrl");
    auto* emailEdit = openWidget->findChild<QLineEdit*>("bitwardenEmail");
    auto* passWidget = openWidget->findChild<PasswordWidget*>("bitwardenPassword");
    auto* buttonBox = openWidget->findChild<QDialogButtonBox*>("buttonBox");
    if (!selfHostedBox || !serverUrlEdit || !emailEdit || !passWidget || !buttonBox) {
        return nullptr;
    }
    selfHostedBox->setChecked(true);
    serverUrlEdit->setText(m_server->baseUrl());
    emailEdit->setText(m_server->email);
    passWidget->setText(passwordOverride.isNull() ? m_server->password : passwordOverride);
    auto* okBtn = buttonBox->button(QDialogButtonBox::Ok);
    if (!okBtn) {
        return nullptr;
    }
    QTest::mouseClick(okBtn, Qt::LeftButton);
    QApplication::processEvents();
    return dbWidget;
}

void TestGuiBitwarden::selectGroupByName(DatabaseWidget* dbWidget, const QString& name)
{
    auto* groupView = dbWidget->findChild<GroupView*>();
    QVERIFY(groupView);
    Group* target = nullptr;
    auto* root = dbWidget->database()->rootGroup();
    if (root->name() == name) {
        target = root;
    } else {
        std::function<Group*(Group*)> findRec = [&](Group* g) -> Group* {
            for (auto* c : g->children()) {
                if (c->name() == name) {
                    return c;
                }
                if (auto* nested = findRec(c)) {
                    return nested;
                }
            }
            return nullptr;
        };
        target = findRec(root);
    }
    QVERIFY2(target, qPrintable(QStringLiteral("Group not found: %1").arg(name)));
    groupView->setCurrentGroup(target);
    QApplication::processEvents();
}

void TestGuiBitwarden::selectEntryByTitle(DatabaseWidget* dbWidget, const QString& title)
{
    auto* entryView = dbWidget->findChild<EntryView*>();
    QVERIFY(entryView);
    Entry* target = nullptr;
    for (auto* e : dbWidget->database()->rootGroup()->entriesRecursive(false)) {
        if (e && e->title() == title) {
            target = e;
            break;
        }
    }
    QVERIFY2(target, qPrintable(QStringLiteral("Entry not found: %1").arg(title)));
    if (target->group()) {
        dbWidget->findChild<GroupView*>()->setCurrentGroup(target->group());
        QApplication::processEvents();
    }
    entryView->setCurrentEntry(target);
    QApplication::processEvents();
}

void TestGuiBitwarden::testUnlockWrongAndCorrectPassword()
{
    // 1. Wrong password shows error message and stays locked
    auto* dbWidget = unlockViaUi(QStringLiteral("wrong-password"));
    QVERIFY(dbWidget);
    QVERIFY(dbWidget->isLocked());
    // Tab title must NOT contain "[New Database]"
    QVERIFY(!dbWidget->displayName().contains(QStringLiteral("[New Database]")));

    // 2. Correct password unlocks the vault cleanly
    dbWidget = unlockViaUi();
    QVERIFY(dbWidget);
    QVERIFY(!dbWidget->isLocked());
    QVERIFY(dbWidget->isRemoteStorageBackend());
    QCOMPARE(dbWidget->displayName(), QStringLiteral("Bitwarden"));
    QVERIFY(!dbWidget->displayName().contains(QStringLiteral("[New Database]")));
    QVERIFY(dbWidget->storageBackend()->config().syncIntervalSeconds == 300);
    QVERIFY(dbWidget->database()->rootGroup()->entriesRecursive(false).size() == 3);
}

void TestGuiBitwarden::testMenuAndGroupActionGating()
{
    auto* dbWidget = unlockViaUi();
    QVERIFY(dbWidget && !dbWidget->isLocked());

    // Database-level actions for Bitwarden
    QVERIFY(findAction("actionDatabaseSync")->isEnabled());
    QVERIFY(findAction("actionDatabaseSaveAs")->isEnabled());
    QVERIFY(findAction("actionDatabaseSaveBackup")->isEnabled());
    QVERIFY(findAction("actionExportJson")->isVisible());
    QVERIFY(findAction("actionDatabaseSettings")->isEnabled());
    QVERIFY(findAction("actionReports")->isEnabled());
    QVERIFY(findAction("actionLockDatabase")->isEnabled());
    // Unsupported KDBX-only actions must be disabled
    QVERIFY(!findAction("actionDatabaseSecurity")->isEnabled());
    QVERIFY(!findAction("actionDatabaseMerge")->isEnabled());
    auto* remoteSyncMenu = m_mainWindow->findChild<QMenu*>("menuRemoteSync");
    QVERIFY(remoteSyncMenu);
    QVERIFY(!remoteSyncMenu->isEnabled());

    // On Root group: can create folder, cannot edit/delete/clone root
    selectGroupByName(dbWidget, QStringLiteral("Bitwarden"));
    QVERIFY(findAction("actionGroupNew")->isEnabled());
    QVERIFY(!findAction("actionGroupEdit")->isEnabled());
    QVERIFY(!findAction("actionGroupDelete")->isEnabled());
    QVERIFY(!findAction("actionGroupClone")->isEnabled());

    // On normal Bitwarden folder ("Work"): full folder actions enabled
    selectGroupByName(dbWidget, QStringLiteral("Work"));
    QVERIFY(findAction("actionGroupNew")->isEnabled());
    QVERIFY(findAction("actionGroupEdit")->isEnabled());
    QVERIFY(findAction("actionGroupClone")->isEnabled());
    QVERIFY(findAction("actionGroupDelete")->isEnabled());
    QVERIFY(findAction("actionGroupDownloadFavicons")->isEnabled());

    // On entry inside Work: entry actions enabled, Expire disabled
    selectEntryByTitle(dbWidget, QStringLiteral("Portal Login"));
    QVERIFY(findAction("actionEntryEdit")->isEnabled());
    QVERIFY(findAction("actionEntryClone")->isEnabled());
    QVERIFY(findAction("actionEntryDelete")->isEnabled());
    QVERIFY(findAction("actionEntryDownloadIcon")->isEnabled());
    QVERIFY(findAction("actionEntryMoveToCollection")->isVisible());
    QVERIFY(findAction("actionEntryMoveToCollection")->isEnabled());
    QVERIFY(!findAction("actionEntryExpire")->isEnabled());

    // On Collection group ("Team Shared"): cannot create sub-folder, edit, clone, or delete
    selectGroupByName(dbWidget, QStringLiteral("Team Shared"));
    QVERIFY(!findAction("actionGroupNew")->isEnabled());
    QVERIFY(!findAction("actionGroupEdit")->isEnabled());
    QVERIFY(!findAction("actionGroupClone")->isEnabled());
    QVERIFY(!findAction("actionGroupDelete")->isEnabled());

    // On Recycle Bin ("Bitwarden Trash"): cannot create/edit/clone/delete, CAN empty
    selectGroupByName(dbWidget, QStringLiteral("Bitwarden Trash"));
    QVERIFY(!findAction("actionGroupNew")->isEnabled());
    QVERIFY(!findAction("actionGroupEdit")->isEnabled());
    QVERIFY(!findAction("actionGroupClone")->isEnabled());
    QVERIFY(!findAction("actionGroupDelete")->isEnabled());
    QVERIFY(findAction("actionGroupEmptyRecycleBin")->isEnabled());
}

void TestGuiBitwarden::testEntryCrudCopySearchAndTotpUi()
{
    auto* dbWidget = unlockViaUi();
    QVERIFY(dbWidget && !dbWidget->isLocked());
    selectGroupByName(dbWidget, QStringLiteral("Work"));

    // 1. Create entry via UI (EditEntryWidget)
    findAction("actionEntryNew")->trigger();
    QApplication::processEvents();
    QCOMPARE(dbWidget->currentMode(), DatabaseWidget::Mode::EditEntryMode);
    auto* editEntry = qobject_cast<EditEntryWidget*>(dbWidget->currentWidget());
    QVERIFY(editEntry);
    editEntry->findChild<QLineEdit*>("titleEdit")->setText(QStringLiteral("UI Created Entry"));
    auto* userCombo = editEntry->findChild<QComboBox*>("usernameComboBox");
    QVERIFY(userCombo);
    userCombo->setCurrentText(QStringLiteral("newuser"));
    editEntry->findChild<PasswordWidget*>("passwordEdit")->setText(QStringLiteral("NewPass#123"));
    if (auto* repeat = editEntry->findChild<PasswordWidget*>("repeatPasswordEdit")) {
        repeat->setText(QStringLiteral("NewPass#123"));
    }
    editEntry->findChild<QLineEdit*>("urlEdit")->setText(QStringLiteral("https://created.example.com"));
    editEntry->findChild<QPlainTextEdit*>("notesEdit")->setPlainText(QStringLiteral("UI note body"));
    auto* entryButtons = editEntry->findChild<QDialogButtonBox*>("buttonBox");
    QVERIFY(entryButtons);
    QTest::mouseClick(entryButtons->button(QDialogButtonBox::Ok), Qt::LeftButton);
    QApplication::processEvents();
    QCOMPARE(dbWidget->currentMode(), DatabaseWidget::Mode::ViewMode);

    // Save via actionDatabaseSave -> must POST /ciphers with valid Vaultwarden payload
    m_server->resetCounters();
    findAction("actionDatabaseSave")->trigger();
    QApplication::processEvents();
    QCOMPARE(m_server->postCipherCount, 1);
    QVERIFY(!dbWidget->database()->isModified());

    // 2. Copy actions via UI
    selectEntryByTitle(dbWidget, QStringLiteral("UI Created Entry"));
    findAction("actionEntryCopyTitle")->trigger();
    QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("UI Created Entry"));
    findAction("actionEntryCopyUsername")->trigger();
    QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("newuser"));
    findAction("actionEntryCopyPassword")->trigger();
    QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("NewPass#123"));
    findAction("actionEntryCopyURL")->trigger();
    QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("https://created.example.com"));
    findAction("actionEntryCopyNotes")->trigger();
    QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("UI note body"));

    // 3. Edit password + Favorite tag -> verify PUT /ciphers with passwordHistory + favorite
    findAction("actionEntryEdit")->trigger();
    QApplication::processEvents();
    editEntry->findChild<PasswordWidget*>("passwordEdit")->setText(QStringLiteral("RotatedPass#456"));
    if (auto* repeat = editEntry->findChild<PasswordWidget*>("repeatPasswordEdit")) {
        repeat->setText(QStringLiteral("RotatedPass#456"));
    }
    QTest::mouseClick(entryButtons->button(QDialogButtonBox::Ok), Qt::LeftButton);
    QApplication::processEvents();
    selectEntryByTitle(dbWidget, QStringLiteral("UI Created Entry"));
    dbWidget->currentSelectedEntry()->addTag(QStringLiteral("Favorite"));
    m_server->resetCounters();
    findAction("actionDatabaseSave")->trigger();
    QApplication::processEvents();
    QCOMPARE(m_server->putCipherCount, 1);

    // 4a. Create TOTP via TotpSetupDialog (non-blocking open())
    selectEntryByTitle(dbWidget, QStringLiteral("UI Created Entry"));
    findAction("actionEntrySetupTotp")->trigger();
    QTRY_VERIFY(qobject_cast<TotpSetupDialog*>(QApplication::activeModalWidget()));
    {
        auto* dlg = qobject_cast<TotpSetupDialog*>(QApplication::activeModalWidget());
        auto* seedEdit = dlg->findChild<QLineEdit*>("seedEdit");
        QVERIFY(seedEdit);
        seedEdit->setText(QStringLiteral("JBSWY3DPEHPK3PXP"));
        auto* bb = dlg->findChild<QDialogButtonBox*>("buttonBox");
        QVERIFY(bb);
        QTest::mouseClick(bb->button(QDialogButtonBox::Ok), Qt::LeftButton);
    }
    QApplication::processEvents();
    QVERIFY(findAction("actionEntryTotp")->isEnabled());
    m_server->resetCounters();
    QTRY_VERIFY(findAction("actionDatabaseSave")->isEnabled());
    findAction("actionDatabaseSave")->trigger();
    QApplication::processEvents();
    QCOMPARE(m_server->putCipherCount, 1);

    // 4b. Modify TOTP via TotpSetupDialog -> Save -> Sync verifies updated secret
    findAction("actionEntrySetupTotp")->trigger();
    QTRY_VERIFY(qobject_cast<TotpSetupDialog*>(QApplication::activeModalWidget()));
    {
        auto* dlg = qobject_cast<TotpSetupDialog*>(QApplication::activeModalWidget());
        auto* seedEdit = dlg->findChild<QLineEdit*>("seedEdit");
        QVERIFY(seedEdit);
        QCOMPARE(seedEdit->text(), QStringLiteral("JBSWY3DPEHPK3PXP"));
        seedEdit->setText(QStringLiteral("MFRGGZDFMZTWQ2LK"));
        auto* bb = dlg->findChild<QDialogButtonBox*>("buttonBox");
        QVERIFY(bb);
        QTest::mouseClick(bb->button(QDialogButtonBox::Ok), Qt::LeftButton);
    }
    QApplication::processEvents();
    m_server->resetCounters();
    QTRY_VERIFY(findAction("actionDatabaseSave")->isEnabled());
    findAction("actionDatabaseSave")->trigger();
    QApplication::processEvents();
    QCOMPARE(m_server->putCipherCount, 1);
    findAction("actionDatabaseSync")->trigger();
    QApplication::processEvents();
    selectEntryByTitle(dbWidget, QStringLiteral("UI Created Entry"));
    QVERIFY(dbWidget->currentSelectedEntry()->hasTotp());
    QCOMPARE(dbWidget->currentSelectedEntry()->totpSettings()->key, QStringLiteral("MFRGGZDFMZTWQ2LK"));

    // 4c. Delete TOTP via TotpSetupDialog (clear seed + confirm Delete) -> Save -> Sync verifies gone
    findAction("actionEntrySetupTotp")->trigger();
    QTRY_VERIFY(qobject_cast<TotpSetupDialog*>(QApplication::activeModalWidget()));
    {
        auto* dlg = qobject_cast<TotpSetupDialog*>(QApplication::activeModalWidget());
        auto* seedEdit = dlg->findChild<QLineEdit*>("seedEdit");
        QVERIFY(seedEdit);
        seedEdit->clear();
        QTimer::singleShot(10, []() {
            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                for (auto* btn : box->buttons()) {
                    if (btn->text().contains(QStringLiteral("Delete"), Qt::CaseInsensitive)) {
                        QTest::mouseClick(btn, Qt::LeftButton);
                        break;
                    }
                }
            }
        });
        auto* bb = dlg->findChild<QDialogButtonBox*>("buttonBox");
        QVERIFY(bb);
        QTest::mouseClick(bb->button(QDialogButtonBox::Ok), Qt::LeftButton);
    }
    QApplication::processEvents();
    QVERIFY(!findAction("actionEntryTotp")->isEnabled());
    m_server->resetCounters();
    QTRY_VERIFY(findAction("actionDatabaseSave")->isEnabled());
    findAction("actionDatabaseSave")->trigger();
    QApplication::processEvents();
    QCOMPARE(m_server->putCipherCount, 1);
    findAction("actionDatabaseSync")->trigger();
    QApplication::processEvents();
    selectEntryByTitle(dbWidget, QStringLiteral("UI Created Entry"));
    QVERIFY(!dbWidget->currentSelectedEntry()->hasTotp());
    QVERIFY(!findAction("actionEntryTotp")->isEnabled());

    // 5. Clone entry via CloneDialog (non-blocking open())
    findAction("actionEntryClone")->trigger();
    QTRY_VERIFY(qobject_cast<CloneDialog*>(QApplication::activeModalWidget()));
    {
        auto* dlg = qobject_cast<CloneDialog*>(QApplication::activeModalWidget());
        auto* bb = dlg->findChild<QDialogButtonBox*>("buttonBox");
        QVERIFY(bb);
        QTest::mouseClick(bb->button(QDialogButtonBox::Ok), Qt::LeftButton);
    }
    QApplication::processEvents();
    m_server->resetCounters();
    QVERIFY(findAction("actionDatabaseSave")->isEnabled());
    findAction("actionDatabaseSave")->trigger();
    QApplication::processEvents();
    QCOMPARE(m_server->postCipherCount, 1);

    // 6. SearchWidget UI filtering
    auto* searchWidget = m_mainWindow->findChild<SearchWidget*>();
    QVERIFY(searchWidget);
    dbWidget->search(QStringLiteral("UI Created Entry"));
    QApplication::processEvents();
    QVERIFY(dbWidget->isSearchActive());
    auto* entryView = dbWidget->findChild<EntryView*>();
    QVERIFY(entryView->model()->rowCount() >= 2);
    dbWidget->endSearch();
    QApplication::processEvents();
}

void TestGuiBitwarden::testGroupCrudAndRecycleUi()
{
    auto* dbWidget = unlockViaUi();
    QVERIFY(dbWidget && !dbWidget->isLocked());
    selectGroupByName(dbWidget, QStringLiteral("Bitwarden"));

    // 1. Create folder via EditGroupWidget
    findAction("actionGroupNew")->trigger();
    QApplication::processEvents();
    QCOMPARE(dbWidget->currentMode(), DatabaseWidget::Mode::EditGroupMode);
    auto* editGroup = qobject_cast<EditGroupWidget*>(dbWidget->currentWidget());
    QVERIFY(editGroup);
    editGroup->findChild<QLineEdit*>("editName")->setText(QStringLiteral("Projects"));
    auto* groupButtons = editGroup->findChild<QDialogButtonBox*>("buttonBox");
    QVERIFY(groupButtons);
    QTest::mouseClick(groupButtons->button(QDialogButtonBox::Ok), Qt::LeftButton);
    QApplication::processEvents();

    m_server->resetCounters();
    findAction("actionDatabaseSave")->trigger();
    QApplication::processEvents();
    QCOMPARE(m_server->postFolderCount, 1);

    // 2. Rename folder via UI
    selectGroupByName(dbWidget, QStringLiteral("Projects"));
    findAction("actionGroupEdit")->trigger();
    QApplication::processEvents();
    editGroup->findChild<QLineEdit*>("editName")->setText(QStringLiteral("ProjectsRenamed"));
    QTest::mouseClick(groupButtons->button(QDialogButtonBox::Ok), Qt::LeftButton);
    QApplication::processEvents();

    m_server->resetCounters();
    findAction("actionDatabaseSave")->trigger();
    QApplication::processEvents();
    QCOMPARE(m_server->putFolderCount, 1);

    // 3. Delete folder "Work" (non-permanent) via UI -> entries soft-deleted into Recycle Bin
    selectGroupByName(dbWidget, QStringLiteral("Work"));
    m_server->resetCounters();
    QTimer::singleShot(10, []() {
        if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
            for (auto* btn : box->buttons()) {
                if (btn->text().contains(QStringLiteral("Move"), Qt::CaseInsensitive)) {
                    QTest::mouseClick(btn, Qt::LeftButton);
                    break;
                }
            }
        }
    });
    findAction("actionGroupDelete")->trigger();
    QApplication::processEvents();
    QTRY_COMPARE(m_server->deleteFolderCount, 1);
    QCOMPARE(m_server->softDeleteCipherCount, 1);
    QVERIFY(!dbWidget->database()->rootGroup()->findChildByName(QStringLiteral("Work")));
    QCOMPARE(dbWidget->database()->metadata()->recycleBin()->entries().size(), 1);
}

void TestGuiBitwarden::testRecycleBinRestoreAfterLockAndEmptyUi()
{
    auto* dbWidget = unlockViaUi();
    QVERIFY(dbWidget && !dbWidget->isLocked());

    // 1. Delete "Portal Login" (moves to recycle bin) via UI
    selectEntryByTitle(dbWidget, QStringLiteral("Portal Login"));
    QTimer::singleShot(10, []() {
        if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
            for (auto* btn : box->buttons()) {
                if (btn->text().contains(QStringLiteral("Move"), Qt::CaseInsensitive)
                    || btn->text().contains(QStringLiteral("Yes"), Qt::CaseInsensitive)) {
                    QTest::mouseClick(btn, Qt::LeftButton);
                    break;
                }
            }
        }
    });
    findAction("actionEntryDelete")->trigger();
    QApplication::processEvents();
    m_server->resetCounters();
    findAction("actionDatabaseSave")->trigger();
    QApplication::processEvents();
    QCOMPARE(m_server->softDeleteCipherCount, 1);

    // 2. Lock -> verify locked & session cleared -> Unlock again
    findAction("actionLockDatabase")->trigger();
    QApplication::processEvents();
    QVERIFY(dbWidget->isLocked());
    QVERIFY(!dbWidget->storageBackend());
    QVERIFY(!dbWidget->displayName().contains(QStringLiteral("[New Database]")));

    dbWidget = unlockViaUi();
    QVERIFY(dbWidget && !dbWidget->isLocked());

    // 3. Select Recycle Bin -> select deleted entry -> click Restore via UI!
    selectGroupByName(dbWidget, QStringLiteral("Bitwarden Trash"));
    selectEntryByTitle(dbWidget, QStringLiteral("Portal Login"));
    QVERIFY(findAction("actionEntryRestore")->isVisible());
    QVERIFY(findAction("actionEntryRestore")->isEnabled());
    m_server->resetCounters();
    findAction("actionEntryRestore")->trigger();
    QApplication::processEvents();
    QCOMPARE(m_server->restoreCipherCount, 1);
    QCOMPARE(dbWidget->database()->metadata()->recycleBin()->entries().size(), 0);
    // Must have been restored back to its original "Work" folder!
    auto* work = dbWidget->database()->rootGroup()->findChildByName(QStringLiteral("Work"));
    QVERIFY(work);
    QCOMPARE(work->entries().size(), 1);
    QCOMPARE(work->entries().first()->title(), QStringLiteral("Portal Login"));

    // 4. Delete again and test Empty Recycle Bin via UI -> permanent DELETE /ciphers/{id}
    selectEntryByTitle(dbWidget, QStringLiteral("Portal Login"));
    QTimer::singleShot(10, []() {
        if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
            for (auto* btn : box->buttons()) {
                if (btn->text().contains(QStringLiteral("Move"), Qt::CaseInsensitive)
                    || btn->text().contains(QStringLiteral("Yes"), Qt::CaseInsensitive)) {
                    QTest::mouseClick(btn, Qt::LeftButton);
                    break;
                }
            }
        }
    });
    findAction("actionEntryDelete")->trigger();
    QApplication::processEvents();
    findAction("actionDatabaseSave")->trigger();
    QApplication::processEvents();

    selectGroupByName(dbWidget, QStringLiteral("Bitwarden Trash"));
    m_server->resetCounters();
    QTimer::singleShot(10, []() {
        if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
            for (auto* btn : box->buttons()) {
                if (btn->text().contains(QStringLiteral("Empty"), Qt::CaseInsensitive)) {
                    QTest::mouseClick(btn, Qt::LeftButton);
                    break;
                }
            }
        }
    });
    findAction("actionGroupEmptyRecycleBin")->trigger();
    QApplication::processEvents();
    QVERIFY2(dbWidget->database()->metadata()->recycleBin()->entries().isEmpty(), "Recycle bin was not emptied");
    QVERIFY2(dbWidget->database()->isModified(), "DB not marked modified after emptyRecycleBin");
    QTRY_VERIFY2(findAction("actionDatabaseSave")->isEnabled(), "actionDatabaseSave disabled after emptyRecycleBin");
    findAction("actionDatabaseSave")->trigger();
    QApplication::processEvents();
    QVERIFY2(m_server->permanentDeleteCipherCount == 1,
             qPrintable(QStringLiteral("permDel=%1 lastErr=%2")
                            .arg(m_server->permanentDeleteCipherCount)
                            .arg(dbWidget->storageBackend()->lastError())));
    // Also verify databaseSaved() cleared the save button state after remote save
    QVERIFY(!findAction("actionDatabaseSave")->isEnabled());
}

void TestGuiBitwarden::testPasskeyRemovalUi()
{
    auto* dbWidget = unlockViaUi();
    QVERIFY(dbWidget && !dbWidget->isLocked());

    // 1. Create a real ECDSA P-256 Passkey on an existing entry -> Save -> Sync verifies round-trip + valid Bitwarden schema
    selectEntryByTitle(dbWidget, QStringLiteral("Portal Login"));
    QVERIFY(!findAction("actionEntryRemovePasskey")->isEnabled());
    {
        Botan::AutoSeeded_RNG rng;
        Botan::ECDSA_PrivateKey ecKey(rng, Botan::EC_Group::from_name("secp256r1"));
        const QString pem = QString::fromStdString(Botan::PKCS8::PEM_encode(ecKey));
        // Use 32-byte credentialId matching KeePassXC BrowserPasskeys (ID_BYTES = 32)
        // to verify Bitwarden "b64.<base64url>" prefix encoding and lossless round-trip!
        const QByteArray rawCredId = QUuid::createUuid().toRfc4122() + QUuid::createUuid().toRfc4122();
        const QString b64CredId =
            QString::fromLatin1(rawCredId.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
        auto* entry = dbWidget->currentSelectedEntry();
        entry->attributes()->set(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID, b64CredId, true);
        entry->attributes()->set(EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_PEM, pem, true);
        entry->attributes()->set(EntryAttributes::KPEX_PASSKEY_USERNAME, QStringLiteral("alice@example.com"));
        entry->attributes()->set(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY, QStringLiteral("portal.example.com"));
        entry->attributes()->set(EntryAttributes::KPEX_PASSKEY_USER_HANDLE, QStringLiteral("YWxpY2U"), true);
        entry->addTag(QStringLiteral("Passkey"));
    }
    QTRY_VERIFY(findAction("actionDatabaseSave")->isEnabled());
    m_server->resetCounters();
    findAction("actionDatabaseSave")->trigger();
    QApplication::processEvents();
    QCOMPARE(m_server->putCipherCount, 1);
    // Sync must preserve the newly created 32-byte passkey with exact credentialId
    const QString savedCredIdBeforeSync =
        dbWidget->currentSelectedEntry()->attributes()->value(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID);
    findAction("actionDatabaseSync")->trigger();
    QApplication::processEvents();
    selectEntryByTitle(dbWidget, QStringLiteral("Portal Login"));
    QVERIFY(dbWidget->currentEntryHasPasskey());
    QVERIFY(findAction("actionEntryRemovePasskey")->isEnabled());
    QCOMPARE(dbWidget->currentSelectedEntry()->attributes()->value(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID),
             savedCredIdBeforeSync);
    QCOMPARE(dbWidget->currentSelectedEntry()->attributes()->value(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY),
             QStringLiteral("portal.example.com"));

    // 2. Modify the Passkey (update username/rpId/credentialId) -> Save -> Sync verifies updated values
    {
        auto* entry = dbWidget->currentSelectedEntry();
        const QByteArray newRawCredId = QUuid::createUuid().toRfc4122();
        const QString newB64CredId =
            QString::fromLatin1(newRawCredId.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
        entry->attributes()->set(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID, newB64CredId, true);
        entry->attributes()->set(EntryAttributes::KPEX_PASSKEY_USERNAME, QStringLiteral("alice-v2@example.com"));
        entry->attributes()->set(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY, QStringLiteral("v2.example.com"));
    }
    QTRY_VERIFY(findAction("actionDatabaseSave")->isEnabled());
    m_server->resetCounters();
    findAction("actionDatabaseSave")->trigger();
    QApplication::processEvents();
    QCOMPARE(m_server->putCipherCount, 1);
    findAction("actionDatabaseSync")->trigger();
    QApplication::processEvents();
    selectEntryByTitle(dbWidget, QStringLiteral("Portal Login"));
    QCOMPARE(dbWidget->currentSelectedEntry()->attributes()->value(EntryAttributes::KPEX_PASSKEY_USERNAME),
             QStringLiteral("alice-v2@example.com"));
    QCOMPARE(dbWidget->currentSelectedEntry()->attributes()->value(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY),
             QStringLiteral("v2.example.com"));

    // 3. Delete Passkey via UI actionEntryRemovePasskey -> Save -> Sync must NOT resurrect
    selectEntryByTitle(dbWidget, QStringLiteral("Passkey Account"));
    QVERIFY(findAction("actionEntryRemovePasskey")->isVisible());
    QVERIFY(findAction("actionEntryRemovePasskey")->isEnabled());

    QTimer::singleShot(10, []() {
        if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
            for (auto* btn : box->buttons()) {
                if (btn->text().contains(QStringLiteral("Yes"), Qt::CaseInsensitive)
                    || btn->text().contains(QStringLiteral("Remove"), Qt::CaseInsensitive)
                    || btn->text().contains(QStringLiteral("Delete"), Qt::CaseInsensitive)) {
                    QTest::mouseClick(btn, Qt::LeftButton);
                    break;
                }
            }
        }
    });
    findAction("actionEntryRemovePasskey")->trigger();
    QApplication::processEvents();
    QVERIFY2(!dbWidget->currentEntryHasPasskey(), "Passkey was not removed from entry");
    QVERIFY2(dbWidget->database()->isModified(), "DB not marked modified after removePasskey");
    QTRY_VERIFY2(findAction("actionDatabaseSave")->isEnabled(), "actionDatabaseSave disabled after removePasskey");

    m_server->resetCounters();
    findAction("actionDatabaseSave")->trigger();
    QApplication::processEvents();
    QVERIFY2(m_server->putCipherCount == 1,
             qPrintable(QStringLiteral("put=%1 lastErr=%2")
                            .arg(m_server->putCipherCount)
                            .arg(dbWidget->storageBackend()->lastError())));

    // Sync must NOT resurrect the deleted passkey
    findAction("actionDatabaseSync")->trigger();
    QApplication::processEvents();
    selectEntryByTitle(dbWidget, QStringLiteral("Passkey Account"));
    QVERIFY(!findAction("actionEntryRemovePasskey")->isEnabled());
}

void TestGuiBitwarden::testAttachmentsRoundTripUi()
{
    auto* dbWidget = unlockViaUi();
    QVERIFY(dbWidget && !dbWidget->isLocked());
    selectEntryByTitle(dbWidget, QStringLiteral("Portal Login"));
    auto* entry = dbWidget->currentSelectedEntry();
    QVERIFY(entry);

    const QByteArray payload("Hello Bitwarden Attachment\x00\x01\x02", 29);
    entry->attachments()->set(QStringLiteral("secret.bin"), payload);
    QApplication::processEvents();
    QVERIFY2(dbWidget->database()->isModified(), "DB not marked modified after attachments()->set");
    QTRY_VERIFY2(findAction("actionDatabaseSave")->isEnabled(), "actionDatabaseSave disabled after attachments()->set");
    m_server->resetCounters();
    findAction("actionDatabaseSave")->trigger();
    QApplication::processEvents();
    QVERIFY2(m_server->uploadAttachmentCount == 1,
             qPrintable(QStringLiteral("uploadAtt=%1 lastErr=%2")
                            .arg(m_server->uploadAttachmentCount)
                            .arg(dbWidget->storageBackend()->lastError())));

    // Sync downloads attachment back with exact bytes
    findAction("actionDatabaseSync")->trigger();
    QApplication::processEvents();
    selectEntryByTitle(dbWidget, QStringLiteral("Portal Login"));
    entry = dbWidget->currentSelectedEntry();
    QVERIFY(entry);
    QCOMPARE(entry->attachments()->value(QStringLiteral("secret.bin")), payload);

    // Delete attachment
    entry->attachments()->remove(QStringLiteral("secret.bin"));
    QTRY_VERIFY(findAction("actionDatabaseSave")->isEnabled());
    m_server->resetCounters();
    findAction("actionDatabaseSave")->trigger();
    QApplication::processEvents();
    QCOMPARE(m_server->deleteAttachmentCount, 1);
}

void TestGuiBitwarden::testFaviconDownloadAutosaveAndRestartPersistenceUi()
{
    // Enable autosave after every change to exercise the exact concurrent-download autosave path
    config()->set(Config::AutoSaveAfterEveryChange, true);

    auto* dbWidget = unlockViaUi();
    QVERIFY(dbWidget && !dbWidget->isLocked());
    selectGroupByName(dbWidget, QStringLiteral("Work"));
    selectEntryByTitle(dbWidget, QStringLiteral("Portal Login"));
    m_server->resetCounters();

    findAction("actionEntryDownloadIcon")->trigger();
    QTRY_VERIFY(dbWidget->currentSelectedEntry() && !dbWidget->currentSelectedEntry()->iconUuid().isNull());
    // Wait for coalesced autosave (QTimer::singleShot(0)) to mark the database clean
    QTRY_VERIFY(!dbWidget->database()->isModified());
    // Close the IconDownloaderDialog once finished
    for (auto* dlg : dbWidget->findChildren<IconDownloaderDialog*>()) {
        dlg->close();
    }
    QApplication::processEvents();

    // Must NOT have triggered any redundant PUT /ciphers or error banners!
    QCOMPARE(m_server->putCipherCount, 0);
    auto* msgWidget = dbWidget->findChild<MessageWidget*>();
    QVERIFY(!msgWidget || !msgWidget->isVisible());

    const QUuid downloadedIconUuid = dbWidget->currentSelectedEntry()->iconUuid();
    QVERIFY(!downloadedIconUuid.isNull());
    QVERIFY(dbWidget->database()->metadata()->hasCustomIcon(downloadedIconUuid));

    // Sync preserves the icon
    findAction("actionDatabaseSync")->trigger();
    QApplication::processEvents();
    selectEntryByTitle(dbWidget, QStringLiteral("Portal Login"));
    QCOMPARE(dbWidget->currentSelectedEntry()->iconUuid(), downloadedIconUuid);

    // Lock + Unlock (creates brand new backend instance = full restart simulation)
    findAction("actionLockDatabase")->trigger();
    QApplication::processEvents();
    QVERIFY(dbWidget->isLocked());

    dbWidget = unlockViaUi();
    QVERIFY(dbWidget && !dbWidget->isLocked());
    QVERIFY(!dbWidget->database()->isModified());
    selectEntryByTitle(dbWidget, QStringLiteral("Portal Login"));
    QCOMPARE(dbWidget->currentSelectedEntry()->iconUuid(), downloadedIconUuid);
    QVERIFY(dbWidget->database()->metadata()->hasCustomIcon(downloadedIconUuid));
}

void TestGuiBitwarden::testMoveToCollectionSettingsReportsAndExportUi()
{
    auto* dbWidget = unlockViaUi();
    QVERIFY(dbWidget && !dbWidget->isLocked());

    // 1. Move to Collection via QInputDialog
    selectEntryByTitle(dbWidget, QStringLiteral("Portal Login"));
    m_server->resetCounters();
    QTimer::singleShot(10, []() {
        if (auto* dlg = qobject_cast<QInputDialog*>(QApplication::activeModalWidget())) {
            dlg->accept();
        }
    });
    findAction("actionEntryMoveToCollection")->trigger();
    QApplication::processEvents();
    QTRY_COMPARE(m_server->shareCipherCount, 1);

    // 2. Database Settings in remote mode (Browser Integration visible, KDBX pages hidden)
    findAction("actionDatabaseSettings")->trigger();
    QApplication::processEvents();
    QCOMPARE(dbWidget->currentMode(), DatabaseWidget::Mode::DatabaseSettingsMode);
    auto* settingsDlg = dbWidget->findChild<DatabaseSettingsDialog*>();
    QVERIFY(settingsDlg);
    auto* settingsButtons = settingsDlg->findChild<QDialogButtonBox*>("buttonBox");
    QVERIFY(settingsButtons);
    QTest::mouseClick(settingsButtons->button(QDialogButtonBox::Ok), Qt::LeftButton);
    QApplication::processEvents();
    QCOMPARE(dbWidget->currentMode(), DatabaseWidget::Mode::ViewMode);

    // 3. Reports Dialog opens cleanly
    findAction("actionReports")->trigger();
    QApplication::processEvents();
    QCOMPARE(dbWidget->currentMode(), DatabaseWidget::Mode::ReportsMode);
    auto* reportsDlg = dbWidget->findChild<ReportsDialog*>();
    QVERIFY(reportsDlg);
    auto* reportsButtons = reportsDlg->findChild<QDialogButtonBox*>("buttonBox");
    if (reportsButtons && reportsButtons->button(QDialogButtonBox::Close)) {
        QTest::mouseClick(reportsButtons->button(QDialogButtonBox::Close), Qt::LeftButton);
    } else {
        dbWidget->switchToMainView(false);
    }
    QApplication::processEvents();
    QCOMPARE(dbWidget->currentMode(), DatabaseWidget::Mode::ViewMode);

    // 4. JSON Export
    QTemporaryFile exportFile;
    QVERIFY(exportFile.open());
    const QString exportPath = exportFile.fileName();
    exportFile.close();
    QString err;
    QVERIFY2(dbWidget->storageBackend()->exportVault(exportPath, QStringLiteral("json"), &err), qPrintable(err));
    QFile f(exportPath);
    QVERIFY(f.open(QIODevice::ReadOnly));
    const auto doc = QJsonDocument::fromJson(f.readAll());
    QVERIFY(doc.isObject());
    QVERIFY(doc.object().value(QStringLiteral("items")).toArray().size() >= 3);
}

void TestGuiBitwarden::testRestartRestoresBitwardenUnlockAndRecent()
{
    config()->set(Config::RememberLastDatabases, true);
    config()->set(Config::OpenPreviousDatabasesOnStartup, true);
    config()->set(Config::GUI_MinimizeOnClose, false);

    // 1. Unlock a Bitwarden vault -> must be remembered in LastDatabases
    auto* dbWidget = unlockViaUi();
    QVERIFY(dbWidget && !dbWidget->isLocked());
    const QString expectedUri = dbWidget->bitwardenVaultUri();
    QVERIFY(StorageBackendConfig::isBitwardenUri(expectedUri));
    QVERIFY(config()->get(Config::LastDatabases).toStringList().contains(expectedUri));

    // 2. Exiting the app calls saveLastDatabases() -> must record Bitwarden URI & close tabs
    QVERIFY(m_mainWindow->saveLastDatabases());
    QApplication::processEvents();
    QCOMPARE(m_tabWidget->count(), 0);
    QVERIFY(config()->get(Config::LastOpenedDatabases).toStringList().contains(expectedUri));
    QCOMPARE(config()->get(Config::LastActiveDatabase).toString(), expectedUri);

    // WelcomeScreen must list the Bitwarden vault in Recent Databases with a friendly label
    auto* stacked = m_mainWindow->findChild<QStackedWidget*>("stackedWidget");
    QVERIFY(stacked);
    QCOMPARE(stacked->currentIndex(), MainWindow::WelcomeScreen);
    auto* recentList = m_mainWindow->findChild<QListWidget*>("recentListWidget");
    QVERIFY(recentList);
    QVERIFY(recentList->count() >= 1);
    QCOMPARE(recentList->item(0)->data(Qt::UserRole).toString(), expectedUri);
    QCOMPARE(recentList->item(0)->text(), StorageBackendConfig::bitwardenDisplayLabel(expectedUri));

    // 3. Startup restoreConfigState() must automatically open the Bitwarden Unlock tab (not WelcomeScreen)
    m_mainWindow->restoreConfigState();
    QApplication::processEvents();

    QCOMPARE(m_tabWidget->count(), 1);
    QCOMPARE(stacked->currentIndex(), MainWindow::DatabaseTabScreen);

    auto* restoredDbWidget = m_tabWidget->currentDatabaseWidget();
    QVERIFY(restoredDbWidget);
    QVERIFY(restoredDbWidget->isLocked());
    QVERIFY(restoredDbWidget->isBitwardenTab());
    QCOMPARE(restoredDbWidget->currentMode(), DatabaseWidget::Mode::LockedMode);
    QCOMPARE(restoredDbWidget->bitwardenVaultUri(), expectedUri);

    auto* openWidget = restoredDbWidget->findChild<DatabaseOpenWidget*>();
    QVERIFY(openWidget);
    QCOMPARE(openWidget->backendType(), StorageBackendType::Bitwarden);
    QCOMPARE(openWidget->findChild<QLineEdit*>("bitwardenServerUrl")->text(), m_server->baseUrl());
    QCOMPARE(openWidget->findChild<QLineEdit*>("bitwardenEmail")->text(), m_server->email);

    // 4. Opening the same Bitwarden URI again must deduplicate instead of adding a duplicate tab
    m_tabWidget->addDatabaseTab(expectedUri);
    QCOMPARE(m_tabWidget->count(), 1);

    // 5. Unlock directly from the restored embedded Unlock screen by entering only the master password
    // First test Tools -> Settings -> OK while LOCKED: must return to Bitwarden Unlock (not KeePassXC file!)
    findAction("actionSettings")->trigger();
    QApplication::processEvents();
    QCOMPARE(stacked->currentIndex(), MainWindow::SettingsScreen);
    findAction("actionSettings")->trigger();
    QApplication::processEvents();
    QCOMPARE(stacked->currentIndex(), MainWindow::DatabaseTabScreen);
    QCOMPARE(restoredDbWidget->currentMode(), DatabaseWidget::Mode::LockedMode);
    QCOMPARE(openWidget->backendType(), StorageBackendType::Bitwarden);

    openWidget->findChild<PasswordWidget*>("bitwardenPassword")->setText(m_server->password);
    auto* bwBtnBox = openWidget->findChild<QDialogButtonBox*>("bitwardenButtonBox");
    QVERIFY(bwBtnBox && bwBtnBox->button(QDialogButtonBox::Ok));
    QTest::mouseClick(bwBtnBox->button(QDialogButtonBox::Ok), Qt::LeftButton);
    QApplication::processEvents();
    QVERIFY(!restoredDbWidget->isLocked());
    QVERIFY(restoredDbWidget->database()->isInitialized());
    QCOMPARE(restoredDbWidget->currentMode(), DatabaseWidget::Mode::ViewMode);

    // Test Tools -> Settings -> OK while UNLOCKED: showEvent must keep ViewMode (not kick back to KeePassXC unlock!)
    findAction("actionSettings")->trigger();
    QApplication::processEvents();
    QCOMPARE(stacked->currentIndex(), MainWindow::SettingsScreen);
    findAction("actionSettings")->trigger();
    QApplication::processEvents();
    QCOMPARE(stacked->currentIndex(), MainWindow::DatabaseTabScreen);
    QVERIFY(!restoredDbWidget->isLocked());
    QCOMPARE(restoredDbWidget->currentMode(), DatabaseWidget::Mode::ViewMode);

    // 6. Lock the Bitwarden vault and saveLastDatabases() -> locked Bitwarden tab must also persist across restart
    QVERIFY(restoredDbWidget->lock());
    QVERIFY(restoredDbWidget->isLocked());
    QCOMPARE(restoredDbWidget->bitwardenVaultUri(), expectedUri);
    QVERIFY(m_mainWindow->saveLastDatabases());
    QApplication::processEvents();
    QCOMPARE(m_tabWidget->count(), 0);
    QVERIFY(config()->get(Config::LastOpenedDatabases).toStringList().contains(expectedUri));

    m_mainWindow->restoreConfigState();
    QApplication::processEvents();
    QCOMPARE(m_tabWidget->count(), 1);
    QVERIFY(m_tabWidget->currentDatabaseWidget()->isBitwardenTab());
    QVERIFY(m_tabWidget->currentDatabaseWidget()->isLocked());

    // 7. Browser extension "Reopen database" while locked -> DatabaseOpenDialog must auto-select Bitwarden & pre-fill!
    m_tabWidget->performBrowserUnlock();
    QApplication::processEvents();
    auto* openDlg = m_tabWidget->findChild<DatabaseOpenDialog*>();
    QVERIFY(openDlg && openDlg->isVisible());
    QCOMPARE(openDlg->backendType(), StorageBackendType::Bitwarden);
    auto* dlgOpenWidget = openDlg->findChild<DatabaseOpenWidget*>();
    QVERIFY(dlgOpenWidget);
    QCOMPARE(dlgOpenWidget->findChild<QLineEdit*>("bitwardenServerUrl")->text(), m_server->baseUrl());
    QCOMPARE(dlgOpenWidget->findChild<QLineEdit*>("bitwardenEmail")->text(), m_server->email);
    dlgOpenWidget->findChild<PasswordWidget*>("bitwardenPassword")->setText(m_server->password);
    auto* dlgBwBtnBox = dlgOpenWidget->findChild<QDialogButtonBox*>("bitwardenButtonBox");
    QVERIFY(dlgBwBtnBox && dlgBwBtnBox->button(QDialogButtonBox::Ok));
    QTest::mouseClick(dlgBwBtnBox->button(QDialogButtonBox::Ok), Qt::LeftButton);
    QApplication::processEvents();
    QVERIFY(!m_tabWidget->currentDatabaseWidget()->isLocked());

    // 8. Browser extension "Reopen database" when all tabs are closed -> restores recent Bitwarden & selects Bitwarden!
    QVERIFY(m_tabWidget->closeAllDatabaseTabs());
    QApplication::processEvents();
    QCOMPARE(m_tabWidget->count(), 0);
    m_tabWidget->performBrowserUnlock();
    QApplication::processEvents();
    QCOMPARE(m_tabWidget->count(), 1);
    QVERIFY(openDlg->isVisible());
    QCOMPARE(openDlg->backendType(), StorageBackendType::Bitwarden);
    QCOMPARE(dlgOpenWidget->findChild<QLineEdit*>("bitwardenServerUrl")->text(), m_server->baseUrl());
    QCOMPARE(dlgOpenWidget->findChild<QLineEdit*>("bitwardenEmail")->text(), m_server->email);
    dlgOpenWidget->findChild<PasswordWidget*>("bitwardenPassword")->setText(m_server->password);
    QTest::mouseClick(dlgBwBtnBox->button(QDialogButtonBox::Ok), Qt::LeftButton);
    QApplication::processEvents();
    QVERIFY(!m_tabWidget->currentDatabaseWidget()->isLocked());
}
