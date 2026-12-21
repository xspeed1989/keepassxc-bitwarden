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

#include "TestStorageBackend.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTest>
#include <QUrlQuery>

#include "config-keepassx-tests.h"
#include "core/Config.h"
#include "core/CustomData.h"
#include "core/Database.h"
#include "core/Entry.h"
#include "core/EntryAttachments.h"
#include "core/Group.h"
#include "core/Metadata.h"
#include "crypto/Crypto.h"
#include "storage/NativeStorageBackend.h"
#include "storage/BitwardenApiClient.h"
#include "storage/BitwardenStorageBackend.h"
#include "storage/StorageBackendFactory.h"
#include "util/TemporaryFile.h"

QTEST_GUILESS_MAIN(TestStorageBackend)

static QString dbFileName = QStringLiteral(KEEPASSX_TEST_DATA_DIR).append("/NewDatabase.kdbx");

void TestStorageBackend::initTestCase()
{
    QStandardPaths::setTestModeEnabled(true);
    QVERIFY(m_configDir.isValid());
    const QString cfgPath = m_configDir.filePath(QStringLiteral("keepassxc-test.ini"));
    Config::createConfigFromFile(cfgPath, cfgPath);
    QVERIFY(Crypto::init());
    QLocale::setDefault(QLocale::c());
}

void TestStorageBackend::testFactory()
{
    auto& factory = StorageBackendFactory::instance();
    QVERIFY(factory.isRegistered(StorageBackendType::KeePassXC));
    QCOMPARE(factory.descriptor(StorageBackendType::KeePassXC).id, QStringLiteral("keepassxc"));
    QVERIFY(factory.descriptors().size() >= 1);

    auto native = factory.create(StorageBackendType::KeePassXC);
    QVERIFY(native);
    QCOMPARE(native->type(), StorageBackendType::KeePassXC);
    QVERIFY(native->supports(StorageCapability::LocalFile));
    QVERIFY(!native->supports(StorageCapability::Sends));

    StorageBackendType type = StorageBackendType::KeePassXC;
    QVERIFY(StorageBackendFactory::typeFromId("bitwarden", &type));
    QCOMPARE(type, StorageBackendType::Bitwarden);
    QVERIFY(StorageBackendFactory::typeFromId("keepassxc", &type));
    QCOMPARE(type, StorageBackendType::KeePassXC);
    QVERIFY(!StorageBackendFactory::typeFromId("does-not-exist", &type));

    QCOMPARE(StorageBackendFactory::typeFromLocation("/tmp/test.kdbx"), StorageBackendType::KeePassXC);
    QCOMPARE(StorageBackendFactory::typeFromLocation("https://vault.example.com"),
             StorageBackendType::Bitwarden);

    QString error;
    auto missing = factory.create(StorageBackendType::Bitwarden, nullptr, &error);
    if (!factory.isRegistered(StorageBackendType::Bitwarden)) {
        QVERIFY(!missing);
        QVERIFY(!error.isEmpty());
    }
}

void TestStorageBackend::testConfigValidation()
{
    StorageBackendConfig native;
    native.type = StorageBackendType::KeePassXC;
    native.location = dbFileName;
    QVERIFY(native.isValid());

    native.location.clear();
    QString error;
    QVERIFY(!native.isValid(&error));
    QVERIFY(!error.isEmpty());

    StorageBackendConfig remote;
    remote.type = StorageBackendType::Bitwarden;
    remote.selfHosted = true;
    QVERIFY(!remote.isValid(&error));
    remote.location = "https://vault.example.com";
    QVERIFY(remote.isValid());
    remote.location = "ftp://vault.example.com";
    QVERIFY(!remote.isValid(&error));
    remote.location = "https://";
    QVERIFY(!remote.isValid(&error));
    QVERIFY(!error.isEmpty());
}

void TestStorageBackend::testNativeLifecycle()
{
    TemporaryFile tempFile;
    QVERIFY(tempFile.copyFromFile(dbFileName));

    auto& factory = StorageBackendFactory::instance();
    auto backend = factory.create(StorageBackendType::KeePassXC);
    QVERIFY(backend);

    StorageBackendConfig config;
    config.type = StorageBackendType::KeePassXC;
    config.location = tempFile.fileName();
    StorageCredentials credentials;
    credentials.password = QStringLiteral("a");

    QString error;
    QVERIFY2(backend->open(config, credentials, &error), error.toLatin1());
    QVERIFY(backend->isOpen());
    QVERIFY(!backend->isLocked());
    QVERIFY(backend->database());
    QVERIFY(!backend->isModified());

    auto db = backend->database();
    auto* group = backend->createGroup(db->rootGroup(), QStringLiteral("Storage Test"), &error);
    QVERIFY2(group, error.toLatin1());
    auto* entry = backend->createEntry(group, QStringLiteral("Storage Entry"), &error);
    QVERIFY2(entry, error.toLatin1());
    entry->setUsername(QStringLiteral("user"));
    entry->setPassword(QStringLiteral("secret"));
    QVERIFY2(backend->addAttachment(entry, QStringLiteral("file.txt"), QByteArray("data"), &error),
             error.toLatin1());
    QByteArray attachmentData;
    QVERIFY(backend->downloadAttachment(entry, QStringLiteral("file.txt"), &attachmentData));
    QCOMPARE(attachmentData, QByteArray("data"));
    QCOMPARE(backend->listAttachments(entry), QStringList{QStringLiteral("file.txt")});
    QVERIFY(backend->isModified());

    StorageCommitOptions options;
    QVERIFY2(backend->save(options, &error), error.toLatin1());
    QVERIFY(!backend->isModified());

    StorageSyncStats stats;
    QVERIFY2(backend->sync(&stats, &error), error.toLatin1());
    QVERIFY(stats.success);

    QVERIFY(backend->lock());
    QVERIFY(backend->isLocked());
    QVERIFY(!backend->isOpen());
    QVERIFY2(backend->unlock(credentials, &error), error.toLatin1());
    QVERIFY(backend->isOpen());

    backend->close();
    QVERIFY(!backend->isOpen());

    auto reopened = factory.create(StorageBackendType::KeePassXC);
    QVERIFY2(reopened->open(config, credentials, &error), error.toLatin1());
    auto* foundGroup = reopened->database()->rootGroup()->findChildByName(QStringLiteral("Storage Test"));
    QVERIFY(foundGroup);
    QCOMPARE(foundGroup->entries().size(), 1);
    auto* foundEntry = foundGroup->entries().first();
    QCOMPARE(foundEntry->title(), QStringLiteral("Storage Entry"));
    QCOMPARE(foundEntry->attachments()->value(QStringLiteral("file.txt")), QByteArray("data"));

    QVERIFY(reopened->moveEntry(foundEntry, reopened->database()->rootGroup(), &error));
    QCOMPARE(foundEntry->group(), reopened->database()->rootGroup());
    QVERIFY(reopened->deleteEntry(foundEntry, false, &error));
    QVERIFY(reopened->database()->rootGroup()->findEntryByUuid(foundEntry->uuid()) == foundEntry
            || foundEntry->group() != reopened->database()->rootGroup());
}

void TestStorageBackend::testReadOnly()
{
    TemporaryFile tempFile;
    QVERIFY(tempFile.copyFromFile(dbFileName));

    StorageBackendConfig config;
    config.type = StorageBackendType::KeePassXC;
    config.location = tempFile.fileName();
    config.readOnly = true;

    StorageCredentials credentials;
    credentials.password = QStringLiteral("a");

    NativeStorageBackend backend;
    QString error;
    QVERIFY2(backend.open(config, credentials, &error), error.toLatin1());
    QVERIFY(backend.isReadOnly());
    QVERIFY(!backend.save(StorageCommitOptions{}, &error));
    QVERIFY(!error.isEmpty());
    backend.close();

    StorageCredentials wrong;
    wrong.password = QStringLiteral("wrong");
    QVERIFY(!backend.open(config, wrong, &error));
    QVERIFY(!backend.isOpen());
}

void TestStorageBackend::testBitwardenCrypto()
{
    // Reference vectors produced by an independent HKDF-SHA256/PBKDF2
    // implementation matching bitwarden/clients CryptoService/SendService.
    const QByteArray material = QByteArray::fromHex("000102030405060708090a0b0c0d0e0f");
    const QByteArray derived = BitwardenCrypto::deriveSendKey(material);
    QCOMPARE(derived.size(), 64);
    QCOMPARE(derived.toHex(),
             QByteArray("063a955a1c01b4e1aacb7cd359c919b2cb61041c0c05c94c0eb76fb9a9e144b3"
                        "fbeca074de1437a1a2330ad2833138abf3be2561a3a30ae1f33e15e1a2f7ca04"));

    QByteArray key(64, '\0');
    for (int i = 0; i < 64; ++i) {
        key[i] = static_cast<char>(i + 1);
    }
    const QString nameEnc = BitwardenCrypto::encryptString(QStringLiteral("Send name"), key);
    QString error;
    QCOMPARE(BitwardenCrypto::decryptString(nameEnc, key, &error), QStringLiteral("Send name"));
    QVERIFY(error.isEmpty());

    const QByteArray plain = QByteArray("attachment payload\x00\x01\x02", 21);
    const QByteArray blob = BitwardenCrypto::encryptArray(plain, key);
    QVERIFY(!blob.isEmpty());
    QCOMPARE(BitwardenCrypto::decryptArray(blob, key, &error), plain);
    QVERIFY(error.isEmpty());
}

void TestStorageBackend::testBitwardenDescriptor()
{
    auto& factory = StorageBackendFactory::instance();
    QVERIFY(factory.isRegistered(StorageBackendType::Bitwarden));
    const auto descriptor = factory.descriptor(StorageBackendType::Bitwarden);
    QCOMPARE(descriptor.type, StorageBackendType::Bitwarden);
    QCOMPARE(descriptor.id, QStringLiteral("bitwarden"));
    QCOMPARE(descriptor.displayName, QStringLiteral("Bitwarden"));
    QVERIFY(descriptor.requiresNetwork);
    for (auto capability : {StorageCapability::RemoteServer,
                            StorageCapability::SelfHosted,
                            StorageCapability::HierarchicalGroups,
                            StorageCapability::Attachments,
                            StorageCapability::Totp,
                            StorageCapability::CustomFields,
                            StorageCapability::MultipleUrls,
                            StorageCapability::Passkeys,
                            StorageCapability::Trash,
                            StorageCapability::RevisionHistory,
                            StorageCapability::Organizations,
                            StorageCapability::ItemSharing,
                            StorageCapability::Collections,
                            StorageCapability::Sends,
                            StorageCapability::Import,
                            StorageCapability::Export}) {
        QVERIFY2(descriptor.capabilities.testFlag(capability),
                 qPrintable(QStringLiteral("missing capability bit %1").arg(static_cast<quint64>(capability))));
    }
    QVERIFY(!descriptor.capabilities.testFlag(StorageCapability::LocalFile));
    QVERIFY(!descriptor.capabilities.testFlag(StorageCapability::OfflineAccess));

    QString error;
    auto backend = factory.create(StorageBackendType::Bitwarden, nullptr, &error);
    QVERIFY2(backend, error.toLatin1());
    QVERIFY(error.isEmpty());
    QCOMPARE(backend->type(), StorageBackendType::Bitwarden);
    QVERIFY(backend->supports(StorageCapability::RemoteServer));
    QVERIFY(backend->supports(StorageCapability::SelfHosted));
    QVERIFY(backend->supports(StorageCapability::Collections));
    QVERIFY(backend->supports(StorageCapability::Organizations));
    QVERIFY(backend->supports(StorageCapability::Sends));
    QVERIFY(backend->supports(StorageCapability::Passkeys));
    QVERIFY(backend->supports(StorageCapability::Trash));
    QVERIFY(backend->supports(StorageCapability::Attachments));
    QVERIFY(backend->supports(StorageCapability::Totp));
    QVERIFY(backend->supports(StorageCapability::RevisionHistory));
    QVERIFY(!backend->isOpen());
    QVERIFY(!backend->isReadOnly());
    QVERIFY(!backend->database());

    backend->close();
    backend->close();
    QVERIFY(!backend->isOpen());
    QVERIFY(backend->lastSyncTime().isNull());

    auto byLocation = factory.createForLocation(QStringLiteral("https://vault.example.com"), nullptr, &error);
    QVERIFY2(byLocation, error.toLatin1());
    QCOMPARE(byLocation->type(), StorageBackendType::Bitwarden);
}

void TestStorageBackend::testBitwardenOfflineSafety()
{
    auto& factory = StorageBackendFactory::instance();
    auto backend = factory.create(StorageBackendType::Bitwarden);
    QVERIFY(backend);

    QString error;
    backend->close();
    backend->close();
    QVERIFY(!backend->isOpen());

    // Unopened operations must fail cleanly.
    StorageCommitOptions options;
    error.clear();
    QVERIFY(!backend->save(options, &error));
    QVERIFY(!error.isEmpty());
    error.clear();
    StorageSyncStats stats;
    QVERIFY(!backend->sync(&stats, &error));
    QVERIFY(!error.isEmpty());
    QVERIFY(!stats.success);
    error.clear();
    QVERIFY(!backend->refreshSession(&error));
    QVERIFY(!error.isEmpty());
    error.clear();
    QVERIFY(!backend->createGroup(nullptr, QStringLiteral("x"), &error));
    QVERIFY(!error.isEmpty());
    error.clear();
    QVERIFY(!backend->createEntry(nullptr, QStringLiteral("x"), &error));
    QVERIFY(!error.isEmpty());
    error.clear();
    QList<StorageCollectionInfo> collections;
    QVERIFY(!backend->listCollections(&collections, &error));
    QVERIFY(!error.isEmpty());
    error.clear();
    QVariantList organizations;
    QVERIFY(!backend->listOrganizations(&organizations, &error));
    QVERIFY(!error.isEmpty());
    error.clear();
    QList<StorageSendInfo> sends;
    QVERIFY(!backend->listSends(&sends, &error));
    QVERIFY(!error.isEmpty());
    error.clear();
    QVERIFY(!backend->exportVault(QStringLiteral("/tmp/nonexistent-bitwarden-export.json"),
                                  QStringLiteral("json"),
                                  &error));
    QVERIFY(!backend->importVault(QStringLiteral("/tmp/nonexistent-bitwarden-import.json"),
                                 QStringLiteral("json"),
                                 &error));
    QVERIFY(!error.isEmpty());
    QVERIFY(!error.isEmpty());
    error.clear();
    QVERIFY(!backend->deleteGroup(nullptr, false, &error));
    QVERIFY(!error.isEmpty());
    error.clear();
    QVERIFY(!backend->updateEntry(nullptr, &error));
    QVERIFY(!error.isEmpty());
    error.clear();
    QVERIFY(!backend->deleteEntry(nullptr, false, &error));
    QVERIFY(!error.isEmpty());
    error.clear();
    QVERIFY(!backend->restoreEntry(nullptr, nullptr, &error));
    QVERIFY(!error.isEmpty());
    error.clear();
    QVERIFY(!backend->addAttachment(nullptr, QStringLiteral("a"), QByteArray("x"), &error));
    QVERIFY(!error.isEmpty());
    error.clear();
    QVERIFY(!backend->deleteAttachment(nullptr, QStringLiteral("a"), &error));
    QVERIFY(!error.isEmpty());
    error.clear();
    QVERIFY(!backend->setFavorite(nullptr, true, &error));
    QVERIFY(!error.isEmpty());
    error.clear();
    QList<StorageEntryRevision> revisions;
    QVERIFY(!backend->entryHistory(nullptr, &revisions, &error));
    QVERIFY(!error.isEmpty());
    error.clear();
    QVERIFY(!backend->restoreEntryRevision(nullptr, QStringLiteral("rev"), &error));
    QVERIFY(!error.isEmpty());
    error.clear();
    QVERIFY(!backend->shareEntry(nullptr, QStringLiteral("collection"), &error));
    QVERIFY(!error.isEmpty());
    error.clear();
    QVERIFY(!backend->moveEntryToCollection(nullptr, QStringLiteral("collection"), &error));
    QVERIFY(!error.isEmpty());
    error.clear();
    QVERIFY(!backend->deleteSend(QStringLiteral("send-id"), &error));
    QVERIFY(!error.isEmpty());
    backend->close();
    QVERIFY(!backend->isOpen());

    // Missing self-hosted URL must fail validation before any network access.
    StorageBackendConfig config;
    config.type = StorageBackendType::Bitwarden;
    config.selfHosted = true;
    StorageCredentials credentials;
    credentials.username = QStringLiteral("user@example.com");
    credentials.password = QStringLiteral("secret");
    error.clear();
    QVERIFY(!backend->open(config, credentials, &error));
    QVERIFY(!error.isEmpty());
    QVERIFY(!backend->isOpen());
    QVERIFY(!backend->database());

    // Cloud account configs use location for the email and need no URL.
    {
        StorageBackendConfig cloud;
        cloud.type = StorageBackendType::Bitwarden;
        cloud.location = QStringLiteral("user@example.com");
        QString cloudError;
        QVERIFY(cloud.isValid(&cloudError));
        QVERIFY(cloudError.isEmpty());
        QVERIFY(cloud.effectiveServerUrl().isEmpty());
    }

    // Self-hosted servers with a sub-path must keep that path.
    {
        StorageBackendConfig subpath;
        subpath.type = StorageBackendType::Bitwarden;
        subpath.selfHosted = true;
        subpath.serverUrl = QUrl(QStringLiteral("https://example.com/bitwarden/"));
        QVERIFY(subpath.isValid());
        QCOMPARE(subpath.effectiveServerUrl(), QStringLiteral("https://example.com/bitwarden"));
    }

    // Invalid scheme must fail validation before any network access.
    config.serverUrl = QUrl(QStringLiteral("ftp://vault.example.com"));
    error.clear();
    QVERIFY(!backend->open(config, credentials, &error));
    QVERIFY(!error.isEmpty());
    QVERIFY(!backend->isOpen());

    config.serverUrl = QUrl(QStringLiteral("https://"));
    error.clear();
    QVERIFY(!backend->open(config, credentials, &error));
    QVERIFY(!error.isEmpty());
    QVERIFY(!backend->isOpen());

    // Unreachable server must fail with a readable error and leave the backend closed.
    config.selfHosted = false;
    config.location.clear();
    config.serverUrl = QUrl(QStringLiteral("http://127.0.0.1:1"));
    error.clear();
    QVERIFY(!backend->open(config, credentials, &error));
    QVERIFY(!error.isEmpty());
    QVERIFY(!backend->isOpen());
    QVERIFY(!backend->database());
    QVERIFY(!backend->lastError().isEmpty());
    backend->close();
    QVERIFY(!backend->isOpen());
}

void TestStorageBackend::testBitwardenUiOpenPath()
{
    // Mirrors DatabaseOpenWidget's Bitwarden field mapping: email/account
    // password, authMethod option and optional self-hosted URL. It must reach
    // the backend and produce a translatable error for an unreachable server.
    auto backend = StorageBackendFactory::instance().create(StorageBackendType::Bitwarden);
    QVERIFY(backend);

    StorageBackendConfig config;
    config.type = StorageBackendType::Bitwarden;
    config.selfHosted = true;
    const QUrl url(QStringLiteral("http://127.0.0.1:1"));
    config.serverUrl = url;
    config.location = url.toString(QUrl::StripTrailingSlash);
    config.username = QStringLiteral("user@example.com");
    config.displayName = config.username;

    StorageCredentials credentials;
    credentials.username = config.username;
    credentials.password = QStringLiteral("secret");
    credentials.options.insert(QStringLiteral("authMethod"), QStringLiteral("password"));

    QString error;
    QVERIFY(!backend->open(config, credentials, &error));
    QVERIFY(!error.isEmpty());
    QVERIFY(!backend->isOpen());
    QVERIFY(backend->lastError() == error);
    QVERIFY(backend->lastError().contains(QLatin1String("HTTP"), Qt::CaseInsensitive)
            || backend->lastError().contains(QLatin1String("connect"), Qt::CaseInsensitive)
            || backend->lastError().contains(QLatin1String("Unable"), Qt::CaseInsensitive)
            || backend->lastError().contains(QLatin1String("login"), Qt::CaseInsensitive)
            || backend->lastError().contains(QLatin1String("server"), Qt::CaseInsensitive));
    backend->close();
    QVERIFY(!backend->isOpen());
}

void TestStorageBackend::testBitwardenIconPersistence()
{
    const QString email = QStringLiteral("icons@example.com");
    const QString password = QStringLiteral("master-pass-123");
    const QString userId = QStringLiteral("11111111-2222-3333-4444-555555555555");

    BitwardenKdfInfo kdf;
    kdf.type = 0;
    kdf.iterations = 1000;
    QString err;
    const QByteArray masterKey = BitwardenCrypto::deriveMasterKey(password, email, kdf, &err);
    QVERIFY2(err.isEmpty() && masterKey.size() == 32, qPrintable(err));
    const QByteArray stretched = BitwardenCrypto::stretchMasterKey(masterKey, &err);
    QVERIFY2(err.isEmpty() && stretched.size() == 64, qPrintable(err));

    QByteArray userKey(64, '\0');
    for (int i = 0; i < 64; ++i) {
        userKey[i] = static_cast<char>((i * 7 + 13) & 0xFF);
    }
    const QString encUserKey = QString::fromLatin1(BitwardenCrypto::encryptBytes(userKey, stretched, &err));
    QVERIFY2(err.isEmpty() && !encUserKey.isEmpty(), qPrintable(err));

    const QByteArray jwtHeader = QByteArrayLiteral("{\"alg\":\"HS256\"}").toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    const QByteArray jwtPayload = QJsonDocument(QJsonObject{{QStringLiteral("sub"), userId}})
                                      .toJson(QJsonDocument::Compact)
                                      .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    const QString accessToken = QStringLiteral("%1.%2.sig").arg(QString::fromLatin1(jwtHeader), QString::fromLatin1(jwtPayload));

    const QJsonObject syncPayload{
        {QStringLiteral("profile"),
         QJsonObject{{QStringLiteral("id"), userId},
                     {QStringLiteral("email"), email},
                     {QStringLiteral("key"), encUserKey}}},
        {QStringLiteral("folders"),
         QJsonArray{QJsonObject{{QStringLiteral("id"), QStringLiteral("folder-1")},
                                {QStringLiteral("name"), BitwardenCrypto::encryptString(QStringLiteral("Work"), userKey)}}}},
        {QStringLiteral("collections"), QJsonArray{}},
        {QStringLiteral("ciphers"),
         QJsonArray{
             QJsonObject{
                 {QStringLiteral("id"), QStringLiteral("cipher-1")},
                 {QStringLiteral("type"), 1},
                 {QStringLiteral("folderId"), QStringLiteral("folder-1")},
                 {QStringLiteral("favorite"), false},
                 {QStringLiteral("name"), BitwardenCrypto::encryptString(QStringLiteral("GitHub"), userKey)},
                 {QStringLiteral("notes"), QJsonValue::Null},
                 {QStringLiteral("login"),
                  QJsonObject{
                      {QStringLiteral("username"), BitwardenCrypto::encryptString(QStringLiteral("octocat"), userKey)},
                      {QStringLiteral("password"), BitwardenCrypto::encryptString(QStringLiteral("gh-secret"), userKey)},
                      {QStringLiteral("totp"), QJsonValue::Null},
                      {QStringLiteral("uris"),
                       QJsonArray{QJsonObject{{QStringLiteral("uri"),
                                               BitwardenCrypto::encryptString(QStringLiteral("https://github.com"), userKey)}}}},
                  }},
                 {QStringLiteral("fields"), QJsonArray{}},
                 {QStringLiteral("passwordHistory"), QJsonArray{}},
                 {QStringLiteral("attachments"), QJsonArray{}},
             },
             QJsonObject{
                 {QStringLiteral("id"), QStringLiteral("cipher-2")},
                 {QStringLiteral("type"), 1},
                 {QStringLiteral("folderId"), QJsonValue::Null},
                 {QStringLiteral("favorite"), false},
                 {QStringLiteral("name"), BitwardenCrypto::encryptString(QStringLiteral("Example"), userKey)},
                 {QStringLiteral("notes"), QJsonValue::Null},
                 {QStringLiteral("login"),
                  QJsonObject{
                      {QStringLiteral("username"), BitwardenCrypto::encryptString(QStringLiteral("alice"), userKey)},
                      {QStringLiteral("password"), BitwardenCrypto::encryptString(QStringLiteral("pw"), userKey)},
                      {QStringLiteral("totp"), QJsonValue::Null},
                      {QStringLiteral("uris"), QJsonArray{}},
                  }},
                 {QStringLiteral("fields"), QJsonArray{}},
                 {QStringLiteral("passwordHistory"), QJsonArray{}},
                 {QStringLiteral("attachments"), QJsonArray{}},
             },
         }},
        {QStringLiteral("sends"), QJsonArray{}},
    };

    int putCipherCount = 0;
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost, 0));
    QObject::connect(&server, &QTcpServer::newConnection, &server, [&]() {
        while (auto* socket = server.nextPendingConnection()) {
            QObject::connect(socket, &QTcpSocket::readyRead, socket, [&, socket]() {
                const QByteArray raw = socket->readAll();
                const int headerEnd = raw.indexOf("\r\n\r\n");
                if (headerEnd < 0) {
                    return;
                }
                const QList<QByteArray> lines = raw.left(headerEnd).split('\n');
                if (lines.isEmpty()) {
                    return;
                }
                const QList<QByteArray> reqLine = lines.first().trimmed().split(' ');
                if (reqLine.size() < 2) {
                    return;
                }
                const QByteArray method = reqLine.at(0);
                const QByteArray path = reqLine.at(1);

                QByteArray body;
                if (path.endsWith("/accounts/prelogin")) {
                    body = QJsonDocument(QJsonObject{{QStringLiteral("kdf"), kdf.type},
                                                     {QStringLiteral("kdfIterations"), kdf.iterations}})
                               .toJson(QJsonDocument::Compact);
                } else if (path.endsWith("/connect/token")) {
                    body = QJsonDocument(QJsonObject{{QStringLiteral("access_token"), accessToken},
                                                     {QStringLiteral("token_type"), QStringLiteral("Bearer")},
                                                     {QStringLiteral("expires_in"), 3600},
                                                     {QStringLiteral("Key"), encUserKey},
                                                     {QStringLiteral("Kdf"), kdf.type},
                                                     {QStringLiteral("KdfIterations"), kdf.iterations}})
                               .toJson(QJsonDocument::Compact);
                } else if (path.endsWith("/sync")) {
                    body = QJsonDocument(syncPayload).toJson(QJsonDocument::Compact);
                } else if (method == "PUT" && path.contains("/ciphers/")) {
                    ++putCipherCount;
                    body = QByteArrayLiteral("{}");
                } else {
                    body = QByteArrayLiteral("{}");
                }

                QByteArray response = "HTTP/1.1 200 OK\r\n"
                                      "Content-Type: application/json\r\n"
                                      "Connection: close\r\n"
                                      "Content-Length: "
                                      + QByteArray::number(body.size()) + "\r\n\r\n" + body;
                socket->write(response);
                socket->flush();
                socket->disconnectFromHost();
                socket->deleteLater();
            });
        }
    });

    StorageBackendConfig config;
    config.type = StorageBackendType::Bitwarden;
    config.selfHosted = true;
    config.serverUrl = QUrl(QStringLiteral("http://127.0.0.1:%1").arg(server.serverPort()));
    config.location = config.serverUrl.toString();
    config.username = email;

    StorageCredentials creds;
    creds.username = email;
    creds.password = password;
    creds.options.insert(QStringLiteral("authMethod"), QStringLiteral("password"));

    auto findEntryByTitle = [](Database* db, const QString& title) -> Entry* {
        for (auto* e : db->rootGroup()->entriesRecursive(false)) {
            if (e && e->title() == title) {
                return e;
            }
        }
        return nullptr;
    };

    const QUuid iconUuid = QUuid::createUuid();
    const QByteArray fakePng = QByteArray::fromHex("89504e470d0a1a0a0000000d49484452");

    // Session 1: open, download/assign custom icon + standard icon + group icon + browser metadata, save & sync.
    {
        auto backend = StorageBackendFactory::instance().create(StorageBackendType::Bitwarden);
        QVERIFY(backend);
        QString error;
        QVERIFY2(backend->open(config, creds, &error), qPrintable(error));
        auto db = backend->database();
        QVERIFY(db);

        auto* gh = findEntryByTitle(db.data(), QStringLiteral("GitHub"));
        auto* ex = findEntryByTitle(db.data(), QStringLiteral("Example"));
        auto* work = db->rootGroup()->findChildByName(QStringLiteral("Work"));
        QVERIFY(gh);
        QVERIFY(ex);
        QVERIFY(work);

        db->metadata()->addCustomIcon(iconUuid, fakePng, QStringLiteral("github"));
        gh->setIcon(iconUuid);
        ex->setIcon(42);
        work->setIcon(iconUuid);
        db->metadata()->customData()->set(CustomData::getKeyWithPrefix(CustomData::BrowserKeyPrefix, QStringLiteral("browser1")),
                                          QStringLiteral("pubkey-123"));
        gh->customData()->set(QStringLiteral("KeePassXC-Browser Settings"), QStringLiteral("{\"allow\":true}"));

        StorageCommitOptions options;
        QVERIFY2(backend->save(options, &error), qPrintable(error));
        // Saving local-only icons/metadata must not issue redundant PUT /ciphers requests.
        QCOMPARE(putCipherCount, 0);
        QVERIFY(!db->isModified());

        const QUuid rootUuid = db->rootGroup()->uuid();
        const QUuid trashUuid = db->metadata()->recycleBin()->uuid();
        const QUuid ghUuid = gh->uuid();
        const QUuid workUuid = work->uuid();

        // Survives sync() in the same session.
        StorageSyncStats stats;
        QVERIFY2(backend->sync(&stats, &error), qPrintable(error));
        db = backend->database();
        QCOMPARE(db->rootGroup()->uuid(), rootUuid);
        QCOMPARE(db->metadata()->recycleBin()->uuid(), trashUuid);
        QVERIFY(db->metadata()->hasCustomIcon(iconUuid));
        QCOMPARE(db->metadata()->customIcon(iconUuid).data, fakePng);
        gh = findEntryByTitle(db.data(), QStringLiteral("GitHub"));
        ex = findEntryByTitle(db.data(), QStringLiteral("Example"));
        work = db->rootGroup()->findChildByName(QStringLiteral("Work"));
        QVERIFY(gh && ex && work);
        QCOMPARE(gh->uuid(), ghUuid);
        QCOMPARE(work->uuid(), workUuid);
        QCOMPARE(gh->iconUuid(), iconUuid);
        QCOMPARE(ex->iconNumber(), 42);
        QCOMPARE(work->iconUuid(), iconUuid);
        QCOMPARE(gh->customData()->value(QStringLiteral("KeePassXC-Browser Settings")),
                 QStringLiteral("{\"allow\":true}"));

        backend->close();

        // Session 2: brand new backend instance (simulates app restart / lock+unlock).
        auto backend2 = StorageBackendFactory::instance().create(StorageBackendType::Bitwarden);
        QVERIFY(backend2);
        QVERIFY2(backend2->open(config, creds, &error), qPrintable(error));
        auto db2 = backend2->database();
        QVERIFY(db2);
        QVERIFY(!db2->isModified());
        QCOMPARE(db2->rootGroup()->uuid(), rootUuid);
        QCOMPARE(db2->metadata()->recycleBin()->uuid(), trashUuid);

        QVERIFY(db2->metadata()->hasCustomIcon(iconUuid));
        QCOMPARE(db2->metadata()->customIcon(iconUuid).data, fakePng);
        QCOMPARE(db2->metadata()->customIcon(iconUuid).name, QStringLiteral("github"));

        auto* gh2 = findEntryByTitle(db2.data(), QStringLiteral("GitHub"));
        auto* ex2 = findEntryByTitle(db2.data(), QStringLiteral("Example"));
        auto* work2 = db2->rootGroup()->findChildByName(QStringLiteral("Work"));
        QVERIFY(gh2 && ex2 && work2);
        QCOMPARE(gh2->uuid(), ghUuid);
        QCOMPARE(work2->uuid(), workUuid);
        QCOMPARE(gh2->iconUuid(), iconUuid);
        QCOMPARE(ex2->iconNumber(), 42);
        QCOMPARE(work2->iconUuid(), iconUuid);
        QCOMPARE(db2->metadata()->customData()->value(
                     CustomData::getKeyWithPrefix(CustomData::BrowserKeyPrefix, QStringLiteral("browser1"))),
                 QStringLiteral("pubkey-123"));
        QCOMPARE(gh2->customData()->value(QStringLiteral("KeePassXC-Browser Settings")),
                 QStringLiteral("{\"allow\":true}"));

        backend2->close();
    }
}

void TestStorageBackend::testBitwardenCipherKeyFormatAndRepair()
{
    const QString email = QStringLiteral("keyrepair@example.com");
    const QString password = QStringLiteral("master-pass-456");
    const QString userId = QStringLiteral("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");

    BitwardenKdfInfo kdf;
    kdf.type = 0;
    kdf.iterations = 1000;
    QString err;
    const QByteArray masterKey = BitwardenCrypto::deriveMasterKey(password, email, kdf, &err);
    QVERIFY2(err.isEmpty() && masterKey.size() == 32, qPrintable(err));
    const QByteArray stretched = BitwardenCrypto::stretchMasterKey(masterKey, &err);
    QVERIFY2(err.isEmpty() && stretched.size() == 64, qPrintable(err));

    QByteArray userKey(64, '\0');
    QByteArray brokenCipherKey(64, '\0');
    QByteArray healthyCipherKey(64, '\0');
    for (int i = 0; i < 64; ++i) {
        userKey[i] = static_cast<char>((i * 5 + 3) & 0xFF);
        brokenCipherKey[i] = static_cast<char>((i * 11 + 17) & 0xFF);
        healthyCipherKey[i] = static_cast<char>((i * 13 + 29) & 0xFF);
    }
    const QString encUserKey = QString::fromLatin1(BitwardenCrypto::encryptBytes(userKey, stretched, &err));
    QVERIFY2(err.isEmpty() && !encUserKey.isEmpty(), qPrintable(err));

    // Simulate the legacy bug: cipher key wrapped as 88-byte ASCII base64 string.
    const QString buggyWrappedKey =
        BitwardenCrypto::encryptString(QString::fromLatin1(brokenCipherKey.toBase64()), userKey, &err);
    QVERIFY2(err.isEmpty() && !buggyWrappedKey.isEmpty(), qPrintable(err));
    // Simulate a healthy official Bitwarden cipher: raw 64 bytes encrypted.
    const QString healthyWrappedKey =
        QString::fromLatin1(BitwardenCrypto::encryptBytes(healthyCipherKey, userKey, &err));
    QVERIFY2(err.isEmpty() && !healthyWrappedKey.isEmpty(), qPrintable(err));

    const QByteArray jwtHeader = QByteArrayLiteral("{\"alg\":\"HS256\"}").toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    const QByteArray jwtPayload = QJsonDocument(QJsonObject{{QStringLiteral("sub"), userId}})
                                      .toJson(QJsonDocument::Compact)
                                      .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    const QString accessToken = QStringLiteral("%1.%2.sig").arg(QString::fromLatin1(jwtHeader), QString::fromLatin1(jwtPayload));

    const QJsonObject syncPayload{
        {QStringLiteral("profile"),
         QJsonObject{{QStringLiteral("id"), userId},
                     {QStringLiteral("email"), email},
                     {QStringLiteral("key"), encUserKey}}},
        {QStringLiteral("folders"), QJsonArray{}},
        {QStringLiteral("collections"), QJsonArray{}},
        {QStringLiteral("ciphers"),
         QJsonArray{
             QJsonObject{
                 {QStringLiteral("id"), QStringLiteral("cipher-broken")},
                 {QStringLiteral("type"), 1},
                 {QStringLiteral("key"), buggyWrappedKey},
                 {QStringLiteral("favorite"), false},
                 {QStringLiteral("reprompt"), 1},
                 {QStringLiteral("name"), BitwardenCrypto::encryptString(QStringLiteral("BrokenKeyItem"), brokenCipherKey)},
                 {QStringLiteral("notes"), QJsonValue::Null},
                 {QStringLiteral("login"),
                  QJsonObject{
                      {QStringLiteral("username"), BitwardenCrypto::encryptString(QStringLiteral("bob"), brokenCipherKey)},
                      {QStringLiteral("password"), BitwardenCrypto::encryptString(QStringLiteral("s3cr3t"), brokenCipherKey)},
                      {QStringLiteral("totp"), QJsonValue::Null},
                      {QStringLiteral("uris"), QJsonArray{}},
                  }},
                 {QStringLiteral("fields"), QJsonArray{}},
                 {QStringLiteral("attachments"), QJsonArray{}},
             },
             QJsonObject{
                 {QStringLiteral("id"), QStringLiteral("cipher-healthy")},
                 {QStringLiteral("type"), 1},
                 {QStringLiteral("key"), healthyWrappedKey},
                 {QStringLiteral("favorite"), false},
                 {QStringLiteral("name"), BitwardenCrypto::encryptString(QStringLiteral("HealthyKeyItem"), healthyCipherKey)},
                 {QStringLiteral("notes"), QJsonValue::Null},
                 {QStringLiteral("login"),
                  QJsonObject{
                      {QStringLiteral("username"), BitwardenCrypto::encryptString(QStringLiteral("carol"), healthyCipherKey)},
                      {QStringLiteral("password"), BitwardenCrypto::encryptString(QStringLiteral("okpw"), healthyCipherKey)},
                      {QStringLiteral("totp"), QJsonValue::Null},
                      {QStringLiteral("uris"), QJsonArray{}},
                  }},
                 {QStringLiteral("fields"), QJsonArray{}},
                 {QStringLiteral("attachments"), QJsonArray{}},
             },
             QJsonObject{
                 {QStringLiteral("id"), QStringLiteral("cipher-fido2-incomplete")},
                 {QStringLiteral("type"), 1},
                 {QStringLiteral("creationDate"), QStringLiteral("2026-01-02T03:04:05.000Z")},
                 {QStringLiteral("favorite"), false},
                 {QStringLiteral("name"), BitwardenCrypto::encryptString(QStringLiteral("PasskeyItem"), userKey)},
                 {QStringLiteral("notes"), QJsonValue::Null},
                 {QStringLiteral("login"),
                  QJsonObject{
                      {QStringLiteral("username"), BitwardenCrypto::encryptString(QStringLiteral("dave"), userKey)},
                      {QStringLiteral("password"), QJsonValue::Null},
                      {QStringLiteral("totp"), QJsonValue::Null},
                      {QStringLiteral("uris"), QJsonArray{}},
                      {QStringLiteral("fido2Credentials"),
                       QJsonArray{QJsonObject{
                           {QStringLiteral("credentialId"), BitwardenCrypto::encryptString(QStringLiteral("0011223344556677"), userKey)},
                           {QStringLiteral("keyValue"), BitwardenCrypto::encryptString(QStringLiteral("AQIDBA"), userKey)},
                           {QStringLiteral("rpId"), BitwardenCrypto::encryptString(QStringLiteral("example.com"), userKey)},
                           {QStringLiteral("userHandle"), BitwardenCrypto::encryptString(QStringLiteral("dXNlcg"), userKey)},
                           {QStringLiteral("userName"), BitwardenCrypto::encryptString(QStringLiteral("dave"), userKey)},
                       }}},
                  }},
                 {QStringLiteral("fields"), QJsonArray{}},
                 {QStringLiteral("attachments"), QJsonArray{}},
             },
         }},
        {QStringLiteral("sends"), QJsonArray{}},
    };

    QHash<QString, QJsonObject> putPayloads;
    QStringList putIds;
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost, 0));
    QObject::connect(&server, &QTcpServer::newConnection, &server, [&]() {
        while (auto* socket = server.nextPendingConnection()) {
            auto buffer = QSharedPointer<QByteArray>::create();
            QObject::connect(socket, &QTcpSocket::readyRead, socket, [&, socket, buffer]() {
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
                for (int i = 1; i < lines.size(); ++i) {
                    const auto line = lines.at(i).trimmed();
                    if (line.toLower().startsWith("content-length:")) {
                        contentLength = line.mid(15).trimmed().toInt();
                    }
                }
                const QByteArray reqBody = buffer->mid(headerEnd + 4);
                if (reqBody.size() < contentLength) {
                    return;
                }

                const QList<QByteArray> reqLine = lines.first().trimmed().split(' ');
                const QByteArray method = reqLine.value(0);
                const QByteArray path = reqLine.value(1);

                QByteArray body;
                if (path.endsWith("/accounts/prelogin")) {
                    body = QJsonDocument(QJsonObject{{QStringLiteral("kdf"), kdf.type},
                                                     {QStringLiteral("kdfIterations"), kdf.iterations}})
                               .toJson(QJsonDocument::Compact);
                } else if (path.endsWith("/connect/token")) {
                    body = QJsonDocument(QJsonObject{{QStringLiteral("access_token"), accessToken},
                                                     {QStringLiteral("token_type"), QStringLiteral("Bearer")},
                                                     {QStringLiteral("expires_in"), 3600},
                                                     {QStringLiteral("Key"), encUserKey},
                                                     {QStringLiteral("Kdf"), kdf.type},
                                                     {QStringLiteral("KdfIterations"), kdf.iterations}})
                               .toJson(QJsonDocument::Compact);
                } else if (path.endsWith("/sync")) {
                    body = QJsonDocument(syncPayload).toJson(QJsonDocument::Compact);
                } else if (method == "PUT" && path.contains("/ciphers/")) {
                    const QString cid = QString::fromUtf8(path.mid(path.lastIndexOf('/') + 1));
                    putIds.append(cid);
                    putPayloads.insert(cid, QJsonDocument::fromJson(reqBody.left(contentLength)).object());
                    body = QByteArrayLiteral("{\"revisionDate\":\"2026-12-17T00:00:00Z\"}");
                } else {
                    body = QByteArrayLiteral("{}");
                }

                QByteArray response = "HTTP/1.1 200 OK\r\n"
                                      "Content-Type: application/json\r\n"
                                      "Connection: close\r\n"
                                      "Content-Length: "
                                      + QByteArray::number(body.size()) + "\r\n\r\n" + body;
                socket->write(response);
                socket->flush();
                socket->disconnectFromHost();
                socket->deleteLater();
            });
        }
    });

    StorageBackendConfig config;
    config.type = StorageBackendType::Bitwarden;
    config.selfHosted = true;
    config.serverUrl = QUrl(QStringLiteral("http://127.0.0.1:%1").arg(server.serverPort()));
    config.location = config.serverUrl.toString();
    config.username = email;

    StorageCredentials creds;
    creds.username = email;
    creds.password = password;
    creds.options.insert(QStringLiteral("authMethod"), QStringLiteral("password"));

    auto backend = StorageBackendFactory::instance().create(StorageBackendType::Bitwarden);
    QVERIFY(backend);
    QString error;
    QVERIFY2(backend->open(config, creds, &error), qPrintable(error));

    // cipher-broken (key) and cipher-fido2-incomplete (missing required passkey fields)
    // must be auto-repaired; cipher-healthy must not be touched.
    QCOMPARE(putIds,
             QStringList({QStringLiteral("cipher-broken"), QStringLiteral("cipher-fido2-incomplete")}));
    const QJsonObject repairedFido2Body = putPayloads.value(QStringLiteral("cipher-fido2-incomplete"));
    const QJsonArray repairedCreds =
        repairedFido2Body.value(QStringLiteral("login")).toObject().value(QStringLiteral("fido2Credentials")).toArray();
    QCOMPARE(repairedCreds.size(), 1);
    const QJsonObject repairedCred = repairedCreds.at(0).toObject();
    QCOMPARE(BitwardenCrypto::decryptString(repairedCred.value(QStringLiteral("credentialId")).toString(), userKey),
             QStringLiteral("b64.ABEiM0RVZnc"));
    QCOMPARE(BitwardenCrypto::decryptString(repairedCred.value(QStringLiteral("keyType")).toString(), userKey),
             QStringLiteral("public-key"));
    QCOMPARE(BitwardenCrypto::decryptString(repairedCred.value(QStringLiteral("keyAlgorithm")).toString(), userKey),
             QStringLiteral("ECDSA"));
    QCOMPARE(BitwardenCrypto::decryptString(repairedCred.value(QStringLiteral("keyCurve")).toString(), userKey),
             QStringLiteral("P-256"));
    QCOMPARE(BitwardenCrypto::decryptString(repairedCred.value(QStringLiteral("counter")).toString(), userKey),
             QStringLiteral("0"));
    QCOMPARE(BitwardenCrypto::decryptString(repairedCred.value(QStringLiteral("discoverable")).toString(), userKey),
             QStringLiteral("true"));
    QCOMPARE(repairedCred.value(QStringLiteral("creationDate")).toString(), QStringLiteral("2026-01-02T03:04:05.000Z"));
    const QJsonObject repairedBody = putPayloads.value(QStringLiteral("cipher-broken"));
    QCOMPARE(repairedBody.value(QStringLiteral("encryptedFor")).toString(), userId);
    QCOMPARE(repairedBody.value(QStringLiteral("reprompt")).toInt(), 1);
    const QString repairedKeyEnc = repairedBody.value(QStringLiteral("key")).toString();
    QVERIFY(!repairedKeyEnc.isEmpty());
    QString decErr;
    const QByteArray rawRepairedKey = BitwardenCrypto::decryptToBytes(repairedKeyEnc, userKey, &decErr);
    QVERIFY2(decErr.isEmpty(), qPrintable(decErr));
    // Must be raw 64 bytes (NOT 88-byte base64 text!) and equal to the original cipher key.
    QCOMPARE(rawRepairedKey.size(), 64);
    QCOMPARE(rawRepairedKey, brokenCipherKey);
    // And the encrypted cipher name must still decrypt cleanly with that exact key.
    QCOMPARE(BitwardenCrypto::decryptString(repairedBody.value(QStringLiteral("name")).toString(), rawRepairedKey),
             QStringLiteral("BrokenKeyItem"));

    // Now edit cipher-healthy and save(): its wrapped key must also remain raw 64 bytes.
    putIds.clear();
    putPayloads.clear();
    auto db = backend->database();
    Entry* healthyEntry = nullptr;
    for (auto* e : db->rootGroup()->entriesRecursive(false)) {
        if (e && e->title() == QStringLiteral("HealthyKeyItem")) {
            healthyEntry = e;
            break;
        }
    }
    QVERIFY(healthyEntry);
    healthyEntry->setNotes(QStringLiteral("updated notes"));
    StorageCommitOptions options;
    QVERIFY2(backend->save(options, &error), qPrintable(error));
    QCOMPARE(putIds, QStringList{QStringLiteral("cipher-healthy")});
    const QJsonObject updatedBody = putPayloads.value(QStringLiteral("cipher-healthy"));
    const QByteArray rawUpdatedKey =
        BitwardenCrypto::decryptToBytes(updatedBody.value(QStringLiteral("key")).toString(), userKey, &decErr);
    QVERIFY2(decErr.isEmpty(), qPrintable(decErr));
    QCOMPARE(rawUpdatedKey.size(), 64);
    QCOMPARE(rawUpdatedKey, healthyCipherKey);

    backend->close();
}

void TestStorageBackend::testBitwardenDeleteGroupAndRestore()
{
    const QString email = QStringLiteral("trash@example.com");
    const QString password = QStringLiteral("master-pass-789");
    const QString userId = QStringLiteral("22222222-3333-4444-5555-666666666666");

    BitwardenKdfInfo kdf;
    kdf.type = 0;
    kdf.iterations = 1000;
    QString err;
    const QByteArray masterKey = BitwardenCrypto::deriveMasterKey(password, email, kdf, &err);
    QVERIFY2(err.isEmpty() && masterKey.size() == 32, qPrintable(err));
    const QByteArray stretched = BitwardenCrypto::stretchMasterKey(masterKey, &err);
    QVERIFY2(err.isEmpty() && stretched.size() == 64, qPrintable(err));

    QByteArray userKey(64, '\0');
    for (int i = 0; i < 64; ++i) {
        userKey[i] = static_cast<char>((i * 3 + 19) & 0xFF);
    }
    const QString encUserKey = QString::fromLatin1(BitwardenCrypto::encryptBytes(userKey, stretched, &err));
    QVERIFY2(err.isEmpty() && !encUserKey.isEmpty(), qPrintable(err));

    const QByteArray jwtHeader = QByteArrayLiteral("{\"alg\":\"HS256\"}").toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    const QByteArray jwtPayload = QJsonDocument(QJsonObject{{QStringLiteral("sub"), userId}})
                                      .toJson(QJsonDocument::Compact)
                                      .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    const QString accessToken = QStringLiteral("%1.%2.sig").arg(QString::fromLatin1(jwtHeader), QString::fromLatin1(jwtPayload));

    QJsonArray serverFolders{
        QJsonObject{{QStringLiteral("id"), QStringLiteral("f-work")},
                    {QStringLiteral("name"), BitwardenCrypto::encryptString(QStringLiteral("Work"), userKey)}},
        QJsonObject{{QStringLiteral("id"), QStringLiteral("f-sub")},
                    {QStringLiteral("name"), BitwardenCrypto::encryptString(QStringLiteral("Work/Sub"), userKey)}},
    };
    QJsonArray serverCiphers{
        QJsonObject{
            {QStringLiteral("id"), QStringLiteral("c1")},
            {QStringLiteral("type"), 1},
            {QStringLiteral("folderId"), QStringLiteral("f-work")},
            {QStringLiteral("favorite"), false},
            {QStringLiteral("name"), BitwardenCrypto::encryptString(QStringLiteral("WorkItem"), userKey)},
            {QStringLiteral("notes"), QJsonValue::Null},
            {QStringLiteral("login"),
             QJsonObject{{QStringLiteral("username"), BitwardenCrypto::encryptString(QStringLiteral("u1"), userKey)},
                         {QStringLiteral("password"), BitwardenCrypto::encryptString(QStringLiteral("p1"), userKey)},
                         {QStringLiteral("totp"), QJsonValue::Null},
                         {QStringLiteral("uris"), QJsonArray{}}}},
            {QStringLiteral("fields"), QJsonArray{}},
            {QStringLiteral("attachments"), QJsonArray{}},
        },
        QJsonObject{
            {QStringLiteral("id"), QStringLiteral("c2")},
            {QStringLiteral("type"), 1},
            {QStringLiteral("folderId"), QStringLiteral("f-sub")},
            {QStringLiteral("favorite"), false},
            {QStringLiteral("name"), BitwardenCrypto::encryptString(QStringLiteral("SubItem"), userKey)},
            {QStringLiteral("notes"), QJsonValue::Null},
            {QStringLiteral("login"),
             QJsonObject{{QStringLiteral("username"), BitwardenCrypto::encryptString(QStringLiteral("u2"), userKey)},
                         {QStringLiteral("password"), BitwardenCrypto::encryptString(QStringLiteral("p2"), userKey)},
                         {QStringLiteral("totp"), QJsonValue::Null},
                         {QStringLiteral("uris"), QJsonArray{}}}},
            {QStringLiteral("fields"), QJsonArray{}},
            {QStringLiteral("attachments"), QJsonArray{}},
        },
        QJsonObject{
            {QStringLiteral("id"), QStringLiteral("c3")},
            {QStringLiteral("type"), 1},
            {QStringLiteral("creationDate"), QStringLiteral("2026-01-01T00:00:00.000Z")},
            {QStringLiteral("favorite"), false},
            {QStringLiteral("name"), BitwardenCrypto::encryptString(QStringLiteral("PasskeyRemove"), userKey)},
            {QStringLiteral("notes"), QJsonValue::Null},
            {QStringLiteral("login"),
             QJsonObject{
                 {QStringLiteral("username"), BitwardenCrypto::encryptString(QStringLiteral("u3"), userKey)},
                 {QStringLiteral("password"), QJsonValue::Null},
                 {QStringLiteral("totp"), QJsonValue::Null},
                 {QStringLiteral("uris"), QJsonArray{}},
                 {QStringLiteral("fido2Credentials"),
                  QJsonArray{QJsonObject{
                      {QStringLiteral("credentialId"), BitwardenCrypto::encryptString(QStringLiteral("00112233"), userKey)},
                      {QStringLiteral("keyType"), BitwardenCrypto::encryptString(QStringLiteral("public-key"), userKey)},
                      {QStringLiteral("keyAlgorithm"), BitwardenCrypto::encryptString(QStringLiteral("ECDSA"), userKey)},
                      {QStringLiteral("keyCurve"), BitwardenCrypto::encryptString(QStringLiteral("P-256"), userKey)},
                      {QStringLiteral("keyValue"), BitwardenCrypto::encryptString(QStringLiteral("AQID"), userKey)},
                      {QStringLiteral("rpId"), BitwardenCrypto::encryptString(QStringLiteral("example.com"), userKey)},
                      {QStringLiteral("userHandle"), BitwardenCrypto::encryptString(QStringLiteral("dXNlcg"), userKey)},
                      {QStringLiteral("userName"), BitwardenCrypto::encryptString(QStringLiteral("u3"), userKey)},
                      {QStringLiteral("counter"), BitwardenCrypto::encryptString(QStringLiteral("0"), userKey)},
                      {QStringLiteral("discoverable"), BitwardenCrypto::encryptString(QStringLiteral("true"), userKey)},
                      {QStringLiteral("creationDate"), QStringLiteral("2026-01-01T00:00:00.000Z")},
                  }}},
             }},
            {QStringLiteral("fields"), QJsonArray{}},
            {QStringLiteral("attachments"), QJsonArray{}},
        },
    };

    QStringList softDeletedIds;
    QStringList deletedFolderIds;
    QStringList restoredIds;
    QJsonObject lastPutC3;

    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost, 0));
    QObject::connect(&server, &QTcpServer::newConnection, &server, [&]() {
        while (auto* socket = server.nextPendingConnection()) {
            auto buffer = QSharedPointer<QByteArray>::create();
            QObject::connect(socket, &QTcpSocket::readyRead, socket, [&, socket, buffer]() {
                buffer->append(socket->readAll());
                const int headerEnd = buffer->indexOf("\r\n\r\n");
                if (headerEnd < 0) {
                    return;
                }
                const QList<QByteArray> lines = buffer->left(headerEnd).split('\n');
                int contentLength = 0;
                for (int i = 1; i < lines.size(); ++i) {
                    const auto line = lines.at(i).trimmed();
                    if (line.toLower().startsWith("content-length:")) {
                        contentLength = line.mid(15).trimmed().toInt();
                    }
                }
                const QByteArray reqBody = buffer->mid(headerEnd + 4);
                if (reqBody.size() < contentLength) {
                    return;
                }

                const QList<QByteArray> reqLine = lines.first().trimmed().split(' ');
                const QByteArray method = reqLine.value(0);
                const QByteArray path = reqLine.value(1);

                QByteArray body = QByteArrayLiteral("{}");
                if (path.endsWith("/accounts/prelogin")) {
                    body = QJsonDocument(QJsonObject{{QStringLiteral("kdf"), kdf.type},
                                                     {QStringLiteral("kdfIterations"), kdf.iterations}})
                               .toJson(QJsonDocument::Compact);
                } else if (path.endsWith("/connect/token")) {
                    body = QJsonDocument(QJsonObject{{QStringLiteral("access_token"), accessToken},
                                                     {QStringLiteral("token_type"), QStringLiteral("Bearer")},
                                                     {QStringLiteral("expires_in"), 3600},
                                                     {QStringLiteral("Key"), encUserKey},
                                                     {QStringLiteral("Kdf"), kdf.type},
                                                     {QStringLiteral("KdfIterations"), kdf.iterations}})
                               .toJson(QJsonDocument::Compact);
                } else if (path.endsWith("/sync")) {
                    const QJsonObject payload{
                        {QStringLiteral("profile"),
                         QJsonObject{{QStringLiteral("id"), userId},
                                     {QStringLiteral("email"), email},
                                     {QStringLiteral("key"), encUserKey}}},
                        {QStringLiteral("folders"), serverFolders},
                        {QStringLiteral("collections"), QJsonArray{}},
                        {QStringLiteral("ciphers"), serverCiphers},
                        {QStringLiteral("sends"), QJsonArray{}},
                    };
                    body = QJsonDocument(payload).toJson(QJsonDocument::Compact);
                } else if (method == "PUT" && path.endsWith("/delete")) {
                    const QString trimmed = QString::fromUtf8(path);
                    const QString cid = trimmed.section('/', -2, -2);
                    softDeletedIds.append(cid);
                    for (int i = 0; i < serverCiphers.size(); ++i) {
                        auto obj = serverCiphers.at(i).toObject();
                        if (obj.value(QStringLiteral("id")).toString() == cid) {
                            obj.insert(QStringLiteral("deletedDate"), QStringLiteral("2026-12-17T00:00:00.000Z"));
                            serverCiphers[i] = obj;
                        }
                    }
                } else if (method == "PUT" && path.endsWith("/restore")) {
                    const QString trimmed = QString::fromUtf8(path);
                    const QString cid = trimmed.section('/', -2, -2);
                    restoredIds.append(cid);
                    for (int i = 0; i < serverCiphers.size(); ++i) {
                        auto obj = serverCiphers.at(i).toObject();
                        if (obj.value(QStringLiteral("id")).toString() == cid) {
                            obj.remove(QStringLiteral("deletedDate"));
                            serverCiphers[i] = obj;
                        }
                    }
                } else if (method == "DELETE" && path.contains("/folders/")) {
                    const QString fid = QString::fromUtf8(path.mid(path.lastIndexOf('/') + 1));
                    deletedFolderIds.append(fid);
                    QJsonArray kept;
                    for (const auto& f : serverFolders) {
                        if (f.toObject().value(QStringLiteral("id")).toString() != fid) {
                            kept.append(f);
                        }
                    }
                    serverFolders = kept;
                } else if (method == "PUT" && path.endsWith("/ciphers/c3")) {
                    lastPutC3 = QJsonDocument::fromJson(reqBody.left(contentLength)).object();
                }

                QByteArray response = "HTTP/1.1 200 OK\r\n"
                                      "Content-Type: application/json\r\n"
                                      "Connection: close\r\n"
                                      "Content-Length: "
                                      + QByteArray::number(body.size()) + "\r\n\r\n" + body;
                socket->write(response);
                socket->flush();
                socket->disconnectFromHost();
                socket->deleteLater();
            });
        }
    });

    StorageBackendConfig config;
    config.type = StorageBackendType::Bitwarden;
    config.selfHosted = true;
    config.serverUrl = QUrl(QStringLiteral("http://127.0.0.1:%1").arg(server.serverPort()));
    config.location = config.serverUrl.toString();
    config.username = email;

    StorageCredentials creds;
    creds.username = email;
    creds.password = password;
    creds.options.insert(QStringLiteral("authMethod"), QStringLiteral("password"));

    auto backend = StorageBackendFactory::instance().create(StorageBackendType::Bitwarden);
    QVERIFY(backend);
    QString error;
    QVERIFY2(backend->open(config, creds, &error), qPrintable(error));

    auto db = backend->database();
    auto* work = db->rootGroup()->findChildByName(QStringLiteral("Work"));
    QVERIFY(work);

    // P0-1: non-permanent deleteGroup must soft-delete all nested entries into recycle bin and delete folders.
    QVERIFY2(backend->deleteGroup(work, false, &error), qPrintable(error));
    QVERIFY(softDeletedIds.contains(QStringLiteral("c1")));
    QVERIFY(softDeletedIds.contains(QStringLiteral("c2")));
    QVERIFY(deletedFolderIds.contains(QStringLiteral("f-sub")));
    QVERIFY(deletedFolderIds.contains(QStringLiteral("f-work")));
    QVERIFY(!db->rootGroup()->findChildByName(QStringLiteral("Work")));
    QCOMPARE(db->metadata()->recycleBin()->entries().size(), 2);

    // P0-2: lock -> unlock -> restore works even when previousParentGroup() is null.
    QVERIFY(backend->lock(&error));
    QVERIFY(!backend->isOpen());
    QVERIFY2(backend->unlock(creds, &error), qPrintable(error));
    db = backend->database();
    QVERIFY(db);
    Entry* recycledC1 = nullptr;
    for (auto* e : db->metadata()->recycleBin()->entries()) {
        if (e && e->title() == QStringLiteral("WorkItem")) {
            recycledC1 = e;
            break;
        }
    }
    QVERIFY(recycledC1);
    QVERIFY(recycledC1->isRecycled());
    QVERIFY(recycledC1->previousParentGroup() == nullptr);
    QVERIFY2(backend->restoreEntry(recycledC1, nullptr, &error), qPrintable(error));
    QCOMPARE(restoredIds, QStringList{QStringLiteral("c1")});
    QVERIFY(!recycledC1->isRecycled());
    QCOMPARE(recycledC1->group(), db->rootGroup());

    // P1-3: removing passkey attributes must clear login.fido2Credentials on save.
    Entry* passkeyEntry = nullptr;
    for (auto* e : db->rootGroup()->entriesRecursive(false)) {
        if (e && e->title() == QStringLiteral("PasskeyRemove")) {
            passkeyEntry = e;
            break;
        }
    }
    QVERIFY(passkeyEntry);
    passkeyEntry->attributes()->remove(EntryAttributes::KPEX_PASSKEY_CREDENTIAL_ID);
    passkeyEntry->attributes()->remove(EntryAttributes::KPEX_PASSKEY_PRIVATE_KEY_PEM);
    passkeyEntry->attributes()->remove(EntryAttributes::KPEX_PASSKEY_USERNAME);
    passkeyEntry->attributes()->remove(EntryAttributes::KPEX_PASSKEY_RELYING_PARTY);
    passkeyEntry->attributes()->remove(EntryAttributes::KPEX_PASSKEY_USER_HANDLE);
    StorageCommitOptions options;
    QVERIFY2(backend->save(options, &error), qPrintable(error));
    QVERIFY(!lastPutC3.isEmpty());
    QVERIFY(lastPutC3.value(QStringLiteral("login")).toObject().value(QStringLiteral("fido2Credentials")).toArray().isEmpty());

    backend->close();
}

void TestStorageBackend::testBitwardenDeviceIdentifierPersistence()
{
    QTemporaryDir isolatedDir;
    QVERIFY(isolatedDir.isValid());
    const QString cfgPath = isolatedDir.filePath(QStringLiteral("device-id-test.ini"));
    Config::createConfigFromFile(cfgPath, cfgPath);
    QVERIFY(config()->get(Config::Bitwarden_DeviceId).toString().isEmpty());

    const QString email = QStringLiteral("device@example.com");
    const QString password = QStringLiteral("master-pass-dev");
    const QString userId = QStringLiteral("11111111-2222-3333-4444-555555555555");

    BitwardenKdfInfo kdf;
    kdf.type = 0;
    kdf.iterations = 1000;
    QString err;
    const QByteArray masterKey = BitwardenCrypto::deriveMasterKey(password, email, kdf, &err);
    QVERIFY2(err.isEmpty() && masterKey.size() == 32, qPrintable(err));
    const QByteArray stretched = BitwardenCrypto::stretchMasterKey(masterKey, &err);
    QVERIFY2(err.isEmpty() && stretched.size() == 64, qPrintable(err));

    QByteArray userKey(64, '\0');
    for (int i = 0; i < 64; ++i) {
        userKey[i] = static_cast<char>((i * 7 + 1) & 0xFF);
    }
    const QString encUserKey = QString::fromLatin1(BitwardenCrypto::encryptBytes(userKey, stretched, &err));
    QVERIFY2(err.isEmpty() && !encUserKey.isEmpty(), qPrintable(err));

    const QByteArray jwtHeader =
        QByteArrayLiteral("{\"alg\":\"HS256\"}").toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    const QByteArray jwtPayload = QJsonDocument(QJsonObject{{QStringLiteral("sub"), userId}})
                                      .toJson(QJsonDocument::Compact)
                                      .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    const QString accessToken =
        QStringLiteral("%1.%2.sig").arg(QString::fromLatin1(jwtHeader), QString::fromLatin1(jwtPayload));

    QStringList seenDeviceIds;
    QStringList seenClientVersions;
    QStringList seenClientNames;
    QStringList seenDeviceTypes;
    QTcpServer server;
    QVERIFY(server.listen(QHostAddress::LocalHost, 0));
    QObject::connect(&server, &QTcpServer::newConnection, &server, [&]() {
        while (auto* socket = server.nextPendingConnection()) {
            auto buffer = QSharedPointer<QByteArray>::create();
            QObject::connect(socket, &QTcpSocket::readyRead, socket, [&, socket, buffer]() {
                buffer->append(socket->readAll());
                const int headerEnd = buffer->indexOf("\r\n\r\n");
                if (headerEnd < 0) {
                    return;
                }
                const QList<QByteArray> lines = buffer->left(headerEnd).split('\n');
                int contentLength = 0;
                QString clientVersion;
                QString clientName;
                QString deviceTypeHeader;
                for (int i = 1; i < lines.size(); ++i) {
                    const auto line = lines.at(i).trimmed();
                    const QByteArray lower = line.toLower();
                    if (lower.startsWith("content-length:")) {
                        contentLength = line.mid(15).trimmed().toInt();
                    } else if (lower.startsWith("bitwarden-client-version:")) {
                        clientVersion = QString::fromLatin1(line.mid(25).trimmed());
                    } else if (lower.startsWith("bitwarden-client-name:")) {
                        clientName = QString::fromLatin1(line.mid(22).trimmed());
                    } else if (lower.startsWith("device-type:")) {
                        deviceTypeHeader = QString::fromLatin1(line.mid(12).trimmed());
                    }
                }
                const QByteArray reqBody = buffer->mid(headerEnd + 4);
                if (reqBody.size() < contentLength) {
                    return;
                }

                const QList<QByteArray> reqLine = lines.first().trimmed().split(' ');
                const QByteArray path = reqLine.value(1);

                QByteArray body = QByteArrayLiteral("{}");
                if (path.endsWith("/accounts/prelogin")) {
                    body = QJsonDocument(QJsonObject{{QStringLiteral("kdf"), kdf.type},
                                                     {QStringLiteral("kdfIterations"), kdf.iterations}})
                               .toJson(QJsonDocument::Compact);
                } else if (path.endsWith("/connect/token")) {
                    const QUrlQuery form(QString::fromUtf8(reqBody.left(contentLength)));
                    seenDeviceIds.append(form.queryItemValue(QStringLiteral("deviceIdentifier"), QUrl::FullyDecoded));
                    seenClientVersions.append(clientVersion);
                    seenClientNames.append(clientName);
                    seenDeviceTypes.append(deviceTypeHeader);
                    body = QJsonDocument(QJsonObject{{QStringLiteral("access_token"), accessToken},
                                                     {QStringLiteral("refresh_token"), QStringLiteral("rt-1")},
                                                     {QStringLiteral("token_type"), QStringLiteral("Bearer")},
                                                     {QStringLiteral("expires_in"), 3600},
                                                     {QStringLiteral("Key"), encUserKey},
                                                     {QStringLiteral("Kdf"), kdf.type},
                                                     {QStringLiteral("KdfIterations"), kdf.iterations}})
                               .toJson(QJsonDocument::Compact);
                }

                QByteArray response = "HTTP/1.1 200 OK\r\n"
                                      "Content-Type: application/json\r\n"
                                      "Connection: close\r\n"
                                      "Content-Length: "
                                      + QByteArray::number(body.size()) + "\r\n\r\n" + body;
                socket->write(response);
                socket->flush();
                socket->disconnectFromHost();
                socket->deleteLater();
            });
        }
    });

    StorageBackendConfig cfg;
    cfg.type = StorageBackendType::Bitwarden;
    cfg.selfHosted = true;
    cfg.serverUrl = QUrl(QStringLiteral("http://127.0.0.1:%1").arg(server.serverPort()));
    cfg.location = cfg.serverUrl.toString();
    cfg.username = email;

    StorageCredentials pwCreds;
    pwCreds.username = email;
    pwCreds.password = password;

    // 1. First password login generates and persists a lowercase UUID without braces.
    {
        BitwardenApiClient client;
        QString error;
        QVERIFY2(client.configure(cfg, &error), qPrintable(error));
        QVERIFY2(client.login(pwCreds, &error), qPrintable(error));
    }

    // Simulate an app restart by reloading Config from disk.
    Config::createConfigFromFile(cfgPath, cfgPath);

    // 2. Second password login reuses the exact same persisted UUID.
    {
        BitwardenApiClient client;
        QString error;
        QVERIFY2(client.configure(cfg, &error), qPrintable(error));
        QVERIFY2(client.login(pwCreds, &error), qPrintable(error));
    }

    // 3. API key login and subsequent token refresh reuse the exact same persisted UUID.
    {
        StorageCredentials apiCreds;
        apiCreds.username = email;
        apiCreds.password = password;
        apiCreds.clientId = QStringLiteral("user.test-client");
        apiCreds.clientSecret = QStringLiteral("test-secret");

        BitwardenApiClient client;
        QString error;
        QVERIFY2(client.configure(cfg, &error), qPrintable(error));
        QVERIFY2(client.login(apiCreds, &error), qPrintable(error));
        QVERIFY2(client.refresh(&error), qPrintable(error));
    }

    // 4. Explicit credentials.deviceId overrides the persisted ID for login and refresh
    //    without overwriting the persisted Config value.
    const QString explicitId = QStringLiteral("01234567-89ab-cdef-0123-456789abcdef");
    {
        StorageCredentials overrideCreds;
        overrideCreds.username = email;
        overrideCreds.password = password;
        overrideCreds.clientId = QStringLiteral("user.test-client");
        overrideCreds.clientSecret = QStringLiteral("test-secret");
        overrideCreds.deviceId = explicitId;

        BitwardenApiClient client;
        QString error;
        QVERIFY2(client.configure(cfg, &error), qPrintable(error));
        QVERIFY2(client.login(overrideCreds, &error), qPrintable(error));
        QVERIFY2(client.refresh(&error), qPrintable(error));
    }

    QCOMPARE(seenDeviceIds.size(), 6);
    static const QRegularExpression uuidRe(
        QStringLiteral("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"));
    const QString persistedId = config()->get(Config::Bitwarden_DeviceId).toString();
    QVERIFY2(uuidRe.match(persistedId).hasMatch(), qPrintable(persistedId));
    QCOMPARE(seenDeviceIds.at(0), persistedId);
    QCOMPARE(seenDeviceIds.at(1), persistedId);
    QCOMPARE(seenDeviceIds.at(2), persistedId);
    QCOMPARE(seenDeviceIds.at(3), persistedId);
    QCOMPARE(seenDeviceIds.at(4), explicitId);
    QCOMPARE(seenDeviceIds.at(5), explicitId);

    static const QRegularExpression semverRe(QStringLiteral("^\\d+\\.\\d+\\.\\d+$"));
    QCOMPARE(seenClientVersions.size(), 6);
    for (int i = 0; i < 6; ++i) {
        QVERIFY2(semverRe.match(seenClientVersions.at(i)).hasMatch(), qPrintable(seenClientVersions.at(i)));
        QCOMPARE(seenClientNames.at(i), QStringLiteral("desktop"));
        QVERIFY(!seenDeviceTypes.at(i).isEmpty());
    }

    // Restore test suite's main isolated config.
    const QString mainCfgPath = m_configDir.filePath(QStringLiteral("keepassxc-test.ini"));
    Config::createConfigFromFile(mainCfgPath, mainCfgPath);
}
