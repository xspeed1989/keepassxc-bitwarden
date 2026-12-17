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

#include "storage/StorageTypes.h"

#include <QCoreApplication>
#include <QUrlQuery>

bool StorageBackendConfig::isValid(QString* error) const
{
    auto fail = [error](const QString& message) {
        if (error) {
            *error = message;
        }
        return false;
    };

    switch (type) {
    case StorageBackendType::KeePassXC:
        if (location.trimmed().isEmpty()) {
            return fail(QCoreApplication::translate("StorageTypes", "A database file path is required."));
        }
        return true;

    case StorageBackendType::Bitwarden: {
        const QString url = effectiveServerUrl();
        if (selfHosted && url.isEmpty()) {
            return fail(QCoreApplication::translate("StorageTypes",
                                                    "A server URL is required for a self-hosted server."));
        }
        if (!url.isEmpty()) {
            const QUrl parsed(url);
            if (!parsed.isValid() || (parsed.scheme() != QLatin1String("http")
                                      && parsed.scheme() != QLatin1String("https"))) {
                return fail(QCoreApplication::translate("StorageTypes",
                                                        "The server URL must use http or https."));
            }
            if (parsed.host().isEmpty()) {
                return fail(QCoreApplication::translate("StorageTypes",
                                                        "The server URL must include a host name."));
            }
        }
        return true;
    }
    }

    return fail(QCoreApplication::translate("StorageTypes", "Unknown storage backend type."));
}

bool StorageBackendConfig::isBitwardenUri(const QString& uri)
{
    return uri.trimmed().startsWith(QLatin1String("bitwarden://"), Qt::CaseInsensitive);
}

QString StorageBackendConfig::toBitwardenUri() const
{
    const QString trimmedUser = username.trimmed();
    const QString server = effectiveServerUrl().trimmed();
    if (selfHosted) {
        if (server.isEmpty() && trimmedUser.isEmpty()) {
            return {};
        }
    } else if (trimmedUser.isEmpty()) {
        return {};
    }

    QUrl uri;
    uri.setScheme(QStringLiteral("bitwarden"));
    uri.setHost(selfHosted ? QStringLiteral("self-hosted") : QStringLiteral("cloud"));

    QUrlQuery query;
    if (selfHosted && !server.isEmpty()) {
        query.addQueryItem(QStringLiteral("server"), server);
    }
    if (!trimmedUser.isEmpty()) {
        query.addQueryItem(QStringLiteral("email"), trimmedUser);
    }
    if (options.value(QStringLiteral("authMethod")).toString() == QLatin1String("apiKey")) {
        query.addQueryItem(QStringLiteral("auth"), QStringLiteral("apiKey"));
    }
    if (ignoreSslErrors) {
        query.addQueryItem(QStringLiteral("ignoreSsl"), QStringLiteral("1"));
    }
    uri.setQuery(query);
    return uri.toString(QUrl::FullyEncoded);
}

bool StorageBackendConfig::fromBitwardenUri(const QString& uri, StorageBackendConfig& outConfig)
{
    if (!isBitwardenUri(uri)) {
        return false;
    }

    const QUrl parsed(uri.trimmed(), QUrl::StrictMode);
    if (!parsed.isValid() || parsed.scheme().compare(QLatin1String("bitwarden"), Qt::CaseInsensitive) != 0) {
        return false;
    }

    const QUrlQuery query(parsed);
    StorageBackendConfig cfg;
    cfg.type = StorageBackendType::Bitwarden;
    cfg.selfHosted = parsed.host().compare(QLatin1String("self-hosted"), Qt::CaseInsensitive) == 0;

    const QString server = query.queryItemValue(QStringLiteral("server"), QUrl::FullyDecoded).trimmed();
    const QString email = query.queryItemValue(QStringLiteral("email"), QUrl::FullyDecoded).trimmed();
    const QString auth = query.queryItemValue(QStringLiteral("auth"), QUrl::FullyDecoded).trimmed();
    const QString ignoreSsl = query.queryItemValue(QStringLiteral("ignoreSsl"), QUrl::FullyDecoded).trimmed();

    if (cfg.selfHosted && !server.isEmpty()) {
        cfg.serverUrl = QUrl(server);
        cfg.location = cfg.serverUrl.isValid() ? cfg.serverUrl.toString(QUrl::StripTrailingSlash) : server;
    } else if (!cfg.selfHosted) {
        cfg.location = email;
    }
    cfg.username = email;
    cfg.displayName = !email.isEmpty() ? email : cfg.location;
    cfg.ignoreSslErrors = (ignoreSsl == QLatin1String("1") || ignoreSsl.compare(QLatin1String("true"), Qt::CaseInsensitive) == 0);
    if (auth == QLatin1String("apiKey")) {
        cfg.options.insert(QStringLiteral("authMethod"), QStringLiteral("apiKey"));
    } else {
        cfg.options.insert(QStringLiteral("authMethod"), QStringLiteral("password"));
    }

    if (cfg.selfHosted && cfg.effectiveServerUrl().isEmpty() && cfg.username.isEmpty()) {
        return false;
    }
    if (!cfg.selfHosted && cfg.username.isEmpty()) {
        return false;
    }

    outConfig = cfg;
    return true;
}

QString StorageBackendConfig::bitwardenDisplayLabel(const QString& uri)
{
    StorageBackendConfig cfg;
    if (!fromBitwardenUri(uri, cfg)) {
        return uri;
    }

    const QString server = cfg.effectiveServerUrl();
    if (cfg.selfHosted && !server.isEmpty()) {
        if (!cfg.username.isEmpty()) {
            return QStringLiteral("Bitwarden: %1 (%2)").arg(cfg.username, server);
        }
        return QStringLiteral("Bitwarden: %1").arg(server);
    }
    if (!cfg.username.isEmpty()) {
        return QStringLiteral("Bitwarden: %1").arg(cfg.username);
    }
    return QCoreApplication::translate("StorageTypes", "Bitwarden Vault");
}
