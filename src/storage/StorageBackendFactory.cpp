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

#include "storage/StorageBackendFactory.h"

#include "storage/BitwardenStorageBackend.h"
#include "storage/NativeStorageBackend.h"

#include <QCoreApplication>
#include <QMutexLocker>
#include <QUrl>

StorageBackendFactory& StorageBackendFactory::instance()
{
    static StorageBackendFactory factory;
    return factory;
}

StorageBackendFactory::StorageBackendFactory()
{
    StorageBackendDescriptor native = NativeStorageBackend::backendDescriptor();
    m_backends[native.type] = Entry{native, [](QObject* parent) {
                                        return QSharedPointer<StorageBackend>(new NativeStorageBackend(parent));
                                    }};

    StorageBackendDescriptor bitwarden = BitwardenStorageBackend::backendDescriptor();
    m_backends[bitwarden.type] = Entry{bitwarden, [](QObject* parent) {
                                          return QSharedPointer<StorageBackend>(new BitwardenStorageBackend(parent));
                                      }};
}

bool StorageBackendFactory::registerBackend(const StorageBackendDescriptor& descriptor, Creator creator)
{
    if (descriptor.id.trimmed().isEmpty() || !creator) {
        return false;
    }
    QMutexLocker locker(&m_mutex);
    if (m_backends.find(descriptor.type) != m_backends.end()) {
        return false;
    }
    m_backends[descriptor.type] = Entry{descriptor, std::move(creator)};
    return true;
}

bool StorageBackendFactory::isRegistered(StorageBackendType type) const
{
    QMutexLocker locker(&m_mutex);
    return m_backends.find(type) != m_backends.end();
}

StorageBackendDescriptor StorageBackendFactory::descriptor(StorageBackendType type) const
{
    QMutexLocker locker(&m_mutex);
    auto it = m_backends.find(type);
    if (it == m_backends.end()) {
        return {};
    }
    return it->second.descriptor;
}

QList<StorageBackendDescriptor> StorageBackendFactory::descriptors() const
{
    QMutexLocker locker(&m_mutex);
    QList<StorageBackendDescriptor> result;
    for (const auto& [type, entry] : m_backends) {
        Q_UNUSED(type);
        result.append(entry.descriptor);
    }
    return result;
}

QSharedPointer<StorageBackend> StorageBackendFactory::create(StorageBackendType type,
                                                             QObject* parent,
                                                             QString* error) const
{
    Creator creator;
    {
        QMutexLocker locker(&m_mutex);
        auto it = m_backends.find(type);
        if (it != m_backends.end()) {
            creator = it->second.creator;
        }
    }
    if (!creator) {
        if (error) {
            *error = QCoreApplication::translate("StorageBackendFactory",
                                                 "No storage backend is registered for type \"%1\".")
                         .arg(typeId(type));
        }
        return {};
    }
    auto backend = creator(parent);
    if (!backend && error) {
        *error = QCoreApplication::translate("StorageBackendFactory",
                                             "Failed to create storage backend \"%1\".")
                     .arg(typeId(type));
    }
    return backend;
}

QSharedPointer<StorageBackend> StorageBackendFactory::create(const StorageBackendConfig& config,
                                                             QObject* parent,
                                                             QString* error) const
{
    if (!config.isValid(error)) {
        return {};
    }
    return create(config.type, parent, error);
}

QSharedPointer<StorageBackend> StorageBackendFactory::createForLocation(const QString& location,
                                                                        QObject* parent,
                                                                        QString* error) const
{
    return create(typeFromLocation(location), parent, error);
}

QString StorageBackendFactory::typeId(StorageBackendType type)
{
    switch (type) {
    case StorageBackendType::KeePassXC:
        return QStringLiteral("keepassxc");
    case StorageBackendType::Bitwarden:
        return QStringLiteral("bitwarden");
    }
    return QStringLiteral("unknown");
}

bool StorageBackendFactory::typeFromId(const QString& id, StorageBackendType* type)
{
    const QString normalized = id.trimmed().toLower();
    StorageBackendType result;
    if (normalized == QLatin1String("keepassxc") || normalized == QLatin1String("keepass")
        || normalized == QLatin1String("kdbx") || normalized == QLatin1String("native")) {
        result = StorageBackendType::KeePassXC;
    } else if (normalized == QLatin1String("bitwarden") || normalized == QLatin1String("bw")
               || normalized == QLatin1String("vaultwarden")) {
        result = StorageBackendType::Bitwarden;
    } else {
        return false;
    }
    if (type) {
        *type = result;
    }
    return true;
}

StorageBackendType StorageBackendFactory::typeFromLocation(const QString& location)
{
    const QString trimmed = location.trimmed();
    if (trimmed.startsWith(QLatin1String("http://"), Qt::CaseInsensitive)
        || trimmed.startsWith(QLatin1String("https://"), Qt::CaseInsensitive)) {
        return StorageBackendType::Bitwarden;
    }
    return StorageBackendType::KeePassXC;
}
