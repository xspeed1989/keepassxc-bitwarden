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

#ifndef KEEPASSXC_STORAGEBACKENDFACTORY_H
#define KEEPASSXC_STORAGEBACKENDFACTORY_H

#include "storage/StorageBackend.h"

#include <QList>
#include <QMutex>
#include <QString>
#include <functional>
#include <map>

/**
 * Central registry and factory for storage backends.
 *
 * The KeePassXC native backend is registered automatically. Additional
 * backends (e.g. Bitwarden) can self-register using registerBackend() during
 * static initialization or at application startup. Registration is
 * thread-safe and creating a backend never requires the caller to know the
 * concrete class.
 */
class StorageBackendFactory
{
public:
    using Creator = std::function<QSharedPointer<StorageBackend>(QObject*)>;

    static StorageBackendFactory& instance();

    /**
     * Register a backend. Returns false if a backend with the same type is
     * already registered or the descriptor is invalid. Built-in backends
     * cannot be replaced.
     */
    bool registerBackend(const StorageBackendDescriptor& descriptor, Creator creator);

    bool isRegistered(StorageBackendType type) const;
    StorageBackendDescriptor descriptor(StorageBackendType type) const;
    QList<StorageBackendDescriptor> descriptors() const;

    /**
     * Create a backend by type. Returns a null pointer and sets error if no
     * backend is registered for the requested type.
     */
    QSharedPointer<StorageBackend> create(StorageBackendType type,
                                         QObject* parent = nullptr,
                                         QString* error = nullptr) const;
    QSharedPointer<StorageBackend> create(const StorageBackendConfig& config,
                                         QObject* parent = nullptr,
                                         QString* error = nullptr) const;
    /**
     * Infer the backend type from a location: http(s) URLs map to Bitwarden,
     * everything else to the native KeePassXC file backend.
     */
    QSharedPointer<StorageBackend> createForLocation(const QString& location,
                                                     QObject* parent = nullptr,
                                                     QString* error = nullptr) const;

    static QString typeId(StorageBackendType type);
    static bool typeFromId(const QString& id, StorageBackendType* type);
    static StorageBackendType typeFromLocation(const QString& location);

private:
    StorageBackendFactory();
    Q_DISABLE_COPY(StorageBackendFactory)

    struct Entry
    {
        StorageBackendDescriptor descriptor;
        Creator creator;
    };

    mutable QMutex m_mutex;
    std::map<StorageBackendType, Entry> m_backends;
};

#endif // KEEPASSXC_STORAGEBACKENDFACTORY_H
