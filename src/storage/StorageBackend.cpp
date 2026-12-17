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

#include "storage/StorageBackend.h"

#include "core/Database.h"
#include "core/Entry.h"
#include "core/EntryAttachments.h"
#include "core/Group.h"

#include <QUuid>

StorageBackend::StorageBackend(QObject* parent)
    : QObject(parent)
{
}

StorageBackend::~StorageBackend() = default;

StorageCapabilities StorageBackend::capabilities() const
{
    return descriptor().capabilities;
}

bool StorageBackend::supports(StorageCapability capability) const
{
    return capabilities().testFlag(capability);
}

bool StorageBackend::isLocked() const
{
    return !isOpen();
}

bool StorageBackend::isModified() const
{
    auto db = database();
    return db && db->isModified();
}

bool StorageBackend::lock(QString* error)
{
    if (!isOpen()) {
        return true;
    }
    close();
    emit locked();
    Q_UNUSED(error);
    return true;
}

bool StorageBackend::unlock(const StorageCredentials& credentials, QString* error)
{
    return open(config(), credentials, error);
}

bool StorageBackend::reload(QString* error)
{
    return setUnsupported(error);
}

bool StorageBackend::sync(StorageSyncStats* stats, QString* error)
{
    if (stats) {
        *stats = StorageSyncStats();
        stats->success = true;
        stats->syncTime = QDateTime::currentDateTimeUtc();
    }
    if (error) {
        error->clear();
    }
    return true;
}

bool StorageBackend::refreshSession(QString* error)
{
    Q_UNUSED(error);
    return true;
}

QDateTime StorageBackend::lastSyncTime() const
{
    return {};
}

QString StorageBackend::lastError() const
{
    return m_lastError;
}

bool StorageBackend::setError(QString* error, const QString& message) const
{
    m_lastError = message;
    if (error) {
        *error = message;
    }
    return false;
}

bool StorageBackend::setUnsupported(QString* error) const
{
    return setError(error,
                    tr("Operation not supported by storage backend \"%1\".").arg(descriptor().id));
}

bool StorageBackend::checkWritable(QString* error) const
{
    if (!isOpen() || !database()) {
        return setError(error, tr("Storage backend is not open."));
    }
    if (isReadOnly()) {
        return setError(error, tr("Storage backend is read-only."));
    }
    return true;
}

bool StorageBackend::checkEntry(Entry* entry, QString* error) const
{
    auto db = database();
    if (!entry || !db || !entry->group() || entry->group()->database() != db.data()) {
        return setError(error, tr("Entry does not belong to this storage backend."));
    }
    return true;
}

bool StorageBackend::checkGroup(Group* group, QString* error) const
{
    auto db = database();
    if (!group || !db || group->database() != db.data()) {
        return setError(error, tr("Group does not belong to this storage backend."));
    }
    return true;
}

Group* StorageBackend::createGroup(Group* parent, const QString& name, QString* error)
{
    if (!checkWritable(error) || !checkGroup(parent, error)) {
        return nullptr;
    }
    auto* group = new Group();
    group->setUuid(QUuid::createUuid());
    group->setName(name);
    group->setParent(parent);
    database()->markAsModified();
    return group;
}

bool StorageBackend::updateGroup(Group* group, QString* error)
{
    if (!checkWritable(error) || !checkGroup(group, error)) {
        return false;
    }
    database()->markAsModified();
    return true;
}

bool StorageBackend::deleteGroup(Group* group, bool permanent, QString* error)
{
    if (!checkWritable(error) || !checkGroup(group, error)) {
        return false;
    }
    auto db = database();
    if (group == db->rootGroup()) {
        return setError(error, tr("The root group cannot be deleted."));
    }
    if (permanent) {
        delete group;
    } else {
        db->recycleGroup(group);
    }
    db->markAsModified();
    return true;
}

bool StorageBackend::moveGroup(Group* group, Group* newParent, QString* error)
{
    if (!checkWritable(error) || !checkGroup(group, error) || !checkGroup(newParent, error)) {
        return false;
    }
    auto db = database();
    if (group == db->rootGroup()) {
        return setError(error, tr("The root group cannot be moved."));
    }
    group->setParent(newParent);
    db->markAsModified();
    return true;
}

Entry* StorageBackend::createEntry(Group* parent, const QString& title, QString* error)
{
    if (!checkWritable(error) || !checkGroup(parent, error)) {
        return nullptr;
    }
    auto* entry = new Entry();
    entry->setUuid(QUuid::createUuid());
    entry->setTitle(title);
    entry->setGroup(parent);
    database()->markAsModified();
    return entry;
}

Entry* StorageBackend::cloneEntry(Entry* source, Group* parent, QString* error)
{
    if (!checkWritable(error) || !checkEntry(source, error) || !checkGroup(parent, error)) {
        return nullptr;
    }
    Entry* clone = source->clone();
    clone->setGroup(parent);
    database()->markAsModified();
    return clone;
}

bool StorageBackend::updateEntry(Entry* entry, QString* error)
{
    if (!checkWritable(error) || !checkEntry(entry, error)) {
        return false;
    }
    database()->markAsModified();
    return true;
}

bool StorageBackend::deleteEntry(Entry* entry, bool permanent, QString* error)
{
    if (!checkWritable(error) || !checkEntry(entry, error)) {
        return false;
    }
    auto db = database();
    if (permanent) {
        delete entry;
    } else {
        db->recycleEntry(entry);
    }
    db->markAsModified();
    return true;
}

bool StorageBackend::restoreEntry(Entry* entry, Group* destination, QString* error)
{
    if (!checkWritable(error) || !checkEntry(entry, error)) {
        return false;
    }
    auto db = database();
    Group* target = destination;
    if (!target) {
        target = entry->previousParentGroup();
    }
    if (!target || target->database() != db.data()) {
        target = db->rootGroup();
    }
    entry->setGroup(target);
    db->markAsModified();
    return true;
}

bool StorageBackend::moveEntry(Entry* entry, Group* newParent, QString* error)
{
    if (!checkWritable(error) || !checkEntry(entry, error) || !checkGroup(newParent, error)) {
        return false;
    }
    entry->setGroup(newParent);
    database()->markAsModified();
    return true;
}

bool StorageBackend::addAttachment(Entry* entry,
                                   const QString& name,
                                   const QByteArray& data,
                                   QString* error)
{
    if (!checkWritable(error) || !checkEntry(entry, error)) {
        return false;
    }
    if (name.isEmpty()) {
        return setError(error, tr("Attachment name cannot be empty."));
    }
    entry->attachments()->set(name, data);
    database()->markAsModified();
    return true;
}

bool StorageBackend::downloadAttachment(Entry* entry,
                                        const QString& name,
                                        QByteArray* data,
                                        QString* error)
{
    if (!checkEntry(entry, error)) {
        return false;
    }
    if (!entry->attachments()->hasKey(name)) {
        return setError(error, tr("Attachment \"%1\" does not exist.").arg(name));
    }
    if (data) {
        *data = entry->attachments()->value(name);
    }
    return true;
}

bool StorageBackend::deleteAttachment(Entry* entry, const QString& name, QString* error)
{
    if (!checkWritable(error) || !checkEntry(entry, error)) {
        return false;
    }
    if (!entry->attachments()->hasKey(name)) {
        return setError(error, tr("Attachment \"%1\" does not exist.").arg(name));
    }
    entry->attachments()->remove(name);
    database()->markAsModified();
    return true;
}

QStringList StorageBackend::listAttachments(Entry* entry, QString* error)
{
    if (!checkEntry(entry, error)) {
        return {};
    }
    return entry->attachments()->keys();
}

bool StorageBackend::setFavorite(Entry* entry, bool favorite, QString* error)
{
    Q_UNUSED(entry);
    Q_UNUSED(favorite);
    return setUnsupported(error);
}

bool StorageBackend::entryHistory(Entry* entry,
                                 QList<StorageEntryRevision>* revisions,
                                 QString* error)
{
    Q_UNUSED(entry);
    Q_UNUSED(revisions);
    return setUnsupported(error);
}

bool StorageBackend::restoreEntryRevision(Entry* entry,
                                         const QString& revisionId,
                                         QString* error)
{
    Q_UNUSED(entry);
    Q_UNUSED(revisionId);
    return setUnsupported(error);
}

bool StorageBackend::listCollections(QList<StorageCollectionInfo>* collections, QString* error)
{
    Q_UNUSED(collections);
    return setUnsupported(error);
}

bool StorageBackend::shareEntry(Entry* entry, const QString& collectionId, QString* error)
{
    Q_UNUSED(entry);
    Q_UNUSED(collectionId);
    return setUnsupported(error);
}

bool StorageBackend::moveEntryToCollection(Entry* entry,
                                           const QString& collectionId,
                                           QString* error)
{
    Q_UNUSED(entry);
    Q_UNUSED(collectionId);
    return setUnsupported(error);
}

bool StorageBackend::listOrganizations(QVariantList* organizations, QString* error)
{
    Q_UNUSED(organizations);
    return setUnsupported(error);
}

bool StorageBackend::listSends(QList<StorageSendInfo>* sends, QString* error)
{
    Q_UNUSED(sends);
    return setUnsupported(error);
}

bool StorageBackend::saveSend(StorageSendInfo* send, QString* error)
{
    Q_UNUSED(send);
    return setUnsupported(error);
}

bool StorageBackend::deleteSend(const QString& sendId, QString* error)
{
    Q_UNUSED(sendId);
    return setUnsupported(error);
}

bool StorageBackend::exportVault(const QString& path, const QString& format, QString* error)
{
    Q_UNUSED(path);
    Q_UNUSED(format);
    return setUnsupported(error);
}

bool StorageBackend::importVault(const QString& path, const QString& format, QString* error)
{
    Q_UNUSED(path);
    Q_UNUSED(format);
    return setUnsupported(error);
}
