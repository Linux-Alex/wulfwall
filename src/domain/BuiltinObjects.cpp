// Wulfwall — objects the application creates for itself.
// SPDX-License-Identifier: MIT
#include "domain/BuiltinObjects.h"

#include <QUuid>

namespace ww::domain {

core::Uuid anyObjectId()
{
    static const QUuid id(QStringLiteral("{00000000-0000-4000-8000-00000000a11a}"));
    return id;
}

NetworkObject makeAnyObject(const QDateTime &now)
{
    NetworkObject object;
    object.id = anyObjectId();
    object.type = ObjectType::Any;
    object.name = QStringLiteral("Any");
    object.description = QStringLiteral("Built-in wildcard matching every address and service");
    object.scope = ObjectScope::Global;
    object.createdAt = now;
    object.modifiedAt = now;
    return object;
}

} // namespace ww::domain
