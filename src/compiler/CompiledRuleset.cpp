// Wulfwall — compiler output.
// SPDX-License-Identifier: MIT
#include "compiler/CompiledRuleset.h"

#include <QJsonArray>

namespace ww::compiler {

QJsonObject CompiledRuleset::toJson() const
{
    QJsonArray ruleArray;
    for (const core::Uuid &id : emittedRuleIds)
        ruleArray.append(core::uuidToString(id));
    QJsonArray warningArray;
    for (const QString &warning : warnings)
        warningArray.append(warning);
    return QJsonObject{
        {QStringLiteral("backend"), backendKey()},
        {QStringLiteral("fileName"), fileName},
        {QStringLiteral("emittedRuleCount"), emittedRuleCount},
        {QStringLiteral("emittedRuleIds"), ruleArray},
        {QStringLiteral("warnings"), warningArray},
        {QStringLiteral("scopedOnly"), scopedOnly},
        {QStringLiteral("bytes"), static_cast<int>(content.size())},
    };
}

} // namespace ww::compiler
