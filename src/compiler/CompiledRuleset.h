// Wulfwall — compiler output.
//
// A compiled ruleset is a self-contained, reviewable artefact: the operator can
// read it, diff it, validate it with the native tool and only then apply it.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Ids.h"
#include "domain/Enums.h"

#include <QJsonObject>
#include <QString>
#include <QStringList>

namespace ww::compiler {

struct CompiledRuleset {
    domain::FirewallBackendKind backend{domain::FirewallBackendKind::Unknown};
    /// Complete file content, ready for "nft -f" (or the backend equivalent).
    QString content;
    /// Suggested artefact file name, e.g. "wulfwall-nftables.nft".
    QString fileName;
    /// Rules that produced output, in emission order.
    QList<core::Uuid> emittedRuleIds;
    int emittedRuleCount{0};
    /// Compile-time notices that are not policy errors (e.g. permanently
    /// unsupported constructs that were skipped).
    QStringList warnings;
    /// True when the ruleset only *adds* Wulfwall's own tables and never flushes
    /// a global ruleset.
    bool scopedOnly{true};

    [[nodiscard]] bool isEmpty() const { return content.trimmed().isEmpty(); }
    [[nodiscard]] QString backendKey() const
    {
        return domain::firewallBackendTable.keyOf(static_cast<int>(backend));
    }
    [[nodiscard]] QJsonObject toJson() const;
};

} // namespace ww::compiler
