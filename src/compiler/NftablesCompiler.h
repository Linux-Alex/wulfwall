// Wulfwall — nftables compiler.
//
// The compiler emits a *scoped* ruleset: it creates and manages only its own
// tables (one per address family group) and never flushes the global ruleset, so
// Docker-managed and third-party rules are untouched. Every emitted line is
// traceable back to the policy rule that produced it via a comment.
// SPDX-License-Identifier: MIT
#pragma once

#include "compiler/CompiledRuleset.h"
#include "core/Error.h"
#include "domain/ObjectIndex.h"
#include "domain/Policy.h"

namespace ww::compiler {

struct CompileContext {
    /// Node display name, used in the header comment.
    QString nodeName;
    /// Policy revision number being compiled (0 for an unsaved draft).
    int revisionNumber{0};
    /// Interfaces the managed chains should apply to. Empty means all.
    QStringList interfaces;
    /// Default verdict applied after the last rule.
    domain::RuleAction defaultAction{domain::RuleAction::Deny};
    /// Emit IPv6 rules as well as IPv4.
    bool includeIpv6{true};
    /// Prefix for log messages, so operators can filter Wulfwall events.
    QString logPrefix{QStringLiteral("WULFWALL")};
    /// Counter name prefix shared by all managed rules.
    QString tableSuffix{QStringLiteral("wulfwall")};
    /// Addresses from which Wulfwall itself manages this node. When set together with a
    /// management port, the artefact starts with a rule that keeps that path open, so a
    /// policy can never lock the manager out of the machine it manages.
    QStringList managementSources;
    int managementPort{0};
};

class NftablesCompiler {
public:
    /// Compile an access policy to an nftables file.
    [[nodiscard]] static core::Result<CompiledRuleset> compile(const domain::Policy &policy,
                                                               const domain::ObjectIndex &index,
                                                               const CompileContext &context);

    /// Structural checks any generated nftables text must pass: balanced braces, at
    /// least one table, and never a global flush.
    [[nodiscard]] static core::Status structuralCheck(const QString &content);
};

} // namespace ww::compiler