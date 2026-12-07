// Wulfwall — one deployable artefact from several policy documents.
// SPDX-License-Identifier: MIT
#include "compiler/CompiledArtifact.h"

#include "compiler/NatCompiler.h"

namespace ww::compiler {

core::Result<CompiledRuleset> compileArtifact(const domain::Policy *access,
                                              const domain::Policy *nat,
                                              const domain::ObjectIndex &index,
                                              const CompileContext &context)
{
    if (access == nullptr && nat == nullptr) {
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("nothing to compile: no access and no NAT policy"),
                          QStringLiteral("policy compiler"));
    }

    CompiledRuleset combined;
    combined.backend = domain::FirewallBackendKind::Nftables;
    combined.fileName = QStringLiteral("wulfwall.nft");
    combined.scopedOnly = true;
    bool first = true;

    if (access != nullptr) {
        const auto accessRuleset = NftablesCompiler::compile(*access, index, context);
        if (!accessRuleset)
            return std::unexpected(accessRuleset.error());
        combined.content = accessRuleset->content;
        combined.warnings.append(accessRuleset->warnings);
        combined.emittedRuleCount += accessRuleset->emittedRuleCount;
        combined.emittedRuleIds.append(accessRuleset->emittedRuleIds);
        first = false;
    }

    if (nat != nullptr) {
        const auto natRuleset = NatCompiler::compile(*nat, index, context);
        if (!natRuleset)
            return std::unexpected(natRuleset.error());
        if (!first)
            combined.content += QStringLiteral("\n# ---- NAT rules: policy \"%1\" ----\n")
                                    .arg(nat->name);
        else
            combined.content.clear();
        combined.content += natRuleset->content;
        combined.warnings.append(natRuleset->warnings);
        combined.emittedRuleCount += natRuleset->emittedRuleCount;
        combined.emittedRuleIds.append(natRuleset->emittedRuleIds);
        const NatCompiler::Stats stats = NatCompiler::statistics();
        combined.warnings.append(QStringLiteral("NAT: %1 destination, %2 source, %3 masquerade "
                                                "rule(s)")
                                     .arg(stats.dnatRules)
                                     .arg(stats.snatRules)
                                     .arg(stats.masqueradeRules));
    }

    const auto syntax = NftablesCompiler::structuralCheck(combined.content);
    if (!syntax)
        return std::unexpected(syntax.error());
    return combined;
}

} // namespace ww::compiler
