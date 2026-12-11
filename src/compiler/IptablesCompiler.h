// Wulfwall — iptables-nft emitter.
//
// Some hosts still are managed with iptables, and on a modern distribution that means
// iptables-nft: the iptables command line, executed through the nftables kernel API. The
// emitter is deliberately shaped like the nftables one — a reviewable artefact, a managed
// namespace, never a global flush — with three differences that are properties of
// iptables rather than choices:
//
//  * there are no tables of our own, so Wulfwall owns a *chain* (WW-INPUT) plus one jump
//    rule from INPUT into it; the jump is emitted separately, because iptables has no way
//    to add it conditionally inside a restore file;
//  * one rule has one target, so a logged rule becomes two rules (LOG then the verdict);
//  * iptables is IPv4 only, so IPv6-only rules cannot be expressed and are reported as a
//    warning instead of being silently dropped or silently widened.
//
// Address lists are expanded into one rule per address pair, with a cap: an explosion is a
// warning the operator can see, not a 10 000-line artefact.
// SPDX-License-Identifier: MIT
#pragma once

#include "compiler/CompiledRuleset.h"
#include "compiler/NftablesCompiler.h"
#include "core/Error.h"
#include "domain/ObjectIndex.h"
#include "domain/Policy.h"

namespace ww::compiler {

class IptablesCompiler {
public:
    /// The chain Wulfwall owns. Everything it emits lives inside it.
    [[nodiscard]] static QString chainName();
    /// Comment prefix used to tag the jump rule and every managed rule.
    [[nodiscard]] static QString commentPrefix();

    /// Compile an access policy to iptables-restore input (filter table, IPv4).
    [[nodiscard]] static core::Result<CompiledRuleset> compile(const domain::Policy &policy,
                                                               const domain::ObjectIndex &index,
                                                               const CompileContext &context);

    /// The single rule that puts the managed chain in the path. Emitted separately
    /// because adding it must be idempotent, and iptables cannot express "add if absent".
    [[nodiscard]] static QString jumpRule();

    /// Structural checks: a complete restore file, our chain declared, no flush of a
    /// built-in chain and no policy change on INPUT.
    [[nodiscard]] static core::Status structuralCheck(const QString &content);
};

} // namespace ww::compiler
