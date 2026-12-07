// Wulfwall — NAT compiler.
//
// NAT is compiled into its own tables, one per address family, in the same
// artefact as the access rules but never into the filter tables: translation lives
// in the prerouting (destination NAT) and postrouting (source NAT / masquerade)
// chains. Ownership rules are identical to the access compiler — Wulfwall creates
// only its own tables and never flushes anything it does not own.
// SPDX-License-Identifier: MIT
#pragma once

#include "compiler/CompiledRuleset.h"
#include "compiler/NftablesCompiler.h"
#include "core/Error.h"
#include "domain/ObjectIndex.h"
#include "domain/Policy.h"

namespace ww::compiler {

class NatCompiler {
public:
    struct Stats {
        int dnatRules{0};
        int snatRules{0};
        int masqueradeRules{0};
        int skippedRules{0};
    };

    /// Compile a NAT policy into an nftables file (tables ip ww_nat / ip6 ww_nat6).
    [[nodiscard]] static core::Result<CompiledRuleset> compile(const domain::Policy &policy,
                                                               const domain::ObjectIndex &index,
                                                               const CompileContext &context);

    /// Per-rule statistics of the last compilation, for the GUI and the CLI summary.
    [[nodiscard]] static Stats statistics();
};

} // namespace ww::compiler
