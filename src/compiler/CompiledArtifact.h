// Wulfwall — one deployable artefact from several policy documents.
//
// A node is governed by an access policy and, usually, a NAT policy. Both compile to
// tables Wulfwall owns, and both travel in the same file so a single staged
// deployment (backup, armed rollback, verification) covers the whole change.
// SPDX-License-Identifier: MIT
#pragma once

#include "compiler/CompiledRuleset.h"
#include "compiler/NftablesCompiler.h"
#include "core/Error.h"
#include "domain/ObjectIndex.h"
#include "domain/Policy.h"

namespace ww::compiler {

/// Compile the access document (may be null) and the NAT document (may be null) into
/// one artefact. At least one must be non-null.
[[nodiscard]] core::Result<CompiledRuleset> compileArtifact(const domain::Policy *access,
                                                            const domain::Policy *nat,
                                                            const domain::ObjectIndex &index,
                                                            const CompileContext &context);

} // namespace ww::compiler
