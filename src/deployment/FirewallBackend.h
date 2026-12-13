// Wulfwall — firewall backend abstraction.
//
// A backend is the only component allowed to touch a real firewall. Wulfwall
// ships a mock backend for development and rehearsal, and the interface below is
// shaped so a real nftables backend can implement exactly the same contract:
// probe, check syntax, arm rollback, apply, verify, disarm or roll back.
// SPDX-License-Identifier: MIT
#pragma once

#include "compiler/CompiledRuleset.h"
#include "core/Error.h"
#include "domain/Enums.h"

#include <QString>

namespace ww::deployment {

/// Snapshot of what the backend is currently running.
struct BackendState {
    bool available{false};
    domain::FirewallBackendKind kind{domain::FirewallBackendKind::Unknown};
    QString runningConfig;
    bool wulfwallPresent{false};
    QStringList notes;
};

class FirewallBackend {
public:
    virtual ~FirewallBackend();

    [[nodiscard]] virtual QString key() const = 0;
    [[nodiscard]] virtual QString displayName() const = 0;
    [[nodiscard]] virtual bool isSimulated() const = 0;

    [[nodiscard]] virtual core::Result<BackendState> probe() = 0;
    [[nodiscard]] virtual core::Status syntaxCheck(const compiler::CompiledRuleset &ruleset) = 0;

    [[nodiscard]] virtual core::Status armRollback(const BackendState &previous,
                                                   int timeoutSeconds) = 0;
    [[nodiscard]] virtual core::Status disarmRollback() = 0;

    [[nodiscard]] virtual core::Status apply(const compiler::CompiledRuleset &ruleset) = 0;
    [[nodiscard]] virtual core::Status verify(const compiler::CompiledRuleset &ruleset) = 0;
    [[nodiscard]] virtual core::Status rollback() = 0;
    [[nodiscard]] virtual core::Status persist(const compiler::CompiledRuleset &ruleset) = 0;

    /// False when this backend will write nothing at persist time (no path configured, or a
    /// volatile deployment where the target has no loader). `persist()` still succeeds in
    /// that case; the report uses this to say "not run" instead of inventing an "[ok]".
    [[nodiscard]] virtual bool persistsConfiguration() const { return true; }
};

} // namespace ww::deployment
