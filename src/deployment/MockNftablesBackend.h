// Wulfwall — simulated nftables backend.
//
// Used for the development environment, for rehearsing the deployment state
// machine and for tests. It keeps a JSON "simulated firewall" in the artifacts
// directory, supports arming and disarming rollback, and never executes a
// firewall command.
// SPDX-License-Identifier: MIT
#pragma once

#include "deployment/FirewallBackend.h"

#include <QJsonObject>
#include <QString>

namespace ww::deployment {

class MockNftablesBackend : public FirewallBackend {
public:
    explicit MockNftablesBackend(QString workDir);
    ~MockNftablesBackend() override;

    [[nodiscard]] QString key() const override { return QStringLiteral("mock-nftables"); }
    [[nodiscard]] QString displayName() const override
    {
        return QStringLiteral("Simulated nftables (host firewall untouched)");
    }
    [[nodiscard]] bool isSimulated() const override { return true; }

    [[nodiscard]] core::Result<BackendState> probe() override;
    [[nodiscard]] core::Status syntaxCheck(const compiler::CompiledRuleset &ruleset) override;
    [[nodiscard]] core::Status armRollback(const BackendState &previous, int timeoutSeconds) override;
    [[nodiscard]] core::Status disarmRollback() override;
    [[nodiscard]] core::Status apply(const compiler::CompiledRuleset &ruleset) override;
    [[nodiscard]] core::Status verify(const compiler::CompiledRuleset &ruleset) override;
    [[nodiscard]] core::Status rollback() override;
    [[nodiscard]] core::Status persist(const compiler::CompiledRuleset &ruleset) override;

    /// Test hooks: simulate a failure at a named stage.
    void failNextApply(const QString &reason) { m_failApply = reason; }
    void failNextVerify(const QString &reason) { m_failVerify = reason; }
    [[nodiscard]] bool rollbackArmed() const;

private:
    [[nodiscard]] QString statePath() const;
    [[nodiscard]] QString candidatePath() const;
    [[nodiscard]] QString rollbackMarkerPath() const;
    [[nodiscard]] QString rollbackContentPath() const;
    [[nodiscard]] QString persistedPath() const;
    [[nodiscard]] core::Status writeState(const QJsonObject &state);
    [[nodiscard]] core::Result<QJsonObject> readState();

    QString m_workDir;
    QString m_failApply;
    QString m_failVerify;
};

} // namespace ww::deployment
