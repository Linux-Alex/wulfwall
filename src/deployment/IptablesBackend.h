// Wulfwall — the iptables-nft backend.
//
// The nftables emitter and backend own tables. iptables has no tables of our own, so this
// backend owns a chain and one jump rule, and it applies a restore file that flushes only
// that chain. Everything goes through the same transport::Channel as the nftables backend,
// so a reviewed iptables artefact can be deployed to a bootstrapped host.
//
// The order is the same as the nftables backend, and so is the promise: validate natively,
// arm an independent rollback, change only what Wulfwall owns, verify against the kernel.
// SPDX-License-Identifier: MIT
#pragma once

#include "compiler/CompiledRuleset.h"
#include "deployment/FirewallBackend.h"
#include "transport/Channel.h"

#include <memory>

namespace ww::deployment {

class IptablesBackend final : public FirewallBackend {
public:
    struct Options {
        /// Directory for the candidate, backup and marker files (0700).
        QString workDir;
        /// Where persist() writes the rules so they survive a reboot.
        QString persistPath;
        int commandTimeoutMs{15000};
        /// Local channel by default; an SSH channel deploys to a bootstrapped host.
        std::shared_ptr<const transport::Channel> channel;
    };

    explicit IptablesBackend(Options options);
    ~IptablesBackend() override;

    [[nodiscard]] QString key() const override { return QStringLiteral("iptables-nft"); }
    [[nodiscard]] QString displayName() const override
    {
        return QStringLiteral("iptables-nft (live kernel)");
    }
    [[nodiscard]] bool isSimulated() const override { return false; }

    [[nodiscard]] core::Result<BackendState> probe() override;
    [[nodiscard]] core::Status syntaxCheck(const compiler::CompiledRuleset &ruleset) override;
    [[nodiscard]] core::Status armRollback(const BackendState &previous, int timeoutSeconds) override;
    [[nodiscard]] core::Status disarmRollback() override;
    [[nodiscard]] core::Status apply(const compiler::CompiledRuleset &ruleset) override;
    [[nodiscard]] core::Status verify(const compiler::CompiledRuleset &ruleset) override;
    [[nodiscard]] core::Status rollback() override;
    [[nodiscard]] core::Status persist(const compiler::CompiledRuleset &ruleset) override;

    /// Every iptables invocation performed, in order (for the audit trail and the tests).
    [[nodiscard]] QStringList journal() const { return m_journal; }

private:
    [[nodiscard]] bool isRemote() const;
    [[nodiscard]] QString targetDir() const;
    [[nodiscard]] QString candidatePath() const;
    [[nodiscard]] QString backupPath() const;
    [[nodiscard]] QString markerPath() const;
    [[nodiscard]] core::Status ensureAllowed(const char *operation) const;
    [[nodiscard]] core::Status writeCandidate(const QString &content) const;
    [[nodiscard]] core::Result<QString> run(const QString &program, const QStringList &arguments,
                                            bool privileged) const;

    Options m_options;
    mutable QStringList m_journal;
};

} // namespace ww::deployment