// Wulfwall — the real nftables backend.
//
// This is the backend that touches a live kernel. It is therefore deliberately
// conservative:
//
//  * it refuses to run at all unless it can prove that the calling process is in an
//    isolated network namespace, or the caller has explicitly accepted host access.
//    An unprivileged process cannot read /proc/1/ns/net, so isolation is *declared*
//    by the harness and then verified against /proc/self/ns/net before anything runs —
//    the guard never falls through to "probably fine";
//  * it only ever creates, replaces or deletes the tables Wulfwall owns
//    (ww_wulfwall, ww_nat, ww_nat6) and never flushes the global ruleset;
//  * it always writes the candidate to a private 0700 directory and validates it
//    with "nft -c -f" before anything is applied;
//  * it refuses to apply without an armed rollback, and the armed rollback is a
//    separate detached process, so it survives this application dying.
// SPDX-License-Identifier: MIT
#pragma once

#include "deployment/FirewallBackend.h"
#include "transport/Channel.h"

#include <QString>
#include <QStringList>

namespace ww::deployment {

class NftablesBackend : public FirewallBackend {
public:
    /// What the caller's network namespace turned out to be.
    enum class NamespaceState {
        Unknown,  ///< Cannot be determined and was not declared: assume the worst.
        Host,     ///< Proven to be the initial (host) network namespace.
        Isolated, ///< Proven to be a namespace other than the host's.
    };

    struct Options {
        /// Directory for candidates, backups and the rollback marker (mode 0700).
        QString workDir;
        /// Where persist() writes the configuration when persistence is configured.
        QString persistPath;
        /// Allow a deployment with no persistence path. Only meaningful when the target has
        /// nothing that loads Wulfwall's file at boot: writing a file no loader reads looks
        /// like persistence and is not, so the choice has to be explicit and reported.
        bool allowVolatile{false};
        /// Refuse unless isolation is proven. Setting this to false is the explicit,
        /// documented opt-in for acting on the machine's own (host) namespace.
        bool requireIsolatedNetns{true};
        /// Namespace identity the caller claims to run in, e.g. "net:[4026534058]".
        /// Verified against the live identity; a mismatch is treated as "unknown".
        QString declaredNamespaceId;
        /// Binary used for every nft invocation (a wrapper can be substituted in tests).
        QString nftBinary{QStringLiteral("nft")};
        int commandTimeoutMs{8000};
        /// Where the commands and files go. The local channel (the default) drives this
        /// machine; an SSH channel drives a bootstrapped remote target, which is what makes
        /// remote deployment the same code as local deployment.
        std::shared_ptr<const transport::Channel> channel;
    };

    explicit NftablesBackend(Options options);
    ~NftablesBackend() override;

    [[nodiscard]] QString key() const override { return QStringLiteral("nftables"); }
    [[nodiscard]] QString displayName() const override
    {
        return QStringLiteral("nftables (live kernel)");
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
    [[nodiscard]] bool persistsConfiguration() const override
    {
        return !m_options.persistPath.isEmpty();
    }

    /// Identity of the calling process's network namespace, e.g. "net:[4026531833]".
    /// Empty when /proc/self/ns/net cannot be read (never silently "unknown=host").
    [[nodiscard]] static QString currentNamespaceId();
    /// Classification of the caller's namespace. When the initial namespace is not
    /// readable (the normal case for an unprivileged or namespaced caller) the
    /// declared identity is verified instead; without one the result is Unknown, and
    /// the backend then refuses to act.
    [[nodiscard]] static NamespaceState networkNamespaceState(const QString &declaredId = {});
    /// True when the target is a remote host reached over an SSH channel.
    [[nodiscard]] bool isRemote() const;
    /// True while the rollback marker exists.
    [[nodiscard]] bool rollbackArmed() const;
    /// Every nft invocation performed, in order. Used by the tests and the audit log.
    [[nodiscard]] QStringList journal() const { return m_journal; }

    /// The tables this backend owns. Anything else on the target is out of scope.
    [[nodiscard]] static QStringList ownedTables();
    /// Build a self-contained nft script that removes the owned tables.
    [[nodiscard]] static QString deleteOwnedTablesScript();

    /// Canonical text for comparing "what runs" with "what was deployed". nft rewrites a
    /// ruleset on the way out -- counters become "counter packets 0 bytes 0", sets and
    /// comments are re-rendered -- so a byte comparison reports drift that is not there.
    /// Both sides go through this before they are compared.
    [[nodiscard]] static QString normaliseRulesetText(const QString &text);

    /// True when every rule marker in `recorded` is present in `running`. This is how
    /// drift is detected on a real kernel: the same ruleset renders differently before and
    /// after nft has touched it, but the markers are stable, so "all of my rules are still
    /// there" is a fact and "the text matches" is not.
    [[nodiscard]] static bool recordedRulesAreRunning(const QString &recorded,
                                                      const QString &running);

private:
    [[nodiscard]] core::Status ensureAllowed(const char *operation) const;
    [[nodiscard]] core::Result<QString> runNft(const QStringList &arguments) const;
    [[nodiscard]] core::Result<QString> listRuleset() const;
    [[nodiscard]] core::Status removeOwnedTables() const;
    /// Write the candidate where the target can read it (local work dir or the helper's root).
    [[nodiscard]] core::Status writeCandidate(const QString &content) const;
    [[nodiscard]] QString targetDir() const;
    [[nodiscard]] QString markerPath() const;
    [[nodiscard]] QString backupPath() const;
    [[nodiscard]] QString candidatePath() const;

    Options m_options;
    mutable QStringList m_journal;
};

} // namespace ww::deployment