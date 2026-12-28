// Wulfwall — the shared application facade.
//
// The GUI, the TUI and the CLI all drive this object: it owns the database
// connection, the repositories, the cached read model, the undo stack and the
// validation report. No frontend talks to SQLite directly.
// SPDX-License-Identifier: MIT
#pragma once

#include "application/Command.h"
#include "compiler/CompiledRuleset.h"
#include "compiler/ConfigDiff.h"
#include "compiler/CompiledArtifact.h"
#include "compiler/NatCompiler.h"
#include "compiler/NftablesCompiler.h"
#include "core/Error.h"
#include "core/Ids.h"
#include "database/AuditRepository.h"
#include "database/Database.h"
#include "database/DiscoveryRepository.h"
#include "database/NodeRepository.h"
#include "database/ObjectRepository.h"
#include "database/PolicyRepository.h"
#include "domain/Discovery.h"
#include "domain/NetworkObject.h"
#include "domain/Node.h"
#include "domain/ObjectIndex.h"
#include "domain/Policy.h"
#include "transport/Channel.h"
#include "validation/PolicyValidator.h"
#include "validation/ValidationReport.h"

#include <QHash>
#include <QObject>
#include <QString>

#include <functional>
#include <memory>

namespace ww::application {

/// What changed, so a view can refresh only what it needs.
enum class WorkspaceChange : int {
    Objects = 0,
    Nodes,
    PolicyList,
    PolicyContent,
    Revisions,
    Deployments,
    Discovery,
    Audit,
};

class Workspace : public QObject {
    Q_OBJECT

public:
    struct Options {
        QString databasePath;
        /// Identity recorded in the audit trail (OS user name by default).
        QString actor;
        /// Insert the demonstration environment on first start.
        bool seedDemoData{true};
        bool readOnly{false};
        /// Include more sample rules and rehearsal history in a fresh demo database.
        bool expandedDemo{false};
    };

    ~Workspace() override;
    Workspace(const Workspace &) = delete;
    Workspace &operator=(const Workspace &) = delete;

    [[nodiscard]] static core::Result<std::unique_ptr<Workspace>> open(const Options &options);

    // ------------------------------------------------------------- storage --
    [[nodiscard]] db::Database &database() { return *m_database; }
    [[nodiscard]] db::ObjectRepository &objects() { return m_objectRepository; }
    [[nodiscard]] db::PolicyRepository &policies() { return m_policyRepository; }
    [[nodiscard]] db::NodeRepository &nodes() { return m_nodeRepository; }
    [[nodiscard]] db::AuditRepository &audit() { return m_auditRepository; }
    [[nodiscard]] db::DiscoveryRepository &discovery() { return m_discoveryRepository; }

    // ------------------------------------------------------------ read model --
    [[nodiscard]] const QList<domain::NetworkObject> &objectList() const { return m_objects; }
    [[nodiscard]] const domain::ObjectIndex &objectIndex() const { return m_objectIndex; }
    [[nodiscard]] const QHash<core::Uuid, domain::ObjectRef> &objectRefs() const { return m_objectRefs; }
    [[nodiscard]] const QList<domain::Node> &nodeList() const { return m_nodes; }
    [[nodiscard]] const QList<db::PolicySummary> &policySummaries() const { return m_policySummaries; }
    [[nodiscard]] const domain::Policy &policy() const { return m_policy; }
    [[nodiscard]] core::Uuid policyId() const { return m_policy.id; }
    [[nodiscard]] bool hasPolicy() const { return !m_policy.id.isNull(); }
    [[nodiscard]] const validation::ValidationReport &validation() const { return m_validation; }
    [[nodiscard]] const compiler::CompiledRuleset &compiled() const { return m_compiled; }
    [[nodiscard]] const QString &actor() const { return m_actor; }

    /// The path Wulfwall itself uses to manage a node. When set, every artefact compiled
    /// for that node starts with a rule that keeps this path open, so a policy cannot lock
    /// the manager out of the machine it manages.
    void setManagementPath(const QStringList &sources, int port);
    [[nodiscard]] QStringList managementSources() const { return m_managementSources; }
    [[nodiscard]] int managementPort() const { return m_managementPort; }

    /// Verdict for traffic no policy rule matched. Deny is the default and the safe
    /// choice for a host whose policy is complete; Allow is for a host that already has
    /// its own policy and where Wulfwall must only ever add rules, because the implicit
    /// verdict reaches every interface, not just the one the policy talks about.
    void setDefaultActionForUnmatched(domain::RuleAction action) { m_defaultAction = action; }
    [[nodiscard]] domain::RuleAction defaultActionForUnmatched() const { return m_defaultAction; }
    [[nodiscard]] QString databasePath() const;

    [[nodiscard]] const domain::NetworkObject *findObject(const core::Uuid &id) const;
    [[nodiscard]] const domain::Node *findNode(const core::Uuid &id) const;

    /// The command channel for a node: this machine for the local node, SSH for a
    /// remote one. A remote node that has not been bootstrapped is an error that says
    /// exactly what is missing, because guessing would mean guessing about trust.
    [[nodiscard]] core::Result<std::shared_ptr<const transport::Channel>> channelForNode(
        const domain::Node &node) const;
    /// Same, by id.
    [[nodiscard]] core::Result<std::shared_ptr<const transport::Channel>> channelForNode(
        const core::Uuid &nodeId) const;
    [[nodiscard]] QString objectName(const core::Uuid &id) const;
    [[nodiscard]] QStringList objectNames(const QList<core::Uuid> &ids) const;

    // ------------------------------------------------------------- lifecycle --
    [[nodiscard]] core::Status reloadAll();
    [[nodiscard]] core::Status selectPolicy(const core::Uuid &policyId);
    [[nodiscard]] core::Status reloadPolicy();
    /// Recompute validation and the compiled preview for the current draft.
    void revalidate();

    /// Run a mutation inside a transaction, then audit, reload and notify.
    /// The mutation callback must only touch the repositories.
    [[nodiscard]] core::Status mutate(const QString &auditAction, const QString &target,
                                     const std::function<core::Status()> &mutation,
                                     WorkspaceChange change);

    [[nodiscard]] CommandStack &undoStack() { return m_undoStack; }

    // ---------------------------------------------------------------- audit --
    void recordAudit(const QString &category, const QString &action, const QString &target,
                     const QString &outcome, const QString &detail = {});

    // ------------------------------------------------------------ revisions --
    /// Snapshot the current draft as a new revision. The policy's revision number
    /// advances; a policy with blocking findings is stored as a draft revision, a
    /// clean one as validated.
    [[nodiscard]] core::Result<domain::Revision> captureRevision(const QString &note = {});

    /// Replace the editable draft with the contents of a revision (a policy-level
    /// rollback). The revision itself is immutable; a new revision records the act.
    [[nodiscard]] core::Status restoreRevision(const core::Uuid &revisionId);

    /// Compile two revisions and diff the generated configuration, so the operator
    /// can see what a change would actually do on the target.
    [[nodiscard]] core::Result<compiler::DiffResult> compareRevisions(const core::Uuid &olderId,
                                                                    const core::Uuid &newerId);

    /// Compile one revision against the current object set (used by the deployment
    /// engine, which deploys revisions rather than the live draft).
    [[nodiscard]] core::Result<compiler::CompiledRuleset> compileRevision(const core::Uuid &revisionId);

    /// Approve a validated revision. Approval is a separate, audited act performed
    /// by a named actor; only an approved revision may be deployed to a production
    /// node. A revision captured with blocking findings cannot be approved.
    [[nodiscard]] core::Status approveRevision(const core::Uuid &revisionId,
                                               const QString &note = {});

    /// Reject a revision, recording why. A rejected revision can never be deployed.
    [[nodiscard]] core::Status rejectRevision(const core::Uuid &revisionId,
                                              const QString &reason);

    /// Approval requirement for a deployment: production always requires an
    /// approved revision; development and testing do not.
    [[nodiscard]] static bool approvalRequired(const domain::Node &node);

    /// Mark a revision deployed and point the node at it.
    [[nodiscard]] core::Status markRevisionDeployed(const core::Uuid &revisionId,
                                                    const core::Uuid &nodeId);

    // -------------------------------------------------------------- compile --
    [[nodiscard]] compiler::CompileContext compileContext() const;

    /// The policy of a given kind assigned to a node, if any. A node usually needs
    /// both an access and a NAT policy, so both are compiled into one artefact.
    [[nodiscard]] const domain::Policy *policyForNode(domain::PolicyKind kind,
                                                      const core::Uuid &nodeId);

    /// Compile the access draft plus the node's NAT policy into the single artefact
    /// that is deployed. Throws nothing: warnings from both compilers are merged.
    [[nodiscard]] core::Result<compiler::CompiledRuleset> compileDeploymentArtifact(
        domain::FirewallBackendKind backend = domain::FirewallBackendKind::Nftables);

    /// Same, for an immutable revision (the snapshot is what gets deployed).
    [[nodiscard]] core::Result<compiler::CompiledRuleset> compileRevisionArtifact(
        const core::Uuid &revisionId,
        domain::FirewallBackendKind backend = domain::FirewallBackendKind::Nftables);
    [[nodiscard]] core::Result<compiler::CompiledRuleset> compileDraft() const;
    /// Validation options derived from the policy's assigned node.
    [[nodiscard]] validation::PolicyValidator::Options validatorOptions() const;

signals:
    void changed(ww::application::WorkspaceChange change);
    void auditRecorded(const ww::domain::AuditEvent &event);
    void failed(const ww::core::Error &error);

private:
    Workspace(std::unique_ptr<db::Database> database, Options options);

    /// Reload the selected policy and refresh derived state without emitting
    /// PolicyContent (used inside mutate(), which emits once at the end).
    void reloadPolicySilently();

    std::unique_ptr<db::Database> m_database;
    db::ObjectRepository m_objectRepository;
    db::PolicyRepository m_policyRepository;
    db::NodeRepository m_nodeRepository;
    db::AuditRepository m_auditRepository;
    db::DiscoveryRepository m_discoveryRepository;

    Options m_options;
    QString m_actor;

    QList<domain::NetworkObject> m_objects;
    domain::ObjectIndex m_objectIndex;
    QHash<core::Uuid, domain::ObjectRef> m_objectRefs;
    QStringList m_managementSources;
    int m_managementPort{0};
    domain::RuleAction m_defaultAction{domain::RuleAction::Deny};
    QList<domain::Node> m_nodes;
    QList<db::PolicySummary> m_policySummaries;
    domain::Policy m_policy;
    mutable domain::Policy m_natPolicyCache;    ///< Backing store for policyForNode(Nat).
    mutable domain::Policy m_accessPolicyCache; ///< Backing store for policyForNode(Access).
    validation::ValidationReport m_validation;
    compiler::CompiledRuleset m_compiled;

    CommandStack m_undoStack;
};

} // namespace ww::application

Q_DECLARE_METATYPE(ww::application::WorkspaceChange)
