// Wulfwall — the shared application facade.
// SPDX-License-Identifier: MIT
#include "application/Workspace.h"

#include "compiler/NatCompiler.h"

#include "application/NodeBootstrap.h"
#include "compiler/IptablesCompiler.h"
#include "transport/LocalChannel.h"
#include "transport/SshChannel.h"

#include "application/SeedData.h"
#include "application/StarterLibrary.h"
#include "core/Logging.h"
#include "core/Paths.h"
#include "domain/BuiltinObjects.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QFileInfo>
#include <QJsonDocument>

namespace ww::application {
namespace {

QString defaultActor()
{
    const QString user = qEnvironmentVariable("USER");
    return user.isEmpty() ? QStringLiteral("operator") : user;
}

const auto geographicRevisionKey = QStringLiteral("geographicRanges");

QJsonObject geographicFingerprint(const domain::Policy &policy, const domain::ObjectIndex &index)
{
    QHash<core::Uuid, QString> digests;
    const auto rangesIn = [&](const QList<core::Uuid> &refs) {
        QJsonObject ranges;
        for (const auto &ref : refs) {
            const auto objects = index.flatten(ref);
            if (!objects)
                continue;
            for (const auto *object : *objects) {
                if (!domain::isGeographicType(object->type))
                    continue;
                auto it = digests.constFind(object->id);
                if (it == digests.cend()) {
                    const auto digest = QCryptographicHash::hash(object->value.toUtf8(), QCryptographicHash::Sha256);
                    it = digests.insert(object->id, QString::fromLatin1(digest.toHex()));
                }
                ranges.insert(core::uuidToString(object->id), it.value());
            }
        }
        return ranges;
    };
    QJsonObject checks;
    for (const auto *rule : policy.allRules()) {
        if (!rule->enabled)
            continue;
        const auto sources = rangesIn(rule->sources);
        const auto destinations = rangesIn(rule->destinations);
        if (!sources.isEmpty() || !destinations.isEmpty()) {
            checks.insert(core::uuidToString(rule->id), QJsonObject{
                {QStringLiteral("sources"), sources}, {QStringLiteral("destinations"), destinations}});
        }
    }
    return checks;
}

core::Status checkGeographicRevision(const domain::Revision &revision, const domain::Policy &policy,
                                    const domain::ObjectIndex &index)
{
    const auto captured = QJsonDocument::fromJson(revision.content.toUtf8()).object()
        .value(geographicRevisionKey).toObject();
    if (captured != geographicFingerprint(policy, index)) {
        return core::fail(core::ErrorCode::Conflict,
                          QStringLiteral("Geographic IP ranges changed since this revision. Capture and review a new revision."));
    }
    return core::okStatus();
}

} // namespace

Workspace::Workspace(std::unique_ptr<db::Database> database, Options options)
    : m_database(std::move(database)),
      m_objectRepository(*m_database),
      m_policyRepository(*m_database),
      m_nodeRepository(*m_database),
      m_auditRepository(*m_database),
      m_discoveryRepository(*m_database),
      m_options(std::move(options)),
      m_actor(m_options.actor.isEmpty() ? defaultActor() : m_options.actor),
      m_undoStack(200, this)
{
    qRegisterMetaType<ww::application::WorkspaceChange>();
}

Workspace::~Workspace() = default;

core::Result<std::unique_ptr<Workspace>> Workspace::open(const Options &options)
{
    db::Database::Options dbOptions;
    dbOptions.path = options.databasePath;
    dbOptions.readOnly = options.readOnly;

    auto database = db::Database::open(dbOptions);
    if (!database)
        return core::fail(database.error().code(), database.error().toString(),
                          QStringLiteral("opening workspace"));

    std::unique_ptr<Workspace> workspace(
        new Workspace(std::move(*database), options));

    if (!options.readOnly && options.seedDemoData) {
        const auto seedStatus = seed::ensureBaseline(*workspace, options.expandedDemo);
        if (!seedStatus) {
            return core::fail(seedStatus.error().code(), seedStatus.error().toString(),
                              QStringLiteral("preparing workspace"));
        }
        // The starter catalogue of common services and protocols is independent of
        // the demonstration environment and is inserted for every fresh database.
        const auto catalogueStatus = seed::ensureStarterLibrary(*workspace);
        if (!catalogueStatus) {
            return core::fail(catalogueStatus.error().code(), catalogueStatus.error().toString(),
                              QStringLiteral("preparing the starter catalogue"));
        }
    }

    const auto reloadStatus = workspace->reloadAll();
    if (!reloadStatus) {
        return core::fail(reloadStatus.error().code(), reloadStatus.error().toString(),
                          QStringLiteral("loading workspace"));
    }
    return workspace;
}

QString Workspace::databasePath() const
{
    return m_database ? m_database->path() : QString();
}

core::Status Workspace::reloadAll()
{
    auto objects = m_objectRepository.loadAll();
    if (!objects)
        return std::unexpected(objects.error());
    m_objects = std::move(*objects);
    m_objectIndex = domain::ObjectIndex(m_objects);

    auto refs = m_objectRepository.loadRefMap();
    if (!refs)
        return std::unexpected(refs.error());
    m_objectRefs = std::move(*refs);

    auto nodes = m_nodeRepository.loadAll();
    if (!nodes)
        return std::unexpected(nodes.error());
    m_nodes = std::move(*nodes);

    auto summaries = m_policyRepository.listSummaries();
    if (!summaries)
        return std::unexpected(summaries.error());
    m_policySummaries = std::move(*summaries);

    // Keep the current selection when it still exists, otherwise fall back to the
    // first policy so the editor is never empty for no reason.
    const core::Uuid previous = m_policy.id;
    bool selectionSurvives = false;
    for (const db::PolicySummary &summary : m_policySummaries) {
        if (!previous.isNull() && summary.id == previous) {
            selectionSurvives = true;
            break;
        }
    }

    emit changed(WorkspaceChange::Objects);
    emit changed(WorkspaceChange::Nodes);
    emit changed(WorkspaceChange::PolicyList);

    if (m_policySummaries.isEmpty()) {
        m_policy = domain::Policy{};
        m_validation = validation::ValidationReport{};
        m_compiled = compiler::CompiledRuleset{};
        emit changed(WorkspaceChange::PolicyContent);
        return core::okStatus();
    }
    if (selectionSurvives)
        return reloadPolicy();
    return selectPolicy(m_policySummaries.first().id);
}

core::Status Workspace::selectPolicy(const core::Uuid &policyId)
{
    if (policyId.isNull()) {
        m_policy = {};
        m_validation = {};
        m_compiled = {};
        m_undoStack.clear();
        emit changed(WorkspaceChange::PolicyContent);
        return core::okStatus();
    }
    auto policy = m_policyRepository.load(policyId);
    if (!policy)
        return std::unexpected(policy.error());
    m_policy = std::move(*policy);
    m_undoStack.clear();
    revalidate();
    emit changed(WorkspaceChange::PolicyContent);
    return core::okStatus();
}

core::Status Workspace::reloadPolicy()
{
    if (m_policy.id.isNull())
        return core::okStatus();
    auto policy = m_policyRepository.load(m_policy.id);
    if (!policy)
        return std::unexpected(policy.error());
    m_policy = std::move(*policy);
    revalidate();
    emit changed(WorkspaceChange::PolicyContent);
    return core::okStatus();
}

const domain::NetworkObject *Workspace::findObject(const core::Uuid &id) const
{
    return m_objectIndex.find(id);
}

const domain::Node *Workspace::findNode(const core::Uuid &id) const
{
    for (const domain::Node &node : m_nodes) {
        if (node.id == id)
            return &node;
    }
    return nullptr;
}

void Workspace::setManagementPath(const QStringList &sources, int port)
{
    m_managementSources = sources;
    m_managementPort = port > 0 ? port : 0;
}

core::Result<std::shared_ptr<const transport::Channel>> Workspace::channelForNode(
    const core::Uuid &nodeId) const
{
    const domain::Node *node = findNode(nodeId);
    if (node == nullptr) {
        return core::fail(core::ErrorCode::NotFound,
                          QStringLiteral("no such node"), QStringLiteral("workspace"));
    }
    return channelForNode(*node);
}

core::Result<std::shared_ptr<const transport::Channel>> Workspace::channelForNode(
    const domain::Node &node) const
{
    if (node.isLocal)
        return std::shared_ptr<const transport::Channel>(transport::localChannel());

    transport::SshSettings settings;
    settings.host = node.address;
    settings.port = node.sshPort;
    settings.user = node.sshUser;
    settings.identityFile = node.identityFile;
    settings.proxyJump = node.proxyJump;
    if (node.hostKeyFingerprint.trimmed().isEmpty()) {
        return core::fail(
            core::ErrorCode::HostKeyFailure,
            QStringLiteral("%1 has no pinned host key; run 'wulfwall nodes bootstrap' before "
                           "Wulfwall connects to it")
                .arg(node.displayName),
            QStringLiteral("workspace"));
    }
    if (settings.identityFile.isEmpty()) {
        const QString defaultKey = NodeBootstrap::identityPathFor(node.id);
        if (QFileInfo::exists(defaultKey))
            settings.identityFile = defaultKey;
    }
    // Deployment runs several commands per stage over a link that may be slow, and a
    // listing right after an apply can take longer than a discovery trickle.
    settings.commandTimeoutMs = 60000;
    settings.connectTimeoutMs = 10000;
    settings.knownHostsFile = NodeBootstrap::knownHostsPathFor(node.id);
    if (!QFileInfo::exists(settings.knownHostsFile)) {
        // The pin is in the database but the file is gone: rebuild it rather than
        // trusting whatever the host offers now.
        return core::fail(core::ErrorCode::NotFound,
                          QStringLiteral("the pinned host key file for %1 is missing from %2; "
                                         "run 'wulfwall nodes bootstrap' again")
                              .arg(node.displayName, settings.knownHostsFile),
                          QStringLiteral("workspace"));
    }
    if (const auto valid = settings.validate(); !valid)
        return std::unexpected(valid.error().withContext(node.displayName));
    return std::shared_ptr<const transport::Channel>(
        std::make_shared<transport::SshChannel>(std::move(settings)));
}

QString Workspace::objectName(const core::Uuid &id) const
{
    if (id == domain::anyObjectId())
        return QStringLiteral("Any");
    const domain::NetworkObject *object = findObject(id);
    return object != nullptr ? object->name : core::uuidToString(id);
}

QStringList Workspace::objectNames(const QList<core::Uuid> &ids) const
{
    QStringList names;
    names.reserve(ids.size());
    for (const core::Uuid &id : ids)
        names.append(objectName(id));
    return names;
}

void Workspace::revalidate()
{
    if (m_policy.id.isNull()) {
        m_validation = validation::ValidationReport{};
        m_compiled = compiler::CompiledRuleset{};
        return;
    }
    m_validation = validation::PolicyValidator::validate(m_policy, m_objectIndex,
                                                         validatorOptions());
    auto compiled = m_policy.kind == domain::PolicyKind::Nat
        ? compiler::NatCompiler::compile(m_policy, m_objectIndex, compileContext())
        : compiler::NftablesCompiler::compile(m_policy, m_objectIndex, compileContext());
    m_compiled = compiled ? *compiled : compiler::CompiledRuleset{};
    if (!compiled) {
        qCWarning(lcCompiler) << "compilation preview failed:" << compiled.error().toString();
    }
}

core::Status Workspace::mutate(const QString &auditAction, const QString &target,
                               const std::function<core::Status()> &mutation,
                               WorkspaceChange change)
{
    if (m_options.readOnly) {
        return core::fail(core::ErrorCode::PermissionDenied,
                          QStringLiteral("the workspace is open read-only"));
    }
    {
        db::Transaction transaction(*m_database);
        if (!transaction.startedSuccessfully())
            return std::unexpected(transaction.startError());
        const auto status = mutation();
        if (!status) {
            transaction.rollback();
            recordAudit(QStringLiteral("policy"), auditAction, target,
                        QString::fromLatin1(domain::audit::OutcomeFailed),
                        status.error().toString());
            return status;
        }
        const auto commitStatus = transaction.commit();
        if (!commitStatus)
            return commitStatus;
    }

    switch (change) {
    case WorkspaceChange::Objects: {
        auto objects = m_objectRepository.loadAll();
        if (!objects)
            return std::unexpected(objects.error());
        m_objects = std::move(*objects);
        m_objectIndex = domain::ObjectIndex(m_objects);
        auto refs = m_objectRepository.loadRefMap();
        if (!refs)
            return std::unexpected(refs.error());
        m_objectRefs = std::move(*refs);
        break;
    }
    case WorkspaceChange::Nodes: {
        auto nodes = m_nodeRepository.loadAll();
        if (!nodes)
            return std::unexpected(nodes.error());
        m_nodes = std::move(*nodes);
        break;
    }
    case WorkspaceChange::PolicyList: {
        auto summaries = m_policyRepository.listSummaries();
        if (!summaries)
            return std::unexpected(summaries.error());
        m_policySummaries = std::move(*summaries);
        break;
    }
    case WorkspaceChange::PolicyContent:
        break;
    default:
        break;
    }

    if (!m_policy.id.isNull())
        reloadPolicySilently();
    recordAudit(QStringLiteral("policy"), auditAction, target,
                QString::fromLatin1(domain::audit::OutcomeOk));
    emit changed(change);
    return core::okStatus();
}

void Workspace::reloadPolicySilently()
{
    auto policy = m_policyRepository.load(m_policy.id);
    if (!policy)
        return;
    m_policy = std::move(*policy);
    revalidate();
}

void Workspace::recordAudit(const QString &category, const QString &action, const QString &target,
                            const QString &outcome, const QString &detail)
{
    domain::AuditEvent event;
    event.timestamp = QDateTime::currentDateTimeUtc();
    event.actor = m_actor;
    event.category = category;
    event.action = action;
    event.target = target;
    event.outcome = outcome;
    event.detail = detail;
    const auto status = m_auditRepository.append(event);
    if (!status) {
        qCWarning(lcAudit) << "cannot record audit event:" << status.error().toString();
        return;
    }
    emit auditRecorded(event);
}

validation::PolicyValidator::Options Workspace::validatorOptions() const
{
    validation::PolicyValidator::Options options;
    if (const domain::Node *node = findNode(m_policy.nodeId)) {
        options.capabilities = node->capabilities;
        options.backend = node->backend;
        options.dockerPresent = node->capabilities.docker;
    }
    // The management path the compiler prepends to every artefact. Without it the lockout
    // analysis cannot tell "a deny would cut me off" from "a deny runs after the allow the
    // compiler adds by construction".
    if (!m_managementSources.isEmpty() && m_managementPort > 0) {
        options.operatorAddresses = m_managementSources;
        options.managementPorts = {m_managementPort};
    }
    return options;
}


core::Result<domain::Revision> Workspace::captureRevision(const QString &note)
{
    if (m_policy.id.isNull())
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("no policy is selected"));
    if (m_options.readOnly)
        return core::fail(core::ErrorCode::PermissionDenied, QStringLiteral("read-only workspace"));

    const validation::ValidationReport report =
        validation::PolicyValidator::validate(m_policy, m_objectIndex, validatorOptions());

    // Summary: rule counts plus how this revision differs from the previous one.
    QStringList summaryLines;
    summaryLines.append(QStringLiteral("%1 rule(s) in %2 section(s)")
                            .arg(m_policy.ruleCount())
                            .arg(m_policy.sections.size()));
    if (const auto previous = m_policyRepository.latestRevision(m_policy.id)) {
        const auto previousPolicy = previous->policy();
        if (previousPolicy) {
            const int ruleDelta = m_policy.ruleCount() - previousPolicy->ruleCount();
            if (ruleDelta != 0) {
                summaryLines.append(QStringLiteral("%1%2 rule(s)")
                                        .arg(ruleDelta > 0 ? QStringLiteral("+") : QString())
                                        .arg(ruleDelta));
            }
        }
    }
    if (report.blocksDeployment())
        summaryLines.append(QStringLiteral("blocking findings: ") + report.summaryLine());

    db::Transaction transaction(*m_database);
    if (!transaction.startedSuccessfully())
        return std::unexpected(transaction.startError());

    const int number = m_policy.revisionNumber + 1;
    domain::Revision revision =
        domain::Revision::capture(m_policy, number, summaryLines.join(QStringLiteral("; ")), m_actor);
    const auto geographicRanges = geographicFingerprint(m_policy, m_objectIndex);
    if (!geographicRanges.isEmpty()) {
        auto document = m_policy.toJson();
        document.insert(geographicRevisionKey, geographicRanges);
        revision.content = QString::fromUtf8(QJsonDocument(document).toJson(QJsonDocument::Compact));
    }
    revision.note = note;
    revision.state = report.blocksDeployment() ? domain::RevisionState::Draft
                                               : domain::RevisionState::Validated;
    if (const auto status = m_policyRepository.insertRevision(revision); !status) {
        transaction.rollback();
        return std::unexpected(status.error());
    }

    m_policy.revisionNumber = number;
    m_policy.state = revision.state;
    m_policy.modifiedBy = m_actor;
    m_policy.modifiedAt = QDateTime::currentDateTimeUtc();
    if (const auto status = m_policyRepository.updatePolicyMeta(m_policy); !status) {
        transaction.rollback();
        return std::unexpected(status.error());
    }

    if (const auto status = transaction.commit(); !status)
        return std::unexpected(status.error());

    recordAudit(QStringLiteral("policy"), QStringLiteral("revision.capture"), m_policy.name,
                QString::fromLatin1(domain::audit::OutcomeOk),
                QStringLiteral("revision %1: %2").arg(number).arg(revision.summary));
    if (const auto reloadStatus = reloadPolicy(); !reloadStatus)
        qCWarning(lcDb) << "cannot reload the policy after capture:" << reloadStatus.error().toString();
    emit changed(WorkspaceChange::Revisions);
    return revision;
}

core::Status Workspace::restoreRevision(const core::Uuid &revisionId)
{
    if (m_options.readOnly)
        return core::fail(core::ErrorCode::PermissionDenied, QStringLiteral("read-only workspace"));
    auto revision = m_policyRepository.loadRevision(revisionId);
    if (!revision)
        return std::unexpected(revision.error());
    auto restored = revision->policy();
    if (!restored)
        return std::unexpected(restored.error());
    if (restored->id != m_policy.id) {
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("that revision belongs to a different policy"),
                          m_policy.name);
    }

    db::Transaction transaction(*m_database);
    if (!transaction.startedSuccessfully())
        return std::unexpected(transaction.startError());

    // Replace the document: remove every section (rules and references cascade) and
    // re-insert the revision exactly as it was captured.
    for (const domain::PolicySection &section : m_policy.sections) {
        if (const auto status = m_policyRepository.deleteSection(section.id); !status) {
            transaction.rollback();
            return status;
        }
    }
    for (const domain::PolicySection &section : restored->sections) {
        if (const auto status = m_policyRepository.insertSection(m_policy.id, section); !status) {
            transaction.rollback();
            return status;
        }
        for (const domain::Rule &rule : section.rules) {
            if (const auto status = m_policyRepository.insertRule(section.id, rule, rule.order);
                !status) {
                transaction.rollback();
                return status;
            }
        }
    }
    if (const auto status = transaction.commit(); !status)
        return status;

    recordAudit(QStringLiteral("policy"), QStringLiteral("revision.restore"), m_policy.name,
                QString::fromLatin1(domain::audit::OutcomeOk),
                QStringLiteral("restored revision %1").arg(revision->number));
    return reloadAll();
}

core::Result<compiler::DiffResult> Workspace::compareRevisions(const core::Uuid &olderId,
                                                              const core::Uuid &newerId)
{
    const auto older = m_policyRepository.loadRevision(olderId);
    if (!older)
        return std::unexpected(older.error());
    const auto newer = m_policyRepository.loadRevision(newerId);
    if (!newer)
        return std::unexpected(newer.error());
    const auto olderPolicy = older->policy();
    if (!olderPolicy)
        return std::unexpected(olderPolicy.error());
    const auto newerPolicy = newer->policy();
    if (!newerPolicy)
        return std::unexpected(newerPolicy.error());

    const auto compile = [this](const domain::Policy &policy) {
        return policy.kind == domain::PolicyKind::Nat
            ? compiler::NatCompiler::compile(policy, m_objectIndex, compileContext())
            : compiler::NftablesCompiler::compile(policy, m_objectIndex, compileContext());
    };
    const auto olderCompiled = compile(*olderPolicy);
    if (!olderCompiled)
        return std::unexpected(olderCompiled.error());
    const auto newerCompiled = compile(*newerPolicy);
    if (!newerCompiled)
        return std::unexpected(newerCompiled.error());

    return compiler::ConfigDiff::unified(olderCompiled->content, newerCompiled->content);
}


const domain::Policy *Workspace::policyForNode(domain::PolicyKind kind,
                                                const core::Uuid &nodeId)
{
    if (nodeId.isNull())
        return nullptr;
    for (const db::PolicySummary &summary : m_policySummaries) {
        if (summary.kind != kind || summary.nodeId != nodeId)
            continue;
        if (summary.id == m_policy.id && m_policy.kind == kind)
            return &m_policy;
        const auto policy = m_policyRepository.load(summary.id);
        if (!policy)
            continue;
        if (kind == domain::PolicyKind::Nat) {
            m_natPolicyCache = std::move(*policy);
            return &m_natPolicyCache;
        }
        m_accessPolicyCache = std::move(*policy);
        return &m_accessPolicyCache;
    }
    return nullptr;
}

core::Result<compiler::CompiledRuleset> Workspace::compileDeploymentArtifact(
    domain::FirewallBackendKind backend)
{
    const core::Uuid nodeId = m_policy.nodeId;
    const domain::Policy *access =
        m_policy.kind == domain::PolicyKind::Access ? &m_policy
                                                    : policyForNode(domain::PolicyKind::Access, nodeId);
    const domain::Policy *nat =
        m_policy.kind == domain::PolicyKind::Nat ? &m_policy
                                                 : policyForNode(domain::PolicyKind::Nat, nodeId);
    if (access == nullptr && nat == nullptr) {
        return core::fail(core::ErrorCode::NotFound,
                          QStringLiteral("no policy is assigned to this node"));
    }
    if (backend == domain::FirewallBackendKind::IptablesNft) {
        // iptables-nft has no NAT tables of its own here and cannot express IPv6; the
        // emitter reports both, and the artefact is the access rules only.
        if (access == nullptr) {
            return core::fail(core::ErrorCode::NotFound,
                              QStringLiteral("no access policy is assigned to this node"),
                              QStringLiteral("iptables-nft"));
        }
        return compiler::IptablesCompiler::compile(*access, m_objectIndex, compileContext());
    }
    return compiler::compileArtifact(access, nat, m_objectIndex, compileContext());
}

core::Result<compiler::CompiledRuleset> Workspace::compileRevisionArtifact(
    const core::Uuid &revisionId, domain::FirewallBackendKind backend)
{
    const auto revision = m_policyRepository.loadRevision(revisionId);
    if (!revision)
        return std::unexpected(revision.error());
    const auto policy = revision->policy();
    if (!policy)
        return std::unexpected(policy.error());
    if (const auto status = checkGeographicRevision(*revision, *policy, m_objectIndex); !status)
        return std::unexpected(status.error());

    compiler::CompileContext context = compileContext();
    context.revisionNumber = revision->number;

    // The revision fixes the access document; NAT still comes from the node's live NAT
    // policy, which is called out in the artefact and in the deployment warnings.
    if (backend == domain::FirewallBackendKind::IptablesNft)
        return compiler::IptablesCompiler::compile(*policy, m_objectIndex, context);
    const domain::Policy *nat = policyForNode(domain::PolicyKind::Nat, policy->nodeId);
    return compiler::compileArtifact(&(*policy), nat, m_objectIndex, context);
}
core::Result<compiler::CompiledRuleset> Workspace::compileRevision(const core::Uuid &revisionId)
{
    const auto revision = m_policyRepository.loadRevision(revisionId);
    if (!revision)
        return std::unexpected(revision.error());
    const auto policy = revision->policy();
    if (!policy)
        return std::unexpected(policy.error());
    compiler::CompileContext context = compileContext();
    context.revisionNumber = revision->number;
    return compiler::NftablesCompiler::compile(*policy, m_objectIndex, context);
}


bool Workspace::approvalRequired(const domain::Node &node)
{
    return node.environment == domain::NodeEnvironment::Production;
}

core::Status Workspace::approveRevision(const core::Uuid &revisionId, const QString &note)
{
    if (m_options.readOnly)
        return core::fail(core::ErrorCode::PermissionDenied, QStringLiteral("read-only workspace"));
    auto revision = m_policyRepository.loadRevision(revisionId);
    if (!revision)
        return std::unexpected(revision.error());

    switch (revision->state) {
    case domain::RevisionState::Validated:
    case domain::RevisionState::Approved:
        break;
    case domain::RevisionState::Draft:
        return core::fail(core::ErrorCode::ValidationFailure,
                          QStringLiteral("revision %1 was captured with blocking findings and "
                                         "cannot be approved; fix the policy and capture again")
                              .arg(revision->number),
                          m_policy.name);
    case domain::RevisionState::Deployed:
        return core::fail(core::ErrorCode::Conflict,
                          QStringLiteral("revision %1 is already deployed").arg(revision->number),
                          m_policy.name);
    case domain::RevisionState::Rejected:
        return core::fail(core::ErrorCode::Conflict,
                          QStringLiteral("revision %1 was rejected; capture a new revision instead")
                              .arg(revision->number),
                          m_policy.name);
    case domain::RevisionState::Superseded:
        return core::fail(core::ErrorCode::Conflict,
                          QStringLiteral("revision %1 is superseded").arg(revision->number),
                          m_policy.name);
    }

    const auto policy = revision->policy();
    if (!policy)
        return std::unexpected(policy.error());
    if (const auto status = checkGeographicRevision(*revision, *policy, m_objectIndex); !status)
        return status;
    if (const auto status = m_policyRepository.setRevisionState(
            revisionId, domain::RevisionState::Approved);
        !status) {
        return status;
    }
    recordAudit(QStringLiteral("policy"), QStringLiteral("revision.approve"), m_policy.name,
                QString::fromLatin1(domain::audit::OutcomeOk),
                QStringLiteral("revision %1 approved by %2%3")
                    .arg(revision->number)
                    .arg(m_actor)
                    .arg(note.isEmpty() ? QString() : QStringLiteral(": ") + note));
    emit changed(WorkspaceChange::Revisions);
    return core::okStatus();
}

core::Status Workspace::rejectRevision(const core::Uuid &revisionId, const QString &reason)
{
    if (m_options.readOnly)
        return core::fail(core::ErrorCode::PermissionDenied, QStringLiteral("read-only workspace"));
    auto revision = m_policyRepository.loadRevision(revisionId);
    if (!revision)
        return std::unexpected(revision.error());
    if (revision->state == domain::RevisionState::Deployed) {
        return core::fail(core::ErrorCode::Conflict,
                          QStringLiteral("revision %1 is deployed and cannot be rejected")
                              .arg(revision->number),
                          m_policy.name);
    }
    if (const auto status = m_policyRepository.setRevisionState(revisionId,
                                                               domain::RevisionState::Rejected);
        !status) {
        return status;
    }
    recordAudit(QStringLiteral("policy"), QStringLiteral("revision.reject"), m_policy.name,
                QString::fromLatin1(domain::audit::OutcomeDenied),
                QStringLiteral("revision %1 rejected by %2%3")
                    .arg(revision->number)
                    .arg(m_actor)
                    .arg(reason.isEmpty() ? QString() : QStringLiteral(": ") + reason));
    emit changed(WorkspaceChange::Revisions);
    return core::okStatus();
}

core::Status Workspace::markRevisionDeployed(const core::Uuid &revisionId, const core::Uuid &nodeId)
{
    auto revision = m_policyRepository.loadRevision(revisionId);
    if (!revision)
        return std::unexpected(revision.error());
    const auto status =
        m_policyRepository.setRevisionState(revisionId, domain::RevisionState::Deployed);
    if (!status)
        return status;
    if (!nodeId.isNull()) {
        if (const auto nodeStatus = m_nodeRepository.setDeployedRevision(
                nodeId, revisionId, revision->number, QDateTime::currentDateTimeUtc());
            !nodeStatus) {
            return nodeStatus;
        }
    }
    emit changed(WorkspaceChange::Revisions);
    return core::okStatus();
}

compiler::CompileContext Workspace::compileContext() const
{
    compiler::CompileContext context;
    if (const domain::Node *node = findNode(m_policy.nodeId))
        context.nodeName = node->displayName;
    context.revisionNumber = m_policy.revisionNumber;
    context.managementSources = m_managementSources;
    context.managementPort = m_managementPort;
    context.defaultAction = m_defaultAction;
    return context;
}

core::Result<compiler::CompiledRuleset> Workspace::compileDraft() const
{
    return compiler::NftablesCompiler::compile(m_policy, m_objectIndex, compileContext());
}

} // namespace ww::application
