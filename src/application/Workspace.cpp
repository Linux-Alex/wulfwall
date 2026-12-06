// Wulfwall — the shared application facade.
// SPDX-License-Identifier: MIT
#include "application/Workspace.h"

#include "application/SeedData.h"
#include "application/StarterLibrary.h"
#include "core/Logging.h"
#include "core/Paths.h"
#include "domain/BuiltinObjects.h"

#include <QCoreApplication>
#include <QFileInfo>

namespace ww::application {
namespace {

QString defaultActor()
{
    const QString user = qEnvironmentVariable("USER");
    return user.isEmpty() ? QStringLiteral("operator") : user;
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
        const auto seedStatus = seed::ensureBaseline(*workspace);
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
    auto compiled = compiler::NftablesCompiler::compile(m_policy, m_objectIndex, compileContext());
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
    return options;
}

compiler::CompileContext Workspace::compileContext() const
{
    compiler::CompileContext context;
    if (const domain::Node *node = findNode(m_policy.nodeId))
        context.nodeName = node->displayName;
    context.revisionNumber = m_policy.revisionNumber;
    return context;
}

core::Result<compiler::CompiledRuleset> Workspace::compileDraft() const
{
    return compiler::NftablesCompiler::compile(m_policy, m_objectIndex, compileContext());
}

} // namespace ww::application