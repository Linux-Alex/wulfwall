// Wulfwall — simulated nftables backend.
// SPDX-License-Identifier: MIT
#include "deployment/MockNftablesBackend.h"

#include "core/Logging.h"
#include "core/Paths.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonParseError>

namespace ww::deployment {
namespace {

const QString kCtx = QStringLiteral("Simulated backend");

core::Status readWholeFile(const QString &path, QString &content)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly))
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("state file is absent"), path);
    content = QString::fromUtf8(file.readAll());
    return core::okStatus();
}

} // namespace

MockNftablesBackend::MockNftablesBackend(QString workDir) : m_workDir(std::move(workDir))
{
}

MockNftablesBackend::~MockNftablesBackend() = default;

QString MockNftablesBackend::statePath() const
{
    return m_workDir + QStringLiteral("/simulated-firewall.json");
}

QString MockNftablesBackend::candidatePath() const
{
    return m_workDir + QStringLiteral("/candidate.nft");
}

QString MockNftablesBackend::rollbackMarkerPath() const
{
    return m_workDir + QStringLiteral("/rollback.armed");
}

QString MockNftablesBackend::rollbackContentPath() const
{
    return m_workDir + QStringLiteral("/rollback.nft");
}

QString MockNftablesBackend::persistedPath() const
{
    return m_workDir + QStringLiteral("/persisted.nft");
}

bool MockNftablesBackend::rollbackArmed() const
{
    return QFileInfo::exists(rollbackMarkerPath());
}

core::Result<QJsonObject> MockNftablesBackend::readState()
{
    QString content;
    const auto status = readWholeFile(statePath(), content);
    if (!status) {
        // A first run has no state yet: that is not an error, it is "empty".
        return QJsonObject{
            {QStringLiteral("present"), false},
            {QStringLiteral("config"), QString()},
            {QStringLiteral("revision"), 0},
        };
    }
    QJsonParseError error{};
    const QJsonDocument doc = QJsonDocument::fromJson(content.toUtf8(), &error);
    if (error.error != QJsonParseError::NoError || !doc.isObject()) {
        return core::fail(core::ErrorCode::ParseFailure,
                          QStringLiteral("simulated state is corrupt: %1").arg(error.errorString()),
                          kCtx);
    }
    return doc.object();
}

core::Status MockNftablesBackend::writeState(const QJsonObject &state)
{
    const auto dirStatus = core::Paths::ensurePrivateDir(m_workDir, QStringLiteral("deployment workspace"));
    if (!dirStatus)
        return dirStatus;
    return core::Paths::writePrivateFile(statePath(),
                                         QJsonDocument(state).toJson(QJsonDocument::Indented),
                                         QStringLiteral("simulated firewall state"));
}

core::Result<BackendState> MockNftablesBackend::probe()
{
    BackendState state;
    state.available = true;
    state.kind = domain::FirewallBackendKind::Nftables;
    auto stored = readState();
    if (!stored)
        return std::unexpected(stored.error());
    state.runningConfig = stored->value(QStringLiteral("config")).toString();
    state.wulfwallPresent = stored->value(QStringLiteral("present")).toBool(false);
    state.notes.append(QStringLiteral("simulated; no command was executed on this host"));
    if (rollbackArmed())
        state.notes.append(QStringLiteral("a rollback is currently armed"));
    return state;
}

core::Status MockNftablesBackend::syntaxCheck(const compiler::CompiledRuleset &ruleset)
{
    // Structural stand-in for "nft --check": the file must open a table, close it
    // and never contain a global flush.
    const QString content = ruleset.content;
    if (content.trimmed().isEmpty())
        return core::fail(core::ErrorCode::BackendFailure, QStringLiteral("empty ruleset"), kCtx);
    if (!content.contains(QStringLiteral("table inet"))) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("ruleset does not declare a table"), kCtx);
    }
    if (content.count(QLatin1Char('{')) != content.count(QLatin1Char('}'))) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("unbalanced braces in generated ruleset"), kCtx);
    }
    if (content.contains(QStringLiteral("flush ruleset"))) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("generated ruleset must never flush the global ruleset"),
                          kCtx);
    }
    return core::okStatus();
}

core::Status MockNftablesBackend::armRollback(const BackendState &previous, int timeoutSeconds)
{
    const auto dirStatus = core::Paths::ensurePrivateDir(m_workDir, QStringLiteral("deployment workspace"));
    if (!dirStatus)
        return dirStatus;

    const auto contentStatus = core::Paths::writePrivateFile(
        rollbackContentPath(), previous.runningConfig.toUtf8(), QStringLiteral("rollback candidate"));
    if (!contentStatus)
        return contentStatus;

    const QString marker = QStringLiteral("armed_at=%1\ntimeout_seconds=%2\n")
                               .arg(QDateTime::currentDateTimeUtc().toString(Qt::ISODate),
                                    QString::number(timeoutSeconds));
    return core::Paths::writePrivateFile(rollbackMarkerPath(), marker.toUtf8(),
                                         QStringLiteral("rollback marker"));
}

core::Status MockNftablesBackend::disarmRollback()
{
    if (!QFileInfo::exists(rollbackMarkerPath()))
        return core::okStatus();
    if (!QFile::remove(rollbackMarkerPath())) {
        return core::fail(core::ErrorCode::IoFailure,
                          QStringLiteral("cannot remove rollback marker"), kCtx);
    }
    QFile::remove(rollbackContentPath());
    return core::okStatus();
}

core::Status MockNftablesBackend::apply(const compiler::CompiledRuleset &ruleset)
{
    if (!m_failApply.isEmpty()) {
        const QString reason = m_failApply;
        m_failApply.clear();
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("simulated apply failure: %1").arg(reason), kCtx);
    }
    if (!rollbackArmed()) {
        // The engine must arm rollback before applying; refusing here is what
        // keeps a real backend honest.
        return core::fail(core::ErrorCode::Locked,
                          QStringLiteral("refusing to apply without an armed rollback"), kCtx);
    }
    const auto writeStatus = core::Paths::writePrivateFile(candidatePath(),
                                                          ruleset.content.toUtf8(),
                                                          QStringLiteral("candidate ruleset"));
    if (!writeStatus)
        return writeStatus;
    auto stored = readState();
    if (!stored)
        return std::unexpected(stored.error());
    QJsonObject state = *stored;
    state.insert(QStringLiteral("present"), true);
    state.insert(QStringLiteral("config"), ruleset.content);
    state.insert(QStringLiteral("applied_at"),
                 QDateTime::currentDateTimeUtc().toString(Qt::ISODate));
    return writeState(state);
}

core::Status MockNftablesBackend::verify(const compiler::CompiledRuleset &ruleset)
{
    if (!m_failVerify.isEmpty()) {
        const QString reason = m_failVerify;
        m_failVerify.clear();
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("simulated verification failure: %1").arg(reason), kCtx);
    }
    auto stored = readState();
    if (!stored)
        return std::unexpected(stored.error());
    if (!stored->value(QStringLiteral("present")).toBool(false)) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("no managed configuration is present after apply"), kCtx);
    }
    if (stored->value(QStringLiteral("config")).toString() != ruleset.content) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("running configuration does not match the candidate"), kCtx);
    }
    return core::okStatus();
}

core::Status MockNftablesBackend::rollback()
{
    QString previous;
    const auto contentStatus = readWholeFile(rollbackContentPath(), previous);
    if (!contentStatus) {
        return core::fail(core::ErrorCode::RollbackFailure,
                          QStringLiteral("rollback content is missing"), kCtx);
    }
    auto stored = readState();
    if (!stored)
        return std::unexpected(stored.error());
    QJsonObject state = *stored;
    state.insert(QStringLiteral("present"), !previous.trimmed().isEmpty());
    state.insert(QStringLiteral("config"), previous);
    state.insert(QStringLiteral("rolled_back_at"),
                 QDateTime::currentDateTimeUtc().toString(Qt::ISODate));
    const auto writeStatus = writeState(state);
    if (!writeStatus)
        return writeStatus;
    return disarmRollback();
}

core::Status MockNftablesBackend::persist(const compiler::CompiledRuleset &ruleset)
{
    return core::Paths::writePrivateFile(persistedPath(), ruleset.content.toUtf8(),
                                         QStringLiteral("persisted ruleset"));
}

} // namespace ww::deployment
