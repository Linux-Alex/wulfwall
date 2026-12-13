// Wulfwall — the iptables-nft backend.
//
// The nftables backend owns tables; iptables has none of its own, so this one owns a chain
// and one jump rule and applies a restore file that flushes only that chain. It runs over
// the same transport::Channel as the nftables backend, so a reviewed iptables artefact can
// be deployed to a bootstrapped host.
//
// The order of the stages is the same, and so is the promise: validate natively, arm an
// independent rollback, change only what Wulfwall owns, verify against the kernel.
// SPDX-License-Identifier: MIT
#include "deployment/IptablesBackend.h"

#include "compiler/IptablesCompiler.h"
#include "core/Logging.h"
#include "core/Paths.h"
#include "transport/LocalChannel.h"
#include "transport/PrivilegedHelper.h"

#include <QDateTime>
#include <QFile>
#include <QFileInfo>

namespace ww::deployment {
namespace {

const QString kContext = QStringLiteral("iptables backend");
constexpr int kMaxOutput = 8 * 1024 * 1024;

} // namespace

IptablesBackend::IptablesBackend(Options options) : m_options(std::move(options))
{
    if (!m_options.channel)
        m_options.channel = transport::localChannel();
}

IptablesBackend::~IptablesBackend() = default;

bool IptablesBackend::isRemote() const
{
    return m_options.channel != nullptr && m_options.channel->isRemote();
}

QString IptablesBackend::targetDir() const
{
    return isRemote() ? transport::privileged::persistDir() : m_options.workDir;
}

QString IptablesBackend::candidatePath() const
{
    return targetDir() + QStringLiteral("/candidate.rules");
}

QString IptablesBackend::backupPath() const
{
    return targetDir() + QStringLiteral("/rollback-restore.rules");
}

QString IptablesBackend::markerPath() const
{
    return targetDir() + QStringLiteral("/rollback.armed");
}

core::Status IptablesBackend::ensureAllowed(const char *operation) const
{
    Q_UNUSED(operation);
    if (!isRemote() && m_options.workDir.isEmpty()) {
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("no work directory configured"), kContext);
    }
    // A bootstrapped remote host is the consent; the local namespace guard exists to protect
    // this machine's kernel and does not apply to somebody else's.
    return core::okStatus();
}
core::Result<QString> IptablesBackend::run(const QString &program,
                                           const QStringList &arguments, bool privileged) const
{
    const auto result = m_options.channel->run(program, arguments,
                                               {m_options.commandTimeoutMs, kMaxOutput},
                                               privileged);
    if (!result)
        return core::fail(result.error().code(), result.error().message(), kContext);
    m_journal.append(QStringLiteral("%1 %2").arg(program, arguments.join(QLatin1Char(' '))));
    if (result->timedOut)
        return core::fail(core::ErrorCode::Timeout, QStringLiteral("%1 timed out").arg(program),
                          kContext);
    return result->outputText();
}

core::Result<BackendState> IptablesBackend::probe()
{
    BackendState state;
    state.kind = domain::FirewallBackendKind::IptablesNft;
    if (const auto allowed = ensureAllowed("probe"); !allowed) {
        state.notes.append(allowed.error().message());
        return state;
    }
    if (!m_options.channel->hasTool(QStringLiteral("iptables-save"))) {
        state.notes.append(QStringLiteral("iptables-save is not installed on the target"));
        return state;
    }
    auto saved = run(QStringLiteral("iptables-save"), {}, true);
    if (!saved) {
        state.notes.append(saved.error().message());
        return state;
    }
    state.available = true;
    // Only the managed chain and its jump are Wulfwall's business: neither the backup nor
    // the diff may carry somebody else's rules.
    QStringList ours;
    const QString chain = compiler::IptablesCompiler::chainName();
    for (const QString &line : saved->split(QLatin1Char('\n'))) {
        if (line.startsWith(QStringLiteral("-A ") + chain)
            || line.contains(QStringLiteral("WULFWALL:jump"))) {
            ours.append(line);
        }
    }
    state.runningConfig = ours.join(QLatin1Char('\n'));
    state.wulfwallPresent = !ours.isEmpty();
    state.notes.append(QStringLiteral("live iptables-nft; %1 managed rule(s) present")
                           .arg(ours.size()));
    return state;
}

core::Status IptablesBackend::writeCandidate(const QString &content) const
{
    if (isRemote()) {
        return m_options.channel->writeFile(candidatePath(), content.toUtf8(), 0600,
                                            /*privileged=*/true);
    }
    return core::Paths::writePrivateFile(candidatePath(), content.toUtf8(),
                                         QStringLiteral("iptables candidate"));
}

core::Status IptablesBackend::syntaxCheck(const compiler::CompiledRuleset &ruleset)
{
    if (const auto allowed = ensureAllowed("syntax check"); !allowed)
        return allowed;
    if (const auto written = writeCandidate(ruleset.content); !written)
        return written;
    // --test validates the file without touching a single packet.
    const auto result = m_options.channel->run(
        QStringLiteral("iptables-restore"),
        {QStringLiteral("--test"), QStringLiteral("--noflush"), candidatePath()},
        {m_options.commandTimeoutMs, 64 * 1024}, true);
    if (!result)
        return core::fail(result.error().code(), result.error().message(), kContext);
    m_journal.append(QStringLiteral("iptables-restore --test --noflush %1").arg(candidatePath()));
    if (!result->succeeded()) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("iptables-restore --test rejected the candidate: %1")
                              .arg(result->errorText().trimmed().left(400)),
                          kContext);
    }
    return core::okStatus();
}

core::Status IptablesBackend::armRollback(const BackendState &previous, int timeoutSeconds)
{
    if (const auto allowed = ensureAllowed("arm rollback"); !allowed)
        return allowed;
    if (timeoutSeconds < 10 || timeoutSeconds > 3600) {
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("rollback timeout must be between 10 and 3600 seconds"),
                          kContext);
    }
    // The restore file empties the managed chain first: a rollback has to be able to take an
    // offending rule *away*, which re-applying the old rules alone cannot do.
    const QString chain = compiler::IptablesCompiler::chainName();
    QString restore = QStringLiteral("*filter\n:%1 - [0:0]\n-F %1\n").arg(chain);
    restore += previous.runningConfig.trimmed();
    if (!restore.endsWith(QLatin1Char('\n')))
        restore += QLatin1Char('\n');
    restore += QStringLiteral("COMMIT\n");

    if (isRemote()) {
        // The target's watchdog has to run iptables-restore, and the installed helper only
        // knows how to arm an nftables restore. Refusing is the honest answer.
        return core::fail(core::ErrorCode::Unsupported,
                          QStringLiteral("a remote rollback watchdog for iptables is not "
                                         "implemented yet; use --backend nftables for remote "
                                         "hosts"),
                          kContext);
    }
    if (const auto written = core::Paths::writePrivateFile(backupPath(), restore.toUtf8(),
                                                          QStringLiteral("iptables rollback"));
        !written) {
        return written;
    }
    const auto marker = core::Paths::writePrivateFile(
        markerPath(), QDateTime::currentDateTimeUtc().toString(Qt::ISODate).toUtf8(),
        QStringLiteral("iptables rollback marker"));
    if (!marker)
        return marker;
    return core::okStatus();
}

core::Status IptablesBackend::disarmRollback()
{
    if (isRemote())
        return core::okStatus(); // nothing is armed remotely
    QFile::remove(markerPath());
    QFile::remove(backupPath());
    return core::okStatus();
}

core::Status IptablesBackend::apply(const compiler::CompiledRuleset &ruleset)
{
    if (const auto allowed = ensureAllowed("apply"); !allowed)
        return allowed;
    if (!isRemote() && !QFileInfo::exists(markerPath())) {
        return core::fail(core::ErrorCode::Locked,
                          QStringLiteral("refusing to apply without an armed rollback"), kContext);
    }
    if (const auto checked = syntaxCheck(ruleset); !checked)
        return checked;

    // 1. The restore file creates and fills the managed chain. It runs first: a jump to a
    //    chain that does not exist yet is an error, which is how this ordering was found.
    const auto restored = m_options.channel->run(
        QStringLiteral("iptables-restore"),
        {QStringLiteral("--noflush"), candidatePath()},
        {m_options.commandTimeoutMs, 128 * 1024}, true);
    if (!restored)
        return core::fail(restored.error().code(), restored.error().message(), kContext);
    m_journal.append(QStringLiteral("iptables-restore --noflush %1").arg(candidatePath()));
    if (!restored->succeeded()) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("iptables-restore failed: %1")
                              .arg(restored->errorText().trimmed().left(400)),
                          kContext);
    }

    // 2. The jump into the chain, checked and inserted exactly once. iptables cannot add a
    //    rule conditionally inside a restore file, so this is a separate, idempotent step.
    const QStringList jumpArgs{QStringLiteral("-m"), QStringLiteral("comment"),
                               QStringLiteral("--comment"), QStringLiteral("WULFWALL:jump"),
                               QStringLiteral("-j"), compiler::IptablesCompiler::chainName()};
    const auto present = m_options.channel->run(
        QStringLiteral("iptables"),
        QStringList{QStringLiteral("-w"), QStringLiteral("-C"), QStringLiteral("INPUT")} + jumpArgs,
        {m_options.commandTimeoutMs, 64 * 1024}, true);
    if (!present)
        return core::fail(present.error().code(), present.error().message(), kContext);
    m_journal.append(QStringLiteral("iptables -w -C INPUT %1").arg(jumpArgs.join(' ')));
    if (!present->succeeded()) {
        const auto inserted = m_options.channel->run(
            QStringLiteral("iptables"),
            QStringList{QStringLiteral("-w"), QStringLiteral("-I"), QStringLiteral("INPUT"),
                        QStringLiteral("1")} + jumpArgs,
            {m_options.commandTimeoutMs, 64 * 1024}, true);
        if (!inserted)
            return core::fail(inserted.error().code(), inserted.error().message(), kContext);
        if (!inserted->succeeded()) {
            return core::fail(core::ErrorCode::BackendFailure,
                              QStringLiteral("cannot install the jump rule: %1")
                                  .arg(inserted->errorText().trimmed().left(300)),
                              kContext);
        }
        m_journal.append(QStringLiteral("iptables -w -I INPUT 1 %1").arg(jumpArgs.join(' ')));
    }
    return core::okStatus();
}

core::Status IptablesBackend::verify(const compiler::CompiledRuleset &ruleset)
{
    if (const auto allowed = ensureAllowed("verify"); !allowed)
        return allowed;
    auto saved = run(QStringLiteral("iptables-save"), {}, true);
    if (!saved)
        return std::unexpected(saved.error());
    const QString chain = compiler::IptablesCompiler::chainName();
    if (!saved->contains(QStringLiteral(":") + chain + QLatin1Char(' '))) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("the managed chain %1 is not present after apply")
                              .arg(chain),
                          kContext);
    }
    if (!saved->contains(QStringLiteral("WULFWALL:jump"))) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("the jump into %1 is missing after apply").arg(chain),
                          kContext);
    }
    // iptables stores rule comments, so every comment the artefact carries must be live:
    // the same proof the nftables backend uses.
    int missing = 0;
    for (const QString &line : ruleset.content.split(QLatin1Char('\n'))) {
        const int at = line.indexOf(QStringLiteral("--comment "));
        if (at < 0)
            continue;
        const int start = line.indexOf(QLatin1Char('"'), at);
        const int end = start < 0 ? -1 : line.indexOf(QLatin1Char('"'), start + 1);
        if (start < 0 || end < 0)
            continue;
        const QString comment = line.mid(start + 1, end - start - 1);
        if (comment.isEmpty())
            continue;
        if (!saved->contains(QStringLiteral("--comment \"") + comment + QLatin1Char('"')))
            ++missing;
    }
    if (missing > 0) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("%1 managed rule(s) are missing from the live chain")
                              .arg(missing),
                          kContext);
    }
    return core::okStatus();
}

core::Status IptablesBackend::rollback()
{
    if (const auto allowed = ensureAllowed("rollback"); !allowed)
        return allowed;
    if (isRemote()) {
        return core::fail(core::ErrorCode::Unsupported,
                          QStringLiteral("iptables rollback is not implemented for remote targets "
                                         "yet; use --backend nftables for remote hosts"),
                          kContext);
    }
    const QFileInfo backup(backupPath());
    if (!backup.isFile()) {
        return core::fail(core::ErrorCode::RollbackFailure,
                          QStringLiteral("the armed rollback file is missing; refusing to guess"),
                          kContext);
    }
    const auto restored = m_options.channel->run(
        QStringLiteral("iptables-restore"), {QStringLiteral("--noflush"), backupPath()},
        {m_options.commandTimeoutMs, 128 * 1024}, true);
    if (!restored)
        return core::fail(core::ErrorCode::RollbackFailure, restored.error().message(), kContext);
    if (!restored->succeeded()) {
        return core::fail(core::ErrorCode::RollbackFailure,
                          QStringLiteral("iptables-restore failed while rolling back: %1")
                              .arg(restored->errorText().trimmed().left(300)),
                          kContext);
    }
    return disarmRollback();
}

core::Status IptablesBackend::persist(const compiler::CompiledRuleset &ruleset)
{
    if (m_options.persistPath.isEmpty()) {
        return core::fail(core::ErrorCode::Unsupported,
                          QStringLiteral("no persistence path configured for this target"),
                          kContext);
    }
    if (isRemote()) {
        return m_options.channel->writeFile(m_options.persistPath, ruleset.content.toUtf8(), 0644,
                                            /*privileged=*/true);
    }
    return core::Paths::writePrivateFile(m_options.persistPath, ruleset.content.toUtf8(),
                                         QStringLiteral("persisted iptables rules"));
}

} // namespace ww::deployment
