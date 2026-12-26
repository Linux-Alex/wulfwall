// Wulfwall — the real nftables backend.
// SPDX-License-Identifier: MIT
#include "deployment/NftablesBackend.h"

#include "core/Logging.h"
#include "core/Paths.h"
#include "transport/LocalChannel.h"
#include "transport/PrivilegedHelper.h"
#include "transport/ProcessRunner.h"

#include <algorithm>

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QProcess>

#include <unistd.h>

namespace ww::deployment {
namespace {

const QString kContext = QStringLiteral("nftables backend");

/// Identity of a process's network namespace ("net:[inode]"), or empty when
/// /proc/<pid>/ns/net cannot be read. readlink is used directly: the kernel's nsfs
/// links are refused by the usual file APIs and their target is the identity.
QString namespaceIdOf(const QString &pid)
{
    const QByteArray path = QStringLiteral("/proc/%1/ns/net").arg(pid).toUtf8();
    char buffer[128] = {};
    const ssize_t length = ::readlink(path.constData(), buffer, sizeof(buffer) - 1);
    if (length <= 0)
        return {};
    return QString::fromLatin1(buffer, int(length));
}

} // namespace

QStringList NftablesBackend::ownedTables()
{
    // Every table Wulfwall creates, and nothing else.
    return {QStringLiteral("inet ww_wulfwall"), QStringLiteral("ip ww_nat"),
            QStringLiteral("ip6 ww_nat6")};
}

QString NftablesBackend::deleteOwnedTablesScript()
{
    QString script;
    for (const QString &table : ownedTables())
        script += QStringLiteral("delete table %1\n").arg(table);
    return script;
}

QString NftablesBackend::currentNamespaceId()
{
    return namespaceIdOf(QStringLiteral("self"));
}

NftablesBackend::NamespaceState NftablesBackend::networkNamespaceState(const QString &declaredId)
{
    const QString self = currentNamespaceId();
    if (self.isEmpty())
        return NamespaceState::Unknown;
    // The initial namespace is the reference whenever the caller may read it: as root
    // on the target, or inside a privileged namespace.
    const QString initial = namespaceIdOf(QStringLiteral("1"));
    if (!initial.isEmpty())
        return self == initial ? NamespaceState::Host : NamespaceState::Isolated;
    // An unprivileged caller (and any caller inside a user namespace) cannot read
    // /proc/1/ns/net: ptrace access to a process in a parent user namespace is denied.
    // Isolation must then be declared, and the declaration is verified here.
    if (!declaredId.isEmpty())
        return self == declaredId ? NamespaceState::Isolated : NamespaceState::Unknown;
    return NamespaceState::Unknown;
}

NftablesBackend::NftablesBackend(Options options) : m_options(std::move(options))
{
    if (m_options.nftBinary.isEmpty())
        m_options.nftBinary = QStringLiteral("nft");
    if (!m_options.channel)
        m_options.channel = transport::localChannel();
}

bool NftablesBackend::isRemote() const
{
    return m_options.channel != nullptr && m_options.channel->isRemote();
}

/// Directory for candidates, backups and markers on the target. A remote target can only
/// write inside the helper's roots, so the documented /var/lib/wulfwall is used there.
QString NftablesBackend::targetDir() const
{
    if (isRemote())
        return transport::privileged::persistDir();
    return m_options.workDir;
}

NftablesBackend::~NftablesBackend() = default;

QString NftablesBackend::markerPath() const
{
    return targetDir() + QStringLiteral("/rollback.armed");
}

QString NftablesBackend::backupPath() const
{
    return targetDir() + QStringLiteral("/rollback-restore.nft");
}

QString NftablesBackend::candidatePath() const
{
    return targetDir() + QStringLiteral("/candidate.nft");
}

core::Status NftablesBackend::writeCandidate(const QString &content) const
{
    if (isRemote()) {
        return m_options.channel->writeFile(candidatePath(), content.toUtf8(), 0600,
                                           /*privileged=*/true);
    }
    return core::Paths::writePrivateFile(candidatePath(), content.toUtf8(),
                                         QStringLiteral("nft candidate"));
}

core::Status NftablesBackend::ensureAllowed(const char *operation) const
{
    if (m_options.workDir.isEmpty() && !isRemote()) {
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("no work directory configured"), kContext);
    }
    // A remote target is a different machine: it was bootstrapped by the operator, which
    // *is* the consent, and the namespace guard below exists to protect this machine's
    // own kernel from an accidental local deployment.
    if (isRemote())
        return core::okStatus();
    if (!m_options.requireIsolatedNetns)
        return core::okStatus(); // explicit, auditable opt-in to acting on the host
    const auto operationName = QString::fromUtf8(operation);
    switch (networkNamespaceState(m_options.declaredNamespaceId)) {
    case NamespaceState::Isolated:
        return core::okStatus();
    case NamespaceState::Host:
        return core::fail(core::ErrorCode::PermissionDenied,
                          QStringLiteral("%1 refused: this process is in the host network "
                                         "namespace. Host access has to be granted explicitly")
                              .arg(operationName),
                          kContext);
    case NamespaceState::Unknown:
        break;
    }
    return core::fail(
        core::ErrorCode::PermissionDenied,
        QStringLiteral("%1 refused: cannot prove that this process runs in an isolated network "
                       "namespace. An unprivileged caller only sees /proc/self/ns/net, so the "
                       "namespace has to be declared (and is then verified) or host access has "
                       "to be granted explicitly")
            .arg(operationName),
        kContext);
}

core::Result<QString> NftablesBackend::runNft(const QStringList &arguments) const
{
    // Privileged on a remote target (through the agent's helper), an ordinary process
    // locally. The channel decides; the backend does not care which.
    const auto result = m_options.channel->run(
        m_options.nftBinary, arguments, {m_options.commandTimeoutMs, 8 * 1024 * 1024},
        /*privileged=*/true);
    if (!result) {
        return core::fail(result.error().code(), result.error().message(), kContext);
    }
    m_journal.append(QStringLiteral("%1 %2").arg(m_options.nftBinary, arguments.join(QLatin1Char(' '))));
    if (result->timedOut) {
        return core::fail(core::ErrorCode::Timeout,
                          QStringLiteral("nft %1 timed out").arg(arguments.join(QLatin1Char(' '))),
                          kContext);
    }
    if (result->exitCode != 0) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("nft %1 failed (%2): %3")
                              .arg(arguments.join(QLatin1Char(' ')))
                              .arg(result->exitCode)
                              .arg(result->errorText().trimmed().left(400)),
                          kContext);
    }
    return result->outputText();
}

core::Result<QString> NftablesBackend::listRuleset() const
{
    return runNft({QStringLiteral("list"), QStringLiteral("ruleset")});
}

namespace {

/// nft returns a set in its own order, so the file's "{a, b}" and the kernel's "{b, a}" are
/// the same rule rendered two ways. Sorting the elements of every multi-element set is what
/// makes "no change" detectable at all.
QString sortSetElements(const QString &line)
{
    QString out;
    int index = 0;
    while (index < line.size()) {
        const int open = line.indexOf(QLatin1Char('{'), index);
        if (open < 0) {
            out += line.mid(index);
            break;
        }
        const int close = line.indexOf(QLatin1Char('}'), open);
        if (close < 0) {
            out += line.mid(index);
            break;
        }
        out += line.mid(index, open - index);
        QStringList elements = line.mid(open + 1, close - open - 1).split(QLatin1Char(','));
        for (QString &element : elements)
            element = element.trimmed();
        elements.removeAll(QString());
        std::sort(elements.begin(), elements.end());
        out += QLatin1Char('{') + elements.join(QStringLiteral(", ")) + QLatin1Char('}');
        index = close + 1;
    }
    return out;
}

} // namespace

QString NftablesBackend::normaliseRulesetText(const QString &text)
{
    // nft rewrites a ruleset on the way out: counters appear, a one-element set loses its
    // braces ("{ 22 }" comes back as "22"), indentation changes and file comments are gone.
    // Undo all of that, or the comparison reports a total rewrite every time the same
    // ruleset is read back -- which is exactly what a review must not be shown.
    static const QRegularExpression counters(QStringLiteral("counter packets [0-9]+ bytes [0-9]+"));
    static const QRegularExpression comments(QStringLiteral("comment \"[^\"]*\""));
    static const QRegularExpression spaces(QStringLiteral("[ \t]+"));
    static const QRegularExpression oneElementSet(QStringLiteral("\\{ ([^{},]+) \\}"));
    QString normalised = text;
    normalised.replace(counters, QStringLiteral("counter"));
    normalised.replace(comments, QString());
    // "{ x }" and "x" are the same match in nftables; only the rendering differs.
    for (int guard = 0; guard < 8 && normalised.contains(oneElementSet); ++guard)
        normalised.replace(oneElementSet, QStringLiteral("\\1"));
    QStringList lines;
    for (const QString &line : normalised.split(QLatin1Char('\n'))) {
        QString trimmed = line.trimmed();
        if (trimmed.isEmpty() || trimmed.startsWith(QLatin1Char('#')))
            continue;
        trimmed.replace(spaces, QStringLiteral(" "));
        trimmed.replace(QStringLiteral("{ "), QStringLiteral("{"));
        trimmed.replace(QStringLiteral(" }"), QStringLiteral("}"));
        lines.append(sortSetElements(trimmed));
    }
    return lines.join(QLatin1Char('\n'));
}

bool NftablesBackend::recordedRulesAreRunning(const QString &recorded, const QString &running)
{
    // The marker is the first stable token of a rule comment: "WULFWALL:wulfwall:3" in the
    // nftables emitter, "WULFWALL:3" in the iptables emitter (whose comments continue with
    // the rule name). Comparing that token keeps this check backend-agnostic.
    static const QRegularExpression markerPattern(
        QStringLiteral("comment \"?(WULFWALL:[A-Za-z0-9_.:-]+)"));
    const auto tokensOf = [](const QString &text) {
        QSet<QString> markers;
        for (const QString &line : text.split(QLatin1Char('\n'))) {
            const auto match = markerPattern.match(line);
            if (!match.hasMatch())
                continue;
            QString token = match.captured(1);
            while (token.endsWith(QLatin1Char(':')))
                token.chop(1);
            if (!token.isEmpty())
                markers.insert(token);
        }
        return markers;
    };
    const QSet<QString> declared = tokensOf(recorded);
    if (declared.isEmpty())
        return false; // nothing to compare: let the caller fall back to text
    const QSet<QString> live = tokensOf(running);
    // Both directions: a missing rule is drift, and so is a rule somebody added by hand to
    // one of Wulfwall's own chains.
    for (const QString &marker : declared) {
        if (!live.contains(marker))
            return false;
    }
    for (const QString &marker : live) {
        if (!declared.contains(marker))
            return false;
    }
    return true;
}

core::Result<BackendState> NftablesBackend::probe()
{
    BackendState state;
    state.kind = domain::FirewallBackendKind::Nftables;

    if (const auto allowed = ensureAllowed("probe"); !allowed) {
        state.notes.append(allowed.error().message());
        return state;
    }
    if (!transport::ProcessRunner::executableExists(m_options.nftBinary)) {
        state.notes.append(QStringLiteral("%1 is not installed").arg(m_options.nftBinary));
        return state;
    }

    auto ruleset = listRuleset();
    if (!ruleset) {
        // Not fatal: an unprivileged or namespaced caller may not read the ruleset.
        state.available = false;
        state.notes.append(ruleset.error().message());
        return state;
    }
    state.available = true;
    // Only Wulfwall's own tables are captured: the running configuration the engine
    // diffs and backs up is the part it is allowed to change.
    QStringList ours;
    for (const QString &table : ownedTables()) {
        const QStringList parts = table.split(QLatin1Char(' '));
        if (parts.size() != 2)
            continue;
        const auto listing = runNft({QStringLiteral("list"), QStringLiteral("table"), parts.at(0),
                                    parts.at(1)});
        if (listing)
            ours.append(listing->trimmed());
    }
    state.runningConfig = ours.join(QStringLiteral("\n"));
    state.wulfwallPresent = !ours.isEmpty();
    state.notes.append(QStringLiteral("live nftables; %1 owned table(s) present")
                           .arg(ours.size()));
    if (rollbackArmed())
        state.notes.append(QStringLiteral("a rollback is armed"));
    return state;
}

core::Status NftablesBackend::syntaxCheck(const compiler::CompiledRuleset &ruleset)
{
    if (const auto status = ensureAllowed("syntax check"); !status)
        return status;
    // The candidate must never contain a global flush; the structural check runs in the
    // compiler, and this is the native validation on top of it.
    if (const auto written = writeCandidate(ruleset.content); !written)
        return written;
    const auto result = runNft({QStringLiteral("-c"), QStringLiteral("-f"), candidatePath()});
    if (!result)
        return std::unexpected(result.error());
    return core::okStatus();
}

core::Status NftablesBackend::apply(const compiler::CompiledRuleset &ruleset)
{
    if (const auto status = ensureAllowed("apply"); !status)
        return status;
    if (!rollbackArmed()) {
        return core::fail(core::ErrorCode::Locked,
                          QStringLiteral("refusing to apply without an armed rollback"), kContext);
    }
    if (const auto status = syntaxCheck(ruleset); !status)
        return status;
    // Replace only our own tables: delete them, then load the candidate. Anything
    // this application does not own is left exactly as it is.
    if (const auto status = removeOwnedTables(); !status)
        return status;
    if (const auto written = writeCandidate(ruleset.content); !written)
        return written;
    const auto result = runNft({QStringLiteral("-f"), candidatePath()});
    if (!result)
        return std::unexpected(result.error());
    return core::okStatus();
}

core::Status NftablesBackend::verify(const compiler::CompiledRuleset &ruleset)
{
    if (const auto status = ensureAllowed("verify"); !status)
        return status;

    // Every table the candidate declares must exist afterwards.
    int missing = 0;
    QStringList listings;
    for (const QString &table : ownedTables()) {
        const QStringList parts = table.split(QLatin1Char(' '));
        if (parts.size() != 2)
            continue;
        const bool declared = ruleset.content.contains(
            QStringLiteral("table %1 %2 ").arg(parts.at(0), parts.at(1)))
            || ruleset.content.contains(
                QStringLiteral("table %1 %2{").arg(parts.at(0), parts.at(1)));
        if (!declared)
            continue;
        const auto listing =
            runNft({QStringLiteral("list"), QStringLiteral("table"), parts.at(0), parts.at(1)});
        if (!listing)
            ++missing;
        else
            listings.append(*listing);
    }
    if (missing > 0) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("%1 declared table(s) are not present after apply")
                              .arg(missing),
                          kContext);
    }

    // A logical rule can emit several kernel rules with the same comment. Count
    // each occurrence in the owned tables, where nft renders comments separately
    // from log prefixes.
    static const QRegularExpression markerPattern(
        QStringLiteral("\\scomment \"(WULFWALL:[A-Za-z0-9_.:-]+)\"\\s*$"));
    const auto markerCounts = [](const QString &text) {
        QHash<QString, qsizetype> counts;
        for (const QString &line : text.split(QLatin1Char('\n'))) {
            if (line.trimmed().startsWith(QLatin1Char('#')))
                continue;
            const auto match = markerPattern.match(line);
            if (match.hasMatch())
                ++counts[match.captured(1)];
        }
        return counts;
    };
    const auto declared = markerCounts(ruleset.content);
    const auto running = markerCounts(listings.join(QLatin1Char('\n')));
    qsizetype missingMarkers = 0;
    for (auto it = declared.constBegin(); it != declared.constEnd(); ++it)
        missingMarkers += std::max(qsizetype{0}, it.value() - running.value(it.key()));
    if (missingMarkers > 0) {
        return core::fail(core::ErrorCode::BackendFailure,
                          QStringLiteral("%1 generated rule marker(s) are missing from the live "
                                         "ruleset")
                              .arg(missingMarkers),
                          kContext);
    }
    return core::okStatus();
}

core::Status NftablesBackend::removeOwnedTables() const
{
    // Deleting a table that does not exist is an error in nft, so absence is checked
    // first rather than ignored with a shell "|| true".
    for (const QString &table : ownedTables()) {
        const QStringList parts = table.split(QLatin1Char(' '));
        if (parts.size() != 2)
            continue;
        const auto existing =
            runNft({QStringLiteral("list"), QStringLiteral("table"), parts.at(0), parts.at(1)});
        if (!existing)
            continue; // not present
        const auto removed =
            runNft({QStringLiteral("delete"), QStringLiteral("table"), parts.at(0), parts.at(1)});
        if (!removed)
            return std::unexpected(removed.error());
    }
    return core::okStatus();
}

core::Status NftablesBackend::armRollback(const BackendState &previous, int timeoutSeconds)
{
    if (const auto status = ensureAllowed("arm rollback"); !status)
        return status;
    if (timeoutSeconds < 10 || timeoutSeconds > 3600) {
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("rollback timeout must be between 10 and 3600 seconds"),
                          kContext);
    }
    if (isRemote()) {
        // One restore file plus one detached watchdog, both through the helper: the
        // watchdog must survive the session that armed it, and it must run as root.
        const QString restore = previous.runningConfig.trimmed();
        const QStringList candidates{backupPath()};
        if (const auto written = m_options.channel->writeFile(
                backupPath(), restore.toUtf8(), 0600, /*privileged=*/true);
            !written) {
            return written;
        }
        const auto armed = m_options.channel->run(
            QStringLiteral("sudo"),
            {QStringLiteral("-n"), transport::privileged::ctlPath(), QStringLiteral("arm"),
             QString::number(timeoutSeconds), backupPath()},
            {m_options.commandTimeoutMs, 64 * 1024}, /*privileged=*/false);
        if (!armed)
            return core::fail(armed.error().code(), armed.error().message(), kContext);
        if (!armed->succeeded()) {
            return core::fail(core::ErrorCode::DeploymentFailure,
                              QStringLiteral("cannot arm the remote rollback: %1")
                                  .arg(armed->errorText().trimmed().left(300)),
                              kContext);
        }
        qCInfo(lcDeployment) << "armed remote rollback on" << m_options.channel->describe();
        return core::okStatus();
    }
    const auto dirStatus =
        core::Paths::ensurePrivateDir(m_options.workDir, QStringLiteral("deployment work dir"));
    if (!dirStatus)
        return dirStatus;

    // The restore file holds exactly what was running before this deployment. It is
    // *not* prefixed with "delete table ..." lines: nft aborts at the first error, and an
    // unconditional delete of a table that does not exist would make a rollback fail
    // halfway. Removal happens with a presence check first (see rollback() and the
    // watchdog below), so a rollback is safe whether or not a table is present.
    const QString restore = previous.runningConfig.trimmed();
    const auto backupStatus = core::Paths::writePrivateFile(
        backupPath(), restore.toUtf8(), QStringLiteral("rollback script"));
    if (!backupStatus)
        return backupStatus;

    const QString token = QStringLiteral("token=%1").arg(core::uuidToString(core::newUuid()));
    const QString marker = QStringLiteral("armed_at=%1\ntimeout_seconds=%2\npid=%3\n%4\n")
                               .arg(QDateTime::currentDateTimeUtc().toString(Qt::ISODate))
                               .arg(timeoutSeconds)
                               .arg(QCoreApplication::applicationPid())
                               .arg(token);
    const auto markerStatus = core::Paths::writePrivateFile(
        markerPath(), marker.toUtf8(), QStringLiteral("rollback marker"));
    if (!markerStatus)
        return markerStatus;

    // A separate process performs the restore if this application disappears without
    // disarming. Paths and the timeout are positional parameters, so no runtime value is
    // ever interpolated into shell code; only the compile-time table names are, and only
    // in their reviewed literal form.
    QString removals;
    for (const QString &table : ownedTables()) {
        const QString family = table.section(QLatin1Char(' '), 0, 0);
        const QString name = table.section(QLatin1Char(' '), 1, 1);
        if (family.isEmpty() || name.isEmpty())
            continue;
        removals += QStringLiteral("\"$4\" list table %1 %2 >/dev/null 2>&1 && "
                                   "\"$4\" delete table %1 %2; ")
                        .arg(family, name);
    }
    const QString watchdog = QStringLiteral("sleep \"$3\" || exit 0; "
                                            "if grep -qxF -- \"$5\" \"$1\" 2>/dev/null; then "
                                            "rm -f \"$1\"; ")
        + removals
        + QStringLiteral("[ -s \"$2\" ] && \"$4\" -f \"$2\" >/dev/null 2>&1; fi");
    QProcess process;
    process.setProgram(QStringLiteral("/bin/sh"));
    process.setArguments({QStringLiteral("-c"), watchdog, QStringLiteral("wulfwall-rollback"),
                          markerPath(), backupPath(), QString::number(timeoutSeconds),
                          m_options.nftBinary, token});
    process.setStandardInputFile(QProcess::nullDevice());
    process.setStandardOutputFile(QProcess::nullDevice());
    process.setStandardErrorFile(QProcess::nullDevice());
    if (!process.startDetached()) {
        QFile::remove(markerPath());
        QFile::remove(backupPath());
        return core::fail(core::ErrorCode::DeploymentFailure,
                          QStringLiteral("cannot start the rollback watchdog"), kContext);
    }
    qCInfo(lcDeployment) << "armed nftables rollback, timeout" << timeoutSeconds << "seconds";
    return core::okStatus();
}

core::Status NftablesBackend::disarmRollback()
{
    if (isRemote()) {
        const auto disarmed = m_options.channel->run(
            QStringLiteral("sudo"),
            {QStringLiteral("-n"), transport::privileged::ctlPath(), QStringLiteral("disarm")},
            {m_options.commandTimeoutMs, 64 * 1024}, /*privileged=*/false);
        if (!disarmed)
            return core::fail(disarmed.error().code(), disarmed.error().message(), kContext);
        if (!disarmed->succeeded()) {
            return core::fail(core::ErrorCode::IoFailure,
                              QStringLiteral("cannot disarm the remote rollback: %1")
                                  .arg(disarmed->errorText().trimmed().left(300)),
                              kContext);
        }
        return core::okStatus();
    }
    // Removing the marker is what disarms the watchdog: it checks for the file before
    // restoring anything.
    if (QFileInfo::exists(markerPath()) && !QFile::remove(markerPath())) {
        return core::fail(core::ErrorCode::IoFailure,
                          QStringLiteral("cannot remove the rollback marker"), kContext);
    }
    QFile::remove(backupPath());
    return core::okStatus();
}

bool NftablesBackend::rollbackArmed() const
{
    if (isRemote()) {
        const auto kind = m_options.channel->pathKind(markerPath(), /*privileged=*/true);
        return kind && *kind != transport::Channel::PathKind::Missing;
    }
    return QFileInfo::exists(markerPath());
}

core::Status NftablesBackend::rollback()
{
    if (const auto status = ensureAllowed("rollback"); !status)
        return status;
    if (isRemote()) {
        if (const auto removed = removeOwnedTables(); !removed)
            return core::fail(core::ErrorCode::RollbackFailure, removed.error().message(), kContext);
        const auto restored = m_options.channel->run(
            QStringLiteral("sudo"),
            {QStringLiteral("-n"), transport::privileged::ctlPath(), QStringLiteral("run"),
             QStringLiteral("nft"), QStringLiteral("-f"), backupPath()},
            {m_options.commandTimeoutMs, 128 * 1024}, /*privileged=*/false);
        if (!restored)
            return core::fail(restored.error().code(), restored.error().message(), kContext);
        if (!restored->succeeded()) {
            return core::fail(core::ErrorCode::RollbackFailure,
                              QStringLiteral("the remote restore failed: %1")
                                  .arg(restored->errorText().trimmed().left(300)),
                              kContext);
        }
        return disarmRollback();
    }
    const QFileInfo backup(backupPath());
    if (!backup.isFile()) {
        return core::fail(core::ErrorCode::RollbackFailure,
                          QStringLiteral("the armed rollback script is missing; refusing to guess"),
                          kContext);
    }
    // Remove what we own (presence is checked per table, so a missing table is not an
    // error) and then restore whatever was running before.
    if (const auto removed = removeOwnedTables(); !removed) {
        return core::fail(core::ErrorCode::RollbackFailure, removed.error().message(), kContext);
    }
    if (backup.size() > 0) {
        const auto restored = runNft({QStringLiteral("-f"), backupPath()});
        if (!restored) {
            return core::fail(core::ErrorCode::RollbackFailure, restored.error().message(),
                              kContext);
        }
    }
    const auto disarmStatus = disarmRollback();
    if (!disarmStatus)
        return disarmStatus;
    return core::okStatus();
}

core::Status NftablesBackend::persist(const compiler::CompiledRuleset &ruleset)
{
    if (m_options.persistPath.isEmpty()) {
        // No persistence configured: the caller is responsible, and we say so instead
        // of writing somewhere unexpected. A caller that has decided the target has no
        // loader for this file can opt in to that explicitly -- nothing is written, and
        // the rules live until the next reboot or reload.
        if (m_options.allowVolatile)
            return core::okStatus();
        return core::fail(core::ErrorCode::Unsupported,
                          QStringLiteral("no persistence path configured for this target"),
                          kContext);
    }
    const auto guardStatus = ensureAllowed("persist");
    if (!guardStatus && m_options.requireIsolatedNetns && !isRemote())
        return guardStatus;
    if (isRemote()) {
        // A boot configuration has to be readable by the boot loader, so 0644, and it
        // goes through the helper because the target path is root-owned.
        return m_options.channel->writeFile(m_options.persistPath, ruleset.content.toUtf8(),
                                          0644, /*privileged=*/true);
    }
    return core::Paths::writePrivateFile(m_options.persistPath, ruleset.content.toUtf8(),
                                        QStringLiteral("persisted ruleset"));
}

} // namespace ww::deployment
