// Wulfwall — filesystem locations and private-directory handling.
// SPDX-License-Identifier: MIT
#include "core/Paths.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSaveFile>
#include <QStandardPaths>

#include <sys/stat.h>

namespace ww::core {
namespace {

QString overrideOrDefault(const QString &envVar, const QString &fallback)
{
    const QByteArray raw = qgetenv(envVar.toUtf8().constData());
    if (!raw.isEmpty())
        return QDir::cleanPath(QString::fromUtf8(raw));
    return fallback;
}

/// Resolve a *generic* XDG location, then append the fixed "wulfwall" component.
/// Using the generic rather than the per-application location is deliberate: the
/// GUI, the TUI and the CLI must resolve the same database even though their
/// QCoreApplication::applicationName() differs.
QString standardLocation(QStandardPaths::StandardLocation location, const QString &fallbackName)
{
    const QString base = QStandardPaths::writableLocation(location);
    if (base.isEmpty())
        return QDir::homePath() + QStringLiteral("/.") + fallbackName + QStringLiteral("/wulfwall");
    return base + QStringLiteral("/wulfwall");
}

Status applyMode(const QString &path, mode_t mode, const QString &what, bool requireDirectory)
{
    const QFileInfo info(path);
    if (info.isSymLink()) {
        return std::unexpected(Error(ErrorCode::IoFailure,
                                     QStringLiteral("refusing to trust symbolic link"),
                                     what + QStringLiteral(" ") + path));
    }
    if (info.exists()) {
        if (requireDirectory && !info.isDir()) {
            return std::unexpected(Error(ErrorCode::IoFailure,
                                         QStringLiteral("path exists but is not a directory"),
                                         what + QStringLiteral(" ") + path));
        }
        if (!requireDirectory && !info.isFile()) {
            return std::unexpected(Error(ErrorCode::IoFailure,
                                         QStringLiteral("path exists but is not a regular file"),
                                         what + QStringLiteral(" ") + path));
        }
        if (::chmod(QFile::encodeName(path).constData(), mode) != 0) {
            return std::unexpected(Error(ErrorCode::PermissionDenied,
                                         QStringLiteral("cannot restrict permissions"),
                                         what + QStringLiteral(" ") + path));
        }
    }
    return okStatus();
}

} // namespace

QString Paths::dataDir()
{
    return overrideOrDefault(QStringLiteral("WULFWALL_DATA_DIR"),
                             standardLocation(QStandardPaths::GenericDataLocation,
                                              QStringLiteral("local/share")));
}

QString Paths::configDir()
{
    return overrideOrDefault(QStringLiteral("WULFWALL_CONFIG_DIR"),
                             standardLocation(QStandardPaths::GenericConfigLocation,
                                              QStringLiteral("config")));
}

QString Paths::cacheDir()
{
    return standardLocation(QStandardPaths::GenericCacheLocation, QStringLiteral("cache"));
}

QString Paths::stateDir()
{
    // A test or container run may need the state (logs, deployment artefacts,
    // backups) next to its data. WULFWALL_STATE_DIR wins; otherwise a redirected
    // WULFWALL_DATA_DIR keeps state beside it, so a temporary workspace never
    // writes into the operator's real state directory.
    const QString explicitOverride = qEnvironmentVariable("WULFWALL_STATE_DIR");
    if (!explicitOverride.isEmpty())
        return QDir::cleanPath(explicitOverride);
    const QString dataOverride = qEnvironmentVariable("WULFWALL_DATA_DIR");
    if (!dataOverride.isEmpty())
        return QDir::cleanPath(dataOverride) + QStringLiteral("/state");
    return standardLocation(QStandardPaths::GenericStateLocation, QStringLiteral("local/state"));
}

QString Paths::defaultDatabasePath()
{
    return dataDir() + QStringLiteral("/wulfwall.wwdb");
}

QString Paths::settingsPath()
{
    return configDir() + QStringLiteral("/wulfwall.ini");
}

QString Paths::logDir()
{
    return stateDir() + QStringLiteral("/logs");
}

QString Paths::artifactsDir()
{
    return stateDir() + QStringLiteral("/artifacts");
}

QString Paths::sshDir()
{
    return stateDir() + QStringLiteral("/ssh");
}

Status Paths::ensurePrivateDir(const QString &path, const QString &what)
{
    if (path.isEmpty())
        return fail(ErrorCode::InvalidArgument, QStringLiteral("empty directory path"), what);
    if (!QDir().mkpath(path)) {
        return fail(ErrorCode::IoFailure, QStringLiteral("cannot create directory"),
                    what + QStringLiteral(" ") + path);
    }
    return applyMode(path, 0700, what, /*requireDirectory=*/true);
}

Status Paths::verifyPrivateFile(const QString &path, const QString &what)
{
    const QFileInfo info(path);
    if (info.isSymLink()) {
        return fail(ErrorCode::IoFailure, QStringLiteral("refusing to read symbolic link"),
                    what + QStringLiteral(" ") + path);
    }
    if (!info.isFile()) {
        return fail(ErrorCode::NotFound, QStringLiteral("file does not exist"),
                    what + QStringLiteral(" ") + path);
    }
    const QFile::Permissions perms = info.permissions();
    if (perms.testFlag(QFile::WriteGroup) || perms.testFlag(QFile::WriteOther)) {
        return fail(ErrorCode::PermissionDenied, QStringLiteral("file is writable by group or other"),
                    what + QStringLiteral(" ") + path);
    }
    return okStatus();
}

Status Paths::writePrivateFile(const QString &path, const QByteArray &content, const QString &what)
{
    const QFileInfo info(path);
    const QString dir = info.absolutePath();
    const Status dirStatus = ensurePrivateDir(dir, what);
    if (!dirStatus)
        return dirStatus;

    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return fail(ErrorCode::IoFailure, file.errorString(), what + QStringLiteral(" ") + path);
    }
    if (file.write(content) != content.size()) {
        return fail(ErrorCode::IoFailure, QStringLiteral("short write: ") + file.errorString(),
                    what + QStringLiteral(" ") + path);
    }
    if (!file.commit()) {
        return fail(ErrorCode::IoFailure, file.errorString(), what + QStringLiteral(" ") + path);
    }
    return applyMode(path, 0600, what, /*requireDirectory=*/false);
}

} // namespace ww::core