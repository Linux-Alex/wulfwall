// Wulfwall — the local command channel.
// SPDX-License-Identifier: MIT
#include "transport/LocalChannel.h"

#include "core/Logging.h"
#include "core/Paths.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>

namespace ww::transport {
namespace {

const QString kContext = QStringLiteral("local channel");

} // namespace

core::Result<ProcessResult> LocalChannel::run(const QString &program,
                                              const QStringList &arguments,
                                              const ProcessRunner::Limits &limits,
                                              bool privileged) const
{
    // `privileged` is a request, not a demand: on this machine there is no agent to
    // escalate through, so the command simply runs with the privileges Wulfwall
    // itself has. Discovery then records "not readable without privileges" instead of
    // pretending the data is empty, which is the honest answer.
    Q_UNUSED(privileged);
    return ProcessRunner::run(program, arguments, limits);
}

core::Result<ProcessResult> LocalChannel::runWithInput(const QString &program,
                                                      const QStringList &arguments,
                                                      const QByteArray &input,
                                                      const ProcessRunner::Limits &limits,
                                                      bool privileged) const
{
    Q_UNUSED(privileged);
    return ProcessRunner::runWithInput(program, arguments, input, limits);
}

core::Result<QString> LocalChannel::readTextFile(const QString &path, qint64 maxBytes,
                                                 bool privileged) const
{
    Q_UNUSED(privileged);
    const QFileInfo info(path);
    if (!info.isFile())
        return core::fail(core::ErrorCode::NotFound,
                          QStringLiteral("%1 is not a readable file").arg(path), kContext);
    if (info.size() > maxBytes)
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("%1 is larger than %2 bytes").arg(path).arg(maxBytes),
                          kContext);
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly))
        return core::fail(core::ErrorCode::PermissionDenied,
                          QStringLiteral("cannot read %1: %2").arg(path, file.errorString()),
                          kContext);
    return QString::fromUtf8(file.readAll());
}

core::Status LocalChannel::writeFile(const QString &path, const QByteArray &content, int mode,
                                     bool privileged) const
{
    Q_UNUSED(mode);
    if (privileged) {
        return core::fail(core::ErrorCode::PermissionDenied,
                          QStringLiteral("writing %1 needs root on the local node").arg(path),
                          kContext);
    }
    return core::Paths::writePrivateFile(path, content, QStringLiteral("channel write"));
}

core::Result<Channel::PathKind> LocalChannel::pathKind(const QString &path, bool privileged) const
{
    Q_UNUSED(privileged);
    const QFileInfo info(path);
    if (info.isDir())
        return PathKind::Directory;
    if (info.isFile())
        return PathKind::File;
    return PathKind::Missing;
}

core::Result<QStringList> LocalChannel::listFiles(const QString &path, bool privileged) const
{
    Q_UNUSED(privileged);
    const QDir dir(path);
    if (!dir.exists()) {
        return core::fail(core::ErrorCode::NotFound,
                          QStringLiteral("%1 is not a directory").arg(path), kContext);
    }
    return dir.entryList(QDir::Files | QDir::NoDotAndDotDot, QDir::Name);
}

bool LocalChannel::hasTool(const QString &name) const
{
    return ProcessRunner::executableExists(name);
}

std::shared_ptr<Channel> localChannel()
{
    return std::make_shared<LocalChannel>();
}

} // namespace ww::transport
