// Wulfwall — the target command channel.
//
// Discovery, deployment and the deploy helpers all need to run commands on a
// *target*, which is either this machine or a remote host reached over SSH. The
// channel is that difference, and nothing above it may care which one it has: a
// parser that reads `ip -j addr` output must not know whether the bytes came from
// a local process or from ssh.
//
// Channels are read-mostly: run(), readTextFile() and writeFile(). Anything that
// needs a shell goes through explicit quoting in one place (see ShellQuote).
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"
#include "transport/ProcessRunner.h"

#include <QByteArray>
#include <QString>
#include <QStringList>

#include <memory>

namespace ww::transport {

class Channel {
public:
    virtual ~Channel();

    /// Run a program on the target. Arguments are passed as a vector; an SSH
    /// channel quotes them for the remote shell, a local one never sees a shell.
    [[nodiscard]] virtual core::Result<ProcessResult> run(const QString &program,
                                                          const QStringList &arguments,
                                                          const ProcessRunner::Limits &limits,
                                                          bool privileged) const = 0;

    /// Convenience overload: unprivileged, default limits.
    [[nodiscard]] core::Result<ProcessResult> run(const QString &program,
                                                  const QStringList &arguments) const;

    /// Run a program and feed its standard input.
    [[nodiscard]] virtual core::Result<ProcessResult> runWithInput(
        const QString &program, const QStringList &arguments, const QByteArray &input,
        const ProcessRunner::Limits &limits, bool privileged) const = 0;

    /// Read a small text file from the target. Refuses anything larger than maxBytes
    /// rather than pulling a multi-megabyte blob into memory.
    [[nodiscard]] virtual core::Result<QString> readTextFile(const QString &path,
                                                             qint64 maxBytes,
                                                             bool privileged) const = 0;

    /// Write a file on the target with an explicit mode. Used for persisted
    /// rulesets; the content is written atomically where the target allows.
    [[nodiscard]] virtual core::Status writeFile(const QString &path, const QByteArray &content,
                                                 int mode, bool privileged) const = 0;

    /// What a path on the target is.
    enum class PathKind { Missing, File, Directory };

    [[nodiscard]] virtual core::Result<PathKind> pathKind(const QString &path,
                                                          bool privileged) const = 0;
    /// File names directly inside a directory on the target, sorted. Subdirectories
    /// are not included: every caller wants configuration files.
    [[nodiscard]] virtual core::Result<QStringList> listFiles(const QString &path,
                                                              bool privileged) const = 0;
    /// True when the tool is installed on the target. Asked on the target, not here:
    /// a local PATH says nothing about a remote host.
    [[nodiscard]] virtual bool hasTool(const QString &name) const = 0;

    /// True for inode paths that need the target's shell (SSH) rather than a local
    /// process. Kept for messages and for the few places that must know.
    [[nodiscard]] virtual bool isRemote() const = 0;
    /// "local" or "ssh://user@host:port".
    [[nodiscard]] virtual QString describe() const = 0;
};

/// This machine.
[[nodiscard]] std::shared_ptr<Channel> localChannel();

/// POSIX shell quoting. Every argument that crosses an SSH boundary goes through
/// this, so a hostile object name cannot become a second command.
[[nodiscard]] QString shellQuote(const QString &argument);
[[nodiscard]] QString shellQuoteCommand(const QStringList &words);

} // namespace ww::transport
