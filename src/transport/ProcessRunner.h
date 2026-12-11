// Wulfwall — bounded, shell-free command execution.
//
// Discovery and deployment shell out to Linux tooling. Every invocation goes
// through this class so that arguments are passed as a vector (never a shell
// string), output is bounded, deadlines are enforced and nothing blocking ever
// runs on the GUI thread.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"

#include <QByteArray>
#include <QString>
#include <QStringList>

namespace ww::transport {

struct ProcessResult {
    int exitCode{-1};
    QByteArray standardOutput;
    QByteArray standardError;
    bool timedOut{false};
    bool truncated{false};
    qint64 durationMs{0};

    [[nodiscard]] bool succeeded() const { return exitCode == 0 && !timedOut; }
    [[nodiscard]] QString outputText() const { return QString::fromUtf8(standardOutput); }
    [[nodiscard]] QString errorText() const { return QString::fromUtf8(standardError); }
};

class ProcessRunner {
public:
    struct Limits {
        int timeoutMs{8000};
        /// Maximum bytes retained per stream; the rest is discarded and flagged.
        int maxOutputBytes{4 * 1024 * 1024};
    };

    /// Run a program with an explicit argument list. There is no shell, so no
    /// argument can be reinterpreted as a command.
    [[nodiscard]] static core::Result<ProcessResult> run(const QString &program,
                                                         const QStringList &arguments,
                                                         const Limits &limits);

    /// Convenience overload with default limits.
    [[nodiscard]] static core::Result<ProcessResult> run(const QString &program,
                                                         const QStringList &arguments);

    /// Run a program with a fixed standard input, used to stream a file into a
    /// remote helper without ever putting the content on a command line.
    [[nodiscard]] static core::Result<ProcessResult> runWithInput(const QString &program,
                                                                  const QStringList &arguments,
                                                                  const QByteArray &input,
                                                                  const Limits &limits);

    /// Locate an executable on PATH without running it.
    [[nodiscard]] static QString findExecutable(const QString &name);
    [[nodiscard]] static bool executableExists(const QString &name);

private:
    /// Shared body of run() and runWithInput(); `input` is null when the child gets
    /// the null device instead.
    [[nodiscard]] static core::Result<ProcessResult> runImpl(const QString &program,
                                                             const QStringList &arguments,
                                                             const Limits &limits,
                                                             const QByteArray *input);
};

} // namespace ww::transport
