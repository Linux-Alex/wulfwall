// Wulfwall — bounded, shell-free command execution.
// SPDX-License-Identifier: MIT
#include "transport/ProcessRunner.h"

#include "core/Logging.h"

#include <QElapsedTimer>
#include <QFileInfo>
#include <QProcess>
#include <QStandardPaths>

#include <algorithm>

namespace ww::transport {

QString ProcessRunner::findExecutable(const QString &name)
{
    if (name.contains(QLatin1Char('/')))
        return QFileInfo(name).isExecutable() ? name : QString();
    return QStandardPaths::findExecutable(name);
}

bool ProcessRunner::executableExists(const QString &name)
{
    return !findExecutable(name).isEmpty();
}

core::Result<ProcessResult> ProcessRunner::run(const QString &program, const QStringList &arguments)
{
    return run(program, arguments, Limits{});
}

core::Result<ProcessResult> ProcessRunner::run(const QString &program, const QStringList &arguments,
                                               const Limits &limits)
{
    const QString executable = findExecutable(program);
    if (executable.isEmpty()) {
        return core::fail(core::ErrorCode::NotFound,
                          QStringLiteral("executable not found: %1").arg(program),
                          QStringLiteral("process runner"));
    }

    QProcess process;
    process.setProgram(executable);
    process.setArguments(arguments);
    process.setProcessChannelMode(QProcess::SeparateChannels);
    // Never inherit a shell; the program is executed directly.
    process.setStandardInputFile(QProcess::nullDevice());

    QElapsedTimer timer;
    timer.start();

    process.start();
    if (!process.waitForStarted(limits.timeoutMs)) {
        return core::fail(core::ErrorCode::TransportFailure,
                          QStringLiteral("cannot start %1: %2").arg(program, process.errorString()));
    }

    ProcessResult result;
    const int timeout = std::max(1000, limits.timeoutMs);
    if (!process.waitForFinished(timeout)) {
        result.timedOut = true;
        process.kill();
        process.waitForFinished(2000);
        result.exitCode = -1;
        qCWarning(lcTransport) << "command timed out:" << program << arguments;
        return result;
    }

    result.exitCode = process.exitStatus() == QProcess::NormalExit ? process.exitCode() : -1;
    result.standardOutput = process.readAllStandardOutput();
    result.standardError = process.readAllStandardError();
    if (result.standardOutput.size() > limits.maxOutputBytes) {
        result.standardOutput.truncate(limits.maxOutputBytes);
        result.truncated = true;
    }
    if (result.standardError.size() > limits.maxOutputBytes) {
        result.standardError.truncate(limits.maxOutputBytes);
        result.truncated = true;
    }
    result.durationMs = timer.elapsed();
    qCDebug(lcTransport) << "ran" << program << arguments << "exit" << result.exitCode
                         << "in" << result.durationMs << "ms";
    return result;
}

} // namespace ww::transport
