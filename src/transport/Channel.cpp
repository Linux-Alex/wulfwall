// Wulfwall — the target command channel.
// SPDX-License-Identifier: MIT
#include "transport/Channel.h"

#include "transport/LocalChannel.h"

namespace ww::transport {

Channel::~Channel() = default;

core::Result<ProcessResult> Channel::run(const QString &program,
                                        const QStringList &arguments) const
{
    return run(program, arguments, ProcessRunner::Limits{}, /*privileged=*/false);
}

QString shellQuote(const QString &argument)
{
    if (argument.isEmpty())
        return QStringLiteral("''");
    // Single quotes make the remote shell take everything literally; an embedded
    // quote is closed, escaped and reopened.
    QString quoted = argument;
    quoted.replace(QLatin1String("'"), QLatin1String("'\\''"));
    return QLatin1Char('\'') + quoted + QLatin1Char('\'');
}

QString shellQuoteCommand(const QStringList &words)
{
    QStringList quoted;
    quoted.reserve(words.size());
    for (const QString &word : words)
        quoted.append(shellQuote(word));
    return quoted.join(QLatin1Char(' '));
}

} // namespace ww::transport
