// Wulfwall — SSH host key identity.
// SPDX-License-Identifier: MIT
#include "transport/HostKey.h"

#include "transport/ProcessRunner.h"

#include <QRegularExpression>

namespace ww::transport {
namespace {

const QString kContext = QStringLiteral("host key");

/// Key types in the order we prefer them: an Ed25519 key is short, modern and what
/// every current OpenSSH ships. Anything else is accepted only if nothing better is
/// advertised.
int preference(const QString &keyType)
{
    if (keyType == QLatin1String("ssh-ed25519"))
        return 0;
    if (keyType.startsWith(QLatin1String("ecdsa-sha2-")))
        return 1;
    if (keyType.startsWith(QLatin1String("rsa-sha2-")) || keyType == QLatin1String("ssh-rsa"))
        return 2;
    return 3;
}

} // namespace

QString knownHostsName(const QString &host, quint16 port)
{
    const bool defaultPort = port == 0 || port == 22;
    const QString bare = host.trimmed();
    if (defaultPort)
        return bare;
    return QStringLiteral("[%1]:%2").arg(bare).arg(port);
}

QString HostKey::knownHostsLine() const
{
    return QStringLiteral("%1 %2 %3").arg(host, keyType, base64Key);
}

core::Result<QStringList> HostKeyScanner::scan(const QString &host, quint16 port, int timeoutMs)
{
    if (host.trimmed().isEmpty())
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("the node has no address to scan"), kContext);
    const QStringList arguments{QStringLiteral("-T"), QString::number(std::max(1, timeoutMs / 1000)),
                                QStringLiteral("-p"), QString::number(port == 0 ? 22 : port),
                                QStringLiteral("--"), host.trimmed()};
    auto result = ProcessRunner::run(QStringLiteral("ssh-keyscan"), arguments,
                                     {timeoutMs, 256 * 1024});
    if (!result)
        return core::fail(result.error().code(), result.error().message(), kContext);
    if (result->timedOut)
        return core::fail(core::ErrorCode::Timeout,
                          QStringLiteral("ssh-keyscan %1 timed out").arg(host), kContext);
    // ssh-keyscan exits non-zero when it reached *some* hosts but not all, so the
    // output is what decides, not the exit code.
    const QString output = result->outputText();
    if (output.trimmed().isEmpty()) {
        const QString message = result->errorText().trimmed();
        const QString hint = message.contains(QStringLiteral("Connection closed"))
            ? QStringLiteral(" (a server running OpenSSH 9.8 or newer drops connections that "
                             "do not authenticate — PerSourcePenalties — so wait a few seconds "
                             "and retry)")
            : QString();
        return core::fail(core::ErrorCode::TransportFailure,
                          QStringLiteral("%1 did not offer a host key: %2%3")
                              .arg(host, message.left(200), hint),
                          kContext);
    }
    return output.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
}

core::Result<QList<HostKey>> HostKeyScanner::parse(const QString &scanOutput, const QString &host,
                                                   quint16 port)
{
    QList<HostKey> keys;
    const QString name = knownHostsName(host, port);
    const QRegularExpression whitespace(QStringLiteral("\\s+"));
    for (const QString &line : scanOutput.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
        const QString trimmed = line.trimmed();
        if (trimmed.isEmpty() || trimmed.startsWith(QLatin1Char('#')))
            continue;
        const QStringList parts = trimmed.split(whitespace, Qt::SkipEmptyParts);
        if (parts.size() < 3)
            continue;
        HostKey key;
        key.host = name;
        key.keyType = parts.at(1);
        key.base64Key = parts.at(2);
        if (auto print = fingerprint(key.keyType, key.base64Key); print)
            key.fingerprint = *print;
        else
            continue;
        keys.append(key);
    }
    if (keys.isEmpty())
        return core::fail(core::ErrorCode::ParseFailure,
                          QStringLiteral("no usable host key in the scan of %1").arg(host),
                          kContext);
    return keys;
}

core::Result<QString> HostKeyScanner::fingerprint(const QString &keyType, const QString &base64Key)
{
    if (keyType.isEmpty() || base64Key.isEmpty())
        return core::fail(core::ErrorCode::InvalidArgument,
                          QStringLiteral("a host key needs a type and a key"), kContext);
    // ssh-keygen computes the fingerprint so the string is byte-identical to what an
    // operator sees with "ssh-keygen -lf". The key goes in on stdin, never in argv.
    const QByteArray input = QStringLiteral("%1 %2\n").arg(keyType, base64Key).toUtf8();
    auto result = ProcessRunner::runWithInput(QStringLiteral("ssh-keygen"),
                                              {QStringLiteral("-lf"), QStringLiteral("-"),
                                               QStringLiteral("-E"), QStringLiteral("sha256")},
                                              input, {5000, 16 * 1024});
    if (!result)
        return core::fail(result.error().code(), result.error().message(), kContext);
    if (!result->succeeded()) {
        return core::fail(core::ErrorCode::ParseFailure,
                          QStringLiteral("ssh-keygen cannot fingerprint a %1 key").arg(keyType),
                          kContext);
    }
    const QString text = result->outputText();
    const QRegularExpression pattern(QStringLiteral("(SHA256:[A-Za-z0-9+/=]+)"));
    const auto match = pattern.match(text);
    if (!match.hasMatch())
        return core::fail(core::ErrorCode::ParseFailure,
                          QStringLiteral("no SHA256 fingerprint in ssh-keygen output"),
                          kContext);
    return match.captured(1);
}

core::Result<HostKey> HostKeyScanner::choose(const QList<HostKey> &keys)
{
    if (keys.isEmpty())
        return core::fail(core::ErrorCode::NotFound,
                          QStringLiteral("the host advertised no host key"), kContext);
    HostKey best = keys.first();
    for (const HostKey &key : keys) {
        if (preference(key.keyType) < preference(best.keyType))
            best = key;
    }
    return best;
}

} // namespace ww::transport
