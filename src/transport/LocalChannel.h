// Wulfwall — the local command channel.
//
// This machine, executed directly: no shell, no quoting, no privileges to raise.
// It exists so discovery and deployment can be written once against Channel.
// SPDX-License-Identifier: MIT
#pragma once

#include "transport/Channel.h"

namespace ww::transport {

class LocalChannel final : public Channel {
public:
    [[nodiscard]] core::Result<ProcessResult> run(const QString &program,
                                                  const QStringList &arguments,
                                                  const ProcessRunner::Limits &limits,
                                                  bool privileged) const override;
    [[nodiscard]] core::Result<ProcessResult> runWithInput(const QString &program,
                                                           const QStringList &arguments,
                                                           const QByteArray &input,
                                                           const ProcessRunner::Limits &limits,
                                                           bool privileged) const override;
    [[nodiscard]] core::Result<QString> readTextFile(const QString &path, qint64 maxBytes,
                                                     bool privileged) const override;
    [[nodiscard]] core::Status writeFile(const QString &path, const QByteArray &content,
                                         int mode, bool privileged) const override;
    [[nodiscard]] core::Result<PathKind> pathKind(const QString &path,
                                                  bool privileged) const override;
    [[nodiscard]] core::Result<QStringList> listFiles(const QString &path,
                                                      bool privileged) const override;
    [[nodiscard]] bool hasTool(const QString &name) const override;
    [[nodiscard]] bool isRemote() const override { return false; }
    [[nodiscard]] QString describe() const override { return QStringLiteral("local"); }
};

} // namespace ww::transport
