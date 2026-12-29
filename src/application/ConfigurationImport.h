// Wulfwall — load a configuration document of the shape "export" writes.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"

#include <QByteArray>
#include <QString>
#include <QStringList>

namespace ww::application {

class Workspace;

/// Serialize the same workspace configuration for the desktop and CLI.
[[nodiscard]] core::Result<QByteArray> exportConfiguration(Workspace &workspace);

/// What an import added. Empty lists mean the document had nothing of that kind.
struct ImportSummary {
    int objects{0};
    int policies{0};
    int rules{0};
    QStringList ignored;

    [[nodiscard]] QString summaryLine() const;
};

/// Applies a "wulfwall-configuration" JSON document in one transaction.
///
/// Two rules keep it honest: nothing is written unless the whole document parses
/// and validates, and nothing is ever overwritten -- a name that already exists is
/// a refusal, not a merge, because a silent merge is how two different objects end
/// up sharing one set of rules.
class ConfigurationImport {
public:
    explicit ConfigurationImport(Workspace &workspace) : m_workspace(workspace) {}

    [[nodiscard]] core::Result<ImportSummary> run(const QByteArray &json, bool dryRun);

private:
    Workspace &m_workspace;
};

} // namespace ww::application
