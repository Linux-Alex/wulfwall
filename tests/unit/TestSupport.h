// Wulfwall — shared test helpers.
// SPDX-License-Identifier: MIT
#pragma once

#include "application/Workspace.h"
#include "core/Paths.h"

#include <QDir>
#include <QString>
#include <QTemporaryDir>

#include <memory>

namespace ww::test {

/// A temporary workspace database that is removed with the fixture.
class TempWorkspace {
public:
    explicit TempWorkspace(bool seed = true)
    {
        // A private data directory keeps every test away from the real database.
        m_dataDir = std::make_unique<QTemporaryDir>(QDir::tempPath()
                                                    + QStringLiteral("/wulfwall-test-XXXXXX"));
        qputenv("WULFWALL_DATA_DIR", m_dataDir->path().toUtf8());
        application::Workspace::Options options;
        options.databasePath = path();
        options.actor = QStringLiteral("test");
        options.seedDemoData = seed;
        auto workspace = application::Workspace::open(options);
        m_workspace = workspace ? std::move(*workspace) : nullptr;
        m_error = workspace ? core::Error{} : workspace.error();
    }

    [[nodiscard]] QString path() const
    {
        return m_dataDir->path() + QStringLiteral("/test.wwdb");
    }
    [[nodiscard]] application::Workspace *workspace() const { return m_workspace.get(); }
    [[nodiscard]] const core::Error &error() const { return m_error; }
    [[nodiscard]] bool isValid() const { return m_workspace != nullptr; }

private:
    std::unique_ptr<QTemporaryDir> m_dataDir;
    std::unique_ptr<application::Workspace> m_workspace;
    core::Error m_error;
};

} // namespace ww::test
