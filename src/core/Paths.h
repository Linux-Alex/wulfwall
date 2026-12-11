// Wulfwall — filesystem locations and private-directory handling.
//
// Everything Wulfwall writes lives under an XDG location that we create with
// mode 0700. Nothing is written to a world-writable directory, and nothing
// sensitive is placed in a predictable /tmp path.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"

#include <QString>

namespace ww::core {

class Paths {
public:
    /// ~/.local/share/wulfwall (override with WULFWALL_DATA_DIR for tests).
    [[nodiscard]] static QString dataDir();
    /// ~/.config/wulfwall
    [[nodiscard]] static QString configDir();
    /// ~/.cache/wulfwall
    [[nodiscard]] static QString cacheDir();
    /// ~/.local/state/wulfwall (logs, audit trail, artifacts). Honours
    /// WULFWALL_STATE_DIR, and follows WULFWALL_DATA_DIR when set so a temporary
    /// workspace keeps its artifacts with it.
    [[nodiscard]] static QString stateDir();

    /// Default configuration database.
    [[nodiscard]] static QString defaultDatabasePath();
    /// Default QSettings file for UI state.
    [[nodiscard]] static QString settingsPath();
    /// Directory holding structured log files.
    [[nodiscard]] static QString logDir();
    /// Directory holding deployment backups and generated candidates.
    [[nodiscard]] static QString artifactsDir();
    /// Directory holding per-node SSH identity files and pinned known_hosts (0700).
    [[nodiscard]] static QString sshDir();

    /// Create a directory (and parents) with owner-only permissions. Fails when
    /// an existing path is not a directory, is a symlink, or cannot be chmodded.
    [[nodiscard]] static Status ensurePrivateDir(const QString &path, const QString &what);

    /// Create a private file (mode 0600) containing content, using an atomic
    /// temporary-then-rename sequence in the destination directory.
    [[nodiscard]] static Status writePrivateFile(const QString &path,
                                                 const QByteArray &content,
                                                 const QString &what);

    /// Verify an existing regular file is not a symlink and is not group/other
    /// writable. Used before reading backups and imported archives.
    [[nodiscard]] static Status verifyPrivateFile(const QString &path, const QString &what);
};

} // namespace ww::core