// Wulfwall — reversible editing operations.
//
// Every mutation that an operator can perform on the draft is expressed as a
// command with an explicit inverse. The GUI maps these onto a QUndoStack, the
// TUI uses them directly, and the tests use them to prove that an edit survives
// undo/redo without touching the database in an inconsistent way.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"

#include <QObject>
#include <QString>

#include <memory>
#include <vector>

namespace ww::application {

class ICommand {
public:
    virtual ~ICommand() = default;

    /// Short, imperative description shown in menu items ("Add rule").
    [[nodiscard]] virtual QString text() const = 0;

    /// Perform the operation. Must be a no-op error (not a crash) when the
    /// precondition no longer holds.
    [[nodiscard]] virtual core::Status redo() = 0;

    /// Restore the previous state exactly.
    [[nodiscard]] virtual core::Status undo() = 0;

    /// Cheap pre-flight check run before the command is pushed onto a stack, so
    /// that a rejected edit never pollutes the undo history.
    [[nodiscard]] virtual core::Status validate() const { return core::okStatus(); }
};

/// Bounded undo/redo stack of commands.
class CommandStack : public QObject {
    Q_OBJECT

public:
    explicit CommandStack(int limit = 200, QObject *parent = nullptr);

    /// Validate, execute and push. On failure nothing is recorded.
    [[nodiscard]] core::Status execute(std::unique_ptr<ICommand> command);

    [[nodiscard]] bool canUndo() const { return !m_undo.empty(); }
    [[nodiscard]] bool canRedo() const { return !m_redo.empty(); }
    [[nodiscard]] QString undoText() const;
    [[nodiscard]] QString redoText() const;
    [[nodiscard]] int undoDepth() const { return static_cast<int>(m_undo.size()); }
    [[nodiscard]] int redoDepth() const { return static_cast<int>(m_redo.size()); }

    /// Undo the most recent command. Returns an error when it cannot be undone.
    [[nodiscard]] core::Status undo();
    [[nodiscard]] core::Status redo();

    /// Drop all history, e.g. after the database was replaced.
    void clear();
    void setLimit(int limit);

signals:
    void changed();
    /// Emitted when a command failed during undo/redo, so the UI can refresh
    /// from the database instead of trusting stale model state.
    void failure(const ww::core::Error &error);

private:
    std::vector<std::unique_ptr<ICommand>> m_undo;
    std::vector<std::unique_ptr<ICommand>> m_redo;
    int m_limit{200};
};

} // namespace ww::application
