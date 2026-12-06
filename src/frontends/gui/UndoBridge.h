// Wulfwall — QUndoStack bridge.
//
// The core exposes commands with explicit do/undo; Qt's QUndoStack provides the
// menu wiring, action enablement and history view. This adapter is the only place
// where the two meet, so the core stays free of Qt Gui.
// SPDX-License-Identifier: MIT
#pragma once

#include "application/Command.h"
#include "core/Error.h"

#include <QObject>
#include <QUndoStack>

#include <memory>

namespace ww::gui {

/// Anything that can execute a core command (models, pages).
class CommandSink {
public:
    virtual ~CommandSink() = default;
    /// Returns false when the command was rejected; the error was already emitted.
    virtual bool execute(std::unique_ptr<application::ICommand> command) = 0;
};

class UndoBridge : public QObject, public CommandSink {
    Q_OBJECT

public:
    explicit UndoBridge(QObject *parent = nullptr);

    [[nodiscard]] QUndoStack *stack() const { return m_stack; }
    bool execute(std::unique_ptr<application::ICommand> command) override;

    void clear();

signals:
    void commandFailed(const ww::core::Error &error);
    void commandApplied();

private:
    QUndoStack *m_stack{nullptr};
    bool m_suppressFailure{false};
};

} // namespace ww::gui
