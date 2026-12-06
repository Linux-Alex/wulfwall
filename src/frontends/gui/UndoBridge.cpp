// Wulfwall — QUndoStack bridge.
// SPDX-License-Identifier: MIT
#include "UndoBridge.h"

#include <QUndoCommand>

namespace ww::gui {
namespace {

class CommandAdapter : public QUndoCommand {
public:
    CommandAdapter(std::unique_ptr<application::ICommand> command, UndoBridge *bridge)
        : m_command(std::move(command)), m_bridge(bridge)
    {
        setText(m_command->text());
    }

    void redo() override
    {
        const auto status = m_command->redo();
        if (!status) {
            m_lastError = status.error();
            m_failed = true;
        }
    }

    void undo() override
    {
        const auto status = m_command->undo();
        if (!status) {
            m_lastError = status.error();
            m_failed = true;
        }
    }

    [[nodiscard]] bool failed() const { return m_failed; }
    [[nodiscard]] const core::Error &lastError() const { return m_lastError; }

private:
    std::unique_ptr<application::ICommand> m_command;
    UndoBridge *m_bridge;
    bool m_failed{false};
    core::Error m_lastError;
};

} // namespace

UndoBridge::UndoBridge(QObject *parent) : QObject(parent), m_stack(new QUndoStack(this))
{
    m_stack->setUndoLimit(200);
}

bool UndoBridge::execute(std::unique_ptr<application::ICommand> command)
{
    if (command == nullptr)
        return false;
    if (const auto status = command->validate(); !status) {
        emit commandFailed(status.error());
        return false;
    }

    auto *adapter = new CommandAdapter(std::move(command), this);
    m_suppressFailure = true;
    m_stack->push(adapter); // QUndoStack::push() calls redo()
    m_suppressFailure = false;

    if (adapter->failed()) {
        // The command failed while being applied. Remove it from the history so
        // undo cannot replay a half-applied operation.
        const core::Error error = adapter->lastError();
        m_stack->undo();
        m_stack->endMacro();
        emit commandFailed(error);
        return false;
    }
    emit commandApplied();
    return true;
}

void UndoBridge::clear()
{
    m_stack->clear();
}

} // namespace ww::gui
