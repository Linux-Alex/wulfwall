// Wulfwall — reversible editing operations.
// SPDX-License-Identifier: MIT
#include "application/Command.h"

#include <algorithm>

namespace ww::application {

CommandStack::CommandStack(int limit, QObject *parent) : QObject(parent), m_limit(std::max(1, limit))
{
}

core::Status CommandStack::execute(std::unique_ptr<ICommand> command)
{
    if (command == nullptr)
        return core::fail(core::ErrorCode::InvalidArgument, QStringLiteral("empty command"));
    if (const auto status = command->validate(); !status)
        return status;
    if (const auto status = command->redo(); !status)
        return status;

    m_redo.clear();
    m_undo.push_back(std::move(command));
    while (static_cast<int>(m_undo.size()) > m_limit)
        m_undo.erase(m_undo.begin());
    emit changed();
    return core::okStatus();
}

QString CommandStack::undoText() const
{
    if (m_undo.empty())
        return {};
    return m_undo.back()->text();
}

QString CommandStack::redoText() const
{
    if (m_redo.empty())
        return {};
    return m_redo.back()->text();
}

core::Status CommandStack::undo()
{
    if (m_undo.empty())
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("nothing to undo"));
    std::unique_ptr<ICommand> command = std::move(m_undo.back());
    m_undo.pop_back();
    const auto status = command->undo();
    if (!status) {
        // Put the command back so the operator can retry after fixing the cause.
        m_undo.push_back(std::move(command));
        emit failure(status.error());
        emit changed();
        return status;
    }
    m_redo.push_back(std::move(command));
    emit changed();
    return core::okStatus();
}

core::Status CommandStack::redo()
{
    if (m_redo.empty())
        return core::fail(core::ErrorCode::NotFound, QStringLiteral("nothing to redo"));
    std::unique_ptr<ICommand> command = std::move(m_redo.back());
    m_redo.pop_back();
    const auto status = command->redo();
    if (!status) {
        m_redo.push_back(std::move(command));
        emit failure(status.error());
        emit changed();
        return status;
    }
    m_undo.push_back(std::move(command));
    emit changed();
    return core::okStatus();
}

void CommandStack::clear()
{
    m_undo.clear();
    m_redo.clear();
    emit changed();
}

void CommandStack::setLimit(int limit)
{
    m_limit = std::max(1, limit);
    while (static_cast<int>(m_undo.size()) > m_limit)
        m_undo.erase(m_undo.begin());
    emit changed();
}

} // namespace ww::application
