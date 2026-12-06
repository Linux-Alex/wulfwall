// Wulfwall — structured logging.
//
// Every subsystem logs through a QLoggingCategory so that operators and tests
// can enable exactly what they need ("ww.*.debug=true"). The LogBus is the
// process-wide diagnostics bus used to surface entries in the GUI activity log
// and the TUI log panel. It carries no policy, credential or configuration
// state: it is a bounded ring buffer plus a signal.
// SPDX-License-Identifier: MIT
#pragma once

#include <QDateTime>
#include <QLoggingCategory>
#include <QObject>
#include <QMutex>
#include <QString>
#include <QVector>
#include <Qt>

#include <deque>
#include <memory>

Q_DECLARE_LOGGING_CATEGORY(lcCore)
Q_DECLARE_LOGGING_CATEGORY(lcDb)
Q_DECLARE_LOGGING_CATEGORY(lcDomain)
Q_DECLARE_LOGGING_CATEGORY(lcDiscovery)
Q_DECLARE_LOGGING_CATEGORY(lcValidation)
Q_DECLARE_LOGGING_CATEGORY(lcCompiler)
Q_DECLARE_LOGGING_CATEGORY(lcDeployment)
Q_DECLARE_LOGGING_CATEGORY(lcTransport)
Q_DECLARE_LOGGING_CATEGORY(lcGui)
Q_DECLARE_LOGGING_CATEGORY(lcAudit)

namespace ww::core {

/// One structured log entry. Deliberately free of free-form pointers so that it
/// can be queued across threads and serialised to JSON.
struct LogEntry {
    QDateTime timestamp;
    QString category;
    QtMsgType level{QtInfoMsg};
    QString message;

    [[nodiscard]] QString levelName() const;
    [[nodiscard]] QString toJsonLine() const;
    [[nodiscard]] QString toString() const;
};

/// Install the Qt message handler that feeds the bus. Safe to call once from the
/// frontend's main(); returns false if a handler is already installed.
bool installLogging();

/// Ring buffer of recent log entries plus a notification signal. Created and
/// owned by the application object; the message handler only touches it while
/// it is alive.
class LogBus : public QObject {
    Q_OBJECT

public:
    explicit LogBus(std::size_t capacity = 4000, QObject *parent = nullptr);
    ~LogBus() override;

    /// Process-wide bus. Frontends that want GUI log delivery call setInstance()
    /// before installing the handler; the message handler degrades gracefully
    /// (stderr only) when no bus exists.
    static LogBus *instance();
    static void setInstance(LogBus *bus);

    void append(const LogEntry &entry);
    [[nodiscard]] QVector<LogEntry> entries() const;
    void clear();

    /// Levels below this are dropped by the bus. Defaults to QtInfoMsg.
    void setMinimumLevel(QtMsgType level);

signals:
    void entryLogged(const ww::core::LogEntry &entry);

private:
    mutable QMutex m_mutex;
    std::deque<LogEntry> m_entries;
    std::size_t m_capacity;
    QtMsgType m_minimum{QtInfoMsg};
};

} // namespace ww::core

Q_DECLARE_METATYPE(ww::core::LogEntry)
