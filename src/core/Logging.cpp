// Wulfwall — structured logging.
// SPDX-License-Identifier: MIT
#include "core/Logging.h"

#include <QCoreApplication>
#include <QJsonObject>
#include <QMutexLocker>

#include <atomic>
#include <cstdio>

Q_LOGGING_CATEGORY(lcCore, "ww.core")
Q_LOGGING_CATEGORY(lcDb, "ww.db")
Q_LOGGING_CATEGORY(lcDomain, "ww.domain")
Q_LOGGING_CATEGORY(lcDiscovery, "ww.discovery")
Q_LOGGING_CATEGORY(lcValidation, "ww.validation")
Q_LOGGING_CATEGORY(lcCompiler, "ww.compiler")
Q_LOGGING_CATEGORY(lcDeployment, "ww.deployment")
Q_LOGGING_CATEGORY(lcTransport, "ww.transport")
Q_LOGGING_CATEGORY(lcGui, "ww.gui")
Q_LOGGING_CATEGORY(lcAudit, "ww.audit")

namespace ww::core {
namespace {

std::atomic<LogBus *> g_bus{nullptr};
QtMessageHandler g_previousHandler = nullptr;

QString categoryLabel(const char *category)
{
    if (category == nullptr || *category == '\0')
        return QStringLiteral("default");
    return QString::fromLatin1(category);
}

} // namespace

QString LogEntry::levelName() const
{
    switch (level) {
    case QtDebugMsg: return QStringLiteral("debug");
    case QtInfoMsg: return QStringLiteral("info");
    case QtWarningMsg: return QStringLiteral("warning");
    case QtCriticalMsg: return QStringLiteral("critical");
    case QtFatalMsg: return QStringLiteral("fatal");
    }
    return QStringLiteral("info");
}

QString LogEntry::toJsonLine() const
{
    const QJsonObject obj{
        {QStringLiteral("ts"), timestamp.toUTC().toString(Qt::ISODateWithMs)},
        {QStringLiteral("level"), levelName()},
        {QStringLiteral("category"), category},
        {QStringLiteral("message"), message},
    };
    return QString::fromUtf8(QJsonDocument(obj).toJson(QJsonDocument::Compact));
}

QString LogEntry::toString() const
{
    return QStringLiteral("%1 %2 [%3] %4")
        .arg(timestamp.toString(QStringLiteral("HH:mm:ss.zzz")),
             levelName().leftJustified(8),
             category,
             message);
}

void LogBus::setInstance(LogBus *bus)
{
    g_bus.store(bus, std::memory_order_release);
}

LogBus *LogBus::instance()
{
    return g_bus.load(std::memory_order_acquire);
}

LogBus::LogBus(std::size_t capacity, QObject *parent)
    : QObject(parent), m_capacity(capacity == 0 ? 1 : capacity)
{
    qRegisterMetaType<ww::core::LogEntry>();
}

LogBus::~LogBus()
{
    // Detach the process-wide pointer if it still refers to this object, so a
    // late log message never dereferences freed memory.
    LogBus *expected = this;
    g_bus.compare_exchange_strong(expected, nullptr);
}

void LogBus::append(const LogEntry &entry)
{
    {
        const QMutexLocker lock(&m_mutex);
        if (static_cast<int>(entry.level) < static_cast<int>(m_minimum))
            return;
        m_entries.push_back(entry);
        while (m_entries.size() > m_capacity)
            m_entries.pop_front();
    }
    emit entryLogged(entry);
}

QVector<LogEntry> LogBus::entries() const
{
    const QMutexLocker lock(&m_mutex);
    QVector<LogEntry> out;
    out.reserve(static_cast<qsizetype>(m_entries.size()));
    for (const LogEntry &entry : m_entries)
        out.append(entry);
    return out;
}

void LogBus::clear()
{
    const QMutexLocker lock(&m_mutex);
    m_entries.clear();
}

void LogBus::setMinimumLevel(QtMsgType level)
{
    const QMutexLocker lock(&m_mutex);
    m_minimum = level;
}

namespace {

void wulfwallMessageHandler(QtMsgType type, const QMessageLogContext &context, const QString &message)
{
    const LogEntry entry{
        QDateTime::currentDateTime(),
        categoryLabel(context.category),
        type,
        message,
    };

    if (LogBus *bus = LogBus::instance())
        bus->append(entry);

    if (g_previousHandler != nullptr) {
        g_previousHandler(type, context, message);
        return;
    }
    const QByteArray line = entry.toString().toUtf8() + '\n';
    std::fwrite(line.constData(), 1, static_cast<std::size_t>(line.size()), stderr);
    std::fflush(stderr);
}

} // namespace

bool installLogging()
{
    if (g_previousHandler != nullptr)
        return false;
    g_previousHandler = qInstallMessageHandler(wulfwallMessageHandler);
    return true;
}

} // namespace ww::core
