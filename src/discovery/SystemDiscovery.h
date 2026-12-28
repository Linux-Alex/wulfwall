// Wulfwall — read-only discovery of a target system.
//
// Discovery never changes the target. It runs read-only tools through a command
// channel (this machine, or a remote host over SSH), records what it found, and
// classifies ownership so that Wulfwall can later deploy without touching rules it
// does not own. The parsers are the same for both, because the bytes are the same.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Error.h"
#include "core/Ids.h"
#include "domain/Discovery.h"
#include "transport/Channel.h"

#include <QFutureWatcher>
#include <QObject>

#include <atomic>
#include <functional>
#include <memory>

namespace ww::discovery {

struct ProxySource {
    QString software;
    QString name;
    QString path;
    QString container;
};

struct DiscoveryOptions {
    bool system{true};
    bool network{true};
    bool firewall{true};
    bool docker{true};
    bool vpn{true};
    bool proxies{true};
    bool services{true};
    QList<ProxySource> proxySources;
    QStringList wireGuardContainers;
    /// Per-command deadline. Discovery must never hang the caller.
    int timeoutMs{6000};
};

/// Synchronous collector. Call from a worker thread, never from the GUI thread.
class SystemDiscovery {
public:
    /// Collect from this machine.
    SystemDiscovery(core::Uuid nodeId, DiscoveryOptions options = DiscoveryOptions{});
    /// Collect from any target. The channel decides local versus remote.
    SystemDiscovery(core::Uuid nodeId, std::shared_ptr<const transport::Channel> channel,
                    DiscoveryOptions options = DiscoveryOptions{});

    [[nodiscard]] core::Status checkConnection() const;
    [[nodiscard]] domain::DiscoverySnapshot collect(const std::function<void(const QString &)> &progress = {});

    /// Cancel cooperatively; safe to call from another thread.
    void requestCancel() { m_cancelled->store(true); }
    [[nodiscard]] bool cancelled() const { return m_cancelled->load(); }
    /// "local" or "ssh://user@host:port"; used in warnings so a partial result says
    /// where it came from.
    [[nodiscard]] QString target() const;

private:
    void collectSystem(domain::DiscoverySnapshot &snapshot);
    void collectNetwork(domain::DiscoverySnapshot &snapshot);
    void collectFirewall(domain::DiscoverySnapshot &snapshot);
    void collectDocker(domain::DiscoverySnapshot &snapshot);
    void collectVpn(domain::DiscoverySnapshot &snapshot);
    void collectProxies(domain::DiscoverySnapshot &snapshot);
    void collectServices(domain::DiscoverySnapshot &snapshot);

    /// Read a configuration file from the target; \`ok\` is false when it is missing or
    /// not readable, which callers report as a warning rather than an error.
    [[nodiscard]] QString readConfig(const QString &path, bool privileged, bool *ok) const;
    void warn(domain::DiscoverySnapshot &snapshot, const QString &message) const;

    core::Uuid m_nodeId;
    std::shared_ptr<const transport::Channel> m_channel;
    DiscoveryOptions m_options;
    std::shared_ptr<std::atomic<bool>> m_cancelled;
};

/// Asynchronous wrapper: runs SystemDiscovery on a worker thread and delivers the
/// snapshot on the caller's thread through a signal.
class DiscoveryRunner : public QObject {
    Q_OBJECT

public:
    explicit DiscoveryRunner(QObject *parent = nullptr);
    ~DiscoveryRunner() override;

    /// Collect from this machine.
    void start(const core::Uuid &nodeId, const DiscoveryOptions &options = DiscoveryOptions{});
    /// Collect from a target behind a channel (local or SSH).
    void start(const core::Uuid &nodeId, std::shared_ptr<const transport::Channel> channel,
               const DiscoveryOptions &options = DiscoveryOptions{});
    void cancel();
    [[nodiscard]] bool isRunning() const { return m_running; }

signals:
    void started();
    void progress(const QString &stage);
    void finished(const ww::domain::DiscoverySnapshot &snapshot);
    void failed(const ww::core::Error &error);

private:
    void startWith(std::shared_ptr<SystemDiscovery> collector);

    QFutureWatcher<core::Result<domain::DiscoverySnapshot>> *m_watcher{nullptr};
    std::shared_ptr<SystemDiscovery> m_collector;
    bool m_running{false};
};

} // namespace ww::discovery

Q_DECLARE_METATYPE(ww::discovery::DiscoveryOptions)
