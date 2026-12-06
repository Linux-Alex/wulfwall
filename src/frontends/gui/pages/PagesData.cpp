// Wulfwall — topology, nodes, discovery and monitoring pages.
// SPDX-License-Identifier: MIT
#include "pages/Pages.h"

#include "database/DiscoveryRepository.h"

#include <QComboBox>
#include <QFileDialog>
#include <QGraphicsEllipseItem>
#include <QGraphicsItem>
#include <QGraphicsScene>
#include <QGraphicsSimpleTextItem>
#include <QGraphicsView>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPainter>
#include <QPushButton>
#include <QSvgGenerator>
#include <QTableWidget>
#include <QToolBar>
#include <QVBoxLayout>

namespace ww::gui {
namespace {

/// A topology box that can be dragged, selected and exported.
class TopologyItem : public QGraphicsItem {
public:
    TopologyItem(QString title, QString detail, QColor border, QColor fill, QColor text,
                 bool rounded)
        : m_title(std::move(title)), m_detail(std::move(detail)), m_border(std::move(border)),
          m_fill(std::move(fill)), m_text(std::move(text)), m_rounded(rounded)
    {
        setFlag(QGraphicsItem::ItemIsMovable, true);
        setFlag(QGraphicsItem::ItemIsSelectable, true);
        setFlag(QGraphicsItem::ItemSendsGeometryChanges, true);
        m_rect = QRectF(0, 0, 168, 52);
        setToolTip(m_detail);
    }

    [[nodiscard]] QRectF boundingRect() const override { return m_rect.adjusted(-2, -2, 2, 2); }

    void paint(QPainter *painter, const QStyleOptionGraphicsItem *, QWidget *) override
    {
        painter->setRenderHint(QPainter::Antialiasing, true);
        painter->setPen(QPen(m_border, isSelected() ? 2.0 : 1.0));
        painter->setBrush(m_fill);
        if (m_rounded)
            painter->drawRoundedRect(m_rect, 8, 8);
        else
            painter->drawRect(m_rect);
        QFont titleFont = painter->font();
        titleFont.setBold(true);
        painter->setFont(titleFont);
        painter->setPen(m_text);
        painter->drawText(m_rect.adjusted(10, 8, -10, -22), Qt::AlignLeft | Qt::AlignVCenter,
                          m_title);
        titleFont.setBold(false);
        titleFont.setPointSizeF(std::max(6.5, titleFont.pointSizeF() - 1.5));
        painter->setFont(titleFont);
        QColor dim = m_text;
        dim.setAlpha(170);
        painter->setPen(dim);
        painter->drawText(m_rect.adjusted(10, 24, -10, -6), Qt::AlignLeft | Qt::AlignVCenter,
                          m_detail);
    }

private:
    QString m_title;
    QString m_detail;
    QColor m_border;
    QColor m_fill;
    QColor m_text;
    bool m_rounded{true};
    QRectF m_rect;
};

} // namespace

TopologyPage::TopologyPage(application::Workspace &workspace, ThemeManager &theme,
                           const IconProvider &icons, QWidget *parent)
    : QWidget(parent), m_workspace(workspace), m_theme(theme), m_icons(icons)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    auto *toolBar = new QToolBar;
    toolBar->setMovable(false);
    const ThemeTokens &tokens = m_theme.tokens();
    QAction *refreshAction = toolBar->addAction(
        m_icons.icon(QStringLiteral("action-refresh"), tokens.text, 16),
        QStringLiteral("Rebuild from discovery"));
    QAction *exportSvg = toolBar->addAction(
        m_icons.icon(QStringLiteral("action-export"), tokens.text, 16), QStringLiteral("Export"));
    m_toolBar = toolBar;
    m_iconBindings = {{refreshAction, QStringLiteral("action-refresh")},
                      {exportSvg, QStringLiteral("action-export")}};
    layout->addWidget(toolBar);

    m_scene = new QGraphicsScene(this);
    m_view = new QGraphicsView(m_scene);
    m_view->setRenderHint(QPainter::Antialiasing, true);
    m_view->setDragMode(QGraphicsView::RubberBandDrag);
    m_view->setTransformationAnchor(QGraphicsView::AnchorUnderMouse);
    m_view->setBackgroundBrush(tokens.window);
    layout->addWidget(m_view, 1);

    auto *legend = new QLabel(QStringLiteral(
        "Solid boxes are discovered from the system. Dashed shapes are defined in Wulfwall only. "
        "Drag to rearrange; scroll to zoom."));
    legend->setProperty("role", "dim");
    legend->setContentsMargins(10, 6, 10, 8);
    legend->setWordWrap(true);
    layout->addWidget(legend);

    connect(refreshAction, &QAction::triggered, this, [this] { refresh(); });
    connect(exportSvg, &QAction::triggered, this, [this] {
        const QString path = QFileDialog::getSaveFileName(
            this, QStringLiteral("Export topology"), QStringLiteral("topology.png"),
            QStringLiteral("PNG image (*.png);;SVG drawing (*.svg)"));
        if (path.isEmpty())
            return;
        if (path.endsWith(QStringLiteral(".svg"), Qt::CaseInsensitive)) {
            QSvgGenerator generator;
            generator.setFileName(path);
            QSize size = m_scene->sceneRect().size().toSize();
            if (size.isEmpty())
                size = QSize(900, 640);
            generator.setSize(size);
            generator.setViewBox(QRect(QPoint(0, 0), size));
            generator.setTitle(QStringLiteral("Wulfwall topology"));
            QPainter painter(&generator);
            painter.setRenderHint(QPainter::Antialiasing, true);
            m_scene->render(&painter, QRectF(QPointF(0, 0), QSizeF(size)));
        } else {
            QImage image(m_scene->sceneRect().size().toSize(), QImage::Format_ARGB32_Premultiplied);
            image.fill(m_theme.tokens().window);
            QPainter painter(&image);
            painter.setRenderHint(QPainter::Antialiasing, true);
            m_scene->render(&painter);
            painter.end();
            image.save(path);
        }
    });

    refresh();
}

void TopologyPage::rebuildScene()
{
    m_scene->clear();
    const ThemeTokens &tokens = m_theme.tokens();
    const auto addItem = [this, &tokens](const QString &title, const QString &detail,
                                         const QColor &border, double x, double y,
                                         bool discovered) {
        QColor fill = tokens.surface;
        auto *item = new TopologyItem(title, detail, border, fill, tokens.text, discovered);
        item->setPos(x, y);
        m_scene->addItem(item);
        return item;
    };

    double y = 0;
    addItem(QStringLiteral("Internet"), QStringLiteral("untrusted networks"), tokens.danger, 320, y,
            false);
    y += 90;

    // Managed nodes come from the workspace; discovered interfaces hang below.
    for (const domain::Node &node : m_workspace.nodeList()) {
        const QColor border = node.isProduction() ? tokens.accent
            : node.environment == domain::NodeEnvironment::Testing ? tokens.warning
                                                                   : tokens.borderStrong;
        auto *nodeItem = addItem(
            node.displayName,
            QStringLiteral("%1 · %2")
                .arg(domain::firewallBackendTable.labelOf(static_cast<int>(node.backend)),
                     node.connectionSummary()),
            border, 320, y, node.lastDiscoveryAt.isValid());

        const auto interfaces = m_workspace.discovery().interfaces(node.id);
        double interfaceY = y + 74;
        if (interfaces) {
            int index = 0;
            for (const domain::DiscoveredInterface &iface : *interfaces) {
                if (index >= 8)
                    break;
                QStringList addresses;
                for (const domain::DiscoveredAddress &address : iface.addresses) {
                    addresses.append(QStringLiteral("%1/%2").arg(address.address,
                                                                 QString::number(address.prefixLength)));
                }
                const QColor interfaceBorder = iface.dockerManaged ? tokens.info
                    : iface.vpn                                   ? tokens.success
                                                                 : tokens.border;
                const QPointF position(60 + (index % 3) * 190, interfaceY + (index / 3) * 62);
                addItem(QStringLiteral("%1 (%2)").arg(iface.name, iface.kind),
                        addresses.isEmpty() ? QStringLiteral("no address")
                                            : addresses.join(QStringLiteral(", ")),
                        interfaceBorder, position.x(), position.y(), true);
                QPen link(iface.dockerManaged ? tokens.info : tokens.border, 1,
                          iface.vpn ? Qt::DashLine : Qt::SolidLine);
                m_scene->addLine(nodeItem->pos().x() + 84, nodeItem->pos().y() + 52,
                                 position.x() + 84, position.y(), link);
                ++index;
            }
            if (index > 0)
                interfaceY += ((index + 2) / 3) * 62;
        }

        const auto containers = m_workspace.discovery().containers(node.id);
        if (containers && !containers->isEmpty()) {
            int index = 0;
            for (const domain::DiscoveredContainer &container : *containers) {
                if (index >= 4)
                    break;
                addItem(container.name.isEmpty() ? container.containerId.left(12) : container.name,
                        container.addresses.isEmpty()
                            ? QStringLiteral("no address")
                            : QStringLiteral("%1 · %2").arg(container.image,
                                                            container.addresses.first()),
                        tokens.info, 60 + index * 190, interfaceY + 20, true);
                ++index;
            }
            interfaceY += 86;
        }

        const auto proxies = m_workspace.discovery()
                                 .containers(node.id); // proxies are listed on their page
        Q_UNUSED(proxies);
        y = interfaceY + 80;
    }

    for (const domain::NetworkObject &object : m_workspace.objectList()) {
        if (object.type == domain::ObjectType::VpnNetwork
            || object.type == domain::ObjectType::DockerNetwork) {
            addItem(object.name, object.displayValue(),
                    object.type == domain::ObjectType::VpnNetwork ? tokens.success : tokens.info, 640,
                    y, false);
            y += 70;
        }
    }

    m_scene->setSceneRect(m_scene->itemsBoundingRect().adjusted(-40, -40, 40, 40));
}

void TopologyPage::refreshIcons()
{
    const ThemeTokens &tokens = m_theme.tokens();
    for (const auto &binding : m_iconBindings)
        binding.first->setIcon(m_icons.icon(binding.second, tokens.text, 16));
    m_view->setBackgroundBrush(tokens.window);
    rebuildScene();
}

void TopologyPage::refresh()
{
    rebuildScene();
    m_view->fitInView(m_scene->sceneRect(), Qt::KeepAspectRatio);
}

// ------------------------------------------------------------------ nodes ---

NodesPage::NodesPage(application::Workspace &workspace, ThemeManager &theme,
                     const IconProvider &icons, QWidget *parent)
    : QWidget(parent), m_workspace(workspace), m_theme(theme), m_icons(icons)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(16, 14, 16, 14);
    layout->setSpacing(10);

    auto *header = new QLabel(pageTitle(PageId::Nodes));
    header->setProperty("role", "pageTitle");
    layout->addWidget(header);
    auto *subtitle = new QLabel(pageSubtitle(PageId::Nodes));
    subtitle->setProperty("role", "pageSubtitle");
    subtitle->setWordWrap(true);
    layout->addWidget(subtitle);

    m_table = new QTableWidget(0, 7);
    m_table->setHorizontalHeaderLabels(
        {QStringLiteral("Node"), QStringLiteral("Environment"), QStringLiteral("Connection"),
         QStringLiteral("Address"), QStringLiteral("Backend"), QStringLiteral("Kernel"),
         QStringLiteral("Last discovery")});
    m_table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    for (int column = 1; column < 7; ++column)
        m_table->horizontalHeader()->setSectionResizeMode(column, QHeaderView::ResizeToContents);
    m_table->verticalHeader()->hide();
    m_table->setShowGrid(false);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    layout->addWidget(m_table, 2);

    auto *buttonRow = new QHBoxLayout;
    auto *discover = new QPushButton(QStringLiteral("Discover selected node"));
    discover->setToolTip(QStringLiteral("Run read-only discovery on the selected node"));
    buttonRow->addWidget(discover);
    buttonRow->addStretch(1);
    layout->addLayout(buttonRow);

    m_detail = new QLabel;
    m_detail->setWordWrap(true);
    m_detail->setProperty("role", "dim");
    layout->addWidget(m_detail, 1);

    connect(discover, &QPushButton::clicked, this, [this] {
        const int row = m_table->currentRow();
        if (row < 0)
            return;
        const auto id = core::uuidFromString(
            m_table->item(row, 0)->data(Qt::UserRole).toString());
        if (id)
            emit discoverRequested(*id);
    });
}

void NodesPage::refreshIcons()
{
    // Node rows draw their icons in refresh(), so re-running it re-tints them.
    refresh();
}

void NodesPage::refresh()
{
    const ThemeTokens &tokens = m_theme.tokens();
    m_table->setRowCount(0);
    for (const domain::Node &node : m_workspace.nodeList()) {
        const int row = m_table->rowCount();
        m_table->insertRow(row);
        auto *nameItem = new QTableWidgetItem(node.displayName);
        nameItem->setData(Qt::UserRole, core::uuidToString(node.id));
        nameItem->setIcon(m_icons.icon(node.isLocal ? QStringLiteral("action-terminal")
                                                    : QStringLiteral("nav-nodes"),
                                       tokens.textDim, 14));
        m_table->setItem(row, 0, nameItem);
        m_table->setItem(row, 1,
                         new QTableWidgetItem(domain::nodeEnvironmentTable.labelOf(
                             static_cast<int>(node.environment))));
        m_table->setItem(row, 2,
                         new QTableWidgetItem(domain::connectionStateTable.labelOf(
                             static_cast<int>(node.connection))));
        m_table->setItem(row, 3, new QTableWidgetItem(node.connectionSummary()));
        m_table->setItem(row, 4,
                         new QTableWidgetItem(domain::firewallBackendTable.labelOf(
                             static_cast<int>(node.backend))));
        m_table->setItem(row, 5, new QTableWidgetItem(node.kernelVersion));
        m_table->setItem(row, 6,
                         new QTableWidgetItem(node.lastDiscoveryAt.isValid()
                                                  ? node.lastDiscoveryAt.toString(Qt::ISODate)
                                                  : QStringLiteral("never")));
    }
    if (m_workspace.nodeList().isEmpty()) {
        m_detail->setText(QStringLiteral("No nodes yet."));
        return;
    }
    const domain::Node &first = m_workspace.nodeList().first();
    QStringList capabilities;
    if (first.capabilities.nftables)
        capabilities.append(QStringLiteral("nftables"));
    if (first.capabilities.iptablesNft)
        capabilities.append(QStringLiteral("iptables-nft"));
    if (first.capabilities.iptablesLegacy)
        capabilities.append(QStringLiteral("iptables-legacy"));
    if (first.capabilities.docker)
        capabilities.append(QStringLiteral("docker"));
    if (first.capabilities.wireguard)
        capabilities.append(QStringLiteral("wireguard"));
    if (first.capabilities.nginx)
        capabilities.append(QStringLiteral("nginx"));
    m_detail->setText(QStringLiteral("Capabilities on %1: %2")
                          .arg(first.displayName,
                               capabilities.isEmpty() ? QStringLiteral("not yet discovered")
                                                      : capabilities.join(QStringLiteral(", "))));
}

// ------------------------------------------------------------- discovery ---

DiscoveryPage::DiscoveryPage(application::Workspace &workspace, ThemeManager &theme,
                             const IconProvider &icons, PageId section, QWidget *parent)
    : QWidget(parent), m_workspace(workspace), m_theme(theme), m_icons(icons), m_section(section)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(16, 14, 16, 14);
    layout->setSpacing(10);

    auto *header = new QLabel(pageTitle(m_section));
    header->setProperty("role", "pageTitle");
    layout->addWidget(header);
    auto *subtitle = new QLabel(pageSubtitle(m_section));
    subtitle->setProperty("role", "pageSubtitle");
    subtitle->setWordWrap(true);
    layout->addWidget(subtitle);

    m_table = new QTableWidget(0, 4);
    m_table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    for (int column = 1; column < 4; ++column)
        m_table->horizontalHeader()->setSectionResizeMode(column, QHeaderView::ResizeToContents);
    m_table->verticalHeader()->hide();
    m_table->setShowGrid(false);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    layout->addWidget(m_table, 1);

    m_hint = new QLabel;
    m_hint->setProperty("role", "dim");
    m_hint->setWordWrap(true);
    layout->addWidget(m_hint);

    refresh();
}

void DiscoveryPage::refresh()
{
    m_table->setRowCount(0);
    const domain::Node *local = nullptr;
    for (const domain::Node &node : m_workspace.nodeList()) {
        if (node.isLocal) {
            local = &node;
            break;
        }
    }
    if (local == nullptr && !m_workspace.nodeList().isEmpty())
        local = &m_workspace.nodeList().first();

    if (local != nullptr && !local->lastDiscoveryAt.isValid()) {
        m_hint->setText(QStringLiteral("Nothing discovered yet. Run discovery on \"%1\" from the "
                                       "Firewall nodes page or with: wulfwall discover --node \"%1\"")
                            .arg(local->displayName));
        return;
    }
    if (local == nullptr) {
        m_hint->setText(QStringLiteral("No node selected."));
        return;
    }

    m_hint->setText(QStringLiteral("Snapshot taken %1 from %2.")
                        .arg(local->lastDiscoveryAt.toString(Qt::ISODate), local->displayName));

    const core::Uuid nodeId = local->id;
    const auto setHeaders = [this](const QStringList &headers) {
        m_table->setColumnCount(headers.size());
        m_table->setHorizontalHeaderLabels(headers);
    };
    const auto addRow = [this](const QStringList &values) {
        const int row = m_table->rowCount();
        m_table->insertRow(row);
        for (int i = 0; i < values.size(); ++i)
            m_table->setItem(row, i, new QTableWidgetItem(values.at(i)));
    };

    switch (m_section) {
    case PageId::Interfaces: {
        setHeaders({QStringLiteral("Interface"), QStringLiteral("Kind"), QStringLiteral("State"),
                    QStringLiteral("Addresses")});
        if (const auto interfaces = m_workspace.discovery().interfaces(nodeId)) {
            for (const domain::DiscoveredInterface &iface : *interfaces) {
                QStringList addresses;
                for (const domain::DiscoveredAddress &address : iface.addresses) {
                    addresses.append(QStringLiteral("%1/%2").arg(address.address,
                                                                 QString::number(address.prefixLength)));
                }
                addRow({iface.name, iface.kind, iface.up ? QStringLiteral("up")
                                                        : QStringLiteral("down"),
                        addresses.join(QStringLiteral(", "))});
            }
        }
        break;
    }
    case PageId::Docker: {
        setHeaders({QStringLiteral("Container"), QStringLiteral("Image"),
                    QStringLiteral("Addresses"), QStringLiteral("Published ports")});
        if (const auto containers = m_workspace.discovery().containers(nodeId)) {
            for (const domain::DiscoveredContainer &container : *containers) {
                addRow({container.name,
                        container.image,
                        container.addresses.join(QStringLiteral(", ")),
                        container.publishedPorts.join(QStringLiteral(", "))});
            }
        }
        if (m_table->rowCount() == 0) {
            m_hint->setText(m_hint->text()
                            + QStringLiteral(" No containers were discovered: Docker may be absent "
                                             "or unreachable for this user."));
        }
        break;
    }
    case PageId::Routing: {
        setHeaders({QStringLiteral("Destination"), QStringLiteral("Gateway"),
                    QStringLiteral("Device"), QStringLiteral("Metric")});
        // Routes come from the last discovery payload.
        const auto runs = m_workspace.discovery().recentRuns(nodeId, 1);
        if (runs && !runs->isEmpty()) {
            const auto payload = m_workspace.discovery().loadRunPayload(runs->first().id);
            if (payload) {
                const domain::DiscoverySnapshot snapshot = domain::DiscoverySnapshot::fromJson(*payload);
                for (const domain::DiscoveredRoute &route : snapshot.routes) {
                    addRow({route.destination, route.gateway, route.device,
                            QString::number(route.metric)});
                }
            }
        }
        break;
    }
    case PageId::Vpn: {
        setHeaders({QStringLiteral("Interface"), QStringLiteral("Public key"),
                    QStringLiteral("Listen port"), QStringLiteral("Peers")});
        const auto runs = m_workspace.discovery().recentRuns(nodeId, 1);
        if (runs && !runs->isEmpty()) {
            const auto payload = m_workspace.discovery().loadRunPayload(runs->first().id);
            if (payload) {
                const domain::DiscoverySnapshot snapshot = domain::DiscoverySnapshot::fromJson(*payload);
                for (const domain::DiscoveredVpnInterface &vpn : snapshot.vpnInterfaces) {
                    addRow({vpn.name, vpn.publicKey, vpn.listenPort,
                            QString::number(vpn.peers.size())});
                }
                for (const domain::DiscoveredVpnInterface &vpn : snapshot.vpnInterfaces) {
                    for (const domain::DiscoveredVpnPeer &peer : vpn.peers) {
                        addRow({QStringLiteral("%1 / peer").arg(vpn.name), peer.publicKey,
                                peer.endpoint,
                                QStringLiteral("handshake epoch %1").arg(peer.latestHandshakeEpoch)});
                    }
                }
                if (m_table->rowCount() == 0) {
                    m_hint->setText(m_hint->text()
                                    + QStringLiteral(" No WireGuard interfaces were visible; "
                                                     "reading them usually needs privileges."));
                }
            }
        }
        break;
    }
    case PageId::Proxies: {
        setHeaders({QStringLiteral("Software"), QStringLiteral("Config root"),
                    QStringLiteral("Host names"), QStringLiteral("Backends")});
        const auto runs = m_workspace.discovery().recentRuns(nodeId, 1);
        if (runs && !runs->isEmpty()) {
            const auto payload = m_workspace.discovery().loadRunPayload(runs->first().id);
            if (payload) {
                const domain::DiscoverySnapshot snapshot = domain::DiscoverySnapshot::fromJson(*payload);
                for (const domain::DiscoveredProxy &proxy : snapshot.proxies) {
                    addRow({proxy.software, proxy.configRoot,
                            proxy.serverNames.join(QStringLiteral(", ")),
                            proxy.destinations.join(QStringLiteral(", "))});
                }
                if (m_table->rowCount() == 0) {
                    m_hint->setText(m_hint->text()
                                    + QStringLiteral(" No nginx, Apache2 or Caddy configuration "
                                                     "was readable."));
                }
            }
        }
        break;
    }
    case PageId::Monitoring: {
        setHeaders({QStringLiteral("Protocol"), QStringLiteral("Local address"),
                    QStringLiteral("Port"), QStringLiteral("Process")});
        const auto runs = m_workspace.discovery().recentRuns(nodeId, 1);
        if (runs && !runs->isEmpty()) {
            const auto payload = m_workspace.discovery().loadRunPayload(runs->first().id);
            if (payload) {
                const domain::DiscoverySnapshot snapshot = domain::DiscoverySnapshot::fromJson(*payload);
                int shown = 0;
                for (const domain::DiscoveredListenSocket &socket : snapshot.sockets) {
                    if (shown++ >= 200)
                        break;
                    addRow({socket.protocol, socket.localAddress, QString::number(socket.port),
                            socket.process});
                }
                if (m_table->rowCount() == 0) {
                    m_hint->setText(m_hint->text()
                                    + QStringLiteral(" No listening sockets were captured."));
                }
            }
        }
        break;
    }
    default: {
        setHeaders({QStringLiteral("Item"), QStringLiteral("Value"), QString(), QString()});
        break;
    }
    }
}

} // namespace ww::gui
