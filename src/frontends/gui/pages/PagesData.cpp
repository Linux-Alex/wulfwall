// Wulfwall — topology, nodes, discovery and monitoring pages.
// SPDX-License-Identifier: MIT
#include "pages/Pages.h"
#include "pages/ServerOperations.h"
#include "gui/ComboIndicator.h"
#include "FirewallReview.h"
#include "ActivityIndicator.h"

#include "database/DiscoveryRepository.h"

#include <QComboBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QGraphicsEllipseItem>
#include <QGraphicsItem>
#include <QGraphicsScene>
#include <QGraphicsSimpleTextItem>
#include <QGraphicsView>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMouseEvent>
#include <QNativeGestureEvent>
#include <QScrollBar>
#include <QShowEvent>
#include <QSignalBlocker>
#include <QWheelEvent>

#include <cmath>
#include <QPainter>
#include <QPushButton>
#include <QSvgGenerator>
#include <QTableWidget>
#include <QToolBar>
#include <QVBoxLayout>

namespace ww::gui {
namespace {

class TopologyView final : public QGraphicsView {
public:
    using QGraphicsView::QGraphicsView;

    void zoom(qreal factor, const QPoint &anchor)
    {
        const qreal current = transform().m11();
        const qreal target = std::clamp(current * factor, qreal{0.12}, qreal{4.0});
        const QPointF at = mapToScene(anchor);
        scale(target / current, target / current);
        centerOn(mapToScene(viewport()->rect().center()) + at - mapToScene(anchor));
    }

    void fitGraph()
    {
        if (!scene()->items().isEmpty())
            fitInView(scene()->itemsBoundingRect().adjusted(-30, -30, 30, 30), Qt::KeepAspectRatio);
    }

protected:
    void showEvent(QShowEvent *event) override
    {
        QGraphicsView::showEvent(event);
        if (!m_shown) {
            m_shown = true;
            fitGraph();
        }
    }

    void wheelEvent(QWheelEvent *event) override
    {
        const QPoint pixels = event->pixelDelta();
        const QPoint degrees = event->angleDelta();
        const bool touchpad = !pixels.isNull() || event->phase() != Qt::NoScrollPhase
            || event->device()->type() == QInputDevice::DeviceType::TouchPad;
        if (event->modifiers().testFlag(Qt::ControlModifier) || !touchpad) {
            if (degrees.y() != 0 || pixels.y() != 0) {
                const qreal delta = !degrees.isNull() ? degrees.y() : pixels.y() * 3.0;
                zoom(std::pow(1.18, delta / 120.0), event->position().toPoint());
            }
        } else {
            pan(pixels.isNull() ? degrees / 3 : pixels);
        }
        event->accept();
    }

    bool viewportEvent(QEvent *event) override
    {
        if (event->type() == QEvent::NativeGesture) {
            auto *gesture = static_cast<QNativeGestureEvent *>(event);
            if (gesture->gestureType() == Qt::ZoomNativeGesture) {
                zoom(std::exp(gesture->value()), gesture->position().toPoint());
                return true;
            }
            if (gesture->gestureType() == Qt::PanNativeGesture) {
                pan(gesture->delta().toPoint());
                return true;
            }
        }
        return QGraphicsView::viewportEvent(event);
    }

    void mousePressEvent(QMouseEvent *event) override
    {
        if (event->button() != Qt::MiddleButton) {
            QGraphicsView::mousePressEvent(event);
            return;
        }
        m_panning = true;
        m_lastPosition = event->position().toPoint();
        viewport()->setCursor(Qt::ClosedHandCursor);
        event->accept();
    }

    void mouseMoveEvent(QMouseEvent *event) override
    {
        if (!m_panning) {
            QGraphicsView::mouseMoveEvent(event);
            return;
        }
        const QPoint position = event->position().toPoint();
        pan(position - m_lastPosition);
        m_lastPosition = position;
        event->accept();
    }

    void mouseReleaseEvent(QMouseEvent *event) override
    {
        if (!m_panning || event->button() != Qt::MiddleButton) {
            QGraphicsView::mouseReleaseEvent(event);
            return;
        }
        m_panning = false;
        viewport()->unsetCursor();
        event->accept();
    }

private:
    void pan(const QPoint &delta)
    {
        horizontalScrollBar()->setValue(horizontalScrollBar()->value() - delta.x());
        verticalScrollBar()->setValue(verticalScrollBar()->value() - delta.y());
    }

    QPoint m_lastPosition;
    bool m_panning{false};
    bool m_shown{false};
};

/// A topology box that can be dragged, selected and exported.
class TopologyItem : public QGraphicsItem {
public:
    TopologyItem(QString title, QString detail, QColor border, QColor fill, QColor text,
                 bool discovered)
        : m_title(std::move(title)), m_detail(std::move(detail)), m_border(std::move(border)),
          m_fill(std::move(fill)), m_text(std::move(text)), m_discovered(discovered)
    {
        setFlag(QGraphicsItem::ItemIsMovable, true);
        setFlag(QGraphicsItem::ItemIsSelectable, true);
        setFlag(QGraphicsItem::ItemSendsGeometryChanges, true);
        m_rect = QRectF(0, 0, 168, 52);
        setToolTip(m_detail);
    }

    [[nodiscard]] QString details() const { return m_title + QLatin1Char('\n') + m_detail; }

    void attach(QGraphicsLineItem *line, bool from)
    {
        m_links.append({line, from});
        updateLinks();
    }

    [[nodiscard]] QRectF boundingRect() const override { return m_rect.adjusted(-2, -2, 2, 2); }

    void paint(QPainter *painter, const QStyleOptionGraphicsItem *, QWidget *) override
    {
        painter->setRenderHint(QPainter::Antialiasing, true);
        painter->setPen(QPen(m_border, isSelected() ? 3.0 : 1.0,
                             m_discovered ? Qt::SolidLine : Qt::DashLine));
        painter->setBrush(m_fill);
        painter->drawRoundedRect(m_rect, 8, 8);
        QFont titleFont = painter->font();
        titleFont.setBold(true);
        painter->setFont(titleFont);
        painter->setPen(m_text);
        painter->drawText(m_rect.adjusted(10, 8, -10, -22), Qt::AlignLeft | Qt::AlignVCenter,
                          painter->fontMetrics().elidedText(m_title, Qt::ElideRight, 148));
        titleFont.setBold(false);
        titleFont.setPointSizeF(std::max(6.5, titleFont.pointSizeF() - 1.5));
        painter->setFont(titleFont);
        QColor dim = m_text;
        dim.setAlpha(170);
        painter->setPen(dim);
        painter->drawText(m_rect.adjusted(10, 24, -10, -6), Qt::AlignLeft | Qt::AlignVCenter,
                          painter->fontMetrics().elidedText(m_detail.simplified(), Qt::ElideRight, 148));
    }

protected:
    QVariant itemChange(GraphicsItemChange change, const QVariant &value) override
    {
        if (change == ItemPositionHasChanged)
            updateLinks();
        return QGraphicsItem::itemChange(change, value);
    }

private:
    void updateLinks()
    {
        for (const auto &[item, from] : m_links) {
            QLineF line = item->line();
            if (from)
                line.setP1(mapToScene(QPointF(84, 52)));
            else
                line.setP2(mapToScene(QPointF(84, 0)));
            item->setLine(line);
        }
    }

    QList<QPair<QGraphicsLineItem *, bool>> m_links;
    QString m_title;
    QString m_detail;
    QColor m_border;
    QColor m_fill;
    QColor m_text;
    bool m_discovered{true};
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
    auto *view = new TopologyView(m_scene);
    m_view = view;
    m_view->setObjectName(QStringLiteral("TopologyCanvas"));
    m_view->setRenderHint(QPainter::Antialiasing, true);
    m_view->setDragMode(QGraphicsView::RubberBandDrag);
    m_view->setTransformationAnchor(QGraphicsView::NoAnchor);
    m_view->setBackgroundBrush(tokens.window);
    layout->addWidget(m_view, 1);
    QAction *zoomIn = toolBar->addAction(QStringLiteral("Zoom in"));
    QAction *zoomOut = toolBar->addAction(QStringLiteral("Zoom out"));
    QAction *fit = toolBar->addAction(QStringLiteral("Fit topology"));
    connect(zoomIn, &QAction::triggered, this, [view] {
        view->zoom(1.25, view->viewport()->rect().center());
    });
    connect(zoomOut, &QAction::triggered, this, [view] {
        view->zoom(0.8, view->viewport()->rect().center());
    });
    connect(fit, &QAction::triggered, view, &TopologyView::fitGraph);
    m_details = new QLabel(QStringLiteral("Select a node, interface or container for details."));
    m_details->setObjectName(QStringLiteral("TopologyDetails"));
    m_details->setTextFormat(Qt::PlainText);
    m_details->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_details->setWordWrap(true);
    m_details->setContentsMargins(10, 6, 10, 6);
    layout->addWidget(m_details);
    connect(m_scene, &QGraphicsScene::selectionChanged, this, [this] {
        const auto selected = m_scene->selectedItems();
        const auto *item = selected.size() == 1 ? dynamic_cast<TopologyItem *>(selected.first()) : nullptr;
        m_details->setText(item ? item->details()
                                : QStringLiteral("Select a node, interface or container for details."));
    });

    auto *legend = new QLabel(QStringLiteral(
        "Solid boxes are discovered from the system. Dashed shapes are defined in Wulfwall only. "
        "Pinch or roll the mouse wheel to zoom. Two-finger scroll or middle-drag to pan."));
    legend->setProperty("role", "dim");
    legend->setContentsMargins(10, 6, 10, 8);
    legend->setWordWrap(true);
    layout->addWidget(legend);

    connect(refreshAction, &QAction::triggered, this, [this, view] { refresh(); view->fitGraph(); });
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
    QHash<QString, QPointF> positions;
    QString selected;
    const QPointF center = m_view->mapToScene(m_view->viewport()->rect().center());
    const bool preserveCenter = !m_scene->items().isEmpty();
    for (QGraphicsItem *item : m_scene->items()) {
        const QString key = item->data(0).toString();
        if (key.isEmpty())
            continue;
        positions.insert(key, item->pos());
        if (item->isSelected())
            selected = key;
    }
    m_scene->clear();
    const ThemeTokens &tokens = m_theme.tokens();
    const auto addItem = [this, &tokens, &positions, &selected](
                             const QString &key, const QString &title, const QString &detail,
                             const QColor &border, double x, double y, bool discovered) {
        auto *item = new TopologyItem(title, detail, border, tokens.surface, tokens.text, discovered);
        item->setData(0, key);
        item->setPos(positions.value(key, QPointF(x, y)));
        m_scene->addItem(item);
        item->setSelected(key == selected);
        return item;
    };
    const auto connectItems = [this](TopologyItem *node, TopologyItem *child, const QPen &pen) {
        auto *line = m_scene->addLine(QLineF(), pen);
        line->setZValue(-1);
        node->attach(line, true);
        child->attach(line, false);
    };

    double y = 0;
    addItem(QStringLiteral("internet"), QStringLiteral("Internet"), QStringLiteral("untrusted networks"), tokens.danger, 320, y,
            false);
    y += 90;

    // Managed nodes come from the workspace; discovered interfaces hang below.
    for (const domain::Node &node : m_workspace.nodeList()) {
        const QColor border = node.isProduction() ? tokens.accent
            : node.environment == domain::NodeEnvironment::Testing ? tokens.warning
                                                                   : tokens.borderStrong;
        const QString key = core::uuidToString(node.id);
        auto *nodeItem = addItem(
            key, node.displayName,
            QStringLiteral("%1 · %2")
                .arg(domain::firewallBackendTable.labelOf(static_cast<int>(node.backend)),
                     node.connectionSummary()),
            border, 320, y, node.lastDiscoveryAt.isValid());

        const auto interfaces = m_workspace.discovery().interfaces(node.id);
        double interfaceY = y + 74;
        if (interfaces) {
            int index = 0;
            for (const domain::DiscoveredInterface &iface : *interfaces) {
                QStringList addresses;
                for (const domain::DiscoveredAddress &address : iface.addresses) {
                    addresses.append(QStringLiteral("%1/%2").arg(address.address,
                                                                 QString::number(address.prefixLength)));
                }
                const QColor interfaceBorder = iface.dockerManaged ? tokens.info
                    : iface.vpn                                   ? tokens.success
                                                                 : tokens.border;
                const QPointF position(60 + (index % 3) * 190, interfaceY + (index / 3) * 62);
                auto *child = addItem(key + QStringLiteral("/interface/") + iface.name,
                        QStringLiteral("%1 (%2)").arg(iface.name, iface.kind),
                        addresses.isEmpty() ? QStringLiteral("no address")
                                            : addresses.join(QStringLiteral(", ")),
                        interfaceBorder, position.x(), position.y(), true);
                QPen link(iface.dockerManaged ? tokens.info : tokens.border, 1,
                          iface.vpn ? Qt::DashLine : Qt::SolidLine);
                connectItems(nodeItem, child, link);
                ++index;
            }
            if (index > 0)
                interfaceY += ((index + 2) / 3) * 62;
        }

        const auto containers = m_workspace.discovery().containers(node.id);
        if (containers && !containers->isEmpty()) {
            int index = 0;
            for (const domain::DiscoveredContainer &container : *containers) {
                auto *child = addItem(key + QStringLiteral("/container/") + container.containerId,
                        container.name.isEmpty() ? container.containerId.left(12) : container.name,
                        QStringLiteral("%1 · %2\n%3\n%4")
                            .arg(container.image, container.state,
                                 container.addresses.join(QStringLiteral(", ")),
                                 container.publishedPorts.join(QStringLiteral(", "))),
                        tokens.info, 60 + (index % 4) * 190, interfaceY + 20 + (index / 4) * 62, true);
                connectItems(nodeItem, child, QPen(tokens.info, 1, Qt::DotLine));
                ++index;
            }
            interfaceY += 24 + ((index + 3) / 4) * 62;
        }

        y = interfaceY + 80;
    }

    for (const domain::NetworkObject &object : m_workspace.objectList()) {
        if (object.type == domain::ObjectType::VpnNetwork
            || object.type == domain::ObjectType::DockerNetwork) {
            addItem(core::uuidToString(object.id), object.name, object.displayValue(),
                    object.type == domain::ObjectType::VpnNetwork ? tokens.success : tokens.info, 640,
                    y, false);
            y += 70;
        }
    }

    m_scene->setSceneRect(m_scene->itemsBoundingRect().adjusted(-160, -160, 160, 160));
    if (preserveCenter)
        m_view->centerOn(center);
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
    m_table->setObjectName(QStringLiteral("FirewallNodesTable"));
    m_table->setHorizontalHeaderLabels(
        {QStringLiteral("Node"), QStringLiteral("Environment"), QStringLiteral("Connection"),
         QStringLiteral("Address"), QStringLiteral("Backend"), QStringLiteral("Kernel"),
         QStringLiteral("Last discovery")});
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_table->setColumnWidth(0, 245);
    for (int column = 1; column < m_table->columnCount(); ++column)
        m_table->setColumnWidth(column, 132);
    m_table->verticalHeader()->hide();
    m_table->setShowGrid(false);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    layout->addWidget(m_table, 2);

    auto *buttonRow = new QHBoxLayout;
    auto *add = new QPushButton(tr("Add firewall…"));
    auto *edit = new QPushButton(tr("Edit firewall…"));
    auto *connectAgent = new QPushButton(tr("Connect agent…"));
    auto *review = new QPushButton(tr("Firewall review…"));
    buttonRow->addWidget(add);
    buttonRow->addWidget(edit);
    buttonRow->addWidget(connectAgent);
    buttonRow->addWidget(review);
    connect(add, &QPushButton::clicked, this, &NodesPage::addNode);
    connect(edit, &QPushButton::clicked, this, &NodesPage::editNode);
    connect(connectAgent, &QPushButton::clicked, this, &NodesPage::connectAgent);
    connect(review, &QPushButton::clicked, this, [this] {
        const auto *selected = m_table->item(m_table->currentRow(), 0);
        if (selected)
            showFirewallReview(m_workspace, core::uuidFromStringOrNil(selected->data(Qt::UserRole).toString()), this);
    });
    auto *discover = new QPushButton(QStringLiteral("Discover selected node"));
    discover->setToolTip(QStringLiteral("Run read-only discovery on the selected node"));
    buttonRow->addWidget(discover);
    buttonRow->addStretch(1);
    layout->addLayout(buttonRow);

    m_detail = new QLabel;
    m_detail->setWordWrap(true);
    m_detail->setProperty("role", "dim");
    layout->addWidget(m_detail);

    connect(m_table, &QTableWidget::itemSelectionChanged, this, &NodesPage::updateDetails);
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
    const QSignalBlocker blocker(m_table);
    const auto *selected = m_table->item(m_table->currentRow(), 0);
    const QString selectedId = selected ? selected->data(Qt::UserRole).toString() : QString();
    m_table->setRowCount(0);
    int currentRow = 0;
    for (const domain::Node &node : m_workspace.nodeList()) {
        const int row = m_table->rowCount();
        m_table->insertRow(row);
        auto *nameItem = new QTableWidgetItem(node.displayName);
        nameItem->setData(Qt::UserRole, core::uuidToString(node.id));
        if (nameItem->data(Qt::UserRole).toString() == selectedId)
            currentRow = row;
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
    if (m_table->rowCount() > 0)
        m_table->selectRow(currentRow);
    updateDetails();
}

void NodesPage::updateDetails()
{
    const auto *selection = m_table->item(m_table->currentRow(), 0);
    const auto *node = selection
        ? m_workspace.findNode(core::uuidFromStringOrNil(selection->data(Qt::UserRole).toString()))
        : nullptr;
    if (!node) {
        m_detail->setText(QStringLiteral("Select a firewall to see its capabilities."));
        return;
    }
    const auto &found = node->capabilities;
    QStringList capabilities;
    if (found.nftables)
        capabilities.append(QStringLiteral("nftables"));
    if (found.iptablesNft)
        capabilities.append(QStringLiteral("iptables-nft"));
    if (found.iptablesLegacy)
        capabilities.append(QStringLiteral("iptables-legacy"));
    if (found.docker)
        capabilities.append(QStringLiteral("docker"));
    if (found.wireguard)
        capabilities.append(QStringLiteral("wireguard"));
    if (found.nginx)
        capabilities.append(QStringLiteral("nginx"));
    if (found.apache)
        capabilities.append(QStringLiteral("Apache"));
    if (found.caddy)
        capabilities.append(QStringLiteral("Caddy"));
    m_detail->setText(QStringLiteral("Capabilities on %1: %2")
                          .arg(node->displayName,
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
    m_table->setObjectName(QStringLiteral("DiscoveryTable"));
    m_table->setProperty("layoutKey", QStringLiteral("discovery-%1").arg(static_cast<int>(m_section)));
    QStringList headers;
    switch (m_section) {
    case PageId::Interfaces:
        headers = {tr("Interface"), tr("Kind"), tr("State"), tr("Addresses")};
        break;
    case PageId::Docker:
        headers = {tr("Container"), tr("Image"), tr("Addresses"), tr("Published ports")};
        break;
    case PageId::Routing:
        headers = {tr("Destination"), tr("Gateway"), tr("Device"), tr("Metric")};
        break;
    case PageId::Vpn:
        headers = {tr("Interface"), tr("Public key"), tr("Listen port"), tr("Peers")};
        break;
    case PageId::Proxies:
        headers = {tr("Site and aliases"), tr("Proxy instance"), tr("Listeners"), tr("Configuration path"),
                   tr("Upstreams / status")};
        break;
    case PageId::Monitoring:
        headers = {tr("Protocol"), tr("Local address"), tr("Port"), tr("Process")};
        break;
    default:
        break;
    }
    m_table->setColumnCount(headers.size());
    m_table->setHorizontalHeaderLabels(headers);
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_table->setColumnWidth(0, 180);
    m_table->setColumnWidth(1, 200);
    m_table->setColumnWidth(2, 130);
    m_table->setColumnWidth(3, 300);
    if (m_section == PageId::Proxies) {
        m_table->setColumnWidth(0, 190);
        m_table->setColumnWidth(1, 128);
        m_table->setColumnWidth(2, 88);
        m_table->setColumnWidth(3, 288);
        m_table->setColumnWidth(4, 195);
        auto *instances = new QHBoxLayout;
        auto *label = new QLabel(tr("Proxy instance"));
        label->setProperty("role", "dim");
        m_proxyInstance = new QComboBox;
        m_proxyInstance->setObjectName(QStringLiteral("ProxyInstanceSelector"));
        addComboIndicator(m_proxyInstance);
        m_proxyInstance->setMinimumContentsLength(20);
        label->setBuddy(m_proxyInstance);
        auto *sources = new QPushButton(tr("Connect proxies…"));
        m_scan = new QPushButton(tr("Scan selected node"));
        instances->addWidget(label);
        instances->addWidget(m_proxyInstance);
        instances->addStretch();
        instances->addWidget(sources);
        instances->addWidget(m_scan);
        layout->addLayout(instances);
        auto *actions = new QHBoxLayout;
        m_manageProxy = new QPushButton(tr("Manage sites…"));
        m_proxyModules = new QPushButton(tr("Modules…"));
        actions->addWidget(m_manageProxy);
        actions->addWidget(m_proxyModules);
        actions->addStretch();
        layout->addLayout(actions);
        m_manageProxy->hide();
        m_proxyModules->hide();
        connect(m_proxyInstance, &QComboBox::activated, this, [this] { refresh(); });
        connect(m_proxyModules, &QPushButton::clicked, this, &DiscoveryPage::manageApacheModules);
        connect(m_manageProxy, &QPushButton::clicked, this, &DiscoveryPage::manageSelectedProxy);
        connect(sources, &QPushButton::clicked, this, &DiscoveryPage::manageDiscoverySources);
        connect(m_table, &QTableWidget::cellDoubleClicked, this, &DiscoveryPage::showProxySource);
    } else if (m_section == PageId::Vpn) {
        auto *sources = new QPushButton(tr("WireGuard containers…"));
        m_scan = new QPushButton(tr("Scan selected node"));
        auto *actions = new QHBoxLayout;
        actions->addWidget(m_scan);
        actions->addWidget(sources);
        actions->addStretch();
        layout->addLayout(actions);
        connect(sources, &QPushButton::clicked, this, &DiscoveryPage::manageDiscoverySources);
    }
    if (m_section == PageId::Monitoring) {
        auto *actions = new QHBoxLayout;
        auto *monitor = new QPushButton(tr("System monitor…"));
        auto *services = new QPushButton(tr("Services…"));
        actions->addWidget(monitor);
        actions->addWidget(services);
        actions->addStretch();
        layout->addLayout(actions);
        connect(monitor, &QPushButton::clicked, this, [this] {
            showSystemMonitor(m_workspace, m_nodeId, this);
        });
        connect(services, &QPushButton::clicked, this, [this] {
            showServiceManager(m_workspace, m_nodeId, this);
        });
    }
    if (m_scan) {
        connect(m_scan, &QPushButton::clicked, this, [this] {
            if (!m_nodeId.isNull())
                emit discoverRequested(m_nodeId);
        });
    }
    m_table->verticalHeader()->hide();
    m_table->setShowGrid(false);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_activityBar = new QFrame;
    m_activityBar->setObjectName(QStringLiteral("DiscoveryActivity"));
    auto *activityLayout = new QHBoxLayout(m_activityBar);
    activityLayout->setContentsMargins(9, 4, 9, 4);
    activityLayout->addWidget(new ActivityIndicator);
    m_activityLabel = new QLabel;
    m_activityLabel->setTextFormat(Qt::PlainText);
    activityLayout->addWidget(m_activityLabel, 1);
    m_activityBar->hide();
    layout->addWidget(m_activityBar);
    layout->addWidget(m_table, 1);

    m_hint = new QLabel;
    m_hint->setProperty("role", "dim");
    m_hint->setWordWrap(true);
    layout->addWidget(m_hint);

    refresh();
}

void DiscoveryPage::setNode(const core::Uuid &nodeId)
{
    if (m_proxyInstance && m_nodeId != nodeId)
        m_proxyInstance->clear();
    m_nodeId = nodeId;
    setDiscoveryActivity(m_activityNode, m_activityStage);
    refresh();
}

void DiscoveryPage::setDiscoveryActivity(const core::Uuid &nodeId, const QString &stage)
{
    m_activityNode = nodeId;
    m_activityStage = stage;
    m_activityLabel->setText(stage);
    const bool scanning = !stage.isEmpty();
    m_activityBar->setVisible(scanning && nodeId == m_nodeId);
    if (m_scan)
        m_scan->setEnabled(!scanning && !m_nodeId.isNull());
}

namespace {

QStringList proxyInstanceKey(const domain::DiscoveredProxy &proxy)
{
    const auto source = proxy.instance.isEmpty() ? QString()
        : (proxy.hostConfigPath.isEmpty() ? proxy.configRoot : proxy.hostConfigPath);
    return {proxy.software, proxy.instance, proxy.containerName, source};
}

} // namespace

void DiscoveryPage::refreshProxyInstances(const domain::DiscoverySnapshot &snapshot)
{
    const auto selected = m_proxyInstance->currentData();
    const QSignalBlocker blocker(m_proxyInstance);
    m_proxyInstance->clear();
    m_proxyInstance->addItem(tr("All proxies"));
    for (const auto &proxy : snapshot.proxies) {
        const auto key = proxyInstanceKey(proxy);
        if (m_proxyInstance->findData(QVariant(key)) >= 0)
            continue;
        const auto name = proxy.instance.isEmpty() ? proxy.software : proxy.instance;
        m_proxyInstance->addItem(proxy.containerName.isEmpty() ? name
            : tr("%1 · %2").arg(name, proxy.containerName), key);
        m_proxyInstance->setItemData(m_proxyInstance->count() - 1, key.last(), Qt::ToolTipRole);
    }
    m_proxyInstance->setCurrentIndex(qMax(0, m_proxyInstance->findData(selected)));
    const auto filter = m_proxyInstance->currentData().toStringList();
    const bool systemApache = filter.size() == 4 && filter.first() == QStringLiteral("apache2")
        && filter.at(1).isEmpty();
    const bool caddy = filter.size() == 4 && filter.first() == QStringLiteral("caddy");
    m_manageProxy->setVisible(systemApache || caddy);
    m_manageProxy->setText(caddy ? tr("Caddy site draft…") : tr("Manage sites…"));
    m_proxyModules->setVisible(systemApache);
}

void DiscoveryPage::manageSelectedProxy()
{
    const auto instance = m_proxyInstance->currentData().toStringList();
    if (instance.isEmpty())
        return;
    if (instance.first() == QStringLiteral("apache2")) {
        manageApacheSites();
    } else if (instance.first() == QStringLiteral("caddy") && m_table->rowCount() > 0) {
        showProxySource(qMax(0, m_table->currentRow()));
    }
}

void DiscoveryPage::refresh()
{
    m_table->setRowCount(0);
    if (m_proxyInstance) {
        m_manageProxy->hide();
        m_proxyModules->hide();
    }
    const domain::Node *local = m_workspace.findNode(m_nodeId);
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
    const auto addRow = [this](const QStringList &values) {
        const int row = m_table->rowCount();
        m_table->insertRow(row);
        for (int i = 0; i < values.size(); ++i)
            m_table->setItem(row, i, new QTableWidgetItem(values.at(i)));
    };

    switch (m_section) {
    case PageId::Interfaces: {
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
        const auto runs = m_workspace.discovery().recentRuns(nodeId, 1);
        if (runs && !runs->isEmpty()) {
            const auto payload = m_workspace.discovery().loadRunPayload(runs->first().id);
            if (payload) {
                const domain::DiscoverySnapshot snapshot = domain::DiscoverySnapshot::fromJson(*payload);
                for (const domain::DiscoveredVpnInterface &vpn : snapshot.vpnInterfaces) {
                    const auto name = vpn.insideContainer
                        ? tr("%1 · %2").arg(vpn.containerName, vpn.name) : vpn.name;
                    addRow({name, vpn.publicKey, vpn.listenPort,
                            QString::number(vpn.peers.size())});
                }
                for (const domain::DiscoveredVpnInterface &vpn : snapshot.vpnInterfaces) {
                    for (const domain::DiscoveredVpnPeer &peer : vpn.peers) {
                        addRow({QStringLiteral("%1 / peer").arg(vpn.insideContainer
                                    ? tr("%1 · %2").arg(vpn.containerName, vpn.name) : vpn.name), peer.publicKey,
                                peer.endpoint,
                                peer.latestHandshakeEpoch > 0
                                    ? QDateTime::fromSecsSinceEpoch(peer.latestHandshakeEpoch)
                                          .toLocalTime().toString(Qt::ISODate)
                                    : tr("No handshake recorded")});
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
        const auto runs = m_workspace.discovery().recentRuns(nodeId, 1);
        if (runs && !runs->isEmpty()) {
            const auto payload = m_workspace.discovery().loadRunPayload(runs->first().id);
            if (payload) {
                const domain::DiscoverySnapshot snapshot = domain::DiscoverySnapshot::fromJson(*payload);
                refreshProxyInstances(snapshot);
                const auto filter = m_proxyInstance->currentData().toStringList();
                qsizetype issues = 0;
                for (const domain::DiscoveredProxy &proxy : snapshot.proxies) {
                    const auto instance = proxyInstanceKey(proxy);
                    if (!filter.isEmpty() && instance != filter)
                        continue;
                    if (!proxy.warnings.isEmpty())
                        ++issues;
                    const QString label = proxy.serverNames.isEmpty()
                        ? (proxy.software == QStringLiteral("caddy") && proxy.warnings.isEmpty()
                               ? tr("All hosts") : QFileInfo(proxy.configRoot).fileName())
                        : proxy.serverNames.join(QStringLiteral(", "));
                    const auto path = proxy.containerName.isEmpty() ? proxy.configRoot
                        : tr("%1:%2").arg(proxy.containerName, proxy.configRoot);
                    addRow({label, proxy.instance.isEmpty() ? proxy.software : proxy.instance,
                            proxy.listen.join(QStringLiteral(", ")), path,
                            proxy.warnings.isEmpty() || !proxy.destinations.isEmpty()
                                ? proxy.destinations.join(QStringLiteral(", ")) : proxy.warnings.first()});
                    const int row = m_table->rowCount() - 1;
                    auto *site = m_table->item(row, 0);
                    site->setData(Qt::UserRole, proxy.sourceLine);
                    site->setData(Qt::UserRole + 1, proxy.containerName);
                    site->setData(Qt::UserRole + 2, proxy.software);
                    site->setData(Qt::UserRole + 3, proxy.configRoot);
                    site->setData(Qt::UserRole + 4, proxy.serverNames);
                    site->setToolTip(QStringList{label, proxy.instance, proxy.matchPaths.join(QStringLiteral(", ")),
                                                 proxy.warnings.join(QLatin1Char('\n'))}
                                         .join(QLatin1Char('\n')).trimmed());
                    m_table->item(row, 3)->setToolTip(proxy.hostConfigPath.isEmpty()
                        ? path : tr("%1\nHost path: %2").arg(path, proxy.hostConfigPath));
                    m_table->item(row, 4)->setToolTip(proxy.destinations.join(QLatin1Char('\n')));
                }
                if (issues > 0) {
                    m_hint->setText(m_hint->text()
                        + tr(" %n proxy entries have discovery notes. Hover over the site name for details.",
                             nullptr, static_cast<int>(issues)));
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
    default:
        break;
    }
}

} // namespace ww::gui
