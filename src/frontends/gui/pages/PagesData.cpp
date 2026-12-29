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
#include <functional>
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
    std::function<void(const QString &)> focusNode;
    QColor gridColor;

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
        if (scene()->items().isEmpty())
            return;
        const auto bounds = scene()->itemsBoundingRect().adjusted(-32, -32, 32, 32);
        fitInView(bounds, Qt::KeepAspectRatio);
        if (transform().m11() > 1.0) {
            resetTransform();
            centerOn(bounds.center());
        }
    }

protected:
    void drawBackground(QPainter *painter, const QRectF &rect) override
    {
        QGraphicsView::drawBackground(painter, rect);
        constexpr qreal spacing = 24;
        if (transform().m11() < 0.35)
            return;
        painter->setPen(QPen(gridColor, 1.5, Qt::SolidLine, Qt::RoundCap));
        for (qreal y = std::floor(rect.top() / spacing) * spacing; y <= rect.bottom(); y += spacing) {
            for (qreal x = std::floor(rect.left() / spacing) * spacing; x <= rect.right(); x += spacing)
                painter->drawPoint(QPointF(x, y));
        }
    }

    void mouseDoubleClickEvent(QMouseEvent *event) override
    {
        const auto *item = itemAt(event->position().toPoint());
        const auto node = item ? item->data(1).toString() : QString();
        if (event->button() == Qt::LeftButton && !node.isEmpty() && focusNode) {
            focusNode(node);
            event->accept();
            return;
        }
        QGraphicsView::mouseDoubleClickEvent(event);
    }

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
    TopologyItem(QString title, QString subtitle, QString detail, const ThemeTokens &tokens,
                 QSizeF size, QIcon icon, bool discovered)
        : m_title(std::move(title)), m_subtitle(std::move(subtitle)), m_detail(std::move(detail)),
          m_tokens(tokens), m_icon(std::move(icon)), m_discovered(discovered),
          m_rect(QPointF{}, size)
    {
        setFlag(QGraphicsItem::ItemIsMovable, true);
        setFlag(QGraphicsItem::ItemIsSelectable, true);
        setFlag(QGraphicsItem::ItemSendsGeometryChanges, true);
        setToolTip(details());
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
        painter->setPen(QPen(isSelected() ? m_tokens.accent : m_tokens.borderStrong, isSelected() ? 2.0 : 1.0,
                             m_discovered ? Qt::SolidLine : Qt::DashLine));
        painter->setBrush(isSelected() ? m_tokens.selection : m_tokens.surface);
        painter->drawRoundedRect(m_rect, 9, 9);
        const int center = qRound(m_rect.center().y());
        painter->setPen(Qt::NoPen);
        painter->setBrush(m_tokens.surfaceAlt);
        painter->drawRoundedRect(QRectF(13, center - 16, 32, 32), 7, 7);
        m_icon.paint(painter, QRect(19, center - 10, 20, 20));
        painter->setBrush(m_discovered ? m_tokens.accent : m_tokens.textFaint);
        painter->drawEllipse(QPointF(m_rect.width() - 13, 13), 3.5, 3.5);
        QFont titleFont = painter->font();
        titleFont.setBold(true);
        painter->setFont(titleFont);
        painter->setPen(isSelected() ? m_tokens.selectionText : m_tokens.text);
        const int textWidth = qRound(m_rect.width()) - 72;
        painter->drawText(QRect(55, center - 21, textWidth, 22), Qt::AlignLeft | Qt::AlignVCenter,
                          painter->fontMetrics().elidedText(m_title, Qt::ElideRight, textWidth));
        titleFont.setBold(false);
        if (titleFont.pixelSize() > 0)
            titleFont.setPixelSize(std::max(11, titleFont.pixelSize() - 1));
        else
            titleFont.setPointSizeF(std::max(8.5, titleFont.pointSizeF() - 1.0));
        painter->setFont(titleFont);
        painter->setPen(isSelected() ? m_tokens.selectionText : m_tokens.textDim);
        painter->drawText(QRect(55, center + 1, textWidth, 19), Qt::AlignLeft | Qt::AlignVCenter,
                          painter->fontMetrics().elidedText(m_subtitle, Qt::ElideRight, textWidth));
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
                line.setP1(mapToScene(QPointF(m_rect.center().x(), m_rect.bottom())));
            else
                line.setP2(mapToScene(QPointF(m_rect.center().x(), m_rect.top())));
            item->setLine(line);
        }
    }

    QList<QPair<QGraphicsLineItem *, bool>> m_links;
    QString m_title;
    QString m_subtitle;
    QString m_detail;
    ThemeTokens m_tokens;
    QIcon m_icon;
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
    auto *scope = new QLabel(tr("View"));
    scope->setContentsMargins(8, 0, 4, 0);
    toolBar->addWidget(scope);
    m_focusNode = new QComboBox;
    m_focusNode->setObjectName(QStringLiteral("TopologyNodeFocus"));
    m_focusNode->setAccessibleName(tr("Topology view"));
    m_focusNode->setMinimumContentsLength(16);
    toolBar->addWidget(m_focusNode);
    toolBar->addSeparator();
    QAction *refreshAction = toolBar->addAction(
        m_icons.icon(QStringLiteral("action-refresh"), tokens.text, 16),
        tr("Reset layout"));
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
    m_view->setFrameShape(QFrame::NoFrame);
    m_view->setRenderHint(QPainter::Antialiasing, true);
    m_view->setDragMode(QGraphicsView::RubberBandDrag);
    m_view->setTransformationAnchor(QGraphicsView::NoAnchor);
    m_view->setBackgroundBrush(tokens.window);
    view->gridColor = tokens.border;
    view->focusNode = [this](const QString &node) {
        const int index = m_focusNode->findData(node);
        if (index >= 0)
            m_focusNode->setCurrentIndex(index);
    };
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
    connect(m_focusNode, &QComboBox::currentIndexChanged, this, [this, view] {
        rebuildScene(true);
        view->fitGraph();
    });
    m_details = new QLabel;
    m_details->setObjectName(QStringLiteral("TopologyDetails"));
    m_details->setTextFormat(Qt::PlainText);
    m_details->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_details->setWordWrap(true);
    m_details->setContentsMargins(14, 8, 14, 8);
    layout->addWidget(m_details);
    connect(m_scene, &QGraphicsScene::selectionChanged, this, [this] {
        const auto selected = m_scene->selectedItems();
        const auto *item = selected.size() == 1 ? dynamic_cast<TopologyItem *>(selected.first()) : nullptr;
        m_details->setText(item ? item->details() : m_focusNode->currentIndex() > 0
            ? tr("Select an interface or container for details.")
            : tr("Double-click a firewall node to see its interfaces and containers."));
    });

    m_view->setToolTip(tr("Pinch or use the mouse wheel to zoom. Two-finger scroll or middle-drag to pan."));

    connect(refreshAction, &QAction::triggered, this, [this, view] { rebuildScene(true); view->fitGraph(); });
    connect(exportSvg, &QAction::triggered, this, [this] {
        const QString path = QFileDialog::getSaveFileName(
            this, QStringLiteral("Export topology"), QStringLiteral("topology.png"),
            QStringLiteral("PNG image (*.png);;SVG drawing (*.svg)"));
        if (path.isEmpty())
            return;
        const auto bounds = m_scene->itemsBoundingRect().adjusted(-24, -24, 24, 24);
        const QSize size = bounds.size().toSize();
        if (path.endsWith(QStringLiteral(".svg"), Qt::CaseInsensitive)) {
            QSvgGenerator generator;
            generator.setFileName(path);
            generator.setSize(size);
            generator.setViewBox(QRect(QPoint(0, 0), size));
            generator.setTitle(QStringLiteral("Wulfwall topology"));
            QPainter painter(&generator);
            painter.setRenderHint(QPainter::Antialiasing, true);
            m_scene->render(&painter, QRectF(QPointF(0, 0), QSizeF(size)), bounds);
        } else {
            QImage image(size, QImage::Format_ARGB32_Premultiplied);
            image.fill(m_theme.tokens().window);
            QPainter painter(&image);
            painter.setRenderHint(QPainter::Antialiasing, true);
            m_scene->render(&painter, QRectF(QPointF(0, 0), QSizeF(size)), bounds);
            painter.end();
            image.save(path);
        }
    });

    refresh();
}

void TopologyPage::rebuildScene(bool resetLayout)
{
    QHash<QString, QPointF> positions;
    QString selected;
    const QPointF center = m_view->mapToScene(m_view->viewport()->rect().center());
    const bool preserveCenter = !resetLayout && !m_scene->items().isEmpty();
    if (preserveCenter) {
        for (auto *item : m_scene->items()) {
            const auto key = item->data(0).toString();
            if (key.isEmpty())
                continue;
            positions.insert(key, item->pos());
            if (item->isSelected())
                selected = key;
        }
    }
    m_scene->clear();
    const auto &tokens = m_theme.tokens();
    static_cast<TopologyView *>(m_view)->gridColor = tokens.border;
    const auto addCard = [&](const QString &key, const QString &title, const QString &subtitle,
                             const QString &detail, const QString &icon, const QColor &accent,
                             QPointF position, QSizeF size, bool discovered = true) {
        auto *item = new TopologyItem(title, subtitle, detail, tokens, size,
                                      m_icons.icon(icon, accent, 20), discovered);
        item->setData(0, key);
        item->setPos(positions.value(key, position));
        m_scene->addItem(item);
        item->setSelected(key == selected);
        return item;
    };
    const auto heading = [this, &tokens](const QString &title, QPointF position) {
        QFont font = m_view->font();
        font.setBold(true);
        auto *label = m_scene->addSimpleText(title, font);
        label->setBrush(tokens.text);
        label->setPos(position);
    };
    const auto nodeAccent = [&tokens](const domain::Node &node) {
        if (node.isLocal)
            return tokens.info;
        return node.isProduction() ? tokens.accent : tokens.warning;
    };
    const auto addNode = [&](const domain::Node &node, const QString &subtitle, QPointF position) {
        const auto key = core::uuidToString(node.id);
        const auto summary = tr("%1 · %2\n%3")
            .arg(domain::nodeEnvironmentTable.labelOf(static_cast<int>(node.environment)),
                 domain::firewallBackendTable.labelOf(static_cast<int>(node.backend)), node.connectionSummary());
        auto *card = addCard(key, node.displayName, subtitle, summary, QStringLiteral("nav-nodes"),
                             nodeAccent(node), position, QSizeF(252, 82), node.lastDiscoveryAt.isValid());
        card->setData(1, key);
        return card;
    };

    const auto *focused = m_workspace.findNode(core::uuidFromStringOrNil(m_focusNode->currentData().toString()));
    if (!focused) {
        const auto &nodes = m_workspace.nodeList();
        heading(tr("Firewall nodes"), QPointF(0, 0));
        constexpr int columns = 3;
        int index = 0;
        for (const auto &node : nodes) {
            const auto interfaces = m_workspace.discovery().interfaces(node.id);
            const auto containers = m_workspace.discovery().containers(node.id);
            const auto subtitle = node.lastDiscoveryAt.isValid() || (interfaces && !interfaces->isEmpty())
                || (containers && !containers->isEmpty())
                ? tr("%1 interfaces · %2 containers").arg(interfaces ? interfaces->size() : 0)
                                                       .arg(containers ? containers->size() : 0)
                : tr("Discovery pending");
            addNode(node, subtitle, QPointF((index % columns) * 274, 38 + (index / columns) * 104));
            ++index;
        }
        if (nodes.isEmpty())
            heading(tr("Add a firewall node to populate the topology."), QPointF(0, 38));

        const qreal networksY = 62 + std::max(1, (index + columns - 1) / columns) * 104;
        index = 0;
        for (const auto &object : m_workspace.objectList()) {
            const bool vpn = object.type == domain::ObjectType::VpnNetwork;
            if (!vpn && object.type != domain::ObjectType::DockerNetwork)
                continue;
            if (index == 0)
                heading(tr("Configured networks"), QPointF(0, networksY));
            const auto value = object.displayValue();
            addCard(core::uuidToString(object.id), object.name, value, value,
                    vpn ? QStringLiteral("nav-vpn") : QStringLiteral("nav-docker"),
                    vpn ? tokens.success : tokens.info,
                    QPointF((index % columns) * 274, networksY + 36 + (index / columns) * 76),
                    QSizeF(252, 62), false);
            ++index;
        }
    } else {
        constexpr int laneWidth = 458;
        constexpr int itemSpacing = 218;
        constexpr int sectionY = 140;
        constexpr int cardsY = 178;
        const auto key = core::uuidToString(focused->id);
        auto *node = addNode(*focused, domain::firewallBackendTable.labelOf(static_cast<int>(focused->backend)),
                             QPointF(318, 0));
        const auto addLane = [&](const QString &title, qreal x, qsizetype count) {
            heading(tr("%1 (%2)").arg(title).arg(count), QPointF(x, sectionY));
            auto *line = m_scene->addLine(QLineF(QPointF(), QPointF(x + 210, sectionY - 16)), QPen(tokens.borderStrong, 1));
            line->setZValue(-1);
            node->attach(line, true);
        };
        const auto interfaces = m_workspace.discovery().interfaces(focused->id);
        addLane(tr("Interfaces"), 0, interfaces ? interfaces->size() : 0);
        int index = 0;
        if (interfaces) {
            for (const auto &iface : *interfaces) {
                QStringList addresses;
                for (const auto &address : iface.addresses)
                    addresses.append(QStringLiteral("%1/%2").arg(address.address, QString::number(address.prefixLength)));
                const auto displayAddresses = addresses.isEmpty() ? tr("No address") : addresses.join(QStringLiteral(", "));
                addCard(key + QStringLiteral("/interface/") + iface.name, iface.name, displayAddresses,
                        tr("%1\n%2").arg(iface.kind, displayAddresses), QStringLiteral("nav-interfaces"),
                        iface.vpn ? tokens.success : iface.dockerManaged ? tokens.info : tokens.textDim,
                        QPointF((index % 2) * itemSpacing, cardsY + (index / 2) * 76), QSizeF(202, 62));
                ++index;
            }
        }
        if (index == 0)
            heading(tr("No interfaces discovered"), QPointF(0, cardsY));

        const auto containers = m_workspace.discovery().containers(focused->id);
        addLane(tr("Containers"), laneWidth, containers ? containers->size() : 0);
        index = 0;
        if (containers) {
            for (const auto &container : *containers) {
                const auto title = container.name.isEmpty() ? container.containerId.left(12) : container.name;
                addCard(key + QStringLiteral("/container/") + container.containerId, title, container.image,
                        QStringLiteral("%1 · %2\n%3\n%4").arg(container.image, container.state,
                            container.addresses.join(QStringLiteral(", ")),
                            container.publishedPorts.join(QStringLiteral(", "))),
                        QStringLiteral("nav-docker"), tokens.info,
                        QPointF(laneWidth + (index % 2) * itemSpacing, cardsY + (index / 2) * 76), QSizeF(202, 62));
                ++index;
            }
        }
        if (index == 0)
            heading(tr("No containers discovered"), QPointF(laneWidth, cardsY));
    }

    if (selected.isEmpty() || m_scene->selectedItems().isEmpty())
        m_details->setText(focused ? tr("Select an interface or container for details.")
                                   : tr("Double-click a firewall node to see its interfaces and containers."));
    m_scene->setSceneRect(m_scene->itemsBoundingRect().adjusted(-400, -400, 400, 400));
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
    const auto previous = m_focusNode->currentData().toString();
    {
        const QSignalBlocker blocker(m_focusNode);
        m_focusNode->clear();
        m_focusNode->addItem(tr("All nodes"), QString());
        for (const auto &node : m_workspace.nodeList())
            m_focusNode->addItem(node.displayName, core::uuidToString(node.id));
        m_focusNode->setCurrentIndex(std::max(0, m_focusNode->findData(previous)));
    }
    const bool resetLayout = previous != m_focusNode->currentData().toString();
    rebuildScene(resetLayout);
    if (resetLayout)
        static_cast<TopologyView *>(m_view)->fitGraph();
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
