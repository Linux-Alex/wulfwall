// Wulfwall — GUI shell regression tests.
//
// These cover defects a model-only test cannot see: navigation contrast, the start
// page, dock title buttons, and the full drag-and-drop path from the object
// library into a policy cell.
// SPDX-License-Identifier: MIT
#include "TestSupport.h"

#include "MainWindow.h"
#include "GuiSettings.h"
#include "domain/BuiltinObjects.h"
#include "database/DeploymentRepository.h"
#include "gui/IconProvider.h"
#include "gui/Theme.h"
#include "gui/UndoBridge.h"
#include "gui/models/ObjectLibraryModel.h"
#include "gui/GuiSettings.h"
#include "gui/pages/ServerOperations.h"
#include "delegates/ObjectChipsDelegate.h"
#include "dialogs/Dialogs.h"
#include "gui/models/PolicyTableModel.h"
#include "pages/Pages.h"
#include "pages/PolicyEditorPage.h"
#include "pages/SshIdentities.h"
#include "pages/UpdatesPanel.h"

#include <QAbstractButton>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDockWidget>
#include <QFileInfo>
#include <QGraphicsView>
#include <QGraphicsItem>
#include <QHeaderView>
#include <QNativeGestureEvent>
#include <QLabel>
#include <QLineEdit>
#include <QDialogButtonBox>
#include <QPushButton>
#include <QTimer>
#include <QTemporaryFile>
#include <QDir>
#include <QListWidget>
#include <QMimeData>
#include <QPlainTextEdit>
#include <QScrollBar>
#include <QStackedWidget>
#include <QTest>
#include <QPainter>
#include <QSignalSpy>
#include <QSvgRenderer>
#include <QTableView>
#include <QTableWidget>
#include <QToolBar>
#include <QToolButton>
#include <QTreeView>
#include <QWheelEvent>

using namespace ww;
using namespace ww::gui;

namespace {

int luminance(const QColor &colour)
{
    return qRound(0.299 * colour.red() + 0.587 * colour.green() + 0.114 * colour.blue());
}

/// Absolute difference in perceived luminance; below ~40 is hard to read.
int contrast(const QColor &a, const QColor &b)
{
    return std::abs(luminance(a) - luminance(b));
}

} // namespace

class TestGuiShell : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void cleanupTestCase();

    void navigationHasLabelsAndContrast();
    void navigationStartsOnDashboard();
    void firewallScopeFollowsNodeSelection();
    void restoresLastPageAndKeepsSettingsFreeOfPolicyActions();
    void topologyPinchAndSelection();
    void navigationHasGroupHeaders();
    void lightThemeStaysLegible();
    void tableDisplayPreferencesUpdateWorkspace();
    void desktopStartupUpdatePreferencePersists();
    void sshIdentitiesShowNodeAndPurpose();
    void dockTitleButtonsAreClickable();
    void objectLibraryOffersSearch();
    void objectLibraryShowsIcons();
    void dragFromLibraryDropsIntoRule();
    void dropOnSectionHeaderCreatesRule();
    void disabledRulesAreStruckThrough();
    void objectColumnsReportReadableWidth();
    void policyTableInvitesContextMenu();
    void objectEditorExplainsEveryType();
    void objectEditorManagesGroupMembers();
    void multiLineCellsGrowRows();
    void objectFilterKeepsSectionHeaders();
    void objectFilterBannerRestoresRules();
    void doubleClickOpensRuleProperties();
    void rulePropertiesPreserveDescriptionBackedComments();
    void serverLogFilesReadThroughTheSelectedNode();
    void deletingPolicyRequiresItsName();
    void chipLabelsAreFullyLaidOut();
    void historyPagesShowSelectedRecords();
    void deployDialogGatesTheLiveBackend();
    void collapsingASectionKeepsHeadersReadable();
    void actionCombosKeepTheirLabel();
    void dockCloseButtonIsAPlainCross();
    void brandMarkIsRendered();

private:
    std::unique_ptr<test::TempWorkspace> m_fixture;
    std::unique_ptr<MainWindow> m_window;
    QListWidget *m_navigation{nullptr};
    PolicyEditorPage *m_editor{nullptr};
};

void TestGuiShell::initTestCase()
{
    m_fixture = std::make_unique<test::TempWorkspace>(true);
    QVERIFY2(m_fixture->isValid(), qPrintable(m_fixture->error().toString()));

    qputenv("WULFWALL_CONFIG_DIR", QFileInfo(m_fixture->path()).absolutePath().toUtf8());
    m_window = std::make_unique<MainWindow>(*m_fixture->workspace());
    m_window->resize(1400, 900);
    m_window->show();
    QTest::qWait(150);

    m_navigation = m_window->findChild<QListWidget *>(QStringLiteral("NavigationList"));
    QVERIFY(m_navigation != nullptr);
    m_editor = m_window->findChild<PolicyEditorPage *>();
    QVERIFY(m_editor != nullptr);
}

void TestGuiShell::cleanupTestCase()
{
    m_window.reset();
    m_fixture.reset();
}

void TestGuiShell::navigationHasLabelsAndContrast()
{
    QVERIFY(m_navigation->count() >= 16);
    const QColor background = m_navigation->palette().color(QPalette::Base);
    int labelled = 0;
    for (int row = 0; row < m_navigation->count(); ++row) {
        const QListWidgetItem *item = m_navigation->item(row);
        if (!item->flags().testFlag(Qt::ItemIsEnabled))
            continue; // group header
        QVERIFY2(!item->text().isEmpty(), "a navigation destination has no label");
        const QColor colour = item->foreground().color();
        QVERIFY2(colour.isValid(), "a navigation label has no explicit colour");
        // The reported defect: label colour equal to the background.
        QVERIFY2(contrast(colour, background) > 40,
                 qPrintable(QStringLiteral("navigation label \"%1\" has no contrast against the "
                                           "list background")
                                .arg(item->text())));
        QVERIFY2(!item->icon().isNull(),
                 qPrintable(QStringLiteral("navigation entry \"%1\" has no icon").arg(item->text())));
        ++labelled;
    }
    QVERIFY2(labelled >= 16, "expected at least 16 labelled destinations");
}

void TestGuiShell::navigationStartsOnDashboard()
{
    int firstDestination = -1;
    for (int row = 0; row < m_navigation->count(); ++row) {
        if (m_navigation->item(row)->flags().testFlag(Qt::ItemIsEnabled)) {
            firstDestination = row;
            break;
        }
    }
    QVERIFY(firstDestination >= 0);
    QCOMPARE(m_navigation->item(firstDestination)->text(), QStringLiteral("Dashboard"));
    QCOMPARE(m_navigation->currentRow(), firstDestination);

    auto *stack = m_window->findChild<QStackedWidget *>();
    QVERIFY(stack != nullptr);
    QCOMPARE(stack->currentWidget(), static_cast<QWidget *>(m_window->findChild<DashboardPage *>()));
    for (int row = 0; row < m_navigation->count(); ++row) {
        if (m_navigation->item(row)->text() == QStringLiteral("Access policies")) {
            m_navigation->setCurrentRow(row);
            break;
        }
    }
    QCOMPARE(stack->currentWidget(), static_cast<QWidget *>(m_editor));
    auto *nodeBar = m_window->findChild<QToolBar *>(QStringLiteral("NodeToolBar"));
    QVERIFY(nodeBar);
    auto *policySelector = nodeBar->findChild<QComboBox *>(QStringLiteral("AccessPolicySelector"));
    QVERIFY(policySelector);
    QTRY_VERIFY(policySelector->isVisible());
    QCOMPARE(m_editor->findChildren<QToolBar *>().size(), 1);
}

void TestGuiShell::firewallScopeFollowsNodeSelection()
{
    auto *nodes = m_window->findChild<QComboBox *>(QStringLiteral("FirewallNodeSelector"));
    auto *policies = m_window->findChild<QComboBox *>(QStringLiteral("AccessPolicySelector"));
    QVERIFY(nodes);
    QVERIFY(policies);
    auto *workspace = m_fixture->workspace();
    const auto originalId = workspace->policyId();
    const int original = nodes->currentIndex();
    QVERIFY(!originalId.isNull());

    for (const db::PolicySummary &summary : workspace->policySummaries()) {
        if (summary.id == originalId || summary.kind != domain::PolicyKind::Access
            || summary.nodeId.isNull() || summary.nodeId == workspace->policy().nodeId)
            continue;
        const int chosen = nodes->findData(core::uuidToString(summary.nodeId));
        QVERIFY(chosen >= 0);
        emit nodes->activated(chosen);
        QCOMPARE(workspace->policyId(), summary.id);
        QCOMPARE(policies->currentData().toString(), core::uuidToString(summary.id));
        QCOMPARE(policies->findData(core::uuidToString(originalId)), -1);
        emit nodes->activated(original);
        QCOMPARE(workspace->policyId(), originalId);
        return;
    }
    QFAIL("Expected seeded policies on two separate nodes");
}

void TestGuiShell::restoresLastPageAndKeepsSettingsFreeOfPolicyActions()
{
    const int original = m_navigation->currentRow();
    int monitoring = -1;
    int settings = -1;
    for (int row = 0; row < m_navigation->count(); ++row) {
        const QString label = m_navigation->item(row)->text();
        if (label == QStringLiteral("Monitoring"))
            monitoring = row;
        if (label == QStringLiteral("Settings"))
            settings = row;
    }
    QVERIFY(monitoring >= 0);
    QVERIFY(settings >= 0);
    m_navigation->setCurrentRow(monitoring);
    const int top = m_navigation->mapTo(m_window.get(), QPoint()).y();
    auto *page = m_window->findChild<QStackedWidget *>()->currentWidget();
    auto *table = page->findChild<QTableWidget *>(QStringLiteral("DiscoveryTable"));
    QVERIFY(table);
    QCOMPARE(table->horizontalHeader()->sectionResizeMode(0), QHeaderView::Interactive);
    table->setColumnWidth(0, 237);
    table->setColumnHidden(2, true);
    auto *discovery = qobject_cast<DiscoveryPage *>(page);
    QVERIFY(discovery);
    auto *activity = page->findChild<QWidget *>(QStringLiteral("DiscoveryActivity"));
    QVERIFY(activity);
    const auto nodeId = m_fixture->workspace()->policy().nodeId;
    discovery->setNode(nodeId);
    discovery->setDiscoveryActivity(nodeId, QStringLiteral("Reading listening services…"));
    QVERIFY(activity->isVisible());
    discovery->setDiscoveryActivity(nodeId, {});
    QVERIFY(activity->isHidden());

    m_navigation->setCurrentRow(settings);
    auto *nodeBar = m_window->findChild<QToolBar *>(QStringLiteral("NodeToolBar"));
    QVERIFY(nodeBar);
    QVERIFY(!nodeBar->isVisible());
    QCOMPARE(m_navigation->mapTo(m_window.get(), QPoint()).y(), top);
    m_window->close();

    MainWindow reopened(*m_fixture->workspace());
    auto *navigation = reopened.findChild<QListWidget *>(QStringLiteral("NavigationList"));
    QCOMPARE(navigation->currentItem()->text(), QStringLiteral("Settings"));
    navigation->setCurrentRow(monitoring);
    auto *restored = reopened.findChild<QStackedWidget *>()->currentWidget()
        ->findChild<QTableWidget *>(QStringLiteral("DiscoveryTable"));
    QVERIFY(restored);
    QCOMPARE(restored->columnWidth(0), 237);
    QVERIFY(restored->isColumnHidden(2));

    m_window->show();
    m_navigation->setCurrentRow(original);
}

void TestGuiShell::topologyPinchAndSelection()
{
    const int original = m_navigation->currentRow();
    for (int row = 0; row < m_navigation->count(); ++row) {
        if (m_navigation->item(row)->text() == QStringLiteral("Topology")) {
            m_navigation->setCurrentRow(row);
            break;
        }
    }
    auto *view = m_window->findChild<QGraphicsView *>(QStringLiteral("TopologyCanvas"));
    QVERIFY(view);
    QVERIFY(view->isVisible());
    auto *focus = m_window->findChild<QComboBox *>(QStringLiteral("TopologyNodeFocus"));
    QVERIFY(focus);
    QVERIFY(focus->count() >= 3);
    QList<QPointF> nodePositions;
    for (auto *item : view->scene()->items()) {
        if (!item->data(1).toString().isEmpty())
            nodePositions.append(item->pos());
    }
    QVERIFY(nodePositions.size() >= 2);
    QCOMPARE(nodePositions.at(0).y(), nodePositions.at(1).y());
    QVERIFY(nodePositions.at(0).x() != nodePositions.at(1).x());
    const qreal before = view->transform().m11();
    const QPointF point = view->viewport()->rect().center();
    QNativeGestureEvent pinch(Qt::ZoomNativeGesture, QPointingDevice::primaryPointingDevice(),
                              2, point, point, view->viewport()->mapToGlobal(point.toPoint()),
                              0.12, QPointF());
    QCoreApplication::sendEvent(view->viewport(), &pinch);
    QVERIFY(view->transform().m11() > before);
    auto *vertical = view->verticalScrollBar();
    QVERIFY(vertical->maximum() > vertical->minimum());
    vertical->setValue(vertical->maximum());
    const qreal pinched = view->transform().m11();
    QWheelEvent scroll(point, view->viewport()->mapToGlobal(point.toPoint()),
                       QPoint(0, 40), QPoint(), Qt::NoButton, Qt::NoModifier,
                       Qt::ScrollUpdate, false);
    QCoreApplication::sendEvent(view->viewport(), &scroll);
    QVERIFY(vertical->value() < vertical->maximum());
    QCOMPARE(view->transform().m11(), pinched);
    for (auto *item : view->scene()->items()) {
        if (item->flags().testFlag(QGraphicsItem::ItemIsSelectable)) {
            item->setSelected(true);
            break;
        }
    }
    auto *details = m_window->findChild<QLabel *>(QStringLiteral("TopologyDetails"));
    QVERIFY(details);
    QVERIFY(details->text().contains(QLatin1Char('\n')));
    focus->setCurrentIndex(1);
    int focusedNodes = 0;
    for (auto *item : view->scene()->items()) {
        if (!item->data(1).toString().isEmpty())
            ++focusedNodes;
    }
    QCOMPARE(focusedNodes, 1);
    focus->setCurrentIndex(0);
    m_navigation->setCurrentRow(original);
}

void TestGuiShell::navigationHasGroupHeaders()
{
    int headers = 0;
    for (int row = 0; row < m_navigation->count(); ++row) {
        if (!m_navigation->item(row)->flags().testFlag(Qt::ItemIsEnabled))
            ++headers;
    }
    QVERIFY2(headers >= 3, "expected navigation group headers");
}

void TestGuiShell::lightThemeStaysLegible()
{
    m_window->applyTheme(ThemeMode::Light, Density::Comfortable);
    QTest::qWait(80);

    const QColor background = m_navigation->palette().color(QPalette::Base);
    int checked = 0;
    for (int row = 0; row < m_navigation->count(); ++row) {
        const QListWidgetItem *item = m_navigation->item(row);
        if (!item->flags().testFlag(Qt::ItemIsEnabled))
            continue;
        const QColor colour = item->foreground().color();
        QVERIFY2(contrast(colour, background) > 40,
                 qPrintable(QStringLiteral("light theme: navigation label \"%1\" has no contrast")
                                .arg(item->text())));
        QVERIFY2(!item->icon().isNull(), "light theme: navigation icon is missing");
        ++checked;
    }
    QVERIFY(checked >= 16);

    // The policy editor's chips delegate and tool bar use the same providers, so a
    // repaint must not crash and the model must still expose object references.
    QVERIFY(m_editor->model()->rowCount() > 0);
    const QModelIndex cell = m_editor->model()->index(1, PolicyTableModel::Source);
    QVERIFY(!m_editor->model()->data(cell, PolicyTableModel::ObjectRefsRole)
                 .value<QList<domain::ObjectRef>>()
                 .isEmpty());

    m_window->applyTheme(ThemeMode::Dark, Density::Comfortable);
    QTest::qWait(50);
}

void TestGuiShell::tableDisplayPreferencesUpdateWorkspace()
{
    auto *stripes = static_cast<QCheckBox *>(nullptr);
    auto *grid = static_cast<QCheckBox *>(nullptr);
    for (auto *option : m_window->findChildren<QCheckBox *>()) {
        if (option->text() == QStringLiteral("Alternate row shading"))
            stripes = option;
        if (option->text() == QStringLiteral("Show table gridlines"))
            grid = option;
    }
    auto *font = m_window->findChild<QComboBox *>(QStringLiteral("TableDisplayTextSize"));
    QVERIFY(stripes && grid && font);
    stripes->setChecked(true);
    grid->setChecked(true);
    const int size = font->findData(16);
    QVERIFY(size >= 0);
    emit font->activated(size);
    QCOMPARE(m_editor->view()->alternatingRowColors(), true);
    QCOMPARE(m_editor->view()->showGrid(), true);
    QCOMPARE(m_editor->view()->font().pixelSize(), 16);
    stripes->setChecked(false);
    grid->setChecked(false);
    emit font->activated(0);
}

void TestGuiShell::desktopStartupUpdatePreferencePersists()
{
    const auto name = QStringLiteral("DesktopUpdateStartupCheck");
    auto *startupCheck = m_window->findChild<QCheckBox *>(name);
    QVERIFY(startupCheck);
    QVERIFY(startupCheck->isChecked());

    startupCheck->setChecked(false);
    UpdatesPanel reopened(*m_fixture->workspace());
    auto *savedCheck = reopened.findChild<QCheckBox *>(name);
    QVERIFY(savedCheck);
    QVERIFY(!savedCheck->isChecked());

    startupCheck->setChecked(true);
    UpdatesPanel reenabled(*m_fixture->workspace());
    auto *reenabledCheck = reenabled.findChild<QCheckBox *>(name);
    QVERIFY(reenabledCheck);
    QVERIFY(reenabledCheck->isChecked());
}

void TestGuiShell::sshIdentitiesShowNodeAndPurpose()
{
    QTemporaryFile routine;
    QTemporaryFile administrator;
    QVERIFY(routine.open());
    QVERIFY(administrator.open());
    domain::Node node;
    node.id = core::newUuid();
    node.displayName = QStringLiteral("Test firewall");
    node.sshUser = QStringLiteral("wulfwall-agent");
    node.identityFile = routine.fileName();
    auto settings = guiSettings();
    const auto group = QStringLiteral("updates/agent/") + core::uuidToString(node.id);
    settings.setValue(group + QStringLiteral("/user"), QStringLiteral("operator"));
    settings.setValue(group + QStringLiteral("/identityFile"), administrator.fileName());
    settings.sync();

    QStringList managementRow;
    QStringList administratorRow;
    QTimer::singleShot(0, m_window.get(), [&] {
        auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
        if (auto *table = dialog->findChild<QTableWidget *>(QStringLiteral("SshIdentityLibrary"));
            table && table->rowCount() >= 2) {
            for (int column = 0; column < 4; ++column) {
                managementRow << table->item(0, column)->text();
                administratorRow << table->item(1, column)->text();
            }
        }
        dialog->reject();
    });
    showSshIdentities(m_window.get(), {node}, &node);
    QCOMPARE(managementRow, (QStringList{node.displayName, QStringLiteral("Routine management"),
                                       node.sshUser, QFileInfo(routine.fileName()).fileName()}));
    QCOMPARE(administratorRow, (QStringList{node.displayName, QStringLiteral("Agent updates"),
                                           QStringLiteral("operator"), QFileInfo(administrator.fileName()).fileName()}));

    QString selectedIdentity;
    int routineIndex = 0;
    QTimer::singleShot(0, m_window.get(), [&] {
        auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
        if (auto *choices = dialog->findChild<QComboBox *>(QStringLiteral("AdministratorIdentityChoices"))) {
            selectedIdentity = choices->currentData().toString();
            routineIndex = choices->findData(routine.fileName());
        }
        dialog->reject();
    });
    QVERIFY(!chooseAdministratorSshIdentity(m_window.get(), {node}, node, true));
    QCOMPARE(selectedIdentity, administrator.fileName());
    QCOMPARE(routineIndex, -1);
    settings.remove(group);
}

void TestGuiShell::dockTitleButtonsAreClickable()
{
    // The title bar is ours, so both controls have to be a real target: the platform
    // default for dock buttons is about 13 px and almost impossible to hit.
    const auto docks = m_window->findChildren<QDockWidget *>();
    QVERIFY(!docks.isEmpty());
    int checked = 0;
    for (QDockWidget *dock : docks) {
        for (const QString &name : {QStringLiteral("DockCloseButton"),
                                    QStringLiteral("DockFloatButton")}) {
            auto *button = dock->findChild<QAbstractButton *>(name);
            QVERIFY2(button != nullptr,
                     qPrintable(QStringLiteral("dock \"%1\" has no %2")
                                    .arg(dock->windowTitle(), name)));
            QVERIFY2(button->minimumWidth() >= 18 && button->minimumHeight() >= 18,
                     qPrintable(QStringLiteral("%1 in \"%2\" is only %3x%4")
                                    .arg(name, dock->windowTitle())
                                    .arg(button->minimumWidth())
                                    .arg(button->minimumHeight())));
            ++checked;
        }
    }
    QVERIFY2(checked > 0, "no dock title buttons were found to verify");
}

void TestGuiShell::objectLibraryOffersSearch()
{
    bool found = false;
    for (const QLineEdit *edit : m_window->findChildren<QLineEdit *>()) {
        if (edit->placeholderText().contains(QStringLiteral("Search objects"), Qt::CaseInsensitive))
            found = true;
    }
    QVERIFY2(found, "the object library has no search field");
}

void TestGuiShell::objectLibraryShowsIcons()
{
    const auto trees = m_window->findChildren<QTreeView *>();
    QVERIFY(!trees.isEmpty());
    bool iconsFound = false;
    for (QTreeView *tree : trees) {
        if (tree->model() == nullptr || tree->model()->rowCount() == 0)
            continue;
        const QModelIndex category = tree->model()->index(0, 0);
        if (category.data(Qt::DecorationRole).isValid())
            iconsFound = true;
    }
    QVERIFY2(iconsFound, "objects are listed without icons");
}

void TestGuiShell::dragFromLibraryDropsIntoRule()
{
    auto *workspace = m_fixture->workspace();
    ObjectLibraryModel library(*workspace);
    UndoBridge bridge;
    PolicyTableModel policy(*workspace, bridge);

    QModelIndex hostIndex;
    for (int row = 0; row < library.rowCount() && !hostIndex.isValid(); ++row) {
        const QModelIndex category = library.index(row, 0);
        for (int child = 0; child < library.rowCount(category); ++child) {
            const QModelIndex object = library.index(child, 0, category);
            const auto type = static_cast<domain::ObjectType>(
                object.data(ObjectLibraryModel::ObjectTypeRole).toInt());
            if (type == domain::ObjectType::Ipv4Host || type == domain::ObjectType::Ipv4Subnet) {
                hostIndex = object;
                break;
            }
        }
    }
    QVERIFY(hostIndex.isValid());
    std::unique_ptr<QMimeData> mime(library.mimeData({hostIndex}));
    QVERIFY(mime != nullptr);
    QVERIFY(mime->hasFormat(QString::fromLatin1(ObjectLibraryModel::ObjectMimeType)));

    const int row = policy.ruleRows().first();
    const domain::Rule *rule = policy.ruleAt(row);
    QVERIFY(rule != nullptr);
    const core::Uuid ruleId = rule->id;
    const QList<core::Uuid> before = rule->sources;

    // This is the call a view makes when a drop lands ON an item: row and column
    // are -1 and the target cell arrives as "parent". It used to be ignored.
    const QModelIndex cell = policy.index(row, PolicyTableModel::Source);
    QVERIFY(policy.dropMimeData(mime.get(), Qt::CopyAction, -1, -1, cell));

    const domain::Rule *updated = workspace->policy().findRule(ruleId);
    QVERIFY(updated != nullptr);
    QVERIFY2(updated->sources != before, "the dropped object was not added to the rule");
    QVERIFY(!updated->sources.isEmpty());
}

void TestGuiShell::dropOnSectionHeaderCreatesRule()
{
    auto *workspace = m_fixture->workspace();
    ObjectLibraryModel library(*workspace);
    UndoBridge bridge;
    PolicyTableModel policy(*workspace, bridge);

    QModelIndex serviceIndex;
    for (int row = 0; row < library.rowCount() && !serviceIndex.isValid(); ++row) {
        const QModelIndex category = library.index(row, 0);
        for (int child = 0; child < library.rowCount(category); ++child) {
            const QModelIndex object = library.index(child, 0, category);
            if (object.data(ObjectLibraryModel::ObjectTypeRole).toInt()
                == static_cast<int>(domain::ObjectType::TcpService)) {
                serviceIndex = object;
                break;
            }
        }
    }
    QVERIFY(serviceIndex.isValid());
    std::unique_ptr<QMimeData> mime(library.mimeData({serviceIndex}));
    QVERIFY(mime != nullptr);

    const int before = workspace->policy().ruleCount();
    QVERIFY(policy.isSectionRow(0));
    const QModelIndex header = policy.index(0, PolicyTableModel::Service);
    QVERIFY(policy.dropMimeData(mime.get(), Qt::CopyAction, -1, -1, header));
    QCOMPARE(workspace->policy().ruleCount(), before + 1);

    QVERIFY(bridge.stack()->canUndo());
    bridge.stack()->undo();
    QCOMPARE(workspace->policy().ruleCount(), before);
}

void TestGuiShell::disabledRulesAreStruckThrough()
{
    auto *workspace = m_fixture->workspace();
    UndoBridge bridge;
    PolicyTableModel policy(*workspace, bridge);
    const int row = policy.ruleRows().first();
    const QModelIndex cell = policy.index(row, PolicyTableModel::Action);

    // The strike is a single continuous line painted by the view, so the model
    // exposes a flag for it instead of a per-word font decoration.
    QVERIFY(!policy.data(cell, PolicyTableModel::DisabledRole).toBool());
    QVERIFY2(!policy.data(cell, Qt::FontRole).value<QFont>().strikeOut(),
             "per-word strike-out must not be used: the row is struck as a whole");

    QVERIFY(policy.setRulesEnabled({row}, false));
    QVERIFY2(policy.data(cell, PolicyTableModel::DisabledRole).toBool(),
             "a disabled rule must be marked for the continuous strike line");

    bridge.stack()->undo();
    QVERIFY(!policy.data(cell, PolicyTableModel::DisabledRole).toBool());
}

void TestGuiShell::objectColumnsReportReadableWidth()
{
    auto *workspace = m_fixture->workspace();
    UndoBridge bridge;
    PolicyTableModel policy(*workspace, bridge);
    ThemeManager theme;
    IconProvider icons;
    ObjectChipsDelegate delegate(theme, icons);

    const QFontMetrics metrics(QApplication::font());

    // Every object name must be readable in one chip: the column reports at least
    // the width of its widest chip, and a cell with several objects grows
    // downwards (multi-line) instead of eliding them.
    bool checked = false;
    for (const int row : policy.ruleRows()) {
        const QModelIndex cell = policy.index(row, PolicyTableModel::Service);
        const auto refs = policy.data(cell, PolicyTableModel::ObjectRefsRole)
                              .value<QList<domain::ObjectRef>>();
        if (refs.isEmpty())
            continue;
        const QSize hint = delegate.sizeHint(QStyleOptionViewItem{}, cell);
        int widestLabel = 0;
        for (const domain::ObjectRef &ref : refs) {
            const QString label = ObjectChipsDelegate::chipLabel(
                ref, PolicyTableModel::Service);
            widestLabel = std::max(widestLabel, metrics.horizontalAdvance(label));
        }
        QVERIFY2(hint.width() >= widestLabel,
                 qPrintable(QStringLiteral("service column reports %1 px for a %2 px label")
                                .arg(hint.width())
                                .arg(widestLabel)));
        // Longest label + icon + padding is not allowed to be cut off.
        QVERIFY2(hint.height() >= metrics.height(),
                 "service cell is too short for one line of text");
        checked = true;
        break;
    }
    QVERIFY2(checked, "no rule with service references was found");

    // A cell with many objects needs more height than a single-chip cell.
    domain::ObjectRef ref;
    ref.name = QStringLiteral("A wide service name");
    ref.value = QStringLiteral("8443");
    QList<domain::ObjectRef> many;
    for (int i = 0; i < 8; ++i)
        many.append(ref);
    const int availableWidth = 180;
    const auto chips = ObjectChipsDelegate::layoutChips(
        many, availableWidth, QApplication::font(), QRect(0, 0, 180, 400),
        PolicyTableModel::Service);
    QCOMPARE(chips.size(), many.size());
    int lines = 1;
    for (const ChipRect &chip : chips)
        lines = std::max(lines, chip.rect.top() / 40 + 1);
    QVERIFY2(lines > 1, "chips must wrap onto additional lines when the cell is narrow");
}

void TestGuiShell::policyTableInvitesContextMenu()
{
    // A right-click menu on rules and cells is a stated requirement, and the
    // handler is only reachable when the view asks for custom menus.
    QCOMPARE(m_editor->view()->contextMenuPolicy(), Qt::CustomContextMenu);
    QVERIFY(m_editor->view()->acceptDrops());
}

void TestGuiShell::objectEditorExplainsEveryType()
{
    IconProvider icons;
    ThemeManager theme;
    int checked = 0;
    for (const domain::ObjectType type : domain::allObjectTypes()) {
        domain::NetworkObject object;
        object.id = core::newUuid();
        object.type = type;
        object.name = QStringLiteral("Test %1").arg(domain::objectTypeLabel(type));
        object.value = domain::objectValuePlaceholder(type);

        ObjectEditorDialog dialog(*m_fixture->workspace(), theme, icons,
                                  ObjectEditorDialog::Mode::Create, object);
        const auto guidance = dialog.findChild<QLabel *>(QStringLiteral("ObjectGuidance"));
        QVERIFY2(guidance != nullptr,
                 qPrintable(QStringLiteral("no guidance panel for type %1")
                                .arg(domain::objectTypeLabel(type))));
        const QString guidanceText = guidance->text();
        QVERIFY2(!guidanceText.trimmed().isEmpty(),
                 qPrintable(QStringLiteral("empty guidance for type %1")
                                .arg(domain::objectTypeLabel(type))));
        // Every type explains what it matches and where it can be used.
        QVERIFY2(guidanceText.contains(QStringLiteral("Used in"), Qt::CaseInsensitive)
                     || guidanceText.contains(QStringLiteral("Service"))
                     || guidanceText.contains(QStringLiteral("Source")),
                 qPrintable(QStringLiteral("guidance for %1 says where it is used: %2")
                                .arg(domain::objectTypeLabel(type), guidanceText.left(120))));
        ++checked;
    }
    QVERIFY(checked >= 20);
}

void TestGuiShell::objectEditorManagesGroupMembers()
{
    auto &workspace = *m_fixture->workspace();
    const auto &objects = workspace.objectList();
    const auto group = std::find_if(objects.cbegin(), objects.cend(), [](const auto &object) {
        return object.isGroup() && !object.members.isEmpty();
    });
    QVERIFY(group != objects.cend());
    const auto *member = workspace.findObject(group->members.first());
    QVERIFY(member);
    ThemeManager theme;
    IconProvider icons;
    ObjectEditorDialog editor(workspace, theme, icons, ObjectEditorDialog::Mode::Edit, *group);
    auto *available = editor.findChild<QListWidget *>(QStringLiteral("AvailableGroupMembers"));
    auto *members = editor.findChild<QListWidget *>(QStringLiteral("CurrentGroupMembers"));
    auto *add = editor.findChild<QPushButton *>(QStringLiteral("AddGroupMembers"));
    auto *remove = editor.findChild<QPushButton *>(QStringLiteral("RemoveGroupMembers"));
    QVERIFY(available && members && add && remove);
    QVERIFY(available->count() > 0);
    QVERIFY(!add->isEnabled());
    QVERIFY(!remove->isEnabled());
    available->setCurrentRow(0);
    const auto id = core::uuidFromStringOrNil(available->currentItem()->data(Qt::UserRole).toString());
    QVERIFY(!id.isNull());
    add->click();
    QCOMPARE(members->count(), group->members.size() + 1);
    QVERIFY(editor.result().members.contains(id));
    members->setCurrentRow(members->count() - 1);
    remove->click();
    QCOMPARE(editor.result().members, group->members);

    ObjectEditorDialog memberEditor(workspace, theme, icons, ObjectEditorDialog::Mode::Edit, *member);
    auto *inspect = memberEditor.findChild<QPushButton *>(QStringLiteral("InspectObjectMemberships"));
    QVERIFY(inspect);
    bool groupListed = false;
    QTimer::singleShot(0, &memberEditor, [&] {
        auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
        if (!dialog)
            return;
        const auto *list = dialog->findChild<QListWidget *>(QStringLiteral("ContainingObjectGroups"));
        if (list) {
            for (int i = 0; i < list->count(); ++i)
                groupListed |= list->item(i)->text().startsWith(group->name + QStringLiteral(" · "));
        }
        dialog->reject();
    });
    inspect->click();
    QVERIFY(groupListed);
}

void TestGuiShell::multiLineCellsGrowRows()
{
    auto *workspace = m_fixture->workspace();
    UndoBridge bridge;
    PolicyTableModel policy(*workspace, bridge);
    ThemeManager theme;
    IconProvider icons;

    // A rule whose service column holds many objects must wrap onto several lines
    // and the view must size the row to fit them.
    domain::Rule rule;
    rule.id = core::newUuid();
    rule.name = QStringLiteral("Many services");
    rule.action = domain::RuleAction::Allow;
    rule.logging = domain::LogMode::Connections;
    rule.sources = {domain::anyObjectId()};
    rule.destinations = {domain::anyObjectId()};
    for (const domain::NetworkObject &object : workspace->objectList()) {
        if (domain::isServiceType(object.type) && rule.services.size() < 8)
            rule.services.append(object.id);
    }
    QVERIFY(rule.services.size() >= 4);
    // insertRule() creates an empty rule; the template variant carries the objects.
    QVERIFY(policy.insertRuleFromTemplate(0, rule));
    const int row = policy.ruleRows().value(0, -1);
    QVERIFY(row > 0);
    QCOMPARE(policy.ruleAt(row)->services.size(), rule.services.size());

    PolicyTableView view;
    view.setModel(&policy);
    auto *delegate = new ObjectChipsDelegate(theme, icons, &view);
    view.setItemDelegate(delegate);
    // A narrow service column forces the chips onto several lines.
    view.setColumnWidth(PolicyTableModel::Service, 120);
    view.setColumnWidth(PolicyTableModel::Source, 120);
    view.setColumnWidth(PolicyTableModel::Destination, 120);
    view.refreshRowHeights();

    const QFontMetrics metrics(view.font());
    const int singleLine = metrics.height() + 5 + 2 + 6;
    QVERIFY2(view.rowHeight(row) > singleLine * 2,
             qPrintable(QStringLiteral("a cell with %1 chips got only %2 px of row height")
                            .arg(rule.services.size())
                            .arg(view.rowHeight(row))));

    // Widening the column collapses the cell back to a single line.
    const int narrowHeight = view.rowHeight(row);
    view.setColumnWidth(PolicyTableModel::Service, 1200);
    view.refreshRowHeights();
    QVERIFY2(view.rowHeight(row) < narrowHeight,
             "widening the service column must reduce the required row height");
}

void TestGuiShell::objectFilterKeepsSectionHeaders()
{
    auto *workspace = m_fixture->workspace();
    UndoBridge bridge;
    PolicyTableModel policy(*workspace, bridge);

    // Pick an object that only some rules use.
    const domain::NetworkObject *target = nullptr;
    for (const domain::NetworkObject &object : workspace->objectList()) {
        if (object.name == QStringLiteral("SSH"))
            target = &object;
    }
    QVERIFY(target != nullptr);
    const core::Uuid objectId = target->id;
    const int sectionsBefore = workspace->policy().sections.size();
    const int rulesBefore = policy.ruleRows().size();

    policy.setObjectFilter(objectId);
    const int rulesAfter = policy.ruleRows().size();
    QVERIFY2(rulesAfter < rulesBefore, "the object filter did not narrow the rule list");
    QVERIFY2(rulesAfter > 0, "the object filter removed every rule");

    // Every section header is still present: the policy structure stays visible.
    int headers = 0;
    for (int row = 0; row < policy.rowCount(); ++row) {
        if (policy.isSectionRow(row))
            ++headers;
    }
    QCOMPARE(headers, sectionsBefore);

    // Every remaining rule really uses the object.
    for (const int row : policy.ruleRows()) {
        const domain::Rule *rule = policy.ruleAt(row);
        QVERIFY(rule != nullptr);
        QVERIFY(rule->services.contains(objectId) || rule->sources.contains(objectId)
                || rule->destinations.contains(objectId));
    }

    policy.setObjectFilter(core::Uuid{});
    QCOMPARE(policy.ruleRows().size(), rulesBefore);
}

void TestGuiShell::objectFilterBannerRestoresRules()
{
    const auto *workspace = m_fixture->workspace();
    const auto *model = m_editor->model();
    const auto before = model->ruleRows().size();
    const auto objects = workspace->objectList();
    const auto ssh = std::find_if(objects.cbegin(), objects.cend(), [](const auto &object) {
        return object.name == QStringLiteral("SSH");
    });
    QVERIFY(ssh != objects.cend());
    m_editor->filterByObject(ssh->id);
    auto *banner = m_editor->findChild<QWidget *>(QStringLiteral("PolicyObjectFilterBanner"));
    QVERIFY(banner && banner->isVisible());
    QVERIFY(model->ruleRows().size() < before);
    auto *close = banner->findChild<QToolButton *>(QStringLiteral("ClearPolicyObjectFilter"));
    QVERIFY(close);
    QTest::mouseClick(close, Qt::LeftButton);
    QCOMPARE(model->ruleRows().size(), before);
    QVERIFY(banner->isHidden());
}

void TestGuiShell::doubleClickOpensRuleProperties()
{
    auto *workspace = m_fixture->workspace();
    UndoBridge bridge;
    ThemeManager theme;
    IconProvider icons;
    PolicyTableModel policy(*workspace, bridge);
    PolicyTableView view;
    view.setModel(&policy);
    view.setItemDelegate(new ObjectChipsDelegate(theme, icons, &view));
    view.resize(1050, 500);
    view.show();
    QTest::qWait(50);

    QSignalSpy rule(&view, &PolicyTableView::ruleActivated);
    QSignalSpy object(&view, &PolicyTableView::objectActivated);
    QSignalSpy options(&view, &PolicyTableView::cellOptionsRequested);
    const int row = policy.ruleRows().first();
    const QModelIndex serviceCell = policy.index(row, PolicyTableModel::Service);
    view.scrollTo(serviceCell);
    const QRect serviceRect = view.visualRect(serviceCell);
    const auto refs = serviceCell.data(PolicyTableModel::ObjectRefsRole).value<QList<domain::ObjectRef>>();
    const auto chips = ObjectChipsDelegate::layoutChips(refs, serviceRect.width(), view.font(),
                                                       serviceRect, PolicyTableModel::Service);
    QVERIFY(!chips.isEmpty());
    QTest::mouseDClick(view.viewport(), Qt::LeftButton, Qt::NoModifier, chips.first().rect.center());
    QCOMPARE(object.size(), 1);
    QCOMPARE(object.first().first().toUuid(), refs.first().id);

    const QModelIndex actionCell = policy.index(row, PolicyTableModel::Action);
    view.scrollTo(actionCell);
    QTest::mouseDClick(view.viewport(), Qt::LeftButton, Qt::NoModifier, view.visualRect(actionCell).center());
    QCOMPARE(options.size(), 1);
    QCOMPARE(options.first().first().value<QModelIndex>(), actionCell);

    const QModelIndex nameCell = policy.index(row, PolicyTableModel::Name);
    view.scrollTo(nameCell);
    QTest::mouseDClick(view.viewport(), Qt::LeftButton, Qt::NoModifier, view.visualRect(nameCell).center());
    QCOMPARE(rule.size(), 1);
    QCOMPARE(rule.first().first().toInt(), row);
    const auto point = view.visualRect(nameCell).center();
    view.setCurrentIndex(nameCell);
    QTest::mouseClick(view.viewport(), Qt::LeftButton, Qt::NoModifier, point);
    QTest::qWait(QApplication::doubleClickInterval() + 25);
    QVERIFY(view.findChild<QLineEdit *>() == nullptr);
    QTest::keyClick(&view, Qt::Key_F2);
    QCOMPARE(rule.size(), 2);
    QVERIFY(view.findChild<QLineEdit *>() == nullptr);

}

void TestGuiShell::rulePropertiesPreserveDescriptionBackedComments()
{
    auto &workspace = *m_fixture->workspace();
    QVERIFY(!workspace.policy().sections.isEmpty());
    const auto &rules = workspace.policy().sections.first().rules;
    QVERIFY(!rules.isEmpty());
    auto rule = rules.first();
    rule.comment.clear();
    rule.description = QStringLiteral("Imported management note");
    ThemeManager theme;
    IconProvider icons;
    RulePropertiesDialog dialog(workspace, theme, icons, rule);
    auto *comment = dialog.findChild<QPlainTextEdit *>(QStringLiteral("RuleComment"));
    QVERIFY(comment);
    QCOMPARE(comment->toPlainText(), rule.description);
    comment->setPlainText(QStringLiteral("Updated note"));
    auto *buttons = dialog.findChild<QDialogButtonBox *>();
    QVERIFY(buttons);
    buttons->button(QDialogButtonBox::Ok)->click();
    QCOMPARE(dialog.result().description, QStringLiteral("Updated note"));
    QVERIFY(dialog.result().comment.isEmpty());
}

void TestGuiShell::serverLogFilesReadThroughTheSelectedNode()
{
    auto &workspace = *m_fixture->workspace();
    core::Uuid local;
    for (const auto &node : workspace.nodeList()) {
        if (node.isLocal)
            local = node.id;
    }
    QVERIFY(!local.isNull());
    QTemporaryFile log;
    QVERIFY(log.open());
    QVERIFY(log.write("test log entry\n") > 0);
    QVERIFY(log.flush());
    auto settings = guiSettings();
    const auto key = QStringLiteral("serverLogs/") + core::uuidToString(local);
    settings.setValue(key, QStringList{log.fileName()});
    const std::unique_ptr<QWidget> viewer(createServerLogs(workspace, local));
    auto *source = viewer->findChild<QComboBox *>();
    auto *text = viewer->findChild<QPlainTextEdit *>();
    QVERIFY(source && text);
    QCOMPARE(source->findData(log.fileName()), 1);
    source->setCurrentIndex(1);
    bool read = false;
    for (auto *button : viewer->findChildren<QPushButton *>()) {
        if (button->text() == QStringLiteral("Read logs")) {
            button->click();
            read = true;
            break;
        }
    }
    settings.remove(key);
    QVERIFY(read);
    QVERIFY(text->toPlainText().contains(QStringLiteral("test log entry")));
}

void TestGuiShell::deletingPolicyRequiresItsName()
{
    ww::test::TempWorkspace fixture(true);
    QVERIFY(fixture.isValid());
    auto &workspace = *fixture.workspace();
    MainWindow window(workspace);
    auto *navigation = window.findChild<QListWidget *>(QStringLiteral("NavigationList"));
    for (int i = 0; i < navigation->count(); ++i)
        if (navigation->item(i)->text() == QStringLiteral("Access policies"))
            navigation->setCurrentRow(i);
    auto *nodes = window.findChild<QComboBox *>(QStringLiteral("FirewallNodeSelector"));
    QVERIFY(nodes);
    const auto policies = workspace.policySummaries();
    const auto policy = std::find_if(policies.cbegin(), policies.cend(), [](const auto &entry) {
        return entry.kind == domain::PolicyKind::Access && !entry.nodeId.isNull();
    });
    QVERIFY(policy != policies.cend());
    const int node = nodes->findData(core::uuidToString(policy->nodeId));
    QVERIFY(node >= 0);
    emit nodes->activated(node);
    auto *editor = window.findChild<PolicyEditorPage *>();
    const auto id = workspace.policyId();
    const auto name = workspace.policy().name;
    QVERIFY(editor && !id.isNull());
    bool guarded = false;
    QTimer::singleShot(0, &window, [&] {
        auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
        if (!dialog)
            return;
        auto *phrase = dialog->findChild<QLineEdit *>(QStringLiteral("PolicyDeleteConfirmation"));
        auto *remove = dialog->findChild<QPushButton *>(QStringLiteral("ConfirmAccessPolicyDelete"));
        if (!phrase || !remove) {
            dialog->reject();
            return;
        }
        phrase->setText(name + QLatin1Char('!'));
        guarded = !remove->isEnabled();
        phrase->setText(name);
        if (remove->isEnabled())
            remove->click();
        else
            dialog->reject();
    });
    emit editor->deletePolicyRequested();
    QVERIFY(guarded);
    QVERIFY(!workspace.policies().load(id));
    QVERIFY(workspace.policyId() != id);
    const QDir backups(core::Paths::artifactsDir());
    QVERIFY(!backups.entryList({QStringLiteral("before-policy-delete-*.wwdb")}, QDir::Files).isEmpty());
}

void TestGuiShell::chipLabelsAreFullyLaidOut()
{
    // "Any" used to be clipped: the layout measured the bare name while the paint
    // step drew "name value", and the text rectangle ate its own right padding.
    const QFont font = QApplication::font();
    const QFontMetrics metrics(font);
    const QRect origin(0, 0, 400, 40);

    domain::ObjectRef any;
    any.id = domain::anyObjectId();
    any.name = QStringLiteral("Any");
    any.type = domain::ObjectType::Any;
    const auto anyChips = ObjectChipsDelegate::layoutChips({any}, 400, font, origin,
                                                           PolicyTableModel::Source);
    QCOMPARE(anyChips.size(), 1);
    QVERIFY2(anyChips.first().rect.width() >= metrics.horizontalAdvance(QStringLiteral("Any")) + 24,
             qPrintable(QStringLiteral("\"Any\" chip is only %1 px wide for a %2 px label")
                            .arg(anyChips.first().rect.width())
                            .arg(metrics.horizontalAdvance(QStringLiteral("Any")))));

    // A service chip must be measured with its port included.
    domain::ObjectRef https;
    https.id = core::newUuid();
    https.name = QStringLiteral("HTTPS");
    https.value = QStringLiteral("443");
    https.type = domain::ObjectType::TcpService;
    const auto serviceChips = ObjectChipsDelegate::layoutChips({https}, 400, font, origin,
                                                               PolicyTableModel::Service);
    const int labelled = metrics.horizontalAdvance(QStringLiteral("HTTPS 443"));
    QVERIFY2(serviceChips.first().rect.width() >= labelled + 24,
             qPrintable(QStringLiteral("service chip is %1 px for a %2 px label")
                            .arg(serviceChips.first().rect.width())
                            .arg(labelled)));

    https.name = QStringLiteral("A service name that cannot fit in a narrow column");
    const QRect narrowCell(100, 0, 68, 40);
    const auto narrow = ObjectChipsDelegate::layoutChips({https}, narrowCell.width(), font,
                                                        narrowCell, PolicyTableModel::Service);
    QCOMPARE(narrow.size(), 1);
    QVERIFY(narrowCell.contains(narrow.first().rect));
    QVERIFY(narrow.first().label.endsWith(QChar(0x2026)));

    https.name = QStringLiteral("HTTPS");
    auto http = https;
    http.name = QStringLiteral("HTTP");
    http.value = QStringLiteral("80");
    const auto full = ObjectChipsDelegate::layoutChips({http, https}, 215, font,
        QRect(0, 0, 215, 40), PolicyTableModel::Service);
    QCOMPARE(full.size(), 2);
    QCOMPARE(full.at(0).label, QStringLiteral("HTTP 80"));
    QCOMPARE(full.at(1).label, QStringLiteral("HTTPS 443"));
    QCOMPARE(full.at(0).rect.top(), full.at(1).rect.top());
}

void TestGuiShell::historyPagesShowSelectedRecords()
{
    auto *workspace = m_fixture->workspace();
    const auto nodeId = workspace->policy().nodeId;
    QVERIFY(!nodeId.isNull());
    ThemeManager theme;
    IconProvider icons;
    const auto revision = workspace->captureRevision(QStringLiteral("Reviewed before test run"));
    QVERIFY(revision.has_value());
    RevisionsPage revisions(*workspace, theme, icons);
    revisions.setNode(nodeId);
    auto *revisionTable = revisions.findChild<QTableWidget *>(QStringLiteral("RevisionHistoryTable"));
    QVERIFY(revisionTable && revisionTable->currentRow() >= 0);
    QCOMPARE(revisionTable->item(revisionTable->currentRow(), 0)->text(), QString::number(revision->number));
    const auto previews = revisions.findChildren<QPlainTextEdit *>();
    QVERIFY(std::any_of(previews.cbegin(), previews.cend(), [](const auto *preview) {
        return preview->toPlainText().contains(QStringLiteral("Reviewed before test run"));
    }));

    db::DeploymentRepository repository(workspace->database());
    db::DeploymentRecord run;
    run.id = core::newUuid();
    run.nodeId = nodeId;
    run.revisionId = revision->id;
    run.revisionNumber = revision->number;
    run.startedAt = QDateTime::currentDateTimeUtc();
    run.dryRun = true;
    run.diff = QStringLiteral("+ rehearsed rules");
    QVERIFY(repository.insert(run).has_value());
    DeploymentsPage deployments(*workspace, theme, icons);
    deployments.setNode(nodeId);
    auto *deployTable = deployments.findChild<QTableWidget *>(QStringLiteral("DeploymentHistoryTable"));
    auto *mode = deployments.findChild<QComboBox *>(QStringLiteral("DeploymentModeFilter"));
    QVERIFY(deployTable && mode);
    QCOMPARE(deployTable->rowCount(), 1);
    QCOMPARE(deployments.findChild<QPlainTextEdit *>()->toPlainText(), run.diff);
    mode->setCurrentIndex(1);
    QCOMPARE(deployTable->rowCount(), 0);
    mode->setCurrentIndex(2);
    QCOMPARE(deployTable->rowCount(), 1);
}

void TestGuiShell::deployDialogGatesTheLiveBackend()
{
    // The live backend changes this machine's firewall, so the dialog must not allow
    // it on a single click: choosing it has to disable Deploy until the operator
    // ticks the consent box.
    auto *workspace = m_fixture->workspace();
    core::Uuid nodeId;
    for (const domain::Node &node : workspace->nodeList()) {
        if (node.environment == domain::NodeEnvironment::Development)
            nodeId = node.id;
    }
    QVERIFY2(!nodeId.isNull(), "the demonstration environment has no development node");

    ThemeManager theme;
    IconProvider icons;
    DeployPreviewDialog dialog(*workspace, theme, icons, nodeId);
    auto *combo = dialog.findChild<QComboBox *>(QStringLiteral("DeployBackendCombo"));
    auto *consent = dialog.findChild<QCheckBox *>(QStringLiteral("DeployHostConsent"));
    auto *deploy = dialog.findChild<QAbstractButton *>(QStringLiteral("DeployButton"));
    auto *persist = dialog.findChild<QLineEdit *>(QStringLiteral("DeployPersistPath"));
    QVERIFY(combo != nullptr);
    QVERIFY(consent != nullptr);
    QVERIFY(deploy != nullptr);
    QVERIFY(persist != nullptr);

    QCOMPARE(combo->count(), 2);
    // Simulated is the default and never needs consent.
    QCOMPARE(combo->currentData().toString(), QStringLiteral("mock"));
    QVERIFY(deploy->isEnabled());
    QVERIFY(!consent->isVisibleTo(&dialog));

    combo->setCurrentIndex(1);
    QCOMPARE(combo->currentData().toString(), QStringLiteral("nftables"));
    QVERIFY2(!deploy->isEnabled(), "the live backend must not be deployable without consent");
    QVERIFY(consent->isVisibleTo(&dialog));
    QVERIFY(persist->isVisibleTo(&dialog));
    QVERIFY2(!persist->text().trimmed().isEmpty(), "a persist path is required for the live backend");

    // Show the dialog so geometry is real: the consent label must fit, not be clipped.
    dialog.show();
    QTest::qWait(80);
    QVERIFY2(consent->width() >= consent->sizeHint().width(),
             "the consent checkbox is narrower than its own text");
    QVERIFY2(persist->width() > 80, "the persist path field has no usable width");

    consent->setChecked(true);
    QVERIFY2(deploy->isEnabled(), "consent was given but Deploy stayed disabled");
    consent->setChecked(false);
    QVERIFY(!deploy->isEnabled());

    // Back to the simulation: consent no longer applies.
    combo->setCurrentIndex(0);
    QVERIFY(deploy->isEnabled());

    for (const domain::Node &node : workspace->nodeList()) {
        if (node.isLocal)
            continue;
        DeployPreviewDialog remote(*workspace, theme, icons, node.id);
        auto *remoteBackend = remote.findChild<QComboBox *>(QStringLiteral("DeployBackendCombo"));
        auto *remoteDeploy = remote.findChild<QAbstractButton *>(QStringLiteral("DeployButton"));
        QVERIFY(remoteBackend);
        QVERIFY(remoteDeploy);
        QCOMPARE(remoteBackend->count(), 1);
        QCOMPARE(remoteBackend->currentData().toString(), QStringLiteral("mock"));
        QVERIFY(remoteDeploy->isHidden());
    }
}

void TestGuiShell::collapsingASectionKeepsHeadersReadable()
{
    // Collapsing a section rebuilds the row list, which drops the column spans. A
    // header without its span is a 52 px cell, so its name is elided away — that is
    // the "the next section's text hides" defect.
    auto *model = m_editor->model();
    PolicyTableView *view = m_editor->view();
    QVERIFY(model != nullptr);
    QVERIFY(view != nullptr);
    QVERIFY(view->model() == model);

    const auto headerName = [model](int row) {
        return model->index(row, PolicyTableModel::RuleNumber).data(Qt::DisplayRole).toString();
    };
    const auto headerRowNamed = [model, headerName](const QString &name) {
        for (int row = 0; row < model->rowCount(); ++row) {
            if (model->isSectionRow(row) && headerName(row) == name)
                return row;
        }
        return -1;
    };
    const auto spanCoversRow = [view, model](int row) {
        if (row < 0)
            return false;
        const QRect rect = view->visualRect(model->index(row, 0));
        return view->columnSpan(row, 0) == PolicyTableModel::ColumnCount
            && rect.width() > view->viewport()->width() - 40;
    };

    const int rulesBefore = model->ruleRows().size();
    const int publicRow = headerRowNamed(QStringLiteral("Public services"));
    QVERIFY2(publicRow >= 0, "the demonstration policy has no \"Public services\" section");
    QVERIFY2(spanCoversRow(publicRow), "a section header does not span the table before collapsing");

    // Click the header the way an operator does.
    const QRect headerRect = view->visualRect(model->index(publicRow, 0));
    QTest::mouseClick(view->viewport(), Qt::LeftButton, Qt::NoModifier, headerRect.center());
    QTRY_VERIFY2(model->isSectionCollapsed(publicRow), "clicking a section header did not collapse it");
    QVERIFY(model->ruleRows().size() < rulesBefore);

    // Every remaining header must still be a full-width band with readable text.
    int headers = 0;
    for (int row = 0; row < model->rowCount(); ++row) {
        if (!model->isSectionRow(row))
            continue;
        ++headers;
        QVERIFY2(!headerName(row).isEmpty(), "a section header lost its name");
        QVERIFY2(spanCoversRow(row),
                 qPrintable(QStringLiteral("section header \"%1\" lost its band after collapsing")
                                .arg(headerName(row))));
    }
    QVERIFY(headers >= 2);

    // Expanding again restores the rules and keeps every band intact.
    const int collapsedRow = headerRowNamed(QStringLiteral("Public services"));
    QVERIFY(collapsedRow >= 0);
    const QRect collapsedRect = view->visualRect(model->index(collapsedRow, 0));
    QTest::mouseClick(view->viewport(), Qt::LeftButton, Qt::NoModifier, collapsedRect.center());
    QTRY_VERIFY2(!model->isSectionCollapsed(collapsedRow), "the section did not expand again");
    QCOMPARE(model->ruleRows().size(), rulesBefore);
    for (int row = 0; row < model->rowCount(); ++row) {
        if (model->isSectionRow(row))
            QVERIFY2(spanCoversRow(row), "a section header lost its band after expanding");
    }
}

void TestGuiShell::actionCombosKeepTheirLabel()
{
    // Both combos are action menus with a permanent label row. Setting the index to
    // -1 after applying blanked the control, which is what the operator saw.
    auto *actionCombo = m_editor->findChild<QComboBox *>(QStringLiteral("ActionCombo"));
    auto *logCombo = m_editor->findChild<QComboBox *>(QStringLiteral("LogCombo"));
    QVERIFY2(actionCombo != nullptr, "the action combo is missing");
    QVERIFY2(logCombo != nullptr, "the logging combo is missing");
    QVERIFY(!actionCombo->currentText().isEmpty());
    QVERIFY(!logCombo->currentText().isEmpty());

    QVERIFY(QMetaObject::invokeMethod(actionCombo, "activated", Q_ARG(int, 2)));
    QVERIFY2(!actionCombo->currentText().isEmpty(),
             "the action combo went blank after an action was applied");
    QCOMPARE(actionCombo->currentIndex(), 0);

    QVERIFY(QMetaObject::invokeMethod(logCombo, "activated", Q_ARG(int, 1)));
    QVERIFY2(!logCombo->currentText().isEmpty(),
             "the logging combo went blank after a mode was applied");
    QCOMPARE(logCombo->currentIndex(), 0);
}

void TestGuiShell::dockCloseButtonIsAPlainCross()
{
    // The close control is our own widget: a single ✕ in a 22 px hit area, with no
    // frame and no platform glyph. Qt's built-in dock buttons are drawn by the style
    // and cannot be replaced from a stylesheet.
    const auto docks = m_window->findChildren<QDockWidget *>();
    QVERIFY(!docks.isEmpty());
    int checked = 0;
    for (QDockWidget *dock : docks) {
        QVERIFY2(dock->titleBarWidget() != nullptr,
                 qPrintable(QStringLiteral("dock \"%1\" still uses the platform title bar")
                                .arg(dock->windowTitle())));
        auto *close = dock->findChild<QToolButton *>(QStringLiteral("DockCloseButton"));
        auto *detach = dock->findChild<QToolButton *>(QStringLiteral("DockFloatButton"));
        QVERIFY2(close != nullptr, "a dock has no close button of its own");
        QVERIFY2(detach != nullptr, "a dock has no detach button of its own");
        QVERIFY(close->width() >= 20 && close->height() >= 20);
        QVERIFY(!close->icon().isNull());

        // The icon must be a plain cross: ink in the middle, nothing in the corners,
        // i.e. no frame drawn around it.
        const QImage glyph = close->icon()
                                 .pixmap(QSize(15, 15))
                                 .toImage()
                                 .convertToFormat(QImage::Format_ARGB32);
        int ink = 0;
        for (int y = 0; y < glyph.height(); ++y)
            for (int x = 0; x < glyph.width(); ++x)
                if (qAlpha(glyph.pixel(x, y)) > 40)
                    ++ink;
        QVERIFY2(ink >= 20, qPrintable(QStringLiteral("the close glyph has only %1 px of ink")
                                       .arg(ink)));
        const int cornerInk = qAlpha(glyph.pixel(0, 0)) + qAlpha(glyph.pixel(glyph.width() - 1, 0))
            + qAlpha(glyph.pixel(0, glyph.height() - 1))
            + qAlpha(glyph.pixel(glyph.width() - 1, glyph.height() - 1));
        QVERIFY2(cornerInk == 0, "the close glyph draws a box around the cross");

        // And it really closes the panel.
        const bool wasVisible = dock->isVisible();
        close->click();
        if (wasVisible) {
            QVERIFY2(!dock->isVisible(), "clicking the close button did not close the panel");
            dock->show();
        }
        ++checked;
    }
    QVERIFY2(checked >= 4, "expected every dock to carry its own title bar");
}

void TestGuiShell::brandMarkIsRendered()
{
    // The brand mark is a painted emblem resource, rendered untinted. A missing or
    // broken file renders as nothing, which is invisible in a screenshot review.
    auto *logo = m_window->findChild<QLabel *>(QStringLiteral("BrandLogo"));
    QVERIFY2(logo != nullptr, "the sidebar has no brand logo");
    const QPixmap pixmap = logo->pixmap();
    QVERIFY2(!pixmap.isNull(), "the brand logo has no pixmap");
    const QImage image = pixmap.toImage().convertToFormat(QImage::Format_ARGB32);

    int ink = 0;
    QSet<QRgb> colours;
    for (int y = 0; y < image.height(); ++y) {
        for (int x = 0; x < image.width(); ++x) {
            const QColor colour = image.pixelColor(x, y);
            if (colour.alpha() > 128) {
                ++ink;
                colours.insert(qRgb(colour.red() / 16, colour.green() / 16, colour.blue() / 16));
            }
        }
    }
    const int pixels = image.width() * image.height();
    QVERIFY2(ink > pixels / 4,
             qPrintable(QStringLiteral("the brand mark covers only %1 of %2 pixels" )
                            .arg(ink)
                            .arg(pixels)));
    // A tinted glyph would be one colour; the emblem keeps its own palette.
    QVERIFY2(colours.size() >= 4,
             qPrintable(QStringLiteral("the brand mark renders in only %1 colour(s), so the "
                                       "palette was lost")
                            .arg(colours.size())));

    // Where is it, and is it visible there? A mark that renders into its own pixmap but
    // is clipped, hidden or painted on a same-colour surface still fails the operator.
    const QPoint origin = logo->mapTo(m_window.get(), QPoint(0, 0));
    const QRect logoRect(origin, logo->size());
    const QImage window = m_window->grab().toImage().convertToFormat(QImage::Format_ARGB32);
    const QColor surface = window.pixelColor(logoRect.left() - 4, logoRect.center().y());
    int visible = 0;
    for (int y = logoRect.top(); y <= logoRect.bottom(); ++y) {
        for (int x = logoRect.left(); x <= logoRect.right(); ++x) {
            if (!window.rect().contains(x, y))
                continue;
            const QColor colour = window.pixelColor(x, y);
            const int delta = qMax(qAbs(colour.red() - surface.red()),
                                   qMax(qAbs(colour.green() - surface.green()),
                                        qAbs(colour.blue() - surface.blue())));
            if (delta > 26)
                ++visible;
        }
    }
    const int logoPixels = logoRect.width() * logoRect.height();
    QVERIFY2(visible > logoPixels / 5,
             qPrintable(QStringLiteral("only %1 of %2 brand-mark pixels stand out from the "
                                       "surface (logo at %3,%4 on a %5)")
                            .arg(visible)
                            .arg(logoPixels)
                            .arg(logoRect.left())
                            .arg(logoRect.top())
                            .arg(surface.name())));

    QVERIFY2(!m_window->windowIcon().isNull(), "the window icon is empty");

    // The sidebar must use the *simplified* icon artwork: the detailed emblem is
    // unreadable at 34 px, which is why the two marks are separate resources.
    QSvgRenderer iconArt(QStringLiteral(":/wulfwall/icons/logo-wulfwall-icon.svg"));
    QVERIFY2(iconArt.isValid(), "the simplified icon resource is missing or invalid");
    QSvgRenderer emblemArt(QStringLiteral(":/wulfwall/icons/logo-wulfwall-emblem.svg"));
    QVERIFY2(emblemArt.isValid(), "the emblem resource is missing or invalid");
    QVERIFY2(iconArt.defaultSize().width() <= 64,
             "the icon artwork is not the small-size variant");

    auto *dashboardEmblem = m_window->findChild<QLabel *>(QStringLiteral("DashboardEmblem"));
    QVERIFY(dashboardEmblem);
    QVERIFY(!dashboardEmblem->pixmap().isNull());
    const int dashboardRow = 0;
    QCOMPARE(m_navigation->item(dashboardRow)->text(), QStringLiteral("Dashboard"));
    m_window->selectPageForCapture(dashboardRow);
    QTest::qWait(120);
    QVERIFY(dashboardEmblem->isVisible());
    const auto *hero = m_window->findChild<QWidget *>(QStringLiteral("DashboardHero"));
    QVERIFY(hero && hero->isVisible());
    const QImage original(QStringLiteral(":/wulfwall/images/dashboard-emblem.png"));
    QVERIFY(!original.isNull());
    QVERIFY(!QImage(QStringLiteral(":/wulfwall/images/dashboard-hero.png")).isNull());
    const QImage scaled = original.scaled(dashboardEmblem->pixmap().size(), Qt::KeepAspectRatio,
                                          Qt::SmoothTransformation);
    QCOMPARE(dashboardEmblem->pixmap().toImage().convertToFormat(QImage::Format_ARGB32),
             scaled.convertToFormat(QImage::Format_ARGB32));

}

int main(int argc, char *argv[])
{
    if (qEnvironmentVariableIsEmpty("QT_QPA_PLATFORM"))
        qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication application(argc, argv);
    TestGuiShell test;
    return QTest::qExec(&test, argc, argv);
}

#include "tst_gui_shell.moc"
