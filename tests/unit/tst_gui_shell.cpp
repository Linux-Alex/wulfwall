// Wulfwall — GUI shell regression tests.
//
// These cover defects a model-only test cannot see: navigation contrast, the start
// page, dock title buttons, and the full drag-and-drop path from the object
// library into a policy cell.
// SPDX-License-Identifier: MIT
#include "TestSupport.h"

#include "MainWindow.h"
#include "domain/BuiltinObjects.h"
#include "gui/IconProvider.h"
#include "gui/Theme.h"
#include "gui/UndoBridge.h"
#include "gui/models/ObjectLibraryModel.h"
#include "delegates/ObjectChipsDelegate.h"
#include "dialogs/Dialogs.h"
#include "gui/models/PolicyTableModel.h"
#include "pages/Pages.h"
#include "pages/PolicyEditorPage.h"

#include <QAbstractButton>
#include <QApplication>
#include <QDockWidget>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMimeData>
#include <QStackedWidget>
#include <QTest>
#include <QTreeView>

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
    void navigationStartsOnAccessPolicies();
    void navigationHasGroupHeaders();
    void lightThemeStaysLegible();
    void dockTitleButtonsAreClickable();
    void objectLibraryOffersSearch();
    void objectLibraryShowsIcons();
    void dragFromLibraryDropsIntoRule();
    void dropOnSectionHeaderCreatesRule();
    void disabledRulesAreStruckThrough();
    void objectColumnsReportReadableWidth();
    void policyTableInvitesContextMenu();
    void objectEditorExplainsEveryType();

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

void TestGuiShell::navigationStartsOnAccessPolicies()
{
    int firstDestination = -1;
    for (int row = 0; row < m_navigation->count(); ++row) {
        if (m_navigation->item(row)->flags().testFlag(Qt::ItemIsEnabled)) {
            firstDestination = row;
            break;
        }
    }
    QVERIFY(firstDestination >= 0);
    QCOMPARE(m_navigation->item(firstDestination)->text(), QStringLiteral("Access policies"));
    QCOMPARE(m_navigation->currentRow(), firstDestination);

    auto *stack = m_window->findChild<QStackedWidget *>();
    QVERIFY(stack != nullptr);
    QCOMPARE(stack->currentWidget(), static_cast<QWidget *>(m_editor));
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

void TestGuiShell::dockTitleButtonsAreClickable()
{
    const auto docks = m_window->findChildren<QDockWidget *>();
    QVERIFY(!docks.isEmpty());
    int checked = 0;
    for (QDockWidget *dock : docks) {
        for (QAbstractButton *button : dock->findChildren<QAbstractButton *>()) {
            if (button->objectName().isEmpty())
                continue;
            // 20x20 is the minimum usable target; the default style is ~13 px.
            QVERIFY2(button->minimumWidth() >= 18 && button->minimumHeight() >= 18,
                     qPrintable(QStringLiteral("dock button in \"%1\" is only %2x%3")
                                    .arg(dock->windowTitle())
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
    const QModelIndex nameCell = policy.index(row, PolicyTableModel::Name);

    // An enabled rule is not struck through.
    QVERIFY(!policy.data(nameCell, Qt::FontRole).value<QFont>().strikeOut());

    QVERIFY(policy.setRulesEnabled({row}, false));
    const QFont disabledFont = policy.data(nameCell, Qt::FontRole).value<QFont>();
    QVERIFY2(disabledFont.strikeOut(),
             "a disabled rule must be struck through, as in Forcepoint");

    bridge.stack()->undo();
    QVERIFY(!policy.data(nameCell, Qt::FontRole).value<QFont>().strikeOut());
}

void TestGuiShell::objectColumnsReportReadableWidth()
{
    auto *workspace = m_fixture->workspace();
    UndoBridge bridge;
    PolicyTableModel policy(*workspace, bridge);
    ObjectChipsDelegate delegate(*new ThemeManager, *new IconProvider);

    // The preferred width of an object column must leave room for the whole object
    // name, not the few characters that fit in a fixed 210 px column.
    for (const int row : policy.ruleRows()) {
        const QModelIndex cell = policy.index(row, PolicyTableModel::Source);
        const auto refs = policy.data(cell, PolicyTableModel::ObjectRefsRole)
                              .value<QList<domain::ObjectRef>>();
        if (refs.isEmpty())
            continue;
        const QSize hint = delegate.sizeHint(QStyleOptionViewItem{}, cell);
        const QFontMetrics metrics(QApplication::font());
        int expected = 10;
        for (const domain::ObjectRef &ref : refs)
            expected += metrics.horizontalAdvance(ref.name) + 30;
        QVERIFY2(hint.width() >= std::min(expected, 400) - 40,
                 qPrintable(QStringLiteral("object column reports only %1 px for %2 chips")
                                .arg(hint.width())
                                .arg(refs.size())));
        return;
    }
    QFAIL("no rule with object references was found");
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

int main(int argc, char *argv[])
{
    if (qEnvironmentVariableIsEmpty("QT_QPA_PLATFORM"))
        qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication application(argc, argv);
    TestGuiShell test;
    return QTest::qExec(&test, argc, argv);
}

#include "tst_gui_shell.moc"