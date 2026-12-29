// Wulfwall — GUI model consistency.
//
// Exercises the policy table model and the undo bridge without a window: chips
// data, section rows, drag and drop payloads, duplication and undo. Requires a
// QApplication because QUndoStack and QMimeData are part of Qt Gui.
// SPDX-License-Identifier: MIT
#include "TestSupport.h"

#include "domain/BuiltinObjects.h"
#include "gui/IconProvider.h"
#include "gui/Theme.h"
#include "gui/UndoBridge.h"
#include "gui/models/ObjectLibraryModel.h"
#include "gui/models/PolicyTableModel.h"

#include <QApplication>
#include <QTest>

using namespace ww;
using namespace ww::gui;

class TestGuiModel : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void modelExposesEveryColumn();
    void sectionRowsArePresentAndCollapsible();
    void chipsExposeObjectReferences();
    void emptyColumnMeansAny();
    void inlineEditRenamesRule();
    void checkboxTogglesRuleAndUndoes();
    void dropObjectIntoCellReferencesUuid();
    void duplicateThroughModelIsReversible();
    void mimeTypesCarryIdentifiers();
    void libraryModelGroupsNestedObjects();
    void libraryScopeFilterSeparatesSharedAndNodeObjects();

private:
    std::unique_ptr<test::TempWorkspace> m_fixture;
    ThemeManager *m_theme{nullptr};
    IconProvider *m_icons{nullptr};
    UndoBridge *m_bridge{nullptr};
};

void TestGuiModel::initTestCase()
{
    m_fixture = std::make_unique<test::TempWorkspace>(true);
    QVERIFY2(m_fixture->isValid(), qPrintable(m_fixture->error().toString()));
}

void TestGuiModel::modelExposesEveryColumn()
{
    ThemeManager theme;
    IconProvider icons;
    UndoBridge bridge;
    PolicyTableModel model(*m_fixture->workspace(), bridge);
    QCOMPARE(model.columnCount(), static_cast<int>(PolicyTableModel::ColumnCount));
    QVERIFY(model.rowCount() > 0);
    QCOMPARE(model.headerData(PolicyTableModel::Source, Qt::Horizontal, Qt::DisplayRole).toString(),
             QStringLiteral("Source"));
    QCOMPARE(model.headerData(PolicyTableModel::Validation, Qt::Horizontal, Qt::DisplayRole)
                 .toString(),
             QStringLiteral("Check"));
}

void TestGuiModel::sectionRowsArePresentAndCollapsible()
{
    ThemeManager theme;
    IconProvider icons;
    UndoBridge bridge;
    PolicyTableModel model(*m_fixture->workspace(), bridge);
    const int rowsBefore = model.rowCount();
    QVERIFY(model.isSectionRow(0));
    const QString sectionName = model.data(model.index(0, 0), Qt::DisplayRole).toString();
    QVERIFY(!sectionName.isEmpty());

    model.toggleSectionCollapsed(0);
    // Collapsing hides that section's rules but keeps the header.
    QVERIFY(model.rowCount() < rowsBefore);
    QVERIFY(model.isSectionRow(0));

    model.toggleSectionCollapsed(0);
    QCOMPARE(model.rowCount(), rowsBefore);
}

void TestGuiModel::chipsExposeObjectReferences()
{
    ThemeManager theme;
    IconProvider icons;
    UndoBridge bridge;
    PolicyTableModel model(*m_fixture->workspace(), bridge);

    bool checked = false;
    for (const int row : model.ruleRows()) {
        const QVariant value = model.data(model.index(row, PolicyTableModel::Source),
                                         PolicyTableModel::ObjectRefsRole);
        if (!value.isValid())
            continue;
        const auto refs = value.value<QList<domain::ObjectRef>>();
        QVERIFY(!refs.isEmpty());
        for (const domain::ObjectRef &ref : refs) {
            QVERIFY(!ref.id.isNull());
            QVERIFY(!ref.name.isEmpty());
        }
        checked = true;
        break;
    }
    QVERIFY(checked);
}

void TestGuiModel::emptyColumnMeansAny()
{
    ThemeManager theme;
    IconProvider icons;
    UndoBridge bridge;
    PolicyTableModel model(*m_fixture->workspace(), bridge);
    // The seeded "WireGuard transport" rule has any source and destination.
    int anyRows = 0;
    for (const int row : model.ruleRows()) {
        const auto refs = model.data(model.index(row, PolicyTableModel::Source),
                                     PolicyTableModel::ObjectRefsRole)
                              .value<QList<domain::ObjectRef>>();
        for (const domain::ObjectRef &ref : refs) {
            if (ref.id == domain::anyObjectId())
                ++anyRows;
        }
    }
    QVERIFY(anyRows > 0);
}

void TestGuiModel::inlineEditRenamesRule()
{
    ThemeManager theme;
    IconProvider icons;
    UndoBridge bridge;
    PolicyTableModel model(*m_fixture->workspace(), bridge);
    const int row = model.ruleRows().first();
    const domain::Rule *rule = model.ruleAt(row);
    QVERIFY(rule != nullptr);
    const core::Uuid ruleId = rule->id;
    const QString originalName = rule->name;

    QVERIFY(model.setData(model.index(row, PolicyTableModel::Name),
                          QStringLiteral("Renamed through the model"), Qt::EditRole));
    const domain::Rule *updated = m_fixture->workspace()->policy().findRule(ruleId);
    QVERIFY(updated != nullptr);
    QCOMPARE(updated->name, QStringLiteral("Renamed through the model"));

    QVERIFY(bridge.stack()->canUndo());
    bridge.stack()->undo();
    QCOMPARE(m_fixture->workspace()->policy().findRule(ruleId)->name, originalName);
}

void TestGuiModel::checkboxTogglesRuleAndUndoes()
{
    ThemeManager theme;
    IconProvider icons;
    UndoBridge bridge;
    PolicyTableModel model(*m_fixture->workspace(), bridge);
    int target = -1;
    for (const int row : model.ruleRows()) {
        const domain::Rule *rule = model.ruleAt(row);
        if (rule != nullptr && rule->enabled) {
            target = row;
            break;
        }
    }
    QVERIFY(target >= 0);
    const core::Uuid ruleId = model.ruleAt(target)->id;

    // The enabled column is gone: the row's strike line is the indicator, and the
    // state is toggled through the model API (context menu / shortcut).
    QVERIFY(model.setRulesEnabled({target}, false));
    QVERIFY(!m_fixture->workspace()->policy().findRule(ruleId)->enabled);
    QVERIFY(model.data(model.index(target, PolicyTableModel::Action),
                       PolicyTableModel::DisabledRole).toBool());

    bridge.stack()->undo();
    QVERIFY(m_fixture->workspace()->policy().findRule(ruleId)->enabled);
}

void TestGuiModel::dropObjectIntoCellReferencesUuid()
{
    ThemeManager theme;
    IconProvider icons;
    UndoBridge bridge;
    PolicyTableModel model(*m_fixture->workspace(), bridge);

    const domain::NetworkObject *host = nullptr;
    for (const domain::NetworkObject &object : m_fixture->workspace()->objectList()) {
        if (object.type == domain::ObjectType::Ipv4Host) {
            host = &object;
            break;
        }
    }
    QVERIFY(host != nullptr);
    const core::Uuid hostId = host->id;

    const int row = model.ruleRows().first();
    const domain::Rule *original = model.ruleAt(row);
    QVERIFY(original != nullptr);
    const core::Uuid ruleId = original->id;
    const QList<core::Uuid> before = original->sources;

    (void)model.dropObjectsIntoRule(row, PolicyTableModel::Source, {hostId},
                                   /*keepExisting=*/false);

    const domain::Rule *rule = m_fixture->workspace()->policy().findRule(ruleId);
    QVERIFY(rule != nullptr);
    // The reference is a UUID, and the previous content was replaced, not appended.
    QCOMPARE(rule->sources.size(), 1);
    QCOMPARE(rule->sources.first(), hostId);

    bridge.stack()->undo();
    QCOMPARE(m_fixture->workspace()->policy().findRule(ruleId)->sources, before);
}

void TestGuiModel::duplicateThroughModelIsReversible()
{
    ThemeManager theme;
    IconProvider icons;
    UndoBridge bridge;
    PolicyTableModel model(*m_fixture->workspace(), bridge);
    const int before = m_fixture->workspace()->policy().ruleCount();
    const int row = model.ruleRows().first();
    QVERIFY(model.duplicateRules({row}));
    QCOMPARE(m_fixture->workspace()->policy().ruleCount(), before + 1);
    bridge.stack()->undo();
    QCOMPARE(m_fixture->workspace()->policy().ruleCount(), before);
}

void TestGuiModel::mimeTypesCarryIdentifiers()
{
    ThemeManager theme;
    IconProvider icons;
    UndoBridge bridge;
    PolicyTableModel model(*m_fixture->workspace(), bridge);
    const int row = model.ruleRows().first();
    const QModelIndexList indexes{model.index(row, PolicyTableModel::Name)};
    std::unique_ptr<QMimeData> mime(model.mimeData(indexes));
    QVERIFY(mime != nullptr);
    QVERIFY(mime->hasFormat(QString::fromLatin1(PolicyTableModel::RuleMimeType)));
    // The payload is a JSON array of UUIDs, never rendered text.
    QVERIFY(mime->data(QString::fromLatin1(PolicyTableModel::RuleMimeType)).contains('-'));
}

void TestGuiModel::libraryModelGroupsNestedObjects()
{
    ThemeManager theme;
    IconProvider icons;
    UndoBridge bridge;
    ObjectLibraryModel model(*m_fixture->workspace());
    QVERIFY(model.rowCount() > 0);
    // Categories are the first level.
    bool geographyFound = false;
    for (int row = 0; row < model.rowCount(); ++row) {
        const QModelIndex category = model.index(row, 0);
        QVERIFY(category.isValid());
        if (category.data(ObjectLibraryModel::CategoryRole).toInt() == static_cast<int>(domain::ObjectCategory::Geography)) {
            geographyFound = true;
            QCOMPARE(model.rowCount(category), 0);
        } else {
            QVERIFY(model.rowCount(category) > 0);
        }
    }
    QVERIFY(geographyFound);
    // A nested group must expose its members as children.
    bool nestedFound = false;
    for (int row = 0; row < model.rowCount(); ++row) {
        const QModelIndex category = model.index(row, 0);
        for (int child = 0; child < model.rowCount(category); ++child) {
            const QModelIndex object = model.index(child, 0, category);
            if (object.data(ObjectLibraryModel::IsGroupRole).toBool()
                && model.rowCount(object) > 0) {
                nestedFound = true;
            }
        }
    }
    QVERIFY(nestedFound);
}

void TestGuiModel::libraryScopeFilterSeparatesSharedAndNodeObjects()
{
    auto *workspace = m_fixture->workspace();
    QVERIFY(workspace->nodeList().size() > 1);
    const auto nodeId = workspace->nodeList().at(0).id;
    const auto otherId = workspace->nodeList().at(1).id;
    const auto add = [workspace](const QString &name, const core::Uuid &owner) {
        domain::NetworkObject object;
        object.id = core::newUuid();
        object.name = name;
        object.type = domain::ObjectType::TcpService;
        object.value = QStringLiteral("8080");
        object.nodeId = owner;
        object.scope = owner.isNull() ? domain::ObjectScope::Global : domain::ObjectScope::Node;
        return workspace->objects().insert(object) ? object.id : core::Uuid{};
    };
    const auto shared = add(QStringLiteral("Fixture shared service"), {});
    const auto local = add(QStringLiteral("Fixture local service"), nodeId);
    const auto remote = add(QStringLiteral("Fixture remote service"), otherId);
    QVERIFY(!shared.isNull() && !local.isNull() && !remote.isNull());
    QVERIFY(workspace->reloadAll().has_value());
    ObjectLibraryModel model(*workspace);
    model.setNodeScope(nodeId);
    QVERIFY(model.indexForObject(shared).isValid());
    QVERIFY(model.indexForObject(local).isValid());
    QVERIFY(!model.indexForObject(remote).isValid());
    using Scope = ObjectLibraryModel::ScopeFilter;
    model.setScopeFilter(Scope::Shared);
    QVERIFY(model.indexForObject(shared).isValid());
    QVERIFY(!model.indexForObject(local).isValid());
    model.setScopeFilter(Scope::CurrentNode);
    QVERIFY(model.indexForObject(local).isValid());
    QVERIFY(!model.indexForObject(shared).isValid());
    QVERIFY(!model.indexForObject(remote).isValid());
    model.setScopeFilter(Scope::AllNodes);
    QVERIFY(model.indexForObject(remote).isValid());
}

int main(int argc, char *argv[])
{
    if (qEnvironmentVariableIsEmpty("QT_QPA_PLATFORM"))
        qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication application(argc, argv);
    TestGuiModel test;
    return QTest::qExec(&test, argc, argv);
}

#include "tst_gui_model.moc"
