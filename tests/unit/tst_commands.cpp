// Wulfwall — undo/redo correctness for every editing command.
// SPDX-License-Identifier: MIT
#include "TestSupport.h"

#include "application/Command.h"
#include "application/Commands.h"
#include "domain/BuiltinObjects.h"

#include <QTest>

using namespace ww;

class TestCommands : public QObject {
    Q_OBJECT

private slots:
    void insertAndUndoRule();
    void deleteAndUndoRuleRestoresPosition();
    void duplicateRuleKeepsReferences();
    void updateRuleIsReversible();
    void objectCreateAndUndo();
    void objectUpdateIsReversible();
    void groupMembershipIsReversible();
    void objectEditorSavesGroupMembers();
    void moveRuleIsReversible();
    void undoLimitIsRespected();
    void rejectedCommandDoesNotPolluteHistory();
    void nodeIdentityIsPersisted();
};

void TestCommands::insertAndUndoRule()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    application::CommandStack stack;
    const int before = workspace->policy().ruleCount();
    const core::Uuid sectionId = workspace->policy().sections.first().id;

    domain::Rule rule;
    rule.id = core::newUuid();
    rule.name = QStringLiteral("Test rule");
    rule.sources = {domain::anyObjectId()};
    rule.destinations = {domain::anyObjectId()};
    rule.services = {domain::anyObjectId()};

    QList<application::InsertRulesCommand::Entry> entries;
    entries.append({sectionId, rule, 1});
    QVERIFY(stack.execute(std::make_unique<application::InsertRulesCommand>(
                              *workspace, entries, QStringLiteral("Insert rule")))
                .has_value());
    QCOMPARE(workspace->policy().ruleCount(), before + 1);
    QVERIFY(stack.canUndo());

    QVERIFY(stack.undo().has_value());
    QCOMPARE(workspace->policy().ruleCount(), before);
    QVERIFY(stack.canRedo());
    QVERIFY(stack.redo().has_value());
    QCOMPARE(workspace->policy().ruleCount(), before + 1);
}

void TestCommands::deleteAndUndoRuleRestoresPosition()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    application::CommandStack stack;
    const domain::Policy policy = workspace->policy();
    const domain::PolicySection &section = policy.sections.first();
    const domain::Rule victim = section.rules.at(1);
    const int before = policy.ruleCount();

    QList<application::DeleteRulesCommand::Entry> entries;
    entries.append({section.id, victim});
    QVERIFY(stack.execute(std::make_unique<application::DeleteRulesCommand>(*workspace, entries))
                .has_value());
    QCOMPARE(workspace->policy().ruleCount(), before - 1);
    QVERIFY(workspace->policy().findRule(victim.id) == nullptr);

    QVERIFY(stack.undo().has_value());
    QCOMPARE(workspace->policy().ruleCount(), before);
    const domain::Rule *restored = workspace->policy().findRule(victim.id);
    QVERIFY(restored != nullptr);
    QCOMPARE(restored->order, victim.order);
    QCOMPARE(restored->sources, victim.sources);
    QCOMPARE(restored->services, victim.services);
}

void TestCommands::duplicateRuleKeepsReferences()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    const domain::Rule source = workspace->policy().sections.first().rules.first();

    domain::Rule copy = source;
    copy.id = core::newUuid();
    application::UpdateRuleCommand unused(*workspace, source, copy);
    Q_UNUSED(unused);

    QList<application::InsertRulesCommand::Entry> entries;
    entries.append({workspace->policy().sections.first().id, copy, 2});
    application::CommandStack stack;
    QVERIFY(stack.execute(std::make_unique<application::InsertRulesCommand>(
                              *workspace, entries, QStringLiteral("Duplicate")))
                .has_value());
    const domain::Rule *inserted = workspace->policy().findRule(copy.id);
    QVERIFY(inserted != nullptr);
    // The copy references the same objects (UUIDs), not copies of their content.
    QCOMPARE(inserted->sources, source.sources);
    QCOMPARE(inserted->destinations, source.destinations);
}

void TestCommands::updateRuleIsReversible()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    application::CommandStack stack;
    const domain::Rule before = workspace->policy().sections.first().rules.first();
    domain::Rule after = before;
    after.name = QStringLiteral("Renamed rule");
    after.action = domain::RuleAction::Reject;
    after.logging = domain::LogMode::Both;

    QVERIFY(stack.execute(std::make_unique<application::UpdateRuleCommand>(*workspace, before, after))
                .has_value());
    const domain::Rule *current = workspace->policy().findRule(before.id);
    QVERIFY(current != nullptr);
    QCOMPARE(current->name, after.name);
    QCOMPARE(current->action, domain::RuleAction::Reject);

    QVERIFY(stack.undo().has_value());
    current = workspace->policy().findRule(before.id);
    QVERIFY(current != nullptr);
    QCOMPARE(current->name, before.name);
    QCOMPARE(current->action, before.action);
    QCOMPARE(current->logging, before.logging);
}

void TestCommands::objectCreateAndUndo()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    application::CommandStack stack;

    domain::NetworkObject object;
    object.id = core::newUuid();
    object.type = domain::ObjectType::Ipv4Host;
    object.name = QStringLiteral("Undo test host");
    object.value = QStringLiteral("198.51.100.77");
    object.createdAt = QDateTime::currentDateTimeUtc();
    object.modifiedAt = object.createdAt;

    QVERIFY(stack.execute(std::make_unique<application::ObjectCommand>(
                              *workspace, application::ObjectCommand::Mode::Create,
                              domain::NetworkObject{}, object))
                .has_value());
    QVERIFY(workspace->findObject(object.id) != nullptr);
    QVERIFY(stack.undo().has_value());
    QVERIFY(workspace->findObject(object.id) == nullptr);
    QVERIFY(stack.redo().has_value());
    QVERIFY(workspace->findObject(object.id) != nullptr);
}

void TestCommands::objectUpdateIsReversible()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    application::CommandStack stack;

    const domain::NetworkObject *existing = nullptr;
    for (const domain::NetworkObject &object : workspace->objectList()) {
        if (object.name == QStringLiteral("Admin public IP (home)"))
            existing = &object;
    }
    QVERIFY(existing != nullptr);
    const domain::NetworkObject before = *existing;
    domain::NetworkObject after = before;
    after.value = QStringLiteral("203.0.113.99");
    after.description = QStringLiteral("Changed");

    QVERIFY(stack.execute(std::make_unique<application::ObjectCommand>(
                              *workspace, application::ObjectCommand::Mode::Update, before, after))
                .has_value());
    QCOMPARE(workspace->findObject(before.id)->value, after.value);
    QVERIFY(stack.undo().has_value());
    QCOMPARE(workspace->findObject(before.id)->value, before.value);
}

void TestCommands::objectEditorSavesGroupMembers()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    application::CommandStack stack;
    const auto local = workspace->objects().findByName(QStringLiteral("Admin public IP (home)"));
    QVERIFY(local);

    domain::NetworkObject group;
    group.id = core::newUuid();
    group.name = QStringLiteral("Editable group");
    group.type = domain::ObjectType::GroupStatic;
    group.members.append(local->id);
    QVERIFY(stack.execute(std::make_unique<application::ObjectCommand>(
        *workspace, application::ObjectCommand::Mode::Create, domain::NetworkObject{}, group)));
    QCOMPARE(workspace->findObject(group.id)->members, group.members);

    auto changed = group;
    changed.members.clear();
    changed.description = QStringLiteral("Changed with membership");
    QVERIFY(stack.execute(std::make_unique<application::ObjectCommand>(
        *workspace, application::ObjectCommand::Mode::Update, group, changed)));
    QVERIFY(workspace->findObject(group.id)->members.isEmpty());
    QCOMPARE(workspace->findObject(group.id)->description, changed.description);
    QVERIFY(stack.undo());
    QCOMPARE(workspace->findObject(group.id)->members, group.members);
    QCOMPARE(workspace->findObject(group.id)->description, group.description);
    QVERIFY(stack.redo());
    QVERIFY(workspace->findObject(group.id)->members.isEmpty());
}

void TestCommands::groupMembershipIsReversible()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    application::CommandStack stack;

    const domain::NetworkObject *group = nullptr;
    const domain::NetworkObject *member = nullptr;
    for (const domain::NetworkObject &object : workspace->objectList()) {
        if (object.name == QStringLiteral("Trusted management sources"))
            group = &object;
        if (object.name == QStringLiteral("HTTPS"))
            member = &object;
    }
    QVERIFY(group != nullptr);
    QVERIFY(member != nullptr);
    // Copy the identifiers: object pointers are invalidated by the reload that
    // every mutation performs.
    const core::Uuid groupId = group->id;
    const core::Uuid memberId = member->id;
    const QList<core::Uuid> before = group->members;
    QList<core::Uuid> after = before;
    after.append(memberId);

    QVERIFY(stack.execute(std::make_unique<application::GroupMembersCommand>(
                              *workspace, groupId, before, after))
                .has_value());
    QVERIFY(workspace->findObject(groupId)->members.contains(memberId));
    QVERIFY(stack.undo().has_value());
    QCOMPARE(workspace->findObject(groupId)->members, before);
}

void TestCommands::moveRuleIsReversible()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    application::CommandStack stack;

    const domain::Policy policy = workspace->policy();
    const domain::PolicySection &section = policy.sections.at(1);
    QVERIFY(section.rules.size() >= 2);
    const domain::Rule first = section.rules.at(0);
    const domain::Rule second = section.rules.at(1);

    application::MoveRulesCommand::Entry entry;
    entry.ruleId = first.id;
    entry.sourceSectionId = section.id;
    entry.sourcePosition = first.order;
    entry.targetSectionId = section.id;
    entry.targetPosition = second.order + 1;

    QList<application::MoveRulesCommand::Entry> entries{entry};
    QVERIFY(stack.execute(std::make_unique<application::MoveRulesCommand>(
                              *workspace, entries, QStringLiteral("Move rule")))
                .has_value());
    QCOMPARE(workspace->policy().sections.at(1).rules.at(1).id, first.id);

    QVERIFY(stack.undo().has_value());
    QCOMPARE(workspace->policy().sections.at(1).rules.at(0).id, first.id);
}

void TestCommands::undoLimitIsRespected()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    application::CommandStack stack(3);
    const core::Uuid sectionId = workspace->policy().sections.first().id;
    for (int i = 0; i < 5; ++i) {
        domain::Rule rule;
        rule.id = core::newUuid();
        rule.name = QStringLiteral("Rule %1").arg(i);
        rule.sources = {domain::anyObjectId()};
        rule.destinations = {domain::anyObjectId()};
        rule.services = {domain::anyObjectId()};
        QList<application::InsertRulesCommand::Entry> entries;
        entries.append({sectionId, rule, 1});
        QVERIFY(stack.execute(std::make_unique<application::InsertRulesCommand>(
                                  *workspace, entries, QStringLiteral("Insert")))
                    .has_value());
    }
    QCOMPARE(stack.undoDepth(), 3);
}

void TestCommands::rejectedCommandDoesNotPolluteHistory()
{
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    application::CommandStack stack;

    // Deleting an object that rules still reference must be refused.
    const domain::NetworkObject *used = nullptr;
    for (const domain::NetworkObject &object : workspace->objectList()) {
        if (object.name == QStringLiteral("HTTPS"))
            used = &object;
    }
    QVERIFY(used != nullptr);
    const auto status = stack.execute(std::make_unique<application::ObjectCommand>(
        *workspace, application::ObjectCommand::Mode::Remove, *used, domain::NetworkObject{}));
    QVERIFY(!status.has_value());
    QVERIFY(!stack.canUndo());
    QVERIFY(workspace->findObject(used->id) != nullptr);
}

void TestCommands::nodeIdentityIsPersisted()
{
    // "nodes set" relies on NodeRepository::update carrying the identity fields, not
    // only the discovery results. A rename that stayed in memory would let an operator
    // believe a node was retagged when the database still said otherwise.
    ww::test::TempWorkspace fixture(true);
    auto *workspace = fixture.workspace();
    domain::Node target;
    for (const domain::Node &node : workspace->nodeList()) {
        if (!node.isLocal) {
            target = node;
            break;
        }
    }
    QVERIFY(!target.id.isNull());

    target.displayName = QStringLiteral("renamed-node");
    target.environment = domain::NodeEnvironment::Production;
    target.address = QStringLiteral("test-node.invalid");
    target.sshPort = 2222;
    const auto status = workspace->nodes().update(target);
    if (!status) // QVERIFY2 would evaluate error() on a success value and abort.
        QFAIL(qPrintable(status.error().toString()));

    const auto reloaded = workspace->nodes().findById(target.id);
    QVERIFY(reloaded.has_value());
    QCOMPARE(reloaded->displayName, QStringLiteral("renamed-node"));
    QCOMPARE(reloaded->environment, domain::NodeEnvironment::Production);
    QCOMPARE(reloaded->address, QStringLiteral("test-node.invalid"));
    QCOMPARE(reloaded->sshPort, 2222);
}

QTEST_MAIN(TestCommands)
#include "tst_commands.moc"
