// Wulfwall — NAT policy editor.
// SPDX-License-Identifier: MIT
#include "pages/Pages.h"

#include "application/Commands.h"
#include "dialogs/Dialogs.h"
#include "domain/BuiltinObjects.h"

#include <QComboBox>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QToolBar>
#include <QVBoxLayout>

namespace ww::gui {
namespace {

QVariant ruleIdAt(const QTableWidget *table, int row)
{
    const QTableWidgetItem *item = table->item(row, 0);
    return item != nullptr ? item->data(Qt::UserRole) : QVariant();
}

} // namespace

NatPage::NatPage(application::Workspace &workspace, ThemeManager &theme, const IconProvider &icons,
                 UndoBridge &undo, QWidget *parent)
    : QWidget(parent), m_workspace(workspace), m_theme(theme), m_icons(icons), m_undo(undo)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);

    auto *toolBar = new QToolBar;
    toolBar->setMovable(false);
    toolBar->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    const ThemeTokens &tokens = m_theme.tokens();
    const auto add = [this, toolBar, tokens](const QString &icon, const QString &text,
                                             const QString &tip) {
        QAction *action = toolBar->addAction(m_icons.icon(icon, tokens.text, 16), text);
        action->setToolTip(tip);
        m_iconBindings.append({action, icon});
        return action;
    };

    m_policySelector = new QComboBox;
    m_policySelector->setMinimumWidth(240);
    m_policySelector->setObjectName(QStringLiteral("NatPolicySelector"));
    m_policySelector->setToolTip(QStringLiteral("NAT policy to edit"));
    toolBar->addWidget(m_policySelector);
    QAction *createPolicy = add(QStringLiteral("action-add"), QStringLiteral("New policy"),
                                QStringLiteral("Create a NAT policy for the selected node"));
    connect(createPolicy, &QAction::triggered, this, &NatPage::newPolicyRequested);
    m_assignAction = add(QStringLiteral("action-edit"), QStringLiteral("Assign node"),
                         QStringLiteral("Choose the firewall node for this policy"));
    connect(m_assignAction, &QAction::triggered, this,
            [this] { emit assignPolicyRequested(m_policy.id); });
    toolBar->addSeparator();

    QAction *addRule = add(QStringLiteral("action-add"), QStringLiteral("New rule"),
                           QStringLiteral("Create a translation rule"));
    QAction *editRule = add(QStringLiteral("action-edit"), QStringLiteral("Edit"),
                            QStringLiteral("Edit the selected rule"));
    QAction *duplicateRule = add(QStringLiteral("action-duplicate"), QStringLiteral("Duplicate"),
                                 QStringLiteral("Copy the selected rule"));
    QAction *removeRule = add(QStringLiteral("action-delete"), QStringLiteral("Delete"),
                              QStringLiteral("Delete the selected rules"));
    toolBar->addSeparator();
    QAction *enableRule = add(QStringLiteral("action-shield-check"), QStringLiteral("Enable"),
                              QStringLiteral("Enable the selected rules"));
    QAction *disableRule = add(QStringLiteral("state-disabled"), QStringLiteral("Disable"),
                               QStringLiteral("Disable the selected rules"));
    toolBar->addSeparator();
    QAction *previewRule = add(QStringLiteral("action-compare"), QStringLiteral("Preview"),
                               QStringLiteral("Show the generated NAT tables"));
    layout->addWidget(toolBar);

    m_table = new QTableWidget(0, 8);
    m_table->setObjectName(QStringLiteral("NatPolicyTable"));
    m_table->setHorizontalHeaderLabels(
        {QStringLiteral("#"), QStringLiteral("Rule name"), QStringLiteral("Translation"),
         QStringLiteral("Source"), QStringLiteral("Destination"), QStringLiteral("Service"),
         QStringLiteral("Translate to"), QStringLiteral("Comment")});
    m_table->verticalHeader()->hide();
    m_table->setShowGrid(false);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_table->setColumnWidth(0, 52);
    m_table->setColumnWidth(1, 200);
    layout->addWidget(m_table, 1);

    m_summary = new QLabel;
    m_summary->setContentsMargins(10, 4, 10, 6);
    m_summary->setProperty("role", "dim");
    layout->addWidget(m_summary);

    connect(addRule, &QAction::triggered, this, [this] { newRule(); });
    connect(editRule, &QAction::triggered, this, [this] { editRow(m_table->currentRow()); });
    connect(duplicateRule, &QAction::triggered, this, [this] { duplicateSelected(); });
    connect(removeRule, &QAction::triggered, this, [this] { deleteSelected(); });
    connect(enableRule, &QAction::triggered, this, [this] { setSelectedEnabled(true); });
    connect(disableRule, &QAction::triggered, this, [this] { setSelectedEnabled(false); });
    connect(previewRule, &QAction::triggered, this, [this] { preview(); });
    connect(m_table, &QTableWidget::cellDoubleClicked, this,
            [this](int row, int) { editRow(row); });
    connect(m_policySelector, &QComboBox::activated, this, [this](int index) {
        const core::Uuid id = core::uuidFromStringOrNil(m_policySelector->itemData(index).toString());
        if (id.isNull())
            return;
        auto policy = m_workspace.policies().load(id);
        if (!policy)
            return;
        m_policyByNode.insert(m_nodeId, policy->id);
        refresh();
    });

    refresh();
}

void NatPage::setNode(const core::Uuid &nodeId)
{
    m_nodeId = nodeId;
    refresh();
}

void NatPage::selectPolicy(const core::Uuid &policyId)
{
    m_policyByNode.insert(m_nodeId, policyId);
    refresh();
}

void NatPage::reloadPolicy()
{
    const core::Uuid preferred = m_policyByNode.value(m_nodeId);
    core::Uuid id;
    for (const db::PolicySummary &summary : m_workspace.policySummaries()) {
        if (summary.kind != domain::PolicyKind::Nat || summary.nodeId != m_nodeId)
            continue;
        if (id.isNull() || summary.id == preferred)
            id = summary.id;
    }
    m_policy = domain::Policy{};
    if (!id.isNull()) {
        if (auto policy = m_workspace.policies().load(id)) {
            m_policy = std::move(*policy);
            m_policyByNode.insert(m_nodeId, id);
        }
    }
}

void NatPage::refresh()
{
    reloadPolicy();
    m_assignAction->setEnabled(!m_policy.id.isNull());

    if (m_policySelector != nullptr) {
        const QSignalBlocker blocker(m_policySelector);
        m_policySelector->clear();
        for (const db::PolicySummary &summary : m_workspace.policySummaries()) {
            if (summary.kind != domain::PolicyKind::Nat || summary.nodeId != m_nodeId)
                continue;
            m_policySelector->addItem(summary.name, core::uuidToString(summary.id));
        }
        m_policySelector->addItem(QStringLiteral("(no NAT policy)"), QString());
        m_policySelector->setCurrentIndex(
            m_policy.id.isNull() ? m_policySelector->count() - 1
                                 : std::max(0, m_policySelector->findData(
                                                   core::uuidToString(m_policy.id))));
    }

    m_table->setRowCount(0);
    int number = 0;
    for (const domain::PolicySection &section : m_policy.sections) {
        for (const domain::Rule &rule : section.rules) {
            ++number;
            const int row = m_table->rowCount();
            m_table->insertRow(row);
            auto *numberItem = new QTableWidgetItem(QString::number(number));
            numberItem->setData(Qt::UserRole, core::uuidToString(rule.id));
            m_table->setItem(row, 0, numberItem);
            m_table->setItem(row, 1, new QTableWidgetItem(rule.name));
            m_table->setItem(row, 2,
                             new QTableWidgetItem(domain::natKindTable.labelOf(
                                 static_cast<int>(rule.nat.kind))));
            const auto names = [this](const QList<core::Uuid> &refs) {
                return refs.isEmpty() ? QStringLiteral("Any")
                                      : m_workspace.objectNames(refs).join(QStringLiteral(", "));
            };
            m_table->setItem(row, 3, new QTableWidgetItem(names(rule.sources)));
            m_table->setItem(row, 4, new QTableWidgetItem(names(rule.destinations)));
            m_table->setItem(row, 5, new QTableWidgetItem(names(rule.services)));
            const QList<core::Uuid> translated =
                rule.nat.kind == domain::NatKind::DestinationNat ? rule.nat.translatedDestinations
                                                                 : rule.nat.translatedSources;
            QString targetText = rule.nat.kind == domain::NatKind::Masquerade
                ? QStringLiteral("(outgoing interface)")
                : names(translated);
            if (!rule.nat.translatedServices.isEmpty()) {
                targetText += QStringLiteral(" port ") + m_workspace.objectName(
                    rule.nat.translatedServices.first());
            }
            m_table->setItem(row, 6, new QTableWidgetItem(targetText));
            m_table->setItem(row, 7, new QTableWidgetItem(rule.comment));
            if (!rule.enabled) {
                for (int column = 0; column < m_table->columnCount(); ++column) {
                    if (QTableWidgetItem *item = m_table->item(row, column))
                        item->setForeground(m_theme.tokens().textFaint);
                }
            }
        }
    }

    if (m_summary != nullptr) {
        if (m_policy.id.isNull()) {
            m_summary->setText(QStringLiteral("No NAT policy exists yet. Create one to publish "
                                              "services or share an outbound address."));
        } else {
            m_summary->setText(QStringLiteral("Policy '%1' (%2) — %3 translation rule(s). "
                                              "Destination NAT runs in prerouting, source NAT "
                                              "and masquerade in postrouting.")
                                   .arg(m_policy.name,
                                        domain::policyKindTable.labelOf(
                                            static_cast<int>(m_policy.kind)))
                                   .arg(m_policy.ruleCount()));
        }
    }
}

void NatPage::showRow(int row)
{
    editRow(row);
}

void NatPage::newRule()
{
    if (m_policy.id.isNull()) {
        QMessageBox::information(this, QStringLiteral("No NAT policy"),
                                 QStringLiteral("Select or create a NAT policy first."));
        return;
    }
    domain::Rule rule;
    rule.id = core::newUuid();
    rule.action = domain::RuleAction::Allow;
    rule.logging = domain::LogMode::Connections;
    rule.sources = {domain::anyObjectId()};
    rule.destinations = {domain::anyObjectId()};
    rule.services = {domain::anyObjectId()};
    rule.nat.kind = domain::NatKind::DestinationNat;

    NatRuleDialog dialog(m_workspace, m_theme, m_icons, rule, this, m_nodeId);
    if (dialog.exec() != QDialog::Accepted)
        return;
    const QString sectionId =
        m_policy.sections.isEmpty() ? QString() : core::uuidToString(m_policy.sections.first().id);
    if (sectionId.isEmpty())
        return;
    QList<application::InsertRulesCommand::Entry> entries;
    entries.append({core::uuidFromStringOrNil(sectionId), dialog.result(), 0});
    if (m_undo.execute(std::make_unique<application::InsertRulesCommand>(
            m_workspace, entries, QStringLiteral("Insert NAT rule")))) {
        refresh();
        emit statusMessage(QStringLiteral("NAT rule created"));
    }
}

void NatPage::editRow(int row)
{
    if (row < 0 || row >= m_table->rowCount())
        return;
    const core::Uuid ruleId = core::uuidFromStringOrNil(ruleIdAt(m_table, row).toString());
    const domain::Rule *rule = m_policy.findRule(ruleId);
    if (rule == nullptr)
        return;
    NatRuleDialog dialog(m_workspace, m_theme, m_icons, *rule, this, m_nodeId);
    if (dialog.exec() != QDialog::Accepted)
        return;
    if (m_undo.execute(std::make_unique<application::UpdateRuleCommand>(
            m_workspace, *rule, dialog.result()))) {
        refresh();
        emit statusMessage(QStringLiteral("NAT rule updated"));
    }
}

void NatPage::deleteSelected()
{
    const auto rows = m_table->selectionModel()->selectedRows();
    if (rows.isEmpty())
        return;
    QList<application::DeleteRulesCommand::Entry> entries;
    for (const QModelIndex &index : rows) {
        const core::Uuid ruleId = core::uuidFromStringOrNil(ruleIdAt(m_table, index.row()).toString());
        const domain::Rule *rule = m_policy.findRule(ruleId);
        const domain::PolicySection *section = m_policy.sectionOfRule(ruleId);
        if (rule != nullptr && section != nullptr)
            entries.append({section->id, *rule});
    }
    if (entries.isEmpty())
        return;
    const auto answer = QMessageBox::question(
        this, QStringLiteral("Delete NAT rules"),
        QStringLiteral("Delete %1 selected rule(s)? This can be undone.").arg(entries.size()));
    if (answer != QMessageBox::Yes)
        return;
    if (m_undo.execute(std::make_unique<application::DeleteRulesCommand>(m_workspace, entries))) {
        refresh();
        emit statusMessage(QStringLiteral("NAT rule deleted"));
    }
}

void NatPage::duplicateSelected()
{
    const auto rows = m_table->selectionModel()->selectedRows();
    if (rows.isEmpty())
        return;
    const int row = rows.first().row();
    const core::Uuid ruleId = core::uuidFromStringOrNil(ruleIdAt(m_table, row).toString());
    const domain::Rule *rule = m_policy.findRule(ruleId);
    const domain::PolicySection *section = m_policy.sectionOfRule(ruleId);
    if (rule == nullptr || section == nullptr)
        return;
    domain::Rule copy = *rule;
    copy.id = core::newUuid();
    copy.name = rule->name + QStringLiteral(" (copy)");
    QList<application::InsertRulesCommand::Entry> entries;
    entries.append({section->id, copy, rule->order + 1});
    if (m_undo.execute(std::make_unique<application::InsertRulesCommand>(
            m_workspace, entries, QStringLiteral("Duplicate NAT rule")))) {
        refresh();
    }
}

void NatPage::setSelectedEnabled(bool enabled)
{
    bool changed = false;
    for (const QModelIndex &index : m_table->selectionModel()->selectedRows()) {
        const core::Uuid ruleId =
            core::uuidFromStringOrNil(ruleIdAt(m_table, index.row()).toString());
        const domain::Rule *rule = m_policy.findRule(ruleId);
        if (rule == nullptr || rule->enabled == enabled)
            continue;
        domain::Rule after = *rule;
        after.enabled = enabled;
        if (m_undo.execute(std::make_unique<application::UpdateRuleCommand>(
                m_workspace, *rule, after))) {
            changed = true;
        }
    }
    if (changed) {
        refresh();
        emit statusMessage(enabled ? QStringLiteral("NAT rule enabled")
                                   : QStringLiteral("NAT rule disabled"));
    }
}

void NatPage::preview()
{
    if (m_policy.id.isNull())
        return;
    const auto compiled = compiler::NatCompiler::compile(m_policy, m_workspace.objectIndex(),
                                                         m_workspace.compileContext());
    if (!compiled) {
        QMessageBox::warning(this, QStringLiteral("Cannot compile"),
                             compiled.error().toString());
        return;
    }
    QDialog dialog(this);
    dialog.setWindowTitle(QStringLiteral("Generated NAT tables"));
    dialog.resize(860, 620);
    auto *layout = new QVBoxLayout(&dialog);
    auto *info = new QLabel(QStringLiteral("%1 translation rule(s) emitted. These tables are "
                                          "deployed together with the access rules.")
                                .arg(compiled->emittedRuleCount));
    info->setProperty("role", "dim");
    info->setWordWrap(true);
    layout->addWidget(info);
    auto *text = new QPlainTextEdit(compiled->content);
    text->setReadOnly(true);
    text->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    layout->addWidget(text, 1);
    for (const QString &warning : compiled->warnings) {
        auto *label = new QLabel(QStringLiteral("warning: ") + warning);
        label->setWordWrap(true);
        label->setStyleSheet(QStringLiteral("color:%1;").arg(m_theme.tokens().warning.name()));
        layout->addWidget(label);
    }
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::accept);
    connect(buttons->button(QDialogButtonBox::Close), &QPushButton::clicked, &dialog,
            &QDialog::accept);
    layout->addWidget(buttons);
    dialog.exec();
}

void NatPage::refreshIcons()
{
    const ThemeTokens &tokens = m_theme.tokens();
    for (const auto &binding : m_iconBindings)
        binding.first->setIcon(m_icons.icon(binding.second, tokens.text, 16));
    refresh();
}

} // namespace ww::gui
