// Wulfwall — logs, revisions, deployments and settings pages.
// SPDX-License-Identifier: MIT
#include "pages/Pages.h"
#include "pages/ServerOperations.h"
#include "gui/ComboIndicator.h"
#include "gui/GuiSettings.h"
#include "pages/UpdatesPanel.h"

#include "core/Logging.h"
#include "core/Paths.h"
#include "database/AuditRepository.h"
#include "database/DeploymentRepository.h"
#include "database/PolicyRepository.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonDocument>
#include <QLabel>
#include <QLocale>
#include <QAction>
#include <QInputDialog>
#include <QMessageBox>
#include <QToolBar>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QScrollArea>
#include <QShowEvent>
#include <QSignalBlocker>
#include <QSplitter>
#include <QTableWidget>
#include <QTabBar>
#include <QTabWidget>
#include <QVBoxLayout>

#include <algorithm>

namespace ww::gui {
namespace {

QString historyTime(const QDateTime &time)
{
    return time.isValid() ? QLocale().toString(time.toLocalTime(), QLocale::ShortFormat)
                          : QObject::tr("—");
}

QTableWidgetItem *historyCell(const QString &label)
{
    auto *item = new QTableWidgetItem(label);
    item->setToolTip(label);
    return item;
}

QPlainTextEdit *historyText(bool fixedWidth = false)
{
    auto *view = new QPlainTextEdit;
    view->setReadOnly(true);
    if (fixedWidth) {
        view->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        view->setLineWrapMode(QPlainTextEdit::NoWrap);
    }
    return view;
}

} // namespace

// ------------------------------------------------------------------- logs ---

LogsPage::LogsPage(application::Workspace &workspace, ThemeManager &theme,
                   const IconProvider &icons, QWidget *parent)
    : QWidget(parent), m_workspace(workspace)
{
    Q_UNUSED(theme);
    Q_UNUSED(icons);
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(16, 14, 16, 14);
    layout->setSpacing(10);

    auto *header = new QLabel(pageTitle(PageId::Logs));
    header->setProperty("role", "pageTitle");
    layout->addWidget(header);

    auto *tabs = new QTabWidget;
    m_tabs = tabs;

    auto *logTab = new QWidget;
    auto *logLayout = new QVBoxLayout(logTab);
    auto *controls = new QHBoxLayout;
    auto *follow = new QCheckBox(QStringLiteral("Follow"));
    follow->setChecked(true);
    auto *clear = new QPushButton(QStringLiteral("Clear view"));
    auto *copy = new QPushButton(QStringLiteral("Copy"));
    controls->addWidget(follow);
    controls->addStretch(1);
    controls->addWidget(copy);
    controls->addWidget(clear);
    logLayout->addLayout(controls);
    m_output = new QPlainTextEdit;
    m_output->setReadOnly(true);
    m_output->setMaximumBlockCount(5000);
    m_output->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    logLayout->addWidget(m_output, 1);
    tabs->addTab(logTab, QStringLiteral("Application log"));

    auto *auditTab = new QWidget;
    auto *auditLayout = new QVBoxLayout(auditTab);
    auditLayout->setContentsMargins(0, 0, 0, 0);
    m_audit = new QTableWidget(0, 6);
    m_audit->setObjectName(QStringLiteral("AuditTrailTable"));
    m_audit->setHorizontalHeaderLabels({QStringLiteral("Time"), QStringLiteral("Actor"),
                                        QStringLiteral("Category"), QStringLiteral("Action"),
                                        QStringLiteral("Target"), QStringLiteral("Outcome")});
    m_audit->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_audit->setColumnWidth(0, 155);
    m_audit->setColumnWidth(3, 160);
    m_audit->setColumnWidth(4, 195);
    m_audit->verticalHeader()->hide();
    m_audit->setShowGrid(false);
    m_audit->setEditTriggers(QAbstractItemView::NoEditTriggers);
    auditLayout->addWidget(m_audit);
    tabs->addTab(auditTab, QStringLiteral("Audit trail"));

    layout->addWidget(tabs, 1);

    connect(follow, &QCheckBox::toggled, this, [this](bool checked) { m_follow = checked; });
    connect(clear, &QPushButton::clicked, this, [this] { m_output->clear(); });
    connect(copy, &QPushButton::clicked, this, [this, tabs] {
        if (tabs->currentIndex() == 0) {
            m_output->selectAll();
            m_output->copy();
        }
    });

    if (core::LogBus *bus = core::LogBus::instance()) {
        connect(bus, &core::LogBus::entryLogged, this, &LogsPage::appendLogEntry);
        for (const core::LogEntry &entry : bus->entries())
            appendLogEntry(entry);
    }
    refresh();
}

void LogsPage::setNode(const core::Uuid &nodeId)
{
    if (m_serverLogs && m_logNode == nodeId)
        return;
    m_logNode = nodeId;
    const int previousIndex = m_serverLogs ? m_tabs->indexOf(m_serverLogs) : -1;
    const bool wasSelected = m_tabs->currentIndex() == previousIndex;
    if (m_serverLogs) {
        m_tabs->removeTab(previousIndex);
        m_serverLogs->deleteLater();
    }
    m_serverLogs = nodeId.isNull()
        ? static_cast<QWidget *>(new QLabel(tr("Select a firewall node to read its logs.")))
        : createServerLogs(m_workspace, nodeId);
    const int tab = m_tabs->addTab(m_serverLogs, tr("Server logs"));
    if (wasSelected)
        m_tabs->setCurrentIndex(tab);
}

void LogsPage::appendLogEntry(const core::LogEntry &entry)
{
    if (m_output == nullptr)
        return;
    m_output->appendPlainText(entry.toString());
    if (m_follow)
        m_output->verticalScrollBar()->setValue(m_output->verticalScrollBar()->maximum());
}

void LogsPage::refresh()
{
    db::AuditQuery filter;
    filter.limit = 500;
    const auto events = m_workspace.audit().query(filter);
    m_audit->setRowCount(0);
    if (!events)
        return;
    for (const domain::AuditEvent &event : *events) {
        const int row = m_audit->rowCount();
        m_audit->insertRow(row);
        m_audit->setItem(row, 0,
                         new QTableWidgetItem(event.timestamp.toLocalTime().toString(
                             QStringLiteral("yyyy-MM-dd HH:mm:ss"))));
        m_audit->setItem(row, 1, new QTableWidgetItem(event.actor));
        m_audit->setItem(row, 2, new QTableWidgetItem(event.category));
        m_audit->setItem(row, 3, new QTableWidgetItem(event.action));
        m_audit->setItem(row, 4, new QTableWidgetItem(event.target));
        m_audit->setItem(row, 5, new QTableWidgetItem(event.outcome));
    }
}

// -------------------------------------------------------------- revisions ---

RevisionsPage::RevisionsPage(application::Workspace &workspace, ThemeManager &theme,
                             const IconProvider &icons, QWidget *parent)
    : QWidget(parent), m_workspace(workspace), m_theme(theme), m_icons(icons)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(16, 14, 16, 14);
    layout->setSpacing(10);
    auto *header = new QLabel(pageTitle(PageId::Revisions));
    header->setProperty("role", "pageTitle");
    auto *heading = new QHBoxLayout;
    heading->addWidget(header);
    heading->addStretch();
    auto *policyLabel = new QLabel(tr("Policy"));
    policyLabel->setProperty("role", "dim");
    heading->addWidget(policyLabel);
    m_policySelector = new QComboBox;
    m_policySelector->setObjectName(QStringLiteral("RevisionPolicySelector"));
    addComboIndicator(m_policySelector);
    m_policySelector->setAccessibleName(QStringLiteral("Policy to review"));
    m_policySelector->setMinimumContentsLength(18);
    m_policySelector->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    policyLabel->setBuddy(m_policySelector);
    heading->addWidget(m_policySelector);
    layout->addLayout(heading);
    connect(m_policySelector, &QComboBox::activated, this, [this] { refresh(); });

    auto *toolBar = new QToolBar;
    toolBar->setMovable(false);
    const ThemeTokens &tokens = m_theme.tokens();
    QAction *capture =
        toolBar->addAction(m_icons.icon(QStringLiteral("action-add"), tokens.text, 16),
                           QStringLiteral("Capture revision"));
    capture->setToolTip(QStringLiteral("Snapshot the current draft as a new immutable revision"));
    m_captureAction = capture;
    QAction *compare =
        toolBar->addAction(m_icons.icon(QStringLiteral("action-compare"), tokens.text, 16),
                           QStringLiteral("Compare"));
    compare->setToolTip(QStringLiteral("Select two revisions to see what would change"));
    m_compareAction = compare;
    toolBar->addSeparator();
    // The approval gate: an approved revision is what a production deployment needs.
    QAction *approve =
        toolBar->addAction(m_icons.icon(QStringLiteral("action-shield-check"), tokens.text, 16),
                           QStringLiteral("Approve"));
    approve->setToolTip(QStringLiteral("Approve the selected validated revision for deployment"));
    m_approveAction = approve;
    QAction *reject =
        toolBar->addAction(m_icons.icon(QStringLiteral("action-remove"), tokens.text, 16),
                           QStringLiteral("Reject"));
    reject->setToolTip(QStringLiteral("Reject the selected revision with a reason"));
    m_rejectAction = reject;
    toolBar->addSeparator();
    QAction *restore =
        toolBar->addAction(m_icons.icon(QStringLiteral("action-rollback"), tokens.text, 16),
                           QStringLiteral("Restore to draft"));
    restore->setToolTip(QStringLiteral("Replace the editable draft with the selected revision"));
    m_restoreAction = restore;
    toolBar->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    layout->addWidget(toolBar);
    connect(capture, &QAction::triggered, this, [this] { captureRevision(); });
    connect(compare, &QAction::triggered, this, [this] { compareSelected(); });
    connect(restore, &QAction::triggered, this, [this] { restoreSelected(); });
    connect(approve, &QAction::triggered, this, [this] { approveSelected(); });
    connect(reject, &QAction::triggered, this, [this] { rejectSelected(); });

    m_summary = new QLabel;
    m_summary->setProperty("role", "dim");
    layout->addWidget(m_summary);

    auto *splitter = new QSplitter(Qt::Vertical);
    m_table = new QTableWidget(0, 5);
    m_table->setObjectName(QStringLiteral("RevisionHistoryTable"));
    m_table->setHorizontalHeaderLabels({QStringLiteral("Revision"), QStringLiteral("State"),
                                        QStringLiteral("Created"), QStringLiteral("Summary"),
                                        QStringLiteral("By")});
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_table->setColumnWidth(0, 85);
    m_table->setColumnWidth(1, 110);
    m_table->setColumnWidth(2, 159);
    m_table->setColumnWidth(3, 280);
    m_table->verticalHeader()->hide();
    m_table->setShowGrid(false);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::ExtendedSelection);
    splitter->addWidget(m_table);
    auto *details = new QWidget;
    auto *detailsLayout = new QVBoxLayout(details);
    detailsLayout->setContentsMargins(0, 8, 0, 0);
    m_revisionHeading = new QLabel;
    m_revisionHeading->setTextFormat(Qt::PlainText);
    m_revisionHeading->setProperty("role", "pageSubtitle");
    detailsLayout->addWidget(m_revisionHeading);
    m_tabs = new QTabWidget;
    m_detail = historyText();
    m_source = historyText(true);
    m_comparison = historyText(true);
    m_tabs->addTab(m_detail, tr("Policy overview"));
    m_tabs->addTab(m_source, tr("Snapshot JSON"));
    m_tabs->addTab(m_comparison, tr("Comparison"));
    m_tabs->setTabVisible(m_tabs->indexOf(m_comparison), false);
    detailsLayout->addWidget(m_tabs, 1);
    splitter->addWidget(details);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);
    layout->addWidget(splitter, 1);

    connect(m_table, &QTableWidget::itemSelectionChanged, this, &RevisionsPage::showRevision);
    refresh();
}

void RevisionsPage::showRevision()
{
    updateActionState();
    m_tabs->setTabVisible(m_tabs->indexOf(m_comparison), false);
    m_comparison->clear();
    m_detail->clear();
    m_source->clear();
    const auto selected = m_table->selectionModel()->selectedRows();
    if (selected.size() != 1) {
        m_revisionHeading->setText(selected.isEmpty() ? tr("Select a revision to see its policy")
                                                      : tr("%1 revisions selected").arg(selected.size()));
        return;
    }
    const int row = selected.first().row();
    const auto revision = m_workspace.policies().loadRevision(
        core::uuidFromStringOrNil(m_table->item(row, 0)->data(Qt::UserRole).toString()));
    m_revisionHeading->setText(tr("Revision %1 · %2").arg(m_table->item(row, 0)->text(),
                                                         m_table->item(row, 1)->text()));
    if (!revision) {
        m_detail->setPlainText(revision.error().toString());
        return;
    }
    const auto policy = revision->policy();
    m_source->setPlainText(policy ? QString::fromUtf8(QJsonDocument(policy->toJson()).toJson())
                                  : revision->content);
    QStringList overview{tr("Captured %1 by %2").arg(historyTime(revision->createdAt),
                                                     revision->createdBy), revision->summary};
    if (!revision->note.isEmpty())
        overview.append(tr("Note: %1").arg(revision->note));
    if (policy) {
        const auto names = [this](const QList<core::Uuid> &ids) {
            return ids.isEmpty() ? tr("Any") : m_workspace.objectNames(ids).join(QStringLiteral(", "));
        };
        for (const auto &section : policy->sections) {
            overview.append(QString());
            overview.append(section.name);
            for (const auto &rule : section.rules) {
                const auto action = policy->kind == domain::PolicyKind::Nat
                    ? domain::natKindTable.labelOf(static_cast<int>(rule.nat.kind))
                    : domain::ruleActionTable.labelOf(static_cast<int>(rule.action));
                overview.append(tr("%1 · %2%3").arg(rule.displayName(), action,
                                                    rule.enabled ? QString() : tr(" · Disabled")));
                overview.append(tr("  %1 → %2 · %3").arg(names(rule.sources),
                                                          names(rule.destinations), names(rule.services)));
            }
        }
    } else {
        overview.append(policy.error().toString());
    }
    m_detail->setPlainText(overview.join(QLatin1Char('\n')));
}

void RevisionsPage::setNode(const core::Uuid &nodeId)
{
    m_nodeId = nodeId;
    refresh();
}

core::Uuid RevisionsPage::selectedPolicyId() const
{
    return core::uuidFromStringOrNil(m_policySelector->currentData().toString());
}

bool RevisionsPage::activateSelectedPolicy()
{
    const auto id = selectedPolicyId();
    if (id.isNull())
        return false;
    if (id != m_workspace.policyId()) {
        if (const auto status = m_workspace.selectPolicy(id); !status) {
            QMessageBox::warning(this, QStringLiteral("Cannot select policy"), status.error().toString());
            return false;
        }
    }
    return true;
}

void RevisionsPage::captureRevision()
{
    bool ok = false;
    const QString note = QInputDialog::getText(
        this, QStringLiteral("Capture revision"),
        QStringLiteral("Note for this revision (optional):"), QLineEdit::Normal, QString(), &ok);
    if (!ok || !activateSelectedPolicy())
        return;
    const auto revision = m_workspace.captureRevision(note);
    if (!revision) {
        QMessageBox::warning(this, QStringLiteral("Capture failed"),
                             revision.error().toString());
        return;
    }
    refresh();
    emit statusMessage(QStringLiteral("Captured revision %1 (%2)")
                           .arg(revision->number)
                           .arg(domain::revisionStateTable.labelOf(
                               static_cast<int>(revision->state))));
}

void RevisionsPage::updateActionState()
{
    const QModelIndexList rows = m_table->selectionModel() != nullptr
        ? m_table->selectionModel()->selectedRows()
        : QModelIndexList{};
    if (m_compareAction != nullptr)
        m_compareAction->setEnabled(rows.size() == 2);
    if (m_restoreAction != nullptr)
        m_restoreAction->setEnabled(rows.size() == 1);
    if (m_approveAction == nullptr || m_rejectAction == nullptr)
        return;

    bool canApprove = rows.size() == 1;
    bool canReject = rows.size() == 1;
    if (rows.size() == 1) {
        const int column = 1;
        const auto state = static_cast<domain::RevisionState>(
            m_table->item(rows.first().row(), column)->data(Qt::UserRole).toInt());
        canApprove = state == domain::RevisionState::Validated;
        canReject = state != domain::RevisionState::Deployed && state != domain::RevisionState::Rejected;
    }
    m_approveAction->setEnabled(canApprove);
    m_rejectAction->setEnabled(canReject);
}

void RevisionsPage::approveSelected()
{
    const QModelIndexList rows = m_table->selectionModel()->selectedRows();
    if (rows.isEmpty())
        return;
    const int row = rows.first().row();
    const auto number = m_table->item(row, 0)->text();
    const auto revisionId =
        core::uuidFromString(m_table->item(row, 0)->data(Qt::UserRole).toString());
    if (!revisionId)
        return;
    if (const auto status = m_workspace.approveRevision(*revisionId); !status) {
        QMessageBox::warning(this, QStringLiteral("Approve failed"), status.error().toString());
        return;
    }
    refresh();
    emit statusMessage(QStringLiteral("Revision %1 approved by %2")
                           .arg(number, m_workspace.actor()));
}

void RevisionsPage::rejectSelected()
{
    const QModelIndexList rows = m_table->selectionModel()->selectedRows();
    if (rows.isEmpty())
        return;
    const int row = rows.first().row();
    const auto number = m_table->item(row, 0)->text();
    const auto revisionId =
        core::uuidFromString(m_table->item(row, 0)->data(Qt::UserRole).toString());
    if (!revisionId)
        return;
    bool ok = false;
    const QString reason = QInputDialog::getText(
        this, QStringLiteral("Reject revision"), QStringLiteral("Reason (recorded in the audit "
                                                                "trail):"),
        QLineEdit::Normal, QString(), &ok);
    if (!ok || reason.trimmed().isEmpty())
        return;
    if (const auto status = m_workspace.rejectRevision(*revisionId, reason); !status) {
        QMessageBox::warning(this, QStringLiteral("Reject failed"), status.error().toString());
        return;
    }
    refresh();
    emit statusMessage(QStringLiteral("Revision %1 rejected").arg(number));
}

void RevisionsPage::compareSelected()
{
    auto rows = m_table->selectionModel()->selectedRows();
    if (rows.size() != 2) {
        QMessageBox::information(this, QStringLiteral("Compare revisions"),
                                 tr("Select two revisions to compare."));
        return;
    }
    std::sort(rows.begin(), rows.end(), [this](const auto &left, const auto &right) {
        return m_table->item(left.row(), 0)->text().toInt()
            < m_table->item(right.row(), 0)->text().toInt();
    });
    const auto older = core::uuidFromString(m_table->item(rows.at(0).row(), 0)
                                                ->data(Qt::UserRole).toString());
    const auto newer = core::uuidFromString(m_table->item(rows.at(1).row(), 0)
                                                ->data(Qt::UserRole).toString());
    if (!older || !newer)
        return;
    const auto diff = m_workspace.compareRevisions(*older, *newer);
    if (!diff) {
        QMessageBox::warning(this, QStringLiteral("Compare failed"), diff.error().toString());
        return;
    }
    m_comparison->setPlainText(QStringLiteral("Compiled difference: %1\n\n%2")
                               .arg(diff->summary(),
                                    diff->text.isEmpty()
                                        ? QStringLiteral("(the two revisions compile to the same "
                                                         "configuration)")
                                        : diff->text));
    m_tabs->setTabVisible(m_tabs->indexOf(m_comparison), true);
    m_tabs->setCurrentWidget(m_comparison);
}

void RevisionsPage::restoreSelected()
{
    const QModelIndexList rows = m_table->selectionModel()->selectedRows();
    if (rows.isEmpty())
        return;
    const int row = rows.first().row();
    const auto revisionId =
        core::uuidFromString(m_table->item(row, 0)->data(Qt::UserRole).toString());
    if (!revisionId)
        return;
    const auto answer = QMessageBox::question(
        this, QStringLiteral("Restore revision"),
        QStringLiteral("Replace the current draft with revision %1?\n\nThe revision itself is "
                       "kept; the draft becomes a copy of it and can be captured again.")
            .arg(m_table->item(row, 0)->text()));
    if (answer != QMessageBox::Yes || !activateSelectedPolicy())
        return;
    if (const auto status = m_workspace.restoreRevision(*revisionId); !status) {
        QMessageBox::warning(this, QStringLiteral("Restore failed"), status.error().toString());
        return;
    }
    refresh();
    emit statusMessage(QStringLiteral("Draft restored from revision %1")
                           .arg(m_table->item(row, 0)->text()));
}

void RevisionsPage::refresh()
{
    const QString previous = m_policySelector->currentData().toString();
    const QSignalBlocker blocker(m_policySelector);
    m_policySelector->clear();
    for (const db::PolicySummary &summary : m_workspace.policySummaries()) {
        if (summary.nodeId != m_nodeId)
            continue;
        const QString label = summary.kind == domain::PolicyKind::Nat
            ? QStringLiteral("%1 (NAT)").arg(summary.name) : summary.name;
        m_policySelector->addItem(label, core::uuidToString(summary.id));
    }
    int selected = m_policySelector->findData(previous);
    if (selected < 0)
        selected = m_policySelector->findData(core::uuidToString(m_workspace.policyId()));
    m_policySelector->setCurrentIndex(selected >= 0 ? selected : 0);

    QSet<QString> selectedRevisions;
    for (const auto &index : m_table->selectionModel()->selectedRows())
        selectedRevisions.insert(index.data(Qt::UserRole).toString());
    {
        const QSignalBlocker tableBlocker(m_table);
        m_table->setRowCount(0);
        const core::Uuid id = selectedPolicyId();
        m_captureAction->setEnabled(!id.isNull());
        if (id.isNull()) {
            m_summary->setText(tr("No policies for this node."));
        } else if (const auto revisions = m_workspace.policies().listRevisions(id); revisions) {
            m_summary->setText(revisions->isEmpty() ? tr("Capture a revision to start the history.")
                               : revisions->size() == 1 ? tr("1 revision")
                                                        : tr("%1 revisions").arg(revisions->size()));
            for (const auto &revision : *revisions) {
                const int row = m_table->rowCount();
                m_table->insertRow(row);
                auto *number = historyCell(QString::number(revision.number));
                const auto revisionId = core::uuidToString(revision.id);
                number->setData(Qt::UserRole, revisionId);
                m_table->setItem(row, 0, number);
                auto *state = historyCell(domain::revisionStateTable.labelOf(static_cast<int>(revision.state)));
                state->setData(Qt::UserRole, static_cast<int>(revision.state));
                m_table->setItem(row, 1, state);
                m_table->setItem(row, 2, historyCell(historyTime(revision.createdAt)));
                m_table->setItem(row, 3, historyCell(revision.summary));
                m_table->setItem(row, 4, historyCell(revision.createdBy));
                if (selectedRevisions.contains(revisionId)) {
                    m_table->selectionModel()->select(m_table->model()->index(row, 0),
                                                      QItemSelectionModel::Select | QItemSelectionModel::Rows);
                }
            }
            if (m_table->rowCount() > 0 && !m_table->selectionModel()->hasSelection())
                m_table->selectRow(0);
        } else {
            m_summary->setText(revisions.error().toString());
        }
    }
    showRevision();
}

// ------------------------------------------------------------ deployments ---

DeploymentsPage::DeploymentsPage(application::Workspace &workspace, ThemeManager &theme,
                                 const IconProvider &icons, QWidget *parent)
    : QWidget(parent), m_workspace(workspace)
{
    Q_UNUSED(theme);
    Q_UNUSED(icons);
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(16, 14, 16, 14);
    layout->setSpacing(10);
    auto *header = new QLabel(pageTitle(PageId::Deployments));
    header->setProperty("role", "pageTitle");
    auto *heading = new QHBoxLayout;
    heading->addWidget(header, 1);
    m_modeFilter = new QComboBox;
    m_modeFilter->setObjectName(QStringLiteral("DeploymentModeFilter"));
    m_modeFilter->setAccessibleName(tr("Deployment type"));
    m_modeFilter->addItem(tr("All runs"));
    m_modeFilter->addItem(tr("Live deploys"));
    m_modeFilter->addItem(tr("Rehearsals"));
    heading->addWidget(m_modeFilter);
    layout->addLayout(heading);
    m_summary = new QLabel;
    m_summary->setProperty("role", "dim");
    layout->addWidget(m_summary);

    auto *splitter = new QSplitter(Qt::Vertical);
    m_table = new QTableWidget(0, 5);
    m_table->setObjectName(QStringLiteral("DeploymentHistoryTable"));
    m_table->setHorizontalHeaderLabels({tr("Started"), tr("Result"), tr("Type"),
                                        tr("Revision"), tr("Message")});
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_table->setColumnWidth(0, 172);
    m_table->setColumnWidth(1, 120);
    m_table->setColumnWidth(2, 100);
    m_table->setColumnWidth(3, 83);
    m_table->setColumnWidth(4, 288);
    m_table->verticalHeader()->hide();
    m_table->setShowGrid(false);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    splitter->addWidget(m_table);

    auto *details = new QWidget;
    auto *detailsLayout = new QVBoxLayout(details);
    detailsLayout->setContentsMargins(0, 8, 0, 0);
    m_deploymentHeading = new QLabel;
    m_deploymentHeading->setProperty("role", "pageSubtitle");
    m_deploymentHeading->setTextFormat(Qt::PlainText);
    detailsLayout->addWidget(m_deploymentHeading);
    auto *tabs = new QTabWidget;
    auto *overview = new QScrollArea;
    overview->setWidgetResizable(true);
    overview->setFrameShape(QFrame::NoFrame);
    m_deploymentOverview = new QLabel;
    m_deploymentOverview->setContentsMargins(12, 8, 12, 8);
    m_deploymentOverview->setAlignment(Qt::AlignTop | Qt::AlignLeft);
    m_deploymentOverview->setTextFormat(Qt::PlainText);
    m_deploymentOverview->setWordWrap(true);
    m_deploymentOverview->setTextInteractionFlags(Qt::TextSelectableByMouse);
    overview->setWidget(m_deploymentOverview);
    tabs->addTab(overview, tr("Run overview"));
    m_detail = historyText(true);
    tabs->addTab(m_detail, tr("Configuration diff"));
    detailsLayout->addWidget(tabs, 1);
    splitter->addWidget(details);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);
    layout->addWidget(splitter, 1);

    connect(m_table, &QTableWidget::itemSelectionChanged, this, &DeploymentsPage::showDeployment);
    connect(m_modeFilter, &QComboBox::currentIndexChanged, this, &DeploymentsPage::refresh);
    refresh();
}

void DeploymentsPage::showDeployment()
{
    const auto *selected = m_table->item(m_table->currentRow(), 0);
    if (!selected || !selected->isSelected()) {
        m_deploymentHeading->setText(tr("Select a run to see its details"));
        m_deploymentOverview->clear();
        m_detail->clear();
        return;
    }
    const int row = selected->row();
    m_deploymentHeading->setText(tr("%1 · %2").arg(m_table->item(row, 2)->text(),
                                                   m_table->item(row, 1)->text()));
    m_deploymentOverview->setText(selected->data(Qt::UserRole + 2).toString());
    const auto diff = selected->data(Qt::UserRole + 1).toString();
    m_detail->setPlainText(diff.isEmpty() ? tr("No configuration diff was recorded.") : diff);
}

void DeploymentsPage::setNode(const core::Uuid &nodeId)
{
    m_nodeId = nodeId;
    refresh();
}

void DeploymentsPage::refresh()
{
    const auto *selected = m_table->item(m_table->currentRow(), 0);
    const auto selectedId = selected ? selected->data(Qt::UserRole).toString() : QString();
    {
        const QSignalBlocker blocker(m_table);
        m_table->setRowCount(0);
        if (m_nodeId.isNull()) {
            m_summary->setText(tr("Choose a firewall node to see its deployment history."));
        } else {
            db::DeploymentRepository repository(m_workspace.database());
            const auto records = repository.recent(m_nodeId, 200);
            if (!records) {
                m_summary->setText(records.error().toString());
            } else {
                for (const auto &record : *records) {
                    if ((m_modeFilter->currentIndex() == 1 && record.dryRun)
                        || (m_modeFilter->currentIndex() == 2 && !record.dryRun))
                        continue;
                    const int row = m_table->rowCount();
                    m_table->insertRow(row);
                    auto *started = historyCell(historyTime(record.startedAt));
                    const auto id = core::uuidToString(record.id);
                    started->setData(Qt::UserRole, id);
                    started->setData(Qt::UserRole + 1, record.diff);
                    QStringList details{tr("Node: %1").arg(record.nodeName),
                                        tr("Started: %1").arg(started->text()),
                                        tr("Finished: %1").arg(historyTime(record.finishedAt))};
                    if (!record.actor.isEmpty())
                        details.append(tr("Operator: %1").arg(record.actor));
                    if (!record.stage.isEmpty())
                        details.append(tr("Last stage: %1").arg(record.stage));
                    if (record.rollbackArmed)
                        details.append(tr("Rollback armed (%1 seconds)").arg(record.rollbackTimeoutSeconds));
                    if (!record.message.isEmpty())
                        details.append(QStringLiteral("\n") + record.message);
                    started->setData(Qt::UserRole + 2, details.join(QLatin1Char('\n')));
                    m_table->setItem(row, 0, started);
                    m_table->setItem(row, 1, historyCell(domain::deploymentOutcomeTable.labelOf(
                        static_cast<int>(record.outcome))));
                    m_table->setItem(row, 2, historyCell(record.dryRun ? tr("Rehearsal") : tr("Live")));
                    m_table->setItem(row, 3, historyCell(record.revisionNumber > 0
                        ? QString::number(record.revisionNumber) : tr("—")));
                    m_table->setItem(row, 4, historyCell(record.message));
                    if (id == selectedId)
                        m_table->selectRow(row);
                }
                if (m_table->rowCount() > 0 && !m_table->selectionModel()->hasSelection())
                    m_table->selectRow(0);
                m_summary->setText(m_table->rowCount() > 0
                    ? tr("Showing %1 of %2 runs").arg(m_table->rowCount()).arg(records->size())
                    : records->isEmpty() ? tr("No deployments recorded for this node.")
                                         : tr("No runs match this filter."));
            }
        }
    }
    showDeployment();
}

// --------------------------------------------------------------- settings ---

SettingsPage *SettingsPage::create(application::Workspace &workspace, ThemeManager &theme,
                                      const IconProvider &icons, QWidget *parent)
{
    auto *page = new SettingsPage(workspace, theme, icons, parent);
    return page;
}

SettingsPage::SettingsPage(application::Workspace &workspace, ThemeManager &theme,
                           const IconProvider &icons, QWidget *parent)
    : QWidget(parent), m_workspace(workspace), m_theme(theme)
{
    Q_UNUSED(icons);
    auto *shell = new QVBoxLayout(this);
    shell->setContentsMargins(18, 14, 18, 0);
    shell->setSpacing(12);
    auto *header = new QLabel(pageTitle(PageId::Settings));
    header->setProperty("role", "pageTitle");
    shell->addWidget(header);
    m_sections = new QTabWidget;
    m_sections->setObjectName(QStringLiteral("SettingsSections"));
    m_sections->setDocumentMode(true);
    m_sections->tabBar()->setDrawBase(false);
    shell->addWidget(m_sections, 1);
    const auto addSection = [this](const QString &title, QScrollArea **section = nullptr) {
        auto *scroller = new QScrollArea;
        scroller->setFrameShape(QFrame::NoFrame);
        scroller->setWidgetResizable(true);
        auto *content = new QWidget;
        scroller->setWidget(content);
        auto *layout = new QVBoxLayout(content);
        layout->setContentsMargins(1, 13, 1, 14);
        layout->setSpacing(14);
        m_sections->addTab(scroller, title);
        if (section)
            *section = scroller;
        return layout;
    };
    const auto createForm = [](QGroupBox *group) {
        auto *form = new QFormLayout(group);
        form->setContentsMargins(14, 14, 14, 12);
        form->setVerticalSpacing(9);
        form->setFieldGrowthPolicy(QFormLayout::FieldsStayAtSizeHint);
        return form;
    };
    auto *displaySection = addSection(tr("Appearance"));
    auto *updatesSection = addSection(tr("Updates"), &m_updatesSection);
    auto *workspaceSection = addSection(tr("Workspace"));

    const auto setDisplay = [this](const QString &key, const QVariant &value) {
        guiSettings().setValue(key, value);
        m_theme.apply(m_theme.mode(), m_theme.density());
    };
    auto *appearance = new QGroupBox(tr("Interface"));
    auto *appearanceLayout = createForm(appearance);
    auto *themeCombo = new QComboBox;
    for (const ThemeMode mode : {ThemeMode::Dark, ThemeMode::Light, ThemeMode::System})
        themeCombo->addItem(themeModeName(mode), static_cast<int>(mode));
    themeCombo->setCurrentIndex(themeCombo->findData(static_cast<int>(m_theme.mode())));
    addComboIndicator(themeCombo);
    appearanceLayout->addRow(tr("Theme"), themeCombo);
    auto *densityCombo = new QComboBox;
    for (const Density density : {Density::Comfortable, Density::Compact})
        densityCombo->addItem(densityName(density), static_cast<int>(density));
    densityCombo->setCurrentIndex(densityCombo->findData(static_cast<int>(m_theme.density())));
    addComboIndicator(densityCombo);
    appearanceLayout->addRow(tr("Information density"), densityCombo);
    appearanceLayout->labelForField(densityCombo)->setMinimumWidth(132);
    auto *interfaceSize = new QComboBox;
    interfaceSize->addItem(tr("Follow information density"), 0);
    for (int size = 11; size <= 16; ++size)
        interfaceSize->addItem(tr("%1 px").arg(size), size);
    const auto savedInterfaceSize = guiSettings().value(QStringLiteral("ui/interfaceTextSize"), 0);
    interfaceSize->setCurrentIndex(qMax(0, interfaceSize->findData(savedInterfaceSize)));
    addComboIndicator(interfaceSize);
    appearanceLayout->addRow(tr("Interface text size"), interfaceSize);
    connect(interfaceSize, &QComboBox::activated, this, [=](int index) {
        setDisplay(QStringLiteral("ui/interfaceTextSize"), interfaceSize->itemData(index));
    });
    displaySection->addWidget(appearance);

    connect(themeCombo, &QComboBox::currentIndexChanged, this, [this, themeCombo] {
        m_theme.setMode(static_cast<ThemeMode>(themeCombo->currentData().toInt()));
    });
    connect(densityCombo, &QComboBox::currentIndexChanged, this, [this, densityCombo] {
        m_theme.setDensity(static_cast<Density>(densityCombo->currentData().toInt()));
    });

    auto *tableDisplay = new QGroupBox(tr("Table display"));
    auto *tableLayout = createForm(tableDisplay);
    auto *textSize = new QComboBox;
    textSize->setObjectName(QStringLiteral("TableDisplayTextSize"));
    textSize->addItem(tr("Follow information density"), 0);
    for (int size = 11; size <= 19; ++size)
        textSize->addItem(tr("%1 px").arg(size), size);
    const auto settings = guiSettings();
    textSize->setCurrentIndex(qMax(0, textSize->findData(settings.value(QStringLiteral("ui/tableTextSize"), 0))));
    addComboIndicator(textSize);
    tableLayout->addRow(tr("Text size"), textSize);
    tableLayout->labelForField(textSize)->setMinimumWidth(132);
    for (auto *combo : {themeCombo, densityCombo, interfaceSize, textSize})
        combo->setMinimumWidth(220);
    auto *stripes = new QCheckBox(tr("Alternate row shading"));
    stripes->setChecked(settings.value(QStringLiteral("ui/alternateTableRows"), false).toBool());
    tableLayout->addRow(stripes);
    auto *grid = new QCheckBox(tr("Show table gridlines"));
    grid->setChecked(settings.value(QStringLiteral("ui/showTableGrid"), false).toBool());
    tableLayout->addRow(grid);
    displaySection->addWidget(tableDisplay);
    displaySection->addStretch(1);
    connect(textSize, &QComboBox::activated, this, [=](int index) {
        setDisplay(QStringLiteral("ui/tableTextSize"), textSize->itemData(index));
    });
    connect(stripes, &QCheckBox::toggled, this, [=](bool enabled) {
        setDisplay(QStringLiteral("ui/alternateTableRows"), enabled);
    });
    connect(grid, &QCheckBox::toggled, this, [=](bool enabled) {
        setDisplay(QStringLiteral("ui/showTableGrid"), enabled);
    });

    auto *storage = new QGroupBox(tr("Workspace database"));
    auto *storageLayout = createForm(storage);
    m_info = new QLabel;
    m_info->setWordWrap(true);
    m_info->setTextFormat(Qt::PlainText);
    m_info->setTextInteractionFlags(Qt::TextSelectableByMouse);
    storageLayout->addRow(tr("Location"), m_info);
    auto *backupRow = new QWidget;
    auto *backupLayout = new QHBoxLayout(backupRow);
    backupLayout->setContentsMargins(0, 0, 0, 0);
    auto *backup = new QPushButton(tr("Create backup…"));
    backupLayout->addWidget(backup);
    backupLayout->addStretch(1);
    storageLayout->addRow(backupRow);
    workspaceSection->addWidget(storage);

    connect(backup, &QPushButton::clicked, this, [this] {
        const QString suggested =
            core::Paths::artifactsDir() + QStringLiteral("/wulfwall-backup-")
            + QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"))
            + QStringLiteral(".wwdb");
        const QString path = QFileDialog::getSaveFileName(
            this, QStringLiteral("Back up configuration database"), suggested,
            QStringLiteral("Wulfwall database (*.wwdb)"));
        if (path.isEmpty())
            return;
        if (const auto status = m_workspace.database().backupTo(path); !status) {
            QMessageBox::warning(this, QStringLiteral("Backup failed"), status.error().toString());
            return;
        }
        QMessageBox::information(this, QStringLiteral("Backup created"),
                                 QStringLiteral("Wulfwall database backed up to\n%1").arg(path));
    });

    auto *safety = new QGroupBox(tr("Deployment safety"));
    auto *safetyLayout = new QVBoxLayout(safety);
    safetyLayout->setContentsMargins(14, 14, 14, 12);
    auto *note = new QLabel(QStringLiteral(
        "The desktop can rehearse any node's policy in a sandbox. Applying rules to this "
        "workstation requires selecting the live backend and confirming that it is the target."));
    note->setWordWrap(true);
    note->setProperty("role", "dim");
    safetyLayout->addWidget(note);
    workspaceSection->addWidget(safety);
    workspaceSection->addStretch(1);
    m_updates = new UpdatesPanel(m_workspace);
    updatesSection->addWidget(m_updates);
    updatesSection->addStretch(1);
    m_sections->setCurrentIndex(qBound(0, settings.value(QStringLiteral("ui/settingsSection"), 0).toInt(),
                                      m_sections->count() - 1));
    connect(m_sections, &QTabWidget::currentChanged, this, [this](int index) {
        guiSettings().setValue(QStringLiteral("ui/settingsSection"), index);
        if (isVisible() && m_sections->currentWidget() == m_updatesSection)
            m_updates->fetchInitialVersions();
    });

    refresh();
}

void SettingsPage::refresh()
{
    if (m_updates != nullptr)
        m_updates->refreshNodes();
    if (m_info != nullptr) {
        m_info->setText(QStringLiteral("%1\nSchema version %2")
                            .arg(m_workspace.databasePath())
                            .arg(m_workspace.database().schemaVersion()));
    }
}

void SettingsPage::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    if (m_sections->currentWidget() == m_updatesSection)
        m_updates->fetchInitialVersions();
}

void SettingsPage::showUpdates()
{
    m_sections->setCurrentWidget(m_updatesSection);
    m_updatesSection->verticalScrollBar()->setValue(0);
}

} // namespace ww::gui
