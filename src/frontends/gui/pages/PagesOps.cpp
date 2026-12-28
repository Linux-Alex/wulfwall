// Wulfwall — logs, revisions, deployments and settings pages.
// SPDX-License-Identifier: MIT
#include "pages/Pages.h"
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
#include <QTabWidget>
#include <QVBoxLayout>

namespace ww::gui {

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
    layout->addWidget(header);
    auto *subtitle = new QLabel(pageSubtitle(PageId::Revisions));
    subtitle->setProperty("role", "pageSubtitle");
    layout->addWidget(subtitle);

    m_policySelector = new QComboBox;
    m_policySelector->setObjectName(QStringLiteral("RevisionPolicySelector"));
    m_policySelector->setAccessibleName(QStringLiteral("Policy to review"));
    layout->addWidget(m_policySelector);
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
    m_table->setHorizontalHeaderLabels({QStringLiteral("Revision"), QStringLiteral("State"),
                                        QStringLiteral("Summary"), QStringLiteral("Created"),
                                        QStringLiteral("By")});
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_table->setColumnWidth(2, 285);
    m_table->setColumnWidth(3, 172);
    m_table->verticalHeader()->hide();
    m_table->setShowGrid(false);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::ExtendedSelection);
    splitter->addWidget(m_table);
    m_detail = new QPlainTextEdit;
    m_detail->setReadOnly(true);
    m_detail->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    splitter->addWidget(m_detail);
    splitter->setStretchFactor(0, 2);
    splitter->setStretchFactor(1, 3);
    layout->addWidget(splitter, 1);

    connect(m_table, &QTableWidget::itemSelectionChanged, this, [this] {
        updateActionState();
        const int row = m_table->currentRow();
        if (row < 0)
            return;
        const auto revisionId =
            core::uuidFromString(m_table->item(row, 0)->data(Qt::UserRole).toString());
        if (!revisionId)
            return;
        const auto revision = m_workspace.policies().loadRevision(*revisionId);
        if (!revision) {
            m_detail->setPlainText(revision.error().toString());
            return;
        }
        const auto policy = revision->policy();
        m_detail->setPlainText(policy ? QString::fromUtf8(
                                            QJsonDocument(policy->toJson()).toJson(
                                                QJsonDocument::Indented))
                                      : revision->content);
    });
    refresh();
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
        const QString state = m_table->item(rows.first().row(), column) != nullptr
            ? m_table->item(rows.first().row(), column)->text()
            : QString();
        const QString validated = domain::revisionStateTable.labelOf(
            static_cast<int>(domain::RevisionState::Validated));
        const QString deployed = domain::revisionStateTable.labelOf(
            static_cast<int>(domain::RevisionState::Deployed));
        canApprove = state == validated;
        canReject = state != deployed;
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
                           .arg(m_table->item(row, 0)->text(), m_workspace.actor()));
}

void RevisionsPage::rejectSelected()
{
    const QModelIndexList rows = m_table->selectionModel()->selectedRows();
    if (rows.isEmpty())
        return;
    const int row = rows.first().row();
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
    emit statusMessage(QStringLiteral("Revision %1 rejected").arg(m_table->item(row, 0)->text()));
}

void RevisionsPage::compareSelected()
{
    const auto rows = m_table->selectionModel()->selectedRows();
    if (rows.size() != 2) {
        QMessageBox::information(this, QStringLiteral("Compare revisions"),
                                 QStringLiteral("Select exactly two revisions (oldest first)."));
        return;
    }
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
    m_detail->setPlainText(QStringLiteral("Compiled difference: %1\n\n%2")
                               .arg(diff->summary(),
                                    diff->text.isEmpty()
                                        ? QStringLiteral("(the two revisions compile to the same "
                                                         "configuration)")
                                        : diff->text));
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

    m_table->setRowCount(0);
    m_detail->clear();
    const core::Uuid id = selectedPolicyId();
    m_captureAction->setEnabled(!id.isNull());
    if (id.isNull()) {
        m_summary->setText(QStringLiteral("No policies for this node."));
        updateActionState();
        return;
    }
    m_summary->setText(m_policySelector->currentText());
    const auto revisions = m_workspace.policies().listRevisions(id);
    if (!revisions)
        return;
    for (const domain::RevisionSummary &revision : *revisions) {
        const int row = m_table->rowCount();
        m_table->insertRow(row);
        auto *number = new QTableWidgetItem(QString::number(revision.number));
        number->setData(Qt::UserRole, core::uuidToString(revision.id));
        m_table->setItem(row, 0, number);
        m_table->setItem(row, 1,
                         new QTableWidgetItem(domain::revisionStateTable.labelOf(
                             static_cast<int>(revision.state))));
        m_table->setItem(row, 2, new QTableWidgetItem(revision.summary));
        m_table->setItem(row, 3,
                         new QTableWidgetItem(revision.createdAt.toLocalTime().toString(
                             QStringLiteral("yyyy-MM-dd HH:mm"))));
        m_table->setItem(row, 4, new QTableWidgetItem(revision.createdBy));
    }
    updateActionState();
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
    layout->addWidget(header);
    auto *subtitle = new QLabel(pageSubtitle(PageId::Deployments));
    subtitle->setProperty("role", "pageSubtitle");
    layout->addWidget(subtitle);

    auto *splitter = new QSplitter(Qt::Vertical);
    m_table = new QTableWidget(0, 6);
    m_table->setHorizontalHeaderLabels({QStringLiteral("Started"), QStringLiteral("Node"),
                                        QStringLiteral("Outcome"), QStringLiteral("Stage"),
                                        QStringLiteral("Rehearsal"), QStringLiteral("Message")});
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_table->setColumnWidth(0, 172);
    m_table->setColumnWidth(1, 156);
    m_table->setColumnWidth(5, 245);
    m_table->verticalHeader()->hide();
    m_table->setShowGrid(false);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    splitter->addWidget(m_table);
    m_detail = new QPlainTextEdit;
    m_detail->setReadOnly(true);
    m_detail->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    splitter->addWidget(m_detail);
    splitter->setStretchFactor(0, 2);
    splitter->setStretchFactor(1, 3);
    layout->addWidget(splitter, 1);

    connect(m_table, &QTableWidget::itemSelectionChanged, this, [this] {
        const int row = m_table->currentRow();
        if (row < 0)
            return;
        const QString diff = m_table->item(row, 0)->data(Qt::UserRole + 1).toString();
        m_detail->setPlainText(diff.isEmpty() ? QStringLiteral("No diff recorded.")
                                              : diff);
    });
    refresh();
}

void DeploymentsPage::setNode(const core::Uuid &nodeId)
{
    m_nodeId = nodeId;
    refresh();
}

void DeploymentsPage::refresh()
{
    m_table->setRowCount(0);
    m_detail->clear();
    if (m_nodeId.isNull())
        return;
    db::DeploymentRepository repository(m_workspace.database());
    const auto records = repository.recent(m_nodeId, 200);
    if (!records)
        return;
    for (const db::DeploymentRecord &record : *records) {
        const int row = m_table->rowCount();
        m_table->insertRow(row);
        auto *started = new QTableWidgetItem(record.startedAt.toLocalTime().toString(
            QStringLiteral("yyyy-MM-dd HH:mm:ss")));
        started->setData(Qt::UserRole + 1, record.diff);
        m_table->setItem(row, 0, started);
        m_table->setItem(row, 1, new QTableWidgetItem(record.nodeName));
        m_table->setItem(row, 2,
                         new QTableWidgetItem(domain::deploymentOutcomeTable.labelOf(
                             static_cast<int>(record.outcome))));
        m_table->setItem(row, 3, new QTableWidgetItem(record.stage));
        m_table->setItem(row, 4,
                         new QTableWidgetItem(record.dryRun ? QStringLiteral("dry run")
                                                            : QStringLiteral("real")));
        m_table->setItem(row, 5, new QTableWidgetItem(record.message));
    }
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
    shell->setContentsMargins(0, 0, 0, 0);
    auto *scroller = new QScrollArea;
    scroller->setFrameShape(QFrame::NoFrame);
    scroller->setWidgetResizable(true);
    auto *content = new QWidget;
    scroller->setWidget(content);
    shell->addWidget(scroller);
    auto *layout = new QVBoxLayout(content);
    layout->setContentsMargins(16, 14, 16, 14);
    layout->setSpacing(12);
    auto *header = new QLabel(pageTitle(PageId::Settings));
    header->setProperty("role", "pageTitle");
    layout->addWidget(header);

    auto *appearance = new QGroupBox(QStringLiteral("Appearance"));
    auto *appearanceLayout = new QFormLayout(appearance);
    auto *themeCombo = new QComboBox;
    for (const ThemeMode mode : {ThemeMode::Dark, ThemeMode::Light, ThemeMode::System})
        themeCombo->addItem(themeModeName(mode), static_cast<int>(mode));
    themeCombo->setCurrentIndex(themeCombo->findData(static_cast<int>(m_theme.mode())));
    appearanceLayout->addRow(QStringLiteral("Theme"), themeCombo);
    auto *densityCombo = new QComboBox;
    for (const Density density : {Density::Comfortable, Density::Compact})
        densityCombo->addItem(densityName(density), static_cast<int>(density));
    densityCombo->setCurrentIndex(densityCombo->findData(static_cast<int>(m_theme.density())));
    appearanceLayout->addRow(QStringLiteral("Information density"), densityCombo);
    layout->addWidget(appearance);

    connect(themeCombo, &QComboBox::currentIndexChanged, this, [this, themeCombo] {
        m_theme.setMode(static_cast<ThemeMode>(themeCombo->currentData().toInt()));
    });
    connect(densityCombo, &QComboBox::currentIndexChanged, this, [this, densityCombo] {
        m_theme.setDensity(static_cast<Density>(densityCombo->currentData().toInt()));
    });

    auto *storage = new QGroupBox(QStringLiteral("Storage"));
    auto *storageLayout = new QFormLayout(storage);
    m_info = new QLabel;
    m_info->setWordWrap(true);
    m_info->setTextInteractionFlags(Qt::TextSelectableByMouse);
    storageLayout->addRow(QStringLiteral("Database"), m_info);
    auto *backupRow = new QWidget;
    auto *backupLayout = new QHBoxLayout(backupRow);
    backupLayout->setContentsMargins(0, 0, 0, 0);
    auto *backup = new QPushButton(QStringLiteral("Create backup..."));
    backupLayout->addWidget(backup);
    backupLayout->addStretch(1);
    storageLayout->addRow(QStringLiteral("Maintenance"), backupRow);
    layout->addWidget(storage);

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

    auto *safety = new QGroupBox(QStringLiteral("Deployment safety"));
    auto *safetyLayout = new QVBoxLayout(safety);
    auto *note = new QLabel(QStringLiteral(
        "The desktop can rehearse any node's policy in a sandbox. Applying rules to this "
        "workstation requires selecting the live backend and confirming that it is the target."));
    note->setWordWrap(true);
    note->setProperty("role", "dim");
    safetyLayout->addWidget(note);
    layout->addWidget(safety);
    m_updates = new UpdatesPanel(m_workspace);
    layout->addWidget(m_updates);
    layout->addStretch(1);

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
    m_updates->fetchInitialVersions();
}

} // namespace ww::gui
