// Wulfwall — Forcepoint-style policy editor.
//
// A single table view that supports chip rendering, multi-select, inline editing,
// drag and drop of objects into columns, drag reordering of rules, duplication
// (Ctrl+D or Ctrl+drag), copy/paste, section collapsing and keyboard operation.
// SPDX-License-Identifier: MIT
#pragma once

#include "application/Workspace.h"
#include "delegates/ObjectChipsDelegate.h"
#include "gui/IconProvider.h"
#include "gui/Theme.h"
#include "gui/UndoBridge.h"
#include "models/PolicyTableModel.h"

#include <QTableView>
#include <QWidget>

class QComboBox;
class QLabel;
class QLineEdit;
class QToolBar;
class QVBoxLayout;

namespace ww::gui {

/// A chip under the mouse, resolved through the delegate's own layout so hit
/// testing and painting can never disagree.
struct ChipHit {
    bool valid{false};
    QModelIndex index;
    core::Uuid objectId;
    QRect rect;
};

/// Table view with a drop indicator, per-chip interaction, multi-line rows and a
/// continuous strike line across disabled rules.
class PolicyTableView : public QTableView {
    Q_OBJECT

public:
    explicit PolicyTableView(QWidget *parent = nullptr);
    [[nodiscard]] int dropIndicatorRow() const { return m_dropRow; }
    /// Chip under a viewport position, if any.
    [[nodiscard]] ChipHit chipAt(const QPoint &viewportPos) const;
    /// Recompute every row height from the delegate's multi-line size hints.
    void refreshRowHeights();

private:
    [[nodiscard]] bool indexModel(int row) const;
    [[nodiscard]] bool indexIsSectionRow(int row) const;

signals:
    /// A rule was activated (double click). The page opens its properties.
    void ruleActivated(int row);
    void objectActivated(const core::Uuid &objectId);
    void cellOptionsRequested(const QModelIndex &index, const QPoint &globalPosition);
    /// A section header was double-clicked. The page owns the toggle, because
    /// collapsing changes the row layout (spans and heights) as well as the model.
    void sectionToggleRequested(int row);
    /// A single chip was dragged out of the table.
    void chipDragStarted(const core::Uuid &objectId);

protected:
    void dragMoveEvent(QDragMoveEvent *event) override;
    void dragLeaveEvent(QDragLeaveEvent *event) override;
    void dropEvent(QDropEvent *event) override;
    void paintEvent(QPaintEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;
    void mouseDoubleClickEvent(QMouseEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;
    void mouseMoveEvent(QMouseEvent *event) override;

private:
    int m_dropRow{-1};
    ChipHit m_pressedChip;
    QPoint m_pressPosition;
};

class PolicyEditorPage : public QWidget {
    Q_OBJECT

public:
    PolicyEditorPage(application::Workspace &workspace, ThemeManager &theme,
                     const IconProvider &icons, UndoBridge &undo, QWidget *parent = nullptr);

    void refresh();
    void setNode(const core::Uuid &nodeId);
    /// Re-tint every tool bar icon for the current theme.
    void refreshIcons();
    void focusFilter();
    [[nodiscard]] QList<int> selectedRows() const;
    [[nodiscard]] PolicyTableModel *model() const { return m_model; }
    [[nodiscard]] PolicyTableView *view() const { return m_view; }

signals:
    void statusMessage(const QString &text);
    /// The operator picked another policy in the selector.
    void policyActivated(const core::Uuid &policyId);
    /// The operator asked for a new policy.
    void newPolicyRequested();
    void assignPolicyRequested();
    void deletePolicyRequested();
    void validateRequested();
    void deployRequested();

private:
    void buildUi();
    void buildToolBar();
    void toggleSection(int row);
    /// Re-apply section spans and row heights after the model changed shape.
    void relayoutRows();
    void updateSectionSpans();
    void updateActions();
    void showRuleProperties(int row);
    void editObject(const core::Uuid &objectId);
    void showCellOptions(const QModelIndex &index, const QPoint &globalPosition);
    void showContextMenu(const QPoint &position);
    void insertRuleAtSelection(bool above);
    [[nodiscard]] bool moveSelectedRules(int delta);

public:
    /// Size every column to its content, capped to keep the table readable.
    void fitColumnsToContent();
    /// Restrict the editor to the rules that reference one object; every section
    /// header stays visible so the policy structure remains readable.
    void filterByObject(const core::Uuid &objectId);
    void clearObjectFilter();
    void exportPreview();
    [[nodiscard]] QWidget *policyControls() const { return m_policyControls; }

private:
    void applyObjectDropFromLibrary();

    application::Workspace &m_workspace;
    core::Uuid m_nodeId;
    QList<QAction *> m_policyActions;
    ThemeManager &m_theme;
    const IconProvider &m_icons;
    UndoBridge &m_undo;

    PolicyTableModel *m_model{nullptr};
    PolicyTableView *m_view{nullptr};
    QLineEdit *m_filter{nullptr};
    QComboBox *m_policySelector{nullptr};
    QWidget *m_policyControls{nullptr};
    QWidget *m_objectFilterChip{nullptr};
    QLabel *m_objectFilterLabel{nullptr};
    QLabel *m_summary{nullptr};
    QLabel *m_emptyHint{nullptr};
    QToolBar *m_toolBar{nullptr};
    QList<QPair<QAction *, QString>> m_iconBindings;
};

} // namespace ww::gui
