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

/// Table view with a drop indicator line and keyboard shortcuts.
class PolicyTableView : public QTableView {
    Q_OBJECT

public:
    explicit PolicyTableView(QWidget *parent = nullptr);
    [[nodiscard]] int dropIndicatorRow() const { return m_dropRow; }

protected:
    void dragMoveEvent(QDragMoveEvent *event) override;
    void dragLeaveEvent(QDragLeaveEvent *event) override;
    void dropEvent(QDropEvent *event) override;
    void paintEvent(QPaintEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;
    void mouseDoubleClickEvent(QMouseEvent *event) override;

private:
    int m_dropRow{-1};
};

class PolicyEditorPage : public QWidget {
    Q_OBJECT

public:
    PolicyEditorPage(application::Workspace &workspace, ThemeManager &theme,
                     const IconProvider &icons, UndoBridge &undo, QWidget *parent = nullptr);

    void refresh();
    /// Re-tint every tool bar icon for the current theme.
    void refreshIcons();
    void focusFilter();
    [[nodiscard]] QList<int> selectedRows() const;
    [[nodiscard]] PolicyTableModel *model() const { return m_model; }
    [[nodiscard]] QTableView *view() const { return m_view; }

signals:
    void statusMessage(const QString &text);
    /// The operator picked another policy in the selector.
    void policyActivated(const core::Uuid &policyId);
    /// The operator asked for a new policy.
    void newPolicyRequested();

private:
    void buildUi();
    void buildToolBar(QToolBar *toolBar);
    void updateSectionSpans();
    void updateActions();
    void showRuleProperties(int row);
    void showContextMenu(const QPoint &position);
    void insertRuleAtSelection(bool above);
    [[nodiscard]] bool moveSelectedRules(int delta);

public:
    /// Size every column to its content, capped to keep the table readable.
    void fitColumnsToContent();

private:
    void applyObjectDropFromLibrary();
    void exportPreview();

    application::Workspace &m_workspace;
    ThemeManager &m_theme;
    const IconProvider &m_icons;
    UndoBridge &m_undo;

    PolicyTableModel *m_model{nullptr};
    PolicyTableView *m_view{nullptr};
    QLineEdit *m_filter{nullptr};
    QComboBox *m_policySelector{nullptr};
    QLabel *m_summary{nullptr};
    QLabel *m_emptyHint{nullptr};
    QToolBar *m_toolBar{nullptr};
    QList<QPair<QAction *, QString>> m_iconBindings;
};

} // namespace ww::gui