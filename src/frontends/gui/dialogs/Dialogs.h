// Wulfwall — GUI dialogs.
// SPDX-License-Identifier: MIT
#pragma once

#include "application/Workspace.h"
#include "domain/NetworkObject.h"
#include "domain/Policy.h"
#include "gui/IconProvider.h"
#include "gui/Theme.h"

#include <QDialog>

#include <optional>

class QLabel;

namespace ww::gui {

class ObjectPickerDialog : public QDialog {
    Q_OBJECT

public:
    ObjectPickerDialog(application::Workspace &workspace, const ThemeManager &theme,
                       const IconProvider &icons, QList<domain::ObjectType> allowedTypes,
                       QWidget *parent = nullptr,
                       std::optional<core::Uuid> nodeScope = std::nullopt);

    [[nodiscard]] QList<core::Uuid> selectedObjects() const;

private:
    application::Workspace &m_workspace;
    QList<domain::ObjectType> m_allowed;
    QList<core::Uuid> m_selected;
};

/// Create or edit a network object.
class ObjectEditorDialog : public QDialog {
    Q_OBJECT

public:
    enum class Mode { Create, Edit };

    ObjectEditorDialog(application::Workspace &workspace, const ThemeManager &theme,
                       const IconProvider &icons, Mode mode, domain::NetworkObject object,
                       QWidget *parent = nullptr);

    [[nodiscard]] domain::NetworkObject result() const { return m_object; }

private:
    void reloadMembers();
    [[nodiscard]] bool applyToObject();

    application::Workspace &m_workspace;
    Mode m_mode;
    domain::NetworkObject m_object;
};

/// Full rule properties editor, including the four reference columns.
class RulePropertiesDialog : public QDialog {
    Q_OBJECT

public:
    RulePropertiesDialog(application::Workspace &workspace, const ThemeManager &theme,
                         const IconProvider &icons, domain::Rule rule, QWidget *parent = nullptr);

    [[nodiscard]] domain::Rule result() const { return m_rule; }

private:
    void reloadColumnLabels();

    application::Workspace &m_workspace;
    domain::Rule m_rule;
    QList<QPair<int, QList<core::Uuid>>> m_columns;
};

/// Editor for one NAT rule: match columns plus the translation itself.
class NatRuleDialog : public QDialog {
    Q_OBJECT

public:
    NatRuleDialog(application::Workspace &workspace, const ThemeManager &theme,
                  const IconProvider &icons, domain::Rule rule, QWidget *parent = nullptr,
                  core::Uuid nodeId = {});

    [[nodiscard]] domain::Rule result() const { return m_rule; }

private:
    void refreshLabels();
    void refreshTranslationVisibility();

    application::Workspace &m_workspace;
    core::Uuid m_nodeId;
    domain::Rule m_rule;
    QList<QLabel *> m_columnLabels; ///< Source, destination, service, interface
    QLabel *m_targetLabel{nullptr}; ///< Translated address
};

/// Deployment rehearsal and execution.
class DeployPreviewDialog : public QDialog {
    Q_OBJECT

public:
    DeployPreviewDialog(application::Workspace &workspace, const ThemeManager &theme,
                        const IconProvider &icons, core::Uuid nodeId, QWidget *parent = nullptr);

    [[nodiscard]] bool deployedSuccessfully() const { return m_succeeded; }

private:
    void startDeployment(bool dryRun);

    application::Workspace &m_workspace;
    core::Uuid m_nodeId;
    bool m_succeeded{false};
};

/// "Where used" inspection for one object.
class ObjectUsageDialog : public QDialog {
    Q_OBJECT

public:
    ObjectUsageDialog(application::Workspace &workspace, const ThemeManager &theme,
                      const IconProvider &icons, core::Uuid objectId, QWidget *parent = nullptr);
};

} // namespace ww::gui
