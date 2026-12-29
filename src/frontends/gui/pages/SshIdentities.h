// SPDX-License-Identifier: MIT
#pragma once

#include "domain/Node.h"

#include <optional>

class QWidget;

namespace ww::gui {

struct AdministratorSshIdentity {
    QString user;
    QString path;
};

[[nodiscard]] std::optional<AdministratorSshIdentity> chooseAdministratorSshIdentity(
    QWidget *parent, const QList<domain::Node> &nodes, const domain::Node &target, bool connectAfterSaving);

void showSshIdentities(QWidget *parent, const QList<domain::Node> &nodes,
                       const domain::Node *target);

} // namespace ww::gui
