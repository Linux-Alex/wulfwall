// Wulfwall — object chips in policy cells.
//
// Rule columns are painted as compact object chips (icon + name) instead of a
// comma separated string, which is what makes a Forcepoint-style policy readable
// at a glance. Chips never replace the underlying reference: the cell data is a
// list of object UUIDs.
// SPDX-License-Identifier: MIT
#pragma once

#include "gui/IconProvider.h"
#include "gui/Theme.h"
#include "models/PolicyTableModel.h"

#include <QStyledItemDelegate>

namespace ww::gui {

class ObjectChipsDelegate : public QStyledItemDelegate {
    Q_OBJECT

public:
    ObjectChipsDelegate(const ThemeManager &theme, const IconProvider &icons,
                        QObject *parent = nullptr);

    void paint(QPainter *painter, const QStyleOptionViewItem &option,
               const QModelIndex &index) const override;
    [[nodiscard]] QSize sizeHint(const QStyleOptionViewItem &option,
                                 const QModelIndex &index) const override;

private:
    const ThemeManager &m_theme;
    const IconProvider &m_icons;
};

} // namespace ww::gui
