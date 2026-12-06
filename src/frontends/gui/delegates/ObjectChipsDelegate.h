// Wulfwall — object chips in policy cells.
//
// Chips are laid out like the Forcepoint management console: every object is
// visible, and a cell that needs more room grows downwards instead of eliding its
// contents. A disabled rule is struck through with one continuous line across the
// entire row rather than a per-word text decoration.
// SPDX-License-Identifier: MIT
#pragma once

#include "core/Ids.h"
#include "gui/IconProvider.h"
#include "gui/Theme.h"
#include "models/PolicyTableModel.h"

#include <QFont>
#include <QRect>
#include <QStyledItemDelegate>

namespace ww::gui {

/// One laid-out chip: where it was drawn and which object it represents.
struct ChipRect {
    QRect rect;
    core::Uuid objectId;
    QString label;
};

class ObjectChipsDelegate : public QStyledItemDelegate {
    Q_OBJECT

public:
    ObjectChipsDelegate(const ThemeManager &theme, const IconProvider &icons,
                        QObject *parent = nullptr);

    void paint(QPainter *painter, const QStyleOptionViewItem &option,
               const QModelIndex &index) const override;
    [[nodiscard]] QSize sizeHint(const QStyleOptionViewItem &option,
                                 const QModelIndex &index) const override;

    /// Lay out chips for a cell of the given width. Used both for painting and for
    /// hit-testing a single chip under the mouse, so the two can never disagree.
    [[nodiscard]] static QList<ChipRect> layoutChips(const QList<domain::ObjectRef> &refs,
                                                     int availableWidth, const QFont &font,
                                                     const QRect &origin,
                                                     PolicyTableModel::Column column);

    /// Label drawn for one object in a column ("HTTPS 443" in the service column).
    [[nodiscard]] static QString chipLabel(const domain::ObjectRef &ref,
                                          PolicyTableModel::Column column);

private:
    const ThemeManager &m_theme;
    const IconProvider &m_icons;
};

} // namespace ww::gui