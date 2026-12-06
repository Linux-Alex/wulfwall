// Wulfwall — object chips in policy cells.
// SPDX-License-Identifier: MIT
#include "delegates/ObjectChipsDelegate.h"

#include "domain/ObjectType.h"

#include <QPainter>
#include <QToolTip>

namespace ww::gui {
namespace {

constexpr int kChipPadding = 5;
constexpr int kChipSpacing = 4;
constexpr int kIconSize = 13;
/// Upper bound for an object column's preferred width: wide enough for real object
/// names, narrow enough that the table still fits on a laptop screen.
constexpr int kMaxPreferredWidth = 420;

} // namespace

ObjectChipsDelegate::ObjectChipsDelegate(const ThemeManager &theme, const IconProvider &icons,
                                         QObject *parent)
    : QStyledItemDelegate(parent), m_theme(theme), m_icons(icons)
{
}

QSize ObjectChipsDelegate::sizeHint(const QStyleOptionViewItem &option,
                                    const QModelIndex &index) const
{
    QSize base = QStyledItemDelegate::sizeHint(option, index);
    base.setHeight(std::max(base.height(), m_theme.tokens().rowHeight));

    // Object columns: report the width their chips actually need (capped), so
    // ResizeToContents does not cut names off after a few characters.
    const QVariant refsValue = index.data(PolicyTableModel::ObjectRefsRole);
    if (refsValue.isValid()) {
        const auto refs = refsValue.value<QList<domain::ObjectRef>>();
        const QFontMetrics metrics(option.font);
        int width = 10;
        for (const domain::ObjectRef &ref : refs) {
            const QString label = index.column() == PolicyTableModel::Service
                    && !ref.value.isEmpty()
                ? QStringLiteral("%1 %2").arg(ref.name, ref.value)
                : ref.name;
            width += metrics.horizontalAdvance(label) + kIconSize + kChipPadding * 3
                + kChipSpacing;
            if (width >= kMaxPreferredWidth)
                break;
        }
        base.setWidth(std::min(width, kMaxPreferredWidth));
    }
    return base;
}

void ObjectChipsDelegate::paint(QPainter *painter, const QStyleOptionViewItem &option,
                                const QModelIndex &index) const
{
    const ThemeTokens &tokens = m_theme.tokens();
    painter->save();

    // Section header rows: a full-width band with the section name.
    if (index.data(PolicyTableModel::IsSectionRowRole).toBool()) {
        QRect band = option.rect;
        painter->fillRect(band, tokens.surfaceAlt);
        QPen line(tokens.border);
        line.setWidth(1);
        painter->setPen(line);
        painter->drawLine(band.bottomLeft(), band.bottomRight());

        const QString name = index.data(Qt::DisplayRole).toString();
        if (!name.isEmpty()) {
            const bool collapsed = index.data(Qt::DecorationRole).toString()
                == QStringLiteral("collapsed");
            const QRect iconRect(band.left() + 8,
                                 band.center().y() - 7, 14, 14);
            painter->drawPixmap(iconRect,
                                m_icons.pixmap(collapsed ? QStringLiteral("action-collapse")
                                                         : QStringLiteral("action-expand"),
                                               tokens.textDim, 14,
                                               option.widget != nullptr
                                                   ? option.widget->devicePixelRatioF()
                                                   : 1.0));
            QFont font = option.font;
            font.setBold(true);
            painter->setFont(font);
            painter->setPen(tokens.text);
            const QRect textRect = band.adjusted(30, 0, -8, 0);
            painter->drawText(textRect, Qt::AlignVCenter | Qt::AlignLeft,
                              option.fontMetrics.elidedText(name, Qt::ElideRight,
                                                            textRect.width()));
        }
        painter->restore();
        return;
    }

    const QVariant refsValue = index.data(PolicyTableModel::ObjectRefsRole);
    const auto column = static_cast<PolicyTableModel::Column>(index.column());
    const bool isRefColumn = column == PolicyTableModel::Source
        || column == PolicyTableModel::Destination || column == PolicyTableModel::Service
        || column == PolicyTableModel::Zones;

    if (isRefColumn && refsValue.isValid()) {
        const auto refs = refsValue.value<QList<domain::ObjectRef>>();

        // Selection / hover background first.
        if (option.state.testFlag(QStyle::State_Selected)) {
            painter->fillRect(option.rect, tokens.selection);
        } else if (option.state.testFlag(QStyle::State_MouseOver)) {
            painter->fillRect(option.rect, tokens.hover);
        }

        QRect cursor = option.rect.adjusted(4, 2, -4, -2);
        // A disabled rule is struck through in the text columns; its chips are
        // dimmed instead, which reads the same way without breaking the glyphs.
        const bool disabled = index.data(Qt::FontRole).value<QFont>().strikeOut();
        painter->setOpacity(disabled ? 0.55 : 1.0);
        const QFontMetrics metrics(option.font);
        const qreal dpr = option.widget != nullptr ? option.widget->devicePixelRatioF() : 1.0;
        int drawn = 0;
        int hidden = 0;
        const int chipHeight = std::min(option.rect.height() - 4,
                                        metrics.height() + kChipPadding);

        const bool serviceColumn = column == PolicyTableModel::Service;
        for (const domain::ObjectRef &ref : refs) {
            // In the service column the port is part of the identity, so it is shown
            // next to the name ("HTTPS 443"), as Firewall Builder does.
            const QString name = serviceColumn && !ref.value.isEmpty()
                ? QStringLiteral("%1 %2").arg(ref.name, ref.value)
                : ref.name;
            const int textWidth = metrics.horizontalAdvance(name);
            const int chipWidth = textWidth + kIconSize + kChipPadding * 3;
            if (cursor.left() + chipWidth > option.rect.right() - 4) {
                ++hidden;
                continue;
            }
            QRect chip(cursor.left(), cursor.center().y() - chipHeight / 2 + 1, chipWidth,
                       chipHeight);

            QColor background = tokens.chipBackground;
            QColor border = tokens.chipBorder;
            QColor text = tokens.chipText;
            if (ref.type == domain::ObjectType::Any) {
                text = tokens.textDim;
            } else if (domain::objectTypeCategory(ref.type) == domain::ObjectCategory::Group) {
                border = tokens.accent;
            } else if (domain::objectTypeCategory(ref.type) == domain::ObjectCategory::Service) {
                border = tokens.info;
            }
            if (!ref.color.isEmpty() && QColor::isValidColorName(ref.color)) {
                background = QColor(ref.color);
                background.setAlpha(tokens.dark ? 90 : 60);
            }

            painter->setRenderHint(QPainter::Antialiasing, true);
            painter->setPen(QPen(border, 1));
            painter->setBrush(background);
            painter->drawRoundedRect(chip, 4, 4);

            const QRect iconRect(chip.left() + kChipPadding,
                                 chip.center().y() - kIconSize / 2, kIconSize, kIconSize);
            painter->drawPixmap(iconRect,
                                m_icons.pixmap(domain::objectTypeIconName(ref.type), text,
                                               kIconSize, dpr));
            painter->setPen(text);
            painter->setFont(option.font);
            const QRect textRect(iconRect.right() + 3, chip.top(), chipWidth - kIconSize - 4 * kChipPadding,
                                 chip.height());
            painter->drawText(textRect, Qt::AlignVCenter | Qt::AlignLeft,
                              metrics.elidedText(name, Qt::ElideRight, textRect.width()));
            cursor.setLeft(chip.right() + kChipSpacing);
            ++drawn;
        }
        if (hidden > 0) {
            painter->setPen(tokens.textDim);
            painter->setFont(option.font);
            painter->drawText(cursor, Qt::AlignVCenter | Qt::AlignLeft,
                              QStringLiteral("+%1").arg(hidden));
        }
        if (drawn == 0 && refs.isEmpty()) {
            painter->setPen(tokens.textDim);
            painter->drawText(option.rect.adjusted(6, 0, -4, 0), Qt::AlignVCenter | Qt::AlignLeft,
                              QStringLiteral("Any"));
        }
        painter->restore();
        return;
    }

    // Action column: colour by verdict so a deny is instantly visible. The text is
    // drawn exactly once: painting the default item first and then overdrawing the
    // label produced a doubled, blurry glyph.
    if (column == PolicyTableModel::Action) {
        const QString label = index.data(Qt::DisplayRole).toString();
        if (option.state.testFlag(QStyle::State_Selected))
            painter->fillRect(option.rect, tokens.selection);
        else if (option.state.testFlag(QStyle::State_MouseOver))
            painter->fillRect(option.rect, tokens.hover);

        QColor colour = tokens.text;
        if (label.compare(QStringLiteral("Allow"), Qt::CaseInsensitive) == 0)
            colour = tokens.success;
        else if (label.compare(QStringLiteral("Deny"), Qt::CaseInsensitive) == 0)
            colour = tokens.danger;
        else if (label.compare(QStringLiteral("Reject"), Qt::CaseInsensitive) == 0)
            colour = tokens.warning;
        if (option.state.testFlag(QStyle::State_Selected))
            colour = tokens.selectionText;

        QFont font = option.font;
        font.setBold(true);
        font.setStrikeOut(index.data(Qt::FontRole).value<QFont>().strikeOut());
        painter->setFont(font);
        painter->setPen(colour);
        painter->drawText(option.rect.adjusted(6, 0, -4, 0), Qt::AlignVCenter | Qt::AlignLeft,
                          option.fontMetrics.elidedText(label, Qt::ElideRight,
                                                        option.rect.width() - 10));
        painter->restore();
        return;
    }

    // Validation column: severity icon.
    if (column == PolicyTableModel::Validation) {
        QStyleOptionViewItem styled(option);
        initStyleOption(&styled, index);
        QStyledItemDelegate::paint(painter, styled, index);
        const QString icon = index.data(Qt::DecorationRole).toString();
        if (!icon.isEmpty()) {
            const qreal dpr = option.widget != nullptr ? option.widget->devicePixelRatioF() : 1.0;
            QColor colour = tokens.warning;
            if (icon == QStringLiteral("error"))
                colour = tokens.danger;
            else if (icon == QStringLiteral("info"))
                colour = tokens.info;
            const int size = 14;
            painter->drawPixmap(
                QRect(option.rect.left() + 5, option.rect.center().y() - size / 2, size, size),
                m_icons.pixmap(QStringLiteral("action-") + icon, colour, size, dpr));
        }
        painter->restore();
        return;
    }

    QStyledItemDelegate::paint(painter, option, index);
    painter->restore();
}

} // namespace ww::gui