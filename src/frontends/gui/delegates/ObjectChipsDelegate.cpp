// Wulfwall — object chips in policy cells.
// SPDX-License-Identifier: MIT
#include "delegates/ObjectChipsDelegate.h"

#include "domain/ObjectType.h"

#include <QPainter>
#include <QToolTip>
#include <QtMath>

namespace ww::gui {
namespace {

constexpr int kChipPadding = 5;
constexpr int kChipSpacing = 4;
constexpr int kIconSize = 13;
constexpr int kLineSpacing = 2;
constexpr int kCellPadding = 4;
/// Gap between the chip icon and its text.
constexpr int kChipTextGap = 4;
/// Extra room after the text so the last glyph is never clipped.
constexpr int kChipTrailingPadding = 3;
/// Cap a column's preferred width so long names do not push other columns away.
constexpr int kMaxColumnWidth = 340;
constexpr int kChipTextInset = kChipPadding + kIconSize + kChipTextGap;
constexpr int kChipExtraWidth = kChipTextInset + kChipPadding + kChipTrailingPadding;

int fullChipWidth(const QString &label, const QFontMetricsF &metrics)
{
    return qCeil(metrics.horizontalAdvance(label)) + kChipExtraWidth;
}

int chipHeight(const QFont &font)
{
    return QFontMetrics(font).height() + kChipPadding;
}

} // namespace

ObjectChipsDelegate::ObjectChipsDelegate(const ThemeManager &theme, const IconProvider &icons,
                                         QObject *parent)
    : QStyledItemDelegate(parent), m_theme(theme), m_icons(icons)
{
}

QString ObjectChipsDelegate::chipLabel(const domain::ObjectRef &ref,
                                      PolicyTableModel::Column column)
{
    // The port is part of a service's identity, so the cell spells it out.
    if (column == PolicyTableModel::Service && !ref.value.isEmpty())
        return QStringLiteral("%1 %2").arg(ref.name, ref.value);
    return ref.name;
}

QList<ChipRect> ObjectChipsDelegate::layoutChips(const QList<domain::ObjectRef> &refs,
                                                 int availableWidth, const QFont &font,
                                                 const QRect &origin,
                                                 PolicyTableModel::Column column)
{
    QList<ChipRect> chips;
    const QFontMetricsF metrics(font);
    const int height = chipHeight(font);
    int x = origin.left() + kCellPadding;
    int y = origin.top() + kCellPadding;
    const int right = origin.left() + availableWidth - kCellPadding;
    const int lineWidth = availableWidth - kCellPadding * 2;
    if (lineWidth < kChipTextInset)
        return chips;

    for (const domain::ObjectRef &ref : refs) {
        const QString label = chipLabel(ref, column);
        const int fullWidth = fullChipWidth(label, metrics);
        const int width = std::min(lineWidth, fullWidth);
        if (x + width > right && x > origin.left() + kCellPadding) {
            x = origin.left() + kCellPadding;
            y += height + kLineSpacing;
        }
        ChipRect chip;
        chip.rect = QRect(x, y, width, height);
        chip.objectId = ref.id;
        chip.label = fullWidth <= width ? label
            : metrics.elidedText(label, Qt::ElideRight, std::max(0, width - kChipExtraWidth));
        chips.append(chip);
        x += width + kChipSpacing;
    }
    return chips;
}

QSize ObjectChipsDelegate::sizeHint(const QStyleOptionViewItem &option,
                                    const QModelIndex &index) const
{
    QSize base = QStyledItemDelegate::sizeHint(option, index);
    const ThemeTokens &tokens = m_theme.tokens();
    base.setHeight(std::max(base.height(), tokens.rowHeight));

    const QVariant refsValue = index.data(PolicyTableModel::ObjectRefsRole);
    if (refsValue.isValid()) {
        const auto refs = refsValue.value<QList<domain::ObjectRef>>();
        const QFontMetricsF metrics(option.font);
        const int height = chipHeight(option.font);
        // Prefer a complete row of chips up to the column cap. Longer rows wrap.
        int preferred = kCellPadding * 2 - kChipSpacing;
        for (const domain::ObjectRef &ref : refs) {
            const QString label = chipLabel(ref, static_cast<PolicyTableModel::Column>(index.column()));
            preferred += fullChipWidth(label, metrics) + kChipSpacing;
            if (preferred >= kMaxColumnWidth)
                break;
        }
        if (!refs.isEmpty())
            base.setWidth(std::min(preferred, kMaxColumnWidth));

        // Height: as many lines as the chips need at that width.
        const int width = option.rect.width() > 0 ? option.rect.width() : base.width();
        const auto chips = layoutChips(refs, width, option.font, QRect(0, 0, width, 0),
                                       static_cast<PolicyTableModel::Column>(index.column()));
        int lines = 1;
        for (const ChipRect &chip : chips)
            lines = std::max(lines, (chip.rect.top() - kCellPadding) / (height + kLineSpacing) + 1);
        base.setHeight(std::max(base.height(), lines * (height + kLineSpacing) + kCellPadding * 2));
    }
    return base;
}

void ObjectChipsDelegate::paint(QPainter *painter, const QStyleOptionViewItem &option,
                                const QModelIndex &index) const
{
    const ThemeTokens &tokens = m_theme.tokens();
    QFont font = option.font;
    if (index.data(PolicyTableModel::IsSectionRowRole).toBool()) {
        QFont bold = font;
        bold.setBold(true);
        font = bold;
    }
    painter->save();
    painter->setFont(font);

    // Section header rows: a full-width band with the section name.
    if (index.data(PolicyTableModel::IsSectionRowRole).toBool()) {
        QRect band = option.rect;
        painter->fillRect(band, tokens.surfaceAlt);
        painter->setPen(QPen(tokens.border, 1));
        painter->drawLine(band.bottomLeft(), band.bottomRight());
        const QString name = index.data(Qt::DisplayRole).toString();
        if (!name.isEmpty()) {
            const bool collapsed = index.data(Qt::DecorationRole).toString()
                == QStringLiteral("collapsed");
            const QRect iconRect(band.left() + 8, band.center().y() - 7, 14, 14);
            painter->drawPixmap(iconRect,
                                m_icons.pixmap(collapsed ? QStringLiteral("action-collapse")
                                                         : QStringLiteral("action-expand"),
                                               tokens.textDim, 14,
                                               option.widget != nullptr
                                                   ? option.widget->devicePixelRatioF()
                                                   : 1.0));
            painter->setPen(tokens.text);
            const QRect textRect = band.adjusted(30, 0, -8, 0);
            painter->drawText(textRect, Qt::AlignVCenter | Qt::AlignLeft,
                              option.fontMetrics.elidedText(name, Qt::ElideRight,
                                                            textRect.width()));
        }
        painter->restore();
        return;
    }

    const auto column = static_cast<PolicyTableModel::Column>(index.column());
    const bool isRefColumn = column == PolicyTableModel::Source
        || column == PolicyTableModel::Destination || column == PolicyTableModel::Service
        || column == PolicyTableModel::Zones;
    const QVariant refsValue = index.data(PolicyTableModel::ObjectRefsRole);
    const bool disabled = index.data(PolicyTableModel::DisabledRole).toBool();

    if (isRefColumn && refsValue.isValid()) {
        painter->setClipRect(option.rect, Qt::IntersectClip);
        const auto refs = refsValue.value<QList<domain::ObjectRef>>();
        if (option.state.testFlag(QStyle::State_Selected))
            painter->fillRect(option.rect, tokens.selection);
        else if (option.state.testFlag(QStyle::State_MouseOver))
            painter->fillRect(option.rect, tokens.hover);
        else if (option.features.testFlag(QStyleOptionViewItem::Alternate))
            painter->fillRect(option.rect, tokens.surfaceAlt);

        const qreal dpr = option.widget != nullptr ? option.widget->devicePixelRatioF() : 1.0;
        const int width = option.rect.width();
        const auto chips = layoutChips(refs, width, font, option.rect, column);
        painter->setOpacity(disabled ? 0.55 : 1.0);
        for (int i = 0; i < chips.size() && i < refs.size(); ++i) {
            const ChipRect &chip = chips.at(i);
            const domain::ObjectRef &ref = refs.at(i);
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
            painter->drawRoundedRect(chip.rect, 4, 4);

            const QRect iconRect(chip.rect.left() + kChipPadding,
                                 chip.rect.center().y() - kIconSize / 2, kIconSize, kIconSize);
            painter->drawPixmap(iconRect, m_icons.pixmap(domain::objectTypeIconName(ref.type),
                                                         text, kIconSize, dpr));
            painter->setPen(text);
            const int textLeft = iconRect.right() + 1 + kChipTextGap;
            const int textRight = chip.rect.right() - kChipPadding;
            const QRect textRect(textLeft, chip.rect.top(),
                                 std::max(0, textRight - textLeft), chip.rect.height());
            painter->drawText(textRect, Qt::AlignVCenter | Qt::AlignLeft, chip.label);
        }
        painter->setOpacity(1.0);
        painter->restore();
        return;
    }

    // Action column: colour by verdict, drawn once.
    if (column == PolicyTableModel::Action) {
        const QString label = index.data(Qt::DisplayRole).toString();
        if (option.state.testFlag(QStyle::State_Selected))
            painter->fillRect(option.rect, tokens.selection);
        else if (option.state.testFlag(QStyle::State_MouseOver))
            painter->fillRect(option.rect, tokens.hover);
        else if (option.features.testFlag(QStyleOptionViewItem::Alternate))
            painter->fillRect(option.rect, tokens.surfaceAlt);
        QColor colour = tokens.text;
        if (label.compare(QStringLiteral("Allow"), Qt::CaseInsensitive) == 0)
            colour = tokens.success;
        else if (label.compare(QStringLiteral("Deny"), Qt::CaseInsensitive) == 0)
            colour = tokens.danger;
        else if (label.compare(QStringLiteral("Reject"), Qt::CaseInsensitive) == 0)
            colour = tokens.warning;
        if (option.state.testFlag(QStyle::State_Selected))
            colour = tokens.selectionText;
        QFont bold = font;
        bold.setBold(true);
        painter->setFont(bold);
        painter->setPen(colour);
        painter->drawText(option.rect.adjusted(6, 0, -4, 0), Qt::AlignVCenter | Qt::AlignLeft,
                          label);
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

    QStyleOptionViewItem styled(option);
    initStyleOption(&styled, index);
    QStyledItemDelegate::paint(painter, styled, index);
    painter->restore();
}

} // namespace ww::gui
