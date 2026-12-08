// Wulfwall — SVG icon provider.
//
// Icons are monochrome SVGs drawn in currentColor, rendered at the requested
// logical size and tinted with a theme colour. Results are cached per
// (name, colour, size) so repainting a policy table stays cheap.
// SPDX-License-Identifier: MIT
#pragma once

#include <QColor>
#include <QHash>
#include <QIcon>
#include <QPixmap>
#include <QString>

namespace ww::gui {

class IconProvider {
public:
    IconProvider();

    /// Icon tinted with the given colour (usually the current text colour).
    [[nodiscard]] QIcon icon(const QString &name, const QColor &color,
                             int logicalSize = 16) const;
    /// Raw pixmap, useful for delegates and the topology scene.
    [[nodiscard]] QPixmap pixmap(const QString &name, const QColor &color, int logicalSize = 16,
                                qreal devicePixelRatio = 1.0) const;

    /// The application mark for small sizes: the hand-simplified icon artwork (48-unit
    /// viewBox, own gradients, a pale rim so it reads on dark and light surfaces alike).
    /// Rendered untinted; there is no currentColor in it. Sidebar header, window icon.
    [[nodiscard]] QPixmap brandPixmap(int logicalSize = 32, qreal devicePixelRatio = 1.0) const;
    [[nodiscard]] QIcon brandIcon(int logicalSize = 32) const;

    /// The full painted emblem, for places with room for it: the dashboard banner and
    /// the About dialog. It is dark navy artwork, so on a dark surface it needs `plate`
    /// behind it; pass an invalid colour for a transparent background.
    [[nodiscard]] QPixmap emblemPixmap(int logicalSize, const QColor &plate,
                                       qreal devicePixelRatio = 1.0) const;
    [[nodiscard]] QIcon emblemIcon(int logicalSize, const QColor &plate) const;
    /// Colour the emblem was drawn against, for the plate in the dark theme.
    [[nodiscard]] static QColor emblemPlateColour();

    /// Icon name for a network object type (from the object taxonomy).
    [[nodiscard]] static QString objectIconName(int objectType);
    [[nodiscard]] static QString navigationIconName(int navigationId);
    [[nodiscard]] static bool exists(const QString &name);

private:
    /// Shared body of brandPixmap() and emblemPixmap(): same rendering pipeline,
    /// different artwork.
    [[nodiscard]] QPixmap emblemPixmapImpl(int logicalSize, const QColor &plate,
                                           qreal devicePixelRatio, bool iconArtwork) const;

    mutable QHash<QString, QIcon> m_iconCache;
    mutable QHash<QString, QPixmap> m_pixmapCache;
};

} // namespace ww::gui
