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

    /// The application mark: the Wulfwall emblem, rendered **untinted** so its own
    /// palette survives. There is no currentColor in it.
    ///
    /// The artwork is a dark navy badge with pale steel highlights, so on a dark surface
    /// it needs a plate behind it to read at all. `plate` is that plate: pass an invalid
    /// colour for a transparent background (the light theme, where the badge's own dark
    /// tones already separate from the surface).
    [[nodiscard]] QPixmap brandPixmap(int logicalSize, const QColor &plate,
                                     qreal devicePixelRatio = 1.0) const;
    [[nodiscard]] QIcon brandIcon(int logicalSize, const QColor &plate) const;
    /// Colour the emblem was drawn against, for the plate in the dark theme.
    [[nodiscard]] static QColor emblemPlateColour();

    /// Icon name for a network object type (from the object taxonomy).
    [[nodiscard]] static QString objectIconName(int objectType);
    [[nodiscard]] static QString navigationIconName(int navigationId);
    [[nodiscard]] static bool exists(const QString &name);

private:
    mutable QHash<QString, QIcon> m_iconCache;
    mutable QHash<QString, QPixmap> m_pixmapCache;
};

} // namespace ww::gui
