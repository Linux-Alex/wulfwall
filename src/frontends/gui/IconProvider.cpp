// Wulfwall — SVG icon provider.
// SPDX-License-Identifier: MIT
#include "IconProvider.h"

#include "domain/ObjectType.h"

#include <QFile>
#include <QGuiApplication>
#include <QPainter>
#include <QScreen>
#include <QSvgRenderer>

namespace ww::gui {
namespace {

QString resourcePath(const QString &name)
{
    return QStringLiteral(":/wulfwall/icons/%1.svg").arg(name);
}

QString cacheKey(const QString &name, const QColor &color, int size, qreal dpr)
{
    return QStringLiteral("%1|%2|%3|%4")
        .arg(name, color.name(QColor::HexArgb), QString::number(size),
             QString::number(dpr, 'f', 2));
}

} // namespace

IconProvider::IconProvider() = default;

bool IconProvider::exists(const QString &name)
{
    return QFile::exists(resourcePath(name));
}

QPixmap IconProvider::pixmap(const QString &name, const QColor &color, int logicalSize,
                            qreal devicePixelRatio) const
{
    if (logicalSize <= 0)
        return {};
    const qreal dpr = devicePixelRatio > 0.0 ? devicePixelRatio : 1.0;
    const QString key = cacheKey(name, color, logicalSize, dpr);
    if (const auto it = m_pixmapCache.constFind(key); it != m_pixmapCache.constEnd())
        return it.value();

    const int pixelSize = qRound(logicalSize * dpr);
    QPixmap result(pixelSize, pixelSize);
    result.fill(Qt::transparent);

    QSvgRenderer renderer(resourcePath(name));
    if (!renderer.isValid())
        return result;

    {
        QPainter painter(&result);
        painter.setRenderHint(QPainter::Antialiasing, true);
        renderer.render(&painter, QRectF(0, 0, pixelSize, pixelSize));
    }
    // Recolour: keep the rendered alpha channel and tint it with the requested
    // colour, so a single monochrome SVG serves every theme.
    {
        QPainter painter(&result);
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.setCompositionMode(QPainter::CompositionMode_SourceIn);
        painter.fillRect(result.rect(), color);
    }
    result.setDevicePixelRatio(dpr);
    m_pixmapCache.insert(key, result);
    return result;
}

QIcon IconProvider::icon(const QString &name, const QColor &color, int logicalSize) const
{
    const QString key = cacheKey(name, color, logicalSize, 0.0);
    if (const auto it = m_iconCache.constFind(key); it != m_iconCache.constEnd())
        return it.value();

    QIcon icon;
    const qreal dpr = QGuiApplication::primaryScreen() != nullptr
        ? QGuiApplication::primaryScreen()->devicePixelRatio()
        : 1.0;
    for (const int scale : {1, 2}) {
        icon.addPixmap(pixmap(name, color, logicalSize, dpr * static_cast<qreal>(scale) / dpr),
                       QIcon::Normal);
        QColor disabled = color;
        disabled.setAlpha(90);
        icon.addPixmap(pixmap(name, disabled, logicalSize, static_cast<qreal>(scale)),
                       QIcon::Disabled);
    }
    m_iconCache.insert(key, icon);
    return icon;
}

QColor IconProvider::emblemPlateColour()
{
    // The pale steel of the artwork's own highlights, so the plate looks like part of
    // the mark rather than a widget behind it.
    return QColor(0xdf, 0xe7, 0xf0);
}

QPixmap IconProvider::brandPixmap(int logicalSize, qreal devicePixelRatio) const
{
    return emblemPixmapImpl(logicalSize, QColor(), devicePixelRatio, /*iconArtwork=*/true);
}

QPixmap IconProvider::emblemPixmap(int logicalSize, const QColor &plate,
                                   qreal devicePixelRatio) const
{
    return emblemPixmapImpl(logicalSize, plate, devicePixelRatio, /*iconArtwork=*/false);
}

QPixmap IconProvider::emblemPixmapImpl(int logicalSize, const QColor &plate,
                                       qreal devicePixelRatio, bool iconArtwork) const
{
    const int size = logicalSize > 0 ? logicalSize : 32;
    const qreal dpr = devicePixelRatio > 0.0 ? devicePixelRatio : 1.0;
    // Both marks are painted artwork, not tinted glyphs: they carry their own palette
    // and are rendered verbatim, which is why they have no currentColor.
    const QString name = iconArtwork ? QStringLiteral("logo-wulfwall-icon")
                                     : QStringLiteral("logo-wulfwall-emblem");
    const QString key = QStringLiteral("brand|%1|%2|%3|%4")
                            .arg(name, QString::number(size), QString::number(dpr, 'f', 2),
                                 plate.isValid() ? plate.name() : QStringLiteral("none"));
    if (const auto it = m_pixmapCache.constFind(key); it != m_pixmapCache.constEnd())
        return it.value();

    const int pixelSize = qRound(size * dpr);
    QPixmap result(pixelSize, pixelSize);
    result.fill(Qt::transparent);
    QSvgRenderer renderer(resourcePath(name));
    if (renderer.isValid()) {
        QPainter painter(&result);
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.setRenderHint(QPainter::SmoothPixmapTransform, true);
        if (plate.isValid() && plate.alpha() > 0) {
            // A rounded plate the size of the tile, with the emblem inset so its rim is
            // not cropped by the plate edge.
            const qreal radius = pixelSize * 0.22;
            painter.setPen(Qt::NoPen);
            painter.setBrush(plate);
            painter.drawRoundedRect(QRectF(0, 0, pixelSize, pixelSize), radius, radius);
            const qreal inset = pixelSize * 0.06;
            renderer.render(&painter,
                            QRectF(inset, inset, pixelSize - 2 * inset, pixelSize - 2 * inset));
        } else {
            renderer.render(&painter, QRectF(0, 0, pixelSize, pixelSize));
        }
    }
    result.setDevicePixelRatio(dpr);
    m_pixmapCache.insert(key, result);
    return result;
}

QIcon IconProvider::brandIcon(int logicalSize) const
{
    QIcon icon;
    for (const int scale : {1, 2, 3})
        icon.addPixmap(brandPixmap(logicalSize, static_cast<qreal>(scale)));
    return icon;
}

QIcon IconProvider::emblemIcon(int logicalSize, const QColor &plate) const
{
    QIcon icon;
    for (const int scale : {1, 2, 3})
        icon.addPixmap(emblemPixmap(logicalSize, plate, static_cast<qreal>(scale)));
    return icon;
}

QString IconProvider::objectIconName(int objectType)
{
    return domain::objectTypeIconName(static_cast<domain::ObjectType>(objectType));
}

QString IconProvider::navigationIconName(int navigationId)
{
    static const char *const names[] = {
        "nav-dashboard",
        "nav-nodes",
        "nav-access-policy",
        "nav-nat-policy",
        "nav-objects",
        "nav-topology",
        "nav-interfaces",
        "nav-routing",
        "nav-docker",
        "nav-vpn",
        "nav-proxy",
        "nav-monitoring",
        "nav-logs",
        "nav-revisions",
        "nav-deployments",
        "nav-settings",
    };
    constexpr int count = static_cast<int>(sizeof(names) / sizeof(names[0]));
    if (navigationId < 0 || navigationId >= count)
        return QStringLiteral("nav-dashboard");
    return QString::fromLatin1(names[navigationId]);
}

} // namespace ww::gui