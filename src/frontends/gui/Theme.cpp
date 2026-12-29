// Wulfwall — visual theme.
// SPDX-License-Identifier: MIT
#include "Theme.h"

#include "GuiSettings.h"
#include "core/Logging.h"

#include <QApplication>
#include <QPalette>
#include <QSettings>
#include <QWidget>

namespace ww::gui {
namespace {

QColor hex(quint32 rgb) { return QColor::fromRgb(rgb); }

void fillDark(ThemeTokens &t)
{
    t.dark = true;
    t.window = hex(0x14161a);
    t.surface = hex(0x1a1d23);
    t.surfaceAlt = hex(0x21252c);
    t.base = hex(0x171a1f);
    t.border = hex(0x2b3038);
    t.borderStrong = hex(0x3a4149);
    t.text = hex(0xe4e7ec);
    t.textDim = hex(0xa2aab6);
    t.textFaint = hex(0x6f7885);
    t.accent = hex(0x4f9cf9);
    t.accentHover = hex(0x69aafb);
    t.accentText = hex(0x0b1220);
    t.selection = hex(0x243447);
    t.selectionText = hex(0xeaf2ff);
    t.hover = hex(0x232830);
    t.danger = hex(0xe0625e);
    t.warning = hex(0xd9a13b);
    t.success = hex(0x49b487);
    t.info = hex(0x5aa9e6);
    t.chipBackground = hex(0x262c35);
    t.chipBorder = hex(0x3b434e);
    t.chipText = hex(0xdfe4ec);
    t.shadow = hex(0x000000);
}

void fillLight(ThemeTokens &t)
{
    t.dark = false;
    t.window = hex(0xf2f3f5);
    t.surface = hex(0xfbfbfc);
    t.surfaceAlt = hex(0xeef0f3);
    t.base = hex(0xffffff);
    t.border = hex(0xd8dbe1);
    t.borderStrong = hex(0xc0c5cd);
    t.text = hex(0x1f242b);
    t.textDim = hex(0x59606b);
    t.textFaint = hex(0x666d77);
    t.accent = hex(0x1558b0);
    t.accentHover = hex(0x3b83f2);
    t.accentText = hex(0xffffff);
    t.selection = hex(0xd8e6fb);
    t.selectionText = hex(0x14213d);
    t.hover = hex(0xe9ecf1);
    t.danger = hex(0xc0392b);
    t.warning = hex(0xa9721b);
    t.success = hex(0x1e8a5f);
    t.info = hex(0x2b6cb0);
    t.chipBackground = hex(0xeceff4);
    t.chipBorder = hex(0xcfd5de);
    t.chipText = hex(0x28303a);
    t.shadow = hex(0x9aa1ac);
}

QString colorName(const QColor &color)
{
    return color.isValid() ? color.name(QColor::HexRgb) : QStringLiteral("#000000");
}

} // namespace

QString themeModeName(ThemeMode mode)
{
    switch (mode) {
    case ThemeMode::Dark: return QStringLiteral("Dark");
    case ThemeMode::Light: return QStringLiteral("Light");
    case ThemeMode::System: return QStringLiteral("Follow system");
    }
    return QStringLiteral("Dark");
}

QString densityName(Density density)
{
    return density == Density::Compact ? QStringLiteral("Compact") : QStringLiteral("Comfortable");
}

ThemeManager::ThemeManager(QObject *parent) : QObject(parent)
{
    rebuildTokens();
}

void ThemeManager::rebuildTokens()
{
    ThemeMode effective = m_mode;
    if (m_mode == ThemeMode::System) {
        if (auto *app = qobject_cast<QApplication *>(QCoreApplication::instance())) {
            const QPalette palette = app->palette();
            const bool darkSystem = palette.color(QPalette::Window).lightness() < 128;
            effective = darkSystem ? ThemeMode::Dark : ThemeMode::Light;
        } else {
            effective = ThemeMode::Light;
        }
    }
    if (effective == ThemeMode::Light)
        fillLight(m_tokens);
    else
        fillDark(m_tokens);

    if (m_density == Density::Compact) {
        m_tokens.rowPadding = 3;
        m_tokens.rowHeight = 24;
        m_tokens.sectionSpacing = 6;
        m_tokens.radius = 5;
    } else {
        m_tokens.rowPadding = 7;
        m_tokens.rowHeight = 30;
        m_tokens.sectionSpacing = 10;
        m_tokens.radius = 7;
    }
}


namespace {

/// The stylesheet is generated from tokens so a theme change cannot leave a
/// widget behind. %%name%% placeholders are substituted below.
const char *const kStyleTemplate = R"QSS(
QWidget {
    font-size: %FONT%px;
    color: %%text%%;
}
QMainWindow, QDialog {
    background: %%window%%;
}
QWidget#CentralStack, QWidget#PageRoot {
    background: %%window%%;
}
QToolTip {
    background: %%surfaceAlt%%;
    color: %%text%%;
    border: 1px solid %%borderStrong%%;
    padding: 5px 7px;
    border-radius: 4px;
}

/* ---------------------------------------------------------------- menus -- */
QMenuBar {
    background: %%surface%%;
    border-bottom: 1px solid %%border%%;
    padding: 2px 4px;
}
QMenuBar::item {
    padding: 5px 11px;
    border-radius: 4px;
    background: transparent;
}
QMenuBar::item:selected {
    background: %%hover%%;
}
QMenu {
    background: %%surface%%;
    border: 1px solid %%borderStrong%%;
    border-radius: 6px;
    padding: 5px;
}
QMenu::item {
    padding: 6px 26px 6px 26px;
    border-radius: 4px;
}
QMenu::item:selected {
    background: %%selection%%;
    color: %%selectionText%%;
}
QMenu::separator {
    height: 1px;
    background: %%border%%;
    margin: 5px 8px;
}

/* -------------------------------------------------------------- toolbar -- */
QToolBar {
    background: %%surface%%;
    border: none;
    border-bottom: 1px solid %%border%%;
    padding: 5px 7px;
    spacing: 4px;
}
QToolBar::separator {
    width: 1px;
    background: %%border%%;
    margin: 4px 6px;
}
QToolBar#NodeToolBar {
    padding: 4px 8px;
    spacing: 8px;
}
QComboBox#FirewallNodeSelector {
    background: %%surfaceAlt%%;
    border-color: %%border%%;
    font-weight: 600;
}
QComboBox#FirewallNodeSelector:hover {
    border-color: %%accent%%;
}
QToolButton#PolicyActionsMenu {
    padding-right: 22px;
}
QToolButton#PolicyActionsMenu::menu-indicator {
    subcontrol-origin: padding;
    subcontrol-position: center right;
    right: 7px;
}
QToolButton {
    background: transparent;
    border: 1px solid transparent;
    border-radius: 5px;
    padding: 5px 8px;
    color: %%text%%;
}
QToolButton:hover {
    background: %%hover%%;
    border-color: %%border%%;
}
QToolButton:pressed, QToolButton:checked {
    background: %%selection%%;
    border-color: %%borderStrong%%;
    color: %%selectionText%%;
}
QToolButton:disabled {
    color: %%textFaint%%;
}

/* --------------------------------------------------------------- docks --- */
QDockWidget {
    color: %%text%%;
}
QDockWidget::title {
    background: %%surfaceAlt%%;
    padding: 5px 9px;
    border-bottom: 1px solid %%border%%;
    font-weight: 600;
}
/* The dock title bar is our own widget (MainWindow's DockTitleBar), because the
   platform style draws Qt's built-in dock buttons — often a small framed glyph — and
   a stylesheet cannot replace that shape. The buttons here are plain glyphs in a
   22x22 hit area: no frame, no border, no inner margin. */
QWidget#DockTitleBar {
    background: %%surfaceAlt%%;
    border-bottom: 1px solid %%border%%;
}
QLabel#DockTitleLabel {
    color: %%text%%;
}
QToolButton#DockCloseButton, QToolButton#DockFloatButton {
    background: transparent;
    border: none;
    border-radius: 5px;
    padding: 0;
    margin: 0;
}
QToolButton#DockCloseButton:hover, QToolButton#DockFloatButton:hover {
    background: %%hover%%;
}
QToolButton#DockCloseButton:pressed, QToolButton#DockFloatButton:pressed {
    background: %%selection%%;
}
QDockWidget > QWidget {
    background: %%surface%%;
}

/* ---------------------------------------------------------------- tabs --- */
QTabWidget::pane {
    border: 1px solid %%border%%;
    border-radius: 7px;
    background: %%base%%;
    top: -1px;
}
QTabBar::tab {
    background: transparent;
    color: %%textDim%%;
    padding: 7px 15px;
    margin-right: 2px;
    border: 1px solid transparent;
    border-bottom: none;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
}
QTabBar::tab:selected {
    background: %%base%%;
    color: %%text%%;
    border-color: %%border%%;
    font-weight: 600;
}
QTabBar::tab:hover:!selected {
    color: %%text%%;
    background: %%hover%%;
}
QTabWidget#SettingsSections::pane {
    background: transparent;
    border: none;
    top: 0;
}
QTabWidget#SettingsSections QTabBar::tab {
    border: 1px solid transparent;
    border-radius: 6px;
    margin-right: 5px;
    padding: 7px 16px;
}
QTabWidget#SettingsSections QTabBar::tab:selected {
    background: %%selection%%;
    border-color: %%borderStrong%%;
    color: %%selectionText%%;
}

/* --------------------------------------------------------------- tables -- */
QTableView, QTreeView, QListView {
    background: %%base%%;
    alternate-background-color: %%surfaceAlt%%;
    border: 1px solid %%border%%;
    border-radius: 7px;
    gridline-color: %%border%%;
    selection-background-color: %%selection%%;
    selection-color: %%selectionText%%;
    outline: none;
}
QTableView#AuditTrailTable {
    border: none;
    border-radius: 0;
}
QTableWidget#DashboardNodeTable, QListWidget#DashboardRecentActivity {
    border: none;
    background: transparent;
}
QListWidget#ValidationFindingsList {
    border: none;
    border-radius: 0;
}
QFrame#PolicyObjectFilterBanner {
    background: %%surfaceAlt%%;
    border-bottom: 1px solid %%border%%;
}
QTableView::item, QTreeView::item {
    padding: 2px 6px;
    border: none;
}
QTableView::item:selected, QTreeView::item:selected {
    background: %%selection%%;
    color: %%selectionText%%;
}
QTableView::item:hover, QTreeView::item:hover {
    background: %%hover%%;
}
QHeaderView {
    background: %%surfaceAlt%%;
    border: none;
}
QHeaderView::section {
    background: %%surfaceAlt%%;
    color: %%textDim%%;
    padding: 6px 8px;
    border: none;
    border-right: 1px solid %%border%%;
    border-bottom: 1px solid %%border%%;
    font-weight: 600;
}
QHeaderView::section:hover {
    color: %%text%%;
    background: %%hover%%;
}
QTableCornerButton::section {
    background: %%surfaceAlt%%;
    border: none;
}

/* ---------------------------------------------------------------- inputs - */
QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QComboBox {
    background: %%base%%;
    border: 1px solid %%borderStrong%%;
    border-radius: 6px;
    padding: 5px 8px;
    selection-background-color: %%accent%%;
    selection-color: %%accentText%%;
}
QFrame#ObjectLibraryFilters {
    background: %%base%%;
    border: 1px solid %%border%%;
}
QLineEdit#ObjectLibrarySearch, QComboBox#ObjectScopeFilter {
    background: transparent;
    border: none;
    border-radius: 0;
    min-height: 20px;
    padding: 4px 8px;
}
QComboBox#ObjectScopeFilter {
    border-right: 1px solid %%border%%;
    padding-right: 20px;
}
QComboBox[customIndicator="true"] {
    padding-right: 22px;
}
QComboBox[customIndicator="true"]::down-arrow {
    width: 0;
}
QLineEdit#ObjectLibrarySearch:focus, QComboBox#ObjectScopeFilter:hover, QComboBox#ObjectScopeFilter:focus {
    background: %%surfaceAlt%%;
}
QLabel#DashboardHeroTitle {
    color: #f3f7ff;
    background: transparent;
}
QWidget#DashboardHeroCopy {
    background: rgba(4, 12, 21, 225);
    border-radius: 6px;
}
QLabel#DashboardHeroSubtitle {
    color: #ccdaec;
    background: transparent;
}
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QSpinBox:focus, QComboBox:focus {
    border-color: %%accent%%;
}
QLineEdit:disabled, QComboBox:disabled {
    color: %%textFaint%%;
    background: %%surfaceAlt%%;
}
QComboBox::drop-down {
    border: none;
    width: 18px;
}
QComboBox QAbstractItemView {
    background: %%surface%%;
    border: 1px solid %%borderStrong%%;
    selection-background-color: %%selection%%;
    selection-color: %%selectionText%%;
}

/* --------------------------------------------------------------- buttons -- */
QPushButton {
    background: %%surfaceAlt%%;
    border: 1px solid %%borderStrong%%;
    border-radius: 6px;
    padding: 6px 14px;
    color: %%text%%;
    font-weight: 500;
}
QPushButton:hover {
    background: %%hover%%;
    border-color: %%accent%%;
}
QPushButton:pressed {
    background: %%selection%%;
}
QPushButton:default, QPushButton[accent="true"] {
    background: %%accent%%;
    border-color: %%accent%%;
    color: %%accentText%%;
}
QPushButton:default:hover, QPushButton[accent="true"]:hover {
    background: %%accentHover%%;
}
QPushButton:disabled {
    color: %%textFaint%%;
    background: %%surface%%;
    border-color: %%border%%;
}
QPushButton[flat="true"] {
    background: transparent;
    border-color: transparent;
}
QPushButton[flat="true"]:hover {
    background: %%hover%%;
}

/* ----------------------------------------------------------------- nav --- */
QListWidget#NavigationList {
    background: %%surface%%;
    border: none;
    outline: none;
    padding: 0;
}
QListWidget#NavigationList::item {
    padding: 7px 10px;
    border-radius: 6px;
    color: %%text%%;
    margin: 1px 6px;
}
QListWidget#NavigationList::item:hover {
    background: %%hover%%;
    color: %%text%%;
}
QListWidget#NavigationList::item:selected {
    background: %%selection%%;
    color: %%selectionText%%;
    font-weight: 600;
}

/* -------------------------------------------------------------- sidebar -- */
QFrame#Sidebar {
    background: %%surface%%;
    border-right: 1px solid %%border%%;
}
QWidget#BrandHeader {
    background: %%surfaceAlt%%;
    border-bottom: 1px solid %%border%%;
}
QLabel#BrandName {
    font-size: %BRAND%px;
    font-weight: 700;
    color: %%text%%;
}
QLabel#BrandTagline {
    font-size: %TAGLINE%px;
    color: %%textDim%%;
}

/* --------------------------------------------------------------- status -- */
QStatusBar {
    background: %%surface%%;
    border-top: 1px solid %%border%%;
    color: %%textDim%%;
}
QStatusBar::item {
    border: none;
}

/* -------------------------------------------------------------- splitter - */
QSplitter::handle {
    background: %%border%%;
}
QSplitter#DashboardActivitySplit::handle {
    background: transparent;
    width: 10px;
}
QFrame#DiscoveryActivity {
    background: %%surfaceAlt%%;
    border: 1px solid %%border%%;
    border-radius: 6px;
}
QSplitter::handle:horizontal {
    width: 1px;
}
QSplitter::handle:vertical {
    height: 1px;
}

/* ------------------------------------------------------------ group box -- */
QGroupBox {
    border: 1px solid %%border%%;
    border-radius: 7px;
    margin-top: 10px;
    padding-top: 8px;
    font-weight: 600;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 4px;
    color: %%textDim%%;
}

/* --------------------------------------------------------------- misc ---- */
QLabel[role="pageTitle"] {
    font-size: %TITLE%px;
    font-weight: 600;
}
QLabel[role="pageSubtitle"] {
    color: %%textDim%%;
}
QLabel[role="sectionTitle"] {
    font-weight: 600;
    color: %%textDim%%;
}
QLabel[role="metric"] {
    font-size: %METRIC%px;
    font-weight: 600;
}
QLabel[role="dim"] {
    color: %%textDim%%;
}
QLabel[role="badge"] {
    background: %%surfaceAlt%%;
    border: 1px solid %%border%%;
    border-radius: 9px;
    padding: 2px 9px;
    color: %%textDim%%;
}
QFrame[role="card"] {
    background: %%surface%%;
    border: 1px solid %%border%%;
    border-radius: 9px;
}
QFrame[role="divider"] {
    background: %%border%%;
    max-height: 1px;
}
QProgressBar {
    background: %%surfaceAlt%%;
    border: 1px solid %%border%%;
    border-radius: 5px;
    height: 8px;
    text-align: center;
}
QProgressBar::chunk {
    background: %%accent%%;
    border-radius: 4px;
}
QTableView, QTreeView, QHeaderView::section {
    font-size: %TABLEFONT%px;
}
QCheckBox::indicator {
    width: 14px;
    height: 14px;
    border-radius: 3px;
    border: 1px solid %%borderStrong%%;
    background: %%base%%;
}
QCheckBox::indicator:checked {
    image: url(:/wulfwall/images/checkbox-mark-%%checkInk%%.png);
    border-color: %%accent%%;
}
QCheckBox::indicator:disabled {
    border-color: %%border%%;
    background: %%surfaceAlt%%;
}
QCheckBox::indicator:indeterminate {
    background: %%selection%%;
    border-color: %%accent%%;
}
QRadioButton::indicator {
    width: 15px;
    height: 15px;
}
QToolBar#PolicyToolBar QToolButton {
    padding: 4px 6px;
}
)QSS";

} // namespace

void ThemeManager::apply(ThemeMode mode, Density density)
{
    m_mode = mode;
    m_density = density;
    rebuildTokens();

    if (auto *app = qobject_cast<QApplication *>(QCoreApplication::instance())) {
        QPalette palette;
        const ThemeTokens &t = m_tokens;
        palette.setColor(QPalette::Window, t.window);
        palette.setColor(QPalette::WindowText, t.text);
        palette.setColor(QPalette::Base, t.base);
        palette.setColor(QPalette::AlternateBase, t.surfaceAlt);
        palette.setColor(QPalette::ToolTipBase, t.surfaceAlt);
        palette.setColor(QPalette::ToolTipText, t.text);
        palette.setColor(QPalette::Text, t.text);
        palette.setColor(QPalette::Button, t.surfaceAlt);
        palette.setColor(QPalette::ButtonText, t.text);
        palette.setColor(QPalette::BrightText, t.danger);
        palette.setColor(QPalette::Link, t.accent);
        palette.setColor(QPalette::Highlight, t.selection);
        palette.setColor(QPalette::HighlightedText, t.selectionText);
        palette.setColor(QPalette::PlaceholderText, t.textFaint);
        palette.setColor(QPalette::Disabled, QPalette::Text, t.textFaint);
        palette.setColor(QPalette::Disabled, QPalette::ButtonText, t.textFaint);
        app->setPalette(palette);

        QString qss = QString::fromUtf8(kStyleTemplate);
        const bool compact = m_density == Density::Compact;
        const int uiSize = guiSettings().value(QStringLiteral("ui/interfaceTextSize"), 0).toInt();
        qss.replace(QStringLiteral("%FONT%"),
                    QString::number(uiSize == 0 ? (compact ? 12 : 13) : qBound(11, uiSize, 16)));
        const int fontSize = guiSettings().value(QStringLiteral("ui/tableTextSize"), 0).toInt();
        qss.replace(QStringLiteral("%TABLEFONT%"),
                    QString::number(fontSize == 0 ? (compact ? 12 : 13) : qBound(11, fontSize, 19)));
        qss.replace(QStringLiteral("%%checkInk%%"), t.dark ? QStringLiteral("light") : QStringLiteral("dark"));
        qss.replace(QStringLiteral("%TITLE%"), compact ? QStringLiteral("17") : QStringLiteral("19"));
        qss.replace(QStringLiteral("%METRIC%"), compact ? QStringLiteral("19") : QStringLiteral("22"));
        qss.replace(QStringLiteral("%BRAND%"), compact ? QStringLiteral("15") : QStringLiteral("17"));
        qss.replace(QStringLiteral("%TAGLINE%"), compact ? QStringLiteral("9") : QStringLiteral("10"));
        const auto substitute = [&qss, &t](const char *token, const QColor &color) {
            qss.replace(QString::fromLatin1(token), colorName(color));
        };
        substitute("%%window%%", t.window);
        substitute("%%surface%%", t.surface);
        substitute("%%surfaceAlt%%", t.surfaceAlt);
        substitute("%%base%%", t.base);
        substitute("%%border%%", t.border);
        substitute("%%borderStrong%%", t.borderStrong);
        substitute("%%text%%", t.text);
        substitute("%%textDim%%", t.textDim);
        substitute("%%textFaint%%", t.textFaint);
        substitute("%%accent%%", t.accent);
        substitute("%%accentHover%%", t.accentHover);
        substitute("%%accentText%%", t.accentText);
        substitute("%%selection%%", t.selection);
        substitute("%%selectionText%%", t.selectionText);
        substitute("%%hover%%", t.hover);
        substitute("%%danger%%", t.danger);
        substitute("%%warning%%", t.warning);
        substitute("%%success%%", t.success);
        app->setStyleSheet(qss);
    }
    emit themeChanged();
}

void ThemeManager::setMode(ThemeMode mode)
{
    apply(mode, m_density);
    saveToSettings();
}

void ThemeManager::setDensity(Density density)
{
    apply(m_mode, density);
    saveToSettings();
}

void ThemeManager::toggleMode()
{
    setMode(m_mode == ThemeMode::Dark ? ThemeMode::Light : ThemeMode::Dark);
}

void ThemeManager::applyFromSettings()
{
    QSettings settings = guiSettings();
    const QString mode = settings.value(QStringLiteral("ui/theme"), QStringLiteral("dark")).toString();
    const QString density =
        settings.value(QStringLiteral("ui/density"), QStringLiteral("comfortable")).toString();
    m_mode = mode == QStringLiteral("light") ? ThemeMode::Light
        : mode == QStringLiteral("system")      ? ThemeMode::System
                                                : ThemeMode::Dark;
    m_density = density == QStringLiteral("compact") ? Density::Compact : Density::Comfortable;
    apply(m_mode, m_density);
}

void ThemeManager::saveToSettings() const
{
    QSettings settings = guiSettings();
    settings.setValue(QStringLiteral("ui/theme"),
                      m_mode == ThemeMode::Light ? QStringLiteral("light")
                          : m_mode == ThemeMode::System
                          ? QStringLiteral("system")
                          : QStringLiteral("dark"));
    settings.setValue(QStringLiteral("ui/density"),
                      m_density == Density::Compact ? QStringLiteral("compact")
                                                    : QStringLiteral("comfortable"));
}

} // namespace ww::gui
