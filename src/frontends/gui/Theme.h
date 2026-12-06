// Wulfwall — visual theme.
//
// Two hand-tuned themes (dark and light) plus independent density control. Colours
// are expressed as tokens so widgets, delegates and the stylesheet cannot drift
// apart; the stylesheet itself is generated from these tokens.
// SPDX-License-Identifier: MIT
#pragma once

#include <QColor>
#include <QObject>
#include <QString>

namespace ww::gui {

enum class ThemeMode : int { Dark = 0, Light = 1, System = 2 };
enum class Density : int { Comfortable = 0, Compact = 1 };

[[nodiscard]] QString themeModeName(ThemeMode mode);
[[nodiscard]] QString densityName(Density density);

/// Design tokens. Every widget colour comes from here.
struct ThemeTokens {
    QColor window;
    QColor surface;        ///< panels, docks
    QColor surfaceAlt;     ///< alternating rows, headers
    QColor base;           ///< editable fields, table background
    QColor border;
    QColor borderStrong;
    QColor text;
    QColor textDim;
    QColor textFaint;
    QColor accent;
    QColor accentHover;
    QColor accentText;
    QColor selection;
    QColor selectionText;
    QColor hover;
    QColor danger;
    QColor warning;
    QColor success;
    QColor info;
    QColor chipBackground;
    QColor chipBorder;
    QColor chipText;
    QColor shadow;
    bool dark{true};

    int radius{6};
    int rowPadding{7};
    int rowHeight{30};
    int sectionSpacing{10};
};

class ThemeManager : public QObject {
    Q_OBJECT

public:
    explicit ThemeManager(QObject *parent = nullptr);

    /// Apply a theme and density to the whole application (palette + stylesheet).
    void apply(ThemeMode mode, Density density);

    [[nodiscard]] ThemeMode mode() const { return m_mode; }
    [[nodiscard]] Density density() const { return m_density; }
    [[nodiscard]] const ThemeTokens &tokens() const { return m_tokens; }

    void setMode(ThemeMode mode);
    void setDensity(Density density);
    void toggleMode();

    /// Load persisted preferences (QSettings) and apply them.
    void applyFromSettings();
    void saveToSettings() const;

signals:
    void themeChanged();

private:
    void rebuildTokens();

    ThemeMode m_mode{ThemeMode::Dark};
    Density m_density{Density::Comfortable};
    ThemeTokens m_tokens;
};

} // namespace ww::gui
