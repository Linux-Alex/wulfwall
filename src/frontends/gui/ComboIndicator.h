// SPDX-License-Identifier: MIT
#pragma once

#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>

namespace ww::gui {

inline void addComboIndicator(QComboBox *combo)
{
    combo->setProperty("customIndicator", true);
    auto *layout = new QHBoxLayout(combo);
    layout->setContentsMargins(0, 0, 8, 0);
    layout->addStretch();
    auto *indicator = new QLabel(QStringLiteral("▾"));
    indicator->setAttribute(Qt::WA_TransparentForMouseEvents);
    indicator->setProperty("role", "dim");
    layout->addWidget(indicator);
}

} // namespace ww::gui
