// SPDX-License-Identifier: MIT
#pragma once

#include <QElapsedTimer>
#include <QPainter>
#include <QTimer>
#include <QWidget>

namespace ww::gui {

class ActivityIndicator final : public QWidget {
public:
    explicit ActivityIndicator(QWidget *parent = nullptr) : QWidget(parent)
    {
        setFixedSize(20, 20);
        m_timer.setInterval(32);
        connect(&m_timer, &QTimer::timeout, this, QOverload<>::of(&QWidget::update));
    }

protected:
    void showEvent(QShowEvent *event) override
    {
        QWidget::showEvent(event);
        m_elapsed.restart();
        m_timer.start();
    }

    void hideEvent(QHideEvent *event) override
    {
        m_timer.stop();
        QWidget::hideEvent(event);
    }

    void paintEvent(QPaintEvent *) override
    {
        QPainter paint(this);
        paint.setRenderHint(QPainter::Antialiasing);
        const auto bounds = QRectF(rect()).adjusted(3, 3, -3, -3);
        auto track = palette().color(QPalette::Highlight);
        track.setAlpha(48);
        paint.setPen(QPen(track, 2));
        paint.drawEllipse(bounds);
        paint.setPen(QPen(palette().color(QPalette::Highlight), 2, Qt::SolidLine, Qt::RoundCap));
        const int angle = static_cast<int>((m_elapsed.elapsed() % 960) * 360 * 16 / 960);
        paint.drawArc(bounds, -angle, -112 * 16);
    }

private:
    QTimer m_timer;
    QElapsedTimer m_elapsed;
};

} // namespace ww::gui
