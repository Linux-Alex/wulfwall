// Wulfwall — graphical frontend entry point.
// SPDX-License-Identifier: MIT
#include "MainWindow.h"

#include "application/Workspace.h"
#include "core/Logging.h"
#include "core/Paths.h"

#include <QApplication>
#include <QCommandLineParser>
#include <QFileInfo>
#include <QProcess>
#include <QTimer>
#include <QMessageBox>
#include <QSettings>

int main(int argc, char *argv[])
{
    QApplication application(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("wulfwall-gui"));
    QCoreApplication::setApplicationVersion(QStringLiteral(WULFWALL_VERSION));
    QCoreApplication::setOrganizationName(QStringLiteral("Wulfwall"));
    QGuiApplication::setApplicationDisplayName(QStringLiteral("Wulfwall"));

    auto bus = std::make_unique<ww::core::LogBus>(4000);
    ww::core::LogBus::setInstance(bus.get());
    ww::core::installLogging();

    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral("Wulfwall — Unified Network Security Management"));
    parser.addHelpOption();
    parser.addVersionOption();
    QCommandLineOption dbOption(QStringLiteral("db"),
                                QStringLiteral("Configuration database to use."),
                                QStringLiteral("path"));
    parser.addOption(dbOption);
    // Developer helper: render the window to a PNG and exit. Used by the build
    // verification script and by the documentation screenshots.
    QCommandLineOption screenshotOption(
        QStringLiteral("screenshot"),
        QStringLiteral("Render the main window to an image file and exit."),
        QStringLiteral("path"));
    parser.addOption(screenshotOption);
    QCommandLineOption noSeedOption(
        QStringLiteral("no-seed"),
        QStringLiteral("Open the database without creating the demonstration environment."));
    parser.addOption(noSeedOption);
    const QCommandLineOption expandedDemoOption(
        QStringLiteral("expanded-demo"),
        QStringLiteral("Fill a new --db with extended sample policies and rehearsal history."));
    parser.addOption(expandedDemoOption);
    QCommandLineOption captureOption(
        QStringLiteral("capture-pages"),
        QStringLiteral("Render every navigation page into a directory and exit."),
        QStringLiteral("directory"));
    parser.addOption(captureOption);
    parser.process(application);

    ww::application::Workspace::Options options;
    options.databasePath = parser.value(dbOption);
    options.expandedDemo = parser.isSet(expandedDemoOption);
    if (options.expandedDemo
        && (options.databasePath.isEmpty() || QFileInfo::exists(options.databasePath)
            || parser.isSet(noSeedOption))) {
        qCritical("--expanded-demo requires --db pointing to a new file and cannot be used with --no-seed.");
        return 2;
    }
    if (options.databasePath.isEmpty())
        options.databasePath = ww::core::Paths::defaultDatabasePath();
    options.seedDemoData = !parser.isSet(noSeedOption);

    auto workspace = ww::application::Workspace::open(options);
    if (!workspace) {
        QMessageBox::critical(
            nullptr, QStringLiteral("Wulfwall"),
            QStringLiteral("Cannot open the configuration database:\n%1\n\nPath: %2")
                .arg(workspace.error().toString(), options.databasePath));
        return 1;
    }

    {
        ww::gui::MainWindow window(**workspace);
        window.show();

        const QString screenshot = parser.value(screenshotOption);
        const QString captureDirectory = parser.value(captureOption);
        if (!captureDirectory.isEmpty()) {
            QTimer::singleShot(700, &window, [&window, captureDirectory] {
                window.capturePages(captureDirectory);
                QCoreApplication::quit();
            });
        } else if (!screenshot.isEmpty()) {
            QTimer::singleShot(700, &window, [&window, screenshot] {
                const bool ok = window.grab().save(screenshot);
                qInfo("screenshot %s: %s", ok ? "written" : "failed", qPrintable(screenshot));
                QCoreApplication::quit();
            });
        } else {
            QTimer::singleShot(0, &window, &ww::gui::MainWindow::checkForDesktopUpdateAtStartup);
        }

        const int result = application.exec();
        if (result != ww::gui::MainWindow::restartAfterUpdate)
            return result;
        window.close();
    }
    QStringList arguments{QStringLiteral("--db"), (*workspace)->databasePath()};
    if (!options.seedDemoData)
        arguments << QStringLiteral("--no-seed");
    workspace->reset();

    if (!QProcess::startDetached(QStringLiteral("/usr/bin/wulfwall-gui"), arguments)) {
        QMessageBox::warning(nullptr, QObject::tr("Restart Wulfwall"),
            QObject::tr("The update was installed. Open Wulfwall from the application menu to use the new version."));
        return 1;
    }
    return 0;
}
