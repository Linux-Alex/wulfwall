// Wulfwall — command line frontend entry point.
// SPDX-License-Identifier: MIT
#include "CliRunner.h"

#include "core/Logging.h"

#include <QCoreApplication>

int main(int argc, char *argv[])
{
    QCoreApplication application(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("wulfwall"));
    QCoreApplication::setApplicationVersion(QStringLiteral(WULFWALL_VERSION));
    QCoreApplication::setOrganizationName(QStringLiteral("Wulfwall"));

    ww::core::installLogging();

    ww::cli::CliRunner runner;
    return runner.run();
}
