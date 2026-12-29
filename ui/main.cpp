// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

#include "CoreLocator.h"
#include "MainWindow.h"
#include "Version.h"

#include <QApplication>
#include <QCoreApplication>

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("vps-logs-viewer"));
    QCoreApplication::setApplicationVersion(uiVersion());
    QCoreApplication::setOrganizationName(QStringLiteral("vps-logs-viewer"));

    MainWindow window(findCoreExecutable());
    window.show();
    return app.exec();
}
