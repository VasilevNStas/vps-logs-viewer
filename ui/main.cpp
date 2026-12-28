// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

#include "MainWindow.h"

#include <QApplication>
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QStandardPaths>
#include <QStringList>

namespace {

bool isExecutableFile(const QString &path) {
    if (path.isEmpty()) {
        return false;
    }
    const QFileInfo info(path);
    return info.exists() && info.isFile() && info.isExecutable();
}

QString findCoreExecutable() {
    const QString fromEnv = qEnvironmentVariable("VPSLV_CORE");
    if (isExecutableFile(fromEnv)) {
        return QFileInfo(fromEnv).absoluteFilePath();
    }

#ifdef Q_OS_WIN
    const QString exeName = QStringLiteral("vpslv-core.exe");
#else
    const QString exeName = QStringLiteral("vpslv-core");
#endif

    const QDir appDir(QCoreApplication::applicationDirPath());
    const QStringList candidates{
        appDir.filePath(exeName),
        appDir.filePath(QStringLiteral("../bin/") + exeName),
        appDir.filePath(QStringLiteral("../../bin/") + exeName),
        appDir.filePath(QStringLiteral("../Resources/") + exeName),
        appDir.filePath(QStringLiteral("../Resources/bin/") + exeName),
    };
    for (const QString &candidate : candidates) {
        if (isExecutableFile(candidate)) {
            return QFileInfo(candidate).absoluteFilePath();
        }
    }

    return QStandardPaths::findExecutable(exeName);
}

} // namespace

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("vps-logs-viewer"));
    QCoreApplication::setApplicationVersion(QStringLiteral("0.1.0"));
    QCoreApplication::setOrganizationName(QStringLiteral("vps-logs-viewer"));

    MainWindow window(findCoreExecutable());
    window.show();
    return app.exec();
}
