// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

#include "CoreLocator.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QStandardPaths>
#include <QStringList>

namespace {

QString coreExecutableName() {
#ifdef Q_OS_WIN
    return QStringLiteral("vpslv-core.exe");
#else
    return QStringLiteral("vpslv-core");
#endif
}

bool isExecutableFile(const QString &path) {
    if (path.isEmpty()) {
        return false;
    }
    const QFileInfo info(path);
    return info.exists() && info.isFile() && info.isExecutable();
}

} // namespace

QString locateCoreExecutable(const QString &envCore,
                             const QString &appDir,
                             const std::function<QString(const QString &)> &findInPath) {
    if (isExecutableFile(envCore)) {
        return QFileInfo(envCore).absoluteFilePath();
    }

    const QString exeName = coreExecutableName();
    const QDir appDirPath(appDir);
    const QStringList candidates{
        appDirPath.filePath(exeName),
        appDirPath.filePath(QStringLiteral("../bin/") + exeName),
        appDirPath.filePath(QStringLiteral("../../bin/") + exeName),
        appDirPath.filePath(QStringLiteral("../Resources/") + exeName),
        appDirPath.filePath(QStringLiteral("../Resources/bin/") + exeName),
    };
    for (const QString &candidate : candidates) {
        if (isExecutableFile(candidate)) {
            return QFileInfo(candidate).absoluteFilePath();
        }
    }

    if (findInPath) {
        return findInPath(exeName);
    }
    return {};
}

QString findCoreExecutable() {
    return locateCoreExecutable(
        qEnvironmentVariable("VPSLV_CORE"),
        QCoreApplication::applicationDirPath(),
        [](const QString &name) { return QStandardPaths::findExecutable(name); });
}
