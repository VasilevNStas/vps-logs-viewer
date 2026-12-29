// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

#pragma once

#include <QString>

#include <functional>

QString locateCoreExecutable(const QString &envCore,
                             const QString &appDir,
                             const std::function<QString(const QString &)> &findInPath);
QString findCoreExecutable();
