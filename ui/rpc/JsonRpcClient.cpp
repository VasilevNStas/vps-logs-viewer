// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

#include "JsonRpcClient.h"

#include <QJsonDocument>
#include <QJsonParseError>
#include <QStringList>

namespace {

QJsonObject parseObject(const QJsonValue &value) {
    return value.isObject() ? value.toObject() : QJsonObject{};
}

} // namespace

JsonRpcClient::JsonRpcClient(QObject *parent)
    : QObject(parent) {
    connect(&m_process, &QProcess::started, this, &JsonRpcClient::onStarted);
    connect(&m_process, &QProcess::finished, this, &JsonRpcClient::onFinished);
    connect(&m_process, &QProcess::errorOccurred, this, &JsonRpcClient::onErrorOccurred);
    connect(&m_process, &QProcess::readyReadStandardOutput, this, &JsonRpcClient::onReadyReadStdout);
    connect(&m_process, &QProcess::readyReadStandardError, this, &JsonRpcClient::onReadyReadStderr);
}

JsonRpcClient::~JsonRpcClient() {
    m_process.disconnect();
    stop();
}

void JsonRpcClient::start(const QString &corePath) {
    if (m_process.state() != QProcess::NotRunning) {
        stop();
    }
    m_stdoutBuffer.clear();
    m_pending.clear();

    if (corePath.isEmpty()) {
        emit transportError(QStringLiteral("Не найден исполняемый файл vpslv-core. Соберите ядро или задайте переменную окружения VPSLV_CORE."));
        return;
    }

    m_process.setProgram(corePath);
    m_process.setArguments({QStringLiteral("rpc")});
    m_process.setProcessChannelMode(QProcess::SeparateChannels);
    m_process.start();
}

void JsonRpcClient::stop() {
    if (m_process.state() == QProcess::NotRunning) {
        return;
    }
    // EOF on stdin makes the core cancel active scans and exit cleanly.
    m_process.closeWriteChannel();
    if (!m_process.waitForFinished(1500)) {
        m_process.terminate();
        if (!m_process.waitForFinished(1000)) {
            m_process.kill();
            m_process.waitForFinished(500);
        }
    }
}

bool JsonRpcClient::isRunning() const {
    return m_process.state() == QProcess::Running;
}

int JsonRpcClient::request(const QString &method,
                           const QJsonObject &params,
                           ResultCallback onResult,
                           ErrorCallback onError) {
    const int id = m_nextId++;

    QJsonObject message;
    message.insert(QStringLiteral("jsonrpc"), QStringLiteral("2.0"));
    message.insert(QStringLiteral("id"), id);
    message.insert(QStringLiteral("method"), method);
    message.insert(QStringLiteral("params"), params);

    PendingCall call{std::move(onResult), std::move(onError)};
    m_pending.emplace(id, std::move(call));

    QByteArray line = QJsonDocument(message).toJson(QJsonDocument::Compact);
    line.append('\n');

    if (m_process.state() != QProcess::Running || m_process.write(line) == -1) {
        auto it = m_pending.find(id);
        if (it != m_pending.end()) {
            ErrorCallback callback = std::move(it->second.onError);
            m_pending.erase(it);
            if (callback) {
                callback(-32603, QStringLiteral("Ядро не запущено"), QJsonValue());
            }
        }
        emit transportError(QStringLiteral("Не удалось отправить запрос ядру: процесс не запущен."));
        return id;
    }

    return id;
}

void JsonRpcClient::onStarted() {
    emit started();
}

void JsonRpcClient::onFinished(int exitCode, QProcess::ExitStatus exitStatus) {
    m_stdoutBuffer.append(m_process.readAllStandardOutput());
    const QByteArray rest = m_stdoutBuffer.trimmed();
    m_stdoutBuffer.clear();
    if (!rest.isEmpty()) {
        handleLine(rest);
    }

    const QString message = exitStatus == QProcess::CrashExit
                                ? QStringLiteral("Ядро vpslv-core аварийно завершилось.")
                                : QStringLiteral("Ядро vpslv-core завершило работу (код %1).").arg(exitCode);
    failAllPending(-32000, message);
    emit stopped();
    emit transportError(message);
}

void JsonRpcClient::onErrorOccurred(QProcess::ProcessError error) {
    if (error == QProcess::Crashed) {
        return; // handled by onFinished
    }
    const QString message = QStringLiteral("Ошибка процесса vpslv-core: %1").arg(m_process.errorString());
    if (error == QProcess::FailedToStart) {
        failAllPending(-32000, message);
    }
    emit transportError(message);
}

void JsonRpcClient::onReadyReadStdout() {
    m_stdoutBuffer.append(m_process.readAllStandardOutput());
    while (true) {
        const int newline = m_stdoutBuffer.indexOf('\n');
        if (newline < 0) {
            break;
        }
        const QByteArray line = m_stdoutBuffer.left(newline).trimmed();
        m_stdoutBuffer.remove(0, newline + 1);
        if (!line.isEmpty()) {
            handleLine(line);
        }
    }
}

void JsonRpcClient::onReadyReadStderr() {
    const QString text = QString::fromUtf8(m_process.readAllStandardError());
    const QStringList lines = text.split('\n', Qt::SkipEmptyParts);
    for (const QString &line : lines) {
        const QString trimmed = line.trimmed();
        if (!trimmed.isEmpty()) {
            emit logMessage(trimmed);
        }
    }
}

void JsonRpcClient::handleLine(const QByteArray &line) {
    QJsonParseError parseError{};
    const QJsonDocument document = QJsonDocument::fromJson(line, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        emit transportError(QStringLiteral("Некорректный ответ ядра: %1")
                                .arg(QString::fromUtf8(line.left(200))));
        return;
    }

    const QJsonObject object = document.object();
    const QString method = object.value(QStringLiteral("method")).toString();
    if (!method.isEmpty()) {
        emit notification(method, parseObject(object.value(QStringLiteral("params"))));
        return;
    }
    handleResponse(object);
}

void JsonRpcClient::handleResponse(const QJsonObject &object) {
    if (!object.contains(QStringLiteral("id"))) {
        emit transportError(QStringLiteral("Ответ ядра без id."));
        return;
    }
    const int id = object.value(QStringLiteral("id")).toInt(-1);
    auto it = m_pending.find(id);
    if (it == m_pending.end()) {
        return;
    }

    PendingCall call = std::move(it->second);
    m_pending.erase(it);

    if (object.contains(QStringLiteral("error"))) {
        const QJsonObject error = parseObject(object.value(QStringLiteral("error")));
        const int code = error.value(QStringLiteral("code")).toInt(-32603);
        const QString message = error.value(QStringLiteral("message")).toString();
        const QJsonValue data = error.value(QStringLiteral("data"));
        if (call.onError) {
            call.onError(code, message, data);
        }
        return;
    }

    if (call.onResult) {
        call.onResult(parseObject(object.value(QStringLiteral("result"))));
    }
}

void JsonRpcClient::failAllPending(int code, const QString &message) {
    std::map<int, PendingCall> pending = std::move(m_pending);
    m_pending.clear();
    for (auto &[id, call] : pending) {
        Q_UNUSED(id);
        if (call.onError) {
            call.onError(code, message, QJsonValue());
        }
    }
}
