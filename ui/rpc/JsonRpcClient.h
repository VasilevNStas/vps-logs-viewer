// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

#pragma once

#include <QByteArray>
#include <QJsonObject>
#include <QJsonValue>
#include <QObject>
#include <QProcess>
#include <QString>

#include <functional>
#include <map>

class JsonRpcClient : public QObject {
    Q_OBJECT

public:
    using ResultCallback = std::function<void(const QJsonObject &result)>;
    using ErrorCallback = std::function<void(int code, const QString &message, const QJsonValue &data)>;

    explicit JsonRpcClient(QObject *parent = nullptr);
    ~JsonRpcClient() override;

    void start(const QString &corePath);
    void stop();
    bool isRunning() const;

    int request(const QString &method,
                const QJsonObject &params = {},
                ResultCallback onResult = {},
                ErrorCallback onError = {});

signals:
    void started();
    void stopped();
    void notification(const QString &method, const QJsonObject &params);
    void logMessage(const QString &message);
    void transportError(const QString &message);

private slots:
    void onStarted();
    void onFinished(int exitCode, QProcess::ExitStatus exitStatus);
    void onErrorOccurred(QProcess::ProcessError error);
    void onReadyReadStdout();
    void onReadyReadStderr();

private:
    struct PendingCall {
        ResultCallback onResult;
        ErrorCallback onError;
    };

    void handleLine(const QByteArray &line);
    void handleResponse(const QJsonObject &object);
    void failAllPending(int code, const QString &message);

    QProcess m_process;
    QByteArray m_stdoutBuffer;
    int m_nextId = 1;
    std::map<int, PendingCall> m_pending;
};
