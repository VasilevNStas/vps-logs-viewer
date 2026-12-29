// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

#include "CoreLocator.h"
#include "rpc/JsonRpcClient.h"

#include <QCoreApplication>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QJsonObject>
#include <QJsonValue>
#include <QStringList>
#include <QTemporaryDir>
#include <QTimer>
#include <QtTest>

namespace {

QString edgeCorePath() {
#ifdef Q_OS_WIN
    const QString name = QStringLiteral("vpslv-fake-rpc-edge.exe");
#else
    const QString name = QStringLiteral("vpslv-fake-rpc-edge");
#endif
    return QDir(QCoreApplication::applicationDirPath()).filePath(name);
}

QString coreName() {
#ifdef Q_OS_WIN
    return QStringLiteral("vpslv-core.exe");
#else
    return QStringLiteral("vpslv-core");
#endif
}

bool writeExecutable(const QString &path) {
    const QFileInfo info(path);
    if (!QDir().mkpath(info.absolutePath())) {
        return false;
    }
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return false;
    }
    file.write("#!/bin/sh\nexit 0\n");
    file.close();
#ifndef Q_OS_WIN
    return file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
#else
    return true;
#endif
}

bool startClient(JsonRpcClient &client, const QString &path, QString *error = nullptr) {
    bool done = false;
    bool started = false;
    QString startError;
    QEventLoop loop;
    QTimer timer;
    timer.setSingleShot(true);
    QObject::connect(&timer, &QTimer::timeout, &loop, [&] {
        if (!done) {
            done = true;
            startError = QStringLiteral("timeout waiting for core start");
            loop.quit();
        }
    });
    QObject::connect(&client, &JsonRpcClient::started, &loop, [&] {
        if (!done) {
            done = true;
            started = true;
            loop.quit();
        }
    });
    QObject::connect(&client, &JsonRpcClient::transportError, &loop, [&](const QString &message) {
        if (!done) {
            done = true;
            startError = message;
            loop.quit();
        }
    });
    timer.start(5000);
    client.start(path);
    if (!done) {
        loop.exec();
    }
    timer.stop();
    if (!started && error) {
        *error = startError;
    }
    return started;
}

struct RequestOutcome {
    bool resultCalled = false;
    QJsonObject result;
    bool errorCalled = false;
    int code = 0;
    QString message;
    QJsonValue data;
    bool timedOut = false;
};

RequestOutcome sendRequest(JsonRpcClient &client,
                           const QString &method,
                           const QJsonObject &params = {},
                           int timeoutMs = 5000) {
    RequestOutcome out;
    bool done = false;
    QEventLoop loop;
    QTimer timer;
    timer.setSingleShot(true);
    QObject::connect(&timer, &QTimer::timeout, &loop, [&] {
        if (!done) {
            done = true;
            out.timedOut = true;
            loop.quit();
        }
    });
    client.request(
        method,
        params,
        [&](const QJsonObject &result) {
            if (!done) {
                done = true;
                out.resultCalled = true;
                out.result = result;
                loop.quit();
            }
        },
        [&](int code, const QString &message, const QJsonValue &data) {
            if (!done) {
                done = true;
                out.errorCalled = true;
                out.code = code;
                out.message = message;
                out.data = data;
                loop.quit();
            }
        });
    if (!done) {
        timer.start(timeoutMs);
        loop.exec();
    }
    timer.stop();
    return out;
}

struct EnvGuard {
    QByteArray name;
    QByteArray old;
    bool wasSet;

    explicit EnvGuard(const char *n)
        : name(n)
        , old(qgetenv(n))
        , wasSet(qEnvironmentVariableIsSet(n)) {
    }

    ~EnvGuard() {
        if (wasSet) {
            qputenv(name.constData(), old);
        } else {
            qunsetenv(name.constData());
        }
    }
};

} // namespace

class RpcClientTest : public QObject {
    Q_OBJECT

private slots:
    void startFailureAndRequestWhileStopped();
    void splitAndMalformedResponses();
    void missingAndUnknownIds();
    void rpcErrorResponse();
    void notifications();
    void pendingFailsOnProcessExit();
    void pendingFailsOnStop();
    void coreLocatorPrefersEnvAndFallsBack();
    void coreLocatorNearbyCandidates();
    void coreLocatorPathFallbackAndWrapper();
};

void RpcClientTest::startFailureAndRequestWhileStopped() {
    QVERIFY2(QFileInfo::exists(edgeCorePath()), qPrintable(edgeCorePath()));

    QStringList transportErrors;
    JsonRpcClient client;
    QObject::connect(&client, &JsonRpcClient::transportError, [&](const QString &message) {
        transportErrors << message;
    });

    const QString missingPath = QDir(QCoreApplication::applicationDirPath())
                                    .filePath(QStringLiteral("missing-vpslv-core-for-test"));
    QString startError;
    QVERIFY(!startClient(client, missingPath, &startError));
    QVERIFY(!startError.isEmpty());
    QVERIFY(!client.isRunning());
    QVERIFY(!transportErrors.isEmpty());
    QVERIFY(transportErrors.first().contains(QStringLiteral("Ошибка процесса")));

    transportErrors.clear();
    client.start(QString());
    QCOMPARE(transportErrors.size(), 1);
    QVERIFY(transportErrors.first().contains(QStringLiteral("Не найден исполняемый файл")));
    QVERIFY(!client.isRunning());

    transportErrors.clear();
    const RequestOutcome out = sendRequest(client, QStringLiteral("version"));
    QVERIFY(!out.timedOut);
    QVERIFY2(out.errorCalled, "request to stopped core should fail");
    QVERIFY(!out.resultCalled);
    QCOMPARE(out.code, -32603);
    QCOMPARE(out.message, QStringLiteral("Ядро не запущено"));
    QCOMPARE(transportErrors.size(), 1);
    QVERIFY(transportErrors.first().contains(QStringLiteral("Не удалось отправить запрос ядру")));
}

void RpcClientTest::splitAndMalformedResponses() {
    QStringList transportErrors;
    JsonRpcClient client;
    QObject::connect(&client, &JsonRpcClient::transportError, [&](const QString &message) {
        transportErrors << message;
    });
    QString startError;
    QVERIFY2(startClient(client, edgeCorePath(), &startError), qPrintable(startError));

    const RequestOutcome split = sendRequest(client, QStringLiteral("split"));
    QVERIFY(!split.timedOut);
    QVERIFY(split.resultCalled);
    QVERIFY(!split.errorCalled);
    QCOMPARE(split.result.value(QStringLiteral("ok")).toBool(), true);
    QCOMPARE(split.result.value(QStringLiteral("method")).toString(), QStringLiteral("split"));
    QVERIFY(transportErrors.isEmpty());

    transportErrors.clear();
    const RequestOutcome garbage = sendRequest(client, QStringLiteral("garbage"));
    QVERIFY(!garbage.timedOut);
    QVERIFY(garbage.resultCalled);
    QVERIFY(!garbage.errorCalled);
    QCOMPARE(garbage.result.value(QStringLiteral("ok")).toBool(), true);
    QCOMPARE(transportErrors.size(), 1);
    QVERIFY(transportErrors.first().contains(QStringLiteral("Некорректный ответ ядра")));
    QVERIFY(transportErrors.first().contains(QStringLiteral("not-json")));
}

void RpcClientTest::missingAndUnknownIds() {
    QStringList transportErrors;
    JsonRpcClient client;
    QObject::connect(&client, &JsonRpcClient::transportError, [&](const QString &message) {
        transportErrors << message;
    });
    QString startError;
    QVERIFY2(startClient(client, edgeCorePath(), &startError), qPrintable(startError));

    const RequestOutcome missing = sendRequest(client, QStringLiteral("missing_id"));
    QVERIFY(!missing.timedOut);
    QVERIFY(missing.resultCalled);
    QVERIFY(!missing.errorCalled);
    QCOMPARE(missing.result.value(QStringLiteral("ok")).toBool(), true);
    QCOMPARE(transportErrors.size(), 1);
    QVERIFY(transportErrors.first().contains(QStringLiteral("Ответ ядра без id")));

    transportErrors.clear();
    const RequestOutcome wrong = sendRequest(client, QStringLiteral("wrong_id"));
    QVERIFY(!wrong.timedOut);
    QVERIFY(wrong.resultCalled);
    QVERIFY(!wrong.errorCalled);
    QCOMPARE(wrong.result.value(QStringLiteral("ok")).toBool(), true);
    QVERIFY(transportErrors.isEmpty());
}

void RpcClientTest::rpcErrorResponse() {
    QStringList transportErrors;
    JsonRpcClient client;
    QObject::connect(&client, &JsonRpcClient::transportError, [&](const QString &message) {
        transportErrors << message;
    });
    QString startError;
    QVERIFY2(startClient(client, edgeCorePath(), &startError), qPrintable(startError));

    const RequestOutcome out = sendRequest(client, QStringLiteral("rpc_error"));
    QVERIFY(!out.timedOut);
    QVERIFY(!out.resultCalled);
    QVERIFY(out.errorCalled);
    QCOMPARE(out.code, -32011);
    QCOMPARE(out.message, QStringLiteral("invalid params"));
    QVERIFY(out.data.isObject());
    QCOMPARE(out.data.toObject().value(QStringLiteral("field")).toString(), QStringLiteral("alias"));
    QVERIFY(transportErrors.isEmpty());
}

void RpcClientTest::notifications() {
    QStringList methods;
    QJsonObject notificationParams;
    JsonRpcClient client;
    QObject::connect(&client, &JsonRpcClient::notification, [&](const QString &method, const QJsonObject &params) {
        methods << method;
        notificationParams = params;
    });
    QString startError;
    QVERIFY2(startClient(client, edgeCorePath(), &startError), qPrintable(startError));

    const RequestOutcome out = sendRequest(client, QStringLiteral("notification"));
    QVERIFY(!out.timedOut);
    QVERIFY(out.resultCalled);
    QVERIFY(!out.errorCalled);
    QCOMPARE(out.result.value(QStringLiteral("ok")).toBool(), true);
    QCOMPARE(methods, QStringList{QStringLiteral("scan.progress")});
    QCOMPARE(notificationParams.value(QStringLiteral("scan_id")).toString(), QStringLiteral("scan-test"));
    QCOMPARE(notificationParams.value(QStringLiteral("percent")).toInt(), 42);
}

void RpcClientTest::pendingFailsOnProcessExit() {
    QStringList transportErrors;
    QJsonObject result;
    bool resultCalled = false;
    bool errorCalled = false;
    int errorCode = 0;
    QString errorMessage;
    JsonRpcClient client;
    QObject::connect(&client, &JsonRpcClient::transportError, [&](const QString &message) {
        transportErrors << message;
    });
    QString startError;
    QVERIFY2(startClient(client, edgeCorePath(), &startError), qPrintable(startError));

    client.request(
        QStringLiteral("exit"),
        {},
        [&](const QJsonObject &r) {
            resultCalled = true;
            result = r;
        },
        [&](int code, const QString &message, const QJsonValue &) {
            errorCalled = true;
            errorCode = code;
            errorMessage = message;
        });
    QTRY_VERIFY_WITH_TIMEOUT(errorCalled, 5000);
    QVERIFY(!resultCalled);
    QVERIFY(result.isEmpty());
    QCOMPARE(errorCode, -32000);
    QVERIFY(errorMessage.contains(QStringLiteral("код 7")));
    QTRY_VERIFY_WITH_TIMEOUT(!client.isRunning(), 5000);
    QVERIFY(!transportErrors.isEmpty());
    QVERIFY(transportErrors.last().contains(QStringLiteral("код 7")));
}

void RpcClientTest::pendingFailsOnStop() {
    bool resultCalled = false;
    bool errorCalled = false;
    int errorCode = 0;
    QString errorMessage;
    JsonRpcClient client;
    QString startError;
    QVERIFY2(startClient(client, edgeCorePath(), &startError), qPrintable(startError));

    client.request(
        QStringLiteral("hang"),
        {},
        [&](const QJsonObject &) { resultCalled = true; },
        [&](int code, const QString &message, const QJsonValue &) {
            errorCalled = true;
            errorCode = code;
            errorMessage = message;
        });
    client.stop();
    QTRY_VERIFY_WITH_TIMEOUT(errorCalled, 5000);
    QVERIFY(!resultCalled);
    QCOMPARE(errorCode, -32000);
    QVERIFY(errorMessage.contains(QStringLiteral("код 0")));
    QVERIFY(!client.isRunning());
}

void RpcClientTest::coreLocatorPrefersEnvAndFallsBack() {
    QTemporaryDir temp;
    QVERIFY(temp.isValid());
    const QDir root(temp.path());
    const QString envCore = root.filePath(QStringLiteral("env/") + coreName());
    const QString appDir = root.filePath(QStringLiteral("a/b/app"));
    QVERIFY(QDir().mkpath(appDir));
    const QString nearby = QDir(appDir).filePath(coreName());
    QVERIFY2(writeExecutable(envCore), qPrintable(envCore));
    QVERIFY2(writeExecutable(nearby), qPrintable(nearby));

    const QString result = locateCoreExecutable(envCore, appDir, [](const QString &name) {
        return QStringLiteral("/finder/") + name;
    });
    QCOMPARE(QFileInfo(result).canonicalFilePath(), QFileInfo(envCore).canonicalFilePath());

    const QString nonExec = root.filePath(QStringLiteral("not-executable.txt"));
    QFile file(nonExec);
    QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
    file.write("plain file\n");
    file.close();

    for (const QString &envValue : QStringList{QString(), root.filePath(QStringLiteral("missing")), nonExec}) {
        const QString fallback = locateCoreExecutable(envValue, appDir, [](const QString &name) {
            return QStringLiteral("/finder/") + name;
        });
        QCOMPARE(QFileInfo(fallback).canonicalFilePath(), QFileInfo(nearby).canonicalFilePath());
    }
}

void RpcClientTest::coreLocatorNearbyCandidates() {
    const QStringList candidates{
        coreName(),
        QStringLiteral("../bin/") + coreName(),
        QStringLiteral("../../bin/") + coreName(),
        QStringLiteral("../Resources/") + coreName(),
        QStringLiteral("../Resources/bin/") + coreName(),
    };
    for (const QString &relative : candidates) {
        QTemporaryDir temp;
        QVERIFY(temp.isValid());
        const QDir root(temp.path());
        const QString appDir = root.filePath(QStringLiteral("a/b/app"));
        QVERIFY(QDir().mkpath(appDir));
        const QString expected = QDir::cleanPath(QDir(appDir).filePath(relative));
        QVERIFY2(writeExecutable(expected), qPrintable(expected));

        QStringList finderCalls;
        const QString result = locateCoreExecutable(
            QString(),
            appDir,
            [&](const QString &name) {
                finderCalls << name;
                return QStringLiteral("/finder/") + name;
            });
        QVERIFY2(!result.isEmpty(), qPrintable(relative));
        QCOMPARE(QFileInfo(result).canonicalFilePath(), QFileInfo(expected).canonicalFilePath());
        QVERIFY2(finderCalls.isEmpty(), qPrintable(relative));
    }
}

void RpcClientTest::coreLocatorPathFallbackAndWrapper() {
    QTemporaryDir temp;
    QVERIFY(temp.isValid());
    const QDir root(temp.path());
    const QString appDir = root.filePath(QStringLiteral("a/b/empty-app"));
    QVERIFY(QDir().mkpath(appDir));

    QStringList requestedNames;
    const QString fromPath = root.filePath(QStringLiteral("path-bin/") + coreName());
    const QString result = locateCoreExecutable(
        QString(),
        appDir,
        [&](const QString &name) {
            requestedNames << name;
            return fromPath;
        });
    QCOMPARE(result, fromPath);
    QCOMPARE(requestedNames, QStringList{coreName()});

    requestedNames.clear();
    const QString missing = locateCoreExecutable(
        QString(),
        appDir,
        [&](const QString &name) {
            requestedNames << name;
            return QString();
        });
    QVERIFY(missing.isEmpty());
    QCOMPARE(requestedNames, QStringList{coreName()});

    const QString envCore = root.filePath(QStringLiteral("env/") + coreName());
    QVERIFY2(writeExecutable(envCore), qPrintable(envCore));
    EnvGuard guard("VPSLV_CORE");
    qputenv("VPSLV_CORE", envCore.toUtf8());
    QCOMPARE(QFileInfo(findCoreExecutable()).canonicalFilePath(), QFileInfo(envCore).canonicalFilePath());
}

QTEST_GUILESS_MAIN(RpcClientTest)
#include "tst_rpc.moc"
