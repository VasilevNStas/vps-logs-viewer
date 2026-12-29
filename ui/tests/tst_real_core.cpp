// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

#include "rpc/JsonRpcClient.h"

#include <QEventLoop>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonObject>
#include <QJsonValue>
#include <QList>
#include <QStringList>
#include <QTemporaryDir>
#include <QTimer>
#include <QtTest>

namespace {

constexpr int kTimeoutMs = 20000;

struct StartResult {
    bool started = false;
    bool timedOut = false;
    QString transportError;
};

StartResult waitForStart(JsonRpcClient &client, const QString &corePath) {
    StartResult result;
    QEventLoop loop;
    QTimer timer;
    bool done = false;
    timer.setSingleShot(true);

    auto finish = [&] {
        done = true;
        loop.quit();
    };
    QObject::connect(&client, &JsonRpcClient::started, &loop, [&] {
        result.started = true;
        finish();
    });
    QObject::connect(&client, &JsonRpcClient::transportError, &loop, [&](const QString &message) {
        result.transportError = message;
        finish();
    });
    QObject::connect(&timer, &QTimer::timeout, &loop, [&] {
        result.timedOut = true;
        finish();
    });

    timer.start(kTimeoutMs);
    client.start(corePath);
    if (!done) {
        loop.exec();
    }
    timer.stop();
    return result;
}

struct RpcReply {
    QJsonObject result;
    int errorCode = 0;
    QString errorMessage;
    QString transportError;
    bool timedOut = false;
};

RpcReply call(JsonRpcClient &client, const QString &method, const QJsonObject &params = {}) {
    RpcReply reply;
    QEventLoop loop;
    QTimer timer;
    bool done = false;
    timer.setSingleShot(true);

    auto finish = [&] {
        done = true;
        loop.quit();
    };
    QObject::connect(&client, &JsonRpcClient::transportError, &loop, [&](const QString &message) {
        reply.transportError = message;
        finish();
    });
    QObject::connect(&timer, &QTimer::timeout, &loop, [&] {
        reply.timedOut = true;
        finish();
    });

    timer.start(kTimeoutMs);
    client.request(
        method,
        params,
        [&](const QJsonObject &result) {
            reply.result = result;
            finish();
        },
        [&](int code, const QString &message, const QJsonValue &) {
            reply.errorCode = code;
            reply.errorMessage = message;
            finish();
        });
    if (!done) {
        loop.exec();
    }
    timer.stop();
    return reply;
}

QString replyFailure(const QString &method, const RpcReply &reply) {
    if (reply.timedOut) {
        return QStringLiteral("%1: timed out after %2 ms").arg(method).arg(kTimeoutMs);
    }
    if (!reply.transportError.isEmpty()) {
        return QStringLiteral("%1: transport error: %2").arg(method, reply.transportError);
    }
    if (reply.errorCode != 0) {
        return QStringLiteral("%1: %2 (code %3)").arg(method, reply.errorMessage).arg(reply.errorCode);
    }
    return {};
}

QList<qint64> serverIds(const QJsonArray &servers) {
    QList<qint64> ids;
    for (const QJsonValue &value : servers) {
        ids.append(static_cast<qint64>(value.toObject().value(QStringLiteral("id")).toDouble()));
    }
    return ids;
}

} // namespace

class RealCoreTest : public QObject {
    Q_OBJECT

private slots:
    void contract();
};

void RealCoreTest::contract() {
    const QString corePath = qEnvironmentVariable("VPSLV_CORE").trimmed();
    if (corePath.isEmpty()) {
        QSKIP("VPSLV_CORE is not set; skipping real-core contract test");
    }

    const QFileInfo coreInfo(corePath);
    QVERIFY2(coreInfo.exists() && coreInfo.isFile(),
             qPrintable(QStringLiteral("VPSLV_CORE is not a file: %1").arg(corePath)));

    QTemporaryDir tempDir;
    QVERIFY2(tempDir.isValid(), "failed to create a temporary directory");
    const QString dbPath = tempDir.filePath(QStringLiteral("contract.db"));
    qputenv("VPSLV_DB", dbPath.toUtf8());

    JsonRpcClient client;
    const StartResult start = waitForStart(client, corePath);
    QVERIFY2(!start.timedOut, "timed out waiting for vpslv-core rpc to start");
    QVERIFY2(start.transportError.isEmpty(), qPrintable(start.transportError));
    QVERIFY2(start.started, "vpslv-core rpc did not start");

    const QJsonObject handshakeParams{
        {QStringLiteral("protocol"), QStringLiteral("0.1")},
        {QStringLiteral("client"), QStringLiteral("tst_real_core")},
        {QStringLiteral("client_version"), QStringLiteral("0.1")},
    };
    const RpcReply handshake = call(client, QStringLiteral("handshake"), handshakeParams);
    QString     failure = replyFailure(QStringLiteral("handshake"), handshake);
    QVERIFY2(failure.isEmpty(), qPrintable(failure));
    QVERIFY2(QFileInfo::exists(dbPath), "vpslv-core did not use the temporary VPSLV_DB");
    QCOMPARE(handshake.result.value(QStringLiteral("protocol")).toString(), QStringLiteral("0.1"));
    QCOMPARE(handshake.result.value(QStringLiteral("schema_version")).toString(), QStringLiteral("0.1"));
    const QString coreVersion = handshake.result.value(QStringLiteral("core_version")).toString();
    QVERIFY2(!coreVersion.isEmpty(), "handshake returned an empty core_version");

    const QJsonObject capabilities = handshake.result.value(QStringLiteral("capabilities")).toObject();
    QVERIFY(capabilities.value(QStringLiteral("scan")).toBool());
    QVERIFY(capabilities.value(QStringLiteral("redaction")).toBool());
    QVERIFY(capabilities.value(QStringLiteral("persistence")).toBool());
    QVERIFY(capabilities.value(QStringLiteral("diff")).toBool());
    QVERIFY(capabilities.contains(QStringLiteral("llm")));
    QVERIFY(!capabilities.value(QStringLiteral("llm")).toBool());

    QStringList methods;
    for (const QJsonValue &value : handshake.result.value(QStringLiteral("methods")).toArray()) {
        methods.append(value.toString());
    }
    const QStringList requiredMethods{
        QStringLiteral("handshake"),
        QStringLiteral("version"),
        QStringLiteral("rules.list"),
        QStringLiteral("server.list"),
        QStringLiteral("server.add"),
        QStringLiteral("server.remove"),
        QStringLiteral("scan.start"),
        QStringLiteral("scan.cancel"),
        QStringLiteral("snapshot.list"),
        QStringLiteral("snapshot.get"),
        QStringLiteral("finding.list"),
        QStringLiteral("diff.get"),
    };
    for (const QString &method : requiredMethods) {
        QVERIFY2(methods.contains(method),
                 qPrintable(QStringLiteral("handshake.methods is missing %1").arg(method)));
    }

    const RpcReply version = call(client, QStringLiteral("version"));
    failure = replyFailure(QStringLiteral("version"), version);
    QVERIFY2(failure.isEmpty(), qPrintable(failure));
    QCOMPARE(version.result.value(QStringLiteral("core_version")).toString(), coreVersion);
    QCOMPARE(version.result.value(QStringLiteral("protocol")).toString(), QStringLiteral("0.1"));
    QCOMPARE(version.result.value(QStringLiteral("schema_version")).toString(), QStringLiteral("0.1"));

    const RpcReply rulesReply = call(client, QStringLiteral("rules.list"));
    failure = replyFailure(QStringLiteral("rules.list"), rulesReply);
    QVERIFY2(failure.isEmpty(), qPrintable(failure));
    const QJsonArray rules = rulesReply.result.value(QStringLiteral("rules")).toArray();
    QVERIFY2(!rules.isEmpty(), "rules.list returned no rules");
    bool sawRootLoginRule = false;
    for (const QJsonValue &value : rules) {
        const QJsonObject rule = value.toObject();
        QVERIFY2(!rule.value(QStringLiteral("id")).toString().isEmpty(), "rule is missing id");
        QVERIFY2(!rule.value(QStringLiteral("severity")).toString().isEmpty(),
                 qPrintable(QStringLiteral("rule %1 is missing severity")
                                .arg(rule.value(QStringLiteral("id")).toString())));
        QVERIFY2(!rule.value(QStringLiteral("title")).toString().isEmpty(),
                 qPrintable(QStringLiteral("rule %1 is missing title")
                                .arg(rule.value(QStringLiteral("id")).toString())));
        if (rule.value(QStringLiteral("id")).toString() == QStringLiteral("ssh_root_login_enabled")) {
            sawRootLoginRule = true;
        }
    }
    QVERIFY2(sawRootLoginRule, "rules.list is missing ssh_root_login_enabled");

    const RpcReply initialList = call(client, QStringLiteral("server.list"));
    failure = replyFailure(QStringLiteral("server.list"), initialList);
    QVERIFY2(failure.isEmpty(), qPrintable(failure));
    QCOMPARE(initialList.result.value(QStringLiteral("servers")).toArray().size(), 0);

    const QJsonObject addParams{
        {QStringLiteral("name"), QStringLiteral("Contract VPS")},
        {QStringLiteral("alias"), QStringLiteral("contract-vds")},
    };
    const RpcReply added = call(client, QStringLiteral("server.add"), addParams);
    failure = replyFailure(QStringLiteral("server.add"), added);
    QVERIFY2(failure.isEmpty(), qPrintable(failure));
    const qint64 serverId = static_cast<qint64>(added.result.value(QStringLiteral("id")).toDouble());
    QVERIFY2(serverId > 0, "server.add returned a non-positive id");
    QCOMPARE(added.result.value(QStringLiteral("name")).toString(), QStringLiteral("Contract VPS"));
    QCOMPARE(added.result.value(QStringLiteral("alias")).toString(), QStringLiteral("contract-vds"));

    const RpcReply listAfterAdd = call(client, QStringLiteral("server.list"));
    failure = replyFailure(QStringLiteral("server.list"), listAfterAdd);
    QVERIFY2(failure.isEmpty(), qPrintable(failure));
    const QJsonArray serversAfterAdd = listAfterAdd.result.value(QStringLiteral("servers")).toArray();
    QCOMPARE(serverIds(serversAfterAdd), QList<qint64>{serverId});
    QCOMPARE(serversAfterAdd.at(0).toObject().value(QStringLiteral("name")).toString(),
             QStringLiteral("Contract VPS"));
    QCOMPARE(serversAfterAdd.at(0).toObject().value(QStringLiteral("alias")).toString(),
             QStringLiteral("contract-vds"));

    const QJsonObject renameParams{
        {QStringLiteral("name"), QStringLiteral("Renamed VPS")},
        {QStringLiteral("alias"), QStringLiteral("contract-vds")},
    };
    const RpcReply renamed = call(client, QStringLiteral("server.add"), renameParams);
    failure = replyFailure(QStringLiteral("server.add"), renamed);
    QVERIFY2(failure.isEmpty(), qPrintable(failure));
    QCOMPARE(static_cast<qint64>(renamed.result.value(QStringLiteral("id")).toDouble()), serverId);
    QCOMPARE(renamed.result.value(QStringLiteral("name")).toString(), QStringLiteral("Renamed VPS"));
    QCOMPARE(renamed.result.value(QStringLiteral("alias")).toString(), QStringLiteral("contract-vds"));

    const RpcReply listAfterRename = call(client, QStringLiteral("server.list"));
    failure = replyFailure(QStringLiteral("server.list"), listAfterRename);
    QVERIFY2(failure.isEmpty(), qPrintable(failure));
    const QJsonArray serversAfterRename = listAfterRename.result.value(QStringLiteral("servers")).toArray();
    QCOMPARE(serverIds(serversAfterRename), QList<qint64>{serverId});
    QCOMPARE(serversAfterRename.at(0).toObject().value(QStringLiteral("name")).toString(),
             QStringLiteral("Renamed VPS"));

    const RpcReply removed = call(client, QStringLiteral("server.remove"),
                                   QJsonObject{{QStringLiteral("id"), QJsonValue(serverId)}});
    failure = replyFailure(QStringLiteral("server.remove"), removed);
    QVERIFY2(failure.isEmpty(), qPrintable(failure));
    QCOMPARE(removed.result.value(QStringLiteral("removed")).toBool(), true);

    const RpcReply listAfterRemove = call(client, QStringLiteral("server.list"));
    failure = replyFailure(QStringLiteral("server.list"), listAfterRemove);
    QVERIFY2(failure.isEmpty(), qPrintable(failure));
    QCOMPARE(listAfterRemove.result.value(QStringLiteral("servers")).toArray().size(), 0);

    client.stop();
    QVERIFY(!client.isRunning());
}

QTEST_GUILESS_MAIN(RealCoreTest)
#include "tst_real_core.moc"
