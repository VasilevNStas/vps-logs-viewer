// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

// A minimal vpslv-core stand-in for Qt UI tests. It speaks the same NDJSON
// JSON-RPC subset as the real core but never touches SSH or the filesystem.

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QString>
#include <QStringList>

#include <iostream>
#include <map>
#include <string>

namespace {

void sendJson(const QJsonObject &object) {
    const QByteArray line = QJsonDocument(object).toJson(QJsonDocument::Compact);
    std::cout << line.constData() << '\n' << std::flush;
}

void sendResult(const QJsonValue &id, const QJsonObject &result) {
    QJsonObject response;
    response.insert(QStringLiteral("jsonrpc"), QStringLiteral("2.0"));
    response.insert(QStringLiteral("id"), id);
    response.insert(QStringLiteral("result"), result);
    sendJson(response);
}

void sendError(const QJsonValue &id, int code, const QString &message) {
    QJsonObject error;
    error.insert(QStringLiteral("code"), code);
    error.insert(QStringLiteral("message"), message);

    QJsonObject response;
    response.insert(QStringLiteral("jsonrpc"), QStringLiteral("2.0"));
    response.insert(QStringLiteral("id"), id);
    response.insert(QStringLiteral("error"), error);
    sendJson(response);
}

void sendNotification(const QString &method, const QJsonObject &params) {
    QJsonObject notification;
    notification.insert(QStringLiteral("jsonrpc"), QStringLiteral("2.0"));
    notification.insert(QStringLiteral("method"), method);
    notification.insert(QStringLiteral("params"), params);
    sendJson(notification);
}

QJsonObject makeSnapshot(const QString &target, bool redact, const QString &snapshotId) {
    const QString title = redact ? QStringLiteral("Updates on <ip>") : QStringLiteral("Updates on 203.0.113.9");
    const QString evidence = redact ? QStringLiteral("from <ip>") : QStringLiteral("from 203.0.113.9");

    QJsonObject finding1{
        {QStringLiteral("rule_id"), QStringLiteral("security_updates_pending")},
        {QStringLiteral("severity"), QStringLiteral("medium")},
        {QStringLiteral("category"), QStringLiteral("updates")},
        {QStringLiteral("title"), title},
        {QStringLiteral("summary"), QStringLiteral("Security updates are pending.")},
        {QStringLiteral("recommendation"), QStringLiteral("Install updates.")},
        {QStringLiteral("evidence"), QJsonArray{evidence}},
    };
    QJsonObject finding2{
        {QStringLiteral("rule_id"), QStringLiteral("auth_log_unreadable")},
        {QStringLiteral("severity"), QStringLiteral("low")},
        {QStringLiteral("category"), QStringLiteral("logs")},
        {QStringLiteral("title"), QStringLiteral("Auth log is unreadable")},
        {QStringLiteral("summary"), QStringLiteral("Journal is not readable without root.")},
        {QStringLiteral("recommendation"), QStringLiteral("Add user to systemd-journal.")},
    };

    QJsonObject summary{
        {QStringLiteral("status"), QStringLiteral("attention")},
        {QStringLiteral("counts"),
         QJsonObject{
             {QStringLiteral("critical"), 0},
             {QStringLiteral("high"), 0},
             {QStringLiteral("medium"), 1},
             {QStringLiteral("low"), 1},
             {QStringLiteral("info"), 0},
         }},
        {QStringLiteral("events"), 0},
    };

    return QJsonObject{
        {QStringLiteral("schema_version"), QStringLiteral("0.1")},
        {QStringLiteral("id"), snapshotId},
        {QStringLiteral("server"), target},
        {QStringLiteral("partial"), false},
        {QStringLiteral("system"),
         QJsonObject{
             {QStringLiteral("os"), QStringLiteral("Fake Linux 1.0")},
             {QStringLiteral("os_id"), QStringLiteral("fake")},
             {QStringLiteral("kernel"), QStringLiteral("6.0.0-fake")},
         }},
        {QStringLiteral("facts"), QJsonObject{}},
        {QStringLiteral("events"), QJsonArray{}},
        {QStringLiteral("findings"), QJsonArray{finding1, finding2}},
        {QStringLiteral("summary"), summary},
    };
}

struct FakeServer {
    qint64 id;
    QString name;
    QString alias;
};

QJsonObject serverJson(const FakeServer &server) {
    return QJsonObject{
        {QStringLiteral("id"), static_cast<double>(server.id)},
        {QStringLiteral("name"), server.name},
        {QStringLiteral("alias"), server.alias},
    };
}

} // namespace

int main() {
    bool haveSnapshot = false;
    QJsonObject snapshot;
    QString snapshotId;

    qint64 nextServerId = 1;
    std::map<qint64, FakeServer> servers;
    std::map<QString, qint64> aliasToId;
    auto addServer = [&](const QString &name, const QString &alias) {
        auto existing = aliasToId.find(alias);
        if (existing != aliasToId.end()) {
            servers[existing->second].name = name.isEmpty() ? alias : name;
            return servers[existing->second];
        }
        const FakeServer server{nextServerId++, name.isEmpty() ? alias : name, alias};
        aliasToId[alias] = server.id;
        servers[server.id] = server;
        return server;
    };
    addServer(QStringLiteral("Saved VPS"), QStringLiteral("saved-vds"));

    std::string rawLine;
    while (std::getline(std::cin, rawLine)) {
        const QByteArray line = QByteArray::fromStdString(rawLine).trimmed();
        if (line.isEmpty()) {
            continue;
        }

        QJsonParseError parseError{};
        const QJsonDocument document = QJsonDocument::fromJson(line, &parseError);
        if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
            sendError(QJsonValue(), -32700, QStringLiteral("parse error"));
            continue;
        }

        const QJsonObject request = document.object();
        const QString method = request.value(QStringLiteral("method")).toString();
        const bool hasId = request.contains(QStringLiteral("id"));
        const QJsonValue id = request.value(QStringLiteral("id"));
        const QJsonObject params = request.value(QStringLiteral("params")).toObject();

        auto replyResult = [&](const QJsonObject &result) {
            if (hasId) {
                sendResult(id, result);
            }
        };
        auto replyError = [&](int code, const QString &message) {
            if (hasId) {
                sendError(id, code, message);
            }
        };

        if (method == QStringLiteral("handshake")) {
            replyResult(QJsonObject{
                {QStringLiteral("protocol"), QStringLiteral("0.1")},
                {QStringLiteral("core_version"), QStringLiteral("fake-1.0")},
                {QStringLiteral("schema_version"), QStringLiteral("0.1")},
                {QStringLiteral("capabilities"),
                 QJsonObject{
                     {QStringLiteral("scan"), true},
                     {QStringLiteral("redaction"), true},
                     {QStringLiteral("llm"), false},
                     {QStringLiteral("persistence"), true},
                 }},
                {QStringLiteral("methods"),
                 QJsonArray{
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
                 }},
            });
        } else if (method == QStringLiteral("version")) {
            replyResult(QJsonObject{
                {QStringLiteral("core_version"), QStringLiteral("fake-1.0")},
                {QStringLiteral("protocol"), QStringLiteral("0.1")},
                {QStringLiteral("schema_version"), QStringLiteral("0.1")},
            });
        } else if (method == QStringLiteral("rules.list")) {
            replyResult(QJsonObject{{QStringLiteral("rules"), QJsonArray{}}});
        } else if (method == QStringLiteral("server.list")) {
            QJsonArray list;
            for (const auto &[id, server] : servers) {
                Q_UNUSED(id);
                list.append(serverJson(server));
            }
            replyResult(QJsonObject{{QStringLiteral("servers"), list}});
        } else if (method == QStringLiteral("server.add")) {
            const QString alias = params.value(QStringLiteral("alias")).toString().trimmed();
            const QString name = params.value(QStringLiteral("name")).toString().trimmed();
            if (alias.isEmpty() || alias.contains(QLatin1Char(' '))) {
                replyError(-32011, QStringLiteral("invalid SSH target/alias"));
                continue;
            }
            replyResult(serverJson(addServer(name, alias)));
        } else if (method == QStringLiteral("server.remove")) {
            const qint64 id = static_cast<qint64>(params.value(QStringLiteral("id")).toDouble());
            auto it = servers.find(id);
            if (it == servers.end()) {
                replyError(-32010, QStringLiteral("server profile not found"));
                continue;
            }
            aliasToId.erase(it->second.alias);
            servers.erase(it);
            replyResult(QJsonObject{{QStringLiteral("removed"), true}});
        } else if (method == QStringLiteral("scan.start")) {
            QString target = params.value(QStringLiteral("target")).toString();
            const qint64 serverId = static_cast<qint64>(params.value(QStringLiteral("server_id")).toDouble());
            if (serverId > 0) {
                auto it = servers.find(serverId);
                if (it == servers.end()) {
                    replyError(-32010, QStringLiteral("server profile not found"));
                    continue;
                }
                target = it->second.alias;
            }
            if (target == QStringLiteral("denied-vds")) {
                replyError(-32001, QStringLiteral("Permission denied (publickey)."));
                continue;
            }
            const QString scanId = QStringLiteral("scan-1");
            snapshotId = QStringLiteral("fake-snap-1");
            snapshot = makeSnapshot(target, params.value(QStringLiteral("redact")).toBool(), snapshotId);
            haveSnapshot = true;

            replyResult(QJsonObject{
                {QStringLiteral("scan_id"), scanId},
                {QStringLiteral("status"), QStringLiteral("running")},
            });
            sendNotification(
                QStringLiteral("scan.progress"),
                QJsonObject{
                    {QStringLiteral("scan_id"), scanId},
                    {QStringLiteral("probe"), QStringLiteral("system")},
                    {QStringLiteral("status"), QStringLiteral("done")},
                    {QStringLiteral("done"), 1},
                    {QStringLiteral("total"), 12},
                    {QStringLiteral("percent"), 8},
                });
            sendNotification(
                QStringLiteral("scan.finished"),
                QJsonObject{
                    {QStringLiteral("scan_id"), scanId},
                    {QStringLiteral("snapshot_id"), snapshotId},
                    {QStringLiteral("summary"), snapshot.value(QStringLiteral("summary"))},
                });
        } else if (method == QStringLiteral("snapshot.list")) {
            QJsonArray list;
            if (haveSnapshot) {
                const QString filter = params.value(QStringLiteral("server")).toString();
                const qint64 serverId = static_cast<qint64>(params.value(QStringLiteral("server_id")).toDouble());
                QString resolvedFilter = filter;
                if (serverId > 0) {
                    auto it = servers.find(serverId);
                    if (it == servers.end()) {
                        replyError(-32010, QStringLiteral("server profile not found"));
                        continue;
                    }
                    resolvedFilter = it->second.alias;
                }
                if (resolvedFilter.isEmpty() || snapshot.value(QStringLiteral("server")).toString() == resolvedFilter) {
                    const QJsonObject summary = snapshot.value(QStringLiteral("summary")).toObject();
                    list.append(QJsonObject{
                        {QStringLiteral("id"), snapshotId},
                        {QStringLiteral("server"), snapshot.value(QStringLiteral("server"))},
                        {QStringLiteral("collected_at"), QStringLiteral("2026-12-28T11:00:00Z")},
                        {QStringLiteral("status"), summary.value(QStringLiteral("status"))},
                        {QStringLiteral("partial"), false},
                        {QStringLiteral("duration_ms"), 12},
                        {QStringLiteral("findings_count"), snapshot.value(QStringLiteral("findings")).toArray().size()},
                    });
                }
            }
            replyResult(QJsonObject{{QStringLiteral("snapshots"), list}});
        } else if (method == QStringLiteral("snapshot.get")) {
            const QString requested = params.value(QStringLiteral("snapshot_id")).toString();
            if (!haveSnapshot || requested != snapshotId) {
                replyError(-32012, QStringLiteral("snapshot not found"));
                continue;
            }
            replyResult(QJsonObject{{QStringLiteral("snapshot"), snapshot}});
        } else if (method == QStringLiteral("finding.list")) {
            const QString requested = params.value(QStringLiteral("snapshot_id")).toString();
            if (!haveSnapshot || requested != snapshotId) {
                replyError(-32012, QStringLiteral("snapshot not found"));
                continue;
            }
            replyResult(QJsonObject{
                {QStringLiteral("findings"), snapshot.value(QStringLiteral("findings"))},
                {QStringLiteral("summary"), snapshot.value(QStringLiteral("summary"))},
            });
        } else if (method == QStringLiteral("scan.cancel")) {
            replyResult(QJsonObject{
                {QStringLiteral("scan_id"), params.value(QStringLiteral("scan_id")).toString()},
                {QStringLiteral("status"), QStringLiteral("cancelling")},
            });
        } else {
            replyError(-32601, QStringLiteral("method not found: ") + method);
        }
    }
    return 0;
}
