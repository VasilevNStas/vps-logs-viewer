// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

// A minimal vpslv-core stand-in for Qt UI tests. It speaks the same NDJSON
// JSON-RPC subset as the real core but never touches SSH or the filesystem.

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QMap>
#include <QString>
#include <QStringList>

#include <algorithm>
#include <iostream>
#include <map>
#include <string>
#include <vector>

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

QJsonObject makeSnapshot(const QString &target, bool redact, const QString &snapshotId,
                         const QString &collectedAt, int scanNumber) {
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

    QJsonArray findings{finding1, finding2};
    QJsonArray ports{QJsonObject{
        {QStringLiteral("protocol"), QStringLiteral("tcp")},
        {QStringLiteral("address"), QStringLiteral("0.0.0.0")},
        {QStringLiteral("port"), 443},
        {QStringLiteral("public"), true},
    }};

    int high = 0;
    int medium = 1;
    int low = 1;
    QString status = QStringLiteral("attention");
    if (scanNumber >= 2) {
        ports.append(QJsonObject{
            {QStringLiteral("protocol"), QStringLiteral("tcp")},
            {QStringLiteral("address"), QStringLiteral("0.0.0.0")},
            {QStringLiteral("port"), 3306},
            {QStringLiteral("public"), true},
        });
        findings.append(QJsonObject{
            {QStringLiteral("rule_id"), QStringLiteral("risky_exposed_port")},
            {QStringLiteral("severity"), QStringLiteral("high")},
            {QStringLiteral("category"), QStringLiteral("network")},
            {QStringLiteral("title"), QStringLiteral("Database port is public")},
            {QStringLiteral("summary"), QStringLiteral("MySQL is reachable from the internet.")},
            {QStringLiteral("recommendation"), QStringLiteral("Close port 3306 in the firewall.")},
            {QStringLiteral("evidence"), QJsonArray{QStringLiteral("mysql/tcp (3306)")}},
        });
        high = 1;
        status = QStringLiteral("risk");
    }

    QJsonObject summary{
        {QStringLiteral("status"), status},
        {QStringLiteral("counts"),
         QJsonObject{
             {QStringLiteral("critical"), 0},
             {QStringLiteral("high"), high},
             {QStringLiteral("medium"), medium},
             {QStringLiteral("low"), low},
             {QStringLiteral("info"), 0},
         }},
        {QStringLiteral("events"), 0},
    };
    QJsonObject facts{
        {QStringLiteral("open_ports"), ports},
    };

    return QJsonObject{
        {QStringLiteral("schema_version"), QStringLiteral("0.1")},
        {QStringLiteral("id"), snapshotId},
        {QStringLiteral("server"), target},
        {QStringLiteral("collected_at"), collectedAt},
        {QStringLiteral("partial"), false},
        {QStringLiteral("system"),
         QJsonObject{
             {QStringLiteral("os"), QStringLiteral("Fake Linux 1.0")},
             {QStringLiteral("os_id"), QStringLiteral("fake")},
             {QStringLiteral("kernel"), QStringLiteral("6.0.0-fake")},
         }},
        {QStringLiteral("facts"), facts},
        {QStringLiteral("events"), QJsonArray{}},
        {QStringLiteral("findings"), findings},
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

QJsonObject snapshotMeta(const QJsonObject &snapshot) {
    const QJsonObject summary = snapshot.value(QStringLiteral("summary")).toObject();
    return QJsonObject{
        {QStringLiteral("id"), snapshot.value(QStringLiteral("id"))},
        {QStringLiteral("server"), snapshot.value(QStringLiteral("server"))},
        {QStringLiteral("collected_at"), snapshot.value(QStringLiteral("collected_at"))},
        {QStringLiteral("status"), summary.value(QStringLiteral("status"))},
        {QStringLiteral("partial"), snapshot.value(QStringLiteral("partial"))},
        {QStringLiteral("duration_ms"), 12},
        {QStringLiteral("findings_count"), snapshot.value(QStringLiteral("findings")).toArray().size()},
    };
}

QMap<QString, QJsonObject> findingsByRule(const QJsonObject &snapshot) {
    QMap<QString, QJsonObject> out;
    for (const QJsonValue &value : snapshot.value(QStringLiteral("findings")).toArray()) {
        const QJsonObject finding = value.toObject();
        out.insert(finding.value(QStringLiteral("rule_id")).toString(), finding);
    }
    return out;
}

QString compactJson(const QJsonObject &object) {
    return QString::fromUtf8(QJsonDocument(object).toJson(QJsonDocument::Compact));
}

QMap<QString, QString> portsMap(const QJsonObject &snapshot) {
    QMap<QString, QString> out;
    const QJsonObject facts = snapshot.value(QStringLiteral("facts")).toObject();
    for (const QJsonValue &value : facts.value(QStringLiteral("open_ports")).toArray()) {
        const QJsonObject port = value.toObject();
        QString proto = port.value(QStringLiteral("protocol")).toString().toLower();
        if (proto.isEmpty()) {
            proto = QStringLiteral("tcp");
        }
        QString addr = port.value(QStringLiteral("address")).toString();
        if (addr.isEmpty()) {
            addr = QStringLiteral("*");
        }
        const QString name = QStringLiteral("%1 %2 на %3")
                                 .arg(proto)
                                 .arg(port.value(QStringLiteral("port")).toInt())
                                 .arg(addr);
        out.insert(name, port.value(QStringLiteral("public")).toBool() ? QStringLiteral("открыт наружу")
                                                                      : QStringLiteral("локальный"));
    }
    return out;
}

QJsonObject makeDiff(const QJsonObject &base, const QJsonObject &next) {
    QJsonArray addedFindings;
    QJsonArray removedFindings;
    QJsonArray changedFindings;

    const QMap<QString, QJsonObject> baseFindings = findingsByRule(base);
    const QMap<QString, QJsonObject> nextFindings = findingsByRule(next);

    for (auto it = baseFindings.constBegin(); it != baseFindings.constEnd(); ++it) {
        auto nextIt = nextFindings.constFind(it.key());
        if (nextIt == nextFindings.constEnd()) {
            removedFindings.append(it.value());
            continue;
        }
        if (compactJson(it.value()) != compactJson(nextIt.value())) {
            const QJsonObject oldFinding = it.value();
            const QJsonObject newFinding = nextIt.value();
            changedFindings.append(QJsonObject{
                {QStringLiteral("rule_id"), it.key()},
                {QStringLiteral("severity_changed"),
                 oldFinding.value(QStringLiteral("severity")).toString() != newFinding.value(QStringLiteral("severity")).toString()},
                {QStringLiteral("evidence_changed"),
                 compactJson(QJsonObject{{QStringLiteral("e"), oldFinding.value(QStringLiteral("evidence"))}}) !=
                     compactJson(QJsonObject{{QStringLiteral("e"), newFinding.value(QStringLiteral("evidence"))}})},
                {QStringLiteral("old"), oldFinding},
                {QStringLiteral("new"), newFinding},
            });
        }
    }
    for (auto it = nextFindings.constBegin(); it != nextFindings.constEnd(); ++it) {
        if (!baseFindings.contains(it.key())) {
            addedFindings.append(it.value());
        }
    }

    QJsonArray factsChanges;
    const QMap<QString, QString> basePorts = portsMap(base);
    const QMap<QString, QString> nextPorts = portsMap(next);
    QStringList portNames = basePorts.keys();
    for (const QString &name : nextPorts.keys()) {
        if (!portNames.contains(name)) {
            portNames << name;
        }
    }
    std::sort(portNames.begin(), portNames.end());
    for (const QString &name : portNames) {
        const QString oldValue = basePorts.value(name);
        const QString newValue = nextPorts.value(name);
        if (!basePorts.contains(name) && nextPorts.contains(name)) {
            factsChanges.append(QJsonObject{
                {QStringLiteral("category"), QStringLiteral("ports")},
                {QStringLiteral("change"), QStringLiteral("added")},
                {QStringLiteral("name"), name},
                {QStringLiteral("new"), newValue},
            });
        } else if (basePorts.contains(name) && !nextPorts.contains(name)) {
            factsChanges.append(QJsonObject{
                {QStringLiteral("category"), QStringLiteral("ports")},
                {QStringLiteral("change"), QStringLiteral("removed")},
                {QStringLiteral("name"), name},
                {QStringLiteral("old"), oldValue},
            });
        } else if (basePorts.contains(name) && nextPorts.contains(name) && oldValue != newValue) {
            factsChanges.append(QJsonObject{
                {QStringLiteral("category"), QStringLiteral("ports")},
                {QStringLiteral("change"), QStringLiteral("changed")},
                {QStringLiteral("name"), name},
                {QStringLiteral("old"), oldValue},
                {QStringLiteral("new"), newValue},
            });
        }
    }

    const QString baseStatus = base.value(QStringLiteral("summary")).toObject().value(QStringLiteral("status")).toString();
    const QString nextStatus = next.value(QStringLiteral("summary")).toObject().value(QStringLiteral("status")).toString();

    return QJsonObject{
        {QStringLiteral("base_snapshot_id"), base.value(QStringLiteral("id"))},
        {QStringLiteral("new_snapshot_id"), next.value(QStringLiteral("id"))},
        {QStringLiteral("server"), next.value(QStringLiteral("server"))},
        {QStringLiteral("base_partial"), base.value(QStringLiteral("partial"))},
        {QStringLiteral("new_partial"), next.value(QStringLiteral("partial"))},
        {QStringLiteral("status"),
         QJsonObject{
             {QStringLiteral("base"), baseStatus},
             {QStringLiteral("new"), nextStatus},
             {QStringLiteral("changed"), baseStatus != nextStatus},
         }},
        {QStringLiteral("findings"),
         QJsonObject{
             {QStringLiteral("added"), addedFindings},
             {QStringLiteral("removed"), removedFindings},
             {QStringLiteral("changed"), changedFindings},
         }},
        {QStringLiteral("facts"), factsChanges},
    };
}

} // namespace

int main() {
    qint64 nextServerId = 1;
    int scanSeq = 0;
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

    std::map<QString, QJsonObject> snapshots;
    std::vector<QString> snapshotOrder;
    auto findSnapshot = [&](const QString &id) -> QJsonObject {
        auto it = snapshots.find(id);
        return it == snapshots.end() ? QJsonObject{} : it->second;
    };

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
                     {QStringLiteral("diff"), true},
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
                     QStringLiteral("diff.get"),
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
            for (const auto &[serverId, server] : servers) {
                Q_UNUSED(serverId);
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
            const qint64 serverId = static_cast<qint64>(params.value(QStringLiteral("id")).toDouble());
            auto it = servers.find(serverId);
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
            ++scanSeq;
            const QString scanId = QStringLiteral("scan-%1").arg(scanSeq);
            const QString snapId = QStringLiteral("fake-snap-%1").arg(scanSeq);
            const QString collectedAt = QStringLiteral("2026-12-28T11:%1:00Z")
                                            .arg(scanSeq - 1, 2, 10, QLatin1Char('0'));
            const QJsonObject snapshot = makeSnapshot(target, params.value(QStringLiteral("redact")).toBool(),
                                                      snapId, collectedAt, scanSeq);
            snapshots[snapId] = snapshot;
            snapshotOrder.push_back(snapId);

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
                    {QStringLiteral("snapshot_id"), snapId},
                    {QStringLiteral("summary"), snapshot.value(QStringLiteral("summary"))},
                });
        } else if (method == QStringLiteral("snapshot.list")) {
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
            const int limit = params.contains(QStringLiteral("limit"))
                                  ? params.value(QStringLiteral("limit")).toInt()
                                  : 20;
            QJsonArray list;
            for (auto it = snapshotOrder.rbegin(); it != snapshotOrder.rend(); ++it) {
                const QJsonObject snapshot = findSnapshot(*it);
                if (snapshot.isEmpty()) {
                    continue;
                }
                if (!resolvedFilter.isEmpty() && snapshot.value(QStringLiteral("server")).toString() != resolvedFilter) {
                    continue;
                }
                if (list.size() >= limit) {
                    break;
                }
                list.append(snapshotMeta(snapshot));
            }
            replyResult(QJsonObject{{QStringLiteral("snapshots"), list}});
        } else if (method == QStringLiteral("snapshot.get")) {
            const QString requested = params.value(QStringLiteral("snapshot_id")).toString();
            const QJsonObject snapshot = findSnapshot(requested);
            if (snapshot.isEmpty()) {
                replyError(-32012, QStringLiteral("snapshot not found"));
                continue;
            }
            replyResult(QJsonObject{{QStringLiteral("snapshot"), snapshot}});
        } else if (method == QStringLiteral("finding.list")) {
            const QString requested = params.value(QStringLiteral("snapshot_id")).toString();
            const QJsonObject snapshot = findSnapshot(requested);
            if (snapshot.isEmpty()) {
                replyError(-32012, QStringLiteral("snapshot not found"));
                continue;
            }
            replyResult(QJsonObject{
                {QStringLiteral("findings"), snapshot.value(QStringLiteral("findings"))},
                {QStringLiteral("summary"), snapshot.value(QStringLiteral("summary"))},
            });
        } else if (method == QStringLiteral("diff.get")) {
            const QString baseId = params.value(QStringLiteral("base_snapshot_id")).toString().trimmed();
            const QString newId = params.value(QStringLiteral("new_snapshot_id")).toString().trimmed();
            if (baseId.isEmpty() || newId.isEmpty()) {
                replyError(-32011, QStringLiteral("base_snapshot_id and new_snapshot_id are required"));
                continue;
            }
            const QJsonObject base = findSnapshot(baseId);
            if (base.isEmpty()) {
                replyError(-32012, QStringLiteral("snapshot not found"));
                continue;
            }
            const QJsonObject next = findSnapshot(newId);
            if (next.isEmpty()) {
                replyError(-32012, QStringLiteral("snapshot not found"));
                continue;
            }
            if (base.value(QStringLiteral("server")).toString() != next.value(QStringLiteral("server")).toString()) {
                replyError(-32011, QStringLiteral("snapshots belong to different servers"));
                continue;
            }
            replyResult(QJsonObject{{QStringLiteral("diff"), makeDiff(base, next)}});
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
