// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

// Deterministic test peer for JsonRpcClient edge cases. It never touches SSH,
// network or disk; scenario is selected by the JSON-RPC method name.

#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QJsonValue>
#include <QThread>

#include <iostream>
#include <string>

namespace {

QByteArray compact(const QJsonObject &object) {
    return QJsonDocument(object).toJson(QJsonDocument::Compact);
}

void writeRaw(const QByteArray &data) {
    std::cout.write(data.constData(), data.size());
    std::cout.flush();
}

QByteArray resultLine(const QJsonValue &id, const QJsonObject &result) {
    return compact(QJsonObject{
               {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
               {QStringLiteral("id"), id},
               {QStringLiteral("result"), result},
           }) +
           '\n';
}

QByteArray errorLine(const QJsonValue &id, int code, const QString &message, const QJsonObject &data) {
    QJsonObject error{
        {QStringLiteral("code"), code},
        {QStringLiteral("message"), message},
    };
    if (!data.isEmpty()) {
        error.insert(QStringLiteral("data"), data);
    }
    return compact(QJsonObject{
               {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
               {QStringLiteral("id"), id},
               {QStringLiteral("error"), error},
           }) +
           '\n';
}

} // namespace

int main() {
    std::string rawLine;
    while (std::getline(std::cin, rawLine)) {
        const QByteArray line = QByteArray::fromStdString(rawLine).trimmed();
        if (line.isEmpty()) {
            continue;
        }
        QJsonParseError parseError{};
        const QJsonDocument document = QJsonDocument::fromJson(line, &parseError);
        if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
            continue;
        }
        const QJsonObject request = document.object();
        const QString method = request.value(QStringLiteral("method")).toString();
        const QJsonValue id = request.value(QStringLiteral("id"));

        if (method == QStringLiteral("split")) {
            const QByteArray response = resultLine(id, QJsonObject{
                                                            {QStringLiteral("ok"), true},
                                                            {QStringLiteral("method"), method},
                                                        });
            const qsizetype half = response.size() / 2;
            writeRaw(response.left(half));
            QThread::msleep(50);
            writeRaw(response.mid(half));
        } else if (method == QStringLiteral("garbage")) {
            writeRaw(QByteArrayLiteral("not-json\n"));
            writeRaw(resultLine(id, QJsonObject{{QStringLiteral("ok"), true}}));
        } else if (method == QStringLiteral("wrong_id")) {
            writeRaw(resultLine(QJsonValue(id.toInt() + 1000), QJsonObject{{QStringLiteral("ok"), false}}));
            writeRaw(resultLine(id, QJsonObject{{QStringLiteral("ok"), true}}));
        } else if (method == QStringLiteral("rpc_error")) {
            writeRaw(errorLine(id, -32011, QStringLiteral("invalid params"),
                              QJsonObject{{QStringLiteral("field"), QStringLiteral("alias")}}));
        } else if (method == QStringLiteral("missing_id")) {
            writeRaw(compact(QJsonObject{
                         {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
                         {QStringLiteral("result"), QJsonObject{{QStringLiteral("ok"), false}}},
                     }) +
                     '\n');
            writeRaw(resultLine(id, QJsonObject{{QStringLiteral("ok"), true}}));
        } else if (method == QStringLiteral("notification")) {
            writeRaw(compact(QJsonObject{
                         {QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
                         {QStringLiteral("method"), QStringLiteral("scan.progress")},
                         {QStringLiteral("params"),
                          QJsonObject{
                              {QStringLiteral("scan_id"), QStringLiteral("scan-test")},
                              {QStringLiteral("percent"), 42},
                          }},
                     }) +
                     '\n');
            writeRaw(resultLine(id, QJsonObject{{QStringLiteral("ok"), true}}));
        } else if (method == QStringLiteral("hang")) {
            continue;
        } else if (method == QStringLiteral("exit")) {
            return 7;
        } else {
            writeRaw(resultLine(id, QJsonObject{{QStringLiteral("ok"), true}}));
        }
    }
    return 0;
}
