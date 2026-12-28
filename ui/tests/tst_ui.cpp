// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

#include "MainWindow.h"
#include "rpc/JsonRpcClient.h"

#include <QComboBox>
#include <QCoreApplication>
#include <QDir>
#include <QEventLoop>
#include <QFileInfo>
#include <QJsonObject>
#include <QLabel>
#include <QPushButton>
#include <QTableWidget>
#include <QTimer>
#include <QtTest>

namespace {

QString fakeCorePath() {
#ifdef Q_OS_WIN
    const QString name = QStringLiteral("vpslv-fake-core.exe");
#else
    const QString name = QStringLiteral("vpslv-fake-core");
#endif
    return QDir(QCoreApplication::applicationDirPath()).filePath(name);
}

bool hasLabelContaining(const MainWindow &window, const QString &needle) {
    const auto labels = window.findChildren<QLabel *>();
    for (const QLabel *label : labels) {
        if (label->text().contains(needle)) {
            return true;
        }
    }
    return false;
}

bool tableContains(const QTableWidget *table, const QString &needle) {
    for (int row = 0; row < table->rowCount(); ++row) {
        for (int column = 0; column < table->columnCount(); ++column) {
            const QTableWidgetItem *item = table->item(row, column);
            if (item && item->text().contains(needle)) {
                return true;
            }
        }
    }
    return false;
}

} // namespace

class UiTest : public QObject {
    Q_OBJECT

private slots:
    void jsonRpcClientHandshakeAndScan();
    void mainWindowScanFlow();
    void mainWindowErrorFlow();
};

void UiTest::jsonRpcClientHandshakeAndScan() {
    QVERIFY2(QFileInfo::exists(fakeCorePath()), qPrintable(fakeCorePath()));

    JsonRpcClient client;
    QJsonObject handshakeResult;
    QString handshakeError;

    {
        QEventLoop loop;
        QTimer timer;
        timer.setSingleShot(true);
        connect(&timer, &QTimer::timeout, &loop, &QEventLoop::quit);
        connect(&client, &JsonRpcClient::started, &loop, [&] {
            const QJsonObject params{
                {QStringLiteral("protocol"), QStringLiteral("0.1")},
                {QStringLiteral("client"), QStringLiteral("test")},
                {QStringLiteral("client_version"), QStringLiteral("0.1")},
            };
            client.request(
                QStringLiteral("handshake"),
                params,
                [&](const QJsonObject &result) {
                    handshakeResult = result;
                    loop.quit();
                },
                [&](int code, const QString &message, const QJsonValue &) {
                    handshakeError = QStringLiteral("%1: %2").arg(code).arg(message);
                    loop.quit();
                });
        });
        connect(&client, &JsonRpcClient::transportError, &loop, [&](const QString &message) {
            handshakeError = message;
            loop.quit();
        });
        timer.start(5000);
        client.start(fakeCorePath());
        loop.exec();
        QVERIFY2(timer.isActive(), qPrintable(handshakeError));
        timer.stop();
    }

    QVERIFY2(handshakeError.isEmpty(), qPrintable(handshakeError));
    QCOMPARE(handshakeResult.value(QStringLiteral("protocol")).toString(), QStringLiteral("0.1"));
    QCOMPARE(handshakeResult.value(QStringLiteral("core_version")).toString(), QStringLiteral("fake-1.0"));

    QStringList progressProbes;
    QJsonObject finishedParams;
    QString scanError;

    {
        QEventLoop loop;
        QTimer timer;
        timer.setSingleShot(true);
        connect(&timer, &QTimer::timeout, &loop, &QEventLoop::quit);
        connect(&client, &JsonRpcClient::notification, &loop, [&](const QString &method, const QJsonObject &params) {
            if (method == QStringLiteral("scan.progress")) {
                progressProbes << params.value(QStringLiteral("probe")).toString();
            } else if (method == QStringLiteral("scan.finished")) {
                finishedParams = params;
                loop.quit();
            }
        });
        connect(&client, &JsonRpcClient::transportError, &loop, [&](const QString &message) {
            scanError = message;
            loop.quit();
        });
        client.request(
            QStringLiteral("scan.start"),
            QJsonObject{
                {QStringLiteral("target"), QStringLiteral("demo-vds")},
                {QStringLiteral("redact"), true},
            },
            [&](const QJsonObject &) {
            },
            [&](int code, const QString &message, const QJsonValue &) {
                scanError = QStringLiteral("%1: %2").arg(code).arg(message);
                loop.quit();
            });
        timer.start(5000);
        loop.exec();
        QVERIFY2(timer.isActive(), qPrintable(scanError));
        timer.stop();
    }

    QVERIFY2(scanError.isEmpty(), qPrintable(scanError));
    QCOMPARE(progressProbes, QStringList{QStringLiteral("system")});
    QCOMPARE(finishedParams.value(QStringLiteral("scan_id")).toString(), QStringLiteral("scan-1"));
    QCOMPARE(finishedParams.value(QStringLiteral("snapshot_id")).toString(), QStringLiteral("fake-snap-1"));
}

void UiTest::mainWindowScanFlow() {
    MainWindow window(fakeCorePath());
    window.show();

    auto *serverCombo = window.findChild<QComboBox *>();
    auto *scanButton = window.findChild<QPushButton *>();
    auto *table = window.findChild<QTableWidget *>();
    QVERIFY(serverCombo);
    QVERIFY(scanButton);
    QVERIFY(table);

    QTRY_VERIFY_WITH_TIMEOUT(scanButton->isEnabled(), 5000);
    QTRY_VERIFY_WITH_TIMEOUT(serverCombo->findText(QStringLiteral("saved-vds")) >= 0, 5000);

    serverCombo->setCurrentText(QStringLiteral("demo-vds"));
    scanButton->click();

    QTRY_COMPARE_WITH_TIMEOUT(table->rowCount(), 2, 5000);
    QCOMPARE(table->item(0, 0)->text(), QStringLiteral("Средний"));
    QCOMPARE(table->item(1, 0)->text(), QStringLiteral("Низкий"));
    QVERIFY(hasLabelContaining(window, QStringLiteral("ATTENTION")));
    QVERIFY(tableContains(table, QStringLiteral("<ip>")));
    QVERIFY(!tableContains(table, QStringLiteral("203.0.113.9")));
    QTRY_VERIFY_WITH_TIMEOUT(scanButton->isEnabled(), 5000);
    QTRY_VERIFY_WITH_TIMEOUT(serverCombo->findText(QStringLiteral("demo-vds")) >= 0, 5000);
}

void UiTest::mainWindowErrorFlow() {
    MainWindow window(fakeCorePath());
    window.show();

    auto *serverCombo = window.findChild<QComboBox *>();
    auto *scanButton = window.findChild<QPushButton *>();
    auto *table = window.findChild<QTableWidget *>();
    QVERIFY(serverCombo);
    QVERIFY(scanButton);
    QVERIFY(table);

    QTRY_VERIFY_WITH_TIMEOUT(scanButton->isEnabled(), 5000);

    serverCombo->setCurrentText(QStringLiteral("denied-vds"));
    scanButton->click();

    QTRY_VERIFY_WITH_TIMEOUT(hasLabelContaining(window, QStringLiteral("SSH")), 5000);
    QCOMPARE(table->rowCount(), 0);
    QTRY_VERIFY_WITH_TIMEOUT(scanButton->isEnabled(), 5000);
}

QTEST_MAIN(UiTest)
#include "tst_ui.moc"
