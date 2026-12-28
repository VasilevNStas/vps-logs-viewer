// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

#include "MainWindow.h"

#include "rpc/JsonRpcClient.h"

#include <QAbstractItemView>
#include <QCheckBox>
#include <QComboBox>
#include <QFont>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonValue>
#include <QLabel>
#include <QLineEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QSizePolicy>
#include <QStatusBar>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>
#include <QVariant>
#include <QWidget>

MainWindow::MainWindow(const QString &corePath, QWidget *parent)
    : QMainWindow(parent)
    , m_corePath(corePath) {
    setupUi();
    setBusy(false);

    m_client = new JsonRpcClient(this);
    connect(m_client, &JsonRpcClient::started, this, &MainWindow::onCoreStarted);
    connect(m_client, &JsonRpcClient::stopped, this, &MainWindow::onCoreStopped);
    connect(m_client, &JsonRpcClient::logMessage, this, &MainWindow::onCoreLog);
    connect(m_client, &JsonRpcClient::transportError, this, &MainWindow::onCoreTransportError);
    connect(m_client, &JsonRpcClient::notification, this, &MainWindow::onNotification);

    m_statusLabel->setText(QStringLiteral("Запуск ядра…"));
    m_client->start(m_corePath);
}

MainWindow::~MainWindow() {
    if (m_client) {
        m_client->disconnect(this);
        m_client->stop();
    }
}

void MainWindow::setupUi() {
    setWindowTitle(QStringLiteral("vps-logs-viewer — аудит безопасности VPS"));
    resize(1120, 720);
    setMinimumSize(860, 560);

    auto *central = new QWidget(this);
    auto *root = new QVBoxLayout(central);
    root->setContentsMargins(18, 16, 18, 16);
    root->setSpacing(10);

    auto *title = new QLabel(QStringLiteral("Проверка безопасности VPS"), central);
    QFont titleFont = title->font();
    titleFont.setPointSize(titleFont.pointSize() + 6);
    titleFont.setBold(true);
    title->setFont(titleFont);
    root->addWidget(title);

    auto *subtitle = new QLabel(
        QStringLiteral("Read-only аудит по SSH: что требует внимания и что с этим делать. Сервер не изменяется."),
        central);
    subtitle->setWordWrap(true);
    subtitle->setStyleSheet(QStringLiteral("color: #555;"));
    root->addWidget(subtitle);

    auto *inputRow = new QHBoxLayout();
    auto *aliasLabel = new QLabel(QStringLiteral("Сервер:"), central);
    m_serverCombo = new QComboBox(central);
    m_serverCombo->setEditable(true);
    m_serverCombo->setInsertPolicy(QComboBox::NoInsert);
    m_serverCombo->setMinimumWidth(280);
    m_serverCombo->lineEdit()->setPlaceholderText(QStringLiteral("SSH-алиас из ~/.ssh/config, например my-vps"));
    m_serverCombo->lineEdit()->setClearButtonEnabled(true);
    aliasLabel->setBuddy(m_serverCombo);

    m_redactCheck = new QCheckBox(QStringLiteral("Скрывать IP и ключи"), central);
    m_redactCheck->setChecked(true);
    m_redactCheck->setToolTip(
        QStringLiteral("Заменять IPv4-адреса и SSH-ключи в снимке до его сохранения и отображения."));

    m_scanButton = new QPushButton(QStringLiteral("Проверить"), central);
    m_scanButton->setMinimumWidth(120);

    inputRow->addWidget(aliasLabel);
    inputRow->addWidget(m_serverCombo, 1);
    inputRow->addWidget(m_redactCheck);
    inputRow->addWidget(m_scanButton);
    root->addLayout(inputRow);

    connect(m_scanButton, &QPushButton::clicked, this, &MainWindow::onScanClicked);
    connect(m_serverCombo->lineEdit(), &QLineEdit::returnPressed, this, &MainWindow::onScanClicked);

    m_progressBar = new QProgressBar(central);
    m_progressBar->setRange(0, 100);
    m_progressBar->setValue(0);
    m_progressBar->setFormat(QStringLiteral("%p%"));
    m_progressBar->setVisible(false);
    root->addWidget(m_progressBar);

    m_statusLabel = new QLabel(QStringLiteral("Запуск ядра…"), central);
    m_statusLabel->setWordWrap(true);
    root->addWidget(m_statusLabel);

    m_summaryLabel = new QLabel(central);
    m_summaryLabel->setWordWrap(true);
    m_summaryLabel->setTextFormat(Qt::RichText);
    root->addWidget(m_summaryLabel);

    m_serverLabel = new QLabel(central);
    m_serverLabel->setWordWrap(true);
    m_serverLabel->setStyleSheet(QStringLiteral("color: #555;"));
    root->addWidget(m_serverLabel);

    m_findingsTable = new QTableWidget(0, 5, central);
    m_findingsTable->setHorizontalHeaderLabels({
        QStringLiteral("Важность"),
        QStringLiteral("Заголовок"),
        QStringLiteral("Пояснение"),
        QStringLiteral("Рекомендация"),
        QStringLiteral("Доказательства"),
    });
    m_findingsTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_findingsTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_findingsTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_findingsTable->setAlternatingRowColors(true);
    m_findingsTable->setWordWrap(true);
    m_findingsTable->verticalHeader()->setVisible(false);

    auto *header = m_findingsTable->horizontalHeader();
    header->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    header->setSectionResizeMode(1, QHeaderView::Interactive);
    m_findingsTable->setColumnWidth(1, 230);
    header->setSectionResizeMode(2, QHeaderView::Stretch);
    header->setSectionResizeMode(3, QHeaderView::Stretch);
    header->setSectionResizeMode(4, QHeaderView::Stretch);
    m_findingsTable->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    root->addWidget(m_findingsTable, 1);

    setCentralWidget(central);
}

void MainWindow::onCoreStarted() {
    setStatus(QStringLiteral("Рукопожатие с ядром…"));
    sendHandshake();
}

void MainWindow::onCoreStopped() {
    m_coreReady = false;
    m_activeScanId.clear();
    setBusy(false);
}

void MainWindow::onCoreLog(const QString &message) {
    statusBar()->showMessage(message, 5000);
}

void MainWindow::onCoreTransportError(const QString &message) {
    showError(message);
    if (!m_client->isRunning()) {
        m_coreReady = false;
        m_activeScanId.clear();
        setBusy(false);
    }
}

void MainWindow::sendHandshake() {
    const QJsonObject params{
        {QStringLiteral("protocol"), QStringLiteral("0.1")},
        {QStringLiteral("client"), QStringLiteral("vpslv-ui")},
        {QStringLiteral("client_version"), QStringLiteral("0.1.0")},
    };

    m_client->request(
        QStringLiteral("handshake"),
        params,
        [this](const QJsonObject &result) {
            if (result.value(QStringLiteral("protocol")).toString() != QStringLiteral("0.1")) {
                showError(QStringLiteral("Ядро использует несовместимую версию протокола."));
                return;
            }
            m_coreReady = true;
            setBusy(false);
            setStatus(QStringLiteral("Ядро готово (версия %1, протокол %2).")
                          .arg(result.value(QStringLiteral("core_version")).toString(),
                               result.value(QStringLiteral("protocol")).toString()));
            m_summaryLabel->setText(QStringLiteral("Выберите сервер или введите SSH-алиас и нажмите «Проверить»."));
            m_summaryLabel->setStyleSheet(QString());
            loadServers();
            m_serverCombo->setFocus();
        },
        [this](int code, const QString &message, const QJsonValue &) {
            showError(QStringLiteral("Рукопожатие не удалось: %1").arg(friendlyError(code, message)));
        });
}

void MainWindow::loadServers() {
    m_client->request(
        QStringLiteral("server.list"),
        {},
        [this](const QJsonObject &result) {
            const QString typed = m_serverCombo->currentText();
            m_serverCombo->clear();
            const QJsonArray servers = result.value(QStringLiteral("servers")).toArray();
            for (const QJsonValue &value : servers) {
                const QJsonObject server = value.toObject();
                const QString alias = server.value(QStringLiteral("alias")).toString();
                const QString name = server.value(QStringLiteral("name")).toString();
                const qint64 id = static_cast<qint64>(server.value(QStringLiteral("id")).toDouble());
                if (alias.isEmpty()) {
                    continue;
                }
                rememberServer(alias, id, name);
            }
            if (!typed.isEmpty()) {
                m_serverCombo->setCurrentText(typed);
            } else if (m_serverCombo->count() > 0) {
                m_serverCombo->setCurrentIndex(0);
            }
        },
        [this](int code, const QString &message, const QJsonValue &) {
            statusBar()->showMessage(friendlyError(code, message), 5000);
        });
}

void MainWindow::rememberServer(const QString &alias, qint64 serverId, const QString &name) {
    if (alias.isEmpty()) {
        return;
    }
    int index = m_serverCombo->findText(alias, Qt::MatchExactly);
    if (index < 0) {
        m_serverCombo->addItem(alias, QVariant::fromValue<qlonglong>(serverId));
        index = m_serverCombo->findText(alias, Qt::MatchExactly);
    } else {
        m_serverCombo->setItemData(index, QVariant::fromValue<qlonglong>(serverId), Qt::UserRole);
    }
    if (index >= 0) {
        m_serverCombo->setItemData(index, name.isEmpty() ? alias : name, Qt::ToolTipRole);
    }
}

void MainWindow::onScanClicked() {
    if (m_scanning || !m_coreReady) {
        return;
    }
    const QString alias = m_serverCombo->currentText().trimmed();
    if (alias.isEmpty()) {
        showError(QStringLiteral("Укажите SSH-алиас (например, my-vps)."));
        m_serverCombo->setFocus();
        return;
    }

    clearResults();
    m_activeScanId.clear();
    setBusy(true);
    setStatus(QStringLiteral("Запуск проверки %1…").arg(alias));

    const QJsonObject profileParams{
        {QStringLiteral("name"), alias},
        {QStringLiteral("alias"), alias},
    };
    m_client->request(
        QStringLiteral("server.add"),
        profileParams,
        [this, alias](const QJsonObject &result) {
            const qint64 serverId = static_cast<qint64>(result.value(QStringLiteral("id")).toDouble());
            const QString savedAlias = result.value(QStringLiteral("alias")).toString(alias);
            const QString name = result.value(QStringLiteral("name")).toString(alias);
            if (serverId > 0) {
                rememberServer(savedAlias.isEmpty() ? alias : savedAlias, serverId, name);
            }
            startScan(savedAlias.isEmpty() ? alias : savedAlias, serverId);
        },
        [this](int code, const QString &message, const QJsonValue &) {
            setBusy(false);
            showError(friendlyError(code, message));
        });
}

void MainWindow::startScan(const QString &alias, qint64 serverId) {
    QJsonObject params{
        {QStringLiteral("redact"), m_redactCheck->isChecked()},
        {QStringLiteral("timeout"), QStringLiteral("10s")},
    };
    if (serverId > 0) {
        params.insert(QStringLiteral("server_id"), static_cast<double>(serverId));
    } else {
        params.insert(QStringLiteral("target"), alias);
    }

    m_client->request(
        QStringLiteral("scan.start"),
        params,
        [this, alias](const QJsonObject &result) {
            m_activeScanId = result.value(QStringLiteral("scan_id")).toString();
            if (m_activeScanId.isEmpty()) {
                setBusy(false);
                showError(QStringLiteral("Ядро не вернуло идентификатор проверки."));
                return;
            }
            setStatus(QStringLiteral("Проверка %1…").arg(alias));
        },
        [this](int code, const QString &message, const QJsonValue &) {
            setBusy(false);
            showError(friendlyError(code, message));
        });
}

void MainWindow::onNotification(const QString &method, const QJsonObject &params) {
    if (method == QStringLiteral("scan.progress")) {
        if (params.value(QStringLiteral("scan_id")).toString() != m_activeScanId) {
            return;
        }
        const int percent = params.value(QStringLiteral("percent")).toInt();
        m_progressBar->setValue(percent);
        m_progressBar->setFormat(QStringLiteral("%1%").arg(percent));
        setStatus(QStringLiteral("Проверка: %1 (%2/%3)")
                      .arg(probeLabel(params.value(QStringLiteral("probe")).toString()))
                      .arg(params.value(QStringLiteral("done")).toInt())
                      .arg(params.value(QStringLiteral("total")).toInt()));
        return;
    }

    if (method == QStringLiteral("scan.finished")) {
        if (params.value(QStringLiteral("scan_id")).toString() != m_activeScanId) {
            return;
        }
        const QString snapshotId = params.value(QStringLiteral("snapshot_id")).toString();
        setStatus(QStringLiteral("Загрузка результатов…"));
        m_progressBar->setValue(100);
        m_progressBar->setFormat(QStringLiteral("100%"));

        m_client->request(
            QStringLiteral("snapshot.get"),
            QJsonObject{{QStringLiteral("snapshot_id"), snapshotId}},
            [this](const QJsonObject &result) {
                const QJsonObject snapshot = result.value(QStringLiteral("snapshot")).toObject();
                m_activeScanId.clear();
                setBusy(false);
                showSnapshot(snapshot);
                setStatus(QStringLiteral("Проверка завершена."));
            },
            [this](int code, const QString &message, const QJsonValue &) {
                m_activeScanId.clear();
                setBusy(false);
                showError(friendlyError(code, message));
            });
        return;
    }

    if (method == QStringLiteral("scan.failed")) {
        if (params.value(QStringLiteral("scan_id")).toString() != m_activeScanId) {
            return;
        }
        const QJsonObject error = params.value(QStringLiteral("error")).toObject();
        const int code = error.value(QStringLiteral("code")).toInt(-32603);
        const QString message = error.value(QStringLiteral("message")).toString();
        m_activeScanId.clear();
        setBusy(false);
        showError(friendlyError(code, message));
    }
}

void MainWindow::showSnapshot(const QJsonObject &snapshot) {
    if (snapshot.isEmpty()) {
        showError(QStringLiteral("Ядро вернуло пустой снимок."));
        return;
    }

    QString serverInfo = QStringLiteral("Сервер: %1").arg(snapshot.value(QStringLiteral("server")).toString());
    const QJsonObject system = snapshot.value(QStringLiteral("system")).toObject();
    const QString os = system.value(QStringLiteral("os")).toString();
    if (!os.isEmpty()) {
        serverInfo += QStringLiteral(" · %1").arg(os);
    }
    const QString kernel = system.value(QStringLiteral("kernel")).toString();
    if (!kernel.isEmpty()) {
        serverInfo += QStringLiteral(" · ядро %1").arg(kernel);
    }
    if (snapshot.value(QStringLiteral("partial")).toBool()) {
        serverInfo += QStringLiteral(" · частичный снимок");
    }
    m_serverLabel->setText(serverInfo);

    const QJsonArray findings = snapshot.value(QStringLiteral("findings")).toArray();
    showSummary(snapshot.value(QStringLiteral("summary")).toObject(), findings.size());
    renderFindings(findings);
}

void MainWindow::showSummary(const QJsonObject &summary, int findingCount) {
    const QString status = summary.value(QStringLiteral("status")).toString();
    QString label;
    QColor color(0x55, 0x55, 0x55);

    if (status == QStringLiteral("risk")) {
        label = QStringLiteral("RISK — есть серьёзные риски");
        color = QColor(0xc6, 0x28, 0x28);
    } else if (status == QStringLiteral("attention")) {
        label = QStringLiteral("ATTENTION — нужно внимание");
        color = QColor(0xef, 0x6c, 0x00);
    } else if (status == QStringLiteral("ok")) {
        label = QStringLiteral("OK — критичных находок нет");
        color = QColor(0x2e, 0x7d, 0x32);
    } else {
        label = status.isEmpty() ? QStringLiteral("Статус неизвестен") : status;
    }

    const QJsonObject counts = summary.value(QStringLiteral("counts")).toObject();
    QString text = QStringLiteral("<b>%1</b><br>Найдено: %2 · критично: %3 · высокий: %4 · средний: %5 · низкий: %6 · инфо: %7")
                       .arg(label.toHtmlEscaped())
                       .arg(findingCount)
                       .arg(counts.value(QStringLiteral("critical")).toInt())
                       .arg(counts.value(QStringLiteral("high")).toInt())
                       .arg(counts.value(QStringLiteral("medium")).toInt())
                       .arg(counts.value(QStringLiteral("low")).toInt())
                       .arg(counts.value(QStringLiteral("info")).toInt());
    if (findingCount == 0) {
        text += QStringLiteral("<br>Проблем не найдено.");
    }
    m_summaryLabel->setText(text);
    m_summaryLabel->setStyleSheet(QStringLiteral("font-weight: 600; color: %1;").arg(color.name()));
}

void MainWindow::renderFindings(const QJsonArray &findings) {
    m_findingsTable->setRowCount(0);

    auto textItem = [](const QString &text, const QString &tooltip) {
        auto *item = new QTableWidgetItem(text);
        item->setTextAlignment(Qt::AlignLeft | Qt::AlignTop);
        item->setToolTip(tooltip.isEmpty() ? text : tooltip);
        return item;
    };

    for (const QJsonValue &value : findings) {
        const QJsonObject finding = value.toObject();
        const int row = m_findingsTable->rowCount();
        m_findingsTable->insertRow(row);

        const QString ruleId = finding.value(QStringLiteral("rule_id")).toString();
        const QString severity = finding.value(QStringLiteral("severity")).toString();
        const QString title = finding.value(QStringLiteral("title")).toString();
        const QString summary = finding.value(QStringLiteral("summary")).toString();
        const QString recommendation = finding.value(QStringLiteral("recommendation")).toString();

        QStringList evidence;
        for (const QJsonValue &item : finding.value(QStringLiteral("evidence")).toArray()) {
            evidence << item.toString();
        }
        const QString evidenceText = evidence.join(QStringLiteral("\n"));

        auto *severityItem = new QTableWidgetItem(severityLabel(severity));
        severityItem->setForeground(severityColor(severity));
        severityItem->setTextAlignment(Qt::AlignCenter);
        severityItem->setToolTip(ruleId.isEmpty() ? severity : QStringLiteral("Правило: %1").arg(ruleId));
        QFont severityFont = severityItem->font();
        severityFont.setBold(true);
        severityItem->setFont(severityFont);

        m_findingsTable->setItem(row, 0, severityItem);
        m_findingsTable->setItem(
            row,
            1,
            textItem(title, ruleId.isEmpty() ? title : QStringLiteral("%1\nПравило: %2").arg(title, ruleId)));
        m_findingsTable->setItem(row, 2, textItem(summary, summary));
        m_findingsTable->setItem(row, 3, textItem(recommendation, recommendation));
        m_findingsTable->setItem(row, 4, textItem(evidenceText, evidenceText));
    }
    m_findingsTable->resizeRowsToContents();
}

void MainWindow::setBusy(bool busy) {
    m_scanning = busy;
    const bool canInteract = !busy && m_coreReady;
    m_scanButton->setEnabled(canInteract);
    m_scanButton->setText(busy ? QStringLiteral("Проверка…") : QStringLiteral("Проверить"));
    m_serverCombo->setEnabled(canInteract);
    m_redactCheck->setEnabled(canInteract);
    m_progressBar->setVisible(busy);
    if (busy) {
        m_progressBar->setRange(0, 100);
        m_progressBar->setValue(0);
        m_progressBar->setFormat(QStringLiteral("0%"));
    }
}

void MainWindow::clearResults() {
    m_findingsTable->setRowCount(0);
    m_summaryLabel->clear();
    m_summaryLabel->setStyleSheet(QString());
    m_serverLabel->clear();
    m_progressBar->setValue(0);
    m_progressBar->setFormat(QStringLiteral("0%"));
}

void MainWindow::setStatus(const QString &text, bool error) {
    m_statusLabel->setText(text);
    m_statusLabel->setStyleSheet(error ? QStringLiteral("color: #b71c1c; font-weight: 600;") : QString());
}

void MainWindow::showError(const QString &message) {
    setStatus(message, true);
    statusBar()->showMessage(message, 8000);
}

QString MainWindow::severityLabel(const QString &severity) {
    if (severity == QStringLiteral("critical")) {
        return QStringLiteral("Критично");
    }
    if (severity == QStringLiteral("high")) {
        return QStringLiteral("Высокий");
    }
    if (severity == QStringLiteral("medium")) {
        return QStringLiteral("Средний");
    }
    if (severity == QStringLiteral("low")) {
        return QStringLiteral("Низкий");
    }
    if (severity == QStringLiteral("info")) {
        return QStringLiteral("Инфо");
    }
    return severity;
}

QColor MainWindow::severityColor(const QString &severity) {
    if (severity == QStringLiteral("critical")) {
        return QColor(0xc6, 0x28, 0x28);
    }
    if (severity == QStringLiteral("high")) {
        return QColor(0xd8, 0x43, 0x15);
    }
    if (severity == QStringLiteral("medium")) {
        return QColor(0xef, 0x6c, 0x00);
    }
    if (severity == QStringLiteral("low")) {
        return QColor(0x15, 0x65, 0xc0);
    }
    if (severity == QStringLiteral("info")) {
        return QColor(0x54, 0x6e, 0x7a);
    }
    return QColor(0x55, 0x55, 0x55);
}

QString MainWindow::probeLabel(const QString &probe) {
    if (probe == QStringLiteral("system")) {
        return QStringLiteral("система");
    }
    if (probe == QStringLiteral("sshd_config")) {
        return QStringLiteral("конфиг SSH");
    }
    if (probe == QStringLiteral("users")) {
        return QStringLiteral("пользователи");
    }
    if (probe == QStringLiteral("auth")) {
        return QStringLiteral("журнал входов");
    }
    if (probe == QStringLiteral("ports")) {
        return QStringLiteral("порты");
    }
    if (probe == QStringLiteral("firewall")) {
        return QStringLiteral("фаервол");
    }
    if (probe == QStringLiteral("ssh_keys")) {
        return QStringLiteral("SSH-ключи");
    }
    if (probe == QStringLiteral("cron")) {
        return QStringLiteral("cron");
    }
    if (probe == QStringLiteral("packages")) {
        return QStringLiteral("обновления");
    }
    if (probe == QStringLiteral("docker")) {
        return QStringLiteral("Docker");
    }
    if (probe == QStringLiteral("resources")) {
        return QStringLiteral("ресурсы");
    }
    if (probe == QStringLiteral("services")) {
        return QStringLiteral("сервисы");
    }
    return probe;
}

QString MainWindow::friendlyError(int code, const QString &message) {
    switch (code) {
    case -32000:
        return QStringLiteral("Сервер недоступен или не отвечает по SSH. Проверьте подключение и алиас.");
    case -32001:
        return QStringLiteral("Не удалось войти по SSH. Проверьте алиас, ключ и ssh-agent.");
    case -32002:
        return QStringLiteral("Не совпадает SSH host key. Проверьте подключение к серверу вручную.");
    case -32011:
        return QStringLiteral("Проверка не запущена: %1").arg(message);
    case -32012:
        return QStringLiteral("Снимок не найден. Возможно, ядро было перезапущено.");
    case -32020:
        return QStringLiteral("Проверка этого сервера уже идёт.");
    case -32021:
        return QStringLiteral("Проверка отменена.");
    default:
        return message.isEmpty() ? QStringLiteral("Ошибка ядра (код %1).").arg(code) : message;
    }
}
