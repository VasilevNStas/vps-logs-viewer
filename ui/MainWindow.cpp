// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

#include "MainWindow.h"
#include "Version.h"

#include "rpc/JsonRpcClient.h"

#include <QAbstractItemView>
#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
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
#include <QTabWidget>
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
    m_serverCombo->setObjectName(QStringLiteral("serverCombo"));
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
    m_scanButton->setObjectName(QStringLiteral("scanButton"));
    m_scanButton->setMinimumWidth(120);

    inputRow->addWidget(aliasLabel);
    inputRow->addWidget(m_serverCombo, 1);
    inputRow->addWidget(m_redactCheck);
    inputRow->addWidget(m_scanButton);
    root->addLayout(inputRow);

    auto *historyRow = new QHBoxLayout();
    auto *historyLabel = new QLabel(QStringLiteral("История:"), central);
    m_historyCombo = new QComboBox(central);
    m_historyCombo->setObjectName(QStringLiteral("historyCombo"));
    m_historyCombo->setMinimumWidth(250);
    auto *baselineLabel = new QLabel(QStringLiteral("Сравнить с:"), central);
    m_baselineCombo = new QComboBox(central);
    m_baselineCombo->setObjectName(QStringLiteral("baselineCombo"));
    m_baselineCombo->setMinimumWidth(250);
    m_compareButton = new QPushButton(QStringLiteral("Сравнить"), central);
    m_compareButton->setObjectName(QStringLiteral("compareButton"));
    historyLabel->setBuddy(m_historyCombo);
    baselineLabel->setBuddy(m_baselineCombo);
    historyRow->addWidget(historyLabel);
    historyRow->addWidget(m_historyCombo, 1);
    historyRow->addWidget(baselineLabel);
    historyRow->addWidget(m_baselineCombo, 1);
    historyRow->addWidget(m_compareButton);
    root->addLayout(historyRow);

    connect(m_scanButton, &QPushButton::clicked, this, &MainWindow::onScanClicked);
    connect(m_serverCombo->lineEdit(), &QLineEdit::returnPressed, this, &MainWindow::onScanClicked);
    connect(m_serverCombo, QOverload<int>::of(&QComboBox::activated), this, &MainWindow::onServerChanged);
    connect(m_historyCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, &MainWindow::onHistoryChanged);
    connect(m_baselineCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](int) { updateControls(); });
    connect(m_compareButton, &QPushButton::clicked, this, &MainWindow::onCompareClicked);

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

    auto *findingsPage = new QWidget(central);
    auto *findingsLayout = new QVBoxLayout(findingsPage);
    findingsLayout->setContentsMargins(0, 6, 0, 0);

    m_findingsTable = new QTableWidget(0, 5, findingsPage);
    m_findingsTable->setObjectName(QStringLiteral("findingsTable"));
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
    findingsLayout->addWidget(m_findingsTable);

    auto *diffPage = new QWidget(central);
    auto *diffLayout = new QVBoxLayout(diffPage);
    diffLayout->setContentsMargins(0, 6, 0, 0);
    m_diffSummaryLabel = new QLabel(diffPage);
    m_diffSummaryLabel->setObjectName(QStringLiteral("diffSummaryLabel"));
    m_diffSummaryLabel->setWordWrap(true);
    m_diffSummaryLabel->setTextFormat(Qt::RichText);
    m_diffSummaryLabel->setText(QStringLiteral("Сравнение появится после выбора базового снимка и нажатия «Сравнить»."));
    diffLayout->addWidget(m_diffSummaryLabel);

    m_diffTable = new QTableWidget(0, 5, diffPage);
    m_diffTable->setObjectName(QStringLiteral("diffTable"));
    m_diffTable->setHorizontalHeaderLabels({
        QStringLiteral("Изменение"),
        QStringLiteral("Категория"),
        QStringLiteral("Что"),
        QStringLiteral("Было"),
        QStringLiteral("Стало"),
    });
    m_diffTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_diffTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_diffTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_diffTable->setAlternatingRowColors(true);
    m_diffTable->setWordWrap(true);
    m_diffTable->verticalHeader()->setVisible(false);
    auto *diffHeader = m_diffTable->horizontalHeader();
    diffHeader->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    diffHeader->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    diffHeader->setSectionResizeMode(2, QHeaderView::Interactive);
    m_diffTable->setColumnWidth(2, 240);
    diffHeader->setSectionResizeMode(3, QHeaderView::Stretch);
    diffHeader->setSectionResizeMode(4, QHeaderView::Stretch);
    m_diffTable->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    diffLayout->addWidget(m_diffTable, 1);

    m_tabs = new QTabWidget(central);
    m_tabs->setObjectName(QStringLiteral("tabs"));
    m_tabs->addTab(findingsPage, QStringLiteral("Находки"));
    m_tabs->addTab(diffPage, QStringLiteral("Изменения"));
    root->addWidget(m_tabs, 1);

    setCentralWidget(central);
}

void MainWindow::onCoreStarted() {
    setStatus(QStringLiteral("Рукопожатие с ядром…"));
    sendHandshake();
}

void MainWindow::onCoreStopped() {
    m_coreReady = false;
    m_activeScanId.clear();
    m_updatingHistory = true;
    m_historyCombo->clear();
    m_baselineCombo->clear();
    m_updatingHistory = false;
    clearDiff();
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
        {QStringLiteral("client_version"), uiVersion()},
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
            const QString alias = m_serverCombo->currentText().trimmed();
            if (!alias.isEmpty()) {
                loadHistory(alias, QString(), false);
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
            [this, snapshotId](const QJsonObject &result) {
                const QJsonObject snapshot = result.value(QStringLiteral("snapshot")).toObject();
                m_activeScanId.clear();
                setBusy(false);
                showSnapshot(snapshot);
                setStatus(QStringLiteral("Проверка завершена."));
                const QString server = snapshot.value(QStringLiteral("server")).toString();
                if (!server.isEmpty()) {
                    loadHistory(server, snapshotId, true);
                }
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
    m_currentSnapshotId = snapshot.value(QStringLiteral("id")).toString();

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

void MainWindow::onServerChanged(int index) {
    if (m_updatingHistory || index < 0 || !m_coreReady || m_scanning) {
        return;
    }
    const QString alias = m_serverCombo->currentText().trimmed();
    if (alias.isEmpty()) {
        return;
    }
    clearResults();
    loadHistory(alias, QString(), false);
}

void MainWindow::loadHistory(const QString &alias, const QString &selectId, bool autoCompare) {
    const QString trimmed = alias.trimmed();
    if (trimmed.isEmpty() || !m_coreReady) {
        return;
    }
    m_client->request(
        QStringLiteral("snapshot.list"),
        QJsonObject{
            {QStringLiteral("server"), trimmed},
            {QStringLiteral("limit"), 20},
        },
        [this, trimmed, selectId, autoCompare](const QJsonObject &result) {
            if (m_serverCombo->currentText().trimmed() != trimmed) {
                return;
            }
            const QJsonArray snapshots = result.value(QStringLiteral("snapshots")).toArray();
            populateHistory(snapshots, selectId);
            if (snapshots.isEmpty()) {
                clearDiff();
                return;
            }
            const QString newId = m_historyCombo->currentData().toString();
            if (selectId.isEmpty()) {
                if (!newId.isEmpty()) {
                    selectHistorySnapshot(newId);
                }
                return;
            }
            if (autoCompare) {
                const QString baseId = m_baselineCombo->currentData().toString();
                if (!baseId.isEmpty() && baseId != newId) {
                    requestDiff(baseId, newId);
                } else {
                    clearDiff();
                }
            }
        },
        [this](int code, const QString &message, const QJsonValue &) {
            statusBar()->showMessage(friendlyError(code, message), 5000);
        });
}

void MainWindow::populateHistory(const QJsonArray &snapshots, const QString &selectId) {
    m_updatingHistory = true;
    const QString prevHistory = m_historyCombo->currentData().toString();
    const QString prevBaseline = m_baselineCombo->currentData().toString();
    m_historyCombo->clear();
    m_baselineCombo->clear();

    for (const QJsonValue &value : snapshots) {
        const QJsonObject meta = value.toObject();
        const QString id = meta.value(QStringLiteral("id")).toString();
        if (id.isEmpty()) {
            continue;
        }
        const QString when = formatSnapshotTime(meta.value(QStringLiteral("collected_at")).toString());
        const QString status = snapshotStatusLabel(meta.value(QStringLiteral("status")).toString());
        const int count = meta.value(QStringLiteral("findings_count")).toInt();
        QString label = QStringLiteral("%1 · %2 · находок: %3").arg(when, status).arg(count);
        if (meta.value(QStringLiteral("partial")).toBool()) {
            label += QStringLiteral(" · частичный");
        }
        m_historyCombo->addItem(label, id);
        m_baselineCombo->addItem(label, id);
    }

    int historyIndex = -1;
    if (!selectId.isEmpty()) {
        historyIndex = m_historyCombo->findData(selectId);
    }
    if (historyIndex < 0 && !prevHistory.isEmpty()) {
        historyIndex = m_historyCombo->findData(prevHistory);
    }
    if (historyIndex < 0 && m_historyCombo->count() > 0) {
        historyIndex = 0;
    }
    if (historyIndex >= 0) {
        m_historyCombo->setCurrentIndex(historyIndex);
    }

    int baselineIndex = -1;
    if (!prevBaseline.isEmpty()) {
        baselineIndex = m_baselineCombo->findData(prevBaseline);
    }
    if (baselineIndex < 0 || m_baselineCombo->itemData(baselineIndex) == m_historyCombo->currentData()) {
        baselineIndex = historyIndex + 1;
        if (baselineIndex >= m_baselineCombo->count()) {
            baselineIndex = historyIndex > 0 ? historyIndex - 1 : historyIndex;
        }
    }
    if (baselineIndex >= 0 && baselineIndex < m_baselineCombo->count()) {
        m_baselineCombo->setCurrentIndex(baselineIndex);
    }
    m_updatingHistory = false;
    updateControls();
}

void MainWindow::onHistoryChanged(int index) {
    if (m_updatingHistory || index < 0 || !m_coreReady || m_scanning) {
        return;
    }
    const QString id = m_historyCombo->itemData(index).toString();
    if (id.isEmpty()) {
        return;
    }
    m_updatingHistory = true;
    if (m_baselineCombo->currentData().toString() == id) {
        int baselineIndex = index + 1;
        if (baselineIndex >= m_baselineCombo->count()) {
            baselineIndex = index > 0 ? index - 1 : index;
        }
        m_baselineCombo->setCurrentIndex(baselineIndex);
    }
    m_updatingHistory = false;
    updateControls();
    if (id != m_currentSnapshotId) {
        selectHistorySnapshot(id);
    }
}

void MainWindow::selectHistorySnapshot(const QString &snapshotId) {
    if (snapshotId.isEmpty() || !m_coreReady) {
        return;
    }
    setStatus(QStringLiteral("Загрузка снимка…"));
    m_client->request(
        QStringLiteral("snapshot.get"),
        QJsonObject{{QStringLiteral("snapshot_id"), snapshotId}},
        [this, snapshotId](const QJsonObject &result) {
            const QJsonObject snapshot = result.value(QStringLiteral("snapshot")).toObject();
            showSnapshot(snapshot);
            clearDiff();
            setStatus(QStringLiteral("Загружен снимок %1.").arg(snapshotId));
        },
        [this](int code, const QString &message, const QJsonValue &) {
            showError(friendlyError(code, message));
        });
}

void MainWindow::onCompareClicked() {
    if (m_scanning || !m_coreReady) {
        return;
    }
    const QString baseId = m_baselineCombo->currentData().toString();
    const QString newId = m_historyCombo->currentData().toString();
    if (baseId.isEmpty() || newId.isEmpty()) {
        showError(QStringLiteral("Для сравнения нужно выбрать два снимка."));
        return;
    }
    if (baseId == newId) {
        showError(QStringLiteral("Выберите два разных снимка для сравнения."));
        return;
    }
    requestDiff(baseId, newId);
}

void MainWindow::requestDiff(const QString &baseId, const QString &newId) {
    setStatus(QStringLiteral("Сравнение снимков…"));
    m_client->request(
        QStringLiteral("diff.get"),
        QJsonObject{
            {QStringLiteral("base_snapshot_id"), baseId},
            {QStringLiteral("new_snapshot_id"), newId},
        },
        [this](const QJsonObject &result) {
            const QJsonObject diff = result.value(QStringLiteral("diff")).toObject();
            showDiff(diff);
            setStatus(QStringLiteral("Сравнение готово."));
        },
        [this](int code, const QString &message, const QJsonValue &) {
            showError(friendlyError(code, message));
        });
}

void MainWindow::showDiff(const QJsonObject &diff) {
    if (diff.isEmpty()) {
        showError(QStringLiteral("Ядро вернуло пустое сравнение."));
        return;
    }
    renderDiff(diff);
}

void MainWindow::renderDiff(const QJsonObject &diff) {
    m_diffTable->setRowCount(0);

    auto textItem = [](const QString &text, const QString &tooltip) {
        auto *item = new QTableWidgetItem(text);
        item->setTextAlignment(Qt::AlignLeft | Qt::AlignTop);
        item->setToolTip(tooltip.isEmpty() ? text : tooltip);
        return item;
    };
    auto addRow = [&](const QString &change, const QString &category, const QString &what,
                      const QString &oldText, const QString &newText, const QColor &color) {
        const int row = m_diffTable->rowCount();
        m_diffTable->insertRow(row);
        auto *changeItem = new QTableWidgetItem(change);
        changeItem->setForeground(color);
        changeItem->setTextAlignment(Qt::AlignLeft | Qt::AlignTop);
        QFont font = changeItem->font();
        font.setBold(true);
        changeItem->setFont(font);
        QString tooltip = what;
        if (!oldText.isEmpty()) {
            tooltip += QStringLiteral("\nБыло: ") + oldText;
        }
        if (!newText.isEmpty()) {
            tooltip += QStringLiteral("\nСтало: ") + newText;
        }
        changeItem->setToolTip(tooltip);
        m_diffTable->setItem(row, 0, changeItem);
        m_diffTable->setItem(row, 1, textItem(category, category));
        m_diffTable->setItem(row, 2, textItem(what, tooltip));
        m_diffTable->setItem(row, 3, textItem(oldText, oldText));
        m_diffTable->setItem(row, 4, textItem(newText, newText));
    };

    const QJsonObject status = diff.value(QStringLiteral("status")).toObject();
    const QJsonObject findings = diff.value(QStringLiteral("findings")).toObject();
    const QJsonArray added = findings.value(QStringLiteral("added")).toArray();
    const QJsonArray removed = findings.value(QStringLiteral("removed")).toArray();
    const QJsonArray changed = findings.value(QStringLiteral("changed")).toArray();
    const QJsonArray facts = diff.value(QStringLiteral("facts")).toArray();
    const QJsonArray warnings = diff.value(QStringLiteral("warnings")).toArray();

    for (const QJsonValue &value : added) {
        const QJsonObject finding = value.toObject();
        addRow(QStringLiteral("Новая находка"),
               QStringLiteral("Находки"),
               finding.value(QStringLiteral("title")).toString(),
               QString(),
               findingStateText(finding),
               QColor(0xc6, 0x28, 0x28));
    }
    for (const QJsonValue &value : removed) {
        const QJsonObject finding = value.toObject();
        addRow(QStringLiteral("Находка исчезла"),
               QStringLiteral("Находки"),
               finding.value(QStringLiteral("title")).toString(),
               findingStateText(finding),
               QString(),
               QColor(0x2e, 0x7d, 0x32));
    }
    for (const QJsonValue &value : changed) {
        const QJsonObject change = value.toObject();
        const QJsonObject oldFinding = change.value(QStringLiteral("old")).toObject();
        const QJsonObject newFinding = change.value(QStringLiteral("new")).toObject();
        QString title = newFinding.value(QStringLiteral("title")).toString();
        if (title.isEmpty()) {
            title = oldFinding.value(QStringLiteral("title")).toString();
        }
        addRow(QStringLiteral("Находка изменилась"),
               QStringLiteral("Находки"),
               title,
               findingStateText(oldFinding),
               findingStateText(newFinding),
               QColor(0xef, 0x6c, 0x00));
    }
    for (const QJsonValue &value : facts) {
        const QJsonObject fact = value.toObject();
        const QString change = fact.value(QStringLiteral("change")).toString();
        QString what = fact.value(QStringLiteral("name")).toString();
        const QString note = fact.value(QStringLiteral("note")).toString();
        if (!note.isEmpty()) {
            what += QStringLiteral(" (%1)").arg(note);
        }
        QColor color(0x54, 0x6e, 0x7a);
        if (change == QStringLiteral("added")) {
            color = QColor(0xc6, 0x28, 0x28);
        } else if (change == QStringLiteral("removed")) {
            color = QColor(0x2e, 0x7d, 0x32);
        } else if (change == QStringLiteral("changed")) {
            color = QColor(0xef, 0x6c, 0x00);
        }
        addRow(changeLabel(change),
               categoryLabel(fact.value(QStringLiteral("category")).toString()),
               what,
               fact.value(QStringLiteral("old")).toString(),
               fact.value(QStringLiteral("new")).toString(),
               color);
    }
    m_diffTable->resizeRowsToContents();

    const int findingChangeCount = static_cast<int>(added.size() + removed.size() + changed.size());
    const int factCount = static_cast<int>(facts.size());
    const int totalChanges = findingChangeCount + factCount;

    QString statusLine;
    if (status.value(QStringLiteral("changed")).toBool()) {
        statusLine = QStringLiteral("Статус: %1 → %2")
                         .arg(snapshotStatusLabel(status.value(QStringLiteral("base")).toString()),
                              snapshotStatusLabel(status.value(QStringLiteral("new")).toString()));
    } else {
        statusLine = QStringLiteral("Статус без изменений: %1")
                         .arg(snapshotStatusLabel(status.value(QStringLiteral("new")).toString()));
    }
    QString html = QStringLiteral("<b>Изменения между снимками</b><br>%1<br>"
                                  "Новых находок: %2 · исчезло: %3 · изменилось находок: %4 · изменений фактов: %5")
                       .arg(statusLine.toHtmlEscaped())
                       .arg(static_cast<int>(added.size()))
                       .arg(static_cast<int>(removed.size()))
                       .arg(static_cast<int>(changed.size()))
                       .arg(factCount);
    if (totalChanges == 0) {
        html += QStringLiteral("<br>Существенных изменений не найдено.");
    }
    for (const QJsonValue &value : warnings) {
        const QString warning = value.toString();
        if (!warning.isEmpty()) {
            html += QStringLiteral("<br>Внимание: %1").arg(warning.toHtmlEscaped());
        }
    }
    m_diffSummaryLabel->setText(html);
    m_diffSummaryLabel->setStyleSheet(QStringLiteral("color: #333;"));
    m_tabs->setTabText(1, totalChanges > 0 ? QStringLiteral("Изменения (%1)").arg(totalChanges)
                                           : QStringLiteral("Изменения"));
}

QString MainWindow::snapshotStatusLabel(const QString &status) {
    if (status == QStringLiteral("risk")) {
        return QStringLiteral("риск");
    }
    if (status == QStringLiteral("attention")) {
        return QStringLiteral("внимание");
    }
    if (status == QStringLiteral("ok")) {
        return QStringLiteral("ok");
    }
    return status;
}

QString MainWindow::formatSnapshotTime(const QString &iso) {
    QDateTime dt = QDateTime::fromString(iso, Qt::ISODate);
    if (!dt.isValid()) {
        dt = QDateTime::fromString(iso, Qt::ISODateWithMs);
    }
    if (!dt.isValid()) {
        return iso;
    }
    return dt.toLocalTime().toString(QStringLiteral("yyyy-MM-dd HH:mm"));
}

QString MainWindow::categoryLabel(const QString &category) {
    if (category == QStringLiteral("system")) {
        return QStringLiteral("Система");
    }
    if (category == QStringLiteral("ssh")) {
        return QStringLiteral("SSH");
    }
    if (category == QStringLiteral("users")) {
        return QStringLiteral("Пользователи");
    }
    if (category == QStringLiteral("ports")) {
        return QStringLiteral("Порты");
    }
    if (category == QStringLiteral("firewall")) {
        return QStringLiteral("Фаервол");
    }
    if (category == QStringLiteral("ssh_keys")) {
        return QStringLiteral("SSH-ключи");
    }
    if (category == QStringLiteral("cron")) {
        return QStringLiteral("Cron");
    }
    if (category == QStringLiteral("packages")) {
        return QStringLiteral("Обновления");
    }
    if (category == QStringLiteral("docker")) {
        return QStringLiteral("Docker");
    }
    if (category == QStringLiteral("resources")) {
        return QStringLiteral("Ресурсы");
    }
    if (category == QStringLiteral("auth_log")) {
        return QStringLiteral("Журнал входов");
    }
    if (category == QStringLiteral("services")) {
        return QStringLiteral("Сервисы");
    }
    return category;
}

QString MainWindow::changeLabel(const QString &change) {
    if (change == QStringLiteral("added")) {
        return QStringLiteral("Добавлено");
    }
    if (change == QStringLiteral("removed")) {
        return QStringLiteral("Удалено");
    }
    if (change == QStringLiteral("changed")) {
        return QStringLiteral("Изменено");
    }
    if (change == QStringLiteral("unknown")) {
        return QStringLiteral("Неизвестно");
    }
    return change;
}

QString MainWindow::findingStateText(const QJsonObject &finding) {
    QStringList parts;
    parts << severityLabel(finding.value(QStringLiteral("severity")).toString());
    QStringList evidence;
    for (const QJsonValue &item : finding.value(QStringLiteral("evidence")).toArray()) {
        const QString text = item.toString();
        if (!text.isEmpty()) {
            evidence << text;
        }
    }
    if (!evidence.isEmpty()) {
        parts << evidence.join(QStringLiteral("; "));
    }
    return parts.join(QStringLiteral(" · "));
}

void MainWindow::setBusy(bool busy) {
    m_scanning = busy;
    m_scanButton->setText(busy ? QStringLiteral("Проверка…") : QStringLiteral("Проверить"));
    m_progressBar->setVisible(busy);
    if (busy) {
        m_progressBar->setRange(0, 100);
        m_progressBar->setValue(0);
        m_progressBar->setFormat(QStringLiteral("0%"));
    }
    updateControls();
}

void MainWindow::updateControls() {
    const bool canInteract = !m_scanning && m_coreReady;
    m_scanButton->setEnabled(canInteract);
    m_serverCombo->setEnabled(canInteract);
    m_redactCheck->setEnabled(canInteract);
    m_historyCombo->setEnabled(canInteract && m_historyCombo->count() > 0);
    m_baselineCombo->setEnabled(canInteract && m_baselineCombo->count() > 0);
    const QString baseId = m_baselineCombo->currentData().toString();
    const QString newId = m_historyCombo->currentData().toString();
    m_compareButton->setEnabled(canInteract && !baseId.isEmpty() && !newId.isEmpty() && baseId != newId);
}

void MainWindow::clearResults() {
    m_findingsTable->setRowCount(0);
    m_summaryLabel->clear();
    m_summaryLabel->setStyleSheet(QString());
    m_serverLabel->clear();
    m_progressBar->setValue(0);
    m_progressBar->setFormat(QStringLiteral("0%"));
    m_currentSnapshotId.clear();
    clearDiff();
}

void MainWindow::clearDiff() {
    m_diffTable->setRowCount(0);
    m_diffSummaryLabel->setText(QStringLiteral("Сравнение появится после выбора базового снимка и нажатия «Сравнить»."));
    m_diffSummaryLabel->setStyleSheet(QString());
    m_tabs->setTabText(1, QStringLiteral("Изменения"));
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
