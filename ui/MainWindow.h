// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

#pragma once

#include <QColor>
#include <QJsonArray>
#include <QJsonObject>
#include <QMainWindow>
#include <QString>

class QCheckBox;
class QComboBox;
class QLabel;
class QProgressBar;
class QPushButton;
class QTableWidget;
class JsonRpcClient;

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(const QString &corePath, QWidget *parent = nullptr);
    ~MainWindow() override;

private slots:
    void onCoreStarted();
    void onCoreStopped();
    void onCoreLog(const QString &message);
    void onCoreTransportError(const QString &message);
    void onNotification(const QString &method, const QJsonObject &params);
    void onScanClicked();

private:
    void setupUi();
    void sendHandshake();
    void loadServers();
    void startScan(const QString &alias, qint64 serverId);
    void rememberServer(const QString &alias, qint64 serverId, const QString &name);
    void setBusy(bool busy);
    void clearResults();
    void setStatus(const QString &text, bool error = false);
    void showError(const QString &message);
    void showSnapshot(const QJsonObject &snapshot);
    void showSummary(const QJsonObject &summary, int findingCount);
    void renderFindings(const QJsonArray &findings);

    static QString severityLabel(const QString &severity);
    static QColor severityColor(const QString &severity);
    static QString probeLabel(const QString &probe);
    static QString friendlyError(int code, const QString &message);

    QString m_corePath;
    JsonRpcClient *m_client = nullptr;
    QComboBox *m_serverCombo = nullptr;
    QCheckBox *m_redactCheck = nullptr;
    QPushButton *m_scanButton = nullptr;
    QLabel *m_statusLabel = nullptr;
    QLabel *m_summaryLabel = nullptr;
    QLabel *m_serverLabel = nullptr;
    QProgressBar *m_progressBar = nullptr;
    QTableWidget *m_findingsTable = nullptr;
    QString m_activeScanId;
    bool m_coreReady = false;
    bool m_scanning = false;
};
