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
class QTabWidget;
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
    void onServerChanged(int index);
    void onHistoryChanged(int index);
    void onCompareClicked();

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
    void loadHistory(const QString &alias, const QString &selectId, bool autoCompare);
    void populateHistory(const QJsonArray &snapshots, const QString &selectId);
    void selectHistorySnapshot(const QString &snapshotId);
    void requestDiff(const QString &baseId, const QString &newId);
    void showDiff(const QJsonObject &diff);
    void renderDiff(const QJsonObject &diff);
    void clearDiff();
    void updateControls();

    static QString severityLabel(const QString &severity);
    static QColor severityColor(const QString &severity);
    static QString probeLabel(const QString &probe);
    static QString friendlyError(int code, const QString &message);
    static QString snapshotStatusLabel(const QString &status);
    static QString formatSnapshotTime(const QString &iso);
    static QString categoryLabel(const QString &category);
    static QString changeLabel(const QString &change);
    static QString findingStateText(const QJsonObject &finding);

    QString m_corePath;
    JsonRpcClient *m_client = nullptr;
    QComboBox *m_serverCombo = nullptr;
    QComboBox *m_historyCombo = nullptr;
    QComboBox *m_baselineCombo = nullptr;
    QCheckBox *m_redactCheck = nullptr;
    QPushButton *m_scanButton = nullptr;
    QPushButton *m_compareButton = nullptr;
    QTabWidget *m_tabs = nullptr;
    QLabel *m_statusLabel = nullptr;
    QLabel *m_summaryLabel = nullptr;
    QLabel *m_diffSummaryLabel = nullptr;
    QLabel *m_serverLabel = nullptr;
    QProgressBar *m_progressBar = nullptr;
    QTableWidget *m_findingsTable = nullptr;
    QTableWidget *m_diffTable = nullptr;
    QString m_activeScanId;
    QString m_currentSnapshotId;
    bool m_coreReady = false;
    bool m_scanning = false;
    bool m_updatingHistory = false;
};
