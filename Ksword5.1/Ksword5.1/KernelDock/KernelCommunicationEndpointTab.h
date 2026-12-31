#pragma once

// ============================================================
// KernelCommunicationEndpointTab.h
// 作用说明：
// 1) 提供通信端点对象命名空间聚合视图；
// 2) 复用目录递归 Worker 只读枚举 ALPC/RPC 相关命名对象；
// 3) 不使用句柄枚举，不新增 R0 协议。
// ============================================================

#include "KernelObjectDirectoryDeepWorker.h"

#include <QWidget>

#include <atomic>
#include <array>
#include <limits>
#include <vector>

class QLabel;
class QLineEdit;
class QPushButton;
class QPoint;
class QTableWidget;
class QTableWidgetItem;
class QTimer;

namespace ks::ui
{
    class InlineProgressStrip; // 页内进度行（工具栏下方），定义见 UI/InlineProgressStrip.h。
}

class KernelCommunicationEndpointTab final : public QWidget
{
public:
    explicit KernelCommunicationEndpointTab(QWidget* parent = nullptr);
    ~KernelCommunicationEndpointTab() override = default;

private:
    void initializeUi();
    void initializeConnections();
    void refreshAsync();
    void applyRefreshResult(std::vector<KernelObjectDirectoryDeepEntry> rows, const QString& errorText, bool success);
    void rebuildTable();
    void applyFilter(bool allowDeferred = true);
    void showContextMenu(const QPoint& localPosition);
    void copyCurrentRow() const;

    // buildDiagnosticText：
    // - 输入：通信对象枚举失败、无结果或筛选无命中的原因；
    // - 处理：补充筛选关键字和通信对象页的数据来源说明；
    // - 返回：可放入状态列/复制行的紧凑诊断文本。
    QString buildDiagnosticText(const QString& reasonText) const;

    // insertDiagnosticRow：
    // - 输入：诊断标题和详情文本；
    // - 处理：向表格插入一行可复制的诊断占位；
    // - 返回：无返回值，只更新 UI。
    void insertDiagnosticRow(const QString& titleText, const QString& detailText);

    bool rowMatchesFilter(const KernelObjectDirectoryDeepEntry& entry, const QString& keyword) const;
    static bool isCommunicationEndpoint(const KernelObjectDirectoryDeepEntry& entry);
    static QTableWidgetItem* readOnlyItem(const QString& text);

private:
    QPushButton* m_refreshButton = nullptr;
    QLineEdit* m_filterEdit = nullptr;
    QLabel* m_statusLabel = nullptr;
    ks::ui::InlineProgressStrip* m_progressStrip = nullptr; // m_progressStrip：工具栏下方的刷新进度行（根目录 → RPC Control 两阶段），跨多次刷新复用。
    QTableWidget* m_table = nullptr;
    QTimer* m_filterTimer = nullptr;
    std::array<QTableWidgetItem*, 5> m_diagnosticItems{};
    bool m_snapshotSucceeded = true;
    QString m_snapshotError;
    bool m_filterActive = false;
    std::size_t m_unfilteredSourceIndex = std::numeric_limits<std::size_t>::max();
    int m_unfilteredHorizontalScroll = 0;
    int m_unfilteredVerticalScroll = 0;

    std::atomic_bool m_refreshing{ false };
    std::vector<KernelObjectDirectoryDeepEntry> m_rows;
};
