#pragma once

// KernelShadowComparisonTab.h
// 作用：内核 Shadow 比较页声明——逐条对比 SSDT / ShadowSSDT 的
// 当前值与基线，高亮被修改或重定向的服务项。

#include <QWidget>
#include <QPersistentModelIndex>
#include "KernelServiceAuditUi.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <vector>

class QComboBox;
class QCheckBox;
class QLabel;
class QLineEdit;
class QPoint;
class QPushButton;
class QShowEvent;
class QTableWidget;
class QTimer;
namespace ks::ui { class InlineProgressStrip; } // 页内进度行（状态行下方）。

// KernelShadowComparisonTab — 内核 Shadow 比较页。
//
// 用途：选择比较对象（SSDT 或 ShadowSSDT），扫描当前服务表，
// 在单张表中逐条列出序号、函数名、当前地址、所属模块和偏移状态，
// 并提供筛选器以快速定位被修改的条目。
//
// 嵌入方式：放入 KernelDock 的"内核审计与回调"内部 Tab Widget。
class KernelShadowComparisonTab final : public QWidget
{
public:
    // 构造：初始化 UI 组件。
    explicit KernelShadowComparisonTab(QWidget* parent = nullptr);

    // 析构：通知后台线程尽快退出。
    ~KernelShadowComparisonTab() override;

protected:
    // showEvent：首次显示时初始化提示文本。
    void showEvent(QShowEvent* event) override;

private:
    // CompareEntry — 单条比较结果。
    struct CompareEntry
    {
        std::uint32_t serviceIndex = 0;         // serviceIndex：服务表序号。
        QString serviceName;                     // serviceName：函数名。
        std::uint64_t serviceRoutineAddress = 0; // serviceRoutineAddress：当前解析地址。
        std::uint64_t currentTableValue = 0;     // currentTableValue：服务表原始值。
        QString moduleName;                      // moduleName：当前落点所属模块。
        ks::kernel::audit::Ownership ownership = ks::kernel::audit::Ownership::Unknown; // 可核验归属。
        bool shadow = false;                     // shadow：来自 ShadowSSDT 为 true，扫描时写入，不随下拉框变化。
    };

    // RowJumpPlan — 右键菜单或双击时冻结的一行跳转信息。
    // 菜单 exec 是嵌套事件循环，期间 m_entries 可能被新扫描替换，
    // 所以动作只读这份快照，不在菜单关闭后回头按下标取数据。
    struct RowJumpPlan
    {
        bool rowValid = false;          // rowValid：是否命中一条与表格显示一致的结果行。
        std::uint64_t address = 0;      // address：“当前地址”列对应的服务例程地址。
        bool canDisassemble = false;    // canDisassemble：地址是否落在内核半区。
        QString sourceDescription;      // sourceDescription：反汇编窗口显示的来源说明。
        QString pageId;                 // pageId：kernel Dock 的服务表专项页 id。
    };

    // initializeUi：构建工具栏和比较结果表。
    void initializeUi();

    // buildRowJumpPlan：按表格行号冻结该行的跳转信息。
    // - 输入 tableRow：表格视觉行号（排序后也有效），负数表示没有命中行；
    // - 返回：RowJumpPlan；行号无效或表格与数据不一致时 rowValid 为 false。
    RowJumpPlan buildRowJumpPlan(int tableRow) const;

    // showResultContextMenu：比较结果表右键菜单（反汇编此处 / 转到专项页）。
    // - 输入 position：表格视口坐标，来自 customContextMenuRequested；
    // - 复制与导出由共享表格菜单在显示时自动补齐。
    void showResultContextMenu(const QPoint& position);

    // openDisassemblyForRow：双击结果行时打开只读反汇编窗口。
    // - 输入 tableRow：被双击的表格行号；没有内核地址时不做任何事。
    void openDisassemblyForRow(int tableRow);

    // startComparison：按选定的目标在后台线程扫描。
    void startComparison();

    // cancelComparison：请求取消后台扫描。
    void cancelComparison();

    // populateTable：按当前过滤条件将 m_entries 填入表格。
    void populateTable();
    void applyFilter(bool allowDeferred = true);

    // hex64：格式化 64 位值为 "0x" 前缀十六进制。
    static QString hex64(std::uint64_t value);

    // --- UI 控件 ---
    QComboBox* m_targetCombo = nullptr;     // m_targetCombo：选择比较对象（SSDT/ShadowSSDT）。
    QPushButton* m_scanButton = nullptr;    // m_scanButton：开始比较。
    QPushButton* m_cancelButton = nullptr;  // m_cancelButton：取消比较。
    QCheckBox* m_suspiciousOnlyCheck = nullptr; // m_suspiciousOnlyCheck：只看可疑条目。
    QLineEdit* m_filterEdit = nullptr;      // m_filterEdit：文本过滤。
    QLabel* m_statusLabel = nullptr;        // m_statusLabel：扫描状态。
    QLabel* m_summaryLabel = nullptr;       // m_summaryLabel：汇总统计。
    ks::ui::InlineProgressStrip* m_progressStrip = nullptr; // m_progressStrip：扫描进度行（模块快照 → 服务表 → 模块归属）；取消沿用工具栏的取消按钮。
    QTableWidget* m_resultTable = nullptr;  // m_resultTable：比较结果表。

    QTimer* m_filterTimer = nullptr;
    QPersistentModelIndex m_unfilteredSelection;
    int m_unfilteredHorizontalScroll = 0;
    int m_unfilteredVerticalScroll = 0;
    bool m_filterActive = false;
    bool m_columnsSized = false;

    // --- 数据 ---
    std::vector<CompareEntry> m_entries;    // m_entries：全量比较结果。
    std::shared_ptr<std::atomic_bool> m_cancelFlag; // m_cancelFlag：后台取消标志。
    bool m_firstShown = false;              // m_firstShown：首次显示标记。
    bool m_scanning = false;                // m_scanning：扫描进行中标记。
};
