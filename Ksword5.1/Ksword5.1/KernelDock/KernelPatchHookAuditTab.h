#pragma once

// KernelPatchHookAuditTab.h
// 作用：统一内核修改审计页声明——将 Inline Hook、IAT/EAT、SSDT、
// ObjectType 方法指针和驱动完整性审计合并在一张表中按风险等级展示。
// 实现分三个文件：KernelPatchHookAuditTab.cpp（界面、填表、筛选、跳转）、
// KernelPatchHookAuditScan.cpp（后台子扫描）、KernelPatchHookAuditTab.Verdict.cpp（统一列表骨架）。

#include <QWidget>
#include <QDateTime>
#include <QElapsedTimer>
#include <QPersistentModelIndex>
#include <QVector>
#include "KernelServiceAuditUi.h"
#include "../UI/VerdictPresentation.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <vector>

class QComboBox;
class QLineEdit;
class QPoint;
class QPushButton;
class QShowEvent;
class QTableWidget;
class QTimer;
class QVBoxLayout;

namespace ks::ui
{
    class CollectionSummaryLine;
    class InlineProgressStrip;
    class ResultFilterBar;
    class VerdictGuidanceStrip;
}

// KernelPatchHookAuditTab — 统一内核修改审计页。
//
// 用途：一键扫描所有内核 hook/patch 类型（Inline Hook、IAT/EAT Hook、
// SSDT/ShadowSSDT 篡改、ObjectType 方法指针重定向、驱动完整性证据），
// 结果汇入同一张表格按风险分级展示。
//
// 嵌入方式：放入 KernelDock 的"内核审计与回调"内部 Tab Widget。
// 首次显示时不自动扫描，由用户点击"开始审计"触发。
class KernelPatchHookAuditTab final : public QWidget
{
public:
    // 构造：初始化 UI 组件。
    explicit KernelPatchHookAuditTab(QWidget* parent = nullptr);

    // 析构：通知后台线程尽快退出。
    ~KernelPatchHookAuditTab() override;

    // applyVerdictFilter：
    // - 作用：带筛选跳转（KernelDock::applyNavigationFilter 的 "audit.unified"）切换判定筛选标签；
    // - 调用方式：Dock 按 objectName "ksKernelPatchHookAuditTab" 找到本页再调用；
    // - 入参 filterId：筛选 id（all / attention / notice / unverifiable）；
    // - 返回：id 不认识时返回 false，且不清空搜索词与类别；认识时清空搜索词、类别回到“全部类别”，
    //   再切换标签并重新筛选，切换成功返回 true；
    // - 只筛选已有结果，从不启动审计。
    bool applyVerdictFilter(const QString& filterId);

protected:
    // showEvent：首次绘制前消费本页主题绑定。
    void showEvent(QShowEvent* event) override;

private:
    // AuditColumn：结果表格逻辑列号；判定列追加在最后，显示时移到“类别”右侧。
    enum AuditColumn : int
    {
        ColCategory = 0,    // 检测类别列。
        ColModule,          // 模块列。
        ColTarget,          // 目标标识列。
        ColAddress,         // 当前地址列。
        ColExpected,        // 期望地址列。
        ColRisk,            // 风险等级列（Critical/Warning/Info 原文，导出时保留）。
        ColCurrentBytes,    // 当前字节列。
        ColBaselineBytes,   // 基线字节列。
        ColDetail,          // 详情列。
        ColVerdict,         // 判定列（统一判定等级）。
        ColCount
    };

    // AuditEntry — 统一审计结果条目。
    // 不同检测类型的发现被转化为统一格式在同一张表中展示。
    struct AuditEntry
    {
        ks::kernel::audit::Category category = ks::kernel::audit::Category::Inline; // 稳定类别身份。
        QString moduleName;             // moduleName：所属或宿主模块名。
        QString targetName;             // targetName：函数名、服务号、类型名等标识。
        std::uint64_t address = 0;      // address：当前地址或跳转目标。
        std::uint64_t expected = 0;     // expected：期望/基线地址（无基线时为 0）。
        QString riskLevel;              // riskLevel：风险等级文本（Critical/Warning/Info）。
        QString detail;                 // detail：补充说明。
        QString currentBytes;           // currentBytes：当前字节十六进制（如适用）。
        QString baselineBytes;          // baselineBytes：基线字节十六进制（如适用）。
        std::uint32_t hookStatus = 0;   // hookStatus：Inline/IAT/EAT 行的 KSWORD_ARK_KERNEL_HOOK_STATUS_*，其它类别为 0。
        std::uint32_t riskFlags = 0;    // riskFlags：ObjectType/驱动完整性行的 KSWORD_ARK_DRIVER_INTEGRITY_RISK_*，其它类别为 0。
        ks::kernel::audit::Ownership ownership = ks::kernel::audit::Ownership::Unknown; // ownership：SSDT/ShadowSSDT 行的服务归属。
        ks::ui::VerdictLevel verdictLevel = ks::ui::VerdictLevel::NotChecked; // verdictLevel：后台线程按原始字段算出的统一判定。
    };

    // RowJumpPlan — 右键菜单或双击时冻结的一行跳转信息。
    // 菜单 exec 是嵌套事件循环，期间 m_allEntries 可能被新扫描替换，
    // 所以动作只读这份快照，不在菜单关闭后回头按下标取数据。
    struct RowJumpPlan
    {
        bool rowValid = false;          // rowValid：是否命中一条与表格显示一致的结果行。
        std::uint64_t address = 0;      // address：“当前地址”列对应的地址，供反汇编使用。
        bool canDisassemble = false;    // canDisassemble：地址是否落在内核半区。
        QString sourceDescription;      // sourceDescription：反汇编窗口显示的来源说明。
        QString pageId;                 // pageId：kernel Dock 的专项页 id，空表示没有对应页面。
    };

    // initializeUi：构建工具栏、过滤器和结果表格。
    void initializeUi();

    // buildRowJumpPlan：按表格行号冻结该行的跳转信息。
    // - 输入 tableRow：表格视觉行号（排序后也有效），负数表示没有命中行；
    // - 返回：RowJumpPlan；行号无效或表格与数据不一致时 rowValid 为 false。
    RowJumpPlan buildRowJumpPlan(int tableRow) const;

    // showResultContextMenu：结果表右键菜单（反汇编此处 / 转到专项页）。
    // - 输入 position：表格视口坐标，来自 customContextMenuRequested；
    // - 复制与导出由共享表格菜单在显示时自动补齐。
    void showResultContextMenu(const QPoint& position);

    // openDisassemblyForRow：双击结果行时打开只读反汇编窗口。
    // - 输入 tableRow：被双击的表格行号；没有内核地址时不做任何事。
    void openDisassemblyForRow(int tableRow);

    // specialPageIdForCategory：把审计类别映射到 kernel Dock 专项页 id。
    // - 输入 category：结果行的稳定类别；
    // - 返回：页面 id；没有对应专项页的类别返回空串。
    static QString specialPageIdForCategory(ks::kernel::audit::Category category);

    // startFullAudit：在后台线程启动全类型扫描。
    void startFullAudit();

    // cancelAudit：请求取消正在进行的后台扫描。
    void cancelAudit();

    // populateTable：按当前过滤条件将 m_allEntries 填入表格。
    void populateTable();
    void applyFilter(bool allowDeferred = true);

    // ---- 判定骨架（实现在 KernelPatchHookAuditTab.Verdict.cpp）----

    // verdictLevelForEntry：
    // - 作用：按条目原始字段算统一判定等级（风险列为 Critical 的行恒为高危，保证需关注包含全部 Critical）；
    // - 调用方式：后台线程在全部子扫描结束后对每条结果调用一次；纯函数，不读主题与语言；
    // - 入参 entry：审计条目；返回：判定等级。
    static ks::ui::VerdictLevel verdictLevelForEntry(const AuditEntry& entry);
    // createVerdictFilterBar：
    // - 作用：创建判定筛选标签（全部 / 需关注 / 提示 / 无法检查），连接筛选变化到 applyFilter；
    // - 调用方式：initializeUi 搭筛选行时调用一次；返回：筛选标签控件，父对象为本页。
    QWidget* createVerdictFilterBar();
    // installVerdictPanels：
    // - 作用：给判定列装着色文字委托、移动显示位置、挂主题切换重新着色，并在表格下方加入说明条与摘要行；
    // - 调用方式：initializeUi 在结果表加入根布局之后调用一次；入参 rootLayout：本页根布局。
    void installVerdictPanels(QVBoxLayout* rootLayout);
    // applyEntryVerdict：
    // - 作用：写一行的判定单元格与整行判定底色；
    // - 调用方式：populateTable 在关闭排序、填完该行后调用；入参 tableRow：行号；entry：该行条目。
    void applyEntryVerdict(int tableRow, const AuditEntry& entry);
    // verdictFilterActive：当前判定标签是否在筛选（不是“全部”）；applyFilter 计入“筛选生效”状态。
    bool verdictFilterActive() const;
    // verdictRowVisible：
    // - 作用：判断某行是否属于当前判定标签；入参 tableRow：行号；返回 true 表示接受。
    bool verdictRowVisible(int tableRow) const;
    // refreshVerdictSummary：
    // - 作用：刷新标签计数（类别下拉框范围内全部行，不受文字搜索影响）与页底采集摘要行；
    // - 调用方式：initializeUi 末尾（首帧计数为 0）、applyFilter 末尾、审计开始与阶段完成时调用；
    //   审计进行中摘要行附带 m_stageSummaryText 的阶段文字。
    void refreshVerdictSummary();
    // refreshVerdictGuidance：按当前选中行刷新“原因 / 建议”说明条；选中变化与重新填表后调用。
    void refreshVerdictGuidance();
    // entryForRow：
    // - 作用：按表格行号取回与该行显示一致的条目（第 0 列下标 + “目标”“当前地址”两列核对）；
    // - 返回：条目指针；行号无效或表格与数据不一致时返回 nullptr；下一次结果提交后失效。
    const AuditEntry* entryForRow(int tableRow) const;

    // --- 各子扫描函数（static，不访问成员，可在后台线程安全调用；实现在 KernelPatchHookAuditScan.cpp）---

    // scanInlineHooks：扫描 Inline Hook，可疑项追加到 out。
    static void scanInlineHooks(
        std::vector<AuditEntry>& out,
        const std::shared_ptr<std::atomic_bool>& cancel,
        std::vector<ks::kernel::audit::QueryIssue>& issues);

    // scanIatEatHooks：扫描 IAT/EAT 重定向，可疑项追加到 out。
    static void scanIatEatHooks(
        std::vector<AuditEntry>& out,
        const std::shared_ptr<std::atomic_bool>& cancel,
        std::vector<ks::kernel::audit::QueryIssue>& issues);

    // scanSsdtEntries：扫描 SSDT 和 ShadowSSDT，非内核模块的服务追加。
    static void scanSsdtEntries(
        std::vector<AuditEntry>& out,
        const std::shared_ptr<std::atomic_bool>& cancel,
        std::vector<ks::kernel::audit::QueryIssue>& issues);

    // scanObjectTypeProcedures：扫描 ObjectType 方法指针，有风险的追加。
    static void scanObjectTypeProcedures(
        std::vector<AuditEntry>& out,
        const std::shared_ptr<std::atomic_bool>& cancel,
        std::vector<ks::kernel::audit::QueryIssue>& issues);

    // scanDriverIntegrity：查询 CPU/IDT 完整性（有风险标志的行追加）并逐个已加载驱动查询完整性（可疑及以上的行追加）。
    static void scanDriverIntegrity(
        std::vector<AuditEntry>& out,
        const std::shared_ptr<std::atomic_bool>& cancel,
        std::vector<ks::kernel::audit::QueryIssue>& issues);

    // hex64：格式化 64 位值为 "0x" 前缀十六进制字符串。
    static QString hex64(std::uint64_t value);

    // bytesToHex：将字节向量转为空格分隔的十六进制字符串。
    static QString bytesToHex(const std::vector<std::uint8_t>& bytes);

    // riskSortKey：返回风险等级的排序权重（Critical=0, Warning=1, Info=2）。
    static int riskSortKey(const QString& risk);

    // --- UI 控件 ---
    QLineEdit* m_filterEdit = nullptr;          // m_filterEdit：文本过滤输入。
    QComboBox* m_categoryFilterCombo = nullptr; // m_categoryFilterCombo：类别过滤。
    QPushButton* m_scanButton = nullptr;        // m_scanButton：开始审计。
    QPushButton* m_cancelButton = nullptr;      // m_cancelButton：取消审计。
    QTableWidget* m_resultTable = nullptr;      // m_resultTable：统一结果表。
    ks::ui::ResultFilterBar* m_verdictFilterBar = nullptr;   // m_verdictFilterBar：带计数的判定筛选标签（取代原风险下拉框）。
    ks::ui::VerdictGuidanceStrip* m_guidanceStrip = nullptr; // m_guidanceStrip：选中结果行时的“原因 / 建议”说明条。
    ks::ui::CollectionSummaryLine* m_summaryLine = nullptr;  // m_summaryLine：采集摘要行，浮在结果表底部（覆盖层），本页唯一的采集状态显示。
    QVector<ks::ui::VerdictCellFilter> m_verdictFilters;     // m_verdictFilters：与筛选标签一一对应的判定单元格谓词。

    QTimer* m_filterTimer = nullptr;
    QPersistentModelIndex m_unfilteredSelection;
    int m_unfilteredHorizontalScroll = 0;
    int m_unfilteredVerticalScroll = 0;
    bool m_filterActive = false;
    bool m_columnsSized = false;

    // --- 数据 ---
    std::vector<AuditEntry> m_allEntries;       // m_allEntries：全量审计结果。
    std::shared_ptr<std::atomic_bool> m_cancelFlag; // m_cancelFlag：后台取消标志。
    bool m_scanning = false;                    // m_scanning：扫描进行中标记。
    bool m_hasResult = false;                   // m_hasResult：是否已完成过至少一轮审计（含取消与部分失败）。
    bool m_lastCancelled = false;               // m_lastCancelled：最近一轮是否被取消。
    std::vector<ks::kernel::audit::QueryIssue> m_lastIssues; // m_lastIssues：最近一轮的查询失败与覆盖缺口。
    QDateTime m_sampledAt;                      // m_sampledAt：最近一轮审计完成的时间。
    qint64 m_lastElapsedMs = -1;                // m_lastElapsedMs：最近一轮审计耗时毫秒，未知时为 -1。
    QElapsedTimer m_auditTimer;                 // m_auditTimer：本轮审计计时器，开始审计时启动。

    // --- 页内进度 ---
    ks::ui::InlineProgressStrip* m_progressStrip = nullptr; // m_progressStrip：状态行下方的阶段进度行，跨多次审计复用。
    std::vector<int> m_stageFindingCounts;      // m_stageFindingCounts：已完成子扫描各自的可疑项数量，下标即阶段序号，-1 表示该阶段未跑完。
    QString m_stageSummaryText;                 // m_stageSummaryText：扫描中摘要行附带的阶段文字（已翻译，如“已完成：Inline Hook 发现 3 项”），开始审计时清空。
};
