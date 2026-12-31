#pragma once

// ============================================================
// KernelHookVerdict.h
// 作用：内核审计 › Inline Hook 与 IAT/EAT 两页的判定规则、判定单元格、表格判定筛选与说明条文字。
// 规则来源（与 ARK 风险中心同一套输入，页面不写分数线）：
// - Inline：ArkKernelHookRiskScore(行状态, 检测到补丁形态) → ClassifyArkRiskVerdict → VerdictLevelFromArkRiskVerdict；
// - IAT/EAT：ArkKernelHookRiskScore(行状态, 当前目标与期望目标都非 0 且不同) → 同上；
// - 页面只做两处如实修正（实现处有注释）：R0 只会给 CLEAN / INTERNAL_BRANCH / SUSPICIOUS 行状态，
//   其它行状态（读取/解析失败等）一律判“无法检查”；模块内跳转、目标未解析、与磁盘不同三类行
//   带提示位（不加分，只把低于可疑线的行标成“提示”），需关注条数与风险中心一致。
// 线程：Classify* / *VerdictText / Make*VerdictCell / *VerdictFilters 是纯函数，可在工作线程调用；
//      Build*Guidance 读当前语言，只能在界面线程调用。
// ============================================================

#include "KernelDockVerdictUi.h"
#include "../UI/VerdictPresentation.h"

#include <QString>
#include <QVector>

struct KernelInlineHookEntry;
struct KernelIatEatHookEntry;
class QTableWidgetItem;

namespace ksword::kernel_hook_verdict
{
    // kHookVerdictKindRole 作用：判定单元格上保存判定类别（int），页面专有筛选按它匹配。
    inline constexpr int kHookVerdictKindRole = Qt::UserRole + 4100;

    // kHookDiskDiffRole 作用：Inline 判定单元格上保存“内存字节与磁盘文件不同”（bool），与行状态无关。
    inline constexpr int kHookDiskDiffRole = Qt::UserRole + 4101;

    // 页面专有筛选 id（“全部”“需关注”沿用 ks::ui::kVerdictFilterAll / kVerdictFilterAttention）。
    inline constexpr char kInlineFilterUnresolved[] = "unresolved";          // Inline：目标未解析。
    inline constexpr char kInlineFilterDiskDiff[] = "disk_diff";             // Inline：与磁盘不同。
    inline constexpr char kIatFilterImportRedirect[] = "import_redirect";    // IAT/EAT：导入被改向。
    inline constexpr char kIatFilterExportRedirect[] = "export_redirect";    // IAT/EAT：导出被改向。

    // InlineHookVerdictKind 作用：Inline Hook 行的判定类别。
    enum class InlineHookVerdictKind : int
    {
        Clean = 0,        // Clean：R0 判为干净，且没有与磁盘不同。
        OutsideJump,      // OutsideJump：R0 判为 SUSPICIOUS（跳到另一个已加载模块），共享计分恒为高危；判定文字“外跳”。
        InternalJump,     // InternalJump：跳到本模块内部。
        UnresolvedTarget, // UnresolvedTarget：入口被改写，但目标没有匹配到已加载模块（含没有跳转目标的补丁）。
        DiskDiff,         // DiskDiff：R0 判为干净，但开头字节与磁盘文件不同。
        Unverifiable      // Unverifiable：其它行状态（读取 / 解析失败等）。
    };

    // IatEatHookVerdictKind 作用：IAT/EAT 行的判定类别。
    enum class IatEatHookVerdictKind : int
    {
        Clean = 0,       // Clean：R0 判为干净。
        ImportRedirect,  // ImportRedirect：IAT 项指向声明导入模块以外的地址。
        ExportRedirect,  // ExportRedirect：EAT 项指向模块映像以外的地址。
        Unverifiable     // Unverifiable：其它行状态。
    };

    // InlineHookVerdict 作用：一行 Inline Hook 的判定结果。
    struct InlineHookVerdict
    {
        InlineHookVerdictKind kind = InlineHookVerdictKind::Clean;      // kind：判定类别。
        ks::ui::VerdictLevel level = ks::ui::VerdictLevel::NotChecked;  // level：统一判定等级。
        bool diskDiffers = false;                                       // diskDiffers：已取得磁盘基线且字节不同。
    };

    // IatEatHookVerdict 作用：一行 IAT/EAT 的判定结果。
    struct IatEatHookVerdict
    {
        IatEatHookVerdictKind kind = IatEatHookVerdictKind::Clean;      // kind：判定类别。
        ks::ui::VerdictLevel level = ks::ui::VerdictLevel::NotChecked;  // level：统一判定等级。
    };

    // ClassifyInlineHook 作用：按行状态、补丁形态、目标模块与磁盘基线判定一行 Inline Hook。
    // - 入参 entry：已转换的 Inline Hook 行；返回：判定类别、等级与磁盘差异标记。
    InlineHookVerdict ClassifyInlineHook(const KernelInlineHookEntry& entry);

    // ClassifyIatEatHook 作用：按行状态、类别（IAT/EAT）与目标差异判定一行 IAT/EAT。
    // - 入参 entry：已转换的 IAT/EAT 行；返回：判定类别与等级。
    IatEatHookVerdict ClassifyIatEatHook(const KernelIatEatHookEntry& entry);

    // InlineHookVerdictSourceText / IatEatHookVerdictSourceText 作用：判定类别的判定短文字中文源串（未翻译）。
    QString InlineHookVerdictSourceText(InlineHookVerdictKind kind);
    QString IatEatHookVerdictSourceText(IatEatHookVerdictKind kind);

    // InlineHookVerdictText / IatEatHookVerdictText 作用：判定短文字（当前语言），供判定列、搜索与复制使用。
    // - 调用方式：工作线程（行工厂）与界面线程（复制 TSV）都可调用，翻译走 kernelSourceText。
    QString InlineHookVerdictText(const KernelInlineHookEntry& entry);
    QString IatEatHookVerdictText(const KernelIatEatHookEntry& entry);

    // MakeInlineHookVerdictCell / MakeIatEatHookVerdictCell 作用：行工厂里生成判定单元格。
    // - 写入显示文字、判定等级与排序键（MakeVerdictTableItem），以及判定类别（和 Inline 的磁盘差异）附加角色；
    // - 不设置底色：整行淡底色由 KernelResultTable 在绘制时按判定列给出；
    // - 返回：新分配的单元格，所有权交给 KernelResultValues::setItem。
    QTableWidgetItem* MakeInlineHookVerdictCell(const KernelInlineHookEntry& entry);
    QTableWidgetItem* MakeIatEatHookVerdictCell(const KernelIatEatHookEntry& entry);

    // InlineHookVerdictFilters / IatEatHookVerdictFilters 作用：交给 KernelResultTable::setVerdictFilters 的全部判定筛选。
    // - 依次为“全部”“需关注”、页面专有筛选，最后是四个计数专用筛选；谓词只读判定单元格角色，不捕获任何变量。
    QVector<ks::ui::VerdictCellFilter> InlineHookVerdictFilters();
    QVector<ks::ui::VerdictCellFilter> IatEatHookVerdictFilters();

    // BuildInlineHookGuidance / BuildIatEatHookGuidance 作用：选中行的“原因 / 建议”（界面线程）。
    // - 原因引用已采集的字段（模块、函数、补丁形态、目标、磁盘比对结论、字节）；建议只提本页右键菜单里真实存在的项；
    // - 可信行返回空说明（说明条隐藏）。
    ksword::kernel_dock_internal::KernelVerdictGuidance BuildInlineHookGuidance(const KernelInlineHookEntry& entry);
    ksword::kernel_dock_internal::KernelVerdictGuidance BuildIatEatHookGuidance(const KernelIatEatHookEntry& entry);
}
