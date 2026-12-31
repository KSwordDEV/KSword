#pragma once

// ============================================================
// KernelCallbackVerdict.h
// 作用：内核审计 › 回调遍历（回调列表）的判定规则、判定单元格、表格判定筛选与说明条文字。
// 规则来源：等级取自 shared/evidence 的 ArkCallbackRiskScore + ClassifyArkRiskVerdict，
//          输入与 ARK 风险中心 appendCallbacks 相同（状态、来源、模块基址、回调地址、字段位、可信位）。
// 页面的四处如实修正（实现处有注释，需要用户决定后再挪进共享计分）：
// - 私有特征扫描的定位行（只有全局/节点地址，没有回调函数地址）判“提示”，共享计分会把它算成可疑；
// - R0 标出的归属不符（SUSPICIOUS）至少判“可疑”，共享计分没有读这个状态；
// - 查询失败 / 当前不支持 / 截断 / 未知等状态行判“无法检查”，不参与共享计分；
// - 未注册行是查询成功的空结果，固定判“可信”一级（风险中心按普通行计分，常见为低风险），文字仍写“未注册”。
// 线程：Classify / VerdictText / MakeVerdictCell / VerdictFilters 是纯函数，可在工作线程调用；
//      BuildCallbackEnumGuidance 读当前语言，只能在界面线程调用。
// ============================================================

#include "KernelDockVerdictUi.h"
#include "../UI/VerdictPresentation.h"

#include <QString>
#include <QVector>

struct KernelCallbackEnumEntry;
class QTableWidgetItem;

namespace ksword::kernel_callback_verdict
{
    // kCallbackVerdictKindRole 作用：判定单元格上保存判定类别（int），页面专有筛选按它匹配。
    inline constexpr int kCallbackVerdictKindRole = Qt::UserRole + 4102;

    // kCallbackFilterUnresolved 作用：“模块未解析”筛选 id；“无法检查”沿用 ks::ui::kVerdictFilterUnverifiable。
    inline constexpr char kCallbackFilterUnresolved[] = "unresolved";

    // CallbackVerdictKind 作用：回调列表行的判定类别。
    enum class CallbackVerdictKind : int
    {
        Clean = 0,         // Clean：查询成功，共享计分为低风险。
        OwnerMismatch,     // OwnerMismatch：R0 标出回调所属模块与注册驱动不符。
        ModuleUnresolved,  // ModuleUnresolved：有回调地址但没有匹配到已加载模块。
        Locator,           // Locator：私有特征扫描的定位行，只有全局/节点地址，没有回调函数地址。
        UnverifiedSource,  // UnverifiedSource：其它查询成功行，共享计分达到可疑（如私有来源且没有可信来源）。
        NotRegistered,     // NotRegistered：查询成功，该来源没有注册项（等级为可信，不计入无法检查）。
        Unverifiable       // Unverifiable：查询失败、当前不支持、响应截断或未知状态。
    };

    // CallbackVerdict 作用：一行回调的判定结果。
    struct CallbackVerdict
    {
        CallbackVerdictKind kind = CallbackVerdictKind::Clean;          // kind：判定类别。
        ks::ui::VerdictLevel level = ks::ui::VerdictLevel::NotChecked;  // level：统一判定等级。
    };

    // ClassifyCallbackEnum 作用：判定一行回调遍历结果。
    // - 入参 entry：已转换的回调行；返回：判定类别与等级。
    CallbackVerdict ClassifyCallbackEnum(const KernelCallbackEnumEntry& entry);

    // CallbackVerdictSourceText 作用：判定类别的判定短文字中文源串（未翻译）。
    QString CallbackVerdictSourceText(CallbackVerdictKind kind);

    // CallbackEnumVerdictText 作用：判定短文字（当前语言），供判定列、搜索与复制使用；工作线程与界面线程都可调用。
    QString CallbackEnumVerdictText(const KernelCallbackEnumEntry& entry);

    // MakeCallbackEnumVerdictCell 作用：行工厂里生成判定单元格（显示文字、等级、排序键与判定类别角色）。
    // - 不设置底色：整行淡底色由 KernelResultTable 在绘制时按判定列给出；
    // - 返回：新分配的单元格，所有权交给 KernelResultValues::setItem。
    QTableWidgetItem* MakeCallbackEnumVerdictCell(const KernelCallbackEnumEntry& entry);

    // CallbackEnumVerdictFilters 作用：交给 KernelResultTable::setVerdictFilters 的全部判定筛选。
    // - 依次为“全部”“需关注”“模块未解析”“无法检查”，最后是四个计数专用筛选。
    QVector<ks::ui::VerdictCellFilter> CallbackEnumVerdictFilters();

    // BuildCallbackEnumGuidance 作用：选中回调行的“原因 / 建议”（界面线程）；可信行与未注册行返回空说明。
    ksword::kernel_dock_internal::KernelVerdictGuidance BuildCallbackEnumGuidance(const KernelCallbackEnumEntry& entry);
}
