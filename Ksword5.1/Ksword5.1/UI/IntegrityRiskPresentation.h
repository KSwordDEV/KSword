#pragma once

// ============================================================
// IntegrityRiskPresentation.h
// 作用说明：
// 1) Driver Integrity 证据的“类别文字 / 风险位文字 / 风险分级 / 整行高亮”统一出口；
// 2) 此前 KernelDescriptorTableTab、HardwareR0EvidencePage、DriverDock 各抄了一份
//    riskText / classText，新增风险位只补进其中一份，其余几页就会显示空的风险单元格；
// 3) 带 HIDDEN_HOOK 位的行（二级指针被劫持而一级检查看起来干净）必须让用户一眼看出来：
//    整行 Danger 高亮，风险文字以“存在隐藏行为”开头，tooltip 解释为什么只查一级地址会漏。
// 4) 只做展示，不访问驱动，不改变任何检测结论。
// ============================================================

#include <QString>
#include <QVariant>
#include <QtGlobal>

class QTableWidget;

namespace ks::ui
{
    // VerdictLevel 的不透明声明：底层类型固定为 int，与 VerdictPresentation.h 中的定义一致；
    // 本头文件因此不必包含 VerdictPresentation.h（需要枚举值的调用方自行包含它）。
    enum class VerdictLevel : int;
}

namespace ks::ui::integrity
{
    // 证据类文字，覆盖 KSWORD_ARK_DRIVER_INTEGRITY_CLASS_* 全部取值（含 GDT_DESCRIPTOR/START_IO/INTERRUPT_OBJECT），
    // 未知类回退成 "Class(N)"。
    QString classText(quint32 evidenceClass);

    // 风险位文字：全部已知位都要认得（包括最新四个 IDT 位和新的 HIDDEN_HOOK/OBJTYPE_PROC_NON_CORE/PROC_DETOUR/
    // LAYOUT_UNVERIFIED），多个位用统一分隔符连接；有未识别的残余位时追加十六进制兜底；riskFlags==0 返回"正常"。
    // 带 HIDDEN_HOOK 时，文字必须**以"存在隐藏行为"开头**。
    QString riskText(quint32 riskFlags);

    enum class Tier { Clean, Notice, Danger };

    // 分级：
    // - Danger：HIDDEN_HOOK / OWNER_MISMATCH / OUTSIDE_DRIVER_IMAGE / TARGET_NON_EXEC / IDT_BASELINE_CHANGED /
    //   IDT_TABLE_DIVERGED / IDT_TABLE_RELOCATED / DESCRIPTOR_INVALID / DEVICE_LOOP / ATTACHED_LOOP /
    //   CROSS_DRIVER_ATTACH / PROC_DETOUR 中任意一位；
    // - Notice：其余任何非零位，除了“只带 LAYOUT_UNVERIFIED”（那是这一项检查在本机做不了，归 Clean，
    //   但 riskText 仍会写出来）；
    // - Clean：0。
    Tier tierOf(quint32 riskFlags);

    // Shared model/item color and tooltip roles; reads current theme on the GUI thread.
    QVariant riskRoleData(quint32 riskFlags, int role);

    // 整行高亮：对该行每一列设前景色+底色，tooltip 设成 detailText（空则用 riskText）。
    // Tier::Clean 必须把该行每个单元格的 Foreground/Background 清回 QBrush()，
    // 这样表格被重建、行被复用时不会残留旧颜色，交替行底色也能透出来。
    //
    // 使用约定（本实现的补充说明，签名不变）：
    // - 调用时机：该行所有单元格已 setItem 之后；表格若开着排序，请先 setSortingEnabled(false)，
    //   否则改到排序列的单元格会触发重排、使 row 失效（三处现有调用点都是先关排序再重建）；
    // - tooltip：本函数拿不到 riskFlags，因此 detailText 为空时无法回退到 riskText，而是把该行 tooltip 清空
    //   （这样复用行不会残留上一轮“存在隐藏行为”的旧提示）。需要 riskText 兜底请改用 applyRiskRowHighlight；
    // - 调用方自己要保留的 tooltip 请在本函数之后再设。
    void applyRowHighlight(QTableWidget* table, int row, Tier tier, const QString& detailText = QString());

    // ---- 以下是契约之外的追加接口（只增不改，R2 不必使用）----

    // 行 tooltip 文字：riskText(riskFlags)；带 HIDDEN_HOOK 时再追加一句解释——一级地址（IDT 网关 / 对象类型地址）
    // 看起来是干净的，但沿它走到的二级指针被改到了别处，只核对一级地址的检测会漏掉这一项。
    QString tooltipText(quint32 riskFlags);

    // 便捷入口：等价于 applyRowHighlight(table, row, tierOf(riskFlags), tooltipText(riskFlags))，
    // 只是 riskFlags==0 的行不挂 tooltip（每格都弹一句“正常”只是噪音）。
    // 有 riskFlags 在手的调用点优先用它，这样隐藏行为的 tooltip 解释不会漏。
    void applyRiskRowHighlight(QTableWidget* table, int row, quint32 riskFlags);

    // ---- 列表骨架接入用的判定接口（只增不改；上面的 tierOf/applyRowHighlight 保持原样供未迁移页面使用）----

    // unverifiableRiskMask 作用：返回“这一项检查在本机做不了”的风险位集合：
    // UNAVAILABLE | QUERY_FAILED | DYNDATA_UNAVAILABLE | TRUNCATED | LAYOUT_UNVERIFIED。
    // 这些位只说明没有检查成功，不能当作证据。
    quint32 unverifiableRiskMask();

    // verdictLevelOf（只看风险位）作用：完整性风险位 → 界面判定等级。按顺序判断：
    // 1) riskFlags == 0 → Trusted；
    // 2) 含任一 Danger 位（与 tierOf 的 Danger 判据相同）→ Danger，老用户看到的红色行仍是高危；
    // 3) 含 unverifiableRiskMask() 以外的其它位 → Notice（Tier 没有“可疑”一级，这里不另造）；
    // 4) 只剩做不了的位 → Unverifiable（tierOf 把只带 LAYOUT_UNVERIFIED 的行归 Clean，
    //    这里改为“无法检查”：没有检查成功不等同可信，且不计入需关注，计数不变）。
    // 纯函数，工作线程可调用。
    VerdictLevel verdictLevelOf(quint32 riskFlags);

    // verdictLevelOf（风险位 + 置信度）作用：行里带置信度时使用，取下面两者中更严重的一个：
    // - verdictLevelOf(riskFlags)；
    // - shared/evidence 的 ClassifyArkRiskVerdict(ArkDriverIntegrityRiskScore(riskFlags, confidence), false, 0)
    //   为 Danger/Suspicious 时对应的等级（阈值只在 ArkRiskScore.h）。
    // 这样页面的“需关注”至少包含风险中心计入需关注的同一批行，原有高危行也不会降级。
    // 纯函数，工作线程可调用。
    VerdictLevel verdictLevelOf(quint32 riskFlags, quint32 confidence);

    // applyRiskVerdictRow 作用：取代 applyRiskRowHighlight 的骨架版本：
    // - 用 ApplyVerdictCell 写 verdictColumn 的判定单元格（level 与已翻译的 verdictText）；
    // - 用 ApplyVerdictRowTint 按 level 设置整行淡底色（只有高危/可疑着色）；
    // - 每个单元格的悬停说明设为 detailText；detailText 为空时用 tooltipText(riskFlags)，
    //   riskFlags 为 0 时清空悬停说明；
    // - 不改前景色。调用前请暂停表格排序。
    void applyRiskVerdictRow(QTableWidget* table, int row, int verdictColumn, quint32 riskFlags,
        VerdictLevel level, const QString& verdictText, const QString& detailText = QString());
}
