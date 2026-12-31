#pragma once

// ============================================================
// IntegrityRiskPresentation.h
// 作用说明：
// 1) Driver Integrity 证据的“类别文字 / 风险位文字 / 风险分级 / 整行高亮”统一出口；
// 2) 此前 KernelDescriptorTableTab、HardwareR0EvidencePage、DriverDock 各抄了一份
//    riskText / classText，新增风险位只补进其中一份，其余几页就会显示空的风险单元格；
// 3) 带 HIDDEN_HOOK 位的行（二级指针被劫持而一级检查看起来干净）必须让用户一眼看出来：
//    整行 Danger 高亮，风险文字以“存在隐藏行为”开头，tooltip 解释为什么只查一级地址会漏。
// 4) 只做展示，不访问驱动，不改变任何检测结论；
// 5) 分级与判定都来自 shared/evidence/ArkRiskVerdictRules（列表页、风险中心、首页共用的判定表），
//    本文件只把共享判定映射成老三档颜色（Tier）或界面判定等级（VerdictLevel），不再自带“高危位集合”。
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

    // tierOf（只看风险位）作用：老三档整行颜色；证据类未知、不计分数，只看共享判定表的等级下限：
    // - Danger：共享判定为高危（HIDDEN_HOOK / PROC_DETOUR / OUTSIDE_DRIVER_IMAGE 等）；
    // - Notice：共享判定为可疑或提示，或检查没做成且不只是 LAYOUT_UNVERIFIED（如查询失败）；
    // - Clean：0、只带 LAYOUT_UNVERIFIED（本机做不了这项检查，riskText 仍会写出来）、
    //   或只带不贡献等级的位（CROSS_DRIVER_ATTACH）。
    // 纯函数，工作线程可调用。
    Tier tierOf(quint32 riskFlags);

    // tierOf（风险位 + 置信度 + 证据类）作用：与完整性页判定同一张表（行判定 = 判定表下限与分数取更严重者），
    // 再按上面的规则映射成老三档。证据类为 KSWORD_ARK_DRIVER_INTEGRITY_CLASS_*，不知道时传 0。
    // 纯函数，工作线程可调用。
    Tier tierOf(quint32 riskFlags, quint32 confidence, quint32 evidenceClass);

    // Shared model/item color and tooltip roles; reads current theme on the GUI thread.
    QVariant riskRoleData(quint32 riskFlags, int role);

    // riskRoleData（已知分级）作用：模型 data() 用；tier 通常在工作线程用三参 tierOf 预先算好。
    // - Foreground/Background：Clean 返回无效 QVariant（让视图调色板生效），其余返回该档颜色；
    // - ToolTip：riskFlags 为 0 时空串，否则 tooltipText(riskFlags)；其它角色返回无效 QVariant。
    // 读当前主题，只能在界面线程调用。
    QVariant riskRoleData(Tier tier, quint32 riskFlags, int role);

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

    // applyRiskRowHighlight（带置信度与证据类）作用：同上，但分级用 tierOf(riskFlags, confidence, evidenceClass)，
    // 与完整性页判定同一张表；行里有置信度与证据类的页面（描述符表、FastIo 证据表等）用这个版本。
    void applyRiskRowHighlight(QTableWidget* table, int row, quint32 riskFlags, quint32 confidence, quint32 evidenceClass);

    // sharedRiskScore 作用：与风险中心同一套加法分数（shared/evidence ArkDriverIntegrityRiskScore），只用于排序与显示。
    // 驱动协议里的 row.riskScore 是另一套权重，界面不再显示它。纯函数，工作线程可调用。
    double sharedRiskScore(quint32 riskFlags, quint32 confidence);

    // sharedRiskScoreText 作用：sharedRiskScore 的显示文字，保留一位小数（与风险中心分数列写法相同）。
    QString sharedRiskScoreText(quint32 riskFlags, quint32 confidence);

    // ---- 列表骨架接入用的判定接口（与上面的 tierOf 同源于 shared/evidence 判定表；老三档颜色供未迁移页面使用）----

    // unverifiableRiskMask 作用：返回“这一项检查在本机做不了”的风险位集合：
    // UNAVAILABLE | QUERY_FAILED | DYNDATA_UNAVAILABLE | TRUNCATED | LAYOUT_UNVERIFIED。
    // 这些位只说明没有检查成功，不能当作证据。
    quint32 unverifiableRiskMask();

    // verdictLevelOf（只看风险位）作用：完整性风险位 → 界面判定等级，证据类未知、不计分数
    // （shared/evidence ClassifyArkDriverIntegrityFlags）。按判定表：
    // 0 → Trusted；只带不贡献等级的位（CROSS_DRIVER_ATTACH）→ Trusted；只剩做不了的位 → Unverifiable；
    // 其余取各位下限中最高的一个（可能是 Notice / Suspicious / Danger）。行里没有置信度的页面使用。
    // 纯函数，工作线程可调用。
    VerdictLevel verdictLevelOf(quint32 riskFlags);

    // verdictLevelOf（风险位 + 置信度）作用：等价于 verdictLevelOf(riskFlags, confidence, 0)（证据类未知）。
    // 纯函数，工作线程可调用。
    VerdictLevel verdictLevelOf(quint32 riskFlags, quint32 confidence);

    // verdictLevelOf（风险位 + 置信度 + 证据类）作用：与风险中心、首页同一套行判定
    // （shared/evidence ClassifyArkDriverIntegrityRow：判定表下限与分数判定取更严重者，分数只在达到可疑 / 高危时参与），
    // 再映射成界面等级（低风险 → Trusted，检查没做成 → Unverifiable）。
    // 入参 evidenceClass 为 KSWORD_ARK_DRIVER_INTEGRITY_CLASS_*，不知道时传 0。纯函数，工作线程可调用。
    VerdictLevel verdictLevelOf(quint32 riskFlags, quint32 confidence, quint32 evidenceClass);

    // applyRiskVerdictRow 作用：取代 applyRiskRowHighlight 的骨架版本：
    // - 用 ApplyVerdictCell 写 verdictColumn 的判定单元格（level 与已翻译的 verdictText）；
    // - 用 ApplyVerdictRowTint 按 level 设置整行淡底色（只有高危/可疑着色）；
    // - 每个单元格的悬停说明设为 detailText；detailText 为空时用 tooltipText(riskFlags)，
    //   riskFlags 为 0 时清空悬停说明；
    // - 不改前景色。调用前请暂停表格排序。
    void applyRiskVerdictRow(QTableWidget* table, int row, int verdictColumn, quint32 riskFlags,
        VerdictLevel level, const QString& verdictText, const QString& detailText = QString());
}
