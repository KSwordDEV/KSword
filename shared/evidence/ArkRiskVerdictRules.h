#pragma once

// ARK 判定表 —— 驱动 / CPU 完整性风险位与内核回调行的统一判定规则。
//
// 为什么需要这张表：
// - 原先同一行有三套说法：列表页按“高危位集合”整行标红，风险中心按加法分数判定，
//   驱动自己再写一个 row.riskScore；同一条证据会同时出现“高危 / 30 分 / 9 分”。
// - 现在列表页、风险中心、首页都调用这里：每个风险位（必要时再看证据类）给出一个“等级下限”，
//   行等级 = 下限与分数判定中更严重的一个。加法分数（ArkRiskScore.h）只用于排序和导出。
//
// 用户确定的等级（风险位单独出现时）：
// - OWNER_MISMATCH：派遣类证据（MajorFunction / FastIo / StartIo）为提示；
//   DriverObject、KLDR 对齐行（PsLoadedModules / DriverSection）、设备链根为可疑；
//   中断对象行总与 HIDDEN_HOOK 同时出现，由 HIDDEN_HOOK 定为高危；其它或未知证据类按最常见的派遣类处理为提示。
// - DEVICE_LOOP、ATTACHED_LOOP：提示（无锁遍历时一次读到更像读取竞争）。
// - CROSS_DRIVER_ATTACH：只显示文字，不贡献等级（PnP 设备栈的正常形态）。
// - DESCRIPTOR_INVALID：IDT 证据为可疑，GDT 证据为提示，未知证据类按 IDT 处理；
//   同一行带 QUERY_FAILED 时是读取失败，只按无法检查计。
// - TARGET_NON_EXEC 与 IDT 基线 / 各核不一致 / 被搬迁三个位：可疑。
// - 未讨论的位保持列表页原等级：HIDDEN_HOOK、PROC_DETOUR、OUTSIDE_DRIVER_IMAGE 为高危；
//   UNAVAILABLE、QUERY_FAILED、DYNDATA_UNAVAILABLE、TRUNCATED、LAYOUT_UNVERIFIED 为无法检查；
//   其余已知位与未识别的位为提示。
//
// 回调行沿用回调列表页原有的四处修正（定位行为提示、R0 标出的 SUSPICIOUS 至少可疑、
// 查询失败 / 不支持 / 截断 / 未知状态为无法检查、未注册为查询成功的空结果）。
//
// C++20、Qt-free、Win32-free，只用标准库；协议值用 ArkRiskScore.h 的 ArkRiskBits 镜像。

#include "ArkRiskScore.h"

#include <cstddef>
#include <cstdint>

namespace Ksword::Evidence {

// ------------------------------------------------------------
// 一、驱动 / CPU 完整性：风险位 → 等级下限。
// ------------------------------------------------------------

// ArkRiskFloor：一个风险位能保证的最低等级。数值顺序即严重程度顺序。
enum class ArkRiskFloor : int {
    None = 0,          // 只显示文字，不贡献等级（如 CROSS_DRIVER_ATTACH）
    Unverifiable = 1,  // 这一项检查没做成，结果未知
    Notice = 2,        // 提示：值得看一眼，不计入需关注
    Suspicious = 3,    // 可疑：计入需关注
    Danger = 4,        // 高危：计入需关注
};

// kArkEvidenceClassAny：判定表里“适用于任意证据类”的通配值；调用方不知道证据类时也传它。
inline constexpr std::uint32_t kArkEvidenceClassAny = 0U;

// ArkDriverIntegrityFloorRule：判定表的一行。
struct ArkDriverIntegrityFloorRule final {
    std::uint32_t riskBit;           // 单个 KSWORD_ARK_DRIVER_INTEGRITY_RISK_* 位
    std::uint32_t evidenceClass;     // 适用的证据类；kArkEvidenceClassAny 表示该位的默认规则
    std::uint32_t unverifiableWith;  // 同一行同时带这些位时，本位只按“无法检查”计；0 表示没有这条例外
    ArkRiskFloor floor;              // 等级下限
    const char* ruleId;              // 稳定英文 id（测试与诊断导出使用），全表唯一
};

// ArkDriverIntegrityFloorTable：判定表的只读视图。
struct ArkDriverIntegrityFloorTable final {
    const ArkDriverIntegrityFloorRule* rules = nullptr;  // 第一行
    std::size_t count = 0;                               // 行数
};

// ArkDriverIntegrityFloorRules：取整张判定表。
// 调用：无入参；返回静态表视图，生命周期为整个进程，无需释放。
// 同一风险位可有多行：先有按证据类区分的行，最后是该位的默认行（evidenceClass 为 kArkEvidenceClassAny）。
ArkDriverIntegrityFloorTable ArkDriverIntegrityFloorRules() noexcept;

// FindArkDriverIntegrityFloorRule：按风险位与证据类查规则。
// 调用：入参 riskBit 为单个风险位，evidenceClass 为证据类（不知道时传 kArkEvidenceClassAny）；
// 返回证据类完全相同的规则，没有时返回该位的默认规则；表里没有该位时返回 nullptr。
const ArkDriverIntegrityFloorRule* FindArkDriverIntegrityFloorRule(std::uint32_t riskBit, std::uint32_t evidenceClass) noexcept;

// ArkDriverIntegrityBitFloor：一行里某个风险位的等级下限。
// 调用：入参 riskBit 为单个风险位，riskFlags 为该行全部风险位（用于“同时带 QUERY_FAILED”这类例外），
// evidenceClass 为证据类；返回等级下限。表里没有的位按提示处理。
ArkRiskFloor ArkDriverIntegrityBitFloor(std::uint32_t riskBit, std::uint32_t riskFlags, std::uint32_t evidenceClass) noexcept;

// ArkDriverIntegrityRowFloor：一行全部风险位的等级下限（逐位取最高）。
// 调用：入参 riskFlags 为该行风险位，evidenceClass 为证据类；riskFlags 为 0 时返回 None。
ArkRiskFloor ArkDriverIntegrityRowFloor(std::uint32_t riskFlags, std::uint32_t evidenceClass) noexcept;

// ArkRiskVerdictFromFloor：等级下限 → 判定。
// 调用：入参 floorLevel 为下限；返回 None→LowRisk、Unverifiable→Unavailable、Notice→Notice、
// Suspicious→Suspicious、Danger→Danger，超出范围按 Notice 处理。
ArkRiskVerdict ArkRiskVerdictFromFloor(ArkRiskFloor floorLevel) noexcept;

// ClassifyArkDriverIntegrityFlags：只看风险位与证据类的行判定（行里没有置信度时使用）。
// 调用：入参 riskFlags 为该行风险位，evidenceClass 为证据类；返回判定。
// riskFlags 为 0 → LowRisk；只剩无法检查的位 → Unavailable（不是状态行，只表示检查没做成）。
ArkRiskVerdict ClassifyArkDriverIntegrityFlags(std::uint32_t riskFlags, std::uint32_t evidenceClass) noexcept;

// ClassifyArkDriverIntegrityRow：驱动 / CPU 完整性行的判定（列表页、风险中心、首页共用）。
// 调用：入参 riskFlags 为该行风险位，confidence 为置信度，evidenceClass 为证据类（不知道时传 kArkEvidenceClassAny）；
// 返回判定 = 判定表下限与 ClassifyArkRiskVerdict(ArkDriverIntegrityRiskScore(...)) 中更严重的一个，
// 分数只在达到可疑或高危时参与比较。纯函数，工作线程可调用。
ArkRiskVerdict ClassifyArkDriverIntegrityRow(std::uint32_t riskFlags, std::uint32_t confidence, std::uint32_t evidenceClass) noexcept;

// ------------------------------------------------------------
// 二、内核回调行。
// ------------------------------------------------------------

// ArkCallbackRowKind：回调行的判定类别（回调列表页在判定单元格上保存它的整数值，枚举值不要重排）。
enum class ArkCallbackRowKind : int {
    Clean = 0,         // 查询成功，分数判定为低风险
    OwnerMismatch,     // R0 标出回调所属模块与注册驱动不符（SUSPICIOUS）
    ModuleUnresolved,  // 有回调地址但没有匹配到已加载模块
    Locator,           // 私有特征扫描的定位行：只有全局 / 节点地址，没有回调函数地址
    UnverifiedSource,  // 其它查询成功行，分数判定达到可疑（如私有来源且没有可信来源）
    NotRegistered,     // 查询成功，该来源没有注册项
    Unverifiable,      // 查询失败、当前不支持、响应截断或未知状态
};

// ArkCallbackRowVerdict：一行回调的判定结果。
struct ArkCallbackRowVerdict final {
    ArkCallbackRowKind kind = ArkCallbackRowKind::Clean;  // 判定类别
    ArkRiskVerdict verdict = ArkRiskVerdict::LowRisk;     // 判定（未注册为 LowRisk，无法检查为 Unavailable）
    double score = 0.0;                                   // ArkCallbackRiskScore 的加法分数，只用于排序与导出
    bool listInRiskCenter = false;                        // 是否进入风险中心列表（风险中心回调来源直接用它：提示及以上或分数 ≥ 20，未注册行为 false）
};

// ClassifyArkCallbackRow：回调行判定（回调列表页与风险中心共用）。
// 调用：入参为回调行的计分字段；返回类别、判定、分数与是否入列。规则按顺序：
// 1) SUSPICIOUS → OwnerMismatch，判定取分数判定与“可疑”中更严重的一个；
// 2) NOT_REGISTERED → NotRegistered，判定 LowRisk；
// 3) OK 以外的其它状态（查询失败 / 不支持 / 截断 / 未知）→ Unverifiable，判定 Unavailable；
// 4) OK 且私有特征扫描来源、没有回调地址 → Locator，判定 Notice；
// 5) 其余 OK 行按分数判定，有回调地址却没有模块基址时带提示位（至少 Notice），
//    类别依次为 ModuleUnresolved / UnverifiedSource（达到可疑）/ Clean。
// 入列：NotRegistered 不入列；其余行在被标出（提示及以上）或分数达到 kArkCallbackMinimumScore 时入列，
// 所以 R0 标出的 SUSPICIOUS 行一定入列。纯函数，工作线程可调用。
ArkCallbackRowVerdict ClassifyArkCallbackRow(const ArkCallbackScoreInput& input) noexcept;

}  // namespace Ksword::Evidence
