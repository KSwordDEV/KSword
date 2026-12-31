// ARK 判定表（shared/evidence/ArkRiskVerdictRules.h）的离线测试，并入“ARK risk score”套件。
//
// 判定表决定列表页、风险中心与首页给同一行的等级；表里任何一格写错都不会报错，
// 只会让“需关注”的条数悄悄变化。所以这里同样全部用手算的字面量期望值，
// 协议位与证据类也写字面量（不引用 ArkRiskBits），镜像常量写错时测试会失败。
//
// 断言条数（由 ArkRiskScoreTests.cpp 的 RunArkRiskScoreTests 调用，计入该套件合计）：
//   表结构 6、查表 3、单个位默认下限 28x2、按证据类的下限 26、带置信度的行判定 23、
//   只看风险位的行判定 7、下限到判定 6、回调行 14x4，合计 183。
// 每张表的行数都有 static_assert 守住，改表必须同步改上面的合计与 ArkRiskScoreTests.cpp 的总数。

#include "TestSupport.h"

#include "../shared/evidence/ArkRiskVerdictRules.h"

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <string>
#include <string_view>

namespace {

using Ksword::Evidence::ArkCallbackRiskScore;
using Ksword::Evidence::ArkCallbackRowKind;
using Ksword::Evidence::ArkCallbackRowVerdict;
using Ksword::Evidence::ArkCallbackScoreInput;
using Ksword::Evidence::ArkDriverIntegrityFloorRule;
using Ksword::Evidence::ArkDriverIntegrityFloorRules;
using Ksword::Evidence::ArkDriverIntegrityFloorTable;
using Ksword::Evidence::ArkDriverIntegrityRowFloor;
using Ksword::Evidence::ArkRiskFloor;
using Ksword::Evidence::ArkRiskVerdict;
using Ksword::Evidence::ArkRiskVerdictFromFloor;
using Ksword::Evidence::ClassifyArkCallbackRow;
using Ksword::Evidence::ClassifyArkDriverIntegrityFlags;
using Ksword::Evidence::ClassifyArkDriverIntegrityRow;
using Ksword::Evidence::FindArkDriverIntegrityFloorRule;

// 枚举数值被回调列表页存进单元格数据角色，也被风险中心按数值比较，改动数值必须同步两处。
static_assert(static_cast<int>(ArkRiskFloor::None) == 0, "floor None value");
static_assert(static_cast<int>(ArkRiskFloor::Unverifiable) == 1, "floor Unverifiable value");
static_assert(static_cast<int>(ArkRiskFloor::Notice) == 2, "floor Notice value");
static_assert(static_cast<int>(ArkRiskFloor::Suspicious) == 3, "floor Suspicious value");
static_assert(static_cast<int>(ArkRiskFloor::Danger) == 4, "floor Danger value");
static_assert(static_cast<int>(ArkCallbackRowKind::Clean) == 0, "callback kind Clean value");
static_assert(static_cast<int>(ArkCallbackRowKind::OwnerMismatch) == 1, "callback kind OwnerMismatch value");
static_assert(static_cast<int>(ArkCallbackRowKind::ModuleUnresolved) == 2, "callback kind ModuleUnresolved value");
static_assert(static_cast<int>(ArkCallbackRowKind::Locator) == 3, "callback kind Locator value");
static_assert(static_cast<int>(ArkCallbackRowKind::UnverifiedSource) == 4, "callback kind UnverifiedSource value");
static_assert(static_cast<int>(ArkCallbackRowKind::NotRegistered) == 5, "callback kind NotRegistered value");
static_assert(static_cast<int>(ArkCallbackRowKind::Unverifiable) == 6, "callback kind Unverifiable value");

// kExpectedRuleCount：判定表行数的手写期望值（新增或删除规则必须同步改这里）。
constexpr std::size_t kExpectedRuleCount = 38U;

// RulesNearlyEqual：浮点分数比较，容差 1e-9。
// 调用：入参 actual 为实测值，expected 为期望值；返回 true 表示相等。
bool RulesNearlyEqual(const double actual, const double expected) {
    return std::fabs(actual - expected) < 1e-9;
}

// ExpectRuleLabeled：带“方面”后缀的断言，一行表数据产生多条断言时区分失败的是哪一条。
// 调用：入参 suite 为当前套件，condition 为断言条件，label 为表行标签，aspect 为方面名；无返回值。
void ExpectRuleLabeled(KswordTests::Suite& suite, const bool condition, const wchar_t* label, const wchar_t* aspect) {
    const std::wstring text = std::wstring(label) + L" (" + aspect + L")";
    suite.expect(condition, text.c_str());
}

// IsSingleBit：判断一个值是否恰好只有一位为 1。
// 调用：入参 value 为待查值；返回 true 表示非 0 且只有一位。
bool IsSingleBit(const std::uint32_t value) {
    return value != 0U && (value & (value - 1U)) == 0U;
}

// ------------------------------------------------------------
// 一、表结构与查表。
// ------------------------------------------------------------

// TestTableShape：6 条。行数、指针、单一位、id 唯一、（位, 证据类）不重复、每个位恰好一条默认行。
void TestTableShape(KswordTests::Suite& suite) {
    // table：整张判定表的只读视图。
    const ArkDriverIntegrityFloorTable table = ArkDriverIntegrityFloorRules();
    suite.expect(table.count == kExpectedRuleCount, L"verdict rules: table has 38 rules");
    suite.expect(table.rules != nullptr, L"verdict rules: table pointer is valid");
    if (table.rules == nullptr) {
        // 指针无效时其余四条结构断言按失败计，保证断言条数不变。
        suite.expect(false, L"verdict rules: every rule names exactly one risk bit");
        suite.expect(false, L"verdict rules: rule ids are present and unique");
        suite.expect(false, L"verdict rules: no duplicate bit and class pair");
        suite.expect(false, L"verdict rules: every bit has exactly one default rule");
        return;
    }

    // 逐行检查：singleBitOk / idsOk / pairsOk / defaultsOk 分别记录四项性质是否全部成立。
    bool singleBitOk = true;
    bool idsOk = true;
    bool pairsOk = true;
    bool defaultsOk = true;
    for (std::size_t index = 0; index < table.count; ++index) {
        // rule：当前行。
        const ArkDriverIntegrityFloorRule& rule = table.rules[index];
        if (!IsSingleBit(rule.riskBit)) {
            singleBitOk = false;
        }
        if (rule.ruleId == nullptr || std::string_view(rule.ruleId).empty()) {
            idsOk = false;
        }
        // defaultCount：与当前行同一风险位的默认行条数（每个位必须恰好一条）。
        int defaultCount = 0;
        for (std::size_t other = 0; other < table.count; ++other) {
            const ArkDriverIntegrityFloorRule& otherRule = table.rules[other];
            if (otherRule.riskBit == rule.riskBit && otherRule.evidenceClass == 0U) {
                ++defaultCount;
            }
            if (other == index) {
                continue;
            }
            if (otherRule.riskBit == rule.riskBit && otherRule.evidenceClass == rule.evidenceClass) {
                pairsOk = false;
            }
            if (rule.ruleId != nullptr && otherRule.ruleId != nullptr &&
                std::string_view(rule.ruleId) == std::string_view(otherRule.ruleId)) {
                idsOk = false;
            }
        }
        if (defaultCount != 1) {
            defaultsOk = false;
        }
    }
    suite.expect(singleBitOk, L"verdict rules: every rule names exactly one risk bit");
    suite.expect(idsOk, L"verdict rules: rule ids are present and unique");
    suite.expect(pairsOk, L"verdict rules: no duplicate bit and class pair");
    suite.expect(defaultsOk, L"verdict rules: every bit has exactly one default rule");
}

// TestLookup：3 条。证据类完全相同的行优先、其它证据类退回默认行、表外的位查不到。
void TestLookup(KswordTests::Suite& suite) {
    // dispatchRule：OWNER_MISMATCH(0x8) 在 MajorFunction(5) 上的规则。
    const ArkDriverIntegrityFloorRule* dispatchRule = FindArkDriverIntegrityFloorRule(0x8U, 5U);
    suite.expect(dispatchRule != nullptr &&
            std::string_view(dispatchRule->ruleId) == "owner_mismatch.major_function",
        L"verdict rules: an exact class rule wins the lookup");
    // cpuRule：OWNER_MISMATCH 在 CPU_CONTROL(9) 上没有专门规则，退回默认行。
    const ArkDriverIntegrityFloorRule* cpuRule = FindArkDriverIntegrityFloorRule(0x8U, 9U);
    suite.expect(cpuRule != nullptr && std::string_view(cpuRule->ruleId) == "owner_mismatch",
        L"verdict rules: an unlisted class falls back to the default rule");
    suite.expect(FindArkDriverIntegrityFloorRule(0x80000000U, 0U) == nullptr,
        L"verdict rules: an undefined bit has no rule");
}

// BitFloorRow：一个风险位单独出现、证据类未知时的期望下限。
struct BitFloorRow final {
    std::uint32_t bit;        // 风险位字面量
    ArkRiskFloor expected;    // 期望下限
    const wchar_t* label;     // ASCII 断言标签
};

// kBitFloorRows：全部 28 个已定义风险位的默认下限（用户确定的等级 + 列表页原等级）。
constexpr BitFloorRow kBitFloorRows[] = {
    {0x1U, ArkRiskFloor::Unverifiable, L"bit floor: UNAVAILABLE is unverifiable"},
    {0x2U, ArkRiskFloor::Unverifiable, L"bit floor: QUERY_FAILED is unverifiable"},
    {0x4U, ArkRiskFloor::Notice, L"bit floor: MODULE_UNRESOLVED is a notice"},
    {0x8U, ArkRiskFloor::Notice, L"bit floor: OWNER_MISMATCH without a class is a notice"},
    {0x10U, ArkRiskFloor::Danger, L"bit floor: OUTSIDE_DRIVER_IMAGE is danger"},
    {0x20U, ArkRiskFloor::Notice, L"bit floor: SECTION_MISMATCH is a notice"},
    {0x40U, ArkRiskFloor::Notice, L"bit floor: SERVICE_MISSING is a notice"},
    {0x80U, ArkRiskFloor::Notice, L"bit floor: EMPTY_UNLOAD is a notice"},
    {0x100U, ArkRiskFloor::Notice, L"bit floor: DEVICE_LOOP is a notice"},
    {0x200U, ArkRiskFloor::Notice, L"bit floor: ATTACHED_LOOP is a notice"},
    {0x400U, ArkRiskFloor::None, L"bit floor: CROSS_DRIVER_ATTACH contributes no level"},
    {0x800U, ArkRiskFloor::Notice, L"bit floor: NULL_POINTER is a notice"},
    {0x1000U, ArkRiskFloor::Notice, L"bit floor: IDT_NON_CORE_OWNER is a notice"},
    {0x2000U, ArkRiskFloor::Notice, L"bit floor: CPU_WP_DISABLED is a notice"},
    {0x4000U, ArkRiskFloor::Notice, L"bit floor: CPU_NXE_DISABLED is a notice"},
    {0x8000U, ArkRiskFloor::Notice, L"bit floor: CPU_SMEP_DISABLED is a notice"},
    {0x10000U, ArkRiskFloor::Notice, L"bit floor: CPU_SMAP_DISABLED is a notice"},
    {0x20000U, ArkRiskFloor::Suspicious, L"bit floor: DESCRIPTOR_INVALID without a class is suspicious"},
    {0x40000U, ArkRiskFloor::Unverifiable, L"bit floor: DYNDATA_UNAVAILABLE is unverifiable"},
    {0x80000U, ArkRiskFloor::Unverifiable, L"bit floor: TRUNCATED is unverifiable"},
    {0x100000U, ArkRiskFloor::Suspicious, L"bit floor: IDT_BASELINE_CHANGED is suspicious"},
    {0x200000U, ArkRiskFloor::Suspicious, L"bit floor: IDT_TABLE_DIVERGED is suspicious"},
    {0x400000U, ArkRiskFloor::Suspicious, L"bit floor: IDT_TABLE_RELOCATED is suspicious"},
    {0x800000U, ArkRiskFloor::Suspicious, L"bit floor: TARGET_NON_EXEC is suspicious"},
    {0x1000000U, ArkRiskFloor::Danger, L"bit floor: HIDDEN_HOOK is danger"},
    {0x2000000U, ArkRiskFloor::Notice, L"bit floor: OBJTYPE_PROC_NON_CORE is a notice"},
    {0x4000000U, ArkRiskFloor::Danger, L"bit floor: PROC_DETOUR is danger"},
    {0x8000000U, ArkRiskFloor::Unverifiable, L"bit floor: LAYOUT_UNVERIFIED is unverifiable"},
};
static_assert(std::size(kBitFloorRows) == 28U, "bit floor table row count is part of the assertion total");

// TestBitFloors：每行 2 条（表里有默认行、下限等于期望），共 56 条。
void TestBitFloors(KswordTests::Suite& suite) {
    for (const BitFloorRow& row : kBitFloorRows) {
        // 默认行必须存在：提示位缺行时会被“表外按提示”掩盖，单看下限测不出来。
        ExpectRuleLabeled(suite, FindArkDriverIntegrityFloorRule(row.bit, 0U) != nullptr, row.label, L"rule exists");
        ExpectRuleLabeled(suite, ArkDriverIntegrityRowFloor(row.bit, 0U) == row.expected, row.label, L"floor");
    }
}

// ClassFloorRow：一行风险位 + 证据类的期望下限。
struct ClassFloorRow final {
    std::uint32_t flags;          // 风险位字面量
    std::uint32_t evidenceClass;  // 证据类字面量（0 为未知）
    ArkRiskFloor expected;        // 期望下限
    const wchar_t* label;         // ASCII 断言标签
};

// kClassFloorRows：按证据类区分等级的位、组合位与表外位。
// 证据类：2=PsLoadedModules 3=DriverObject 4=DriverSection 5=MajorFunction 6=FastIo 7=DeviceChain
// 9=CpuControl 10=DescriptorTable 12=IdtHandler 14=GdtDescriptor 15=StartIo 16=InterruptObject。
constexpr ClassFloorRow kClassFloorRows[] = {
    {0x8U, 5U, ArkRiskFloor::Notice, L"class floor: owner mismatch on MajorFunction is a notice"},
    {0x8U, 6U, ArkRiskFloor::Notice, L"class floor: owner mismatch on FastIo is a notice"},
    {0x8U, 15U, ArkRiskFloor::Notice, L"class floor: owner mismatch on StartIo is a notice"},
    {0x8U, 3U, ArkRiskFloor::Suspicious, L"class floor: owner mismatch on DriverObject is suspicious"},
    {0x8U, 2U, ArkRiskFloor::Suspicious, L"class floor: owner mismatch on PsLoadedModules is suspicious"},
    {0x8U, 4U, ArkRiskFloor::Suspicious, L"class floor: owner mismatch on DriverSection is suspicious"},
    {0x8U, 7U, ArkRiskFloor::Suspicious, L"class floor: owner mismatch on a device chain root is suspicious"},
    {0x8U, 16U, ArkRiskFloor::Notice, L"class floor: owner mismatch alone on an interrupt object is a notice"},
    {0x8U, 0U, ArkRiskFloor::Notice, L"class floor: owner mismatch with an unknown class is a notice"},
    {0x8U, 9U, ArkRiskFloor::Notice, L"class floor: owner mismatch on CPU control falls back to a notice"},
    {0x1000008U, 16U, ArkRiskFloor::Danger, L"class floor: interrupt object owner mismatch with hidden hook is danger"},
    {0x20000U, 12U, ArkRiskFloor::Suspicious, L"class floor: invalid IDT descriptor is suspicious"},
    {0x20000U, 14U, ArkRiskFloor::Notice, L"class floor: invalid GDT descriptor is a notice"},
    {0x20000U, 0U, ArkRiskFloor::Suspicious, L"class floor: invalid descriptor with an unknown class is suspicious"},
    {0x20000U, 10U, ArkRiskFloor::Suspicious, L"class floor: invalid descriptor on the descriptor table falls back to suspicious"},
    {0x20002U, 14U, ArkRiskFloor::Unverifiable, L"class floor: GDT descriptor read failure is unverifiable"},
    {0x20002U, 12U, ArkRiskFloor::Unverifiable, L"class floor: IDT descriptor with query failure is unverifiable"},
    {0x20002U, 0U, ArkRiskFloor::Unverifiable, L"class floor: descriptor with query failure and unknown class is unverifiable"},
    {0x400U, 7U, ArkRiskFloor::None, L"class floor: cross-driver attach on a device chain contributes no level"},
    {0x408U, 7U, ArkRiskFloor::Suspicious, L"class floor: cross-driver attach next to a root owner mismatch is suspicious"},
    {0x8000400U, 7U, ArkRiskFloor::Unverifiable, L"class floor: unverified layout next to cross-driver attach is unverifiable"},
    {0x0U, 5U, ArkRiskFloor::None, L"class floor: no flags has no floor"},
    {0x80000000U, 0U, ArkRiskFloor::Notice, L"class floor: an undefined high bit is a notice"},
    {0x10000000U, 3U, ArkRiskFloor::Notice, L"class floor: an undefined bit on DriverObject is a notice"},
    {0x300U, 7U, ArkRiskFloor::Notice, L"class floor: both device chain loops stay a notice"},
    {0x8001000U, 12U, ArkRiskFloor::Notice, L"class floor: a notice bit outranks an unverified layout"},
};
static_assert(std::size(kClassFloorRows) == 26U, "class floor table row count is part of the assertion total");

// TestClassFloors：每行 1 条，共 26 条。
void TestClassFloors(KswordTests::Suite& suite) {
    for (const ClassFloorRow& row : kClassFloorRows) {
        suite.expect(ArkDriverIntegrityRowFloor(row.flags, row.evidenceClass) == row.expected, row.label);
    }
}

// ------------------------------------------------------------
// 二、行判定：带置信度、只看风险位、下限到判定。
// ------------------------------------------------------------

// RowVerdictRow：一行“风险位 + 置信度 + 证据类 → 判定”的手算期望（括号内为加法分数）。
struct RowVerdictRow final {
    std::uint32_t flags;          // 风险位字面量
    std::uint32_t confidence;     // 置信度
    std::uint32_t evidenceClass;  // 证据类字面量
    ArkRiskVerdict expected;      // 期望判定
    const wchar_t* label;         // ASCII 断言标签
};

// kRowVerdictRows：判定 = 下限与分数判定中更严重的一个；分数只在达到 50 / 70 时参与。
constexpr RowVerdictRow kRowVerdictRows[] = {
    {0x0U, 100U, 5U, ArkRiskVerdict::LowRisk, L"row verdict: no flags is low risk"},
    {0x8U, 85U, 5U, ArkRiskVerdict::Notice, L"row verdict: dispatch owner mismatch stays a notice (43.5)"},
    {0x8U, 80U, 6U, ArkRiskVerdict::Notice, L"row verdict: FastIo owner mismatch stays a notice (43)"},
    {0x8U, 90U, 3U, ArkRiskVerdict::Suspicious, L"row verdict: DriverObject owner mismatch is suspicious below 50 (44)"},
    {0x8U, 80U, 7U, ArkRiskVerdict::Suspicious, L"row verdict: device chain root owner mismatch is suspicious (43)"},
    {0x100U, 90U, 7U, ArkRiskVerdict::Notice, L"row verdict: device loop is a notice (9)"},
    {0x200U, 90U, 7U, ArkRiskVerdict::Notice, L"row verdict: attached loop is a notice (9)"},
    {0x400U, 75U, 7U, ArkRiskVerdict::LowRisk, L"row verdict: cross-driver attach alone is low risk (25.5)"},
    {0x20000U, 85U, 12U, ArkRiskVerdict::Suspicious, L"row verdict: invalid IDT descriptor is suspicious (33.5)"},
    {0x20000U, 55U, 14U, ArkRiskVerdict::Notice, L"row verdict: invalid GDT descriptor is a notice (30.5)"},
    {0x20002U, 55U, 14U, ArkRiskVerdict::Unavailable, L"row verdict: GDT descriptor read failure is unavailable"},
    {0x800000U, 85U, 12U, ArkRiskVerdict::Suspicious, L"row verdict: target in non-executable section is suspicious (53.5)"},
    {0x100000U, 0U, 12U, ArkRiskVerdict::Suspicious, L"row verdict: IDT baseline change is suspicious (50)"},
    {0x1000008U, 0U, 16U, ArkRiskVerdict::Danger, L"row verdict: interrupt object hidden hook is danger"},
    {0x820000U, 85U, 12U, ArkRiskVerdict::Danger, L"row verdict: a 78.5 score lifts a suspicious floor to danger"},
    {0x8020U, 100U, 0U, ArkRiskVerdict::Suspicious, L"row verdict: a 50 score lifts notice bits to suspicious"},
    {0x1000U, 85U, 12U, ArkRiskVerdict::Notice, L"row verdict: IDT non-core owner stays a notice (48.5)"},
    {0x8000000U, 449U, 0U, ArkRiskVerdict::Unavailable, L"row verdict: unverified layout stays unavailable at the capped bonus (20)"},
    {0x2U, 35U, 12U, ArkRiskVerdict::Unavailable, L"row verdict: IDT entry read failure is unavailable"},
    {0x4000000U, 0U, 0U, ArkRiskVerdict::Danger, L"row verdict: procedure detour floor outranks its 60 score"},
    {0x2000000U, 0U, 0U, ArkRiskVerdict::Suspicious, L"row verdict: object type procedure outside core scores into suspicious (50)"},
    {0x18U, 0U, 3U, ArkRiskVerdict::Danger, L"row verdict: owner mismatch plus outside image is danger (70)"},
    {0x1U, 20U, 3U, ArkRiskVerdict::Unavailable, L"row verdict: unavailable DriverObject row is unavailable"},
};
static_assert(std::size(kRowVerdictRows) == 23U, "row verdict table row count is part of the assertion total");

// TestRowVerdicts：每行 1 条，共 23 条。
void TestRowVerdicts(KswordTests::Suite& suite) {
    for (const RowVerdictRow& row : kRowVerdictRows) {
        suite.expect(ClassifyArkDriverIntegrityRow(row.flags, row.confidence, row.evidenceClass) == row.expected, row.label);
    }
}

// FlagVerdictRow：只看风险位与证据类（没有置信度）的期望判定。
struct FlagVerdictRow final {
    std::uint32_t flags;          // 风险位字面量
    std::uint32_t evidenceClass;  // 证据类字面量
    ArkRiskVerdict expected;      // 期望判定
    const wchar_t* label;         // ASCII 断言标签
};

// kFlagVerdictRows：不加分数时的判定，供没有置信度的页面（ObjectType 方法指针等）使用。
constexpr FlagVerdictRow kFlagVerdictRows[] = {
    {0x0U, 0U, ArkRiskVerdict::LowRisk, L"flag verdict: no flags is low risk"},
    {0x8U, 3U, ArkRiskVerdict::Suspicious, L"flag verdict: DriverObject owner mismatch is suspicious"},
    {0x8000000U, 0U, ArkRiskVerdict::Unavailable, L"flag verdict: unverified layout alone is unavailable"},
    {0x400U, 0U, ArkRiskVerdict::LowRisk, L"flag verdict: cross-driver attach alone is low risk"},
    {0x1000000U, 0U, ArkRiskVerdict::Danger, L"flag verdict: hidden hook is danger"},
    {0x2000000U, 0U, ArkRiskVerdict::Notice, L"flag verdict: object type procedure outside core is a notice without a score"},
    {0x800000U, 0U, ArkRiskVerdict::Suspicious, L"flag verdict: target in non-executable section is suspicious"},
};
static_assert(std::size(kFlagVerdictRows) == 7U, "flag verdict table row count is part of the assertion total");

// TestFlagVerdictsAndFloorMapping：7 + 6 = 13 条。
void TestFlagVerdictsAndFloorMapping(KswordTests::Suite& suite) {
    for (const FlagVerdictRow& row : kFlagVerdictRows) {
        suite.expect(ClassifyArkDriverIntegrityFlags(row.flags, row.evidenceClass) == row.expected, row.label);
    }

    // 下限到判定一一对应；越界值至少提示，不当成低风险。
    suite.expect(ArkRiskVerdictFromFloor(ArkRiskFloor::None) == ArkRiskVerdict::LowRisk, L"floor mapping: none is low risk");
    suite.expect(ArkRiskVerdictFromFloor(ArkRiskFloor::Unverifiable) == ArkRiskVerdict::Unavailable,
        L"floor mapping: unverifiable is unavailable");
    suite.expect(ArkRiskVerdictFromFloor(ArkRiskFloor::Notice) == ArkRiskVerdict::Notice, L"floor mapping: notice is notice");
    suite.expect(ArkRiskVerdictFromFloor(ArkRiskFloor::Suspicious) == ArkRiskVerdict::Suspicious,
        L"floor mapping: suspicious is suspicious");
    suite.expect(ArkRiskVerdictFromFloor(ArkRiskFloor::Danger) == ArkRiskVerdict::Danger, L"floor mapping: danger is danger");
    suite.expect(ArkRiskVerdictFromFloor(static_cast<ArkRiskFloor>(99)) == ArkRiskVerdict::Notice,
        L"floor mapping: an out-of-range floor is a notice");
}

// ------------------------------------------------------------
// 三、回调行。
// ------------------------------------------------------------

// CallbackRow：一行回调输入与期望的类别、判定、入列和分数。
struct CallbackRow final {
    std::uint32_t status;           // 0=Unknown 1=OK 2=NotRegistered 3=Unsupported 4=QueryFailed 5=Truncated 6=Suspicious
    std::uint32_t source;           // 3..7 私有遍历，11 公开 API，12 私有 BugCheck，19 旧式文件系统
    bool moduleResolved;            // true 时模块基址非 0
    bool hasCallbackAddress;        // true 时回调地址非 0
    std::uint32_t fieldFlags;       // 0x8 = 模块字段有效
    std::uint32_t trustFlags;       // 0x1 / 0x2 / 0x8 为可信来源，0x4 为回退特征码
    ArkCallbackRowKind kind;        // 期望类别
    ArkRiskVerdict verdict;         // 期望判定
    bool listed;                    // 期望是否进入风险中心列表
    double score;                   // 手算加法分数
    const wchar_t* label;           // ASCII 断言标签
};

// kCallbackRows：回调列表页原有四处修正 + 入列规则（分数 = 查询失败20 + 私有来源25 + 有地址无模块30 + 缺模块字段15 + 无可信来源12）。
constexpr CallbackRow kCallbackRows[] = {
    {1U, 11U, true, true, 0x8U, 0x2U, ArkCallbackRowKind::Clean, ArkRiskVerdict::LowRisk, false, 0.0,
        L"callback row: a neutral public API row is clean and not listed"},
    {6U, 19U, true, true, 0x8U, 0x2U, ArkCallbackRowKind::OwnerMismatch, ArkRiskVerdict::Suspicious, true, 0.0,
        L"callback row: R0 SUSPICIOUS at 0 points is suspicious and listed"},
    {6U, 4U, false, true, 0x0U, 0x0U, ArkCallbackRowKind::OwnerMismatch, ArkRiskVerdict::Danger, true, 82.0,
        L"callback row: R0 SUSPICIOUS with a high score keeps danger"},
    {2U, 11U, false, false, 0x0U, 0x0U, ArkCallbackRowKind::NotRegistered, ArkRiskVerdict::LowRisk, false, 27.0,
        L"callback row: not registered is low risk and never listed"},
    {4U, 4U, false, false, 0x0U, 0x0U, ArkCallbackRowKind::Unverifiable, ArkRiskVerdict::Unavailable, true, 72.0,
        L"callback row: locate failure is unavailable, not danger"},
    {3U, 3U, false, false, 0x0U, 0x0U, ArkCallbackRowKind::Unverifiable, ArkRiskVerdict::Unavailable, true, 52.0,
        L"callback row: unsupported source is unavailable, not suspicious"},
    {5U, 11U, true, true, 0x8U, 0x2U, ArkCallbackRowKind::Unverifiable, ArkRiskVerdict::Unavailable, false, 0.0,
        L"callback row: truncated response is unavailable"},
    {0U, 11U, true, true, 0x8U, 0x2U, ArkCallbackRowKind::Unverifiable, ArkRiskVerdict::Unavailable, false, 0.0,
        L"callback row: unknown status is unavailable"},
    {1U, 4U, false, false, 0x0U, 0x0U, ArkCallbackRowKind::Locator, ArkRiskVerdict::Notice, true, 52.0,
        L"callback row: pattern-scan locator row is a notice, not suspicious"},
    {1U, 4U, true, true, 0x8U, 0x0U, ArkCallbackRowKind::Clean, ArkRiskVerdict::LowRisk, true, 37.0,
        L"callback row: a resolved private-source row is low risk but listed by score"},
    {1U, 11U, false, true, 0x8U, 0x2U, ArkCallbackRowKind::ModuleUnresolved, ArkRiskVerdict::Notice, true, 30.0,
        L"callback row: trusted row without a module is at least a notice"},
    {1U, 5U, false, true, 0x0U, 0x0U, ArkCallbackRowKind::ModuleUnresolved, ArkRiskVerdict::Danger, true, 82.0,
        L"callback row: private row without a module scores danger"},
    {1U, 6U, true, true, 0x0U, 0x4U, ArkCallbackRowKind::UnverifiedSource, ArkRiskVerdict::Suspicious, true, 52.0,
        L"callback row: unverified private source scores suspicious"},
    {1U, 12U, true, true, 0x8U, 0x2U, ArkCallbackRowKind::Clean, ArkRiskVerdict::LowRisk, false, 0.0,
        L"callback row: source 12 is not a scored private source"},
};
static_assert(std::size(kCallbackRows) == 14U, "callback row table row count is part of the assertion total");

// TestCallbackRows：每行 4 条（类别、判定、入列、分数与 ArkCallbackRiskScore 一致），共 56 条。
void TestCallbackRows(KswordTests::Suite& suite) {
    for (const CallbackRow& row : kCallbackRows) {
        // input：把表行搬进生产输入结构。
        ArkCallbackScoreInput input;
        input.status = row.status;
        input.source = row.source;
        input.moduleBase = row.moduleResolved ? 0xFFFFF80012340000ULL : 0ULL;
        input.callbackAddress = row.hasCallbackAddress ? 0xFFFFF80012341000ULL : 0ULL;
        input.fieldFlags = row.fieldFlags;
        input.trustFlags = row.trustFlags;

        // verdict：本行实测判定。
        const ArkCallbackRowVerdict verdict = ClassifyArkCallbackRow(input);
        ExpectRuleLabeled(suite, verdict.kind == row.kind, row.label, L"kind");
        ExpectRuleLabeled(suite, verdict.verdict == row.verdict, row.label, L"verdict");
        ExpectRuleLabeled(suite, verdict.listInRiskCenter == row.listed, row.label, L"listed");
        ExpectRuleLabeled(suite,
            RulesNearlyEqual(verdict.score, row.score) && RulesNearlyEqual(verdict.score, ArkCallbackRiskScore(input)),
            row.label, L"score");
    }
}

}  // namespace

// RunArkRiskVerdictRuleChecks：判定表断言入口，由 RunArkRiskScoreTests 在同一套件内调用。
// 调用：入参 suite 为“ARK risk score”套件；无返回值，失败计入该套件。
void RunArkRiskVerdictRuleChecks(KswordTests::Suite& suite) {
    TestTableShape(suite);
    TestLookup(suite);
    TestBitFloors(suite);
    TestClassFloors(suite);
    TestRowVerdicts(suite);
    TestFlagVerdictsAndFloorMapping(suite);
    TestCallbackRows(suite);
}
