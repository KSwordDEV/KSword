// ARK 风险评分与判定（shared/evidence/ArkRiskScore.h）的离线测试。
//
// 这一层的错误不会报错，只会让首页和风险中心安静地给出错误等级：
// - 分数差一点，需关注的条数就变了，而用户还没有基线读数可以对照；
// - 提示位一旦被算进分数，从未打过分的行就会被抬进“需关注”；
// - 筛选 id 或来源名写错一个字母，首页点进来的分组页签就是空的。
//
// 所以本套件全部使用手算的字面量期望值，协议位也直接写字面量（不引用 ArkRiskBits），
// 这样镜像常量写错时测试会失败，而不是跟着一起错。
//
// 断言条数（scripts/ksword-expected-suites.json 的 minAssertions 依据，全部无条件执行）：
//   阈值 3、截断 5、状态行 2、提示位 8、内存 9x3、交叉视图 13x3、驱动 14x2、钩子 11、
//   回调 16、写入审计 9、判定边界 13、判定谓词 5x3、来源分组 12+6、筛选 id 6+5x2+5x2、
//   筛选矩阵 8x10、分组计数 8x5+2、计数累加 8、合并规则 9、行顺序 8，合计 367；
//   再加判定表（ArkRiskVerdictRulesTests.cpp，同一套件）183 条，套件总计 550。
// 每张表的行数都有 static_assert 守住，改表必须同步改上面的合计和清单。

#include "TestSupport.h"

#include "../shared/evidence/ArkRiskScore.h"

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <string>
#include <string_view>

namespace {

using Ksword::Evidence::AccumulateArkRiskTally;
using Ksword::Evidence::ArkCallbackRiskScore;
using Ksword::Evidence::ArkCallbackScoreInput;
using Ksword::Evidence::ArkCrossViewNoticeFlags;
using Ksword::Evidence::ArkCrossViewRiskScore;
using Ksword::Evidence::ArkDriverIntegrityRiskScore;
using Ksword::Evidence::ArkKernelHookRiskScore;
using Ksword::Evidence::ArkMemoryNoticeFlags;
using Ksword::Evidence::ArkMemoryRiskScore;
using Ksword::Evidence::ArkMutationRiskScore;
using Ksword::Evidence::ArkMutationScoreInput;
using Ksword::Evidence::ArkRiskGroupRetainedOnMerge;
using Ksword::Evidence::ArkRiskRowCountsInGroup;
using Ksword::Evidence::ArkRiskRowFacts;
using Ksword::Evidence::ArkRiskRowMatchesFilter;
using Ksword::Evidence::ArkRiskRowRanksBefore;
using Ksword::Evidence::ArkRiskSourceGroup;
using Ksword::Evidence::ArkRiskSourceGroupExpectedSources;
using Ksword::Evidence::ArkRiskSourceGroupFilterId;
using Ksword::Evidence::ArkRiskSourceGroupForSource;
using Ksword::Evidence::ArkRiskSourceGroupFromFilterId;
using Ksword::Evidence::ArkRiskTally;
using Ksword::Evidence::ArkRiskVerdict;
using Ksword::Evidence::ArkRiskVerdictIsFlagged;
using Ksword::Evidence::ArkRiskVerdictName;
using Ksword::Evidence::ArkRiskVerdictNeedsAttention;
using Ksword::Evidence::ArkStatusRowRiskScore;
using Ksword::Evidence::ClampArkRiskScore;
using Ksword::Evidence::ClassifyArkRiskVerdict;

// kMemoryNoticeLiteral：内存提示位字面量（RX_PRIVATE 0x40 | IMAGE_LIKE_MEMORY 0x80）。
constexpr std::uint32_t kMemoryNoticeLiteral = 0xC0U;

// kCrossViewNoticeLiteral：交叉视图提示位字面量（PID_FIELD_MISMATCH 0x100）。
constexpr std::uint32_t kCrossViewNoticeLiteral = 0x100U;

// NearlyEqual：浮点分数比较，容差 1e-9（置信度 / 10.0 不是精确二进制小数）。
// 调用：入参 actual 为实测值，expected 为手算字面量；返回 true 表示相等。
bool NearlyEqual(const double actual, const double expected) {
    return std::fabs(actual - expected) < 1e-9;
}

// ExpectLabeled：带“方面”后缀的断言，一行表数据产生多条断言时用来区分失败的是哪一条。
// 调用：入参 suite 为当前套件，condition 为断言条件，label 为表行标签，aspect 为方面名；无返回值。
void ExpectLabeled(KswordTests::Suite& suite, const bool condition, const wchar_t* label, const wchar_t* aspect) {
    const std::wstring text = std::wstring(label) + L" (" + aspect + L")";
    suite.expect(condition, text.c_str());
}

// ------------------------------------------------------------
// 一、阈值、截断、状态行与提示位提取。
// ------------------------------------------------------------

// TestThresholdsAndHelpers：共 3 + 5 + 2 + 8 = 18 条断言。
void TestThresholdsAndHelpers(KswordTests::Suite& suite) {
    // 阈值：这三条线就是旧风险中心“>= 50”、首页高危 70 和回调过滤 20。
    suite.expect(Ksword::Evidence::kArkRiskAttentionScore == 50.0, L"threshold: attention line is 50");
    suite.expect(Ksword::Evidence::kArkRiskDangerScore == 70.0, L"threshold: danger line is 70");
    suite.expect(Ksword::Evidence::kArkCallbackMinimumScore == 20.0, L"threshold: callback minimum score is 20");

    // 截断：上下限各一条，区间内与两个端点原样保留。
    suite.expect(ClampArkRiskScore(-5.0) == 0.0, L"clamp: negative score becomes 0");
    suite.expect(ClampArkRiskScore(150.0) == 100.0, L"clamp: score above 100 becomes 100");
    suite.expect(ClampArkRiskScore(42.5) == 42.5, L"clamp: in-range score is unchanged");
    suite.expect(ClampArkRiskScore(0.0) == 0.0, L"clamp: lower bound is kept");
    suite.expect(ClampArkRiskScore(100.0) == 100.0, L"clamp: upper bound is kept");

    // 状态行：不支持 0 分，查询失败 5 分。
    suite.expect(ArkStatusRowRiskScore(true) == 0.0, L"status row: unsupported source scores 0");
    suite.expect(ArkStatusRowRiskScore(false) == 5.0, L"status row: failed query scores 5");

    // 提示位提取：只保留约定的位，DELETED_FILE_MAPPED_HINT（0x100）不算内存提示位。
    suite.expect(ArkMemoryNoticeFlags(0x0U) == 0x0U, L"notice: memory without flags has no notice bits");
    suite.expect(ArkMemoryNoticeFlags(0x40U) == 0x40U, L"notice: memory RX_PRIVATE is a notice bit");
    suite.expect(ArkMemoryNoticeFlags(0x80U) == 0x80U, L"notice: memory IMAGE_LIKE_MEMORY is a notice bit");
    suite.expect(ArkMemoryNoticeFlags(0x1FFU) == 0xC0U, L"notice: memory keeps only the two notice bits");
    suite.expect(ArkMemoryNoticeFlags(0x100U) == 0x0U, L"notice: deleted-file hint is not a memory notice bit");
    suite.expect(ArkCrossViewNoticeFlags(0x1FFU) == 0x100U, L"notice: cross-view keeps only the PID mismatch bit");
    suite.expect(ArkCrossViewNoticeFlags(0xFFU) == 0x0U, L"notice: scored cross-view bits are not notice bits");
    suite.expect(ArkCrossViewNoticeFlags(0x100U) == 0x100U, L"notice: cross-view PID mismatch alone is a notice bit");
}

// ------------------------------------------------------------
// 二、带置信度的三类计分：内存、交叉视图、驱动完整性。
// ------------------------------------------------------------

// FlagScoreRow：一行“标志位 + 置信度 → 分数 + 判定”的手算期望。
struct FlagScoreRow final {
    std::uint32_t flags;              // 协议标志位字面量
    std::uint32_t confidence;         // 驱动置信度
    double expectedScore;             // 手算分数
    ArkRiskVerdict expectedVerdict;   // 手算判定（非状态行）
    const wchar_t* label;             // ASCII 断言标签
};

// kMemoryRows：内存证据计分表。RX_PRIVATE / IMAGE_LIKE_MEMORY 只贡献置信度加成之外的 0 分。
constexpr FlagScoreRow kMemoryRows[] = {
    {0x0U, 0U, 0.0, ArkRiskVerdict::LowRisk, L"memory: no flags scores 0"},
    {0x1U, 0U, 35.0, ArkRiskVerdict::LowRisk, L"memory: RWX alone scores 35"},
    {0x3U, 100U, 80.0, ArkRiskVerdict::Danger, L"memory: RWX plus non-module with confidence 100 scores 80"},
    {0x8U, 37U, 28.7, ArkRiskVerdict::LowRisk, L"memory: executable pool with confidence 37 scores 28.7"},
    {0x3FU, 150U, 100.0, ArkRiskVerdict::Danger, L"memory: every scored bit is clamped to 100"},
    {0x40U, 100U, 10.0, ArkRiskVerdict::Notice, L"memory: RX_PRIVATE adds nothing beyond confidence"},
    {0x80U, 0U, 0.0, ArkRiskVerdict::Notice, L"memory: IMAGE_LIKE_MEMORY adds nothing"},
    {0x1C0U, 200U, 15.0, ArkRiskVerdict::Notice, L"memory: notice bits plus deleted-file hint score only the capped bonus"},
    {0x42U, 100U, 45.0, ArkRiskVerdict::Notice, L"memory: non-module plus RX_PRIVATE stays a notice at 45"},
};
static_assert(std::size(kMemoryRows) == 9U, "memory table row count is part of the assertion total");

// kCrossViewRows：交叉视图计分表（入参是可比较位）。PID_FIELD_MISMATCH 不加分。
constexpr FlagScoreRow kCrossViewRows[] = {
    {0x4U, 0U, 40.0, ArkRiskVerdict::LowRisk, L"cross-view: missing from active list scores 40"},
    {0x8U, 0U, 35.0, ArkRiskVerdict::LowRisk, L"cross-view: missing from CID table scores 35"},
    {0x10U, 0U, 35.0, ArkRiskVerdict::LowRisk, L"cross-view: orphan thread scores 35"},
    {0x1U, 0U, 30.0, ArkRiskVerdict::LowRisk, L"cross-view: CID-only scores 30"},
    {0x40U, 0U, 30.0, ArkRiskVerdict::LowRisk, L"cross-view: start address outside module scores 30"},
    {0x80U, 0U, 30.0, ArkRiskVerdict::LowRisk, L"cross-view: dangling object scores 30"},
    {0x20U, 0U, 28.0, ArkRiskVerdict::LowRisk, L"cross-view: thread not in process list scores 28"},
    {0x2U, 0U, 20.0, ArkRiskVerdict::LowRisk, L"cross-view: active-only scores 20"},
    {0x5U, 50U, 75.0, ArkRiskVerdict::Danger, L"cross-view: missing from list plus CID-only with confidence 50 is danger"},
    {0x100U, 100U, 10.0, ArkRiskVerdict::Notice, L"cross-view: PID field mismatch adds nothing and is a notice"},
    {0x140U, 150U, 45.0, ArkRiskVerdict::Notice, L"cross-view: PID mismatch next to a 30-point bit stays a notice at 45"},
    {0x40U, 150U, 45.0, ArkRiskVerdict::LowRisk, L"cross-view: the same 45 points without PID mismatch is low risk"},
    {0x1FFU, 150U, 100.0, ArkRiskVerdict::Danger, L"cross-view: every bit is clamped to 100"},
};
static_assert(std::size(kCrossViewRows) == 13U, "cross-view table row count is part of the assertion total");

// kDriverRows：驱动 / CPU 完整性计分表。三条 IDT 基线位合计只加一次。
constexpr FlagScoreRow kDriverRows[] = {
    {0x1000000U, 0U, 100.0, ArkRiskVerdict::Danger, L"driver: hidden hook alone reaches 100"},
    {0x1000U, 0U, 40.0, ArkRiskVerdict::LowRisk, L"driver: IDT non-core owner scores 40"},
    {0x18U, 0U, 70.0, ArkRiskVerdict::Danger, L"driver: owner mismatch plus outside image hits the danger line at 70"},
    {0x700000U, 0U, 50.0, ArkRiskVerdict::Suspicious, L"driver: the three IDT baseline bits count once"},
    {0x100000U, 0U, 50.0, ArkRiskVerdict::Suspicious, L"driver: IDT baseline changed alone scores 50"},
    {0x200000U, 0U, 50.0, ArkRiskVerdict::Suspicious, L"driver: IDT table diverged alone scores 50"},
    {0x400000U, 0U, 50.0, ArkRiskVerdict::Suspicious, L"driver: IDT table relocated alone scores 50"},
    {0x800000U, 0U, 45.0, ArkRiskVerdict::LowRisk, L"driver: target in non-executable section scores 45"},
    {0x2000000U, 0U, 50.0, ArkRiskVerdict::Suspicious, L"driver: object type procedure outside core scores 50"},
    {0x4000000U, 0U, 60.0, ArkRiskVerdict::Suspicious, L"driver: procedure detour scores 60"},
    {0x8000000U, 0U, 5.0, ArkRiskVerdict::LowRisk, L"driver: unverified layout scores 5"},
    {0x40004U, 0U, 0.0, ArkRiskVerdict::LowRisk, L"driver: DynData missing and module unresolved add nothing"},
    {0x8020U, 100U, 50.0, ArkRiskVerdict::Suspicious, L"driver: SMEP off plus section mismatch with confidence 100 scores 50"},
    {0x8000000U, 449U, 20.0, ArkRiskVerdict::LowRisk, L"driver: confidence bonus is capped at 15"},
};
static_assert(std::size(kDriverRows) == 14U, "driver table row count is part of the assertion total");

// TestMemoryScores：每行 3 条（分数、判定、加提示位后分数不变），共 27 条。
void TestMemoryScores(KswordTests::Suite& suite) {
    for (const FlagScoreRow& row : kMemoryRows) {
        // score：本行实测分；判定按生产路径用内存提示位计算。
        const double score = ArkMemoryRiskScore(row.flags, row.confidence);
        ExpectLabeled(suite, NearlyEqual(score, row.expectedScore), row.label, L"score");
        const ArkRiskVerdict verdict = ClassifyArkRiskVerdict(score, false, ArkMemoryNoticeFlags(row.flags));
        ExpectLabeled(suite, verdict == row.expectedVerdict, row.label, L"verdict");

        // 加上两个提示位后分数必须完全不变：这是“需关注条数不变”的根据。
        const double withNotice = ArkMemoryRiskScore(row.flags | kMemoryNoticeLiteral, row.confidence);
        ExpectLabeled(suite, NearlyEqual(withNotice, row.expectedScore), row.label, L"notice bits add no points");
    }
}

// TestCrossViewScores：每行 3 条（分数、判定、加提示位后分数不变），共 39 条。
void TestCrossViewScores(KswordTests::Suite& suite) {
    for (const FlagScoreRow& row : kCrossViewRows) {
        // score：本行实测分；判定按生产路径用交叉视图提示位计算。
        const double score = ArkCrossViewRiskScore(row.flags, row.confidence);
        ExpectLabeled(suite, NearlyEqual(score, row.expectedScore), row.label, L"score");
        const ArkRiskVerdict verdict = ClassifyArkRiskVerdict(score, false, ArkCrossViewNoticeFlags(row.flags));
        ExpectLabeled(suite, verdict == row.expectedVerdict, row.label, L"verdict");

        // 加上 PID_FIELD_MISMATCH 后分数必须完全不变。
        const double withNotice = ArkCrossViewRiskScore(row.flags | kCrossViewNoticeLiteral, row.confidence);
        ExpectLabeled(suite, NearlyEqual(withNotice, row.expectedScore), row.label, L"notice bit adds no points");
    }
}

// TestDriverScores：每行 2 条（分数、判定；驱动行没有提示位），共 28 条。
void TestDriverScores(KswordTests::Suite& suite) {
    for (const FlagScoreRow& row : kDriverRows) {
        // score：本行实测分。
        const double score = ArkDriverIntegrityRiskScore(row.flags, row.confidence);
        ExpectLabeled(suite, NearlyEqual(score, row.expectedScore), row.label, L"score");
        const ArkRiskVerdict verdict = ClassifyArkRiskVerdict(score, false, 0U);
        ExpectLabeled(suite, verdict == row.expectedVerdict, row.label, L"verdict");
    }
}

// ------------------------------------------------------------
// 三、钩子、回调、写入审计。
// ------------------------------------------------------------

// HookRow：一行“钩子状态 + 是否有补丁 → 分数”的手算期望。
struct HookRow final {
    std::uint32_t status;    // KSWORD_ARK_KERNEL_HOOK_STATUS_* 字面量
    bool hasPatchOrDiff;     // 是否检测到补丁或指针差异
    double expectedScore;    // 手算分数
    const wchar_t* label;    // ASCII 断言标签
};

// kHookRows：钩子计分表。状态 1=Clean 2=Suspicious 3=InternalBranch 4=ReadFailed
// 5=ParseFailed 6=ForceRequired 7=Patched 0=Unknown。
constexpr HookRow kHookRows[] = {
    {1U, false, 0.0, L"hook: clean without patch scores 0"},
    {1U, true, 25.0, L"hook: clean with patch scores 25"},
    {2U, false, 60.0, L"hook: suspicious scores 60"},
    {2U, true, 85.0, L"hook: suspicious with patch scores 85"},
    {6U, false, 55.0, L"hook: force-required scores 55"},
    {4U, false, 15.0, L"hook: read failure scores 15"},
    {5U, false, 15.0, L"hook: parse failure scores 15"},
    {3U, false, 8.0, L"hook: internal branch scores 8"},
    {3U, true, 33.0, L"hook: internal branch with patch scores 33"},
    {7U, false, 0.0, L"hook: patched status alone scores 0"},
    {0U, true, 25.0, L"hook: unknown status with patch scores 25"},
};
static_assert(std::size(kHookRows) == 11U, "hook table row count is part of the assertion total");

// TestHookScores：每行 1 条，共 11 条。
void TestHookScores(KswordTests::Suite& suite) {
    for (const HookRow& row : kHookRows) {
        suite.expect(NearlyEqual(ArkKernelHookRiskScore(row.status, row.hasPatchOrDiff), row.expectedScore), row.label);
    }
}

// NeutralCallback：一行不触发任何扣分项的回调。
// 调用：无入参；返回状态 OK(1)、公开 API 来源(11)、模块已解析、带模块字段、可信来源为公开 API 的输入。
ArkCallbackScoreInput NeutralCallback() {
    ArkCallbackScoreInput input;
    input.status = 1U;
    input.source = 11U;
    input.moduleBase = 0xFFFFF80012340000ULL;
    input.callbackAddress = 0xFFFFF80012341000ULL;
    input.fieldFlags = 0x8U;
    input.trustFlags = 0x2U;
    return input;
}

// kPrivateCallbackSources：五种私有遍历来源（3..7），每种都加 25 分。
constexpr std::uint32_t kPrivateCallbackSources[] = {3U, 4U, 5U, 6U, 7U};
static_assert(std::size(kPrivateCallbackSources) == 5U, "private source count is part of the assertion total");

// TestCallbackScores：1 + 1 + 5 + 9 = 16 条。
void TestCallbackScores(KswordTests::Suite& suite) {
    // 中性行 0 分；只有查询失败一项时正好落在过滤线 20 上。
    suite.expect(NearlyEqual(ArkCallbackRiskScore(NeutralCallback()), 0.0), L"callback: neutral row scores 0");
    ArkCallbackScoreInput failed = NeutralCallback();
    failed.status = 4U;
    suite.expect(NearlyEqual(ArkCallbackRiskScore(failed), 20.0), L"callback: query failure alone scores 20");

    // 私有来源：3..7 各加 25 分。
    for (const std::uint32_t source : kPrivateCallbackSources) {
        ArkCallbackScoreInput privateRow = NeutralCallback();
        privateRow.source = source;
        suite.expect(NearlyEqual(ArkCallbackRiskScore(privateRow), 25.0), L"callback: each private source 3..7 scores 25");
    }

    // 来源 12（私有 BugCheck 链表）不在原加分列表里，必须保持 0 分。
    ArkCallbackScoreInput bugcheckSource = NeutralCallback();
    bugcheckSource.source = 12U;
    suite.expect(NearlyEqual(ArkCallbackRiskScore(bugcheckSource), 0.0), L"callback: source 12 is not a scored private source");

    // 有回调地址却没有模块基址加 30；两者都为 0 不加。
    ArkCallbackScoreInput unresolved = NeutralCallback();
    unresolved.moduleBase = 0U;
    suite.expect(NearlyEqual(ArkCallbackRiskScore(unresolved), 30.0), L"callback: address without module base scores 30");
    ArkCallbackScoreInput empty = NeutralCallback();
    empty.moduleBase = 0U;
    empty.callbackAddress = 0U;
    suite.expect(NearlyEqual(ArkCallbackRiskScore(empty), 0.0), L"callback: no address and no module base scores 0");

    // 模块字段缺失加 15。
    ArkCallbackScoreInput noModuleField = NeutralCallback();
    noModuleField.fieldFlags = 0U;
    suite.expect(NearlyEqual(ArkCallbackRiskScore(noModuleField), 15.0), L"callback: missing module field scores 15");

    // 可信来源：只有 0x1 / 0x2 / 0x8 算可信，0x4（回退特征码）和 0 都加 12。
    ArkCallbackScoreInput fallbackOnly = NeutralCallback();
    fallbackOnly.trustFlags = 0x4U;
    suite.expect(NearlyEqual(ArkCallbackRiskScore(fallbackOnly), 12.0), L"callback: fallback pattern trust alone scores 12");
    ArkCallbackScoreInput noTrust = NeutralCallback();
    noTrust.trustFlags = 0U;
    suite.expect(NearlyEqual(ArkCallbackRiskScore(noTrust), 12.0), L"callback: no trust flags scores 12");
    ArkCallbackScoreInput pdbTrust = NeutralCallback();
    pdbTrust.trustFlags = 0x1U;
    suite.expect(NearlyEqual(ArkCallbackRiskScore(pdbTrust), 0.0), L"callback: PDB profile trust scores 0");
    ArkCallbackScoreInput revalidated = NeutralCallback();
    revalidated.trustFlags = 0x8U;
    suite.expect(NearlyEqual(ArkCallbackRiskScore(revalidated), 0.0), L"callback: revalidated trust scores 0");

    // 全部扣分项：20 + 25 + 30 + 15 + 12 = 102，截断为 100。
    ArkCallbackScoreInput worst;
    worst.status = 4U;
    worst.source = 4U;
    worst.moduleBase = 0U;
    worst.callbackAddress = 0xFFFFF80012341000ULL;
    worst.fieldFlags = 0U;
    worst.trustFlags = 0x4U;
    suite.expect(NearlyEqual(ArkCallbackRiskScore(worst), 100.0), L"callback: every penalty at once is clamped to 100");
}

// MutationRow：一行写入审计的手算期望。
struct MutationRow final {
    std::uint32_t operation;  // 1=Prepare 2=Commit 3=Rollback 4=QueryAudit
    std::uint32_t status;     // 2=DryRun 3=Committed 4=RolledBack 10=BeforeMismatch 15=TargetChanged 17=WriteFailed
    std::uint32_t flags;      // 0x4=DryRun
    std::uint32_t riskFlags;  // 非 0 即加 20
    double expectedScore;     // 手算分数
    const wchar_t* label;     // ASCII 断言标签
};

// kMutationRows：写入审计计分表。演练减 20 后由截断兜住下限。
constexpr MutationRow kMutationRows[] = {
    {2U, 3U, 0U, 0U, 75.0, L"mutation: committed commit scores 75"},
    {2U, 3U, 4U, 0U, 55.0, L"mutation: dry-run lowers a committed commit to 55"},
    {1U, 17U, 0U, 0U, 25.0, L"mutation: write failure scores 25"},
    {1U, 15U, 0U, 0U, 18.0, L"mutation: target changed scores 18"},
    {1U, 10U, 0U, 0U, 16.0, L"mutation: before-bytes mismatch scores 16"},
    {3U, 4U, 0U, 0U, 12.0, L"mutation: rollback scores 12"},
    {4U, 1U, 0U, 1U, 20.0, L"mutation: any driver risk flag adds 20"},
    {1U, 2U, 4U, 0U, 0.0, L"mutation: dry-run below zero is clamped to 0"},
    {2U, 17U, 0U, 2U, 90.0, L"mutation: failed commit with risk flags scores 90"},
};
static_assert(std::size(kMutationRows) == 9U, "mutation table row count is part of the assertion total");

// TestMutationScores：每行 1 条，共 9 条。
void TestMutationScores(KswordTests::Suite& suite) {
    for (const MutationRow& row : kMutationRows) {
        // input：把表行搬进生产输入结构。
        ArkMutationScoreInput input;
        input.operation = row.operation;
        input.status = row.status;
        input.flags = row.flags;
        input.riskFlags = row.riskFlags;
        suite.expect(NearlyEqual(ArkMutationRiskScore(input), row.expectedScore), row.label);
    }
}

// ------------------------------------------------------------
// 四、判定边界与判定谓词。
// ------------------------------------------------------------

// VerdictRow：一行“分数 + 状态行 + 提示位 → 判定”的期望。
struct VerdictRow final {
    double score;                   // 已截断分数
    bool statusRow;                 // 是否状态行
    std::uint32_t noticeFlags;      // 提示位
    ArkRiskVerdict expected;        // 期望判定
    const wchar_t* label;           // ASCII 断言标签
};

// kVerdictRows：判定边界表。提示位只在 50 分以下起作用，状态行永远是无法检查。
constexpr VerdictRow kVerdictRows[] = {
    {0.0, false, 0x0U, ArkRiskVerdict::LowRisk, L"verdict: 0 without notice is low risk"},
    {49.9, false, 0x0U, ArkRiskVerdict::LowRisk, L"verdict: 49.9 is still low risk"},
    {50.0, false, 0x0U, ArkRiskVerdict::Suspicious, L"verdict: 50 is suspicious"},
    {69.9, false, 0x0U, ArkRiskVerdict::Suspicious, L"verdict: 69.9 is still suspicious"},
    {70.0, false, 0x0U, ArkRiskVerdict::Danger, L"verdict: 70 is danger"},
    {100.0, false, 0x0U, ArkRiskVerdict::Danger, L"verdict: 100 is danger"},
    {49.9, false, 0x40U, ArkRiskVerdict::Notice, L"verdict: notice row just below 50 is a notice"},
    {50.0, false, 0x40U, ArkRiskVerdict::Suspicious, L"verdict: notice row at 50 is suspicious, not a notice"},
    {70.0, false, 0x100U, ArkRiskVerdict::Danger, L"verdict: notice bits never lower a danger row"},
    {0.0, false, 0x100U, ArkRiskVerdict::Notice, L"verdict: notice bit at 0 points is a notice"},
    {100.0, true, 0x0U, ArkRiskVerdict::Unavailable, L"verdict: status row at 100 is unavailable"},
    {0.0, true, 0x40U, ArkRiskVerdict::Unavailable, L"verdict: status row with notice bits is unavailable"},
    {5.0, true, 0x0U, ArkRiskVerdict::Unavailable, L"verdict: failed-query status row is unavailable"},
};
static_assert(std::size(kVerdictRows) == 13U, "verdict table row count is part of the assertion total");

// TestVerdictBoundaries：每行 1 条，共 13 条。
void TestVerdictBoundaries(KswordTests::Suite& suite) {
    for (const VerdictRow& row : kVerdictRows) {
        suite.expect(ClassifyArkRiskVerdict(row.score, row.statusRow, row.noticeFlags) == row.expected, row.label);
    }
}

// PredicateRow：一个判定的“需关注 / 被标出 / 英文名”期望。
struct PredicateRow final {
    ArkRiskVerdict verdict;   // 判定
    bool needsAttention;      // 是否需关注
    bool isFlagged;           // 是否被标出
    std::string_view name;    // 导出 JSON 用的英文名
    const wchar_t* label;     // ASCII 断言标签
};

// kPredicateRows：五个判定的谓词表。需关注 = 可疑 | 高危；被标出 = 提示 | 可疑 | 高危。
constexpr PredicateRow kPredicateRows[] = {
    {ArkRiskVerdict::Unavailable, false, false, "Unavailable", L"predicate: unavailable"},
    {ArkRiskVerdict::LowRisk, false, false, "LowRisk", L"predicate: low risk"},
    {ArkRiskVerdict::Notice, false, true, "Notice", L"predicate: notice"},
    {ArkRiskVerdict::Suspicious, true, true, "Suspicious", L"predicate: suspicious"},
    {ArkRiskVerdict::Danger, true, true, "Danger", L"predicate: danger"},
};
static_assert(std::size(kPredicateRows) == 5U, "predicate table row count is part of the assertion total");

// TestVerdictPredicates：每行 3 条，共 15 条。
void TestVerdictPredicates(KswordTests::Suite& suite) {
    for (const PredicateRow& row : kPredicateRows) {
        ExpectLabeled(suite, ArkRiskVerdictNeedsAttention(row.verdict) == row.needsAttention, row.label, L"needs attention");
        ExpectLabeled(suite, ArkRiskVerdictIsFlagged(row.verdict) == row.isFlagged, row.label, L"is flagged");
        ExpectLabeled(suite, std::string_view(ArkRiskVerdictName(row.verdict)) == row.name, row.label, L"name");
    }
}

// ------------------------------------------------------------
// 五、来源分组与筛选 id。
// ------------------------------------------------------------

// SourceRow：一个来源名的期望分组。
struct SourceRow final {
    std::string_view sourceName;   // 条目 sourceName 字面量
    ArkRiskSourceGroup expected;   // 期望分组
    const wchar_t* label;          // ASCII 断言标签
};

// kSourceRows：九个来源名逐字映射；空串与大小写不同的名字都归 Other。
constexpr SourceRow kSourceRows[] = {
    {"Process Cross-View", ArkRiskSourceGroup::CrossView, L"source: process cross-view is cross_view"},
    {"Thread Cross-View", ArkRiskSourceGroup::CrossView, L"source: thread cross-view is cross_view"},
    {"Inline Hook", ArkRiskSourceGroup::Hooks, L"source: inline hook is hooks"},
    {"IAT/EAT Hook", ArkRiskSourceGroup::Hooks, L"source: IAT/EAT hook is hooks"},
    {"Callback", ArkRiskSourceGroup::Callbacks, L"source: callback is callbacks"},
    {"Driver Integrity", ArkRiskSourceGroup::DriverIntegrity, L"source: driver integrity is driver_integrity"},
    {"CPU Integrity", ArkRiskSourceGroup::DriverIntegrity, L"source: CPU integrity is driver_integrity"},
    {"Memory Evidence", ArkRiskSourceGroup::Memory, L"source: memory evidence is memory"},
    {"Mutation Audit", ArkRiskSourceGroup::Other, L"source: mutation audit is other"},
    {"", ArkRiskSourceGroup::Other, L"source: empty name is other"},
    {"memory evidence", ArkRiskSourceGroup::Other, L"source: wrong-case memory name is other"},
    {"Inline hook", ArkRiskSourceGroup::Other, L"source: wrong-case hook name is other"},
};
static_assert(std::size(kSourceRows) == 12U, "source table row count is part of the assertion total");

// TestSourceGroups：12 + 6 = 18 条。
void TestSourceGroups(KswordTests::Suite& suite) {
    for (const SourceRow& row : kSourceRows) {
        suite.expect(ArkRiskSourceGroupForSource(row.sourceName) == row.expected, row.label);
    }

    // 每个分组在一次完整采集中应当记录的来源个数，合并规则依赖它判断是否采全。
    suite.expect(ArkRiskSourceGroupExpectedSources(ArkRiskSourceGroup::CrossView) == 2, L"expected sources: cross_view has 2");
    suite.expect(ArkRiskSourceGroupExpectedSources(ArkRiskSourceGroup::Hooks) == 2, L"expected sources: hooks has 2");
    suite.expect(ArkRiskSourceGroupExpectedSources(ArkRiskSourceGroup::Callbacks) == 1, L"expected sources: callbacks has 1");
    suite.expect(ArkRiskSourceGroupExpectedSources(ArkRiskSourceGroup::DriverIntegrity) == 2, L"expected sources: driver_integrity has 2");
    suite.expect(ArkRiskSourceGroupExpectedSources(ArkRiskSourceGroup::Memory) == 1, L"expected sources: memory has 1");
    suite.expect(ArkRiskSourceGroupExpectedSources(ArkRiskSourceGroup::Other) == 1, L"expected sources: other has 1");
}

// FilterIdRow：一个分组的期望筛选 id 字面量。
struct FilterIdRow final {
    ArkRiskSourceGroup group;   // 分组
    std::string_view filterId;  // 期望筛选 id（首页跳转参数）
    const wchar_t* label;       // ASCII 断言标签
};

// kFilterIdRows：六个分组的筛选 id；Other 没有 id。
constexpr FilterIdRow kFilterIdRows[] = {
    {ArkRiskSourceGroup::CrossView, "cross_view", L"filter id: cross_view"},
    {ArkRiskSourceGroup::Hooks, "hooks", L"filter id: hooks"},
    {ArkRiskSourceGroup::Callbacks, "callbacks", L"filter id: callbacks"},
    {ArkRiskSourceGroup::DriverIntegrity, "driver_integrity", L"filter id: driver_integrity"},
    {ArkRiskSourceGroup::Memory, "memory", L"filter id: memory"},
    {ArkRiskSourceGroup::Other, "", L"filter id: other has none"},
};
static_assert(std::size(kFilterIdRows) == 6U, "filter id table row count is part of the assertion total");

// kRoundTripGroups：有筛选 id 的五个分组。
constexpr ArkRiskSourceGroup kRoundTripGroups[] = {
    ArkRiskSourceGroup::CrossView,
    ArkRiskSourceGroup::Hooks,
    ArkRiskSourceGroup::Callbacks,
    ArkRiskSourceGroup::DriverIntegrity,
    ArkRiskSourceGroup::Memory,
};
static_assert(std::size(kRoundTripGroups) == 5U, "round-trip group count is part of the assertion total");

// kRejectedFilterIds：不是分组 id 的输入，解析必须失败且不改写输出。
constexpr std::string_view kRejectedFilterIds[] = {"all", "attention", "", "other", "Memory"};
static_assert(std::size(kRejectedFilterIds) == 5U, "rejected id count is part of the assertion total");

// TestFilterIds：6 + 5x2 + 5x2 = 26 条。
void TestFilterIds(KswordTests::Suite& suite) {
    // 字面量：首页跳转和风险中心页签都依赖这几个字符串。
    for (const FilterIdRow& row : kFilterIdRows) {
        suite.expect(std::string_view(ArkRiskSourceGroupFilterId(row.group)) == row.filterId, row.label);
    }

    // 往返：id → 分组 必须回到原分组。
    for (const ArkRiskSourceGroup group : kRoundTripGroups) {
        // parsed：解析结果，初值 Other 不是任何有 id 的分组；ok：解析是否成功。
        ArkRiskSourceGroup parsed = ArkRiskSourceGroup::Other;
        const bool ok = ArkRiskSourceGroupFromFilterId(ArkRiskSourceGroupFilterId(group), parsed);
        suite.expect(ok, L"filter id: every group id parses back");
        suite.expect(parsed == group, L"filter id: parsing returns the original group");
    }

    // 拒绝：全部 / 需关注 / 空串 / other / 大小写不同都不是分组 id，输出保持哨兵值。
    for (const std::string_view rejected : kRejectedFilterIds) {
        // untouched：哨兵输出，拒绝后必须仍是 Hooks；ok：解析是否（错误地）成功。
        ArkRiskSourceGroup untouched = ArkRiskSourceGroup::Hooks;
        const bool ok = ArkRiskSourceGroupFromFilterId(rejected, untouched);
        suite.expect(!ok, L"filter id: non-group ids are rejected");
        suite.expect(untouched == ArkRiskSourceGroup::Hooks, L"filter id: a rejected id leaves the output unchanged");
    }
}

// ------------------------------------------------------------
// 六、筛选矩阵、分组计数、计数累加与合并规则。
// ------------------------------------------------------------

// kMatrixFilterCount：矩阵的筛选 id 列数。
constexpr std::size_t kMatrixFilterCount = 10U;

// kMatrixFilterIds：矩阵列：空串、全部、需关注、五个分组 id、other、未知 id。
constexpr std::string_view kMatrixFilterIds[kMatrixFilterCount] = {
    "", "all", "attention", "cross_view", "hooks", "callbacks", "driver_integrity", "memory", "other", "bogus",
};

// kMatrixFilterLabels：与 kMatrixFilterIds 一一对应的宽字符列名，用于失败标签。
constexpr const wchar_t* kMatrixFilterLabels[kMatrixFilterCount] = {
    L"(empty)", L"all", L"attention", L"cross_view", L"hooks", L"callbacks", L"driver_integrity", L"memory", L"other", L"bogus",
};

// MatrixRow：一行事实在十个筛选 id 下的期望显示结果。
struct MatrixRow final {
    ArkRiskRowFacts facts;                 // 行事实
    bool expected[kMatrixFilterCount];     // 按 kMatrixFilterIds 顺序的期望
    const wchar_t* label;                  // ASCII 断言标签
};

// kMatrixRows：筛选矩阵。状态行只在空串 / all 下显示；Other 从不出现在分组页签；
// 最后一行故意写成“状态行却判定为高危”的矛盾事实，验证状态行仍然只在 all 下显示。
constexpr MatrixRow kMatrixRows[] = {
    {{ArkRiskSourceGroup::Memory, ArkRiskVerdict::Danger, false},
        {true, true, true, false, false, false, false, true, false, false}, L"matrix: memory danger row"},
    {{ArkRiskSourceGroup::Hooks, ArkRiskVerdict::Suspicious, false},
        {true, true, true, false, true, false, false, false, false, false}, L"matrix: hooks suspicious row"},
    {{ArkRiskSourceGroup::Callbacks, ArkRiskVerdict::Notice, false},
        {true, true, false, false, false, true, false, false, false, false}, L"matrix: callbacks notice row"},
    {{ArkRiskSourceGroup::CrossView, ArkRiskVerdict::LowRisk, false},
        {true, true, false, true, false, false, false, false, false, false}, L"matrix: cross-view low-risk row"},
    {{ArkRiskSourceGroup::Memory, ArkRiskVerdict::Unavailable, true},
        {true, true, false, false, false, false, false, false, false, false}, L"matrix: memory status row"},
    {{ArkRiskSourceGroup::Other, ArkRiskVerdict::Danger, false},
        {true, true, true, false, false, false, false, false, false, false}, L"matrix: other danger row"},
    {{ArkRiskSourceGroup::DriverIntegrity, ArkRiskVerdict::LowRisk, false},
        {true, true, false, false, false, false, true, false, false, false}, L"matrix: driver low-risk row"},
    {{ArkRiskSourceGroup::Hooks, ArkRiskVerdict::Danger, true},
        {true, true, false, false, false, false, false, false, false, false}, L"matrix: status row claiming danger"},
};
static_assert(std::size(kMatrixRows) == 8U, "matrix row count is part of the assertion total");

// TestFilterMatrix：8 行 x 10 列 = 80 条。
void TestFilterMatrix(KswordTests::Suite& suite) {
    for (const MatrixRow& row : kMatrixRows) {
        for (std::size_t column = 0; column < kMatrixFilterCount; ++column) {
            // matched：本行在该筛选 id 下的实测结果。
            const bool matched = ArkRiskRowMatchesFilter(row.facts, kMatrixFilterIds[column]);
            ExpectLabeled(suite, matched == row.expected[column], row.label, kMatrixFilterLabels[column]);
        }
    }
}

// TestCountsInGroup：8 行 x 5 个分组 + 2 = 42 条。首页计数与分组页签必须是同一集合。
void TestCountsInGroup(KswordTests::Suite& suite) {
    for (const MatrixRow& row : kMatrixRows) {
        for (const ArkRiskSourceGroup group : kRoundTripGroups) {
            // counted / shown：首页计数与风险中心分组页签的实测结果，二者必须一致。
            const bool counted = ArkRiskRowCountsInGroup(row.facts, group);
            const bool shown = ArkRiskRowMatchesFilter(row.facts, ArkRiskSourceGroupFilterId(group));
            ExpectLabeled(suite, counted == shown, row.label, L"group count agrees with group filter");
        }
    }

    // Other 组没有页签，但非状态行仍计入 Other；状态行不计入任何分组。
    suite.expect(ArkRiskRowCountsInGroup(kMatrixRows[5].facts, ArkRiskSourceGroup::Other),
        L"group count: a non-status other row counts in other");
    suite.expect(!ArkRiskRowCountsInGroup(kMatrixRows[4].facts, ArkRiskSourceGroup::Memory),
        L"group count: a status row never counts in its group");
}

// TestTally：8 条。Unavailable 不计入 total 与四个细分桶，只计入 unverifiable。
void TestTally(KswordTests::Suite& suite) {
    // tally：依次累加 高危、可疑、提示、低风险、低风险、无法检查、高危。
    ArkRiskTally tally;
    AccumulateArkRiskTally(tally, ArkRiskVerdict::Danger);
    AccumulateArkRiskTally(tally, ArkRiskVerdict::Suspicious);
    AccumulateArkRiskTally(tally, ArkRiskVerdict::Notice);
    AccumulateArkRiskTally(tally, ArkRiskVerdict::LowRisk);
    AccumulateArkRiskTally(tally, ArkRiskVerdict::LowRisk);
    AccumulateArkRiskTally(tally, ArkRiskVerdict::Unavailable);
    AccumulateArkRiskTally(tally, ArkRiskVerdict::Danger);

    // 逐字段核对，再核对 total 等于四个细分桶之和。
    suite.expect(tally.total == 6, L"tally: total counts six finding rows and skips the status row");
    suite.expect(tally.attention == 3, L"tally: attention counts danger and suspicious rows");
    suite.expect(tally.danger == 2, L"tally: two danger rows");
    suite.expect(tally.suspicious == 1, L"tally: one suspicious row");
    suite.expect(tally.notice == 1, L"tally: one notice row");
    suite.expect(tally.lowRisk == 2, L"tally: two low-risk rows");
    suite.expect(tally.total == tally.danger + tally.suspicious + tally.notice + tally.lowRisk,
        L"tally: total equals the sum of the four buckets");
    suite.expect(tally.unverifiable == 1, L"tally: the unavailable row counts only as unverifiable");
}

// MergeRow：合并规则真值表的一行。
struct MergeRow final {
    bool canceled;            // 本次采集是否被取消
    int recordedSources;      // 本次该分组已记录的来源数
    bool previousAvailable;   // 是否有可用的上一份快照
    bool expectedRetained;    // 是否沿用上一份
    const wchar_t* label;     // ASCII 断言标签
};

// kMergeRows：只有“取消 + 0 个来源 + 有可用上一份”才沿用。
constexpr MergeRow kMergeRows[] = {
    {false, 0, false, false, L"merge: complete run, nothing recorded, no previous"},
    {false, 0, true, false, L"merge: complete run replaces even an empty group"},
    {false, 1, false, false, L"merge: complete run with a recorded source, no previous"},
    {false, 1, true, false, L"merge: complete run with a recorded source replaces"},
    {true, 0, false, false, L"merge: canceled run without a usable previous snapshot replaces"},
    {true, 0, true, true, L"merge: canceled run that never reached the group keeps the previous result"},
    {true, 1, false, false, L"merge: canceled run with a recorded source, no previous"},
    {true, 1, true, false, L"merge: canceled run that recorded one source overwrites"},
    {true, 2, true, false, L"merge: canceled run that recorded every source overwrites"},
};
static_assert(std::size(kMergeRows) == 9U, "merge table row count is part of the assertion total");

// TestMergeRule：每行 1 条，共 9 条。
void TestMergeRule(KswordTests::Suite& suite) {
    for (const MergeRow& row : kMergeRows) {
        // retained：本行输入下该分组是否沿用上一份快照的实测结果。
        const bool retained = ArkRiskGroupRetainedOnMerge(row.canceled, row.recordedSources, row.previousAvailable);
        suite.expect(retained == row.expectedRetained, row.label);
    }
}

// ------------------------------------------------------------
// 七、行顺序（风险中心采集结果与快照合并共用）。
// ------------------------------------------------------------

// RankRow：两行的判定与分数，以及左行是否应排在右行之前。
struct RankRow final {
    ArkRiskVerdict leftVerdict;   // 左行判定
    double leftScore;             // 左行分数
    ArkRiskVerdict rightVerdict;  // 右行判定
    double rightScore;            // 右行分数
    bool expectedBefore;          // 左行是否排在右行之前
    const wchar_t* label;         // ASCII 断言标签
};

// kRankRows：先比判定再比分数；判定表下限抬上来的低分高危行必须排在高分可疑行之前。
constexpr RankRow kRankRows[] = {
    {ArkRiskVerdict::Danger, 53.5, ArkRiskVerdict::Suspicious, 60.0, true, L"rank: floor-raised danger row precedes a higher-score suspicious row"},
    {ArkRiskVerdict::Suspicious, 60.0, ArkRiskVerdict::Danger, 53.5, false, L"rank: suspicious row does not precede a danger row"},
    {ArkRiskVerdict::Suspicious, 60.0, ArkRiskVerdict::Suspicious, 50.0, true, L"rank: same verdict orders by score, higher first"},
    {ArkRiskVerdict::Suspicious, 50.0, ArkRiskVerdict::Suspicious, 60.0, false, L"rank: same verdict, lower score does not come first"},
    {ArkRiskVerdict::Notice, 40.0, ArkRiskVerdict::Notice, 40.0, false, L"rank: identical rows are unordered (strict weak order)"},
    {ArkRiskVerdict::Notice, 0.0, ArkRiskVerdict::LowRisk, 45.0, true, L"rank: notice precedes low risk even with a lower score"},
    {ArkRiskVerdict::LowRisk, 10.0, ArkRiskVerdict::Unavailable, 72.0, true, L"rank: unavailable rows sort last even with a high score"},
    {ArkRiskVerdict::Unavailable, 72.0, ArkRiskVerdict::LowRisk, 10.0, false, L"rank: unavailable row does not precede a low-risk row"},
};
static_assert(std::size(kRankRows) == 8U, "rank table row count is part of the assertion total");

// TestRowRanking：每行 1 条，共 8 条。
void TestRowRanking(KswordTests::Suite& suite) {
    for (const RankRow& row : kRankRows) {
        // before：本行输入下左行是否排在右行之前的实测结果。
        const bool before = ArkRiskRowRanksBefore(row.leftVerdict, row.leftScore, row.rightVerdict, row.rightScore);
        suite.expect(before == row.expectedBefore, row.label);
    }
}

}  // namespace

// RunArkRiskVerdictRuleChecks：判定表断言（定义在 ArkRiskVerdictRulesTests.cpp），计入本套件。
// 调用：入参 suite 为本套件；无返回值。
void RunArkRiskVerdictRuleChecks(KswordTests::Suite& suite);

// RunArkRiskScoreTests：套件入口，由 KswordARKLightTests.cpp 的 wmain 累加失败计数。
// 调用：无入参；返回失败断言条数，0 表示全部通过。
int RunArkRiskScoreTests() {
    KswordTests::Suite suite(L"ARK risk score");
    TestThresholdsAndHelpers(suite);
    TestMemoryScores(suite);
    TestCrossViewScores(suite);
    TestDriverScores(suite);
    TestHookScores(suite);
    TestCallbackScores(suite);
    TestMutationScores(suite);
    TestVerdictBoundaries(suite);
    TestVerdictPredicates(suite);
    TestSourceGroups(suite);
    TestFilterIds(suite);
    TestFilterMatrix(suite);
    TestCountsInGroup(suite);
    TestTally(suite);
    TestMergeRule(suite);
    TestRowRanking(suite);
    RunArkRiskVerdictRuleChecks(suite);
    suite.report();
    return suite.failures();
}
