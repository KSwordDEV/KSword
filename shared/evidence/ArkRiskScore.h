#pragma once

// ARK 风险评分与判定 —— 首页深度体检和 ARK 风险中心共用的唯一一套计分规则。
//
// 为什么放在 shared/evidence：
// - 首页（WelcomeDock）与风险中心（MonitorDock）原先各自维护阈值和判定，
//   同一条记录在两处可能落到不同等级。现在两边都只调用这里。
// - 计分公式是 MonitorDock.ArkRiskCenter.cpp 原有 memoryScore / crossViewScore /
//   driverScore / hookScore / callbackScore / mutationScore / clampScore 的逐字移植：
//   加法顺序、置信度加成（min(15, confidence / 10.0)）和截断（0..100）都不变，
//   因此对同一输入得到逐位相同的分数。
// - 三个此前被忽略的标志（内存 RX_PRIVATE、IMAGE_LIKE_MEMORY，交叉视图
//   PID_FIELD_MISMATCH）**不加分**，只在分数低于 50 时把判定从“低风险”改成“提示”。
//   所以需关注（分数 >= 50）的条数不会因为本模块而变化。
//
// 协议值：本模块不 include shared/driver（KswordArkProcessIoctl.h 会拉进 windows.h），
// 而是在 ArkRiskBits 里镜像需要的 KSWORD_ARK_* 常量。风险中心在
// MonitorDock.ArkRiskCenter.cpp 里对每一个镜像值做 static_assert，协议一改就编译失败；
// 判定表（ArkRiskVerdictRules）新增的镜像值由 UI/IntegrityRiskPresentation.cpp（完整性位与证据类）
// 和 KernelDock/KernelCallbackVerdict.cpp（回调状态）做 static_assert。
//
// C++20、Qt-free、Win32-free，只用标准库。

#include <cstdint>
#include <string_view>

namespace Ksword::Evidence {

// ------------------------------------------------------------
// 阈值：全工程只在这里定义一次，首页与风险中心不再各写一份。
// ------------------------------------------------------------

// kArkRiskAttentionScore：分数达到该值即“可疑”，计入需关注（旧风险中心“仅高风险”的同一条线）。
inline constexpr double kArkRiskAttentionScore = 50.0;

// kArkRiskDangerScore：分数达到该值即“高危”。
inline constexpr double kArkRiskDangerScore = 70.0;

// kArkCallbackMinimumScore：回调行判定 ClassifyArkCallbackRow 计算 listInRiskCenter 时的分数线（原 risk < 20 过滤）。
// 风险中心的回调来源按 listInRiskCenter 入列：判定达到提示，或分数达到这条线（含无法检查的行），未注册行从不入列；
// 改这条线会直接改变风险中心与首页列出的回调行。
inline constexpr double kArkCallbackMinimumScore = 20.0;

// ------------------------------------------------------------
// ArkRiskBits：KSWORD_ARK_* 协议常量的镜像。
// 每个值都必须与 shared/driver 中同名宏一致，由风险中心的 static_assert 守住。
// ------------------------------------------------------------
namespace ArkRiskBits {

// 内存证据风险位（KSWORD_ARK_MEMORY_EVIDENCE_RISK_*）。
inline constexpr std::uint32_t kMemoryRwx = 0x1U;                      // RWX
inline constexpr std::uint32_t kMemoryNonModuleExecutable = 0x2U;      // NONMODULE_EXECUTABLE
inline constexpr std::uint32_t kMemoryModuleNonTextExecutable = 0x4U;  // MODULE_NON_TEXT_EXECUTABLE
inline constexpr std::uint32_t kMemoryExecutablePool = 0x8U;           // EXECUTABLE_POOL
inline constexpr std::uint32_t kMemoryLargeExecutable = 0x10U;         // LARGE_EXECUTABLE
inline constexpr std::uint32_t kMemoryOwnerMissing = 0x20U;            // OWNER_MISSING
inline constexpr std::uint32_t kMemoryRxPrivate = 0x40U;               // RX_PRIVATE（提示位，不加分）
inline constexpr std::uint32_t kMemoryImageLikeMemory = 0x80U;         // IMAGE_LIKE_MEMORY（提示位，不加分）

// 交叉视图异常位（KSWORD_ARK_CROSSVIEW_ANOMALY_*）。
inline constexpr std::uint32_t kCrossViewCidOnly = 0x1U;                    // CID_ONLY
inline constexpr std::uint32_t kCrossViewActiveOnly = 0x2U;                 // ACTIVE_ONLY
inline constexpr std::uint32_t kCrossViewMissingFromActiveList = 0x4U;      // MISSING_FROM_ACTIVE_LIST
inline constexpr std::uint32_t kCrossViewMissingFromCidTable = 0x8U;        // MISSING_FROM_CID_TABLE
inline constexpr std::uint32_t kCrossViewThreadOrphan = 0x10U;              // THREAD_ORPHAN
inline constexpr std::uint32_t kCrossViewThreadNotInProcessList = 0x20U;    // THREAD_NOT_IN_PROCESS_LIST
inline constexpr std::uint32_t kCrossViewStartAddressOutsideModule = 0x40U; // START_ADDRESS_OUTSIDE_MODULE
inline constexpr std::uint32_t kCrossViewDanglingObject = 0x80U;            // DANGLING_OBJECT
inline constexpr std::uint32_t kCrossViewPidFieldMismatch = 0x100U;         // PID_FIELD_MISMATCH（提示位，不加分）

// 驱动 / CPU 完整性风险位（KSWORD_ARK_DRIVER_INTEGRITY_RISK_*），列出计分与判定表（ArkRiskVerdictRules）用到的位。
inline constexpr std::uint32_t kDriverUnavailable = 0x1U;                // UNAVAILABLE（判定表：无法检查）
inline constexpr std::uint32_t kDriverQueryFailed = 0x2U;                // QUERY_FAILED（判定表：无法检查）
inline constexpr std::uint32_t kDriverModuleUnresolved = 0x4U;           // MODULE_UNRESOLVED
inline constexpr std::uint32_t kDriverOwnerMismatch = 0x8U;              // OWNER_MISMATCH
inline constexpr std::uint32_t kDriverOutsideDriverImage = 0x10U;        // OUTSIDE_DRIVER_IMAGE
inline constexpr std::uint32_t kDriverSectionMismatch = 0x20U;           // SECTION_MISMATCH
inline constexpr std::uint32_t kDriverServiceMissing = 0x40U;            // SERVICE_MISSING
inline constexpr std::uint32_t kDriverEmptyUnload = 0x80U;               // EMPTY_UNLOAD
inline constexpr std::uint32_t kDriverDeviceLoop = 0x100U;               // DEVICE_LOOP
inline constexpr std::uint32_t kDriverAttachedLoop = 0x200U;             // ATTACHED_LOOP
inline constexpr std::uint32_t kDriverCrossDriverAttach = 0x400U;        // CROSS_DRIVER_ATTACH
inline constexpr std::uint32_t kDriverNullPointer = 0x800U;              // NULL_POINTER
inline constexpr std::uint32_t kDriverIdtNonCoreOwner = 0x1000U;         // IDT_NON_CORE_OWNER
inline constexpr std::uint32_t kDriverCpuWpDisabled = 0x2000U;           // CPU_WP_DISABLED
inline constexpr std::uint32_t kDriverCpuNxeDisabled = 0x4000U;          // CPU_NXE_DISABLED
inline constexpr std::uint32_t kDriverCpuSmepDisabled = 0x8000U;         // CPU_SMEP_DISABLED
inline constexpr std::uint32_t kDriverCpuSmapDisabled = 0x10000U;        // CPU_SMAP_DISABLED
inline constexpr std::uint32_t kDriverDescriptorInvalid = 0x20000U;      // DESCRIPTOR_INVALID
inline constexpr std::uint32_t kDriverDynDataUnavailable = 0x40000U;     // DYNDATA_UNAVAILABLE（判定表：无法检查）
inline constexpr std::uint32_t kDriverTruncated = 0x80000U;              // TRUNCATED（判定表：无法检查）
inline constexpr std::uint32_t kDriverIdtBaselineChanged = 0x100000U;    // IDT_BASELINE_CHANGED
inline constexpr std::uint32_t kDriverIdtTableDiverged = 0x200000U;      // IDT_TABLE_DIVERGED
inline constexpr std::uint32_t kDriverIdtTableRelocated = 0x400000U;     // IDT_TABLE_RELOCATED
inline constexpr std::uint32_t kDriverTargetNonExec = 0x800000U;         // TARGET_NON_EXEC
inline constexpr std::uint32_t kDriverHiddenHook = 0x1000000U;           // HIDDEN_HOOK
inline constexpr std::uint32_t kDriverObjTypeProcNonCore = 0x2000000U;   // OBJTYPE_PROC_NON_CORE
inline constexpr std::uint32_t kDriverProcDetour = 0x4000000U;           // PROC_DETOUR
inline constexpr std::uint32_t kDriverLayoutUnverified = 0x8000000U;     // LAYOUT_UNVERIFIED

// 驱动完整性证据类（KSWORD_ARK_DRIVER_INTEGRITY_CLASS_*），只列判定表按类区分等级时用到的值。
inline constexpr std::uint32_t kDriverClassPsLoadedModules = 2U;         // PS_LOADED_MODULES（KLDR 对齐行）
inline constexpr std::uint32_t kDriverClassDriverObject = 3U;            // DRIVER_OBJECT
inline constexpr std::uint32_t kDriverClassDriverSection = 4U;           // DRIVER_SECTION（KLDR 对齐行）
inline constexpr std::uint32_t kDriverClassMajorFunction = 5U;           // MAJOR_FUNCTION（派遣表）
inline constexpr std::uint32_t kDriverClassFastIo = 6U;                  // FAST_IO
inline constexpr std::uint32_t kDriverClassDeviceChain = 7U;             // DEVICE_CHAIN
inline constexpr std::uint32_t kDriverClassIdtHandler = 12U;             // IDT_HANDLER
inline constexpr std::uint32_t kDriverClassGdtDescriptor = 14U;          // GDT_DESCRIPTOR
inline constexpr std::uint32_t kDriverClassStartIo = 15U;                // START_IO
inline constexpr std::uint32_t kDriverClassInterruptObject = 16U;        // INTERRUPT_OBJECT

// 内核钩子状态（KSWORD_ARK_KERNEL_HOOK_STATUS_*），只列 hookScore 用到的值。
inline constexpr std::uint32_t kHookStatusSuspicious = 2U;      // SUSPICIOUS
inline constexpr std::uint32_t kHookStatusInternalBranch = 3U;  // INTERNAL_BRANCH
inline constexpr std::uint32_t kHookStatusReadFailed = 4U;      // READ_FAILED
inline constexpr std::uint32_t kHookStatusParseFailed = 5U;     // PARSE_FAILED
inline constexpr std::uint32_t kHookStatusForceRequired = 6U;   // FORCE_REQUIRED

// 回调枚举状态、来源、字段与可信标志（KSWORD_ARK_CALLBACK_*）。
inline constexpr std::uint32_t kCallbackStatusOk = 1U;                       // ENUM_STATUS_OK（判定表）
inline constexpr std::uint32_t kCallbackStatusNotRegistered = 2U;            // ENUM_STATUS_NOT_REGISTERED（判定表）
inline constexpr std::uint32_t kCallbackStatusQueryFailed = 4U;              // ENUM_STATUS_QUERY_FAILED
inline constexpr std::uint32_t kCallbackStatusSuspicious = 6U;               // ENUM_STATUS_SUSPICIOUS（判定表）
inline constexpr std::uint32_t kCallbackSourcePrivateUnsupported = 3U;       // ENUM_SOURCE_PRIVATE_UNSUPPORTED
inline constexpr std::uint32_t kCallbackSourcePrivatePatternScan = 4U;       // ENUM_SOURCE_PRIVATE_PATTERN_SCAN
inline constexpr std::uint32_t kCallbackSourcePrivateNotifyArray = 5U;       // ENUM_SOURCE_PRIVATE_NOTIFY_ARRAY
inline constexpr std::uint32_t kCallbackSourcePrivateRegistryList = 6U;      // ENUM_SOURCE_PRIVATE_REGISTRY_LIST
inline constexpr std::uint32_t kCallbackSourcePrivateObjectTypeList = 7U;    // ENUM_SOURCE_PRIVATE_OBJECT_TYPE_LIST
inline constexpr std::uint32_t kCallbackFieldModule = 0x8U;                  // ENUM_FIELD_MODULE
inline constexpr std::uint32_t kCallbackTrustPdbProfile = 0x1U;              // TRUST_PDB_PROFILE
inline constexpr std::uint32_t kCallbackTrustPublicApi = 0x2U;               // TRUST_PUBLIC_API
inline constexpr std::uint32_t kCallbackTrustRevalidated = 0x8U;             // TRUST_REVALIDATED

// 写入审计操作、状态与标志（KSWORD_ARK_MUTATION_*）。
inline constexpr std::uint32_t kMutationOperationCommit = 2U;                 // OPERATION_COMMIT
inline constexpr std::uint32_t kMutationOperationRollback = 3U;               // OPERATION_ROLLBACK
inline constexpr std::uint32_t kMutationStatusCommitted = 3U;                 // STATUS_COMMITTED
inline constexpr std::uint32_t kMutationStatusRejectedBeforeMismatch = 10U;   // STATUS_REJECTED_BEFORE_MISMATCH
inline constexpr std::uint32_t kMutationStatusRejectedTargetChanged = 15U;    // STATUS_REJECTED_TARGET_CHANGED
inline constexpr std::uint32_t kMutationStatusWriteFailed = 17U;              // STATUS_WRITE_FAILED
inline constexpr std::uint32_t kMutationFlagDryRun = 0x4U;                    // FLAG_DRY_RUN

}  // namespace ArkRiskBits

// ------------------------------------------------------------
// 计分函数：全部是原公式的逐字移植，结果范围 0..100。
// ------------------------------------------------------------

// ClampArkRiskScore：把任意分数截断到 0..100。
// 调用：任何计分结束时调用；入参 score 为未截断分数；返回截断后的分数。
double ClampArkRiskScore(double score) noexcept;

// ArkMemoryRiskScore：内存证据行计分（RWX / 非模块执行 / 执行池等 + 置信度加成）。
// 调用：入参 riskFlags 为行的 KSWORD_ARK_MEMORY_EVIDENCE_RISK_* 位，confidence 为驱动给出的置信度；
// 返回 0..100 分。RX_PRIVATE、IMAGE_LIKE_MEMORY 不加分。
double ArkMemoryRiskScore(std::uint32_t riskFlags, std::uint32_t confidence) noexcept;

// ArkCrossViewRiskScore：进程 / 线程交叉视图行计分。
// 调用：入参 anomalyFlags 必须是“可比较位”（调用方先过滤采集缺口），confidence 为置信度；
// 返回 0..100 分。PID_FIELD_MISMATCH 不加分。
double ArkCrossViewRiskScore(std::uint32_t anomalyFlags, std::uint32_t confidence) noexcept;

// ArkDriverIntegrityRiskScore：驱动 / CPU 完整性行计分。
// 调用：入参 riskFlags 为 KSWORD_ARK_DRIVER_INTEGRITY_RISK_* 位，confidence 为置信度；返回 0..100 分。
// 分值与驱动侧 row.riskScore 并不相同；界面显示与排序都以本函数为准。
// 行的判定等级不只看分数：用 ArkRiskVerdictRules.h 的 ClassifyArkDriverIntegrityRow（判定表下限与分数取更严重者）。
double ArkDriverIntegrityRiskScore(std::uint32_t riskFlags, std::uint32_t confidence) noexcept;

// ArkKernelHookRiskScore：内联钩子与 IAT/EAT 钩子行计分。
// 调用：入参 status 为 KSWORD_ARK_KERNEL_HOOK_STATUS_*，hasPatchOrDiff 表示检测到补丁或指针差异；
// 返回 0..100 分。
double ArkKernelHookRiskScore(std::uint32_t status, bool hasPatchOrDiff) noexcept;

// ArkStatusRowRiskScore：来源查询失败 / 不支持时插入的状态行分数。
// 调用：入参 unsupported 为 true 表示驱动不支持该来源；返回不支持 0 分、查询失败 5 分。
double ArkStatusRowRiskScore(bool unsupported) noexcept;

// ArkCallbackScoreInput：回调枚举行里参与计分的字段（与 CallbackEnumEntry 同名字段一一对应）。
struct ArkCallbackScoreInput final {
    std::uint32_t status = 0;           // KSWORD_ARK_CALLBACK_ENUM_STATUS_*
    std::uint32_t source = 0;           // KSWORD_ARK_CALLBACK_ENUM_SOURCE_*
    std::uint64_t moduleBase = 0;       // 回调所属模块基址；0 表示未解析
    std::uint64_t callbackAddress = 0;  // 回调函数地址
    std::uint32_t fieldFlags = 0;       // KSWORD_ARK_CALLBACK_ENUM_FIELD_* 有效字段位
    std::uint32_t trustFlags = 0;       // KSWORD_ARK_CALLBACK_TRUST_* 可信来源位
};

// ArkCallbackRiskScore：回调枚举行计分（私有来源 / 模块未解析 / 无可信来源等）。
// 调用：入参为回调行的计分字段；返回 0..100 分。
// 行的判定等级与是否进入风险列表用 ArkRiskVerdictRules.h 的 ClassifyArkCallbackRow，不要只按分数判断。
double ArkCallbackRiskScore(const ArkCallbackScoreInput& input) noexcept;

// ArkMutationScoreInput：写入审计行里参与计分的字段（与 MutationAuditEntry 同名字段一一对应）。
struct ArkMutationScoreInput final {
    std::uint32_t operation = 0;  // KSWORD_ARK_MUTATION_OPERATION_*
    std::uint32_t status = 0;     // KSWORD_ARK_MUTATION_STATUS_*
    std::uint32_t flags = 0;      // KSWORD_ARK_MUTATION_FLAG_*
    std::uint32_t riskFlags = 0;  // 驱动标出的风险位；非 0 即加分
};

// ArkMutationRiskScore：写入审计行计分；演练（dry-run）减 20 分，结果仍截断到 0..100。
// 调用：入参为审计行的计分字段；返回 0..100 分。
double ArkMutationRiskScore(const ArkMutationScoreInput& input) noexcept;

// ------------------------------------------------------------
// 提示位：不加分，只决定低于 50 分的行是“提示”还是“低风险”。
// ------------------------------------------------------------

// ArkMemoryNoticeFlags：取出内存行的提示位（RX_PRIVATE | IMAGE_LIKE_MEMORY）。
// 调用：入参 riskFlags 为内存行原始风险位；返回其中的提示位，没有则为 0。
std::uint32_t ArkMemoryNoticeFlags(std::uint32_t riskFlags) noexcept;

// ArkCrossViewNoticeFlags：取出交叉视图行的提示位（PID_FIELD_MISMATCH）。
// 调用：入参 anomalyFlags 传可比较位（comparableFlags）；返回其中的提示位，没有则为 0。
std::uint32_t ArkCrossViewNoticeFlags(std::uint32_t anomalyFlags) noexcept;

// ------------------------------------------------------------
// 判定：每行只在采集线程上算一次，首页与风险中心读同一个值。
// ------------------------------------------------------------

// ArkRiskVerdict：一行风险记录的判定等级。数值顺序即严重程度顺序。
enum class ArkRiskVerdict : int {
    Unavailable = 0,  // 状态行：来源查询失败或驱动不支持，无法检查
    LowRisk = 1,      // 低于 50 分且没有提示位
    Notice = 2,       // 低于 50 分但带提示位
    Suspicious = 3,   // 50 分及以上、低于 70 分
    Danger = 4,       // 70 分及以上
};

// ClassifyArkRiskVerdict：按“状态行 → >=70 → >=50 → 提示位 → 低风险”的顺序判定。
// 调用：入参 score 为已截断分数，statusRow 表示该行是来源状态行，noticeFlags 为提示位；
// 返回判定等级。提示位永远不会把一行抬到可疑或高危。
ArkRiskVerdict ClassifyArkRiskVerdict(double score, bool statusRow, std::uint32_t noticeFlags) noexcept;

// ArkRiskVerdictNeedsAttention：判定是否计入“需关注”（可疑或高危，与旧分数 >= 50 等价）。
// 调用：入参 v 为判定；返回 true 表示需关注。
bool ArkRiskVerdictNeedsAttention(ArkRiskVerdict v) noexcept;

// ArkRiskVerdictIsFlagged：判定是否属于“被标出的行”（提示、可疑或高危），这类行显示原因 / 建议。
// 调用：入参 v 为判定；返回 true 表示该行被标出。
bool ArkRiskVerdictIsFlagged(ArkRiskVerdict v) noexcept;

// ArkRiskVerdictName：判定的稳定英文名，写入导出 JSON 的 verdict 字段。
// 调用：入参 v 为判定；返回 "Unavailable" / "LowRisk" / "Notice" / "Suspicious" / "Danger"，
// 超出范围的值按 "Unavailable" 处理。返回值是静态字符串，无需释放。
const char* ArkRiskVerdictName(ArkRiskVerdict v) noexcept;

// ArkRiskRowRanksBefore：风险中心采集结果与快照合并共用的行顺序——先按判定（高危在前），同一判定再按分数降序。
// 调用：入参为两行的判定与已截断分数；返回 true 表示左行排在右行之前。严格弱序，可直接交给 std::stable_sort。
// 为什么不只按分数：判定表下限会把低分行抬到可疑或高危，只按分数排会让它们落到分数更高的可疑行后面。
bool ArkRiskRowRanksBefore(ArkRiskVerdict leftVerdict, double leftScore, ArkRiskVerdict rightVerdict, double rightScore) noexcept;

// ------------------------------------------------------------
// 来源分组：风险中心的分组页签与首页五个深度类别一一对应。
// ------------------------------------------------------------

// ArkRiskSourceGroup：风险来源所属分组。Other（写入审计等）没有单独的筛选 id。
enum class ArkRiskSourceGroup : int {
    CrossView = 0,    // 进程 / 线程交叉视图（隐藏进程 / 线程）
    Hooks,            // 内联钩子、IAT/EAT 钩子
    Callbacks,        // 内核回调
    DriverIntegrity,  // 驱动完整性、CPU 完整性
    Memory,           // 可疑内核内存
    Other,            // 写入审计以及未知来源
};

// kArkRiskSourceGroupCount：分组总数（含 Other），用于按分组建数组。
inline constexpr int kArkRiskSourceGroupCount = 6;

// 风险中心九个来源的名字，与条目的 sourceName 逐字相同（大小写敏感）。
inline constexpr std::string_view kArkSourceMemoryEvidence = "Memory Evidence";
inline constexpr std::string_view kArkSourceProcessCrossView = "Process Cross-View";
inline constexpr std::string_view kArkSourceThreadCrossView = "Thread Cross-View";
inline constexpr std::string_view kArkSourceDriverIntegrity = "Driver Integrity";
inline constexpr std::string_view kArkSourceCpuIntegrity = "CPU Integrity";
inline constexpr std::string_view kArkSourceInlineHook = "Inline Hook";
inline constexpr std::string_view kArkSourceIatEatHook = "IAT/EAT Hook";
inline constexpr std::string_view kArkSourceCallback = "Callback";
inline constexpr std::string_view kArkSourceMutationAudit = "Mutation Audit";

// ArkRiskSourceGroupForSource：按来源名（精确匹配）查分组。
// 调用：入参 sourceName 为条目来源名；返回所属分组，未知名字（含空串、大小写不同）返回 Other。
ArkRiskSourceGroup ArkRiskSourceGroupForSource(std::string_view sourceName) noexcept;

// ArkRiskSourceGroupExpectedSources：一个分组在完整采集中应当记录的来源个数。
// 调用：入参 g 为分组；返回 CrossView 2 / Hooks 2 / Callbacks 1 / DriverIntegrity 2 / Memory 1 / Other 1，
// 超出范围返回 0。
int ArkRiskSourceGroupExpectedSources(ArkRiskSourceGroup g) noexcept;

// ArkRiskSourceGroupFilterId：分组对应的筛选 id（同时用于首页跳转）。
// 调用：入参 g 为分组；返回 "cross_view" / "hooks" / "callbacks" / "driver_integrity" / "memory"，
// Other 与超出范围返回空串 ""。返回值是静态字符串，无需释放。
const char* ArkRiskSourceGroupFilterId(ArkRiskSourceGroup g) noexcept;

// ArkRiskSourceGroupFromFilterId：把筛选 id 解析回分组。
// 调用：入参 filterId 为筛选 id，groupOut 接收结果；是分组 id 时写入 groupOut 并返回 true，
// 否则（"all"、"attention"、空串、"other"、大小写不同等）返回 false 且不修改 groupOut。
bool ArkRiskSourceGroupFromFilterId(std::string_view filterId, ArkRiskSourceGroup& groupOut) noexcept;

// ------------------------------------------------------------
// 筛选、计数与合并规则。
// ------------------------------------------------------------

// 两个不属于分组的筛选 id：全部 / 需关注。
inline constexpr std::string_view kArkRiskFilterAll = "all";
inline constexpr std::string_view kArkRiskFilterAttention = "attention";

// ArkRiskRowFacts：判断筛选与计数所需的一行事实。
struct ArkRiskRowFacts final {
    ArkRiskSourceGroup group = ArkRiskSourceGroup::Other;      // 行所属分组
    ArkRiskVerdict verdict = ArkRiskVerdict::Unavailable;      // 行判定
    bool statusRow = false;                                    // 是否为来源状态行
};

// ArkRiskRowCountsInGroup：该行是否计入某分组（非状态行且分组相同）。首页按它统计每个深度类别。
// 调用：入参 row 为行事实，group 为要统计的分组；返回 true 表示计入。
bool ArkRiskRowCountsInGroup(const ArkRiskRowFacts& row, ArkRiskSourceGroup group) noexcept;

// ArkRiskRowMatchesFilter：该行是否通过筛选。
// 调用：入参 row 为行事实，filterId 为筛选 id；返回 true 表示通过。
// 规则："" 与 "all" 通过所有行（含状态行）；"attention" 通过需关注的非状态行；
// 分组 id 通过该分组的非状态行；未知 id 不通过任何行。
bool ArkRiskRowMatchesFilter(const ArkRiskRowFacts& row, std::string_view filterId) noexcept;

// ArkRiskTally：一批非状态行的判定计数（摘要行使用）。
struct ArkRiskTally final {
    int total = 0;       // 计入的行数（= danger + suspicious + notice + lowRisk）
    int attention = 0;   // 需关注行数（= danger + suspicious）
    int danger = 0;      // 高危行数
    int suspicious = 0;  // 可疑行数
    int notice = 0;      // 提示行数
    int lowRisk = 0;     // 低风险行数
    int unverifiable = 0; // 无法检查的检查结果行数（非状态行的 Unavailable，例如回调来源在本机定位失败）；不计入 total
};

// AccumulateArkRiskTally：把一行判定累加进计数。
// 调用：入参 tally 为累加目标，v 为该行判定；无返回值。调用方只传非状态行（状态行不是检查结果，调用前跳过）；
// Unavailable 只计入 unverifiable，不计入 total 与四个细分桶。
void AccumulateArkRiskTally(ArkRiskTally& tally, ArkRiskVerdict v) noexcept;

// ArkRiskGroupRetainedOnMerge：发布快照时，某分组是否沿用上一份快照的结果。
// 调用：入参 incomingCanceled 表示本次采集被取消，incomingRecordedSources 为本次该分组已记录的来源数，
// previousAvailable 表示存在上一份快照且它不是“驱动不可用”；返回 true 表示沿用上一份。
// 只有“取消 + 该分组一个来源都没记录 + 有可用的上一份”时才沿用；负数按 0 处理。
bool ArkRiskGroupRetainedOnMerge(bool incomingCanceled, int incomingRecordedSources, bool previousAvailable) noexcept;

}  // namespace Ksword::Evidence
