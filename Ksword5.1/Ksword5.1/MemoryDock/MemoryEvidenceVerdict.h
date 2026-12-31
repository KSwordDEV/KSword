#pragma once

// ============================================================
// MemoryEvidenceVerdict.h
// 作用：内存›内核可执行页、内核内存证据、进程内存证据三页共用的判定规则与页面状态。
// 1) 每页的判定类别、判定等级、判定文字源串与筛选谓词都是纯函数：
//    不读主题、不读语言、不碰控件，扫描线程与结果表后台投影线程都可以调用；
// 2) 判定计数（筛选标签计数、摘要行分项）在扫描线程上按整份结果一次算好，再交给界面线程，
//    计数与文字搜索无关；
// 3) EvidenceVerdictState 保存每页的筛选条、说明条、摘要行指针与本次结果的原始事实，
//    摘要文字在刷新时按当前语言重新拼出，切换语言后能重新显示。
// 规则来源：
// - 内核内存证据与 ARK 风险中心同一条规则（shared/evidence/ArkRiskScore 的评分与判定），阈值只在那里；
// - 内核可执行页（KSWORD_ARK_KERNEL_EXEC_RISK_*）与进程内存证据（VirtualQueryEx/QueryWorkingSetEx 字段）
//   不在 ArkRiskScore 的计分范围内，按本页风险位分级，不另设分数阈值。
// 界面胶水（筛选条、摘要行、说明条、首页跳转）在 MemoryDock.EvidenceVerdict.h/.cpp。
// ============================================================

#include "../../../shared/evidence/ArkRiskScore.h"

#include <QDateTime>
#include <QHash>
#include <QString>
#include <QStringList>

#include <cstddef>
#include <cstdint>

namespace ks::ui
{
    // VerdictLevel：统一判定等级，完整定义见 UI/VerdictPresentation.h；这里只声明，避免把委托头文件拉进 MemoryDock.h。
    enum class VerdictLevel : int;

    // 以下三个控件只以指针保存在 EvidenceVerdictState 里，完整定义在各自头文件。
    class ResultFilterBar;
    class VerdictGuidanceStrip;
    class CollectionSummaryLine;
}

namespace ksword::memory_dock
{
    // EvidenceVerdictPanel：三页判定骨架的界面胶水（定义在 MemoryDock.EvidenceVerdict.h），是 MemoryDock 的友元。
    class EvidenceVerdictPanel;

    // EvidencePage：接入判定骨架的三个内存页，数值同时是 MemoryDock::m_evidenceVerdict 的下标。
    enum class EvidencePage : int
    {
        KernelExecutable = 0, // 内核可执行页（页面 id "kernel_executable"）。
        KernelEvidence,       // 内核内存证据（页面 id "kernel_evidence"）。
        ProcessEvidence       // 进程内存证据（页面 id "process_evidence"）。
    };

    // kEvidencePageCount：接入判定骨架的页面数量。
    inline constexpr std::size_t kEvidencePageCount = 3;

    // 页面专有筛选 id（“全部”“需关注”“无法检查”沿用 VerdictPresentation.h 的通用 id）。
    inline constexpr char kEvidenceFilterRiskItems[] = "risk_items";        // 风险项：三页默认筛选，与旧“仅风险项”勾选同一批行。
    inline constexpr char kEvidenceFilterWritableExec[] = "writable_exec";  // 内核可执行页：可写可执行。
    inline constexpr char kEvidenceFilterCodePage[] = "code_page";          // 内核可执行页：代码页改动。
    inline constexpr char kEvidenceFilterRwx[] = "rwx";                     // 内核内存证据：RWX。
    inline constexpr char kEvidenceFilterNonModuleExec[] = "nonmodule_exec"; // 内核内存证据：非模块执行。
    inline constexpr char kEvidenceFilterPrivateExec[] = "private_exec";    // 进程内存证据：私有可执行。

    // KernelExecutableVerdictKind：内核可执行页的判定类别，数值越大越严重（参与排序键）。
    enum class KernelExecutableVerdictKind : int
    {
        Normal = 0,       // 没有风险位。
        Unreadable,       // 只有“页首读取失败”一位：内容没有检查。
        Notice,           // 非 .text 可执行、大页或驱动新加的未知位。
        SuspiciousExec,   // 可写可执行、节可写、非模块执行或代码页不可执行。
        CodePageWritable  // 代码节页可写。
    };

    // ProcessEvidenceVerdictKind：进程内存证据的判定类别，数值越大越严重（参与排序键）。
    enum class ProcessEvidenceVerdictKind : int
    {
        Normal = 0,           // 其余页（含未驻留、保留、空闲与大页）。
        WorkingSetUnreadable, // 已提交但工作集查询失败。
        ExecNotice,           // 私有可执行、映像/映射页可写可执行或坏页。
        PrivateRwx            // 已提交的私有可写可执行页。
    };

    // KernelEvidenceVerdict：一行内核内存证据的判定结果（与 ARK 风险中心同一套评分）。
    struct KernelEvidenceVerdict
    {
        Ksword::Evidence::ArkRiskVerdict verdict = Ksword::Evidence::ArkRiskVerdict::LowRisk; // verdict：ARK 风险判定。
        double score = 0.0;       // score：ArkMemoryRiskScore 给出的 0..100 分。
        bool riskFlagged = false; // riskFlagged：驱动标出了任一风险位（riskFlags 非 0）；为 false 时显示“正常”。
    };

    // ProcessEvidenceFacts：进程内存证据一页里参与判定与筛选的字段。
    struct ProcessEvidenceFacts
    {
        std::uint32_t protect = 0;  // protect：VirtualQueryEx 保护位（PAGE_*）。
        std::uint32_t state = 0;    // state：VirtualQueryEx 状态（MEM_COMMIT/MEM_RESERVE/MEM_FREE）。
        std::uint32_t type = 0;     // type：VirtualQueryEx 类型（MEM_IMAGE/MEM_MAPPED/MEM_PRIVATE）。
        bool workingSetOk = false;  // workingSetOk：QueryWorkingSetEx 是否成功。
        bool bad = false;           // bad：工作集报告的坏页位。
        bool riskFlagged = false;   // riskFlagged：风险列不是“正常”（旧“仅风险项”勾选的同一条件）。
    };

    // EvidenceVerdictTally：一次结果的判定计数（扫描线程算好，界面线程只读）。
    struct EvidenceVerdictTally
    {
        int total = 0;        // total：结果总行数。
        int attention = 0;    // attention：需关注行数（可疑 + 高危，统一规则 IsAttentionVerdict）。
        int danger = 0;       // danger：高危行数。
        int suspicious = 0;   // suspicious：可疑行数。
        int notice = 0;       // notice：提示行数。
        int unverifiable = 0; // unverifiable：判定为无法检查的行数。
        QHash<QString, int> filterCounts; // filterCounts：筛选 id → 行数，直接交给 ResultFilterBar::setCounts。
    };

    // EvidencePartialFacts：判断“结果不完整”所需的原始事实；文字在界面线程刷新摘要时才拼出。
    struct EvidencePartialFacts
    {
        std::uint32_t driverStatus = 0;     // driverStatus：驱动汇总状态（两个内核页）。
        std::uint32_t responseFlags = 0;    // responseFlags：内核内存证据响应标志（截断、预算、BigPool 截断等）。
        std::uint32_t sourceFlags = 0;      // sourceFlags：内核内存证据来源标志（是否查询过 BigPool）。
        std::uint64_t driverTotal = 0;      // driverTotal：驱动报告找到的总条数。
        std::uint64_t driverReturned = 0;   // driverReturned：驱动报告返回的条数。
        std::uint64_t entryCount = 0;       // entryCount：实际解析出的行数。
        std::uint32_t moduleCount = 0;      // moduleCount：驱动报告的模块数（摘要行悬停说明）。
        std::uint32_t bigPoolRowsSeen = 0;  // bigPoolRowsSeen：驱动看到的 BigPool 行数（摘要行悬停说明）。
        long bigPoolQueryStatus = 0;        // bigPoolQueryStatus：BigPool 查询的 NTSTATUS。
        bool rowCapReached = false;         // rowCapReached：进程页达到最大行数时仍有地址没有采样。
        std::uint64_t rowCapAddress = 0;    // rowCapAddress：因最大行数停止时，第一个没有采样的地址。
        std::uint32_t maxRows = 0;          // maxRows：进程页本次的最大行数。
        bool walkStoppedEarly = false;      // walkStoppedEarly：VirtualQueryEx 在范围中途失败。
        std::uint64_t walkStopAddress = 0;  // walkStopAddress：VirtualQueryEx 失败时的地址。
        std::uint32_t walkStopError = 0;    // walkStopError：VirtualQueryEx 失败时的 Win32 错误码。
        int workingSetFailures = 0;         // workingSetFailures：工作集查询失败的页数。
        bool imageOnly = false;             // imageOnly：进程页本次只采集映像区域（采集范围，不算不完整）。
    };

    // EvidenceVerdictState：一页的判定骨架状态，保存在 MemoryDock::m_evidenceVerdict 中，只在界面线程读写。
    struct EvidenceVerdictState
    {
        ks::ui::ResultFilterBar* filterBar = nullptr;         // filterBar：带计数筛选标签，页面构建时创建，属于页面控件树。
        ks::ui::VerdictGuidanceStrip* guidanceStrip = nullptr; // guidanceStrip：选中被标出的行时显示的原因/建议条。
        ks::ui::CollectionSummaryLine* summaryLine = nullptr;  // summaryLine：采集摘要行，浮在证据表底部（覆盖层），本页唯一的采集状态显示。
        EvidenceVerdictTally tally;      // tally：当前结果的判定计数。
        EvidencePartialFacts partial;    // partial：当前结果的不完整事实。
        QDateTime sampledAt;             // sampledAt：当前结果的采集完成时间。
        qint64 elapsedMs = -1;           // elapsedMs：当前结果的采集耗时（毫秒），负数表示不显示。
        bool hasResult = false;          // hasResult：是否有一份成功的结果（失败或分离后为 false）。
        QString failureTemplate;         // failureTemplate：失败原因的中文源串（未翻译）；为空表示没有失败。
        QStringList failureArguments;    // failureArguments：依次填入失败原因 %1、%2 的源串，刷新时逐个翻译。
        bool projectionFailed = false;   // projectionFailed：结果表后台投影失败，等待用户刷新。
    };

    // EvidencePageId 作用：判定页 → 页面导航 id（"kernel_executable" 等）。
    QString EvidencePageId(EvidencePage page);

    // EvidenceFilterIds 作用：返回某页的全部筛选 id，顺序即筛选标签的显示顺序（第一个是“全部”）。
    // 计数、首页跳转校验与筛选条构建共用这一份列表。
    QStringList EvidenceFilterIds(EvidencePage page);

    // EvidenceDefaultFilterId 作用：三页的默认筛选 id（"risk_items"），复现旧“仅风险项”默认勾选的视图。
    QString EvidenceDefaultFilterId();

    // EvidenceFilterHidAllSourceText 作用：当前筛选隐藏了全部记录时诊断行的中文源串（含 %1 = 总行数）。
    QString EvidenceFilterHidAllSourceText();

    // MakeEvidenceVerdictTally 作用：新建一份判定计数，预先放入该页每个筛选 id 的 0 计数。
    // 调用方式：扫描线程先调用它，再对每一行调用对应的 Accumulate*Tally；结果为空时筛选标签显示 0。
    EvidenceVerdictTally MakeEvidenceVerdictTally(EvidencePage page);

    // ---------------- 内核可执行页 ----------------

    // ClassifyKernelExecutablePage 作用：按驱动风险位给一页定判定类别。
    // 规则：代码页可写 → 高危；可写可执行、节可写、非模块执行、代码页不可执行 → 可疑；
    //      其余非 0 位（非 .text 可执行、大页、未知位）→ 提示；只有“页首读取失败”一位 → 无法检查；0 → 正常。
    KernelExecutableVerdictKind ClassifyKernelExecutablePage(std::uint32_t riskFlags) noexcept;

    // KernelExecutableVerdictLevel 作用：判定类别 → 统一判定等级。
    ks::ui::VerdictLevel KernelExecutableVerdictLevel(KernelExecutableVerdictKind kind) noexcept;

    // KernelExecutableVerdictSourceText 作用：判定列文字的中文源串（未翻译）。
    QString KernelExecutableVerdictSourceText(KernelExecutableVerdictKind kind);

    // KernelExecutableVerdictSortKey 作用：判定列排序键（严重度 × 16 + 类别），后台投影线程按它排序。
    std::uint64_t KernelExecutableVerdictSortKey(KernelExecutableVerdictKind kind) noexcept;

    // KernelExecutableMatchesFilter 作用：判断一页是否属于某个筛选；空 id、"all" 与未知 id 返回 true。
    bool KernelExecutableMatchesFilter(std::uint32_t riskFlags, const QString& filterId);

    // AccumulateKernelExecutableTally 作用：把一页累加进判定计数（扫描线程调用）。
    void AccumulateKernelExecutableTally(EvidenceVerdictTally& tally, std::uint32_t riskFlags);

    // KernelExecutableRiskFlagSources 作用：把风险位拆成中文短标签源串（未翻译），表格风险列、详情与说明条共用。
    // 返回：按位顺序的标签列表；没有风险位时返回空列表。
    QStringList KernelExecutableRiskFlagSources(std::uint32_t riskFlags);

    // ---------------- 内核内存证据 ----------------

    // ClassifyKernelEvidence 作用：与 ARK 风险中心相同的评分与判定：
    // ClassifyArkRiskVerdict(ArkMemoryRiskScore(riskFlags, confidence), false, ArkMemoryNoticeFlags(riskFlags))。
    KernelEvidenceVerdict ClassifyKernelEvidence(std::uint32_t riskFlags, std::uint32_t confidence) noexcept;

    // KernelEvidenceVerdictLevel 作用：判定结果 → 统一判定等级；风险位为 0 的行为“正常”（可信）。
    ks::ui::VerdictLevel KernelEvidenceVerdictLevel(const KernelEvidenceVerdict& verdict) noexcept;

    // KernelEvidenceVerdictSourceText 作用：判定列文字的中文源串（未翻译），低于需关注线且无提示位时为“低风险”。
    QString KernelEvidenceVerdictSourceText(const KernelEvidenceVerdict& verdict);

    // KernelEvidenceVerdictSortKey 作用：判定列排序键（判定 × 1000 + 分数，与风险中心排序一致）；风险位为 0 的行排在最前。
    double KernelEvidenceVerdictSortKey(const KernelEvidenceVerdict& verdict) noexcept;

    // KernelEvidenceMatchesFilter 作用：判断一行证据是否属于某个筛选；空 id、"all" 与未知 id 返回 true。
    bool KernelEvidenceMatchesFilter(std::uint32_t riskFlags, std::uint32_t confidence, const QString& filterId);

    // AccumulateKernelEvidenceTally 作用：把一行证据累加进判定计数（扫描线程调用）。
    void AccumulateKernelEvidenceTally(EvidenceVerdictTally& tally, std::uint32_t riskFlags, std::uint32_t confidence);

    // KernelEvidenceRiskFlagSources 作用：把内存证据风险位拆成中文短标签源串（未翻译），与风险中心标题同一套文字。
    QStringList KernelEvidenceRiskFlagSources(std::uint32_t riskFlags);

    // ---------------- 进程内存证据 ----------------

    // ClassifyProcessEvidencePage 作用：按 VirtualQueryEx/QueryWorkingSetEx 字段给一页定判定类别。
    // 规则：已提交的私有可写可执行 → 可疑；已提交的私有可执行、映像/映射页可写可执行或坏页 → 提示；
    //      已提交但工作集查询失败 → 无法检查；其余 → 正常（不用高危：JIT 运行时正常申请可写可执行内存）。
    ProcessEvidenceVerdictKind ClassifyProcessEvidencePage(const ProcessEvidenceFacts& facts) noexcept;

    // ProcessEvidenceVerdictLevel 作用：判定类别 → 统一判定等级。
    ks::ui::VerdictLevel ProcessEvidenceVerdictLevel(ProcessEvidenceVerdictKind kind) noexcept;

    // ProcessEvidenceVerdictSourceText 作用：判定列文字的中文源串（未翻译）。
    QString ProcessEvidenceVerdictSourceText(ProcessEvidenceVerdictKind kind);

    // ProcessEvidenceVerdictSortKey 作用：判定列排序键（严重度 × 16 + 类别）。
    std::uint64_t ProcessEvidenceVerdictSortKey(ProcessEvidenceVerdictKind kind) noexcept;

    // ProcessEvidenceMatchesFilter 作用：判断一页是否属于某个筛选；空 id、"all" 与未知 id 返回 true。
    bool ProcessEvidenceMatchesFilter(const ProcessEvidenceFacts& facts, const QString& filterId);

    // AccumulateProcessEvidenceTally 作用：把一页累加进判定计数（扫描线程调用）。
    void AccumulateProcessEvidenceTally(EvidenceVerdictTally& tally, const ProcessEvidenceFacts& facts);

    // ProcessEvidencePrivateExecutable 作用：是否为已提交的私有可执行页（含可写可执行），供“私有可执行”筛选与判定共用。
    // 可执行按 PAGE_EXECUTE / PAGE_EXECUTE_READ / PAGE_EXECUTE_READWRITE / PAGE_EXECUTE_WRITECOPY 四种保护判断（低字节 0xF0）。
    bool ProcessEvidencePrivateExecutable(std::uint32_t protect, std::uint32_t state, std::uint32_t type) noexcept;
}
