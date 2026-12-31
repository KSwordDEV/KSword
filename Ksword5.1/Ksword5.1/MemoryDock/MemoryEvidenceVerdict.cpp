#include "MemoryEvidenceVerdict.h"

// ============================================================
// MemoryEvidenceVerdict.cpp
// 作用：三个内存证据页的纯判定规则实现。
// 约束：本文件的函数不读主题、不读语言、不碰控件，扫描线程与后台投影线程都可以调用；
//      返回的文字都是中文源串，由界面线程用 ks::i18n::sourceText 或语言快照翻译。
// ============================================================

#include "../ArkDriverClient/ArkDriverTypes.h"
#include "../UI/VerdictAdapters.h"
#include "../UI/VerdictPresentation.h"

namespace ksword::memory_dock
{
    namespace
    {
        // kKernelExecDangerMask：内核可执行页判为高危的风险位——代码节页可写。
        constexpr std::uint32_t kKernelExecDangerMask = KSWORD_ARK_KERNEL_EXEC_RISK_CODE_PAGE_WRITABLE;

        // kKernelExecSuspiciousMask：内核可执行页判为可疑的风险位——可写可执行、节可写、非模块执行、代码页不可执行。
        constexpr std::uint32_t kKernelExecSuspiciousMask =
            KSWORD_ARK_KERNEL_EXEC_RISK_WRITABLE_EXECUTABLE |
            KSWORD_ARK_KERNEL_EXEC_RISK_SECTION_WRITABLE |
            KSWORD_ARK_KERNEL_EXEC_RISK_UNKNOWN_EXECUTABLE |
            KSWORD_ARK_KERNEL_EXEC_RISK_CODE_PAGE_NOT_EXECUTABLE;

        // kKernelExecWritableExecMask：“可写可执行”筛选——页表可写可执行或所在节可写。
        constexpr std::uint32_t kKernelExecWritableExecMask =
            KSWORD_ARK_KERNEL_EXEC_RISK_WRITABLE_EXECUTABLE |
            KSWORD_ARK_KERNEL_EXEC_RISK_SECTION_WRITABLE;

        // kKernelExecCodePageMask：“代码页改动”筛选——代码节页被改成不可执行或可写。
        constexpr std::uint32_t kKernelExecCodePageMask =
            KSWORD_ARK_KERNEL_EXEC_RISK_CODE_PAGE_NOT_EXECUTABLE |
            KSWORD_ARK_KERNEL_EXEC_RISK_CODE_PAGE_WRITABLE;

        // kProtectionMask：PAGE_* 保护值的基本保护字节（去掉 PAGE_GUARD/PAGE_NOCACHE 等修饰位）。
        constexpr std::uint32_t kProtectionMask = 0xFFU;

        // kWritableExecutableProtect：可写可执行的两种基本保护（读写执行、写时复制执行）。
        constexpr std::uint32_t kWritableExecutableProtect = PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

        // kExecutableProtect：全部四种可执行基本保护（仅执行、读执行、读写执行、写时复制执行）。
        constexpr std::uint32_t kExecutableProtect =
            PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

        // isFilter 作用：判断筛选 id 是否等于给定 ASCII 常量。
        // 入参 filterId：当前筛选 id；expected：页面筛选常量。返回 true 表示相同。
        bool isFilter(const QString& filterId, const char* expected)
        {
            return filterId == QLatin1String(expected);
        }

        // isAllFilter 作用：空 id 与 "all" 都表示不过滤。
        bool isAllFilter(const QString& filterId)
        {
            return filterId.isEmpty() || isFilter(filterId, ks::ui::kVerdictFilterAll);
        }

        // accumulateLevel 作用：按判定等级累加总数、需关注与分项计数（三页共用）。
        // 入参 tally：累加目标；level：这一行的统一判定等级。
        void accumulateLevel(EvidenceVerdictTally& tally, const ks::ui::VerdictLevel level)
        {
            ++tally.total;
            // 需关注只认统一规则（可疑或高危），与首页和其它列表页一致。
            if (ks::ui::IsAttentionVerdict(level))
            {
                ++tally.attention;
            }
            switch (level)
            {
            case ks::ui::VerdictLevel::Danger:
                ++tally.danger;
                break;
            case ks::ui::VerdictLevel::Suspicious:
                ++tally.suspicious;
                break;
            case ks::ui::VerdictLevel::Notice:
                ++tally.notice;
                break;
            case ks::ui::VerdictLevel::Unverifiable:
                ++tally.unverifiable;
                break;
            default:
                break;
            }
        }
    }

    QString EvidencePageId(const EvidencePage page)
    {
        // 页面 id 与 MemoryDock 页面工厂表里的 id 一致，首页跳转按它分派。
        switch (page)
        {
        case EvidencePage::KernelExecutable:
            return QStringLiteral("kernel_executable");
        case EvidencePage::KernelEvidence:
            return QStringLiteral("kernel_evidence");
        case EvidencePage::ProcessEvidence:
        default:
            return QStringLiteral("process_evidence");
        }
    }

    QStringList EvidenceFilterIds(const EvidencePage page)
    {
        // ids：第一个永远是“全部”，第二个是默认的“风险项”，第三个是统一的“需关注”，其后是本页专有筛选。
        QStringList ids{
            QLatin1String(ks::ui::kVerdictFilterAll),
            QLatin1String(kEvidenceFilterRiskItems),
            QLatin1String(ks::ui::kVerdictFilterAttention)
        };
        switch (page)
        {
        case EvidencePage::KernelExecutable:
            ids << QLatin1String(kEvidenceFilterWritableExec) << QLatin1String(kEvidenceFilterCodePage);
            break;
        case EvidencePage::KernelEvidence:
            ids << QLatin1String(kEvidenceFilterRwx) << QLatin1String(kEvidenceFilterNonModuleExec);
            break;
        case EvidencePage::ProcessEvidence:
        default:
            ids << QLatin1String(kEvidenceFilterPrivateExec) << QLatin1String(ks::ui::kVerdictFilterUnverifiable);
            break;
        }
        return ids;
    }

    QString EvidenceDefaultFilterId()
    {
        return QLatin1String(kEvidenceFilterRiskItems);
    }

    QString EvidenceFilterHidAllSourceText()
    {
        return QStringLiteral("当前筛选隐藏了全部 %1 条记录；请切到“全部”或清空过滤。");
    }

    EvidenceVerdictTally MakeEvidenceVerdictTally(const EvidencePage page)
    {
        // 预先放入每个筛选 id 的 0 计数：结果为空时筛选标签显示 0，累加时只遍历这些键。
        EvidenceVerdictTally tally;
        const QStringList ids = EvidenceFilterIds(page);
        for (const QString& id : ids)
        {
            tally.filterCounts.insert(id, 0);
        }
        return tally;
    }

    // ---------------- 内核可执行页 ----------------

    KernelExecutableVerdictKind ClassifyKernelExecutablePage(const std::uint32_t riskFlags) noexcept
    {
        // 顺序即优先级：代码页可写 → 可疑位 → 其余位 → 只有页首读取失败 → 正常。
        if ((riskFlags & kKernelExecDangerMask) != 0U)
        {
            return KernelExecutableVerdictKind::CodePageWritable;
        }
        if ((riskFlags & kKernelExecSuspiciousMask) != 0U)
        {
            return KernelExecutableVerdictKind::SuspiciousExec;
        }
        // 页首读取失败与其它位同时出现时，由其它位决定（说明条会同时列出这一位）。
        if ((riskFlags & ~KSWORD_ARK_KERNEL_EXEC_RISK_FIRST_BYTES_UNREADABLE) != 0U)
        {
            return KernelExecutableVerdictKind::Notice;
        }
        if (riskFlags == KSWORD_ARK_KERNEL_EXEC_RISK_FIRST_BYTES_UNREADABLE)
        {
            return KernelExecutableVerdictKind::Unreadable;
        }
        return KernelExecutableVerdictKind::Normal;
    }

    ks::ui::VerdictLevel KernelExecutableVerdictLevel(const KernelExecutableVerdictKind kind) noexcept
    {
        switch (kind)
        {
        case KernelExecutableVerdictKind::CodePageWritable:
            return ks::ui::VerdictLevel::Danger;
        case KernelExecutableVerdictKind::SuspiciousExec:
            return ks::ui::VerdictLevel::Suspicious;
        case KernelExecutableVerdictKind::Notice:
            return ks::ui::VerdictLevel::Notice;
        case KernelExecutableVerdictKind::Unreadable:
            return ks::ui::VerdictLevel::Unverifiable;
        case KernelExecutableVerdictKind::Normal:
        default:
            return ks::ui::VerdictLevel::Trusted;
        }
    }

    QString KernelExecutableVerdictSourceText(const KernelExecutableVerdictKind kind)
    {
        // 没有风险位的页沿用本页“正常”的写法，其余用通用判定短词。
        switch (kind)
        {
        case KernelExecutableVerdictKind::CodePageWritable:
            return QStringLiteral("高危");
        case KernelExecutableVerdictKind::SuspiciousExec:
            return QStringLiteral("可疑");
        case KernelExecutableVerdictKind::Notice:
            return QStringLiteral("提示");
        case KernelExecutableVerdictKind::Unreadable:
            return QStringLiteral("无法检查");
        case KernelExecutableVerdictKind::Normal:
        default:
            return QStringLiteral("正常");
        }
    }

    std::uint64_t KernelExecutableVerdictSortKey(const KernelExecutableVerdictKind kind) noexcept
    {
        // 严重度在高位、类别在低位：同一等级内按类别稳定分组。
        const int rank = ks::ui::VerdictSeverityRank(KernelExecutableVerdictLevel(kind));
        return static_cast<std::uint64_t>(rank) * 16U + static_cast<std::uint64_t>(kind);
    }

    bool KernelExecutableMatchesFilter(const std::uint32_t riskFlags, const QString& filterId)
    {
        if (isAllFilter(filterId))
        {
            return true;
        }
        // 风险项：与旧“仅风险项”勾选完全相同（驱动标出任一风险位）。
        if (isFilter(filterId, kEvidenceFilterRiskItems))
        {
            return riskFlags != 0U;
        }
        if (isFilter(filterId, ks::ui::kVerdictFilterAttention))
        {
            return ks::ui::IsAttentionVerdict(KernelExecutableVerdictLevel(ClassifyKernelExecutablePage(riskFlags)));
        }
        if (isFilter(filterId, kEvidenceFilterWritableExec))
        {
            return (riskFlags & kKernelExecWritableExecMask) != 0U;
        }
        if (isFilter(filterId, kEvidenceFilterCodePage))
        {
            return (riskFlags & kKernelExecCodePageMask) != 0U;
        }
        return true;
    }

    void AccumulateKernelExecutableTally(EvidenceVerdictTally& tally, const std::uint32_t riskFlags)
    {
        accumulateLevel(tally, KernelExecutableVerdictLevel(ClassifyKernelExecutablePage(riskFlags)));
        // 筛选计数与筛选结果共用同一个谓词，标签上的数字与切过去看到的行数一致。
        for (auto it = tally.filterCounts.begin(); it != tally.filterCounts.end(); ++it)
        {
            if (KernelExecutableMatchesFilter(riskFlags, it.key()))
            {
                ++it.value();
            }
        }
    }

    QStringList KernelExecutableRiskFlagSources(const std::uint32_t riskFlags)
    {
        QStringList parts;
        if ((riskFlags & KSWORD_ARK_KERNEL_EXEC_RISK_WRITABLE_EXECUTABLE) != 0U)
        {
            parts << QStringLiteral("WX");
        }
        if ((riskFlags & KSWORD_ARK_KERNEL_EXEC_RISK_MODULE_NON_TEXT_EXECUTABLE) != 0U)
        {
            parts << QStringLiteral("非.text可执行");
        }
        if ((riskFlags & KSWORD_ARK_KERNEL_EXEC_RISK_SECTION_WRITABLE) != 0U)
        {
            parts << QStringLiteral("节可写");
        }
        if ((riskFlags & KSWORD_ARK_KERNEL_EXEC_RISK_LARGE_PAGE) != 0U)
        {
            parts << QStringLiteral("大页");
        }
        // 下面两位以前没有文字：只带这两位的行风险列是空的。
        if ((riskFlags & KSWORD_ARK_KERNEL_EXEC_RISK_UNKNOWN_EXECUTABLE) != 0U)
        {
            parts << QStringLiteral("非模块执行");
        }
        if ((riskFlags & KSWORD_ARK_KERNEL_EXEC_RISK_FIRST_BYTES_UNREADABLE) != 0U)
        {
            parts << QStringLiteral("页首读取失败");
        }
        // 代码节页的正常状态是只读可执行；下面两项是把 RX 改成 RW 之后留下的痕迹。
        if ((riskFlags & KSWORD_ARK_KERNEL_EXEC_RISK_CODE_PAGE_NOT_EXECUTABLE) != 0U)
        {
            parts << QStringLiteral("代码页不可执行");
        }
        if ((riskFlags & KSWORD_ARK_KERNEL_EXEC_RISK_CODE_PAGE_WRITABLE) != 0U)
        {
            parts << QStringLiteral("代码页可写");
        }
        return parts;
    }

    // ---------------- 内核内存证据 ----------------

    KernelEvidenceVerdict ClassifyKernelEvidence(const std::uint32_t riskFlags, const std::uint32_t confidence) noexcept
    {
        // 与 ARK 风险中心 appendMemory 完全相同的三步：评分 → 提示位 → 判定（非状态行）。
        KernelEvidenceVerdict result;
        result.riskFlagged = riskFlags != 0U;
        result.score = Ksword::Evidence::ArkMemoryRiskScore(riskFlags, confidence);
        result.verdict = Ksword::Evidence::ClassifyArkRiskVerdict(
            result.score,
            false,
            Ksword::Evidence::ArkMemoryNoticeFlags(riskFlags));
        return result;
    }

    ks::ui::VerdictLevel KernelEvidenceVerdictLevel(const KernelEvidenceVerdict& verdict) noexcept
    {
        // 风险位为 0 的行风险中心不列出；本页显示“正常”，等级为可信。
        if (!verdict.riskFlagged)
        {
            return ks::ui::VerdictLevel::Trusted;
        }
        return ks::ui::VerdictLevelFromArkRiskVerdict(verdict.verdict);
    }

    QString KernelEvidenceVerdictSourceText(const KernelEvidenceVerdict& verdict)
    {
        if (!verdict.riskFlagged)
        {
            return QStringLiteral("正常");
        }
        return ks::ui::ArkRiskVerdictSourceText(verdict.verdict);
    }

    double KernelEvidenceVerdictSortKey(const KernelEvidenceVerdict& verdict) noexcept
    {
        // 风险中心排序键：判定 × 1000 + 分数；没有风险位的行固定为 0，排在低风险之前。
        if (!verdict.riskFlagged)
        {
            return 0.0;
        }
        return static_cast<double>(static_cast<int>(verdict.verdict)) * 1000.0 + verdict.score;
    }

    bool KernelEvidenceMatchesFilter(const std::uint32_t riskFlags, const std::uint32_t confidence, const QString& filterId)
    {
        if (isAllFilter(filterId))
        {
            return true;
        }
        // 风险项：与旧“仅显示风险项”勾选完全相同，也等于风险中心“内存”分组列出的行。
        if (isFilter(filterId, kEvidenceFilterRiskItems))
        {
            return riskFlags != 0U;
        }
        if (isFilter(filterId, ks::ui::kVerdictFilterAttention))
        {
            return ks::ui::IsAttentionVerdict(KernelEvidenceVerdictLevel(ClassifyKernelEvidence(riskFlags, confidence)));
        }
        if (isFilter(filterId, kEvidenceFilterRwx))
        {
            return (riskFlags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_RWX) != 0U;
        }
        if (isFilter(filterId, kEvidenceFilterNonModuleExec))
        {
            return (riskFlags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_NONMODULE_EXECUTABLE) != 0U;
        }
        return true;
    }

    void AccumulateKernelEvidenceTally(EvidenceVerdictTally& tally, const std::uint32_t riskFlags, const std::uint32_t confidence)
    {
        accumulateLevel(tally, KernelEvidenceVerdictLevel(ClassifyKernelEvidence(riskFlags, confidence)));
        // 筛选计数与筛选结果共用同一个谓词。
        for (auto it = tally.filterCounts.begin(); it != tally.filterCounts.end(); ++it)
        {
            if (KernelEvidenceMatchesFilter(riskFlags, confidence, it.key()))
            {
                ++it.value();
            }
        }
    }

    QStringList KernelEvidenceRiskFlagSources(const std::uint32_t riskFlags)
    {
        // 文字与 ARK 风险中心内存条目标题一致；最后两位只产生“提示”，不加分。
        QStringList parts;
        if ((riskFlags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_RWX) != 0U)
        {
            parts << QStringLiteral("RWX");
        }
        if ((riskFlags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_NONMODULE_EXECUTABLE) != 0U)
        {
            parts << QStringLiteral("非模块执行");
        }
        if ((riskFlags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_MODULE_NON_TEXT_EXECUTABLE) != 0U)
        {
            parts << QStringLiteral("模块非text执行");
        }
        if ((riskFlags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_EXECUTABLE_POOL) != 0U)
        {
            parts << QStringLiteral("执行池");
        }
        if ((riskFlags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_LARGE_EXECUTABLE) != 0U)
        {
            parts << QStringLiteral("大页执行");
        }
        if ((riskFlags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_OWNER_MISSING) != 0U)
        {
            parts << QStringLiteral("Owner缺失");
        }
        if ((riskFlags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_RX_PRIVATE) != 0U)
        {
            parts << QStringLiteral("私有可执行");
        }
        if ((riskFlags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_IMAGE_LIKE_MEMORY) != 0U)
        {
            parts << QStringLiteral("类映像内存");
        }
        return parts;
    }

    // ---------------- 进程内存证据 ----------------

    bool ProcessEvidencePrivateExecutable(const std::uint32_t protect, const std::uint32_t state, const std::uint32_t type) noexcept
    {
        return state == MEM_COMMIT
            && type == MEM_PRIVATE
            && ((protect & kProtectionMask) & kExecutableProtect) != 0U;
    }

    ProcessEvidenceVerdictKind ClassifyProcessEvidencePage(const ProcessEvidenceFacts& facts) noexcept
    {
        // 未提交（保留/空闲）的页没有内容可查，按正常处理。
        if (facts.state != MEM_COMMIT)
        {
            return ProcessEvidenceVerdictKind::Normal;
        }
        // protection：基本保护字节；isPrivate：私有内存（VirtualAlloc 申请），不是映像或映射文件。
        const std::uint32_t protection = facts.protect & kProtectionMask;
        const bool isPrivate = facts.type == MEM_PRIVATE;
        const bool writableExecutable = (protection & kWritableExecutableProtect) != 0U;
        if (isPrivate && writableExecutable)
        {
            return ProcessEvidenceVerdictKind::PrivateRwx;
        }
        // 私有只读执行、映像/映射页可写可执行与坏页只作提示，不计入需关注。
        if (ProcessEvidencePrivateExecutable(facts.protect, facts.state, facts.type)
            || (!isPrivate && writableExecutable)
            || facts.bad)
        {
            return ProcessEvidenceVerdictKind::ExecNotice;
        }
        if (!facts.workingSetOk)
        {
            return ProcessEvidenceVerdictKind::WorkingSetUnreadable;
        }
        return ProcessEvidenceVerdictKind::Normal;
    }

    ks::ui::VerdictLevel ProcessEvidenceVerdictLevel(const ProcessEvidenceVerdictKind kind) noexcept
    {
        switch (kind)
        {
        case ProcessEvidenceVerdictKind::PrivateRwx:
            return ks::ui::VerdictLevel::Suspicious;
        case ProcessEvidenceVerdictKind::ExecNotice:
            return ks::ui::VerdictLevel::Notice;
        case ProcessEvidenceVerdictKind::WorkingSetUnreadable:
            return ks::ui::VerdictLevel::Unverifiable;
        case ProcessEvidenceVerdictKind::Normal:
        default:
            return ks::ui::VerdictLevel::Trusted;
        }
    }

    QString ProcessEvidenceVerdictSourceText(const ProcessEvidenceVerdictKind kind)
    {
        switch (kind)
        {
        case ProcessEvidenceVerdictKind::PrivateRwx:
            return QStringLiteral("可疑");
        case ProcessEvidenceVerdictKind::ExecNotice:
            return QStringLiteral("提示");
        case ProcessEvidenceVerdictKind::WorkingSetUnreadable:
            return QStringLiteral("无法检查");
        case ProcessEvidenceVerdictKind::Normal:
        default:
            return QStringLiteral("正常");
        }
    }

    std::uint64_t ProcessEvidenceVerdictSortKey(const ProcessEvidenceVerdictKind kind) noexcept
    {
        const int rank = ks::ui::VerdictSeverityRank(ProcessEvidenceVerdictLevel(kind));
        return static_cast<std::uint64_t>(rank) * 16U + static_cast<std::uint64_t>(kind);
    }

    bool ProcessEvidenceMatchesFilter(const ProcessEvidenceFacts& facts, const QString& filterId)
    {
        if (isAllFilter(filterId))
        {
            return true;
        }
        // 风险项：风险列不是“正常”，与旧“仅显示风险项”勾选完全相同。
        if (isFilter(filterId, kEvidenceFilterRiskItems))
        {
            return facts.riskFlagged;
        }
        if (isFilter(filterId, ks::ui::kVerdictFilterAttention))
        {
            return ks::ui::IsAttentionVerdict(ProcessEvidenceVerdictLevel(ClassifyProcessEvidencePage(facts)));
        }
        if (isFilter(filterId, kEvidenceFilterPrivateExec))
        {
            return ProcessEvidencePrivateExecutable(facts.protect, facts.state, facts.type);
        }
        // 无法检查：跟随判定列——只收判定为“无法检查”的页，与摘要行“无法检查 %1”的计数一致；
        // 工作集查询失败但已被标为可疑或提示的页留在各自判定下，不重复计入这一标签。
        if (isFilter(filterId, ks::ui::kVerdictFilterUnverifiable))
        {
            return ProcessEvidenceVerdictLevel(ClassifyProcessEvidencePage(facts)) == ks::ui::VerdictLevel::Unverifiable;
        }
        return true;
    }

    void AccumulateProcessEvidenceTally(EvidenceVerdictTally& tally, const ProcessEvidenceFacts& facts)
    {
        accumulateLevel(tally, ProcessEvidenceVerdictLevel(ClassifyProcessEvidencePage(facts)));
        // 筛选计数与筛选结果共用同一个谓词。
        for (auto it = tally.filterCounts.begin(); it != tally.filterCounts.end(); ++it)
        {
            if (ProcessEvidenceMatchesFilter(facts, it.key()))
            {
                ++it.value();
            }
        }
    }
}
