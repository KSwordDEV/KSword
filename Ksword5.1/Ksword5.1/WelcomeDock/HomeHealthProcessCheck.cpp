#include "HomeHealthCheckSupport.h"

#include "../UI/AsyncOperation.h"
#include "../ksword/process/process.h"
#include "../ProcessDock/ProcessDetectionMethods.h"
#include "../ProcessDock/ProcessResearchCatalog.h"
#include "../ProcessDock/ProcessDetectionSummary.h"

#include <QElapsedTimer>
#include <QHash>
#include <QString>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <TlHelp32.h>

#include <algorithm>
#include <atomic>
#include <memory>
#include <string>
#include <tuple>
#include <vector>

namespace ks::home::detail
{
    namespace
    {
        // ProcessSnapshotEntry：进程快照里体检需要的最少字段。
        struct ProcessSnapshotEntry
        {
            std::uint32_t pid = 0;   // pid：进程 ID。
            QString name;            // name：进程映像名（快照原文）。
        };

        // ProcessWorkItem：第一阶段冻结身份、读出路径后的一个进程。
        struct ProcessWorkItem
        {
            std::uint32_t pid = 0;                // pid：进程 ID。
            QString name;                         // name：快照里的映像名。
            QString path;                         // path：映像完整路径（原始大小写）。
            bool unverifiable = false;            // unverifiable：路径读不到或读取期间 PID 被复用，直接记为无法检查。
            bool createTimeKnown = false;         // createTimeKnown：读路径之前是否取到了创建时间。
            std::uint64_t createTime100ns = 0;    // createTime100ns：读路径之前冻结的创建时间。
            int uniqueIndex = -1;                 // uniqueIndex：去重后的映像下标，unverifiable 时为 -1。
        };

        // UniqueImageState：一个去重映像的校验状态，由并发校验线程各写各的下标。
        struct UniqueImageState
        {
            std::string utf8Path;                         // utf8Path：校验用的 UTF-8 路径。
            int processCount = 0;                         // processCount：共用这个映像的进程数，用于进度累计。
            bool resolved = false;                        // resolved：已完成校验（预算用尽跳过时保持 false）。
            bool skipped = false;                         // skipped：因时间预算用尽而没有开始校验。
            ks::process::ImageSignatureSummary signature; // signature：校验结果。
        };

        // snapshotProcesses 作用：用 Toolhelp 快照取进程 PID 与名称，失败时返回空并带回错误码。
        // 选它而不是 EnumerateProcesses：后者还会采集性能计数器与 GPU 采样，体检用不到。
        std::vector<ProcessSnapshotEntry> snapshotProcesses(DWORD* errorOut)
        {
            std::vector<ProcessSnapshotEntry> processes;
            const HANDLE snapshot = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snapshot == INVALID_HANDLE_VALUE)
            {
                if (errorOut != nullptr)
                {
                    *errorOut = ::GetLastError();
                }
                return processes;
            }

            // 逐条读取快照，只保留 PID 与映像名。
            PROCESSENTRY32W entry{};
            entry.dwSize = sizeof(entry);
            if (::Process32FirstW(snapshot, &entry) != FALSE)
            {
                do
                {
                    ProcessSnapshotEntry item;
                    item.pid = entry.th32ProcessID;
                    item.name = QString::fromWCharArray(entry.szExeFile);
                    processes.push_back(item);
                } while (::Process32NextW(snapshot, &entry) != FALSE);
            }
            ::CloseHandle(snapshot);
            return processes;
        }

        // freezeProcessIdentity 作用：先取创建时间，再读路径，读完立刻复查创建时间。
        // 前后一致才说明路径属于同一个进程实例；否则 PID 在读取期间被复用，本条记为无法检查，
        // 避免把旧进程的名字/路径和新进程的身份拼在一起，导致“查看”打开无关进程。
        // 入参 process：快照条目；item：输出的工作项；utf8PathOut：读到的 UTF-8 路径。
        void freezeProcessIdentity(const ProcessSnapshotEntry& process, ProcessWorkItem& item, std::string& utf8PathOut)
        {
            item.pid = process.pid;
            item.name = process.name;
            std::uint64_t createTimeBefore = 0;
            item.createTimeKnown =
                ks::process::QueryProcessCreationTimeByPid(process.pid, &createTimeBefore) && createTimeBefore != 0;
            item.createTime100ns = createTimeBefore;

            // 受保护进程或权限不足：路径读不到，记为无法检查，不算异常。
            utf8PathOut = ks::process::QueryProcessPathByPid(process.pid);
            if (utf8PathOut.empty())
            {
                item.unverifiable = true;
                return;
            }

            // 复查创建时间：不一致说明读取期间 PID 已被复用。
            if (item.createTimeKnown)
            {
                std::uint64_t createTimeAfter = 0;
                const bool stillSameProcess =
                    ks::process::QueryProcessCreationTimeByPid(process.pid, &createTimeAfter)
                    && createTimeAfter == createTimeBefore;
                if (!stillSameProcess)
                {
                    item.unverifiable = true;
                    return;
                }
            }
            item.path = QString::fromUtf8(utf8PathOut.c_str());
        }

        // buildProcessFinding 作用：按签名结论生成一条进程签名发现，并累加对应计数。
        // 两种情况分开计，与进程页筛选标签的划分一致：
        // - 没有签名（hasSignature=false）：提示，counters[0]，计入 notice，对应进程页“无签名”（unsigned）；
        // - 有签名但校验失败（损坏、证书不受信任、已吊销）：可疑，counters[1]，计入 attention，
        //   对应进程页“签名不可信”（untrusted）。
        // attention/notice 由 CountFindingLevel 按判定等级累加，与各列表页“需关注”共用同一规则。
        HealthFinding buildProcessFinding(const ProcessWorkItem& item,
            const ks::process::ImageSignatureSummary& signature, HealthCategoryResult& result)
        {
            HealthFinding finding;
            finding.category = HealthCategory::ProcessSignature;
            if (signature.hasSignature)
            {
                // 有签名但校验失败：可疑，去向为进程页“签名不可信”筛选。
                ++result.counters[1];
                finding.level = ks::ui::VerdictLevel::Suspicious;
                finding.reason = HealthReason::ProcessUntrustedSignature;
                finding.target.filterId = kFilterUntrusted;
            }
            else
            {
                // 完全没有签名：提示，去向为进程页“无签名”筛选。
                ++result.counters[0];
                finding.level = ks::ui::VerdictLevel::Notice;
                finding.reason = HealthReason::UnsignedProcessImage;
                finding.target.filterId = kFilterUnsigned;
            }
            CountFindingLevel(result, finding.level);

            // 对象与去向：使用读路径之前冻结的创建时间；签名校验期间进程即使退出、PID 被复用，
            // “查看”时身份校验也会拒绝新进程，而不是打开它。
            finding.objectText = ProcessObjectText(item.name, item.pid);
            finding.locationText = item.path;
            finding.target.dockKey = kDockProcess;
            finding.target.pageId = kPageProcessList;
            finding.target.processId = item.pid;
            if (item.createTimeKnown)
            {
                finding.target.processCreateTime100ns = item.createTime100ns;
                finding.target.processCreateTimeKnown = true;
            }
            return finding;
        }
    }

    CategoryOutcome RunProcessSignatureCategory(const ks::ui::AsyncOperationToken& token, const HealthCheckSink& sink)
    {
        CategoryOutcome outcome;
        HealthCategoryResult& result = outcome.result;
        result.category = HealthCategory::ProcessSignature;
        DWORD snapshotError = ERROR_SUCCESS;
        const std::vector<ProcessSnapshotEntry> processes = snapshotProcesses(&snapshotError);
        if (processes.empty())
        {
            result.state = HealthState::Failed;
            result.win32Error = snapshotError;
            return outcome;
        }

        // ---- 第一阶段（顺序）：冻结身份、读路径、按小写路径去重 ----
        std::vector<ProcessWorkItem> items;
        std::vector<UniqueImageState> uniques;
        QHash<QString, int> uniqueByKey; // uniqueByKey：小写路径 → 去重映像下标，同一映像只校验一次。
        items.reserve(processes.size());
        qint64 resolvedCount = 0;        // resolvedCount：第一阶段就已有结论（无法检查）的进程数。
        for (const ProcessSnapshotEntry& process : processes)
        {
            // PID 0/4 是空闲进程与 System，没有用户态映像，不参与签名统计。
            if (process.pid == 0 || process.pid == 4)
            {
                continue;
            }
            if (token.isCanceled())
            {
                result.state = HealthState::Canceled;
                return outcome;
            }
            ProcessWorkItem item;
            std::string utf8Path;
            freezeProcessIdentity(process, item, utf8Path);
            if (item.unverifiable)
            {
                ++resolvedCount;
                items.push_back(std::move(item));
                continue;
            }

            // 去重：首次出现的路径登记新的校验项，之后同路径的进程共用结果。
            const QString cacheKey = item.path.toLower();
            auto found = uniqueByKey.constFind(cacheKey);
            if (found == uniqueByKey.cend())
            {
                UniqueImageState state;
                state.utf8Path = utf8Path;
                uniques.push_back(std::move(state));
                found = uniqueByKey.insert(cacheKey, static_cast<int>(uniques.size() - 1));
            }
            item.uniqueIndex = found.value();
            ++uniques[static_cast<std::size_t>(item.uniqueIndex)].processCount;
            items.push_back(std::move(item));
        }
        const qint64 totalProcesses = static_cast<qint64>(items.size());
        result.total = static_cast<int>(totalProcesses);
        ReportSimpleProgress(sink, HealthCategory::ProcessSignature, resolvedCount, totalProcesses);

        // ---- 第二阶段（并发）：在受限线程上校验各去重映像 ----
        // 每次校验各自使用独立的 WINTRUST_DATA 与目录上下文，线程之间不共享句柄。
        // 预算语义不变：超过预算后不再开始新的校验，已开始的照常完成。
        QElapsedTimer budget;
        budget.start();
        std::atomic<qint64> doneCount{ resolvedCount }; // doneCount：已有结论的进程数（含预算跳过的）。
        std::atomic_bool budgetExceeded{ false };       // budgetExceeded：是否有映像因预算用尽被跳过。
        RunBoundedParallel(uniques.size(), SignatureVerifierCount(uniques.size()),
            [&token]() { return token.isCanceled(); },
            [&](const std::size_t index)
            {
                UniqueImageState& state = uniques[index];
                if (budget.elapsed() > kProcessSignatureBudgetMs)
                {
                    // 时间预算用尽：这个映像不再校验，共用它的进程如实标为未完成。
                    state.skipped = true;
                    budgetExceeded.store(true);
                }
                else
                {
                    state.signature = ks::process::QueryImageSignatureSummary(state.utf8Path);
                    state.resolved = true;
                }
                const qint64 done = doneCount.fetch_add(state.processCount) + state.processCount;
                ReportSimpleProgress(sink, HealthCategory::ProcessSignature, done, totalProcesses);
            });
        if (token.isCanceled())
        {
            result.state = HealthState::Canceled;
            return outcome;
        }
        result.timedOut = budgetExceeded.load();

        // ---- 第三阶段（顺序）：按快照顺序分类，保证发现列表的顺序稳定可比 ----
        for (const ProcessWorkItem& item : items)
        {
            if (item.unverifiable)
            {
                ++result.unverifiable;
                ++result.checked;
                continue;
            }
            const UniqueImageState& state = uniques[static_cast<std::size_t>(item.uniqueIndex)];
            if (state.skipped)
            {
                // 预算用尽未校验：不计入已检查。
                continue;
            }
            if (!state.resolved)
            {
                // 校验过程抛出异常、没有得到结论：记为无法检查。
                ++result.unverifiable;
                ++result.checked;
                continue;
            }
            ++result.checked;
            if (!state.signature.evaluated)
            {
                ++result.unverifiable;
                continue;
            }
            if (state.signature.trusted)
            {
                continue;
            }
            outcome.findings.push_back(buildProcessFinding(item, state.signature, result));
        }
        result.state = (result.timedOut || result.unverifiable > 0) ? HealthState::Partial : HealthState::Done;
        return outcome;
    }

    CategoryOutcome RunHiddenProcessFastCategory(const ks::ui::AsyncOperationToken& token, const HealthCheckSink& sink)
    {
        // 只用三种 R3 进程视图（进程快照、线程归属、桌面窗口）做交叉比对。
        // 不启用任何需要驱动或耗时的方法，避免在首页自动检查时弹出驱动提示。
        CategoryOutcome outcome;
        HealthCategoryResult& result = outcome.result;
        result.category = HealthCategory::HiddenProcessFast;
        if (token.isCanceled())
        {
            result.state = HealthState::Canceled;
            return outcome;
        }

        // 进度：比对方法数作为总量，每完成一种视图报告一次（只取数字，步骤文字不用）。
        ksword::detection::DetectionSelection selection;
        selection.sources = ksword::detection::Defaults(false);
        const ksword::detection::ScanResult scan = ksword::detection::RunSelected(
            selection,
            [&token]() { return token.isCanceled(); },
            ksword::detection::ScanInputs{},
            [&sink](const int completed, const int total, const QString&)
            {
                ReportSimpleProgress(sink, HealthCategory::HiddenProcessFast, completed, total);
            });
        if (token.isCanceled() || scan.cancelled)
        {
            result.state = HealthState::Canceled;
            return outcome;
        }
        const ksword::detection::ProcessObservations observations = ksword::detection::summarizeProcesses(scan);
        if (!observations.usable)
        {
            result.state = HealthState::Failed;
            return outcome;
        }

        // 参与比对的进程视图数量（完整或部分读取的方法报告数）。
        result.counters[HiddenProcessCounterComparedViews] = static_cast<int>(std::count_if(
            scan.reports.begin(), scan.reports.end(),
            [](const ksword::detection::MethodReport& methodReport) {
                return methodReport.status == ksword::detection::Status::Complete
                    || methodReport.status == ksword::detection::Status::Partial;
            }));

        // 逐个视图核对读取状态：进程快照是比对基准，它不完整时检测层不做任何比对；
        // 其它视图读取失败、不可用或不完整时，比对只覆盖一部分进程。
        bool baselineComplete = false; // baselineComplete：进程快照（比对基准）是否完整读取。
        int incompleteViews = 0;       // incompleteViews：本次选中却没有完整读取的视图数。
        for (const ksword::detection::MethodReport& methodReport : scan.reports)
        {
            if ((methodReport.method & selection.sources) == 0)
            {
                continue;
            }
            const bool viewComplete = methodReport.status == ksword::detection::Status::Complete; // viewComplete：该视图是否完整读取。
            if (methodReport.method == ksword::detection::ProcessBaseline)
            {
                baselineComplete = viewComplete;
            }
            if (!viewComplete)
            {
                ++incompleteViews;
            }
        }
        result.counters[HiddenProcessCounterIncompleteViews] = incompleteViews;

        // 没有完整的进程快照：没有比对结果，不能写“未发现视图差异”，记为失败并带上原因位。
        if (!baselineComplete)
        {
            result.flags |= HiddenProcessBaselineIncomplete;
            result.state = HealthState::Failed;
            return outcome;
        }

        // 逐个进程：至少一种视图里看不到这个进程，按“可疑”计入需要关注。
        for (auto it = observations.rows.cbegin(); it != observations.rows.cend(); ++it)
        {
            ++result.total;
            ++result.checked;
            const ksword::detection::ProcessObservation& row = it.value();
            if (!row.missing)
            {
                continue;
            }
            const std::uint32_t pid = std::get<1>(it.key());
            HealthFinding finding;
            finding.category = HealthCategory::HiddenProcessFast;
            finding.level = ks::ui::VerdictLevel::Suspicious;
            // 可疑等级按同一条规则计入需要关注。
            CountFindingLevel(result, finding.level);
            finding.reason = HealthReason::HiddenFromProcessViews;
            finding.objectText = ProcessObjectText(row.image, pid);
            finding.sourceText = row.findings.join(QStringLiteral("; "));
            // 去向：进程“深度检测”页的“需关注”，该页用同一组快速视图重新检测，只列出缺席的进程。
            finding.target.dockKey = kDockProcess;
            finding.target.pageId = kPageProcessDeepDetection;
            finding.target.filterId = kFilterAttention;
            outcome.findings.push_back(finding);
        }
        // 有视图没有完整读取：结果只覆盖一部分，标为不完整（原因计数在 counters 里）。
        result.state = incompleteViews > 0 ? HealthState::Partial : HealthState::Done;
        return outcome;
    }
}
