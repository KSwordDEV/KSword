#include "HomeHealthCheckSupport.h"

#include "../UI/AsyncOperation.h"
#include "../DriverDock/DriverDock.h"

#include <QElapsedTimer>
#include <QString>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <Psapi.h>

#include <atomic>
#include <iterator>
#include <vector>

#pragma comment(lib, "Psapi.lib")

namespace ks::home::detail
{
    namespace
    {
        // DriverVerifyState：单个模块的校验阶段状态。
        enum class DriverVerifyState : int
        {
            Pending = 0,     // 尚未校验。
            PathMissing,     // 第一阶段就拿不到文件名，记为无法检查。
            Skipped,         // 时间预算用尽，未校验。
            Verified,        // 已得到校验结论（含路径不可用）。
            Canceled         // 校验途中被取消。
        };

        // DriverWorkItem：第一阶段收集的一个已加载内核模块。
        struct DriverWorkItem
        {
            QString rawPath;                       // rawPath：内核可见的映像路径（如 \SystemRoot\...）。
            QString baseName;                      // baseName：模块文件名，作为对象文本。
            DriverVerifyState state = DriverVerifyState::Pending; // state：校验状态，由并发线程各写各的下标。
            DriverDock::ModuleSignatureVerdict verdict = DriverDock::ModuleSignatureVerdict::Trusted; // verdict：校验结论。
        };

        // enumerateDriverBases 作用：取全部已加载驱动基址，按需扩容避免被固定长度截断。
        // 入参 basesOut：输出基址数组；errorOut：失败时的 Win32 错误码；返回：是否成功。
        bool enumerateDriverBases(std::vector<LPVOID>& basesOut, DWORD& errorOut)
        {
            basesOut.assign(1024, nullptr);
            DWORD bytesNeeded = 0;
            while (true)
            {
                const DWORD bufferBytes = static_cast<DWORD>(basesOut.size() * sizeof(LPVOID));
                if (::EnumDeviceDrivers(basesOut.data(), bufferBytes, &bytesNeeded) == FALSE)
                {
                    errorOut = ::GetLastError();
                    return false;
                }
                if (bytesNeeded <= bufferBytes)
                {
                    basesOut.resize(bytesNeeded / sizeof(LPVOID));
                    return true;
                }
                basesOut.resize(bytesNeeded / sizeof(LPVOID) + 64, nullptr);
            }
        }

        // buildDriverFinding 作用：生成一条“已加载但签名无效”的发现（可疑）。
        HealthFinding buildDriverFinding(const DriverWorkItem& item)
        {
            HealthFinding finding;
            finding.category = HealthCategory::DriverSignature;
            finding.level = ks::ui::VerdictLevel::Suspicious;
            finding.reason = HealthReason::DriverInvalidSignature;
            finding.objectText = item.baseName;
            finding.locationText = item.rawPath;
            finding.target.dockKey = kDockDriver;
            finding.target.pageId = kPageDriverModules;
            finding.target.filterId = kFilterInvalidSignature;
            return finding;
        }
    }

    CategoryOutcome RunDriverSignatureCategory(const ks::ui::AsyncOperationToken& token, const HealthCheckSink& sink)
    {
        // 按“内核模块”页的同一规则校验签名。counters[0]：签名无效的驱动数；unverifiable：路径无法解析；
        // 一个驱动都没有得到签名结论时记为不完整（DriverSignatureNoneVerified）。
        CategoryOutcome outcome;
        HealthCategoryResult& result = outcome.result;
        result.category = HealthCategory::DriverSignature;
        std::vector<LPVOID> bases;
        DWORD enumError = ERROR_SUCCESS;
        if (!enumerateDriverBases(bases, enumError))
        {
            result.state = HealthState::Failed;
            result.win32Error = enumError;
            return outcome;
        }

        // ---- 第一阶段（顺序）：按模块顺序取文件名与模块名 ----
        std::vector<DriverWorkItem> items;
        items.reserve(bases.size());
        qint64 resolvedCount = 0; // resolvedCount：第一阶段就有结论（文件名取不到）的模块数。
        for (LPVOID base : bases)
        {
            if (base == nullptr)
            {
                continue;
            }
            if (token.isCanceled())
            {
                result.state = HealthState::Canceled;
                return outcome;
            }
            wchar_t fileName[MAX_PATH * 2] = {};
            wchar_t baseName[MAX_PATH] = {};
            const DWORD fileLength = ::GetDeviceDriverFileNameW(base, fileName, static_cast<DWORD>(std::size(fileName)));
            ::GetDeviceDriverBaseNameW(base, baseName, static_cast<DWORD>(std::size(baseName)));
            DriverWorkItem item;
            item.baseName = QString::fromWCharArray(baseName);
            if (fileLength == 0)
            {
                item.state = DriverVerifyState::PathMissing;
                ++resolvedCount;
            }
            else
            {
                item.rawPath = QString::fromWCharArray(fileName, static_cast<int>(fileLength));
            }
            items.push_back(std::move(item));
        }
        const qint64 totalModules = static_cast<qint64>(items.size());
        result.total = static_cast<int>(totalModules);
        ReportSimpleProgress(sink, HealthCategory::DriverSignature, resolvedCount, totalModules);

        // ---- 第二阶段（并发）：受限线程逐个校验；每次校验使用独立的目录上下文 ----
        // 预算语义不变：超过预算后不再开始新的校验，已开始的照常完成。
        QElapsedTimer budget;
        budget.start();
        std::atomic<qint64> doneCount{ resolvedCount }; // doneCount：已有结论的模块数（含预算跳过的）。
        RunBoundedParallel(items.size(), SignatureVerifierCount(items.size()),
            [&token]() { return token.isCanceled(); },
            [&](const std::size_t index)
            {
                DriverWorkItem& item = items[index];
                if (item.state != DriverVerifyState::Pending)
                {
                    return;
                }
                if (budget.elapsed() > kDriverSignatureBudgetMs)
                {
                    item.state = DriverVerifyState::Skipped;
                }
                else
                {
                    item.verdict = DriverDock::verifyKernelModuleSignatureForSummary(item.rawPath, token);
                    item.state = item.verdict == DriverDock::ModuleSignatureVerdict::Canceled
                        ? DriverVerifyState::Canceled
                        : DriverVerifyState::Verified;
                }
                const qint64 done = doneCount.fetch_add(1) + 1;
                ReportSimpleProgress(sink, HealthCategory::DriverSignature, done, totalModules);
            });
        if (token.isCanceled())
        {
            result.state = HealthState::Canceled;
            return outcome;
        }

        // ---- 第三阶段（顺序）：按模块顺序分类，保证结果稳定 ----
        for (const DriverWorkItem& item : items)
        {
            switch (item.state)
            {
            case DriverVerifyState::PathMissing:
                ++result.unverifiable;
                ++result.checked;
                continue;
            case DriverVerifyState::Skipped:
                // 预算用尽未校验：如实标为超时，不计入已检查。
                result.timedOut = true;
                continue;
            case DriverVerifyState::Pending:
                // 校验过程抛出异常、没有得到结论：记为无法检查。
                ++result.unverifiable;
                ++result.checked;
                continue;
            case DriverVerifyState::Canceled:
                result.state = HealthState::Canceled;
                outcome.findings.clear();
                return outcome;
            case DriverVerifyState::Verified:
            default:
                break;
            }
            ++result.checked;
            if (item.verdict == DriverDock::ModuleSignatureVerdict::PathUnavailable)
            {
                ++result.unverifiable;
                continue;
            }
            if (item.verdict == DriverDock::ModuleSignatureVerdict::Trusted)
            {
                continue;
            }

            // 已加载但签名无效：可疑，按同一条“需要关注”规则计数。
            const HealthFinding finding = buildDriverFinding(item);
            CountFindingLevel(result, finding.level);
            ++result.counters[0];
            outcome.findings.push_back(finding);
        }

        // 没有任何驱动得到签名结论（列表为空、基址全部取不到、全部无法检查或全部超时）：
        // 不能显示成“未发现签名无效的驱动”，标为不完整并置原因位。
        const int verifiedModules = result.checked - result.unverifiable; // verifiedModules：实际得到签名结论的驱动数。
        if (verifiedModules <= 0)
        {
            result.flags |= DriverSignatureNoneVerified;
        }

        // 不完整的三种情况：超时未查完、有驱动无法检查（保留“无法核验”状态）、一个驱动都没有得到签名结论。
        const bool incomplete = result.timedOut || result.unverifiable > 0 || verifiedModules <= 0; // incomplete：本类别是否记为不完整。
        result.state = incomplete ? HealthState::Partial : HealthState::Done;
        return outcome;
    }
}
