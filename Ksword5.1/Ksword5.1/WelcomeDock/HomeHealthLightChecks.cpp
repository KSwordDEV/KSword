#include "HomeHealthChecks.h"
#include "HomeHealthCheckSupport.h"

#include "../UI/AsyncOperation.h"
#include "../Framework/PrivilegeElevationPrompt.h"

#include <QElapsedTimer>
#include <QString>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <algorithm>
#include <array>
#include <exception>
#include <functional>
#include <thread>
#include <utility>
#include <vector>

namespace ks::home
{
    namespace
    {
        using detail::CategoryOutcome;

        // SystemCodeIntegrityInformationBlock：NtQuerySystemInformation 类 103 的返回结构。
        struct SystemCodeIntegrityInformationBlock
        {
            ULONG length = sizeof(SystemCodeIntegrityInformationBlock); // length：结构大小，调用前必须填写。
            ULONG codeIntegrityOptions = 0;                              // codeIntegrityOptions：CI 选项位。
        };

        // SystemKernelDebuggerInformationBlock：NtQuerySystemInformation 类 35 的返回结构。
        struct SystemKernelDebuggerInformationBlock
        {
            BOOLEAN kernelDebuggerEnabled = FALSE;   // kernelDebuggerEnabled：内核调试器已启用。
            BOOLEAN kernelDebuggerNotPresent = TRUE; // kernelDebuggerNotPresent：调试器未连接。
        };

        // NtQuerySystemInformationFunction：ntdll 导出函数原型，运行时按名取得。
        using NtQuerySystemInformationFunction = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);

        // ConcurrentCategoryTask：并发执行的一个类别（类别 + 检查函数）。
        struct ConcurrentCategoryTask
        {
            HealthCategory category = HealthCategory::ProcessSignature; // category：类别。
            std::function<CategoryOutcome()> run;                       // run：执行检查并返回本类别结果。
        };

        // runTimedCategory 作用：执行一个类别检查，统一计时、接住异常并交出结果。
        // 调用方式：可在任意后台线程调用；异常一律映射为“检查失败”，不会逃出线程。
        // 入参 category：类别；run：检查函数；sink：结束回调；返回：本类别结果（已填耗时）。
        CategoryOutcome runTimedCategory(const HealthCategory category, const std::function<CategoryOutcome()>& run,
            const HealthCheckSink& sink)
        {
            QElapsedTimer timer;
            timer.start();
            CategoryOutcome outcome;
            try
            {
                outcome = run();
            }
            catch (...)
            {
                // 检查本身抛出异常：本类别记为失败，不带任何发现。
                outcome = CategoryOutcome{};
                outcome.result.state = HealthState::Failed;
            }
            outcome.result.category = category;
            outcome.result.elapsedMs = timer.elapsed();
            outcome.result.sampledAt = QDateTime::currentDateTime();
            detail::NotifyCategoryFinished(sink, outcome);
            return outcome;
        }

        // runCategoriesConcurrently 作用：每个类别一个专用线程并发执行，全部结束后返回各自结果。
        // 调用方式：阻塞调用；线程以“低于正常”优先级运行，线程体全部包 try/catch；
        //          线程创建失败时该类别改在当前线程执行，结果不受影响。
        // 入参 tasks：要并发的类别；sink：结束回调；返回：与 tasks 同序的结果。
        std::vector<CategoryOutcome> runCategoriesConcurrently(const std::vector<ConcurrentCategoryTask>& tasks,
            const HealthCheckSink& sink)
        {
            std::vector<CategoryOutcome> outcomes(tasks.size());
            std::vector<std::thread> threads;
            threads.reserve(tasks.size());
            std::vector<bool> launched(tasks.size(), false); // launched：该类别是否已在专用线程上启动。

            // 启动：每个线程只写自己下标的结果，不共享任何可变状态。
            for (std::size_t index = 0; index < tasks.size(); ++index)
            {
                try
                {
                    threads.emplace_back([&outcomes, &tasks, &sink, index]()
                    {
                        try
                        {
                            const detail::ScopedBelowNormalPriority priority;
                            outcomes[index] = runTimedCategory(tasks[index].category, tasks[index].run, sink);
                        }
                        catch (...)
                        {
                            outcomes[index].result.category = tasks[index].category;
                            outcomes[index].result.state = HealthState::Failed;
                        }
                    });
                    launched[index] = true;
                }
                catch (...)
                {
                    launched[index] = false;
                }
            }

            // 线程没能创建的类别在当前线程补跑；随后等待全部专用线程退出。
            for (std::size_t index = 0; index < tasks.size(); ++index)
            {
                if (!launched[index])
                {
                    outcomes[index] = runTimedCategory(tasks[index].category, tasks[index].run, sink);
                }
            }
            for (std::thread& thread : threads)
            {
                if (thread.joinable())
                {
                    thread.join();
                }
            }
            return outcomes;
        }

        // mergeOutcome 作用：把一个类别的结果写进报告；取消的类别同步报告的取消位。
        void mergeOutcome(HealthCheckReport& report, CategoryOutcome& outcome)
        {
            const int index = CategoryIndex(outcome.result.category);
            report.categories[static_cast<std::size_t>(index)] = outcome.result;
            if (outcome.result.state == HealthState::Canceled)
            {
                report.canceled = true;
                return;
            }
            for (HealthFinding& finding : outcome.findings)
            {
                report.findings.push_back(std::move(finding));
            }
        }
    }

    namespace detail
    {
        CategoryOutcome RunSystemProtectionCategory()
        {
            // 这里只给“提示”级判定，不计入首页“需要关注”总数：测试签名等状态常是用户有意开启的；
            // 每个降级项按同一条规则计入 notice，与这一行显示的降级项一一对应。
            CategoryOutcome outcome;
            HealthCategoryResult& result = outcome.result;
            result.category = HealthCategory::SystemProtection;
            constexpr ULONG kSystemCodeIntegrityInformationClass = 103UL;
            constexpr ULONG kSystemKernelDebuggerInformationClass = 35UL;
            constexpr ULONG kCodeIntegrityTestSign = 0x00000002UL;
            constexpr ULONG kCodeIntegrityDebugMode = 0x00000080UL;
            constexpr ULONG kCodeIntegrityHvciKmci = 0x00000400UL;

            // 代码完整性与内核调试器：ntdll 导出函数运行时按名取得。
            const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
            const auto query = ntdll != nullptr
                ? reinterpret_cast<NtQuerySystemInformationFunction>(::GetProcAddress(ntdll, "NtQuerySystemInformation"))
                : nullptr;
            if (query == nullptr)
            {
                result.flags |= SystemProtectionCiQueryFailed;
            }
            else
            {
                SystemCodeIntegrityInformationBlock ciInfo;
                ULONG returned = 0;
                if (query(kSystemCodeIntegrityInformationClass, &ciInfo, sizeof(ciInfo), &returned) >= 0)
                {
                    if ((ciInfo.codeIntegrityOptions & kCodeIntegrityTestSign) != 0)
                    {
                        result.flags |= SystemProtectionTestSigning;
                    }
                    if ((ciInfo.codeIntegrityOptions & kCodeIntegrityDebugMode) != 0)
                    {
                        result.flags |= SystemProtectionCiDebugMode;
                    }
                    if ((ciInfo.codeIntegrityOptions & kCodeIntegrityHvciKmci) != 0)
                    {
                        result.flags |= SystemProtectionHvciPolicy;
                    }
                }
                else
                {
                    result.flags |= SystemProtectionCiQueryFailed;
                }
                SystemKernelDebuggerInformationBlock debuggerInfo;
                if (query(kSystemKernelDebuggerInformationClass, &debuggerInfo, sizeof(debuggerInfo), &returned) >= 0
                    && debuggerInfo.kernelDebuggerEnabled != FALSE)
                {
                    result.flags |= SystemProtectionKernelDebugger;
                }
            }

            // 安全启动：读注册表状态值，读不到时只标“未知”，不当作关闭。
            DWORD secureBootEnabled = 0;
            DWORD valueBytes = sizeof(secureBootEnabled);
            const LSTATUS secureBootStatus = ::RegGetValueW(HKEY_LOCAL_MACHINE,
                L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", L"UEFISecureBootEnabled",
                RRF_RT_REG_DWORD, nullptr, &secureBootEnabled, &valueBytes);
            if (secureBootStatus != ERROR_SUCCESS)
            {
                result.flags |= SystemProtectionSecureBootUnknown;
            }
            else if (secureBootEnabled == 0)
            {
                result.flags |= SystemProtectionSecureBootOff;
            }

            // 降级项：与首页这一行列出的四项相同（测试签名、调试模式、内核调试器、安全启动未开启），
            // 每项按“提示”计入 notice；HVCI 策略只作信息，读取失败只标“未知”，都不计入。
            constexpr std::array<std::uint32_t, 4> kDowngradeFlags{ // kDowngradeFlags：算作降级项的状态位。
                SystemProtectionTestSigning,
                SystemProtectionCiDebugMode,
                SystemProtectionKernelDebugger,
                SystemProtectionSecureBootOff
            };
            for (const std::uint32_t downgradeFlag : kDowngradeFlags)
            {
                if ((result.flags & downgradeFlag) != 0)
                {
                    CountFindingLevel(result, ks::ui::VerdictLevel::Notice);
                }
            }

            // total：本类别检查了 4 项状态；attention 保持 0（只作提示）。
            result.total = 4;
            result.checked = 4;
            result.state = (result.flags & SystemProtectionCiQueryFailed) != 0 ? HealthState::Partial : HealthState::Done;
            return outcome;
        }
    }

    void RunLightHealthChecks(HealthCheckReport& report, const ks::ui::AsyncOperationToken& token,
        const HealthCheckSink& sink)
    {
        // 第一步：系统防护最快（几个只读查询），在当前线程先跑完并立即交出结果。
        report.ranLight = true;
        report.elevated = ks::ui::isCurrentProcessElevated();
        CategoryOutcome protection = runTimedCategory(HealthCategory::SystemProtection,
            []() { return detail::RunSystemProtectionCategory(); }, sink);
        mergeOutcome(report, protection);
        if (token.isCanceled())
        {
            report.canceled = true;
            return;
        }

        // 第二步：其余四类互不依赖，各占一个专用线程并发执行；墙上时间约等于最慢的一类。
        // 每个线程只写自己的结果与发现，全部结束后再按卡片顺序合并，保证发现顺序稳定。
        const std::vector<ConcurrentCategoryTask> tasks{
            { HealthCategory::ProcessSignature, [&token, &sink]() { return detail::RunProcessSignatureCategory(token, sink); } },
            { HealthCategory::HiddenProcessFast, [&token, &sink]() { return detail::RunHiddenProcessFastCategory(token, sink); } },
            { HealthCategory::Startup, [&token, &sink]() { return detail::RunStartupCategory(token, sink); } },
            { HealthCategory::DriverSignature, [&token, &sink]() { return detail::RunDriverSignatureCategory(token, sink); } }
        };
        std::vector<CategoryOutcome> outcomes = runCategoriesConcurrently(tasks, sink);
        for (CategoryOutcome& outcome : outcomes)
        {
            mergeOutcome(report, outcome);
        }
    }

    void SortHealthFindings(QVector<HealthFinding>& findings)
    {
        // 严重度高的在前；同等级按类别顺序，再按对象名，保证结果稳定可比。
        std::stable_sort(findings.begin(), findings.end(), [](const HealthFinding& left, const HealthFinding& right) {
            const int leftRank = ks::ui::VerdictSeverityRank(left.level);
            const int rightRank = ks::ui::VerdictSeverityRank(right.level);
            if (leftRank != rightRank)
            {
                return leftRank > rightRank;
            }
            if (left.category != right.category)
            {
                return CategoryIndex(left.category) < CategoryIndex(right.category);
            }
            return left.objectText.compare(right.objectText, Qt::CaseInsensitive) < 0;
        });
    }

    HealthCheckReport RunHealthChecks(const HealthCheckRequest& request, const ks::ui::AsyncOperationToken& token,
        const HealthCheckSink& sink)
    {
        // 体检期间把当前线程池线程降为“低于正常”，不和用户前台操作抢 CPU；结束时恢复原优先级。
        const detail::ScopedBelowNormalPriority priorityGuard;

        // 计时覆盖整次体检；类别初始状态先全部设为“未检查”，再由各检查覆盖。
        HealthCheckReport report;
        QElapsedTimer timer;
        timer.start();
        for (int index = 0; index < kHealthCategoryCount; ++index)
        {
            report.categories[static_cast<std::size_t>(index)].category = static_cast<HealthCategory>(index);
        }

        // 每次体检都静默探测一次驱动、读取一次提权状态，首页横幅据此说明（不弹任何驱动提示）。
        report.driverAvailable = ProbeDriverAvailableSilently();
        report.elevated = ks::ui::isCurrentProcessElevated();
        if (request.runLight)
        {
            RunLightHealthChecks(report, token, sink);
        }
        if (request.runDeep && !report.canceled)
        {
            RunDeepHealthChecks(report, request.sessionBootId, token, sink);
        }

        // 汇总：发现排序、总耗时与完成时间。
        SortHealthFindings(report.findings);
        report.elapsedMs = timer.elapsed();
        report.finishedAt = QDateTime::currentDateTime();
        return report;
    }
}
