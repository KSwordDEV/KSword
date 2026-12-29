#include "HomeHealthChecks.h"

#include "../UI/AsyncOperation.h"
#include "../ksword/process/process.h"
#include "../ksword/startup/startup.h"
#include "../StartupDock/StartupVerdict.h"
#include "../ProcessDock/ProcessDetectionMethods.h"
#include "../ProcessDock/ProcessResearchCatalog.h"
#include "../ProcessDock/ProcessDetectionSummary.h"
#include "../DriverDock/DriverDock.h"
#include "../Framework/PrivilegeElevationPrompt.h"

#include <QElapsedTimer>
#include <QHash>
#include <QString>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <Psapi.h>
#include <TlHelp32.h>

#include <algorithm>
#include <iterator>
#include <string>
#include <tuple>
#include <vector>

#pragma comment(lib, "Psapi.lib")

namespace ks::home
{
    namespace
    {
        // 签名校验的时间预算：超过后停止新的校验，类别标为“不完整”并如实报告已检查数量。
        constexpr qint64 kProcessSignatureBudgetMs = 25000;
        constexpr qint64 kDriverSignatureBudgetMs = 25000;

        // 跳转目标常量：与各 Dock 的页面目录登记保持一致。
        const QString kDockProcess = QStringLiteral("process");
        const QString kDockStartup = QStringLiteral("startup");
        const QString kDockDriver = QStringLiteral("driver");
        const QString kPageProcessList = QStringLiteral("list");
        const QString kPageProcessDeepDetection = QStringLiteral("deep_detection");
        const QString kPageStartupOverview = QStringLiteral("startup.tab.overview");
        const QString kPageStartupHidden = QStringLiteral("startup.tab.hidden");
        const QString kPageStartupImageHijack = QStringLiteral("startup.tab.image_hijack");
        const QString kPageDriverModules = QStringLiteral("kernel_modules");
        const QString kFilterUnsigned = QStringLiteral("unsigned");
        const QString kFilterUntrusted = QStringLiteral("untrusted");
        const QString kFilterInvalidSignature = QStringLiteral("invalid_signature");
        const QString kFilterHidden = QStringLiteral("hidden");

        // ProcessSnapshotEntry：进程快照里体检需要的最少字段。
        struct ProcessSnapshotEntry
        {
            std::uint32_t pid = 0;   // pid：进程 ID。
            QString name;            // name：进程映像名（快照原文）。
        };

        // markCanceled 作用：把类别标为取消并同步报告的取消位。
        void markCanceled(HealthCheckReport& report, HealthCategoryResult& result)
        {
            result.state = HealthState::Canceled;
            report.canceled = true;
        }

        // snapshotProcesses 作用：用 Toolhelp 快照取进程 PID 与名称，失败时返回空并带回错误码。
        // 选它而不是 EnumerateProcesses：后者还会采集性能计数器与 GPU 采样，体检用不到。
        std::vector<ProcessSnapshotEntry> snapshotProcesses(DWORD* errorOut)
        {
            std::vector<ProcessSnapshotEntry> processes;
            const HANDLE snapshot = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snapshot == INVALID_HANDLE_VALUE)
            {
                if (errorOut != nullptr) *errorOut = ::GetLastError();
                return processes;
            }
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

        // processObjectText 作用：生成“名称（PID n）”形式的对象文本，只含原始数据。
        QString processObjectText(const QString& name, const std::uint32_t pid)
        {
            return QStringLiteral("%1 (PID %2)").arg(name).arg(pid);
        }

        // runProcessSignatureCheck 作用：逐个进程读取映像路径并按路径去重做签名校验。
        // counters[0]：没有签名的进程数（提示）；counters[1]：签名校验失败的进程数（可疑）；unverifiable：路径读不到或校验未完成。
        void runProcessSignatureCheck(HealthCheckReport& report, const ks::ui::AsyncOperationToken& token)
        {
            HealthCategoryResult& result = report.categories[CategoryIndex(HealthCategory::ProcessSignature)];
            result.category = HealthCategory::ProcessSignature;
            DWORD snapshotError = ERROR_SUCCESS;
            const std::vector<ProcessSnapshotEntry> processes = snapshotProcesses(&snapshotError);
            if (processes.empty())
            {
                result.state = HealthState::Failed;
                result.win32Error = snapshotError;
                return;
            }

            // signatureCache：按小写路径缓存校验结果，同一映像只校验一次。
            QHash<QString, ks::process::ImageSignatureSummary> signatureCache;
            QElapsedTimer budget;
            budget.start();
            for (const ProcessSnapshotEntry& process : processes)
            {
                // PID 0/4 是空闲进程与 System，没有用户态映像，不参与签名统计。
                if (process.pid == 0 || process.pid == 4)
                {
                    continue;
                }
                if (token.isCanceled())
                {
                    markCanceled(report, result);
                    return;
                }
                ++result.total;

                // 冻结进程身份：先取创建时间，再读路径，读完立刻复查创建时间。
                // 前后一致才说明路径属于同一个进程实例；否则 PID 在读取期间被复用，本条记为无法检查，
                // 避免把旧进程的名字/路径和新进程的身份拼在一起，导致“查看”打开无关进程。
                std::uint64_t createTimeBefore = 0;
                const bool createTimeKnown =
                    ks::process::QueryProcessCreationTimeByPid(process.pid, &createTimeBefore) && createTimeBefore != 0;
                const std::string utf8Path = ks::process::QueryProcessPathByPid(process.pid);
                if (utf8Path.empty())
                {
                    // 受保护进程或权限不足：记为无法检查，不算异常。
                    ++result.unverifiable;
                    ++result.checked;
                    continue;
                }
                if (createTimeKnown)
                {
                    std::uint64_t createTimeAfter = 0;
                    const bool stillSameProcess =
                        ks::process::QueryProcessCreationTimeByPid(process.pid, &createTimeAfter)
                        && createTimeAfter == createTimeBefore;
                    if (!stillSameProcess)
                    {
                        ++result.unverifiable;
                        ++result.checked;
                        continue;
                    }
                }
                const QString path = QString::fromUtf8(utf8Path.c_str());
                const QString cacheKey = path.toLower();
                auto cached = signatureCache.constFind(cacheKey);
                if (cached == signatureCache.cend())
                {
                    if (budget.elapsed() > kProcessSignatureBudgetMs)
                    {
                        // 时间预算用尽：后续未缓存的映像不再校验，如实标为不完整。
                        result.timedOut = true;
                        continue;
                    }
                    cached = signatureCache.insert(cacheKey, ks::process::QueryImageSignatureSummary(utf8Path));
                }
                ++result.checked;
                const ks::process::ImageSignatureSummary& signature = cached.value();
                if (!signature.evaluated)
                {
                    ++result.unverifiable;
                    continue;
                }
                if (signature.trusted)
                {
                    continue;
                }

                // 两种情况分开计：
                // - 没有签名（hasSignature=false）：提示，counters[0]，不计入需要关注；
                // - 有签名但校验失败（损坏、证书不受信任、已吊销）：可疑，counters[1]，计入需要关注。
                // 与进程页说明条的分级一致。
                const bool signatureFailed = signature.hasSignature;
                HealthFinding finding;
                finding.category = HealthCategory::ProcessSignature;
                if (signatureFailed)
                {
                    ++result.attention;
                    ++result.counters[1];
                    finding.level = ks::ui::VerdictLevel::Suspicious;
                    finding.reason = HealthReason::ProcessUntrustedSignature;
                }
                else
                {
                    ++result.notice;
                    ++result.counters[0];
                    finding.level = ks::ui::VerdictLevel::Notice;
                    finding.reason = HealthReason::UnsignedProcessImage;
                }
                finding.objectText = processObjectText(process.name, process.pid);
                finding.locationText = path;
                finding.target.dockKey = kDockProcess;
                finding.target.pageId = kPageProcessList;
                finding.target.filterId = kFilterUnsigned;
                finding.target.processId = process.pid;
                // 使用读路径之前冻结的创建时间；签名校验期间进程即使退出、PID 被复用，
                // “查看”时身份校验也会拒绝新进程，而不是打开它。
                if (createTimeKnown)
                {
                    finding.target.processCreateTime100ns = createTimeBefore;
                    finding.target.processCreateTimeKnown = true;
                }
                report.findings.push_back(finding);
            }
            result.state = result.timedOut ? HealthState::Partial : HealthState::Done;
        }

        // runHiddenProcessFastCheck 作用：只用三种 R3 进程视图（进程快照、线程归属、桌面窗口）做交叉比对。
        // 不启用任何需要驱动或耗时的方法，避免在首页自动检查时弹出驱动提示。
        void runHiddenProcessFastCheck(HealthCheckReport& report, const ks::ui::AsyncOperationToken& token)
        {
            HealthCategoryResult& result = report.categories[CategoryIndex(HealthCategory::HiddenProcessFast)];
            result.category = HealthCategory::HiddenProcessFast;
            if (token.isCanceled())
            {
                markCanceled(report, result);
                return;
            }

            ksword::detection::DetectionSelection selection;
            selection.sources = ksword::detection::Defaults(false);
            const ksword::detection::ScanResult scan = ksword::detection::RunSelected(
                selection, [&token]() { return token.isCanceled(); });
            if (token.isCanceled() || scan.cancelled)
            {
                markCanceled(report, result);
                return;
            }
            const ksword::detection::ProcessObservations observations = ksword::detection::summarizeProcesses(scan);
            if (!observations.usable)
            {
                result.state = HealthState::Failed;
                return;
            }

            // counters[0]：参与比对的进程视图数量（实际完成的方法报告数）。
            result.counters[0] = static_cast<int>(std::count_if(scan.reports.begin(), scan.reports.end(),
                [](const ksword::detection::MethodReport& methodReport) {
                    return methodReport.status == ksword::detection::Status::Complete
                        || methodReport.status == ksword::detection::Status::Partial;
                }));
            for (auto it = observations.rows.cbegin(); it != observations.rows.cend(); ++it)
            {
                ++result.total;
                ++result.checked;
                const ksword::detection::ProcessObservation& row = it.value();
                if (!row.missing)
                {
                    continue;
                }
                // missing：至少一种视图里看不到这个进程，按“可疑”计入需要关注。
                ++result.attention;
                const std::uint32_t pid = std::get<1>(it.key());
                HealthFinding finding;
                finding.category = HealthCategory::HiddenProcessFast;
                finding.level = ks::ui::VerdictLevel::Suspicious;
                finding.reason = HealthReason::HiddenFromProcessViews;
                finding.objectText = processObjectText(row.image, pid);
                finding.sourceText = row.findings.join(QStringLiteral("; "));
                finding.target.dockKey = kDockProcess;
                finding.target.pageId = kPageProcessDeepDetection;
                report.findings.push_back(finding);
            }
            result.state = HealthState::Done;
        }

        // runStartupCheck 作用：枚举全部启动项，按启动项页同一套判定（StartupVerdict）分级统计。
        // counters[0]：隐藏与疑似隐藏；counters[1]：映像劫持；counters[2]：签名不可信；counters[3]：计划任务残留。
        // 只有可疑与高危计入 attention；残留计入 notice；扫描状态行计入 unverifiable 并标记不完整。
        void runStartupCheck(HealthCheckReport& report, const ks::ui::AsyncOperationToken& token)
        {
            HealthCategoryResult& result = report.categories[CategoryIndex(HealthCategory::Startup)];
            result.category = HealthCategory::Startup;
            if (token.isCanceled())
            {
                markCanceled(report, result);
                return;
            }
            const std::vector<ks::startup::StartupEntry> entries = ks::startup::EnumerateAllStartupEntries(
                ks::startup::StartupEnumerationProgressCallback{},
                ks::startup::StartupEnumerationStageResultCallback{},
                [&token]() { return token.isCanceled(); });
            if (token.isCanceled())
            {
                markCanceled(report, result);
                return;
            }

            for (const ks::startup::StartupEntry& entry : entries)
            {
                ++result.total;
                ++result.checked;
                // 与启动项页共用判定：每条只取一个类别，按类别决定原因、去向与是否计入需关注。
                const ks::startup_ui::StartupVerdictKind kind = ks::startup_ui::ClassifyStartupEntry(entry);
                HealthReason reason = HealthReason::StartupUntrustedSignature;
                QString pageId = kPageStartupOverview;
                QString filterId;
                switch (kind)
                {
                case ks::startup_ui::StartupVerdictKind::Hidden:
                    reason = HealthReason::StartupHidden;
                    pageId = kPageStartupHidden;
                    filterId = kFilterHidden;
                    ++result.counters[0];
                    break;
                case ks::startup_ui::StartupVerdictKind::HiddenSuspect:
                    reason = HealthReason::StartupHiddenSuspect;
                    pageId = kPageStartupHidden;
                    filterId = kFilterHidden;
                    ++result.counters[0];
                    break;
                case ks::startup_ui::StartupVerdictKind::ImageHijack:
                    reason = HealthReason::StartupImageHijack;
                    pageId = kPageStartupImageHijack;
                    ++result.counters[1];
                    break;
                case ks::startup_ui::StartupVerdictKind::Untrusted:
                    reason = HealthReason::StartupUntrustedSignature;
                    filterId = kFilterUntrusted;
                    ++result.counters[2];
                    break;
                case ks::startup_ui::StartupVerdictKind::Residue:
                    // 残留只计数，不列入需关注。
                    ++result.counters[3];
                    ++result.notice;
                    continue;
                case ks::startup_ui::StartupVerdictKind::ScanStatus:
                    // 扫描状态行不是启动项：从总数里扣除，记为无法检查。
                    --result.total;
                    --result.checked;
                    ++result.unverifiable;
                    continue;
                default:
                    continue;
                }

                ++result.attention;
                HealthFinding finding;
                finding.category = HealthCategory::Startup;
                finding.level = ks::startup_ui::StartupVerdictLevel(kind);
                finding.reason = reason;
                finding.objectText = QString::fromUtf8(entry.itemNameText.c_str());
                finding.locationText = QString::fromUtf8(
                    (entry.imagePathText.empty() ? entry.locationText : entry.imagePathText).c_str());
                finding.target.dockKey = kDockStartup;
                finding.target.pageId = pageId;
                finding.target.filterId = filterId;
                report.findings.push_back(finding);
            }
            result.state = result.unverifiable > 0 ? HealthState::Partial : HealthState::Done;
        }

        // runDriverSignatureCheck 作用：枚举已加载内核模块，按“内核模块”页的同一规则校验签名。
        // counters[0]：签名无效的驱动数；unverifiable：路径无法解析。
        void runDriverSignatureCheck(HealthCheckReport& report, const ks::ui::AsyncOperationToken& token)
        {
            HealthCategoryResult& result = report.categories[CategoryIndex(HealthCategory::DriverSignature)];
            result.category = HealthCategory::DriverSignature;

            // 动态扩容基址数组，驱动较多时不被固定长度截断。
            std::vector<LPVOID> bases(1024, nullptr);
            DWORD bytesNeeded = 0;
            while (true)
            {
                const DWORD bufferBytes = static_cast<DWORD>(bases.size() * sizeof(LPVOID));
                if (::EnumDeviceDrivers(bases.data(), bufferBytes, &bytesNeeded) == FALSE)
                {
                    result.state = HealthState::Failed;
                    result.win32Error = ::GetLastError();
                    return;
                }
                if (bytesNeeded <= bufferBytes)
                {
                    bases.resize(bytesNeeded / sizeof(LPVOID));
                    break;
                }
                bases.resize(bytesNeeded / sizeof(LPVOID) + 64, nullptr);
            }

            QElapsedTimer budget;
            budget.start();
            for (LPVOID base : bases)
            {
                if (base == nullptr)
                {
                    continue;
                }
                if (token.isCanceled())
                {
                    markCanceled(report, result);
                    return;
                }
                ++result.total;
                wchar_t fileName[MAX_PATH * 2] = {};
                wchar_t baseName[MAX_PATH] = {};
                const DWORD fileLength = ::GetDeviceDriverFileNameW(base, fileName, static_cast<DWORD>(std::size(fileName)));
                ::GetDeviceDriverBaseNameW(base, baseName, static_cast<DWORD>(std::size(baseName)));
                if (fileLength == 0)
                {
                    ++result.unverifiable;
                    ++result.checked;
                    continue;
                }
                if (budget.elapsed() > kDriverSignatureBudgetMs)
                {
                    result.timedOut = true;
                    continue;
                }
                const QString rawPath = QString::fromWCharArray(fileName, static_cast<int>(fileLength));
                const DriverDock::ModuleSignatureVerdict verdict =
                    DriverDock::verifyKernelModuleSignatureForSummary(rawPath, token);
                if (verdict == DriverDock::ModuleSignatureVerdict::Canceled)
                {
                    markCanceled(report, result);
                    return;
                }
                ++result.checked;
                if (verdict == DriverDock::ModuleSignatureVerdict::PathUnavailable)
                {
                    ++result.unverifiable;
                    continue;
                }
                if (verdict == DriverDock::ModuleSignatureVerdict::Trusted)
                {
                    continue;
                }

                // 已加载但签名无效：计入需要关注（可疑）。
                ++result.attention;
                ++result.counters[0];
                HealthFinding finding;
                finding.category = HealthCategory::DriverSignature;
                finding.level = ks::ui::VerdictLevel::Suspicious;
                finding.reason = HealthReason::DriverInvalidSignature;
                finding.objectText = QString::fromWCharArray(baseName);
                finding.locationText = rawPath;
                finding.target.dockKey = kDockDriver;
                finding.target.pageId = kPageDriverModules;
                finding.target.filterId = kFilterInvalidSignature;
                report.findings.push_back(finding);
            }
            result.state = result.timedOut ? HealthState::Partial : HealthState::Done;
        }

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

        // runSystemProtectionCheck 作用：只读查询代码完整性选项、内核调试器与安全启动状态。
        // 这里只给“提示”级判定，不计入首页“需要关注”总数：测试签名等状态常是用户有意开启的。
        void runSystemProtectionCheck(HealthCheckReport& report)
        {
            HealthCategoryResult& result = report.categories[CategoryIndex(HealthCategory::SystemProtection)];
            result.category = HealthCategory::SystemProtection;
            constexpr ULONG kSystemCodeIntegrityInformationClass = 103UL;
            constexpr ULONG kSystemKernelDebuggerInformationClass = 35UL;
            constexpr ULONG kCodeIntegrityTestSign = 0x00000002UL;
            constexpr ULONG kCodeIntegrityDebugMode = 0x00000080UL;
            constexpr ULONG kCodeIntegrityHvciKmci = 0x00000400UL;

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
                    if ((ciInfo.codeIntegrityOptions & kCodeIntegrityTestSign) != 0) result.flags |= SystemProtectionTestSigning;
                    if ((ciInfo.codeIntegrityOptions & kCodeIntegrityDebugMode) != 0) result.flags |= SystemProtectionCiDebugMode;
                    if ((ciInfo.codeIntegrityOptions & kCodeIntegrityHvciKmci) != 0) result.flags |= SystemProtectionHvciPolicy;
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

            // total：本类别检查了 4 项状态；attention 保持 0（只作提示）。
            result.total = 4;
            result.checked = 4;
            result.state = (result.flags & SystemProtectionCiQueryFailed) != 0 ? HealthState::Partial : HealthState::Done;
        }
    }

    void RunLightHealthChecks(HealthCheckReport& report, const ks::ui::AsyncOperationToken& token)
    {
        // 顺序：系统防护最快放最前，其余按卡片顺序；任一步取消立即返回。
        report.ranLight = true;
        report.elevated = ks::ui::isCurrentProcessElevated();
        runSystemProtectionCheck(report);
        runProcessSignatureCheck(report, token);
        if (report.canceled) return;
        runHiddenProcessFastCheck(report, token);
        if (report.canceled) return;
        runStartupCheck(report, token);
        if (report.canceled) return;
        runDriverSignatureCheck(report, token);
    }

    void SortHealthFindings(QVector<HealthFinding>& findings)
    {
        // 严重度高的在前；同等级按类别顺序，再按对象名，保证结果稳定可比。
        std::stable_sort(findings.begin(), findings.end(), [](const HealthFinding& left, const HealthFinding& right) {
            const int leftRank = ks::ui::VerdictSeverityRank(left.level);
            const int rightRank = ks::ui::VerdictSeverityRank(right.level);
            if (leftRank != rightRank) return leftRank > rightRank;
            if (left.category != right.category) return CategoryIndex(left.category) < CategoryIndex(right.category);
            return left.objectText.compare(right.objectText, Qt::CaseInsensitive) < 0;
        });
    }

    HealthCheckReport RunHealthChecks(const HealthCheckRequest& request, const ks::ui::AsyncOperationToken& token)
    {
        // 体检期间把当前线程池线程降为“低于正常”，不和用户前台操作抢 CPU；结束时恢复原优先级。
        struct ThreadPriorityGuard
        {
            HANDLE thread = ::GetCurrentThread();                     // thread：当前线程伪句柄。
            int previous = ::GetThreadPriority(::GetCurrentThread()); // previous：进入前的优先级。

            ThreadPriorityGuard()
            {
                ::SetThreadPriority(thread, THREAD_PRIORITY_BELOW_NORMAL);
            }

            ~ThreadPriorityGuard()
            {
                if (previous != THREAD_PRIORITY_ERROR_RETURN)
                {
                    ::SetThreadPriority(thread, previous);
                }
            }
        };
        const ThreadPriorityGuard priorityGuard;

        // 计时覆盖整次体检；类别初始状态先全部设为“未检查”，再由各检查覆盖。
        HealthCheckReport report;
        QElapsedTimer timer;
        timer.start();
        for (int index = 0; index < kHealthCategoryCount; ++index)
        {
            report.categories[index].category = static_cast<HealthCategory>(index);
        }
        // 每次体检都静默探测一次驱动、读取一次提权状态，首页横幅据此说明（不弹任何驱动提示）。
        report.driverAvailable = ProbeDriverAvailableSilently();
        report.elevated = ks::ui::isCurrentProcessElevated();
        if (request.runLight)
        {
            RunLightHealthChecks(report, token);
        }
        if (request.runDeep && !report.canceled)
        {
            RunDeepHealthChecks(report, request.sessionBootId, token);
        }
        SortHealthFindings(report.findings);
        report.elapsedMs = timer.elapsed();
        report.finishedAt = QDateTime::currentDateTime();
        return report;
    }
}
