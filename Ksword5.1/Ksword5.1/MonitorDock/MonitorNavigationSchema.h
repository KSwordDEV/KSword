#pragma once
#include <array>
#include <QString>
#include <QTabWidget>
#include <QIcon>
#include <QVariant>
#include "../Internationalization/LanguageManager.h"

namespace ks::online_scan
{
    // normalizeKernelImagePathForUpload：
    // - 作用：把 \Device\...、\??\...、\SystemRoot\... 等内核写法换算成 Win32 路径；
    // - 实现在 OnlineScan/SandboxUploadActions.cpp，这里只做前置声明，
    //   监控页不必为了一个路径换算函数包含整套上传菜单头文件；
    // - 入参 rawPathText：原始路径文本；
    // - 返回：换算后的路径，无法换算时返回清理后的原文本。
    QString normalizeKernelImagePathForUpload(const QString& rawPathText);
}

namespace ks::monitor
{
    struct MonitorNavigationSpec
    {
        const char* id; const char* parent; const wchar_t* title;
        const char* translationKey; const char* icon; const char* search;
        bool defaultCurrent;
    };
    // 行为分析及其子页的稳定 ID 同时供真实页签、冷目录与外部导航使用。
    inline constexpr char BehaviorAnalysisRootId[] = "monitor.behavior_analysis";
    inline constexpr char BehaviorAnalysisOverviewId[] = "monitor.behavior_analysis.overview";
    inline constexpr char BehaviorAnalysisSamplesId[] = "monitor.behavior_analysis.samples";
    inline constexpr char BehaviorAnalysisRulesId[] = "monitor.behavior_analysis.rules";
    inline constexpr char BehaviorAnalysisBreakpointsId[] = "monitor.behavior_analysis.breakpoints";
    inline constexpr char BehaviorAnalysisDataWatchId[] = "monitor.behavior_analysis.data_watch";
    inline constexpr char BehaviorAnalysisProcessGroupId[] = "monitor.behavior_analysis.process_group";
    inline constexpr char BehaviorAnalysisExecutionGroupId[] = "monitor.behavior_analysis.execution_group";
    inline constexpr char BehaviorAnalysisNetworkTrafficId[] = "monitor.behavior_analysis.network_traffic"; // 同采样流量参数及只读正文入口。
    // 行为分析子页顺序即页签顺序：项目、监控与事件、断点、进程集合、执行组、网络流量、行为规则。
    inline constexpr std::array<MonitorNavigationSpec, 17> MonitorNavigationSpecs{{
        {"process-trace", "", L"进程定向", "monitor.tab.process_trace", ":/Icon/process_main.svg", "process|trace", true},
        {"kernel-callback", "", L"内核回调", "monitor.tab.kernel_callback", ":/Icon/process_threads.svg", "kernelcallback|callback", false},
        {"direct-kernel-call", "", L"直接内核调用", "monitor.tab.direct_kernel_call", ":/Icon/process_threads.svg", "directkernelcall|syscall", false},
        {"winapi", "", L"WinAPI", "monitor.tab.winapi", ":/Icon/process_details.svg", "api", false},
        {"winapi-events", "winapi", L"API 事件", "", "", "events|api", true},
        {"winapi-coverage", "winapi", L"API 覆盖", "", "", "coverage|hooks", false},
        {"wmi", "", L"WMI", "monitor.tab.wmi", "", "subscription|provider", false},
        {"etw", "", L"ETW监控", "monitor.tab.etw", "", "event|trace|provider", false},
        {"ark-risk", "", L"ARK 风险中心", "monitor.tab.ark_risk_center", ":/Icon/process_critical.svg", "risk|ark-risk-center", false},
        {BehaviorAnalysisRootId, "", L"行为分析", "monitor.tab.behavior_analysis", ":/Icon/process_details.svg",
            "behavioranalysis|behavior|behaviour|analysis|trace|offline", false},
        {BehaviorAnalysisSamplesId, BehaviorAnalysisRootId, L"项目", "monitor.tab.behavior_analysis.samples", "", "project|sample|archive", true},
        {BehaviorAnalysisOverviewId, BehaviorAnalysisRootId, L"监控与事件", "monitor.tab.behavior_analysis.overview", "", "overview|events|evidence|monitor|start|scan|etw|api", false},
        {BehaviorAnalysisBreakpointsId, BehaviorAnalysisRootId, L"断点", "monitor.tab.behavior_analysis.breakpoints", "", "breakpoint|debug|watch|data|write", false},
        {BehaviorAnalysisProcessGroupId, BehaviorAnalysisRootId, L"进程集合", "monitor.tab.behavior_analysis.process_group", "", "processgroup|group|suspend|resume", false},
        {BehaviorAnalysisExecutionGroupId, BehaviorAnalysisRootId, L"执行组", "monitor.tab.behavior_analysis.execution_group", "", "executiongroup|execution|group", false},
        {BehaviorAnalysisNetworkTrafficId, BehaviorAnalysisRootId, L"网络流量", "monitor.tab.behavior_analysis.network_traffic", "", "network|traffic|packet", false},
        {BehaviorAnalysisRulesId, BehaviorAnalysisRootId, L"行为规则", "monitor.tab.behavior_analysis.rules", "", "rule|editor|replay", false}
    }};
    inline const MonitorNavigationSpec* FindMonitorNavigationSpec(const QString& id)
    {
        for (const auto& spec : MonitorNavigationSpecs)
            if (id == QString::fromLatin1(spec.id)) return &spec;
        return nullptr;
    }
    inline QString MonitorNavigationTitle(const MonitorNavigationSpec& spec)
    {
        const QString title = QString::fromWCharArray(spec.title);
        return *spec.translationKey
            ? ks::i18n::LanguageManager::instance().text(QString::fromLatin1(spec.translationKey), title)
            : ks::i18n::sourceText(title);
    }
    inline int AddMonitorNavigationTab(QTabWidget* tabs, QWidget* page, const QString& id)
    {
        const auto* spec = FindMonitorNavigationSpec(id);
        if (!tabs || !page || !spec) return -1;
        page->setProperty("ksword_monitor_navigation_id", id);
        const int index = *spec->icon
            ? tabs->addTab(page, QIcon(QString::fromLatin1(spec->icon)), MonitorNavigationTitle(*spec))
            : tabs->addTab(page, MonitorNavigationTitle(*spec));
        if (*spec->translationKey)
            ks::i18n::LanguageManager::instance().bindTab(tabs, page,
                QString::fromLatin1(spec->translationKey), QString::fromWCharArray(spec->title));
        return index;
    }

    // ResultJumpIsDrivePath：
    // - 作用：判断文本是否以“盘符:\”或“盘符:/”开头；
    // - 调用方式：ResultJumpFilePath 内部在换算前后各用一次；
    // - 入参 pathText：待判断的路径文本；
    // - 返回：只认 ASCII 字母盘符，是则返回 true。
    inline bool ResultJumpIsDrivePath(const QString& pathText)
    {
        // 至少要有“C:\”三个字符，才可能是带盘符的完整路径。
        if (pathText.size() < 3)
        {
            return false;
        }

        // driveLetter：第一个字符转成小写，只接受 a-z 范围的盘符。
        const QChar driveLetter = pathText.at(0).toLower();
        // letterOk：首字符是否为 ASCII 盘符；separatorOk：冒号后是否紧跟路径分隔符。
        const bool letterOk = driveLetter >= QLatin1Char('a') && driveLetter <= QLatin1Char('z');
        const bool separatorOk = pathText.at(2) == QLatin1Char('\\') || pathText.at(2) == QLatin1Char('/');
        return letterOk && pathText.at(1) == QLatin1Char(':') && separatorOk;
    }

    // ResultJumpIsUncPath：
    // - 作用：判断文本是否为 \\服务器\共享 形式的网络路径；
    // - 调用方式：ResultJumpFilePath 内部使用；
    // - 入参 pathText：待判断的路径文本；
    // - 返回：以两个反斜杠开头、且不是 \\.\ 或 \\?\ 设备前缀时返回 true。
    inline bool ResultJumpIsUncPath(const QString& pathText)
    {
        // \\.\ 与 \\?\ 是设备或长路径前缀，不是网络共享。
        if (pathText.startsWith(QStringLiteral("\\\\.\\")) || pathText.startsWith(QStringLiteral("\\\\?\\")))
        {
            return false;
        }
        return pathText.size() > 2 && pathText.startsWith(QStringLiteral("\\\\"));
    }

    // ResultJumpFilePath：
    // - 作用：把监控结果里保存的文件路径换算成文件页能打开的 Win32 路径；
    // - 调用方式：各监控页构建右键菜单时调用，返回空串就把“转到文件”置灰；
    // - 入参 rawPathText：结果里原样保存的路径，可为 \Device\...、\??\...、\SystemRoot\...、
    //   %SystemRoot%\...、盘符路径或网络路径；
    // - 返回：以盘符或 \\服务器 开头的完整路径；句柄值、相对文件名、通配符和占位文字返回空串。
    inline QString ResultJumpFilePath(const QString& rawPathText)
    {
        // trimmedText：去掉首尾空白与外层引号后的原始路径。
        QString trimmedText = rawPathText.trimmed();
        if (trimmedText.size() >= 2
            && trimmedText.startsWith(QLatin1Char('"'))
            && trimmedText.endsWith(QLatin1Char('"')))
        {
            trimmedText = trimmedText.mid(1, trimmedText.size() - 2).trimmed();
        }
        if (trimmedText.isEmpty())
        {
            return QString();
        }

        // kernelForm：是否为内核或长路径写法。只接受带绝对位置的写法；
        // 0x 句柄值、“PID=…”一类占位文字和相对文件名都不算文件路径。
        const bool kernelForm = trimmedText.startsWith(QStringLiteral("\\Device\\"), Qt::CaseInsensitive)
            || trimmedText.startsWith(QStringLiteral("\\??\\"))
            || trimmedText.startsWith(QStringLiteral("\\\\?\\"))
            || trimmedText.startsWith(QStringLiteral("\\SystemRoot\\"), Qt::CaseInsensitive)
            || trimmedText.startsWith(QStringLiteral("%SystemRoot%"), Qt::CaseInsensitive);
        if (!kernelForm && !ResultJumpIsDrivePath(trimmedText) && !ResultJumpIsUncPath(trimmedText))
        {
            return QString();
        }

        // normalizedPath：统一换算后的 Win32 路径；没有盘符映射的设备路径会原样留下，下面会被拒绝。
        const QString normalizedPath = ks::online_scan::normalizeKernelImagePathForUpload(trimmedText);
        if (!ResultJumpIsDrivePath(normalizedPath) && !ResultJumpIsUncPath(normalizedPath))
        {
            return QString();
        }

        // 通配符与非法字符说明这是搜索模式而不是单个文件，例如 FindFirstFile 的 C:\dir\*.dll。
        for (const QChar invalidChar : {QLatin1Char('*'), QLatin1Char('?'), QLatin1Char('<'),
            QLatin1Char('>'), QLatin1Char('|'), QLatin1Char('"')})
        {
            if (normalizedPath.contains(invalidChar))
            {
                return QString();
            }
        }
        return normalizedPath;
    }

    // ResultJumpRegistryKeyPath：
    // - 作用：判断监控结果里的注册表键路径能否交给注册表页定位；
    // - 调用方式：各监控页构建右键菜单时调用，返回空串就把“转到注册表”置灰；
    // - 入参 rawPathText：结果里原样保存的键路径；
    // - 返回：以 \REGISTRY\MACHINE、\REGISTRY\USER 或五个根键（全称或缩写）开头的路径，
    //   并去掉末尾反斜杠；相对路径、句柄值和占位文字返回空串。
    inline QString ResultJumpRegistryKeyPath(const QString& rawPathText)
    {
        // keyPath：去掉首尾空白与末尾反斜杠后的键路径。
        QString keyPath = rawPathText.trimmed();
        while (keyPath.endsWith(QLatin1Char('\\')))
        {
            keyPath.chop(1);
        }
        if (keyPath.isEmpty())
        {
            return QString();
        }

        // 内核写法：注册表页只认识 MACHINE 与 USER 两个挂载点。
        for (const QString& kernelRoot : {QStringLiteral("\\REGISTRY\\MACHINE"), QStringLiteral("\\REGISTRY\\USER")})
        {
            if (keyPath.compare(kernelRoot, Qt::CaseInsensitive) == 0
                || keyPath.startsWith(kernelRoot + QLatin1Char('\\'), Qt::CaseInsensitive))
            {
                return keyPath;
            }
        }

        // rootText：第一个反斜杠之前的根键名，按注册表页支持的全称与缩写逐个比对。
        const QString rootText = keyPath.section(QLatin1Char('\\'), 0, 0);
        for (const QString& knownRoot : {
            QStringLiteral("HKEY_LOCAL_MACHINE"), QStringLiteral("HKLM"),
            QStringLiteral("HKEY_CURRENT_USER"), QStringLiteral("HKCU"),
            QStringLiteral("HKEY_USERS"), QStringLiteral("HKU"),
            QStringLiteral("HKEY_CLASSES_ROOT"), QStringLiteral("HKCR"),
            QStringLiteral("HKEY_CURRENT_CONFIG"), QStringLiteral("HKCC")})
        {
            if (rootText.compare(knownRoot, Qt::CaseInsensitive) == 0)
            {
                return keyPath;
            }
        }
        return QString();
    }
}
