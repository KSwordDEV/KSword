#include "FeatureCatalog.h"

#include "../Internationalization/LanguageManager.h"

#include <QStringList>

namespace ks::ui
{
    namespace
    {
        // 标签组合的简写，只在本文件的表格里使用，便于一行看清一条目录。
        constexpr unsigned kNone = 0;
        constexpr unsigned kRisk = FeatureHighRisk;
        constexpr unsigned kExp = FeatureExperimental;
        constexpr unsigned kDrv = FeatureNeedsDriver;
    }

    const QVector<FeatureEntry>& FeatureCatalogEntries()
    {
        // 每条：分组 / Dock 键 / 页 id（菜单项为动作 objectName）/ 中文短名 / 搜索别名 / 标签。
        // Dock 键为空的条目是标题栏菜单项，激活时只展开菜单并高亮，不直接执行。
        static const QVector<FeatureEntry> entries{
            // ---- 进程与程序 ----
            {FeatureGroup::Process, "process", "list", "进程列表", "", kNone},
            {FeatureGroup::Process, "process", "threads", "线程列表", "", kNone},
            {FeatureGroup::Process, "process", "deep_detection", "深度隐藏进程检测", "隐藏进程|rootkit", kNone},
            {FeatureGroup::Process, "process", "cross_view", "Process Cross-View", "交叉视图", kDrv},
            {FeatureGroup::Process, "process", "create", "创建进程", "", kNone},
            {FeatureGroup::Process, "handle", "handle.table", "句柄", "", kNone},
            {FeatureGroup::Process, "window", "window.list", "窗口列表", "", kNone},
            // 窗口定时器、热键与钩子：窗口 Dock 的高频页，直接给入口。
            {FeatureGroup::Process, "window", "window.timers", "窗口定时器", "计时器|SetTimer", kDrv},
            {FeatureGroup::Process, "window", "window.hotkeys", "热键/钩子", "快捷键冲突|热键占用|消息钩子", kNone},
            {FeatureGroup::Process, "memory", "process_module", "进程与模块", "", kNone},
            {FeatureGroup::Process, "memory", "regions", "内存区域", "内存布局|内存页|VirtualQuery", kNone},
            // ---- 启动与服务 ----
            {FeatureGroup::Startup, "startup", "startup.tab.overview", "启动项", "自启动|autorun", kNone},
            {FeatureGroup::Startup, "startup", "startup.tab.tasks", "计划任务", "", kNone},
            {FeatureGroup::Startup, "startup", "startup.tab.image_hijack", "映像劫持", "IFEO", kNone},
            {FeatureGroup::Startup, "startup", "startup.tab.wmi", "WMI", "", kNone},
            {FeatureGroup::Startup, "startup", "startup.tab.hidden", "隐藏项", "", kNone},
            {FeatureGroup::Startup, "service", "", "服务", "", kNone},
            {FeatureGroup::Startup, "driver", "services", "驱动服务", "", kNone},
            // ---- 内核与驱动 ----
            {FeatureGroup::KernelDriver, "driver", "kernel_modules", "内核模块", "", kNone},
            {FeatureGroup::KernelDriver, "driver", "integrity", "驱动完整性", "", kDrv},
            {FeatureGroup::KernelDriver, "driver", "unloaded", "已卸载驱动", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "audit.callbacks", "回调遍历", "callback", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "audit.intercept", "驱动回调", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "audit.inline", "Inline Hook", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "audit.iat", "IAT/EAT", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "io.ssdt", "SSDT", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "io.shadow", "ShadowSSDT", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "io.idt", "IDT", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "timers", "定时器/DPC", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "cid", "CID表", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "object", "对象命名空间", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "ipc", "IPC", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "audit.unified", "统一审计", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "audit.shadow", "Shadow 比较", "", kDrv},
            // ---- 网络 ----
            {FeatureGroup::Network, "network", "traffic", "流量监控", "", kNone},
            // 页面名是 NIDS，目录里用“入侵检测”这个普通说法，NIDS 留作搜索词。
            {FeatureGroup::Network, "network", "nids", "入侵检测", "NIDS|IDS|网络攻击", kNone},
            {FeatureGroup::Network, "network", "firewall", "防火墙", "", kNone},
            {FeatureGroup::Network, "network", "audit.cross-view", "TCP/UDP Cross-View", "", kDrv},
            {FeatureGroup::Network, "network", "audit.wfp", "WFP", "", kDrv},
            {FeatureGroup::Network, "network", "port-diagnostics", "端口诊断", "", kNone},
            {FeatureGroup::Network, "network", "manual-request", "请求构造", "TCP|UDP|socket|发送数据包", kNone},
            {FeatureGroup::Network, "network", "download", "多线程下载", "下载文件|下载器", kNone},
            {FeatureGroup::Network, "network", "dns", "DNS缓存", "", kNone},
            {FeatureGroup::Network, "network", "hosts-editor", "hosts文件编辑", "", kNone},
            {FeatureGroup::Network, "network", "route", "路由表", "", kNone},
            {FeatureGroup::Network, "network", "arp", "ARP缓存", "", kNone},
            {FeatureGroup::Network, "network", "alive-hosts", "存活主机", "", kNone},
            {FeatureGroup::Network, "network", "https", "HTTPS解析", "", kRisk},
            // ---- 文件、注册表与系统 ----
            {FeatureGroup::FileSystem, "file", "file.tab.manager", "文件管理", "", kNone},
            {FeatureGroup::FileSystem, "file", "file.tab.ntfs_index", "快速文件搜索", "", kNone},
            {FeatureGroup::FileSystem, "file", "file.tab.disk_space", "空间分布", "", kNone},
            {FeatureGroup::FileSystem, "file", "file.tab.recovery", "文件恢复", "", kNone},
            {FeatureGroup::FileSystem, "registry", "registry.editor", "注册表编辑", "", kNone},
            {FeatureGroup::FileSystem, "registry", "registry.optimization", "系统优化", "", kNone},
            {FeatureGroup::FileSystem, "privilege", "privilege.tab.accounts", "账号", "", kNone},
            // 用户组与指定身份启动：权限 Dock 里的一级页，id 带 workbench 前缀。
            {FeatureGroup::FileSystem, "privilege", "privilege.workbench.tab.groups", "用户组", "本地组|Administrators|组成员", kNone},
            {FeatureGroup::FileSystem, "privilege", "privilege.workbench.tab.launch", "指定身份启动", "以管理员运行|以普通用户运行|SYSTEM|TrustedInstaller", kNone},
            {FeatureGroup::FileSystem, "privilege", "privilege.tab.permissions", "权限", "", kNone},
            {FeatureGroup::FileSystem, "hardware", "hardware.tab.overview", "硬件概览", "", kNone},
            {FeatureGroup::FileSystem, "hardware", "hardware.tab.device_manager", "设备管理", "", kNone},
            {FeatureGroup::FileSystem, "misc", "misc.app", "应用控制", "", kNone},
            {FeatureGroup::FileSystem, "misc", "misc.clipboard", "剪贴板保护", "剪切板|剪贴板拦截", kDrv},
            {FeatureGroup::FileSystem, "kernel", "misc.vbs", "VBS/HVCI", "", kDrv},
            {FeatureGroup::FileSystem, "kernel", "misc.integrity", "代码完整性", "", kDrv},
            {FeatureGroup::FileSystem, "misc", "misc.boot", "引导", "BCD", kRisk},
            {FeatureGroup::FileSystem, "misc", "misc.dse", "禁用签名验证", "DSE", kRisk},
            {FeatureGroup::FileSystem, "misc", "misc.disk", "磁盘编辑", "", kRisk},
            // 存储控制器页直接操作控制器硬件，写入可能损坏磁盘数据，标高危；依赖驱动的存储控制器接口。
            {FeatureGroup::FileSystem, "file", "file.tab.storage_controller", "存储控制器", "NVMe|AHCI|磁盘控制器", kRisk | kDrv},
            {FeatureGroup::FileSystem, "misc", "misc.time", "系统变速", "", kRisk | kDrv},
            {FeatureGroup::FileSystem, "hardware", "hardware.tab.hwid", "硬件标识设置", "HWID", kRisk},
            {FeatureGroup::FileSystem, "file", "file.tab.irpbuilder", "IRP 构造", "", kRisk | kDrv},
            {FeatureGroup::FileSystem, "driver", "operations", "驱动操作", "", kRisk},
            // ---- 监控与分析 ----
            {FeatureGroup::Monitor, "monitor", "ark-risk", "ARK 风险中心", "风险", kDrv},
            // 性能监控在硬件 Dock，按用途归到监控组。
            {FeatureGroup::Monitor, "hardware", "hardware.tab.utilization", "性能监控", "任务管理器|CPU|GPU|占用率", kNone},
            {FeatureGroup::Monitor, "monitor", "process-trace", "进程定向", "", kNone},
            {FeatureGroup::Monitor, "monitor", "kernel-callback", "内核回调", "", kDrv},
            // 直接内核调用页用 ETW 采集系统调用，不依赖驱动。
            {FeatureGroup::Monitor, "monitor", "direct-kernel-call", "直接内核调用", "syscall|系统调用", kNone},
            {FeatureGroup::Monitor, "monitor", "etw", "ETW监控", "", kNone},
            {FeatureGroup::Monitor, "monitor", "wmi", "WMI", "", kNone},
            {FeatureGroup::Monitor, "monitor", "winapi", "WinAPI", "", kNone},
            {FeatureGroup::Monitor, "misc", "misc.scanner", "扫描器", "", kNone},
            {FeatureGroup::Monitor, "misc", "misc.minidump", "转储分析", "dump", kNone},
            {FeatureGroup::Monitor, "memory", "search", "内存搜索", "", kNone},
            {FeatureGroup::Monitor, "memory", "workbench", "内存工作台", "", kNone},
            {FeatureGroup::Monitor, "memory", "system_audit", "系统内存审计", "Pool 标签|Big Pool|内核池|内存泄漏", kNone},
            {FeatureGroup::Monitor, "kernel", "misc.knowledge", "内核知识", "", kNone},
            // ---- 实验室 ----
            {FeatureGroup::Lab, "misc", "misc.hvci", "HVCI 绕过", "", kExp | kRisk | kDrv},
            {FeatureGroup::Lab, "misc", "misc.rxpf", "RXPF 模拟", "", kExp | kRisk | kDrv},
            {FeatureGroup::Lab, "misc", "misc.bugcheck", "蓝屏诊断", "", kExp | kDrv},
            {FeatureGroup::Lab, "misc", "misc.cks", "CKS 管理", "", kExp | kRisk},
            {FeatureGroup::Lab, "misc", "misc.injection", "DWM / Win32k 注入", "", kExp | kRisk},
            {FeatureGroup::Lab, "misc", "misc.render", "渲染基准", "", kExp},
            {FeatureGroup::Lab, "misc", "misc.theme", "主题检查", "", kExp},
            {FeatureGroup::Lab, "hvm", "hvm.control", "虚拟化", "R-1|HVM", kExp | kRisk | kDrv},
            {FeatureGroup::Lab, "memory", "ddma", "DDMA", "", kExp | kRisk},
            {FeatureGroup::Lab, "memory", "memory_debug", "内存调试", "", kExp | kDrv},
            {FeatureGroup::Lab, "", "ksMenuKernelHookWizardAction", "内核 Hook 向导", "", kExp | kRisk | kDrv},
            // ---- 工具与设置（标题栏菜单项）----
            {FeatureGroup::Tools, "", "ksMenuSettingsAction", "设置", "", kNone},
            {FeatureGroup::Tools, "", "ksMenuPluginManagerAction", "插件管理", "", kNone},
            {FeatureGroup::Tools, "", "ksMenuShortcutManagerAction", "快捷键管理", "", kNone},
            {FeatureGroup::Tools, "", "ksMenuBackgroundTasksAction", "后台任务", "", kNone},
            {FeatureGroup::Tools, "", "ksMenuRescueAction", "救援模式", "SOS", kNone},
            {FeatureGroup::Tools, "", "ksMenuSecureDeskAction", "KSword 安全桌面", "", kNone},
            {FeatureGroup::Tools, "", "ksMenuResetLayoutAction", "重置停靠布局", "", kNone}
        };
        return entries;
    }

    QString FeatureGroupTitle(const FeatureGroup group)
    {
        switch (group)
        {
        case FeatureGroup::Process:
            return ks::i18n::sourceText(QStringLiteral("进程与程序"));
        case FeatureGroup::Startup:
            return ks::i18n::sourceText(QStringLiteral("启动与服务"));
        case FeatureGroup::KernelDriver:
            return ks::i18n::sourceText(QStringLiteral("内核与驱动"));
        case FeatureGroup::Network:
            return ks::i18n::sourceText(QStringLiteral("网络"));
        case FeatureGroup::FileSystem:
            return ks::i18n::sourceText(QStringLiteral("文件、注册表与系统"));
        case FeatureGroup::Monitor:
            return ks::i18n::sourceText(QStringLiteral("监控与分析"));
        case FeatureGroup::Lab:
            return ks::i18n::sourceText(QStringLiteral("实验室"));
        case FeatureGroup::Tools:
            return ks::i18n::sourceText(QStringLiteral("工具与设置"));
        case FeatureGroup::Count:
        default:
            return QString();
        }
    }

    QString FeatureEntryTitle(const FeatureEntry& entry)
    {
        return ks::i18n::sourceText(QString::fromUtf8(entry.title));
    }

    QString FeatureEntryTagText(const FeatureEntry& entry)
    {
        // 标签按“高危 · 实验 · 需驱动”的固定顺序拼接。
        QStringList tags;
        if ((entry.flags & FeatureHighRisk) != 0)
        {
            tags << ks::i18n::sourceText(QStringLiteral("高危"));
        }
        if ((entry.flags & FeatureExperimental) != 0)
        {
            tags << ks::i18n::sourceText(QStringLiteral("实验"));
        }
        if ((entry.flags & FeatureNeedsDriver) != 0)
        {
            tags << ks::i18n::sourceText(QStringLiteral("需驱动"));
        }
        return tags.join(QStringLiteral(" · "));
    }
}
