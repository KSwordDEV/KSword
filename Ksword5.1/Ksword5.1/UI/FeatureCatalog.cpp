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
        // 每条：分组 / Dock 键 / 页 id（菜单项为动作 objectName）/ 中文短名 / 用途说明 / 搜索别名 / 标签。
        // Dock 键为空的条目是标题栏菜单项，激活时只展开菜单并高亮，不直接执行。
        // 用途说明只写“这页用来做什么”，不超过 40 字，不写实现细节。
        static const QVector<FeatureEntry> entries{
            // ---- 进程与程序 ----
            {FeatureGroup::Process, "process", "list", "进程列表", "查看运行中的程序，可结束、挂起或看详情", "", kNone},
            {FeatureGroup::Process, "process", "threads", "线程列表", "查看全部线程及其所属进程和起始位置", "", kNone},
            {FeatureGroup::Process, "process", "deep_detection", "深度隐藏进程检测", "用多种方法找出被刻意隐藏的进程", "隐藏进程|rootkit", kNone},
            {FeatureGroup::Process, "process", "cross_view", "Process Cross-View", "对比多种进程枚举结果，标出不一致的进程", "交叉视图", kDrv},
            {FeatureGroup::Process, "process", "create", "创建进程", "用指定参数和权限启动新程序", "", kNone},
            {FeatureGroup::Process, "handle", "handle.table", "句柄", "查看进程打开的文件、注册表等对象", "", kNone},
            {FeatureGroup::Process, "window", "window.list", "窗口列表", "列出所有窗口，可置顶、隐藏或标记位置", "", kNone},
            // 窗口定时器、热键与钩子：窗口 Dock 的高频页，直接给入口。
            {FeatureGroup::Process, "window", "window.timers", "窗口定时器", "查看窗口程序设置的定时器和回调函数", "计时器|SetTimer", kDrv},
            {FeatureGroup::Process, "window", "window.hotkeys", "热键/钩子", "查看快捷键被谁占用，以及消息钩子", "快捷键冲突|热键占用|消息钩子", kNone},
            {FeatureGroup::Process, "memory", "process_module", "进程与模块", "选定目标进程，查看它加载的模块", "", kNone},
            {FeatureGroup::Process, "memory", "regions", "内存区域", "查看进程内存的分布、属性和来源", "内存布局|内存页|VirtualQuery", kNone},
            // ---- 启动与服务 ----
            {FeatureGroup::Startup, "startup", "startup.tab.overview", "启动项", "查看开机和登录时自动运行的程序", "自启动|开机启动|开机自启|autorun|autostart", kNone},
            {FeatureGroup::Startup, "startup", "startup.tab.tasks", "计划任务", "查看按时间或条件自动运行的任务", "", kNone},
            {FeatureGroup::Startup, "startup", "startup.tab.image_hijack", "映像劫持", "检查启动程序时被换成其他程序的设置", "IFEO", kNone},
            {FeatureGroup::Startup, "startup", "startup.tab.wmi", "WMI", "查看借助 WMI 事件自动运行的项目", "", kNone},
            {FeatureGroup::Startup, "startup", "startup.tab.hidden", "隐藏项", "找出常规列表里看不到的自启动项", "", kNone},
            {FeatureGroup::Startup, "service", "", "服务", "查看、启动、停止和配置系统服务", "", kNone},
            {FeatureGroup::Startup, "driver", "services", "驱动服务", "查看驱动类服务的状态和启动方式", "", kNone},
            // ---- 内核与驱动 ----
            {FeatureGroup::KernelDriver, "driver", "kernel_modules", "内核模块", "列出已加载的内核驱动及其地址范围", "", kNone},
            {FeatureGroup::KernelDriver, "driver", "integrity", "驱动完整性", "检查已加载驱动的签名和文件是否被改动", "", kDrv},
            {FeatureGroup::KernelDriver, "driver", "unloaded", "已卸载驱动", "查看系统记录的近期卸载驱动", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "audit.callbacks", "回调遍历", "列出驱动登记的系统回调和文件过滤驱动", "callback", kDrv},
            // 驱动回调页里还有“文件监控：Oplock / FSCTL”区域和“进程保护”子页，说明与别名都写出来，便于按这些词搜到。
            {FeatureGroup::KernelDriver, "kernel", "audit.intercept", "驱动回调", "管理拦截规则、处理询问，含 Oplock/FSCTL 文件监控与进程保护", "文件监控|Oplock|FSCTL|进程保护|拦截|回调拦截", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "audit.inline", "Inline Hook", "扫描内核函数开头被改写的跳转", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "audit.iat", "IAT/EAT", "检查内核模块导入、导出表的可疑指向", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "io.ssdt", "SSDT", "查看系统服务表，找出被改写的条目", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "io.shadow", "ShadowSSDT", "查看图形子系统服务表的条目归属", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "io.idt", "IDT", "查看各处理器的中断表和处理函数", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "timers", "定时器/DPC", "按处理器列出内核定时器和关联例程", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "cid", "CID表", "汇总进程线程编号表，对比多种枚举结果", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "object", "对象命名空间", "浏览内核对象目录，如设备、事件和端口", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "ipc", "IPC", "查看命名管道、ALPC 等进程通信对象", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "audit.unified", "统一审计", "一键扫描各类内核钩子并按风险汇总", "", kDrv},
            {FeatureGroup::KernelDriver, "kernel", "audit.shadow", "Shadow 比较", "逐条对比服务表当前值与应属模块", "", kDrv},
            // ---- 网络 ----
            {FeatureGroup::Network, "network", "traffic", "流量监控", "实时查看各进程的网络收发与数据包", "", kNone},
            // QoS 管理页用 Windows QoS 策略按程序限制上行带宽、加优先级标记；用户多半搜“限速”找它。
            {FeatureGroup::Network, "network", "qos", "QoS 管理", "按程序限制上行带宽，或给流量加优先级标记", "限速|带宽|限流|网速|DSCP|流量优先级", kNone},
            // 页面名是 NIDS，目录里用“入侵检测”这个普通说法，NIDS 留作搜索词。
            {FeatureGroup::Network, "network", "nids", "入侵检测", "按规则检查流量里的可疑攻击行为", "NIDS|IDS|网络攻击", kNone},
            {FeatureGroup::Network, "network", "firewall", "防火墙", "查看防火墙事件，管理放行和拦截规则", "", kNone},
            {FeatureGroup::Network, "network", "audit.cross-view", "TCP/UDP Cross-View", "对比多种连接枚举结果，标出隐藏连接", "", kDrv},
            {FeatureGroup::Network, "network", "audit.wfp", "WFP", "查看网络过滤平台的提供者和过滤器", "", kDrv},
            {FeatureGroup::Network, "network", "port-diagnostics", "端口诊断", "查看端口被谁占用，必要时解除占用", "", kNone},
            {FeatureGroup::Network, "network", "manual-request", "请求构造", "手工构造并发送 TCP、UDP 数据", "TCP|UDP|socket|发送数据包", kNone},
            {FeatureGroup::Network, "network", "download", "多线程下载", "分段并行下载文件", "下载文件|下载器", kNone},
            {FeatureGroup::Network, "network", "dns", "DNS缓存", "查看和清理本机缓存的域名解析", "", kNone},
            {FeatureGroup::Network, "network", "hosts-editor", "hosts文件编辑", "编辑本机域名到地址的固定对应", "", kNone},
            {FeatureGroup::Network, "network", "route", "路由表", "查看本机的网络路由规则", "", kNone},
            {FeatureGroup::Network, "network", "arp", "ARP缓存", "查看局域网地址与网卡地址的对应表", "", kNone},
            {FeatureGroup::Network, "network", "alive-hosts", "存活主机", "扫描局域网内在线的设备", "", kNone},
            {FeatureGroup::Network, "network", "https", "HTTPS解析", "用本地代理解密 HTTPS 流量，需信任根证书", "", kRisk},
            // ---- 文件、注册表与系统 ----
            // 文件解锁、强制删除、重启后删除与哈希计算都在文件管理的右键菜单里，按用户常搜的说法给别名。
            {FeatureGroup::FileSystem, "file", "file.tab.manager", "文件管理", "浏览和管理文件，查看占用与属性", "解锁|文件解锁|强制删除|删不掉|文件占用|重启后删除|哈希|MD5|SHA256", kNone},
            {FeatureGroup::FileSystem, "file", "file.tab.ntfs_index", "快速文件搜索", "读取 NTFS 索引，按文件名快速搜索", "", kNone},
            {FeatureGroup::FileSystem, "file", "file.tab.disk_space", "空间分布", "查看各文件夹占用的磁盘空间", "", kNone},
            {FeatureGroup::FileSystem, "file", "file.tab.recovery", "文件恢复", "扫描并找回 NTFS 磁盘上误删的文件", "", kNone},
            {FeatureGroup::FileSystem, "registry", "registry.editor", "注册表编辑", "浏览和修改注册表键值", "", kNone},
            {FeatureGroup::FileSystem, "registry", "registry.optimization", "系统优化", "按条目调整常用的系统注册表设置", "", kNone},
            // 杂项里的 Shell 关联管理：实际用途是清理右键菜单、打开方式与网址协议关联，按用户说法给别名。
            {FeatureGroup::FileSystem, "misc", "misc.shell", "Shell 关联管理", "查看和清理右键菜单、文件打开方式与网址关联", "右键菜单|清理右键|上下文菜单|打开方式|文件关联|协议关联", kNone},
            {FeatureGroup::FileSystem, "privilege", "privilege.tab.accounts", "账号", "查看本机用户账号和所属组", "", kNone},
            // 用户组与指定身份启动：权限 Dock 里的一级页，id 带 workbench 前缀。
            {FeatureGroup::FileSystem, "privilege", "privilege.workbench.tab.groups", "用户组", "查看本地组的成员，添加或移除成员", "本地组|Administrators|组成员", kNone},
            {FeatureGroup::FileSystem, "privilege", "privilege.workbench.tab.launch", "指定身份启动", "以指定用户或权限启动程序", "以管理员运行|以普通用户运行|SYSTEM|TrustedInstaller", kNone},
            {FeatureGroup::FileSystem, "privilege", "privilege.tab.permissions", "权限", "查看和评估账号、组拥有的系统权限", "", kNone},
            {FeatureGroup::FileSystem, "hardware", "hardware.tab.overview", "硬件概览", "查看处理器、内存、磁盘等硬件信息", "", kNone},
            {FeatureGroup::FileSystem, "hardware", "hardware.tab.device_manager", "设备管理", "查看和管理系统中的硬件设备", "", kNone},
            {FeatureGroup::FileSystem, "misc", "misc.app", "应用控制", "查看 AppLocker、WDAC 等应用控制策略", "", kNone},
            {FeatureGroup::FileSystem, "misc", "misc.clipboard", "剪贴板保护", "按规则拦截程序读取或写入剪贴板", "剪切板|剪贴板拦截", kDrv},
            // 杂项里的虚拟定位、桌面绘制与插件页：页 id 与 MiscDock.cpp 的 kMiscNavigation 一致。
            {FeatureGroup::FileSystem, "misc", "misc.location", "虚拟定位", "把指定坐标设为 Windows 的默认位置，可随时清除", "定位|位置|经纬度|坐标|GPS|模拟定位|虚拟位置", kNone},
            {FeatureGroup::FileSystem, "misc", "misc.drawing", "桌面绘制", "在屏幕上叠加准星、圆环等标记图案", "准星|十字准星|屏幕标记|屏幕叠加|桌面标记", kNone},
            {FeatureGroup::FileSystem, "misc", "misc.plugin", "插件", "显示已安装的页签插件，没有时可打开插件管理", "页签插件|扩展|plugin", kNone},
            {FeatureGroup::FileSystem, "kernel", "misc.vbs", "VBS/HVCI", "查看内存完整性等保护是否真正在运行", "", kDrv},
            {FeatureGroup::FileSystem, "kernel", "misc.integrity", "代码完整性", "比对模块代码与磁盘文件，找出被改写处", "", kDrv},
            {FeatureGroup::FileSystem, "misc", "misc.boot", "引导", "查看和修改系统启动配置（BCD）", "BCD", kRisk},
            {FeatureGroup::FileSystem, "misc", "misc.dse", "禁用签名验证", "关闭驱动签名检查，会降低系统安全性", "DSE", kRisk},
            {FeatureGroup::FileSystem, "misc", "misc.disk", "磁盘编辑", "按扇区查看磁盘，解锁后才可写回", "", kRisk},
            // 存储控制器页直接操作控制器硬件，写入可能损坏磁盘数据，标高危；依赖驱动的存储控制器接口。
            {FeatureGroup::FileSystem, "file", "file.tab.storage_controller", "存储控制器", "直接查看磁盘控制器，写入可能损坏数据", "NVMe|AHCI|磁盘控制器", kRisk | kDrv},
            {FeatureGroup::FileSystem, "misc", "misc.time", "系统变速", "调快或调慢系统时间的流速", "", kRisk | kDrv},
            {FeatureGroup::FileSystem, "hardware", "hardware.tab.hwid", "硬件标识设置", "查看和调整磁盘与网卡的硬件标识", "HWID", kRisk},
            {FeatureGroup::FileSystem, "file", "file.tab.irpbuilder", "IRP 构造", "手工构造请求直接发给驱动，用于调试", "", kRisk | kDrv},
            {FeatureGroup::FileSystem, "driver", "operations", "驱动操作", "加载、卸载或修改驱动服务", "", kRisk},
            // ---- 监控与分析 ----
            {FeatureGroup::Monitor, "monitor", "ark-risk", "ARK 风险中心", "汇总各项内核检查发现的风险", "风险", kDrv},
            // 性能监控在硬件 Dock，按用途归到监控组。
            {FeatureGroup::Monitor, "hardware", "hardware.tab.utilization", "性能监控", "实时查看处理器、内存、磁盘和网络占用", "任务管理器|CPU|GPU|占用率", kNone},
            {FeatureGroup::Monitor, "monitor", "process-trace", "进程定向", "盯住指定进程，记录它的关键行为", "", kNone},
            // 声音来源在杂项 Dock，按用途归到监控组；用户多半问“哪个程序在响”。
            {FeatureGroup::Monitor, "misc", "misc.sound", "声音来源", "查看哪个程序正在发出声音，保留最近发声记录", "声音|音频|哪个程序在响|谁在发声|发声程序", kNone},
            {FeatureGroup::Monitor, "monitor", "kernel-callback", "内核回调", "借助驱动实时记录进程、线程等事件", "", kDrv},
            // 直接内核调用页用 ETW 采集系统调用，不依赖驱动。
            {FeatureGroup::Monitor, "monitor", "direct-kernel-call", "直接内核调用", "找出不经系统接口直接发起的系统调用", "syscall|系统调用", kNone},
            {FeatureGroup::Monitor, "monitor", "etw", "ETW监控", "订阅系统事件追踪，记录进程、文件等活动", "", kNone},
            {FeatureGroup::Monitor, "monitor", "wmi", "WMI", "订阅并查看 WMI 事件", "", kNone},
            {FeatureGroup::Monitor, "monitor", "winapi", "WinAPI", "记录指定进程调用的系统 API", "", kNone},
            // 行为分析七个子页：页 id 与 MonitorNavigationSchema.h 的导航 ID 一致，顺序同页签顺序。
            {FeatureGroup::Monitor, "monitor", "monitor.behavior_analysis.samples", "行为分析项目", "新建或打开分析项目，查看历次监控的采样", "行为分析|采样|ksaproj", kNone},
            {FeatureGroup::Monitor, "monitor", "monitor.behavior_analysis.overview", "监控与事件", "启动或附加程序，记录它的 API、ETW 和网络行为", "行为分析|开始监控|行为监控", kNone},
            {FeatureGroup::Monitor, "monitor", "monitor.behavior_analysis.breakpoints", "行为断点", "在代码位置或内存写入时暂停目标并保存现场", "行为分析|断点|写入监视", kNone},
            {FeatureGroup::Monitor, "monitor", "monitor.behavior_analysis.process_group", "进程集合", "把多个进程编成一组，统一暂停、继续或保存证据", "行为分析|批量暂停", kNone},
            {FeatureGroup::Monitor, "monitor", "monitor.behavior_analysis.execution_group", "执行组", "在多个进程的指定位置同时下断点并统一控制", "行为分析|多进程断点", kNone},
            {FeatureGroup::Monitor, "monitor", "monitor.behavior_analysis.network_traffic", "网络流量", "抓取或回放行为分析目标的网络报文", "行为分析|抓包|报文", kNone},
            {FeatureGroup::Monitor, "monitor", "monitor.behavior_analysis.rules", "行为规则", "管理判定规则，并用规则重新检查已保存的采样", "行为分析|规则回放|规则命中|规则试验|Sigma|YARA|来源规则|恢复默认规则", kNone},
            // 扫描器实际是 PE/ELF/Mach-O/ISO 结构解析、攻击痕迹检查与等长字节编辑三页，不扫进程、没有用户规则。
            {FeatureGroup::Monitor, "misc", "misc.scanner", "扫描器", "解析 PE、ELF 等文件的结构，检查攻击痕迹，按原长度改写字节", "PE|导入表|导出表|节表|区段|ELF|Mach-O|ISO|文件结构|改字节|十六进制|二进制补丁", kNone},
            {FeatureGroup::Monitor, "misc", "misc.minidump", "转储分析", "打开内存转储文件，查看崩溃现场", "dump", kNone},
            {FeatureGroup::Monitor, "memory", "search", "内存搜索", "在进程内存中搜索数值或文本", "", kNone},
            {FeatureGroup::Monitor, "memory", "workbench", "内存工作台", "以十六进制和反汇编方式查看、修改内存", "", kNone},
            {FeatureGroup::Monitor, "memory", "system_audit", "系统内存审计", "查看内核池、大块分配和进程内存占用", "Pool 标签|Big Pool|内核池|内存泄漏", kNone},
            {FeatureGroup::Monitor, "kernel", "misc.knowledge", "内核知识", "查阅内核结构和机制的说明", "", kNone},
            // ---- 实验室 ----
            {FeatureGroup::Lab, "misc", "misc.hvci", "HVCI 绕过", "验证内存完整性保护能否被绕过的实验", "", kExp | kRisk | kDrv},
            {FeatureGroup::Lab, "misc", "misc.rxpf", "RXPF 模拟", "在禁止执行的页面上模拟执行指令的实验", "", kExp | kRisk | kDrv},
            {FeatureGroup::Lab, "misc", "misc.bugcheck", "蓝屏诊断", "记录蓝屏前的现场，帮助查找原因", "", kExp | kDrv},
            {FeatureGroup::Lab, "misc", "misc.cks", "CKS 管理", "让系统信任指定的内核签名证书", "", kExp | kRisk},
            {FeatureGroup::Lab, "misc", "misc.injection", "DWM / Win32k 注入", "向桌面合成或图形子系统注入代码的实验", "", kExp | kRisk},
            {FeatureGroup::Lab, "misc", "misc.render", "渲染基准", "测量界面重绘、拖动和合成的耗时", "", kExp},
            {FeatureGroup::Lab, "misc", "misc.theme", "主题检查", "检查界面在各主题下的文字对比度", "", kExp},
            {FeatureGroup::Lab, "hvm", "hvm.control", "虚拟化", "启用硬件虚拟化，在内核之下观察系统", "R-1|HVM", kExp | kRisk | kDrv},
            {FeatureGroup::Lab, "memory", "ddma", "DDMA", "借助磁盘 DMA 读写物理内存", "", kExp | kRisk},
            {FeatureGroup::Lab, "memory", "memory_debug", "内存调试", "不附加调试器，控制进程运行并查看内存", "", kExp | kDrv},
            {FeatureGroup::Lab, "", "ksMenuKernelHookWizardAction", "内核 Hook 向导", "分步完成内核挂钩实验的准备和清理", "", kExp | kRisk | kDrv},
            // ---- 工具与设置（标题栏菜单项）----
            {FeatureGroup::Tools, "", "ksMenuSettingsAction", "设置", "调整界面、启动和语言等选项", "", kNone},
            {FeatureGroup::Tools, "", "ksMenuPluginManagerAction", "插件管理", "安装、启用或移除插件", "", kNone},
            {FeatureGroup::Tools, "", "ksMenuFeatureTourAction", "新手引导", "重新查看主要入口的简短介绍", "教程|tour", kNone},
            {FeatureGroup::Tools, "", "ksMenuShortcutManagerAction", "快捷键管理", "查看和修改 KSword 的快捷键", "", kNone},
            {FeatureGroup::Tools, "", "ksMenuBackgroundTasksAction", "后台任务", "查看在后台运行的任务，可暂停或停止", "", kNone},
            {FeatureGroup::Tools, "", "ksMenuPersistenceManagerAction", "KSword 留下的内容", "查看 KSword 写在本机的内容，可删除或退出时删除", "持久化|持久化内容管理|清理|残留|痕迹|cleanup|leftover|saved data", kNone},
            {FeatureGroup::Tools, "", "ksMenuRescueAction", "救援模式", "在独立桌面启动管理员实例，界面卡住时使用", "SOS", kNone},
            {FeatureGroup::Tools, "", "ksMenuSecureDeskAction", "KSword 安全桌面", "从系统安全桌面打开 KSword", "", kNone},
            {FeatureGroup::Tools, "", "ksMenuTaskbarAction", "桌面状态条", "在桌面上随时看时间、CPU 占用、网速和通知", "Taskbar|任务栏|顶部状态条", kNone},
            {FeatureGroup::Tools, "", "ksMenuAutostartAction", "KSword 开机自启", "为 Taskbar、KSword 或 HUD 选择开机自启方式", "自启动|开机启动|autostart", kNone},
            {FeatureGroup::Tools, "", "ksMenuResetLayoutAction", "重置停靠布局", "下次启动时恢复默认的页签排列", "", kNone}
        };
        return entries;
    }

    QString FeatureGroupTitle(const FeatureGroup group)
    {
        // 每个分组标题以中文源文登记，按当前语言取 source_translations。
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

    QString FeatureGroupIconPath(const FeatureGroup group)
    {
        // 全部复用 qrc 已登记的单色图标，避免为目录单独新增资源。
        switch (group)
        {
        case FeatureGroup::Process:
            return QStringLiteral(":/Icon/process_main.svg");
        case FeatureGroup::Startup:
            return QStringLiteral(":/Icon/process_start.svg");
        case FeatureGroup::KernelDriver:
            return QStringLiteral(":/Icon/process_uncritical.svg");
        case FeatureGroup::Network:
            return QStringLiteral(":/Icon/rxpf_query_support.svg");
        case FeatureGroup::FileSystem:
            return QStringLiteral(":/Icon/disk_storage.svg");
        case FeatureGroup::Monitor:
            return QStringLiteral(":/Icon/process_performance.svg");
        case FeatureGroup::Lab:
            return QStringLiteral(":/Icon/memwb_mode_immediate.svg");
        case FeatureGroup::Tools:
            return QStringLiteral(":/Icon/disk_tools.svg");
        case FeatureGroup::Count:
        default:
            return QStringLiteral(":/Icon/process_list.svg");
        }
    }

    QString FeatureEntryTitle(const FeatureEntry& entry)
    {
        // 短名以中文源文登记；英文原名（如 SSDT）在语言包里是恒等词条。
        return ks::i18n::sourceText(QString::fromUtf8(entry.title));
    }

    QString FeatureEntrySummary(const FeatureEntry& entry)
    {
        // 用途说明可为空；为空时侧栏只显示一行短名。
        if (entry.summary == nullptr || entry.summary[0] == '\0')
        {
            return QString();
        }
        return ks::i18n::sourceText(QString::fromUtf8(entry.summary));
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

    QString FeatureCatalogPageKey(const QString& dockKey, const QString& pageId)
    {
        // 斜杠不会出现在 Dock 键里，可安全作为分隔符。
        return dockKey + QLatin1Char('/') + pageId;
    }
}
