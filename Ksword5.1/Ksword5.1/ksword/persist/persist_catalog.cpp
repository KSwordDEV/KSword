// ============================================================
// ksword/persist/persist_catalog.cpp
// 命名空间：ks::persist
// 作用：
// - Catalog() / FindEntry() 的实现：把两部分静态条目合成一张按类别排序的只读表；
// - 主程序自己的条目：QSettings 设置键、配置文件、停靠布局、日志、缓存、崩溃转储、临时文件；
// - 注册表业务记录、证书、服务、系统设置、驱动、兄弟程序与空父级在 persist_catalog_system.cpp。
// 约定：
// - 只依赖 persist_types.h 与标准库，不调用任何 Win32 API，也不依赖 Qt（回归套件可直接编译本文件）；
// - 位置模板一律以根标记开头并带反斜杠写全；值名、进程名放进分号串，避免被文案抽取当成界面文字；
// - 标题、写入时机、删除后三段文字是 UTF-8 中文源文，界面经 ks::i18n::sourceText 翻译后显示；
// - 字段顺序见 EntryDef：id, category, program, notice, unit, root, pattern, valueNames, removal,
//   defaultHandling, flags, ownerProcesses, ownerKey, titleSource, whenSource, afterSource, validator, defaultReason。
// ============================================================

#include "persist_catalog.h"

#include <algorithm>
#include <iterator>
#include <string_view>
#include <vector>

namespace ks::persist
{
    namespace
    {
        // kMainEntries 作用：主程序条目静态表（49 项）；只读，进程生命周期内地址不变。
        // 调用方式：只由 detail::AppendMainCatalogEntries 整表复制进 Catalog() 的静态表。
        const EntryDef kMainEntries[] =
        {
            // ======== 设置：主程序 QSettings（HKCU\Software\Ksword\Ksword5.1 下的具体子键） ========

            // 功能目录侧栏状态：每次退出都回写，运行中只能登记退出时删除；与停靠布局一起构成首次使用判定。
            {"qs_navigator", Category::Settings, Program::Main, Notice::Silent, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\Ksword\\Ksword5.1\\Navigator", nullptr,
                Removal::DeleteKey, Handling::ExitOnly, flag::FirstRunMarker | flag::RebuiltOnExit, nullptr, nullptr,
                "功能目录侧栏状态", "每次退出 KSword 时保存", "侧栏恢复默认宽度和展开方式", ValidatorId::None},
            // 右侧详情面板状态：DetailLayout 下的 sidePanelClosed / sidePanelCollapsed 两个值，全部选用自适应详情的列表页共用；
            // 旧版写在 DetailLayout/process.list 子键下，新值不存在时只读一次作为初值。只在用户关闭、收起、展开或重新打开面板
            // 且值变化时写入，退出时不回写，救援实例不写。登记第一个宿主时读入并缓存，删除后下次启动才生效。
            {"qs_detail_layout", Category::Settings, Program::Main, Notice::Partial, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\Ksword\\Ksword5.1\\DetailLayout", nullptr,
                Removal::DeleteKey, Handling::Deletable, flag::EffectNextRun, nullptr, nullptr,
                "右侧详情面板状态", "关闭、收起或展开右侧详情时", "右侧详情面板重新出现", ValidatorId::None},
            // 原因与建议说明条开关：VerdictGuidance 下的 stripHidden 一个值，所有列表页共用。点说明条右上角关闭时写 true，
            // 在设置-外观里重新开启时删除该值（可能留下空键）；值未变化不写，救援实例不写。首次使用时读入并缓存，删除后下次启动才生效。
            {"qs_verdict_guidance", Category::Settings, Program::Main, Notice::Partial, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\Ksword\\Ksword5.1\\VerdictGuidance", nullptr,
                Removal::DeleteKey, Handling::Deletable, flag::EffectNextRun, nullptr, nullptr,
                "原因与建议说明条开关", "关闭列表下方的原因与建议，或在设置中切换时", "列表下方重新显示原因与建议", ValidatorId::None},
            // 新手引导进度：Guides 下每个引导一个子键（含将来的无鼠标引导）。
            {"qs_guides", Category::Settings, Program::Main, Notice::Silent, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\Ksword\\Ksword5.1\\Guides", nullptr,
                Removal::DeleteKey, Handling::Deletable, 0, nullptr, nullptr,
                "新手引导进度", "引导走完或跳过时保存", "引导会在下次符合条件时再次出现", ValidatorId::None},
            // 无鼠标模式教程记录：组织名 KSword 与 Ksword 是同一父键（注册表不分大小写）。
            {"qs_mouseless_tutorial", Category::Settings, Program::Main, Notice::Silent, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\KSword\\KeyboardNavigation", nullptr,
                Removal::DeleteKey, Handling::Deletable, 0, nullptr, nullptr,
                "无鼠标模式教程记录", "走完无鼠标教程时保存", "下次开启无鼠标模式时再次显示教程", ValidatorId::None},
            // 确认框“不再弹出”记录：用户勾选后才写入。
            {"qs_safety_confirm", Category::Settings, Program::Main, Notice::OnRequest, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\Ksword\\Ksword5.1\\Safety\\DestructiveActionConfirmations", nullptr,
                Removal::DeleteKey, Handling::Deletable, 0, nullptr, nullptr,
                "“不再确认”记录", "在确认框勾选“不再弹出”时保存", "关掉的确认框恢复弹出", ValidatorId::None},
            // 虚拟化安全开关：本次运行仍使用已载入的值，删除后下次启动才生效。
            {"qs_safety_kvm", Category::Settings, Program::Main, Notice::OnRequest, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\Ksword\\Ksword5.1\\Safety\\Kvm", nullptr,
                Removal::DeleteKey, Handling::Deletable, flag::EffectNextRun, nullptr, nullptr,
                "虚拟化安全开关", "在虚拟化页修改安全开关时保存", "四个开关回到默认关闭", ValidatorId::None},
            // 在线扫描上传同意记录。
            {"qs_privacy_online_scan", Category::Settings, Program::Main, Notice::OnRequest, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\Ksword\\Ksword5.1\\Privacy", nullptr,
                Removal::DeleteKey, Handling::Deletable, 0, nullptr, nullptr,
                "在线扫描上传同意记录", "同意上传文件到在线扫描服务时保存", "下次上传前重新询问", ValidatorId::None},
            // 插件自动更新开关与已接受的许可证指纹。
            {"qs_plugin_marketplace", Category::Settings, Program::Main, Notice::OnRequest, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\Ksword\\Ksword5.1\\PluginMarketplace", nullptr,
                Removal::DeleteKey, Handling::Deletable, 0, nullptr, nullptr,
                "插件自动更新与许可证记录", "修改自动更新或接受插件许可证时保存", "自动更新关闭，更新插件时重新确认许可证",
                ValidatorId::None},
            // 进程列表列布局与自定义视图：两个键汇总成一行；删后空的 ProcessDock 由空父级清理处理。
            {"qs_process_columns", Category::Settings, Program::Main, Notice::Partial, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\Ksword\\Ksword5.1\\ProcessDock\\ColumnLayout;"
                L"HKCU\\Software\\Ksword\\Ksword5.1\\ProcessDock\\CustomViews", nullptr,
                Removal::DeleteKey, Handling::Deletable, 0, nullptr, nullptr,
                "进程列表列布局与自定义视图", "调整进程列表的列或保存视图时", "列布局回到预设，自定义视图丢失", ValidatorId::None},
            // 进程列表 GPU 加速开关。
            {"qs_process_gpu", Category::Settings, Program::Main, Notice::OnRequest, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\Ksword\\Ksword5.1\\ProcessList", nullptr,
                Removal::DeleteKey, Handling::Deletable, 0, nullptr, nullptr,
                "进程列表 GPU 加速开关", "切换进程列表 GPU 加速时", "回到默认设置", ValidatorId::None},
            // 注册表收藏。
            {"qs_registry_favorites", Category::Settings, Program::Main, Notice::OnRequest, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\Ksword\\Ksword5.1\\RegistryWorkbench", nullptr,
                Removal::DeleteKey, Handling::Deletable, 0, nullptr, nullptr,
                "注册表收藏", "收藏注册表路径时", "收藏的注册表路径丢失", ValidatorId::None},
            // 句柄页筛选设置：打开句柄页即重新写入。
            {"qs_handle_filter", Category::Settings, Program::Main, Notice::Silent, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\Ksword\\Ksword5.1\\HandleDock", nullptr,
                Removal::DeleteKey, Handling::Deletable, flag::RebuiltOnPageOpen, nullptr, nullptr,
                "句柄页筛选设置", "打开句柄页或修改筛选时", "筛选恢复默认", ValidatorId::None},
            // 虚拟化监视点备注。
            {"qs_hvm_watch_labels", Category::Settings, Program::Main, Notice::OnRequest, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\Ksword\\Ksword5.1\\HvmWatchLabels", nullptr,
                Removal::DeleteKey, Handling::Deletable, 0, nullptr, nullptr,
                "虚拟化监视点备注", "给监视点写备注时", "监视点只显示地址", ValidatorId::None},
            // 内存工作台偏好与地址历史：含访问过的地址。
            {"qs_memwb", Category::Settings, Program::Main, Notice::Silent, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\Ksword\\Ksword5.1\\memwb", nullptr,
                Removal::DeleteKey, Handling::Deletable, flag::SensitiveAddresses, nullptr, nullptr,
                "内存工作台偏好与地址历史", "使用内存工作台时随时保存", "界面恢复默认，地址历史清空", ValidatorId::None},
            // Ghidra 目录。
            {"qs_ghidra_dir", Category::Settings, Program::Main, Notice::Partial, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\Ksword\\Ksword5.1\\analysis", nullptr,
                Removal::DeleteKey, Handling::Deletable, 0, nullptr, nullptr,
                "Ghidra 目录", "指定 Ghidra 目录时", "伪代码视图需要重新指定 Ghidra", ValidatorId::None},
            // Qt 文件对话框记忆：所有 Qt 程序共用这一位置，无法确认由 KSword 写入，只看不改。
            {"qt_qtproject_dialogs", Category::Settings, Program::Main, Notice::Silent, UnitKind::RegistryValue, Root::Hkcu,
                L"HKCU\\Software\\QtProject\\OrganizationDefaults\\FileDialog", L"history;lastVisited;viewMode;qtVersion",
                Removal::None, Handling::ViewOnly, flag::SharedOwnership, nullptr, nullptr,
                "文件对话框记忆（Qt 共用）", "关闭打开或保存对话框时由 Qt 写入", "对话框忘记上次的目录", ValidatorId::None},

            // ======== 配置文件：主程序目录与 LocalAppData 下的配置 ========

            // 后台任务间隔与快捷键。
            {"cfg_runtime_controls_ini", Category::ConfigFile, Program::Main, Notice::OnRequest, UnitKind::File, Root::ExeDir,
                L"<exe>\\config\\runtime-controls.ini", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "后台任务间隔与快捷键", "修改任务间隔或快捷键时", "任务间隔和自定义快捷键恢复默认", ValidatorId::None},
            // x64dbg 路径。
            {"cfg_x64dbg_navigation_ini", Category::ConfigFile, Program::Main, Notice::OnRequest, UnitKind::File, Root::ExeDir,
                L"<exe>\\x64dbg-navigation.ini", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "x64dbg 路径", "指定 x64dbg 时", "需要重新指定 x64dbg", ValidatorId::None},
            // 主设置文件：退出时会保存日志窗口位置，只能退出后删除；含在线扫描密钥。
            {"cfg_appearance_json", Category::ConfigFile, Program::Main, Notice::Partial, UnitKind::File, Root::ExeDir,
                L"<exe>\\Style\\appearance_settings.json", nullptr,
                Removal::Recycle, Handling::ExitOnly, flag::SensitiveApiKeys | flag::RebuiltOnExit, nullptr, nullptr,
                "主设置文件", "应用设置时；退出时也会保存日志窗口位置", "全部设置恢复默认，保存的在线扫描密钥丢失",
                ValidatorId::None},
            // ETW 筛选规则。
            {"cfg_etw_filter", Category::ConfigFile, Program::Main, Notice::Partial, UnitKind::File, Root::ExeDir,
                L"<exe>\\config\\etw_filter.cfg", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "ETW 筛选规则", "修改 ETW 筛选时", "筛选规则恢复默认", ValidatorId::None},
            // 流量监控筛选规则。
            {"cfg_wireshark", Category::ConfigFile, Program::Main, Notice::OnRequest, UnitKind::File, Root::ExeDir,
                L"<exe>\\config\\wireshark.cfg", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "流量监控筛选规则", "修改流量筛选时", "筛选规则恢复默认", ValidatorId::None},
            // API 监控筛选规则。
            {"cfg_winapi_filter", Category::ConfigFile, Program::Main, Notice::Partial, UnitKind::File, Root::ExeDir,
                L"<exe>\\config\\winapi-filter.cfg", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "API 监控筛选规则", "修改 API 监控筛选时", "筛选规则恢复默认", ValidatorId::None},
            // API 参数解码规则。
            {"cfg_winapi_param", Category::ConfigFile, Program::Main, Notice::OnRequest, UnitKind::File, Root::ExeDir,
                L"<exe>\\config\\winapi-param.cfg", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "API 参数解码规则", "编辑参数解码规则时", "自定义解码规则丢失", ValidatorId::None},
            // 多线程下载（剪贴板捕获）设置。
            {"cfg_multidownload", Category::ConfigFile, Program::Main, Notice::Partial, UnitKind::File, Root::ExeDir,
                L"<exe>\\Style\\network_multidownload_settings.json", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "多线程下载设置", "修改剪贴板捕获设置时", "捕获开关和后缀恢复默认", ValidatorId::None},
            // 内存工作台地址簿：主程序目录与 LocalAppData 两处正本，以及读取失败时留下的 .bad 副本，汇总成一行。
            {"cfg_memwb_address_book", Category::ConfigFile, Program::Main, Notice::Partial, UnitKind::FileSet, Root::ExeDir,
                L"<exe>\\Style\\memory_workbench_address_book.txt;"
                L"<exe>\\Style\\memory_workbench_address_book.txt.bad-*;"
                L"%LOCALAPPDATA%\\Ksword\\Ksword5.1\\memory_workbench\\memory_workbench_address_book.txt;"
                L"%LOCALAPPDATA%\\Ksword\\Ksword5.1\\memory_workbench\\memory_workbench_address_book.txt.bad-*", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "内存工作台地址簿", "保存地址簿条目时；读取失败会留下 .bad 副本", "地址簿条目丢失", ValidatorId::None},
            // API 监控页选项。
            {"cfg_api_monitor_view_ini", Category::ConfigFile, Program::Main, Notice::Partial, UnitKind::File, Root::LocalAppData,
                L"%LOCALAPPDATA%\\Ksword\\Ksword5.1\\api-monitor-view.ini", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "API 监控页选项", "修改 API 监控选项时", "注入方式和内存上限恢复默认", ValidatorId::None},
            // Cheat Engine 插件选项：CE 隔离副本运行时为“先关闭程序”。
            {"cfg_ce_backend_options", Category::ConfigFile, Program::Main, Notice::Partial, UnitKind::File, Root::LocalAppData,
                L"%LOCALAPPDATA%\\KSword\\ce-backend-options.txt", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "Cheat Engine 插件选项", "修改 CE 后端选项时", "选项恢复默认", ValidatorId::CeSessionsInUse},
            // x64dbg 插件选项。
            {"cfg_x96dbg_options", Category::ConfigFile, Program::Main, Notice::Partial, UnitKind::File, Root::ExeDir,
                L"<exe>\\plugin\\x96dbg\\x96dbg-options.ini", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "x64dbg 插件选项", "修改调试策略时", "调试策略恢复默认", ValidatorId::None},

            // ======== 布局 ========

            // 停靠窗口布局：每次退出都回写，只能退出后删除；与侧栏状态一起构成首次使用判定。
            {"layout_ads", Category::Layout, Program::Main, Notice::Silent, UnitKind::File, Root::ExeDir,
                L"<exe>\\config\\ksword_ads_layout.bin", nullptr,
                Removal::Recycle, Handling::ExitOnly, flag::FirstRunMarker | flag::RebuiltOnExit, nullptr, nullptr,
                "停靠窗口布局", "每次退出 KSword 时保存", "页签排列回到默认", ValidatorId::None},

            // ======== 日志 ========

            // 启动追踪日志：exec() 返回后还会追加，只能退出后删除；下次启动重新生成。
            {"log_startup_trace", Category::Log, Program::Main, Notice::Silent, UnitKind::File, Root::Temp,
                L"%TEMP%\\Ksword5.1-startup-trace.log", nullptr,
                Removal::Recycle, Handling::ExitOnly, flag::RebuiltOnStartup | flag::RebuiltOnExit, nullptr, nullptr,
                "启动追踪日志", "每次启动和退出时追加，从不清理", "无功能影响", ValidatorId::None},
            // RXPF 诊断日志。
            {"log_rxpf_diag", Category::Log, Program::Main, Notice::Silent, UnitKind::File, Root::ExeDir,
                L"<exe>\\rxpf_diag.log", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "RXPF 诊断日志", "在 HVCI 绕过页注册或修改页面时追加", "无功能影响", ValidatorId::None},
            // 救援模式日志：文件名里的 PID 仍在运行的那一份从本行排除。
            {"log_sos_rescue", Category::Log, Program::Main, Notice::Silent, UnitKind::FileSet, Root::ExeDir,
                L"<exe>\\logs\\sos-rescue-{PID}.log", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "救援模式日志", "每次进入救援桌面新建一个", "无功能影响", ValidatorId::LivePidItems},
            // ETW 监听归档：每个会话目录一行；目录名末尾 PID 决定本进程在用（退出时删除）或外部在用（先关闭程序）。
            {"log_etw_archive", Category::Log, Program::Main, Notice::Partial, UnitKind::Directory, Root::LocalAppData,
                L"%LOCALAPPDATA%\\Ksword\\Ksword5.1\\etw_archive\\KswordEtw_*", nullptr,
                Removal::Recycle, Handling::Deletable, flag::LargeVolume, nullptr, nullptr,
                "ETW 监听归档", "ETW 监听运行时持续写入", "无法回看这些历史事件", ValidatorId::EtwArchiveOwner},
            // API 监控事件归档：每个会话目录一行；events.jsonl 被占用时只能退出时删除。
            {"log_api_monitor_archive", Category::Log, Program::Main, Notice::Partial, UnitKind::Directory, Root::LocalAppData,
                L"%LOCALAPPDATA%\\Ksword\\Ksword5.1\\api_monitor_archive\\*", nullptr,
                Removal::Recycle, Handling::Deletable, flag::LargeVolume, nullptr, nullptr,
                "API 监控事件归档", "API 监控运行时写入", "无法回看这些历史事件", ValidatorId::ApiMonitorArchiveInUse},
            // 剪贴板保护调用栈日志：由注入目标进程的 API 监控组件写入；PID 仍存活的文件从本行排除。
            {"log_clipboard_stacks", Category::Log, Program::ApiMonitor, Notice::Silent, UnitKind::FileSet, Root::SystemRoot,
                L"%SystemRoot%\\Temp\\KswordApiMon\\clipboard_stacks_{PID}.log", nullptr,
                Removal::Recycle, Handling::Deletable, flag::NeedsAdmin, nullptr, nullptr,
                "剪贴板保护调用栈日志", "剪贴板保护拦截调用时写入", "无法查看这些拦截记录", ValidatorId::LivePidItems},
            // API 监控性能记录：只有开启诊断构建的 API 监控组件在被监控进程里写入，每个进程一份；PID 仍存活的文件从本行排除。
            {"log_api_monitor_profile", Category::Log, Program::ApiMonitor, Notice::Silent, UnitKind::FileSet, Root::SystemRoot,
                L"%SystemRoot%\\Temp\\KswordApiMon\\profile_{PID}.jsonl", nullptr,
                Removal::Recycle, Handling::Deletable, flag::NeedsAdmin, nullptr, nullptr,
                "API 监控性能记录", "只有开启诊断的 API 监控组件在被监控程序里写入", "无功能影响", ValidatorId::LivePidItems},
            // 性能采集记录：只有开启性能采集的构建（正式构建默认关闭）在运行时写入主程序目录，写不进时写临时目录；
            // 用 KSWORD_PERF_TRACE 指定了别的位置时不在此检查。两处汇总成一行。
            {"log_perf_trace", Category::Log, Program::Main, Notice::Silent, UnitKind::File, Root::ExeDir,
                L"<exe>\\ksword_perf_trace.jsonl;%TEMP%\\ksword_perf_trace.jsonl", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "性能采集记录", "只有开启性能采集的构建运行时写入，正式版不写", "无功能影响", ValidatorId::None},

            // ======== 缓存 ========

            // 界面图标缓存：运行中被样式表引用，只能退出后删除；启动时重新生成。
            {"cache_theme_glyphs", Category::Cache, Program::Main, Notice::Silent, UnitKind::Directory, Root::LocalAppData,
                L"%LOCALAPPDATA%\\Ksword\\Ksword5.1\\cache\\theme-control-glyphs", nullptr,
                Removal::Recycle, Handling::ExitOnly, flag::RebuiltOnStartup, nullptr, nullptr,
                "界面图标缓存", "启动或换主题颜色时生成，旧颜色不清理", "无功能影响", ValidatorId::None,
                HandlingReason::CurrentSession},
            // Volatility 3 符号缓存：可能很大，不进退出队列；Volatility 运行时为“先关闭程序”。
            {"cache_volatility_symbols", Category::Cache, Program::Main, Notice::Partial, UnitKind::Directory, Root::LocalAppData,
                L"%LOCALAPPDATA%\\Ksword\\Ksword5.1\\cache\\volatility3", nullptr,
                Removal::Recycle, Handling::Deletable, flag::LargeVolume, nullptr, nullptr,
                "Volatility 3 符号缓存", "用 Volatility 分析内存时下载", "下次分析需要重新下载符号", ValidatorId::VolatilityInUse},
            // 符号缓存：解析内核结构时下载 PDB 的缓存（%LOCALAPPDATA%\KSword\symbols，取不到时用 %TEMP%\KSword-symbols），
            // 以及线程调用栈窗口的符号下载目录 %TEMP%\KswordSymbols；三处汇总成一行。
            // 可能很大，不进退出队列（ID 沿用旧名，保持退出队列与界面行身份稳定）。
            {"cache_legacy_runtime_pdb", Category::Cache, Program::Main, Notice::Silent, UnitKind::Directory, Root::LocalAppData,
                L"%LOCALAPPDATA%\\KSword\\symbols;%TEMP%\\KSword-symbols;%TEMP%\\KswordSymbols", nullptr,
                Removal::Recycle, Handling::Deletable, flag::LargeVolume, nullptr, nullptr,
                "符号缓存", "解析内核结构或线程调用栈时下载", "需要时会重新下载符号", ValidatorId::None},

            // ======== 转储文件 ========

            // 崩溃转储：每个 dmp 一行，可能很大；写入者是主程序与 Launcher 的崩溃处理（KswordARKLight 不写这里）。
            // 转储目录每次启动重建，运行中删掉会让本次崩溃写不出转储：不列入空父级，删除最后一个转储后也保留目录。
            {"dump_crash_dir", Category::Dump, Program::Main, Notice::Partial, UnitKind::File, Root::LocalAppData,
                L"%LOCALAPPDATA%\\KswordARK\\CrashDumps\\*.dmp;%TEMP%\\KswordARK-CrashDumps\\*.dmp", nullptr,
                Removal::Recycle, Handling::Deletable, flag::RebuiltOnStartup | flag::LargeVolume, nullptr, nullptr,
                "崩溃转储", "程序崩溃时生成；文件夹每次启动创建", "崩溃现场丢失", ValidatorId::None},

            // ======== 临时文件 ========

            // 主题检查截图：全部截图汇总成一行。
            {"temp_theme_check_png", Category::Temp, Program::Main, Notice::OnRequest, UnitKind::FileSet, Root::Temp,
                L"%TEMP%\\ksword-theme-check-*.png", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "主题检查截图", "在主题检查页截图时", "无功能影响", ValidatorId::None},
            // 文件属性修改前备份：每个批次目录一行，唯一副本。
            {"temp_metadata_backups", Category::Temp, Program::Main, Notice::Partial, UnitKind::Directory, Root::Temp,
                L"%TEMP%\\KSword\\MetadataBackups\\*", nullptr,
                Removal::Recycle, Handling::Deletable, flag::UniqueData, nullptr, nullptr,
                "文件属性修改前备份", "修改文件属性前自动备份", "无法再手动回滚这些修改", ValidatorId::None},
            // 离线注册表未保存副本：每个工作目录一行，唯一副本；已被加载时删除会报被占用。
            {"temp_offline_hive_retained", Category::Temp, Program::Main, Notice::Partial, UnitKind::Directory, Root::Temp,
                L"%TEMP%\\KSword-Hive-*", nullptr,
                Removal::Recycle, Handling::Deletable, flag::UniqueData, nullptr, nullptr,
                "离线注册表未保存副本", "离线编辑配置单元后未保存时保留", "未保存的修改彻底丢失", ValidatorId::None},
            // 异常退出留下的临时文件：本次运行可能正在使用同名临时项，只能退出后删除（执行时还有别的主程序实例则跳过）。
            // 说明：不列 %TEMP%\Ksword5.1-*（QTemporaryDir 默认名），该模式会同时匹配启动追踪日志，造成重复行。
            // 说明：<exe>\.kswordsetup-staging-* 是安装程序覆盖安装时的暂存目录，安装成功会自己删掉，中途崩溃才会留在主程序目录。
            {"temp_crash_residue", Category::Temp, Program::Main, Notice::Silent, UnitKind::FileSet, Root::Temp,
                L"%TEMP%\\ksword-wmi-*.kswmi;"
                L"%TEMP%\\ksword-process-scan-*;"
                L"%TEMP%\\KSword-decompile-*;"
                L"%TEMP%\\ksword-ce-bridge-*;"
                L"%TEMP%\\ksword-mcp-ioctl-*.bin;"
                L"<exe>\\plugin\\.ksword-plugin-*;"
                L"<exe>\\.kswordsetup-staging-*", nullptr,
                Removal::Recycle, Handling::ExitOnly, flag::LargeVolume, nullptr, nullptr,
                "异常退出留下的临时文件", "正常运行会自动清理，崩溃或强制结束才会留下", "无功能影响", ValidatorId::None,
                HandlingReason::CurrentSession},
            // API 监控会话文件：主程序与 Light 共用的 Windows 临时目录；PID 仍存活的文件从本行排除。
            {"temp_apimon_session_dir", Category::Temp, Program::SharedWithLight, Notice::Silent, UnitKind::FileSet, Root::SystemRoot,
                L"%SystemRoot%\\Temp\\KswordApiMon\\config_{PID}.ini;"
                L"%SystemRoot%\\Temp\\KswordApiMon\\stop_{PID}.flag", nullptr,
                Removal::Recycle, Handling::Deletable, flag::NeedsAdmin, nullptr, nullptr,
                "API 监控会话文件", "开始 API 监控或剪贴板保护时写入", "仍在运行的监控可能无法按预期停止",
                ValidatorId::LivePidItems},
            // 调试器隔离副本：每个会话目录一行，含硬链接；有进程映像位于该目录下时为“先关闭程序”。
            {"temp_debugger_payload_sessions", Category::Temp, Program::Main, Notice::Silent, UnitKind::Directory, Root::LocalAppData,
                L"%LOCALAPPDATA%\\KSword\\sessions\\x-*;%TEMP%\\KSword\\sessions\\*", nullptr,
                Removal::Recycle, Handling::Deletable, flag::MayHaveHardLinks, nullptr, nullptr,
                "调试器隔离副本", "启动 CE 或 x64dbg 插件时创建，退出后通常自动删除", "无功能影响",
                ValidatorId::DebuggerSessionInUse},
            // x64dbg 插件会话数据：每个会话目录一行，唯一副本；插件目录里的 x64dbg 运行时为“先关闭程序”。
            {"temp_x96dbg_sessions", Category::Temp, Program::Main, Notice::Silent, UnitKind::Directory, Root::ExeDir,
                L"<exe>\\plugin\\x96dbg\\sessions\\*", nullptr,
                Removal::Recycle, Handling::Deletable, flag::UniqueData, nullptr, nullptr,
                "x64dbg 插件会话数据", "每次通过插件启动 x64dbg 时", "这些会话里的断点和注释丢失", ValidatorId::X96dbgInUse},
        };

        // BuildCatalog 作用：构造完整清单表。
        // 调用方式：只由 Catalog() 的函数内静态变量初始化时调用一次（C++ 保证线程安全的一次性初始化）。
        // 传入：无。传出：先主程序条目、再系统条目，按 Category 稳定排序后的完整表（按值返回）。
        std::vector<EntryDef> BuildCatalog()
        {
            // entries：输出表；预留 112 项，容纳当前 102 项与少量新增，避免追加时反复扩容。
            std::vector<EntryDef> entries;
            entries.reserve(112);

            // 两部分按源码顺序追加：主程序条目在前，系统与兄弟程序条目在后。
            detail::AppendMainCatalogEntries(&entries);
            detail::AppendSystemCatalogEntries(&entries);

            // 按类别稳定排序：类别顺序即 Category 枚举数值顺序，同类别内保持源码顺序。
            std::stable_sort(entries.begin(), entries.end(),
                [](const EntryDef& left, const EntryDef& right)
                {
                    return static_cast<int>(left.category) < static_cast<int>(right.category);
                });
            return entries;
        }
    }

    // Catalog 作用：返回全部清单定义（按类别分组的默认顺序）。
    // 调用方式：const auto& entries = ks::persist::Catalog(); 任意线程可调用。
    // 传入：无。传出：函数内静态表的只读引用，进程生命周期内有效、内容不变。
    const std::vector<EntryDef>& Catalog()
    {
        // entries：第一次调用时构造，之后每次直接返回同一张表。
        static const std::vector<EntryDef> entries = BuildCatalog();
        return entries;
    }

    // FindEntry 作用：按稳定 ID 查找清单定义。
    // 调用方式：const EntryDef* entry = ks::persist::FindEntry(target.entryId);
    // 传入：id 为清单 ID（区分大小写）。传出：找到时返回指向静态表元素的指针，找不到或 id 为空时返回 nullptr。
    const EntryDef* FindEntry(std::string_view id)
    {
        // 空 ID 不会匹配任何条目，直接返回。
        if (id.empty())
        {
            return nullptr;
        }

        // 线性查找：清单不足百项，逐个比较 ID 即可。
        for (const EntryDef& entry : Catalog())
        {
            if (entry.id != nullptr && std::string_view(entry.id) == id)
            {
                return &entry;
            }
        }
        return nullptr;
    }

    namespace detail
    {
        // AppendMainCatalogEntries 作用：把主程序条目静态表整表追加到输出表末尾。
        // 调用方式：只由 BuildCatalog() 调用；detail::AppendMainCatalogEntries(&entries);
        // 传入：entries 为输出表（为空指针时不做任何事）。传出：无返回值，条目按源码顺序追加。
        void AppendMainCatalogEntries(std::vector<EntryDef>* entries)
        {
            // 输出表为空指针时直接返回，调用约定要求非空。
            if (entries == nullptr)
            {
                return;
            }

            // 整张静态表按源码顺序追加到末尾。
            entries->insert(entries->end(), std::begin(kMainEntries), std::end(kMainEntries));
        }
    }
}
