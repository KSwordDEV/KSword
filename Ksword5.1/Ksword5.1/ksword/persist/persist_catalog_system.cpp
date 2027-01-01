// ============================================================
// ksword/persist/persist_catalog_system.cpp
// 命名空间：ks::persist
// 作用：
// - detail::AppendSystemCatalogEntries 的实现：注册表业务记录与备份、系统设置（含构建脚本写的环境变量、虚拟定位）、
//   开机自启、服务、驱动、证书、其它内容、安装程序与 KSword MCP、兄弟程序（Taskbar / HUD / Launcher / KswordARKLight）
//   与空父级条目（53 项）；
// - 主程序自己的设置、配置、布局、日志、缓存、转储、临时文件在 persist_catalog.cpp。
// 约定：
// - 只依赖 persist_types.h 与标准库，不调用任何 Win32 API，也不依赖 Qt；
// - 共享位置（多个程序共用、无法确认由 KSword 写入）只看不改：处理方式为仅查看或原页面处理，删除方法为 None；
// - 系统设置（测试签名、系统代理、防火墙规则、IFEO、开机自启、虚拟定位）交给原页面，此页不改；
//   唯一例外是构建脚本写的 KSWORD_QT_* 环境变量：此页只删这两个值，键与其它环境变量不动；
// - 没有任何条目的位置等于根本身：HKCU\Software\Ksword 等根只在空父级清理里按“确认已空”处理；
// - 字段顺序见 EntryDef（persist_types.h）。
// ============================================================

#include "persist_catalog.h"

#include <iterator>
#include <vector>

namespace ks::persist
{
    namespace
    {
        // kSystemEntries 作用：系统、兄弟程序与空父级条目静态表；只读，进程生命周期内地址不变。
        // 调用方式：只由 detail::AppendSystemCatalogEntries 整表复制进 Catalog() 的静态表。
        const EntryDef kSystemEntries[] =
        {
            // ======== 注册表：业务记录与备份 ========

            // HTTPS 代理恢复记录：恢复记录 Pending=1（代理在用）时交 HTTPS 解析页处理，否则可删除。
            {"reg_https_proxy_recovery", Category::Registry, Program::Main, Notice::Silent, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\KSword\\NetworkDock\\HttpsProxyRecovery", nullptr,
                Removal::DeleteKey, Handling::Deletable, 0, nullptr, "page:network/https",
                "HTTPS 代理恢复记录", "启动 HTTPS 解析时保存原代理设置", "代理开启时删除会导致无法自动还原系统代理",
                ValidatorId::ProxyRecoveryPending},
            // 进程 CPU 亲和性规则：值名为目标进程完整映像路径。
            {"reg_process_affinity", Category::Registry, Program::Main, Notice::OnRequest, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\Ksword\\ProcessAffinity", nullptr,
                Removal::DeleteKey, Handling::Deletable, 0, nullptr, nullptr,
                "进程 CPU 亲和性规则", "在进程详情保存亲和性规则时", "KSword 不再自动设置这些程序的亲和性", ValidatorId::None},
            // 右键菜单清理的协议备份：被删协议注册的唯一副本。
            {"reg_url_binding_backups", Category::Registry, Program::Main, Notice::Partial, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\KSword\\ContextMenuCleaner\\UrlBindingBackups", nullptr,
                Removal::DeleteKey, Handling::Deletable, flag::UniqueData, nullptr, nullptr,
                "右键菜单清理的协议备份", "删除协议绑定前自动备份", "无法再从 KSword 恢复已删的协议绑定", ValidatorId::None},
            // KSecDD 调用计数：易失键，重启自动消失，只显示。
            {"reg_ksecdd_silo_counter", Category::Registry, Program::Main, Notice::Silent, UnitKind::RegistryKey, Root::Hklm,
                L"HKLM\\SOFTWARE\\KswordARK\\VolatileCounters", nullptr,
                Removal::None, Handling::ViewOnly, 0, nullptr, nullptr,
                "KSecDD 调用计数", "使用 KSecDD 加载方式时", "重启后自动消失", ValidatorId::None,
                HandlingReason::VanishesOnRestart},
            // 资源管理器右键里的文件解锁器：四个键汇总成一行（第一段里的 * 是名为 * 的键，不做通配）；
            // 设置开启时交设置页，command 指向的程序已不存在时为残留、可删除。
            {"reg_unlocker_shell_menu", Category::Registry, Program::Main, Notice::OnRequest, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\Classes\\*\\shell\\Ksword.FileUnlocker;"
                L"HKCU\\Software\\Classes\\Directory\\shell\\Ksword.FileUnlocker;"
                L"HKCU\\Software\\Classes\\Drive\\shell\\Ksword.FileUnlocker;"
                L"HKCU\\Software\\Classes\\Directory\\Background\\shell\\Ksword.FileUnlocker", nullptr,
                Removal::DeleteKey, Handling::OwnerPage, flag::RebuiltOnStartup, nullptr, "settings",
                "资源管理器右键里的文件解锁器", "在设置中开启后每次启动写入", "资源管理器右键里不再有文件解锁器",
                ValidatorId::UnlockerMenuTarget},
            // 右键菜单测速的临时禁用：被测项位置不固定，从不检查，交 Shell 关联管理页处理。
            {"reg_context_menu_latency_overrides", Category::Registry, Program::Main, Notice::Partial, UnitKind::RegistryValue,
                Root::Hkcu,
                L"HKCU\\Software\\Classes\\*", L"LegacyDisable;",
                Removal::None, Handling::OwnerPage, flag::Undetectable, nullptr, "page:misc/misc.shell",
                "右键菜单测速的临时禁用", "测量右键菜单耗时被中断时才会留下", "对应菜单项恢复可用", ValidatorId::None},
            // 禁用启动项的备份：每个备份 ID 一行（注册表记录与停放目录分别出行）；
            // State 为 0/1 时交启动项页，已还原或源已不存在时为孤儿、可删除；HKLM 与 ProgramData 行按根需要管理员。
            {"reg_startup_manager_backups", Category::Registry, Program::SharedWithLight, Notice::Partial, UnitKind::RegistryKey,
                Root::Hkcu,
                L"HKCU\\Software\\KSword\\StartupManager\\RegistryBackups\\*;"
                L"HKCU\\Software\\KSword\\StartupManager\\StartupFolderBackups\\*;"
                L"HKLM\\SOFTWARE\\KSword\\StartupManager\\RegistryBackups\\*;"
                L"HKLM\\SOFTWARE\\KSword\\StartupManager\\StartupFolderBackups\\*;"
                L"%LOCALAPPDATA%\\KSword\\StartupManager\\Parking\\*;"
                L"%ProgramData%\\KSwordStartupManager\\Parking\\*", nullptr,
                Removal::DeleteKey, Handling::OwnerPage, flag::UniqueData, nullptr, "page:startup/startup.tab.overview",
                "禁用启动项的备份", "在启动项页禁用启动项时", "仍处于禁用状态的启动项会永久丢失",
                ValidatorId::StartupBackupState},
            // 网络限速定义：交 QoS 管理页处理。
            {"reg_qos_templates", Category::Registry, Program::SharedWithLight, Notice::OnRequest, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\KSword\\NetworkPolicies\\QoS", nullptr,
                Removal::None, Handling::OwnerPage, 0, nullptr, "page:network/qos",
                "网络限速定义", "创建限速规则时", "列表不再显示这些限速定义", ValidatorId::None},
            // 右键扩展禁用备份（Light）：唯一副本，只提示在 KswordARKLight 中重新启用。
            {"reg_shell_extension_backup_hklm", Category::Registry, Program::SharedWithLight, Notice::Partial,
                UnitKind::RegistryKey, Root::Hklm,
                L"HKLM\\SOFTWARE\\KswordARKLight\\ShellExtensionBackup", nullptr,
                Removal::None, Handling::ViewOnly, flag::UniqueData | flag::NeedsAdmin, nullptr, nullptr,
                "右键扩展禁用备份（Light）", "在 KswordARKLight 或命令行禁用右键扩展时", "未还原的扩展无法再恢复",
                ValidatorId::None, HandlingReason::LightReenable},

            // ======== 系统设置：一律交原页面，此页不改 ========

            // 测试签名模式：按代码完整性选项判断当前是否开启；无法确认由谁开启，交引导页处理。
            {"sys_bcd_testsigning", Category::SystemSetting, Program::Main, Notice::OnRequest, UnitKind::SystemValue, Root::None,
                L"testsigning;", nullptr,
                Removal::None, Handling::OwnerPage, flag::SharedOwnership, nullptr, "page:misc/misc.boot",
                "测试签名模式", "为加载未签名驱动开启时", "关闭后未正式签名的驱动无法加载", ValidatorId::TestSigningState},
            // 系统代理指向 KSword：只在指向本机且恢复记录未完成时列出，交 HTTPS 解析页还原。
            {"sys_https_system_proxy", Category::SystemSetting, Program::Main, Notice::OnRequest, UnitKind::RegistryValue,
                Root::Hkcu,
                L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                L"ProxyServer;ProxyOverride;ProxyEnable",
                Removal::None, Handling::OwnerPage, 0, nullptr, "page:network/https",
                "系统代理指向 KSword", "HTTPS 解析运行期间；异常退出才会留下", "还原后各程序恢复原来的代理设置",
                ValidatorId::SystemProxyLeftover},
            // KSword 断网规则：按防火墙规则分组汇总成一行，交防火墙页处理。
            {"sys_firewall_block_rules", Category::SystemSetting, Program::SharedWithLight, Notice::OnRequest,
                UnitKind::FirewallRule, Root::None,
                L"KSword Network Controls;", nullptr,
                Removal::None, Handling::OwnerPage, flag::NeedsAdmin, nullptr, "page:network/firewall",
                "KSword 断网规则", "在 KSword 中阻止程序联网时", "对应程序恢复联网", ValidatorId::None},
            // 用 KSword 替代任务管理器：只在 Debugger 指向 KSword 时列出；指向的程序已不存在时只删该值。
            {"sys_taskmgr_ifeo", Category::SystemSetting, Program::Main, Notice::OnRequest, UnitKind::RegistryValue, Root::Hklm,
                L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\taskmgr.exe",
                L"Debugger;",
                Removal::DeleteValues, Handling::OwnerPage, flag::NeedsAdmin, nullptr, "settings",
                "用 KSword 替代任务管理器", "在设置中开启替代任务管理器时", "任务管理器入口恢复打开系统自带的任务管理器",
                ValidatorId::IfeoDebuggerTarget},
            // 开机自启：当前用户 Run 键里 KSword 写的三个值；用户在“开机自启”页开启，交给该页处理。
            {"sys_autostart_run_values", Category::SystemSetting, Program::Main, Notice::OnRequest, UnitKind::RegistryValue,
                Root::Hkcu,
                L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", L"KSword Taskbar;KSword;KSword HUD",
                Removal::None, Handling::OwnerPage, 0, nullptr, "autostart",
                "开机自启：Run 键", "在“开机自启”页启用 Run 键方式时", "登录后不再自动启动对应程序", ValidatorId::None},
            // 开机自启：启动文件夹里的三个快捷方式，汇总成一行。
            {"sys_autostart_startup_shortcuts", Category::SystemSetting, Program::Main, Notice::OnRequest, UnitKind::File,
                Root::StartupFolder,
                L"%Startup%\\KSword Taskbar.lnk;%Startup%\\KSword.lnk;%Startup%\\KSword HUD.lnk", nullptr,
                Removal::None, Handling::OwnerPage, 0, nullptr, "autostart",
                "开机自启：启动文件夹快捷方式", "在“开机自启”页启用启动文件夹方式时", "登录后不再自动启动对应程序",
                ValidatorId::None},
            // 开机自启：\KSword 下当前账户的三个登录任务（{SID} 由定位模块替换为当前账户 SID）。
            {"sys_autostart_signin_tasks", Category::SystemSetting, Program::Main, Notice::OnRequest, UnitKind::ScheduledTask,
                Root::TaskScheduler,
                L"\\KSword\\Taskbar-{SID};\\KSword\\Main-{SID};\\KSword\\HUD-{SID}", nullptr,
                Removal::None, Handling::OwnerPage, flag::NeedsAdmin, nullptr, "autostart",
                "开机自启：登录时计划任务", "在“开机自启”页启用计划任务方式并经管理员确认时",
                "登录后不再以管理员身份自动启动对应程序", ValidatorId::None},
            // 撤销任务后留下的空任务文件夹：没有页面负责，此页只显示，提示可在 Windows 任务计划程序中删除。
            {"sys_autostart_task_folder", Category::SystemSetting, Program::Main, Notice::Silent, UnitKind::ScheduledTask,
                Root::TaskScheduler,
                L"\\KSword", nullptr,
                Removal::None, Handling::ViewOnly, flag::NeedsAdmin, nullptr, nullptr,
                "空的开机自启任务文件夹", "第一次启用计划任务方式时创建，撤销任务后仍留着", "无功能影响",
                ValidatorId::TaskFolderEmpty, HandlingReason::TaskSchedulerFolder},
            // 构建环境变量：仓库里的 Setup-QtPaths.ps1 默认把 Qt 路径写进当前用户环境变量（加 -NoUserEnvironment 才不写）。
            // 只登记带 KSWORD_ 前缀的两个变量，删除时只删这两个值，HKCU\Environment 键与其它变量不动；
            // 脚本同时写入的 QTDIR、QtMsBuild 是 Qt 工具通用的变量名，可能本来就是用户或 Qt 安装程序设置的，无法确认归属，此页不删。
            // 说明：主程序、KswordCLI、Launcher、Taskbar、HUD、Light、安装程序、TaskmgrHijack.ps1 与 MCP 服务都不持久写环境变量，
            //       只在本进程或启动的子进程里临时设置（进程退出即消失），所以没有其它环境变量条目。
            {"sys_build_env_vars", Category::SystemSetting, Program::BuildScript, Notice::Partial, UnitKind::RegistryValue,
                Root::Hkcu,
                L"HKCU\\Environment", L"KSWORD_QT_DIR;KSWORD_QT_MSBUILD",
                Removal::DeleteValues, Handling::Deletable, 0, nullptr, nullptr,
                "Qt 构建路径环境变量", "运行 Setup-QtPaths.ps1 配置构建环境时",
                "重新构建 KSword 前需再运行该脚本；脚本同时写入的 QTDIR、QtMsBuild 其他 Qt 工具也会用，此页不删",
                ValidatorId::None},
            // 虚拟定位写入的系统默认位置：lfsvc 的 DefaultLocation 键只放行 SYSTEM 与位置服务，键存在时通常显示“无法读取”；
            // Windows 设置里的“默认位置”也写同一组值，无法确认由 KSword 写入，交虚拟定位页查看与清除（该页可经驱动读取）。
            {"sys_location_default", Category::SystemSetting, Program::Main, Notice::OnRequest, UnitKind::RegistryValue, Root::Hklm,
                L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\lfsvc\\Service\\Configuration\\DefaultLocation",
                L"Latitude;Longitude;Altitude;ErrorRadius;AltitudeAccuracy",
                Removal::None, Handling::OwnerPage, flag::SharedOwnership | flag::NeedsAdmin, nullptr, "page:misc/misc.location",
                "系统默认位置（虚拟定位）", "在虚拟定位页应用坐标时；Windows 设置里的默认位置也写这里",
                "通过 Windows 位置服务取位置的程序不再拿到这个坐标", ValidatorId::None},
            // 关闭 Windows 定位提供程序的策略值：虚拟定位页为避免网络定位覆盖虚拟坐标而写入；组策略也可能设置同一个值，交虚拟定位页处理。
            {"sys_location_provider_policy", Category::SystemSetting, Program::Main, Notice::OnRequest, UnitKind::RegistryValue,
                Root::Hklm,
                L"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LocationAndSensors", L"DisableWindowsLocationProvider;",
                Removal::None, Handling::OwnerPage, flag::SharedOwnership | flag::NeedsAdmin, nullptr, "page:misc/misc.location",
                "关闭 Windows 定位的策略（虚拟定位）", "在虚拟定位页关闭 Windows 自带定位时；组策略也可能设置",
                "Windows 恢复网络定位，可能覆盖虚拟坐标", ValidatorId::None},

            // ======== 服务 ========

            // KswordARK 驱动服务：已停止时可删除（只删已停止的服务）；运行中交标题栏 R0 按钮；存储控制器方式只显示。
            {"svc_kswordark_driver", Category::Service, Program::Main, Notice::Partial, UnitKind::Service, Root::None,
                L"KswordARK;", nullptr,
                Removal::DeleteStoppedService, Handling::Deletable, flag::NeedsAdmin, nullptr, "r0",
                "KswordARK 驱动服务", "启用 R0 时注册；启动失败或异常退出会留下", "驱动功能不可用，下次启用 R0 会重新注册",
                ValidatorId::DriverServiceState},
            // CKS 签名驱动与策略：只看服务是否存在，交 CKS 管理页处理。
            {"svc_cks_ssde", Category::Service, Program::Main, Notice::OnRequest, UnitKind::Service, Root::None,
                L"ssde;", nullptr,
                Removal::None, Handling::OwnerPage, flag::NeedsAdmin, nullptr, "page:misc/misc.cks",
                "CKS 签名驱动与策略", "在 CKS 页部署时", "依赖 CKS 签名的驱动无法加载；删错策略可能影响启动", ValidatorId::None},

            // ======== 驱动写下的内容 ========

            // 驱动启动阶段记录：只删五个值，不删 Parameters 键；驱动运行中交 R0 按钮（下次加载会重写）。
            {"drv_startup_breadcrumb", Category::Registry, Program::Driver, Notice::Silent, UnitKind::RegistryValue, Root::Hklm,
                L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\KswordARK\\Parameters",
                L"LastStartStage;LastStartStatus;LastStartBuild;LastStartOsBuild;LastStartCallbackMask",
                Removal::DeleteValues, Handling::Deletable, flag::NeedsAdmin, nullptr, "r0",
                "驱动启动阶段记录", "每次驱动加载时写入", "驱动启动失败时少一条排查线索", ValidatorId::DriverBreadcrumb},
            // 驱动文件监控实例：服务存在时只显示，服务已不存在时可删除。
            {"drv_minifilter_instances", Category::Registry, Program::Driver, Notice::Silent, UnitKind::RegistryKey, Root::Hklm,
                L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\KswordARK\\Instances", nullptr,
                Removal::DeleteKey, Handling::ViewOnly, flag::NeedsAdmin, nullptr, nullptr,
                "驱动文件监控实例", "每次驱动加载时写入", "服务存在时删除会导致文件监控注册失败", ValidatorId::MinifilterInstances},
            // 蓝屏诊断准备日志：由驱动以 SYSTEM 写入 Windows 临时目录。
            {"drv_bgp_preparation_log", Category::Log, Program::Driver, Notice::Silent, UnitKind::File, Root::SystemRoot,
                L"%SystemRoot%\\Temp\\KswordARK-bgp-preparation.log", nullptr,
                Removal::Recycle, Handling::Deletable, flag::NeedsAdmin, nullptr, nullptr,
                "蓝屏诊断准备日志", "驱动准备蓝屏诊断时写入", "无功能影响", ValidatorId::None},

            // ======== 证书 ========

            // HTTPS 解析根证书（个人存储）：含私钥；代理在用时只能退出时删除。
            {"cert_https_root_personal", Category::Certificate, Program::Main, Notice::Partial, UnitKind::Certificate, Root::None,
                L"CurrentUser\\My\\FriendlyName=Ksword HTTPS Root CA", nullptr,
                Removal::DeleteCertificate, Handling::Deletable, flag::SensitivePrivateKeys, nullptr, nullptr,
                "HTTPS 解析根证书（个人）", "第一次启动 HTTPS 解析时生成", "下次使用会重新生成，之前的信任需要重做",
                ValidatorId::ProxyActiveExitOnly},
            // HTTPS 解析根证书（受信任的根）：删除时 Windows 会再确认一次。
            {"cert_https_root_trusted", Category::Certificate, Program::Main, Notice::OnRequest, UnitKind::Certificate, Root::None,
                L"CurrentUser\\Root\\Subject=CN=Ksword HTTPS Root CA", nullptr,
                Removal::DeleteCertificate, Handling::Deletable, 0, nullptr, nullptr,
                "HTTPS 解析根证书（受信任的根）", "点击“信任根证书”时", "浏览器不再信任 KSword 签发的证书", ValidatorId::None},
            // HTTPS 解析站点证书：每张一行，含私钥；代理在用时只能退出时删除。
            {"cert_https_leaf_store", Category::Certificate, Program::Main, Notice::Silent, UnitKind::Certificate, Root::None,
                L"CurrentUser\\My\\FriendlyName=Ksword HTTPS Leaf *", nullptr,
                Removal::DeleteCertificate, Handling::Deletable, flag::SensitivePrivateKeys, nullptr, nullptr,
                "HTTPS 解析站点证书", "每解析一个站点生成一张", "再次解析这些站点时重新生成", ValidatorId::ProxyActiveExitOnly},
            // HTTPS 解析证书文件夹：含明文私钥，打开网络页即重新创建；代理在用时只能退出时删除。
            {"https_proxy_workspace", Category::Certificate, Program::Main, Notice::Partial, UnitKind::Directory,
                Root::RoamingAppData,
                L"%APPDATA%\\Ksword\\Ksword5.1\\HttpsProxy", nullptr,
                Removal::Recycle, Handling::Deletable, flag::SensitivePrivateKeys | flag::RebuiltOnPageOpen, nullptr, nullptr,
                "HTTPS 解析证书文件夹", "打开网络页时创建，解析时写入证书和私钥", "根证书需要重新生成并重新信任",
                ValidatorId::ProxyActiveExitOnly},
            // 驱动测试签名证书（当前用户）：构建主程序时构建后步骤运行仓库里的 Sign-KswordArkDriverTest.ps1
            // （构建驱动时变体签名失败也会回退到它），每次都把自签名测试证书导入当前用户的受信任根与受信任发布者（每个存储一行）。
            // 私钥以脚本里写明的密码保存在仓库 .cert 文件夹，拿到仓库的人都能签出这台电脑信任的程序；删除受信任根里的副本时 Windows 会再确认一次。
            {"cert_driver_test_signing_user", Category::Certificate, Program::BuildScript, Notice::Partial, UnitKind::Certificate,
                Root::None,
                L"CurrentUser\\Root\\Subject=CN=KswordARK Test Signing Certificate;"
                L"CurrentUser\\TrustedPublisher\\Subject=CN=KswordARK Test Signing Certificate", nullptr,
                Removal::DeleteCertificate, Handling::Deletable, 0, nullptr, nullptr,
                "驱动测试签名证书（当前用户）", "构建 KSword 时由签名脚本导入",
                "用测试证书签名的驱动与程序不再受信任，下次构建会重新导入", ValidatorId::None},
            // 驱动测试签名证书（本机）：以管理员身份构建时，签名脚本把同一张证书导入本机的受信任根与受信任发布者，影响所有账户；
            // 只检查本机 .Default 物理存储，删除需要管理员，从不删私钥（本机副本不带私钥）。
            {"cert_driver_test_signing_machine", Category::Certificate, Program::BuildScript, Notice::Partial, UnitKind::Certificate,
                Root::None,
                L"LocalMachine\\Root\\Subject=CN=KswordARK Test Signing Certificate;"
                L"LocalMachine\\TrustedPublisher\\Subject=CN=KswordARK Test Signing Certificate", nullptr,
                Removal::DeleteCertificate, Handling::Deletable, flag::NeedsAdmin, nullptr, nullptr,
                "驱动测试签名证书（本机）", "以管理员身份构建 KSword 时由签名脚本导入",
                "所有账户都不再信任用测试证书签名的驱动，测试签名模式下这些驱动无法加载", ValidatorId::None},

            // ======== 其他 ========

            // DDMA 暂存文件：每个固定卷根一行（隐藏文件），交 DDMA 页处理。
            {"other_ddma_scratch", Category::Other, Program::Main, Notice::Partial, UnitKind::File, Root::FixedVolumes,
                L"<volumes>\\KSwordDdmaScratch.bin", nullptr,
                Removal::None, Handling::OwnerPage, flag::NeedsAdmin, nullptr, "page:memory/ddma",
                "DDMA 暂存文件（隐藏）", "配置 DDMA 时在卷根目录创建", "会话中删除可能损坏数据", ValidatorId::None},
            // 已安装插件：每个插件目录一行，交插件管理处理；
            // 插件根目录里的下载包、暂存目录与安装锁（.ksword-plugin-*）由附加判定排除，只在“异常退出留下的临时文件”里出现。
            {"other_plugin_dir", Category::Other, Program::Main, Notice::OnRequest, UnitKind::Directory, Root::ExeDir,
                L"<exe>\\plugin\\*", nullptr,
                Removal::None, Handling::OwnerPage, 0, nullptr, "plugins",
                "已安装插件", "安装插件时", "对应插件功能消失", ValidatorId::PluginDirectory},
            // 右键菜单备份：每个文件一行，唯一副本；最新的一份加标记。
            {"other_context_menu_backups", Category::Other, Program::Main, Notice::Partial, UnitKind::File, Root::ExeDir,
                L"<exe>\\ContextMenuBackups\\*.json;"
                L"%LOCALAPPDATA%\\Ksword\\Ksword5.1\\ContextMenuBackups\\*.json", nullptr,
                Removal::Recycle, Handling::Deletable, flag::UniqueData, nullptr, nullptr,
                "右键菜单备份", "清理或测量右键菜单前自动备份", "无法用这些备份恢复右键菜单", ValidatorId::NewestCopy},
            // 注册表修改前备份：每个文件一行，唯一副本。
            {"other_registry_backups", Category::Other, Program::Main, Notice::Partial, UnitKind::File, Root::LocalAppData,
                L"%LOCALAPPDATA%\\Ksword\\Ksword5.1\\registry-backups\\*.ksreg", nullptr,
                Removal::Recycle, Handling::Deletable, flag::UniqueData, nullptr, nullptr,
                "注册表修改前备份", "导入注册表或应用优化前自动备份", "无法回滚之前的注册表修改", ValidatorId::None},
            // 窗口层级功能组件副本：每个哈希目录一行；已被 dwm.exe 载入时重启后删除。
            {"other_dwm_agent_copy", Category::Other, Program::Main, Notice::Silent, UnitKind::Directory, Root::ExeDir,
                L"<exe>\\dwm-agent\\*", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "窗口层级功能组件副本", "第一次调整窗口层级时部署，版本变化再生成一份", "无功能影响；下次使用时重新部署",
                ValidatorId::DwmAgentLoaded},
            // 扫描器修改备份：位于被修改文件旁边，位置不固定，从不检查，只显示。
            {"other_scanner_patch_backups", Category::Other, Program::Main, Notice::OnRequest, UnitKind::File, Root::None,
                L"*.ksword.*.bak;", nullptr,
                Removal::None, Handling::ViewOnly, flag::UniqueData | flag::Undetectable, nullptr, nullptr,
                "扫描器修改备份", "用扫描器修改文件时在原文件旁备份", "无法回滚对这些文件的修改", ValidatorId::None},
            // 遗留的 ETW 会话：每个会话一行；KswordEtw 与本进程 PID 的会话只能退出时删除，其它存活进程的为先关闭程序。
            // KswordARKLight-ETW-<PID>-* 由 KswordARKLight 与 KswordCLI 的 ETW 监控创建，写入程序标为主程序与 Light 共用；
            // KSword-BehaviorAnalysis-Network-* 由 KswordCLI 行为分析的网络采样创建，名称末尾是随机 ID 而不是 PID，
            // 附加判定取不到 PID 时只显示、不停止（无法确认采样是否仍在进行）。
            // 网络审计用的 KswordNetworkAudit 是 WFP 动态会话名，不是 ETW 会话，不列入。
            {"other_etw_session_residue", Category::Other, Program::SharedWithLight, Notice::Silent, UnitKind::EtwSession, Root::None,
                L"KswordEtw;KswordProcessTrace-{PID}-*;KswordDiskMonitorFileIo-{PID}-*;"
                L"KswordDirectKernelCall-{PID}-*;Ksword.ProcessNet.*;KSword.ProcessCpuCore.{PID};KSwordSecureDesk.*;"
                L"KswordARKLight-ETW-{PID}-*;KSword-BehaviorAnalysis-Network-*", nullptr,
                Removal::StopSession, Handling::Deletable, flag::NeedsAdmin, nullptr, nullptr,
                "遗留的 ETW 会话", "监控运行时创建，异常退出才会遗留", "无功能影响", ValidatorId::EtwSessionOwner},
            // 旧数据文件夹：旧版本写入，当前版本不读。
            {"other_legacy_ksword5_dir", Category::Other, Program::Main, Notice::Silent, UnitKind::Directory, Root::LocalAppData,
                L"%LOCALAPPDATA%\\Ksword5", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "旧数据文件夹", "旧版本写入，当前版本不读", "无功能影响", ValidatorId::None},
            // 调试符号文件夹：可能很大，不进退出队列。
            {"other_legacy_debug_symbols", Category::Cache, Program::Main, Notice::Silent, UnitKind::Directory, Root::LocalAppData,
                L"%LOCALAPPDATA%\\Ksword\\DebugSymbols", nullptr,
                Removal::Recycle, Handling::Deletable, flag::LargeVolume, nullptr, nullptr,
                "调试符号文件夹", "下载调试符号时写入", "需要时会重新下载符号", ValidatorId::None},
            // KswordARKLight 释放的驱动文件：只在 Light 与主程序不同目录时列出（同目录时那是发行包原件），只显示。
            {"other_light_extracted_driver", Category::Other, Program::Light, Notice::Partial, UnitKind::File, Root::LightDir,
                L"<light>\\KswordARK.sys", nullptr,
                Removal::None, Handling::ViewOnly, 0, nullptr, nullptr,
                "KswordARKLight 释放的驱动文件", "Light 启用 R0 时释放", "驱动无法再启动；与主程序同目录时主程序也无法加载驱动",
                ValidatorId::LightExtractedDriver, HandlingReason::LightReenable},

            // ======== 安装程序与 KSword MCP ========

            // 安装程序创建的快捷方式：桌面与开始菜单各一个，汇总成一行；只在安装时勾选了对应选项才有。
            // 开始菜单按默认位置（%APPDATA% 下的“开始菜单\程序”）检查；删掉后只清理空的 KswordARK 文件夹，“程序”文件夹是止点。
            {"other_setup_shortcuts", Category::Other, Program::Setup, Notice::OnRequest, UnitKind::File, Root::Desktop,
                L"%Desktop%\\KswordARK.lnk;%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\KswordARK\\KswordARK.lnk", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "安装程序创建的快捷方式", "用安装程序安装并勾选创建快捷方式时", "桌面和开始菜单里不再有 KSword 入口", ValidatorId::None},
            // 安装程序界面图片：每次运行安装程序都释放到临时目录，安装结束后不清理。
            // 说明：提权续装用的状态文件（%TEMP%\ksw*.tmp）名称太泛，按名称无法确认归属，不列入；续装成功时安装程序会自己删掉它。
            {"temp_setup_character_png", Category::Temp, Program::Setup, Notice::Silent, UnitKind::File, Root::Temp,
                L"%TEMP%\\KswordSetupCharacter.png", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "安装程序界面图片", "每次运行安装程序时释放，之后不清理", "无功能影响", ValidatorId::None},
            // KSword MCP 的 npm 运行环境：npm 包入口在用户主目录 .cache\ksword-mcp 下按版本建独立 Python 环境（可能上百 MB）；
            // 可能很大，不进退出队列；该环境里的 Python 仍在运行（AI 客户端开着）时为“先关闭程序”。
            // 用 KSWORD_MCP_CACHE_DIR 改过位置的不在此检查；AI 客户端配置文件里的 ksword 条目由客户端管理，此页不碰。
            {"cache_mcp_npm_runtime", Category::Cache, Program::Mcp, Notice::Partial, UnitKind::Directory, Root::UserCache,
                L"<usercache>\\ksword-mcp", nullptr,
                Removal::Recycle, Handling::Deletable, flag::LargeVolume, nullptr, nullptr,
                "KSword MCP 运行环境（npm）", "AI 客户端用 npm 方式启动 KSword MCP 时创建", "下次启动 KSword MCP 时重新下载依赖",
                ValidatorId::DebuggerSessionInUse},
            // KSword MCP 源码安装目录：安装指南示例的默认位置；装在别处的不在此检查。
            // 可能很大，不进退出队列；其中的 Python 在运行时为“先关闭程序”。
            {"other_mcp_source_install", Category::Other, Program::Mcp, Notice::OnRequest, UnitKind::Directory, Root::LocalAppData,
                L"%LOCALAPPDATA%\\KSwordMCP", nullptr,
                Removal::Recycle, Handling::Deletable, flag::LargeVolume, nullptr, nullptr,
                "KSword MCP 安装目录", "按安装指南从源码安装 KSword MCP 时", "AI 客户端里的 KSword MCP 无法启动，需要重新安装",
                ValidatorId::DebuggerSessionInUse},

            // ======== 兄弟程序：按发行包布局假定与主程序同目录 ========

            // Taskbar 页面总览外观：Taskbar 退出时回写，同目录 Taskbar 运行中为“先关闭程序”。
            {"cfg_taskbar_page_overview", Category::ConfigFile, Program::Taskbar, Notice::Silent, UnitKind::File, Root::ExeDir,
                L"<exe>\\TaskbarPageOverview.ini", nullptr,
                Removal::Recycle, Handling::Deletable, 0, L"Taskbar.exe;", nullptr,
                "Taskbar 页面总览外观", "调整模糊强度或关闭总览时保存", "模糊强度恢复默认", ValidatorId::None},
            // Taskbar 通知开关：同目录 Taskbar 运行中为“先关闭程序”。
            {"cfg_taskbar_notifications", Category::ConfigFile, Program::Taskbar, Notice::OnRequest, UnitKind::File, Root::ExeDir,
                L"<exe>\\TaskbarNotifications.ini", nullptr,
                Removal::Recycle, Handling::Deletable, 0, L"Taskbar.exe;", nullptr,
                "Taskbar 通知开关", "修改通知开关时", "通知开关恢复默认", ValidatorId::None},
            // Taskbar 形态与浮窗位置：同目录 Taskbar 运行中为“先关闭程序”。
            {"cfg_taskbar_layout_ini", Category::ConfigFile, Program::Taskbar, Notice::Partial, UnitKind::File, Root::ExeDir,
                L"<exe>\\Taskbar.ini", nullptr,
                Removal::Recycle, Handling::Deletable, 0, L"Taskbar.exe;", nullptr,
                "Taskbar 形态与浮窗位置", "从 KSword 启动 Taskbar、切换形态或拖动浮窗时", "Taskbar 回到常驻条，浮窗位置恢复默认",
                ValidatorId::None},
            // HUD 外观：HUD 每次启动重写，HUD 运行中为“先关闭程序”。
            {"cfg_hud_config", Category::ConfigFile, Program::Hud, Notice::Silent, UnitKind::File, Root::ExeDir,
                L"<exe>\\Style\\KswordHudConfig.json", nullptr,
                Removal::Recycle, Handling::Deletable, flag::RebuiltOnStartup, L"KswordHUD.exe;", nullptr,
                "HUD 外观", "HUD 每次启动时写入", "无功能影响", ValidatorId::None},
            // Launcher 兼容性检查记录：Launcher 运行中为“先关闭程序”。
            {"cfg_launcher_marker", Category::ConfigFile, Program::Launcher, Notice::Silent, UnitKind::File, Root::ExeDir,
                L"<exe>\\config\\launcher_check.json", nullptr,
                Removal::Recycle, Handling::Deletable, 0, L"Launcher.exe;", nullptr,
                "Launcher 兼容性检查记录", "Launcher 完成兼容性检查后", "下次启动重新检查，可能再次提示缺少数据", ValidatorId::None},
            // Launcher 兼容性采集包：用户在 Launcher 中生成。
            {"temp_launcher_bundle", Category::Temp, Program::Launcher, Notice::OnRequest, UnitKind::Directory, Root::Temp,
                L"%TEMP%\\KswordCompabilityCheck", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "Launcher 兼容性采集包", "在 Launcher 中生成采集包时", "无功能影响", ValidatorId::None},
            // KswordARKLight 窗口状态：Light 可在任意目录，任意目录的 KswordARKLight.exe 运行中都为“先关闭程序”。
            {"reg_light_workspace", Category::Layout, Program::Light, Notice::Silent, UnitKind::RegistryKey, Root::Hkcu,
                L"HKCU\\Software\\KSwordDEV\\KswordARKLight", nullptr,
                Removal::DeleteKey, Handling::Deletable, 0, L"*\\KswordARKLight.exe", nullptr,
                "KswordARKLight 窗口状态", "每次退出 KswordARKLight 时保存", "窗口位置和当前模块恢复默认", ValidatorId::None},

            // ======== 空父级 ========

            // 空的 KSword 文件夹和注册表键：每个容器一行，只在确认为空时列出（目录行回收站删除，键行删键）。
            // 说明：不列 HKCU\Software\Ksword 根本身，该根下还有唯一副本，只在删除内容后的空父级清理里按“确认已空”处理。
            // 说明：不列 %LOCALAPPDATA%\KswordARK 与其下的 CrashDumps：崩溃处理只在启动时建一次转储目录，
            //       运行中删掉后本次崩溃就写不出转储；两者每次启动都会重建，列出来也没有意义。
            // 后半段（从 ContextMenuCleaner 起）是各条目自己的中间层键与目录：内容被原页面或用户手动删光后留下的空壳，
            // 同样只在确认为空时列出；后半段内子层排在父层之前。子层删掉后，删除流程本身也会向上清理确认已空的父层。
            {"empty_containers", Category::Other, Program::Main, Notice::Silent, UnitKind::Directory, Root::Hkcu,
                L"HKCU\\Software\\Ksword\\Ksword5.1;"
                L"HKCU\\Software\\KSword\\NetworkDock;"
                L"HKCU\\Software\\KSwordDEV;"
                L"HKLM\\SOFTWARE\\KswordARK;"
                L"%LOCALAPPDATA%\\Ksword\\Ksword5.1\\cache;"
                L"%LOCALAPPDATA%\\Ksword\\Ksword5.1;"
                L"%LOCALAPPDATA%\\Ksword;"
                L"%APPDATA%\\Ksword\\Ksword5.1;"
                L"%APPDATA%\\Ksword;"
                L"%TEMP%\\KSword;"
                L"<exe>\\config;"
                L"<exe>\\logs;"
                L"<exe>\\dwm-agent;"
                L"<exe>\\ContextMenuBackups;"
                L"HKCU\\Software\\KSword\\ContextMenuCleaner;"
                L"HKCU\\Software\\KSword\\NetworkPolicies;"
                L"HKCU\\Software\\KSword\\StartupManager\\RegistryBackups;"
                L"HKCU\\Software\\KSword\\StartupManager\\StartupFolderBackups;"
                L"HKCU\\Software\\KSword\\StartupManager;"
                L"HKCU\\Software\\Ksword\\Ksword5.1\\Safety;"
                L"HKCU\\Software\\Ksword\\Ksword5.1\\ProcessDock;"
                L"HKLM\\SOFTWARE\\KSword\\StartupManager\\RegistryBackups;"
                L"HKLM\\SOFTWARE\\KSword\\StartupManager\\StartupFolderBackups;"
                L"HKLM\\SOFTWARE\\KSword\\StartupManager;"
                L"HKLM\\SOFTWARE\\KSword;"
                L"HKLM\\SOFTWARE\\KswordARKLight;"
                L"%LOCALAPPDATA%\\Ksword\\Ksword5.1\\etw_archive;"
                L"%LOCALAPPDATA%\\Ksword\\Ksword5.1\\api_monitor_archive;"
                L"%LOCALAPPDATA%\\Ksword\\Ksword5.1\\registry-backups;"
                L"%LOCALAPPDATA%\\Ksword\\Ksword5.1\\memory_workbench;"
                L"%LOCALAPPDATA%\\Ksword\\Ksword5.1\\ContextMenuBackups;"
                L"%LOCALAPPDATA%\\KSword\\StartupManager\\Parking;"
                L"%LOCALAPPDATA%\\KSword\\StartupManager;"
                L"%LOCALAPPDATA%\\KSword\\sessions;"
                L"%ProgramData%\\KSwordStartupManager\\Parking;"
                L"%ProgramData%\\KSwordStartupManager;"
                L"%TEMP%\\KSword\\sessions;"
                L"%TEMP%\\KSword\\MetadataBackups;"
                L"%SystemRoot%\\Temp\\KswordApiMon;"
                L"<exe>\\plugin\\x96dbg\\sessions;"
                L"%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\KswordARK", nullptr,
                Removal::Recycle, Handling::Deletable, 0, nullptr, nullptr,
                "空的 KSword 文件夹和注册表键", "删除内容后留下，或启动时创建", "无功能影响", ValidatorId::EmptyContainer},
        };
    }

    namespace detail
    {
        // AppendSystemCatalogEntries 作用：把系统、兄弟程序与空父级条目静态表整表追加到输出表末尾。
        // 调用方式：只由 persist_catalog.cpp 的 BuildCatalog() 调用；detail::AppendSystemCatalogEntries(&entries);
        // 传入：entries 为输出表（为空指针时不做任何事）。传出：无返回值，条目按源码顺序追加。
        void AppendSystemCatalogEntries(std::vector<EntryDef>* entries)
        {
            // 输出表为空指针时直接返回，调用约定要求非空。
            if (entries == nullptr)
            {
                return;
            }

            // 整张静态表按源码顺序追加到末尾；Catalog() 随后按类别稳定排序。
            entries->insert(entries->end(), std::begin(kSystemEntries), std::end(kSystemEntries));
        }
    }
}
