#pragma once

// ============================================================
// ksword/persist/persist_types.h
// 命名空间：ks::persist
// 作用：
// - 持久化内容管理器的全部数据类型：清单条目定义、检查请求与结果行、删除目标与回执；
// - 只依赖 Win32 基础类型与标准库，不依赖 Qt，界面层与退出守卫共用同一套类型；
// - 本文件只放类型与极少量 inline 小函数，实现分布在 persist_*.cpp。
// 约定：
// - 文件系统位置一律写完整 Win32 路径（不带 \\?\ 前缀、不带末尾反斜杠）；
// - 注册表位置写成 "HKCU\..." 或 "HKLM\..."，一律按 64 位视图访问；
// - 文字字段（标题、时机、删除后）以 UTF-8 中文源文保存，界面翻译后显示。
// ============================================================

#include <cstdint>
#include <string>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

namespace ks::persist
{
    // Category 作用：条目类别；数值顺序即清单默认分组顺序与类别下拉顺序。
    enum class Category : std::uint8_t
    {
        Settings = 0,   // 设置（QSettings 等注册表设置）
        ConfigFile,     // 配置文件
        Layout,         // 布局
        Log,            // 日志
        Cache,          // 缓存
        Dump,           // 转储文件
        Temp,           // 临时文件
        Registry,       // 注册表（业务记录、备份）
        Certificate,    // 证书
        Service,        // 服务
        SystemSetting,  // 系统设置
        Other,          // 其他
        Count           // 类别总数，只用于遍历，不作为条目类别
    };

    // Program 作用：写入该内容的程序，用于选中说明“写入程序：%1”。
    enum class Program : std::uint8_t
    {
        Main = 0,         // 主程序 Ksword5.1.exe
        SharedWithLight,  // 主程序与 KswordARKLight 共用
        Driver,           // KswordARK 驱动
        Taskbar,          // Taskbar.exe
        Hud,              // KswordHUD.exe
        Launcher,         // Launcher.exe
        Light,            // KswordARKLight.exe
        ApiMonitor,       // 注入目标进程的 API 监控组件
        Setup,            // 安装程序 KswordSetup.exe
        BuildScript,      // 仓库里的构建环境脚本（Setup-QtPaths.ps1）
        Mcp,              // KSword MCP 服务（pip / npm / 源码安装）
        Count             // 程序总数，只用于遍历
    };

    // Notice 作用：KSword 写入前是否告诉过用户；数值即“告知”列排序键。
    enum class Notice : std::uint8_t
    {
        Silent = 0,     // 未告知：没提示就写下
        Partial = 1,    // 部分告知：用户操作触发，但没说会留在本机
        OnRequest = 2   // 已告知：用户主动要求保存或开启
    };

    // UnitKind 作用：删除与检查的单元；决定检查方式、删除方式和确认框里的动作文字。
    enum class UnitKind : std::uint8_t
    {
        File = 0,       // 单个文件
        Directory,      // 整个目录
        FileSet,        // 一组文件或目录，汇总成一行
        RegistryKey,    // 注册表键（连同子键）
        RegistryValue,  // 注册表键下的指定值（不删键本身）
        Service,        // SCM 服务
        Certificate,    // 证书存储里的证书
        EtwSession,     // ETW 会话
        ScheduledTask,  // 任务计划程序里的任务或任务文件夹
        FirewallRule,   // Windows 防火墙规则
        SystemValue     // 系统设置值（例如测试签名），此页只显示
    };

    // Removal 作用：此页删除该条目时使用的方法；None 表示此页从不删除。
    enum class Removal : std::uint8_t
    {
        None = 0,              // 此页不删除（原页面处理、仅查看）
        Recycle,               // 文件与目录移到回收站
        DeleteKey,             // 删除注册表键（RegDeleteTreeW 连同键本身）
        DeleteValues,          // 只删除 valueNames 列出的值
        DeleteStoppedService,  // 只删除已停止的服务，从不停止服务
        DeleteCertificate,     // 按指纹删除证书并删除私钥
        StopSession            // 按名称停止 ETW 会话
    };

    // Handling 作用：行的处理方式（“处理方式”列）；数值即该列排序键。
    enum class Handling : std::uint8_t
    {
        Deletable = 0,   // 可删除：现在就能删，也可登记退出时删除
        ExitOnly,        // 退出时删除：本次运行在用或退出时会重写
        CloseAppFirst,   // 先关闭程序：外部进程在用
        AfterRestart,    // 重启后删除：被系统进程加载
        OwnerPage,       // 原页面处理：由负责的页面还原或删除
        ViewOnly,        // 仅查看：无法确认归属、重启自动消失或无法定位
        NeedsAdmin       // 需管理员：本应可删除，但当前不是管理员
    };

    // RowState 作用：行状态（“状态”列）；数值即该列排序键。
    enum class RowState : std::uint8_t
    {
        Exists = 0,      // 存在
        NotFound,        // 未发现
        InUse,           // 被占用
        Unreadable,      // 无法读取（权限或其它读取错误）
        CannotCheck,     // 无法检查（位置不固定，无法自动定位）
        QueuedForExit,   // 退出时删除（已登记进退出队列）
        IsLink           // 位置是链接（自身或上级是重解析点，拒绝处理）
    };

    // Root 作用：位置模板的根；每个模板以对应的根标记开头（见 persist-interfaces.md 的根标记表）。
    enum class Root : std::uint8_t
    {
        None = 0,        // 无根：服务名、ETW 会话名、证书规格、防火墙分组、系统值名
        ExeDir,          // <exe>：主程序目录
        LocalAppData,    // %LOCALAPPDATA%
        RoamingAppData,  // %APPDATA%
        Temp,            // %TEMP%：当前账户临时目录
        SystemRoot,      // %SystemRoot%：Windows 目录（含 %SystemRoot%\Temp）
        ProgramData,     // %ProgramData%
        StartupFolder,   // %Startup%：当前用户启动文件夹
        FixedVolumes,    // <volumes>：每个固定卷的根目录（例如 C:）
        LightDir,        // <light>：KswordARKLight 所在目录（与主程序不同目录时才有）
        Desktop,         // %Desktop%：当前用户桌面（FOLDERID_Desktop，含重定向）
        UserCache,       // <usercache>：当前用户主目录下的 .cache（KSword MCP 的 npm 运行环境在这里）
        Hkcu,            // HKCU
        Hklm,            // HKLM
        TaskScheduler    // 以 \ 开头的任务计划程序路径
    };

    // HandlingReason 作用：处理方式或状态的原因；界面据此给出悬停说明与“本次不处理”的原因。
    enum class HandlingReason : std::uint8_t
    {
        None = 0,               // 无特别原因（可删除或未发现）
        RebuiltOnExit,          // KSword 退出时会重写，只能退出后删除
        CurrentSession,         // 本进程正在使用（目录名为本进程 PID、文件被本进程占用、KswordEtw）
        ProcessRunning,         // 外部程序正在使用，ScanRow::blockingProcess/blockingPid 给出进程
        SystemProcessLoaded,    // 系统进程（dwm.exe）已载入，注销或重启后才能删除
        OwnerPage,              // 有业务含义，交给负责的页面处理
        DriverRunning,          // 驱动正在运行，先用标题栏 R0 按钮停用
        LightReenable,          // KswordARKLight 的备份，在 Light 中重新启用后自动清理
        SharedOwnership,        // 共享位置，无法确认由 KSword 写入
        VanishesOnRestart,      // 易失内容，重启后自动消失
        ServiceStillExists,     // 驱动服务仍存在，此页不修改
        StorageControllerMode,  // 驱动以存储控制器方式安装，需先在设备管理器卸载
        TaskSchedulerFolder,    // 任务计划程序里的空文件夹，可在 Windows 任务计划程序中删除
        NeedsAdmin,             // 当前不是管理员
        Unreadable,             // 读取失败，ScanRow::errorCode 给出错误码
        NotDetectable,          // 位置不固定，无法自动检查
        LinkRejected            // 位置经过重解析点，此页不跟随链接
    };

    // ValidatorId 作用：条目的附加判定编号；判定规则见 persist-interfaces.md 的判定表。
    // 调用方式：EntryDef::validator 指定，检查时由 ApplyValidator 按编号分派。
    enum class ValidatorId : std::uint8_t
    {
        None = 0,                // 不需要附加判定
        StartupBackupState,      // reg_startup_manager_backups：按备份 State 与源是否存在定处理方式
        ProxyRecoveryPending,    // reg_https_proxy_recovery：Pending=1 时交 HTTPS 解析页
        ProxyActiveExitOnly,     // HTTPS 证书与证书文件夹：代理在运行时只能退出时删除
        SystemProxyLeftover,     // sys_https_system_proxy：只在代理指向本机且恢复记录未完成时列出
        UnlockerMenuTarget,      // reg_unlocker_shell_menu：command 指向的程序不存在时可删除
        IfeoDebuggerTarget,      // sys_taskmgr_ifeo：Debugger 指向 KSword 才列出，程序不存在时可删值
        DriverServiceState,      // svc_kswordark_driver：运行中交 R0 按钮，存储控制器方式仅查看
        DriverBreadcrumb,        // drv_startup_breadcrumb：驱动运行中交 R0 按钮
        MinifilterInstances,     // drv_minifilter_instances：服务存在时仅查看
        TestSigningState,        // sys_bcd_testsigning：按代码完整性选项判断测试签名是否开启
        EtwArchiveOwner,         // log_etw_archive：按目录名末尾 PID 判断归属
        ApiMonitorArchiveInUse,  // log_api_monitor_archive：events.jsonl 被占用时只能退出时删除
        LivePidItems,            // 文件名带 PID 的文件集：PID 仍存活的文件从本行排除
        EtwSessionOwner,         // other_etw_session_residue：按会话名 PID 判断归属
        DwmAgentLoaded,          // other_dwm_agent_copy：被 dwm.exe 载入时重启后删除
        DebuggerSessionInUse,    // temp_debugger_payload_sessions、两个 KSword MCP 目录：有进程映像位于该目录下时先关闭程序
        VolatilityInUse,         // cache_volatility_symbols：Volatility 进程运行时先关闭程序
        CeSessionsInUse,         // cfg_ce_backend_options：CE 隔离副本运行时先关闭程序
        X96dbgInUse,             // temp_x96dbg_sessions：插件目录里的 x64dbg 运行时先关闭程序
        NewestCopy,              // other_context_menu_backups：给最新一份加“最新的一份”标记
        LightExtractedDriver,    // other_light_extracted_driver：只在 Light 与主程序不同目录时列出
        EmptyContainer,          // empty_containers：只在确认为空时列出
        TaskFolderEmpty,         // sys_autostart_task_folder：任务文件夹存在且没有任务时列出
        PluginDirectory,         // other_plugin_dir：插件根目录里 .ksword-plugin-* 开头的下载、暂存、锁文件不算已安装插件
        Count                    // 编号总数，只用于回归测试遍历
    };

    // flag 命名空间：EntryDef::flags 的标志位，可按位或组合。
    namespace flag
    {
        // NeedsAdmin：删除需要管理员；非管理员时可删除/退出时删除/先关闭程序改为“需管理员”。
        inline constexpr std::uint32_t NeedsAdmin = 1u << 0;
        // UniqueData：唯一副本，删除后无法恢复（确认框单独提示）。
        inline constexpr std::uint32_t UniqueData = 1u << 1;
        // SensitiveApiKeys：含在线扫描密钥。
        inline constexpr std::uint32_t SensitiveApiKeys = 1u << 2;
        // SensitivePrivateKeys：含私钥。
        inline constexpr std::uint32_t SensitivePrivateKeys = 1u << 3;
        // SensitiveAddresses：含访问过的地址。
        inline constexpr std::uint32_t SensitiveAddresses = 1u << 4;
        // FirstRunMarker：首次使用判定的一部分（与停靠布局、侧栏状态一起删除时下次按首次使用处理）。
        inline constexpr std::uint32_t FirstRunMarker = 1u << 5;
        // RebuiltOnStartup：下次启动 KSword 会重新生成。
        inline constexpr std::uint32_t RebuiltOnStartup = 1u << 6;
        // RebuiltOnExit：KSword 退出时会重写，运行中只能登记退出时删除。
        inline constexpr std::uint32_t RebuiltOnExit = 1u << 7;
        // RebuiltOnPageOpen：打开对应页面会重新生成。
        inline constexpr std::uint32_t RebuiltOnPageOpen = 1u << 8;
        // EffectNextRun：本次运行仍使用已载入的设置，删除后下次启动才生效。
        inline constexpr std::uint32_t EffectNextRun = 1u << 9;
        // MayHaveHardLinks：大小含硬链接，实际可释放空间可能更小。
        inline constexpr std::uint32_t MayHaveHardLinks = 1u << 10;
        // SharedOwnership：共享位置或无法确认归属，处理方式必须是仅查看或原页面处理。
        inline constexpr std::uint32_t SharedOwnership = 1u << 11;
        // LargeVolume：可能体积很大，不进退出队列（退出时回收站装不下也无法在界面提示）。
        inline constexpr std::uint32_t LargeVolume = 1u << 12;
        // Undetectable：位置不固定，从不检查，行状态恒为“无法检查”。
        inline constexpr std::uint32_t Undetectable = 1u << 13;
        // SensitiveMask：三种敏感内容标志的组合，用于判断“含敏感信息”。
        inline constexpr std::uint32_t SensitiveMask = SensitiveApiKeys | SensitivePrivateKeys | SensitiveAddresses;
    }

    // row_flag 命名空间：ScanRow::rowFlags 的标志位，由本次检查附加。
    namespace row_flag
    {
        // NewestCopy：同一条目多份备份里最新的一份。
        inline constexpr std::uint32_t NewestCopy = 1u << 0;
        // SizeIncomplete：大小统计被取消或部分子项不可读，显示值偏小。
        inline constexpr std::uint32_t SizeIncomplete = 1u << 1;
        // PartlyUnreadable：本行部分子项无法读取，其余子项正常。
        inline constexpr std::uint32_t PartlyUnreadable = 1u << 2;
        // TrustedRootStore：证书位于 CurrentUser\Root，删除时 Windows 会再确认一次。
        inline constexpr std::uint32_t TrustedRootStore = 1u << 3;
    }

    // EntryDef：清单里的一种持久化内容；一个定义在检查时可展开成多个实例行。
    // 调用方式：只在 persist_catalog*.cpp 的静态表里按字段顺序聚合初始化，其它代码只读。
    struct EntryDef
    {
        const char* id = nullptr;                          // id：稳定 ID，与 persist-inventory.json 及补充清单相同；删除前复核用。
        Category category = Category::Other;               // category：类别，决定类别筛选与默认分组。
        Program program = Program::Main;                   // program：写入程序。
        Notice notice = Notice::Silent;                    // notice：告知程度。
        UnitKind unit = UnitKind::File;                    // unit：主删除单元；实际行单元以 ScanRow::unit 为准。
        Root root = Root::None;                            // root：第一个位置模板的根，用于分组与回归核对。
        const wchar_t* pattern = nullptr;                  // pattern：位置模板，分号分隔，每段以根标记开头；也让文案抽取跳过它。
        const wchar_t* valueNames = nullptr;               // valueNames：UnitKind::RegistryValue 时的值名，分号分隔；其它为 nullptr。
        Removal removal = Removal::None;                   // removal：此页删除时用的方法。
        Handling defaultHandling = Handling::ViewOnly;     // defaultHandling：没有附加判定改写时的处理方式。
        std::uint32_t flags = 0;                           // flags：flag 命名空间里的标志位组合。
        const wchar_t* ownerProcesses = nullptr;           // ownerProcesses：会占用本条目的进程映像名，分号分隔；"*\名称" 表示任意目录；nullptr 表示无。
        const char* ownerKey = nullptr;                    // ownerKey：原页面处理时交给宿主的导航键（如 "page:network/https"、"settings"）；nullptr 表示无。
        const char* titleSource = nullptr;                 // titleSource：标题中文源文（UTF-8）。
        const char* whenSource = nullptr;                  // whenSource：写入时机中文源文（UTF-8）。
        const char* afterSource = nullptr;                 // afterSource：删除后影响中文源文（UTF-8）。
        ValidatorId validator = ValidatorId::None;         // validator：附加判定编号；None 表示不需要。
        HandlingReason defaultReason = HandlingReason::None; // defaultReason：清单指定的默认原因；None 时由检查流程按处理方式与标志推断。
    };

    // ScanRequest：一次检查的输入；只含值，worker 线程不接触任何界面对象。
    // 调用方式：界面在 UI 线程填好后按值交给 Scan。
    struct ScanRequest
    {
        std::wstring exeDir;                     // exeDir：主程序目录（不带末尾反斜杠）。
        bool elevated = false;                   // elevated：当前进程是否已提权，决定“需管理员”。
        bool rescue = false;                     // rescue：是否为救援实例（救援实例不允许登记退出时删除）。
        std::uint32_t selfPid = 0;               // selfPid：当前进程 PID，用于识别本进程在用的会话与目录。
        std::vector<std::wstring> exitQueueKeys; // exitQueueKeys：已登记退出时删除的行身份（MakeRowKey 结果）。
        bool measureSizes = true;                // measureSizes：是否统计大小；删除前复核传 false 以免遍历大目录。
    };

    // ScanRow：检查结果里的一行（一个条目实例）。
    struct ScanRow
    {
        std::string entryId;                          // entryId：清单 ID。
        std::wstring instanceKey;                     // instanceKey：实例键；单实例条目为空，多实例为该实例的规范位置。
        const EntryDef* entry = nullptr;              // entry：指向静态清单定义，进程生命周期内有效。
        UnitKind unit = UnitKind::File;               // unit：本行实际单元（混合条目里文件行与注册表行不同）。
        Removal removal = Removal::None;              // removal：本行删除方法（按 unit 与清单定义得出）。
        Root root = Root::None;                       // root：本行位置所属的根。
        std::wstring location;                        // location：显示与复制用的完整位置。
        std::vector<std::wstring> items;              // items：组成本行的具体位置（删除目标）；未发现时为空。
        std::wstring instanceLabel;                   // instanceLabel：名称后缀数据（日期、主机名、卷标），不翻译；空表示不加后缀。
        std::int64_t sizeBytes = -1;                  // sizeBytes：字节数；-1 表示显示“—”。
        std::uint64_t fileCount = 0;                  // fileCount：文件数（目录、文件集）。
        std::uint64_t subkeyCount = 0;                // subkeyCount：子键数（注册表键）。
        std::uint64_t valueCount = 0;                 // valueCount：值数（注册表键或值）。
        RowState state = RowState::NotFound;          // state：行状态。
        Handling handling = Handling::ViewOnly;       // handling：处理方式（清单默认值经占用检查、附加判定、权限改写后）。
        HandlingReason reason = HandlingReason::None; // reason：处理方式或状态的原因。
        std::uint32_t rowFlags = 0;                   // rowFlags：row_flag 命名空间里的标志位组合。
        std::wstring blockingProcess;                 // blockingProcess：占用者映像文件名（先关闭程序时）。
        std::uint32_t blockingPid = 0;                // blockingPid：占用者 PID；0 表示未知。
        std::string ownerKey;                         // ownerKey：原页面导航键（附加判定可改写）；空表示无。
        bool allowExitQueue = false;                  // allowExitQueue：是否允许登记退出时删除（不含救援实例限制）。
        std::uint32_t errorCode = 0;                  // errorCode：无法读取时的 Win32 错误码或 HRESULT。
        std::uint32_t skippedItems = 0;               // skippedItems：被附加判定排除的子项数（例如 PID 仍存活的日志）。
    };

    // ScanResult：一次检查的完整结果。
    struct ScanResult
    {
        std::vector<ScanRow> rows;          // rows：全部行，含未发现与无法检查的行；界面按筛选隐藏。
        std::int64_t sampledAtUnixMs = 0;   // sampledAtUnixMs：检查完成时间（UTC 毫秒），界面显示“检查于 HH:mm:ss”。
        bool elevated = false;              // elevated：检查时是否已提权。
        bool canceled = false;              // canceled：是否中途取消（取消的结果由界面丢弃）。
        std::uint32_t checkedEntries = 0;   // checkedEntries：已检查的清单定义数。
        std::uint32_t totalEntries = 0;     // totalEntries：清单定义总数。
        std::uint32_t unreadableCount = 0;  // unreadableCount：状态为“无法读取”的行数。
    };

    // RemoveTarget：一次删除的目标（对应一行）；删除前按 entryId 重新生成位置集合逐项复核。
    // 调用方式：由 MakeRemoveTarget(row) 生成，交给 Remove 或 ExitQueue::add。
    struct RemoveTarget
    {
        std::string entryId;              // entryId：清单 ID；必须能在 Catalog() 中找到。
        std::wstring instanceKey;         // instanceKey：实例键，与 ScanRow::instanceKey 相同。
        UnitKind unit = UnitKind::File;   // unit：选择时的行单元；复核时必须与重新检查的结果一致。
        std::vector<std::wstring> items;  // items：选择时的具体位置；每项都必须落在重新生成的位置集合里。
        std::wstring location;            // location：显示位置，只用于回执和日志。
    };

    // RemoveOptions：删除时的环境；只含值。
    struct RemoveOptions
    {
        HWND owner = nullptr;            // owner：Shell 警告框的父窗口；退出阶段传 nullptr。
        std::wstring exeDir;             // exeDir：主程序目录，用于重新生成位置集合。
        bool elevated = false;           // elevated：当前进程是否已提权。
        bool exitPhase = false;          // exitPhase：是否为退出守卫执行（允许“退出时删除”的行）。
        std::uint32_t selfPid = 0;       // selfPid：当前进程 PID。
        std::uint64_t deadlineTick = 0;  // deadlineTick：GetTickCount64 截止时刻；0 表示不限时（退出阶段为开始后 10 秒）。
    };

    // RemoveStatus 作用：单个目标的删除结论。
    enum class RemoveStatus : std::uint8_t
    {
        Removed = 0,     // 全部子项已删除
        PartlyRemoved,   // 部分子项已删除，其余失败或被跳过
        Skipped,         // 复核不通过或当前不能处理，未做任何修改
        Failed           // 尝试删除但全部失败
    };

    // RemoveFailure 作用：未删除或部分未删除的原因；界面映射为失败原因文字。
    enum class RemoveFailure : std::uint8_t
    {
        None = 0,               // 没有失败
        NoLongerExists,         // 已不存在
        LocationChanged,        // 位置已变化，请重新检查（不在重新生成的位置集合里、清单 ID 未知、单元不符）
        IsLink,                 // 位置是链接
        ExitOnly,               // 只能退出时删除
        ProcessRunning,         // 某程序正在运行（RemoveOutcome::blockingProcess）
        OwnerPage,              // 需在原页面处理
        NeedsAdmin,             // 需要管理员
        AfterRestart,           // 注销或重启后才能删除
        RecycleBinUnavailable,  // 回收站不可用，未删除（用户拒绝了 Shell 的彻底删除警告）
        ServiceRunning,         // 服务正在运行
        InUse,                  // 被占用（共享冲突）
        DeadlineReached,        // 退出阶段超过 10 秒上限，放弃剩余项
        OtherInstanceRunning,   // 退出阶段还有别的主程序实例在运行，跳过主程序条目
        UntrustedLocation,      // 其他账户可修改该位置（所有者或权限不可信），拒绝删除
        Win32Error              // 其它错误，见 RemoveOutcome::errorCode
    };

    // RemoveOutcome：单个目标的删除回执。
    struct RemoveOutcome
    {
        std::string entryId;                            // entryId：清单 ID。
        std::wstring instanceKey;                       // instanceKey：实例键。
        std::wstring location;                          // location：显示位置。
        RemoveStatus status = RemoveStatus::Skipped;    // status：删除结论。
        RemoveFailure failure = RemoveFailure::None;    // failure：失败或跳过的首要原因。
        std::uint32_t removedItems = 0;                 // removedItems：已删除的子项数（含移到回收站与彻底删除）。
        std::uint32_t recycledItems = 0;                // recycledItems：移到回收站的子项数。
        std::uint32_t permanentItems = 0;               // permanentItems：经用户同意 Shell 警告后被彻底删除的子项数。
        std::uint32_t failedItems = 0;                  // failedItems：失败或被跳过的子项数。
        std::uint32_t errorCode = 0;                    // errorCode：第一个错误的 Win32 错误码或 HRESULT。
        std::wstring blockingProcess;                   // blockingProcess：占用者映像文件名（ProcessRunning 时）。
    };

    // MakeRowKey 作用：生成行身份 "entryId|instanceKey"，用于退出队列、选中恢复与界面行身份。
    // 调用方式：std::wstring key = ks::persist::MakeRowKey(row.entryId, row.instanceKey);
    // 传入：entryId 为 ASCII 清单 ID；instanceKey 为实例键。传出：宽字符行身份。
    inline std::wstring MakeRowKey(const std::string& entryId, const std::wstring& instanceKey)
    {
        // key：先放清单 ID（ASCII 逐字扩展为宽字符），再放分隔符与实例键。
        std::wstring key;
        key.reserve(entryId.size() + 1 + instanceKey.size());
        for (const char character : entryId)
        {
            key.push_back(static_cast<wchar_t>(static_cast<unsigned char>(character)));
        }
        key.push_back(L'|');
        key.append(instanceKey);
        return key;
    }
}
