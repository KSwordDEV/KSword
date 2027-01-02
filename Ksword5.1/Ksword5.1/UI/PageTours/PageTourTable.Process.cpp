#include "PageTourTables.h"

// ============================================================
// PageTourTable.Process.cpp
// 作用：逐页首次引导步骤表——进程 Dock 与进程详情窗。
// 格式与规则见 PageTourTables.h：每行一个步骤，同一页的行连续排列。
// 宿主键：
// - "process"：主窗口进程 Dock，页 id 为页面目录 id（进程列表的筛选标签三步由公共层自动追加）；
// - "process_list_settings"：进程列表设置窗口（无标签页，页 id 为空）；
// - "process_detail"：进程详情窗，页 id 由各页壳的 ks_page_tour_id 属性登记；
// - "process_message_hook" / "thread_stack" / "kernel_dump_stack" / "thread_detail"：无标签页的独立工具窗。
// ============================================================

namespace ks::ui::page_tours
{
    const QVector<PageTourRow>& ProcessRows()
    {
        // rows：本分组全部步骤；每行依次为 宿主键 / 页 id / 版本 / 目标 objectName / 标题 / 正文。
        static const QVector<PageTourRow> rows{
            // 进程 Dock › 进程列表
            // 视图预设七步用切换演示（目标名 “ProcessDockViewModeCombo#预设键”）：讲到哪个预设就把下拉框和表格列切过去，
            // 引导结束后恢复原来的视图与列（实现见 ProcessDock.ViewTour.cpp）。
            {"process", "list", 2, "", "进程列表", "查看运行中的程序，可结束、挂起或看详情"},
            {"process", "list", 2, "processListDetectionRefresh", "刷新", "刷新进程列表，并运行所选隐藏进程检测方法。"},
            {"process", "list", 2, "ks_process_list_search", "搜索进程", "按 PID、名称、路径、命令行或用户筛选当前列表。"},
            {"process", "list", 2, "ks_process_list_table#marker", "判定图标", "名字前红色菱形是隐藏，实心点是签名不可信，空心圈是无签名。"},
            {"process", "list", 2, "ProcessDockViewModeCombo#monitor", "监视视图", "看 CPU、内存、磁盘、网络的实时占用，找出占资源的进程。"},
            {"process", "list", 2, "ProcessDockViewModeCombo#detail", "详细信息", "看路径、命令行、用户和签名，确认进程是谁、从哪启动。"},
            {"process", "list", 2, "ProcessDockViewModeCombo#memory", "内存视图", "看工作集、提交量和页面错误，排查内存占用。"},
            {"process", "list", 2, "ProcessDockViewModeCombo#disk", "磁盘视图", "看读写次数和字节数，找出频繁读写磁盘的进程。"},
            {"process", "list", 2, "ProcessDockViewModeCombo#gpu", "GPU 视图", "看 GPU 占用、所用引擎和显存。"},
            {"process", "list", 2, "ProcessDockViewModeCombo#security", "安全策略", "看签名、是否提升权限，以及 DEP、CFG 等缓解策略。"},
            {"process", "list", 2, "ProcessDockViewModeCombo#kernel", "内核视图", "看驱动读到的保护级别、句柄表等内核字段，需要驱动。"},

            // 进程 Dock › 线程列表
            {"process", "threads", 1, "", "线程列表", "查看全部线程及其所属进程和起始位置"},
            {"process", "threads", 1, "ks_process_thread_refresh", "刷新线程", "重新列出系统全部线程，线程很多时需要几秒。"},
            {"process", "threads", 1, "ks_process_thread_scope", "线程类别", "只看系统线程或工作线程，识别工作线程需要驱动。"},

            // 进程 Dock › Process Cross-View › 进程子页
            {"process", "cross_view.process", 1, "", "交叉视图", "对比多种进程枚举结果，标出不一致的进程"},
            {"process", "cross_view.process", 1, "ks_process_cross_view_refresh", "开始比对", "通过驱动读取内核里的多种遍历结果，驱动未加载时无法查询。"},

            // 进程 Dock › Process Cross-View › 线程子页
            {"process", "cross_view.thread", 1, "", "交叉视图", "对比多种线程枚举结果，标出不一致的线程"},
            {"process", "cross_view.thread", 1, "ks_process_cross_view_refresh", "开始比对", "通过驱动读取内核里的多种遍历结果，驱动未加载时无法查询。"},

            // 进程 Dock › 创建进程
            {"process", "create", 1, "", "创建进程", "用指定参数和权限启动新程序"},
            {"process", "create", 1, "ks_process_create_method", "创建方式", "直接创建，或先打开指定进程的令牌再用它创建。"},
            {"process", "create", 1, "ks_process_create_program", "程序与参数", "勾选并填写程序路径、命令行或工作目录，未勾选的项不传入。"},
            {"process", "create", 1, "ks_process_create_launch", "执行创建进程", "按当前参数立即启动进程，结果和错误码显示在下方。"},

            // 进程 Dock › 深度隐藏进程检测
            {"process", "deep_detection", 1, "", "深度隐藏进程检测", "用多种方法找出被刻意隐藏的进程"},
            {"process", "deep_detection", 1, "process_detection_selector", "枚举方案", "选择要运行的检测方法，标为较慢的方法会明显延长扫描。"},
            {"process", "deep_detection", 1, "ks_process_deep_scan_run", "开始扫描", "运行所选方法，需要内存转储的方法会先征求同意。"},
            {"process", "deep_detection", 1, "ks_process_deep_scan_tabs", "扫描结果", "进程列表看结论，另两页看各方法运行情况和原始记录。"},

            // 进程列表设置窗口
            {"process_list_settings", "", 1, "", "进程列表设置", "调整进程列表的刷新间隔、后台记录与显示方式，修改即时生效。"},
            {"process_list_settings", "", 1, "ks_process_list_refresh_interval", "刷新间隔", "间隔越短列表越及时，占用的系统资源也越多。"},

            // 进程详情窗 › 详细信息（开窗时的默认页）
            {"process_detail", "general", 1, "", "进程详情", "查看一个进程的全部信息，左侧按类别切换页面。"},
            {"process_detail", "general", 1, "ProcessDetailTabNavigation", "页面导航", "每个页面第一次打开时才读取数据，可按需切换。"},
            {"process_detail", "general", 1, "ks_process_detail_overview_refresh", "刷新", "重新读取该进程的运行时详细数据。"},

            // 进程详情窗 › 性能
            {"process_detail", "performance", 1, "", "性能", "按时间查看该进程的 CPU、内存、磁盘、网络与 GPU 占用。"},
            {"process_detail", "performance", 1, "ks_process_detail_performance_status", "样本记录", "显示已记录的样本数与时间范围，样本来自进程列表的刷新。"},

            // 进程详情窗 › CPU 核心
            {"process_detail", "cpu_core", 1, "", "CPU 核心", "按逻辑核心查看该进程和各线程的 CPU 占用。"},
            {"process_detail", "cpu_core", 1, "ks_process_detail_thread_core_grid", "线程逐核心占用", "每张卡片是一个线程，显示它在各核心上的占用时间。"},

            // 进程详情窗 › 线程
            {"process_detail", "thread", 1, "", "线程", "列出该进程的线程、起始地址与 TEB 等信息。"},
            {"process_detail", "thread", 1, "ks_process_detail_thread_refresh", "刷新线程", "重新列出线程，并读取 TEB、起始地址与寄存器摘要。"},
            {"process_detail", "thread", 1, "ks_process_detail_thread_sample", "采样PDB字段", "只读取当前选中线程的详细字段，不扫描全部线程。"},

            // 进程详情窗 › 操作
            {"process_detail", "action", 1, "", "操作", "结束、挂起、优先级、亲和性与注入都在这一页。"},
            {"process_detail", "action", 1, "ks_process_detail_control_group", "结束与控制", "选好方案后点“执行”会结束进程，未保存的数据会丢失。"},
            {"process_detail", "action", 1, "ks_process_detail_affinity_group", "CPU 亲和性", "点选允许使用的逻辑处理器，可为该程序保存成规则。"},
            {"process_detail", "action", 1, "ks_process_detail_inject_group", "注入与载入", "向进程载入 DLL 或 shellcode，可能让目标进程崩溃。"},

            // 进程详情窗 › 模块
            {"process_detail", "module", 1, "", "模块", "列出进程载入的模块，可按路径筛选。"},
            {"process_detail", "module", 1, "ks_process_detail_module_refresh", "刷新模块", "重新列出模块，勾选校验签名时会慢一些。"},
            {"process_detail", "module", 1, "ks_process_detail_dll_hijack", "DLL 劫持检测", "只读比较程序目录里的 DLL，找出可能被抢先载入的文件。"},
            {"process_detail", "module", 1, "ks_process_detail_injection_trace", "快速注入检查", "查找来路不明的可执行内存等注入痕迹，只读不改内存。"},

            // 进程详情窗 › 句柄（嵌入句柄页，内部引导由句柄分组负责）
            {"process_detail", "handle", 1, "", "句柄", "列出该进程打开的句柄，已按当前进程过滤。"},

            // 进程详情窗 › 内存（嵌入内存页，内部引导由内存分组负责）
            {"process_detail", "memory", 1, "", "内存", "查看和管理该进程的内存区域，首次进入时加载。"},

            // 进程详情窗 › 网络监控
            {"process_detail", "network", 1, "", "网络监控", "捕获该进程的报文与连接，也可屏蔽主机或限制上行速度。"},
            {"process_detail", "network", 1, "ks_process_network_start", "开始捕获", "开始记录该进程的报文，停止或关闭此页会释放捕获。"},
            {"process_detail", "network", 1, "ks_process_network_policy", "联网控制", "屏蔽主机或阻止当前程序联网，全局规则会影响所有程序。"},

            // 进程详情窗 › 声音来源（嵌入声音来源页，内部引导由杂项分组负责）
            {"process_detail", "sound_source", 1, "", "声音来源", "显示该进程的音频会话，可确认它是否在发声。"},

            // 进程详情窗 › 窗口列表（嵌入窗口页，内部引导由窗口分组负责）
            {"process_detail", "window", 1, "", "窗口列表", "列出该进程创建的窗口，已按当前进程过滤。"},

            // 进程详情窗 › 令牌
            {"process_detail", "token", 1, "", "令牌", "显示用户、组、特权与完整性级别等令牌字段。"},
            {"process_detail", "token", 1, "ks_process_detail_token_refresh", "刷新令牌", "重新读取令牌的全部信息，需要能打开该进程。"},

            // 进程详情窗 › 令牌开关
            {"process_detail", "token_switch", 1, "", "令牌开关", "查看并修改令牌的常用开关，写入后会改变进程的权限行为。"},
            {"process_detail", "token_switch", 1, "ks_process_detail_token_switch_refresh", "刷新开关", "读取令牌各项开关的当前状态。"},
            {"process_detail", "token_switch", 1, "ks_process_detail_token_switch_apply", "应用开关", "把下方勾选状态写入目标令牌，会改变它的权限行为。"},
            {"process_detail", "token_switch", 1, "ks_process_detail_token_raw_group", "原始设置", "按信息类直接写入令牌，参数错误可能让进程异常。"},

            // 进程详情窗 › 内核证据
            {"process_detail", "kernel_evidence", 1, "", "内核证据", "显示驱动读到的保护级别、签名级别与节对象信息。"},
            {"process_detail", "kernel_evidence", 1, "ks_process_detail_section_refresh", "查询节对象", "通过驱动读取映像节对象与映射摘要，需要驱动已加载。"},

            // 进程详情窗 › 进程热键
            {"process_detail", "hotkey", 1, "", "进程热键", "列出该进程的窗口热键、菜单快捷键和快捷方式热键。"},
            {"process_detail", "hotkey", 1, "ks_process_detail_hotkey_refresh", "刷新热键", "扫描窗口、资源和快捷方式里的热键，快捷方式多时较慢。"},
            {"process_detail", "hotkey", 1, "ks_process_detail_hotkey_delete", "删除热键", "删除选中的热键，对应的组合键随即失效。"},

            // 进程详情窗 › 键盘
            {"process_detail", "keyboard", 1, "", "键盘", "分两页查看热键表和键盘钩子，排查谁在截获按键。"},
            {"process_detail", "keyboard", 1, "ks_process_detail_keyboard_refresh", "刷新键盘", "同时重新扫描热键表与键盘钩子。"},

            // 进程详情窗 › 插件
            {"process_detail", "plugin", 1, "", "进程插件", "选择适用于当前进程的插件进行分析。"},
            {"process_detail", "plugin", 1, "ks_process_detail_plugin_menu", "插件", "展开后列出适用于该进程的插件，插件在独立进程中运行。"},
            {"process_detail", "plugin", 1, "ks_process_detail_plugin_manager", "插件管理", "查看和管理已安装的插件。"},

            // 进程详情窗 › PEB
            {"process_detail", "peb", 1, "", "PEB", "显示命令行、当前目录、环境变量等启动参数。"},
            {"process_detail", "peb", 1, "ks_process_detail_peb_refresh", "刷新PEB", "重新读取 PEB、命令行、当前目录与环境变量。"},
            {"process_detail", "peb", 1, "ks_process_detail_peb_apply", "应用修改", "把改好的字段写回目标进程，写错可能让它运行异常。"},

            // 进程详情窗 › 内核回调表
            {"process_detail", "kernel_callback", 1, "", "内核回调表", "列出 PEB 里的内核回调表及各地址所属模块。"},
            {"process_detail", "kernel_callback", 1, "ks_process_detail_callback_refresh", "刷新内核回调表", "重新读取回调表，并核对各地址所属模块与内存保护。"},

            // 进程详情窗 › EPROCESS
            {"process_detail", "eprocess", 1, "", "EPROCESS", "按结构树显示该进程的内核对象字段，只读。"},
            {"process_detail", "eprocess", 1, "ks_process_eprocess_refresh", "R0 刷新", "通过驱动重新读取这些字段，需要驱动已加载。"},

            // 进程详情窗 › 字段监视
            {"process_detail", "field_watch", 1, "", "字段监视", "监视进程内核结构的关键字段，记录下一次是谁访问了它。"},
            {"process_detail", "field_watch", 1, "ks_process_field_watch_group", "监视字段", "每个按钮监视一个字段，命中时记下访问者的地址与模块。"},

            // 进程消息 Hook 窗口
            {"process_message_hook", "", 1, "", "消息 Hook", "列出与该进程相关的消息钩子及回调所在模块。"},
            {"process_message_hook", "", 1, "ks_process_message_hook_scope", "查询范围", "按目标线程、钩子安装者或两者一起查询。"},
            {"process_message_hook", "", 1, "ks_process_message_hook_refresh", "刷新", "按当前范围重新查询，需要驱动读取内核数据。"},

            // 线程调用栈窗口
            {"thread_stack", "", 1, "", "线程调用栈", "显示所选线程的调用栈帧及所属模块。"},
            {"thread_stack", "", 1, "ks_thread_stack_kernel_refresh", "R0 在线内核栈", "通过驱动采集该线程的内核栈，不会挂起线程。"},
            {"thread_stack", "", 1, "ks_thread_stack_user_refresh", "R3 刷新", "只重新采集用户态调用栈。"},

            // 内核转储调用栈窗口
            {"kernel_dump_stack", "", 1, "", "内核转储调用栈", "从内核转储文件还原线程的内核调用栈，不读取实时内核。"},
            {"kernel_dump_stack", "", 1, "ks_kernel_dump_stack_target", "转储目标", "选择转储文件，符号路径留空时不会联网下载。"},
            {"kernel_dump_stack", "", 1, "ks_kernel_dump_stack_run", "展开转储栈", "按 PID 和 TID 还原内核帧，大转储需要较长时间。"},

            // 线程详细信息窗口
            {"thread_detail", "", 1, "", "线程详细信息", "按结构树显示该线程的内核字段，可搜索和复制。"},
            {"thread_detail", "", 1, "ks_thread_detail_refresh", "R0 刷新", "通过驱动重新读取线程字段，需要驱动已加载。"},
        };
        return rows;
    }
}
