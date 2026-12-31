#include "PageTourTables.h"

// ============================================================
// PageTourTable.StartupDriverHardware.cpp
// 作用：逐页首次引导步骤表——启动项、驱动、硬件、窗口、设置等。
// 格式与规则见 PageTourTables.h：每行一个步骤，同一页的行连续排列。
// 说明：
// - 启动项各分类页与“内核模块”页带筛选标签，筛选标签、判定列、原因与建议三步由共享层自动追加，这里不再写；
// - 驱动 Dock 中由内核 Dock 构建的“系统线程”“Ksword自身驱动”页由内核分组负责；
// - 首页由首次运行引导覆盖，不写逐页引导；
// - window_detail 为窗口详情对话框宿主，settings 为设置窗口宿主，页 id 由各页签的 ks_page_tour_id 属性给出。
// ============================================================

namespace ks::ui::page_tours
{
    const QVector<PageTourRow>& StartupDriverHardwareRows()
    {
        // rows：本分组全部步骤；每行依次为 宿主键 / 页 id / 版本 / 目标名 / 标题 / 正文。
        // 目标名：页面代码用 ks_tour_target 动态属性登记的名字，或控件原有的 objectName（如 ks_control_tree、code_editor）。
        static const QVector<PageTourRow> rows{
            // 启动项 › 总览
            {"startup", "startup.tab.overview", 1, "", "启动项总览", "查看开机和登录时自动运行的程序"},
            {"startup", "startup.tab.overview", 1, "ks_startup_refresh", "重新采集", "重新读取全部启动项，进度显示在工具栏下方。"},
            {"startup", "startup.tab.overview", 1, "ks_startup_entry_detail", "条目详情", "选中一行后，下方显示路径、签名和来源位置。"},
            // 启动项 › 登录
            {"startup", "startup.tab.logon", 1, "", "登录项", "列出用户登录 Windows 时自动运行的程序。"},
            {"startup", "startup.tab.logon", 1, "ks_startup_hide_microsoft", "隐藏微软项", "勾选后隐藏微软和 Windows 自带的条目，只看第三方程序。"},
            // 启动项 › 服务
            {"startup", "startup.tab.services", 1, "", "服务启动项", "列出系统服务的启动方式、映像路径和签名。"},
            {"startup", "startup.tab.services", 1, "ks_startup_entry_detail", "服务详情", "选中服务后，下方显示启动类型、命令行和签名。"},
            // 启动项 › 驱动
            {"startup", "startup.tab.drivers", 1, "", "驱动启动项", "列出注册为开机或按需加载的驱动及其文件路径。"},
            {"startup", "startup.tab.drivers", 1, "ks_startup_hide_microsoft", "隐藏微软项", "勾选后隐藏微软和 Windows 自带的条目，只看第三方程序。"},
            // 启动项 › 计划任务
            {"startup", "startup.tab.tasks", 1, "", "计划任务", "查看按时间或条件自动运行的任务"},
            {"startup", "startup.tab.tasks", 1, "ks_startup_entry_detail", "任务详情", "选中任务后，下方显示执行命令和触发条件。"},
            // 启动项 › 映像劫持
            {"startup", "startup.tab.image_hijack", 1, "", "映像劫持", "检查启动程序时被换成其他程序的设置"},
            {"startup", "startup.tab.image_hijack", 1, "ks_startup_entry_detail", "劫持详情", "选中一行，下方显示被替换的程序和实际启动的路径。"},
            // 启动项 › 高级注册表
            {"startup", "startup.tab.registry", 1, "", "高级注册表", "按注册表位置分组，列出已知的自启动键及其条目。"},
            {"startup", "startup.tab.registry", 1, "ks_startup_hide_empty_path", "隐藏空位置", "勾选后隐藏当前没有任何条目的注册表位置。"},
            // 启动项 › WMI
            {"startup", "startup.tab.wmi", 1, "", "WMI 启动项", "查看借助 WMI 事件自动运行的项目"},
            {"startup", "startup.tab.wmi", 1, "ks_startup_entry_detail", "订阅详情", "选中一行，下方显示触发条件和要执行的命令。"},
            // 启动项 › 隐藏项
            {"startup", "startup.tab.hidden", 1, "", "隐藏项", "找出常规列表里看不到的自启动项"},
            {"startup", "startup.tab.hidden", 1, "ksCollectionSummaryLine", "采集结果", "页底说明本次采集是否完整，无权检查的项单独计数。"},

            // 驱动 › 驱动服务
            {"driver", "services", 1, "", "驱动服务", "查看驱动类服务的状态和启动方式"},
            {"driver", "services", 1, "ks_driver_service_refresh", "刷新列表", "重新读取全部驱动服务及其运行状态。"},
            {"driver", "services", 1, "ks_driver_service_filter", "搜索", "按服务名、显示名或映像路径筛选列表。"},
            {"driver", "services", 1, "ks_driver_service_table", "服务列表", "双击一行，把服务名带入“驱动操作”页。"},
            // 驱动 › 内核模块
            {"driver", "kernel_modules", 1, "", "内核模块", "列出已加载的内核驱动及其地址范围"},
            {"driver", "kernel_modules", 1, "ks_driver_module_evidence", "校验证据", "逐个校验模块的签名和驱动对象，需要先加载驱动。"},
            {"driver", "kernel_modules", 1, "ks_driver_module_detail", "模块详情", "选中模块后，下方显示签名、基址和各项证据。"},
            // 驱动 › 驱动操作
            {"driver", "operations", 1, "", "驱动操作", "加载、卸载或修改驱动服务"},
            {"driver", "operations", 1, "ks_driver_operate_service_name", "服务名", "全部操作都按服务名定位，在服务列表双击可带入。"},
            {"driver", "operations", 1, "ks_driver_operate_start_type", "启动类型", "选引导或系统启动时，驱动出错可能导致无法开机。"},
            {"driver", "operations", 1, "ks_driver_operate_load", "挂载驱动", "启动这个驱动服务，有缺陷或不兼容的驱动可能蓝屏。"},
            // 驱动 › 调试输出
            {"driver", "debug_output", 1, "", "调试输出", "实时查看驱动和程序输出的调试信息。"},
            {"driver", "debug_output", 1, "ks_driver_debug_start", "开始捕获", "开始接收调试输出，需要先加载 KSword 驱动。"},
            {"driver", "debug_output", 1, "code_editor", "输出内容", "捕获到的文本实时显示在这里，最多保留两千行。"},
            // 驱动 › 对象信息 › DriverObject（对象信息页默认子页，查询步骤写在这里）
            {"driver", "objects.driver", 1, "", "对象信息", "输入驱动名称，查看它的驱动对象、设备和派遣函数。"},
            {"driver", "objects.driver", 1, "ks_driver_object_name", "驱动名称", "填写驱动对象名，如 Null，旁边按钮可带入选中的驱动。"},
            {"driver", "objects.driver", 1, "ks_driver_object_query", "查询", "通过驱动读取对象信息，结果分到下方各个页签。"},
            {"driver", "objects.driver", 1, "ks_driver_object_evidence_table", "驱动对象", "显示驱动对象和驱动节的关键字段，不一致处标出风险。"},
            // 驱动 › 对象信息 › DeviceObject
            {"driver", "objects.device", 1, "", "设备对象", "查看驱动创建的设备链，先在上方填写驱动名称并查询。"},
            {"driver", "objects.device", 1, "ks_driver_device_table", "设备链", "列出该驱动创建的设备，以及附加在上面的其他设备。"},
            // 驱动 › 对象信息 › DriverExtension
            {"driver", "objects.extension", 1, "", "驱动扩展", "查看驱动扩展与设备栈的证据，先在上方查询驱动。"},
            {"driver", "objects.extension", 1, "ks_driver_extension_table", "扩展证据", "逐条列出关联证据和风险判断。"},
            // 驱动 › 对象信息 › MajorFunction
            {"driver", "objects.major", 1, "", "派遣函数", "查看驱动各类请求的处理函数，先在上方查询驱动。"},
            {"driver", "objects.major", 1, "ks_driver_major_table", "派遣表", "列出每类请求的处理函数地址及所在模块。"},
            // 驱动 › 对象信息 › FastIo
            {"driver", "objects.fastio", 1, "", "快速 I/O", "查看驱动的快速 I/O 回调，数据来自“驱动完整性”页的检查。"},
            {"driver", "objects.fastio", 1, "ks_driver_fastio_table", "回调列表", "列出快速 I/O 回调地址及其风险判断。"},
            // 驱动 › Module Cross-View
            {"driver", "module_cross_view", 1, "", "模块比对", "对比多种来源看到的同一驱动模块，标出只在一处出现的差异。"},
            {"driver", "module_cross_view", 1, "ks_driver_cross_view_target", "比对目标", "填写驱动名或十六进制模块基址，至少填一项。"},
            {"driver", "module_cross_view", 1, "ks_driver_cross_view_refresh", "开始比对", "通过驱动只读查询，结果与“驱动完整性”页共用。"},
            {"driver", "module_cross_view", 1, "ks_driver_cross_view_table", "比对结果", "逐条列出各来源看到的模块信息。"},
            // 驱动 › 驱动完整性
            {"driver", "integrity", 1, "", "驱动完整性", "检查已加载驱动的签名和文件是否被改动"},
            {"driver", "integrity", 1, "ks_driver_integrity_target", "检查范围", "留空检查全部驱动，填写名称或模块基址只查一个。"},
            {"driver", "integrity", 1, "ks_driver_integrity_refresh", "开始检查", "通过驱动只读读取证据，结果多时需要几秒。"},
            {"driver", "integrity", 1, "ks_driver_integrity_detail", "证据详情", "选中一行，下方显示驱动返回的完整明细。"},
            // 驱动 › 已卸载驱动
            {"driver", "unloaded", 1, "", "已卸载驱动", "查看系统记录的近期卸载驱动"},
            {"driver", "unloaded", 1, "ks_driver_unloaded_table", "记录列表", "列出所选来源中的驱动记录，可发现曾经加载过的驱动。"},
            {"driver", "unloaded", 1, "ks_driver_unloaded_refresh", "刷新", "重新查询当前选中的来源，切换来源也会立即查询。"},
            {"driver", "unloaded", 1, "ks_driver_unloaded_delete", "删除表项", "删除选中的加载缓存记录，需输入确认文字，不可撤销。"},

            // 硬件 › 性能监控 › CPU（性能监控页默认子页）
            {"hardware", "hardware.utilization.cpu", 1, "", "性能监控", "实时查看处理器、内存、磁盘和网络占用"},
            {"hardware", "hardware.utilization.cpu", 1, "ks_hardware_util_sidebar", "设备卡片", "左侧卡片列出处理器、内存、磁盘、网络和显卡，点卡片切换。"},
            {"hardware", "hardware.utilization.cpu", 1, "ks_hardware_util_detail", "实时图表", "右侧显示所选设备的实时曲线和详细数值。"},
            {"hardware", "hardware.utilization.cpu", 1, "ks_hardware_util_floating", "悬浮窗", "把当前图表放进置顶小窗，再点一次收回。"},
            // 硬件 › 性能监控 › 内存
            {"hardware", "hardware.utilization.memory", 1, "", "内存占用", "实时查看内存的使用量和各部分构成。"},
            {"hardware", "hardware.utilization.memory", 1, "ks_hardware_util_memory_chart", "内存构成", "同一张图显示内存使用历史和各部分占用。"},
            // 硬件 › 性能监控 › 虚拟网络
            {"hardware", "hardware.utilization.virtual_network", 1, "", "虚拟网络", "汇总查看各虚拟网卡的实时流量。"},
            {"hardware", "hardware.utilization.virtual_network", 1, "ks_hardware_util_sidebar", "设备卡片", "左侧卡片列出处理器、内存、磁盘、网络和显卡，点卡片切换。"},
            // 硬件 › 硬件概览
            {"hardware", "hardware.tab.overview", 1, "", "硬件概览", "查看处理器、内存、磁盘等硬件信息"},
            {"hardware", "hardware.tab.overview", 1, "ks_hardware_overview_status", "读取状态", "打开时自动读取，首次需要几秒，状态显示在这里。"},
            {"hardware", "hardware.tab.overview", 1, "ks_hardware_overview_fields", "硬件信息", "按类别列出处理器、主板、内存和显卡等字段。"},
            // 硬件 › 处理器
            {"hardware", "hardware.tab.cpu", 1, "", "处理器", "按逻辑处理器查看利用率、频率、温度和电压。"},
            {"hardware", "hardware.tab.cpu", 1, "ks_hardware_cpu_sensor", "温度电压", "温度和电压来自主板传感器，部分机型读不到。"},
            {"hardware", "hardware.tab.cpu", 1, "ks_hardware_cpu_table", "逐核数据", "每行一个逻辑处理器，数值实时刷新。"},
            // 硬件 › 电源
            {"hardware", "hardware.tab.power", 1, "", "电源", "调整电源方案和处理器功耗，设置不当可能过热或死机。"},
            {"hardware", "hardware.tab.power", 1, "ks_hardware_power_scheme", "电源方案", "选择 Windows 电源方案，点“应用电源方案”后生效。"},
            {"hardware", "hardware.tab.power", 1, "ks_hardware_power_limits", "功耗墙", "调整处理器长时和短时功耗上限，设得过高可能过热。"},
            {"hardware", "hardware.tab.power", 1, "ks_hardware_power_restore", "一键还原", "把本页改过的设置恢复到刚打开时的状态。"},
            // 硬件 › 显卡
            {"hardware", "hardware.tab.gpu", 1, "", "显卡", "查看显卡型号、显存和驱动版本，打开时自动读取。"},
            {"hardware", "hardware.tab.gpu", 1, "ks_hardware_gpu_fields", "显卡信息", "按显卡列出各项字段，可搜索和复制。"},
            // 硬件 › 内存
            {"hardware", "hardware.tab.memory", 1, "", "内存", "查看内存容量、模组型号和插槽信息，打开时自动读取。"},
            {"hardware", "hardware.tab.memory", 1, "ks_hardware_memory_fields", "内存信息", "按模组列出容量、型号和插槽等字段。"},
            // 硬件 › 磁盘活动
            {"hardware", "hardware.tab.disk_activity", 1, "", "磁盘活动", "按进程实时查看磁盘读写，并列出被访问的文件。"},
            {"hardware", "hardware.tab.disk_activity", 1, "ks_disk_monitor_process_table", "进程读写", "按进程显示读写速率，勾选进程后下方只看它们。"},
            {"hardware", "hardware.tab.disk_activity", 1, "ks_disk_monitor_only_active", "只看活跃", "勾选后只显示当前正在读写磁盘的进程。"},
            {"hardware", "hardware.tab.disk_activity", 1, "ks_disk_monitor_activity_table", "文件活动", "列出被访问的文件和读写速率，按上方勾选的进程过滤。"},
            // 硬件 › 设备管理
            {"hardware", "hardware.tab.device_manager", 1, "", "设备管理", "查看和管理系统中的硬件设备"},
            {"hardware", "hardware.tab.device_manager", 1, "ks_hardware_device_tree", "设备树", "按类别列出本机设备及其厂商、服务和安装状态。"},
            {"hardware", "hardware.tab.device_manager", 1, "ks_hardware_device_problem_only", "只看异常", "勾选后只显示有问题的设备，并保留其上级节点。"},
            {"hardware", "hardware.tab.device_manager", 1, "ks_hardware_device_detail", "设备详情", "选中设备后，下方显示它的详细属性。"},
            // 硬件 › 其他设备
            {"hardware", "hardware.tab.other_devices", 1, "", "其他设备", "列出主板、存储和外设等处理器、内存、显卡以外的硬件。"},
            {"hardware", "hardware.tab.other_devices", 1, "ks_hardware_other_refresh", "刷新", "重新读取硬件清单，可能需要十几秒。"},
            {"hardware", "hardware.tab.other_devices", 1, "ks_hardware_other_fields", "设备清单", "按类别列出各硬件的字段，可搜索和复制。"},
            // 硬件 › 硬件标识设置
            {"hardware", "hardware.tab.hwid", 1, "", "硬件标识设置", "查看和调整磁盘与网卡的硬件标识"},
            {"hardware", "hardware.tab.hwid", 1, "ks_hwid_targets", "选择目标", "勾选要改写查询结果的驱动，下方只显示相关参数。"},
            {"hardware", "hardware.tab.hwid", 1, "ks_hwid_dry_run", "干跑验证", "只检查目标驱动能否接管，不做任何修改。"},
            {"hardware", "hardware.tab.hwid", 1, "ks_hwid_enable", "启用派遣", "替换所选驱动的派遣函数，可能蓝屏，下方按钮可卸载恢复。"},
            // 硬件 › 设备驱动链
            {"hardware", "hardware.tab.device_stack", 1, "", "设备驱动链", "对比系统设备记录和内核设备栈，标出对不上的关联，只读。"},
            {"hardware", "hardware.tab.device_stack", 1, "ks_hardware_audit_columns", "列组切换", "A、B、C 三组精简列，分别看状态、对象地址和服务路径。"},
            {"hardware", "hardware.tab.device_stack", 1, "ks_hardware_audit_table", "证据表", "逐行列出驱动读到的完整记录，可按上方关键字筛选。"},
            // 硬件 › 键盘与鼠标
            {"hardware", "hardware.tab.keyboard_mouse", 1, "", "键盘与鼠标", "查看键盘、鼠标和其他输入设备的驱动栈与状态。"},
            {"hardware", "hardware.tab.keyboard_mouse", 1, "ks_hardware_audit_columns", "列组切换", "A、B、C 三组精简列，分别看状态、对象地址和服务路径。"},
            {"hardware", "hardware.tab.keyboard_mouse", 1, "ks_hardware_audit_table", "证据表", "逐行列出驱动读到的完整记录，可按上方关键字筛选。"},
            // 硬件 › i8042prt 审计
            {"hardware", "hardware.tab.i8042_audit", 1, "", "i8042 审计", "核对 PS/2 键鼠驱动的映像、端点归属和设备栈是否一致。"},
            {"hardware", "hardware.tab.i8042_audit", 1, "ks_hardware_i8042_refresh", "刷新", "通过驱动重新读取，只读不修改。"},
            {"hardware", "hardware.tab.i8042_audit", 1, "ks_hardware_i8042_table", "审计结果", "逐行列出核对项和结论，A、B、C 按钮切换列组。"},
            // 硬件 › USB 设备
            {"hardware", "hardware.tab.usb", 1, "", "USB 设备", "查看 USB 控制器、集线器、端口和设备之间的关系。"},
            {"hardware", "hardware.tab.usb", 1, "ks_hardware_audit_columns", "列组切换", "A、B、C 三组精简列，分别看状态、对象地址和服务路径。"},
            {"hardware", "hardware.tab.usb", 1, "ks_hardware_audit_table", "证据表", "逐行列出驱动读到的完整记录，可按上方关键字筛选。"},
            // 硬件 › 系统总线
            {"hardware", "hardware.tab.system_bus", 1, "", "系统总线", "只读查看即插即用、ACPI 和 PCI 设备状态，异常项带风险标记。"},
            {"hardware", "hardware.tab.system_bus", 1, "ks_hardware_audit_fields", "设备记录", "按设备分组列出全部字段，可搜索和复制。"},
            // 硬件 › 底层硬件检查
            {"hardware", "hardware.tab.r0_evidence", 1, "", "底层硬件检查", "通过驱动只读检查处理器寄存器、中断表和描述符表。"},
            {"hardware", "hardware.tab.r0_evidence", 1, "ks_hardware_r0_idt_vectors", "展开数量", "设置每个处理器展开的中断向量数，填 0 不展开。"},
            {"hardware", "hardware.tab.r0_evidence", 1, "ks_hardware_r0_refresh", "刷新", "按当前设置重新读取，行数多时需要几秒。"},
            {"hardware", "hardware.tab.r0_evidence", 1, "ks_hardware_r0_detail", "证据详情", "选中一行，下方显示该项的完整字段和风险说明。"},

            // 窗口 › 窗口列表 / 桌面 › 窗口列表
            {"window", "window.list/window.tab.list", 1, "", "窗口列表", "列出所有窗口，可置顶、隐藏或标记位置"},
            {"window", "window.list/window.tab.list", 1, "ks_window_list_tree", "窗口树", "双击一行打开窗口详情，可按住 Ctrl 或 Shift 多选。"},
            {"window", "window.list/window.tab.list", 1, "ks_window_list_picker", "拾取窗口", "按住准星拖到目标窗口上松开，直接打开它的详情。"},
            {"window", "window.list/window.tab.list", 1, "ks_window_list_preview", "窗口预览", "右侧显示选中窗口的关键属性，可保存截图。"},
            // 窗口 › 窗口列表 / 桌面 › 桌面管理
            {"window", "window.list/window.tab.desktop", 1, "", "桌面管理", "查看窗口站中的全部桌面，可新建或切换桌面。"},
            {"window", "window.list/window.tab.desktop", 1, "ks_window_desktop_table", "桌面列表", "列出当前窗口站中的所有桌面及其状态。"},
            {"window", "window.list/window.tab.desktop", 1, "ks_window_desktop_create", "新建桌面", "打开参数窗口创建新桌面，可选创建后立即切换。"},
            {"window", "window.list/window.tab.desktop", 1, "ks_window_desktop_switch", "切换桌面", "切换后原桌面的窗口暂时看不到，按“自动切回”的设置返回。"},
            // 窗口 › GUI句柄
            {"window", "window.gui_handles", 1, "", "GUI 句柄", "列出当前会话的窗口、菜单等界面对象及其所属进程。"},
            {"window", "window.gui_handles", 1, "ks_window_gui_handle_refresh", "刷新", "重新读取全部界面对象，进度显示在下方。"},
            {"window", "window.gui_handles", 1, "ks_window_gui_handle_type", "类型筛选", "只显示选定类型的界面对象。"},
            {"window", "window.gui_handles", 1, "ks_window_gui_handle_table", "对象列表", "逐行列出对象的句柄、类型和所属进程。"},
            // 窗口 › 窗口定时器
            {"window", "window.timers", 1, "", "窗口定时器", "查看窗口程序设置的定时器和回调函数"},
            {"window", "window.timers", 1, "ks_window_timer_refresh", "刷新", "通过驱动重新读取定时器列表，只读不修改。"},
            {"window", "window.timers", 1, "ks_window_timer_table", "定时器列表", "逐行列出间隔、回调地址和所属进程。"},
            // 窗口 › 事件 Hook
            {"window", "window.event_hooks", 1, "", "事件钩子", "查看程序登记的窗口事件钩子及其回调。"},
            {"window", "window.event_hooks", 1, "ks_window_event_hook_refresh", "刷新", "通过驱动重新读取事件钩子列表，只读不修改。"},
            {"window", "window.event_hooks", 1, "ks_window_event_hook_table", "钩子列表", "逐行列出事件范围、回调地址和所属进程。"},
            // 窗口 › GUI/Session
            {"window", "window.session", 1, "", "GUI 与会话", "对比两种来源，查看窗口、GUI 线程和会话状态。"},
            {"window", "window.session", 1, "ks_window_audit_refresh", "刷新数据", "重新读取窗口、热键、钩子和显示设备，几个页签共用结果。"},
            {"window", "window.session", 1, "ks_window_session_tabs", "分页查看", "在摘要、窗口表、GUI 线程和窗口详情之间切换。"},
            // 窗口 › 热键/钩子
            {"window", "window.hotkeys", 1, "", "热键与钩子", "查看快捷键被谁占用，以及消息钩子"},
            {"window", "window.hotkeys", 1, "ks_window_hotkey_tabs", "分页查看", "在程序快捷键、注册热键和消息钩子之间切换。"},
            {"window", "window.hotkeys", 1, "ks_window_program_shortcut_scan", "开始扫描", "逐个进程读取快捷键，进程多时较慢，可随时取消。"},
            {"window", "window.hotkeys", 1, "ks_window_program_shortcut_clear", "清除选中", "清除选中的窗口热键或快捷方式热键，原程序将无法再用它。"},
            // 窗口 › 剪贴板
            {"window", "window.clipboard", 1, "", "剪贴板", "查看剪贴板当前的所有者、数据格式和相关窗口。"},
            {"window", "window.clipboard", 1, "ks_window_audit_refresh", "刷新数据", "重新读取窗口、热键、钩子和显示设备，几个页签共用结果。"},
            {"window", "window.clipboard", 1, "ks_window_clipboard_table", "剪贴板信息", "逐行列出剪贴板的属性和值。"},
            // 窗口 › 显示
            {"window", "window.display", 1, "", "显示", "汇总显卡、显示设备和看门狗的状态与风险。"},
            {"window", "window.display", 1, "ks_window_audit_refresh", "刷新数据", "重新读取窗口、热键、钩子和显示设备，几个页签共用结果。"},
            {"window", "window.display", 1, "ks_window_display_tabs", "分页查看", "在摘要和设备表之间切换。"},

            // 窗口详情对话框 › 基础属性
            {"window_detail", "basic", 1, "", "窗口属性", "查看窗口的标题、句柄、位置和状态，可调整置顶和透明度。"},
            {"window_detail", "basic", 1, "ks_window_detail_state", "位置与状态", "修改置顶、透明度或位置后，点“应用修改”才会生效。"},
            {"window_detail", "basic", 1, "ks_window_detail_apply", "应用修改", "把本窗口里所有未生效的修改写入目标窗口。"},
            // 窗口详情对话框 › 控件检查
            {"window_detail", "inspection", 1, "", "控件检查", "查看窗口内的界面控件层级，可拾取控件并查看属性。"},
            {"window_detail", "inspection", 1, "ks_control_tree", "控件树", "列出窗口内的控件层级，选中后右侧显示属性。"},
            {"window_detail", "inspection", 1, "ks_control_pick", "拾取控件", "拖到屏幕上的控件后松开，在树中定位它。"},
            {"window_detail", "inspection", 1, "ks_control_properties", "控件属性", "查看选中控件的属性，部分属性可以直接修改。"},
            // 窗口详情对话框 › 消息钩子
            {"window_detail", "message_hooks", 1, "", "消息监控", "查看窗口的消息队列状态，并记录它收到的消息。"},
            {"window_detail", "message_hooks", 1, "ks_window_detail_message_start", "开始监控", "开始记录这个窗口收到的消息，用完请点停止。"},
            // 窗口详情对话框 › 窗口输入与顺序
            {"window_detail", "input", 1, "", "输入与顺序", "调整窗口能否被点击、是否穿透，以及画面前后顺序。"},
            {"window_detail", "input", 1, "ks_window_input_mode", "输入模式", "选择让窗口不可点击、鼠标穿透或被盖住仍可点击。"},
            {"window_detail", "input", 1, "ks_window_input_apply", "应用设置", "设置在关闭本页后仍保留，退出前请点“恢复本次修改”。"},
            // 窗口详情对话框 › 样式与外观
            {"window_detail", "style", 1, "", "样式与外观", "按位查看和修改窗口样式，勾选后点应用生效。"},
            {"window_detail", "style", 1, "ks_window_detail_style_apply", "应用样式", "把勾选的样式位写入目标窗口，改错可能让窗口显示异常。"},
            // 窗口详情对话框 › DWM 合成（注入页）
            {"window_detail", "dwm", 1, "", "DWM 合成", "调整目标窗口的圆角、标题栏颜色和背景材质等画面效果。"},
            {"window_detail", "dwm", 1, "ks_window_dwm_preset", "一键预设", "选择一组常用效果，点“应用预设”作用到目标窗口。"},
            {"window_detail", "dwm", 1, "ks_window_dwm_accent_state", "合成特性", "未公开接口，不同系统效果不同，亚克力可能让拖动卡顿。"},
            // 窗口详情对话框 › 层级诊断（注入页）
            {"window_detail", "layer", 1, "", "层级诊断", "查看窗口在叠放顺序中的位置和所属层级，可调整前后顺序。"},
            {"window_detail", "layer", 1, "ks_window_layer_compare", "对比窗口", "填入另一个窗口句柄或拾取顶层窗口，比较两者顺序。"},
            {"window_detail", "layer", 1, "ks_window_layer_output", "诊断结果", "显示窗口的层级、相邻窗口和对比结论。"},

            // 设置窗口 › 外观
            {"settings", "appearance", 1, "", "外观", "调整主题、主题色和背景，改完点“应用”保存。"},
            {"settings", "appearance", 1, "ks_settings_theme", "主题", "选择跟随系统、浅色或深色，也可以自定义主题色。"},
            {"settings", "appearance", 1, "ks_settings_background", "背景", "设置主窗口的背景色和背景图片。"},
            // 设置窗口 › 语言
            {"settings", "language", 1, "", "语言", "切换界面显示语言。"},
            {"settings", "language", 1, "ks_settings_language", "显示语言", "选择语言后点“应用”生效。"},
            // 设置窗口 › 启动
            {"settings", "startup", 1, "", "启动", "设置下次启动时的行为和启动画面。"},
            {"settings", "startup", 1, "ks_settings_startup_behavior", "启动行为", "设置启动时是否最大化、置顶或请求管理员权限。"},
            {"settings", "startup", 1, "ks_settings_taskmgr_hijack", "替代任务管理器", "会修改系统设置，打开任务管理器时改为启动 KSword，可恢复。"},
            {"settings", "startup", 1, "ks_settings_startup_splash", "启动画面", "选择下次启动显示的画面布局和底图，旁边可预览。"},
            // 设置窗口 › 功能
            {"settings", "features", 1, "", "功能", "设置驱动提示、崩溃转储检查和蓝屏诊断。"},
            {"settings", "features", 1, "ks_settings_r0_prompt", "驱动提示", "勾选后，驱动未启用或权限不足时不再自动弹出提示。"},
            {"settings", "features", 1, "ks_settings_bugcheck_install", "蓝屏诊断", "本次安装蓝屏诊断画面，驱动卸载或系统重启后失效。"},
            // 设置窗口 › 在线扫描
            {"settings", "online_scan", 1, "", "在线扫描", "填写信誉服务的 API Key 后，才能在线查询文件信誉。"},
            {"settings", "online_scan", 1, "ks_settings_virustotal_key", "API 密钥", "填写 VirusTotal 等服务的 API Key，会保存在本机设置文件中。"},
            {"settings", "online_scan", 1, "ks_settings_online_scan_save", "保存", "保存填写的 API Key，清空后保存可删除。"},
            // 设置窗口 › MCP
            {"settings", "mcp", 1, "", "MCP 服务", "让 AI 助手通过本机管道调用 KSword，可读取并操作本机信息。"},
            {"settings", "mcp", 1, "mcp_service_status", "服务状态", "这里显示服务是否正在监听。"},
            {"settings", "mcp", 1, "mcp_service_start", "启用服务", "立即开始监听，连接的 AI 助手可读取并操作本机信息。"},
            {"settings", "mcp", 1, "mcp_config_preview", "客户端配置", "把这里的配置复制到 AI 客户端即可连接。"},
        };
        return rows;
    }
}
