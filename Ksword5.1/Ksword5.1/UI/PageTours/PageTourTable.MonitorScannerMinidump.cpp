#include "PageTourTables.h"

// ============================================================
// PageTourTable.MonitorScannerMinidump.cpp
// 作用：逐页首次引导步骤表——监控、扫描器、转储分析。
// 格式与规则见 PageTourTables.h：每行一个步骤，同一页的行连续排列。
// ============================================================

namespace ks::ui::page_tours
{
    const QVector<PageTourRow>& MonitorScannerMinidumpRows()
    {
        // rows：本分组全部步骤；每行依次为 宿主键 / 页 id / 版本 / 目标 objectName / 标题 / 正文。
        static const QVector<PageTourRow> rows{
            // ---- 监控 › 进程定向 ----
            {"monitor", "process-trace", 1, "", "进程定向", "盯住指定进程，记录它的关键行为"},
            {"monitor", "process-trace", 1, "ks_process_trace_available_table", "选择目标", "双击左侧进程加入监控目标，也可输入 PID 或启动新程序。"},
            {"monitor", "process-trace", 1, "ks_process_trace_start", "开始监控", "加入目标后点开始才记录事件，监控期间不能增删目标。"},
            {"monitor", "process-trace", 1, "ks_process_trace_event_table", "事件列表", "双击事件查看完整字段，上方时间轴可拖动选择时间段。"},
            // ---- 监控 › 内核回调 ----
            {"monitor", "kernel-callback", 1, "", "内核回调", "借助驱动实时记录进程、线程等事件"},
            {"monitor", "kernel-callback", 1, "ks_kernel_callback_settings", "采集设置", "勾选要记录的事件类别，勾选“文件（高频）”时事件量很大。"},
            {"monitor", "kernel-callback", 1, "ks_kernel_callback_start", "开始采集", "按勾选的类别开始记录，需要驱动已加载。"},
            {"monitor", "kernel-callback", 1, "ks_kernel_callback_event_table", "事件与详情", "选中一行，下方显示该事件的完整字段。"},
            // ---- 监控 › 直接内核调用 ----
            {"monitor", "direct-kernel-call", 1, "", "直接内核调用", "找出不经系统接口直接发起的系统调用"},
            {"monitor", "direct-kernel-call", 1, "monitor_process_selector", "目标进程", "选择或输入要盯住的进程，留空时需勾选“全局采集”，事件会很多。"},
            {"monitor", "direct-kernel-call", 1, "ks_direct_kernel_call_start", "开始监控", "按当前设置开始记录系统调用及其调用地址。"},
            {"monitor", "direct-kernel-call", 1, "ks_direct_kernel_call_event_table", "调用记录", "双击一行查看这次调用的完整字段。"},
            // ---- 监控 › WinAPI › API 事件（进入 WinAPI 时默认显示的子页） ----
            {"monitor", "winapi-events", 1, "", "WinAPI", "记录指定进程调用的系统 API"},
            {"monitor", "winapi-events", 1, "ks_winapi_target_section", "选择目标", "输入进程名或 PID，再从下拉候选中选中目标进程。"},
            {"monitor", "winapi-events", 1, "ks_winapi_start", "启动监控", "会向目标进程注入监控模块，少数程序注入后可能崩溃。"},
            {"monitor", "winapi-events", 1, "ks_winapi_event_table", "API 事件", "每行是一次 API 调用，选中后下方显示属性和参数。"},
            // ---- 监控 › WinAPI › API 覆盖 ----
            {"monitor", "winapi-coverage", 1, "", "API 覆盖", "查看哪些 API 已被监控、哪些没有及原因，启动监控后才有数据。"},
            {"monitor", "winapi-coverage", 1, "ks_winapi_coverage_table", "覆盖列表", "每行一个 API 的覆盖状态和原因，可按进程和关键字筛选。"},
            {"monitor", "winapi-coverage", 1, "ks_winapi_event_rules", "事件规则", "前置规则直接丢弃事件且不能恢复，后置规则只从列表隐藏。"},
            // ---- 监控 › WMI ----
            {"monitor", "wmi", 1, "", "WMI", "订阅并查看 WMI 事件"},
            {"monitor", "wmi", 1, "ks_wmi_event_classes", "选择事件类", "勾选要订阅的事件类，可在下方填写 WHERE 条件缩小范围。"},
            {"monitor", "wmi", 1, "ks_wmi_start", "开始订阅", "按勾选的事件类开始接收事件，勾选越多事件越多。"},
            {"monitor", "wmi", 1, "ks_wmi_event_table", "事件结果", "双击一行查看这条事件的完整内容。"},
            // ---- 监控 › ETW监控 ----
            {"monitor", "etw", 1, "", "ETW监控", "订阅系统事件追踪，记录进程、文件等活动"},
            {"monitor", "etw", 1, "ks_etw_preset_providers", "选择来源", "左侧勾选常用模板，右侧可从系统全部来源中搜索勾选。"},
            {"monitor", "etw", 1, "ks_etw_start", "开始监听", "按勾选的来源开始记录，事件会同时存档到磁盘。"},
            {"monitor", "etw", 1, "ks_etw_event_table", "事件列表", "双击一行查看这条事件的完整字段。"},
            // ---- 监控 › ARK 风险中心（筛选标签、判定列与说明条三步由公共层自动追加） ----
            {"monitor", "ark-risk", 1, "", "ARK 风险中心", "汇总各项内核检查发现的风险"},
            {"monitor", "ark-risk", 1, "ks_ark_risk_refresh", "刷新风险", "通过驱动只读汇总各项检查结果，需要驱动已加载。"},
            {"monitor", "ark-risk", 1, "ks_ark_risk_table", "风险列表", "选中一行，下方显示这条发现的证据详情。"},
            // ---- 监控事件详情窗 › 属性 ----
            {"monitor_event_detail", "fields", 1, "", "事件详情", "显示这条事件的全部字段，可以边看列表边对照。"},
            {"monitor_event_detail", "fields", 1, "ks_monitor_event_fields", "字段", "按分组列出事件属性，可搜索或导出全部字段。"},
            // ---- 监控事件详情窗 › 原始数据 ----
            {"monitor_event_detail", "raw", 1, "", "原始数据", "事件来源提交的原始内容，便于核对字段是否完整。"},
            {"monitor_event_detail", "raw", 1, "code_editor", "原始内容", "只读显示，可按 Ctrl+F 查找或复制其中的文字。"},
            // ---- 杂项 › 扫描器 › 可视化分析 › 十六进制（打开扫描器时默认显示的页） ----
            {"misc", "misc.scanner:analysis:hex", 1, "", "扫描器", "解析可执行文件或光盘镜像的结构，扫描与分析不改文件。"},
            {"misc", "misc.scanner:analysis:hex", 1, "scanner_target_path", "选择文件", "填写或浏览要分析的文件，支持 PE、ELF、Mach-O 和 ISO 镜像。"},
            {"misc", "misc.scanner:analysis:hex", 1, "ks_scanner_scan", "开始扫描", "在后台解析文件结构，结果显示在下方各页签。"},
            {"misc", "misc.scanner:analysis:hex", 1, "binary_overview_bar", "文件概览", "扫描后色条标出各区段的位置，点击跳到对应字节。"},
            // ---- 杂项 › 扫描器 › 可视化分析 › 反汇编 ----
            {"misc", "misc.scanner:analysis:disasm", 1, "", "反汇编", "把当前位置的字节按指令显示，只读查看。"},
            {"misc", "misc.scanner:analysis:disasm", 1, "scanner_analysis_address", "地址跳转", "左侧选文件偏移、RVA 或 VA，带 0x 按十六进制，回车跳转。"},
            // ---- 杂项 › 扫描器 › 可视化分析 › 文本 ----
            {"misc", "misc.scanner:analysis:text", 1, "", "文本", "把当前位置的字节按文本显示，便于查找字符串。"},
            {"misc", "misc.scanner:analysis:text", 1, "scanner_analysis_address", "地址跳转", "左侧选文件偏移、RVA 或 VA，带 0x 按十六进制，回车跳转。"},
            // ---- 杂项 › 扫描器 › 可视化分析 › 对比 ----
            {"misc", "misc.scanner:analysis:compare", 1, "", "对比", "列出两次读取之间发生变化的字节。"},
            {"misc", "misc.scanner:analysis:compare", 1, "scanner_analysis_address", "地址跳转", "左侧选文件偏移、RVA 或 VA，带 0x 按十六进制，回车跳转。"},
            // ---- 杂项 › 扫描器 › 可视化分析 › C 伪代码 ----
            {"misc", "misc.scanner:analysis:pseudocode", 1, "", "C 伪代码", "把当前位置的指令还原成近似的 C 代码，便于阅读。"},
            {"misc", "misc.scanner:analysis:pseudocode", 1, "scanner_analysis_address", "地址跳转", "左侧选文件偏移、RVA 或 VA，带 0x 按十六进制，回车跳转。"},
            // ---- 杂项 › 扫描器 › 结构化扫描（扫描前；扫描后的结果页 id 每次不同，不单独引导） ----
            {"misc", "misc.scanner:inspection", 1, "", "结构化扫描", "扫描后按类别列出文件结构和攻击路径等解析结果。"},
            {"misc", "misc.scanner:inspection", 1, "scanner_target_path", "选择文件", "填写或浏览要分析的文件，支持 PE、ELF、Mach-O 和 ISO 镜像。"},
            {"misc", "misc.scanner:inspection", 1, "ks_scanner_scan", "开始扫描", "在后台解析文件结构，结果显示在下方各页签。"},
            // ---- 杂项 › 扫描器 › 安全字节编辑 ----
            {"misc", "misc.scanner:editor", 1, "", "安全字节编辑", "按偏移等长替换文件中的字节，会直接改写原文件。"},
            {"misc", "misc.scanner:editor", 1, "ks_scanner_offset", "填写偏移", "输入文件偏移，带 0x 按十六进制，右侧按钮填入分析页位置。"},
            {"misc", "misc.scanner:editor", 1, "ks_scanner_replacement", "替换字节", "按十六进制填写，字节数须与原内容相同，不能插入或删除。"},
            {"misc", "misc.scanner:editor", 1, "ks_scanner_apply", "核对并应用", "确认后直接改写原文件且不可撤销，建议保留备份勾选。"},
            // ---- 杂项 › 转储分析（尚未解析时） ----
            {"misc", "misc.minidump", 1, "", "转储分析", "打开内存转储文件，查看崩溃现场"},
            {"misc", "misc.minidump", 1, "ksword_minidump_path_input", "选择转储", "选择 .dmp 文件，或点“系统转储”打开系统蓝屏转储目录。"},
            {"misc", "misc.minidump", 1, "ksword_minidump_parse", "解析", "在后台解析并给出诊断结论，可随时停止，不会修改文件。"},
            {"misc", "misc.minidump", 1, "ksword_minidump_crash_history", "崩溃历史", "不打开转储也能查看最近 30 天的系统蓝屏记录。"},
            // ---- 杂项 › 转储分析 › 诊断结论 ----
            {"misc", "misc.minidump:minidump.tab.analysis", 1, "", "诊断结论", "汇总停止码、肇事模块和处理建议，其余页签是结论的依据。"},
            {"misc", "misc.minidump:minidump.tab.analysis", 1, "ksword_minidump_export", "导出报告", "把全部解析结果保存为文本文件，便于留档或发给他人。"},
            // ---- 杂项 › 转储分析 › 肇事模块 ----
            {"misc", "misc.minidump:minidump.tab.blame", 1, "", "肇事模块", "按可能性列出导致崩溃的模块及判断依据。"},
            {"misc", "misc.minidump:minidump.tab.blame", 1, "ks_minidump_blame_table", "证据", "每行一个可疑模块，证据列写明被怀疑的原因。"},
            // ---- 杂项 › 转储分析 › 概览 ----
            {"misc", "misc.minidump:minidump.tab.overview", 1, "", "概览", "转储类型、系统版本、崩溃时间等基本信息。"},
            {"misc", "misc.minidump:minidump.tab.overview", 1, "ks_minidump_overview_table", "属性与值", "转储类型不同，后面能看到的页签也不同。"},
            // ---- 杂项 › 转储分析 › 异常信息 ----
            {"misc", "misc.minidump:minidump.tab.exception", 1, "", "异常信息", "停止码或异常代码，以及各参数的含义。"},
            {"misc", "misc.minidump:minidump.tab.exception", 1, "ks_minidump_exception_table", "属性与值", "逐项列出异常代码和参数，可据此查找崩溃原因。"},
            // ---- 杂项 › 转储分析 › 崩溃现场 ----
            {"misc", "misc.minidump:minidump.tab.execution_context", 1, "", "崩溃现场", "崩溃时所在处理器、线程和进程的快照。"},
            {"misc", "misc.minidump:minidump.tab.execution_context", 1, "ks_minidump_context_table", "属性与值", "逐项列出崩溃时刻的处理器、线程和进程信息。"},
            // ---- 杂项 › 转储分析 › 调用栈 ----
            {"misc", "misc.minidump:minidump.tab.stack", 1, "", "调用栈", "崩溃线程的调用帧，帧号越小越接近崩溃位置。"},
            {"misc", "misc.minidump:minidump.tab.stack", 1, "ks_minidump_stack_table", "帧来源", "来源标为“栈扫描（可能误报）”的帧是推测出来的，仅供参考。"},
            // ---- 杂项 › 转储分析 › 崩溃历史 ----
            {"misc", "misc.minidump:minidump.tab.crash_history", 1, "", "崩溃历史", "最近 30 天的系统蓝屏与异常关机记录。"},
            {"misc", "misc.minidump:minidump.tab.crash_history", 1, "ks_minidump_crash_history_table", "直接解析", "双击有转储文件的记录，可直接解析该转储。"},
            // ---- 杂项 › 转储分析 › 池标记 ----
            {"misc", "misc.minidump:minidump.tab.pool_tags", 1, "", "池标记", "转储中出现的内存池标记及可能所属的驱动。"},
            {"misc", "misc.minidump:minidump.tab.pool_tags", 1, "ks_minidump_pool_tag_table", "标记来源", "按映像中出现的标记推测所属模块，结果仅供参考。"},
            // ---- 杂项 › 转储分析 › 符号 ----
            {"misc", "misc.minidump:minidump.tab.symbols", 1, "", "符号", "每个模块是否找到匹配的符号文件，缺失时只显示偏移。"},
            {"misc", "misc.minidump:minidump.tab.symbols", 1, "ksword_minidump_symbol_input", "符号路径", "填写自己驱动的 PDB 所在目录，重新解析后可显示函数名。"},
            // ---- 杂项 › 转储分析 › 寄存器 ----
            {"misc", "misc.minidump:minidump.tab.registers", 1, "", "寄存器", "崩溃时刻各寄存器的值及其解读。"},
            {"misc", "misc.minidump:minidump.tab.registers", 1, "ks_minidump_register_table", "解读", "解读列对部分寄存器的值给出说明。"},
            // ---- 杂项 › 转储分析 › 流目录（应用转储） ----
            {"misc", "misc.minidump:minidump.tab.streams", 1, "", "流目录", "应用转储文件内部各数据流的类型、位置和大小。"},
            {"misc", "misc.minidump:minidump.tab.streams", 1, "ks_minidump_stream_table", "说明", "说明列解释每一项记录的内容。"},
            // ---- 杂项 › 转储分析 › 数据布局（系统转储） ----
            {"misc", "misc.minidump:minidump.tab.layout", 1, "", "数据布局", "系统转储文件内部各数据块的位置和大小。"},
            {"misc", "misc.minidump:minidump.tab.layout", 1, "ks_minidump_stream_table", "说明", "说明列解释每一项记录的内容。"},
            // ---- 杂项 › 转储分析 › 模块（应用转储） ----
            // 版本 2：列组一步改为逐个按下 A、B（、C）演示（“目标名#a/b/c”），看过旧版引导的用户再看一次。
            {"misc", "misc.minidump:minidump.tab.modules", 2, "", "模块", "转储中记录的程序模块及其版本、符号信息。"},
            {"misc", "misc.minidump:minidump.tab.modules", 2, "ks_minidump_module_table#a", "A：位置与版本", "看基址、大小、时间戳和版本。"},
            {"misc", "misc.minidump:minidump.tab.modules", 2, "ks_minidump_module_table#b", "B：符号信息", "看 PDB 文件名、GUID/Age 和校验和，用来匹配符号。"},
            // ---- 杂项 › 转储分析 › 驱动（系统转储） ----
            {"misc", "misc.minidump:minidump.tab.drivers", 2, "", "驱动", "系统转储中记录的驱动及其版本、符号信息。"},
            {"misc", "misc.minidump:minidump.tab.drivers", 2, "ks_minidump_module_table#a", "A：位置与版本", "看基址、大小、时间戳和版本。"},
            {"misc", "misc.minidump:minidump.tab.drivers", 2, "ks_minidump_module_table#b", "B：符号信息", "看 PDB 文件名、GUID/Age 和校验和，用来匹配符号。"},
            // ---- 杂项 › 转储分析 › 线程 ----
            {"misc", "misc.minidump:minidump.tab.threads", 2, "", "线程", "转储中记录的线程及其状态和起始地址。"},
            {"misc", "misc.minidump:minidump.tab.threads", 2, "ks_minidump_thread_table#a", "A：执行位置", "看线程状态、名称和指令指针停在哪个模块。"},
            {"misc", "misc.minidump:minidump.tab.threads", 2, "ks_minidump_thread_table#b", "B：起点与耗时", "看起始地址和所属模块、CPU 时间和 TEB。"},
            {"misc", "misc.minidump:minidump.tab.threads", 2, "ks_minidump_thread_table#c", "C：栈与调度", "看栈基址、栈大小、挂起计数和优先级。"},
            // ---- 杂项 › 转储分析 › 内存区域 ----
            {"misc", "misc.minidump:minidump.tab.memory", 2, "", "内存区域", "转储捕获的内存区域及其状态和保护属性。"},
            {"misc", "misc.minidump:minidump.tab.memory", 2, "ks_minidump_memory_table#a", "A：状态与保护", "看每个区域的大小、状态和保护属性。"},
            {"misc", "misc.minidump:minidump.tab.memory", 2, "ks_minidump_memory_table#b", "B：类型与来源", "看区域类型和数据来源。"},
            // ---- 杂项 › 转储分析 › 内存查看器 › 十六进制（打开内存查看器时默认显示的页） ----
            {"misc", "misc.minidump:minidump.tab.memory_view/snapshot:hex", 1, "", "内存查看器", "读取转储中捕获的内存，按十六进制或反汇编查看。"},
            {"misc", "misc.minidump:minidump.tab.memory_view/snapshot:hex", 1, "ks_minidump_memory_address", "输入地址", "输入虚拟地址或“模块名+偏移”，十六进制请加 0x 前缀。"},
            {"misc", "misc.minidump:minidump.tab.memory_view/snapshot:hex", 1, "ks_minidump_memory_read", "读取", "按所选大小读取，地址不在捕获范围时会说明原因。"},
            // ---- 杂项 › 转储分析 › 内存查看器 › 反汇编 ----
            {"misc", "misc.minidump:minidump.tab.memory_view/snapshot:disasm", 1, "", "反汇编", "把当前位置的字节按指令显示，只读查看。"},
            {"misc", "misc.minidump:minidump.tab.memory_view/snapshot:disasm", 1, "ks_minidump_memory_address", "输入地址", "输入虚拟地址或“模块名+偏移”，十六进制请加 0x 前缀。"},
            // ---- 杂项 › 转储分析 › 内存查看器 › 文本 ----
            {"misc", "misc.minidump:minidump.tab.memory_view/snapshot:text", 1, "", "文本", "把当前位置的字节按文本显示，便于查找字符串。"},
            {"misc", "misc.minidump:minidump.tab.memory_view/snapshot:text", 1, "ks_minidump_memory_address", "输入地址", "输入虚拟地址或“模块名+偏移”，十六进制请加 0x 前缀。"},
            // ---- 杂项 › 转储分析 › 内存查看器 › 对比 ----
            {"misc", "misc.minidump:minidump.tab.memory_view/snapshot:compare", 1, "", "对比", "列出两次读取之间发生变化的字节。"},
            {"misc", "misc.minidump:minidump.tab.memory_view/snapshot:compare", 1, "ks_minidump_memory_address", "输入地址", "输入虚拟地址或“模块名+偏移”，十六进制请加 0x 前缀。"},
            // ---- 杂项 › 转储分析 › 内存查看器 › C 伪代码 ----
            {"misc", "misc.minidump:minidump.tab.memory_view/snapshot:pseudocode", 1, "", "C 伪代码", "把当前位置的指令还原成近似的 C 代码，便于阅读。"},
            {"misc", "misc.minidump:minidump.tab.memory_view/snapshot:pseudocode", 1, "ks_minidump_memory_address", "输入地址", "输入虚拟地址或“模块名+偏移”，十六进制请加 0x 前缀。"},
            // ---- 杂项 › 转储分析 › 句柄 ----
            {"misc", "misc.minidump:minidump.tab.handles", 2, "", "句柄", "转储中记录的句柄及其类型和对象名。"},
            {"misc", "misc.minidump:minidump.tab.handles", 2, "ks_minidump_handle_table#a", "A：对象", "看句柄类型、对象名和属性。"},
            {"misc", "misc.minidump:minidump.tab.handles", 2, "ks_minidump_handle_table#b", "B：访问与计数", "看访问掩码、句柄计数和指针计数。"},
            // ---- 杂项 › 转储分析 › 已卸载模块 ----
            {"misc", "misc.minidump:minidump.tab.unloaded", 1, "", "已卸载模块", "崩溃前已卸载的模块，可帮助排查残留调用。"},
            {"misc", "misc.minidump:minidump.tab.unloaded", 1, "ks_minidump_unloaded_table", "模块列表", "用基址和大小判断崩溃地址是否落在已卸载模块里。"},
            // ---- 杂项 › 转储分析 › 报告 ----
            {"misc", "misc.minidump:minidump.tab.report", 1, "", "报告", "全部解析结果的文字版，可搜索、复制或导出。"},
            {"misc", "misc.minidump:minidump.tab.report", 1, "ksword_minidump_export", "导出报告", "把全部解析结果保存为文本文件，便于留档或发给他人。"},
        };
        return rows;
    }
}
