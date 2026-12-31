#include "PageTourTables.h"

// ============================================================
// PageTourTable.Memory.cpp
// 作用：逐页首次引导步骤表——内存 Dock（实验页除外）。
// 格式与规则见 PageTourTables.h：每行一个步骤，同一页的行连续排列。
// 说明：系统内存审计、物理页归因、GPU 与分配历史、Hyper-V 都是只含子页的容器，
//      当前页总是落在最深一层子页上，步骤只写在各子页下；
//      子页共用的页头按钮（刷新快照、扫描物理页、采集证据等）分散到最相关的子页里介绍。
// ============================================================

namespace ks::ui::page_tours
{
    const QVector<PageTourRow>& MemoryRows()
    {
        // rows：本分组全部步骤；每行依次为 宿主键 / 页 id / 版本 / 目标 objectName / 标题 / 正文。
        static const QVector<PageTourRow> rows{
            // ---- 内存 › 进程与模块（进程选择只在这一页介绍） ----
            {"memory", "process_module", 1, "", "进程与模块", "选定目标进程，查看它加载的模块"},
            {"memory", "process_module", 1, "ks_memory_target_process", "选择目标", "在上方选进程后点“附加”，或按住准星拖到目标窗口上。"},
            {"memory", "process_module", 1, "ks_memory_process_table", "进程列表", "同名进程可按工作集区分，双击一行直接附加。"},
            {"memory", "process_module", 1, "ks_memory_module_table", "模块列表", "列出目标加载的模块，双击一行到内存工作台查看。"},
            // ---- 内存 › 内存区域 ----
            {"memory", "regions", 1, "", "内存区域", "查看进程内存的分布、属性和来源"},
            {"memory", "regions", 1, "ks_memory_region_refresh", "刷新区域", "需先附加进程，目标内存有变化时点这里重新枚举。"},
            {"memory", "regions", 1, "ks_memory_region_filters", "过滤条件", "默认只看已提交且可读的区域，取消勾选可看全部。"},
            {"memory", "regions", 1, "ks_memory_region_table", "区域表", "双击一行跳到该地址，在内存工作台中查看。"},
            // ---- 内存 › 内存搜索 ----
            {"memory", "search", 1, "", "内存搜索", "在进程内存中搜索数值或文本"},
            {"memory", "search", 1, "ks_memory_search_condition", "搜索条件", "先选数据类型再填值，类型须与内存中的格式一致。"},
            {"memory", "search", 1, "ks_memory_search_first_scan", "首次扫描", "先全新搜索一遍，再用“再次扫描”逐步缩小结果。"},
            {"memory", "search", 1, "ks_memory_search_table", "扫描结果", "列出命中的地址和当前值，双击一行跳转查看。"},
            // ---- 内存 › 内核可执行页 ----
            {"memory", "kernel_executable", 1, "", "内核可执行页", "列出内核中可执行的内存页，以及所属模块和风险标志。"},
            {"memory", "kernel_executable", 1, "ks_memory_kernel_exec_refresh", "开始扫描", "需先加载内核驱动，点这里扫描一次。"},
            {"memory", "kernel_executable", 1, "ks_memory_kernel_exec_table", "可执行页表", "默认只列带风险标志的页，点工具行末尾的“全部”标签可看全部。"},
            {"memory", "kernel_executable", 1, "ks_memory_kernel_exec_detail", "页详情", "选中一行后，在下方查看该页的完整字段。"},
            // ---- 内存 › 内核内存证据 ----
            {"memory", "kernel_evidence", 1, "", "内核内存证据", "查看内核模块代码等内存区域的权限、哈希和风险。"},
            {"memory", "kernel_evidence", 1, "ks_memory_kernel_evidence_params", "扫描参数", "可额外扫描非模块范围，勾选后必须填写起止地址。"},
            {"memory", "kernel_evidence", 1, "ks_memory_kernel_evidence_refresh", "刷新证据", "按当前参数采集一次，需先加载内核驱动。"},
            {"memory", "kernel_evidence", 1, "ks_memory_kernel_evidence_table", "证据表", "选中一行在下方查看详情，可用过滤框按关键字筛选。"},
            // ---- 内存 › PTE / VA 翻译 ----
            {"memory", "process_pte", 1, "", "地址翻译", "查看目标进程一段地址中每页是否驻留、共享或锁定。"},
            {"memory", "process_pte", 1, "ks_memory_process_pte_parameters", "翻译参数", "填起始地址和页数，地址留空时用工作台当前位置。"},
            {"memory", "process_pte", 1, "ks_memory_process_pte_refresh", "开始翻译", "需先附加进程，点“刷新”按参数采样一次。"},
            {"memory", "process_pte", 1, "ks_memory_process_pte_table", "翻译结果", "每行对应一页，选中后在下方查看完整字段。"},
            // ---- 内存 › 进程内存证据 ----
            {"memory", "process_evidence", 1, "", "进程内存证据", "逐页检查目标进程内存的保护、共享和映射，标出风险页。"},
            {"memory", "process_evidence", 1, "ks_memory_process_evidence_scope", "扫描范围", "起止地址留空即整个进程，最大行数限制单次采样量。"},
            {"memory", "process_evidence", 1, "ks_memory_process_evidence_refresh", "开始采集", "需先附加进程，默认只列出命中风险规则的页。"},
            {"memory", "process_evidence", 1, "ks_memory_process_evidence_table", "证据表", "选中一行在下方查看详情，可按文件或风险文本过滤。"},
            // ---- 内存 › 系统内存审计 › 物理分布（首次进入审计页落在这一页） ----
            {"memory", "system_audit.distribution", 1, "", "物理分布", "用图和明细说明整机物理内存分别被谁占用。"},
            {"memory", "system_audit.distribution", 1, "ks_memory_audit_refresh", "刷新快照", "手动重新采集整机快照；默认每 2 秒自动刷新，可在右侧暂停。"},
            {"memory", "system_audit.distribution", 1, "ks_memory_audit_distribution_chart", "分布图", "点击色块转到“物理页归因”，尚未扫描时会开始扫描。"},
            {"memory", "system_audit.distribution", 1, "ks_memory_audit_distribution_tree", "来源明细", "逐项列出字节数、占比和变化，展开查看下级来源。"},
            // ---- 内存 › 系统内存审计 › 用户态驻留 ----
            {"memory", "system_audit.user_residency", 1, "", "用户态驻留", "按进程列出驻留在物理内存中的私有页和共享页。"},
            {"memory", "system_audit.user_residency", 1, "ks_memory_audit_residency_scan", "深度扫描", "逐个读取进程的工作集，进程多时较慢，可中途停止。"},
            {"memory", "system_audit.user_residency", 1, "ks_memory_audit_user_residency_table", "驻留表", "每行是一个进程的一类内存来源，可按列排序比较。"},
            // ---- 内存 › 系统内存审计 › 内核进程快照 ----
            {"memory", "system_audit.processes", 1, "", "内核进程快照", "列出每个进程的私有驻留、工作集、提交量和缺页次数。"},
            {"memory", "system_audit.processes", 1, "ks_memory_audit_process_table", "进程表", "按私有驻留或增量排序，找出占用最多或增长最快的进程。"},
            {"memory", "system_audit.processes", 1, "ks_memory_audit_filter", "过滤", "按进程、类别、文件、标签或地址筛选各张表。"},
            // ---- 内存 › 系统内存审计 › Pool 标签 ----
            {"memory", "system_audit.pool_tags", 1, "", "内核池标签", "按四字节标签汇总内核池的分页与非分页占用。"},
            {"memory", "system_audit.pool_tags", 1, "ks_memory_audit_pool_tag_table", "标签表", "按变化列排序，可找出持续增长的标签。"},
            // ---- 内存 › 系统内存审计 › Big Pool 分配 ----
            {"memory", "system_audit.big_pool", 1, "", "大块池分配", "逐条列出较大的内核池分配，含地址、大小和标签。"},
            {"memory", "system_audit.big_pool", 1, "ks_memory_audit_big_pool_table", "分配表", "按大小或变化排序，找出占用最多的单次分配。"},
            // ---- 内存 › 系统内存审计 › 物理页归因 › 分类与页面状态（首次进入归因页落在这一页） ----
            {"memory", "system_audit.pfn.usage", 1, "", "分类与状态", "按用途统计物理页的数量和字节，并细分页面状态。"},
            {"memory", "system_audit.pfn.usage", 1, "ks_memory_pfn_scan", "扫描物理页", "逐页扫描全部物理内存，耗时较长，可点“取消扫描”停止。"},
            {"memory", "system_audit.pfn.usage", 1, "ks_memory_pfn_chart", "归因图", "点击色块查看该类页面的示例和映射。"},
            {"memory", "system_audit.pfn.usage", 1, "ks_memory_pfn_categories_table", "分类表", "点一行后，到“PFN 与映射”页查看该类的示例页。"},
            // ---- 内存 › 系统内存审计 › 物理页归因 › 最大后备对象身份 ----
            {"memory", "system_audit.pfn.identities", 1, "", "后备对象", "按文件、进程等来源汇总物理页，找出占用最多的对象。"},
            {"memory", "system_audit.pfn.identities", 1, "ks_memory_pfn_identities_table", "对象表", "双击一行，跳到该来源的首个物理页查看详情。"},
            {"memory", "system_audit.pfn.identities", 1, "ks_memory_pfn_filter", "筛选", "按来源名称、进程名或 PID 筛选这张表。"},
            // ---- 内存 › 系统内存审计 › 物理页归因 › PFN 与映射 ----
            {"memory", "system_audit.pfn.mappings", 1, "", "单页详情", "查看单个物理页的状态，以及哪些进程映射了它。"},
            {"memory", "system_audit.pfn.mappings", 1, "ks_memory_pfn_lookup", "输入页号", "填十六进制物理页号（非字节地址），按回车开始检查。"},
            {"memory", "system_audit.pfn.mappings", 1, "ks_memory_pfn_mappings_table", "映射表", "列出映射该页的进程、地址和文件，需先点“解析 PFN 映射”。"},
            {"memory", "system_audit.pfn.mappings", 1, "ks_memory_pfn_page_evidence", "页证据", "下方显示该页的分类、状态和来源线索。"},
            // ---- 内存 › 系统内存审计 › 物理页归因 › 覆盖范围与证据 ----
            {"memory", "system_audit.pfn.evidence", 1, "", "覆盖与证据", "汇总扫描时间、覆盖率和各数据源的读取状态。"},
            {"memory", "system_audit.pfn.evidence", 1, "ks_memory_pfn_export", "导出证据", "把本次扫描结果保存为文件，可选附带全部映射。"},
            // ---- 内存 › 系统内存审计 › 物理页归因 › 消费者覆盖 ----
            {"memory", "system_audit.pfn.coverage", 1, "", "消费者覆盖", "每类用途中已查明归属与未查明的部分各占多少字节。"},
            {"memory", "system_audit.pfn.coverage", 1, "ks_memory_pfn_scan", "先扫描", "数据来自上方“扫描物理页”，未扫描时表格为空。"},
            // ---- 内存 › 系统内存审计 › 物理页归因 › 对象与已观测消费者 ----
            {"memory", "system_audit.pfn.objects", 1, "", "映射对象", "列出进程映射的文件对象及其证据，最多显示 300 行。"},
            {"memory", "system_audit.pfn.objects", 1, "ks_memory_pfn_resolve_mappings", "先解析映射", "先点“解析 PFN 映射”才有数据，旁边的秒数限制解析时长。"},
            // ---- 内存 › 系统内存审计 › 物理页归因 › 页表、栈与池消费者 ----
            {"memory", "system_audit.pfn.page_consumers", 1, "", "页表与栈", "列出被页表、内核栈和大块池占用的物理页。"},
            {"memory", "system_audit.pfn.page_consumers", 1, "ks_memory_pfn_resolve_mappings", "先解析映射", "需要先点“解析 PFN 映射”，最多显示 300 行。"},
            // ---- 内存 › 系统内存审计 › 物理页归因 › GPU 与分配历史 › GPU 消费者 ----
            {"memory", "system_audit.pfn.consumers.gpu", 1, "", "显卡消费者", "查看各进程和系统占用的显卡内存，每行一项指标。"},
            {"memory", "system_audit.pfn.consumers.gpu", 1, "ks_memory_consumers_gpu_collect", "采集显卡", "读取一次显卡内存计数，进度显示在下方，可停止。"},
            {"memory", "system_audit.pfn.consumers.gpu", 1, "ks_memory_consumers_gpu_table", "指标表", "列出指标、所属进程、字节数和采样时间。"},
            // ---- 内存 › 系统内存审计 › 物理页归因 › GPU 与分配历史 › Pool 分配分析 ----
            {"memory", "system_audit.pfn.consumers.pool_analysis", 1, "", "池分配分析", "分析录制好的内核池分配记录，按标签或调用栈汇总。"},
            {"memory", "system_audit.pfn.consumers.pool_analysis", 1, "pool_analysis_open", "打开录制", "选择用“采集池分配历史”录好的文件，开始分析。"},
            {"memory", "system_audit.pfn.consumers.pool_analysis", 1, "pool_analysis_grouping", "汇总方式", "可按池标签、完整调用栈或历史模块分组查看。"},
            {"memory", "system_audit.pfn.consumers.pool_analysis", 1, "pool_analysis_frames", "调用栈", "选中一行后在下方查看调用栈，可解析本地符号。"},
            // ---- 内存 › 系统内存审计 › 物理页归因 › GPU 与分配历史 › 录制输出 ----
            {"memory", "system_audit.pfn.consumers.recorder", 1, "", "录制输出", "显示池分配录制命令的原始输出，录制失败时在这里排查。"},
            {"memory", "system_audit.pfn.consumers.recorder", 1, "ks_memory_consumers_trace_start", "录制池分配", "选好保存位置后开始系统级录制，占用约 32 MB 缓冲，到时自动保存。"},
            {"memory", "system_audit.pfn.consumers.recorder", 1, "ks_memory_consumers_trace_stop", "提前保存", "录制中可提前结束并保存，清理失败时会变为重试。"},
            // ---- 内存 › 系统内存审计 › Hyper-V › 分区与实用虚拟机（首次进入 Hyper-V 页落在这一页） ----
            {"memory", "system_audit.hyperv.partitions", 1, "", "虚拟机内存", "列出虚拟机、WSL 和容器分区占用的物理内存。"},
            {"memory", "system_audit.hyperv.partitions", 1, "ks_memory_hyperv_collect", "采集证据", "读取一次宿主和各分区的内存数据，重复采集可比较变化。"},
            {"memory", "system_audit.hyperv.partitions", 1, "ks_memory_hyperv_chart", "分区占用图", "点击色块定位到分区列表中的对应分区。"},
            {"memory", "system_audit.hyperv.partitions", 1, "ks_memory_hyperv_partitions_table", "分区列表", "选中一行后，在下方查看该分区的详细信息。"},
            // ---- 内存 › 系统内存审计 › Hyper-V › 宿主内存证据 ----
            {"memory", "system_audit.hyperv.host", 1, "", "宿主证据", "列出宿主机的各项内存计数，以及各自在统计中的作用。"},
            {"memory", "system_audit.hyperv.host", 1, "ks_memory_hyperv_export", "导出证据", "把本次采集结果保存为文件，便于留档或对比。"},
            // ---- 内存 › 系统内存审计 › Hyper-V › 宿主进程视图 ----
            {"memory", "system_audit.hyperv.processes", 1, "", "宿主进程", "列出宿主进程的工作集、私有提交和关联分区线索。"},
            {"memory", "system_audit.hyperv.processes", 1, "ks_memory_hyperv_filter", "筛选", "按分区、所有者或标识筛选，清空后显示全部。"},
            // ---- 内存 › 系统内存审计 › Hyper-V › 数据源覆盖情况 ----
            {"memory", "system_audit.hyperv.providers", 1, "", "数据源覆盖", "列出每个数据来源是否读取成功，以及返回的行数。"},
            {"memory", "system_audit.hyperv.providers", 1, "ks_memory_hyperv_collect", "先采集", "表格为空时，先点上方“采集 Hyper-V 证据”。"},
            // ---- 内存 › 系统内存审计 › Hyper-V › 解读与快照对照 ----
            {"memory", "system_audit.hyperv.interpretation", 1, "", "解读与对照", "说明各项数字的含义，并与物理页扫描结果对照。"},
            {"memory", "system_audit.hyperv.interpretation", 1, "ks_memory_audit_pfn_scan", "补充对照", "先完成上方的“PFN 深度归因”，这里才有对照数字。"},
            // ---- 内存 › 篡改检测（DDMA 路径会改写磁盘扇区，提示里保留这一风险） ----
            {"memory", "tamper_detection", 1, "", "篡改检测", "用多条读取路径逐页比对同一段内存，找出被篡改的页。"},
            {"memory", "tamper_detection", 1, "ks_memory_tamper_target", "检查范围", "选模块或自定义起始地址，页数乘轮数决定耗时。"},
            {"memory", "tamper_detection", 1, "ks_memory_tamper_paths", "读取路径", "至少勾选两条；DDMA 路径会修改磁盘扇区再还原，较慢。"},
            {"memory", "tamper_detection", 1, "ks_memory_tamper_run", "开始检查", "需先附加进程，进度显示在按钮旁，可随时停止。"},
        };
        return rows;
    }
}
