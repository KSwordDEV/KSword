#include "PageTourTables.h"

// ============================================================
// PageTourTable.FileRegistryHandle.cpp
// 作用：逐页首次引导步骤表——文件、注册表、句柄 Dock 及其对话框。
// 格式与规则见 PageTourTables.h：每行一个步骤，同一页的行连续排列。
// ============================================================

namespace ks::ui::page_tours
{
    const QVector<PageTourRow>& FileRegistryHandleRows()
    {
        // rows：本分组全部步骤；每行依次为 宿主键 / 页 id / 版本 / 目标名（ks_tour_target 属性或已有 objectName）/ 标题 / 正文。
        static const QVector<PageTourRow> rows{
            // ---- 文件 Dock ----
            // 文件管理
            {"file", "file.tab.manager", 1, "", "文件管理器", "浏览和管理文件，查看占用与属性"},
            {"file", "file.tab.manager", 1, "ks_file_left_list", "双栏文件列表", "左右两栏各自浏览目录，可把选中项复制或移动到另一栏。"},
            {"file", "file.tab.manager", 1, "ks_file_left_path", "地址栏", "点击地址栏空白处可直接输入路径，按回车跳转。"},
            {"file", "file.tab.manager", 1, "ks_file_left_read_mode", "读取方式", "可改用原始卷或驱动方式读取目录，找出常规列表里看不到的文件。"},
            // 快速文件搜索
            {"file", "file.tab.ntfs_index", 1, "", "快速文件搜索", "读取 NTFS 索引，按文件名快速搜索"},
            {"file", "file.tab.ntfs_index", 1, "ntfs_volume", "选择磁盘", "选择要搜索的本地 NTFS 磁盘，需要管理员权限。"},
            {"file", "file.tab.ntfs_index", 1, "ntfs_search", "扫描并搜索", "首次会读取整盘文件列表，耗时较长，之后再搜索很快。"},
            {"file", "file.tab.ntfs_index", 1, "ks_ntfs_results", "搜索结果", "双击结果可在文件管理页定位到该文件。"},
            // 空间分布
            {"file", "file.tab.disk_space", 1, "", "空间分布", "查看各文件夹占用的磁盘空间"},
            {"file", "file.tab.disk_space", 1, "disk_space_scope_picker", "选择范围", "在目录树中选中要统计的磁盘或文件夹。"},
            {"file", "file.tab.disk_space", 1, "disk_space_scan", "开始扫描", "统计所选范围的占用，只读取不修改；MFT 快速扫描需要管理员权限。"},
            {"file", "file.tab.disk_space", 1, "disk_space_map", "空间分布图", "方块越大占用越多，悬停可看详情，双击文件夹可进入。"},
            // 存储控制器（页面由杂项 Dock 的代码构建，这里只写用途说明）
            {"file", "file.tab.storage_controller", 1, "", "存储控制器", "直接查看磁盘控制器，写入可能损坏数据"},
            // 文件恢复
            {"file", "file.tab.recovery", 1, "", "找回误删文件", "扫描并找回 NTFS 磁盘上误删的文件"},
            {"file", "file.tab.recovery", 1, "ks_file_recovery_volume", "选择卷", "选择要找回误删文件的 NTFS 卷。"},
            {"file", "file.tab.recovery", 1, "ks_file_recovery_scan", "扫描误删", "读取磁盘文件表，列出仍可恢复的已删除文件，分区越大越慢。"},
            {"file", "file.tab.recovery", 1, "ks_file_recovery_export", "恢复选中", "把选中文件导出到其它分区，避免覆盖还没恢复的数据。"},
            // IRP 构造
            {"file", "file.tab.irpbuilder", 1, "", "IRP 构造", "手工构造请求直接发给驱动，用于调试"},
            {"file", "file.tab.irpbuilder", 1, "ks_irp_preset", "常用预设", "选一个常用操作自动填好参数，不会立即发送。"},
            {"file", "file.tab.irpbuilder", 1, "ks_irp_target_path", "目标路径", "填写要发请求的文件或目录，也可用右侧按钮选择。"},
            {"file", "file.tab.irpbuilder", 1, "ks_irp_send", "构造并发送", "按当前参数交给驱动发送，写入或电源类请求可能损坏数据甚至蓝屏。"},
            // 资源管理器记录
            {"file", "file.tab.explorer_recall", 1, "", "资源管理器记录", "查看资源管理器留下的文件夹历史、任务栏程序和最近项目。"},
            {"file", "file.tab.explorer_recall", 1, "explorerRecallViews", "记录分类", "切换不同分类查看记录，双击一条记录可在文件管理页定位。"},
            {"file", "file.tab.explorer_recall", 1, "recallRefresh", "刷新当前列表", "重新读取当前分类的记录，只读取不修改。"},

            // ---- 注册表 Dock ----
            // 注册表编辑 › 值列表
            {"registry", "registry.values", 1, "", "注册表编辑", "浏览和修改注册表键值"},
            {"registry", "registry.values", 1, "ks_registry_key_tree", "注册表键树", "展开键树浏览注册表，选中键后旁边列出它的值。"},
            {"registry", "registry.values", 1, "ks_registry_value_table", "值列表", "选中值后在右侧查看详情，双击打开完整编辑窗。"},
            {"registry", "registry.values", 1, "ks_registry_value_detail", "值详情", "在这里修改会先暂存，到“待应用”页确认后才写入注册表。"},
            // 注册表编辑 › 搜索结果
            {"registry", "registry.search", 1, "", "搜索注册表", "按关键词查找键名、值名或数据，结果列在这一页。"},
            {"registry", "registry.search", 1, "ks_registry_search_scope", "搜索范围", "可只搜当前键、当前子树或全部根键，范围越大越慢。"},
            {"registry", "registry.search", 1, "ks_registry_search_start", "开始搜索", "按上方关键词和条件开始搜索，可随时停止。"},
            {"registry", "registry.search", 1, "ks_registry_search_results", "搜索结果", "双击结果跳到对应的键，并切回值列表。"},
            // 注册表编辑 › 待应用
            {"registry", "registry.pending", 1, "", "待应用修改", "暂存的修改集中在这里，应用前不会写入注册表。"},
            {"registry", "registry.pending", 1, "ks_registry_pending_table", "修改清单", "逐项列出路径、原值和新值，应用前可先核对。"},
            {"registry", "registry.pending", 1, "ks_registry_apply_pending", "应用暂存", "把暂存的修改逐项写入注册表，改错可能导致系统或软件异常。"},
            // 系统优化
            {"registry", "registry.optimization", 1, "", "系统优化", "按条目调整常用的系统注册表设置"},
            {"registry", "registry.optimization", 1, "ks_registry_optimization_groups", "优化项分组", "按分组浏览可调整的系统设置，右侧列出该组的项目。"},
            {"registry", "registry.optimization", 1, "ks_registry_optimization_items", "优化项目", "在行内选好目标状态后点“应用”，会修改系统设置，部分需重新登录才生效。"},
            {"registry", "registry.optimization", 1, "ks_registry_optimization_refresh", "刷新状态", "重新读取注册表，更新列表中各项目的当前状态。"},

            // ---- 句柄 Dock ----
            // Handle Table
            {"handle", "handle.table", 1, "", "句柄列表", "查看进程打开的文件、注册表等对象"},
            {"handle", "handle.table", 1, "ks_handle_refresh", "刷新句柄", "重新枚举全部进程的句柄，开启对象名解析时会更慢。"},
            {"handle", "handle.table", 1, "ks_handle_enum_mode", "句柄来源", "内核句柄表需要驱动，一次只查一个进程，先用“只看此进程”选定。"},
            {"handle", "handle.table", 1, "ks_handle_manage_rules", "筛选规则", "按进程、类型和关键字建立规则，列表按规则分组显示。"},
            // Object Header
            {"handle", "handle.header", 1, "", "对象头", "显示句柄列表中选中句柄的对象头、类型和解码状态。"},
            {"handle", "handle.header", 1, "ks_handle_header_fields", "对象头字段", "先在句柄列表选中一个句柄；字段可搜索、复制或导出。"},
            // Object Type
            {"handle", "handle.type", 1, "", "对象类型", "列出系统全部内核对象类型及其对象数和句柄数。"},
            {"handle", "handle.type", 1, "ks_handle_type_refresh", "刷新类型", "重新读取对象类型列表，句柄列表靠它显示类型名。"},
            {"handle", "handle.type", 1, "ks_handle_type_table", "类型列表", "选中一个类型，下方显示它的访问权限映射等字段。"},

            // ---- 文件属性窗口（宿主键 file_detail）----
            // 常规信息
            {"file_detail", "general", 1, "", "文件属性", "查看和修改这个文件的各类属性，各分类打开时才加载。"},
            {"file_detail", "general", 1, "FileDetailTabNavigation", "属性分类", "左侧切换常规、权限、哈希、占用、签名等分类。"},
            {"file_detail", "general", 1, "ks_file_detail_header", "目标文件", "顶部显示当前文件，可打开所在位置或复制路径。"},
            {"file_detail", "general", 1, "FileMetadataSaveBar", "保存修改", "各页的修改先暂存，点“保存全部修改”才写入文件。"},
            // 元数据编辑 › 基础属性
            {"file_detail", "metadata_basic", 1, "", "基础属性", "修改文件时间和只读、隐藏等属性，保存后才写入文件。"},
            {"file_detail", "metadata_basic", 1, "ks_file_metadata_times", "文件时间", "只有勾选“修改”的时间才会写入，可精确到毫秒。"},
            {"file_detail", "metadata_basic", 1, "ks_file_metadata_attributes", "文件属性", "只开放可直接切换的属性，目录、压缩等结构属性保持不变。"},
            {"file_detail", "metadata_basic", 1, "ks_file_metadata_stage_basic", "暂存修改", "点这里记下本页改动，再到窗口底部保存全部修改。"},
            // 元数据编辑 › 名称与文件系统
            {"file_detail", "metadata_name", 1, "", "名称与文件系统", "修改文件名、短名、对象 ID 和硬链接等，保存后才写入。"},
            {"file_detail", "metadata_name", 1, "ks_file_metadata_name_section", "名称", "修改文件名或 8.3 短名，只对单个文件生效。"},
            {"file_detail", "metadata_name", 1, "ks_file_metadata_stage", "暂存修改", "把本页修改加入待保存列表，在窗口底部统一保存。"},
            // 元数据编辑 › Shell 属性
            {"file_detail", "metadata_shell", 1, "", "Shell 属性", "修改标题、作者、分类等文件详细信息。"},
            {"file_detail", "metadata_shell", 1, "ks_file_metadata_load", "读取当前值", "先读取文件现有的标题、作者等属性，再在此基础上修改。"},
            {"file_detail", "metadata_shell", 1, "ks_file_metadata_stage", "暂存修改", "把本页修改加入待保存列表，在窗口底部统一保存。"},
            // 元数据编辑 › ADS
            {"file_detail", "metadata_ads", 1, "", "备用数据流", "查看和编辑文件的备用数据流，例如下载来源标记。"},
            {"file_detail", "metadata_ads", 1, "ks_file_metadata_ads_table", "数据流列表", "列出文件的备用数据流，选中后可读取内容。"},
            {"file_detail", "metadata_ads", 1, "ks_file_metadata_stage", "暂存修改", "把本页修改加入待保存列表，在窗口底部统一保存。"},
            // 元数据编辑 › EA
            {"file_detail", "metadata_ea", 1, "", "扩展属性", "查看和编辑文件的 EA 扩展属性，写错可能影响依赖它的程序。"},
            {"file_detail", "metadata_ea", 1, "ks_file_metadata_ea_table", "扩展属性列表", "列出文件的 EA 扩展属性，选中后可读取原始值。"},
            {"file_detail", "metadata_ea", 1, "ks_file_metadata_stage", "暂存修改", "把本页修改加入待保存列表，在窗口底部统一保存。"},
            // 元数据编辑 › 安全描述符
            {"file_detail", "metadata_security", 1, "", "安全描述符", "以 SDDL 文本修改文件的所有者和访问权限。"},
            {"file_detail", "metadata_security", 1, "ks_file_metadata_sddl", "SDDL 文本", "先读取当前值再修改，改错可能再也打不开这个文件。"},
            {"file_detail", "metadata_security", 1, "ks_file_metadata_effective", "有效权限", "查询某个账户对这个文件的实际权限，只查询不修改。"},
            {"file_detail", "metadata_security", 1, "ks_file_metadata_stage", "暂存修改", "把本页修改加入待保存列表，在窗口底部统一保存。"},
            // 元数据编辑 › 重解析点 / PE / 签名
            {"file_detail", "metadata_pe", 1, "", "重解析点与 PE", "可改写重解析数据、PE 资源或清除签名，保存前须勾选创建备份。"},
            {"file_detail", "metadata_pe", 1, "ks_file_metadata_pe_resource", "PE 资源", "替换或删除程序里的资源，改错可能导致程序无法运行。"},
            {"file_detail", "metadata_pe", 1, "ks_file_metadata_signature", "清除签名", "清除后文件不再带嵌入式签名，改写资源同样会让签名失效。"},
            // 重解析点 / 符号链接
            {"file_detail", "reparse", 1, "", "重解析点", "显示链接类型和指向的目标路径，普通文件也会注明状态。"},
            // 安全与权限
            {"file_detail", "security", 1, "", "安全与权限", "查看文件的访问控制列表，可添加或删除权限条目。"},
            {"file_detail", "security", 1, "ks_file_security_ace_table", "权限条目", "列出当前的访问控制条目，继承来的条目只能查看。"},
            {"file_detail", "security", 1, "ks_file_security_editor", "权限编辑", "选择账户、动作和权限位，再点“应用 ACE”。"},
            {"file_detail", "security", 1, "ks_file_security_apply_ace", "应用权限条目", "修改先暂存，保存后写入，改错可能再也打不开这个文件。"},
            // 哈希与完整性
            {"file_detail", "hash", 1, "", "哈希与完整性", "计算文件的常用哈希值，用来和发布方公布的值比对。"},
            {"file_detail", "hash", 1, "ks_file_hash_start", "计算哈希", "读取整个文件计算哈希，大文件需要较长时间，可随时取消。"},
            // 文件占用与解锁
            {"file_detail", "usage", 1, "", "文件占用与解锁", "查看哪些进程打开了这个文件，可关闭句柄或结束进程。"},
            {"file_detail", "usage", 1, "ks_file_usage_refresh", "刷新占用", "扫描占用这个文件或目录的进程和句柄，可能需要几秒。"},
            {"file_detail", "usage", 1, "ks_file_usage_table", "占用列表", "选中一行后，再用上方按钮选择处理方式。"},
            {"file_detail", "usage", 1, "ks_file_usage_close_handle", "关闭或结束", "强制关闭句柄或结束进程会让占用程序出错，未保存的数据会丢失。"},
            // FileObject / Section / ControlArea
            {"file_detail", "fileobject", 1, "", "文件对象", "通过驱动读取文件对象、映射节和缓存信息，需要先加载驱动。"},
            // Storage / MountMgr / FVE
            {"file_detail", "storage", 1, "", "存储与加密", "显示所在卷的挂载点、设备栈和 BitLocker 状态。"},
            // Minifilter / Instance / Volume
            {"file_detail", "filters", 1, "", "过滤驱动", "列出挂在该卷上的文件系统过滤驱动及其实例。"},
            // 数字签名
            {"file_detail", "signature", 1, "", "数字签名", "显示签名者和证书链，是否可信需要几秒在后台校验。"},
            {"file_detail", "signature", 1, "ks_file_signature_summary", "签名概览", "显示是否可信、颁发者、签名者和签名时间。"},
            {"file_detail", "signature", 1, "ks_file_signature_details", "详细信息", "展开可查看证书详情和内核记录的原始证据。"},
            // PE 信息
            {"file_detail", "pe", 1, "", "PE 信息", "解析程序的文件头、节表和导入导出表等结构。"},
            // 依赖 DLL
            {"file_detail", "dependencies", 1, "", "依赖 DLL", "列出这个程序导入的 DLL 和函数。"},
            {"file_detail", "dependencies", 1, "ks_file_dependency_table", "依赖列表", "选中一行后，下方显示该导入项的详情。"},
            // 字符串
            {"file_detail", "strings", 1, "", "字符串", "扫描文件里可读的文字，用来找网址、路径等线索。"},
            {"file_detail", "strings", 1, "ks_file_strings_query", "查找字符串", "输入要找的文字，留空则列出全部字符串，也可用正则。"},
            {"file_detail", "strings", 1, "ks_file_strings_scan", "扫描全文件", "读取整个文件查找字符串，大文件较慢，可随时取消。"},
            // 十六进制
            {"file_detail", "hex", 1, "", "十六进制", "只读查看文件的原始字节，可按偏移跳转。"},
            {"file_detail", "hex", 1, "ks_file_hex_offset", "跳转偏移", "输入文件偏移后跳转，0x 开头按十六进制，否则按十进制。"},
            {"file_detail", "hex", 1, "memory_snapshot_editor", "字节视图", "显示当前范围的字节，可切换反汇编和文本，用按钮翻页。"},

            // ---- 文件映射进程窗口（宿主键 file_mapped_process，无标签页）----
            {"file_mapped_process", "", 1, "", "文件映射进程", "列出把这个文件映射进内存的进程，需要先加载驱动。"},
            {"file_mapped_process", "", 1, "ks_file_mapped_refresh", "重新扫描", "重新通过驱动查找映射了该文件的进程。"},
            {"file_mapped_process", "", 1, "ks_file_mapped_table", "映射进程", "选中一行后，可用左上角按钮转到该进程的详情。"},

            // ---- 注册表值编辑弹窗（宿主键 registry_value_editor：新建值、编辑值、离线 Hive 值）----
            // 数据
            {"registry_value_editor", "data", 1, "", "编辑注册表值", "修改值名、类型和数据，可随时用“恢复原值”撤销。"},
            {"registry_value_editor", "data", 1, "registry_value_type", "值类型", "新建时切换类型会重置草稿数据；恢复原值可撤销。"},
            {"registry_value_editor", "data", 1, "registry_value_tabs", "编辑方式", "可按类型编辑，也可在原始字节页逐字节修改并对照原值。"},
            // 原始字节
            {"registry_value_editor", "raw", 1, "", "原始字节", "逐字节查看和修改值数据，可导入、导出或调整长度。"},
            {"registry_value_editor", "raw", 1, "registry_value_raw_hex", "字节编辑", "直接改写字节，改错时可用“恢复原值”撤销。"},
            // 修改对照
            {"registry_value_editor", "compare", 1, "", "修改对照", "上下对照读取时的原值和尚未提交的新值。"},

            // ---- 注册表键权限窗口（宿主键 registry_key_permissions，无标签页）----
            {"registry_key_permissions", "", 1, "", "注册表键权限", "查看这个键的所有者和访问权限，只能修改其中的 DACL。"},
            {"registry_key_permissions", "", 1, "registry_requested_dacl", "新 DACL", "在这里编辑新的权限，只允许修改 D: 开头的部分。"},
            {"registry_key_permissions", "", 1, "ks_registry_permission_apply", "应用 DACL", "写入键权限，改错可能让自己或系统无法访问该键。"},

            // ---- 离线 Hive 工作副本窗口（宿主键 registry_offline_hive，无标签页）----
            {"registry_offline_hive", "", 1, "", "离线 Hive", "打开 Hive 文件的临时副本进行编辑，原文件不会被修改。"},
            {"registry_offline_hive", "", 1, "ks_registry_hive_open", "打开 Hive", "选择 Hive 文件后复制成临时副本再编辑。"},
            {"registry_offline_hive", "", 1, "ks_registry_hive_save", "另存副本", "编辑只影响副本，用“另存副本”导出修改结果。"},

            // ---- 句柄筛选规则管理窗口（宿主键 handle_rule_manager，无标签页）----
            {"handle_rule_manager", "", 1, "", "管理筛选规则", "新建、编辑和排序句柄筛选规则，点“应用”后才生效。"},
            {"handle_rule_manager", "", 1, "ks_handle_rule_list", "规则列表", "每条启用的规则在句柄列表里单独成组，可上移下移调整顺序。"},
            {"handle_rule_manager", "", 1, "ks_handle_rule_new", "新建规则", "新建一条规则，在弹出的窗口里填写匹配条件。"},

            // ---- 句柄筛选规则编辑窗口（宿主键 handle_rule_editor，无标签页）----
            {"handle_rule_editor", "", 1, "", "编辑筛选规则", "同一规则里的条件需同时满足，填写后点“保存”。"},
            {"handle_rule_editor", "", 1, "ks_handle_rule_pid_row", "PID 列表", "填写 PID 或从右侧选择进程加入，留空表示不限进程。"},
            {"handle_rule_editor", "", 1, "ks_handle_rule_diff", "差异状态", "只看用户态或内核单方可见的句柄，便于发现被隐藏的句柄。"},
        };
        return rows;
    }
}
