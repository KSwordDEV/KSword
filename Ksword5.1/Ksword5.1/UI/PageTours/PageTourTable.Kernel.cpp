#include "PageTourTables.h"

// ============================================================
// PageTourTable.Kernel.cpp
// 作用：逐页首次引导步骤表——内核 Dock，以及内核 Dock 代码构建、显示在驱动 Dock 里的页面
//      （系统线程、Ksword自身驱动下的总览 / PDB Profile / 驱动状态）和两个驱动编辑对话框。
// 格式与规则见 PageTourTables.h：每行一个步骤，同一页的行连续排列。
// 说明：
// - 父页签的子页是独立目录页时，按每个子页 id 各写一份（步骤相同）；纯容器父页不写；
// - HVCI 绕过、RXPF 模拟的页面代码在杂项 Dock，这里只写“这页做什么”一步；
// - 回调询问弹窗是带倒计时的放行/拒绝决定，不加引导。
// ============================================================

namespace ks::ui::page_tours
{
    const QVector<PageTourRow>& KernelRows()
    {
        // rows：本分组全部步骤；每行依次为 宿主键 / 页 id / 版本 / 目标 objectName / 标题 / 正文。
        static const QVector<PageTourRow> rows{
            // ---- 对象命名空间 › 总览 ----
            {"kernel", "object.overview", 1, "", "对象命名空间", "浏览内核对象目录，如设备、事件和端口"},
            {"kernel", "object.overview", 1, "ks_kernel_object_namespace_refresh", "刷新枚举", "重新读取对象命名空间，对象多时需要几秒。"},
            {"kernel", "object.overview", 1, "ks_kernel_object_namespace_tree", "对象树", "逐级展开对象目录，选中节点后右侧和下方显示属性与详情。"},
            // ---- 对象命名空间 › 目录递归 ----
            {"kernel", "object.directory", 1, "", "目录递归", "从指定目录开始逐层展开对象目录，适合查找深层对象。"},
            {"kernel", "object.directory", 1, "ks_kernel_object_directory_root", "递归范围", "填写起始目录并设置最大深度，深度越大耗时越长。"},
            {"kernel", "object.directory", 1, "ks_kernel_object_directory_refresh", "开始递归", "按起始目录逐层枚举子目录，进行中可以取消。"},
            // ---- 对象命名空间 › BaseNamedObjects ----
            {"kernel", "object.named", 1, "", "命名对象", "列出全局和各会话下的互斥体、事件、信号量等命名对象。"},
            {"kernel", "object.named", 1, "ks_kernel_named_objects_refresh", "刷新", "重新枚举全局和所有会话下的命名对象。"},
            {"kernel", "object.named", 1, "ks_kernel_named_objects_session", "按会话筛选", "按全局或指定会话缩小列表。"},
            // ---- 对象命名空间 › 符号链接 ----
            {"kernel", "object.links", 1, "", "符号链接", "列出对象目录中的符号链接及其指向的目标路径。"},
            {"kernel", "object.links", 1, "ks_kernel_symbolic_link_refresh", "刷新", "重新枚举符号链接，目标是目录时可到目录递归页展开。"},
            {"kernel", "object.links", 1, "ks_kernel_symbolic_link_target_filter", "按目标筛选", "输入目标路径或盘符，找出指向它的链接。"},
            // ---- 对象命名空间 › 设备与驱动 ----
            {"kernel", "object.drivers", 1, "", "设备与驱动", "列出驱动对象和设备对象，可从这里打开派遣表和映像编辑器。"},
            {"kernel", "object.drivers", 1, "ks_kernel_device_driver_refresh", "刷新", "重新枚举驱动和设备目录，对象多时需要几秒。"},
            {"kernel", "object.drivers", 1, "ks_kernel_device_driver_directory", "按目录筛选", "按所在目录和对象类型缩小列表。"},
            // ---- 对象命名空间 › IoTimer ----
            {"kernel", "object.iotimer", 1, "", "IoTimer", "列出启用了 IoTimer 的设备对象及计时例程所属模块。"},
            {"kernel", "object.iotimer", 1, "ks_kernel_io_timer_refresh", "刷新", "逐个读取设备对象的计时器，设备多时需要几秒。"},
            {"kernel", "object.iotimer", 1, "ks_kernel_io_timer_start", "启动/停止", "启动或停止选中设备的计时器，会改变该驱动的运行行为。"},
            // ---- 对象命名空间 › IOCTL 派遣表（四个子页步骤相同） ----
            {"kernel", "object.ioctl.drivers", 1, "", "驱动派遣表", "按驱动、设备和派遣函数查看各驱动处理请求的入口。"},
            {"kernel", "object.ioctl.drivers", 1, "ks_kernel_ioctl_audit_refresh", "刷新派遣表", "逐个读取驱动对象的派遣入口，进行中可以取消。"},
            {"kernel", "object.ioctl.drivers", 1, "ks_kernel_ioctl_audit_tabs", "四种视图", "在驱动、设备、派遣函数和 KswordARK 控制码之间切换。"},
            {"kernel", "object.ioctl.devices", 1, "", "驱动派遣表", "按驱动、设备和派遣函数查看各驱动处理请求的入口。"},
            {"kernel", "object.ioctl.devices", 1, "ks_kernel_ioctl_audit_refresh", "刷新派遣表", "逐个读取驱动对象的派遣入口，进行中可以取消。"},
            {"kernel", "object.ioctl.devices", 1, "ks_kernel_ioctl_audit_tabs", "四种视图", "在驱动、设备、派遣函数和 KswordARK 控制码之间切换。"},
            {"kernel", "object.ioctl.dispatch", 1, "", "驱动派遣表", "按驱动、设备和派遣函数查看各驱动处理请求的入口。"},
            {"kernel", "object.ioctl.dispatch", 1, "ks_kernel_ioctl_audit_refresh", "刷新派遣表", "逐个读取驱动对象的派遣入口，进行中可以取消。"},
            {"kernel", "object.ioctl.dispatch", 1, "ks_kernel_ioctl_audit_tabs", "四种视图", "在驱动、设备、派遣函数和 KswordARK 控制码之间切换。"},
            {"kernel", "object.ioctl.registry", 1, "", "驱动派遣表", "按驱动、设备和派遣函数查看各驱动处理请求的入口。"},
            {"kernel", "object.ioctl.registry", 1, "ks_kernel_ioctl_audit_refresh", "刷新派遣表", "逐个读取驱动对象的派遣入口，进行中可以取消。"},
            {"kernel", "object.ioctl.registry", 1, "ks_kernel_ioctl_audit_tabs", "四种视图", "在驱动、设备、派遣函数和 KswordARK 控制码之间切换。"},
            // ---- 对象命名空间 › ObjectType 方法指针 ----
            {"kernel", "object.procedures", 1, "", "方法指针", "列出每个对象类型的方法指针，标出不属于原模块的地址。"},
            {"kernel", "object.procedures", 1, "ks_kernel_object_procedure_refresh", "刷新", "重新读取方法指针并核对归属模块，需要驱动已加载。"},
            // ---- 对象命名空间 › 对象类型 ----
            {"kernel", "object.types", 1, "", "对象类型", "列出系统全部对象类型的索引、地址和对象数量。"},
            {"kernel", "object.types", 1, "ks_kernel_object_type_refresh", "刷新", "重新读取对象类型表，驱动未加载时只有部分字段。"},
            // ---- 原子表遍历 ----
            {"kernel", "atom", 1, "", "原子表", "列出全局原子的数值、名称和来源，选中后下方显示详情。"},
            {"kernel", "atom", 1, "ks_kernel_atom_refresh", "刷新", "逐个检查全局原子范围，需要几秒。"},
            {"kernel", "atom", 1, "ks_kernel_atom_table", "原子列表", "选中一条原子记录，下方显示完整详情。"},
            // ---- 杂项 › 历史NtQuery ----
            {"kernel", "misc.ntquery", 1, "", "NtQuery","汇总常见系统信息查询的结果和状态，便于排查查询失败。"},
            {"kernel", "misc.ntquery", 1, "ks_kernel_nt_query_refresh", "刷新", "重新执行全部查询项，选中一行在下方查看详情。"},
            // ---- 杂项 › 代码完整性 ----
            {"kernel", "misc.integrity", 1, "", "代码完整性", "比对模块代码与磁盘文件，找出被改写处"},
            {"kernel", "misc.integrity", 1, "ks_kernel_text_integrity_module", "扫描范围", "填写模块名只扫描指定模块，留空扫描全部模块。"},
            {"kernel", "misc.integrity", 1, "ks_kernel_text_integrity_scan", "开始比对", "全量比对耗时较长，进行中可以取消。"},
            {"kernel", "misc.integrity", 1, "ks_kernel_text_integrity_ranges", "差异区间", "选中模块后这里列出每处差异的位置和原因。"},
            // ---- 杂项 › VBS/HVCI ----
            {"kernel", "misc.vbs", 1, "", "VBS/HVCI", "查看内存完整性等保护是否真正在运行"},
            {"kernel", "misc.vbs", 1, "ks_kernel_vbs_refresh", "刷新", "重新读取安全状态，需要驱动已加载。"},
            {"kernel", "misc.vbs", 1, "ks_kernel_vbs_verdict", "运行结论", "对照策略设置和实际运行状态，给出保护是否真正生效。"},
            {"kernel", "misc.vbs", 1, "ks_kernel_vbs_table", "降级项", "列出审计模式、测试签名、调试开关等削弱保护的设置。"},
            // ---- 杂项 › HVCI 绕过（页面代码在杂项 Dock，只写说明步骤） ----
            // 版本 2：去掉步骤里的风险字样，看过旧版引导的用户再看一次。
            {"kernel", "misc.hvci", 2, "", "HVCI 绕过", "验证能否写入受 HVCI 保护的代码页。"},
            // ---- 杂项 › RXPF 模拟（页面代码在杂项 Dock，只写说明步骤） ----
            // 版本 2：同上。
            {"kernel", "misc.rxpf", 2, "", "RXPF 模拟", "在不可执行页上截获并模拟执行指令。"},
            // ---- 杂项 › 内核知识 ----
            {"kernel", "misc.knowledge", 1, "", "内核知识", "查阅内核结构和机制的说明"},
            {"kernel", "misc.knowledge", 1, "ks_kernel_knowledge_search", "搜索专题", "输入关键词筛选左侧专题目录。"},
            {"kernel", "misc.knowledge", 1, "ks_kernel_knowledge_topics", "专题目录", "选中专题后右侧显示正文。"},
            {"kernel", "misc.knowledge", 1, "ks_kernel_knowledge_route", "打开相关页", "跳到可以实际观察该机制的功能页面。"},
            // ---- I/O管理 › SSDT ----
            {"kernel", "io.ssdt", 2, "", "SSDT", "查看系统服务表，找出被改写的条目"},
            {"kernel", "io.ssdt", 2, "ks_kernel_ssdt_refresh", "刷新", "重新读取服务表并与磁盘文件对照，需要几秒。"},
            {"kernel", "io.ssdt", 2, "ks_kernel_ssdt_restore", "恢复槽位", "把选中项改回磁盘原值。"},
            // ---- I/O管理 › ShadowSSDT ----
            {"kernel", "io.shadow", 1, "", "图形服务表","查看图形子系统服务表的条目归属"},
            {"kernel", "io.shadow", 1, "ks_kernel_shadow_ssdt_refresh", "刷新", "重新解析图形服务表，需要驱动已加载。"},
            {"kernel", "io.shadow", 1, "ks_kernel_shadow_ssdt_table", "服务条目", "选中条目后下方显示地址、所属模块和比对结果。"},
            // ---- I/O管理 › IDT ----
            {"kernel", "io.idt", 2, "", "IDT", "查看各处理器的中断表和处理函数"},
            {"kernel", "io.idt", 2, "ks_kernel_descriptor_refresh", "刷新", "逐个处理器读取中断表，需要驱动已加载。"},
            {"kernel", "io.idt", 2, "ks_kernel_idt_restore", "恢复入口", "把选中向量改回启动期基线。"},
            // ---- I/O管理 › GDT ----
            {"kernel", "io.gdt", 1, "", "GDT", "按处理器列出段描述符的基址、界限和访问权限。"},
            {"kernel", "io.gdt", 1, "ks_kernel_descriptor_refresh", "刷新", "逐个处理器读取段描述符，需要驱动已加载。"},
            // ---- I/O管理 › IOCTLS 解码 ----
            {"kernel", "io.ioctls", 1, "", "IOCTL 解码", "把 32 位控制码拆成设备类型、功能号、访问权限和传输方式。"},
            {"kernel", "io.ioctls", 1, "ks_kernel_ioctl_code", "控制码", "输入十六进制控制码，下方立即显示拆分结果。"},
            {"kernel", "io.ioctls", 1, "ks_kernel_ioctl_fields", "控制码字段", "四个字段随输入实时更新，可以直接复制。"},
            // ---- I/O管理 › DriverStartIo ----
            {"kernel", "io.startio", 1, "", "StartIo","逐个读取驱动对象的 StartIo 例程，区分空值、读取失败和非空。"},
            {"kernel", "io.startio", 1, "ks_kernel_start_io_refresh", "刷新", "逐个查询驱动对象，驱动多时需要几秒。"},
            // ---- 内核审计与回调 › Inline Hook ----
            {"kernel", "audit.inline", 2, "", "内联挂钩","扫描内核函数开头被改写的跳转"},
            {"kernel", "audit.inline", 2, "ks_kernel_inline_hook_module", "扫描范围", "填写模块名只扫描指定模块，留空扫描全部模块。"},
            {"kernel", "audit.inline", 2, "ks_kernel_inline_hook_scan", "开始扫描", "扫描内核模块并比对磁盘原始字节，需要几秒。"},
            {"kernel", "audit.inline", 2, "ks_kernel_inline_hook_patch", "NOP 摘除", "把选中挂钩改写为空指令。"},
            // ---- 内核审计与回调 › IAT/EAT ----
            {"kernel", "audit.iat", 1, "", "IAT/EAT", "检查内核模块导入、导出表的可疑指向"},
            {"kernel", "audit.iat", 1, "ks_kernel_iat_eat_scope", "检查范围", "选择检查导入表、导出表或两者，包含干净项时结果会明显增多。"},
            {"kernel", "audit.iat", 1, "ks_kernel_iat_eat_scan", "开始扫描", "扫描所选内核模块，需要驱动已加载。"},
            // ---- 内核审计与回调 › 回调遍历（两个视图步骤相同） ----
            {"kernel", "audit.callbacks.list", 2, "", "回调遍历", "列出驱动登记的系统回调和文件过滤驱动"},
            {"kernel", "audit.callbacks.list", 2, "ks_kernel_callback_enum_refresh", "刷新", "重新遍历全部回调和微过滤器，需要几秒。"},
            {"kernel", "audit.callbacks.list", 2, "ksCallbackRemoveEmbeddedPanel", "手动移除", "按类型和地址摘除回调。"},
            {"kernel", "audit.callbacks.tree", 2, "", "回调遍历", "列出驱动登记的系统回调和文件过滤驱动"},
            {"kernel", "audit.callbacks.tree", 2, "ks_kernel_callback_enum_refresh", "刷新", "重新遍历全部回调和微过滤器，需要几秒。"},
            {"kernel", "audit.callbacks.tree", 2, "ksCallbackRemoveEmbeddedPanel", "手动移除", "按类型和地址摘除回调。"},
            // ---- 内核审计与回调 › 驱动回调（六类规则页与两个日志页步骤相同） ----
            {"kernel", "audit.intercept.registry", 1, "", "驱动回调", "管理驱动回调拦截规则，处理询问事件"},
            {"kernel", "audit.intercept.registry", 1, "ks_callback_intercept_groups", "规则组", "规则按组管理，可以整组启用或停用。"},
            {"kernel", "audit.intercept.registry", 1, "ks_callback_intercept_rule_tabs", "拦截规则", "按回调类型编写规则，命中后放行、拒绝或弹窗询问。"},
            {"kernel", "audit.intercept.registry", 1, "ks_callback_intercept_apply", "应用规则", "写入驱动后立即生效，拒绝规则会阻止对应的系统操作。"},
            {"kernel", "audit.intercept.process", 1, "", "驱动回调", "管理驱动回调拦截规则，处理询问事件"},
            {"kernel", "audit.intercept.process", 1, "ks_callback_intercept_groups", "规则组", "规则按组管理，可以整组启用或停用。"},
            {"kernel", "audit.intercept.process", 1, "ks_callback_intercept_rule_tabs", "拦截规则", "按回调类型编写规则，命中后放行、拒绝或弹窗询问。"},
            {"kernel", "audit.intercept.process", 1, "ks_callback_intercept_apply", "应用规则", "写入驱动后立即生效，拒绝规则会阻止对应的系统操作。"},
            {"kernel", "audit.intercept.thread", 1, "", "驱动回调", "管理驱动回调拦截规则，处理询问事件"},
            {"kernel", "audit.intercept.thread", 1, "ks_callback_intercept_groups", "规则组", "规则按组管理，可以整组启用或停用。"},
            {"kernel", "audit.intercept.thread", 1, "ks_callback_intercept_rule_tabs", "拦截规则", "按回调类型编写规则，命中后放行、拒绝或弹窗询问。"},
            {"kernel", "audit.intercept.thread", 1, "ks_callback_intercept_apply", "应用规则", "写入驱动后立即生效，拒绝规则会阻止对应的系统操作。"},
            {"kernel", "audit.intercept.image", 1, "", "驱动回调", "管理驱动回调拦截规则，处理询问事件"},
            {"kernel", "audit.intercept.image", 1, "ks_callback_intercept_groups", "规则组", "规则按组管理，可以整组启用或停用。"},
            {"kernel", "audit.intercept.image", 1, "ks_callback_intercept_rule_tabs", "拦截规则", "按回调类型编写规则，命中后放行、拒绝或弹窗询问。"},
            {"kernel", "audit.intercept.image", 1, "ks_callback_intercept_apply", "应用规则", "写入驱动后立即生效，拒绝规则会阻止对应的系统操作。"},
            {"kernel", "audit.intercept.object", 1, "", "驱动回调", "管理驱动回调拦截规则，处理询问事件"},
            {"kernel", "audit.intercept.object", 1, "ks_callback_intercept_groups", "规则组", "规则按组管理，可以整组启用或停用。"},
            {"kernel", "audit.intercept.object", 1, "ks_callback_intercept_rule_tabs", "拦截规则", "按回调类型编写规则，命中后放行、拒绝或弹窗询问。"},
            {"kernel", "audit.intercept.object", 1, "ks_callback_intercept_apply", "应用规则", "写入驱动后立即生效，拒绝规则会阻止对应的系统操作。"},
            {"kernel", "audit.intercept.minifilter", 1, "", "驱动回调", "管理驱动回调拦截规则，处理询问事件"},
            {"kernel", "audit.intercept.minifilter", 1, "ks_callback_intercept_groups", "规则组", "规则按组管理，可以整组启用或停用。"},
            {"kernel", "audit.intercept.minifilter", 1, "ks_callback_intercept_rule_tabs", "拦截规则", "按回调类型编写规则，命中后放行、拒绝或弹窗询问。"},
            {"kernel", "audit.intercept.minifilter", 1, "ks_callback_intercept_apply", "应用规则", "写入驱动后立即生效，拒绝规则会阻止对应的系统操作。"},
            {"kernel", "audit.intercept.application", 1, "", "驱动回调", "管理驱动回调拦截规则，处理询问事件"},
            {"kernel", "audit.intercept.application", 1, "ks_callback_intercept_groups", "规则组", "规则按组管理，可以整组启用或停用。"},
            {"kernel", "audit.intercept.application", 1, "ks_callback_intercept_rule_tabs", "拦截规则", "按回调类型编写规则，命中后放行、拒绝或弹窗询问。"},
            {"kernel", "audit.intercept.application", 1, "ks_callback_intercept_apply", "应用规则", "写入驱动后立即生效，拒绝规则会阻止对应的系统操作。"},
            {"kernel", "audit.intercept.events", 1, "", "驱动回调", "管理驱动回调拦截规则，处理询问事件"},
            {"kernel", "audit.intercept.events", 1, "ks_callback_intercept_groups", "规则组", "规则按组管理，可以整组启用或停用。"},
            {"kernel", "audit.intercept.events", 1, "ks_callback_intercept_rule_tabs", "拦截规则", "按回调类型编写规则，命中后放行、拒绝或弹窗询问。"},
            {"kernel", "audit.intercept.events", 1, "ks_callback_intercept_apply", "应用规则", "写入驱动后立即生效，拒绝规则会阻止对应的系统操作。"},
            // ---- 内核审计与回调 › 驱动回调 › Minifilter PID 放行 ----
            {"kernel", "audit.intercept.bypass", 1, "", "PID 放行", "让指定进程的文件操作跳过微过滤器的拦截规则和文件监控。"},
            {"kernel", "audit.intercept.bypass", 1, "ks_callback_intercept_bypass_pid", "放行名单", "填入进程 PID，多个 PID 用空格或逗号分隔。"},
            {"kernel", "audit.intercept.bypass", 1, "ks_callback_intercept_bypass_apply", "应用到驱动", "写入驱动后生效，名单外的进程仍受规则约束。"},
            // ---- 内核审计与回调 › 驱动回调 › 进程保护 ----
            {"kernel", "audit.intercept.protect", 1, "", "进程保护", "阻止其他进程按所选权限访问受保护的目标进程。"},
            {"kernel", "audit.intercept.protect", 1, "ks_callback_intercept_protect_target", "保护目标", "填入映像名、PID 或路径，并选择要拦截的访问权限。"},
            {"kernel", "audit.intercept.protect", 1, "ks_callback_intercept_protect_rules", "保护规则", "已添加的规则列在这里，应用前可以调整或删除。"},
            {"kernel", "audit.intercept.protect", 1, "ks_callback_intercept_protect_apply", "应用到驱动", "勾选“启用进程保护”后再应用，规则才生效，可能影响安全软件。"},
            // ---- 内核审计与回调 › 统一审计 ----
            {"kernel", "audit.unified", 1, "", "统一审计", "一键扫描各类内核钩子并按风险汇总"},
            {"kernel", "audit.unified", 1, "ks_kernel_patch_hook_audit_scan", "开始扫描", "依次执行多项检查，耗时较长，进行中可以取消。"},
            {"kernel", "audit.unified", 1, "ks_kernel_patch_hook_audit_results", "扫描结果", "按风险高低列出发现的问题和所属模块。"},
            // ---- 内核审计与回调 › Shadow 比较 ----
            {"kernel", "audit.shadow", 1, "", "服务表比较","逐条对比服务表当前值与应属模块"},
            {"kernel", "audit.shadow", 1, "ks_kernel_shadow_compare_target", "比较对象", "选择比较 SSDT 还是 ShadowSSDT 服务表。"},
            {"kernel", "audit.shadow", 1, "ks_kernel_shadow_compare_scan", "开始比较", "逐条核对服务地址的所属模块，进行中可以取消。"},
            {"kernel", "audit.shadow", 1, "ks_kernel_shadow_compare_suspicious", "只看可疑", "勾选后只显示可疑和未验证的条目，隐藏已验证正常的服务。"},
            // ---- HAL（四个子页步骤相同） ----
            // 版本 2：A/B/C 列组改为逐个切换演示（“目标名#a/b/c”），看过旧版引导的用户再看一次。
            {"kernel", "hal.dispatch", 2, "", "HAL 审计", "检查 HAL 函数表的地址归属，标出与磁盘不符的槽位。"},
            {"kernel", "hal.dispatch", 2, "ks_kernel_platform_refresh", "刷新", "重新读取全部 HAL 表，需要驱动已加载。"},
            {"kernel", "hal.dispatch", 2, "ks_kernel_platform_tables", "函数表", "四张表分页显示，点页签切换。"},
            {"kernel", "hal.dispatch", 2, "ks_kernel_platform_tables#a", "A：地址与挂钩", "看函数现在指向哪里、与原始地址是否一致、属于哪个模块。"},
            {"kernel", "hal.dispatch", 2, "ks_kernel_platform_tables#b", "B：表位置与签名", "看函数在表里的序号和地址、所属模块的签名和判断可信度。"},
            {"kernel", "hal.dispatch", 2, "ks_kernel_platform_tables#c", "C：全部字段", "显示全部列，便于逐项核对。"},
            {"kernel", "hal.private", 2, "", "HAL 审计", "检查 HAL 函数表的地址归属，标出与磁盘不符的槽位。"},
            {"kernel", "hal.private", 2, "ks_kernel_platform_refresh", "刷新", "重新读取全部 HAL 表，需要驱动已加载。"},
            {"kernel", "hal.private", 2, "ks_kernel_platform_tables", "函数表", "四张表分页显示，点页签切换。"},
            {"kernel", "hal.private", 2, "ks_kernel_platform_tables#a", "A：地址与挂钩", "看函数现在指向哪里、与原始地址是否一致、属于哪个模块。"},
            {"kernel", "hal.private", 2, "ks_kernel_platform_tables#b", "B：表位置与签名", "看函数在表里的序号和地址、所属模块的签名和判断可信度。"},
            {"kernel", "hal.private", 2, "ks_kernel_platform_tables#c", "C：全部字段", "显示全部列，便于逐项核对。"},
            {"kernel", "hal.acpi", 2, "", "HAL 审计", "检查 HAL 函数表的地址归属，标出与磁盘不符的槽位。"},
            {"kernel", "hal.acpi", 2, "ks_kernel_platform_refresh", "刷新", "重新读取全部 HAL 表，需要驱动已加载。"},
            {"kernel", "hal.acpi", 2, "ks_kernel_platform_tables", "函数表", "四张表分页显示，点页签切换。"},
            {"kernel", "hal.acpi", 2, "ks_kernel_platform_tables#a", "A：地址与挂钩", "看函数现在指向哪里、与原始地址是否一致、属于哪个模块。"},
            {"kernel", "hal.acpi", 2, "ks_kernel_platform_tables#b", "B：表位置与签名", "看函数在表里的序号和地址、所属模块的签名和判断可信度。"},
            {"kernel", "hal.acpi", 2, "ks_kernel_platform_tables#c", "C：全部字段", "显示全部列，便于逐项核对。"},
            {"kernel", "hal.components", 2, "", "HAL 审计", "检查 HAL 函数表的地址归属，标出与磁盘不符的槽位。"},
            {"kernel", "hal.components", 2, "ks_kernel_platform_refresh", "刷新", "重新读取全部 HAL 表，需要驱动已加载。"},
            {"kernel", "hal.components", 2, "ks_kernel_platform_tables", "函数表", "四张表分页显示，点页签切换。"},
            {"kernel", "hal.components", 2, "ks_kernel_platform_tables#a", "A：地址与挂钩", "看函数现在指向哪里、与原始地址是否一致、属于哪个模块。"},
            {"kernel", "hal.components", 2, "ks_kernel_platform_tables#b", "B：表位置与签名", "看函数在表里的序号和地址、所属模块的签名和判断可信度。"},
            {"kernel", "hal.components", 2, "ks_kernel_platform_tables#c", "C：全部字段", "显示全部列，便于逐项核对。"},
            // ---- WDF（两个子页步骤相同） ----
            {"kernel", "wdf.functions", 2, "", "WDF 审计", "检查 KMDF 绑定函数和回调的地址归属与模块是否一致。"},
            {"kernel", "wdf.functions", 2, "ks_kernel_platform_refresh", "刷新", "重新读取 WDF 绑定信息并核对磁盘文件，需要几秒。"},
            {"kernel", "wdf.functions", 2, "ks_kernel_platform_tables", "函数与回调", "两页分别列出绑定函数和回调，点页签切换。"},
            {"kernel", "wdf.functions", 2, "ks_kernel_platform_tables#a", "A：地址与挂钩", "看函数现在指向哪里、与原始地址是否一致、属于哪个模块。"},
            {"kernel", "wdf.functions", 2, "ks_kernel_platform_tables#b", "B：表位置与签名", "看函数在表里的序号和地址、所属模块的签名和判断可信度。"},
            {"kernel", "wdf.functions", 2, "ks_kernel_platform_tables#c", "C：全部字段", "显示全部列，便于逐项核对。"},
            {"kernel", "wdf.callbacks", 2, "", "WDF 审计", "检查 KMDF 绑定函数和回调的地址归属与模块是否一致。"},
            {"kernel", "wdf.callbacks", 2, "ks_kernel_platform_refresh", "刷新", "重新读取 WDF 绑定信息并核对磁盘文件，需要几秒。"},
            {"kernel", "wdf.callbacks", 2, "ks_kernel_platform_tables", "函数与回调", "两页分别列出绑定函数和回调，点页签切换。"},
            {"kernel", "wdf.callbacks", 2, "ks_kernel_platform_tables#a", "A：地址与挂钩", "看函数现在指向哪里、与原始地址是否一致、属于哪个模块。"},
            {"kernel", "wdf.callbacks", 2, "ks_kernel_platform_tables#b", "B：表位置与签名", "看函数在表里的序号和地址、所属模块的签名和判断可信度。"},
            {"kernel", "wdf.callbacks", 2, "ks_kernel_platform_tables#c", "C：全部字段", "显示全部列，便于逐项核对。"},
            // ---- SLAT/IOMMU（两个子页步骤相同） ----
            {"kernel", "slat.probes", 1, "", "地址转换审计","对照虚拟和物理两种视图，检查 EPT/NPT 改写和 IOMMU 配置。"},
            {"kernel", "slat.probes", 1, "ks_kernel_slat_include_mmio", "读取 MMIO", "勾选后读取 IOMMU 寄存器，固件地址错误时可能触发硬件异常。"},
            {"kernel", "slat.probes", 1, "ks_kernel_slat_refresh", "刷新取证", "只读采集当前状态，需要驱动已加载。"},
            {"kernel", "slat.iommu", 1, "", "地址转换审计","对照虚拟和物理两种视图，检查 EPT/NPT 改写和 IOMMU 配置。"},
            {"kernel", "slat.iommu", 1, "ks_kernel_slat_include_mmio", "读取 MMIO", "勾选后读取 IOMMU 寄存器，固件地址错误时可能触发硬件异常。"},
            {"kernel", "slat.iommu", 1, "ks_kernel_slat_refresh", "刷新取证", "只读采集当前状态，需要驱动已加载。"},
            // ---- 定时器/DPC ----
            {"kernel", "timers", 1, "", "定时器/DPC", "按处理器列出内核定时器和关联例程"},
            {"kernel", "timers", 1, "ks_kernel_timer_dpc_refresh", "刷新", "只读遍历定时器表，需要驱动和偏移数据可用。"},
            // ---- 内核工作队列线程 ----
            {"kernel", "workers", 1, "", "工作队列线程", "列出系统工作队列线程的入口地址和所属模块。"},
            {"kernel", "workers", 1, "ks_kernel_thread_audit_refresh", "刷新", "重新采集系统线程快照，需要几秒。"},
            {"kernel", "workers", 1, "ks_kernel_thread_audit_table", "线程列表", "选中线程后下方显示入口地址和来源证据。"},
            // ---- CID表 ----
            {"kernel", "cid", 1, "", "CID 表", "汇总进程线程编号表，对比多种枚举结果"},
            {"kernel", "cid", 1, "ks_kernel_cid_refresh", "刷新", "依次读取多个来源并比对，需要驱动已加载。"},
            {"kernel", "cid", 1, "ks_kernel_cid_detail", "对象详情", "选中一行后这里补充对应内核对象的摘要。"},
            // ---- IPC › NamedPipe ----
            {"kernel", "ipc.pipe", 1, "", "命名管道", "列出系统中的命名管道及其实例数和所在目录。"},
            {"kernel", "ipc.pipe", 1, "ks_kernel_named_pipe_refresh", "刷新", "重新枚举管道目录。"},
            // ---- IPC › ALPC ----
            {"kernel", "ipc.alpc", 1, "", "ALPC", "查询进程持有的 ALPC 端口及其连接关系。"},
            {"kernel", "ipc.alpc", 1, "monitor_process_selector", "查询目标", "选择进程并可填写句柄值，不选时查询全局摘要。"},
            {"kernel", "ipc.alpc", 1, "ks_kernel_alpc_query", "查询", "按所选进程和句柄查询 ALPC 端口，需要驱动已加载。"},
            {"kernel", "ipc.alpc", 1, "ks_kernel_alpc_table", "端口列表", "选中端口后下方显示连接和服务端信息。"},
            // ---- IPC › 通信对象 ----
            {"kernel", "ipc.communication", 1, "", "通信对象", "汇总 ALPC、RPC 等通信端点对象及其所在目录。"},
            {"kernel", "ipc.communication", 1, "ks_kernel_communication_refresh", "刷新", "重新枚举通信对象目录。"},
            // ---- 驱动 › 系统线程（页面由内核 Dock 的线程审计组件构建） ----
            {"driver", "system_threads", 2, "", "系统线程", "列出 System 进程的内核线程及其入口所属模块。"},
            {"driver", "system_threads", 2, "ks_kernel_thread_audit_refresh", "刷新", "重新采集系统线程快照，需要几秒。"},
            {"driver", "system_threads", 2, "ks_kernel_thread_audit_terminate", "线程操作", "可挂起、恢复或结束选中线程。"},
            // ---- 驱动 › Ksword自身驱动 › 总览（DynData） ----
            {"driver", "self_driver.overview", 1, "", "动态偏移", "列出驱动使用的内核结构偏移及其来源和可用状态。"},
            {"driver", "self_driver.overview", 1, "ks_driver_dyndata_refresh", "刷新", "重新读取偏移匹配结果。"},
            {"driver", "self_driver.overview", 1, "ks_driver_dyndata_copy_report", "复制诊断", "复制完整报告，反馈兼容问题时附上。"},
            // ---- 驱动 › Ksword自身驱动 › PDB Profile ----
            {"driver", "self_driver.profile", 1, "", "PDB 配置", "显示当前内核文件对应的偏移配置是否匹配。"},
            {"driver", "self_driver.profile", 1, "ks_driver_dyndata_profile_items", "已采用条目", "列出本机实际采用的偏移条目及其来源。"},
            // ---- 驱动 › Ksword自身驱动 › 驱动状态 ----
            {"driver", "self_driver.status", 1, "", "驱动状态", "查看驱动是否加载、协议版本和各项内核功能能否使用。"},
            {"driver", "self_driver.status", 1, "ks_driver_status_refresh", "刷新", "重新查询驱动加载、协议版本和安全策略。"},
            {"driver", "self_driver.status", 1, "ks_driver_status_capabilities", "功能能力", "列出各项内核功能当前是否可用以及不可用的原因。"},
            // ---- 派遣表编辑器对话框（宿主 driver_dispatch_editor） ----
            {"driver_dispatch_editor", "", 2, "", "派遣表编辑", "修改该驱动各个 IRP 处理函数的入口。"},
            {"driver_dispatch_editor", "", 2, "ks_driver_dispatch_address", "目标指针", "先在表中选中槽位，再填入要写入的新地址。"},
            {"driver_dispatch_editor", "", 2, "ks_driver_dispatch_apply", "原子应用", "把新地址写入选中槽位。"},
            {"driver_dispatch_editor", "", 2, "ks_driver_dispatch_restore", "按记录恢复", "按保存的原值恢复，放弃记录后无法再恢复。"},
            // ---- 映像字段编辑器对话框（宿主 driver_image_editor） ----
            {"driver_image_editor", "", 2, "", "映像字段编辑", "修改驱动对象和加载记录中的映像字段。"},
            {"driver_image_editor", "", 2, "ks_driver_image_apply", "原子应用", "先在表中勾选字段并填写目标值，再一次写入。"},
            {"driver_image_editor", "", 2, "ks_driver_image_hide", "从加载链隐藏", "把驱动从模块列表摘除。"},
            {"driver_image_editor", "", 2, "ks_driver_image_restore", "恢复受管状态", "把仍受记录管理的字段和加载链恢复原状。"},
        };
        return rows;
    }
}
