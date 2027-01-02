#include "PageTourTables.h"

// ============================================================
// PageTourTable.Misc.cpp
// 作用：逐页首次引导步骤表——杂项 Dock（磁盘编辑与实验页除外）。
// 格式与规则见 PageTourTables.h：每行一个步骤，同一页的行连续排列。
// ============================================================

namespace ks::ui::page_tours
{
    const QVector<PageTourRow>& MiscRows()
    {
        // rows：本分组全部步骤；每行依次为 宿主键 / 页 id / 版本 / 目标 objectName / 标题 / 正文。
        static const QVector<PageTourRow> rows{
            // ---- 杂项 › 引导 ----
            {"misc", "misc.boot", 2, "", "引导配置", "查看和修改系统启动配置（BCD）"},
            {"misc", "misc.boot", 2, "ks_boot_entries", "引导项列表", "列出全部引导项，选中一项后在参数区编辑它的设置。"},
            {"misc", "misc.boot", 2, "ks_boot_apply_entry", "应用当前条目", "把参数写入选中的引导项，会修改系统设置，需要重启才生效。"},
            {"misc", "misc.boot", 2, "ks_boot_toolbar", "引导项操作", "可导出、导入、删除或设为默认，删除不可撤销。"},
            // ---- 杂项 › 声音来源 ----
            // 版本 2：A/B/C 列组改为逐个切换演示，看过旧版引导的用户再看一次。
            {"misc", "misc.sound", 2, "", "声音来源", "列出正在发出声音的程序，以及它们的音量和输出设备。"},
            {"misc", "misc.sound", 2, "ks_sound_source_table", "发声列表", "每行是一个音频会话，显示峰值、音量和所属程序。"},
            {"misc", "misc.sound", 2, "ks_sound_source_auto_refresh", "自动刷新", "勾选后页面打开期间每 1.5 秒自动采样一次。"},
            // “目标名#a/b/c”：引导进入这一步时按下对应的列组按钮，引导结束后恢复原来的列。
            {"misc", "misc.sound", 2, "ks_sound_source_overview_preset#a", "A：概览", "看哪个程序在出声、峰值多大、从哪个设备输出。"},
            {"misc", "misc.sound", 2, "ks_sound_source_overview_preset#b", "B：会话与设备", "看会话状态、设备角色、音量和是否静音。"},
            {"misc", "misc.sound", 2, "ks_sound_source_overview_preset#c", "C：驱动核验", "看驱动从多个来源核对出声进程身份的结果和异常。"},
            // ---- 杂项 › 系统变速 ----
            // 版本 2：“应用变速”一步去掉风险字样，看过旧版引导的用户再看一次。
            {"misc", "misc.time", 2, "", "系统变速", "调快或调慢系统时间的流速"},
            {"misc", "misc.time", 2, "ks_system_time_control", "设置倍率", "选择加速或减速，再填入 2 到 64 的整数倍率。"},
            {"misc", "misc.time", 2, "ks_system_time_acknowledge", "风险确认", "勾选后才能应用变速，请先保存好手头的工作。"},
            {"misc", "misc.time", 2, "ks_system_time_apply", "应用变速", "开始变速，用“恢复 1x”停回正常。"},
            // ---- 杂项 › 虚拟定位 ----
            {"misc", "misc.location", 1, "", "虚拟定位", "把指定坐标设为系统默认位置，只影响通过系统取位置的程序。"},
            {"misc", "misc.location", 1, "ks_virtual_location_input", "填写坐标", "先选坐标系，再填经纬度，也可以直接选预设地点。"},
            {"misc", "misc.location", 1, "ks_virtual_location_apply", "应用虚拟定位", "把坐标写入系统设置，可用“清除虚拟定位”还原。"},
            {"misc", "misc.location", 1, "ks_virtual_location_status", "当前状态", "显示正在生效的位置和读到的原始值。"},
            // ---- 杂项 › 蓝屏诊断（未安装时显示说明页与安装按钮，安装后显示控制页） ----
            // 版本 2：“先安装功能”改为指向本页的安装按钮，看过旧版引导的用户再看一次。
            {"misc", "misc.bugcheck", 2, "", "蓝屏诊断", "记录蓝屏前的现场，帮助查找原因"},
            {"misc", "misc.bugcheck", 2, "ks_misc_bugcheck_install", "先安装功能", "此页要先安装：点“本次安装”立即可用，或开启驱动启动时自动安装。"},
            {"misc", "misc.bugcheck", 2, "ks_bugcheck_control", "暂停设置", "设置蓝屏前暂停的秒数，勾选风险确认后才能开启。"},
            {"misc", "misc.bugcheck", 2, "ks_bugcheck_enable", "拦截开关", "开启后蓝屏前会先暂停，时间设得太长电脑会一直卡住。"},
            // ---- 杂项 › Shell 关联管理 › IE右键菜单 ----
            // 删除步骤改为“删除前自动备份”（原文让用户手动先备份），按表规则这几页版本号加一。
            {"misc", "misc.shell:ie", 2, "", "IE 快捷菜单", "查看和清理 IE 浏览器快捷菜单里加入的项目。"},
            {"misc", "misc.shell:ie", 2, "ks_context_ie_table", "关联列表", "列出本类全部关联项，选中一行可查看详细信息。"},
            {"misc", "misc.shell:ie", 2, "ks_context_ie_delete", "删除选中", "删除选中项。删除前会自动备份，可用上方“恢复备份”选文件还原。"},
            // ---- 杂项 › Shell 关联管理 › 桌面右键菜单 ----
            {"misc", "misc.shell:desktop", 2, "", "桌面快捷菜单", "查看和清理桌面空白处快捷菜单里的项目。"},
            {"misc", "misc.shell:desktop", 2, "ks_context_desktop_table", "关联列表", "列出本类全部关联项，选中一行可查看详细信息。"},
            {"misc", "misc.shell:desktop", 2, "ks_context_desktop_delete", "删除选中", "删除选中项。删除前会自动备份，可用上方“恢复备份”选文件还原。"},
            // ---- 杂项 › Shell 关联管理 › 文件右键菜单 ----
            {"misc", "misc.shell:file", 2, "", "文件快捷菜单", "查看和清理文件快捷菜单里第三方程序加入的项目。"},
            {"misc", "misc.shell:file", 2, "ks_context_file_table", "关联列表", "列出本类全部关联项，选中一行可查看详细信息。"},
            {"misc", "misc.shell:file", 2, "ks_context_file_delete", "删除选中", "删除选中项。删除前会自动备份，可用上方“恢复备份”选文件还原。"},
            // ---- 杂项 › Shell 关联管理 › URL 绑定 ----
            {"misc", "misc.shell:url", 1, "", "URL 绑定", "查看各种网址协议由哪个程序打开，也可以清理。"},
            {"misc", "misc.shell:url", 1, "ks_context_url_table", "关联列表", "列出本类全部关联项，选中一行可查看详细信息。"},
            {"misc", "misc.shell:url", 1, "ks_context_url_delete", "删除选中", "删除选中项，删除前会自动备份，可用“恢复上次删除”还原。"},
            {"misc", "misc.shell:url", 1, "ks_context_url_restore_url", "恢复上次删除", "还原上一次删除前自动保存的网址绑定。"},
            // ---- 杂项 › Shell 关联管理 › 文件打开方式 ----
            {"misc", "misc.shell:open_with", 2, "", "文件打开方式", "查看和清理文件“打开方式”列表里的程序。"},
            {"misc", "misc.shell:open_with", 2, "ks_context_open_with_table", "关联列表", "列出本类全部关联项，选中一行可查看详细信息。"},
            {"misc", "misc.shell:open_with", 2, "ks_context_open_with_delete", "删除选中", "删除选中项。删除前会自动备份，可用上方“恢复备份”选文件还原。"},
            // ---- 杂项 › Shell 关联管理 › 格式右键菜单 ----
            {"misc", "misc.shell:format", 2, "", "格式快捷菜单", "按文件格式查看和清理快捷菜单里的项目。"},
            {"misc", "misc.shell:format", 2, "ks_context_format_table", "关联列表", "列出本类全部关联项，选中一行可查看详细信息。"},
            {"misc", "misc.shell:format", 2, "ks_context_format_delete", "删除选中", "删除选中项。删除前会自动备份，可用上方“恢复备份”选文件还原。"},
            // ---- 杂项 › Shell 关联管理 › 资源管理器主页第三方程序 ----
            {"misc", "misc.shell:explorer", 2, "", "主页第三方项", "查看和清理第三方程序加入资源管理器主页的项目。"},
            {"misc", "misc.shell:explorer", 2, "ks_context_explorer_table", "关联列表", "列出本类全部关联项，选中一行可查看详细信息。"},
            {"misc", "misc.shell:explorer", 2, "ks_context_explorer_delete", "删除选中", "删除选中项。删除前会自动备份，可用上方“恢复备份”选文件还原。"},
            // ---- 杂项 › 应用控制 › AppLocker ----
            {"misc", "misc.app:applocker", 1, "", "应用白名单", "查看 AppLocker 应用白名单是否启用，以及它有哪些规则。"},
            {"misc", "misc.app:applocker", 1, "ks_app_control_applocker_table", "规则列表", "列出 AppLocker 的每条规则、作用对象和风险提示。"},
            {"misc", "misc.app:applocker", 1, "ks_app_control_applocker_actions", "编辑规则", "编辑策略或增删规则，会修改系统设置，需要管理员权限。"},
            {"misc", "misc.app:applocker", 1, "ks_app_control_refresh", "刷新采集", "重新采集各类策略状态，可以中途停止。"},
            // ---- 杂项 › 应用控制 › WDAC / Code Integrity ----
            {"misc", "misc.app:wdac", 1, "", "代码完整性", "查看代码完整性（WDAC）策略文件和相关拦截事件。"},
            {"misc", "misc.app:wdac", 1, "ks_app_control_wdac_table", "策略文件", "列出各策略文件是否存在、大小和包含的策略数量。"},
            {"misc", "misc.app:wdac", 1, "ks_app_control_wdac_actions", "编辑策略", "编辑、新建或删除策略文件，部署后会修改系统设置。"},
            // ---- 杂项 › 应用控制 › Defender / ASR ----
            {"misc", "misc.app:defender", 1, "", "防护设置", "查看 Defender 防护状态和攻击面减少（ASR）规则。"},
            {"misc", "misc.app:defender", 1, "ks_app_control_defender_table", "配置列表", "列出 Defender 与 ASR 规则的各项设置和当前取值。"},
            {"misc", "misc.app:defender", 1, "ks_app_control_defender_actions", "编辑规则", "编辑选中项或增删 ASR 规则，会修改系统设置。"},
            // ---- 杂项 › 应用控制 › 平台安全 ----
            {"misc", "misc.app:platform", 1, "", "平台安全", "查看内存完整性、虚拟化安全等平台防护的状态。"},
            {"misc", "misc.app:platform", 1, "ks_app_control_platform_table", "安全状态", "逐项列出平台防护的字段、取值和说明。"},
            {"misc", "misc.app:platform", 1, "ks_app_control_refresh", "刷新采集", "重新采集各类策略状态，可以中途停止。"},
            // ---- 杂项 › 应用控制 › 事件日志 ----
            {"misc", "misc.app:events", 1, "", "事件日志", "查看代码完整性相关的拦截、审计和允许事件。"},
            {"misc", "misc.app:events", 1, "ks_app_control_event_table", "事件列表", "按时间列出代码完整性事件的编号、级别和消息。"},
            // ---- 杂项 › 应用控制 › 文件诊断 ----
            {"misc", "misc.app:file", 1, "", "文件诊断", "检查某个程序会不会被应用白名单或 Defender 拦截。"},
            {"misc", "misc.app:file", 1, "ks_app_control_file_input", "选择文件", "输入或浏览要检查的程序、库或脚本文件路径。"},
            {"misc", "misc.app:file", 1, "ks_app_control_file_diagnose", "开始诊断", "逐项检查所选文件，进度会显示在下方。"},
            {"misc", "misc.app:file", 1, "ks_app_control_file_table", "诊断结果", "列出每项检查的结论，帮助判断文件为何被拦截。"},
            // ---- 杂项 › 剪贴板保护 ----
            {"misc", "misc.clipboard", 1, "", "剪贴板保护", "按规则拦截程序读取或写入剪贴板"},
            {"misc", "misc.clipboard", 1, "ks_clipboard_guard_add_rule", "添加进程规则", "按进程名或路径新增规则，规则会持久保存。"},
            {"misc", "misc.clipboard", 1, "ks_clipboard_guard_rule_table", "规则表", "列出每条规则对读取、写入和枚举的处理方式。"},
            {"misc", "misc.clipboard", 1, "ks_clipboard_guard_event_table", "访问事件", "按时间记录各程序对剪贴板的读写操作。"},
            // ---- 杂项 › 渲染基准（报告区沿用编辑器控件自带的 code_editor 名称） ----
            {"misc", "misc.render", 1, "", "渲染基准", "测量界面重绘、拖动和合成的耗时"},
            {"misc", "misc.render", 1, "ks_render_benchmark_repaint", "单项测试", "四类测试各有参数和运行按钮，可以只跑其中一项。"},
            {"misc", "misc.render", 1, "ks_render_benchmark_run_all", "运行全部测试", "依次运行四项测试，运行时界面会短暂无响应。"},
            {"misc", "misc.render", 1, "code_editor", "测试报告", "显示各项实测结果，可复制或导出。"},
            // ---- 杂项 › 桌面绘制 ----
            {"misc", "misc.drawing", 1, "", "桌面绘制", "在桌面上叠加绘制十字准星等标记图形。"},
            {"misc", "misc.drawing", 1, "ks_desktop_drawing_settings", "绘制设置", "选择显示器、图案、位置、大小、颜色和刷新率。"},
            {"misc", "misc.drawing", 1, "ks_desktop_drawing_start", "开始绘制", "开始在桌面绘制，按 Ctrl+Alt+F10 或“停止并刷新”结束。"},
            // ---- 杂项 › 插件（尚未安装标签插件时的概览页） ----
            {"misc", "misc.plugin:overview", 1, "", "插件", "安装后的标签插件会显示在这里，每个插件一个子页。"},
            {"misc", "misc.plugin:overview", 1, "ksTabPluginManageButton", "插件管理器", "打开插件管理器安装插件，装好后重启程序就能看到。"},
            // ---- 杂项 › 主题检查 › 表格 ----
            {"misc", "misc.theme:table", 1, "", "主题检查", "检查界面在各主题下的文字对比度"},
            {"misc", "misc.theme:table", 1, "ks_theme_check_inputs", "样例控件", "这些控件没有单独设置样式，切换主题后看是否清晰。"},
            {"misc", "misc.theme:table", 1, "ks_theme_check_table", "检查结果", "列出每个样例控件是否已跟随主题，以及实际高度。"},
            {"misc", "misc.theme:table", 1, "ks_theme_check_refresh", "重新检查", "改完主题或新增控件后，点这里重新统计。"},
            // ---- 杂项 › 主题检查 › 文本 ----
            {"misc", "misc.theme:text", 1, "", "主题检查", "检查界面在各主题下的文字对比度"},
            {"misc", "misc.theme:text", 1, "ks_theme_check_inputs", "样例控件", "这些控件没有单独设置样式，切换主题后看是否清晰。"},
            {"misc", "misc.theme:text", 1, "ks_theme_check_text", "文本样例", "多行输入的背景、文字和选区应随主题一起变化。"},
            {"misc", "misc.theme:text", 1, "ks_theme_check_capture", "保存检查截图", "把当前页面截图保存下来，方便对比不同主题。"},
        };
        return rows;
    }
}