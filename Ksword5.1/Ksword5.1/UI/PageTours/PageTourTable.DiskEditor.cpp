#include "PageTourTables.h"

// ============================================================
// PageTourTable.DiskEditor.cpp
// 作用：逐页首次引导步骤表——杂项 › 磁盘编辑。
// 格式与规则见 PageTourTables.h：每行一个步骤，同一页的行连续排列。
// 说明：磁盘编辑页下方的五个子页签始终有一个是当前页，“磁盘编辑”本身不会成为最深的当前页；
//      顶部工具栏、十六进制区等共用控件的步骤分散写进各子页的引导里；
//      默认先看到的“结构解析”页第一步沿用功能目录里磁盘编辑的说明。
// ============================================================

namespace ks::ui::page_tours
{
    const QVector<PageTourRow>& DiskEditorRows()
    {
        // rows：本分组全部步骤；每行依次为 宿主键 / 页 id / 版本 / 目标 objectName / 标题 / 正文。
        static const QVector<PageTourRow> rows{
            // ---- 杂项 › 磁盘编辑 › 结构解析（打开磁盘编辑后默认显示的子页） ----
            {"misc", "misc.disk:structure", 1, "", "磁盘编辑", "按扇区查看磁盘，解锁后才可写回"},
            {"misc", "misc.disk:structure", 1, "ks_misc_disk_select", "选择磁盘", "先选要查看的物理磁盘，切换后会自动重新解析分区。"},
            {"misc", "misc.disk:structure", 1, "ks_misc_disk_read", "读取数据", "按偏移和长度读取磁盘内容，显示在下方十六进制区。"},
            {"misc", "misc.disk:structure", 1, "ks_misc_disk_structure_table", "结构字段", "列出分区表和启动扇区各字段，双击一行可在十六进制区查看。"},
            // ---- 杂项 › 磁盘编辑 › 卷映射 ----
            {"misc", "misc.disk:volume", 1, "", "卷映射", "列出这块磁盘上的卷、盘符、文件系统和卷标。"},
            {"misc", "misc.disk:volume", 1, "ks_misc_disk_volume_table", "跳到卷起点", "双击一行，把该卷开头的数据读到十六进制区。"},
            {"misc", "misc.disk:volume", 1, "ks_misc_disk_hex", "十六进制区", "显示读到的原始字节，关闭只读保护后可以直接修改。"},
            {"misc", "misc.disk:volume", 1, "ks_misc_disk_write", "写回磁盘", "把改过的字节写回原位置，会直接修改磁盘，不可撤销。"},
            // ---- 杂项 › 磁盘编辑 › 健康/能力 ----
            {"misc", "misc.disk:health", 1, "", "健康/能力", "显示磁盘支持的设备能力和健康状态。"},
            {"misc", "misc.disk:health", 1, "ks_misc_disk_health_table", "健康项", "内容随结构解析自动更新，按等级和颜色标出需要留意的项。"},
            {"misc", "misc.disk:health", 1, "ks_misc_disk_summary", "磁盘摘要", "显示所选磁盘的型号、容量、扇区大小和分区表类型。"},
            // ---- 杂项 › 磁盘编辑 › 文件系统取证 ----
            {"misc", "misc.disk:filesystem", 1, "", "文件系统取证", "不经系统挂载，直接读取所选分区里的文件和目录。"},
            {"misc", "misc.disk:filesystem", 1, "ks_misc_disk_fs_probe", "探测分区", "先在上方分区列表选好分区，再点这里识别文件系统。"},
            {"misc", "misc.disk:filesystem", 1, "ks_misc_disk_fs_raw_table", "浏览文件", "探测成功后可列出目录，双击目录进入，双击文件预览内容。"},
            {"misc", "misc.disk:filesystem", 1, "ks_misc_disk_fs_deleted_erase", "擦除区间", "对脱机磁盘上删除项的空闲区间写零，数据无法恢复，不可撤销。"},
            // ---- 杂项 › 磁盘编辑 › 搜索/镜像/扫描 ----
            {"misc", "misc.disk:tools", 1, "", "搜索/镜像/扫描", "对磁盘的一段范围做搜索、算哈希、导出镜像或坏道扫描。"},
            {"misc", "misc.disk:tools", 1, "ks_misc_disk_tools_operation", "选择操作", "先选要做的操作，其中导入写盘会覆盖磁盘原有数据。"},
            {"misc", "misc.disk:tools", 1, "ks_misc_disk_tools_range", "目标范围", "填写起始偏移和长度，也可一键填入当前范围或所选分区。"},
            {"misc", "misc.disk:tools", 1, "ks_misc_disk_tools_execute", "开始执行", "进度和结果显示在结果区，执行中可以随时停止。"},
        };
        return rows;
    }
}
