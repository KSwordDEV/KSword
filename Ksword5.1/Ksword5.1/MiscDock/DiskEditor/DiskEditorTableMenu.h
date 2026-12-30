#pragma once

// ============================================================
// DiskEditorTableMenu.h
// 作用：
// - 磁盘编辑器各结果表（分区、结构、卷、健康、搜索命中）共用的“复制当前行”右键菜单；
// - 原先位于 DiskEditorTab.cpp 的匿名命名空间，搜索子页拆分为独立模块后两处共用这一份实现。
// ============================================================

class QTableView;

namespace ks::misc::diskeditor_detail
{
    // installDiskEditorTableCopyMenu：
    // - 输入：磁盘编辑器中的分区/结构/搜索结果表；
    // - 处理：右键选中点击行，并把该行可见列复制为 TSV；菜单显式使用不透明主题样式；
    // - 返回：无。菜单仅复制分析结果，不执行读写扇区动作。
    void installDiskEditorTableCopyMenu(QTableView* table);
}
