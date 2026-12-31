#pragma once

// ============================================================
// HandleDockProgress.h
// 作用：
// - 句柄页进度行的共用标识：槽位、所有者标签与批量关闭运行标记；
// - HandleDock.cpp（列表刷新）与 HandleDock.Actions.cpp（批量关闭）共用同一进度行，
//   批量关闭运行期间优先占用，列表刷新只在进度行空闲或属于刷新时显示。
// 调用方式：
//   auto* strip = ks::ui::FindInlineProgressSlot(m_handleListPage, ks::handle::progress::kListSlot);
//   ks::ui::BeginInlineProgressRun(strip, ks::handle::progress::refreshOwner(), 阶段文字, 0);
// ============================================================

#include <QString>

namespace ks::handle::progress
{
    // kListSlot：句柄列表页进度行的槽位标识，页面构造时创建在状态文字下方。
    inline constexpr const char* kListSlot = "handle_list";

    // kBatchCloseRunningProperty：HandleDock 上的动态属性名，true 表示批量关闭正在后台执行。
    inline constexpr const char* kBatchCloseRunningProperty = "ks_handle_batch_close_running";

    // refreshOwner 作用：返回“系统句柄列表刷新”的进度行所有者标签。
    // 传出：固定标签字符串。
    inline QString refreshOwner()
    {
        return QStringLiteral("handle_refresh");
    }

    // batchCloseOwner 作用：返回“批量关闭同类型句柄”的进度行所有者标签。
    // 传出：固定标签字符串。
    inline QString batchCloseOwner()
    {
        return QStringLiteral("handle_batch_close");
    }

    // exportOwner 作用：返回“导出规则命中结果”借用句柄列表进度行时的所有者标签。
    // 传出：固定标签字符串。
    inline QString exportOwner()
    {
        return QStringLiteral("handle_export_tsv");
    }

    // kObjectTypeSlot：对象类型页进度行的槽位标识，页面构造时创建在工具行下方。
    inline constexpr const char* kObjectTypeSlot = "handle_object_type";

    // objectTypeOwner 作用：返回“刷新对象类型快照”的进度行所有者标签。
    // 传出：固定标签字符串。
    inline QString objectTypeOwner()
    {
        return QStringLiteral("handle_object_type");
    }

    // kDetailSlot：对象头页进度行的槽位标识，页面构造时创建在状态文字下方。
    inline constexpr const char* kDetailSlot = "handle_detail";

    // detailOwner 作用：返回“查询句柄详情”的进度行所有者标签。
    // 传出：固定标签字符串。
    inline QString detailOwner()
    {
        return QStringLiteral("handle_detail");
    }
}
