#pragma once

#include <QString>

class QMenu;

namespace ks::ui { struct FieldDocument; }

namespace ks::behavior_analysis
{
    struct SegmentCallbackBatch;
    struct SegmentRow;

    // 表与来源上下文叶项使用同一个本地化观测名称。
    QString CallbackArchiveRowLabel();
    // 根据已确认的观测数量生成整批状态；零行也明确说明无法确定是否完整采集。
    QString CallbackArchiveStatus(qsizetype observationCount);
    // 向采样和事件详情追加整批状态。
    void AppendCallbackBatchFields(ks::ui::FieldDocument& document, const SegmentCallbackBatch& batch);
    // 将回调记录加入规范文档：本地时间、上下文 PID/TID，原始时间与序号放进折叠的技术信息。
    void AppendCallbackObservation(ks::ui::FieldDocument& document, const QString& sampleId, const SegmentRow& row);
    // 在回调原生序号和上下文 PID/TID 提示中匹配关键字。
    bool MatchesCallbackKeyword(const SegmentRow& row, const QString& keyword);

    // AppendCallbackJumpActions：
    // - 作用：在右键菜单末尾追加“按 PID 打开进程”（回调只记录了上下文 PID，没有启动时间）；
    // - 入参 menu：已设置 ContextMenuStyle 的菜单；row：选中的回调记录；addSeparator：是否先加分隔线；
    // - 返回：追加的动作数，没有上下文 PID 时为 0。
    int AppendCallbackJumpActions(QMenu& menu, const SegmentRow& row, bool addSeparator = true);
}
