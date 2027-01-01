#pragma once

// ============================================================
// BehaviorReportEntry.h
// 作用：页面上的“导出报告”入口按钮（项目页采样操作行、规则命中页结果动作行共用）。
// - 按钮带图标、文字与悬停说明；导出进行中或没有可导出的采样时灰显，并把原因写进悬停说明；
// - 点击时向页面取冻结的请求，交给共享导出器 BehaviorReportExporter；
// - 导出器忙碌状态变化时自动刷新；页面在自身状态变化时调用 RefreshReportExportButton。
// 调用方式：
//   m_button = report::CreateReportExportButton(parent, [this] { return 当前对象; },
//       report::ReportStripAfter(宿主, 锚点控件));
//   report::RefreshReportExportButton(m_button);   // 页面状态变化时
// ============================================================

#include "BehaviorReportExport.h"

#include <QString>

#include <functional>
#include <optional>

class QPushButton;
class QWidget;

namespace ks::behavior_analysis::report
{
    // ReportEntryTarget：入口当前的导出对象。
    struct ReportEntryTarget
    {
        std::optional<ReportRequest> request; // 可导出时的冻结请求。
        QString unavailableReason;            // 不可导出时的原因（已翻译），显示在悬停说明里。
    };

    // ReportEntryResolver：返回入口当前的导出对象；在 UI 线程调用，只读页面成员，必须很快。
    using ReportEntryResolver = std::function<ReportEntryTarget()>;
    // ReportStripProvider：返回本次导出使用的页内进度行，可返回 nullptr。
    using ReportStripProvider = std::function<ks::ui::InlineProgressStrip*()>;

    // CreateReportExportButton：创建“导出报告”按钮，所有权交给 parent。
    QPushButton* CreateReportExportButton(QWidget* parent, ReportEntryResolver resolver, ReportStripProvider strip);

    // RefreshReportExportButton：按当前对象与导出器状态刷新文字、可用性与悬停说明；button 为空时忽略。
    void RefreshReportExportButton(QPushButton* button);

    // ReportStripAfter：返回一个进度行提供函数：在 host 的布局里、anchor 之后按需创建专用进度行。
    ReportStripProvider ReportStripAfter(QWidget* host, QWidget* anchor);

    // ReportTargetForSample：有采样时生成请求，没有时给出原因；projectTitle 可为空（后台会从项目读取）。
    ReportEntryTarget ReportTargetForSample(const std::optional<SampleRequest>& sample, const QString& projectTitle,
        const QString& unavailableReason);
}
