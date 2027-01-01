#include "BehaviorReportEntry.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/InlineProgressRun.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/ThemeAccentIcon.h"

#include <QBoxLayout>
#include <QIcon>
#include <QPointer>
#include <QPushButton>
#include <QVariant>

#include <utility>

// ============================================================
// BehaviorReportEntry.cpp
// 作用：“导出报告”入口按钮的控制器。控制器是按钮的子对象，随按钮销毁；
//      它保存页面提供的对象解析函数与进度行提供函数，负责刷新按钮与触发导出。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    using ks::i18n::sourceText;

    // kControllerProperty：按钮上保存控制器指针的动态属性名。
    constexpr char kControllerProperty[] = "ks_behavior_report_entry";
    // kStripSlot：报告导出专用进度行的槽位标识（与页面其它进度行分开，互不打断）。
    constexpr char kStripSlot[] = "behavior_report";

    // ReportEntryController：按钮控制器（UI 线程对象）。
    class ReportEntryController final : public QObject
    {
    public:
        // 构造：button 为所属按钮（也是父对象）；resolver 取当前对象；strip 取进度行。
        ReportEntryController(QPushButton* button, ReportEntryResolver resolver, ReportStripProvider strip)
            : QObject(button), m_button(button), m_resolver(std::move(resolver)), m_strip(std::move(strip))
        {
        }

        // refresh：导出器忙 → 灰显写原因；没有对象 → 灰显写页面给的原因；否则可用。
        void refresh()
        {
            if (!m_button)
            {
                return;
            }
            const auto busyReason = BehaviorReportExporter::shared()->disabledReason(); // 导出器不可用的原因。
            const auto target = m_resolver ? m_resolver() : ReportEntryTarget{}; // 当前对象。
            const bool enabled = busyReason.isEmpty() && target.request.has_value(); // 是否可用。
            m_button->setText(sourceText(QStringLiteral("导出报告")));
            m_button->setAccessibleName(sourceText(QStringLiteral("导出报告")));
            m_button->setEnabled(enabled);
            m_button->setToolTip(!busyReason.isEmpty() ? busyReason
                : !target.request ? target.unavailableReason
                : sourceText(QStringLiteral("把所选采样导出为网页报告和同名 JSON 文件，网页报告可打印成 PDF。")));
        }

        // trigger：点击时重新取对象（不用刷新时的旧值），交给共享导出器。
        void trigger()
        {
            auto* exporter = BehaviorReportExporter::shared(); // 共享导出器。
            const auto target = m_resolver ? m_resolver() : ReportEntryTarget{}; // 点击时的对象。
            if (m_button && target.request && exporter->disabledReason().isEmpty())
            {
                exporter->exportSample(m_button->window(), *target.request, m_strip ? m_strip() : nullptr);
            }
            refresh();
        }

    private:
        QPointer<QPushButton> m_button; // 所属按钮。
        ReportEntryResolver m_resolver; // 页面提供的对象解析函数。
        ReportStripProvider m_strip;    // 页面提供的进度行。
    };

    // ControllerOf：从按钮属性取控制器；没有时返回 nullptr。
    ReportEntryController* ControllerOf(QPushButton* button)
    {
        if (!button)
        {
            return nullptr;
        }
        return static_cast<ReportEntryController*>(button->property(kControllerProperty).value<void*>());
    }
}

// 创建按钮、控制器，并接上点击与导出器忙碌通知。
QPushButton* CreateReportExportButton(QWidget* parent, ReportEntryResolver resolver, ReportStripProvider strip)
{
    auto* button = new QPushButton(parent); // 入口按钮。
    ks::ui::SetThemeButtonIcon(button, QIcon(QStringLiteral(":/Icon/log_export.svg")));
    auto* controller = new ReportEntryController(button, std::move(resolver), std::move(strip)); // 控制器（按钮的子对象）。
    button->setProperty(kControllerProperty, QVariant::fromValue(static_cast<void*>(controller)));
    QObject::connect(button, &QPushButton::clicked, controller, [controller]() { controller->trigger(); });
    QObject::connect(BehaviorReportExporter::shared(), &BehaviorReportExporter::busyChanged, controller,
        [controller]() { controller->refresh(); });
    controller->refresh();
    return button;
}

void RefreshReportExportButton(QPushButton* button)
{
    if (auto* controller = ControllerOf(button))
    {
        controller->refresh();
    }
}

// 进度行提供函数：host 或 anchor 已销毁时返回 nullptr，导出照常进行（只是不显示页内进度）。
ReportStripProvider ReportStripAfter(QWidget* host, QWidget* anchor)
{
    const QPointer<QWidget> hostAlive(host); // 宿主。
    const QPointer<QWidget> anchorAlive(anchor); // 锚点。
    return [hostAlive, anchorAlive]() -> ks::ui::InlineProgressStrip*
    {
        if (!hostAlive)
        {
            return nullptr;
        }
        auto* layout = qobject_cast<QBoxLayout*>(hostAlive->layout()); // 宿主的纵向布局。
        if (!layout)
        {
            return nullptr;
        }
        return ks::ui::EnsureInlineProgressSlot(hostAlive.data(), layout, anchorAlive.data(), kStripSlot);
    };
}

// 有采样时生成请求，其余上限使用 ReportRequest 的默认值。
ReportEntryTarget ReportTargetForSample(const std::optional<SampleRequest>& sample, const QString& projectTitle,
    const QString& unavailableReason)
{
    ReportEntryTarget target; // 结果。
    if (!sample || sample->manifestPath.isEmpty() || sample->projectId.isEmpty() || sample->sample.id.isEmpty())
    {
        target.unavailableReason = unavailableReason;
        return target;
    }
    ReportRequest request; // 冻结请求。
    request.sample = *sample;
    request.projectTitle = projectTitle;
    target.request = std::move(request);
    return target;
}
}
