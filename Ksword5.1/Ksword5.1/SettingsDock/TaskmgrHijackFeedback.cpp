#include "TaskmgrHijackFeedback.h"

// ============================================================
// TaskmgrHijackFeedback.cpp
// 作用：实现任务管理器映像劫持脚本的运行进度与结果反馈。
// 说明：反馈控件以动态属性标记，SettingsDock 不必为此新增成员；
//       结果颜色使用全局语义状态色，控件自身不写样式表。
// ============================================================

#include "../Internationalization/LanguageManager.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/ThemeStatusRole.h"

#include <QBoxLayout>
#include <QLabel>
#include <QLayout>
#include <QLayoutItem>
#include <QList>
#include <QPushButton>
#include <QVariant>
#include <QWidget>

namespace taskmgr_hijack_feedback
{
    namespace
    {
        // kFeedbackProperty：标记反馈控件的动态属性名（下划线命名，不进入翻译审计）。
        constexpr const char* kFeedbackProperty = "taskmgr_hijack_feedback";

        // kStripStretch：进度行在工具行中的伸缩比例，比行尾留白更宽，阶段文字不易换行。
        constexpr int kStripStretch = 2;

        // findBoxLayoutContaining 作用：在布局树中递归查找直接包含 widget 的盒式布局。
        // 传入：layout 为搜索起点（可为空）；widget 为目标控件。
        // 传出：直接包含目标的 QBoxLayout；找不到时返回 nullptr。
        QBoxLayout* findBoxLayoutContaining(QLayout* layout, QWidget* widget)
        {
            if (layout == nullptr || widget == nullptr)
            {
                return nullptr;
            }

            // 当前层直接包含目标：只接受盒式布局，才能按索引插入相邻控件。
            if (layout->indexOf(widget) >= 0)
            {
                return qobject_cast<QBoxLayout*>(layout);
            }

            // 逐个子布局递归查找（设置页的按钮行嵌套在分组布局里）。
            for (int itemIndex = 0; itemIndex < layout->count(); ++itemIndex)
            {
                QLayoutItem* item = layout->itemAt(itemIndex);
                if (item == nullptr)
                {
                    continue;
                }
                if (QBoxLayout* found = findBoxLayoutContaining(item->layout(), widget))
                {
                    return found;
                }
            }
            return nullptr;
        }

        // findTaggedChild 作用：在宿主的直接子控件中查找带反馈标记的指定类型控件。
        // 传入：host 为宿主控件（非空）。
        // 传出：第一个带标记的控件；没有时返回 nullptr。
        template <typename WidgetType>
        WidgetType* findTaggedChild(QWidget* host)
        {
            const QList<WidgetType*> children = host->findChildren<WidgetType*>(QString(), Qt::FindDirectChildrenOnly);
            for (WidgetType* child : children)
            {
                if (child->property(kFeedbackProperty).toBool())
                {
                    return child;
                }
            }
            return nullptr;
        }
    }

    FeedbackWidgets ensureWidgets(QPushButton* anchorButton)
    {
        // widgets：返回值；找不到宿主时保持空指针，调用方的反馈自动跳过。
        FeedbackWidgets widgets;
        if (anchorButton == nullptr || anchorButton->parentWidget() == nullptr)
        {
            return widgets;
        }
        QWidget* const host = anchorButton->parentWidget();

        // 已创建过：按标记直接取回，跨多次操作复用。
        widgets.strip = findTaggedChild<ks::ui::InlineProgressStrip>(host);
        widgets.resultLabel = findTaggedChild<QLabel>(host);
        if (widgets.strip != nullptr && widgets.resultLabel != nullptr)
        {
            return widgets;
        }

        // 首次使用：定位按钮所在的工具行，把进度行与结果标签插在按钮右侧、行尾留白之前。
        QBoxLayout* const row = findBoxLayoutContaining(host->layout(), anchorButton);
        if (row == nullptr)
        {
            return FeedbackWidgets{};
        }
        int insertIndex = row->indexOf(anchorButton) + 1;

        // 进度行：默认隐藏不占位，脚本运行超过约 400ms 才显示。
        if (widgets.strip == nullptr)
        {
            widgets.strip = new ks::ui::InlineProgressStrip(host);
            widgets.strip->setProperty(kFeedbackProperty, true);
            row->insertWidget(insertIndex, widgets.strip, kStripStretch);
            ++insertIndex;
        }

        // 结果标签：脚本结束后显示，颜色取全局语义状态色。
        if (widgets.resultLabel == nullptr)
        {
            widgets.resultLabel = new QLabel(host);
            widgets.resultLabel->setProperty(kFeedbackProperty, true);
            widgets.resultLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
            ks::ui::ApplyStatusRole(widgets.resultLabel, ks::ui::StatusRole::Idle);
            widgets.resultLabel->hide();
            row->insertWidget(insertIndex, widgets.resultLabel, 0);
        }
        return widgets;
    }

    void beginRun(const FeedbackWidgets& widgets, const bool install)
    {
        // 新一轮开始：隐藏上一次的结果文字与说明。
        if (widgets.resultLabel != nullptr)
        {
            widgets.resultLabel->clear();
            widgets.resultLabel->setToolTip(QString());
            widgets.resultLabel->hide();
        }

        // 单个脚本进程没有可计数的步骤：显示忙碌滑块与用时，不提供停止按钮（注册表修改不宜中途打断）。
        if (widgets.strip != nullptr)
        {
            widgets.strip->start(install
                ? QStringLiteral("正在替换任务管理器入口")
                : QStringLiteral("正在恢复系统任务管理器"),
                0);
        }
    }

    void finishRun(
        const FeedbackWidgets& widgets,
        const bool install,
        const bool success,
        const int exitCode,
        const QString& errorOutput)
    {
        // 进程已结束：先收起进度行。
        if (widgets.strip != nullptr)
        {
            widgets.strip->finish();
        }
        if (widgets.resultLabel == nullptr)
        {
            return;
        }

        // 成功写出实际生效的结果；失败写出退出码，脚本错误输出放在悬停说明里。
        if (success)
        {
            widgets.resultLabel->setText(install
                ? ks::i18n::sourceText(QStringLiteral("已用 Ksword 替代任务管理器"))
                : ks::i18n::sourceText(QStringLiteral("已恢复系统任务管理器")));
            widgets.resultLabel->setToolTip(QString());
            ks::ui::ApplyStatusRole(widgets.resultLabel, ks::ui::StatusRole::Success);
        }
        else
        {
            widgets.resultLabel->setText(
                ks::i18n::sourceText(QStringLiteral("操作未完成（退出码 %1）")).arg(exitCode));
            widgets.resultLabel->setToolTip(errorOutput.trimmed());
            ks::ui::ApplyStatusRole(widgets.resultLabel, ks::ui::StatusRole::Error);
        }
        widgets.resultLabel->show();
    }

    void abortRun(const FeedbackWidgets& widgets)
    {
        // 未能启动：失败原因由原有提示框说明，这里只收起进度行。
        if (widgets.strip != nullptr)
        {
            widgets.strip->finish();
        }
    }
}
