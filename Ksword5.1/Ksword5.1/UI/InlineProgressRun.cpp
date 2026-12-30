#include "InlineProgressRun.h"

#include "InlineProgressStrip.h"

#include <QBoxLayout>
#include <QByteArray>
#include <QList>
#include <QVariant>
#include <QWidget>

// ============================================================
// InlineProgressRun.cpp
// 作用：实现进度行槽位查找、懒创建与轮次身份。
// 状态全部保存在进度行自身的动态属性里，页面无需新增成员，
// 进度行随页面析构时这些状态一并释放。
// ============================================================

namespace ks::ui
{
    namespace
    {
        // kSlotProperty：槽位标记属性名，值为页面给出的槽位标识。
        constexpr const char* kSlotProperty = "ks_inline_progress_slot";
        // kRunProperty：轮次号属性名，值为最近一次开始的轮次号（只增不减）。
        constexpr const char* kRunProperty = "ks_inline_progress_run";
        // kOwnerProperty：所有者属性名，值为当前运行轮次的所有者标签，空闲时为空。
        constexpr const char* kOwnerProperty = "ks_inline_progress_owner";

        // clearOwner 作用：清除进度行当前的所有者标签。
        // 传入：strip 为进度行（调用方保证非空）。
        void clearOwner(InlineProgressStrip* strip)
        {
            strip->setProperty(kOwnerProperty, QString());
        }
    }

    InlineProgressStrip* FindInlineProgressSlot(const QWidget* host, const char* slotId)
    {
        // 参数检查：没有宿主或槽位标识时直接返回空。
        if (host == nullptr || slotId == nullptr)
        {
            return nullptr;
        }

        // 只遍历直接子控件，避免跨页面误取到其它页面的同名槽位。
        const QByteArray wanted(slotId);
        const QList<InlineProgressStrip*> strips =
            host->findChildren<InlineProgressStrip*>(QString(), Qt::FindDirectChildrenOnly);
        for (InlineProgressStrip* strip : strips)
        {
            if (strip != nullptr && strip->property(kSlotProperty).toByteArray() == wanted)
            {
                return strip;
            }
        }
        return nullptr;
    }

    InlineProgressStrip* EnsureInlineProgressSlot(QWidget* host, QBoxLayout* layout,
        QWidget* anchor, const char* slotId)
    {
        // 已存在时直接复用，保证同一槽位只有一个进度行。
        if (InlineProgressStrip* existing = FindInlineProgressSlot(host, slotId))
        {
            return existing;
        }
        if (host == nullptr || layout == nullptr || slotId == nullptr)
        {
            return nullptr;
        }

        // 创建进度行并打上槽位标记；进度行默认隐藏，不占布局空间。
        auto* strip = new InlineProgressStrip(host);
        strip->setProperty(kSlotProperty, QByteArray(slotId));

        // 插在锚点之后；锚点不在该布局里时追加到末尾。
        const int anchorIndex = anchor != nullptr ? layout->indexOf(anchor) : -1;
        if (anchorIndex >= 0)
        {
            layout->insertWidget(anchorIndex + 1, strip, 0);
        }
        else
        {
            layout->addWidget(strip, 0);
        }
        return strip;
    }

    quint64 BeginInlineProgressRun(InlineProgressStrip* strip, const QString& owner,
        const QString& stageText, const qint64 total)
    {
        // 参数检查：没有进度行时返回 0，调用方据此跳过后续更新。
        if (strip == nullptr)
        {
            return 0;
        }

        // 分配新轮次号并登记所有者；旧轮次号随即失效。
        const quint64 run = strip->property(kRunProperty).toULongLong() + 1;
        strip->setProperty(kRunProperty, QVariant::fromValue<qulonglong>(run));
        strip->setProperty(kOwnerProperty, owner);

        // 上一轮的取消动作与说明不能带到本轮，先清空再开始。
        strip->setCancelHandler({});
        strip->setCancelToolTip(QString());
        strip->start(stageText, total);
        return run;
    }

    quint64 CurrentInlineProgressRun(const InlineProgressStrip* strip)
    {
        return strip != nullptr ? strip->property(kRunProperty).toULongLong() : 0;
    }

    bool IsInlineProgressRunCurrent(const InlineProgressStrip* strip, const quint64 run)
    {
        // 轮次号为 0 表示提交时没有进度行，一律视为过期。
        if (strip == nullptr || run == 0)
        {
            return false;
        }
        return strip->isActive() && CurrentInlineProgressRun(strip) == run;
    }

    QString InlineProgressRunOwner(const InlineProgressStrip* strip)
    {
        // 空闲的进度行没有所有者，避免已结束的旧标签继续占用。
        if (strip == nullptr || !strip->isActive())
        {
            return QString();
        }
        return strip->property(kOwnerProperty).toString();
    }

    bool FinishInlineProgressRun(InlineProgressStrip* strip, const quint64 run)
    {
        // 只有当前轮次才能结束进度行，旧轮次的收尾直接忽略。
        if (!IsInlineProgressRunCurrent(strip, run))
        {
            return false;
        }
        strip->finish();
        clearOwner(strip);
        return true;
    }

    bool FinishInlineProgressOwner(InlineProgressStrip* strip, const QString& owner)
    {
        // 所有者不同（或进度行空闲）时不动进度行，避免误结束其它操作的显示。
        if (strip == nullptr || owner.isEmpty() || InlineProgressRunOwner(strip) != owner)
        {
            return false;
        }
        strip->finish();
        clearOwner(strip);
        return true;
    }
}
