#include "ProgressStripSlot.h"

// ============================================================
// ProgressStripSlot.cpp
// 作用：实现共享组件内进度行的按槽位查找与懒创建，见头文件说明。
// ============================================================

#include "InlineProgressStrip.h"

#include <QBoxLayout>
#include <QByteArray>
#include <QObject>
#include <QVariant>
#include <QWidget>

namespace ks::ui
{
    namespace
    {
        // kSlotProperty：进度行上记录槽位标识的动态属性名（小写下划线，不进入语言包）。
        constexpr char kSlotProperty[] = "ksword_progress_strip_slot";
    }

    InlineProgressStrip* FindProgressStripSlot(const QWidget* host, const char* slotId)
    {
        // 参数检查：没有宿主或槽位时直接返回空。
        if (host == nullptr || slotId == nullptr || slotId[0] == '\0')
        {
            return nullptr;
        }

        // 只遍历直接子对象：进度行创建时就以宿主为父对象。
        const QByteArray wanted(slotId);
        for (QObject* child : host->children())
        {
            auto* strip = qobject_cast<InlineProgressStrip*>(child);
            if (strip == nullptr)
            {
                continue;
            }
            // 槽位一致才返回，同一宿主可以有多个不同用途的进度行。
            if (strip->property(kSlotProperty).toByteArray() == wanted)
            {
                return strip;
            }
        }
        return nullptr;
    }

    InlineProgressStrip* EnsureProgressStripSlot(QWidget* host, QBoxLayout* layout,
        const int index, const char* slotId)
    {
        // 已创建过就直接复用，保证每个槽位只有一条进度行。
        if (InlineProgressStrip* existing = FindProgressStripSlot(host, slotId))
        {
            return existing;
        }
        if (host == nullptr || slotId == nullptr || slotId[0] == '\0')
        {
            return nullptr;
        }

        // 新建进度行：父对象为宿主，记录槽位标识；控件默认隐藏，不占布局空间。
        auto* strip = new InlineProgressStrip(host);
        strip->setProperty(kSlotProperty, QByteArray(slotId));

        // 插入布局：位置无效时追加到末尾；没有布局时只挂在宿主下。
        if (layout != nullptr)
        {
            const int count = layout->count();
            const int position = (index < 0 || index > count) ? count : index;
            layout->insertWidget(position, strip);
        }
        return strip;
    }
}
