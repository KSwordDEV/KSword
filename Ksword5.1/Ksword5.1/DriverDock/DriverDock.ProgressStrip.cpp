#include "DriverDock.ProgressStrip.h"

// ============================================================
// DriverDock.ProgressStrip.cpp
// 作用：实现 DriverDock 页面进度行的按需创建与 kPro 进度值换算。
// - 进度行默认隐藏、不占位；start() 后约 400ms 才显示，短操作不闪烁；
// - 只插入一次，之后各次操作复用同一行。
// ============================================================

#include "../Framework.h"
#include "../UI/InlineProgressStrip.h"

#include <QLayout>
#include <QVBoxLayout>
#include <QWidget>

#include <algorithm>

namespace ksword::driver_dock_internal
{
    ks::ui::InlineProgressStrip* ensureDriverPageProgressStrip(
        ks::ui::InlineProgressStrip*& slot,
        QWidget* const page,
        QVBoxLayout* const pageLayout,
        QLayout* const anchorLayout)
    {
        // 1) 已创建则直接复用。
        if (slot != nullptr)
        {
            return slot;
        }
        if (page == nullptr || pageLayout == nullptr)
        {
            return nullptr;
        }

        // 2) 插入位置：工具栏布局的下一行；工具栏不在本布局中时放在最上方。
        int insertIndex = 0;
        if (anchorLayout != nullptr)
        {
            const int anchorIndex = pageLayout->indexOf(static_cast<const QLayoutItem*>(anchorLayout));
            insertIndex = anchorIndex >= 0 ? anchorIndex + 1 : 0;
        }

        // 3) 创建共享进度行（默认隐藏），写回成员指针以便后续复用。
        slot = new ks::ui::InlineProgressStrip(page);
        pageLayout->insertWidget(insertIndex, slot, 0);
        return slot;
    }

    float driverProgressCardValue(const qint64 done, const qint64 total)
    {
        // 总量未知：忙碌滑块。
        if (total <= 0)
        {
            return kProgress::kIndeterminateProgress;
        }

        // 总量已知：按比例换算，最高 0.99，真正结束由 kPro.finish 负责。
        const qint64 clampedDone = std::clamp<qint64>(done, 0, total);
        const double fraction = static_cast<double>(clampedDone) / static_cast<double>(total);
        return static_cast<float>(std::min(fraction, 0.99));
    }
}
