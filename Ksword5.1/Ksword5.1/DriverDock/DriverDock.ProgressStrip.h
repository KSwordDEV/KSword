#pragma once

// ============================================================
// DriverDock.ProgressStrip.h
// 作用：
// 1) DriverDock 内部共用的“页面进度行”辅助：按需创建共享 InlineProgressStrip，
//    并插入到指定工具栏布局的正下方（不改动页面构造代码，首次使用时才创建）；
// 2) 把“已完成量 / 总量”换算为 kPro 卡片使用的 0~1 进度值。
// 仅供 DriverDock 的 .cpp 使用，只在 UI 线程调用。
// ============================================================

#include <QtGlobal>

class QLayout;
class QVBoxLayout;
class QWidget;

namespace ks::ui { class InlineProgressStrip; }

namespace ksword::driver_dock_internal
{
    // ensureDriverPageProgressStrip：
    // - 作用：返回页面专属的进度行；slot 为空时创建并插入到 anchorLayout 的下一行；
    // - 调用方式：在开始一次长操作前调用，返回值用于 start()/setProgress()/finish()；
    // - 传入：slot 为 DriverDock 成员指针的引用（创建后写回，之后复用）；page 为进度行父控件；
    //         pageLayout 为页面主布局；anchorLayout 为工具栏布局（进度行放在它下方，找不到时放在最上方）；
    // - 传出：进度行指针；page 或 pageLayout 为空（页面尚未构建）时返回 nullptr，调用方需判空。
    ks::ui::InlineProgressStrip* ensureDriverPageProgressStrip(
        ks::ui::InlineProgressStrip*& slot,
        QWidget* page,
        QVBoxLayout* pageLayout,
        QLayout* anchorLayout);

    // driverProgressCardValue：
    // - 作用：把已完成量与总量换算为 kPro.set 的进度值；
    // - 传入：done 已完成量；total 总量（<= 0 表示未知）；
    // - 传出：总量已知时返回 0~0.99（不到 1.0，避免卡片在 finish 前被隐藏）；未知时返回
    //         kProgress::kIndeterminateProgress（忙碌滑块）。
    float driverProgressCardValue(qint64 done, qint64 total);
}
