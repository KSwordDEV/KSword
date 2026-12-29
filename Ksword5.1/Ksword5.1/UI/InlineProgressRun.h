#pragma once

// ============================================================
// InlineProgressRun.h
// 作用：
// 1) 为页面内复用的 InlineProgressStrip 提供“按槽位查找 / 懒创建”入口，
//    页面不必为进度行新增成员变量，也不改 objectName（保留共享组件自身的标识）；
// 2) 为同一进度行的每次使用分配“轮次号”，后台迟到的阶段更新与收尾据此丢弃，
//    避免旧操作把新操作的进度改写或提前隐藏；
// 3) 记录本轮“所有者标签”，同页多种操作（如列表刷新与批量动作）可协商进度行归属。
//
// 调用方式：
//   auto* strip = ks::ui::EnsureInlineProgressSlot(page, layout, anchorWidget, "registry_document");
//   const quint64 run = ks::ui::BeginInlineProgressRun(strip, QStringLiteral("registry_save"), 阶段源文, 0);
//   // 后台回到 UI 线程后：
//   if (ks::ui::IsInlineProgressRunCurrent(strip, run)) strip->setProgress(done, total);
//   ks::ui::FinishInlineProgressRun(strip, run);
//
// 注意：全部函数只能在 UI 线程调用；后台线程只携带 QPointer 与轮次号，回到 UI 线程再调用。
// ============================================================

#include <QString>
#include <QtGlobal>

class QBoxLayout;
class QWidget;

namespace ks::ui
{
    class InlineProgressStrip;

    // FindInlineProgressSlot 作用：在宿主的直接子控件中查找带指定槽位标记的进度行。
    // 调用方式：页面构造时已用 EnsureInlineProgressSlot 创建后，后续入口按同一槽位取回。
    // 传入：host 为进度行的父控件；slotId 为槽位标识（小写下划线字面量）。
    // 传出：找到的进度行；host 为空或尚未创建时返回 nullptr。
    InlineProgressStrip* FindInlineProgressSlot(const QWidget* host, const char* slotId);

    // EnsureInlineProgressSlot 作用：取回槽位进度行，不存在时创建并插入到锚点控件之后。
    // 调用方式：页面构造时或首次需要显示进度时调用；重复调用返回同一个进度行。
    // 传入：host 为父控件；layout 为插入目标布局（必须属于 host）；
    //      anchor 为布局中的锚点控件，进度行插在它后面，找不到锚点时追加到布局末尾；
    //      slotId 为槽位标识。
    // 传出：进度行指针；host 或 layout 为空时返回 nullptr。
    InlineProgressStrip* EnsureInlineProgressSlot(QWidget* host, QBoxLayout* layout,
        QWidget* anchor, const char* slotId);

    // BeginInlineProgressRun 作用：开始进度行的新一轮使用，重置取消动作并调用 start()。
    // 调用方式：提交后台任务前调用；随后可再设置本轮的取消回调与说明。
    // 传入：strip 为进度行；owner 为本轮所有者标签；stageText 为阶段源文或已译文字；
    //      total 为总量，<= 0 表示总量未知。
    // 传出：本轮轮次号（从 1 开始递增）；strip 为空时返回 0。
    quint64 BeginInlineProgressRun(InlineProgressStrip* strip, const QString& owner,
        const QString& stageText, qint64 total);

    // CurrentInlineProgressRun 作用：返回进度行当前（最近一次开始的）轮次号。
    // 传入：strip 为进度行；传出：轮次号，未开始过或 strip 为空时返回 0。
    quint64 CurrentInlineProgressRun(const InlineProgressStrip* strip);

    // IsInlineProgressRunCurrent 作用：判断给定轮次是否仍是进度行当前正在运行的那一轮。
    // 调用方式：后台进度回到 UI 线程后、更新进度前调用，返回 false 时丢弃该更新。
    // 传入：strip 为进度行；run 为提交时取得的轮次号。
    // 传出：true 表示轮次相同且进度行仍处于运行状态。
    bool IsInlineProgressRunCurrent(const InlineProgressStrip* strip, quint64 run);

    // InlineProgressRunOwner 作用：返回当前运行轮次的所有者标签。
    // 传入：strip 为进度行；传出：所有者标签，进度行空闲或为空时返回空字符串。
    QString InlineProgressRunOwner(const InlineProgressStrip* strip);

    // FinishInlineProgressRun 作用：给定轮次仍为当前轮次时结束进度行并清除所有者。
    // 调用方式：成功、失败、取消的收尾处调用；旧轮次的收尾不会隐藏新轮次。
    // 传入：strip 为进度行；run 为该轮轮次号。
    // 传出：true 表示确实结束了进度行。
    bool FinishInlineProgressRun(InlineProgressStrip* strip, quint64 run);

    // FinishInlineProgressOwner 作用：当前轮次属于给定所有者时结束进度行。
    // 调用方式：收尾处拿不到轮次号、但能确定操作种类时调用（例如单实例的列表刷新）。
    // 传入：strip 为进度行；owner 为所有者标签。
    // 传出：true 表示确实结束了进度行。
    bool FinishInlineProgressOwner(InlineProgressStrip* strip, const QString& owner);
}
