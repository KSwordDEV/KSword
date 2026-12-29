#pragma once

// ============================================================
// ProgressStripSlot.h
// 作用：
// 1) 给“头文件不便新增成员”的共享组件提供进度行的按槽位查找与懒创建；
// 2) 进度行仍是普通 InlineProgressStrip，插入宿主已有的布局，不改共享组件自身的 objectName；
// 3) 槽位标记写在进度行的动态属性上，查找只遍历宿主的直接子对象，不扫描整棵控件树。
//
// 调用方式：
//   // 首次需要显示进度时（UI 线程）：
//   auto* strip = ks::ui::EnsureProgressStripSlot(host, layout, insertIndex, "editor_open");
//   strip->start(阶段源文, 总量);
//   // 之后任意时刻取回（未创建返回 nullptr，调用方必须判空）：
//   if (auto* strip = ks::ui::FindProgressStripSlot(host, "editor_open")) strip->finish();
//
// 槽位标识约定：小写字母加下划线（例如 editor_open），不会被语言包抽取。
// ============================================================

class QBoxLayout;
class QWidget;

namespace ks::ui
{
    class InlineProgressStrip;

    // FindProgressStripSlot 作用：在宿主的直接子控件中查找带指定槽位标记的进度行。
    // 调用方式：只能在 UI 线程调用；开销与宿主直接子对象个数成正比。
    // 传入：host 为进度行的父控件；slotId 为槽位标识（小写下划线字面量）。
    // 传出：找到的进度行；host 为空、slotId 为空或尚未创建时返回 nullptr。
    InlineProgressStrip* FindProgressStripSlot(const QWidget* host, const char* slotId);

    // EnsureProgressStripSlot 作用：取回槽位进度行，不存在时创建并插入布局指定位置。
    // 调用方式：只能在 UI 线程调用；重复调用返回同一个进度行，不会重复插入。
    // 传入：host 为父控件；layout 为插入目标布局（应属于 host，可为空表示只挂在 host 下）；
    //      index 为插入位置，小于 0 或超出范围时追加到末尾；slotId 为槽位标识。
    // 传出：进度行指针（默认隐藏，start() 后延迟显示）；host 或 slotId 为空时返回 nullptr。
    InlineProgressStrip* EnsureProgressStripSlot(QWidget* host, QBoxLayout* layout,
        int index, const char* slotId);
}
