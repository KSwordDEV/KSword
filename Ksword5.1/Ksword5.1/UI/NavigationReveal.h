#pragma once

// NavigationReveal：在不改变当前 Dock 的前提下，把 Dock 内部的目标控件揭示出来。
// - 原实现位于 GlobalUiSearch.cpp 的匿名命名空间，现提取为共享入口，
//   供全局搜索命中跳转与新手引导的步骤准备共同使用，行为保持不变；
// - 两个函数都在遇到 ads::CDockWidget 时停止，不会切换或置前 Dock 本身。

class QWidget;

namespace ks::ui
{
    // ScrollAncestorsToWidget：
    // - 作用：让目标控件所在 Dock 内的所有 QScrollArea 祖先滚动到目标可见位置；
    // - 调用：ks::ui::ScrollAncestorsToWidget(targetWidget)；目标已可见时滚动区不会移动；
    // - 传入 targetWidget：要露出的控件，可为 nullptr（直接返回）；
    // - 传出：无；滚动区每边保留 48px 余量。
    void ScrollAncestorsToWidget(QWidget* targetWidget);

    // RevealWidgetWithinPage：
    // - 作用：在目标所在 Dock 内逐层切换 QTabWidget / QStackedWidget 到目标所在页，
    //   最后调用 ScrollAncestorsToWidget 滚动到目标；
    // - 调用：ks::ui::RevealWidgetWithinPage(targetWidget)；会改变 Dock 内部页签的当前页；
    // - 传入 targetWidget：要揭示的控件，可为 nullptr（直接返回）；
    // - 传出：无。
    void RevealWidgetWithinPage(QWidget* targetWidget);
}
