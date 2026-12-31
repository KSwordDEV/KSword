#pragma once

// ============================================================
// PageTourListSteps.h
// 作用：列表页骨架的三个引导步骤（筛选标签 → 判定列 → 原因与建议）。
// 来源：原“列表页小引导”（MainWindow.ListPageTour.cpp）的步骤组装逻辑，现由逐页引导复用：
//      页面带筛选标签时，逐页引导在页面自己的步骤之后追加这三步。
// 约束：只按 objectName 与视图类型查找已存在的控件，不创建页面、不切换页签。
// ============================================================

#include "./SpotlightTour.h"

#include <QVector>

class QWidget;

namespace ks::ui
{
    // FindVisibleListFilterBar：
    // - 作用：在范围内找当前可见的筛选标签（objectName "ksResultFilterBar"）；
    // - 传入 scope：查找范围（Dock 内容或独立窗口），为空时返回 nullptr；
    // - 传出：可见且可见区域非空的第一个筛选标签；没有时返回 nullptr。
    QWidget* FindVisibleListFilterBar(QWidget* scope);

    // AppendListSkeletonTourSteps：
    // - 作用：围绕筛选标签所在页面追加列表页三步：筛选标签、判定列（页面有判定列时）、原因与建议
    //   （用户在说明条上或设置里关闭了原因与建议时不追加这一步）；
    // - 调用：页面引导组装完自己的步骤后调用一次；
    // - 传入 steps：要追加的步骤表；filterBar：可见的筛选标签（为空时不追加）；
    //   contentRoot：查找范围上限（所属 Dock 内容或独立窗口，可为空）；
    // - 传出：无；步骤目标都是弱引用，控件销毁或隐藏时对应步骤自动跳过。
    void AppendListSkeletonTourSteps(QVector<SpotlightStep>& steps, QWidget* filterBar, QWidget* contentRoot);
}
