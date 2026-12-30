#pragma once

// ============================================================
// FeatureNavigatorSurface.h
// 作用：功能目录侧栏的底板控件，自绘 8px 圆角面板。
// - Docked：贴在主窗口左侧的图标栏/固定面板；普通模式用主内容层实底，
//   背景图/透明模式用与表格相同的轻透衬底，让底图和毛玻璃照常透出；
// - Overlay：浮在 Dock 区上方的临时面板，始终不透明并带细边框，保证压在页面上仍可读。
// 约束：只画自己的圆角面板，不给 Dock 区补角片；颜色在绘制时按当前主题求值。
// ============================================================

#include <QWidget>

namespace ks::ui
{
    class FeatureNavigatorSurface final : public QWidget
    {
    public:
        // SurfaceRole：底板用途，决定透明策略与是否描边。
        enum class SurfaceRole
        {
            Docked,  // Docked：主窗口布局里的一列，跟随主窗口背景模式。
            Overlay  // Overlay：浮层，始终不透明。
        };

        // 构造函数作用：创建底板并登记主题刷新。
        // 入参 parent：父控件；role：底板用途。
        // 调用方式：由 FeatureNavigator 创建，作为图标栏、固定面板与浮层的宿主。
        FeatureNavigatorSurface(QWidget* parent, SurfaceRole role);

        // role 作用：返回底板用途。
        SurfaceRole role() const;

    protected:
        // paintEvent 作用：按当前主题与背景模式绘制圆角面板。
        void paintEvent(QPaintEvent* event) override;

    private:
        SurfaceRole m_role = SurfaceRole::Docked; // m_role：底板用途。
    };
}
