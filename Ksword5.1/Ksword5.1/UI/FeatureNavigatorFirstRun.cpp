#include "FeatureNavigator.h"

// ============================================================
// FeatureNavigatorFirstRun.cpp
// 作用：功能目录侧栏“新用户首次展开”的实现，从 FeatureNavigator.cpp 拆出以控制文件长度。
// - 新用户默认固定展开；窗口放不下固定面板时，首帧画出后以浮层展开一次；
// - 固定偏好保留，窗口变宽后由 applyDisplay 自动改为固定面板；
// - 用户手动展开、收起、固定或隐藏后不再自动展开；
// - 新手引导在首次展开完成前不自动弹出（主窗口查询 isFirstRunRevealPending）。
// 触发：FeatureNavigator::eventFilter 在布局内底板绘制时调用 queueFirstRunReveal(0)。
// ============================================================

#include <QApplication>
#include <QTimer>
#include <QWidget>

namespace ks::ui
{
    namespace
    {
        // kFirstRunRevealRetryMs / kFirstRunRevealMaxRetries：首次展开遇到模态框或弹出菜单时的重试间隔与次数上限。
        constexpr int kFirstRunRevealRetryMs = 1000;
        constexpr int kFirstRunRevealMaxRetries = 30;
    }

    bool FeatureNavigator::isFirstRunRevealPending() const
    {
        // 只读标记：新用户首次展开尚未执行时为 true。
        return m_firstRunRevealPending;
    }

    void FeatureNavigator::cancelFirstRunReveal()
    {
        // 已排队的检查看到标记清除后直接返回。
        m_firstRunRevealPending = false;
    }

    void FeatureNavigator::queueFirstRunReveal(const int delayMilliseconds)
    {
        // 合并重复请求：同一时刻只排一次检查；不需要首次展开时零开销返回。
        if (!m_firstRunRevealPending || m_firstRunRevealQueued)
        {
            return;
        }
        m_firstRunRevealQueued = true;
        QTimer::singleShot(delayMilliseconds, this, [this]()
        {
            m_firstRunRevealQueued = false;
            performFirstRunReveal();
        });
    }

    void FeatureNavigator::performFirstRunReveal()
    {
        if (!m_firstRunRevealPending)
        {
            return;
        }
        // 固定面板已在布局里，或用户已收起、取消固定、整列隐藏：首次展开到此结束。
        if (isPinnedPanelShown() || m_overlayOpen || m_hidden || !m_pinned || m_collapsed)
        {
            m_firstRunRevealPending = false;
            return;
        }
        // 窗口尚未显示或已最小化：保留标记，等下一次绘制再检查。
        const QWidget* top = window();
        if (top == nullptr || !top->isVisible() || top->isMinimized())
        {
            return;
        }

        // 模态框或弹出菜单开着：点击它们会立刻收起浮层，有限次数延后重试，超过上限就放弃。
        if (QApplication::activeModalWidget() != nullptr || QApplication::activePopupWidget() != nullptr)
        {
            if (m_firstRunRevealRetries < kFirstRunRevealMaxRetries)
            {
                ++m_firstRunRevealRetries;
                queueFirstRunReveal(kFirstRunRevealRetryMs);
            }
            else
            {
                m_firstRunRevealPending = false;
            }
            return;
        }

        // 窗口放不下固定面板：以浮层展开一次，不抢焦点；固定偏好不变，窗口变宽后自动固定在布局里。
        m_firstRunRevealPending = false;
        openOverlay(false);
    }
}
