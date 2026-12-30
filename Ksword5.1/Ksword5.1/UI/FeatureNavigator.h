#pragma once

// ============================================================
// FeatureNavigator.h
// 作用：主窗口左侧常驻的“功能目录”侧栏，让第一次使用的人按任务找到页面，
//      不必先读懂众多子页签。它是 Dock 管理器左边的一列普通控件，不属于 ADS 布局，
//      因此不改变任何 Dock/页签位置，也不进入 ADS 布局文件。
// 三种呈现：
// - 固定展开：面板占据布局宽度（可拖动右侧缝隙调宽），与页面并排；
// - 图标栏：约 40px 的分组图标列，点击任一图标或标题栏入口即展开；
// - 浮层：未固定，或窗口放不下固定面板（主窗口窄于约 1100 逻辑像素，且工作区放下面板后
//         留给页面的宽度不足约 760）时，面板浮在 Dock 区上方，选中条目、点击外部或按 Esc 后收起并归还焦点。
// 首次使用：默认固定展开；窗口过窄放不下时，首帧画出后以浮层展开一次，固定偏好保留，窗口变宽后自动固定。
// 另可从“窗口”菜单整列隐藏；隐藏后标题栏入口与 Ctrl+K 仍可打开浮层。
// 持久化：默认 QSettings 的 Navigator/* 键；救援实例不写入。
// 刷新：语言切换、Dock 切换、跳转后合并刷新一次，不轮询，不创建惰性页面。
// ============================================================

#include "FeatureCatalog.h"

#include <QPointer>
#include <QSet>
#include <QVector>
#include <QWidget>

#include <functional>

class QStackedLayout;
class QToolButton;
class QVBoxLayout;

namespace ks::ui
{
    class FeatureNavigatorContent;
    class FeatureNavigatorSurface;

    class FeatureNavigator final : public QWidget
    {
        Q_OBJECT

    public:
        // PageProvider：读取已登记页面快照的回调（主窗口提供，只读目录值，不创建页面）。
        using PageProvider = std::function<QVector<FeatureCatalogPageRecord>()>;

        // 构造函数作用：创建图标栏、固定面板宿主、浮层宿主与共享内容区。
        // 入参 workspaceRow：主窗口工作区行（本控件与 Dock 管理器的共同父控件），
        //       浮层也挂在这一行上，浮于 Dock 管理器之上。
        explicit FeatureNavigator(QWidget* workspaceRow);
        ~FeatureNavigator() override;

        // setPageProvider 作用：注入页面快照回调。
        void setPageProvider(PageProvider provider);

        // setPersistenceEnabled 作用：救援实例传 false，任何状态都不写入设置。
        void setPersistenceEnabled(bool enabled);

        // restoreSavedState 作用：读取已保存的侧栏状态；没有保存时按首次使用与否决定默认呈现。
        // 入参 firstRun：主窗口判定的首次使用（无布局文件）。首次使用固定展开，老用户为图标栏。
        // 传出：没有已保存的侧栏状态且 firstRun 为 true 时返回 true，即“真正的首次使用”
        //       （无布局文件且无侧栏设置），主窗口据此决定新手引导是否自动弹出。
        // 调用方式：构造期在恢复 ADS 布局、写入任何设置之前调用一次。
        bool restoreSavedState(bool firstRun);

        // isFirstRunRevealPending 作用：新用户的首次展开是否仍在等待执行（窗口过窄时改以浮层展开）。
        // 新手引导在它完成前不自动弹出，避免引导与浮层叠在一起。
        bool isFirstRunRevealPending() const;

        // cancelFirstRunReveal 作用：取消尚未执行的首次展开（如用户从菜单开始引导）；无入参、无返回值。
        void cancelFirstRunReveal();

        // saveState 作用：立即写入当前状态（救援实例不写）。主窗口退出时也会调用一次。
        void saveState() const;

        // isContentExpanded 作用：面板当前是否展开（固定面板可见或浮层打开）。
        // 标题栏入口的选中态与它保持一致。
        bool isContentExpanded() const;

        // isNavigatorShown / setNavigatorShown 作用：读写“窗口”菜单里的整列显示开关。
        bool isNavigatorShown() const;
        void setNavigatorShown(bool shown);

        // toggleExpanded 作用：标题栏入口与图标栏顶部按钮的点击行为——展开或收起面板。
        void toggleExpanded();

        // activateFromShortcut 作用：Ctrl+K——展开（收起状态下以浮层打开）并聚焦筛选框。
        void activateFromShortcut();

        // requestRefresh 作用：合并请求一次状态刷新（页面可用/当前页/语言），不可见时延到显示。
        void requestRefresh();

        // setAnchorWidget 作用：登记标题栏入口按钮；点击它不算“点击浮层外部”。
        void setAnchorWidget(QWidget* anchor);

    signals:
        // pageRequested 作用：用户选中页面条目，请求主窗口跳转。
        void pageRequested(const QString& dockKey, const QString& pageId);
        // menuActionRequested 作用：用户选中菜单项条目，请求主窗口展开菜单并高亮。
        void menuActionRequested(const QString& actionObjectName);
        // expandedChanged 作用：面板展开状态变化（标题栏入口据此同步选中态）。
        void expandedChanged(bool expanded);
        // shownChanged 作用：整列显示开关变化（“窗口”菜单据此同步勾选）。
        void shownChanged(bool shown);

    protected:
        // eventFilter 作用：处理工作区尺寸变化、浮层外部点击/Esc、调宽拖动与首帧后构建。
        bool eventFilter(QObject* watched, QEvent* event) override;
        // changeEvent 作用：语言切换时刷新图标栏提示并重新读取页面路径。
        void changeEvent(QEvent* event) override;
        // showEvent 作用：重新可见时补做期间积压的刷新。
        void showEvent(QShowEvent* event) override;
        // resizeEvent 作用：调宽手柄跟随右侧缝隙。
        void resizeEvent(QResizeEvent* event) override;

    private:
        // buildRail 作用：创建图标栏（展开按钮 + 各分组图标 + 术语图标）。
        void buildRail();
        // retranslateRail 作用：刷新图标栏提示与无障碍名称。
        void retranslateRail();
        // isNarrow 作用：窗口是否放不下固定面板（主窗口窄于约 1100，且放下面板后页面不足约 760）。
        bool isNarrow() const;
        // maximumPinnedPanelWidth 作用：调宽拖动的上限；窄窗时保证拖动过程中面板不会被收起为图标栏。
        int maximumPinnedPanelWidth() const;
        // queueFirstRunReveal / performFirstRunReveal 作用：合并排队并执行新用户的首次展开检查；
        // queueFirstRunReveal 入参 delayMilliseconds 为延迟毫秒数。
        void queueFirstRunReveal(int delayMilliseconds);
        void performFirstRunReveal();
        // isPinnedPanelShown 作用：固定面板当前是否在布局中显示。
        bool isPinnedPanelShown() const;
        // applyDisplay 作用：按显示开关、固定、收起与窗口宽度决定本列宽度与呈现。
        void applyDisplay();
        // openOverlay / closeOverlay 作用：打开或收起浮层；restoreFocus 为 true 时归还打开前的焦点。
        void openOverlay(bool focusFilter);
        void closeOverlay(bool restoreFocus);
        // repositionOverlay 作用：浮层贴在本列右侧，高度等于工作区。
        void repositionOverlay();
        // moveContentTo 作用：把共享内容区移到指定宿主布局中，保留其内部焦点。
        void moveContentTo(QWidget* host, QVBoxLayout* layout);
        // performRefresh 作用：读取页面快照并更新内容区与图标栏高亮；force 为 true 时不看可见性。
        void performRefresh(bool force);
        // updateRailHighlight 作用：包含当前页的分组图标显示为选中。
        void updateRailHighlight();
        // revealFromRail 作用：图标栏分组点击——展开面板并滚动到对应分区。
        void revealFromRail(int sectionKey);
        // handlePinToggled / handleEscape 作用：响应内容区的固定开关与 Esc。
        void handlePinToggled(bool pinned);
        void handleEscape();
        // rememberReturnFocus / restoreReturnFocus 作用：记录与归还打开目录前的焦点控件。
        void rememberReturnFocus();
        void restoreReturnFocus();
        // isInsideNavigator 作用：控件是否属于本侧栏（图标栏、固定面板或浮层）。
        bool isInsideNavigator(const QWidget* widget) const;
        // notifyExpandedIfChanged 作用：展开状态变化时发出 expandedChanged。
        void notifyExpandedIfChanged();
        // setAppFilterInstalled 作用：浮层打开期间安装应用级事件过滤，收起后移除。
        void setAppFilterInstalled(bool installed);

        QPointer<QWidget> m_workspaceRow;                 // m_workspaceRow：工作区行（父控件与浮层宿主）。
        FeatureNavigatorSurface* m_dockedSurface = nullptr; // m_dockedSurface：布局内的圆角底板。
        QStackedLayout* m_dockedStack = nullptr;          // m_dockedStack：图标栏页 / 固定面板页切换。
        QWidget* m_railPage = nullptr;                    // m_railPage：图标栏页。
        QWidget* m_panelPage = nullptr;                   // m_panelPage：固定面板页（承载内容区）。
        QVBoxLayout* m_panelLayout = nullptr;             // m_panelLayout：固定面板页布局。
        QPointer<FeatureNavigatorSurface> m_overlaySurface; // m_overlaySurface：浮层底板（挂在工作区行上）。
        QVBoxLayout* m_overlayLayout = nullptr;           // m_overlayLayout：浮层布局。
        QPointer<FeatureNavigatorContent> m_content;      // m_content：共享内容区。
        QWidget* m_resizeGrip = nullptr;                  // m_resizeGrip：固定面板右侧缝隙里的调宽手柄。
        QToolButton* m_railToggleButton = nullptr;        // m_railToggleButton：图标栏顶部展开按钮。
        QVector<QToolButton*> m_railSectionButtons;       // m_railSectionButtons：分组与术语图标按钮。
        QVector<int> m_railSectionKeys;                   // m_railSectionKeys：与上面按钮一一对应的分区编号。
        QSet<int> m_currentSections;                      // m_currentSections：包含当前页的分区编号。
        QVector<FeatureCatalogPageRecord> m_records;      // m_records：最近一次页面快照。
        PageProvider m_pageProvider;                      // m_pageProvider：页面快照回调。
        QPointer<QWidget> m_returnFocus;                  // m_returnFocus：打开目录前的焦点控件。
        QPointer<QWidget> m_anchor;                       // m_anchor：标题栏入口按钮。
        int m_panelWidth = 248;                           // m_panelWidth：固定面板/浮层宽度（逻辑像素）。
        int m_dragStartX = 0;                             // m_dragStartX：调宽拖动起点的全局横坐标。
        int m_dragStartWidth = 0;                         // m_dragStartWidth：调宽拖动开始时的面板宽度。
        int m_firstRunRevealRetries = 0;                  // m_firstRunRevealRetries：首次展开因模态框/弹出菜单推迟的次数。
        bool m_dragging = false;                          // m_dragging：是否正在拖动调宽。
        bool m_hidden = false;                            // m_hidden：“窗口”菜单里是否整列隐藏。
        bool m_pinned = false;                            // m_pinned：是否固定（展开时占据布局宽度）。
        bool m_collapsed = true;                          // m_collapsed：固定时是否收起为图标栏。
        bool m_overlayOpen = false;                       // m_overlayOpen：浮层是否打开。
        bool m_appFilterInstalled = false;                // m_appFilterInstalled：应用级事件过滤是否已安装。
        bool m_persistenceEnabled = true;                 // m_persistenceEnabled：是否允许写入设置。
        bool m_refreshPending = true;                     // m_refreshPending：是否有待执行的刷新。
        bool m_refreshQueued = false;                     // m_refreshQueued：是否已排队一次刷新。
        bool m_buildQueued = false;                       // m_buildQueued：是否已排队首帧后的目录构建。
        bool m_lastExpanded = false;                      // m_lastExpanded：上次通知的展开状态。
        bool m_firstRunRevealPending = false;             // m_firstRunRevealPending：新用户首帧后是否还需检查首次展开。
        bool m_firstRunRevealQueued = false;              // m_firstRunRevealQueued：首次展开检查是否已排队。
    };
}
