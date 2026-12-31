#pragma once

// ============================================================
// DetailSidePanel.h
// 作用：
// - 列表页“自适应详情”的右侧外伸面板：贴在无边框主窗口右缘外侧，上下各让开主窗口圆角；
// - 从主窗口右缘滑出 / 滑回（按屏幕刷新率与经过时间推进，界面动画关闭时直接落定）；
// - 收起后只留一个细把手窗口（DetailSideGrabTab，点击重新展开）；关闭按钮由宿主改回下方折叠；
// - 标题行写“详情 · 页面名”（setContextTitle），说明当前正文属于哪个列表页；
// - 标题行下方是宿主登记的快捷操作按钮行（DetailQuickActionStrip，quickActionStrip 取得；页面没有登记时只有“更多操作”，表格没有右键菜单或没有当前行时整排隐藏）；
// - 正文是页面详情的镜像：来源已安装卡片视图时用 CreateDetailCardMirror，
//   否则用普通字段视图 / 只读文本编辑器镜像，镜像随来源同步。
// - 同一主窗口里可能有多个启用自适应详情的宿主各持有一个面板，但同一时刻只有所有者宿主的面板显示
//   （DetailLayoutHost.SidePanelOwner.cpp），交接时旧面板 hideNow、新面板不带动画地出现。
// 约束：
// - 父对象必须是主窗口而不是页面：主窗口样式表会把页面内的子孙控件改成透明；
// - 不是 QDialog（全局弹窗主题会给每个 QDialog 安装详情框架，夹具也按 QDialog 计数）；
// - 不使用 Q_OBJECT；显示时不激活窗口，滑出时不调用 raise / activateWindow；
//   面板本身仍可获得焦点（镜像里的搜索、复制需要键盘）：用户点进面板，或按“在列表与详情之间切换焦点”快捷键时
//   由宿主激活面板并把焦点放进正文（contentFocusRoot）。
// 调用方式：DetailLayoutHost 的自适应观察对象（DetailLayoutHost.Adaptive.cpp）创建、驱动并销毁。
// ============================================================

#include <QMetaObject>
#include <QPointer>
#include <QRect>
#include <QString>
#include <QWidget>

#include <functional>

class QByteArray;
class QCloseEvent;
class QEvent;
class QLabel;
class QPaintEvent;
class QToolButton;
class QVBoxLayout;

namespace ks::ui
{
    class DetailQuickActionStrip;
    class FeatureNavigatorMotion;

    // DetailSidePanel：主窗口右侧外伸的详情面板窗口（同时管理收起后的把手窗口）。
    class DetailSidePanel final : public QWidget
    {
    public:
        static constexpr int kPanelWidth = 360;    // kPanelWidth：面板完全滑出后的逻辑宽度。
        static constexpr int kVerticalInset = 8;   // kVerticalInset：上下各让开主窗口圆角的距离（= 主窗口圆角半径）。
        static constexpr int kCornerRadius = 8;    // kCornerRadius：面板右侧两个圆角半径；左缘保持方角贴住主窗口。
        static constexpr int kTabWidth = 14;       // kTabWidth：收起把手的宽度。
        static constexpr int kTabHeight = 56;      // kTabHeight：收起把手的高度。

        // 构造函数作用：创建隐藏的面板窗口、标题行、正文容器、收起把手与滑动动画引擎。
        // 入参 mainWindow：无边框主窗口（面板与把手的父对象，随主窗口销毁）。
        // 调用方式：宿主第一次需要显示面板时 new DetailSidePanel(mainWindow)。
        explicit DetailSidePanel(QWidget* mainWindow);

        // 析构函数作用：停止动画、清空回调并删除把手窗口；不调用任何宿主回调。
        ~DetailSidePanel() override;

        // panelRectFor 作用：按主窗口几何求面板完全滑出时的矩形（紧贴右缘外侧、上下各内缩 kVerticalInset）。
        // 入参 hostGeometry：主窗口 geometry()（无边框窗口与外框重合）。返回：逻辑坐标矩形。
        // 调用方式：宿主判断屏幕右侧是否放得下面板时也用它。
        static QRect panelRectFor(const QRect& hostGeometry);

        // setCollapseCallback / setCloseCallback / setExpandCallback 作用：登记用户点击“收起”“关闭”、把手“展开”时的回调。
        // 入参 callback：宿主提供的处理函数（负责持久化与重新判断）；传空函数表示不处理。
        void setCollapseCallback(std::function<void()> callback);
        void setCloseCallback(std::function<void()> callback);
        void setExpandCallback(std::function<void()> callback);

        // setSource 作用：绑定镜像来源（页面原 StructuredFieldView 或 CodeEditorWidget）。
        // 来源变化时旧镜像立即移除，新镜像在下一次显示前创建。入参 source：来源控件，可为空。
        void setSource(QWidget* source);

        // setContextTitle 作用：设置标题里的页面名，标题显示为“详情 · 页面名”；传空串时只显示“详情”。
        // 入参 titleSource：页面名的中文原文（应是语言包里已有的词条），显示时经 ks::i18n::sourceText 按当前语言翻译，
        //      语言切换时自动重新拼接。调用方式：宿主创建面板后、以及页面改换名称时调用；值未变化时不重写。
        void setContextTitle(const QString& titleSource);

        // isPresented 作用：面板窗口（含滑动途中）或收起后的把手此刻是否有任一可见。
        // 返回：true 表示正在显示。调用方式：所有者交接时判断旧面板是否需要立即隐藏、新面板是否省去滑出动画。
        bool isPresented() const;

        // present 作用：按宿主状态显示、收起或滑回面板。
        // 入参 hostGeometry：主窗口当前几何，无效矩形表示沿用上次锚点；
        //      shown：面板（或把手）此刻是否应出现；collapsed：是否只显示把手；
        //      animate：是否允许滑动动画（界面动画关闭或主窗口不可见时仍直接落定）。
        void present(const QRect& hostGeometry, bool shown, bool collapsed, bool animate);

        // followAnchor 作用：主窗口移动 / 缩放时让面板与把手实时贴住右缘，不改变显隐。
        // 入参 hostGeometry：主窗口当前几何。
        void followAnchor(const QRect& hostGeometry);

        // hideNow 作用：立即隐藏面板与把手（主窗口最大化、最小化或隐藏时），保留镜像供之后再次显示。
        void hideNow();

        // dismiss 作用：滑回后删除面板（用户关闭、方案切换、详情关闭时）。入参 animate：是否允许滑回动画。
        void dismiss(bool animate);

        // syncCaptureAffinity 作用：让面板与把手窗口跟随主窗口的截屏屏蔽状态（显示亲和性），开启与关闭都同步；
        // 未创建原生窗口的一方跳过（显示前会再调用），值相同时不写。
        // 调用方式：显示前、每次 present 时自行调用；主窗口切换截屏屏蔽时经 SyncDetailSidePanelsCaptureAffinity 立即调用。
        void syncCaptureAffinity();

        // setToggleShortcutHint 作用：让“收起”按钮与收起后的把手在悬停提示里附上快捷键当前绑定（改绑后自动跟随）。
        // 入参 commandId：快捷键登记表里的动作 ID（为空或尚未登记时不处理）。
        // 调用方式：宿主创建面板后调用一次；提示文字由快捷键登记表在显示提示、语言切换时重新生成。
        void setToggleShortcutHint(const QString& commandId);

        // contentFocusRoot 作用：返回承载镜像的正文容器；宿主把键盘焦点移进面板时在其中找第一个可聚焦控件。
        // 返回：正文容器（随面板释放，不转移所有权）。调用方式：DetailLayoutHost.Keyboard.cpp 的焦点切换动作。
        QWidget* contentFocusRoot() const
        {
            return m_body;
        }

        // quickActionStrip 作用：返回标题行下方的快捷操作按钮行（构造时创建，随面板释放，不转移所有权）。
        // 调用方式：DetailLayoutHost.Actions.cpp 交给它本宿主登记的动作并在当前行变化时刷新。
        DetailQuickActionStrip* quickActionStrip() const
        {
            return m_quickActions;
        }

    protected:
        // paintEvent 作用：绘制不透明底色（主工作区数据面色）与上、右、下三边细边框；颜色在绘制时读取当前主题。
        void paintEvent(QPaintEvent* event) override;

        // changeEvent 作用：语言切换时刷新标题与提示；调色板 / 样式变化时重绘。
        void changeEvent(QEvent* event) override;

        // nativeEvent 作用：拦截系统关闭请求（WM_CLOSE：Alt+F4、系统菜单“关闭”），不隐藏面板，
        // 改为排队转给主窗口，由主窗口按自己的关闭 / 托盘策略处理。其它消息交给 QWidget。
        // 入参 eventType / message / result：Qt 原生事件参数；返回：true 表示已处理 WM_CLOSE。
        bool nativeEvent(const QByteArray& eventType, void* message, qintptr* result) override;

        // closeEvent 作用：程序发起的关闭照常接受（应用退出时逐个关闭顶层窗口，不能被拒绝），
        // 主窗口之后仍在时由 restoreAfterClose 恢复面板，避免详情凭空消失。
        void closeEvent(QCloseEvent* event) override;

    private:
        // buildContent 作用：创建固定 kPanelWidth 宽的内容层（标题行 + 正文容器）。
        void buildContent();
        // retranslate 作用：按当前语言写入标题、窗口名与两个按钮的提示 / 可访问名称。
        void retranslate();
        // ensureMirror 作用：按来源类型创建或复用镜像；普通镜像在显示前补一次同步。
        void ensureMirror();
        // destroyMirror 作用：断开来源连接并删除当前镜像。
        void destroyMirror();
        // syncPlainMirror 作用：把来源最新文档 / 文本写入普通镜像（卡片镜像自行同步，不经过这里）。
        void syncPlainMirror();
        // applySlideFrame 作用：按动画进度设置窗口宽度、内容层位置与右侧圆角外形。
        void applySlideFrame();
        // finishSlide 作用：滑动到达终点后的收尾（滑回终点隐藏窗口、需要时显示把手或删除面板）。
        void finishSlide();
        // showPanelWindow 作用：首次 / 再次显示前准备主题绑定，然后不激活地显示面板窗口。
        void showPanelWindow();
        // updateTab 作用：按“只显示把手”的目标与面板显隐放置、显示或隐藏把手窗口。
        void updateTab();
        // updateWindowMask 作用：按当前尺寸设置只圆右侧两角的窗口外形，未变化时不写。
        void updateWindowMask();
        // restoreAfterClose 作用：被程序关闭后（closeEvent 之后的下一轮事件循环），主窗口仍可见时按最近目标
        // 恢复面板（完全滑出）或把手；等待删除时直接删除。
        void restoreAfterClose();

        QWidget* m_content = nullptr;               // m_content：固定 kPanelWidth 宽的内容层，滑动时只改横向位置。
        QLabel* m_title = nullptr;                  // m_title：标题“详情”或“详情 · 页面名”。
        QString m_contextTitleSource;               // m_contextTitleSource：标题里页面名的中文原文；为空时只显示“详情”。
        QToolButton* m_collapseButton = nullptr;    // m_collapseButton：收起为把手的按钮。
        QToolButton* m_closeButton = nullptr;       // m_closeButton：关闭面板、改回下方显示的按钮。
        DetailQuickActionStrip* m_quickActions = nullptr; // m_quickActions：标题行下方的快捷操作按钮行（子控件）。
        QWidget* m_body = nullptr;                  // m_body：承载镜像的正文容器。
        QVBoxLayout* m_bodyLayout = nullptr;        // m_bodyLayout：正文容器布局（镜像占满）。
        QPointer<QWidget> m_tab;                    // m_tab：收起后的把手窗口（主窗口的子窗口，由本面板删除）。
        FeatureNavigatorMotion* m_motion = nullptr; // m_motion：滑动动画引擎，色带通道 0 = 完全滑回、1 = 完全滑出（子对象）。
        QPointer<QWidget> m_source;                 // m_source：当前镜像来源（页面原详情控件）。
        QPointer<QWidget> m_mirror;                 // m_mirror：当前镜像根控件。
        QPointer<QWidget> m_mirrorSource;           // m_mirrorSource：当前镜像建立时对应的来源。
        QMetaObject::Connection m_sourceConnection; // m_sourceConnection：普通镜像对来源变化信号的连接。
        QMetaObject::Connection m_actionRefreshConnection; // m_actionRefreshConnection：来源内容变化（换了当前行）时刷新快捷操作按钮行的连接。
        bool m_mirrorIsCard = false;                // m_mirrorIsCard：当前镜像是否为卡片镜像（自行同步）。
        QRect m_anchor;                             // m_anchor：最近一次主窗口几何（锚点）。
        bool m_wantTab = false;                     // m_wantTab：当前目标是否为“只显示把手”。
        bool m_dismissing = false;                  // m_dismissing：滑回结束后是否删除面板。
        std::function<void()> m_collapse;           // m_collapse：“收起”回调。
        std::function<void()> m_close;              // m_close：“关闭”回调。
        std::function<void()> m_expand;             // m_expand：把手“展开”回调。
    };

    // SyncDetailSidePanelsCaptureAffinity 作用：主窗口改完截屏屏蔽（显示亲和性）后，立即让它名下所有右侧详情面板
    // 及其收起把手跟随新值（开启与关闭都同步，含已隐藏但已建原生窗口的面板），不等下一次缩放、切页或重新显示。
    // 入参 mainWindow：刚改完显示亲和性的主窗口（面板与把手的父对象）；为空时不处理。
    // 调用方式：MainWindow::setCaptureProtectionState 在 SetWindowDisplayAffinity 成功后调用；只在 GUI 线程调用。
    void SyncDetailSidePanelsCaptureAffinity(QWidget* mainWindow);
}
