#pragma once

// SpotlightTour：可复用的“聚光灯”新手引导组件。
// 结构：
// - SpotlightTour 本身是覆盖宿主（通常为主窗口）全区域的普通子控件（alien，无独立 HWND，
//   不使用窗口透明度），绘制半透明遮罩，只在当前目标周围留出圆角“光圈”并描双色环；
// - 说明气泡 SpotlightBubble 是遮罩的子控件，不透明、可键盘操作，“跳过”始终可见；
// - 步骤目标通过惰性定位函数获取：不存在、隐藏、位于其他窗口（如浮动 Dock）或
//   可见区域为空的步骤会被自动跳过，不会把用户带到空白处；
// - 跳过与完成都会写入 GuideProgress（设置了版本号时），保证不会反复弹出。
// 用法示例：
//   auto* tour = new ks::ui::SpotlightTour(mainWindow, QStringLiteral("firstRun"));
//   tour->setGuideVersion(1);
//   tour->setSteps({ step1, step2 });
//   connect(tour, &ks::ui::SpotlightTour::finished, ...);
//   if (ks::ui::GuideProgress::shouldAutoStart(QStringLiteral("firstRun"), 1)
//       && ks::ui::IsGuideAutoStartSafe(mainWindow)) tour->start();

#include "./GuideProgress.h"

#include <QMetaObject>
#include <QPointer>
#include <QRect>
#include <QSet>
#include <QString>
#include <QVector>
#include <QWidget>

#include <functional>

class QContextMenuEvent;
class QKeyEvent;
class QMouseEvent;
class QPaintEvent;
class QTimer;
class QWheelEvent;

namespace ks::ui
{
    class SpotlightBubble;

    // SpotlightStep：一个引导步骤的描述。
    // - target 与 rect 都为空：居中气泡步骤（不留光圈），例如欢迎页、总结页；
    // - target 非空但运行时返回 nullptr / 隐藏 / 其他窗口 / 可见区为空：该步骤被跳过；
    // - target 定位函数会被多次调用（进入步骤、重新布局、预估剩余步数），必须无副作用，
    //   尤其不能为了取目标去创建懒加载 Dock；需要切换页面的动作请放进 prepare。
    struct SpotlightStep
    {
        QString id;                                   // 步骤稳定标识，stepChanged 信号原样带出。
        std::function<QWidget*()> target;             // 惰性目标定位；为空表示不绑定控件。
        std::function<QRect(QWidget* host)> rect;     // 可选：宿主坐标系下的光圈矩形（如表头某一节）。
        std::function<void()> prepare;                // 可选：进入步骤前的揭示动作（切页签、滚动等）。
        QString titleSource;                          // 标题中文源文，渲染时按当前语言翻译；可为空。
        QString bodySource;                           // 正文中文源文，渲染时按当前语言翻译。
        int padding = 6;                              // 光圈相对目标外扩的像素数。
        bool passClicksToTarget = false;              // true 时光圈内的点击直接交给目标控件。
    };

    class SpotlightTour final : public QWidget
    {
        Q_OBJECT

    public:
        // SpotlightTour：
        // - 作用：在宿主上创建（隐藏的）引导遮罩与气泡；随宿主一起销毁；
        // - 调用：new SpotlightTour(mainWindow, QStringLiteral("firstRun"))；
        // - 传入 host：要覆盖的宿主控件（不能为空）；tourId：引导标识（非空、不含斜杠），
        //   用作 GuideProgress 的持久化键。
        SpotlightTour(QWidget* host, const QString& tourId);
        ~SpotlightTour() override;

        // tourId：返回构造时给定的引导标识。
        QString tourId() const;

        // setGuideVersion / guideVersion：
        // - 作用：设置当前步骤版本；大于 0 时“完成/跳过”会写入 GuideProgress；
        // - 传入 version：步骤版本（步骤内容变化时递增）；默认 0 表示不写入进度。
        void setGuideVersion(int version);
        int guideVersion() const;

        // setSteps：
        // - 作用：替换全部步骤；引导运行中调用无效（返回前不改变当前步骤表）；
        // - 传入 steps：按展示顺序排列的步骤列表。
        void setSteps(const QVector<SpotlightStep>& steps);

        // setReservedAreaProvider：
        // - 作用：指定气泡不得覆盖的区域（宿主坐标系）；默认自动避开主窗口自绘标题栏
        //   （标题栏空隙是窗口拖动区，覆盖在其上的按钮点不到）；
        // - 传入 provider：返回保留矩形的函数；传空函数恢复默认行为。
        void setReservedAreaProvider(std::function<QRect(QWidget* host)> provider);

        // start：
        // - 作用：从第 from 步开始展示引导；会把键盘焦点移入气泡，结束后归还；
        // - 传入 from：起始步骤索引（小于 0 按 0 处理）；
        // - 传出：成功展示了至少一个步骤返回 true，并登记本次运行已展示；
        //   已在运行、宿主不可见或没有步骤时直接返回 false（不发 finished）；
        //   所有步骤都不可展示时返回 false，并发出 finished(Aborted)、不写入进度。
        // - 注意：调用前请先收起标题栏搜索弹层、功能目录等临时面板。
        bool start(int from = 0);

        // next：前往下一个可展示步骤；已是最后一步时以 Completed 结束。
        void next();
        // back：返回上一个仍可展示的步骤；没有可返回的步骤时保持当前步骤。
        void back();
        // skip：以 Skipped 结束（写入进度）；保存失败提示状态下立即关闭。
        void skip();
        // abort：以 Aborted 结束，不写入进度（例如调用方需要让位给其他引导时）。
        void abort();

        // isRunning：引导是否正在显示（含保存失败提示状态）。
        bool isRunning() const;
        // currentStepIndex：当前步骤在步骤表中的索引；未运行时返回 -1。
        int currentStepIndex() const;
        // lastSaveError：最近一次进度保存失败的技术性错误码文本（供调用方写日志），成功时为空。
        QString lastSaveError() const;

    signals:
        // finished：引导结束（每次运行恰好发出一次）；宿主销毁导致的析构不会发出。
        void finished(ks::ui::SpotlightOutcome outcome);
        // stepChanged：进入一个新步骤后发出；index 为步骤表索引，stepId 为 SpotlightStep::id。
        void stepChanged(int index, const QString& stepId);

    protected:
        // paintEvent：绘制半透明遮罩、圆角光圈和双色环。
        void paintEvent(QPaintEvent* event) override;
        // eventFilter：监听宿主与目标祖先链的尺寸/位置/显隐变化，合并为一次重新布局。
        bool eventFilter(QObject* watched, QEvent* event) override;
        // keyPressEvent：焦点不在气泡按钮上时的兜底按键处理（Esc / ← / → / Enter）。
        void keyPressEvent(QKeyEvent* event) override;
        // changeEvent：语言切换时重新翻译并重新布局。
        void changeEvent(QEvent* event) override;
        // 鼠标与滚轮：遮罩区域吞掉输入，防止误操作被遮住的页面。
        void mousePressEvent(QMouseEvent* event) override;
        void mouseReleaseEvent(QMouseEvent* event) override;
        void mouseDoubleClickEvent(QMouseEvent* event) override;
        void wheelEvent(QWheelEvent* event) override;
        void contextMenuEvent(QContextMenuEvent* event) override;

    private:
        // 步骤切换与渲染。
        bool activateForward(int index);
        bool tryActivate(int index);
        void presentCurrent();
        void renderBubble();
        int laterCandidateCount(int fromIndex) const;
        bool isPotentiallyPresentable(int index) const;

        // 几何计算与布局（纯几何部分见 SpotlightGeometry）。
        void scheduleRelayout();
        void layoutNow();
        void placeBubble();
        void updateHitMask(bool passClicks);
        QRect computeHole(const SpotlightStep& step, QWidget* target) const;
        QRect reservedArea() const;
        bool isTargetCandidate(const QWidget* target) const;

        // 目标监听与焦点保持。
        void rebuildWatchers();
        void clearWatchers();
        void handleFocusChanged(QWidget* oldWidget, QWidget* newWidget);
        bool isStackedAboveTour(QWidget* widget) const;

        // 结束流程。
        void finish(SpotlightOutcome outcome);
        void enterSaveFailure(SpotlightOutcome outcome);
        void teardown(SpotlightOutcome outcome);
        bool handleTourKey(QKeyEvent* event);

        QPointer<QWidget> m_host;                          // 被覆盖的宿主控件（即父控件）。
        QString m_tourId;                                  // 引导标识，用于持久化与会话标记。
        int m_guideVersion = 0;                            // 步骤版本；大于 0 时结束写入进度。
        QVector<SpotlightStep> m_steps;                    // 全部步骤，按展示顺序排列。
        std::function<QRect(QWidget*)> m_reservedAreaProvider; // 调用方指定的气泡禁入区域。
        SpotlightBubble* m_bubble = nullptr;               // 说明气泡（遮罩的子控件）。
        QTimer* m_relayoutTimer = nullptr;                 // 0ms 单次定时器，合并多次布局请求。
        QPointer<QWidget> m_titleBar;                      // 自动找到的主窗口自绘标题栏，用于默认禁入区域。
        QPointer<QWidget> m_target;                        // 当前步骤的目标控件；被销毁时自动置空。
        QPointer<QWidget> m_returnFocus;                   // 开始前的焦点控件，结束时归还。
        QVector<QPointer<QWidget>> m_watchedWidgets;       // 已安装事件过滤器的目标祖先链。
        QMetaObject::Connection m_focusConnection;         // 与 QApplication::focusChanged 的连接。
        QMetaObject::Connection m_targetDestroyedConnection; // 目标 destroyed 信号的连接。
        QVector<int> m_history;                            // 已展示步骤的索引栈，用于“上一步”与计数。
        QSet<int> m_skipped;                               // 已判定不可展示的步骤索引。
        QRect m_hole;                                      // 当前光圈矩形（遮罩坐标），无效表示居中气泡。
        QString m_lastSaveError;                           // 最近一次保存失败的错误码文本。
        int m_current = -1;                                // 当前步骤索引，-1 表示未运行。
        quint64 m_stepSerial = 0;                          // 步骤序号，用于作废过期的延时任务。
        bool m_running = false;                            // 是否正在运行。
        bool m_closing = false;                            // 是否处于保存失败提示（即将关闭）状态。
        SpotlightOutcome m_pendingOutcome = SpotlightOutcome::Aborted; // 提示状态结束后要发出的结果。
    };
}
