#pragma once

// GuideProgress.h 只依赖 QString：复用 ks::ui::SpotlightOutcome（Completed / Skipped / Aborted）作为教程结束方式。
#include "./GuideProgress.h"
#include "./MouselessNavigationState.h"
#include <QAbstractNativeEventFilter>
#include <QElapsedTimer>
#include <QObject>
#include <QPointer>
#include <QVector>
#include <functional>

class QFocusFrame;
class QKeyEvent;
class QLabel;
class QVBoxLayout;
class QWidget;

namespace ks::ui
{
    // MouselessTutorialOrigin：无鼠标教程的打开来源，决定教程关闭后是否恢复打开前的模式。
    enum class MouselessTutorialOrigin
    {
        Manual,       // Manual：F1、欢迎页按钮、首次进入模式时的提示；关闭后模式保持打开。
        FirstRunAuto  // FirstRunAuto：首次使用时由主窗口自动打开；关闭后恢复打开前的模式状态。
    };

    // One controller for the main process. Enumerates only the active, visible branch
    // on an explicit navigation request; modal windows always remain the navigation boundary.
    // 教程相关成员函数的实现在 MouselessNavigationTutorial.cpp，其余在 MouselessNavigation.cpp。
    class MouselessNavigation final : public QObject, public QAbstractNativeEventFilter
    {
    public:
        MouselessNavigation(QWidget* mainWindow, QWidget* tutorialHost, QVBoxLayout* tutorialLayout,
            QWidget* workspace, std::function<void(bool)> modeChanged,
            std::function<void()> dismissTransientPanels);
        ~MouselessNavigation() override;
        void setEnabled(bool enabled);

        // showTutorial：
        // - 作用：打开无鼠标教程面板（会顺带进入无鼠标模式，练习需要 Tab/F6/F8 生效）；
        // - 调用：showTutorial() 表示手动打开；主窗口首次使用时传 MouselessTutorialOrigin::FirstRunAuto；
        // - 传入 origin：打开来源，默认 Manual，原有调用点不用改；
        // - 传入 followUpPending：首次自动打开时，收起教程后是否还会接着放整体引导；
        //   只决定状态行是否写“接着介绍主要入口”，手动打开时忽略，默认 false；
        // - 传出：这次新建并显示了面板返回 true；面板已打开、主窗口不可见、有模态框或被阻止时返回 false。
        bool showTutorial(MouselessTutorialOrigin origin = MouselessTutorialOrigin::Manual,
            bool followUpPending = false);

        // isTutorialOpen：
        // - 作用：判断教程面板是否正在显示（主窗口据此避免两种引导叠加）；
        // - 传出：面板存在返回 true。
        bool isTutorialOpen() const;

        // hasCompletedTutorial：
        // - 作用：判断用户是否已经走完当前内容版本的教程；
        // - 处理：读 KeyboardNavigation/tutorialVersion，不小于 kTutorialContentVersion 即为走完；
        // - 传出：走完返回 true。
        bool hasCompletedTutorial() const;

        // abortTutorial：
        // - 作用：以 Aborted 关闭面板，不写完成标记；没打开时什么都不做；
        // - 调用：主窗口从“选项 › 新手引导”重放整体引导前调用，让出位置。
        void abortTutorial();

        // setTutorialStartBlocker：
        // - 作用：设置“此刻不许打开教程”的判断函数（例如聚光灯引导正在显示）；
        // - 传入 blocker：返回 true 表示阻止；传空函数表示取消限制。
        void setTutorialStartBlocker(std::function<bool()> blocker);

        // setTutorialFinishedHandler：
        // - 作用：设置教程面板每次关闭时的回调；析构时不回调；
        // - 传入 handler：参数 outcome 为 Completed（完成并保存成功）、Skipped（点“稍后再学”）
        //   或 Aborted（abortTutorial）；参数 origin 为这次面板的打开来源。传空函数表示取消回调。
        void setTutorialFinishedHandler(
            std::function<void(SpotlightOutcome outcome, MouselessTutorialOrigin origin)> handler);

    protected:
        bool eventFilter(QObject* object, QEvent* event) override;
        bool nativeEventFilter(const QByteArray& type, void* message, qintptr* result) override;

    private:
        // kTutorialContentVersion：教程内容版本，写入 KeyboardNavigation/tutorialVersion；
        // 提示、写入与“是否走完”判断共用这一个常量。
        static constexpr int kTutorialContentVersion = 2;

        struct Region
        {
            QPointer<QWidget> anchor;
            QVector<QPointer<QWidget>> controls;
            QString title;
        };
        struct FocusPolicyChange
        {
            QPointer<QWidget> widget;
            Qt::FocusPolicy original;
        };
        struct RegionFocus
        {
            QPointer<QWidget> anchor;
            QPointer<QWidget> control;
        };
        QWidget* navigationWindow() const;
        QVector<Region> regions(QWidget* window) const;
        int currentRegion(const QVector<Region>& items, QWidget* focus) const;
        void moveFocus(bool backwards, bool byRegion);
        bool focusControl(QWidget* control);
        bool focusRegion(const Region& region, bool backwards = false);
        void restoreFocusPolicies();
        void highlightRegion(QWidget* anchor);
        void rememberNavigationFocus(QWidget* anchor, int tabIndex);
        void queueNavigationFocusRestore();
        void showKeyTips();
        void hideKeyTips();
        void updateFocusFrame();
        void recoverFocus();
        bool activateControl(QWidget* focus, QKeyEvent* key);
        bool contextMenu(QWidget* focus);
        void offerFirstTutorial();
        void advanceTutorial(int direction);

        // closeTutorial：
        // - 作用：关闭教程面板、归还焦点，首次自动打开且用户期间没切换过模式时恢复打开前的模式，最后回调结束处理；
        // - 传入 outcome：这次关闭的结束方式；没打开时什么都不做。
        void closeTutorial(SpotlightOutcome outcome);

        // noteModeChangeDuringTutorial：
        // - 作用：教程开着时模式被切换，记下“用户期间切换过”，并在状态行提示怎么回来；
        // - 调用：setEnabled 在面板存在时调用；
        // - 传入 enabled：切换后的模式状态。
        void noteModeChangeDuringTutorial(bool enabled);
        void locateTutorialTarget();

        QPointer<QWidget> m_mainWindow;
        QPointer<QWidget> m_tutorialHost;
        QPointer<QVBoxLayout> m_tutorialLayout;
        QPointer<QWidget> m_workspace;
        QPointer<QFocusFrame> m_focusFrame;
        QPointer<QWidget> m_tipOverlay;
        QPointer<QWidget> m_regionHighlight;
        QPointer<QWidget> m_navigationFocusAnchor;
        QPointer<QWidget> m_tutorial;
        QPointer<QWidget> m_tutorialReturnFocus;
        QPointer<QLabel> m_tutorialStatus;
        QVector<Region> m_tipRegions;
        QVector<FocusPolicyChange> m_focusPolicyChanges;
        QVector<RegionFocus> m_regionFocus;
        QString m_tipPrefix;
        int m_tipDigits = 1;
        int m_tutorialStep = 0;
        int m_navigationTabIndex = -1;
        quint64 m_inputRevision = 0;
        quint64 m_navigationInputRevision = 0;
        bool m_navigationRestoreQueued = false;
        std::function<void()> m_renderTutorial;
        std::function<void(bool)> m_modeChanged;
        std::function<void()> m_dismissTransientPanels;
        // m_tutorialStartBlocker：返回 true 时不许打开教程（主窗口传入“聚光灯引导正在显示”）。
        std::function<bool()> m_tutorialStartBlocker;
        // m_tutorialFinishedHandler：教程面板每次关闭时的回调；析构时先清空，主窗口析构期间不会触发。
        std::function<void(SpotlightOutcome, MouselessTutorialOrigin)> m_tutorialFinishedHandler;
        MouselessGesture m_gesture;
        QElapsedTimer m_clock;
        // m_tutorialOrigin：当前面板的打开来源；面板关闭后复位为 Manual。
        MouselessTutorialOrigin m_tutorialOrigin = MouselessTutorialOrigin::Manual;
        bool m_enabled = false;
        bool m_altHeld = false;
        bool m_tipUsed = false;
        bool m_firstTutorialQueued = false;
        bool m_tutorialOffered = false;
        bool m_modeBeforeTutorial = false;        // m_modeBeforeTutorial：打开教程前的无鼠标模式状态。
        bool m_modeChangedDuringTutorial = false; // m_modeChangedDuringTutorial：教程开着时用户是否自己切换过模式。
    };
}
