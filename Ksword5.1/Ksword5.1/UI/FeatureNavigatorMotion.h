#pragma once

// ============================================================
// FeatureNavigatorMotion.h
// 作用：功能目录侧栏的动画引擎。
// - 一个“色带通道”：窄栏 ↔ 展开的进度 p（0 窄栏，1 展开）；OverlaySlide 期间借用它表示抽屉进度 q；
// - 任意个“分组通道”：分组/Dock 节点展开度 o（键 = 分区编号 0..7、100、101，或 1000 + Dock 序号）。
// 插值：按经过时间 t = (now − start) / duration，value = from + (to − from)·OutCubic(t)；
//      所有通道到达终点即停表，静止时不耗帧。帧间隔按所在屏幕刷新率每帧重新读取（同 PageTabMotion）。
// 回调：每帧（含 finishNow）调用一次帧回调；色带通道到达终点后再调用色带结束回调；
//      每帧开头先查中断判定，返回 true 即 finishNow。animateBand / animateGroup 内绝不同步触发回调。
// 约束：继承 QObject 但不需要 Q_OBJECT（定时器用 QTimer::timeout + lambda）；
//      构造时 ObserveUiAnimations(this)，收到 UiAnimationsChangedEventType 立即 finishNow。
// 拥有者：FeatureNavigator 创建并持有（QObject 父对象为 frameSource），本体通过 attachMotion 只读借用。
// 实现文件：UI/FeatureNavigatorMotion.cpp（A 组）。
// ============================================================

#include <QElapsedTimer>
#include <QHash>
#include <QObject>
#include <QPointer>
#include <QtGlobal>

#include <functional>

class QEvent;
class QTimer;
class QWidget;

namespace ks::ui
{
    class FeatureNavigatorMotion final : public QObject
    {
    public:
        // 构造函数作用：创建引擎、精确定时器（Qt::PreciseTimer，初始停止）与经过时间时钟，并登记动画开关观察。
        // 入参 frameSource：读取所在屏幕刷新率与可见性的控件（传 FeatureNavigator），同时作为 QObject 父对象。
        // 调用方式：FeatureNavigator 构造期 new FeatureNavigatorMotion(this)。
        explicit FeatureNavigatorMotion(QWidget* frameSource);

        // 析构函数作用：停表；不调用任何回调。
        ~FeatureNavigatorMotion() override;

        // setFrameCallback 作用：登记帧回调；每帧推进（含 finishNow）后调用一次。
        // 入参 callback：通常为 FeatureNavigator::applyTransitionFrame；传空函数表示不回调。
        void setFrameCallback(std::function<void()> callback);

        // setBandFinishedCallback 作用：登记色带结束回调；色带通道在推进或 finishNow 中到达终点时、帧回调之后调用。
        // 入参 callback：通常为 FeatureNavigator::finishBandTransition。只有色带通道曾处于活动状态才会调用。
        void setBandFinishedCallback(std::function<void()> callback);

        // setAbortPredicate 作用：登记中断判定；每帧开头调用，返回 true 时本帧改为 finishNow（避免在帧回调里递归）。
        // 入参 predicate：通常检查主题代次、透明模式、窗口可见/最小化；传空函数表示从不中断。
        void setAbortPredicate(std::function<bool()> predicate);

        // animateBand 作用：色带通道从当前值出发驶向 target；时长 = max(90, fullDurationMs × |target − 当前值|)，
        //      起点时间取调用时刻（因此必须在提交 ADS 列宽之后再调用，重排耗时不计入动画）。
        // 入参 target：终点（0..1）；fullDurationMs：满程时长（kExpandMs / kCollapseMs）。
        // 行为：零距离同样启动一次（90ms 后到达并触发色带结束回调），本函数内不调用任何回调。
        void animateBand(qreal target, int fullDurationMs);

        // setBand 作用：立即把色带通道设为 value 并停止该通道（终点 = value），不调用任何回调。
        // 入参 value：0..1。调用方式：瞬时路径 applyDisplay 落定 0/1，抽屉开始前清零。
        void setBand(qreal value);

        // band / bandTarget 作用：读取色带通道当前值 / 终点。
        qreal band() const;
        qreal bandTarget() const;

        // isBandRunning 作用：色带通道是否正在动画。
        bool isBandRunning() const;

        // animateGroup 作用：分组通道 key 从当前值（不存在时为 1 − target）驶向 target，时长规则同 animateBand。
        // 入参 key：分区编号或 1000 + Dock 序号；target：0 收起、1 展开；fullDurationMs：kGroupMs。
        void animateGroup(int key, qreal target, int fullDurationMs);

        // setGroup 作用：立即设定分组通道值并停止该通道，不调用回调。入参 key：通道键；value：0..1。
        void setGroup(int key, qreal value);

        // group / groupTarget 作用：读取分组通道当前值 / 终点；通道不存在时返回 fallback。
        qreal group(int key, qreal fallback) const;
        qreal groupTarget(int key, qreal fallback) const;

        // hasGroup / isGroupRunning 作用：分组通道是否已登记 / 是否正在动画。
        bool hasGroup(int key) const;
        bool isGroupRunning(int key) const;

        // removeGroup 作用：删除一个分组通道（不回调）。clearGroupsFrom 作用：删除键 ≥ minimumKey 的全部通道，
        // 供“全部页面”重建 Dock 节点后清掉旧的 1000+ 序号通道。
        void removeGroup(int key);
        void clearGroupsFrom(int minimumKey);

        // isRunning 作用：是否有任一通道正在动画。
        bool isRunning() const;

        // finishNow 作用：所有活动通道跳到终点并停表；随后调用一次帧回调，若色带通道原本活动再调用色带结束回调。
        // 重入保护：回调里再次调用 finishNow 直接返回。没有活动通道时什么都不做。
        void finishNow();

    protected:
        // event 作用：收到 UiAnimationsChangedEventType（应用动画开关变化）时 finishNow，其余交给 QObject。
        bool event(QEvent* event) override;

    private:
        // Channel：一个插值通道。
        struct Channel
        {
            qreal from = 0.0;     // from：本次动画起点值。
            qreal to = 0.0;       // to：本次动画终点值。
            qreal value = 0.0;    // value：当前值。
            qint64 startMs = 0;   // startMs：起点时刻（m_clock.elapsed() 读数）。
            int durationMs = 0;   // durationMs：本次时长（毫秒），≥ kMinRetargetMs。
            bool active = false;  // active：是否正在动画。
        };

        // startChannel 作用：从 channel.value 出发启动一次插值并确保定时器运行。
        // 入参 channel：目标通道；target：终点；fullDurationMs：满程时长。
        void startChannel(Channel& channel, qreal target, int fullDurationMs);

        // stepChannel 作用：按 nowMs 推进一个活动通道。返回：本步到达终点（并置 active=false）时为 true。
        bool stepChannel(Channel& channel, qint64 nowMs);

        // hasActiveChannel 作用：是否仍有活动通道。
        bool hasActiveChannel() const;

        // ensureTimerRunning / stopTimerIfIdle 作用：按需启动定时器（间隔 = frameInterval()）/ 没有活动通道时停表。
        void ensureTimerRunning();
        void stopTimerIfIdle();

        // advance 作用：定时器回调。先查中断判定（命中即 finishNow 返回），再推进全部活动通道，
        //      调用帧回调；色带本步到达终点时再调用色带结束回调；最后按需停表或刷新定时器间隔。
        void advance();

        // frameInterval 作用：clamp(lround(1000 / max(30, 刷新率)), 4, 33)，刷新率取 frameSource 所在屏幕。
        int frameInterval() const;

        QPointer<QWidget> m_frameSource;          // m_frameSource：读取屏幕刷新率的控件（不拥有）。
        QTimer* m_timer = nullptr;                // m_timer：精确定时器，只在有活动通道时运行（子对象）。
        QElapsedTimer m_clock;                    // m_clock：经过时间时钟，构造时 start()。
        Channel m_band;                           // m_band：色带通道（p，或抽屉进度 q）。
        QHash<int, Channel> m_groups;             // m_groups：分组通道，键为分区编号或 1000 + Dock 序号。
        std::function<void()> m_frame;            // m_frame：帧回调。
        std::function<void()> m_bandFinished;     // m_bandFinished：色带结束回调。
        std::function<bool()> m_abort;            // m_abort：中断判定。
        bool m_finishing = false;                 // m_finishing：finishNow 执行中（重入保护）。
        bool m_advancing = false;                 // m_advancing：advance 执行中（回调里再次 animate* 不递归推进）。
    };
}
