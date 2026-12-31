#include "FeatureNavigatorMotion.h"

// ============================================================
// FeatureNavigatorMotion.cpp
// 作用：功能目录侧栏动画引擎的实现（色带通道 + 分组通道）。
// - 按经过时间插值（OutCubic），繁忙的一帧或跨屏后仍在既定时长内到达终点；
// - 定时器只在有活动通道时运行，全部到达终点即停表；帧间隔每帧按所在屏幕刷新率重新读取；
// - 回调只在定时器推进（advance）或 finishNow 中触发，animate* / set* 内从不同步回调；
// - 应用动画开关变化（UiAnimationsChangedEventType）时立即 finishNow。
// ============================================================

#include "FeatureNavigatorMetrics.h"
#include "UiAnimationGate.h"

#include <QEvent>
#include <QPointer>
#include <QScreen>
#include <QTimer>
#include <QWidget>

#include <algorithm>
#include <cmath>

namespace ks::ui
{
    FeatureNavigatorMotion::FeatureNavigatorMotion(QWidget* frameSource)
        : QObject(frameSource)
        , m_frameSource(frameSource)
    {
        // 精确定时器：120Hz 屏幕下 8ms 间隔不被粗粒度定时器拉长；初始停止，有活动通道才启动。
        m_timer = new QTimer(this);
        m_timer->setTimerType(Qt::PreciseTimer);
        m_timer->setSingleShot(false);
        connect(m_timer, &QTimer::timeout, this, [this]()
        {
            advance();
        });

        // 经过时间时钟：所有通道的起点时刻都取它的读数。
        m_clock.start();

        // 登记应用动画开关观察：设置页关闭“界面动画”时立即跳到终点。
        ObserveUiAnimations(this);
    }

    FeatureNavigatorMotion::~FeatureNavigatorMotion()
    {
        // 析构只停表、清回调，不触发任何回调（拥有者此时可能已在析构）。
        if (m_timer != nullptr)
        {
            m_timer->stop();
        }
        m_frame = nullptr;
        m_bandFinished = nullptr;
        m_abort = nullptr;
    }

    void FeatureNavigatorMotion::setFrameCallback(std::function<void()> callback)
    {
        m_frame = std::move(callback);
    }

    void FeatureNavigatorMotion::setBandFinishedCallback(std::function<void()> callback)
    {
        m_bandFinished = std::move(callback);
    }

    void FeatureNavigatorMotion::setAbortPredicate(std::function<bool()> predicate)
    {
        m_abort = std::move(predicate);
    }

    void FeatureNavigatorMotion::animateBand(const qreal target, const int fullDurationMs)
    {
        // 从当前值出发；零距离同样启动（90ms 后到达并触发色带结束回调），保证每次过渡都有收尾。
        startChannel(m_band, std::clamp(target, 0.0, 1.0), fullDurationMs);
    }

    void FeatureNavigatorMotion::setBand(const qreal value)
    {
        // 立即落定：起点、终点、当前值都设为 value，并停止该通道。
        const qreal clamped = std::clamp(value, 0.0, 1.0); // clamped：夹在 0..1 的目标值。
        m_band.from = clamped;
        m_band.to = clamped;
        m_band.value = clamped;
        m_band.active = false;
        stopTimerIfIdle();
    }

    qreal FeatureNavigatorMotion::band() const
    {
        return m_band.value;
    }

    qreal FeatureNavigatorMotion::bandTarget() const
    {
        // 动画中返回终点；静止时终点就是当前值。
        return m_band.active ? m_band.to : m_band.value;
    }

    bool FeatureNavigatorMotion::isBandRunning() const
    {
        return m_band.active;
    }

    void FeatureNavigatorMotion::animateGroup(const int key, const qreal target, const int fullDurationMs)
    {
        // 通道不存在时从 1 − target 起步（正常情况下本体已先 setGroup 过）。
        const qreal clampedTarget = std::clamp(target, 0.0, 1.0); // clampedTarget：夹在 0..1 的终点。
        auto found = m_groups.find(key);                          // found：该键的通道（不存在时新建）。
        if (found == m_groups.end())
        {
            Channel channel; // channel：新建通道，起点为 1 − target。
            channel.value = 1.0 - clampedTarget;
            channel.from = channel.value;
            channel.to = channel.value;
            found = m_groups.insert(key, channel);
        }
        startChannel(found.value(), clampedTarget, fullDurationMs);
    }

    void FeatureNavigatorMotion::setGroup(const int key, const qreal value)
    {
        // 立即落定分组通道，不存在时新建；随后按需停表。
        const qreal clamped = std::clamp(value, 0.0, 1.0); // clamped：夹在 0..1 的目标值。
        Channel& channel = m_groups[key];                  // channel：该键的通道（不存在时新建）。
        channel.from = clamped;
        channel.to = clamped;
        channel.value = clamped;
        channel.active = false;
        stopTimerIfIdle();
    }

    qreal FeatureNavigatorMotion::group(const int key, const qreal fallback) const
    {
        const auto found = m_groups.constFind(key); // found：该键的通道，不存在时为 cend。
        return found == m_groups.cend() ? fallback : found.value().value;
    }

    qreal FeatureNavigatorMotion::groupTarget(const int key, const qreal fallback) const
    {
        // 动画中返回终点，静止时返回当前值；通道不存在时返回 fallback。
        const auto found = m_groups.constFind(key); // found：该键的通道，不存在时为 cend。
        if (found == m_groups.cend())
        {
            return fallback;
        }
        return found.value().active ? found.value().to : found.value().value;
    }

    bool FeatureNavigatorMotion::hasGroup(const int key) const
    {
        return m_groups.contains(key);
    }

    bool FeatureNavigatorMotion::isGroupRunning(const int key) const
    {
        const auto found = m_groups.constFind(key); // found：该键的通道，不存在时为 cend。
        return found != m_groups.cend() && found.value().active;
    }

    void FeatureNavigatorMotion::removeGroup(const int key)
    {
        m_groups.remove(key);
        stopTimerIfIdle();
    }

    void FeatureNavigatorMotion::clearGroupsFrom(const int minimumKey)
    {
        // 删除键 ≥ minimumKey 的全部通道（“全部页面”重建 Dock 节点后清掉旧序号通道）。
        for (auto iterator = m_groups.begin(); iterator != m_groups.end();)
        {
            if (iterator.key() >= minimumKey)
            {
                iterator = m_groups.erase(iterator);
            }
            else
            {
                ++iterator;
            }
        }
        stopTimerIfIdle();
    }

    bool FeatureNavigatorMotion::isRunning() const
    {
        return hasActiveChannel();
    }

    void FeatureNavigatorMotion::finishNow()
    {
        // 重入保护：回调里再次调用直接返回。
        if (m_finishing)
        {
            return;
        }

        // ---- 所有活动通道跳到终点；没有活动通道时什么都不做 ----
        const bool bandWasActive = m_band.active; // bandWasActive：色带通道原本是否在动画（决定是否调结束回调）。
        bool anyActive = bandWasActive;           // anyActive：是否有任一通道被落定。
        if (m_band.active)
        {
            m_band.value = m_band.to;
            m_band.active = false;
        }
        for (auto iterator = m_groups.begin(); iterator != m_groups.end(); ++iterator)
        {
            Channel& channel = iterator.value(); // channel：当前遍历到的分组通道。
            if (channel.active)
            {
                channel.value = channel.to;
                channel.active = false;
                anyActive = true;
            }
        }
        if (!anyActive)
        {
            return;
        }

        // ---- 停表后依次调用帧回调与色带结束回调（先拷贝，回调内替换不影响本次调用） ----
        m_finishing = true;
        if (m_timer != nullptr)
        {
            m_timer->stop();
        }
        const std::function<void()> frame = m_frame;               // frame：本次要调用的帧回调。
        const std::function<void()> bandFinished = m_bandFinished; // bandFinished：本次要调用的色带结束回调。
        // alive：回调里的同步布局可能删除所属控件连同本对象（如详情宿主），回调返回后先确认本对象仍存活。
        const QPointer<FeatureNavigatorMotion> alive(this);
        if (frame)
        {
            frame();
            if (alive.isNull())
            {
                return;
            }
        }
        if (bandWasActive && bandFinished)
        {
            bandFinished();
            if (alive.isNull())
            {
                return;
            }
        }
        m_finishing = false;
    }

    bool FeatureNavigatorMotion::event(QEvent* event)
    {
        // 应用动画开关变化：正在播放的动画立即落定，此后由调用方按开关走瞬时路径。
        if (event != nullptr && event->type() == UiAnimationsChangedEventType())
        {
            finishNow();
            return true;
        }
        return QObject::event(event);
    }

    void FeatureNavigatorMotion::startChannel(Channel& channel, const qreal target, const int fullDurationMs)
    {
        // 起点取当前值与调用时刻；时长按剩余距离缩放，最短 kMinRetargetMs。
        channel.from = channel.value;
        channel.to = target;
        channel.startMs = m_clock.elapsed();
        channel.durationMs = navmetrics::RetargetDuration(fullDurationMs, target - channel.value);
        channel.active = true;
        ensureTimerRunning();
    }

    bool FeatureNavigatorMotion::stepChannel(Channel& channel, const qint64 nowMs)
    {
        // 非活动通道不推进。
        if (!channel.active)
        {
            return false;
        }

        // 按经过时间求进度 t；到达或超过时长即落在终点并停止该通道。
        const qint64 elapsedMs = nowMs - channel.startMs; // elapsedMs：本次动画已经过的毫秒数。
        // progress：时间进度 t（可能超过 1）。
        const qreal progress = channel.durationMs > 0
            ? static_cast<qreal>(elapsedMs) / static_cast<qreal>(channel.durationMs)
            : 1.0;
        if (progress >= 1.0)
        {
            channel.value = channel.to;
            channel.active = false;
            return true;
        }

        // 未到终点：OutCubic 缓动插值。
        channel.value = navmetrics::Lerp(channel.from, channel.to, navmetrics::EaseOutCubic(progress));
        return false;
    }

    bool FeatureNavigatorMotion::hasActiveChannel() const
    {
        if (m_band.active)
        {
            return true;
        }
        for (auto iterator = m_groups.cbegin(); iterator != m_groups.cend(); ++iterator)
        {
            if (iterator.value().active)
            {
                return true;
            }
        }
        return false;
    }

    void FeatureNavigatorMotion::ensureTimerRunning()
    {
        // 已在运行时不重启（重启会把下一帧推迟一整个间隔）。
        if (m_timer != nullptr && !m_timer->isActive())
        {
            m_timer->start(frameInterval());
        }
    }

    void FeatureNavigatorMotion::stopTimerIfIdle()
    {
        // 没有活动通道时停表，静止状态不耗任何帧。
        if (m_timer != nullptr && m_timer->isActive() && !hasActiveChannel())
        {
            m_timer->stop();
        }
    }

    void FeatureNavigatorMotion::advance()
    {
        // 回调里不递归推进；finishNow 执行中也不推进。
        if (m_advancing || m_finishing)
        {
            return;
        }

        // ---- 中断判定：命中即本帧改为 finishNow（不在帧回调里递归调用） ----
        if (m_abort && m_abort())
        {
            finishNow();
            return;
        }

        // ---- 推进全部活动通道 ----
        m_advancing = true;
        const qint64 nowMs = m_clock.elapsed();                  // nowMs：本帧时刻。
        const bool bandArrived = stepChannel(m_band, nowMs);     // bandArrived：色带通道本帧是否到达终点。
        for (auto iterator = m_groups.begin(); iterator != m_groups.end(); ++iterator)
        {
            stepChannel(iterator.value(), nowMs);
        }
        m_advancing = false;

        // ---- 帧回调；色带本帧到达且回调里没有重新启动它时，再调色带结束回调 ----
        const std::function<void()> frame = m_frame;               // frame：本帧要调用的帧回调。
        const std::function<void()> bandFinished = m_bandFinished; // bandFinished：本帧可能调用的色带结束回调。
        // alive：回调里的同步布局可能删除本对象，回调返回后先确认仍存活，再读写成员与计时器。
        const QPointer<FeatureNavigatorMotion> alive(this);
        if (frame)
        {
            frame();
            if (alive.isNull())
            {
                return;
            }
        }
        if (bandArrived && !m_band.active && bandFinished)
        {
            bandFinished();
            if (alive.isNull())
            {
                return;
            }
        }

        // ---- 没有活动通道即停表；仍在运行时按当前屏幕刷新率更新间隔 ----
        stopTimerIfIdle();
        if (m_timer != nullptr && m_timer->isActive())
        {
            const int interval = frameInterval(); // interval：按所在屏幕刷新率求得的帧间隔。
            if (m_timer->interval() != interval)
            {
                m_timer->setInterval(interval);
            }
        }
    }

    int FeatureNavigatorMotion::frameInterval() const
    {
        // 刷新率取 frameSource 所在屏幕；读不到时按 60Hz，低于 30Hz 按 30Hz，结果夹在 4..33ms。
        const QScreen* screen = m_frameSource ? m_frameSource->screen() : nullptr;      // screen：所在屏幕。
        const qreal refreshRate = screen != nullptr ? screen->refreshRate() : 60.0;      // refreshRate：屏幕刷新率。
        const qreal effectiveRate = std::max(navmetrics::kMinRefreshRate, refreshRate);  // effectiveRate：不低于 30Hz。
        const int interval = static_cast<int>(std::lround(1000.0 / effectiveRate));     // interval：未夹取的帧间隔。
        return std::clamp(interval, navmetrics::kMinFrameIntervalMs, navmetrics::kMaxFrameIntervalMs);
    }
}
