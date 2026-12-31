#include "DetailLayoutHost.h"

// ============================================================
// DetailLayoutHost.Motion.cpp
// 作用：“下方折叠”方案的展开 / 收起动画，只用于用户路径（箭头、单击行、showDetailsForIndex）。
// - 动画期间详情槽的纵向尺寸策略改为 Ignored、最小高度 0、最大高度不限，
//   每帧按缓动后的高度设置分隔器三段尺寸（表格、18px 箭头栏、详情）；
// - 到达终点时恢复原尺寸策略，再由 updateBottomExpanded 的瞬时路径落定精确终态
//   （展开：不限高度 + 默认比例；收起：隐藏 + 最大高度 0）；
// - 每帧校验：宿主存活、绑定完整、方案仍为下方折叠、右侧面板未接管、展开目标未变、分隔器可见；
//   任一失效即落定终态，不停在半途；
// - 帧节拍复用 FeatureNavigatorMotion：按所在屏幕刷新率选择间隔、按经过时间 OutCubic 插值、
//   静止即停表，“界面动画”开关变化时立即落定。
// - 只有真正的展开 / 收起（含动画中反向）才播放；已展开时再次请求展开、或起止只差 1px 时直接走瞬时路径。
// 约束：结构路径（applyBottomStrategy、方案切换、首帧）保持瞬时，不经过本文件。
//      本文件不被首帧夹具编译；夹具为 startBottomMotion / stopBottomMotion 提供“动画关闭”桩函数。
// ============================================================

#include "FeatureNavigatorMotion.h"
#include "UiAnimationGate.h"

#include <QList>
#include <QPointer>
#include <QSizePolicy>
#include <QSplitter>
#include <QWidget>

#include <algorithm>
#include <cmath>
#include <cstdlib>

namespace
{
    constexpr int kBottomExpandMs = 220;   // kBottomExpandMs：展开满程时长（毫秒）。
    constexpr int kBottomCollapseMs = 180; // kBottomCollapseMs：收起满程时长（毫秒）。

    // BottomMotionState：宿主的子对象（不使用 Q_OBJECT），保存一次动画的起止与详情槽原尺寸策略。
    class BottomMotionState final : public QObject
    {
    public:
        // 构造函数作用：创建空状态。入参 host：宿主（QObject 父对象）。
        explicit BottomMotionState(QObject* host)
            : QObject(host)
        {
            setObjectName(QStringLiteral("ks_detail_bottom_motion"));
        }

        QPointer<ks::ui::FeatureNavigatorMotion> engine; // engine：帧节拍引擎（本对象的子对象）。
        QPointer<QSplitter> splitter;                    // splitter：引擎读取刷新率所用的分隔器；换分隔器时重建引擎。
        QPointer<QWidget> pane;                          // pane：被改过尺寸策略的详情槽。
        QSizePolicy savedPolicy;                         // savedPolicy：详情槽动画前的尺寸策略。
        bool policySaved = false;                        // policySaved：savedPolicy 是否有效（需要恢复）。
        bool active = false;                             // active：动画是否进行中（停止/收尾后为 false，旧帧随之失效）。
        bool target = false;                             // target：本次动画的展开目标。
        int fromHeight = 0;                              // fromHeight：本次动画起点的详情高度。
        int lastHeight = 0;                              // lastHeight：最近一帧写入的详情高度（反向时作为新起点）。
    };

    // MotionOf 作用：取宿主的动画状态；类型不符或已销毁时返回空。
    BottomMotionState* MotionOf(const QPointer<QObject>& pointer)
    {
        return dynamic_cast<BottomMotionState*>(pointer.data());
    }

    // ExpandedDetailHeight 作用：求瞬时路径 setManagedSplitterSizes(1000 − w, 18, w) 落定后的详情高度。
    // 分隔器按比例分配时先给表格段四舍五入后的份额，余数（含进位）归详情段；这里按同一顺序计算，
    // 动画终点与瞬时终态一致，不会在收尾时跳 1px（例：available = 503、w = 250 时为 126，而不是向下取整的 125）。
    // 入参 available：表格与详情两段可分配的总高度；weight：详情千分比（1..999）。返回：至少 1。
    int ExpandedDetailHeight(const int available, const int weight)
    {
        const int tableShare = (available * (1000 - weight) + 500) / 1000; // tableShare：表格段四舍五入后的份额。
        return std::max(1, available - tableShare);
    }

    // RestorePanePolicy 作用：恢复详情槽动画前的尺寸策略（只恢复一次）。
    void RestorePanePolicy(BottomMotionState* state)
    {
        if (state == nullptr || !state->policySaved)
        {
            return;
        }
        state->policySaved = false;
        if (!state->pane.isNull())
        {
            state->pane->setSizePolicy(state->savedPolicy);
        }
    }
}

namespace ks::ui
{
    bool DetailLayoutHost::startBottomMotion(const bool expanded)
    {
        // ---- 门槛：动画开关、绑定、方向与可见性；不满足交给调用方的瞬时路径 ----
        if (!ShouldAnimateUiTransitions() || !isBound() || m_sideActive
            || m_scheme != ks::settings::DetailDisplayScheme::BottomCollapsed
            || m_splitter->orientation() != Qt::Vertical || !m_splitter->isVisible())
        {
            return false;
        }
        const QList<int> sizes = m_splitter->sizes(); // sizes：当前三段尺寸（表格、箭头栏、详情）。
        if (sizes.size() != 3)
        {
            return false;
        }
        const int toggleSize = std::max(0, sizes.at(1));      // toggleSize：箭头栏高度，动画中保持不变。
        const int available = sizes.at(0) + sizes.at(2);      // available：表格与详情可分配的总高度。
        if (available <= 1)
        {
            return false;
        }

        // ---- 起点与终点：进行中的动画从最近一帧反向，否则从详情槽当前高度出发 ----
        BottomMotionState* state = MotionOf(m_bottomMotion); // state：动画状态。
        const bool running = state != nullptr && state->active; // running：是否正在动画（本次为反向）。
        const int current = running ? state->lastHeight
            : (m_detailPane->isHidden() ? 0 : sizes.at(2));   // current：起点高度。
        const int targetHeight = expanded ? ExpandedDetailHeight(available, m_bottomDetailWeight) : 0; // targetHeight：终点高度。
        // atRestExpanded：详情槽已是展开后的静止形态（可见且不限高度）。展开状态下再次请求展开
        // （例如单击另一行）交给瞬时路径按默认比例落定，与改动前一致，不播放动画、不切换尺寸策略。
        const bool atRestExpanded = !m_detailPane->isHidden() && m_detailPane->maximumHeight() == QWIDGETSIZE_MAX;
        // 起点与终点只差比例取整的 1px 时同样交给瞬时路径，避免 1px 回弹和两次额外重排。
        if (!running && ((expanded && atRestExpanded) || std::abs(current - targetHeight) <= 1))
        {
            return false;
        }

        // ---- 状态对象与帧引擎：引擎按分隔器所在屏幕取刷新率，生命周期跟随宿主 ----
        if (state == nullptr)
        {
            state = new BottomMotionState(this);
            m_bottomMotion = state;
        }
        if (state->engine.isNull() || state->splitter != m_splitter)
        {
            if (!state->engine.isNull())
            {
                delete state->engine.data();
            }
            auto* const engine = new FeatureNavigatorMotion(m_splitter.data()); // engine：新帧引擎。
            engine->setParent(state);
            const QPointer<DetailLayoutHost> guard(this); // guard：引擎回调里的宿主弱指针。
            engine->setFrameCallback([guard]()
            {
                if (!guard.isNull())
                {
                    guard->applyBottomMotionFrame();
                }
            });
            engine->setBandFinishedCallback([guard]()
            {
                if (!guard.isNull())
                {
                    guard->finishBottomMotion();
                }
            });
            engine->setAbortPredicate([guard]()
            {
                return guard.isNull() || !guard->bottomMotionValid();
            });
            state->engine = engine;
            state->splitter = m_splitter;
        }

        // ---- 详情槽进入动画形态：Ignored 纵向策略让分隔器可以把它压到任意高度 ----
        if (!state->policySaved || state->pane != m_detailPane)
        {
            RestorePanePolicy(state);
            state->pane = m_detailPane;
            state->savedPolicy = m_detailPane->sizePolicy();
            state->policySaved = true;
            QSizePolicy motionPolicy = state->savedPolicy; // motionPolicy：动画期间的尺寸策略。
            motionPolicy.setVerticalPolicy(QSizePolicy::Ignored);
            m_detailPane->setSizePolicy(motionPolicy);
        }
        state->active = true;
        state->target = expanded;
        state->fromHeight = current;
        state->lastHeight = current;
        const QPointer<DetailLayoutHost> self(this); // self：同步回调后复核宿主。
        if (!applyLayoutStep([this]() { m_detailPane->setMinimumHeight(0); })
            || !applyLayoutStep([this]() { m_detailPane->setMaximumHeight(QWIDGETSIZE_MAX); })
            || !applyLayoutStep([this]() { m_detailPane->setVisible(true); }))
        {
            // 同步回调里宿主被重绑或销毁：停止动画，调用方直接返回，不再瞬时落定。
            if (!self.isNull())
            {
                stopBottomMotion();
            }
            return true;
        }
        if (!state->active || state->target != expanded)
        {
            // 显示详情槽的同步回调里已有瞬时路径停止并落定了本次动画：保留它的结果。
            return true;
        }

        // ---- 第一帧立即写入起点高度，再从起点驶向终点 ----
        m_splitter->setSizes({ std::max(1, available - current), toggleSize, current });
        const int fullMs = expanded ? kBottomExpandMs : kBottomCollapseMs; // fullMs：满程时长。
        // distance：本次移动占展开高度的比例，反向或短距离时按比例缩短时长（引擎保证不短于 90ms）。
        const qreal distance = std::clamp(
            static_cast<qreal>(std::abs(targetHeight - current))
                / static_cast<qreal>(ExpandedDetailHeight(available, m_bottomDetailWeight)),
            0.0, 1.0);
        const int durationMs = std::max(1, static_cast<int>(std::lround(fullMs * distance))); // durationMs：本次时长。
        state->engine->setBand(0.0);
        state->engine->animateBand(1.0, durationMs);
        return true;
    }

    void DetailLayoutHost::stopBottomMotion()
    {
        // 停止引擎通道（不触发回调）并恢复尺寸策略；终态由调用方的瞬时路径落定。
        BottomMotionState* const state = MotionOf(m_bottomMotion); // state：动画状态。
        if (state == nullptr)
        {
            return;
        }
        if (state->active)
        {
            state->active = false;
            if (!state->engine.isNull())
            {
                state->engine->setBand(state->engine->band());
            }
        }
        RestorePanePolicy(state);
    }

    bool DetailLayoutHost::bottomMotionValid() const
    {
        // 每帧校验：任一失效时引擎改为立即落定，再由 finishBottomMotion 交给瞬时路径。
        const BottomMotionState* const state = MotionOf(m_bottomMotion); // state：动画状态。
        return state != nullptr && state->active && isBound() && !m_sideActive
            && m_scheme == ks::settings::DetailDisplayScheme::BottomCollapsed
            && m_bottomExpanded == state->target && state->pane == m_detailPane
            && m_splitter->orientation() == Qt::Vertical && m_splitter->isVisible();
    }

    void DetailLayoutHost::applyBottomMotionFrame()
    {
        // ---- 失效帧不写尺寸（中断后的 finishNow 也会调用到这里） ----
        BottomMotionState* const state = MotionOf(m_bottomMotion); // state：动画状态。
        if (state == nullptr || state->engine.isNull() || !bottomMotionValid())
        {
            return;
        }
        const QList<int> sizes = m_splitter->sizes(); // sizes：当前三段尺寸。
        if (sizes.size() != 3)
        {
            return;
        }

        // ---- 终点按当前总高度重算：动画中窗口缩放也能落在正确比例 ----
        const int toggleSize = std::max(0, sizes.at(1));  // toggleSize：箭头栏高度。
        const int available = sizes.at(0) + sizes.at(2);  // available：表格与详情可分配的总高度。
        const int endHeight = state->target ? ExpandedDetailHeight(available, m_bottomDetailWeight) : 0; // endHeight：本帧终点。
        const qreal progress = std::clamp(state->engine->band(), 0.0, 1.0); // progress：缓动后的进度。
        const int height = std::clamp(
            static_cast<int>(std::lround(state->fromHeight + (endHeight - state->fromHeight) * progress)),
            0, std::max(0, available - 1));                                  // height：本帧详情高度。
        if (height == state->lastHeight && sizes.at(2) == height)
        {
            return;
        }
        state->lastHeight = height;
        m_splitter->setSizes({ std::max(1, available - height), toggleSize, height });
    }

    void DetailLayoutHost::finishBottomMotion()
    {
        // 到达终点或被中断：恢复尺寸策略，再由瞬时路径落定精确终态；
        // 宿主已换方案、右侧面板已接管或绑定失效时，瞬时路径直接返回，由新状态负责布局。
        BottomMotionState* const state = MotionOf(m_bottomMotion); // state：动画状态。
        if (state == nullptr || !state->active)
        {
            return;
        }
        state->active = false;
        RestorePanePolicy(state);
        updateBottomExpanded(m_bottomExpanded, false);
    }
}
