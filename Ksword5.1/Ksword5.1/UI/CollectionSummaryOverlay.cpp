#include "CollectionSummaryOverlay.h"

// ============================================================
// CollectionSummaryOverlay.cpp
// 作用：
// - 把采集摘要行改成表格视口底部的覆盖层：摘要行与 ⓘ 图标都是表格视图
//   （QAbstractScrollArea）的直接子控件，与视口、悬浮滚动条、圆角补片同级；
// - 摘要行鼠标穿透，指针碰到摘要文字（或当前选中行滚到摘要下方）时淡出，
//   离开后淡入；ⓘ 图标常驻，悬停时现场拼出“完整摘要 + 页面诊断细节”提示；
// - 几何、视口身份、数据源绑定都在重排里统一核对：表格的 LayoutRequest（摘要文字变化）
//   与 Show 直接重排，保证本轮绘制就用新几何；其余来源合并到下一轮事件循环；
//   视口被替换（进程表 GPU 切换）后自动改挂过滤器并恢复叠放次序；
// - 落在 ⓘ 图标上的滚轮转给当前视口，与摘要行下方一样可以滚动表格。
// 约束：
// - 控制器是摘要行的子 QObject，无 Q_OBJECT，用对象名 + dynamic_cast 定位；
// - 摘要行与图标的底色在绘制时按所在窗口的数据面层级填充，不依赖祖先 QSS：
//   主窗口透明模式下 Dock 内全部 QFrame（含 QLabel）的 QSS 底色会被清成透明；
// - 只在摘要行进入/离开比对态时显式隐藏它；文字为空或空间不足时只把几何
//   收成零尺寸，保证 QLabel::setText 仍会向表格投递 LayoutRequest。
// - 几何计算、取色铺底、ⓘ 图形与提示文本等无状态部分在 CollectionSummaryOverlayLayout.cpp。
// ============================================================

#include "CollectionSummaryLine.h"
#include "CollectionSummaryOverlayLayout.h"
#include "ThemeBinding.h"
#include "UiAnimationGate.h"

#include <QAbstractItemModel>
#include <QAbstractItemView>
#include <QCoreApplication>
#include <QCursor>
#include <QDynamicPropertyChangeEvent>
#include <QElapsedTimer>
#include <QEvent>
#include <QGraphicsOpacityEffect>
#include <QHelpEvent>
#include <QHoverEvent>
#include <QItemSelectionModel>
#include <QLabel>
#include <QList>
#include <QMouseEvent>
#include <QPointF>
#include <QPointer>
#include <QRect>
#include <QScrollBar>
#include <QStyle>
#include <QTimer>
#include <QToolTip>
#include <QVariant>
#include <QWheelEvent>

#include <algorithm>
#include <cmath>
#include <utility>

namespace
{
    // 对象名与属性名只用于定位和 QSS 属性选择，不属于用户可见文本。
    constexpr char kControllerName[] = "ksword_collection_summary_overlay_controller"; // 控制器对象名，按名查找后再做类型核验。
    constexpr char kInfoIconName[] = "ksword_collection_summary_overlay_info";         // ⓘ 图标对象名，便于回归定位。
    constexpr char kOverlayProperty[] = "ksword_summary_overlay";                      // 全局 QSS 按此属性给摘要行留内边距。
    constexpr char kComparisonSourceProperty[] = "KSWORD_TABLE_INTERACTION_COMPARISON_SOURCE_ACTIVE"; // 表格进入快照比对时由交互层设置。
    constexpr qreal kOpacityEpsilon = 0.001; // 透明度比较容差。

    // overlay：无状态辅助函数与共用常量所在的命名空间别名。
    namespace overlay = ks::ui::summary_overlay;

    // ============================================================
    // SummaryOverlayController
    // 作用：一条摘要行的覆盖层控制器（摘要行的子 QObject）。
    // 调用方式：只由下方 ks::ui 公开函数创建与切换宿主。
    // ============================================================
    class SummaryOverlayController final : public QObject
    {
    public:
        // 构造：把摘要行改成鼠标穿透、无文本交互的覆盖层，并准备淡入淡出计时器。
        // 传入：line 为摘要行（非空），控制器成为它的子对象，随它一起销毁。
        explicit SummaryOverlayController(ks::ui::CollectionSummaryLine* line)
            : QObject(line)
            , m_line(line)
        {
            setObjectName(QString::fromLatin1(kControllerName));
            prepareLine(line);
            line->installEventFilter(this);

            // 精确定时器：只在淡入淡出期间运行，帧间隔按所在屏幕刷新率取。
            m_fadeTimer.setTimerType(Qt::PreciseTimer);
            m_fadeTimer.setSingleShot(false);
            connect(&m_fadeTimer, &QTimer::timeout, this, [this]()
            {
                advanceFade();
            });
            m_clock.start();

            // 设置页切换“界面动画”时立即落定当前淡变。
            ks::ui::ObserveUiAnimations(this);
        }

        // 析构：停表、解除绑定与过滤器，并延后删除挂在表格上的图标（摘要行本身由其父控件管理）。
        // 先移除表格过滤器再删图标，图标离开表格时的 ChildRemoved 不会回到正在析构的控制器。
        ~SummaryOverlayController() override
        {
            m_fadeTimer.stop();
            clearDataBindings();
            if (!m_view.isNull())
            {
                m_view->removeEventFilter(this);
            }
            if (!m_viewport.isNull())
            {
                m_viewport->removeEventFilter(this);
            }
            QLabel* const icon = m_icon.data(); // icon：可能已随表格先行销毁，QPointer 会置空。
            m_icon = nullptr;
            if (icon != nullptr)
            {
                // 表格正在析构时它会先直接删除图标，排队的延后删除随之作废。
                icon->deleteLater();
            }
        }

        // setHost 作用：把摘要行与图标挂到 view 上并立即排一次几何。
        // 调用方式：首次挂接与多表页面切换当前表格时调用；view 为空或与当前宿主相同时不做事。
        void setHost(QAbstractItemView* view)
        {
            ks::ui::CollectionSummaryLine* const line = m_line.data(); // line：受控的摘要行。
            if (view == nullptr || line == nullptr || view == m_view.data())
            {
                return;
            }

            // ---- 解除旧宿主，再把两个控件改挂到新表格（改父级会把控件临时隐藏，由重排恢复） ----
            unbindHost();
            m_view = view;
            if (line->parentWidget() != view)
            {
                line->setParent(view);
            }
            ensureIcon(view);
            view->installEventFilter(this);

            // ---- 新宿主从完全不透明、未被遮挡的状态开始，并恢复叠放次序 ----
            m_stackingDirty = true;
            resetFadeInstant();
            relayout();
        }

    protected:
        // eventFilter 作用：分派摘要行、图标、视口与表格的事件；除图标提示外一律不拦截。
        // 传入：watched 为被观察对象，watchedEvent 为事件。返回：是否吞掉事件。
        bool eventFilter(QObject* watched, QEvent* watchedEvent) override
        {
            if (watched == m_line.data())
            {
                // 摘要行：先铺底色，QLabel 随后照常绘制文字。
                if (watchedEvent->type() == QEvent::Paint)
                {
                    overlay::PaintOverlayBackdrop(m_line.data());
                }
                return false;
            }
            if (watched == m_icon.data())
            {
                return handleIconEvent(watchedEvent);
            }
            if (watched == m_viewport.data())
            {
                handleViewportEvent(watchedEvent);
                return false;
            }
            if (watched == m_view.data())
            {
                handleViewEvent(watchedEvent);
            }
            return false;
        }

        // event 作用：应用动画开关变化时立即落定当前淡变，其余交给 QObject。
        // 传入：ownEvent 为发给控制器自身的事件。返回：是否已处理。
        bool event(QEvent* ownEvent) override
        {
            if (ownEvent != nullptr && ownEvent->type() == ks::ui::UiAnimationsChangedEventType())
            {
                finishFade();
                return true;
            }
            return QObject::event(ownEvent);
        }

    private:
        // prepareLine 作用：摘要行改为鼠标穿透、不可选中、无缩进，并让全局 QSS 的内边距生效。
        // 传入：line 为摘要行。处理：属性选择器只在 polish 时匹配，改属性后重新 polish，
        //       再发 StyleChange 让 QFrame 按新内边距重算内容边距。
        void prepareLine(ks::ui::CollectionSummaryLine* line)
        {
            line->setTextInteractionFlags(Qt::NoTextInteraction);
            line->setFocusPolicy(Qt::NoFocus);
            line->setAttribute(Qt::WA_TransparentForMouseEvents, true);
            line->setIndent(0); // 有内边距时 QLabel 会自动追加半个 x 宽的缩进，显式清零让测量与绘制一致。
            line->setProperty(kOverlayProperty, true);
            if (QStyle* const style = line->style())
            {
                style->unpolish(line);
                style->polish(line);
            }
            QEvent styleChange(QEvent::StyleChange); // styleChange：与 Qt 重新套用样式表时发出的事件相同。
            QCoreApplication::sendEvent(line, &styleChange);
        }

        // ensureIcon 作用：首次挂接时创建 ⓘ 图标，切换宿主时把它改挂到新表格。
        // 传入：view 为新宿主。新建的图标先显式隐藏，是否显示由重排决定。
        void ensureIcon(QAbstractItemView* view)
        {
            if (!m_icon.isNull())
            {
                if (m_icon->parentWidget() != view)
                {
                    m_icon->setParent(view);
                }
                return;
            }

            // ---- 图标是表格的直接子控件，与摘要行同级：摘要行鼠标穿透，图标必须能收到提示事件 ----
            auto* icon = new QLabel(view); // icon：常驻的 ⓘ 图标，析构时由控制器删除。
            icon->setObjectName(QString::fromLatin1(kInfoIconName));
            icon->setAlignment(Qt::AlignCenter);
            icon->setFocusPolicy(Qt::NoFocus);
            icon->setAccessibleName(QStringLiteral("详细信息"));
            icon->resize(overlay::kIconBoxPx, overlay::kIconBoxPx);
            icon->installEventFilter(this);
            m_icon = icon;

            // ---- 主题绑定：换肤时重画图形，并让摘要行按新底色重绘 ----
            const QPointer<QLabel> iconGuard(icon);                                  // iconGuard：回调执行时核验图标仍存活。
            const QPointer<ks::ui::CollectionSummaryLine> lineGuard(m_line.data()); // lineGuard：同上，核验摘要行。
            ks::ui::BindWidgetTheme(icon, [iconGuard, lineGuard]()
            {
                overlay::RefreshOverlayInfoIcon(iconGuard.data());
                if (!lineGuard.isNull())
                {
                    lineGuard->update();
                }
            });
            overlay::RefreshOverlayInfoIcon(icon);
            icon->hide();
        }

        // unbindHost 作用：移除旧表格与旧视口上的过滤器，断开数据源连接。
        void unbindHost()
        {
            if (!m_view.isNull())
            {
                m_view->removeEventFilter(this);
            }
            if (!m_viewport.isNull())
            {
                m_viewport->removeEventFilter(this);
            }
            m_viewport = nullptr;
            clearDataBindings();
        }

        // bindViewport 作用：视口身份变化（GPU/光栅切换会删除旧视口）时改挂过滤器并恢复叠放次序。
        // 传入：view 为当前宿主。只置位悬停属性，从不清除，避免与悬浮滚动条的保存/恢复冲突。
        void bindViewport(QAbstractItemView* view)
        {
            QWidget* const viewport = view->viewport(); // viewport：宿主当前的实际视口。
            if (viewport == m_viewport.data())
            {
                if (viewport != nullptr && !viewport->testAttribute(Qt::WA_Hover))
                {
                    viewport->setAttribute(Qt::WA_Hover, true);
                }
                return;
            }
            if (!m_viewport.isNull())
            {
                m_viewport->removeEventFilter(this);
            }
            m_viewport = viewport;
            m_stackingDirty = true;
            m_pointerOverLine = false;
            if (viewport != nullptr)
            {
                viewport->setAttribute(Qt::WA_Hover, true);
                viewport->installEventFilter(this);
            }
        }

        // dataSourcesChanged 作用：选择模型或数据模型是否已被宿主替换（setModel 会新建选择模型）。
        // 返回：需要重新绑定时为 true。只做指针比较，可在视口每次绘制时调用。
        bool dataSourcesChanged() const
        {
            const QAbstractItemView* const view = m_view.data(); // view：当前宿主。
            if (view == nullptr)
            {
                return false;
            }
            return view->selectionModel() != m_selectionModel.data() || view->model() != m_model.data();
        }

        // bindDataSources 作用：绑定“当前行是否被覆盖”所需的信号，以及滚动时刷新覆盖窄带。
        // 传入：view 为当前宿主。四个来源都未变化时直接返回。
        void bindDataSources(QAbstractItemView* view)
        {
            QItemSelectionModel* const selection = view->selectionModel(); // selection：当前选择模型。
            QAbstractItemModel* const model = view->model();               // model：当前数据模型（可能是代理）。
            QScrollBar* const vertical = view->verticalScrollBar();        // vertical：纵向原生滚动条。
            QScrollBar* const horizontal = view->horizontalScrollBar();    // horizontal：横向原生滚动条。
            if (selection == m_selectionModel.data() && model == m_model.data()
                && vertical == m_verticalBar.data() && horizontal == m_horizontalBar.data())
            {
                return;
            }

            // ---- 来源有变化：全部断开后按新对象重新连接 ----
            clearDataBindings();
            m_selectionModel = selection;
            m_model = model;
            m_verticalBar = vertical;
            m_horizontalBar = horizontal;
            const auto coverage = [this]() // coverage：合并到下一轮事件循环的覆盖判定。
            {
                scheduleCoverageCheck();
            };
            if (selection != nullptr)
            {
                m_bindings.append(connect(selection, &QItemSelectionModel::currentChanged, this, coverage));
                m_bindings.append(connect(selection, &QItemSelectionModel::selectionChanged, this, coverage));
            }

            // ---- 行增删、排序、重置都会改变当前行的位置 ----
            if (model != nullptr)
            {
                m_bindings.append(connect(model, &QAbstractItemModel::layoutChanged, this, coverage));
                m_bindings.append(connect(model, &QAbstractItemModel::modelReset, this, coverage));
                m_bindings.append(connect(model, &QAbstractItemModel::rowsInserted, this, coverage));
                m_bindings.append(connect(model, &QAbstractItemModel::rowsRemoved, this, coverage));
                m_bindings.append(connect(model, &QAbstractItemModel::rowsMoved, this, coverage));
            }

            // ---- 滚动：刷新覆盖层下方窄带（防止滚动位图拷贝带走旧像素），纵向还要重判覆盖 ----
            if (vertical != nullptr)
            {
                m_bindings.append(connect(vertical, &QScrollBar::valueChanged, this, [this]()
                {
                    updateViewportBand();
                    scheduleCoverageCheck();
                }));
                m_bindings.append(connect(vertical, &QScrollBar::rangeChanged, this, coverage));
            }
            if (horizontal != nullptr)
            {
                m_bindings.append(connect(horizontal, &QScrollBar::valueChanged, this, [this]()
                {
                    updateViewportBand();
                }));
            }
        }

        // clearDataBindings 作用：断开本控制器建立的全部数据源连接并清空记录。
        void clearDataBindings()
        {
            for (const QMetaObject::Connection& connection : std::as_const(m_bindings)) // connection：逐条断开的连接。
            {
                disconnect(connection);
            }
            m_bindings.clear();
            m_selectionModel = nullptr;
            m_model = nullptr;
            m_verticalBar = nullptr;
            m_horizontalBar = nullptr;
        }

        // handleIconEvent 作用：图标的底色绘制、现场拼接提示、滚轮转发、设备像素比变化重画。
        // 传入：iconEvent 为发给图标的事件。返回：提示事件，或已被视口接受的滚轮事件返回 true。
        bool handleIconEvent(QEvent* iconEvent)
        {
            switch (iconEvent->type())
            {
            case QEvent::Paint:
                overlay::PaintOverlayBackdrop(m_icon.data());
                return false;
            case QEvent::ToolTip:
                return showComposedToolTip(static_cast<QHelpEvent*>(iconEvent));
            case QEvent::Wheel:
                return forwardWheelToViewport(static_cast<QWheelEvent*>(iconEvent));
            case QEvent::DevicePixelRatioChange:
                overlay::RefreshOverlayInfoIcon(m_icon.data());
                return false;
            default:
                return false;
            }
        }

        // showComposedToolTip 作用：悬停 ⓘ 时现场拼出“完整摘要 + 空行 + 页面诊断细节”并显示。
        // 传入：help 为提示事件。每次悬停都读取摘要行当前文字与 toolTip，无需跟踪文字变化。
        // 返回：始终返回 true（事件由本函数处理）。
        bool showComposedToolTip(QHelpEvent* help)
        {
            QLabel* const icon = m_icon.data();                                         // icon：提示锚点。
            const QString richText = overlay::ComposeOverlayToolTip(m_line.data()); // richText：已转义的提示段落。
            if (richText.isEmpty() || icon == nullptr)
            {
                QToolTip::hideText();
                help->ignore();
                return true;
            }
            QToolTip::showText(help->globalPos(), richText, icon, icon->rect());
            return true;
        }

        // forwardWheelToViewport 作用：把落在 ⓘ 图标上的滚轮转给当前视口，表现与滚在摘要行
        //       （鼠标穿透）下方相同。图标是表格的直接子控件，原事件冒泡到表格时 Qt 不会滚动它。
        // 传入：wheel 为发给图标的滚轮事件。处理：只把位置换算到视口坐标，其余参数原样复制后同步发送；
        //       视口未接受（已滚到边界）时原事件保持未接受，照常向祖先传播。
        // 返回：视口接受时为 true（原事件到此为止），否则为 false。
        bool forwardWheelToViewport(QWheelEvent* wheel)
        {
            QWidget* const viewport = m_viewport.data(); // viewport：滚轮的实际接收者。
            if (viewport == nullptr)
            {
                return false;
            }
            const QPointF globalPos = wheel->globalPosition();         // globalPos：指针的屏幕坐标。
            const QPointF viewportPos = viewport->mapFromGlobal(globalPos); // viewportPos：视口坐标下的指针位置。
            // forwarded：同参数副本，只换接收者坐标；程序发出的滚轮事件不会再向父控件传播。
            QWheelEvent forwarded(
                viewportPos,
                globalPos,
                wheel->pixelDelta(),
                wheel->angleDelta(),
                wheel->buttons(),
                wheel->modifiers(),
                wheel->phase(),
                wheel->inverted(),
                wheel->source(),
                wheel->pointingDevice());
            forwarded.setTimestamp(wheel->timestamp());
            forwarded.setAccepted(false);
            QCoreApplication::sendEvent(viewport, &forwarded);
            wheel->setAccepted(forwarded.isAccepted());
            return forwarded.isAccepted();
        }

        // handleViewportEvent 作用：视口悬停判定指针是否碰到摘要行；视口移动/缩放时重排；
        //       绘制时只核对数据源身份（指针比较），变化才排重排。
        // 传入：viewportEvent 为发给当前视口的事件。
        void handleViewportEvent(QEvent* viewportEvent)
        {
            switch (viewportEvent->type())
            {
            case QEvent::HoverEnter:
            case QEvent::HoverMove:
                if (!m_view.isNull() && !m_viewport.isNull())
                {
                    const auto* hover = static_cast<QHoverEvent*>(viewportEvent); // hover：视口坐标下的悬停位置。
                    updatePointer(m_viewport->mapTo(m_view.data(), hover->position().toPoint()));
                }
                break;
            case QEvent::MouseMove:
                if (!m_view.isNull() && !m_viewport.isNull())
                {
                    const auto* mouse = static_cast<QMouseEvent*>(viewportEvent); // mouse：视口坐标下的指针位置。
                    updatePointer(m_viewport->mapTo(m_view.data(), mouse->position().toPoint()));
                }
                break;
            case QEvent::HoverLeave:
            case QEvent::Leave:
                // 指针移到 ⓘ 图标或离开表格：摘要恢复显示（当前行仍被覆盖时保持淡出）。
                if (m_pointerOverLine)
                {
                    m_pointerOverLine = false;
                    updateFadeTarget();
                }
                break;
            case QEvent::Move:
            case QEvent::Resize:
                scheduleRelayout();
                break;
            case QEvent::Paint:
                if (dataSourcesChanged())
                {
                    scheduleRelayout();
                }
                break;
            default:
                break;
            }
        }

        // handleViewEvent 作用：宿主尺寸、样式、字体、子控件或比对状态变化时重排；隐藏时落定淡变。
        // 传入：viewEvent 为发给宿主表格的事件。
        void handleViewEvent(QEvent* viewEvent)
        {
            switch (viewEvent->type())
            {
            case QEvent::ChildAdded:
            case QEvent::ChildRemoved:
                // 新视口、悬浮条、比对视图等加入后会压在覆盖层之上，重排时恢复叠放次序。
                m_stackingDirty = true;
                scheduleRelayout();
                break;
            case QEvent::LayoutRequest:
            case QEvent::Show:
                // 摘要文字变化时 QLabel::setText 会向父控件（即表格）投递 LayoutRequest，Qt 已合并它，
                // 且由事件循环派发；Show 在表格的子控件全部显示之后才发出。两者都直接重排：
                // 排到下一轮会落在已排队的低优先级重绘之后，先画出一帧“新文字 + 旧几何”。
                // 重排只改几何、显隐与叠放，不重挂、不删除子控件。
                relayout();
                break;
            case QEvent::Resize:
            case QEvent::StyleChange:
            case QEvent::FontChange:
            case QEvent::LayoutDirectionChange:
                // 过滤器先于表格自身处理收到这些事件，视口几何还没更新，合并到下一轮再排；
                // 视口随后的 Move/Resize 同样走合并重排。
                scheduleRelayout();
                break;
            case QEvent::Hide:
                resetFadeInstant();
                break;
            case QEvent::DynamicPropertyChange:
                if (static_cast<QDynamicPropertyChangeEvent*>(viewEvent)->propertyName() == kComparisonSourceProperty)
                {
                    m_stackingDirty = true;
                    scheduleRelayout();
                }
                break;
            default:
                break;
            }
        }

        // scheduleRelayout 作用：把重排合并到下一轮事件循环，避免在原生事件栈或尚未更新的视口几何上同步改几何。
        // 调用方式：表格 Resize/样式/字体/子控件/比对状态变化、视口 Move/Resize 与数据源替换时调用。
        void scheduleRelayout()
        {
            if (m_relayoutPending)
            {
                return;
            }
            m_relayoutPending = true;
            // 以控制器为上下文：控制器随摘要行销毁时排队回调自动取消。
            QTimer::singleShot(0, this, [this]()
            {
                m_relayoutPending = false;
                relayout();
            });
        }

        // scheduleCoverageCheck 作用：把“当前行是否压在摘要下方”的判定合并到下一轮事件循环。
        void scheduleCoverageCheck()
        {
            if (m_coveragePending)
            {
                return;
            }
            m_coveragePending = true;
            QTimer::singleShot(0, this, [this]()
            {
                m_coveragePending = false;
                updateCoverage();
            });
        }

        // relayout 作用：核对视口与数据源身份，计算并应用几何，恢复叠放次序，再重判淡出条件。
        // 调用方式：setHost 与表格 LayoutRequest/Show 同步调用，其余经 scheduleRelayout 合并调用。
        // 显隐/叠放可能触发页面回调甚至切换宿主：每次控件操作后同时核验自身存活与宿主仍是本次的 view，
        //       宿主已切换时直接返回（切换路径已按新宿主同步重排过）。
        void relayout()
        {
            QAbstractItemView* const view = m_view.data();                  // view：当前宿主。
            ks::ui::CollectionSummaryLine* const line = m_line.data();     // line：摘要行。
            if (view == nullptr || line == nullptr)
            {
                return;
            }
            bindViewport(view);
            bindDataSources(view);
            const QPointer<SummaryOverlayController> alive(this); // alive：显隐/叠放可能触发页面回调，之后核验自身仍存活。

            // ---- 比对态：覆盖层描述的是实时数据，整体隐藏，退出比对后重新显示 ----
            if (view->property(kComparisonSourceProperty).toBool())
            {
                resetFadeInstant();
                if (!line->isHidden())
                {
                    line->hide();
                }
                if (alive.isNull() || m_icon.isNull() || m_view.data() != view)
                {
                    return;
                }
                if (!m_icon->isHidden())
                {
                    m_icon->hide();
                }
                return;
            }

            // ---- 改父级或比对态会把摘要行隐藏；保持“未隐藏”才能让 setText 继续通知表格 ----
            if (line->isHidden())
            {
                line->show();
                if (alive.isNull() || m_line.isNull() || m_view.data() != view)
                {
                    return;
                }
            }
            // plan：本次几何（摘要行宽度按自然宽度与可用宽度取小，折行后过高时只留图标）。
            const overlay::OverlayPlan plan = overlay::ComputeOverlayPlan(view, m_viewport.data(), line);
            applyPlan(plan, view);
            if (alive.isNull() || m_line.isNull() || m_view.data() != view)
            {
                return;
            }

            // ---- 几何变化后重判：指针是否仍在摘要上、当前行是否被压住 ----
            refreshPointerFromCursor();
            updateCoverage();
        }

        // applyPlan 作用：只在几何或显隐变化时写入，叠放次序变脏时把两者抬到最上层。
        // 传入：plan 为本次几何；view 为计算 plan 时的宿主。显隐调用后核验自身存活且宿主未切换，
        //       否则放弃剩余步骤，不把旧宿主的计划用到新宿主上。
        void applyPlan(const overlay::OverlayPlan& plan, const QAbstractItemView* view)
        {
            const QPointer<SummaryOverlayController> alive(this); // alive：控件操作后的自身存活核验。
            ks::ui::CollectionSummaryLine* const line = m_line.data(); // line：摘要行。
            if (line == nullptr)
            {
                return;
            }
            if (line->geometry() != plan.lineRect)
            {
                line->setGeometry(plan.lineRect);
            }

            // ---- 图标：按计划显示或隐藏 ----
            QLabel* const icon = m_icon.data(); // icon：ⓘ 图标。
            if (icon != nullptr)
            {
                if (plan.iconVisible)
                {
                    if (icon->geometry() != plan.iconRect)
                    {
                        icon->setGeometry(plan.iconRect);
                    }
                    if (icon->isHidden())
                    {
                        icon->show();
                    }
                }
                else if (!icon->isHidden())
                {
                    icon->hide();
                }
            }
            if (alive.isNull() || m_line.isNull() || m_view.data() != view)
            {
                return;
            }

            // ---- 叠放：视口替换、悬浮条或比对视图加入后，覆盖层回到最上层（图标在摘要之上） ----
            if (m_stackingDirty)
            {
                m_stackingDirty = false;
                m_line->raise();
                if (!alive.isNull() && !m_icon.isNull() && m_view.data() == view)
                {
                    m_icon->raise();
                }
            }
        }

        // pointerHitsLine 作用：表格坐标下的点是否落在摘要行（外扩 4px）之内。
        bool pointerHitsLine(const QPoint& point) const
        {
            const ks::ui::CollectionSummaryLine* const line = m_line.data(); // line：摘要行。
            if (line == nullptr || !line->isVisible() || line->geometry().isEmpty())
            {
                return false;
            }
            const int slack = overlay::kHoverSlackPx; // slack：判定区外扩距离。
            return line->geometry().adjusted(-slack, -slack, slack, slack).contains(point);
        }

        // updatePointer 作用：按新的指针位置更新“指针在摘要上”状态，变化时重算淡出目标。
        void updatePointer(const QPoint& point)
        {
            const bool over = pointerHitsLine(point); // over：指针是否碰到摘要。
            if (over != m_pointerOverLine)
            {
                m_pointerOverLine = over;
                updateFadeTarget();
            }
        }

        // refreshPointerFromCursor 作用：几何变化而指针未动时，用当前光标位置重判一次。
        void refreshPointerFromCursor()
        {
            const QWidget* const viewport = m_viewport.data(); // viewport：当前视口。
            const QAbstractItemView* const view = m_view.data(); // view：当前宿主。
            if (viewport == nullptr || view == nullptr || !viewport->underMouse())
            {
                m_pointerOverLine = false;
                return;
            }
            m_pointerOverLine = pointerHitsLine(view->mapFromGlobal(QCursor::pos()));
        }

        // updateCoverage 作用：当前行（且处于选中状态）压在摘要行下方时让摘要淡出，避免挡住键盘选中的行。
        void updateCoverage()
        {
            bool covered = false; // covered：本次判定结果。
            const QAbstractItemView* const view = m_view.data();                 // view：当前宿主。
            const ks::ui::CollectionSummaryLine* const line = m_line.data();     // line：摘要行。
            const QItemSelectionModel* const selection = m_selectionModel.data(); // selection：当前选择模型。
            if (view != nullptr && line != nullptr && selection != nullptr
                && line->isVisible() && !line->geometry().isEmpty())
            {
                const QModelIndex current = view->currentIndex(); // current：当前索引。
                if (current.isValid() && selection->isSelected(current))
                {
                    covered = overlay::CurrentRowBand(view, m_viewport.data(), current).intersects(line->geometry());
                }
            }
            m_currentRowCovered = covered;
            updateFadeTarget();
        }

        // updateFadeTarget 作用：指针在摘要上或当前行被压住时淡出，否则淡入。
        void updateFadeTarget()
        {
            const bool conceal = m_pointerOverLine || m_currentRowCovered; // conceal：是否需要让出视线。
            startFade(conceal ? 0.0 : 1.0);
        }

        // startFade 作用：开始向 target 淡变；动画关闭、摘要不可见或零尺寸时直接落定。
        // 传入：target 为目标透明度（0 或 1）。时长按剩余距离缩放，反向时从当前值出发。
        void startFade(const qreal target)
        {
            if (m_fadeTimer.isActive() && std::abs(m_fadeTarget - target) < kOpacityEpsilon)
            {
                return;
            }
            m_fadeTarget = target;
            if (!m_fadeTimer.isActive() && std::abs(m_opacity - target) < kOpacityEpsilon)
            {
                return;
            }
            const ks::ui::CollectionSummaryLine* const line = m_line.data(); // line：摘要行。
            if (line == nullptr || !line->isVisible() || line->geometry().isEmpty()
                || !ks::ui::ShouldAnimateUiTransitions())
            {
                m_fadeTimer.stop();
                applyOpacity(target);
                return;
            }

            // ---- 按经过时间插值：记录起点值、起点时刻与本次时长 ----
            m_fadeFrom = m_opacity;
            m_fadeStartMs = m_clock.elapsed();
            m_fadeDurationMs = std::max(1, static_cast<int>(std::lround(
                static_cast<qreal>(overlay::kFadeDurationMs) * std::abs(target - m_opacity))));
            m_fadeTimer.start(overlay::OverlayFrameIntervalMs(line));
        }

        // advanceFade 作用：定时器每帧推进一次；到达终点或摘要不可见时落定并停表。
        void advanceFade()
        {
            const ks::ui::CollectionSummaryLine* const line = m_line.data(); // line：摘要行。
            if (line == nullptr || !line->isVisible())
            {
                finishFade();
                return;
            }
            const qint64 elapsedMs = m_clock.elapsed() - m_fadeStartMs; // elapsedMs：本次淡变已经过的毫秒数。
            const qreal progress = std::clamp(
                static_cast<qreal>(elapsedMs) / static_cast<qreal>(m_fadeDurationMs), 0.0, 1.0); // progress：时间进度。
            if (progress >= 1.0)
            {
                finishFade();
                return;
            }
            applyOpacity(m_fadeFrom + (m_fadeTarget - m_fadeFrom) * overlay::EaseOutCubic(progress));
            if (m_line.isNull())
            {
                return;
            }

            // 跨屏后按新屏幕刷新率调整帧间隔。
            const int interval = overlay::OverlayFrameIntervalMs(m_line.data()); // interval：本帧求得的帧间隔。
            if (m_fadeTimer.interval() != interval)
            {
                m_fadeTimer.setInterval(interval);
            }
        }

        // finishFade 作用：停表并把透明度落在当前目标值。
        void finishFade()
        {
            m_fadeTimer.stop();
            applyOpacity(m_fadeTarget);
        }

        // resetFadeInstant 作用：清除指针/覆盖状态并立即恢复完全不透明（换宿主、隐藏、比对态）。
        void resetFadeInstant()
        {
            m_pointerOverLine = false;
            m_currentRowCovered = false;
            m_fadeTarget = 1.0;
            finishFade();
        }

        // applyOpacity 作用：把透明度写到摘要行的透明度效果上，并刷新它下方的视口窄带。
        // 传入：value 为 0..1。首次需要淡出时才创建效果；页面若已设置其它效果则不替换。
        void applyOpacity(const qreal value)
        {
            m_opacity = value;
            ks::ui::CollectionSummaryLine* const line = m_line.data(); // line：摘要行。
            if (line == nullptr)
            {
                return;
            }
            QGraphicsOpacityEffect* effect = m_effect.data(); // effect：本控制器创建的透明度效果。
            if (effect == nullptr || line->graphicsEffect() != effect)
            {
                if (std::abs(value - 1.0) < kOpacityEpsilon || line->graphicsEffect() != nullptr)
                {
                    return;
                }
                effect = new QGraphicsOpacityEffect(line);
                line->setGraphicsEffect(effect); // 效果归摘要行所有，随它一起销毁。
                m_effect = effect;
            }
            if (std::abs(effect->opacity() - value) >= kOpacityEpsilon)
            {
                effect->setOpacity(value);
                updateViewportBand();
            }
        }

        // updateViewportBand 作用：只失效覆盖层正下方的视口窄带，恢复被半透明绘制覆盖的像素。
        // 不同步重绘、不在绘制中调用，多次变化由 Qt 在下一帧合并。
        void updateViewportBand()
        {
            const QAbstractItemView* const view = m_view.data(); // view：当前宿主。
            QWidget* const viewport = m_viewport.data();         // viewport：当前视口。
            if (view == nullptr || viewport == nullptr || !viewport->isVisible())
            {
                return;
            }
            QRect dirty; // dirty：表格坐标下的覆盖区域。
            if (!m_line.isNull() && !m_line->geometry().isEmpty())
            {
                dirty = m_line->geometry();
            }
            if (!m_icon.isNull() && m_icon->isVisible())
            {
                dirty = dirty.united(m_icon->geometry());
            }
            const QPoint origin = viewport->mapTo(view, QPoint(0, 0)); // origin：视口在表格内的偏移。
            dirty = dirty.translated(-origin).intersected(viewport->rect());
            if (!dirty.isEmpty())
            {
                viewport->update(dirty);
            }
        }

        QPointer<ks::ui::CollectionSummaryLine> m_line;   // m_line：受控摘要行（控制器的父对象）。
        QPointer<QLabel> m_icon;                          // m_icon：ⓘ 图标，挂在当前宿主上。
        QPointer<QAbstractItemView> m_view;               // m_view：当前宿主表格/树。
        QPointer<QWidget> m_viewport;                     // m_viewport：已挂过滤器的当前视口。
        QPointer<QItemSelectionModel> m_selectionModel;   // m_selectionModel：已连接的选择模型。
        QPointer<QAbstractItemModel> m_model;             // m_model：已连接的数据模型。
        QPointer<QScrollBar> m_verticalBar;               // m_verticalBar：已连接的纵向滚动条。
        QPointer<QScrollBar> m_horizontalBar;             // m_horizontalBar：已连接的横向滚动条。
        QPointer<QGraphicsOpacityEffect> m_effect;        // m_effect：摘要行上的透明度效果（首次淡出时创建）。
        QList<QMetaObject::Connection> m_bindings;        // m_bindings：数据源连接，换来源或换宿主时整体断开。
        QTimer m_fadeTimer;                               // m_fadeTimer：淡变帧定时器，仅淡变期间运行。
        QElapsedTimer m_clock;                            // m_clock：淡变的经过时间时钟。
        qint64 m_fadeStartMs = 0;                         // m_fadeStartMs：本次淡变起点时刻。
        int m_fadeDurationMs = overlay::kFadeDurationMs;  // m_fadeDurationMs：本次淡变时长。
        qreal m_opacity = 1.0;                            // m_opacity：当前透明度。
        qreal m_fadeFrom = 1.0;                           // m_fadeFrom：本次淡变起点透明度。
        qreal m_fadeTarget = 1.0;                         // m_fadeTarget：本次淡变目标透明度。
        bool m_pointerOverLine = false;                   // m_pointerOverLine：指针是否碰到摘要行。
        bool m_currentRowCovered = false;                 // m_currentRowCovered：选中的当前行是否压在摘要下方。
        bool m_stackingDirty = true;                      // m_stackingDirty：下次重排是否需要恢复叠放次序。
        bool m_relayoutPending = false;                   // m_relayoutPending：重排是否已排队。
        bool m_coveragePending = false;                   // m_coveragePending：覆盖判定是否已排队。
    };

    // ControllerFor 作用：按对象名找到摘要行的直接子控制器并核验类型。
    // 传入：line 为摘要行。返回：未挂接时为空。
    SummaryOverlayController* ControllerFor(const ks::ui::CollectionSummaryLine* line)
    {
        if (line == nullptr)
        {
            return nullptr;
        }
        return dynamic_cast<SummaryOverlayController*>(line->findChild<QObject*>(
            QString::fromLatin1(kControllerName), Qt::FindDirectChildrenOnly));
    }
}

namespace ks::ui
{
    // AttachCollectionSummaryOverlay 作用：把 line 改为 view 底部的覆盖层并加 ⓘ 图标（完整说明见头文件）。
    // 调用方式：页面创建摘要行后调用一次。传入：摘要行、它描述的主表格。无返回值。
    void AttachCollectionSummaryOverlay(CollectionSummaryLine* line, QAbstractItemView* view)
    {
        // 重复挂接与切换宿主走同一条路径：已挂在 view 上时什么都不做。
        SetCollectionSummaryOverlayHost(line, view);
    }

    // SetCollectionSummaryOverlayHost 作用：把覆盖层移到新表格上；尚未挂接时等同首次挂接。
    // 调用方式：多表页面切换当前表格时调用。传入：摘要行、新宿主（任一为空时不做事）。无返回值。
    void SetCollectionSummaryOverlayHost(CollectionSummaryLine* line, QAbstractItemView* view)
    {
        if (line == nullptr || view == nullptr)
        {
            return;
        }
        // 尚未挂接时先创建控制器（等同首次挂接），再切到新宿主。
        SummaryOverlayController* controller = ControllerFor(line); // controller：该摘要行唯一的覆盖层控制器。
        if (controller == nullptr)
        {
            controller = new SummaryOverlayController(line);
        }
        controller->setHost(view);
    }
}
