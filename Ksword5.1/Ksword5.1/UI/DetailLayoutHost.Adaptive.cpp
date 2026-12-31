#include "DetailLayoutHost.h"

// ============================================================
// DetailLayoutHost.Adaptive.cpp
// 作用：列表页“自适应详情”——“下方折叠”方案里的右侧子状态（不是新的详情方案）。
// - 判断：页面所在顶层窗口是无边框主窗口、未最大化/最小化（以原生 IsZoomed/IsIconic 为准）、
//   所在屏幕工作区放得下主窗口右缘外侧的面板、用户没有关闭面板；
// - 观察：页面显隐、主窗口移动/缩放（面板几何实时跟随，停止约 180ms 后再判断布局）、
//   窗口状态、屏幕切换与工作区变化；
// - 持久化：默认 QSettings 的 DetailLayout/<页面键>/sidePanelClosed、sidePanelCollapsed，
//   登记时读取（首帧前），只在用户操作且值变化时写回，救援实例不写，退出时不写；
// - 面板关闭后，箭头栏右端出现“在右侧显示详情”按钮；
// - 键盘：快捷键 detail.toggle（默认 Ctrl+I）展开或收起详情，detail.focus（默认 Ctrl+Shift+I）在列表与详情之间
//   移动焦点，都可在快捷键管理中改绑，动作实现在 DetailLayoutHost.Keyboard.cpp。面板与把手是独立顶层窗口，
//   Tab 链与无鼠标模式都进不去，所以两个快捷键各挂两处：表格与详情所在的分隔器（主窗口活动时），
//   以及面板窗口本身（面板成为活动窗口时）。
// 约束：
// - 页面隐藏时只滑回面板窗口，布局保持右侧子状态，页面再次出现时不闪出下方箭头栏；
// - 本文件不被首帧夹具编译；Binding.cpp 只调用 sidePresentationWanted / syncSidePresentation，
//   夹具为二者提供“未启用”桩函数。
// ============================================================

#include "DetailSidePanel.h"
#include "FlatButtonTheme.h"
#include "ShortcutRegistry.h"
#include "ThemeAccentIcon.h"
#include "../Internationalization/LanguageManager.h"

#include <QAbstractItemView>
#include <QApplication>
#include <QBoxLayout>
#include <QEvent>
#include <QIcon>
#include <QKeySequence>
#include <QMainWindow>
#include <QRect>
#include <QScreen>
#include <QSettings>
#include <QShortcut>
#include <QSize>
#include <QSplitter>
#include <QTimer>
#include <QToolButton>
#include <QVariant>
#include <QWindow>

#include <functional>

// Windows.h 放在 Qt 头之后：只用于读取主窗口真实的最大化/最小化状态（工程与夹具都定义了 NOMINMAX）。
#include <Windows.h>

namespace
{
    constexpr int kAdaptiveSettleMs = 180;   // kAdaptiveSettleMs：主窗口移动/缩放停止后再判断布局的等待时间。
    constexpr int kReopenButtonWidth = 28;   // kReopenButtonWidth：箭头栏右端按钮宽度（与紧凑图标按钮同宽）。
    constexpr int kToggleBarHeight = 18;     // kToggleBarHeight：与 initializeHostUi 创建的箭头栏固定高度一致。
    constexpr int kReopenIconSize = 14;      // kReopenIconSize：箭头栏只有 18px 高，图标取 14px。

    // 设置键模板：%1 为页面键；整串含“/”，不属于界面文本。
    const char* const kClosedKeyPattern = "DetailLayout/%1/sidePanelClosed";       // 用户关闭右侧面板。
    const char* const kCollapsedKeyPattern = "DetailLayout/%1/sidePanelCollapsed"; // 用户收起为把手。

    // 快捷键登记：稳定 ID、作用域与默认绑定与 InstallCommonShortcutCatalog 里的目录项一致（不一致时登记会被拒绝）。
    // 作用域取宿主页面的真实作用域：目前只有进程列表启用自适应面板，快捷键与“结束选中进程”在同一处生效，
    // 登记为 process 才能让快捷键管理检查两者冲突；其它页面启用自适应面板时需按页面另行登记。
    const char* const kDetailToggleShortcutId = "detail.toggle";      // kDetailToggleShortcutId：“展开或收起当前行详情”动作 ID。
    const char* const kDetailFocusShortcutId = "detail.focus";        // kDetailFocusShortcutId：“在列表与详情之间切换焦点”动作 ID。
    const char* const kDetailShortcutContext = "process";             // kDetailShortcutContext：两个快捷键的作用域（快捷键管理显示为“进程列表”）。

    // RegisterDetailShortcut 作用：设置快捷键的生效范围并登记到快捷键登记表（登记后按用户保存的绑定改键）。
    // 入参 shortcut：已按默认绑定创建的快捷键；context：Qt 生效范围；commandId：动作 ID；title：动作标题（已有词条原文）。
    // 返回：同一个快捷键。关闭自动重复：按住不放只触发一次。
    QShortcut* RegisterDetailShortcut(QShortcut* shortcut, const Qt::ShortcutContext context, const char* commandId, const QString& title)
    {
        shortcut->setContext(context);
        shortcut->setAutoRepeat(false);
        ks::ui::ShortcutRegistry::instance().bindShortcut(
            QString::fromLatin1(commandId),
            title,
            QString::fromLatin1(kDetailShortcutContext),
            shortcut);
        return shortcut;
    }

    // CreateDetailToggleShortcut 作用：在 parent 上创建“展开或收起当前行详情”快捷键（默认 Ctrl+I）并登记。
    // 入参 parent：快捷键父对象（分隔器或面板窗口）；context：Qt 生效范围。返回：新快捷键（父对象负责释放）。
    // 调用方式：分隔器与面板各建一个，登记为同一动作的两个目标，改绑时一起更新。
    QShortcut* CreateDetailToggleShortcut(QWidget* parent, const Qt::ShortcutContext context)
    {
        auto* const shortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::Key_I), parent); // shortcut：默认绑定 Ctrl+I。
        shortcut->setObjectName(QStringLiteral("ks_detail_toggle_shortcut"));
        return RegisterDetailShortcut(shortcut, context, kDetailToggleShortcutId, QStringLiteral("展开或收起当前行详情"));
    }

    // CreateDetailFocusShortcut 作用：在 parent 上创建“在列表与详情之间切换焦点”快捷键（默认 Ctrl+Shift+I）并登记。
    // 入参 parent：快捷键父对象（分隔器或面板窗口）；context：Qt 生效范围。返回：新快捷键（父对象负责释放）。
    // 调用方式：与展开/收起快捷键成对创建；面板只在这个动作里被激活。
    QShortcut* CreateDetailFocusShortcut(QWidget* parent, const Qt::ShortcutContext context)
    {
        auto* const shortcut = new QShortcut(QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_I), parent); // shortcut：默认绑定 Ctrl+Shift+I。
        shortcut->setObjectName(QStringLiteral("ks_detail_focus_shortcut"));
        return RegisterDetailShortcut(shortcut, context, kDetailFocusShortcutId, QStringLiteral("在列表与详情之间切换焦点"));
    }

    // AdaptiveSideObserver：宿主的子对象（不使用 Q_OBJECT）。
    // - 作为事件过滤器观察页面与顶层窗口，事件交给宿主的 handleAdaptiveEvent；
    // - 持有右侧面板、箭头栏按钮与屏幕连接；宿主销毁时随之销毁并移除面板窗口。
    class AdaptiveSideObserver final : public QObject
    {
    public:
        // 构造函数作用：创建防抖定时器。入参 host：宿主（QObject 父对象）。
        explicit AdaptiveSideObserver(QObject* host)
            : QObject(host)
        {
            setObjectName(QStringLiteral("ks_detail_adaptive_observer"));
            settleTimer = new QTimer(this);
            settleTimer->setSingleShot(true);
            settleTimer->setInterval(kAdaptiveSettleMs);
        }

        // 析构函数作用：不再回调宿主（宿主此时已在析构），移除过滤器、面板窗口与箭头栏按钮。
        ~AdaptiveSideObserver() override
        {
            handler = nullptr;
            if (settleTimer != nullptr)
            {
                settleTimer->stop();
            }
            if (!owner.isNull())
            {
                owner->removeEventFilter(this);
            }
            if (!window.isNull())
            {
                window->removeEventFilter(this);
            }
            if (!panel.isNull())
            {
                panel->hideNow();
                panel->deleteLater();
            }
            if (!reopenButton.isNull())
            {
                reopenButton->deleteLater();
            }
            if (!reopenBalance.isNull())
            {
                reopenBalance->deleteLater();
            }
            // 两个快捷键挂在页面分隔器上：宿主没了就不再响应，随本对象一起移除。
            if (!toggleShortcut.isNull())
            {
                toggleShortcut->deleteLater();
            }
            if (!focusShortcut.isNull())
            {
                focusShortcut->deleteLater();
            }
        }

        std::function<void(QObject*, QEvent*)> handler; // handler：事件回调（捕获宿主弱指针）。
        QTimer* settleTimer = nullptr;                   // settleTimer：移动/缩放防抖定时器（子对象）。
        QPointer<QWidget> owner;                         // owner：已安装过滤器的页面。
        QPointer<QWidget> window;                        // window：已安装过滤器的顶层窗口（与页面不同时才安装）。
        QPointer<QWindow> nativeWindow;                  // nativeWindow：已连接 screenChanged 的原生窗口。
        QPointer<QScreen> screen;                        // screen：已连接 availableGeometryChanged 的屏幕。
        QMetaObject::Connection nativeScreenConnection;  // nativeScreenConnection：原生窗口换屏连接。
        QMetaObject::Connection screenGeometryConnection; // screenGeometryConnection：屏幕工作区变化连接。
        QPointer<ks::ui::DetailSidePanel> panel;         // panel：右侧面板窗口（主窗口的子窗口，由本对象删除）。
        QPointer<QToolButton> reopenButton;              // reopenButton：箭头栏右端“在右侧显示详情”按钮。
        QPointer<QWidget> reopenBalance;                 // reopenBalance：箭头栏左端等宽占位，让中间箭头保持居中。
        QPointer<QShortcut> toggleShortcut;              // toggleShortcut：“展开或收起当前行详情”快捷键（父对象为页面分隔器）。
        QPointer<QShortcut> focusShortcut;               // focusShortcut：“在列表与详情之间切换焦点”快捷键（父对象为页面分隔器）。
        bool refreshQueued = false;                      // refreshQueued：是否已排队一次重新判断。
        bool panelSyncQueued = false;                    // panelSyncQueued：是否已排队一次面板窗口同步。

    protected:
        // eventFilter 作用：把被观察对象的显隐、父级、移动、缩放、窗口状态与像素比事件转给宿主；从不拦截事件。
        // 主窗口的绘制、悬停、鼠标移动、定时器等高频事件在这里直接放行，不复制回调、不进入宿主。
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (event == nullptr || !handler)
            {
                return false;
            }
            switch (event->type())
            {
            case QEvent::Show:
            case QEvent::Hide:
            case QEvent::ParentChange:
            case QEvent::Move:
            case QEvent::Resize:
            case QEvent::WindowStateChange:
            case QEvent::DevicePixelRatioChange:
                break;
            default:
                return false;
            }
            // 先复制回调：回调里宿主可能销毁本对象，调用后不再访问成员（只有上面几类低频事件才走到这里）。
            const std::function<void(QObject*, QEvent*)> callback = handler; // callback：本次回调副本。
            callback(watched, event);
            return false;
        }
    };

    // SideReopenButton：箭头栏右端的“在右侧显示详情”纯图标按钮；语言切换时刷新提示。
    class SideReopenButton final : public QToolButton
    {
    public:
        // 构造函数作用：设置紧凑尺寸、共享主题、单色主题图标与提示。入参 parent：箭头栏。
        explicit SideReopenButton(QWidget* parent)
            : QToolButton(parent)
        {
            setObjectName(QStringLiteral("ks_detail_side_reopen"));
            setAutoRaise(true);
            // 只接受 Tab 键焦点：创建后焦点顺序排在表格之后，Tab 离开表格或无鼠标模式导航即可到达，按空格打开右侧面板；
            // 鼠标点击不抢走表格焦点。焦点提示交给共享平铺按钮主题（只在键盘焦点时显示），这里不禁用焦点。
            setFocusPolicy(Qt::TabFocus);
            // 箭头栏固定 18px 高：宽度取紧凑图标按钮宽度，高度跟随箭头栏，图标 14px。
            setFixedSize(kReopenButtonWidth, kToggleBarHeight);
            ks::ui::ApplyFlatButtonTheme(this, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Flat);
            ks::ui::SetThemeButtonIcon(this, QIcon(QStringLiteral(":/Icon/detail_side_reopen.svg")));
            setIconSize(QSize(kReopenIconSize, kReopenIconSize));
            retranslate();
        }

    protected:
        // changeEvent 作用：语言切换时刷新提示与可访问名称。
        void changeEvent(QEvent* event) override
        {
            QToolButton::changeEvent(event);
            if (event != nullptr && event->type() == QEvent::LanguageChange)
            {
                retranslate();
            }
        }

    private:
        // retranslate 作用：写入“在右侧显示详情”提示（新增词条）。
        void retranslate()
        {
            const QString tip = ks::i18n::text(
                QStringLiteral("detail.layout.side.reopen.tooltip"),
                QStringLiteral("在右侧显示详情")); // tip：按钮提示。
            setToolTip(tip);
            setAccessibleName(tip);
        }
    };

    // HandReopenFocusToTable 作用：“在右侧显示详情”按钮持有键盘焦点、即将随自身或箭头栏隐藏时，把焦点交回页面表格，
    // 避免 Qt 把焦点顺延到主窗口里其它无关控件（右侧面板显示时不激活窗口，焦点也不会进入面板）。
    // 入参 button：按钮（可为空）；table：页面原始表格或树（可为空，不可见时不处理）。
    // 调用方式：按钮点击回调里、按钮隐藏前调用；按钮没有焦点时什么也不做。
    void HandReopenFocusToTable(QWidget* button, QWidget* table)
    {
        if (button == nullptr || table == nullptr || !button->hasFocus() || !table->isVisible())
        {
            return;
        }
        table->setFocus(Qt::OtherFocusReason);
    }

    // ObserverOf 作用：取宿主的观察对象；类型不符或已销毁时返回空。
    AdaptiveSideObserver* ObserverOf(const QPointer<QObject>& pointer)
    {
        return dynamic_cast<AdaptiveSideObserver*>(pointer.data());
    }

    // HostWindowPresentable 作用：主窗口此刻是否可见且处于普通状态（未最大化、未最小化、未全屏）。
    // 原生窗口已创建时以 IsZoomed / IsIconic 为准（标题栏拖拽还原后 Qt 状态可能仍是最大化，
    // 与 MainWindow::isWindowActuallyMaximized 同一规则）；创建前回退 Qt 状态。
    bool HostWindowPresentable(QWidget* window)
    {
        if (window == nullptr || !window->isVisible() || window->isFullScreen())
        {
            return false;
        }
        if (window->testAttribute(Qt::WA_WState_Created))
        {
            const HWND handle = reinterpret_cast<HWND>(window->winId()); // handle：主窗口原生句柄（已创建，不会新建）。
            if (handle != nullptr && ::IsWindow(handle) != FALSE)
            {
                return ::IsZoomed(handle) == FALSE && ::IsIconic(handle) == FALSE;
            }
        }
        return !window->isMaximized() && !window->isMinimized();
    }

    // SideRoomAvailable 作用：主窗口所在屏幕的工作区是否完整容纳右缘外侧的面板（只看同一屏幕，不跨显示器）。
    bool SideRoomAvailable(QWidget* window)
    {
        QScreen* const screen = window != nullptr ? window->screen() : nullptr; // screen：主窗口所在屏幕。
        if (screen == nullptr)
        {
            return false;
        }
        const QRect panel = ks::ui::DetailSidePanel::panelRectFor(window->geometry()); // panel：面板完全滑出的矩形。
        return screen->availableGeometry().contains(panel);
    }
}

namespace ks::ui
{
    void DetailLayoutHost::setAdaptiveSidePanel(const QString& pageKey)
    {
        // ---- 页面键校验：不含路径分隔符，避免写到别的设置组 ----
        const QString key = pageKey.trimmed(); // key：规范化后的页面键。
        if (key.isEmpty() || key.contains(QLatin1Char('/')) || key.contains(QLatin1Char('\\')) || m_adaptivePageKey == key)
        {
            return;
        }
        m_adaptivePageKey = key;

        // ---- 首帧前读取用户上次的关闭/收起状态，面板不会先闪出再隐藏 ----
        QSettings settings; // settings：默认设置（HKCU\Software\Ksword\Ksword5.1）。
        m_sidePanelClosed = settings.value(QString::fromLatin1(kClosedKeyPattern).arg(key), false).toBool();
        m_sidePanelCollapsed = settings.value(QString::fromLatin1(kCollapsedKeyPattern).arg(key), false).toBool();
        ensureAdaptiveObserver();

        // 已完成布局（页面先显示后才登记）时立即重新判断；否则由首次 prepareHostUi 判断。
        if (isBound())
        {
            applyScheme(m_requestedScheme);
        }
    }

    QWidget* DetailLayoutHost::adaptiveHostWindow() const
    {
        // 只认无边框主窗口：ADS 浮动容器带原生标题栏与不可见边框，右缘位置不可靠，保持下方折叠。
        if (m_ownerWidget.isNull())
        {
            return nullptr;
        }
        QWidget* const window = m_ownerWidget->window();                  // window：页面所在顶层窗口。
        auto* const mainWindow = qobject_cast<QMainWindow*>(window);       // mainWindow：主窗口类型检查。
        if (mainWindow == nullptr || !mainWindow->windowFlags().testFlag(Qt::FramelessWindowHint))
        {
            return nullptr;
        }
        return window;
    }

    bool DetailLayoutHost::sideConditionsMet(const bool ignoreClosed) const
    {
        // 只在页面启用自适应、全局方案为下方折叠且详情开启时考虑右侧面板。
        if (m_adaptivePageKey.isEmpty() || m_requestedScheme != ks::settings::DetailDisplayScheme::BottomCollapsed
            || !m_detailsEnabled)
        {
            return false;
        }
        if (!ignoreClosed && m_sidePanelClosed)
        {
            return false;
        }
        QWidget* const window = adaptiveHostWindow(); // window：无边框主窗口。
        return window != nullptr && HostWindowPresentable(window) && SideRoomAvailable(window);
    }

    bool DetailLayoutHost::sidePresentationWanted() const
    {
        return sideConditionsMet(false);
    }

    void DetailLayoutHost::ensureAdaptiveObserver()
    {
        if (m_adaptivePageKey.isEmpty())
        {
            return;
        }
        const QPointer<DetailLayoutHost> guard(this); // guard：回调里的宿主弱指针。

        // ---- 观察对象：首次创建时登记事件回调与防抖回调 ----
        AdaptiveSideObserver* observer = ObserverOf(m_adaptiveObserver); // observer：当前观察对象。
        if (observer == nullptr)
        {
            observer = new AdaptiveSideObserver(this);
            m_adaptiveObserver = observer;
            observer->handler = [guard](QObject* watched, QEvent* event)
            {
                if (!guard.isNull())
                {
                    guard->handleAdaptiveEvent(watched, event);
                }
            };
            connect(observer->settleTimer, &QTimer::timeout, observer, [guard]()
            {
                if (!guard.isNull())
                {
                    guard->refreshAdaptivePresentation();
                }
            });
        }

        // ---- 页面：显隐决定面板窗口显隐 ----
        if (observer->owner != m_ownerWidget)
        {
            if (!observer->owner.isNull())
            {
                observer->owner->removeEventFilter(observer);
            }
            observer->owner = m_ownerWidget;
            if (!m_ownerWidget.isNull())
            {
                m_ownerWidget->installEventFilter(observer);
            }
        }

        // ---- 顶层窗口：每次重新解析，页面被 ADS 浮动或重新停靠后跟随所在窗口 ----
        QWidget* const window = m_ownerWidget.isNull() ? nullptr : m_ownerWidget->window(); // window：页面所在顶层窗口。
        QWidget* const watchedWindow = window != m_ownerWidget.data() ? window : nullptr;   // watchedWindow：需要单独观察的窗口。
        if (observer->window != watchedWindow)
        {
            if (!observer->window.isNull())
            {
                observer->window->removeEventFilter(observer);
            }
            observer->window = watchedWindow;
            if (watchedWindow != nullptr)
            {
                watchedWindow->installEventFilter(observer);
            }
        }

        // ---- 原生窗口换屏与屏幕工作区变化：立即重新判断 ----
        QWindow* const native = watchedWindow != nullptr ? watchedWindow->windowHandle() : nullptr; // native：原生窗口（未创建时为空，下次再连）。
        if (observer->nativeWindow != native)
        {
            QObject::disconnect(observer->nativeScreenConnection);
            observer->nativeWindow = native;
            if (native != nullptr)
            {
                observer->nativeScreenConnection = connect(native, &QWindow::screenChanged, observer, [guard](QScreen*)
                {
                    if (!guard.isNull())
                    {
                        guard->scheduleAdaptiveRefresh(false);
                    }
                });
            }
        }
        QScreen* const screen = watchedWindow != nullptr ? watchedWindow->screen() : nullptr; // screen：窗口当前所在屏幕。
        if (observer->screen != screen)
        {
            QObject::disconnect(observer->screenGeometryConnection);
            observer->screen = screen;
            if (screen != nullptr)
            {
                observer->screenGeometryConnection = connect(screen, &QScreen::availableGeometryChanged, observer,
                    [guard](const QRect&)
                {
                    if (!guard.isNull())
                    {
                        guard->scheduleAdaptiveRefresh(false);
                    }
                });
            }
        }

        // ---- 键盘入口：分隔器就绪后登记“展开或收起当前行详情”“在列表与详情之间切换焦点”快捷键 ----
        ensureDetailShortcuts();
    }

    void DetailLayoutHost::ensureDetailShortcuts()
    {
        AdaptiveSideObserver* const observer = ObserverOf(m_adaptiveObserver); // observer：当前观察对象。
        if (observer == nullptr || m_splitter.isNull())
        {
            // 尚未完成布局：分隔器创建后，下一次 ensureAdaptiveObserver 再登记。
            return;
        }
        QSplitter* const splitter = m_splitter.data(); // splitter：表格与详情所在的分隔器（快捷键父对象）。
        if (!observer->toggleShortcut.isNull() && observer->toggleShortcut->parent() == splitter
            && !observer->focusShortcut.isNull() && observer->focusShortcut->parent() == splitter)
        {
            return;
        }

        // ---- 分隔器换了（重新登记布局）：旧快捷键随旧分隔器失效，排队删除后按新分隔器重建 ----
        // slot：观察对象里存放分隔器快捷键的成员（展开/收起、焦点切换）。
        for (QPointer<QShortcut>* const slot : {&observer->toggleShortcut, &observer->focusShortcut})
        {
            if (!slot->isNull())
            {
                (*slot)->setEnabled(false);
                (*slot)->deleteLater();
                slot->clear();
            }
        }

        // ---- 作用范围：主窗口里焦点在表格或下方详情（分隔器及其子孙）时生效；面板窗口活动时由面板上的快捷键接手 ----
        const QPointer<DetailLayoutHost> guard(this); // guard：快捷键回调里的宿主弱指针。
        QShortcut* const toggle = CreateDetailToggleShortcut(splitter, Qt::WidgetWithChildrenShortcut); // toggle：展开/收起快捷键。
        connect(toggle, &QShortcut::activated, observer, [guard]()
        {
            if (!guard.isNull())
            {
                guard->toggleDetailsFromShortcut();
            }
        });
        QShortcut* const focus = CreateDetailFocusShortcut(splitter, Qt::WidgetWithChildrenShortcut); // focus：焦点切换快捷键。
        connect(focus, &QShortcut::activated, observer, [guard]()
        {
            if (!guard.isNull())
            {
                guard->switchDetailFocusFromShortcut();
            }
        });
        observer->toggleShortcut = toggle;
        observer->focusShortcut = focus;
    }

    DetailSidePanel* DetailLayoutHost::adaptiveSidePanel() const
    {
        AdaptiveSideObserver* const observer = ObserverOf(m_adaptiveObserver); // observer：当前观察对象。
        return observer != nullptr ? observer->panel.data() : nullptr;
    }

    void DetailLayoutHost::handleAdaptiveEvent(QObject* watched, QEvent* event)
    {
        AdaptiveSideObserver* const observer = ObserverOf(m_adaptiveObserver); // observer：当前观察对象。
        if (observer == nullptr || watched == nullptr || event == nullptr)
        {
            return;
        }
        const QEvent::Type type = event->type(); // type：事件类型。

        // ---- 页面事件 ----
        if (watched == observer->owner.data())
        {
            switch (type)
            {
            case QEvent::Show:
            case QEvent::ParentChange:
                // 页面出现或换了父级（切换页签/Dock、浮动/停靠）：重新解析所在窗口并判断（排队，不在 Show 栈内改布局）。
                scheduleAdaptiveRefresh(false);
                break;
            case QEvent::Hide:
                // 页面隐藏：只滑回面板窗口，布局保持右侧子状态，页面再次出现时不闪出下方箭头栏。
                if (m_sideActive)
                {
                    syncSidePanelWindow(true);
                }
                break;
            default:
                break;
            }
            return;
        }

        // ---- 顶层窗口事件 ----
        if (watched != observer->window.data())
        {
            return;
        }
        switch (type)
        {
        case QEvent::Move:
        case QEvent::Resize:
            // 面板几何实时贴住主窗口右缘；拖到所在屏幕放不下面板、或这次缩放就是最大化（Qt 先送几何变化、
            // 后送 WindowStateChange）时立即隐藏面板与把手，绝不越到相邻显示器或屏幕外。
            // 是否换布局仍等拖动/缩放停下约 180ms 后再判断，避免来回切换；停下时放得下则由那次判断重新滑出。
            if (!observer->panel.isNull())
            {
                QWidget* const hostWindow = observer->window.data(); // hostWindow：被观察的顶层窗口。
                if (HostWindowPresentable(hostWindow) && SideRoomAvailable(hostWindow))
                {
                    observer->panel->followAnchor(hostWindow->geometry());
                }
                else
                {
                    observer->panel->hideNow();
                }
            }
            scheduleAdaptiveRefresh(true);
            break;
        case QEvent::WindowStateChange:
        case QEvent::Hide:
            // 最大化、最小化或隐藏主窗口：面板与把手立即隐藏，布局随后重新判断。
            if (!observer->panel.isNull() && !HostWindowPresentable(observer->window.data()))
            {
                observer->panel->hideNow();
            }
            scheduleAdaptiveRefresh(false);
            break;
        case QEvent::Show:
        case QEvent::DevicePixelRatioChange:
            scheduleAdaptiveRefresh(false);
            break;
        default:
            break;
        }
    }

    void DetailLayoutHost::scheduleAdaptiveRefresh(const bool debounced)
    {
        AdaptiveSideObserver* const observer = ObserverOf(m_adaptiveObserver); // observer：当前观察对象。
        if (observer == nullptr)
        {
            return;
        }
        // 移动/缩放：每个事件都重启防抖定时器，停下来后只判断一次。
        if (debounced)
        {
            observer->settleTimer->start();
            return;
        }
        // 其它触发：合并到下一轮事件循环（不在 Show/Hide 栈内修改页面布局）。
        if (observer->refreshQueued)
        {
            return;
        }
        observer->refreshQueued = true;
        const QPointer<DetailLayoutHost> guard(this); // guard：排队回调里的宿主弱指针。
        QTimer::singleShot(0, observer, [guard]()
        {
            if (guard.isNull())
            {
                return;
            }
            if (AdaptiveSideObserver* const current = ObserverOf(guard->m_adaptiveObserver))
            {
                current->refreshQueued = false;
            }
            guard->refreshAdaptivePresentation();
        });
    }

    void DetailLayoutHost::refreshAdaptivePresentation()
    {
        if (m_adaptivePageKey.isEmpty())
        {
            return;
        }
        ensureAdaptiveObserver();
        if (!isBound())
        {
            // 尚未完成布局：首次 prepareHostUi 的 applyScheme 会做判断。
            return;
        }

        // ---- 需要在右侧与下方之间切换：走 applyScheme（同步决定箭头栏与详情槽，再排队同步面板） ----
        const bool bottomScheme = m_scheme == ks::settings::DetailDisplayScheme::BottomCollapsed && m_detailsEnabled;
        if (bottomScheme && sidePresentationWanted() != m_sideActive)
        {
            applyScheme(m_requestedScheme);
            return;
        }

        // ---- 布局不变：只同步“在右侧显示”按钮与面板窗口（页面重新出现、窗口还原后面板滑出） ----
        updateSideReopenButton();
        syncSidePanelWindow(true);
    }

    void DetailLayoutHost::syncSidePresentation()
    {
        // 由 Binding.cpp 在布局决定后同步调用：按钮立即更新，面板窗口排队到下一轮事件循环。
        if (m_adaptivePageKey.isEmpty())
        {
            return;
        }
        ensureAdaptiveObserver();
        updateSideReopenButton();
        scheduleSidePanelSync();
    }

    void DetailLayoutHost::scheduleSidePanelSync()
    {
        AdaptiveSideObserver* const observer = ObserverOf(m_adaptiveObserver); // observer：当前观察对象。
        if (observer == nullptr || observer->panelSyncQueued)
        {
            return;
        }
        observer->panelSyncQueued = true;
        const QPointer<DetailLayoutHost> guard(this); // guard：排队回调里的宿主弱指针。
        QTimer::singleShot(0, observer, [guard]()
        {
            if (guard.isNull())
            {
                return;
            }
            if (AdaptiveSideObserver* const current = ObserverOf(guard->m_adaptiveObserver))
            {
                current->panelSyncQueued = false;
            }
            guard->syncSidePanelWindow(true);
        });
    }

    void DetailLayoutHost::syncSidePanelWindow(const bool animate)
    {
        AdaptiveSideObserver* const observer = ObserverOf(m_adaptiveObserver); // observer：当前观察对象。
        if (observer == nullptr)
        {
            return;
        }
        QWidget* const window = adaptiveHostWindow();                     // window：无边框主窗口。
        DetailSidePanel* panel = observer->panel.data();                  // panel：现有面板窗口。
        // layoutAllows：布局处于右侧子状态且条件仍允许面板存在。
        const bool layoutAllows = m_sideActive && isBound() && window != nullptr && m_detailsEnabled
            && !m_sidePanelClosed && m_scheme == ks::settings::DetailDisplayScheme::BottomCollapsed;

        // ---- 不在右侧子状态：用户关闭/换方案/关闭详情时滑回后删除；临时回到下方（放不下、浮动）时只滑回，保留镜像 ----
        if (!layoutAllows)
        {
            if (panel == nullptr)
            {
                return;
            }
            const bool dispose = m_sidePanelClosed || !m_detailsEnabled
                || m_scheme != ks::settings::DetailDisplayScheme::BottomCollapsed; // dispose：是否删除面板。
            if (dispose)
            {
                observer->panel.clear();
                panel->dismiss(animate);
            }
            else
            {
                panel->present(QRect(), false, m_sidePanelCollapsed, animate);
            }
            return;
        }

        // ---- 右侧子状态：页面可见且主窗口处于普通状态时显示面板（或把手） ----
        const bool shown = HostWindowPresentable(window) && !m_ownerWidget.isNull() && m_ownerWidget->isVisible(); // shown：此刻是否应出现。
        if (panel != nullptr && panel->parentWidget() != window)
        {
            // 主窗口对象变了（极少见）：旧面板直接移除，按新窗口重建。
            observer->panel.clear();
            panel->dismiss(false);
            panel = nullptr;
        }
        if (panel == nullptr)
        {
            if (!shown)
            {
                return;
            }
            // 面板父对象是主窗口：页面子孙会被主窗口样式表改成透明，独立顶层窗口需要不透明底色。
            panel = new DetailSidePanel(window);
            observer->panel = panel;
            const QPointer<DetailLayoutHost> guard(this); // guard：面板回调里的宿主弱指针。
            panel->setCollapseCallback([guard]()
            {
                if (!guard.isNull())
                {
                    guard->setSidePanelCollapsed(true);
                }
            });
            panel->setExpandCallback([guard]()
            {
                if (!guard.isNull())
                {
                    guard->setSidePanelCollapsed(false);
                }
            });
            panel->setCloseCallback([guard]()
            {
                if (!guard.isNull())
                {
                    guard->setSidePanelClosed(true);
                }
            });
            // 面板成为活动窗口后（点进面板或按焦点切换快捷键），分隔器上的快捷键不再生效：
            // 面板窗口上再挂同一动作的两个快捷键（随面板释放）；焦点切换在这里把焦点交回主窗口表格。
            QShortcut* const panelToggle = CreateDetailToggleShortcut(panel, Qt::WindowShortcut); // panelToggle：面板活动时的展开/收起快捷键。
            connect(panelToggle, &QShortcut::activated, panel, [guard]()
            {
                if (!guard.isNull())
                {
                    guard->toggleDetailsFromShortcut();
                }
            });
            QShortcut* const panelFocus = CreateDetailFocusShortcut(panel, Qt::WindowShortcut); // panelFocus：面板活动时的焦点切换快捷键。
            connect(panelFocus, &QShortcut::activated, panel, [guard]()
            {
                if (!guard.isNull())
                {
                    guard->switchDetailFocusFromShortcut();
                }
            });
            // “收起”按钮与把手的悬停提示附上快捷键当前绑定（改绑后自动跟随）。
            panel->setToggleShortcutHint(QString::fromLatin1(kDetailToggleShortcutId));
        }
        panel->setSource(detailWidget());
        panel->present(window->geometry(), shown, m_sidePanelCollapsed, animate);
    }

    void DetailLayoutHost::updateSideReopenButton()
    {
        AdaptiveSideObserver* const observer = ObserverOf(m_adaptiveObserver); // observer：当前观察对象。
        if (observer == nullptr)
        {
            return;
        }
        // wanted：面板已被关闭，且窗口条件本可以显示右侧面板（未最大化、右侧放得下）。
        const bool wanted = m_sidePanelClosed && !m_sideActive && isBound() && !m_toggleBar.isNull()
            && m_scheme == ks::settings::DetailDisplayScheme::BottomCollapsed && m_detailsEnabled && sideConditionsMet(true);

        // ---- 箭头栏已重建（重新登记布局）：旧按钮随旧箭头栏释放，新箭头栏按需重建 ----
        QToolButton* button = observer->reopenButton.data(); // button：现有按钮。
        if (button != nullptr && button->parentWidget() != m_toggleBar.data())
        {
            observer->reopenButton.clear();
            observer->reopenBalance.clear();
            button = nullptr;
        }
        if (!wanted)
        {
            if (button != nullptr && !button->isHidden())
            {
                // 键盘焦点在按钮上时（例如按 Win+↑ 最大化），先交回表格再隐藏。
                HandReopenFocusToTable(button, m_tableView.data());
                button->hide();
            }
            if (!observer->reopenBalance.isNull() && !observer->reopenBalance->isHidden())
            {
                observer->reopenBalance->hide();
            }
            return;
        }

        // ---- 首次需要时创建：右端按钮 + 左端等宽占位，中间箭头保持居中 ----
        if (button == nullptr)
        {
            auto* const barLayout = qobject_cast<QBoxLayout*>(m_toggleBar->layout()); // barLayout：箭头栏横向布局。
            if (barLayout == nullptr)
            {
                return;
            }
            auto* const balance = new QWidget(m_toggleBar.data()); // balance：左端等宽占位。
            balance->setObjectName(QStringLiteral("ks_detail_side_reopen_balance"));
            balance->setFixedSize(kReopenButtonWidth, kToggleBarHeight);
            balance->setAttribute(Qt::WA_TransparentForMouseEvents, true);
            balance->hide();
            auto* const reopen = new SideReopenButton(m_toggleBar.data()); // reopen：右端按钮。
            reopen->hide();
            barLayout->insertWidget(0, balance, 0, Qt::AlignVCenter);
            barLayout->addWidget(reopen, 0, Qt::AlignRight | Qt::AlignVCenter);
            // 按钮是按需创建的，默认排在主窗口焦点顺序末尾：改为紧跟表格，Tab 离开表格即到达按钮。
            if (!m_tableView.isNull() && m_tableView->window() == reopen->window())
            {
                QWidget::setTabOrder(m_tableView.data(), reopen);
            }
            const QPointer<DetailLayoutHost> guard(this); // guard：按钮回调里的宿主弱指针。
            const QPointer<QToolButton> reopenGuard(reopen); // reopenGuard：按钮弱指针，用于判断这次是否由键盘触发。
            connect(reopen, &QToolButton::clicked, observer, [guard, reopenGuard]()
            {
                if (guard.isNull())
                {
                    return;
                }
                // 按钮只接受 Tab 键焦点，持有焦点即说明由键盘触发：箭头栏随后会隐藏，先把焦点交回表格。
                HandReopenFocusToTable(reopenGuard.data(), guard->m_tableView.data());
                guard->setSidePanelClosed(false);
            });
            observer->reopenButton = reopen;
            observer->reopenBalance = balance;
            button = reopen;
        }
        if (!observer->reopenBalance.isNull() && observer->reopenBalance->isHidden())
        {
            observer->reopenBalance->show();
        }
        if (button->isHidden())
        {
            button->show();
        }
    }

    void DetailLayoutHost::setSidePanelCollapsed(const bool collapsed)
    {
        // 用户点击“收起”或把手：值变化时写回，然后立即滑动（点击回调里，不在 Show 栈内）。
        if (m_sidePanelCollapsed != collapsed)
        {
            m_sidePanelCollapsed = collapsed;
            writeSidePanelSetting(QString::fromLatin1(kCollapsedKeyPattern), collapsed);
        }
        syncSidePanelWindow(true);
    }

    void DetailLayoutHost::setSidePanelClosed(const bool closed)
    {
        if (m_sidePanelClosed == closed)
        {
            return;
        }
        m_sidePanelClosed = closed;
        writeSidePanelSetting(QString::fromLatin1(kClosedKeyPattern), closed);
        // 重新打开时直接展开，不停留在上次的把手状态。
        if (!closed && m_sidePanelCollapsed)
        {
            m_sidePanelCollapsed = false;
            writeSidePanelSetting(QString::fromLatin1(kCollapsedKeyPattern), false);
        }
        // 关闭：回到下方折叠，面板滑回后删除；重新打开：切回右侧面板。
        refreshAdaptivePresentation();
    }

    void DetailLayoutHost::writeSidePanelSetting(const QString& keyPattern, const bool value) const
    {
        // 救援实例不写任何持久状态；值与已保存的一致时不写。
        if (m_adaptivePageKey.isEmpty())
        {
            return;
        }
        if (qApp != nullptr && qApp->property("ksword_rescue_desktop").toBool())
        {
            return;
        }
        QSettings settings;                                  // settings：默认设置。
        const QString key = keyPattern.arg(m_adaptivePageKey); // key：完整设置键。
        if (settings.contains(key) && settings.value(key).toBool() == value)
        {
            return;
        }
        settings.setValue(key, value);
    }
}
