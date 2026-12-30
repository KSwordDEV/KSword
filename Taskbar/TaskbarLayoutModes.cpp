// TaskbarLayoutModes.cpp
// 作用：Taskbar 三种形态（常驻条 / 自动隐藏条 / 浮窗）的窗口放置、显隐与拖动逻辑。
// Taskbar.cpp 只在构造末尾调用 initializeLayoutMode()，形态细节集中在本文件，避免主文件继续膨胀。

#include "Taskbar.h"
#include "TaskbarRestartCoordinator.h"

#include <QApplication>
#include <QCoreApplication>
#include <QGuiApplication>
#include <QLayout>
#include <QMouseEvent>
#include <QPropertyAnimation>
#include <QScreen>
#include <QTimer>
#include <QWidget>
#include <QWindow>

#include <dwmapi.h>
#include <cwchar>
#include <iterator>

#pragma comment(lib, "dwmapi.lib")

namespace
{
    // 自动隐藏条检测鼠标位置的间隔；只调用 GetCursorPos，开销可以忽略。
    constexpr int kAutoHidePollIntervalMs = 100;
    // 鼠标在屏幕顶端停留多久后才显示，避免甩到顶端点浏览器标签页时误弹出。
    constexpr unsigned long long kAutoHideRevealDelayMs = 250;
    // 鼠标离开条后多久收起，给用户回到按钮上的余量。
    constexpr unsigned long long kAutoHideConcealDelayMs = 700;
    // 屏幕顶端触发带的厚度（原生像素），0 和 1 两行都算贴住顶端。
    constexpr int kAutoHideEdgeTolerancePx = 1;
    // 判断“鼠标仍在条内”时向下放宽的像素，减少擦边时反复收起。
    constexpr int kAutoHideLeaveMarginPx = 6;
    // 淡入、淡出时长。
    constexpr int kAutoHideFadeInMs = 120;
    constexpr int kAutoHideFadeOutMs = 160;
    // 浮窗默认位置距主屏可用区域顶端的距离，以及浮窗的最小宽度。
    constexpr int kFloatingTopOffset = 48;
    constexpr int kFloatingMinimumWidth = 360;
    // 每个 CPU 柱占用的宽度估算（4px 柱 + 2px 间距），用于首次计算浮窗宽度。
    constexpr int kCpuBarSlotWidth = 6;
    // DWM 圆角属性号与取值；旧版 SDK 没有这两个名字，直接用数值。
    constexpr DWORD kDwmWindowCornerPreference = 33;
    constexpr DWORD kDwmCornerRound = 2;

    // systemAnimationsEnabled：读取“显示 Windows 动画”系统设置；读取失败时按开启处理。
    bool systemAnimationsEnabled()
    {
        BOOL animationsEnabled = TRUE;
        if (::SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &animationsEnabled, 0) == FALSE)
        {
            return true;
        }
        return animationsEnabled != FALSE;
    }

    // isShellDesktopWindow：输入前台窗口；桌面（Progman/WorkerW）返回 true，它们铺满屏幕但不是全屏程序。
    bool isShellDesktopWindow(HWND window)
    {
        wchar_t className[64] = {};
        if (::GetClassNameW(window, className, static_cast<int>(std::size(className))) == 0)
        {
            return false;
        }
        return std::wcscmp(className, L"Progman") == 0 || std::wcscmp(className, L"WorkerW") == 0;
    }
}

void Taskbar::initializeLayoutMode()
{
    // 按形态放置窗口：只有常驻条向系统登记 AppBar 并占用屏幕顶端。
    switch (m_layoutMode)
    {
    case TaskbarLayoutMode::Floating:
        placeFloatingWindow();
        break;
    case TaskbarLayoutMode::AutoHide:
        placeAutoHideWindow();
        break;
    case TaskbarLayoutMode::Docked:
    default:
        RegisterAsAppBar();
        break;
    }

    // 主程序以普通权限运行、Taskbar 以管理员运行时，系统会拦下低权限进程发来的消息；
    // 这里只放行“切换形态”这一条登记消息，其它消息仍受系统隔离。
    HWND nativeWindow = reinterpret_cast<HWND>(winId());
    const UINT applyLayoutMessage = TaskbarLayoutSettings::applyLayoutMessageId();
    if (applyLayoutMessage != 0)
    {
        ::ChangeWindowMessageFilterEx(nativeWindow, applyLayoutMessage, MSGFLT_ALLOW, nullptr);
    }

    // 在窗口上公布实际运行的形态：配置文件写不进去时，主程序靠它而不是 Taskbar.ini 判断当前形态。
    ::SetPropW(nativeWindow, ks::taskbar_layout::kRunningLayoutProperty,
        reinterpret_cast<HANDLE>(static_cast<INT_PTR>(static_cast<int>(m_layoutMode))));
}

void Taskbar::startPresentation()
{
    // 常驻条和浮窗立即显示，与旧版启动行为一致。
    if (m_layoutMode != TaskbarLayoutMode::AutoHide)
    {
        show();
        return;
    }

    // 自动隐藏条：保持隐藏，由定时器检测鼠标是否停在本显示器顶端。
    m_autoHideNativeScreen = targetScreenNativeGeometry();
    if (m_autoHideTimer == nullptr)
    {
        m_autoHideTimer = new QTimer(this);
        m_autoHideTimer->setInterval(kAutoHidePollIntervalMs);
        connect(m_autoHideTimer, &QTimer::timeout, this, &Taskbar::updateAutoHideState);
    }
    m_autoHideTimer->start();
}

void Taskbar::placeAutoHideWindow()
{
    // 贴住所属显示器顶端，宽度铺满；不登记 AppBar，所以其它窗口照常使用整块屏幕。
    const QRect logicalScreenGeometry = targetScreenLogicalGeometry();
    setGeometry(logicalScreenGeometry.left(), logicalScreenGeometry.top(),
        logicalScreenGeometry.width(), height());
    m_autoHideNativeScreen = targetScreenNativeGeometry();
}

void Taskbar::updateAutoHideState()
{
    // 读取鼠标原生像素坐标；本进程为每显示器 DPI 感知，与显示器矩形同一坐标系。
    POINT cursor = {};
    if (::GetCursorPos(&cursor) == FALSE)
    {
        return;
    }
    const unsigned long long now = ::GetTickCount64();

    // 地震预警必须看得见：预警期间强制显示，结束后再按鼠标位置收起。
    if (m_notificationService != nullptr && m_notificationService->earthquakeActive())
    {
        setAutoHideBarShown(true);
        m_autoHideLeaveStartMs = 0;
        return;
    }

    if (!m_autoHideShown)
    {
        // 隐藏状态：鼠标贴住本显示器顶端并停留足够时间才显示。
        const QRect& screenRect = m_autoHideNativeScreen;
        const bool atTopEdge = screenRect.isValid()
            && cursor.x >= screenRect.left()
            && cursor.x <= screenRect.right()
            && cursor.y >= screenRect.top()
            && cursor.y <= screenRect.top() + kAutoHideEdgeTolerancePx;
        if (!atTopEdge)
        {
            m_autoHideDwellStartMs = 0;
            return;
        }
        if (m_autoHideDwellStartMs == 0)
        {
            m_autoHideDwellStartMs = static_cast<qint64>(now);
            return;
        }
        if (now - static_cast<unsigned long long>(m_autoHideDwellStartMs) < kAutoHideRevealDelayMs)
        {
            return;
        }
        // 全屏视频、游戏或演示时不弹出，停留计时保留，退出全屏后下一次检测即可显示。
        if (autoHideBlockedByFullscreen())
        {
            return;
        }
        setAutoHideBarShown(true);
        return;
    }

    // 显示状态：鼠标留在条内（向下略放宽）就保持，离开超过延迟才收起。
    RECT windowRect = {};
    if (::GetWindowRect(reinterpret_cast<HWND>(winId()), &windowRect) == FALSE)
    {
        return;
    }
    const bool insideBar = cursor.x >= windowRect.left
        && cursor.x < windowRect.right
        && cursor.y >= windowRect.top
        && cursor.y < windowRect.bottom + kAutoHideLeaveMarginPx;
    if (insideBar)
    {
        m_autoHideLeaveStartMs = 0;
        return;
    }
    if (m_autoHideLeaveStartMs == 0)
    {
        m_autoHideLeaveStartMs = static_cast<qint64>(now);
        return;
    }
    if (now - static_cast<unsigned long long>(m_autoHideLeaveStartMs) >= kAutoHideConcealDelayMs)
    {
        setAutoHideBarShown(false);
    }
}

void Taskbar::setAutoHideBarShown(bool shown)
{
    // 状态未变化时不重复启动动画。
    if (m_autoHideShown == shown)
    {
        return;
    }
    m_autoHideShown = shown;
    m_autoHideDwellStartMs = 0;
    m_autoHideLeaveStartMs = 0;

    // 透明度动画只创建一次；淡出结束时才真正隐藏窗口并恢复不透明。
    if (m_autoHideFade == nullptr)
    {
        m_autoHideFade = new QPropertyAnimation(this, "windowOpacity", this);
        connect(m_autoHideFade, &QPropertyAnimation::finished, this, [this]() {
            if (!m_autoHideShown)
            {
                hide();
                setWindowOpacity(1.0);
            }
        });
    }
    m_autoHideFade->stop();
    const bool animate = systemAnimationsEnabled();

    if (shown)
    {
        // 显示：从当前透明度淡入；关闭系统动画时直接完全显示。
        if (!isVisible())
        {
            setWindowOpacity(animate ? 0.0 : 1.0);
        }
        show();
        raise();
        if (animate)
        {
            m_autoHideFade->setDuration(kAutoHideFadeInMs);
            m_autoHideFade->setStartValue(windowOpacity());
            m_autoHideFade->setEndValue(1.0);
            m_autoHideFade->start();
        }
        else
        {
            setWindowOpacity(1.0);
        }
        return;
    }

    // 收起：关闭系统动画时立即隐藏，否则淡出后在 finished 回调中隐藏。
    if (!animate)
    {
        hide();
        setWindowOpacity(1.0);
        return;
    }
    m_autoHideFade->setDuration(kAutoHideFadeOutMs);
    m_autoHideFade->setStartValue(windowOpacity());
    m_autoHideFade->setEndValue(0.0);
    m_autoHideFade->start();
}

bool Taskbar::autoHideBlockedByFullscreen() const
{
    // 前台窗口覆盖本显示器整块区域且不是最大化窗口、不是桌面，视为全屏程序。
    HWND foregroundWindow = ::GetForegroundWindow();
    if (foregroundWindow == nullptr || foregroundWindow == reinterpret_cast<HWND>(winId()))
    {
        return false;
    }
    if (::IsZoomed(foregroundWindow) != FALSE || isShellDesktopWindow(foregroundWindow))
    {
        return false;
    }
    RECT foregroundRect = {};
    if (::GetWindowRect(foregroundWindow, &foregroundRect) == FALSE)
    {
        return false;
    }
    const QRect& screenRect = m_autoHideNativeScreen;
    if (!screenRect.isValid())
    {
        return false;
    }
    return foregroundRect.left <= screenRect.left()
        && foregroundRect.top <= screenRect.top()
        && foregroundRect.right >= screenRect.right() + 1
        && foregroundRect.bottom >= screenRect.bottom() + 1;
}

void Taskbar::placeFloatingWindow()
{
    // 先让布局按浮窗收窄后的中央宽度计算建议尺寸。
    if (centralWidget != nullptr && centralWidget->layout() != nullptr)
    {
        centralWidget->layout()->activate();
    }
    int preferredWidth = centralWidget != nullptr ? centralWidget->sizeHint().width() : kFloatingMinimumWidth;

    // CPU 柱在首次采样后才有固定宽度，这里预留全部核心的宽度，避免之后把其它内容挤扁。
    const int cpuAllowance = static_cast<int>(cpuBars.size()) * kCpuBarSlotWidth + 8;
    const int cpuHintWidth = cpuBarContainer != nullptr ? cpuBarContainer->sizeHint().width() : 0;
    if (cpuHintWidth < cpuAllowance)
    {
        preferredWidth += cpuAllowance - cpuHintWidth;
    }

    // 恢复上次位置：保存的位置不在任何显示器上（拔掉了显示器等）时回到主屏顶部居中。
    QPoint savedPosition;
    bool hasSavedPosition = TaskbarLayoutSettings::loadFloatingPosition(&savedPosition);
    QScreen* positionScreen = nullptr;
    if (hasSavedPosition)
    {
        positionScreen = QGuiApplication::screenAt(savedPosition + QPoint(16, height() / 2));
    }
    if (positionScreen == nullptr)
    {
        hasSavedPosition = false;
        positionScreen = QGuiApplication::primaryScreen();
    }
    const QRect availableGeometry = positionScreen != nullptr
        ? positionScreen->availableGeometry()
        : QRect(0, 0, 1920, 1080);

    // 宽度限制在最小宽度与可用区域 90% 之间，高度沿用 Taskbar 固定高度。
    const int maximumWidth = qMax(kFloatingMinimumWidth, availableGeometry.width() * 9 / 10);
    const int floatingWidth = qBound(kFloatingMinimumWidth, preferredWidth, maximumWidth);
    setFixedWidth(floatingWidth);

    // 位置钳制在可用区域内，保证整条浮窗可见、可以抓住拖动。
    QPoint topLeft = hasSavedPosition
        ? savedPosition
        : QPoint(availableGeometry.center().x() - floatingWidth / 2, availableGeometry.top() + kFloatingTopOffset);
    topLeft.setX(qBound(availableGeometry.left(), topLeft.x(), availableGeometry.right() - floatingWidth + 1));
    topLeft.setY(qBound(availableGeometry.top(), topLeft.y(), availableGeometry.bottom() - height() + 1));
    move(topLeft);

    // Windows 11 上给浮窗圆角；旧系统不支持该属性时调用失败，保持方角即可。
    const DWORD cornerPreference = kDwmCornerRound;
    ::DwmSetWindowAttribute(reinterpret_cast<HWND>(winId()), kDwmWindowCornerPreference,
        &cornerPreference, sizeof(cornerPreference));
}

void Taskbar::saveFloatingWindowPosition()
{
    // 只在浮窗形态保存；其它形态的位置由屏幕决定。
    if (m_layoutMode != TaskbarLayoutMode::Floating)
    {
        return;
    }
    TaskbarLayoutSettings::saveFloatingPosition(pos());
}

void Taskbar::beginFloatingDrag()
{
    // 优先使用 Qt 的系统移动（跨 DPI 显示器不会累积漂移）；
    // 无系统菜单的弹出窗口不支持时，改用原生“按住标题栏”消息进入同一移动循环。
    QWindow* nativeWindow = windowHandle();
    if (nativeWindow != nullptr && nativeWindow->startSystemMove())
    {
        return;
    }
    HWND windowHandleValue = reinterpret_cast<HWND>(winId());
    ::ReleaseCapture();
    ::SendMessageW(windowHandleValue, WM_NCLBUTTONDOWN, HTCAPTION, 0);
}

void Taskbar::mousePressEvent(QMouseEvent* event)
{
    // 浮窗：在空白处、文字或频谱上按住左键即可拖动；按钮自己处理点击，不会走到这里。
    if (m_layoutMode == TaskbarLayoutMode::Floating && event != nullptr && event->button() == Qt::LeftButton)
    {
        beginFloatingDrag();
        event->accept();
        return;
    }
    QMainWindow::mousePressEvent(event);
}

bool Taskbar::handleApplyLayoutMessage(WPARAM wParam, LPARAM lParam)
{
    // 先核对固定值与形态取值，过滤偶然撞上同号的消息。
    if (static_cast<long long>(lParam) != ks::taskbar_layout::kApplyLayoutMagic)
    {
        return false;
    }
    TaskbarLayoutMode requestedMode = TaskbarLayoutMode::Docked;
    if (!ks::taskbar_layout::ModeFromMessageValue(static_cast<unsigned long long>(wParam), &requestedMode))
    {
        return false;
    }

    // 每个显示器窗口都会收到同一条广播，进程内只处理一次。
    static bool restartScheduled = false;
    if (restartScheduled || requestedMode == m_layoutMode)
    {
        return true;
    }

    // 新形态必须真正写进 Taskbar.ini 才重启：接替实例按配置文件启动，写入失败时重启只会回到旧形态。
    // 写入失败（目录不可写）时保持当前形态继续运行；主程序稍后读回配置会看到形态没有切换并提示。
    if (!TaskbarLayoutSettings::saveMode(requestedMode))
    {
        return true;
    }
    // 启动等待本进程退出、按新形态运行的接替实例；启动失败则保持当前形态继续运行。
    restartScheduled = true;
    if (!TaskbarRestartCoordinator::scheduleAfterCurrentProcessExit(requestedMode))
    {
        restartScheduled = false;
        return true;
    }

    // 退出前关闭全部 Taskbar 窗口，让常驻条先注销 AppBar，再结束事件循环。
    const QList<QWidget*> topLevelWidgets = QApplication::topLevelWidgets();
    for (QWidget* widget : topLevelWidgets)
    {
        Taskbar* taskbarWindow = qobject_cast<Taskbar*>(widget);
        if (taskbarWindow != nullptr)
        {
            taskbarWindow->close();
        }
    }
    QCoreApplication::quit();
    return true;
}
