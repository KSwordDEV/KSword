#include "../Framework.h"
#include "DriverUnavailableNotice.h"

#include "../ArkDriverClient/ArkDriverTypes.h"
#include "../Internationalization/LanguageManager.h"
#include "../MainWindow.h"
#include "FlatButtonTheme.h"

#include <QApplication>
#include <QEvent>
#include <QIcon>
#include <QList>
#include <QWidget>

#include <utility>

namespace ks::ui
{
    namespace
    {
        using ks::i18n::sourceText;

        // kDriverStartButtonObjectName：页面子树里找回“加载驱动”按钮用的固定对象名（不进入翻译审计）。
        constexpr char kDriverStartButtonObjectName[] = "ksword_driver_start_button";

        // kDriverStartIconPath：按钮图标，与首页“加载驱动”按钮使用同一个盾牌图标，两处入口外观一致。
        constexpr char kDriverStartIconPath[] = ":/Icon/process_critical.svg";

        // FindMainWindow 作用：从发起控件沿父链找主窗口；浮动 Dock 仍挂在 DockManager 下，父链能走到主窗口。
        // - 调用方式：RequestDriverStart 与 DriverStartButton 内部调用；
        // - 入参 origin：发起控件，可为空；
        // - 返回：主窗口指针；父链上没有时再看顶层窗口，仍找不到返回 nullptr。
        MainWindow* FindMainWindow(QWidget* origin)
        {
            // 第一步：沿真实父链向上找，绝大多数页面在这里就能命中。
            for (QWidget* current = origin; current != nullptr; current = current->parentWidget())
            {
                if (MainWindow* const owner = qobject_cast<MainWindow*>(current))
                {
                    return owner;
                }
            }

            // 第二步：父链断开（例如控件尚未挂进布局）时，退回到顶层窗口里找唯一的主窗口。
            const QList<QWidget*> topLevelWidgetList = QApplication::topLevelWidgets();
            for (QWidget* topLevelWidget : topLevelWidgetList)
            {
                if (MainWindow* const owner = qobject_cast<MainWindow*>(topLevelWidget))
                {
                    return owner;
                }
            }
            return nullptr;
        }
    }

    DriverAccessIssue ClassifyDriverAccessIssue(const bool deviceOpenFailed, const unsigned long win32Error)
    {
        // 设备已经打开：失败发生在后续请求，交回页面原有处理。
        if (!deviceOpenFailed)
        {
            return DriverAccessIssue::None;
        }

        // 驱动服务没有运行时，打开 \\.\KswordARKLog 返回“找不到文件/路径”。
        if (win32Error == ERROR_FILE_NOT_FOUND || win32Error == ERROR_PATH_NOT_FOUND)
        {
            return DriverAccessIssue::NotRunning;
        }

        // 权限不足：与 ArkDriverClient 触发“需要管理员”提示的错误集合保持一致。
        if (win32Error == ERROR_ACCESS_DENIED ||
            win32Error == ERROR_PRIVILEGE_NOT_HELD ||
            win32Error == ERROR_ELEVATION_REQUIRED ||
            win32Error == ERROR_NOT_ALL_ASSIGNED)
        {
            return DriverAccessIssue::AccessDenied;
        }

        // 其余打开失败只给出说明和错误码。
        return DriverAccessIssue::OpenFailed;
    }

    DriverAccessIssue ClassifyDriverAccessIssue(const ksword::ark::IoResult& io)
    {
        // 只读取两个关键字段，归类规则统一放在上面的重载里。
        return ClassifyDriverAccessIssue(io.deviceOpenFailed, io.win32Error);
    }

    QString DriverAccessIssueText(const bool deviceOpenFailed, const unsigned long win32Error)
    {
        // issue：本次失败的归类结果，决定使用哪一句说明。
        const DriverAccessIssue issue = ClassifyDriverAccessIssue(deviceOpenFailed, win32Error);
        switch (issue)
        {
        case DriverAccessIssue::NotRunning:
            return sourceText(QStringLiteral("KswordARK 驱动没有运行，加载驱动后重试（错误 %1）")).arg(win32Error);
        case DriverAccessIssue::AccessDenied:
            return sourceText(QStringLiteral("没有权限打开 KswordARK 驱动，以管理员身份重启后重试（错误 %1）")).arg(win32Error);
        case DriverAccessIssue::OpenFailed:
            return sourceText(QStringLiteral("无法打开 KswordARK 驱动，确认驱动已加载后重试（错误 %1）")).arg(win32Error);
        case DriverAccessIssue::None:
        default:
            break;
        }
        return QString();
    }

    QString DriverAccessIssueText(const ksword::ark::IoResult& io)
    {
        // 直接转给字段版重载，保证两种调用方式文字完全一致。
        return DriverAccessIssueText(io.deviceOpenFailed, io.win32Error);
    }

    QString DriverAccessIssueStatusText(const bool deviceOpenFailed, const unsigned long win32Error)
    {
        // 状态标签版本使用整句词条（含“状态：”前缀），避免英文拼接出不自然的空格与标点。
        const DriverAccessIssue issue = ClassifyDriverAccessIssue(deviceOpenFailed, win32Error);
        switch (issue)
        {
        case DriverAccessIssue::NotRunning:
            return sourceText(QStringLiteral("状态：KswordARK 驱动没有运行，加载驱动后重试（错误 %1）")).arg(win32Error);
        case DriverAccessIssue::AccessDenied:
            return sourceText(QStringLiteral("状态：没有权限打开 KswordARK 驱动，以管理员身份重启后重试（错误 %1）")).arg(win32Error);
        case DriverAccessIssue::OpenFailed:
            return sourceText(QStringLiteral("状态：无法打开 KswordARK 驱动，确认驱动已加载后重试（错误 %1）")).arg(win32Error);
        case DriverAccessIssue::None:
        default:
            break;
        }
        return QString();
    }

    QString DriverAccessIssueStatusText(const ksword::ark::IoResult& io)
    {
        // 直接转给字段版重载。
        return DriverAccessIssueStatusText(io.deviceOpenFailed, io.win32Error);
    }

    bool RequestDriverStart(QWidget* const origin)
    {
        // mainWindow：负责驱动启停的主窗口；找不到时不做任何事。
        MainWindow* const mainWindow = FindMainWindow(origin);
        if (mainWindow == nullptr)
        {
            kLogEvent logEvent;
            warn << logEvent << "[DriverUnavailableNotice] 页面请求加载驱动，但没有找到主窗口。" << eol;
            return false;
        }

        // 记录发起页面，再交给主窗口现有的启用流程（成功、失败与权限提示都在流程内处理）。
        kLogEvent logEvent;
        info << logEvent << "[DriverUnavailableNotice] 页面请求加载 KswordARK 驱动。" << eol;
        mainWindow->requestR0DriverStartFromPage();
        return true;
    }

    DriverStartButton::DriverStartButton(QWidget* const parent, std::function<void()> onDriverStarted)
        : QPushButton(parent)
        , m_onDriverStarted(std::move(onDriverStarted))
    {
        // 固定对象名：页面不新增成员时用 findIn 找回本按钮。
        setObjectName(QString::fromLatin1(kDriverStartButtonObjectName));
        setIcon(QIcon(QString::fromLatin1(kDriverStartIconPath)));

        // 与首页“加载驱动”按钮保持同一中性实底语义；颜色交给共享按钮主题。
        ApplyFlatButtonTheme(this, FlatButtonTone::Neutral, FlatButtonAppearance::Solid);
        retranslate();

        // 默认隐藏：只有查询结果为“驱动没有运行”时才出现。
        setVisible(false);

        // 点击：先接上“驱动已启动”通知，再请求主窗口加载驱动。
        connect(this, &QPushButton::clicked, this, [this]() {
            ensureStartedHook();
            (void)RequestDriverStart(this);
        });
    }

    void DriverStartButton::showForResult(const ksword::ark::IoResult& io)
    {
        // 只读取两个关键字段，显隐规则统一在 showForState。
        showForState(io.deviceOpenFailed, io.win32Error);
    }

    void DriverStartButton::showForState(const bool deviceOpenFailed, const unsigned long win32Error)
    {
        // shouldShow：只有驱动没有运行时“加载驱动”才能解决问题；权限不足等情形不显示。
        const bool shouldShow =
            ClassifyDriverAccessIssue(deviceOpenFailed, win32Error) == DriverAccessIssue::NotRunning;
        if (shouldShow)
        {
            // 显示前接上通知：用户改从标题栏 R0 按钮或首页加载驱动时，本页同样会重新读取。
            ensureStartedHook();
        }
        if (isHidden() == shouldShow)
        {
            setVisible(shouldShow);
        }
    }

    DriverStartButton* DriverStartButton::findIn(QWidget* const scope)
    {
        if (scope == nullptr)
        {
            return nullptr;
        }

        // 按固定对象名找回按钮；本类不声明 Q_OBJECT，用 dynamic_cast 确认真实类型。
        QPushButton* const candidate =
            scope->findChild<QPushButton*>(QString::fromLatin1(kDriverStartButtonObjectName));
        return dynamic_cast<DriverStartButton*>(candidate);
    }

    void DriverStartButton::changeEvent(QEvent* const event)
    {
        QPushButton::changeEvent(event);
        // 语言切换时重写文字与释义；其它事件保持基类处理。
        if (event != nullptr && event->type() == QEvent::LanguageChange)
        {
            retranslate();
        }
    }

    void DriverStartButton::retranslate()
    {
        // 文字与首页体检的“加载驱动”一致；释义说明启动后本页会自动重新读取。
        setText(sourceText(QStringLiteral("加载驱动")));
        setToolTip(sourceText(QStringLiteral("启动 KswordARK 驱动服务，启动后自动重新读取这一页")));
    }

    void DriverStartButton::ensureStartedHook()
    {
        if (m_startedHookInstalled)
        {
            return;
        }

        // mainWindow：发出 r0DriverServiceStarted 的主窗口；暂时找不到就等下次显示或点击时再接。
        MainWindow* const mainWindow = FindMainWindow(this);
        if (mainWindow == nullptr)
        {
            return;
        }
        m_startedHookInstalled = true;

        // 接收者是按钮本身：页面销毁时连接自动断开。只有按钮正在显示（上次结果是驱动没有运行）才重新读取。
        connect(mainWindow, &MainWindow::r0DriverServiceStarted, this, [this]() {
            if (isHidden())
            {
                return;
            }
            setVisible(false);
            if (m_onDriverStarted)
            {
                m_onDriverStarted();
            }
        });
    }
}
