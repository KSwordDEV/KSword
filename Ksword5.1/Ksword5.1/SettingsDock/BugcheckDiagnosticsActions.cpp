#include "BugcheckDiagnosticsActions.h"

// ============================================================
// BugcheckDiagnosticsActions.cpp
// 作用：实现蓝屏诊断安装、自动安装配置、模式切换结果文字、只读状态查询与会话通知。
// 说明：
// - 原先这些逻辑是设置页的私有成员，杂项说明页无法复用；现在抽成自由函数，两边调用同一份实现；
// - 后台请求只在线程池里调用 ArkDriverClient，结果排队回到应用对象所在的界面线程，
//   再用 QPointer 确认回调对象仍然存在后才回调。
// ============================================================

#include "AppearanceSettings.h"

#include "../Framework.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../Framework/PrivilegeElevationPrompt.h"
#include "../Internationalization/LanguageManager.h"

#include <QCoreApplication>
#include <QMetaObject>
#include <QPointer>
#include <QThreadPool>

#include <atomic>
#include <utility>

namespace ks::settings::bugcheck
{
    namespace
    {
        // g_configureRequestInFlight 作用：两个页面共用的“安装或模式切换请求在途”标记，避免同时发出两次安装。
        std::atomic<bool> g_configureRequestInFlight{ false };

        // SessionObserverSlot 作用：保存主窗口登记的会话通知处理函数及其生命周期对象；只在界面线程读写。
        struct SessionObserverSlot
        {
            QPointer<QObject> context; // context：处理函数的生命周期对象，销毁后自动变空。
            SessionObserver observer;  // observer：处理函数本体。
        };

        // sessionObserverSlot 作用：返回进程内唯一的会话通知登记位置（函数内静态，首次调用时构造）。
        SessionObserverSlot& sessionObserverSlot()
        {
            static SessionObserverSlot slot;
            return slot;
        }

        // postToGuiThread 作用：把一个任务排队到应用对象所在的界面线程执行。
        // 入参 task：要执行的任务。返回：无；应用对象已不存在时直接丢弃任务。
        void postToGuiThread(std::function<void()> task)
        {
            QCoreApplication* const application = QCoreApplication::instance();
            if (application == nullptr)
            {
                return;
            }
            QMetaObject::invokeMethod(
                application,
                [task = std::move(task)]()
                {
                    task();
                },
                Qt::QueuedConnection);
        }

        // logInstallResult 作用：记录一次安装请求的结果，成功写 info，未完成写 warn（含协议状态与 NTSTATUS）。
        // 入参 result：驱动返回的完整结果。
        void logInstallResult(const ksword::ark::BugcheckDiagnosticsResult& result)
        {
            kLogEvent installEvent;
            if (installSucceeded(result))
            {
                info << installEvent
                    << "[BugcheckDiagnostics] 本次蓝屏诊断安装完成, callbackMask=0x"
                    << std::hex
                    << result.response.callbackMask
                    << std::dec
                    << eol;
                return;
            }
            warn << installEvent
                << "[BugcheckDiagnostics] 本次蓝屏诊断安装未完成, win32="
                << result.io.win32Error
                << ", protocol="
                << result.response.status
                << ", ntstatus=0x"
                << std::hex
                << static_cast<unsigned long>(result.response.lastStatus)
                << std::dec
                << eol;
        }
    }

    void setSessionObserver(QObject* const context, SessionObserver observer)
    {
        // 覆盖旧登记：主窗口只有一个，后登记的处理函数生效。
        SessionObserverSlot& slot = sessionObserverSlot();
        slot.context = context;
        slot.observer = std::move(observer);
    }

    void notifySessionEvent(const SessionEvent event, const bool autoInstallEnabled)
    {
        // 没有登记、登记对象已销毁或处理函数为空时什么也不做。
        SessionObserverSlot& slot = sessionObserverSlot();
        if (slot.context.isNull() || !slot.observer)
        {
            return;
        }
        // observerCopy：先复制再调用，处理函数里即使重新登记也不会销毁正在执行的函数对象。
        const SessionObserver observerCopy = slot.observer;
        observerCopy(event, autoInstallEnabled);
    }

    QString statusText(const bool autoInstallEnabled, const bool busy)
    {
        // 忙碌状态优先展示，其次是自动安装配置。
        if (busy)
        {
            return ks::i18n::text(
                QStringLiteral("settings.features.bugcheck.status.installing"),
                QStringLiteral("正在由 R0 工作项准备蓝屏诊断。卸载驱动会安全取消本次准备。"));
        }
        if (autoInstallEnabled)
        {
            return ks::i18n::text(
                QStringLiteral("settings.features.bugcheck.status.auto_enabled"),
                QStringLiteral("已启用自动安装：后续 R0 驱动成功启动后，程序会发送安装 IOCTL。"));
        }
        return ks::i18n::text(
            QStringLiteral("settings.features.bugcheck.status.auto_disabled"),
            QStringLiteral("未配置自动安装。普通 R0 驱动启动不会扫描 BGP 私有函数或注册蓝屏诊断回调。"));
    }

    QString busyText()
    {
        return ks::i18n::text(
            QStringLiteral("settings.features.bugcheck.status.busy"),
            QStringLiteral("蓝屏诊断正在安装或清理，请等待当前操作完成。"));
    }

    QString installResultText(const ksword::ark::BugcheckDiagnosticsResult& result)
    {
        // 旧协议响应已送达驱动；优先解释兼容要求，不把版本拒绝归类为传输失败。
        if (result.unsupported ||
            (result.io.ok &&
             result.response.status == KSWORD_ARK_BUGCHECK_DIAGNOSTICS_STATUS_UNSUPPORTED))
        {
            return ks::i18n::text(
                QStringLiteral("settings.features.bugcheck.status.unsupported"),
                QStringLiteral("当前加载的 R0 驱动不支持蓝屏模式协议。请更新并重新加载驱动后重试。"));
        }
        // 安装成功但补发的模式切换没有生效：模式已保存，当前驱动仍是旧模式。
        if (!result.io.ok && result.io.message == "bugcheck_render_mode_not_applied")
        {
            return ks::i18n::text(
                QStringLiteral("settings.features.bugcheck.status.mode_failed"),
                QStringLiteral("渲染模式已保存，但当前驱动未应用此模式。Win32：%1，状态：%2。"))
                .arg(result.io.win32Error)
                .arg(result.response.status);
        }
        if (!result.io.ok)
        {
            return ks::i18n::text(
                QStringLiteral("settings.features.bugcheck.status.transport_failed"),
                QStringLiteral("安装请求未送达 R0 驱动。Win32 错误：%1。"))
                .arg(result.io.win32Error);
        }
        if (result.response.status == KSWORD_ARK_BUGCHECK_DIAGNOSTICS_STATUS_OK)
        {
            return ks::i18n::text(
                QStringLiteral("settings.features.bugcheck.status.session_installed"),
                QStringLiteral("本次蓝屏诊断已安装。驱动卸载或系统重启后失效。"));
        }
        if (result.response.status == KSWORD_ARK_BUGCHECK_DIAGNOSTICS_STATUS_BUSY)
        {
            return busyText();
        }
        // 0xC00000B5 为超时：R0 的 30 秒预算用完，已停止并清理。
        if (result.response.status ==
                KSWORD_ARK_BUGCHECK_DIAGNOSTICS_STATUS_PREPARATION_FAILED &&
            static_cast<unsigned long>(result.response.lastStatus) == 0xC00000B5UL)
        {
            return ks::i18n::text(
                QStringLiteral("settings.features.bugcheck.status.timeout"),
                QStringLiteral("蓝屏诊断未能在 30 秒安全预算内完成，R0 已停止继续准备并清理临时资源。"));
        }
        return ks::i18n::text(
            QStringLiteral("settings.features.bugcheck.status.preparation_failed"),
            QStringLiteral("蓝屏诊断准备失败，Windows 原生蓝屏和转储不会被修改。NTSTATUS：0x%1。"))
            .arg(static_cast<unsigned long>(result.response.lastStatus), 8, 16, QLatin1Char('0'))
            .toUpper();
    }

    QString renderModeResultText(
        const ksword::ark::BugcheckDiagnosticsResult& result,
        const unsigned long requestedRenderMode)
    {
        // 旧驱动：沿用安装结果里的兼容说明。
        if (result.unsupported ||
            (result.io.ok &&
             result.response.status == KSWORD_ARK_BUGCHECK_DIAGNOSTICS_STATUS_UNSUPPORTED))
        {
            return installResultText(result);
        }
        // 驱动明确回读到目标模式：当前驱动已切换。
        if (result.io.ok &&
            result.response.status == KSWORD_ARK_BUGCHECK_DIAGNOSTICS_STATUS_OK &&
            result.response.renderMode == requestedRenderMode)
        {
            return ks::i18n::text(
                QStringLiteral("settings.features.bugcheck.status.mode_applied"),
                QStringLiteral("当前蓝屏渲染模式已更新。"));
        }
        // 尚未安装或驱动不在线：只保存配置，等下一次安装时生效。
        if ((result.io.ok &&
             result.response.status == KSWORD_ARK_BUGCHECK_DIAGNOSTICS_STATUS_INACTIVE) ||
            (!result.io.ok &&
             (result.io.win32Error == ERROR_FILE_NOT_FOUND ||
              result.io.win32Error == ERROR_PATH_NOT_FOUND ||
              result.io.win32Error == ERROR_SERVICE_NOT_ACTIVE)))
        {
            return ks::i18n::text(
                QStringLiteral("settings.features.bugcheck.status.mode_saved"),
                QStringLiteral("渲染模式已保存，将在下次安装蓝屏诊断时使用。"));
        }
        return ks::i18n::text(
            QStringLiteral("settings.features.bugcheck.status.mode_failed"),
            QStringLiteral("渲染模式已保存，但当前驱动未应用此模式。Win32：%1，状态：%2。"))
            .arg(result.io.win32Error)
            .arg(result.response.status);
    }

    bool installSucceeded(const ksword::ark::BugcheckDiagnosticsResult& result)
    {
        return result.io.ok &&
            result.response.status == KSWORD_ARK_BUGCHECK_DIAGNOSTICS_STATUS_OK;
    }

    bool saveAutoInstall(const bool enabled, QString* const errorTextOut)
    {
        // 读取最新磁盘配置后只改一个字段，避免误提交设置页中尚未点击“应用”的内容。
        ks::settings::AppearanceSettings savedSettings = ks::settings::loadAppearanceSettings();
        savedSettings.bugcheckDiagnosticsAutoInstallEnabled = enabled;
        QString saveErrorText; // saveErrorText：保存失败原因。
        kLogEvent settingsEvent;
        if (!ks::settings::saveAppearanceSettings(savedSettings, &saveErrorText))
        {
            err << settingsEvent
                << "[BugcheckDiagnostics] 保存蓝屏诊断自动安装配置失败: "
                << saveErrorText.toStdString()
                << eol;
            if (errorTextOut != nullptr)
            {
                *errorTextOut = saveErrorText;
            }
            return false;
        }

        info << settingsEvent
            << "[BugcheckDiagnostics] 蓝屏诊断自动安装配置已更新: "
            << (enabled ? "enabled" : "disabled")
            << eol;
        return true;
    }

    bool ensureElevatedForInstall(QWidget* const parent)
    {
        // 已是管理员：直接继续。否则说明原因并询问是否以管理员身份重启，本次操作停止。
        if (ks::ui::isCurrentProcessElevated())
        {
            return true;
        }
        (void)ks::ui::requestAdministratorRestartForFeature(
            parent,
            QStringLiteral("蓝屏诊断本次安装"));
        return false;
    }

    bool isRequestInFlight()
    {
        return g_configureRequestInFlight.load();
    }

    bool startConfigureRequest(
        QObject* const context,
        const unsigned long action,
        const unsigned long renderMode,
        ResultHandler onFinished)
    {
        // 已有请求在途：不再发出第二次，调用方提示稍候。
        bool expectedIdle = false; // expectedIdle：原子交换时期望的“空闲”值。
        if (!g_configureRequestInFlight.compare_exchange_strong(expectedIdle, true))
        {
            return false;
        }

        // guardedContext：回调对象的弱引用，页面在请求期间关闭时不再回调。
        const QPointer<QObject> guardedContext(context);
        QThreadPool::globalInstance()->start(
            [guardedContext, action, renderMode, onFinished = std::move(onFinished)]()
            {
                // 安装请求会在客户端内部轮询到终态（最长约 35 秒），模式切换只发一次。
                const ksword::ark::BugcheckDiagnosticsResult result =
                    ksword::ark::DriverClient().configureBugcheckDiagnostics(action, renderMode);
                g_configureRequestInFlight.store(false);

                // 回到界面线程：先写安装日志，再确认回调对象仍在后回调。
                postToGuiThread([guardedContext, action, result, onFinished]()
                    {
                        if (action == KSWORD_ARK_BUGCHECK_DIAGNOSTICS_ACTION_INSTALL)
                        {
                            logInstallResult(result);
                        }
                        if (guardedContext.isNull() || !onFinished)
                        {
                            return;
                        }
                        onFinished(result);
                    });
            });
        return true;
    }

    void queryInstalledState(QObject* const context, InstalledStateHandler onFinished)
    {
        if (!onFinished)
        {
            return;
        }

        // 不是管理员：不访问驱动，直接回调。
        if (!ks::ui::isCurrentProcessElevated())
        {
            InstalledStateResult notElevated; // notElevated：不访问驱动时的固定结果。
            notElevated.state = InstalledState::NotElevated;
            onFinished(notElevated);
            return;
        }

        // guardedContext：回调对象的弱引用，页面关闭后不再回调。
        const QPointer<QObject> guardedContext(context);
        QThreadPool::globalInstance()->start(
            [guardedContext, onFinished = std::move(onFinished)]()
            {
                InstalledStateResult outcome; // outcome：本次查询结果。
                const ksword::ark::DriverClient driverClient;

                // 先静默打开一次设备：驱动未运行时不触发“启用驱动”等全局提示。
                {
                    const ksword::ark::DriverHandle probeHandle = driverClient.openSilently();
                    if (!probeHandle.isValid())
                    {
                        outcome.state = InstalledState::DriverUnavailable;
                        outcome.win32Error = ::GetLastError();
                    }
                }

                // 驱动可用：发送只读 QUERY，不改变模式也不安装。
                if (outcome.state != InstalledState::DriverUnavailable)
                {
                    const ksword::ark::BugcheckDiagnosticsResult result =
                        driverClient.configureBugcheckDiagnostics(
                            KSWORD_ARK_BUGCHECK_DIAGNOSTICS_ACTION_QUERY);
                    if (result.unsupported ||
                        (result.io.ok &&
                         result.response.status == KSWORD_ARK_BUGCHECK_DIAGNOSTICS_STATUS_UNSUPPORTED))
                    {
                        outcome.state = InstalledState::Unsupported;
                    }
                    else if (!result.io.ok)
                    {
                        outcome.state = InstalledState::QueryFailed;
                        outcome.win32Error = result.io.win32Error;
                    }
                    else if (result.response.status == KSWORD_ARK_BUGCHECK_DIAGNOSTICS_STATUS_BUSY)
                    {
                        outcome.state = InstalledState::Installing;
                    }
                    else if (result.response.status == KSWORD_ARK_BUGCHECK_DIAGNOSTICS_STATUS_OK &&
                        (result.response.stateFlags & KSWORD_ARK_BUGCHECK_DIAGNOSTICS_STATE_INSTALLED) != 0)
                    {
                        outcome.state = InstalledState::Installed;
                    }
                    else
                    {
                        outcome.state = InstalledState::NotInstalled;
                    }
                }

                // 回到界面线程再回调。
                postToGuiThread([guardedContext, outcome, onFinished]()
                    {
                        if (guardedContext.isNull())
                        {
                            return;
                        }
                        onFinished(outcome);
                    });
            });
    }

    QString installedStateText(const InstalledStateResult& result)
    {
        // 每种状态一句话：先说当前情况，错误码放在最后的括号里。
        switch (result.state)
        {
        case InstalledState::NotElevated:
            return ks::i18n::sourceText(
                QStringLiteral("当前不是管理员权限，读取不到驱动里的安装状态。"));
        case InstalledState::DriverUnavailable:
            return ks::i18n::sourceText(
                QStringLiteral("驱动未运行，蓝屏诊断未安装。"));
        case InstalledState::Installed:
            return ks::i18n::sourceText(
                QStringLiteral("已安装，驱动卸载或系统重启后失效。"));
        case InstalledState::NotInstalled:
            return ks::i18n::sourceText(QStringLiteral("未安装。"));
        case InstalledState::Installing:
            return ks::i18n::sourceText(QStringLiteral("正在安装，请稍候。"));
        case InstalledState::Unsupported:
            return ks::i18n::text(
                QStringLiteral("settings.features.bugcheck.status.unsupported"),
                QStringLiteral("当前加载的 R0 驱动不支持蓝屏模式协议。请更新并重新加载驱动后重试。"));
        case InstalledState::QueryFailed:
            break;
        }
        return ks::i18n::sourceText(QStringLiteral("读取安装状态失败（错误 %1）。"))
            .arg(result.win32Error);
    }
}
