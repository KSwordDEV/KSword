#pragma once

// ============================================================
// BugcheckDiagnosticsActions.h
// 作用：
// 1) 蓝屏诊断“本次安装 / 驱动启动时自动安装 / 切换渲染模式”的共用实现，
//    设置窗口“功能”页和杂项“蓝屏诊断”说明页调用同一组函数，结果文字与日志保持一致；
// 2) 提供只读查询：当前驱动里蓝屏诊断是否已经安装（驱动未运行时不弹任何提示）；
// 3) 提供会话通知：说明页完成安装或写入自动安装配置后，通知主窗口更新蓝屏诊断页签的正文。
//
// 调用方式：
//   ks::settings::bugcheck::startConfigureRequest(页面, KSWORD_ARK_BUGCHECK_DIAGNOSTICS_ACTION_INSTALL,
//       渲染模式, [](const ksword::ark::BugcheckDiagnosticsResult& result) { ... });
//   ks::settings::bugcheck::queryInstalledState(页面, [](const InstalledStateResult& state) { ... });
//   ks::settings::bugcheck::setSessionObserver(主窗口, 处理函数);   // 主窗口只登记一次
//
// 说明：本文件不声明 Q_OBJECT 类，不需要 moc；异步结果一律排队回到界面线程后再回调。
// ============================================================

#include <QString>

#include <functional>

class QObject;
class QWidget;

namespace ksword::ark
{
    struct BugcheckDiagnosticsResult;
}

namespace ks::settings::bugcheck
{
    // SessionEvent 作用：本次会话里蓝屏诊断入口相关的状态变化种类。
    enum class SessionEvent
    {
        AutoInstallChanged,  // 自动安装配置已写入磁盘；回调的 autoInstallEnabled 为新的开关值。
        InstalledForSession  // 当前驱动里已确认安装成功（本次安装完成或查询到已安装）。
    };

    // SessionObserver 作用：主窗口登记的会话通知处理函数。
    // 入参 event：变化种类；autoInstallEnabled：仅 AutoInstallChanged 时有意义。
    using SessionObserver = std::function<void(SessionEvent event, bool autoInstallEnabled)>;

    // setSessionObserver 作用：登记唯一的会话通知处理函数（后登记的覆盖先登记的）。
    // 调用方式：主窗口在界面线程登记一次；context 销毁后通知自动失效。
    // 入参 context：处理函数的生命周期对象（通常是主窗口）；observer：处理函数，可为空表示取消登记。
    void setSessionObserver(QObject* context, SessionObserver observer);

    // notifySessionEvent 作用：在界面线程同步调用已登记的处理函数；没有登记或 context 已销毁时什么也不做。
    // 调用方式：杂项说明页安装成功、写入自动安装配置或查询到已安装后调用。
    // 入参 event：变化种类；autoInstallEnabled：自动安装开关的新值。
    void notifySessionEvent(SessionEvent event, bool autoInstallEnabled);

    // statusText 作用：按当前语言返回自动安装配置说明；busy=true 时返回“正在准备”的说明。
    // 入参 autoInstallEnabled：自动安装开关；busy：是否有安装请求正在执行。返回：说明文字。
    QString statusText(bool autoInstallEnabled, bool busy);

    // busyText 作用：另一次安装或模式切换还没结束时的提示文字。
    QString busyText();

    // installResultText 作用：把安装请求的结果转换成不夸大成功范围的提示文字。
    // 入参 result：驱动返回的完整结果。返回：提示文字。
    QString installResultText(const ksword::ark::BugcheckDiagnosticsResult& result);

    // renderModeResultText 作用：把切换渲染模式请求的结果转换成提示文字，区分“已保存”和“当前驱动已应用”。
    // 入参 result：驱动返回的完整结果；requestedRenderMode：本次请求的模式值。返回：提示文字。
    QString renderModeResultText(
        const ksword::ark::BugcheckDiagnosticsResult& result,
        unsigned long requestedRenderMode);

    // installSucceeded 作用：判断安装请求是否明确成功（传输成功且协议状态为 OK）。
    bool installSucceeded(const ksword::ark::BugcheckDiagnosticsResult& result);

    // saveAutoInstall 作用：读取最新磁盘配置后只改自动安装开关并保存，不提交页面上其它尚未应用的改动。
    // 入参 enabled：新的开关值；errorTextOut：保存失败时写入原因，可为空。
    // 返回：true 表示保存成功；失败时已写错误日志。
    bool saveAutoInstall(bool enabled, QString* errorTextOut);

    // ensureElevatedForInstall 作用：当前不是管理员时说明原因并询问是否以管理员身份重启。
    // 入参 parent：提示框父窗口。返回：true 表示已是管理员，可以继续；false 表示调用方应停止本次操作。
    bool ensureElevatedForInstall(QWidget* parent);

    // isRequestInFlight 作用：是否已有一次安装或模式切换请求在后台等待驱动返回（两个页面共用）。
    bool isRequestInFlight();

    // ResultHandler 作用：后台请求完成后在界面线程收到的回调；入参为驱动返回的完整结果。
    using ResultHandler = std::function<void(const ksword::ark::BugcheckDiagnosticsResult& result)>;

    // startConfigureRequest 作用：在线程池里向当前驱动发送一次安装或模式切换请求，完成后排队回到界面线程。
    // 调用方式：调用方先完成管理员检查，再调用本函数；安装请求的结果会写日志。
    // 入参 context：回调的生命周期对象，销毁后不再回调；action：INSTALL 或 SET_RENDER_MODE；
    //      renderMode：本次请求的渲染模式；onFinished：完成回调。
    // 返回：true 表示已发出；false 表示已有请求在途（未发出，调用方应提示 busyText()）。
    bool startConfigureRequest(
        QObject* context,
        unsigned long action,
        unsigned long renderMode,
        ResultHandler onFinished);

    // InstalledState 作用：只读查询得到的安装状态。
    enum class InstalledState
    {
        NotElevated,       // 当前不是管理员，没有访问驱动。
        DriverUnavailable, // 驱动未运行或打不开，没有发送查询。
        Installed,         // 当前驱动里已经安装。
        NotInstalled,      // 驱动在运行，但没有安装（含上次准备失败）。
        Installing,        // 驱动正在准备安装。
        Unsupported,       // 当前驱动不支持这一协议版本。
        QueryFailed        // 查询请求失败。
    };

    // InstalledStateResult 作用：查询结果与失败时的系统错误码。
    struct InstalledStateResult
    {
        InstalledState state = InstalledState::QueryFailed; // state：安装状态。
        unsigned long win32Error = 0;                       // win32Error：打开驱动或查询失败时的错误码。
    };

    // InstalledStateHandler 作用：查询完成后在界面线程收到的回调。
    using InstalledStateHandler = std::function<void(const InstalledStateResult& result)>;

    // queryInstalledState 作用：只读查询当前驱动里蓝屏诊断是否已经安装。
    // 调用方式：页面显示时调用；不是管理员或驱动未运行时直接回调对应状态，不弹出任何驱动提示。
    // 入参 context：回调的生命周期对象；onFinished：完成回调（界面线程）。
    void queryInstalledState(QObject* context, InstalledStateHandler onFinished);

    // installedStateText 作用：把查询结果转换成一句状态说明。
    QString installedStateText(const InstalledStateResult& result);
}
