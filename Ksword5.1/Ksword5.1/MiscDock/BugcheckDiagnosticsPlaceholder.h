#pragma once

// ============================================================
// BugcheckDiagnosticsPlaceholder.h
// 作用：
// 1) 杂项“蓝屏诊断”页签在尚未安装时显示的说明页；
// 2) 页面上直接提供“本次安装”和“驱动安装时自动安装蓝屏诊断”两个操作，
//    与设置窗口“功能”页的同名按钮调用同一份实现（SettingsDock/BugcheckDiagnosticsActions）；
// 3) 显示当前驱动里是否已经安装（页面显示时只读查询，驱动未运行时不弹提示）；
// 4) 保留“打开设置”按钮，点击后交给调用方（MiscDock 发出 bugcheckSettingsRequested）。
//
// 调用方式（MiscDock::initializeBugcheckPlaceholder）：
//   m_bugcheckPlaceholderWidget = new ks::misc::BugcheckDiagnosticsPlaceholder(打开设置回调, 宿主控件);
//
// 安装成功、写入自动安装配置或查询到已安装后，经会话通知交给主窗口，主窗口把页签正文换成真实页面。
// 说明：本类不声明 Q_OBJECT，不需要 moc；只重写 showEvent。
// ============================================================

#include "../UI/ThemeStatusRole.h"

#include <QWidget>

#include <functional>

class QLabel;
class QPushButton;
class QShowEvent;

namespace ks::settings::bugcheck
{
    struct InstalledStateResult;
}

namespace ks::misc
{
    // BugcheckDiagnosticsPlaceholder 作用：未安装时的蓝屏诊断说明页（含安装操作与当前状态）。
    class BugcheckDiagnosticsPlaceholder final : public QWidget
    {
    public:
        // 构造函数：
        // - openSettingsHandler：点击“打开设置”时调用，可为空（为空时按钮仍显示但不做事）；
        // - parent：宿主控件（杂项页签的占位控件）。
        BugcheckDiagnosticsPlaceholder(std::function<void()> openSettingsHandler, QWidget* parent);

    protected:
        // showEvent 作用：每次显示时重新读取当前安装状态（安装进行中时不打断）。
        void showEvent(QShowEvent* event) override;

    private:
        // refreshInstalledState 作用：发起一次只读状态查询；已有查询在途或正在安装时跳过。
        void refreshInstalledState();

        // applyInstalledState 作用：把查询结果写到状态行；查询到已安装时通知主窗口显示真实页面。
        void applyInstalledState(const ks::settings::bugcheck::InstalledStateResult& result);

        // installForCurrentSession 作用：“本次安装”按钮：检查管理员权限后后台发送安装请求，结果写到状态行。
        void installForCurrentSession();

        // enableAutoInstall 作用：“驱动安装时自动安装蓝屏诊断”按钮：只写入自动安装开关并通知主窗口。
        void enableAutoInstall();

        // setBusy 作用：安装进行中禁用两个操作按钮，并在状态行下方显示进度行。
        void setBusy(bool busy);

        // setStateText 作用：写入状态行“当前状态：…”文字并设置颜色语义。
        // 入参 detailText：状态说明（不含前缀）；statusRole：文字颜色语义。
        void setStateText(const QString& detailText, ks::ui::StatusRole statusRole);

        std::function<void()> m_openSettingsHandler;       // m_openSettingsHandler：“打开设置”的处理函数。
        QLabel* m_stateLabel = nullptr;                    // m_stateLabel：当前状态与操作结果。
        QPushButton* m_installButton = nullptr;            // m_installButton：“本次安装”。
        QPushButton* m_autoInstallButton = nullptr;        // m_autoInstallButton：“驱动安装时自动安装蓝屏诊断”。
        QPushButton* m_openSettingsButton = nullptr;       // m_openSettingsButton：“打开设置”。
        bool m_busy = false;                               // m_busy：安装请求是否在途。
        bool m_queryRunning = false;                       // m_queryRunning：状态查询是否在途。
    };
}
