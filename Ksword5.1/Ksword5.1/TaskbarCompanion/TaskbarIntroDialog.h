#pragma once

// TaskbarIntroDialog.h
// 作用：主程序里的 Taskbar 入口窗口（二级工具窗）。
// - “认识 Taskbar”页：以示意图为主介绍 Taskbar 的样子和用途，选择形态并启动；
// - “开机自启”页：为 Taskbar、KSword 主程序和 HUD 选择自启方式，查看状态并可撤销；
// - 固定底栏显示 Taskbar 运行状态，承载“启动 Taskbar / 切换形态”与关闭按钮。
// 导航入口：标题栏“Taskbar”按钮、“工具”菜单中的 Taskbar 与开机自启、功能目录。

#include "TaskbarCompanionLauncher.h"

#include <QDialog>

class QButtonGroup;
class QEvent;
class QLabel;
class QPushButton;
class QShowEvent;
class QTabWidget;

namespace ks::taskbar_companion
{
    class AutostartPanel;
    class TaskbarIllustrationView;

    class TaskbarIntroDialog final : public QDialog
    {
        Q_OBJECT

    public:
        // Page：窗口的两个页签，数值即页签序号。
        enum class Page
        {
            Introduction = 0,
            Autostart = 1
        };

        // 构造函数：建立页签、示意图、形态选择、自启页与固定底栏。
        explicit TaskbarIntroDialog(QWidget* parent = nullptr);

        // showPage：切换到指定页签并显示、置前窗口。
        void showPage(Page page);

    protected:
        // 每次显示时重新读取 Taskbar 的运行状态与保存的形态。
        void showEvent(QShowEvent* event) override;
        // 窗口重新变为活动窗口时也刷新：用户可能在别处退出或启动了 Taskbar。
        void changeEvent(QEvent* event) override;

    private:
        // buildIntroductionPage：创建“认识 Taskbar”页内容（放进共享表单滚动区）。
        QWidget* buildIntroductionPage();
        // buildFooter：创建固定底栏。
        QWidget* buildFooter();
        // selectLayoutMode：输入形态；更新分段选中态、示意图和说明，并刷新底栏。
        void selectLayoutMode(LayoutMode mode);
        // refreshTaskbarState：读取 Taskbar 是否存在、是否运行、当前形态，更新底栏。
        void refreshTaskbarState();
        // launchSelectedLayout：按所选形态启动 Taskbar，或让运行中的 Taskbar 切换形态。
        void launchSelectedLayout();

        QTabWidget* m_tabs = nullptr;                    // 两个页签的容器。
        AutostartPanel* m_autostartPanel = nullptr;      // “开机自启”页。
        QButtonGroup* m_modeGroup = nullptr;             // 形态分段按钮组，按钮 id 即形态枚举值。
        TaskbarIllustrationView* m_modePreview = nullptr; // 所选形态的示意图。
        QLabel* m_modeCaption = nullptr;                 // 所选形态的一句话说明。
        QLabel* m_stateLabel = nullptr;                  // 底栏状态文字。
        QPushButton* m_launchButton = nullptr;           // 启动 Taskbar / 切换形态。
        LayoutMode m_selectedMode = LayoutMode::Docked;  // 当前选择的形态。
        bool m_modeInitialized = false;                  // 是否已按保存的形态初始化选择。
        bool m_switchFailed = false;                     // 最近一次切换形态是否没有生效（Taskbar 写不了配置）。
        LayoutMode m_switchFailedMode = LayoutMode::Docked; // 没有生效的那次请求的形态。
    };

    // showTaskbarIntro：输入父窗口与页签；复用同一个非模态介绍窗并切到指定页签。
    void showTaskbarIntro(QWidget* parent, TaskbarIntroDialog::Page page);
}
