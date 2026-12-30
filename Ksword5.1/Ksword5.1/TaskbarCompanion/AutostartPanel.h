#pragma once

// AutostartPanel.h
// 作用：Taskbar 介绍窗中的“开机自启”页。
// - 选择程序（Taskbar / KSword / HUD），列出三种自启方式的前提、登录后效果与当前状态；
// - 选中一种方式后由显式按钮写入或撤销，写入系统设置前弹确认框；
// - 查询和写入都在工作线程执行，界面只展示结果。

#include "AutostartBackend.h"

#include <QWidget>

class QButtonGroup;
class QLabel;
class QPushButton;
class QShowEvent;
class QTableWidget;
class QToolButton;

namespace ks::ui
{
    class AsyncOperation;
}

namespace ks::taskbar_companion
{
    class AutostartPanel final : public QWidget
    {
        Q_OBJECT

    public:
        // 构造函数：建立界面；首次显示时才读取状态，避免打开介绍窗时就访问任务计划程序。
        explicit AutostartPanel(QWidget* parent = nullptr);
        // 析构函数：先关闭两个异步控制器，确保回调不会再访问已销毁的控件。
        ~AutostartPanel() override;

        // setTarget：输入程序；切换分段选中项并重新读取该程序的状态。
        void setTarget(ks::autostart::Target target);

        // refreshStatus：无输入；在工作线程重新读取当前程序三种方式的状态。
        void refreshStatus();

    protected:
        // 首次显示时读取状态。
        void showEvent(QShowEvent* event) override;

    private:
        // buildUi：创建程序选择、方式表格、说明和操作按钮。
        void buildUi();
        // applyStatus：把读取结果填进表格，并刷新说明与按钮。
        void applyStatus(const ks::autostart::TargetStatus& status);
        // updateSelectionDetail：根据选中的方式显示位置、指向和区别说明。
        void updateSelectionDetail();
        // updateActionButtons：按选中方式的状态和忙碌状态启用/禁用写入、撤销按钮。
        void updateActionButtons();
        // runAction：输入 true 写入、false 撤销；确认后提交到工作线程执行。
        void runAction(bool enable);
        // setBusy：输入忙碌状态与提示文字；忙碌期间禁用所有会改动系统的按钮。
        void setBusy(bool busy, const QString& message);
        // showResultMessage：输入状态角色序号与文字，更新底部状态行。
        void showResultMessage(int statusRole, const QString& message);
        // selectedMethod：返回表格当前选中的方式；没有选中时返回 false。
        bool selectedMethod(ks::autostart::Method* method) const;

        QButtonGroup* m_targetGroup = nullptr;    // 程序分段按钮组，按钮 id 即 Target 枚举值。
        QToolButton* m_refreshButton = nullptr;   // 重新读取状态的图标按钮。
        QTableWidget* m_methodTable = nullptr;    // 三种方式的对比表。
        QLabel* m_detailLabel = nullptr;          // 选中方式的位置、指向与区别说明。
        QLabel* m_noticeLabel = nullptr;          // 针对当前程序的提醒（例如重复启用、程序缺失）。
        QPushButton* m_enableButton = nullptr;    // 写入选中方式。
        QPushButton* m_disableButton = nullptr;   // 撤销选中方式。
        QLabel* m_statusLabel = nullptr;          // 最近一次读取或操作的结果。
        ks::ui::AsyncOperation* m_queryOperation = nullptr;  // 状态读取，只保留最新一次请求。
        ks::ui::AsyncOperation* m_actionOperation = nullptr; // 写入/撤销事务，已提交的不会被取消。
        ks::autostart::Target m_target = ks::autostart::Target::Taskbar; // 当前选择的程序。
        ks::autostart::TargetStatus m_status;     // 最近一次读取到的状态。
        bool m_hasStatus = false;                 // m_status 是否对应当前程序的有效结果。
        bool m_busy = false;                      // 是否有读取或写入正在进行。
        bool m_loadedOnce = false;                // 是否已经在首次显示时读取过。
        QString m_pendingActionMessage;           // 刚完成的写入/撤销结果，重新读取完成后继续显示。
        int m_pendingActionRole = 0;              // 上述结果的状态角色（ks::ui::StatusRole 的数值）。
    };
}
