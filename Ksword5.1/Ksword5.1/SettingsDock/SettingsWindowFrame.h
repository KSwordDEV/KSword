#pragma once

// ============================================================
// SettingsWindowFrame.h
// 作用：
// 1) 设置窗口对话框：记录设置页是否有未应用的改动，关闭（取消按钮、标题栏关闭、Esc）时
//    若有改动，先用确认框询问“应用 / 放弃 / 继续编辑”，避免改动被静默丢弃；
// 2) 设置窗口底栏：未应用提示 +“取消 / 应用 / 确定”，确定=应用成功后关闭，失败时留在窗口；
// 3) 按页 id（各页的 ks_page_tour_id 动态属性）切换到设置窗口的指定页。
//
// 调用方式（MainWindow::showSettingsPanelFromMenu）：
//   ks::settings::SettingsWindowDialog dialog(this);
//   auto* panel = new SettingsDock(&dialog);
//   dialog.attachPanel(panel);
//   layout.addWidget(ks::settings::CreateSettingsWindowFooter(&dialog, panel));
//   ks::settings::SelectSettingsPage(panel, QStringLiteral("online_scan"));
//   dialog.exec();
//
// 说明：本文件不声明 Q_OBJECT，不需要 moc；对话框只重写 QDialog::reject 这一个虚函数。
// ============================================================

#include <QDialog>
#include <QPointer>
#include <QString>

class QWidget;
class SettingsDock;

namespace ks::settings
{
    // SettingsWindowDialog 作用：承载 SettingsDock 的设置窗口，关闭前检查未应用改动。
    class SettingsWindowDialog final : public QDialog
    {
    public:
        // 构造函数：parent 为主窗口；只设置对象名，标题、几何与样式由调用方按原流程设置。
        explicit SettingsWindowDialog(QWidget* parent = nullptr);

        // attachPanel 作用：登记设置面板并跟随它的 pendingChangesChanged 信号记录是否有未应用改动。
        // 入参 panel：本窗口内的设置面板，必须非空；重复调用以最后一次为准。
        void attachPanel(SettingsDock* panel);

        // hasPendingChanges 作用：返回当前是否有未应用的改动。
        bool hasPendingChanges() const;

        // applyPendingChanges 作用：有未应用改动时调用面板的 applySettings 保存；
        // 保存后改动仍未清除即视为保存失败，弹出说明并返回 false。
        // 返回：true 表示没有改动或已保存成功；false 表示保存失败，调用方应留在窗口。
        bool applyPendingChanges();

        // applyAndClose 作用：“确定”按钮的处理：保存成功（或无改动）后关闭窗口，失败时窗口保持打开。
        void applyAndClose();

        // reject 作用：取消按钮、标题栏关闭和 Esc 都会走到这里；有未应用改动时先询问用户。
        // 选择“应用”且保存成功、或选择“放弃”时关闭；选择“继续编辑”时窗口保持打开。
        void reject() override;

    private:
        QPointer<SettingsDock> m_panel;  // m_panel：本窗口的设置面板，窗口关闭后随父对象销毁。
        bool m_hasPendingChanges = false; // m_hasPendingChanges：跟随面板信号的未应用改动标记。
        bool m_closePromptOpen = false;   // m_closePromptOpen：关闭确认框是否正在显示，防止重复弹出。
    };

    // CreateSettingsWindowFooter 作用：创建设置窗口固定底栏（未应用提示 + 取消 / 应用 / 确定）。
    // 入参 dialog：设置窗口；panel：设置面板（提供字号与 applySettings）。
    // 返回：底栏控件，父对象为 dialog，由调用方加入对话框布局。
    QWidget* CreateSettingsWindowFooter(SettingsWindowDialog* dialog, SettingsDock* panel);

    // SelectSettingsPage 作用：按页 id 切换到设置面板的对应页签。
    // 入参 panel：设置面板；pageId：页签控件上 ks_page_tour_id 动态属性的值（如 online_scan、language）。
    // 返回：找到并切换时返回 true；找不到页签控件或页 id 时返回 false，当前页不变。
    bool SelectSettingsPage(SettingsDock* panel, const QString& pageId);
}
