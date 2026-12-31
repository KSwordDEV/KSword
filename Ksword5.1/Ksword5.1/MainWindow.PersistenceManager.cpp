#include "MainWindow.h"

// ============================================================
// MainWindow.PersistenceManager.cpp
// 作用：持久化内容管理窗的主窗口侧实现（MainWindow.cpp 已很大，按 MainWindow.FeatureCatalog.cpp 的拆法另开文件）。
// - showPersistenceManagerFromMenu：工具菜单“KSword 留下的内容”触发，首次创建窗口，之后只显示并置前；
// - openPersistenceOwner：管理窗“到原页面处理”的导航，按清单给出的导航键打开负责该条目的页面；
//   跳到主窗口内的页面前先隐藏管理窗（它总在主窗口之上，会盖住目标页面）。
// 约束：只导航，不替用户执行任何删除、停驱动或改设置的动作。
// ============================================================

#include "UI/PersistenceManagerDialog.h"
#include "PluginHost.h"
#include "TaskbarCompanion/TaskbarIntroDialog.h"
#include "Internationalization/LanguageManager.h"

#include <QPoint>
#include <QPushButton>
#include <QToolTip>

// showPersistenceManagerFromMenu 作用：首次调用时创建持久化内容管理窗，之后只显示并置前。
// 调用方式：工具菜单动作触发；无传入传出。窗口关闭只隐藏，检查结果与退出时队列显示保留。
void MainWindow::showPersistenceManagerFromMenu()
{
    // 首次打开：创建窗口，并把“到原页面处理”的导航交给主窗口实现。
    if (!m_persistenceManagerWindow)
    {
        m_persistenceManagerWindow = new ks::ui::PersistenceManagerDialog(this,
            [this](const QString& ownerKey) {
                openPersistenceOwner(ownerKey);
            });
    }
    // 显示并置前；首次显示时页面自动检查一次。
    m_persistenceManagerWindow->show();
    m_persistenceManagerWindow->raise();
    m_persistenceManagerWindow->activateWindow();
}

// openPersistenceOwner 作用：按清单导航键打开负责该条目的页面，由用户在那里还原或删除。
// 调用方式：持久化内容管理窗的“到原页面处理”回调。
// 传入 ownerKey："page:<dockKey>/<pageId>"、"settings"、"plugins"、"autostart"、"r0"；未知键忽略。无返回值。
void MainWindow::openPersistenceOwner(const QString& ownerKey)
{
    // 页面目标：沿用统一跳转入口，不带筛选。
    if (ownerKey.startsWith(QStringLiteral("page:")))
    {
        // target：去掉前缀后的 "<dockKey>/<pageId>"。
        const QString target = ownerKey.mid(5);
        // slashIndex：dockKey 与 pageId 的分隔位置；两段都不能为空。
        const qsizetype slashIndex = target.indexOf(QLatin1Char('/'));
        if (slashIndex > 0 && slashIndex + 1 < target.size())
        {
            // 管理窗挂在主窗口下，总在主窗口之上，主窗口置前也压不过它：先隐藏管理窗，跳转到的页面才不被盖住。
            // 关闭只隐藏，检查结果与选中项都保留，从工具菜单再次打开即可回来。
            if (m_persistenceManagerWindow)
            {
                m_persistenceManagerWindow->hide();
            }
            raise();
            activateWindow();
            navigateToPageTarget(target.left(slashIndex), target.mid(slashIndex + 1), QString());
        }
        return;
    }
    // 设置：打开设置面板（替代任务管理器、文件解锁器右键菜单都在这里关闭）。
    if (ownerKey == QStringLiteral("settings"))
    {
        showSettingsPanelFromMenu();
        return;
    }
    // 插件：打开插件管理窗口。
    if (ownerKey == QStringLiteral("plugins"))
    {
        ks::plugin_host::showPluginManager(this);
        return;
    }
    // 开机自启：打开“工具 → KSword 开机自启”同一窗口的自启页。
    if (ownerKey == QStringLiteral("autostart"))
    {
        ks::taskbar_companion::showTaskbarIntro(this, ks::taskbar_companion::TaskbarIntroDialog::Page::Autostart);
        return;
    }
    // 驱动服务：只把焦点移到标题栏 R0 按钮并提示，不替用户停驱动。
    if (ownerKey == QStringLiteral("r0") && m_r0StatusButton != nullptr)
    {
        raise();
        activateWindow();
        m_r0StatusButton->setFocus(Qt::OtherFocusReason);
        // tipPosition：提示框出现在 R0 按钮正下方。
        const QPoint tipPosition = m_r0StatusButton->mapToGlobal(QPoint(0, m_r0StatusButton->height()));
        QToolTip::showText(tipPosition,
            ks::i18n::sourceText(QStringLiteral("用标题栏的 R0 按钮停用驱动后再删除")), m_r0StatusButton);
    }
}
