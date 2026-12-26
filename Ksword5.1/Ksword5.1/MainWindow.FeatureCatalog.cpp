#include "MainWindow.h"

// ============================================================
// MainWindow.FeatureCatalog.cpp
// 作用：功能目录与全局搜索“命令条目”的主窗口侧实现。
// - collectFeatureCatalogPages：只读各 Dock 已登记的页面目录，供目录校验与“全部页面”；
// - revealMenuAction：展开标题栏菜单并高亮某项，由用户确认执行（不直接触发）；
// - collectGlobalSearchCommands：菜单项、状态按钮、术语、目录短名四类搜索条目。
// 约束：不创建任何惰性页面，不改变 Dock 或页签位置。
// ============================================================

#include "UI/FeatureCatalog.h"
#include "UI/GlobalUiSearch.h"
#include "UI/PageNavigationCatalog.h"
#include "UI/TermGlossary.h"
#include "Internationalization/LanguageManager.h"

#include "include/ads/DockManager.h"
#include "include/ads/DockWidget.h"

#include <QAction>
#include <QMenu>
#include <QPoint>
#include <QPushButton>
#include <QToolButton>
#include <QToolTip>

namespace
{
    // stripMnemonic 作用：去掉菜单文字里的 & 助记符，保证搜索与显示一致。
    QString stripMnemonic(const QString& text)
    {
        return ks::ui::StripUiSearchMnemonicMarkers(text);
    }
}

QVector<ks::ui::FeatureCatalogPopup::PageRecord> MainWindow::collectFeatureCatalogPages() const
{
    // 与全局搜索、Taskbar 页面总览读同一份登记目录；内存与杂项只取导航值，不取冷正文。
    QVector<ks::ui::FeatureCatalogPopup::PageRecord> records;
    for (ads::CDockWidget* dock : collectSearchableDockWidgets())
    {
        if (dock == nullptr || dock == m_dockLog || dock == m_dockMonitor || dock == m_dockCurrentOp)
        {
            continue;
        }
        const QString key = dock->property("ks_dock_layout_key").toString();
        if (key.isEmpty())
        {
            continue;
        }
        QWidget* const existing = navigationContentForDock(dock);
        const QString dockTitle = dock->windowTitle();

        // Dock 根：目录里 pageId 为空的条目（如“服务”）靠它校验。
        ks::ui::FeatureCatalogPopup::PageRecord root;
        root.dockKey = key;
        root.dockTitle = dockTitle;
        root.pathText = dockTitle;
        records.append(root);

        std::optional<ks::ui::PageNavigationCatalog> catalog;
        if (key == QStringLiteral("memory"))
        {
            catalog = MemoryDock::navigationCatalog(dynamic_cast<MemoryDock*>(existing), false);
        }
        else if (key == QStringLiteral("misc"))
        {
            catalog = MiscDock::navigationCatalog(dynamic_cast<MiscDock*>(existing), false);
        }
        else
        {
            catalog = ks::ui::RegisteredPageNavigationCatalog(key, existing);
        }
        if (!catalog)
        {
            continue;
        }
        // 蓝屏诊断页默认隐藏：与全局搜索目录使用同一条件。
        if (!existing && key == QStringLiteral("misc"))
        {
            for (auto& page : *catalog)
            {
                if (page.id == QStringLiteral("misc.bugcheck"))
                {
                    page.visible = m_currentAppearanceSettings.bugcheckDiagnosticsAutoInstallEnabled
                        || m_bugcheckDiagnosticsInstalledForSession || m_bugcheckDiagnosticsEntryRequestedForSession;
                }
            }
        }
        const auto resolved = ks::ui::ResolvePageNavigationCatalog(*catalog, dockTitle);
        if (!resolved)
        {
            continue;
        }
        for (const auto& page : *resolved)
        {
            if (!page.page.visible)
            {
                continue;
            }
            ks::ui::FeatureCatalogPopup::PageRecord record;
            record.dockKey = key;
            record.dockTitle = dockTitle;
            record.pageId = page.page.id;
            QStringList cleanPath;
            for (const QString& segment : page.path)
            {
                cleanPath.append(stripMnemonic(segment));
            }
            record.pathText = cleanPath.join(QStringLiteral(" › "));
            record.enabled = page.page.enabled;
            records.append(record);
        }
    }
    return records;
}

void MainWindow::revealMenuAction(const QString& actionObjectName)
{
    // 在四个顶级菜单里按名称找动作；找到后展开菜单并高亮，不调用 trigger。
    const QList<QPair<QToolButton*, QMenu*>> menus{
        {m_optionsMenuButton, m_optionsMenu},
        {m_toolsMenuButton, m_toolsMenu},
        {m_windowMenuButton, m_windowMenu},
        {m_githubMenuButton, m_githubMenu}
    };
    for (const auto& pair : menus)
    {
        QToolButton* const button = pair.first;
        QMenu* const menu = pair.second;
        if (button == nullptr || menu == nullptr)
        {
            continue;
        }
        QAction* const action = menu->findChild<QAction*>(actionObjectName);
        if (action == nullptr || !menu->actions().contains(action))
        {
            continue;
        }
        menu->popup(button->mapToGlobal(QPoint(0, button->height())));
        menu->setActiveAction(action);
        return;
    }
}

QVector<ks::ui::UiSearchCommand> MainWindow::collectGlobalSearchCommands()
{
    QVector<ks::ui::UiSearchCommand> commands;
    const QString menuRoot = ks::i18n::sourceText(QStringLiteral("菜单"));

    // ---- 标题栏菜单项：命中后展开菜单并高亮该项，由用户确认执行 ----
    const QList<QPair<QToolButton*, QMenu*>> menus{
        {m_optionsMenuButton, m_optionsMenu},
        {m_toolsMenuButton, m_toolsMenu},
        {m_windowMenuButton, m_windowMenu},
        {m_githubMenuButton, m_githubMenu}
    };
    for (const auto& pair : menus)
    {
        QToolButton* const button = pair.first;
        QMenu* const menu = pair.second;
        if (button == nullptr || menu == nullptr)
        {
            continue;
        }
        const QString menuTitle = stripMnemonic(button->text());
        for (QAction* action : menu->actions())
        {
            if (action == nullptr || action->isSeparator() || !action->isVisible())
            {
                continue;
            }
            const QString actionTitle = stripMnemonic(action->text());
            if (actionTitle.isEmpty())
            {
                continue;
            }
            ks::ui::UiSearchCommand command;
            command.title = actionTitle;
            command.pathText = menuRoot + QStringLiteral(" › ") + menuTitle + QStringLiteral(" › ") + actionTitle;
            command.searchTexts << action->toolTip();
            const QPointer<QToolButton> buttonGuard(button);
            const QPointer<QMenu> menuGuard(menu);
            const QPointer<QAction> actionGuard(action);
            command.activate = [buttonGuard, menuGuard, actionGuard]() {
                if (buttonGuard == nullptr || menuGuard == nullptr || actionGuard == nullptr)
                {
                    return;
                }
                menuGuard->popup(buttonGuard->mapToGlobal(QPoint(0, buttonGuard->height())));
                menuGuard->setActiveAction(actionGuard.data());
            };
            commands.append(command);
        }
    }

    // ---- 右侧状态按钮：命中后聚焦按钮并显示它的悬停说明 ----
    const QString statusRoot = ks::i18n::sourceText(QStringLiteral("状态按钮"));
    const QList<QPushButton*> statusButtons{
        m_uiAccessStatusButton, m_adminStatusButton, m_debugStatusButton,
        m_systemStatusButton, m_r0StatusButton, m_hvmStatusButton, m_ddmaStatusButton
    };
    for (QPushButton* statusButton : statusButtons)
    {
        if (statusButton == nullptr || !statusButton->isVisible())
        {
            continue;
        }
        ks::ui::UiSearchCommand command;
        command.title = statusButton->text();
        command.pathText = statusRoot + QStringLiteral(" › ") + statusButton->toolTip();
        command.searchTexts << statusButton->toolTip();
        const QPointer<QPushButton> guard(statusButton);
        command.activate = [guard]() {
            if (guard == nullptr)
            {
                return;
            }
            guard->setFocus(Qt::ShortcutFocusReason);
            QToolTip::showText(guard->mapToGlobal(QPoint(0, guard->height())), guard->toolTip(), guard.data());
        };
        commands.append(command);
    }

    // ---- 术语：结果第二行直接给出释义；选中后打开相关页面 ----
    const QString termRoot = ks::i18n::sourceText(QStringLiteral("术语"));
    for (const ks::ui::TermGlossaryEntry& term : ks::ui::TermGlossaryEntries())
    {
        const QString definition = ks::ui::TermDefinitionText(term);
        ks::ui::UiSearchCommand command;
        command.title = QString::fromUtf8(term.term);
        command.pathText = termRoot + QStringLiteral(" › ") + definition;
        command.searchTexts << definition;
        const QString dockKey = QString::fromLatin1(term.dockKey);
        const QString pageId = QString::fromLatin1(term.pageId);
        const QPointer<MainWindow> guard(this);
        command.activate = [guard, dockKey, pageId]() {
            if (guard != nullptr && !dockKey.isEmpty())
            {
                guard->navigateToPageTarget(dockKey, pageId, QString());
            }
        };
        commands.append(command);
    }

    // ---- 功能目录短名与别名：如搜“隐藏进程”直接命中“深度隐藏进程检测” ----
    const QString catalogRoot = ks::i18n::sourceText(QStringLiteral("功能目录"));
    for (const ks::ui::FeatureEntry& entry : ks::ui::FeatureCatalogEntries())
    {
        const QString dockKey = QString::fromLatin1(entry.dockKey);
        const QString pageId = QString::fromLatin1(entry.pageId);
        const QString aliases = QString::fromUtf8(entry.aliases);
        if (dockKey.isEmpty() || aliases.isEmpty())
        {
            // 菜单项已由上面的菜单条目覆盖；没有别名的页面已由页面目录搜索覆盖。
            continue;
        }
        ks::ui::UiSearchCommand command;
        command.title = ks::ui::FeatureEntryTitle(entry);
        command.pathText = catalogRoot + QStringLiteral(" › ") + ks::ui::FeatureGroupTitle(entry.group);
        command.searchTexts = aliases.split(QLatin1Char('|'), Qt::SkipEmptyParts);
        const QPointer<MainWindow> guard(this);
        command.activate = [guard, dockKey, pageId]() {
            if (guard != nullptr)
            {
                guard->navigateToPageTarget(dockKey, pageId, QString());
            }
        };
        commands.append(command);
    }
    return commands;
}
