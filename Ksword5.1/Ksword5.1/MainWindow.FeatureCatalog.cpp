#include "MainWindow.h"

// ============================================================
// MainWindow.FeatureCatalog.cpp
// 作用：功能目录侧栏与全局搜索“命令条目”的主窗口侧实现。
// - initFeatureNavigator：建立工作区行（左侧常驻功能目录 + 右侧 Dock 管理器），判定首次使用；
// - connectFeatureNavigatorRefreshTriggers：Dock 切换/布局恢复时合并刷新侧栏，不轮询；
// - collectFeatureCatalogPages：只读各 Dock 已登记的页面目录，供目录校验、当前页与“全部页面”；
// - revealMenuAction：展开标题栏菜单并高亮某项，由用户确认执行（不直接触发）；
// - collectGlobalSearchCommands：菜单项、状态按钮、术语、目录短名四类搜索条目。
// 约束：不创建任何惰性页面，不改变 Dock 或页签位置，侧栏状态不写入 ADS 布局文件。
// ============================================================

#include "UI/FeatureCatalog.h"
#include "UI/FeatureNavigator.h"
#include "UI/GlobalUiSearch.h"
#include "UI/PageNavigationCatalog.h"
#include "UI/TermGlossary.h"
#include "Internationalization/LanguageManager.h"

#include "include/ads/DockAreaWidget.h"
#include "include/ads/DockManager.h"
#include "include/ads/DockWidget.h"
#include "include/ads/FloatingDockContainer.h"

#include <QAction>
#include <QFileInfo>
#include <QHash>
#include <QHBoxLayout>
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

QWidget* MainWindow::initFeatureNavigator()
{
    // ---- 工作区行：根布局第 1 行，只负责横向排列，不画底 ----
    m_mainWorkspaceRow = new QWidget(m_mainRootContainer);
    m_mainWorkspaceRow->setObjectName(QStringLiteral("ksMainWorkspaceRow"));
    m_mainWorkspaceRow->setAttribute(Qt::WA_StyledBackground, false);
    m_mainWorkspaceRow->setAutoFillBackground(false);
    QHBoxLayout* const rowLayout = new QHBoxLayout(m_mainWorkspaceRow);
    rowLayout->setContentsMargins(0, 0, 0, 0);
    rowLayout->setSpacing(0);

    // ---- 侧栏在 Dock 管理器左边；Dock 管理器由构造函数随后加入同一布局 ----
    m_featureNavigator = new ks::ui::FeatureNavigator(m_mainWorkspaceRow);
    rowLayout->addWidget(m_featureNavigator, 0);

    // 救援实例只借用界面：可读取偏好，但不写回主实例的设置。
    const bool rescueDesktop = qApp != nullptr && qApp->property("ksword_rescue_desktop").toBool();
    m_featureNavigator->setPersistenceEnabled(!rescueDesktop);

    // 首次使用判定必须在恢复 ADS 布局之前：布局文件每次正常退出都会写入，是“用过 KSword”的可靠信号；
    // 侧栏自己的设置存在时以设置为准（重置停靠布局不会让老用户被当成新用户）。
    // 两者都没有才算真正的首次使用；结果在任何写入之前记下，首次运行引导的自动弹出也只看它。
    const bool layoutFileExists = QFileInfo::exists(resolveDockLayoutConfigPath());
    m_featureFirstRunSession = m_featureNavigator->restoreSavedState(!layoutFileExists);
    m_featureNavigator->setPageProvider([this]()
    {
        return collectFeatureCatalogPages();
    });

    // ---- 选中条目：页面走统一跳转入口；菜单项只展开菜单并高亮 ----
    connect(m_featureNavigator, &ks::ui::FeatureNavigator::pageRequested, this,
        [this](const QString& dockKey, const QString& pageId)
        {
            navigateFromFeatureNavigator(dockKey, pageId);
        });
    connect(m_featureNavigator, &ks::ui::FeatureNavigator::menuActionRequested, this,
        [this](const QString& actionName)
        {
            revealMenuAction(actionName);
        });
    return m_mainWorkspaceRow;
}

void MainWindow::connectFeatureNavigatorRefreshTriggers()
{
    if (m_pDockManager == nullptr || m_featureNavigator == nullptr)
    {
        return;
    }
    // connectArea 作用：某个 Dock 区切换当前页签时请求侧栏合并刷新（当前页高亮、惰性页可用状态）。
    const QPointer<ks::ui::FeatureNavigator> navigator(m_featureNavigator);
    const auto connectArea = [this, navigator](ads::CDockAreaWidget* area)
    {
        if (area == nullptr || area->property("ksword_feature_navigator_connected").toBool())
        {
            return;
        }
        area->setProperty("ksword_feature_navigator_connected", true);
        connect(area, &ads::CDockAreaWidget::currentChanged, this, [navigator](int)
        {
            if (navigator)
            {
                navigator->requestRefresh();
            }
        });
    };

    // 已有的 Dock 区立即接上，之后新建的（浮动、拖动、恢复布局）由 dockAreaCreated 接上。
    for (ads::CDockAreaWidget* area : m_pDockManager->findChildren<ads::CDockAreaWidget*>())
    {
        connectArea(area);
    }
    for (ads::CFloatingDockContainer* floatingWidget : m_pDockManager->floatingWidgets())
    {
        if (floatingWidget == nullptr)
        {
            continue;
        }
        for (ads::CDockAreaWidget* area : floatingWidget->findChildren<ads::CDockAreaWidget*>())
        {
            connectArea(area);
        }
    }
    connect(m_pDockManager, &ads::CDockManager::dockAreaCreated, this, connectArea);
    connect(m_pDockManager, &ads::CDockManager::stateRestored, this, [navigator]()
    {
        if (navigator)
        {
            navigator->requestRefresh();
        }
    });
    // R0 服务确认启动后，依赖驱动的页面可能变为可用，同样合并刷新一次。
    connect(this, &MainWindow::r0DriverServiceStarted, this, [navigator]()
    {
        if (navigator)
        {
            navigator->requestRefresh();
        }
    });
    m_featureNavigator->requestRefresh();
}

void MainWindow::navigateFromFeatureNavigator(const QString& dockKey, const QString& pageId)
{
    // 与首页、全局搜索共用同一条跳转路径；Dock 内子页切换没有 ADS 信号，跳转后主动刷新高亮。
    navigateToPageTarget(dockKey, pageId, QString());
    if (m_featureNavigator != nullptr)
    {
        m_featureNavigator->requestRefresh();
    }
}

QVector<ks::ui::FeatureCatalogPageRecord> MainWindow::collectFeatureCatalogPages() const
{
    // 与全局搜索、Taskbar 页面总览读同一份登记目录；内存与杂项只取导航值，不取冷正文。
    QVector<ks::ui::FeatureCatalogPageRecord> records;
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
        // dockCurrent：Dock 是所在区域的当前页签且未关闭，才可能包含“当前页”。
        const bool dockCurrent = dock->isCurrentTab() && !dock->isClosed();

        // Dock 根：目录里 pageId 为空的条目（如“服务”）靠它校验。
        ks::ui::FeatureCatalogPageRecord root;
        root.dockKey = key;
        root.dockTitle = dockTitle;
        root.pathText = dockTitle;
        root.current = dockCurrent;
        // Dock 根：没有父页、深度 0，树节点直接显示 Dock 标题。
        root.title = dockTitle;
        root.depth = 0;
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
        // 蓝屏诊断页签现在始终可见（未安装时显示说明页和“打开设置”），目录不再按安装状态隐藏它。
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
            ks::ui::FeatureCatalogPageRecord record;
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
            // 当前页：所属 Dock 是当前页签，且目录登记该页为 Dock 内的当前页。
            record.current = dockCurrent && page.page.current;
            // 树结构：父页 id、路径深度（顶层页为 1）与去助记符的叶子标题，只读目录值，不创建页面。
            record.parentId = page.page.parentId;
            record.depth = page.depth;
            record.title = stripMnemonic(page.page.title);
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

    // ---- 菜单项的搜索别名：功能目录里登记了别名的条目，其 pageId 就是菜单动作的 objectName ----
    // menuActionAliases：objectName → 别名串（竖线分隔），供下面每个菜单动作补充搜索词。
    QHash<QString, QString> menuActionAliases;
    for (const ks::ui::FeatureEntry& catalogEntry : ks::ui::FeatureCatalogEntries())
    {
        const QString catalogPageId = QString::fromLatin1(catalogEntry.pageId);
        const QString catalogAliases = QString::fromUtf8(catalogEntry.aliases);
        if (!catalogPageId.isEmpty() && !catalogAliases.isEmpty())
        {
            menuActionAliases.insert(catalogPageId, catalogAliases);
        }
    }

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
            // 功能目录里登记了别名的菜单项，别名也参与搜索（如搜“持久化”命中“KSword 留下的内容”）。
            const QString actionAliases = menuActionAliases.value(action->objectName());
            if (!actionAliases.isEmpty())
            {
                command.searchTexts += actionAliases.split(QLatin1Char('|'), Qt::SkipEmptyParts);
            }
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
