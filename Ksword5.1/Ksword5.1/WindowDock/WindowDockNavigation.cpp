#include "WindowDock.h"

// ============================================================
// WindowDockNavigation.cpp
// 作用：给“窗口”Dock 登记真实的页面目录。
// 背景：原来以 OtherDock 类型登记 window 键，但主窗口传入的是外层 WindowDock，
//      dynamic_cast 失败，导致目录只露出两页、按 id 跳转返回空。
// 规则：一级页签按 initializeUi 的 addTab 顺序一一对应；
//      “窗口列表 / 桌面”下挂内嵌 OtherDock 的两页，id 以 "window.list/" 为前缀。
// ============================================================

#include "../OtherDock/OtherDock.h"
#include "../Internationalization/LanguageManager.h"

#include <QTabWidget>

#include <iterator>

namespace
{
    // WindowTabDefinition：一级页签的稳定 id、语义键（可为空）与源标题。
    struct WindowTabDefinition
    {
        const char* id;          // id：目录 id，同一 Dock 内唯一且稳定。
        const char* languageKey; // languageKey：标题的语义键，空串表示走源文翻译。
        const char* sourceTitle; // sourceTitle：中文源标题，与 addTab 文本一致。
    };

    // kWindowTabs：顺序必须与 WindowDock::initializeUi 的 addTab 顺序一致。
    constexpr WindowTabDefinition kWindowTabs[] = {
        {"window.list", "", "窗口列表 / 桌面"},
        {"window.gui_handles", "", "GUI句柄"},
        {"window.timers", "window.timer.tab", "窗口定时器"},
        {"window.event_hooks", "window.event_hook.tab", "事件 Hook"},
        {"window.session", "", "GUI/Session"},
        {"window.hotkeys", "", "热键/钩子"},
        {"window.clipboard", "", "剪贴板"},
        {"window.display", "", "显示"}
    };

    // kEmbeddedPrefix：内嵌 OtherDock 子页 id 的前缀。
    const QString kEmbeddedPrefix = QStringLiteral("window.list/");

    // definitionTitle 作用：按当前语言返回一级页签的冷目录标题。
    QString definitionTitle(const WindowTabDefinition& definition)
    {
        const QString source = QString::fromUtf8(definition.sourceTitle);
        if (definition.languageKey[0] == '\0')
        {
            return ks::i18n::sourceText(source);
        }
        return ks::i18n::contextText(QString::fromLatin1(definition.languageKey), source);
    }
}

ks::ui::PageNavigationCatalog WindowDock::navigationCatalog(const WindowDock* existing)
{
    // 一级页签：已创建时读取真实标题与可见/可用/当前状态，否则返回冷目录。
    ks::ui::PageNavigationCatalog catalog;
    const QTabWidget* tabs = existing != nullptr ? existing->m_tabWidget : nullptr;
    const int definitionCount = static_cast<int>(std::size(kWindowTabs));
    for (int index = 0; index < definitionCount; ++index)
    {
        ks::ui::PageNavigationDescriptor descriptor;
        descriptor.id = QString::fromLatin1(kWindowTabs[index].id);
        descriptor.title = definitionTitle(kWindowTabs[index]);
        descriptor.current = index == 0;
        if (tabs != nullptr)
        {
            if (index < tabs->count())
            {
                descriptor.title = tabs->tabText(index);
                descriptor.visible = tabs->isTabVisible(index);
                descriptor.enabled = tabs->isTabEnabled(index);
                descriptor.current = tabs->currentIndex() == index;
            }
            else
            {
                descriptor.visible = false;
                descriptor.enabled = false;
                descriptor.current = false;
            }
        }
        catalog.append(descriptor);
    }

    // 内嵌窗口列表的两页挂到“窗口列表 / 桌面”下；id 与父 id 都加前缀，保持同 Dock 内唯一。
    const OtherDock* embedded = existing != nullptr ? existing->m_windowManagementDock : nullptr;
    for (ks::ui::PageNavigationDescriptor child : OtherDock::navigationCatalog(embedded))
    {
        child.id = kEmbeddedPrefix + child.id;
        child.parentId = child.parentId.isEmpty()
            ? QString::fromLatin1(kWindowTabs[0].id)
            : kEmbeddedPrefix + child.parentId;
        catalog.append(child);
    }
    return catalog;
}

QWidget* WindowDock::activateNavigationDescriptor(const QString& id)
{
    if (m_tabWidget == nullptr)
    {
        return nullptr;
    }

    // 内嵌子页：先切到“窗口列表 / 桌面”，再交给 OtherDock 自己的目录切换。
    if (id.startsWith(kEmbeddedPrefix))
    {
        if (m_windowManagementDock == nullptr)
        {
            return nullptr;
        }
        const int hostIndex = m_tabWidget->indexOf(m_windowManagementDock);
        if (hostIndex < 0 || !m_tabWidget->isTabVisible(hostIndex) || !m_tabWidget->isTabEnabled(hostIndex))
        {
            return nullptr;
        }
        m_tabWidget->setCurrentIndex(hostIndex);
        return m_windowManagementDock->activateNavigationDescriptor(id.mid(kEmbeddedPrefix.size()));
    }

    // 一级页签：按定义顺序找到下标，确认页签可见且可用后切换。
    const int definitionCount = static_cast<int>(std::size(kWindowTabs));
    for (int index = 0; index < definitionCount && index < m_tabWidget->count(); ++index)
    {
        if (id != QLatin1String(kWindowTabs[index].id))
        {
            continue;
        }
        if (!m_tabWidget->isTabVisible(index) || !m_tabWidget->isTabEnabled(index))
        {
            return nullptr;
        }
        m_tabWidget->setCurrentIndex(index);
        return m_tabWidget->widget(index);
    }
    return nullptr;
}

namespace
{
    // 用外层 WindowDock 类型登记 window 键，与主窗口实际传入的内容控件一致。
    const bool kWindowDockNavigationRegistered =
        ks::ui::RegisterTypedPageNavigationCatalog<WindowDock>(QStringLiteral("window"));
}
