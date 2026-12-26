#pragma once

#include <QHash>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVector>
#include <concepts>
#include <functional>
#include <optional>
#include <mutex>
#include <utility>

class QWidget;
namespace ads { class CDockWidget; }

namespace ks::ui
{
    // Waiting resumes from the value producer's completion, without timer polling.
    enum class PageSearchPreparation { Complete, MorePages, Waiting };

    // Identical normalization for real controls and their cold search values.
    inline QString StripUiSearchMnemonicMarkers(const QString& sourceText)
    {
        QString strippedText;
        strippedText.reserve(sourceText.size());
        for (int charIndex = 0; charIndex < sourceText.size(); ++charIndex)
        {
            const QChar currentChar = sourceText.at(charIndex);
            if (currentChar == QLatin1Char('&'))
            {
                if (charIndex + 1 < sourceText.size() && sourceText.at(charIndex + 1) == QLatin1Char('&'))
                {
                    strippedText.append(QLatin1Char('&'));
                    ++charIndex;
                }
                continue;
            }
            strippedText.append(currentChar);
        }
        return strippedText;
    }

    // A cold factory's actual searchable text, with the real target's stable
    // object name. These are body records, never extra navigation pages.
    struct PageSearchBodyText
    {
        QString text;
        QString targetObjectName;
        QStringList groupTitles;
        bool mnemonic = false;
    };
    // 工厂与目录共同持有的纯值记录；provider只读同源元数据/能力快照，不创建业务UI。
    // id必须在同一个Dock内稳定且唯一，parentId为空表示Dock直属入口。
    struct PageNavigationDescriptor
    {
        QString id;
        QString parentId;
        QString title;
        QStringList searchTexts;
        bool visible = true;
        bool enabled = true;
        bool current = false;
        QVector<PageSearchBodyText> coldBodyTexts;
        bool coldBodyComplete = false;
    };
    using PageNavigationCatalog = QVector<PageNavigationDescriptor>;
    using PageNavigationCatalogProvider = std::function<std::optional<PageNavigationCatalog>(ads::CDockWidget*)>;
    // 只有已证明覆盖原冷页正文的source才能跳过旧搜索准备；纯导航目录不自动具备此能力。
    using PageNavigationCatalogSearchCompleteness = std::function<bool(ads::CDockWidget*)>;
    // 仅接受激活后调用；导航器须复核能力/可见状态、按外到内选页并返回实际页面shell。
    using PageNavigationCatalogNavigator = std::function<QWidget*(ads::CDockWidget*, const QString&)>;


    using PageNavigationCatalogSource = std::function<PageNavigationCatalog(QWidget*)>;
    using PageNavigationCatalogTarget = std::function<QWidget*(QWidget*, const QString&)>;
    // PageNavigationCatalogFilter：跳转到页面后再应用一个筛选 id（如首页体检点进去只看“无签名”）。
    // 入参依次为 Dock 内容控件、页 id、筛选 id；返回 true 表示页面识别并应用了该筛选。
    using PageNavigationCatalogFilter = std::function<bool(QWidget*, const QString&, const QString&)>;
    struct PageNavigationCatalogRegistration
    {
        PageNavigationCatalogSource source;
        PageNavigationCatalogTarget target;
        bool searchComplete = false;
        PageNavigationCatalogFilter filter; // 可选；页面未实现 applyNavigationFilter 时为空。
    };
    // 仅登记EXE内同源工厂的无QObject捕获函数；不在静态初始化阶段求语言/能力或创建UI。
    struct PageNavigationCatalogRegistry
    {
        std::mutex mutex;
        QHash<QString, PageNavigationCatalogRegistration> factories;
    };
    inline PageNavigationCatalogRegistry& PageNavigationFactories()
    {
        static PageNavigationCatalogRegistry registry;
        return registry;
    }
    inline bool RegisterPageNavigationCatalog(const QString& dockKey,
        PageNavigationCatalogSource source, PageNavigationCatalogTarget target, bool searchComplete = false,
        PageNavigationCatalogFilter filter = {})
    {
        if (dockKey.isEmpty() || !source || !target) return false;
        auto& registry = PageNavigationFactories();
        std::lock_guard<std::mutex> lock(registry.mutex);
        if (registry.factories.contains(dockKey)) return false;
        registry.factories.insert(dockKey, {std::move(source), std::move(target), searchComplete, std::move(filter)});
        return true;
    }
    // ApplyRegisteredPageNavigationFilter 作用：
    // - 在页面已跳转到位后，把筛选 id 交给该 Dock 登记的筛选目标；
    // - 调用方式：先完成 NavigateRegisteredPageNavigationCatalog，再调用本函数；
    // - 入参 existing：已创建的 Dock 内容控件；pageId/filterId：页 id 与筛选 id；
    // - 返回：页面识别并应用了筛选为 true；未登记筛选或页面不认识该 id 为 false（只跳转不筛选）。
    inline bool ApplyRegisteredPageNavigationFilter(
        const QString& dockKey, QWidget* existing, const QString& pageId, const QString& filterId)
    {
        if (existing == nullptr || filterId.isEmpty()) return false;
        PageNavigationCatalogFilter filter;
        {
            auto& registry = PageNavigationFactories();
            std::lock_guard<std::mutex> lock(registry.mutex);
            const auto found = registry.factories.constFind(dockKey);
            if (found == registry.factories.cend()) return false;
            filter = found->filter;
        }
        return filter ? filter(existing, pageId, filterId) : false; // 回调在锁外执行，可安全操作界面。
    }
    inline std::optional<PageNavigationCatalog> RegisteredPageNavigationCatalog(
        const QString& dockKey, QWidget* existing)
    {
        PageNavigationCatalogSource source;
        {
            auto& registry = PageNavigationFactories();
            std::lock_guard<std::mutex> lock(registry.mutex);
            const auto found = registry.factories.constFind(dockKey);
            if (found == registry.factories.cend()) return std::nullopt;
            source = found->source;
        }
        return source(existing); // provider在锁外只读元数据/已有状态。
    }
    inline bool RegisteredPageNavigationCatalogSearchComplete(const QString& dockKey)
    {
        auto& registry = PageNavigationFactories();
        std::lock_guard<std::mutex> lock(registry.mutex);
        const auto found = registry.factories.constFind(dockKey);
        return found != registry.factories.cend() && found->searchComplete;
    }
    inline QWidget* NavigateRegisteredPageNavigationCatalog(
        const QString& dockKey, QWidget* existing, const QString& id)
    {
        if (existing == nullptr) return nullptr;
        PageNavigationCatalogTarget target;
        {
            auto& registry = PageNavigationFactories();
            std::lock_guard<std::mutex> lock(registry.mutex);
            const auto found = registry.factories.constFind(dockKey);
            if (found == registry.factories.cend()) return nullptr;
            target = found->target;
        }
        return target(existing, id);
    }
    template<class Dock>
    bool RegisterTypedPageNavigationCatalog(const QString& dockKey, bool searchComplete = false)
    {
        // 页面类型实现了 applyNavigationFilter(pageId, filterId) 时自动登记筛选目标，
        // 未实现的页面保持原样，只支持跳转。
        PageNavigationCatalogFilter filter;
        if constexpr (requires(Dock* dock, const QString& text) { { dock->applyNavigationFilter(text, text) } -> std::convertible_to<bool>; })
        {
            filter = [](QWidget* existing, const QString& pageId, const QString& filterId) -> bool
            {
                auto* dock = dynamic_cast<Dock*>(existing);
                return dock != nullptr && dock->applyNavigationFilter(pageId, filterId);
            };
        }
        return RegisterPageNavigationCatalog(dockKey,
            [](QWidget* existing) { return Dock::navigationCatalog(dynamic_cast<Dock*>(existing)); },
            [](QWidget* existing, const QString& id) -> QWidget*
            {
                auto* dock = dynamic_cast<Dock*>(existing);
                return dock != nullptr ? dock->activateNavigationDescriptor(id) : nullptr;
            }, searchComplete, std::move(filter));
    }

    struct ResolvedPageNavigationDescriptor
    {
        PageNavigationDescriptor page;
        QStringList path;
        int depth = 0;
    };

    // 解析所有父链后输出原工厂顺序；无效schema返回nullopt，调用方保留旧真实目录回退。
    inline std::optional<QVector<ResolvedPageNavigationDescriptor>> ResolvePageNavigationCatalog(
        const PageNavigationCatalog& catalog, const QString& dockTitle)
    {
        QHash<QString, int> ids;
        for (int index = 0; index < catalog.size(); ++index)
        {
            const auto& page = catalog[index];
            if (page.id.isEmpty() || ids.contains(page.id) || page.title.isEmpty()) return std::nullopt;
            if (page.coldBodyComplete)
                for (const auto& text : page.coldBodyTexts)
                    if (text.targetObjectName.isEmpty()) return std::nullopt;
            ids.insert(page.id, index);
        }
        QVector<ResolvedPageNavigationDescriptor> result;
        result.reserve(catalog.size());
        for (const auto& page : catalog)
        {
            ResolvedPageNavigationDescriptor resolved;
            resolved.page = page;
            QStringList path;
            QSet<QString> visited;
            const PageNavigationDescriptor* ancestor = &page;
            bool visible = true;
            bool enabled = true;
            bool current = true;
            while (ancestor != nullptr)
            {
                if (visited.contains(ancestor->id)) return std::nullopt;
                visited.insert(ancestor->id);
                path.prepend(ancestor->title);
                visible = visible && ancestor->visible;
                enabled = enabled && ancestor->enabled;
                current = current && ancestor->current;
                if (ancestor->parentId.isEmpty()) break;
                const auto parent = ids.constFind(ancestor->parentId);
                if (parent == ids.cend()) return std::nullopt;
                ancestor = &catalog[*parent];
            }
            path.prepend(dockTitle);
            resolved.path = std::move(path);
            resolved.depth = static_cast<int>(resolved.path.size()) - 1;
            resolved.page.visible = visible;
            resolved.page.enabled = enabled;
            resolved.page.current = current;
            result.append(std::move(resolved));
        }
        return result;
    }
}
