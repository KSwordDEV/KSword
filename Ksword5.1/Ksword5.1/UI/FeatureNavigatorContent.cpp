#include "FeatureNavigatorContent.h"

// ============================================================
// FeatureNavigatorContent.cpp
// 作用：功能目录统一本体的构造、数据模型、分区与条目、快照应用、筛选与折叠。
// 键盘、行安装、分区定位与折叠状态读写见 FeatureNavigatorContentInput.cpp；
// 表头控件与布局、过渡、提示、轨道同步与滚动目标见 FeatureNavigatorContentPresentation.cpp。
// ============================================================

#include "FeatureNavigatorEntryButton.h"
#include "FeatureNavigatorGroupRow.h"
#include "FeatureNavigatorMetrics.h"
#include "FeatureNavigatorMotion.h"
#include "FeatureNavigatorPageTree.h"
#include "FeatureNavigatorTrack.h"
#include "TermGlossary.h"
#include "ThemeBinding.h"
#include "../Internationalization/LanguageManager.h"

#include <QAbstractButton>
#include <QEvent>
#include <QHash>
#include <QLabel>
#include <QLineEdit>
#include <QScrollArea>
#include <QToolButton>

#include <algorithm>

namespace ks::ui
{
    namespace
    {
        // tagsForFlags 作用：把目录标签位转换成带语义的文字标签（当前语言）；是否绘制由行控件按语义决定。
        // 入参 flags：FeatureFlag 组合；返回：高危、实验、需驱动按此顺序的标签。
        QVector<FeatureNavigatorEntryButton::Tag> tagsForFlags(const unsigned flags)
        {
            QVector<FeatureNavigatorEntryButton::Tag> tags;
            if ((flags & FeatureHighRisk) != 0)
            {
                tags.append({ks::i18n::sourceText(QStringLiteral("高危")),
                    FeatureNavigatorEntryButton::TagKind::HighRisk});
            }
            if ((flags & FeatureExperimental) != 0)
            {
                tags.append({ks::i18n::sourceText(QStringLiteral("实验")),
                    FeatureNavigatorEntryButton::TagKind::Experimental});
            }
            if ((flags & FeatureNeedsDriver) != 0)
            {
                tags.append({ks::i18n::sourceText(QStringLiteral("需驱动")),
                    FeatureNavigatorEntryButton::TagKind::NeedsDriver});
            }
            return tags;
        }

        // pageRecordCount 作用：快照里真实页面（非 Dock 根）的数量，作为“全部页面”的计数。
        int pageRecordCount(const QVector<FeatureCatalogPageRecord>& records)
        {
            int count = 0;   // count：页面数。
            for (const FeatureCatalogPageRecord& record : records)
            {
                if (!record.pageId.isEmpty())
                {
                    ++count;
                }
            }
            return count;
        }
    }

    FeatureNavigatorContent::FeatureNavigatorContent(QWidget* parent)
        : QWidget(parent)
    {
        // ---- 本体自身不铺底，色带由宿主绘制 ----
        setObjectName(QStringLiteral("ksFeatureNavigatorContent"));
        setAttribute(Qt::WA_StyledBackground, false);
        setAutoFillBackground(false);
        // 本子树全部文字由 retranslate 明确刷新，语言管理器的兼容扫描在此停止。
        ks::i18n::LanguageManager::instance().setRuntimeTranslationManaged(this, true);
        m_pendingCollapsedKeys = QStringList{sectionKeyText(kGlossarySectionKey), sectionKeyText(kAllPagesSectionKey)};

        // ---- 表头、滚动区与轨道 ----
        createHeaderControls();

        // ---- 全部页面树：行父控件为轨道，三个回调接回本体 ----
        m_pageTree = std::make_unique<FeatureNavigatorPageTree>(m_track);
        m_pageTree->setPageHandler([this](const QString& dockKey, const QString& pageId)
        {
            handlePageTreePage(dockKey, pageId);
        });
        m_pageTree->setDockToggleHandler([this](const int dockIndex, const bool expanded)
        {
            handleDockToggled(dockIndex, expanded);
        });
        m_pageTree->setRowInstaller([this](QAbstractButton* row)
        {
            installRow(row);
        });

        // ---- 10 个分组行：8 个目录分组 + 术语 + 全部页面（窄栏图标需要，构造期就建）----
        for (int group = 0; group < static_cast<int>(FeatureGroup::Count); ++group)
        {
            createSection(group);
        }
        createSection(kGlossarySectionKey);
        createSection(kAllPagesSectionKey);

        // ---- 初始折叠状态与静态计数（收到快照前按“全部可用”估计）----
        for (Section& section : m_sections)
        {
            section.collapsed = m_pendingCollapsedKeys.contains(sectionKeyText(section.key));
        }
        for (const FeatureEntry& entry : FeatureCatalogEntries())
        {
            const int index = sectionIndexForKey(static_cast<int>(entry.group));
            if (index >= 0)
            {
                ++m_sections[index].availableCount;
            }
        }
        const int glossaryIndex = sectionIndexForKey(kGlossarySectionKey);
        if (glossaryIndex >= 0)
        {
            m_sections[glossaryIndex].availableCount = static_cast<int>(TermGlossaryEntries().size());
        }

        // ---- 文字落定并完成第一次轨道布局 ----
        retranslate();
    }

    FeatureNavigatorContent::~FeatureNavigatorContent() = default;

    bool FeatureNavigatorContent::isBuilt() const
    {
        return m_built;
    }

    void FeatureNavigatorContent::ensureBuilt()
    {
        // 重复调用直接返回；构建同步完成。
        if (m_built)
        {
            return;
        }
        m_built = true;

        // ---- 精选条目与术语（全部页面行等分区展开时再建）----
        buildCatalogEntries();
        buildGlossaryEntries();

        // ---- 折叠通道按分区逻辑状态落定（构建前的折叠状态已记在分区上），再刷新文字与快照 ----
        for (const Section& section : m_sections)
        {
            if (m_motion)
            {
                m_motion->setGroup(section.key, section.collapsed ? 0.0 : 1.0);
            }
        }
        retranslate();
        if (m_hasRecords)
        {
            const QVector<FeatureCatalogPageRecord> records = m_records;   // records：拷贝，避免自赋值。
            applyPageRecords(records);
        }
        refreshChildHeights();
        syncTrackSections();
        relayoutTrack();

        // ---- 可见时准备首帧主题，避免先闪旧样式 ----
        if (isVisible())
        {
            PrepareWidgetThemeBindingsForShow(this);
        }
    }

    void FeatureNavigatorContent::applyPageRecords(const QVector<FeatureCatalogPageRecord>& records)
    {
        // ---- 保存快照；全部页面树等需要时再同步 ----
        m_records = records;
        m_hasRecords = true;
        m_pageTreeStale = true;

        // ---- 已构建：精选页面条目查不到即隐藏（不留死链接），不可用即禁用 ----
        if (m_built)
        {
            QHash<QString, int> pageIndex;   // pageIndex：页面键 → 快照下标。
            for (int index = 0; index < m_records.size(); ++index)
            {
                pageIndex.insert(FeatureCatalogPageKey(m_records[index].dockKey, m_records[index].pageId), index);
            }
            for (EntryItem& item : m_entries)
            {
                if (!item.button || item.catalogIndex < 0 || item.menuEntry)
                {
                    continue;
                }
                const auto found = pageIndex.constFind(FeatureCatalogPageKey(item.dockKey, item.pageId));
                item.available = found != pageIndex.cend();
                const FeatureCatalogPageRecord* record = item.available ? &m_records[found.value()] : nullptr;
                item.pathText = record != nullptr ? record->pathText : QString();
                item.button->setEnabled(record != nullptr && record->enabled);
            }
        }

        // ---- 当前分组（窄栏高亮，未构建时也执行）与条目当前页 ----
        updateCurrentSections();

        // ---- 已构建：刷新条目提示（含“当前不可用”）；全部页面展开过时同步树 ----
        if (m_built)
        {
            for (EntryItem& item : m_entries)
            {
                if (item.catalogIndex >= 0)
                {
                    refreshEntryTexts(item);
                }
            }
            const int allPagesIndex = sectionIndexForKey(kAllPagesSectionKey);
            if (m_pageTree && allPagesIndex >= 0
                && (!m_sections[allPagesIndex].collapsed || m_pageTree->areDockNodesBuilt()))
            {
                ensurePageTreeReady();
            }
        }
        applyFilter();
    }

    int FeatureNavigatorContent::createSection(const int key)
    {
        // ---- 分组行：图标、名称由 refreshSectionTexts 刷新；点击路由到 handleGroupRowClicked ----
        Section section;
        section.key = key;
        auto* header = new FeatureNavigatorGroupRow(m_track, FeatureNavigatorGroupRow::Kind::Section, key);
        header->setIconPath(sectionIconPath(key));
        header->setTitle(sectionTitleText(key));
        installRow(header);
        connect(header, &QAbstractButton::clicked, this, [this, key]()
        {
            handleGroupRowClicked(key);
        });
        section.header = header;
        m_sections.append(section);
        return static_cast<int>(m_sections.size()) - 1;
    }

    int FeatureNavigatorContent::createEntry(const int sectionIndex, const bool termEntry)
    {
        // ---- 条目/术语行：父控件为轨道，显隐与位置由轨道决定；点击按按钮反查登记项 ----
        auto* button = new FeatureNavigatorEntryButton(m_track, termEntry
            ? FeatureNavigatorEntryButton::Kind::Term
            : FeatureNavigatorEntryButton::Kind::Entry);
        button->setTextX(navmetrics::kChildTextInset);
        installRow(button);
        connect(button, &QToolButton::clicked, this, [this, button]()
        {
            activateEntry(button);
        });

        // ---- 登记到条目表与所属分区 ----
        EntryItem item;
        item.button = button;
        item.sectionIndex = sectionIndex;
        m_entries.append(item);
        const int entryIndex = static_cast<int>(m_entries.size()) - 1;
        m_sections[sectionIndex].entryIndices.append(entryIndex);
        return entryIndex;
    }

    void FeatureNavigatorContent::buildCatalogEntries()
    {
        // 每组一个分区，条目顺序沿用精选表；“实验室”分组内不画“实验”标签。
        const QVector<FeatureEntry>& catalog = FeatureCatalogEntries();
        for (int catalogIndex = 0; catalogIndex < catalog.size(); ++catalogIndex)
        {
            const FeatureEntry& entry = catalog[catalogIndex];
            const int sectionIndex = sectionIndexForKey(static_cast<int>(entry.group));
            if (sectionIndex < 0)
            {
                continue;
            }
            const int entryIndex = createEntry(sectionIndex, false);
            EntryItem& item = m_entries[entryIndex];
            item.catalogIndex = catalogIndex;
            item.dockKey = QString::fromLatin1(entry.dockKey);
            item.pageId = QString::fromLatin1(entry.pageId);
            item.menuEntry = item.dockKey.isEmpty();
            item.available = true;
            item.button->setExperimentalTagDrawn(entry.group != FeatureGroup::Lab);
        }
    }

    void FeatureNavigatorContent::buildGlossaryEntries()
    {
        // 术语：一句话释义；没有相关页面的术语行禁用。
        const int sectionIndex = sectionIndexForKey(kGlossarySectionKey);
        if (sectionIndex < 0)
        {
            return;
        }
        const QVector<TermGlossaryEntry>& glossary = TermGlossaryEntries();
        for (int glossaryIndex = 0; glossaryIndex < glossary.size(); ++glossaryIndex)
        {
            const int entryIndex = createEntry(sectionIndex, true);
            EntryItem& item = m_entries[entryIndex];
            item.glossaryIndex = glossaryIndex;
            item.dockKey = QString::fromLatin1(glossary[glossaryIndex].dockKey);
            item.pageId = QString::fromLatin1(glossary[glossaryIndex].pageId);
            item.available = true;
            item.button->setEnabled(!item.dockKey.isEmpty());
        }
    }

    void FeatureNavigatorContent::refreshEntryTexts(EntryItem& item)
    {
        if (!item.button)
        {
            return;
        }
        // ---- 精选条目：短名 + 标签；说明不常驻，放进悬停提示与无障碍描述 ----
        if (item.catalogIndex >= 0)
        {
            const FeatureEntry& entry = FeatureCatalogEntries()[item.catalogIndex];
            const QString title = FeatureEntryTitle(entry);       // title：短名。
            const QString summary = FeatureEntrySummary(entry);   // summary：一句话用途。
            const QString tagText = FeatureEntryTagText(entry);   // tagText：“高危 · 需驱动”等完整标签。
            item.button->setEntryText(title, tagsForFlags(entry.flags), summary);

            // 提示：路径（或菜单定位说明）/ 说明 / 标签 / 当前不可用。
            QStringList toolTipLines;
            toolTipLines << (item.menuEntry
                ? ks::i18n::sourceText(QStringLiteral("在标题栏菜单中定位该项"))
                : item.pathText);
            toolTipLines << summary << tagText;
            if (!item.button->isEnabled())
            {
                toolTipLines << ks::i18n::sourceText(QStringLiteral("当前不可用"));
            }
            toolTipLines.removeAll(QString());
            item.button->setToolTip(toolTipLines.join(QLatin1Char('\n')));

            // 筛选文本：短名、别名、用途、路径、标签与分组名，统一转小写。
            QStringList haystackParts;
            haystackParts << title;
            haystackParts << QString::fromUtf8(entry.aliases).split(QLatin1Char('|'), Qt::SkipEmptyParts);
            haystackParts << summary << item.pathText << tagText << FeatureGroupTitle(entry.group);
            item.haystack = haystackParts.join(QLatin1Char(' ')).toLower();
            return;
        }

        // ---- 术语：术语原文 + 当前语言释义（释义本身就是内容，常驻显示）----
        if (item.glossaryIndex >= 0)
        {
            const TermGlossaryEntry& term = TermGlossaryEntries()[item.glossaryIndex];
            const QString termText = QString::fromUtf8(term.term);       // termText：术语原文。
            const QString definition = TermDefinitionText(term);         // definition：当前语言释义。
            item.button->setEntryText(termText, {}, definition);
            item.button->setToolTip(definition);
            item.haystack = (termText + QLatin1Char(' ') + definition).toLower();
        }
    }

    void FeatureNavigatorContent::refreshSectionTexts(Section& section)
    {
        FeatureNavigatorGroupRow* header = section.header;
        if (header == nullptr)
        {
            return;
        }
        // ---- 名称与面板提示（窄栏提示 = 名称，由分组行按呈现切换）----
        header->setTitle(sectionTitleText(section.key));
        header->setPanelToolTip(section.key == kAllPagesSectionKey
            ? ks::i18n::sourceText(QStringLiteral("按 Dock 分层列出全部已登记页面"))
            : ks::i18n::sourceText(QStringLiteral("展开或收起此分组")));

        // ---- 计数：折叠时显示可用数；筛选时显示命中数；展开且不筛选时不显示 ----
        const bool filtering = isFilterActive();   // filtering：筛选是否生效（静止窄栏不生效）。
        const bool participates = section.key != kAllPagesSectionKey || !section.collapsed;
        const int count = filtering ? section.visibleCount : section.availableCount;
        const bool countVisible = filtering ? participates && section.visibleCount > 0 : section.collapsed;
        header->setCount(count, countVisible);
        header->setAccessibleDescription(ks::i18n::sourceText(QStringLiteral("%1 项")).arg(count));
    }

    void FeatureNavigatorContent::updateCurrentSections()
    {
        // ---- 页面键 → 快照下标 ----
        QHash<QString, int> pageIndex;   // pageIndex：页面键 → 快照下标。
        for (int index = 0; index < m_records.size(); ++index)
        {
            pageIndex.insert(FeatureCatalogPageKey(m_records[index].dockKey, m_records[index].pageId), index);
        }

        // ---- 清零；未构建时可用数也按快照重算（窄栏决定显示哪些分组）----
        for (Section& section : m_sections)
        {
            section.containsCurrent = false;
            if (!m_built && section.key < static_cast<int>(FeatureGroup::Count))
            {
                section.availableCount = 0;
            }
        }

        // ---- 精选表：含当前页的分组；菜单项总是可用 ----
        bool anyGroupCurrent = false;   // anyGroupCurrent：是否有精选分组含当前页。
        for (const FeatureEntry& entry : FeatureCatalogEntries())
        {
            const int sectionIndex = sectionIndexForKey(static_cast<int>(entry.group));
            if (sectionIndex < 0)
            {
                continue;
            }
            Section& section = m_sections[sectionIndex];
            if (entry.dockKey == nullptr || entry.dockKey[0] == '\0')
            {
                section.availableCount += m_built ? 0 : 1;
                continue;
            }
            const auto found = pageIndex.constFind(FeatureCatalogPageKey(
                QString::fromLatin1(entry.dockKey), QString::fromLatin1(entry.pageId)));
            if (found == pageIndex.cend())
            {
                continue;
            }
            section.availableCount += m_built ? 0 : 1;
            if (m_records[found.value()].current)
            {
                section.containsCurrent = true;
                anyGroupCurrent = true;
            }
        }

        // ---- 已构建：条目当前页（引导线强调段 + 选中态）----
        if (m_built)
        {
            for (EntryItem& item : m_entries)
            {
                if (!item.button || item.catalogIndex < 0 || item.menuEntry)
                {
                    continue;
                }
                const auto found = pageIndex.constFind(FeatureCatalogPageKey(item.dockKey, item.pageId));
                item.current = found != pageIndex.cend() && m_records[found.value()].current;
                item.button->setChecked(item.current);
            }
        }

        // ---- 全部页面：只在当前页不属于任何精选分组时标出，避免与分组同时高亮 ----
        const int allPagesIndex = sectionIndexForKey(kAllPagesSectionKey);
        if (allPagesIndex >= 0 && !anyGroupCurrent)
        {
            for (const FeatureCatalogPageRecord& record : m_records)
            {
                if (!record.pageId.isEmpty() && record.current)
                {
                    m_sections[allPagesIndex].containsCurrent = true;
                    break;
                }
            }
        }
    }

    void FeatureNavigatorContent::ensurePageTreeReady()
    {
        if (!m_pageTree || !m_hasRecords)
        {
            return;
        }
        // ---- 快照有更新时交给树（签名不变只同步状态）；首次时建好 Dock 节点 ----
        bool rowsChanged = false;   // rowsChanged：树的行集合是否变化。
        if (m_pageTreeStale)
        {
            rowsChanged = m_pageTree->setRecords(m_records);
            m_pageTreeStale = false;
        }
        const bool hadNodes = m_pageTree->areDockNodesBuilt();   // hadNodes：调用前是否已建过 Dock 节点。
        m_pageTree->ensureDockNodesBuilt();

        // ---- 行集合重建：清掉旧 1000+ 通道，按展开状态重新设定 ----
        if (m_motion && (rowsChanged || !hadNodes))
        {
            if (rowsChanged)
            {
                m_motion->clearGroupsFrom(navmetrics::kDockNodeChannelBase);
            }
            for (int dockIndex = 0; dockIndex < m_pageTree->dockCount(); ++dockIndex)
            {
                m_motion->setGroup(FeatureNavigatorPageTree::channelKeyForDock(dockIndex),
                    m_pageTree->isDockExpanded(dockIndex) ? 1.0 : 0.0);
            }
        }
    }

    void FeatureNavigatorContent::setSectionCollapsed(const int sectionIndex, const bool collapsed, const bool notify)
    {
        if (sectionIndex < 0 || sectionIndex >= m_sections.size())
        {
            return;
        }
        // ---- 逻辑状态；全部页面第一次展开时才建 Dock 节点 ----
        Section& section = m_sections[sectionIndex];
        const int key = section.key;   // key：分区编号，也是分组通道键。
        section.collapsed = collapsed;
        if (!m_built)
        {
            // 构建前 collapsedSectionKeys 返回记录的键：同步更新，保存时不丢这次操作。
            const QString keyText = sectionKeyText(key);   // keyText：该分区的保存键。
            m_pendingCollapsedKeys.removeAll(keyText);
            if (collapsed)
            {
                m_pendingCollapsedKeys.append(keyText);
            }
        }
        if (key == kAllPagesSectionKey && !collapsed && m_built)
        {
            ensurePageTreeReady();
        }

        // ---- 面板态可见时播放分组动画，否则直接设定通道 ----
        if (m_motion)
        {
            if (canAnimateGroups())
            {
                m_motion->animateGroup(key, collapsed ? 0.0 : 1.0, navmetrics::kGroupMs);
            }
            else
            {
                m_motion->setGroup(key, collapsed ? 0.0 : 1.0);
            }
        }

        // ---- 重算计数与轨道（动画帧由引擎帧回调驱动）；需要时通知外层保存 ----
        applyFilter();
        if (notify)
        {
            emit sectionCollapseChanged();
        }
    }

    void FeatureNavigatorContent::applyFilter()
    {
        const QString needle = m_filterEdit != nullptr ? m_filterEdit->text().trimmed().toLower() : QString();
        const bool filtering = isFilterActive();   // filtering：筛选是否生效（构建后才有条目；静止窄栏不生效、文字保留）。

        // ---- 构建后：条目逻辑可见 = 已登记 + 命中筛选；筛选时精选条目显示一行说明 ----
        if (m_built)
        {
            for (Section& section : m_sections)
            {
                section.visibleCount = 0;
                if (section.key != kAllPagesSectionKey)
                {
                    section.availableCount = 0;
                }
            }
            for (EntryItem& item : m_entries)
            {
                if (!item.button || item.sectionIndex < 0 || item.sectionIndex >= m_sections.size())
                {
                    continue;
                }
                Section& section = m_sections[item.sectionIndex];
                if (item.available)
                {
                    ++section.availableCount;
                }
                const bool matched = !filtering || item.haystack.contains(needle);
                item.visible = item.available && matched;
                if (item.visible)
                {
                    ++section.visibleCount;
                }
                item.button->setSummaryLineVisible(filtering && item.catalogIndex >= 0);
            }
        }

        // ---- 全部页面：只在展开时参与筛选；计数取快照页面数 ----
        const int allPagesIndex = sectionIndexForKey(kAllPagesSectionKey);
        if (allPagesIndex >= 0)
        {
            Section& allPages = m_sections[allPagesIndex];
            allPages.availableCount = pageRecordCount(m_records);
            allPages.visibleCount = 0;
            if (m_pageTree && m_built && !allPages.collapsed)
            {
                ensurePageTreeReady();
                m_pageTree->setFilter(filtering ? needle : QString());
                allPages.visibleCount = filtering ? m_pageTree->matchCount() : m_pageTree->pageCount();
            }
            else if (m_pageTree && m_pageTree->isFiltering())
            {
                m_pageTree->setFilter(QString());
            }
        }

        // ---- 分组行文字与计数，然后同步轨道并立即重排（筛选变化不播动画）----
        for (Section& section : m_sections)
        {
            refreshSectionTexts(section);
        }
        if (m_heightsWidth != trackLayoutWidth())
        {
            refreshChildHeights();
        }
        syncTrackSections();
        relayoutTrack();
    }

    void FeatureNavigatorContent::activateEntry(const FeatureNavigatorEntryButton* button)
    {
        // 按按钮反查登记项；菜单项只定位菜单，页面项交给主窗口统一跳转。
        for (const EntryItem& item : m_entries)
        {
            if (item.button.data() != button)
            {
                continue;
            }
            // 先把目标拷贝出来再发信号：接收方同步刷新快照时条目表可能变化，信号参数不能引用容器里的字符串。
            const bool menuEntry = item.menuEntry;   // menuEntry：是否为标题栏菜单项。
            const QString dockKey = item.dockKey;    // dockKey：跳转目标 Dock 键（拷贝）。
            const QString pageId = item.pageId;      // pageId：跳转目标页 id 或菜单动作名（拷贝）。
            if (menuEntry)
            {
                emit menuActionRequested(pageId);
            }
            else if (!dockKey.isEmpty())
            {
                emit pageRequested(dockKey, pageId);
            }
            return;
        }
    }

    int FeatureNavigatorContent::sectionIndexForKey(const int key) const
    {
        for (int index = 0; index < m_sections.size(); ++index)
        {
            if (m_sections[index].key == key)
            {
                return index;
            }
        }
        return -1;
    }

    int FeatureNavigatorContent::sectionIndexForRow(const QWidget* row) const
    {
        for (int index = 0; index < m_sections.size(); ++index)
        {
            if (m_sections[index].header == row)
            {
                return index;
            }
        }
        return -1;
    }

    bool FeatureNavigatorContent::isFiltering() const
    {
        return m_filterEdit != nullptr && !m_filterEdit->text().trimmed().isEmpty();
    }

    bool FeatureNavigatorContent::isFilterActive() const
    {
        // 静止窄栏（非展开布局且没有过渡）不参与筛选；收起过渡期间仍按筛选结果收起，落定后才恢复全部分组。
        return m_built && isFiltering() && (m_expandedLayout || m_transitionActive);
    }

    QString FeatureNavigatorContent::sectionKeyText(const int key)
    {
        // 保存键只用小写字母与下划线，跨语言稳定。
        if (key == kGlossarySectionKey)
        {
            return QStringLiteral("glossary");
        }
        if (key == kAllPagesSectionKey)
        {
            return QStringLiteral("all_pages");
        }
        return QStringLiteral("group_") + QString::number(key);
    }

    QString FeatureNavigatorContent::sectionTitleText(const int key)
    {
        if (key == kGlossarySectionKey)
        {
            return ks::i18n::sourceText(QStringLiteral("术语"));
        }
        if (key == kAllPagesSectionKey)
        {
            return ks::i18n::sourceText(QStringLiteral("全部页面"));
        }
        return FeatureGroupTitle(static_cast<FeatureGroup>(key));
    }

    QString FeatureNavigatorContent::sectionIconPath(const int key)
    {
        if (key == kGlossarySectionKey)
        {
            return QStringLiteral(":/Icon/knowledge_book.svg");
        }
        if (key == kAllPagesSectionKey)
        {
            return QStringLiteral(":/Icon/process_tree.svg");
        }
        return FeatureGroupIconPath(static_cast<FeatureGroup>(key));
    }

    void FeatureNavigatorContent::retranslate()
    {
        // ---- 表头文字；搜索按钮只设无障碍名，提示由快捷键登记拥有 ----
        m_titleLabel->setText(ks::i18n::sourceText(QStringLiteral("功能目录")));
        m_filterEdit->setPlaceholderText(ks::i18n::sourceText(QStringLiteral("筛选功能、页面或术语")));
        m_searchButton->setAccessibleName(ks::i18n::sourceText(QStringLiteral("筛选功能、页面或术语")));
        // 固定按钮是纯图标按钮：提示与无障碍名用同一段文字，读屏软件不会读成无名按钮。
        const QString pinText = m_pinned
            ? ks::i18n::sourceText(QStringLiteral("取消固定，收起为左侧图标栏"))
            : ks::i18n::sourceText(QStringLiteral("固定在左侧，与页面并排显示"));   // pinText：固定按钮提示与无障碍名。
        m_pinButton->setToolTip(pinText);
        m_pinButton->setAccessibleName(pinText);
        m_hintsApplied = false;
        applyPresentationHints();
        m_hintsPresentation = m_presentation;
        m_hintsApplied = true;
        m_emptyLabel->setText(ks::i18n::sourceText(QStringLiteral("没有匹配的功能。可换个关键词，或展开“全部页面”。")));

        // ---- 条目、术语与全部页面树（树的名称与路径随下一份快照更新）----
        for (EntryItem& item : m_entries)
        {
            refreshEntryTexts(item);
        }
        if (m_pageTree)
        {
            m_pageTree->retranslate();
        }

        // ---- 分组名、计数与筛选文本变化后重排 ----
        applyFilter();
    }

    void FeatureNavigatorContent::attachMotion(FeatureNavigatorMotion* motion)
    {
        // 借用引擎；按逻辑状态把各分区与 Dock 节点通道落定，之后的动画都从一致的起点出发。
        m_motion = motion;
        if (!m_motion)
        {
            return;
        }
        for (const Section& section : m_sections)
        {
            m_motion->setGroup(section.key, section.collapsed ? 0.0 : 1.0);
        }
        if (m_pageTree && m_pageTree->areDockNodesBuilt())
        {
            for (int dockIndex = 0; dockIndex < m_pageTree->dockCount(); ++dockIndex)
            {
                m_motion->setGroup(FeatureNavigatorPageTree::channelKeyForDock(dockIndex),
                    m_pageTree->isDockExpanded(dockIndex) ? 1.0 : 0.0);
            }
        }
    }

    QWidget* FeatureNavigatorContent::searchButton() const
    {
        return m_searchButton;
    }

    QWidget* FeatureNavigatorContent::toggleButton() const
    {
        return m_toggleButton;
    }

    void FeatureNavigatorContent::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event == nullptr)
        {
            return;
        }
        // ---- 语言切换：先结束动画（文字宽度会变），再刷新全部文字 ----
        if (event->type() == QEvent::LanguageChange)
        {
            if (m_motion)
            {
                m_motion->finishNow();
            }
            retranslate();
            return;
        }
        // ---- 字体变化：结束动画，重排表头并重算行高 ----
        if (event->type() == QEvent::FontChange)
        {
            if (m_motion)
            {
                m_motion->finishNow();
            }
            layoutHeader();
            layoutScrollArea();
            refreshChildHeights();
            syncTrackSections();
            relayoutTrack();
        }
    }
}
