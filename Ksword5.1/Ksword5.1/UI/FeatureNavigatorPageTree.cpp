#include "FeatureNavigatorPageTree.h"

// ============================================================
// FeatureNavigatorPageTree.cpp
// 作用：“全部页面”分区按 Dock 分层的树：模型、懒创建行、筛选扁平化与 Dock 展开记忆。
// 数据：只读页面快照（FeatureCatalogPageRecord），不创建任何页面；Dock 根记录只提供节点名称。
// 约束：行父控件是轨道，本类只持 QPointer；签名变化时旧行 hide + deleteLater；析构不删行。
// ============================================================

#include "FeatureNavigatorEntryButton.h"
#include "FeatureNavigatorGroupRow.h"
#include "FeatureNavigatorMetrics.h"
#include "../Internationalization/LanguageManager.h"

#include <QAbstractButton>
#include <QSet>
#include <QStringList>
#include <QWidget>

#include <algorithm>
#include <utility>

namespace ks::ui
{
    namespace
    {
        // lastPathSegment 作用：叶子标题缺失时，从“内核 › I/O管理 › SSDT”取最后一段。
        // 入参 pathText：完整路径；返回：最后一段（去空白），无法拆分时返回原串。
        QString lastPathSegment(const QString& pathText)
        {
            const QStringList parts = pathText.split(QStringLiteral(" › "), Qt::SkipEmptyParts);
            return parts.isEmpty() ? pathText : parts.last().trimmed();
        }
    }

    FeatureNavigatorPageTree::FeatureNavigatorPageTree(QWidget* rowParent)
        : m_rowParent(rowParent)
    {
        // 只记录行父控件；任何行都等到分区展开或参与筛选时才创建。
    }

    FeatureNavigatorPageTree::~FeatureNavigatorPageTree()
    {
        // ---- 行随轨道稍后释放：先断开点击连接，期间不得回调到已析构的本对象 ----
        for (const DockNode& dock : m_docks)
        {
            if (FeatureNavigatorGroupRow* row = dock.row.data())
            {
                QObject::disconnect(row, &QAbstractButton::clicked, nullptr, nullptr);
            }
        }
        for (const PageNode& page : m_pages)
        {
            if (FeatureNavigatorEntryButton* row = page.row.data())
            {
                QObject::disconnect(row, &QAbstractButton::clicked, nullptr, nullptr);
            }
        }

        // ---- 清空回调，避免残留闭包持有本体 ----
        m_pageHandler = nullptr;
        m_dockToggleHandler = nullptr;
        m_rowInstaller = nullptr;
    }

    void FeatureNavigatorPageTree::setPageHandler(PageHandler handler)
    {
        m_pageHandler = std::move(handler);
    }

    void FeatureNavigatorPageTree::setDockToggleHandler(DockToggleHandler handler)
    {
        m_dockToggleHandler = std::move(handler);
    }

    void FeatureNavigatorPageTree::setRowInstaller(RowInstaller installer)
    {
        m_rowInstaller = std::move(installer);
    }

    bool FeatureNavigatorPageTree::setRecords(const QVector<FeatureCatalogPageRecord>& records)
    {
        // ---- 签名不变：只同步可用、当前页与 Dock 计数；未切换过的 Dock 跟随当前页 ----
        const QString signature = signatureFor(records);   // signature：本次快照签名。
        if (signature == m_signature)
        {
            return syncStates(records);
        }

        // ---- 签名变化：删除旧行，重建模型；已建过节点时立即重建节点行与已展开 Dock 的页面行 ----
        const bool nodesWereBuilt = m_dockNodesBuilt;   // nodesWereBuilt：重建前是否已建过 Dock 节点行。
        clearRows();
        rebuildModel(records);
        m_signature = signature;
        if (nodesWereBuilt)
        {
            ensureDockNodesBuilt();
        }

        // ---- 筛选中：按新模型重新计算命中，并补建命中页面的行 ----
        applyFilterMatches();
        if (isFiltering())
        {
            for (int index = 0; index < m_pages.size(); ++index)
            {
                if (m_pages[index].matched)
                {
                    ensurePageRow(index);
                }
            }
        }
        return true;
    }

    void FeatureNavigatorPageTree::setFilter(const QString& needle)
    {
        // ---- 归一化：小写、去首尾空白；没有变化时直接返回 ----
        const QString normalized = needle.trimmed().toLower();   // normalized：本次筛选文字。
        if (normalized == m_needle)
        {
            return;
        }
        const bool wasFiltering = isFiltering();   // wasFiltering：切换前是否处于筛选（扁平）模式。
        m_needle = normalized;
        applyFilterMatches();

        // ---- 筛选：补建命中页面的行，全部已建行切到扁平显示（完整路径、行内 x = 16）----
        if (isFiltering())
        {
            for (int index = 0; index < m_pages.size(); ++index)
            {
                if (m_pages[index].matched)
                {
                    ensurePageRow(index);
                }
            }
            if (!wasFiltering)
            {
                for (PageNode& page : m_pages)
                {
                    applyPageRowMode(page, true);
                }
            }
        }
        else if (wasFiltering)
        {
            // ---- 回到树状：已建行恢复叶子名与按深度缩进 ----
            for (PageNode& page : m_pages)
            {
                applyPageRowMode(page, false);
            }
        }

        // ---- Dock 节点计数随筛选变化 ----
        for (DockNode& dock : m_docks)
        {
            refreshDockRowTexts(dock);
        }
    }

    QString FeatureNavigatorPageTree::filterNeedle() const
    {
        return m_needle;
    }

    bool FeatureNavigatorPageTree::isFiltering() const
    {
        return !m_needle.isEmpty();
    }

    void FeatureNavigatorPageTree::ensureDockNodesBuilt()
    {
        // 重复调用直接返回；已展开的 Dock 同时建好页面行。
        if (m_dockNodesBuilt)
        {
            return;
        }
        m_dockNodesBuilt = true;
        for (int index = 0; index < m_docks.size(); ++index)
        {
            ensureDockRow(index);
            if (m_docks[index].expanded)
            {
                ensurePageRows(index);
            }
        }
    }

    bool FeatureNavigatorPageTree::areDockNodesBuilt() const
    {
        return m_dockNodesBuilt;
    }

    void FeatureNavigatorPageTree::setDockExpanded(const int dockIndex, const bool expanded)
    {
        if (dockIndex < 0 || dockIndex >= m_docks.size())
        {
            return;
        }
        // 用户操作：记入本次会话的展开记忆（只在内存，不写设置）。
        DockNode& dock = m_docks[dockIndex];
        m_dockExpandedByKey.insert(dock.dockKey, expanded);
        if (dock.expanded == expanded)
        {
            return;
        }
        dock.expanded = expanded;

        // 首次展开时建页面行；计数只在收起时显示，随之刷新。
        if (expanded && m_dockNodesBuilt)
        {
            ensurePageRows(dockIndex);
        }
        refreshDockRowTexts(dock);
    }

    void FeatureNavigatorPageTree::toggleDock(const int dockIndex)
    {
        if (dockIndex < 0 || dockIndex >= m_docks.size())
        {
            return;
        }
        // 切换后通知本体播放或设定分组通道并同步轨道。
        const bool expanded = !m_docks[dockIndex].expanded;   // expanded：切换后的状态。
        setDockExpanded(dockIndex, expanded);
        if (m_dockToggleHandler)
        {
            m_dockToggleHandler(dockIndex, expanded);
        }
    }

    bool FeatureNavigatorPageTree::isDockExpanded(const int dockIndex) const
    {
        return dockIndex >= 0 && dockIndex < m_docks.size() && m_docks[dockIndex].expanded;
    }

    int FeatureNavigatorPageTree::dockCount() const
    {
        return static_cast<int>(m_docks.size());
    }

    int FeatureNavigatorPageTree::dockIndexForRow(const QWidget* row) const
    {
        if (row == nullptr)
        {
            return -1;
        }
        // Dock 节点行直接对应；页面行按所属 Dock 键回查。
        for (int index = 0; index < m_docks.size(); ++index)
        {
            if (m_docks[index].row.data() == row)
            {
                return index;
            }
        }
        for (const PageNode& page : m_pages)
        {
            if (page.row.data() == row)
            {
                return dockIndexForKey(page.dockKey);
            }
        }
        return -1;
    }

    FeatureNavigatorGroupRow* FeatureNavigatorPageTree::dockRow(const int dockIndex) const
    {
        if (dockIndex < 0 || dockIndex >= m_docks.size())
        {
            return nullptr;
        }
        return m_docks[dockIndex].row.data();
    }

    int FeatureNavigatorPageTree::channelKeyForDock(const int dockIndex)
    {
        return navmetrics::kDockNodeChannelBase + dockIndex;
    }

    QVector<FeatureNavigatorTrackChild> FeatureNavigatorPageTree::buildTrackChildren() const
    {
        QVector<FeatureNavigatorTrackChild> children;   // children：交给轨道的子项。

        // ---- 筛选：命中页面各一个普通子项（扁平，完整路径），不显示 Dock 节点 ----
        if (isFiltering())
        {
            for (const DockNode& dock : m_docks)
            {
                for (const int pageIndex : dock.pageIndices)
                {
                    const PageNode& page = m_pages[pageIndex];
                    FeatureNavigatorEntryButton* row = page.row.data();
                    if (!page.matched || row == nullptr)
                    {
                        continue;
                    }
                    FeatureNavigatorTrackChild child;
                    child.row = row;
                    child.height = row->rowHeight(0);
                    child.visible = true;
                    child.current = page.current;
                    children.append(child);
                }
            }
            return children;
        }

        // ---- 树状：未建节点时为空；每个 Dock 一个子项，已建的页面行作为嵌套行 ----
        if (!m_dockNodesBuilt)
        {
            return children;
        }
        for (int dockIndex = 0; dockIndex < m_docks.size(); ++dockIndex)
        {
            const DockNode& dock = m_docks[dockIndex];
            FeatureNavigatorGroupRow* dockRowWidget = dock.row.data();   // dockRowWidget：Dock 节点行。
            if (dockRowWidget == nullptr)
            {
                continue;
            }
            FeatureNavigatorTrackChild child;
            child.row = dockRowWidget;
            child.height = dockRowWidget->rowHeight();
            child.visible = true;
            child.current = dock.containsCurrent;
            child.nestedKey = channelKeyForDock(dockIndex);
            if (dock.pageRowsBuilt)
            {
                for (const int pageIndex : dock.pageIndices)
                {
                    const PageNode& page = m_pages[pageIndex];
                    FeatureNavigatorEntryButton* row = page.row.data();
                    if (row == nullptr)
                    {
                        continue;
                    }
                    FeatureNavigatorTrackLeaf leaf;
                    leaf.row = row;
                    leaf.height = row->rowHeight(0);
                    leaf.visible = true;
                    leaf.current = page.current;
                    child.nested.append(leaf);
                }
            }
            children.append(child);
        }
        return children;
    }

    int FeatureNavigatorPageTree::pageCount() const
    {
        return static_cast<int>(m_pages.size());
    }

    int FeatureNavigatorPageTree::matchCount() const
    {
        // 没有筛选时等于页面总数。
        if (!isFiltering())
        {
            return pageCount();
        }
        int count = 0;   // count：命中页面数。
        for (const DockNode& dock : m_docks)
        {
            count += dock.matchCount;
        }
        return count;
    }

    bool FeatureNavigatorPageTree::containsCurrentPage() const
    {
        for (const DockNode& dock : m_docks)
        {
            if (dock.containsCurrent)
            {
                return true;
            }
        }
        return false;
    }

    void FeatureNavigatorPageTree::retranslate()
    {
        // 名称与路径随下一份快照更新；这里只刷新提示与计数描述。
        for (DockNode& dock : m_docks)
        {
            refreshDockRowTexts(dock);
        }
    }

    void FeatureNavigatorPageTree::clearRows()
    {
        // ---- 旧行立即隐藏再延后删除：信号处理中途不会删掉正在发信号的行 ----
        for (DockNode& dock : m_docks)
        {
            if (FeatureNavigatorGroupRow* row = dock.row.data())
            {
                row->hide();
                row->deleteLater();
            }
            dock.row = nullptr;
            dock.pageRowsBuilt = false;
        }
        for (PageNode& page : m_pages)
        {
            if (FeatureNavigatorEntryButton* row = page.row.data())
            {
                row->hide();
                row->deleteLater();
            }
            page.row = nullptr;
        }
        m_dockNodesBuilt = false;
    }

    QString FeatureNavigatorPageTree::signatureFor(const QVector<FeatureCatalogPageRecord>& records)
    {
        // 只拼接决定行集合与文字的字段；可用与当前页不进签名（走 syncStates）。
        QString signature;
        for (const FeatureCatalogPageRecord& record : records)
        {
            signature += record.dockKey;
            signature += QLatin1Char('\t');
            signature += record.pageId;
            signature += QLatin1Char('\t');
            signature += record.parentId;
            signature += QLatin1Char('\t');
            signature += record.pathText;
            signature += QLatin1Char('\t');
            signature += QString::number(record.depth);
            signature += QLatin1Char('\t');
            signature += record.title.isEmpty() ? record.dockTitle : record.title;
            signature += QLatin1Char('\n');
        }
        return signature;
    }

    void FeatureNavigatorPageTree::rebuildModel(const QVector<FeatureCatalogPageRecord>& records)
    {
        m_docks.clear();
        m_pages.clear();
        QHash<QString, int> dockIndexByKey;     // dockIndexByKey：Dock 键 → m_docks 下标。
        QVector<QVector<int>> snapshotOrders;   // snapshotOrders：每个 Dock 的页面下标（快照原顺序）。

        // dockFor 作用：按记录的 Dock 键取或建 Dock 节点，返回下标。
        const auto dockFor = [&](const FeatureCatalogPageRecord& record) -> int
        {
            const auto found = dockIndexByKey.constFind(record.dockKey);
            if (found != dockIndexByKey.cend())
            {
                return found.value();
            }
            DockNode dock;
            dock.dockKey = record.dockKey;
            dock.title = record.dockTitle;
            m_docks.append(dock);
            snapshotOrders.append(QVector<int>());
            const int index = static_cast<int>(m_docks.size()) - 1;
            dockIndexByKey.insert(record.dockKey, index);
            return index;
        };

        // ---- 按快照顺序建 Dock 与页面；Dock 根记录只提供节点名称 ----
        for (const FeatureCatalogPageRecord& record : records)
        {
            if (record.dockKey.isEmpty())
            {
                continue;
            }
            const int dockIndex = dockFor(record);
            if (record.pageId.isEmpty())
            {
                const QString rootTitle = record.title.isEmpty() ? record.dockTitle : record.title;
                if (!rootTitle.isEmpty())
                {
                    m_docks[dockIndex].title = rootTitle;
                }
                continue;
            }
            PageNode page;
            page.dockKey = record.dockKey;
            page.pageId = record.pageId;
            page.parentId = record.parentId;
            page.title = record.title.isEmpty() ? lastPathSegment(record.pathText) : record.title;
            page.pathText = record.pathText;
            page.haystack = (record.pathText + QLatin1Char(' ') + page.title).toLower();
            page.depth = std::max(1, record.depth);
            page.enabled = record.enabled;
            page.current = record.current;
            m_pages.append(page);
            snapshotOrders[dockIndex].append(static_cast<int>(m_pages.size()) - 1);
        }

        // ---- 每个 Dock 内深度优先排序；展开状态取会话记忆，否则“含当前页”即展开 ----
        for (int dockIndex = 0; dockIndex < m_docks.size(); ++dockIndex)
        {
            DockNode& dock = m_docks[dockIndex];
            orderDockPages(dock, snapshotOrders[dockIndex]);
            dock.containsCurrent = false;
            for (const int pageIndex : dock.pageIndices)
            {
                dock.containsCurrent = dock.containsCurrent || m_pages[pageIndex].current;
            }
            dock.expanded = m_dockExpandedByKey.value(dock.dockKey, dock.containsCurrent);
        }

        // ---- 没有任何页面的 Dock 不建节点（点开也没有内容）----
        QVector<DockNode> withPages;   // withPages：至少有一个页面的 Dock。
        withPages.reserve(m_docks.size());
        for (const DockNode& dock : m_docks)
        {
            if (!dock.pageIndices.isEmpty())
            {
                withPages.append(dock);
            }
        }
        m_docks = std::move(withPages);
    }

    bool FeatureNavigatorPageTree::syncStates(const QVector<FeatureCatalogPageRecord>& records)
    {
        // ---- 页面键 → 记录 ----
        QHash<QString, const FeatureCatalogPageRecord*> recordByKey;   // recordByKey：查找表。
        for (const FeatureCatalogPageRecord& record : records)
        {
            if (!record.pageId.isEmpty())
            {
                recordByKey.insert(FeatureCatalogPageKey(record.dockKey, record.pageId), &record);
            }
        }

        // ---- 页面可用与当前页；已建行同步启用与选中 ----
        for (PageNode& page : m_pages)
        {
            const FeatureCatalogPageRecord* record = recordByKey.value(FeatureCatalogPageKey(page.dockKey, page.pageId));
            page.enabled = record != nullptr && record->enabled;
            page.current = record != nullptr && record->current;
            if (FeatureNavigatorEntryButton* row = page.row.data())
            {
                row->setEnabled(page.enabled);
                row->setChecked(page.current);
            }
        }

        // ---- Dock 含当前页；未被用户切换过的 Dock 跟随当前页展开或收起 ----
        bool expansionChanged = false;   // expansionChanged：是否有 Dock 展开状态改变。
        for (int dockIndex = 0; dockIndex < m_docks.size(); ++dockIndex)
        {
            DockNode& dock = m_docks[dockIndex];
            dock.containsCurrent = false;
            for (const int pageIndex : dock.pageIndices)
            {
                dock.containsCurrent = dock.containsCurrent || m_pages[pageIndex].current;
            }
            if (!m_dockExpandedByKey.contains(dock.dockKey) && dock.expanded != dock.containsCurrent)
            {
                dock.expanded = dock.containsCurrent;
                expansionChanged = true;
                if (dock.expanded && m_dockNodesBuilt)
                {
                    ensurePageRows(dockIndex);
                }
            }
            refreshDockRowTexts(dock);
        }
        return expansionChanged;
    }

    int FeatureNavigatorPageTree::dockIndexForKey(const QString& dockKey) const
    {
        for (int index = 0; index < m_docks.size(); ++index)
        {
            if (m_docks[index].dockKey == dockKey)
            {
                return index;
            }
        }
        return -1;
    }

    void FeatureNavigatorPageTree::orderDockPages(DockNode& dock, const QVector<int>& snapshotOrder)
    {
        // ---- 同一 Dock 内：页面 id → 页面下标 ----
        QHash<QString, int> indexById;   // indexById：页面 id → m_pages 下标。
        for (const int pageIndex : snapshotOrder)
        {
            indexById.insert(m_pages[pageIndex].pageId, pageIndex);
        }

        // ---- 父子关系：父页不在本 Dock 快照里（被隐藏）时按顶层处理 ----
        QHash<int, QVector<int>> childrenOf;   // childrenOf：父页下标 → 子页下标（快照原顺序）。
        QVector<int> roots;                    // roots：顶层页下标（快照原顺序）。
        for (const int pageIndex : snapshotOrder)
        {
            const QString& parentId = m_pages[pageIndex].parentId;
            const auto parent = parentId.isEmpty() ? indexById.cend() : indexById.constFind(parentId);
            if (parent != indexById.cend() && parent.value() != pageIndex)
            {
                childrenOf[parent.value()].append(pageIndex);
            }
            else
            {
                roots.append(pageIndex);
            }
        }

        // ---- 稳定的深度优先遍历（显式栈，避免深层递归）；显示深度按树层级计算 ----
        QVector<int> ordered;              // ordered：深度优先顺序。
        ordered.reserve(snapshotOrder.size());
        QSet<int> visited;                 // visited：已输出的页面（防止异常数据成环）。
        QVector<std::pair<int, int>> stack; // stack：待访问的（页面下标, 深度）。
        for (const int root : roots)
        {
            stack.append(std::make_pair(root, 1));
            while (!stack.isEmpty())
            {
                const std::pair<int, int> top = stack.takeLast();
                if (visited.contains(top.first))
                {
                    continue;
                }
                visited.insert(top.first);
                m_pages[top.first].depth = top.second;
                ordered.append(top.first);
                // 子页逆序入栈，出栈时恢复快照原顺序。
                const QVector<int> children = childrenOf.value(top.first);
                for (int childIndex = static_cast<int>(children.size()) - 1; childIndex >= 0; --childIndex)
                {
                    stack.append(std::make_pair(children[childIndex], top.second + 1));
                }
            }
        }

        // ---- 成环或孤立的剩余页面按顶层追加，保证不丢页 ----
        for (const int pageIndex : snapshotOrder)
        {
            if (!visited.contains(pageIndex))
            {
                visited.insert(pageIndex);
                m_pages[pageIndex].depth = 1;
                ordered.append(pageIndex);
            }
        }
        dock.pageIndices = ordered;
    }

    void FeatureNavigatorPageTree::ensureDockRow(const int dockIndex)
    {
        if (dockIndex < 0 || dockIndex >= m_docks.size())
        {
            return;
        }
        DockNode& dock = m_docks[dockIndex];
        QWidget* parent = m_rowParent.data();
        if (!dock.row.isNull() || parent == nullptr)
        {
            return;
        }

        // ---- Dock 节点行：面板态提示，显隐由轨道决定 ----
        auto* row = new FeatureNavigatorGroupRow(parent, FeatureNavigatorGroupRow::Kind::DockNode,
            channelKeyForDock(dockIndex));
        row->setRailPresentation(false);
        row->hide();
        dock.row = row;
        refreshDockRowTexts(dock);

        // ---- 点击切换展开；按 Dock 键回查下标，模型重建后旧闭包也不会指错 ----
        const QString dockKey = dock.dockKey;   // dockKey：本节点对应的 Dock 键（拷贝）。
        QObject::connect(row, &QAbstractButton::clicked, row, [this, dockKey]()
        {
            const int index = dockIndexForKey(dockKey);
            if (index >= 0)
            {
                toggleDock(index);
            }
        });
        if (m_rowInstaller)
        {
            m_rowInstaller(row);
        }
    }

    void FeatureNavigatorPageTree::ensurePageRows(const int dockIndex)
    {
        if (dockIndex < 0 || dockIndex >= m_docks.size())
        {
            return;
        }
        // 建齐一个 Dock 的页面行（筛选时可能已补建过一部分）。
        const QVector<int> pageIndices = m_docks[dockIndex].pageIndices;   // pageIndices：拷贝，避免建行时引用失效。
        for (const int pageIndex : pageIndices)
        {
            ensurePageRow(pageIndex);
        }
        m_docks[dockIndex].pageRowsBuilt = true;
    }

    void FeatureNavigatorPageTree::ensurePageRow(const int pageIndex)
    {
        if (pageIndex < 0 || pageIndex >= m_pages.size())
        {
            return;
        }
        QWidget* parent = m_rowParent.data();
        if (!m_pages[pageIndex].row.isNull() || parent == nullptr)
        {
            return;
        }

        // ---- 页面行：按当前模式设置文字、缩进、提示、启用与选中；显隐由轨道决定 ----
        auto* row = new FeatureNavigatorEntryButton(parent, FeatureNavigatorEntryButton::Kind::Page);
        row->hide();
        m_pages[pageIndex].row = row;
        applyPageRowMode(m_pages[pageIndex], isFiltering());

        // ---- 点击跳转：回调参数为拷贝，接收方可安全刷新快照 ----
        const QString dockKey = m_pages[pageIndex].dockKey;   // dockKey：跳转目标 Dock 键（拷贝）。
        const QString pageId = m_pages[pageIndex].pageId;     // pageId：跳转目标页 id（拷贝）。
        QObject::connect(row, &QAbstractButton::clicked, row, [this, dockKey, pageId]()
        {
            if (m_pageHandler)
            {
                const QString targetDock = dockKey;   // targetDock：本次跳转的 Dock 键。
                const QString targetPage = pageId;    // targetPage：本次跳转的页 id。
                m_pageHandler(targetDock, targetPage);
            }
        });
        if (m_rowInstaller)
        {
            m_rowInstaller(row);
        }
    }

    void FeatureNavigatorPageTree::applyPageRowMode(PageNode& page, const bool flat)
    {
        FeatureNavigatorEntryButton* row = page.row.data();
        if (row == nullptr)
        {
            return;
        }
        // 树状显示叶子名、按深度缩进；扁平（筛选）显示完整路径、与子项同一起点。提示始终是完整路径。
        row->setEntryText(flat ? page.pathText : page.title, {}, QString());
        row->setTextX(flat ? navmetrics::kChildTextInset : navmetrics::NestedTextInset(page.depth));
        if (row->toolTip() != page.pathText)
        {
            row->setToolTip(page.pathText);
        }
        row->setEnabled(page.enabled);
        row->setChecked(page.current);
    }

    void FeatureNavigatorPageTree::refreshDockRowTexts(DockNode& dock)
    {
        FeatureNavigatorGroupRow* row = dock.row.data();
        if (row == nullptr)
        {
            return;
        }
        // 名称、面板提示；计数在收起或筛选时显示；无障碍描述“%1 项”。
        const bool filtering = isFiltering();
        const int count = filtering ? dock.matchCount : static_cast<int>(dock.pageIndices.size());
        row->setTitle(dock.title);
        row->setPanelToolTip(ks::i18n::sourceText(QStringLiteral("展开或收起此分组")));
        row->setCount(count, filtering || !dock.expanded);
        row->setAccessibleDescription(ks::i18n::sourceText(QStringLiteral("%1 项")).arg(count));
    }

    void FeatureNavigatorPageTree::applyFilterMatches()
    {
        // 逐页判断命中，并累计每个 Dock 的命中数。
        const bool filtering = isFiltering();
        for (DockNode& dock : m_docks)
        {
            dock.matchCount = 0;
            for (const int pageIndex : dock.pageIndices)
            {
                PageNode& page = m_pages[pageIndex];
                page.matched = !filtering || page.haystack.contains(m_needle);
                if (page.matched)
                {
                    ++dock.matchCount;
                }
            }
        }
    }
}
