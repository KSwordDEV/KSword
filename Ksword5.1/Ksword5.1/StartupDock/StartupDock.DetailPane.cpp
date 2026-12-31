#include "StartupDock.Internal.h"
#include "StartupEntryDetail.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/StructuredFieldView.h"

#include <QAbstractItemView>
#include <QSplitter>

// ============================================================
// StartupDock.DetailPane.cpp
// 作用：启动项页的页内详情。
// 1) 分类标签区与一份共用的字段视图放进同一个纵向分隔器，按全局详情方案（默认下方折叠）登记；
// 2) 切换分类标签时把同一份详情重新绑定到当前分类的表格或注册表树，展开状态与分隔比例保留；
// 3) 字段文档与右键“查看详细信息”弹窗共用 StartupEntryDetail.cpp，只读取已缓存的条目，不发起查询。
// 约定：选中规则与说明条相同（selectedGuidanceEntryIndex）；同一条目刷新只更新字段值，
//      保留滚动与展开；换条目时重置显示；视图重建中或没有选中时显示提示。
// ============================================================

using namespace startup_dock_detail;

namespace
{
    // entryDetailPlaceholderDocument：
    // - 作用：没有选中条目（或视图正在重建）时页内详情显示的提示文档；
    // - 调用：创建详情与 refreshEntryDetailPane 共用；只在界面线程调用（读取当前语言）；
    // - 传出：只含一条提示说明的字段文档。
    ks::ui::FieldDocument entryDetailPlaceholderDocument()
    {
        return ks::ui::FieldDocument{}.note(
            ks::i18n::sourceText(QStringLiteral("选择一个启动项查看详情。")));
    }
}

void StartupDock::initializeEntryDetailPane()
{
    // 依赖根布局与分类标签区；重复调用直接返回，避免创建第二个分隔器。
    if (m_rootLayout == nullptr || m_sideTabWidget == nullptr || m_entryDetailSplitter != nullptr)
    {
        return;
    }

    // 页面自有的纵向分隔器：上为分类标签区（每个分类页内的表格或树都在它里面），下为页内详情。
    // 详情宿主按这两个直接面板显式登记，箭头条由宿主插在两者之间。
    m_entryDetailSplitter = new QSplitter(Qt::Vertical, this);
    m_entryDetailSplitter->addWidget(m_sideTabWidget);
    m_entryDetailView = new ks::ui::StructuredFieldView(m_entryDetailSplitter);
    // 逐页引导目标：页内条目详情。
    m_entryDetailView->setProperty("ks_tour_target", QStringLiteral("ks_startup_entry_detail"));
    m_entryDetailSplitter->addWidget(m_entryDetailView);
    // 展开时表格与详情按 3:1 分配高度，与内核模块页一致。
    m_entryDetailSplitter->setStretchFactor(0, 3);
    m_entryDetailSplitter->setStretchFactor(1, 1);
    // 分隔器占满工具行以下的剩余高度；说明条与摘要行随后由 initializeVerdictUi 加在它下方。
    m_rootLayout->addWidget(m_entryDetailSplitter, 1);

    // 首屏先放提示文档，身份为空；登记后的首次刷新与之相同时不会重复设置。
    m_entryDetailView->setDocument(entryDetailPlaceholderDocument());
    m_entryDetailIdentity.clear();
    bindEntryDetailToCurrentView();

    // 切换分类标签：把同一份详情改绑到新分类的视图。
    // 这条连接在判定界面（initializeVerdictUi）之前建立，先改绑，再由说明条刷新跟随新分类的选中条目。
    connect(m_sideTabWidget, &QTabWidget::currentChanged, this, [this](int) {
        bindEntryDetailToCurrentView();
    });
}

QAbstractItemView* StartupDock::currentEntryView() const
{
    // 高级注册表页的条目在树里，其余分类页各有一张表格。
    if (currentCategory() == StartupCategory::Registry)
    {
        return m_registryTree;
    }
    return currentCategoryTable();
}

void StartupDock::bindEntryDetailToCurrentView()
{
    // 详情尚未创建（构造早期）或页面正在销毁（分类标签区析构时也可能发出切换信号）：不再登记。
    if (m_destroying.load()
        || m_entryDetailView == nullptr
        || m_entryDetailSplitter == nullptr
        || m_sideTabWidget == nullptr)
    {
        return;
    }

    // entryView：当前分类实际列出条目的视图；分隔器、主面板（分类标签区）与详情面板保持不变。
    // 重复登记同一份详情时，宿主只换绑视图，布局不重建，下方详情的展开状态与拖动比例保留。
    QAbstractItemView* const entryView = currentEntryView();
    if (entryView != nullptr)
    {
        ks::ui::DetailLayoutRegistry::registerStructuredHost(
            entryView,
            m_entryDetailView,
            this,
            m_entryDetailSplitter,
            m_sideTabWidget,
            m_entryDetailView);
        // 自适应详情：条件满足时条目详情显示在主窗口右侧面板（标题“详情 · 启动项”），否则仍在下方折叠。
        // 放在每次登记之后：首次登记可能发生在切换分类时；同一宿主重复启用只核对标题，不重建面板。
        ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
            m_entryDetailView,
            QStringLiteral("startup.entries"),
            QStringLiteral("启动项"));
    }
    // 换分类后详情立即跟随新分类的选中条目（没有选中时显示提示）。
    refreshEntryDetailPane();
}

void StartupDock::refreshEntryDetailPane()
{
    // 详情尚未创建或页面正在销毁：不做任何事。
    if (m_entryDetailView == nullptr || m_destroying.load())
    {
        return;
    }

    // entryIndex：按说明条的选中规则找出的条目下标；视图重建中、未选中或选中树的非条目节点时为 -1。
    const int entryIndex = selectedGuidanceEntryIndex(nullptr);
    // document/identity：本次要显示的字段文档及其对象身份；身份为空表示显示提示。
    ks::ui::FieldDocument document;
    QString identity;
    if (entryIndex >= 0 && entryIndex < static_cast<int>(m_entryList.size()))
    {
        // 条目：字段只来自已缓存的记录；身份用条目唯一键，同一条目在不同分类页之间切换时保持不变。
        const StartupEntry& entry = m_entryList.at(entryIndex);
        document = BuildStartupEntryDetailDocument(entry);
        identity = QStringLiteral("e:") + entry.uniqueIdText;
    }
    else if (currentCategory() == StartupCategory::Registry
        && m_registryTree != nullptr
        && isCategoryProjectionReady(StartupCategory::Registry))
    {
        // 高级注册表树已重建完成且选中的是位置节点或占位节点：显示节点信息（与右键详情相同）。
        const QTreeWidgetItem* currentTreeItem = m_registryTree->currentItem();
        if (currentTreeItem != nullptr && currentTreeItem->isSelected())
        {
            // nodeKind：选中节点的类型；条目节点走上面的条目分支，这里只处理非条目节点。
            const StartupTreeNodeKind nodeKind = static_cast<StartupTreeNodeKind>(
                currentTreeItem->data(0, kStartupTreeNodeKindRole).toInt());
            if (nodeKind != StartupTreeNodeKind::Entry)
            {
                document = BuildStartupRegistryNodeDetailDocument(currentTreeItem);
                // 身份由注册表位置与节点类型组成：同一位置的分组节点与占位节点分开。
                // 身份键只在内部比较，不显示给用户：用拼接写出“n:位置:类型”。
                identity = QStringLiteral("n:")
                    + currentTreeItem->data(0, kStartupTreeLocationRole).toString()
                    + QLatin1Char(':')
                    + QString::number(static_cast<int>(nodeKind));
            }
        }
    }
    // 没有可显示的对象：显示提示，身份为空。
    if (identity.isEmpty())
    {
        document = entryDetailPlaceholderDocument();
    }

    // identityChanged：是否换了展示对象；同一对象只更新字段值并保留滚动与展开，换对象时重置显示。
    const bool identityChanged = identity != m_entryDetailIdentity;
    if (!identityChanged && m_entryDetailView->document() == document)
    {
        return;
    }
    m_entryDetailView->setDocument(document, identityChanged);
    m_entryDetailIdentity = identity;
}
