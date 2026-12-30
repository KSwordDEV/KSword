#pragma once

// ============================================================
// FeatureNavigatorPageTree.h
// 作用：“全部页面”分区的数据与行管理，按 Dock 分层成树。
// - 树状（无筛选）：Dock 节点行（FeatureNavigatorGroupRow::Kind::DockNode，绝对 x = 40，名称 x = 56）
//   → 页面行（FeatureNavigatorEntryButton::Kind::Page，绝对 x = 52，文字 x = 64 + 12·(深度 − 1)，显示叶子名，
//   悬停提示是完整路径）。每个 Dock 内按 parentId 做稳定的深度优先遍历（子项按快照原顺序），父页在子页之前。
// - 筛选：扁平列表，只给出命中的页面行，文字为完整路径（“内核 › I/O管理 › SSDT”），不显示 Dock 节点；
//   页面行此时作为普通子项（绝对 x = 40，文字行内 x = 16）。
// 懒创建：ensureDockNodesBuilt 之前不建任何行；Dock 节点第一次展开才建它的页面行；筛选时按需补建命中页面的行。
// 重建：签名（dockKey / pageId / parentId / pathText / depth / title 拼接）不变时不重建，只同步可用与当前页。
// 展开状态：只保存在本次会话内存（按 dockKey），不新增设置键；某 Dock 从未被用户切换过时，含当前页即展开。
// 跳转：页面行点击经 PageHandler 回调交给本体发 pageRequested（回调参数为拷贝，接收方可安全刷新快照）。
// 约束：普通 C++ 类（不继承 QObject）；行控件父控件为构造时传入的 rowParent（轨道），本类只持 QPointer，
//   签名变化时 deleteLater 旧行；析构不删除行（行随轨道释放）。
// 实现文件：UI/FeatureNavigatorPageTree.cpp（B 组）。
// ============================================================

#include "FeatureCatalog.h"
#include "FeatureNavigatorTrack.h"

#include <QHash>
#include <QPointer>
#include <QString>
#include <QVector>

#include <functional>

class QAbstractButton;
class QWidget;

namespace ks::ui
{
    class FeatureNavigatorEntryButton;
    class FeatureNavigatorGroupRow;

    class FeatureNavigatorPageTree final
    {
    public:
        // PageHandler：页面行被点击时的回调。入参 dockKey / pageId：跳转目标（拷贝）。
        using PageHandler = std::function<void(const QString& dockKey, const QString& pageId)>;
        // DockToggleHandler：Dock 节点行被点击切换展开后的回调。入参 dockIndex：Dock 序号；expanded：切换后的状态。
        using DockToggleHandler = std::function<void(int dockIndex, bool expanded)>;
        // RowInstaller：每新建一行时的回调（本体安装事件过滤、准备首帧主题）。入参 row：新行。
        using RowInstaller = std::function<void(QAbstractButton* row)>;

        // 构造函数作用：记录行父控件；不创建任何行。入参 rowParent：轨道（FeatureNavigatorTrack）。
        explicit FeatureNavigatorPageTree(QWidget* rowParent);

        // 析构函数作用：清空模型与回调；不删除行控件（父控件负责释放）。
        ~FeatureNavigatorPageTree();

        // 禁止拷贝：行与回调都绑定在唯一实例上。
        FeatureNavigatorPageTree(const FeatureNavigatorPageTree&) = delete;
        FeatureNavigatorPageTree& operator=(const FeatureNavigatorPageTree&) = delete;

        // setPageHandler / setDockToggleHandler / setRowInstaller 作用：登记三个回调（本体构造期调用一次）。
        void setPageHandler(PageHandler handler);
        void setDockToggleHandler(DockToggleHandler handler);
        void setRowInstaller(RowInstaller installer);

        // setRecords 作用：接收页面快照。签名变化时删除旧行并重建模型（已建过 Dock 节点则立即重建节点行与
        //      已展开 Dock 的页面行）；签名不变时只同步可用、当前页与 Dock 节点计数。
        // 入参 records：主窗口快照（含 Dock 根记录，pageId 为空、depth 为 0）。
        // 返回：行集合是否变化（签名变化，或未切换过的 Dock 跟随当前页改变了展开状态）；
        //      为 true 时本体需重新同步轨道分区并清理 1000+ 动画通道。
        bool setRecords(const QVector<FeatureCatalogPageRecord>& records);

        // setFilter / filterNeedle / isFiltering 作用：设置/读取筛选文字（已小写、已去空白；空串回到树状）。
        // 筛选时按需补建命中页面的行，并把页面行切换为扁平显示（完整路径、行内 x = 16）。
        void setFilter(const QString& needle);
        QString filterNeedle() const;
        bool isFiltering() const;

        // ensureDockNodesBuilt / areDockNodesBuilt 作用：建立/查询全部 Dock 节点行（“全部页面”分区首次展开时调用）。
        // 已展开的 Dock 同时建好页面行。重复调用直接返回。
        void ensureDockNodesBuilt();
        bool areDockNodesBuilt() const;

        // setDockExpanded 作用：静默设置 Dock 展开状态（不调用 DockToggleHandler），首次展开时建页面行。
        // 入参 dockIndex：Dock 序号；expanded：目标状态。调用方式：本体键盘 ←/→ 路径，随后自行处理动画与轨道同步。
        void setDockExpanded(int dockIndex, bool expanded);

        // toggleDock 作用：切换 Dock 展开状态并调用 DockToggleHandler（Dock 节点行点击时内部使用，也可外部调用）。
        void toggleDock(int dockIndex);

        // isDockExpanded / dockCount 作用：Dock 是否展开 / Dock 数量。
        bool isDockExpanded(int dockIndex) const;
        int dockCount() const;

        // dockIndexForRow 作用：Dock 节点行或页面行所属的 Dock 序号；不属于本树返回 -1。
        int dockIndexForRow(const QWidget* row) const;

        // dockRow 作用：返回 Dock 节点行（未建或越界时为 nullptr）。
        FeatureNavigatorGroupRow* dockRow(int dockIndex) const;

        // channelKeyForDock 作用：Dock 节点的动画通道键 = kDockNodeChannelBase + dockIndex。
        static int channelKeyForDock(int dockIndex);

        // buildTrackChildren 作用：生成“全部页面”分区交给轨道的子项。
        // 树状：每个 Dock 一个子项（row = Dock 节点行，nestedKey = channelKeyForDock，nested = 已建的页面行，
        //       current = 该 Dock 含当前页——轨道据此在 Dock 收起时给节点行选中态与强调段）；
        // 筛选：命中页面各一个普通子项（nestedKey = -1）。行高取各行 rowHeight。未建节点时返回空。
        QVector<FeatureNavigatorTrackChild> buildTrackChildren() const;

        // pageCount / matchCount / containsCurrentPage 作用：页面总数 / 当前筛选命中数 / 是否含当前页
        //      （分组行计数、无障碍描述、选中态使用）。
        int pageCount() const;
        int matchCount() const;
        bool containsCurrentPage() const;

        // retranslate 作用：语言切换后刷新 Dock 节点行的提示（“展开或收起此分组”）与计数描述；
        //      名称与路径随下一次 setRecords 的新快照更新。
        void retranslate();

        // clearRows 作用：删除全部行（deleteLater）并把模型标记为未建节点；展开状态记忆保留。
        void clearRows();

    private:
        // PageNode：一个页面的模型与行。
        struct PageNode
        {
            QString dockKey;                                 // dockKey：所属 Dock 键。
            QString pageId;                                  // pageId：页面目录 id。
            QString parentId;                                // parentId：父页 id，顶层页为空。
            QString title;                                   // title：叶子标题（已去助记符）。
            QString pathText;                                // pathText：完整路径（悬停提示与筛选显示）。
            QString haystack;                                // haystack：筛选用小写文本（路径）。
            int depth = 1;                                   // depth：路径深度，顶层页为 1。
            bool enabled = true;                             // enabled：页面当前可见且可用。
            bool current = false;                            // current：是否当前页。
            bool matched = true;                             // matched：是否命中当前筛选。
            QPointer<FeatureNavigatorEntryButton> row;       // row：页面行（懒创建）。
        };

        // DockNode：一个 Dock 的模型与节点行。
        struct DockNode
        {
            QString dockKey;                                 // dockKey：Dock 布局键。
            QString title;                                   // title：Dock 标题（来自 Dock 根记录或 dockTitle）。
            QVector<int> pageIndices;                        // pageIndices：本 Dock 页面在 m_pages 中的下标（深度优先顺序）。
            bool expanded = false;                           // expanded：是否展开。
            bool pageRowsBuilt = false;                      // pageRowsBuilt：页面行是否已建。
            bool containsCurrent = false;                    // containsCurrent：是否含当前页。
            int matchCount = 0;                              // matchCount：当前筛选的命中数。
            QPointer<FeatureNavigatorGroupRow> row;          // row：Dock 节点行（懒创建）。
        };

        // signatureFor 作用：快照签名（dockKey / pageId / parentId / pathText / depth / title 拼接）。
        static QString signatureFor(const QVector<FeatureCatalogPageRecord>& records);

        // rebuildModel 作用：按快照重建 m_docks 与 m_pages（不建行），并按会话记忆或“含当前页”决定展开。
        void rebuildModel(const QVector<FeatureCatalogPageRecord>& records);

        // syncStates 作用：签名不变时按快照同步页面可用、当前页、Dock 含当前页，并刷新已建行的选中/启用；
        //      从未被用户切换过的 Dock 跟随“含当前页”展开或收起（新展开的 Dock 会补建页面行）。
        // 返回：有 Dock 的展开状态因此改变时为 true（行集合可能变化，本体需重新同步轨道与 1000+ 通道）。
        bool syncStates(const QVector<FeatureCatalogPageRecord>& records);

        // dockIndexForKey 作用：按 Dock 键查 m_docks 下标，找不到返回 -1。
        int dockIndexForKey(const QString& dockKey) const;

        // orderDockPages 作用：把一个 Dock 的页面按 parentId 做稳定深度优先排序，写回 dock.pageIndices。
        // 入参 dock：目标 Dock；snapshotOrder：该 Dock 页面在 m_pages 中的下标（快照原顺序）。
        void orderDockPages(DockNode& dock, const QVector<int>& snapshotOrder);

        // ensureDockRow 作用：建一个 Dock 节点行（连接 clicked → toggleDock，调用 RowInstaller）。
        void ensureDockRow(int dockIndex);

        // ensurePageRows 作用：建一个 Dock 的全部页面行。
        void ensurePageRows(int dockIndex);

        // ensurePageRow 作用：建一个页面行（连接 clicked → PageHandler，调用 RowInstaller），并按当前模式设置文字。
        void ensurePageRow(int pageIndex);

        // applyPageRowMode 作用：按树状/扁平设置页面行的文字（叶子名或完整路径）、setTextX、提示、启用与选中。
        // 入参 page：页面；flat：是否扁平（筛选）模式。
        void applyPageRowMode(PageNode& page, bool flat);

        // refreshDockRowTexts 作用：刷新 Dock 节点行的名称、计数（折叠或筛选时显示）与提示。
        void refreshDockRowTexts(DockNode& dock);

        // applyFilterMatches 作用：按 m_needle 计算每页 matched 与每个 Dock 的 matchCount。
        void applyFilterMatches();

        QPointer<QWidget> m_rowParent;                 // m_rowParent：行父控件（轨道，不拥有）。
        QVector<DockNode> m_docks;                     // m_docks：Dock 节点（快照中的出现顺序）。
        QVector<PageNode> m_pages;                     // m_pages：全部页面（快照原顺序）。
        QHash<QString, bool> m_dockExpandedByKey;      // m_dockExpandedByKey：本次会话里用户切换过的 Dock 展开状态。
        QString m_signature;                           // m_signature：已建模型对应的快照签名。
        QString m_needle;                              // m_needle：当前筛选文字（小写），空表示树状。
        bool m_dockNodesBuilt = false;                 // m_dockNodesBuilt：Dock 节点行是否已建。
        PageHandler m_pageHandler;                     // m_pageHandler：页面跳转回调。
        DockToggleHandler m_dockToggleHandler;         // m_dockToggleHandler：Dock 切换回调。
        RowInstaller m_rowInstaller;                   // m_rowInstaller：新行安装回调。
    };
}
