#pragma once

// ============================================================
// FeatureNavigatorContent.h
// 作用：功能目录侧栏的内容区——标题行（固定/关闭）、筛选框、按用途分组的目录项、
//      术语区与“全部页面”区。固定面板与浮层共用同一个实例（在两个宿主之间移动）。
// 数据：目录项来自 FeatureCatalog 精选表，术语来自 TermGlossary；
//      是否存在、是否可用、是否当前页由主窗口提供的页面快照决定，本控件不创建任何页面。
// 交互：筛选框 Enter 打开第一项、方向键在条目间移动；Esc 交给外层决定收起或归还焦点；
//      分组标题可折叠，折叠状态由外层保存。
// 性能：目录项只在第一次展开时构建；之后刷新只改可见/可用/选中状态，不重建控件。
// ============================================================

#include "FeatureCatalog.h"

#include <QPointer>
#include <QString>
#include <QStringList>
#include <QVector>
#include <QWidget>

class QLabel;
class QLineEdit;
class QScrollArea;
class QToolButton;
class QVBoxLayout;

namespace ks::ui
{
    class FeatureNavigatorEntryButton;

    class FeatureNavigatorContent final : public QWidget
    {
        Q_OBJECT

    public:
        // kGlossarySectionKey / kAllPagesSectionKey：术语区与全部页面区的分区编号；
        // 0..FeatureGroup::Count-1 为各目录分组。
        static constexpr int kGlossarySectionKey = 100;
        static constexpr int kAllPagesSectionKey = 101;

        // 构造函数作用：只建标题行、筛选框与滚动区外壳，目录项延后到 ensureBuilt。
        // 入参 parent：初始宿主（固定面板页）。
        explicit FeatureNavigatorContent(QWidget* parent);

        // isBuilt / ensureBuilt 作用：查询或完成目录项的一次性构建。
        // 调用方式：首帧绘制后或第一次展开浮层时调用；重复调用直接返回。
        bool isBuilt() const;
        void ensureBuilt();

        // applyPageRecords 作用：按页面快照更新每条目录项的显隐、可用与当前页高亮。
        // 入参 records：主窗口生成的页面快照；未构建时只保存，构建后再应用。
        void applyPageRecords(const QVector<FeatureCatalogPageRecord>& records);

        // retranslate 作用：语言切换后刷新全部文字（短名、说明、标签、提示）。
        void retranslate();

        // setPresentation 作用：切换固定面板/浮层两种呈现，更新固定按钮状态与关闭按钮显隐。
        // 入参 overlay：当前是否在浮层中；pinned：用户偏好是否为固定。
        void setPresentation(bool overlay, bool pinned);

        // focusFilter 作用：把焦点放到筛选框并全选已有文字（Ctrl+K 使用）。
        void focusFilter();

        // clearFilter / filterText 作用：清空或读取筛选文字。
        void clearFilter();
        QString filterText() const;

        // revealSection 作用：展开指定分区、清除筛选并滚动到该分区（图标栏点击使用）。
        // 入参 sectionKey：分组编号、kGlossarySectionKey 或 kAllPagesSectionKey。
        void revealSection(int sectionKey);

        // collapsedSectionKeys / setCollapsedSectionKeys 作用：读写折叠分区的稳定键（用于保存）。
        QStringList collapsedSectionKeys() const;
        void setCollapsedSectionKeys(const QStringList& keys);

    signals:
        // pageRequested 作用：用户选中页面条目，请求跳转。
        void pageRequested(const QString& dockKey, const QString& pageId);
        // menuActionRequested 作用：用户选中菜单项条目，请求展开菜单并高亮该项。
        void menuActionRequested(const QString& actionObjectName);
        // pinToggled 作用：用户点击固定按钮；pinned 为点击后的目标状态。
        void pinToggled(bool pinned);
        // closeRequested 作用：用户点击浮层关闭按钮。
        void closeRequested();
        // escapeRequested 作用：焦点在内容区时按下 Esc，由外层决定收起或归还焦点。
        void escapeRequested();
        // sectionCollapseChanged 作用：用户折叠或展开了分区，外层据此保存。
        void sectionCollapseChanged();

    protected:
        // eventFilter 作用：处理筛选框/目录项的键盘操作与分组标题点击。
        bool eventFilter(QObject* watched, QEvent* event) override;
        // changeEvent 作用：收到语言切换时刷新文字。
        void changeEvent(QEvent* event) override;

    private:
        // Section：一个可折叠分区。
        struct Section
        {
            int key = 0;                   // key：分组编号或特殊分区编号。
            QWidget* container = nullptr;  // container：整个分区（标题 + 正文）。
            QToolButton* arrow = nullptr;  // arrow：折叠箭头按钮。
            QLabel* title = nullptr;       // title：分区标题。
            QWidget* body = nullptr;       // body：目录项容器。
            QVBoxLayout* bodyLayout = nullptr; // bodyLayout：目录项纵向布局。
            bool collapsed = false;        // collapsed：用户是否折叠了此分区。
            int visibleCount = 0;          // visibleCount：本轮筛选后可见的条目数。
            int availableCount = 0;        // availableCount：已登记且未隐藏的条目数。
        };

        // EntryItem：一条目录项及其筛选数据。
        struct EntryItem
        {
            QPointer<FeatureNavigatorEntryButton> button; // button：目录项按钮。
            int sectionIndex = -1;  // sectionIndex：所属分区在 m_sections 中的下标。
            int catalogIndex = -1;  // catalogIndex：精选表下标，非精选条目为 -1。
            int glossaryIndex = -1; // glossaryIndex：术语表下标，非术语条目为 -1。
            QString dockKey;        // dockKey：跳转目标 Dock 键。
            QString pageId;         // pageId：跳转目标页 id，菜单项为动作 objectName。
            QString pathText;       // pathText：页面完整路径（来自快照）。
            bool menuEntry = false; // menuEntry：是否为标题栏菜单项。
            bool available = true;  // available：页面是否已登记且可见。
            QString haystack;       // haystack：筛选用的小写文本。
        };

        // createSection 作用：新建一个可折叠分区并加入滚动正文，返回其下标。
        int createSection(int key);
        // createEntry 作用：在分区里新建目录项并登记，返回其下标。
        int createEntry(int sectionIndex);
        // refreshEntryTexts 作用：按当前语言与快照刷新一条目录项的文字、提示与筛选文本。
        void refreshEntryTexts(EntryItem& item);
        // rebuildAllPagesSection 作用：按快照重建“全部页面”区的条目（只在该区展开时）。
        void rebuildAllPagesSection();
        // setSectionCollapsed 作用：设置分区折叠状态并更新箭头图标与提示。
        void setSectionCollapsed(int sectionIndex, bool collapsed, bool notify);
        // applyFilter 作用：按筛选文字与折叠状态决定条目、分区与空提示的显隐。
        void applyFilter();
        // visibleEntryButtons 作用：按显示顺序返回当前可见且可用的目录项按钮。
        QVector<FeatureNavigatorEntryButton*> visibleEntryButtons() const;
        // activateEntry 作用：根据目录项登记的目标发出跳转或菜单定位信号。
        // 入参 button：被点击的目录项；按按钮反查登记项，避免下标因“全部页面”重建而失效。
        void activateEntry(const FeatureNavigatorEntryButton* button);
        // sectionIndexForKey 作用：分区编号对应的 m_sections 下标，找不到返回 -1。
        int sectionIndexForKey(int key) const;
        // sectionKeyText 作用：分区编号对应的稳定保存键。
        static QString sectionKeyText(int key);
        // sectionTitleText 作用：分区编号对应的标题（当前语言）。
        static QString sectionTitleText(int key);

        QLabel* m_titleLabel = nullptr;       // m_titleLabel：面板标题“功能目录”。
        QToolButton* m_pinButton = nullptr;   // m_pinButton：固定/取消固定开关。
        QToolButton* m_closeButton = nullptr; // m_closeButton：浮层关闭按钮。
        QLineEdit* m_filterEdit = nullptr;    // m_filterEdit：筛选框。
        QScrollArea* m_scrollArea = nullptr;  // m_scrollArea：目录正文滚动区。
        QWidget* m_scrollBody = nullptr;      // m_scrollBody：滚动正文容器。
        QVBoxLayout* m_scrollLayout = nullptr; // m_scrollLayout：滚动正文纵向布局。
        QLabel* m_emptyLabel = nullptr;       // m_emptyLabel：筛选无结果提示。
        QVector<Section> m_sections;          // m_sections：全部分区（构建顺序即显示顺序）。
        QVector<EntryItem> m_entries;         // m_entries：全部目录项（构建顺序即显示顺序）。
        QVector<FeatureCatalogPageRecord> m_records; // m_records：最近一次页面快照。
        QStringList m_pendingCollapsedKeys;   // m_pendingCollapsedKeys：构建前收到的折叠状态。
        QString m_allPagesSignature;          // m_allPagesSignature：“全部页面”区已构建内容的签名。
        bool m_hasRecords = false;            // m_hasRecords：是否已收到过页面快照（未收到前不隐藏条目）。
        bool m_built = false;                 // m_built：目录项是否已构建。
        bool m_overlay = false;               // m_overlay：当前是否在浮层中。
        bool m_pinned = false;                // m_pinned：用户偏好是否为固定。
    };
}
