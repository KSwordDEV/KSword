#pragma once

// ============================================================
// FeatureCatalogPopup.h
// 作用：标题栏“功能目录”弹层。平时不可见，点开后按组平铺全部常用功能，
//      选中即跳转并收起；不改变任何 Dock 或页签的实际位置。
// 形态：主窗口的子控件（与全局搜索弹层同一做法），避免无边框主窗口被弹窗抢走激活状态。
// 交互：顶部筛选框；Enter 进入第一个可见项；方向键下移到条目；Esc 或点外部收起；
//      “全部页面”列出各 Dock 已登记的所有页面；底部“术语”区给出常见术语释义。
// ============================================================

#include <QFrame>
#include <QPointer>
#include <QString>
#include <QVector>

#include <functional>

class QCheckBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QScrollArea;
class QToolButton;
class QVBoxLayout;

namespace ks::ui
{
    class FeatureCatalogPopup final : public QFrame
    {
        Q_OBJECT

    public:
        // PageRecord：一个已登记页面（或 Dock 根），供“全部页面”与条目有效性校验使用。
        struct PageRecord
        {
            QString dockKey;   // dockKey：Dock 布局键。
            QString dockTitle; // dockTitle：Dock 标题（当前语言）。
            QString pageId;    // pageId：页面目录 id；为空表示 Dock 根。
            QString pathText;  // pathText：形如“内核 › I/O管理 › SSDT”的完整路径。
            bool enabled = true; // enabled：页面当前可见且可用。
        };
        using PageProvider = std::function<QVector<PageRecord>()>;

        explicit FeatureCatalogPopup(QWidget* host);

        // setPageProvider 作用：注入已登记页面的读取回调（由主窗口提供，只读目录值，不创建页面）。
        void setPageProvider(PageProvider provider);

        // toggleAt 作用：已显示则收起，否则在锚点控件下方显示。
        void toggleAt(QWidget* anchor);

        // showAt 作用：按最新目录重建内容并显示在锚点下方，焦点放到筛选框。
        void showAt(QWidget* anchor);

    signals:
        // pageRequested 作用：用户选中一个页面条目，请求主窗口跳转。
        void pageRequested(const QString& dockKey, const QString& pageId);
        // menuActionRequested 作用：用户选中一个菜单项条目，请求主窗口展开菜单并高亮该项。
        void menuActionRequested(const QString& actionObjectName);

    protected:
        bool eventFilter(QObject* watched, QEvent* event) override;
        void hideEvent(QHideEvent* event) override;

    private:
        // ItemRecord：一个可筛选的条目按钮及其所属分组列。
        struct ItemRecord
        {
            QPointer<QPushButton> button; // button：条目按钮。
            QPointer<QWidget> column;     // column：所属分组列，列内全部隐藏时整列隐藏。
            QString haystack;             // haystack：筛选用的小写文本（名称、别名、路径、标签）。
            bool allPagesOnly = false;    // allPagesOnly：只在“全部页面”打开时参与显示。
        };

        // rebuildContent 作用：清空并重建分组、全部页面与术语三个区域。
        void rebuildContent();
        // applyFilter 作用：按筛选文字与“全部页面”开关决定每个条目与分组列的显隐。
        void applyFilter();
        // firstVisibleButton 作用：返回第一个可见条目按钮，没有时为空。
        QPushButton* firstVisibleButton() const;
        // createColumn 作用：在容器布局里新建一个带标题的分组列，返回列控件与其条目布局。
        QWidget* createColumn(QWidget* container, const QString& title, QVBoxLayout** itemLayoutOut);
        // createEntryButton 作用：新建一个左对齐的条目按钮并登记到筛选表。
        QPushButton* createEntryButton(QWidget* column, QVBoxLayout* layout, const QString& text,
            const QString& toolTip, const QString& haystack, bool allPagesOnly);
        // applySurfaceStyle 作用：按当前主题设置不透明底色、边框与条目悬停色。
        void applySurfaceStyle();
        // reposition 作用：按锚点与主窗口尺寸计算弹层位置与大小。
        void reposition();

        PageProvider m_pageProvider;          // m_pageProvider：已登记页面读取回调。
        QPointer<QWidget> m_anchor;           // m_anchor：当前锚点（标题栏按钮）。
        QLineEdit* m_filterEdit = nullptr;    // m_filterEdit：筛选框。
        QCheckBox* m_allPagesCheck = nullptr; // m_allPagesCheck：“全部页面”开关。
        QToolButton* m_closeButton = nullptr; // m_closeButton：关闭按钮。
        QScrollArea* m_scrollArea = nullptr;  // m_scrollArea：内容滚动区。
        QWidget* m_content = nullptr;         // m_content：当前内容容器（每次显示重建）。
        QLabel* m_emptyLabel = nullptr;       // m_emptyLabel：筛选无结果时的提示。
        QVector<ItemRecord> m_items;          // m_items：全部可筛选条目。
        QString m_entryStyle;                 // m_entryStyle：条目按钮样式（随主题在显示时重算）。
        bool m_filterInstalled = false;       // m_filterInstalled：是否已安装应用级点击过滤。
    };
}
