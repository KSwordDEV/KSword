#include "FeatureCatalogPopup.h"

#include "FeatureCatalog.h"
#include "FlowLayout.h"
#include "PageControlStyle.h"
#include "PrimaryPageStyle.h"
#include "TermGlossary.h"
#include "ThemeStatusRole.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QApplication>
#include <QCheckBox>
#include <QEvent>
#include <QHBoxLayout>
#include <QHash>
#include <QIcon>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMouseEvent>
#include <QPushButton>
#include <QScrollArea>
#include <QSet>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>

namespace ks::ui
{
    namespace
    {
        // 弹层几何：最大宽高与边距；分组列固定宽度，窄窗时 FlowLayout 自动换行。
        constexpr int kPopupMaximumWidth = 1040;
        constexpr int kPopupMaximumHeight = 640;
        constexpr int kPopupMargin = 16;
        constexpr int kColumnWidth = 210;
        constexpr int kTermColumnWidth = 330;

        // pageKey 作用：Dock 键 + 页 id 组成的查找键。
        QString pageKey(const QString& dockKey, const QString& pageId)
        {
            return dockKey + QLatin1Char('/') + pageId;
        }
    }

    FeatureCatalogPopup::FeatureCatalogPopup(QWidget* host)
        : QFrame(host)
    {
        setObjectName(QStringLiteral("ksFeatureCatalogPopup"));
        setAttribute(Qt::WA_StyledBackground, true);
        setAutoFillBackground(true);
        setFocusPolicy(Qt::StrongFocus);
        hide();

        QVBoxLayout* rootLayout = new QVBoxLayout(this);
        rootLayout->setContentsMargins(12, 12, 12, 12);
        rootLayout->setSpacing(10);

        // 顶部：筛选框 + “全部页面” + 关闭。
        QHBoxLayout* topLayout = new QHBoxLayout();
        topLayout->setContentsMargins(0, 0, 0, 0);
        topLayout->setSpacing(8);
        m_filterEdit = new QLineEdit(this);
        StyleSearchField(m_filterEdit);
        m_filterEdit->setClearButtonEnabled(true);
        m_filterEdit->installEventFilter(this);
        m_allPagesCheck = new QCheckBox(this);
        m_closeButton = new QToolButton(this);
        m_closeButton->setIcon(QIcon(QStringLiteral(":/Icon/log_cancel_track.svg")));
        m_closeButton->setAutoRaise(true);
        KswordTheme::ApplyCompactIconButtonMetrics(m_closeButton);
        topLayout->addWidget(m_filterEdit, 1);
        topLayout->addWidget(m_allPagesCheck);
        topLayout->addWidget(m_closeButton);
        rootLayout->addLayout(topLayout);

        // 内容：可滚动；每次显示都重建，保证标题、可用状态与主题都是最新的。
        m_scrollArea = new QScrollArea(this);
        m_scrollArea->setWidgetResizable(true);
        m_scrollArea->setFrameShape(QFrame::NoFrame);
        m_scrollArea->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        rootLayout->addWidget(m_scrollArea, 1);

        connect(m_filterEdit, &QLineEdit::textChanged, this, [this]() { applyFilter(); });
        connect(m_allPagesCheck, &QCheckBox::toggled, this, [this]() { applyFilter(); });
        connect(m_closeButton, &QToolButton::clicked, this, [this]() { hide(); });
    }

    void FeatureCatalogPopup::setPageProvider(PageProvider provider)
    {
        m_pageProvider = std::move(provider);
    }

    void FeatureCatalogPopup::toggleAt(QWidget* anchor)
    {
        if (isVisible())
        {
            hide();
            return;
        }
        showAt(anchor);
    }

    void FeatureCatalogPopup::showAt(QWidget* anchor)
    {
        // 每次显示都按当前语言、主题与目录状态重建，然后放到锚点下方并聚焦筛选框。
        m_anchor = anchor;
        m_filterEdit->setPlaceholderText(ks::i18n::sourceText(QStringLiteral("筛选功能、页面或术语")));
        m_allPagesCheck->setText(ks::i18n::sourceText(QStringLiteral("全部页面")));
        m_allPagesCheck->setToolTip(ks::i18n::sourceText(QStringLiteral("同时列出每个 Dock 已登记的全部页面")));
        m_closeButton->setToolTip(ks::i18n::sourceText(QStringLiteral("关闭功能目录（Esc）")));
        applySurfaceStyle();
        rebuildContent();
        applyFilter();
        reposition();
        show();
        raise();
        m_filterEdit->setFocus(Qt::PopupFocusReason);
        m_filterEdit->selectAll();
        if (!m_filterInstalled)
        {
            // 点击弹层外部时收起；只在显示期间安装，收起时移除。
            qApp->installEventFilter(this);
            m_filterInstalled = true;
        }
    }

    void FeatureCatalogPopup::hideEvent(QHideEvent* event)
    {
        if (m_filterInstalled)
        {
            qApp->removeEventFilter(this);
            m_filterInstalled = false;
        }
        QFrame::hideEvent(event);
    }

    void FeatureCatalogPopup::applySurfaceStyle()
    {
        // 弹层必须是不透明实底：主窗口可能处于透明/背景图模式，不能继承透明。
        // 绘制颜色在显示时按当前主题求值（静态颜色），换肤后下次打开即跟随。
        const QColor surface = KswordTheme::SurfaceColor();
        const QColor border = KswordTheme::BorderStrongColor();
        const QColor hover = KswordTheme::SurfaceAltColor();
        const QColor text = KswordTheme::TextPrimaryColor();
        QPalette surfacePalette = palette();
        surfacePalette.setColor(QPalette::Window, surface);
        surfacePalette.setColor(QPalette::WindowText, text);
        setPalette(surfacePalette);
        setStyleSheet(QStringLiteral(
            "QFrame#ksFeatureCatalogPopup{background:%1;border:1px solid %2;border-radius:8px;}"
            "QFrame#ksFeatureCatalogPopup QScrollArea, QFrame#ksFeatureCatalogPopup QScrollArea > QWidget > QWidget{background:%1;}")
            .arg(surface.name(), border.name()));
        m_entryStyle = QStringLiteral(
            "QPushButton{text-align:left;padding:4px 8px;border:0;border-radius:5px;background:transparent;color:%1;}"
            "QPushButton:hover,QPushButton:focus{background:%2;}"
            "QPushButton:disabled{color:%3;}")
            .arg(text.name(), hover.name(), KswordTheme::TextSecondaryColor().name());
    }

    QWidget* FeatureCatalogPopup::createColumn(QWidget* container, const QString& title, QVBoxLayout** itemLayoutOut)
    {
        // 分组列：固定宽度，标题在上，条目纵向排列。
        QWidget* column = new QWidget(container);
        column->setFixedWidth(kColumnWidth);
        QVBoxLayout* layout = new QVBoxLayout(column);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(2);
        QLabel* titleLabel = new QLabel(title, column);
        StylePrimarySectionTitle(titleLabel);
        layout->addWidget(titleLabel);
        if (itemLayoutOut != nullptr)
        {
            *itemLayoutOut = layout;
        }
        return column;
    }

    QPushButton* FeatureCatalogPopup::createEntryButton(QWidget* column, QVBoxLayout* layout, const QString& text,
        const QString& toolTip, const QString& haystack, const bool allPagesOnly)
    {
        QPushButton* button = new QPushButton(text, column);
        button->setFlat(true);
        button->setStyleSheet(m_entryStyle);
        button->setToolTip(toolTip);
        button->setCursor(Qt::PointingHandCursor);
        button->installEventFilter(this);
        layout->addWidget(button);
        m_items.push_back({button, column, haystack.toLower(), allPagesOnly});
        return button;
    }

    void FeatureCatalogPopup::rebuildContent()
    {
        // 旧内容整体丢弃，避免逐项比对；条目数量在一百多条量级，重建开销很小。
        m_items.clear();
        QWidget* content = new QWidget();
        QVBoxLayout* contentLayout = new QVBoxLayout(content);
        contentLayout->setContentsMargins(0, 0, 0, 0);
        contentLayout->setSpacing(20);

        // 已登记页面：用于校验精选条目是否存在、是否可用，以及“全部页面”区。
        const QVector<PageRecord> pages = m_pageProvider ? m_pageProvider() : QVector<PageRecord>();
        QHash<QString, PageRecord> pageIndex;
        for (const PageRecord& page : pages)
        {
            pageIndex.insert(pageKey(page.dockKey, page.pageId), page);
        }

        // ---- 精选分组：一层到底，按组平铺 ----
        QWidget* groupsHost = new QWidget(content);
        auto* groupsFlow = new FlowLayout(groupsHost, 0, 24, 16);
        for (int groupIndex = 0; groupIndex < static_cast<int>(FeatureGroup::Count); ++groupIndex)
        {
            const FeatureGroup group = static_cast<FeatureGroup>(groupIndex);
            QVBoxLayout* itemLayout = nullptr;
            QWidget* column = createColumn(groupsHost, FeatureGroupTitle(group), &itemLayout);
            for (const FeatureEntry& entry : FeatureCatalogEntries())
            {
                if (entry.group != group)
                {
                    continue;
                }
                const QString dockKey = QString::fromLatin1(entry.dockKey);
                const QString pageId = QString::fromLatin1(entry.pageId);
                const bool menuEntry = dockKey.isEmpty();
                QString pathText;
                bool enabled = true;
                if (!menuEntry)
                {
                    // 目录里查不到的条目直接不显示（页面不存在或被隐藏），不留死链接。
                    const auto found = pageIndex.constFind(pageKey(dockKey, pageId));
                    if (found == pageIndex.cend())
                    {
                        continue;
                    }
                    pathText = found->pathText;
                    enabled = found->enabled;
                }
                const QString title = FeatureEntryTitle(entry);
                const QString tags = FeatureEntryTagText(entry);
                QString buttonText = title;
                if (!tags.isEmpty())
                {
                    buttonText += QStringLiteral("  ·  ") + tags;
                }
                QString toolTip = pathText;
                if (menuEntry)
                {
                    toolTip = ks::i18n::sourceText(QStringLiteral("在标题栏菜单中定位该项"));
                }
                const QString haystack = title + QLatin1Char(' ') + QString::fromUtf8(entry.aliases)
                    + QLatin1Char(' ') + pathText + QLatin1Char(' ') + tags;
                QPushButton* button = createEntryButton(column, itemLayout, buttonText, toolTip, haystack, false);
                button->setEnabled(enabled);
                connect(button, &QPushButton::clicked, this, [this, dockKey, pageId, menuEntry]() {
                    hide();
                    if (menuEntry)
                    {
                        emit menuActionRequested(pageId);
                        return;
                    }
                    emit pageRequested(dockKey, pageId);
                });
            }
            itemLayout->addStretch(1);
            groupsFlow->addWidget(column);
        }
        contentLayout->addWidget(groupsHost);

        // ---- 全部页面：按 Dock 列出全部已登记页面，只在开关打开时显示 ----
        QWidget* allPagesHost = new QWidget(content);
        auto* allPagesFlow = new FlowLayout(allPagesHost, 0, 24, 16);
        QHash<QString, QPair<QWidget*, QVBoxLayout*>> dockColumns;
        for (const PageRecord& page : pages)
        {
            if (page.pageId.isEmpty())
            {
                continue;
            }
            auto column = dockColumns.constFind(page.dockKey);
            if (column == dockColumns.cend())
            {
                QVBoxLayout* itemLayout = nullptr;
                QWidget* dockColumn = createColumn(allPagesHost, page.dockTitle, &itemLayout);
                allPagesFlow->addWidget(dockColumn);
                column = dockColumns.insert(page.dockKey, qMakePair(dockColumn, itemLayout));
            }
            // 全部页面区显示路径去掉 Dock 名的部分，层级一眼可见。
            QString shortPath = page.pathText;
            const QString dockPrefix = page.dockTitle + QStringLiteral(" › ");
            if (shortPath.startsWith(dockPrefix))
            {
                shortPath = shortPath.mid(dockPrefix.size());
            }
            QPushButton* button = createEntryButton(column->first, column->second, shortPath, page.pathText,
                page.pathText, true);
            button->setEnabled(page.enabled);
            const QString dockKey = page.dockKey;
            const QString pageId = page.pageId;
            connect(button, &QPushButton::clicked, this, [this, dockKey, pageId]() {
                hide();
                emit pageRequested(dockKey, pageId);
            });
        }
        contentLayout->addWidget(allPagesHost);

        // ---- 术语：一句话释义，点击打开相关页面 ----
        QLabel* termTitle = new QLabel(ks::i18n::sourceText(QStringLiteral("术语")), content);
        StylePrimarySectionTitle(termTitle);
        contentLayout->addWidget(termTitle);
        QWidget* termHost = new QWidget(content);
        auto* termFlow = new FlowLayout(termHost, 0, 16, 4);
        QWidget* termColumnOwner = termHost;
        for (const TermGlossaryEntry& term : TermGlossaryEntries())
        {
            const QString definition = TermDefinitionText(term);
            const QString termText = QString::fromUtf8(term.term);
            QWidget* holder = new QWidget(termColumnOwner);
            holder->setFixedWidth(kTermColumnWidth);
            QVBoxLayout* holderLayout = new QVBoxLayout(holder);
            holderLayout->setContentsMargins(0, 0, 0, 0);
            QPushButton* button = createEntryButton(holder, holderLayout,
                termText + QStringLiteral(" — ") + definition, definition,
                termText + QLatin1Char(' ') + definition, false);
            const QString dockKey = QString::fromLatin1(term.dockKey);
            const QString pageId = QString::fromLatin1(term.pageId);
            button->setEnabled(!dockKey.isEmpty());
            connect(button, &QPushButton::clicked, this, [this, dockKey, pageId]() {
                hide();
                emit pageRequested(dockKey, pageId);
            });
            termFlow->addWidget(holder);
        }
        contentLayout->addWidget(termHost);

        m_emptyLabel = new QLabel(ks::i18n::sourceText(QStringLiteral("没有匹配的功能。可换个关键词，或勾选“全部页面”。")), content);
        m_emptyLabel->setWordWrap(true);
        ApplyStatusRole(m_emptyLabel, StatusRole::Idle);
        contentLayout->addWidget(m_emptyLabel);
        contentLayout->addStretch(1);

        // setWidget 会删除旧内容容器，旧按钮随之释放。
        m_content = content;
        m_scrollArea->setWidget(content);
    }

    void FeatureCatalogPopup::applyFilter()
    {
        // 逐个条目判断显隐；分组列内没有可见条目时整列隐藏。
        const QString needle = m_filterEdit->text().trimmed().toLower();
        const bool showAllPages = m_allPagesCheck->isChecked();
        QSet<QWidget*> visibleColumns;
        QSet<QWidget*> allColumns;
        int visibleCount = 0;
        for (const ItemRecord& item : m_items)
        {
            if (item.button == nullptr)
            {
                continue;
            }
            allColumns.insert(item.column.data());
            const bool allowed = !item.allPagesOnly || showAllPages;
            const bool matched = needle.isEmpty() || item.haystack.contains(needle);
            const bool visible = allowed && matched;
            item.button->setVisible(visible);
            if (visible)
            {
                visibleColumns.insert(item.column.data());
                ++visibleCount;
            }
        }
        for (QWidget* column : allColumns)
        {
            if (column != nullptr)
            {
                column->setVisible(visibleColumns.contains(column));
            }
        }
        if (m_emptyLabel != nullptr)
        {
            m_emptyLabel->setVisible(visibleCount == 0);
        }
    }

    QPushButton* FeatureCatalogPopup::firstVisibleButton() const
    {
        for (const ItemRecord& item : m_items)
        {
            if (item.button != nullptr && item.button->isVisibleTo(m_content) && item.button->isEnabled())
            {
                return item.button.data();
            }
        }
        return nullptr;
    }

    void FeatureCatalogPopup::reposition()
    {
        // 放在锚点下方，宽高不超过主窗口可用区域；锚点不在主窗口内时贴左上角。
        QWidget* host = parentWidget();
        if (host == nullptr)
        {
            return;
        }
        QPoint origin(kPopupMargin, kPopupMargin);
        if (m_anchor != nullptr)
        {
            origin = m_anchor->mapTo(host, QPoint(0, m_anchor->height() + 4));
        }
        const int width = std::max(320, std::min(kPopupMaximumWidth, host->width() - kPopupMargin * 2));
        const int height = std::max(240, std::min(kPopupMaximumHeight, host->height() - origin.y() - kPopupMargin));
        const int x = std::clamp(origin.x(), kPopupMargin, std::max(kPopupMargin, host->width() - width - kPopupMargin));
        setGeometry(x, origin.y(), width, height);
    }

    bool FeatureCatalogPopup::eventFilter(QObject* watched, QEvent* event)
    {
        if (event == nullptr)
        {
            return QFrame::eventFilter(watched, event);
        }

        // 点击弹层外部（锚点除外，锚点自己会切换显隐）时收起。
        if (event->type() == QEvent::MouseButtonPress && isVisible())
        {
            QWidget* target = qobject_cast<QWidget*>(watched);
            const bool inside = target != nullptr && (target == this || isAncestorOf(target));
            const bool onAnchor = target != nullptr && m_anchor != nullptr
                && (target == m_anchor || m_anchor->isAncestorOf(target));
            if (target != nullptr && target->isWindow() == false && !inside && !onAnchor)
            {
                hide();
            }
            return false;
        }

        if (event->type() != QEvent::KeyPress)
        {
            return QFrame::eventFilter(watched, event);
        }
        auto* keyEvent = static_cast<QKeyEvent*>(event);
        if (keyEvent->key() == Qt::Key_Escape)
        {
            hide();
            if (m_anchor != nullptr) m_anchor->setFocus(Qt::ShortcutFocusReason);
            return true;
        }
        if (watched == m_filterEdit)
        {
            // 筛选框：Enter 打开第一个可见项，方向键下移到条目。
            if (keyEvent->key() == Qt::Key_Return || keyEvent->key() == Qt::Key_Enter)
            {
                if (QPushButton* first = firstVisibleButton()) first->click();
                return true;
            }
            if (keyEvent->key() == Qt::Key_Down)
            {
                if (QPushButton* first = firstVisibleButton()) first->setFocus(Qt::TabFocusReason);
                return true;
            }
            return false;
        }
        if (auto* button = qobject_cast<QPushButton*>(watched))
        {
            // 条目按钮：Enter 等同点击（普通 QPushButton 在非对话框里默认不响应 Enter）。
            if (keyEvent->key() == Qt::Key_Return || keyEvent->key() == Qt::Key_Enter)
            {
                button->click();
                return true;
            }
        }
        return QFrame::eventFilter(watched, event);
    }
}
