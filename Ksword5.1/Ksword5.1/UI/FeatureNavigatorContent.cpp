#include "FeatureNavigatorContent.h"

#include "FeatureNavigatorEntryButton.h"
#include "FlatButtonTheme.h"
#include "MainSurfaceStyle.h"
#include "PageControlStyle.h"
#include "PrimaryPageStyle.h"
#include "TermGlossary.h"
#include "ThemeAccentIcon.h"
#include "ThemeBinding.h"
#include "ThemeStatusRole.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QEvent>
#include <QHash>
#include <QHBoxLayout>
#include <QIcon>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QScrollArea>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>

namespace ks::ui
{
    namespace
    {
        // kSectionProperty 作用：分区标题标签上记录分区编号，点击标题即可折叠。
        constexpr auto kSectionProperty = "ksword_feature_navigator_section";

        // readablePanelText 作用：让文字在侧栏底面上保持可读（透明模式按黑/白两种衬底同时校准）。
        // 入参 preferred：期望文字色；widget：所在控件（判断主窗口背景模式）。
        QColor readablePanelText(const QColor& preferred, const QWidget* widget)
        {
            const MainSurfaceColors surfaces = MainWindowSurfaceColors();
            if (UsesTransparentMainSurface(widget))
            {
                const int alpha = MainDataSurfaceAlpha();
                const QColor backgrounds[] = {
                    KswordTheme::BlendColors(surfaces.content, QColor(Qt::black), 255 - alpha),
                    KswordTheme::BlendColors(surfaces.content, QColor(Qt::white), 255 - alpha)};
                return KswordTheme::EnsureTextContrastForBackgrounds(preferred, backgrounds, 2, 4.5);
            }
            return KswordTheme::EnsureTextContrast(preferred, surfaces.content, 4.5);
        }

        // tagsForFlags 作用：把目录标签位转换成带语义的文字标签（当前语言）。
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

        // configureIconButton 作用：标题行/分区箭头的纯图标按钮统一接入共享主题、单色图标与紧凑尺寸。
        // 入参 button：目标按钮；appearance：共享外观（可选中的用 Navigation）；iconPath：qrc 图标路径。
        void configureIconButton(QToolButton* button, const FlatButtonAppearance appearance, const QString& iconPath)
        {
            ApplyFlatButtonTheme(button, FlatButtonTone::Neutral, appearance);
            SetThemeButtonIcon(button, QIcon(iconPath));
            KswordTheme::ApplyCompactIconButtonMetrics(button);
            button->setAutoRaise(true);
        }
    }

    FeatureNavigatorContent::FeatureNavigatorContent(QWidget* parent)
        : QWidget(parent)
    {
        // 内容区自身不铺底，底板由宿主（固定面板/浮层）绘制。
        setObjectName(QStringLiteral("ksFeatureNavigatorContent"));
        setAttribute(Qt::WA_StyledBackground, false);
        setAutoFillBackground(false);
        // 本子树全部文字由 retranslate 明确刷新，语言管理器的兼容扫描在此停止。
        ks::i18n::LanguageManager::instance().setRuntimeTranslationManaged(this, true);
        m_pendingCollapsedKeys = QStringList{
            sectionKeyText(kGlossarySectionKey), sectionKeyText(kAllPagesSectionKey)};

        QVBoxLayout* rootLayout = new QVBoxLayout(this);
        rootLayout->setContentsMargins(8, 8, 8, 8);
        rootLayout->setSpacing(8);

        // ---- 标题行：面板标题 + 固定开关 + 浮层关闭 ----
        QHBoxLayout* headerLayout = new QHBoxLayout();
        headerLayout->setContentsMargins(4, 0, 0, 0);
        headerLayout->setSpacing(4);
        m_titleLabel = new QLabel(this);
        // 标题不参与最小宽度计算，窄面板里也不会把内容区撑宽。
        m_titleLabel->setMinimumWidth(0);
        m_titleLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        const QPointer<QLabel> titleGuard(m_titleLabel);
        BindWidgetTheme(m_titleLabel, [titleGuard]()
        {
            if (titleGuard)
            {
                const QColor text = readablePanelText(KswordTheme::TextPrimaryColor(), titleGuard);
                const QString style = QStringLiteral("QLabel{background:transparent;color:%1;font-weight:600;}")
                    .arg(text.name());
                if (titleGuard->styleSheet() != style)
                {
                    titleGuard->setStyleSheet(style);
                }
            }
        });
        m_pinButton = new QToolButton(this);
        m_pinButton->setCheckable(true);
        configureIconButton(m_pinButton, FlatButtonAppearance::Navigation, QStringLiteral(":/Icon/titlebar_pin_line.svg"));
        m_pinButton->installEventFilter(this);
        m_closeButton = new QToolButton(this);
        configureIconButton(m_closeButton, FlatButtonAppearance::Flat, QStringLiteral(":/Icon/log_cancel_track.svg"));
        m_closeButton->installEventFilter(this);
        m_closeButton->hide();
        headerLayout->addWidget(m_titleLabel, 1);
        headerLayout->addWidget(m_pinButton);
        headerLayout->addWidget(m_closeButton);
        rootLayout->addLayout(headerLayout);

        // ---- 筛选框：共享搜索外观，占位提示先设好，避免被通用“搜索”覆盖 ----
        m_filterEdit = new QLineEdit(this);
        m_filterEdit->setObjectName(QStringLiteral("ksFeatureNavigatorFilter"));
        m_filterEdit->setPlaceholderText(ks::i18n::sourceText(QStringLiteral("筛选功能、页面或术语")));
        StyleSearchField(m_filterEdit);
        m_filterEdit->installEventFilter(this);
        rootLayout->addWidget(m_filterEdit);

        // ---- 目录正文：唯一的纵向滚动区，背景透明，露出宿主底板 ----
        m_scrollArea = new QScrollArea(this);
        m_scrollArea->setWidgetResizable(true);
        m_scrollArea->setFrameShape(QFrame::NoFrame);
        m_scrollArea->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        m_scrollArea->setStyleSheet(QStringLiteral(
            "QScrollArea{background:transparent;border:0;}"
            "QWidget#qt_scrollarea_viewport{background:transparent;}"));
        m_scrollArea->viewport()->setAutoFillBackground(false);
        m_scrollBody = new QWidget();
        m_scrollLayout = new QVBoxLayout(m_scrollBody);
        m_scrollLayout->setContentsMargins(0, 0, 0, 0);
        m_scrollLayout->setSpacing(12);
        m_scrollArea->setWidget(m_scrollBody);
        // setWidget 会把正文设为自动铺底，这里还原为透明。
        m_scrollBody->setAutoFillBackground(false);
        rootLayout->addWidget(m_scrollArea, 1);

        // ---- 信号：筛选即时生效；固定/关闭交给外层处理 ----
        connect(m_filterEdit, &QLineEdit::textChanged, this,
            [this]()
            {
                applyFilter();
            });
        connect(m_pinButton, &QToolButton::clicked, this,
            [this](const bool checked)
            {
                emit pinToggled(checked);
            });
        connect(m_closeButton, &QToolButton::clicked, this,
            [this]()
            {
                emit closeRequested();
            });
        retranslate();
    }

    bool FeatureNavigatorContent::isBuilt() const
    {
        return m_built;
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

    int FeatureNavigatorContent::createSection(const int key)
    {
        // 分区 = 标题行（折叠箭头 + 标题）+ 正文（目录项纵向排列）。
        Section section;
        section.key = key;
        section.container = new QWidget(m_scrollBody);
        QVBoxLayout* containerLayout = new QVBoxLayout(section.container);
        containerLayout->setContentsMargins(0, 0, 0, 0);
        containerLayout->setSpacing(2);

        // 标题行：箭头按钮可用键盘操作，标题文字也可点击折叠。
        QWidget* header = new QWidget(section.container);
        QHBoxLayout* headerLayout = new QHBoxLayout(header);
        headerLayout->setContentsMargins(0, 0, 0, 0);
        headerLayout->setSpacing(2);
        section.arrow = new QToolButton(header);
        configureIconButton(section.arrow, FlatButtonAppearance::Flat, QStringLiteral(":/Icon/detail_node_expanded.svg"));
        section.arrow->installEventFilter(this);
        section.title = new QLabel(header);
        StylePrimarySectionTitle(section.title);
        section.title->setProperty(kSectionProperty, key);
        section.title->setCursor(Qt::PointingHandCursor);
        section.title->installEventFilter(this);
        headerLayout->addWidget(section.arrow);
        headerLayout->addWidget(section.title, 1);

        // 正文：目录项之间 2px，分区之间由外层 12px 拉开，层次靠留白区分。
        section.body = new QWidget(section.container);
        section.bodyLayout = new QVBoxLayout(section.body);
        section.bodyLayout->setContentsMargins(0, 0, 0, 0);
        section.bodyLayout->setSpacing(2);
        containerLayout->addWidget(header);
        containerLayout->addWidget(section.body);
        m_scrollLayout->addWidget(section.container);

        // 箭头点击：切换折叠并通知外层保存。
        connect(section.arrow, &QToolButton::clicked, this, [this, key]()
        {
            const int index = sectionIndexForKey(key);
            if (index >= 0)
            {
                setSectionCollapsed(index, !m_sections[index].collapsed, true);
            }
        });
        m_sections.append(section);
        return static_cast<int>(m_sections.size()) - 1;
    }

    int FeatureNavigatorContent::createEntry(const int sectionIndex)
    {
        // 目录项按钮加入分区正文；点击按按钮反查登记项再发出跳转。
        Section& section = m_sections[sectionIndex];
        auto* button = new FeatureNavigatorEntryButton(section.body);
        button->installEventFilter(this);
        section.bodyLayout->addWidget(button);
        connect(button, &QToolButton::clicked, this,
            [this, button]()
            {
                activateEntry(button);
            });
        EntryItem item;
        item.button = button;
        item.sectionIndex = sectionIndex;
        m_entries.append(item);
        return static_cast<int>(m_entries.size()) - 1;
    }

    void FeatureNavigatorContent::ensureBuilt()
    {
        if (m_built)
        {
            return;
        }
        m_built = true;

        // ---- 精选分组：每组一个分区，条目顺序沿用精选表 ----
        const QVector<FeatureEntry>& catalog = FeatureCatalogEntries();
        for (int group = 0; group < static_cast<int>(FeatureGroup::Count); ++group)
        {
            const int sectionIndex = createSection(group);
            for (int catalogIndex = 0; catalogIndex < catalog.size(); ++catalogIndex)
            {
                const FeatureEntry& entry = catalog[catalogIndex];
                if (static_cast<int>(entry.group) != group)
                {
                    continue;
                }
                const int entryIndex = createEntry(sectionIndex);
                EntryItem& item = m_entries[entryIndex];
                item.catalogIndex = catalogIndex;
                item.dockKey = QString::fromLatin1(entry.dockKey);
                item.pageId = QString::fromLatin1(entry.pageId);
                item.menuEntry = item.dockKey.isEmpty();
            }
        }

        // ---- 术语：一句话释义，有相关页面的可点击打开 ----
        const int glossarySection = createSection(kGlossarySectionKey);
        const QVector<TermGlossaryEntry>& glossary = TermGlossaryEntries();
        for (int glossaryIndex = 0; glossaryIndex < glossary.size(); ++glossaryIndex)
        {
            const int entryIndex = createEntry(glossarySection);
            EntryItem& item = m_entries[entryIndex];
            item.glossaryIndex = glossaryIndex;
            item.dockKey = QString::fromLatin1(glossary[glossaryIndex].dockKey);
            item.pageId = QString::fromLatin1(glossary[glossaryIndex].pageId);
            item.button->setEnabled(!item.dockKey.isEmpty());
        }

        // ---- 全部页面：默认折叠，第一次展开才按快照生成条目 ----
        createSection(kAllPagesSectionKey);

        // ---- 空结果提示与底部弹性空间 ----
        m_emptyLabel = new QLabel(m_scrollBody);
        m_emptyLabel->setWordWrap(true);
        ApplyStatusRole(m_emptyLabel, StatusRole::Idle);
        m_emptyLabel->hide();
        m_scrollLayout->addWidget(m_emptyLabel);
        m_scrollLayout->addStretch(1);

        // ---- 文字、快照与折叠状态一次性落定，再准备首帧主题 ----
        retranslate();
        if (m_hasRecords)
        {
            applyPageRecords(m_records);
        }
        for (int index = 0; index < m_sections.size(); ++index)
        {
            const bool collapsed = m_pendingCollapsedKeys.contains(sectionKeyText(m_sections[index].key));
            setSectionCollapsed(index, collapsed, false);
        }
        applyFilter();
        if (isVisible())
        {
            PrepareWidgetThemeBindingsForShow(this);
        }
    }

    void FeatureNavigatorContent::refreshEntryTexts(EntryItem& item)
    {
        if (!item.button)
        {
            return;
        }
        // ---- 精选条目：短名 + 标签 + 用途说明；提示给出完整路径 ----
        if (item.catalogIndex >= 0)
        {
            const FeatureEntry& entry = FeatureCatalogEntries()[item.catalogIndex];
            const QString title = FeatureEntryTitle(entry);
            const QString summary = FeatureEntrySummary(entry);
            item.button->setEntryText(title, tagsForFlags(entry.flags), summary);
            QStringList toolTipLines;
            toolTipLines << (item.menuEntry
                ? ks::i18n::sourceText(QStringLiteral("在标题栏菜单中定位该项"))
                : item.pathText);
            if (!summary.isEmpty())
            {
                toolTipLines << summary;
            }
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
            haystackParts << summary << item.pathText << FeatureEntryTagText(entry) << FeatureGroupTitle(entry.group);
            item.haystack = haystackParts.join(QLatin1Char(' ')).toLower();
            return;
        }

        // ---- 术语条目：术语原文 + 当前语言释义 ----
        if (item.glossaryIndex >= 0)
        {
            const TermGlossaryEntry& term = TermGlossaryEntries()[item.glossaryIndex];
            const QString termText = QString::fromUtf8(term.term);
            const QString definition = TermDefinitionText(term);
            item.button->setEntryText(termText, {}, definition);
            item.button->setToolTip(definition);
            item.haystack = (termText + QLatin1Char(' ') + definition).toLower();
            return;
        }

        // ---- 全部页面条目：一行完整路径 ----
        item.button->setEntryText(item.pathText, {}, QString());
        item.button->setToolTip(item.pathText);
        item.haystack = item.pathText.toLower();
    }

    void FeatureNavigatorContent::applyPageRecords(const QVector<FeatureCatalogPageRecord>& records)
    {
        // 未构建时只保存快照，构建后统一应用。
        m_records = records;
        m_hasRecords = true;
        if (!m_built)
        {
            return;
        }

        // 页面键 → 快照下标，用于精选条目校验。
        QHash<QString, int> pageIndex;
        for (int index = 0; index < records.size(); ++index)
        {
            pageIndex.insert(FeatureCatalogPageKey(records[index].dockKey, records[index].pageId), index);
        }

        // 精选页面条目：查不到即隐藏（不留死链接），不可用即禁用，当前页高亮。
        for (EntryItem& item : m_entries)
        {
            if (!item.button || item.catalogIndex < 0 || item.menuEntry)
            {
                continue;
            }
            const auto found = pageIndex.constFind(FeatureCatalogPageKey(item.dockKey, item.pageId));
            item.available = found != pageIndex.cend();
            const FeatureCatalogPageRecord* record = item.available ? &records[found.value()] : nullptr;
            item.pathText = record != nullptr ? record->pathText : QString();
            item.button->setEnabled(record != nullptr && record->enabled);
            item.button->setChecked(record != nullptr && record->current);
            refreshEntryTexts(item);
        }

        // “全部页面”区只在展开时跟随快照重建。
        const int allPagesIndex = sectionIndexForKey(kAllPagesSectionKey);
        if (allPagesIndex >= 0 && !m_sections[allPagesIndex].collapsed)
        {
            rebuildAllPagesSection();
        }
        applyFilter();
    }

    void FeatureNavigatorContent::rebuildAllPagesSection()
    {
        const int sectionIndex = sectionIndexForKey(kAllPagesSectionKey);
        if (sectionIndex < 0)
        {
            return;
        }

        // 内容签名不变时保留现有按钮，只同步可用与当前页状态。
        QString signature;
        for (const FeatureCatalogPageRecord& record : m_records)
        {
            if (!record.pageId.isEmpty())
            {
                signature += FeatureCatalogPageKey(record.dockKey, record.pageId) + QLatin1Char('\t')
                    + record.pathText + QLatin1Char('\n');
            }
        }
        if (signature != m_allPagesSignature)
        {
            // 全部页面条目总是位于登记表末尾：整段移除后按快照顺序重建。
            while (!m_entries.isEmpty() && m_entries.last().sectionIndex == sectionIndex)
            {
                if (FeatureNavigatorEntryButton* button = m_entries.last().button.data())
                {
                    button->hide();
                    button->deleteLater();
                }
                m_entries.removeLast();
            }
            for (const FeatureCatalogPageRecord& record : m_records)
            {
                if (record.pageId.isEmpty())
                {
                    continue;
                }
                const int entryIndex = createEntry(sectionIndex);
                EntryItem& item = m_entries[entryIndex];
                item.dockKey = record.dockKey;
                item.pageId = record.pageId;
                item.pathText = record.pathText;
                refreshEntryTexts(item);
            }
            m_allPagesSignature = signature;
            if (isVisible())
            {
                PrepareWidgetThemeBindingsForShow(m_sections[sectionIndex].body);
            }
        }

        // 同步可用与当前页：条目与快照同序，按页面键对应。
        QHash<QString, const FeatureCatalogPageRecord*> recordByKey;
        for (const FeatureCatalogPageRecord& record : m_records)
        {
            recordByKey.insert(FeatureCatalogPageKey(record.dockKey, record.pageId), &record);
        }
        for (EntryItem& item : m_entries)
        {
            if (item.sectionIndex != sectionIndex || !item.button)
            {
                continue;
            }
            const FeatureCatalogPageRecord* record = recordByKey.value(FeatureCatalogPageKey(item.dockKey, item.pageId));
            item.button->setEnabled(record != nullptr && record->enabled);
            item.button->setChecked(record != nullptr && record->current);
        }
    }

    void FeatureNavigatorContent::retranslate()
    {
        // ---- 外壳文字 ----
        m_titleLabel->setText(ks::i18n::sourceText(QStringLiteral("功能目录")));
        m_filterEdit->setPlaceholderText(ks::i18n::sourceText(QStringLiteral("筛选功能、页面或术语")));
        m_pinButton->setToolTip(m_pinned
            ? ks::i18n::sourceText(QStringLiteral("取消固定，收起为左侧图标栏"))
            : ks::i18n::sourceText(QStringLiteral("固定在左侧，与页面并排显示")));
        m_closeButton->setToolTip(ks::i18n::sourceText(QStringLiteral("关闭功能目录（Esc）")));
        if (!m_built)
        {
            return;
        }

        // ---- 分区标题与箭头提示 ----
        for (Section& section : m_sections)
        {
            section.title->setText(sectionTitleText(section.key));
            section.arrow->setToolTip(ks::i18n::sourceText(QStringLiteral("展开或收起此分组")));
            section.title->setToolTip(section.key == kAllPagesSectionKey
                ? ks::i18n::sourceText(QStringLiteral("同时列出每个 Dock 已登记的全部页面"))
                : QString());
        }

        // ---- 目录项与空提示 ----
        for (EntryItem& item : m_entries)
        {
            refreshEntryTexts(item);
        }
        m_emptyLabel->setText(ks::i18n::sourceText(QStringLiteral("没有匹配的功能。可换个关键词，或展开“全部页面”。")));
        applyFilter();
    }

    void FeatureNavigatorContent::setSectionCollapsed(const int sectionIndex, const bool collapsed, const bool notify)
    {
        if (sectionIndex < 0 || sectionIndex >= m_sections.size())
        {
            return;
        }
        // 箭头图标表示当前状态：折叠向右、展开向下。
        Section& section = m_sections[sectionIndex];
        section.collapsed = collapsed;
        SetThemeButtonIcon(section.arrow, QIcon(collapsed
            ? QStringLiteral(":/Icon/detail_node_collapsed.svg")
            : QStringLiteral(":/Icon/detail_node_expanded.svg")));
        if (section.key == kAllPagesSectionKey && !collapsed && m_hasRecords)
        {
            rebuildAllPagesSection();
        }
        applyFilter();
        if (notify)
        {
            emit sectionCollapseChanged();
        }
    }

    void FeatureNavigatorContent::applyFilter()
    {
        if (!m_built)
        {
            return;
        }

        // ---- 条目：已登记 + 参与筛选的分区 + 命中筛选文字 ----
        const QString needle = m_filterEdit->text().trimmed().toLower();
        const bool filtering = !needle.isEmpty();
        for (Section& section : m_sections)
        {
            section.visibleCount = 0;
            section.availableCount = 0;
        }
        int totalVisible = 0;
        for (EntryItem& item : m_entries)
        {
            if (!item.button)
            {
                continue;
            }
            Section& section = m_sections[item.sectionIndex];
            if (item.available)
            {
                ++section.availableCount;
            }
            const bool participates = section.key != kAllPagesSectionKey || !section.collapsed;
            const bool matched = !filtering || item.haystack.contains(needle);
            const bool visible = item.available && participates && matched;
            item.button->setVisible(visible);
            if (visible)
            {
                ++section.visibleCount;
                ++totalVisible;
            }
        }

        // ---- 分区：筛选时只显示有命中的分区并临时展开；平时按用户折叠状态 ----
        for (Section& section : m_sections)
        {
            bool containerVisible = section.availableCount > 0;
            bool bodyVisible = !section.collapsed;
            if (section.key == kAllPagesSectionKey)
            {
                containerVisible = true;
            }
            else if (filtering)
            {
                containerVisible = section.visibleCount > 0;
                bodyVisible = true;
            }
            section.container->setVisible(containerVisible);
            section.body->setVisible(bodyVisible);
        }
        m_emptyLabel->setVisible(filtering && totalVisible == 0);
    }

    QVector<FeatureNavigatorEntryButton*> FeatureNavigatorContent::visibleEntryButtons() const
    {
        // 显示顺序即登记顺序；只收真正可见且可用的条目。
        QVector<FeatureNavigatorEntryButton*> buttons;
        for (const EntryItem& item : m_entries)
        {
            if (item.button && item.button->isEnabled() && item.button->isVisibleTo(m_scrollBody))
            {
                buttons.append(item.button.data());
            }
        }
        return buttons;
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
            // 先把目标拷贝出来再发信号：接收方的同步处理若刷新快照并重建“全部页面”区，
            // m_entries 会重新分配，信号参数不能继续引用容器里的字符串。
            const bool menuEntry = item.menuEntry;      // menuEntry：是否为标题栏菜单项。
            const QString dockKey = item.dockKey;       // dockKey：跳转目标 Dock 键（拷贝）。
            const QString pageId = item.pageId;         // pageId：跳转目标页 id 或菜单动作名（拷贝）。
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

    void FeatureNavigatorContent::setPresentation(const bool overlay, const bool pinned)
    {
        // 固定按钮反映用户偏好；关闭按钮只在浮层里出现。
        m_overlay = overlay;
        m_pinned = pinned;
        {
            const QSignalBlocker blocker(m_pinButton);
            m_pinButton->setChecked(pinned);
        }
        SetThemeButtonIcon(m_pinButton, QIcon(pinned
            ? QStringLiteral(":/Icon/titlebar_pin_fill.svg")
            : QStringLiteral(":/Icon/titlebar_pin_line.svg")));
        // 只刷新随状态变化的固定按钮提示，不重刷全部目录项。
        m_pinButton->setToolTip(pinned
            ? ks::i18n::sourceText(QStringLiteral("取消固定，收起为左侧图标栏"))
            : ks::i18n::sourceText(QStringLiteral("固定在左侧，与页面并排显示")));
        m_closeButton->setVisible(overlay);
    }

    void FeatureNavigatorContent::focusFilter()
    {
        // 快捷键进入：键盘焦点可见，已有文字全选便于直接改写。
        m_filterEdit->setFocus(Qt::ShortcutFocusReason);
        m_filterEdit->selectAll();
    }

    void FeatureNavigatorContent::clearFilter()
    {
        if (!m_filterEdit->text().isEmpty())
        {
            m_filterEdit->clear();
        }
    }

    QString FeatureNavigatorContent::filterText() const
    {
        return m_filterEdit->text();
    }

    void FeatureNavigatorContent::revealSection(const int sectionKey)
    {
        // 图标栏点击：确保已构建、清除筛选、展开分区，布局完成后滚到分区顶部。
        ensureBuilt();
        clearFilter();
        const int index = sectionIndexForKey(sectionKey);
        if (index < 0)
        {
            return;
        }
        if (m_sections[index].collapsed)
        {
            setSectionCollapsed(index, false, true);
        }
        const QPointer<QWidget> container(m_sections[index].container);
        QTimer::singleShot(0, this, [this, container]()
        {
            if (container && m_scrollArea != nullptr)
            {
                m_scrollArea->verticalScrollBar()->setValue(container->y());
            }
        });
    }

    QStringList FeatureNavigatorContent::collapsedSectionKeys() const
    {
        if (!m_built)
        {
            return m_pendingCollapsedKeys;
        }
        QStringList keys;
        for (const Section& section : m_sections)
        {
            if (section.collapsed)
            {
                keys << sectionKeyText(section.key);
            }
        }
        return keys;
    }

    void FeatureNavigatorContent::setCollapsedSectionKeys(const QStringList& keys)
    {
        // 构建前只记录；构建后立即应用且不回发保存信号。
        m_pendingCollapsedKeys = keys;
        if (!m_built)
        {
            return;
        }
        for (int index = 0; index < m_sections.size(); ++index)
        {
            setSectionCollapsed(index, keys.contains(sectionKeyText(m_sections[index].key)), false);
        }
    }

    void FeatureNavigatorContent::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event != nullptr && event->type() == QEvent::LanguageChange)
        {
            retranslate();
        }
    }

    bool FeatureNavigatorContent::eventFilter(QObject* watched, QEvent* event)
    {
        if (event == nullptr)
        {
            return QWidget::eventFilter(watched, event);
        }

        // ---- 点击分区标题文字：等同点击折叠箭头 ----
        if (event->type() == QEvent::MouseButtonRelease)
        {
            auto* label = qobject_cast<QLabel*>(watched);
            if (label != nullptr && label->property(kSectionProperty).isValid())
            {
                const int index = sectionIndexForKey(label->property(kSectionProperty).toInt());
                if (index >= 0)
                {
                    setSectionCollapsed(index, !m_sections[index].collapsed, true);
                }
                return true;
            }
            return QWidget::eventFilter(watched, event);
        }
        if (event->type() != QEvent::KeyPress)
        {
            return QWidget::eventFilter(watched, event);
        }

        // ---- Esc：交给外层（浮层收起 / 固定时清除筛选或归还焦点）----
        const auto* keyEvent = static_cast<QKeyEvent*>(event);
        const int key = keyEvent->key();
        if (key == Qt::Key_Escape)
        {
            emit escapeRequested();
            return true;
        }
        const bool enterKey = key == Qt::Key_Return || key == Qt::Key_Enter;

        // ---- 筛选框：Enter 打开第一项，向下键进入条目 ----
        if (watched == m_filterEdit)
        {
            const QVector<FeatureNavigatorEntryButton*> buttons = visibleEntryButtons();
            if (enterKey && !buttons.isEmpty())
            {
                buttons.first()->click();
                return true;
            }
            if (key == Qt::Key_Down && !buttons.isEmpty())
            {
                buttons.first()->setFocus(Qt::TabFocusReason);
                return true;
            }
            return false;
        }

        // ---- 目录项：Enter 打开，上下键在可见条目之间移动，最上方回到筛选框 ----
        if (auto* button = dynamic_cast<FeatureNavigatorEntryButton*>(watched))
        {
            if (enterKey)
            {
                button->click();
                return true;
            }
            if (key == Qt::Key_Up || key == Qt::Key_Down)
            {
                const QVector<FeatureNavigatorEntryButton*> buttons = visibleEntryButtons();
                const int position = static_cast<int>(buttons.indexOf(button));
                const int next = position + (key == Qt::Key_Down ? 1 : -1);
                if (next < 0)
                {
                    m_filterEdit->setFocus(Qt::TabFocusReason);
                }
                else if (next < buttons.size())
                {
                    buttons[next]->setFocus(Qt::TabFocusReason);
                    m_scrollArea->ensureWidgetVisible(buttons[next], 0, 8);
                }
                return true;
            }
        }
        return QWidget::eventFilter(watched, event);
    }
}
