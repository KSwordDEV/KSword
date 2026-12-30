#include "FeatureNavigator.h"

#include "FeatureNavigatorContent.h"
#include "FeatureNavigatorSurface.h"
#include "FlatButtonTheme.h"
#include "ThemeAccentIcon.h"
#include "ThemeBinding.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QApplication>
#include <QEvent>
#include <QHash>
#include <QHBoxLayout>
#include <QIcon>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QResizeEvent>
#include <QSettings>
#include <QShowEvent>
#include <QStackedLayout>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>

namespace ks::ui
{
    namespace
    {
        // 几何常量（逻辑像素）：图标栏宽、与 Dock 区之间的缝隙、面板默认/最小/最大宽度。
        constexpr int kRailWidth = 40;
        constexpr int kGap = 6;
        constexpr int kDefaultPanelWidth = 248;
        constexpr int kMinimumPanelWidth = 200;
        constexpr int kMaximumPanelWidth = 440;
        // kNarrowWindowWidth 作用：主窗口不窄于此宽度时总能固定展开（旧规则，行为不变）。
        constexpr int kNarrowWindowWidth = 1100;
        // kMinimumWorkspaceWidth 作用：更窄的窗口里，工作区行放下固定面板（含缝隙）后至少留给页面的宽度；
        // 不足时固定面板改用浮层，避免挤压页面。取值依据：默认 1024 宽的窗口放下默认宽度（248）的面板与
        // 6px 缝隙后剩 770；1366×768 屏幕 125% 缩放最大化时约 1093，两者都能固定展开。
        constexpr int kMinimumWorkspaceWidth = 760;
        // kOverlayRightReserve 作用：浮层右侧至少留出的页面宽度。
        constexpr int kOverlayRightReserve = 48;

        // 设置键：默认 QSettings（组织 Ksword / 应用 Ksword5.1），不写 ADS 布局文件。
        // stateSettingKey 作用：返回侧栏呈现状态（expanded/rail/hidden）的设置键；无入参。
        QString stateSettingKey()
        {
            return QStringLiteral("Navigator/state");
        }

        // pinnedSettingKey 作用：返回“是否固定”偏好的设置键；无入参。
        QString pinnedSettingKey()
        {
            return QStringLiteral("Navigator/pinned");
        }

        // widthSettingKey 作用：返回固定面板宽度的设置键；无入参。
        QString widthSettingKey()
        {
            return QStringLiteral("Navigator/width");
        }

        // sectionsSettingKey 作用：返回已折叠分区列表的设置键；无入参。
        QString sectionsSettingKey()
        {
            return QStringLiteral("Navigator/collapsedSections");
        }

        // 状态取值：固定展开 / 图标栏 / 整列隐藏。
        // expandedStateValue 作用：返回“固定展开”状态写入设置时的取值；无入参。
        QString expandedStateValue()
        {
            return QStringLiteral("expanded");
        }

        // railStateValue 作用：返回“图标栏”状态写入设置时的取值；无入参。
        QString railStateValue()
        {
            return QStringLiteral("rail");
        }

        // hiddenStateValue 作用：返回“整列隐藏”状态写入设置时的取值；无入参。
        QString hiddenStateValue()
        {
            return QStringLiteral("hidden");
        }

        // markKeyboardRegion 作用：让 F6 分区跳转把侧栏识别为一个独立操作区。
        void markKeyboardRegion(QWidget* widget)
        {
            widget->setProperty("ksword_keyboard_region", true);
            widget->setProperty("ksword_keyboard_region_name", QStringLiteral("功能目录"));
            widget->setProperty("ksword_keyboard_region_order", 30);
        }
    }

    FeatureNavigator::FeatureNavigator(QWidget* workspaceRow)
        : QWidget(workspaceRow)
        , m_workspaceRow(workspaceRow)
    {
        // 本列自身不画底，缝隙处露出主窗口根容器的背景（含背景图/毛玻璃）。
        setObjectName(QStringLiteral("ksFeatureNavigator"));
        setAttribute(Qt::WA_StyledBackground, false);
        setAutoFillBackground(false);
        ks::i18n::LanguageManager::instance().setRuntimeTranslationManaged(this, true);
        m_panelWidth = kDefaultPanelWidth;

        // ---- 布局内底板：右侧留出 6px 缝隙（固定展开时也是调宽手柄） ----
        QHBoxLayout* rootLayout = new QHBoxLayout(this);
        rootLayout->setContentsMargins(0, 0, kGap, 0);
        rootLayout->setSpacing(0);
        // 图标栏按钮较多，最小高度不能反推到主窗口：纵向忽略最小尺寸，矮窗时按钮自行收缩。
        rootLayout->setSizeConstraint(QLayout::SetNoConstraint);
        setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Ignored);
        m_dockedSurface = new FeatureNavigatorSurface(this, FeatureNavigatorSurface::SurfaceRole::Docked);
        markKeyboardRegion(m_dockedSurface);
        m_dockedSurface->installEventFilter(this);
        rootLayout->addWidget(m_dockedSurface);

        // ---- 底板内两页：图标栏 / 固定面板 ----
        m_dockedStack = new QStackedLayout(m_dockedSurface);
        m_dockedStack->setContentsMargins(0, 0, 0, 0);
        // 同理：两页的最小高度不固化到底板上，矮窗时由裁剪处理而不是撑高底板。
        m_dockedStack->setSizeConstraint(QLayout::SetNoConstraint);
        m_railPage = new QWidget(m_dockedSurface);
        m_panelPage = new QWidget(m_dockedSurface);
        m_panelLayout = new QVBoxLayout(m_panelPage);
        m_panelLayout->setContentsMargins(0, 0, 0, 0);
        m_panelLayout->setSpacing(0);
        m_dockedStack->addWidget(m_railPage);
        m_dockedStack->addWidget(m_panelPage);
        buildRail();

        // ---- 浮层：挂在工作区行上，浮于 Dock 管理器之上；1px 内边距留给描边 ----
        FeatureNavigatorSurface* const overlaySurface =
            new FeatureNavigatorSurface(workspaceRow, FeatureNavigatorSurface::SurfaceRole::Overlay);
        overlaySurface->setObjectName(QStringLiteral("ksFeatureNavigatorOverlay"));
        markKeyboardRegion(overlaySurface);
        m_overlayLayout = new QVBoxLayout(overlaySurface);
        m_overlayLayout->setContentsMargins(1, 1, 1, 1);
        m_overlayLayout->setSpacing(0);
        overlaySurface->hide();
        m_overlaySurface = overlaySurface;

        // ---- 共享内容区：初始放在固定面板页，打开浮层时移过去 ----
        FeatureNavigatorContent* const content = new FeatureNavigatorContent(m_panelPage);
        m_panelLayout->addWidget(content);
        m_content = content;

        // ---- 调宽手柄：透明、只在固定展开时出现 ----
        m_resizeGrip = new QWidget(this);
        m_resizeGrip->setAttribute(Qt::WA_StyledBackground, false);
        m_resizeGrip->setAutoFillBackground(false);
        m_resizeGrip->setCursor(Qt::SplitHCursor);
        m_resizeGrip->installEventFilter(this);
        m_resizeGrip->hide();

        // ---- 内容区信号：选中即跳转（浮层随之收起），固定/关闭/Esc/折叠交给本类 ----
        connect(content, &FeatureNavigatorContent::pageRequested, this,
            [this](const QString& dockKey, const QString& pageId)
            {
                closeOverlay(false);
                emit pageRequested(dockKey, pageId);
                requestRefresh();
            });
        connect(content, &FeatureNavigatorContent::menuActionRequested, this,
            [this](const QString& actionObjectName)
            {
                closeOverlay(false);
                emit menuActionRequested(actionObjectName);
            });
        connect(content, &FeatureNavigatorContent::pinToggled, this,
            [this](const bool pinned)
            {
                handlePinToggled(pinned);
            });
        connect(content, &FeatureNavigatorContent::closeRequested, this,
            [this]()
            {
                closeOverlay(true);
            });
        connect(content, &FeatureNavigatorContent::escapeRequested, this,
            [this]()
            {
                handleEscape();
            });
        connect(content, &FeatureNavigatorContent::sectionCollapseChanged, this,
            [this]()
            {
                saveState();
            });

        // 工作区尺寸变化决定窄窗切换与浮层位置。
        if (workspaceRow != nullptr)
        {
            workspaceRow->installEventFilter(this);
        }
        retranslateRail();
        applyDisplay();
    }

    FeatureNavigator::~FeatureNavigator()
    {
        // 先撤掉应用级过滤，再释放挂在工作区行上的浮层（内容区若在浮层里随之释放）。
        setAppFilterInstalled(false);
        if (m_overlaySurface)
        {
            delete m_overlaySurface.data();
        }
    }

    void FeatureNavigator::buildRail()
    {
        // 图标栏：顶部展开按钮，中间各分组图标，底部术语图标；按钮 32px、图标 18px。
        QVBoxLayout* railLayout = new QVBoxLayout(m_railPage);
        railLayout->setContentsMargins(4, 6, 4, 6);
        railLayout->setSpacing(4);
        railLayout->setSizeConstraint(QLayout::SetNoConstraint);
        m_railToggleButton = new QToolButton(m_railPage);
        ApplyFlatButtonTheme(m_railToggleButton, FlatButtonTone::Neutral, FlatButtonAppearance::Flat);
        SetThemeButtonIcon(m_railToggleButton, QIcon(QStringLiteral(":/Icon/process_list.svg")));
        KswordTheme::ApplyStandardIconButtonMetrics(m_railToggleButton);
        m_railToggleButton->setAutoRaise(true);
        railLayout->addWidget(m_railToggleButton, 0, Qt::AlignHCenter);
        railLayout->addSpacing(6);
        connect(m_railToggleButton, &QToolButton::clicked, this,
            [this]()
            {
                toggleExpanded();
            });

        // addSectionButton 作用：新建一个分区图标按钮；选中态只表示“当前页在此分组”。
        const auto addSectionButton = [this, railLayout](const int sectionKey, const QString& iconPath)
        {
            QToolButton* button = new QToolButton(m_railPage);
            ApplyFlatButtonTheme(button, FlatButtonTone::Neutral, FlatButtonAppearance::Navigation);
            SetThemeButtonIcon(button, QIcon(iconPath));
            KswordTheme::ApplyStandardIconButtonMetrics(button);
            button->setCheckable(true);
            button->setAutoRaise(true);
            railLayout->addWidget(button, 0, Qt::AlignHCenter);
            connect(button, &QToolButton::clicked, this, [this, button, sectionKey]()
            {
                // 点击会翻转选中态；先还原为“是否含当前页”，再展开到该分组。
                button->setChecked(m_currentSections.contains(sectionKey));
                revealFromRail(sectionKey);
            });
            m_railSectionButtons.append(button);
            m_railSectionKeys.append(sectionKey);
        };
        for (int group = 0; group < static_cast<int>(FeatureGroup::Count); ++group)
        {
            addSectionButton(group, FeatureGroupIconPath(static_cast<FeatureGroup>(group)));
        }
        railLayout->addStretch(1);
        addSectionButton(FeatureNavigatorContent::kGlossarySectionKey, QStringLiteral(":/Icon/knowledge_book.svg"));
    }

    void FeatureNavigator::retranslateRail()
    {
        // 图标按钮必须有释义：展开按钮说明用途，分组按钮显示分组名。
        const QString toggleText = ks::i18n::sourceText(QStringLiteral("展开功能目录，按用途查找页面"));
        m_railToggleButton->setToolTip(toggleText);
        m_railToggleButton->setAccessibleName(toggleText);
        for (int index = 0; index < m_railSectionButtons.size(); ++index)
        {
            const int key = m_railSectionKeys[index];
            const QString title = key == FeatureNavigatorContent::kGlossarySectionKey
                ? ks::i18n::sourceText(QStringLiteral("术语"))
                : FeatureGroupTitle(static_cast<FeatureGroup>(key));
            m_railSectionButtons[index]->setToolTip(title);
            m_railSectionButtons[index]->setAccessibleName(title);
        }
    }

    void FeatureNavigator::setPageProvider(PageProvider provider)
    {
        m_pageProvider = std::move(provider);
        requestRefresh();
    }

    void FeatureNavigator::setPersistenceEnabled(const bool enabled)
    {
        m_persistenceEnabled = enabled;
    }

    bool FeatureNavigator::restoreSavedState(const bool firstRun)
    {
        // ---- 读取已保存状态；没有时：首次使用固定展开，老用户收起为图标栏 ----
        QSettings settings;
        const QString state = settings.value(stateSettingKey()).toString();
        // firstRunDefaults：没有侧栏设置且没有布局文件，即真正的首次使用。
        const bool firstRunDefaults = state.isEmpty() && firstRun;
        if (state.isEmpty())
        {
            m_hidden = false;
            m_pinned = firstRun;
            m_collapsed = !firstRun;
        }
        else
        {
            m_hidden = state == hiddenStateValue();
            m_pinned = settings.value(pinnedSettingKey(), state == expandedStateValue()).toBool();
            m_collapsed = state != expandedStateValue();
        }

        // ---- 宽度与分区折叠 ----
        m_panelWidth = std::clamp(settings.value(widthSettingKey(), kDefaultPanelWidth).toInt(),
            kMinimumPanelWidth, kMaximumPanelWidth);
        if (settings.contains(sectionsSettingKey()) && m_content)
        {
            m_content->setCollapsedSectionKeys(settings.value(sectionsSettingKey()).toStringList());
        }

        // ---- 新用户：首帧画出后若窗口放不下固定面板，改以浮层展开一次（固定偏好保留） ----
        m_firstRunRevealPending = firstRunDefaults;
        m_firstRunRevealRetries = 0;
        applyDisplay();
        emit shownChanged(!m_hidden);
        return firstRunDefaults;
    }

    // 首次展开（isFirstRunRevealPending / cancelFirstRunReveal / queueFirstRunReveal / performFirstRunReveal）
    // 的实现见 FeatureNavigatorFirstRun.cpp。

    void FeatureNavigator::saveState() const
    {
        // 救援实例只借用界面，不覆盖主实例的偏好。
        if (!m_persistenceEnabled)
        {
            return;
        }
        QSettings settings;
        QString state = railStateValue();
        if (m_hidden)
        {
            state = hiddenStateValue();
        }
        else if (m_pinned && !m_collapsed)
        {
            state = expandedStateValue();
        }
        settings.setValue(stateSettingKey(), state);
        settings.setValue(pinnedSettingKey(), m_pinned);
        settings.setValue(widthSettingKey(), m_panelWidth);
        if (m_content)
        {
            settings.setValue(sectionsSettingKey(), m_content->collapsedSectionKeys());
        }
    }

    bool FeatureNavigator::isNarrow() const
    {
        // 主窗口不窄于 kNarrowWindowWidth：沿用旧规则，总能固定展开。
        const QWidget* top = window();
        if (top == nullptr || top->width() >= kNarrowWindowWidth)
        {
            return false;
        }
        // 更窄的窗口：按工作区行实际宽度计算，放下面板与缝隙后页面仍不少于 kMinimumWorkspaceWidth 才固定展开。
        const int rowWidth = m_workspaceRow.isNull() ? top->width() : m_workspaceRow->width();
        return rowWidth - (m_panelWidth + kGap) < kMinimumWorkspaceWidth;
    }

    int FeatureNavigator::maximumPinnedPanelWidth() const
    {
        // 上限：不超过最大宽度与主窗口一半；窄于 kNarrowWindowWidth 时还要给页面留出 kMinimumWorkspaceWidth，
        // 否则拖到一半面板会被自动收起为图标栏。
        const QWidget* top = window();
        if (top == nullptr)
        {
            return kMaximumPanelWidth;
        }
        int upper = std::min(kMaximumPanelWidth, top->width() / 2);
        if (top->width() < kNarrowWindowWidth)
        {
            const int rowWidth = m_workspaceRow.isNull() ? top->width() : m_workspaceRow->width();
            upper = std::min(upper, rowWidth - kGap - kMinimumWorkspaceWidth);
        }
        return std::max(kMinimumPanelWidth, upper);
    }

    bool FeatureNavigator::isPinnedPanelShown() const
    {
        return !m_hidden && m_pinned && !m_collapsed && !isNarrow();
    }

    bool FeatureNavigator::isContentExpanded() const
    {
        return isPinnedPanelShown() || m_overlayOpen;
    }

    bool FeatureNavigator::isNavigatorShown() const
    {
        return !m_hidden;
    }

    void FeatureNavigator::setNavigatorShown(const bool shown)
    {
        // “窗口”菜单开关：隐藏整列时同时收起浮层；用户已自行决定呈现，不再自动首次展开。
        if (shown == !m_hidden)
        {
            return;
        }
        m_firstRunRevealPending = false;
        m_hidden = !shown;
        if (m_hidden)
        {
            closeOverlay(false);
        }
        applyDisplay();
        saveState();
        emit shownChanged(shown);
    }

    void FeatureNavigator::setAnchorWidget(QWidget* anchor)
    {
        m_anchor = anchor;
    }

    void FeatureNavigator::applyDisplay()
    {
        // ---- 本列宽度与当前页：隐藏 / 固定面板 / 图标栏 ----
        const bool pinnedPanel = isPinnedPanelShown();
        if (m_hidden)
        {
            hide();
        }
        else
        {
            const int columnWidth = (pinnedPanel ? m_panelWidth : kRailWidth) + kGap;
            if (minimumWidth() != columnWidth || maximumWidth() != columnWidth)
            {
                setFixedWidth(columnWidth);
            }
            m_dockedStack->setCurrentWidget(pinnedPanel ? m_panelPage : m_railPage);
            show();
        }

        // ---- 固定面板可用时浮层让位：先把内容区（连同焦点）移回布局，再收起浮层 ----
        if (pinnedPanel)
        {
            moveContentTo(m_panelPage, m_panelLayout);
            if (m_overlayOpen)
            {
                m_overlayOpen = false;
                setAppFilterInstalled(false);
                if (m_overlaySurface)
                {
                    m_overlaySurface->hide();
                }
            }
        }
        m_resizeGrip->setVisible(pinnedPanel);
        if (pinnedPanel)
        {
            m_resizeGrip->raise();
        }
        if (m_content)
        {
            m_content->setPresentation(m_overlayOpen, m_pinned);
        }
        repositionOverlay();
        notifyExpandedIfChanged();
    }

    void FeatureNavigator::moveContentTo(QWidget* host, QVBoxLayout* layout)
    {
        FeatureNavigatorContent* const content = m_content.data();
        if (content == nullptr || host == nullptr || layout == nullptr || content->parentWidget() == host)
        {
            return;
        }
        // 先从旧布局摘下再换父级，避免布局警告；换父级会隐藏控件，需重新显示并找回焦点。
        QWidget* focus = QApplication::focusWidget();
        const bool hadFocus = focus != nullptr && (focus == content || content->isAncestorOf(focus));
        const QPointer<QWidget> focusGuard(focus);
        if (QWidget* oldHost = content->parentWidget(); oldHost != nullptr && oldHost->layout() != nullptr)
        {
            oldHost->layout()->removeWidget(content);
        }
        content->setParent(host);
        layout->addWidget(content);
        content->show();
        if (hadFocus && focusGuard && focusGuard->isVisible())
        {
            focusGuard->setFocus(Qt::OtherFocusReason);
        }
    }

    void FeatureNavigator::openOverlay(const bool focusFilter)
    {
        // 固定面板已在布局里时不另开浮层，只按需聚焦筛选框。
        if (isPinnedPanelShown())
        {
            if (focusFilter && m_content)
            {
                m_content->focusFilter();
            }
            return;
        }
        if (!m_overlaySurface || !m_content || m_workspaceRow.isNull())
        {
            return;
        }

        // ---- 先读快照并构建目录（用户操作触发，同步完成），再显示浮层 ----
        if (!m_overlayOpen)
        {
            performRefresh(true);
            m_content->ensureBuilt();
            moveContentTo(m_overlaySurface.data(), m_overlayLayout);
            m_overlayOpen = true;
            m_content->setPresentation(true, m_pinned);
            repositionOverlay();
            m_overlaySurface->show();
            m_overlaySurface->raise();
            PrepareWidgetThemeBindingsForShow(m_overlaySurface.data());
            setAppFilterInstalled(true);
        }
        if (focusFilter)
        {
            m_content->focusFilter();
        }
        notifyExpandedIfChanged();
    }

    void FeatureNavigator::closeOverlay(const bool restoreFocus)
    {
        if (!m_overlayOpen)
        {
            return;
        }
        // 先撤过滤再隐藏；Esc/关闭按钮归还焦点，选中跳转或点击外部则不抢回焦点。
        m_overlayOpen = false;
        setAppFilterInstalled(false);
        const QWidget* focus = QApplication::focusWidget();
        const bool focusInside = focus != nullptr && m_overlaySurface && m_overlaySurface->isAncestorOf(focus);
        const bool canRestore = restoreFocus && m_returnFocus && m_returnFocus->isVisible() && m_returnFocus->isEnabled();
        if (focusInside && !canRestore && !m_workspaceRow.isNull())
        {
            // 焦点原在浮层里且无处可还：先停在工作区行上，避免隐藏后被 Qt 转到无关控件。
            m_workspaceRow->setFocus(Qt::OtherFocusReason);
        }
        if (m_overlaySurface)
        {
            m_overlaySurface->hide();
        }
        if (canRestore)
        {
            restoreReturnFocus();
        }
        else
        {
            m_returnFocus.clear();
        }
        if (m_content)
        {
            m_content->setPresentation(false, m_pinned);
        }
        notifyExpandedIfChanged();
    }

    void FeatureNavigator::repositionOverlay()
    {
        if (!m_overlaySurface || m_workspaceRow.isNull())
        {
            return;
        }
        // 浮层左边贴着本列（含缝隙）右侧；本列隐藏时贴工作区左边。高度与工作区一致。
        const QRect rowRect = m_workspaceRow->rect();
        const int left = (!m_hidden && isVisible()) ? geometry().x() + width() : 0;
        const int available = rowRect.width() - left - kOverlayRightReserve;
        const int overlayWidth = std::max(kMinimumPanelWidth, std::min(m_panelWidth, available));
        const QRect target(left, 0, overlayWidth, rowRect.height());
        if (m_overlaySurface->geometry() != target)
        {
            m_overlaySurface->setGeometry(target);
        }
        if (m_overlayOpen)
        {
            m_overlaySurface->raise();
        }
    }

    void FeatureNavigator::requestRefresh()
    {
        // 合并同一轮的多个触发；不可见时只记下，等显示或打开浮层时再读快照。
        m_refreshPending = true;
        if (m_refreshQueued || (!isVisible() && !m_overlayOpen))
        {
            return;
        }
        m_refreshQueued = true;
        QTimer::singleShot(0, this, [this]()
        {
            m_refreshQueued = false;
            if (m_refreshPending)
            {
                performRefresh(false);
            }
        });
    }

    void FeatureNavigator::performRefresh(const bool force)
    {
        if (!m_pageProvider)
        {
            return;
        }
        if (!force && !isVisible() && !m_overlayOpen)
        {
            m_refreshPending = true;
            return;
        }
        m_refreshPending = false;

        // ---- 读取快照（只读目录值，不创建页面），找出包含当前页的分组 ----
        m_records = m_pageProvider();
        QHash<QString, int> pageIndex;
        for (int index = 0; index < m_records.size(); ++index)
        {
            pageIndex.insert(FeatureCatalogPageKey(m_records[index].dockKey, m_records[index].pageId), index);
        }
        m_currentSections.clear();
        for (const FeatureEntry& entry : FeatureCatalogEntries())
        {
            if (entry.dockKey == nullptr || entry.dockKey[0] == '\0')
            {
                continue;
            }
            const auto found = pageIndex.constFind(FeatureCatalogPageKey(
                QString::fromLatin1(entry.dockKey), QString::fromLatin1(entry.pageId)));
            if (found != pageIndex.cend() && m_records[found.value()].current)
            {
                m_currentSections.insert(static_cast<int>(entry.group));
            }
        }

        // ---- 同步图标栏高亮与内容区状态 ----
        updateRailHighlight();
        if (m_content)
        {
            m_content->applyPageRecords(m_records);
        }
    }

    void FeatureNavigator::updateRailHighlight()
    {
        for (int index = 0; index < m_railSectionButtons.size(); ++index)
        {
            const bool current = m_currentSections.contains(m_railSectionKeys[index]);
            if (m_railSectionButtons[index]->isChecked() != current)
            {
                m_railSectionButtons[index]->setChecked(current);
            }
        }
    }

    void FeatureNavigator::toggleExpanded()
    {
        // 用户已手动展开或收起：不再自动首次展开。
        m_firstRunRevealPending = false;
        // 浮层开着：收起并归还焦点。
        if (m_overlayOpen)
        {
            closeOverlay(true);
            return;
        }
        // 固定面板开着：收起为图标栏（仍保持固定偏好，下次点开回到布局里）。
        if (isPinnedPanelShown())
        {
            m_collapsed = true;
            applyDisplay();
            saveState();
            return;
        }
        // 已固定且窗口够宽：在布局中展开。
        if (m_pinned && !m_hidden && !isNarrow())
        {
            m_collapsed = false;
            applyDisplay();
            saveState();
            return;
        }
        // 其余情况（未固定、窄窗、整列隐藏）：以浮层展开。
        rememberReturnFocus();
        openOverlay(true);
    }

    void FeatureNavigator::activateFromShortcut()
    {
        // Ctrl+K 不改变保存的偏好：可见的固定面板直接聚焦，否则以浮层打开（首次展开随之完成）。
        m_firstRunRevealPending = false;
        rememberReturnFocus();
        if (isPinnedPanelShown())
        {
            if (m_content && !m_content->isBuilt())
            {
                performRefresh(true);
                m_content->ensureBuilt();
            }
            if (m_content)
            {
                m_content->focusFilter();
            }
            return;
        }
        openOverlay(true);
    }

    void FeatureNavigator::revealFromRail(const int sectionKey)
    {
        if (!m_content)
        {
            return;
        }
        // 用户已从图标栏展开：首次展开随之完成。
        m_firstRunRevealPending = false;
        // 已固定且窗口够宽：在布局里展开；否则以浮层展开。两种情况都滚到该分组。
        if (m_pinned && !m_hidden && !isNarrow())
        {
            m_collapsed = false;
            applyDisplay();
            saveState();
            if (!m_content->isBuilt())
            {
                performRefresh(true);
            }
        }
        else if (!m_overlayOpen)
        {
            rememberReturnFocus();
            openOverlay(false);
        }
        m_content->revealSection(sectionKey);
    }

    void FeatureNavigator::handlePinToggled(const bool pinned)
    {
        // 固定：展开并占据布局宽度（窄窗时仍以浮层显示）；取消固定：收起为图标栏。用户已自行决定，不再自动首次展开。
        m_firstRunRevealPending = false;
        QWidget* focus = QApplication::focusWidget();
        const bool focusInContent = focus != nullptr && m_content && m_content->isAncestorOf(focus);
        m_pinned = pinned;
        m_collapsed = !pinned;
        applyDisplay();
        if (!pinned && focusInContent && !m_overlayOpen && m_railToggleButton->isVisible())
        {
            m_railToggleButton->setFocus(Qt::OtherFocusReason);
        }
        saveState();
    }

    void FeatureNavigator::handleEscape()
    {
        // 浮层：收起并归还焦点；固定面板：先清筛选，再归还焦点。
        if (m_overlayOpen)
        {
            closeOverlay(true);
            return;
        }
        if (m_content && !m_content->filterText().isEmpty())
        {
            m_content->clearFilter();
            return;
        }
        restoreReturnFocus();
    }

    bool FeatureNavigator::isInsideNavigator(const QWidget* widget) const
    {
        if (widget == nullptr)
        {
            return false;
        }
        if (widget == this || isAncestorOf(widget))
        {
            return true;
        }
        return m_overlaySurface && (widget == m_overlaySurface.data() || m_overlaySurface->isAncestorOf(widget));
    }

    void FeatureNavigator::rememberReturnFocus()
    {
        // 只记录侧栏以外的焦点；已在侧栏内时保留更早的记录。
        QWidget* focus = QApplication::focusWidget();
        if (focus != nullptr && !isInsideNavigator(focus))
        {
            m_returnFocus = focus;
        }
    }

    void FeatureNavigator::restoreReturnFocus()
    {
        QWidget* target = m_returnFocus.data();
        m_returnFocus.clear();
        if (target != nullptr && target->isVisible() && target->isEnabled())
        {
            target->setFocus(Qt::ShortcutFocusReason);
        }
    }

    void FeatureNavigator::notifyExpandedIfChanged()
    {
        const bool expanded = isContentExpanded();
        if (expanded != m_lastExpanded)
        {
            m_lastExpanded = expanded;
            emit expandedChanged(expanded);
        }
    }

    void FeatureNavigator::setAppFilterInstalled(const bool installed)
    {
        // 只在浮层打开期间监听全局点击与 Esc，平时零开销。
        if (installed == m_appFilterInstalled || qApp == nullptr)
        {
            return;
        }
        if (installed)
        {
            qApp->installEventFilter(this);
        }
        else
        {
            qApp->removeEventFilter(this);
        }
        m_appFilterInstalled = installed;
    }

    void FeatureNavigator::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event != nullptr && event->type() == QEvent::LanguageChange)
        {
            // 图标栏提示立即更新；页面路径随新语言重新读取。
            retranslateRail();
            requestRefresh();
        }
    }

    void FeatureNavigator::showEvent(QShowEvent* event)
    {
        QWidget::showEvent(event);
        if (m_refreshPending)
        {
            requestRefresh();
        }
    }

    void FeatureNavigator::resizeEvent(QResizeEvent* event)
    {
        QWidget::resizeEvent(event);
        m_resizeGrip->setGeometry(width() - kGap, 0, kGap, height());
    }

    bool FeatureNavigator::eventFilter(QObject* watched, QEvent* event)
    {
        if (event == nullptr)
        {
            return QWidget::eventFilter(watched, event);
        }
        const QEvent::Type type = event->type();

        // ---- 工作区尺寸变化：窄窗切换与浮层跟随 ----
        if (watched == m_workspaceRow.data() && type == QEvent::Resize)
        {
            applyDisplay();
            repositionOverlay();
            return false;
        }

        // ---- 固定面板首帧画出后再构建目录项，避免拖慢启动 ----
        if (watched == m_dockedSurface && type == QEvent::Paint)
        {
            // 新用户：首帧画出时几何已定，再检查窗口能否放下固定面板（不需要时立即返回）。
            queueFirstRunReveal(0);
            if (m_content && !m_content->isBuilt() && !m_buildQueued
                && m_dockedStack->currentWidget() == m_panelPage)
            {
                m_buildQueued = true;
                QTimer::singleShot(0, this, [this]()
                {
                    m_buildQueued = false;
                    if (m_content && !m_content->isBuilt() && isPinnedPanelShown())
                    {
                        performRefresh(true);
                        m_content->ensureBuilt();
                    }
                });
            }
            return false;
        }

        // ---- 调宽手柄：拖动改宽度，双击恢复默认（窄窗时不超过上限），松开后保存 ----
        if (watched == m_resizeGrip)
        {
            const auto* mouseEvent = static_cast<QMouseEvent*>(event);
            if (type == QEvent::MouseButtonDblClick && mouseEvent->button() == Qt::LeftButton)
            {
                m_dragging = false;
                m_panelWidth = std::min(kDefaultPanelWidth, maximumPinnedPanelWidth());
                applyDisplay();
                saveState();
                return true;
            }
            if (type == QEvent::MouseButtonPress && mouseEvent->button() == Qt::LeftButton)
            {
                m_dragging = true;
                m_dragStartX = qRound(mouseEvent->globalPosition().x());
                m_dragStartWidth = m_panelWidth;
                return true;
            }
            if (type == QEvent::MouseMove && m_dragging)
            {
                const int upper = maximumPinnedPanelWidth();
                const int delta = qRound(mouseEvent->globalPosition().x()) - m_dragStartX;
                const int nextWidth = std::clamp(m_dragStartWidth + delta, kMinimumPanelWidth, upper);
                if (nextWidth != m_panelWidth)
                {
                    m_panelWidth = nextWidth;
                    applyDisplay();
                }
                return true;
            }
            if (type == QEvent::MouseButtonRelease && m_dragging)
            {
                m_dragging = false;
                saveState();
                return true;
            }
        }

        // ---- 浮层打开期间：点击外部收起，浮层内 Esc 收起并归还焦点 ----
        if (m_overlayOpen && m_appFilterInstalled)
        {
            if (type == QEvent::MouseButtonPress)
            {
                const auto* target = qobject_cast<QWidget*>(watched);
                const bool onAnchor = target != nullptr && m_anchor
                    && (target == m_anchor.data() || m_anchor->isAncestorOf(target));
                // onPopup：点击落在弹出菜单（如筛选框右键菜单）上，不算点击浮层外部，
                // 否则选菜单项的那一下会先把浮层收起，菜单动作作用到已隐藏的控件上。
                const QWidget* targetWindow = target != nullptr ? target->window() : nullptr;
                const bool onPopup = targetWindow != nullptr && targetWindow->windowType() == Qt::Popup;
                if (target != nullptr && !isInsideNavigator(target) && !onAnchor && !onPopup)
                {
                    closeOverlay(false);
                }
            }
            else if (type == QEvent::KeyPress && static_cast<QKeyEvent*>(event)->key() == Qt::Key_Escape)
            {
                const auto* target = qobject_cast<QWidget*>(watched);
                if (target != nullptr && m_overlaySurface
                    && (target == m_overlaySurface.data() || m_overlaySurface->isAncestorOf(target)))
                {
                    closeOverlay(true);
                    return true;
                }
            }
        }
        return QWidget::eventFilter(watched, event);
    }
}
