#include "FeatureNavigatorContent.h"

// ============================================================
// FeatureNavigatorContentPresentation.cpp
// 作用：功能目录统一本体的表头控件创建与手动布局、resizeEvent、展开/收起过渡三函数（begin / frame / end）、
//      按呈现切换提示、轨道数据同步与输入、分组展开度与滚动目标。
// 坐标：见 FeatureNavigatorMetrics.h。图标列（开合、搜索、分组图标）x 永远不变，只有宿主宽度裁剪出窄栏或面板。
// ============================================================

#include "FeatureNavigatorEntryButton.h"
#include "FeatureNavigatorGroupRow.h"
#include "FeatureNavigatorMetrics.h"
#include "FeatureNavigatorMotion.h"
#include "FeatureNavigatorPageTree.h"
#include "FeatureNavigatorSurface.h"
#include "FeatureNavigatorTrack.h"
#include "FloatingScrollbars.h"
#include "FlatButtonTheme.h"
#include "PageControlStyle.h"
#include "ThemeAccentIcon.h"
#include "ThemeBinding.h"
#include "ThemeStatusRole.h"
#include "UiAnimationGate.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QApplication>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QMargins>
#include <QPointer>
#include <QResizeEvent>
#include <QScrollArea>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QToolButton>

#include <algorithm>
#include <cmath>

namespace ks::ui
{
    namespace
    {
        // roundToInt 作用：把 qreal 四舍五入成 int（/W3 下避免隐式窄化）。
        int roundToInt(const qreal value)
        {
            return static_cast<int>(std::lround(value));
        }

        // clearFilterQuietly 作用：不发 textChanged 地清空筛选框（程序化清空，不触发“输入即结束动画”）。
        // 入参 edit：筛选框；返回：原来有文字并已清空时为 true。
        bool clearFilterQuietly(QLineEdit* edit)
        {
            if (edit == nullptr || edit->text().isEmpty())
            {
                return false;
            }
            const QSignalBlocker blocker(edit);
            edit->clear();
            return true;
        }

        // filterFieldHeight 作用：筛选框高度：StyleSearchField 设的固定高度，未设置时取建议高度。
        int filterFieldHeight(const QLineEdit* edit)
        {
            if (edit == nullptr)
            {
                return navmetrics::kIconCellSize;
            }
            return edit->minimumHeight() > 0 ? edit->minimumHeight() : edit->sizeHint().height();
        }

        // configureHeaderIconButton 作用：表头纯图标按钮统一接入共享主题、单色主题图标与标准/紧凑尺寸。
        // 入参 button：目标按钮；appearance：共享外观；iconPath：qrc 图标路径；standard：true 为 32/18，false 为 28/16。
        void configureHeaderIconButton(QToolButton* button, const FlatButtonAppearance appearance,
            const QString& iconPath, const bool standard)
        {
            ApplyFlatButtonTheme(button, FlatButtonTone::Neutral, appearance);
            SetThemeButtonIcon(button, QIcon(iconPath));
            if (standard)
            {
                KswordTheme::ApplyStandardIconButtonMetrics(button);
            }
            else
            {
                KswordTheme::ApplyCompactIconButtonMetrics(button);
            }
            button->setAutoRaise(true);
        }
    }

    void FeatureNavigatorContent::createHeaderControls()
    {
        // ---- 第 1 行：开合按钮（图标列）｜标题｜固定按钮；按阅读顺序创建，Tab 顺序随之 ----
        m_toggleButton = new QToolButton(this);
        configureHeaderIconButton(m_toggleButton, FlatButtonAppearance::Flat, QStringLiteral(":/Icon/process_list.svg"), true);
        m_toggleButton->installEventFilter(this);
        connect(m_toggleButton, &QToolButton::clicked, this, [this]()
        {
            emit toggleRequested();
        });

        // 标题：DemiBold 主文字色，按色带校准可读性（透明模式三底同时校准）。
        m_titleLabel = new QLabel(this);
        m_titleLabel->setMinimumWidth(0);
        m_titleLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        const QPointer<QLabel> titleGuard(m_titleLabel);   // titleGuard：主题回调里判断标题是否仍存在。
        BindWidgetTheme(m_titleLabel, [titleGuard]()
        {
            if (!titleGuard)
            {
                return;
            }
            const QColor text = FeatureNavigatorReadableText(KswordTheme::TextPrimaryColor(),
                FeatureNavigatorOpaqueBandColor(titleGuard), titleGuard);
            const QString style = QStringLiteral("QLabel{background:transparent;color:%1;font-weight:600;}")
                .arg(text.name());
            if (titleGuard->styleSheet() != style)
            {
                titleGuard->setStyleSheet(style);
            }
        });
        m_titleLabel->hide();

        // 固定按钮：Navigation 外观（选中即固定），紧凑尺寸，面板专属。
        m_pinButton = new QToolButton(this);
        m_pinButton->setCheckable(true);
        configureHeaderIconButton(m_pinButton, FlatButtonAppearance::Navigation,
            QStringLiteral(":/Icon/titlebar_pin_line.svg"), false);
        m_pinButton->installEventFilter(this);
        m_pinButton->hide();
        connect(m_pinButton, &QToolButton::clicked, this, [this](const bool checked)
        {
            emit pinToggled(checked);
        });

        // ---- 第 2 行：搜索按钮（图标列）｜筛选框 ----
        m_searchButton = new QToolButton(this);
        configureHeaderIconButton(m_searchButton, FlatButtonAppearance::Flat, QStringLiteral(":/Icon/codeeditor_find.svg"), true);
        m_searchButton->installEventFilter(this);
        connect(m_searchButton, &QToolButton::clicked, this, [this]()
        {
            // 面板态只聚焦筛选框；窄栏态等同 Ctrl+K，由外层展开。提示由快捷键登记拥有，这里不设。
            if (isExpandedLayout())
            {
                focusFilter();
            }
            else
            {
                emit searchRequested();
            }
        });

        // 筛选框：共享搜索外观，占位提示先设好，避免被通用“搜索”覆盖；面板专属。
        m_filterEdit = new QLineEdit(this);
        m_filterEdit->setObjectName(QStringLiteral("ksFeatureNavigatorFilter"));
        m_filterEdit->setPlaceholderText(ks::i18n::sourceText(QStringLiteral("筛选功能、页面或术语")));
        StyleSearchField(m_filterEdit);
        m_filterEdit->installEventFilter(this);
        m_filterEdit->hide();
        connect(m_filterEdit, &QLineEdit::textChanged, this, [this]()
        {
            // 过渡中输入即结束动画（Ctrl+K 后立刻打字只是提前落定）；筛选变化立即重排、不播动画。
            if (m_motion)
            {
                m_motion->finishNow();
            }
            applyFilter();
        });

        // ---- 滚动区：唯一的纵向滚动区，透明无框，轨道尺寸由本体控制 ----
        m_scrollArea = new QScrollArea(this);
        m_scrollArea->setWidgetResizable(false);
        m_scrollArea->setFrameShape(QFrame::NoFrame);
        m_scrollArea->setFocusPolicy(Qt::NoFocus);
        m_scrollArea->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        m_scrollArea->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        m_scrollArea->setStyleSheet(QStringLiteral(
            "QScrollArea{background:transparent;border:0;}"
            "QWidget#qt_scrollarea_viewport{background:transparent;}"));
        m_scrollArea->viewport()->setAutoFillBackground(false);
        m_track = new FeatureNavigatorTrack(this);
        // 行控件分批创建（分组行在构造期，条目在 ensureBuilt，页面行在展开时），默认会落到窗口焦点链末尾；
        // 由轨道在行集合变化时按显示顺序接在筛选框之后。
        m_track->setFocusChainHead(m_filterEdit);
        m_scrollArea->setWidget(m_track);
        // setWidget 会把轨道设为自动铺底，这里还原为透明。
        m_track->setAutoFillBackground(false);
        // 悬浮滚动条不占视口宽度，窄栏态被宿主裁掉。
        InstallFloatingScrollbars(m_scrollArea);
        // 右缘 kColumnGap（6px）是固定面板调宽手柄的命中带，手柄盖在本体之上：
        // 滚动条向左避让这 6px，否则可见的滚动条线落在手柄下，拖动它会改面板宽度而不是滚动。
        SetFloatingScrollbarInsets(m_scrollArea, QMargins(0, 0, navmetrics::kColumnGap, 0));
        // 原生滚动条占宽时视口会随显隐变窄：监听视口尺寸，静止时按新宽度重排（ContentInput.cpp）。
        m_scrollArea->viewport()->installEventFilter(this);

        // ---- 空结果提示：轨道子控件，位置由轨道决定 ----
        m_emptyLabel = new QLabel(m_track);
        m_emptyLabel->setWordWrap(true);
        ApplyStatusRole(m_emptyLabel, StatusRole::Idle);
        m_emptyLabel->hide();
    }

    void FeatureNavigatorContent::resizeEvent(QResizeEvent* event)
    {
        // ---- 表头与滚动区按新尺寸手动排布；宽度变化时重算子项行高（术语按宽度换行）----
        QWidget::resizeEvent(event);
        layoutHeader();
        layoutScrollArea();
        if (m_heightsWidth != trackLayoutWidth())
        {
            refreshChildHeights();
            syncTrackSections();
        }
        relayoutTrack();
    }

    void FeatureNavigatorContent::setPresentation(const Presentation presentation, const bool pinned)
    {
        // ---- 固定按钮反映用户偏好：选中态、填充/线框图标与提示只在偏好变化时重设 ----
        const bool pinnedChanged = pinned != m_pinned;   // pinnedChanged：固定偏好是否变化。
        m_presentation = presentation;
        m_pinned = pinned;
        if (m_pinButton->isChecked() != pinned)
        {
            const QSignalBlocker blocker(m_pinButton);
            m_pinButton->setChecked(pinned);
        }
        if (pinnedChanged)
        {
            SetThemeButtonIcon(m_pinButton, QIcon(pinned
                ? QStringLiteral(":/Icon/titlebar_pin_fill.svg")
                : QStringLiteral(":/Icon/titlebar_pin_line.svg")));
            // 纯图标按钮：提示与无障碍名用同一段文字。
            const QString pinText = pinned
                ? ks::i18n::sourceText(QStringLiteral("取消固定，收起为左侧图标栏"))
                : ks::i18n::sourceText(QStringLiteral("固定在左侧，与页面并排显示"));   // pinText：固定按钮提示与无障碍名。
            m_pinButton->setToolTip(pinText);
            m_pinButton->setAccessibleName(pinText);
        }

        // ---- 开合按钮与分组行提示只在呈现变化时重设 ----
        if (!m_hintsApplied || m_hintsPresentation != presentation)
        {
            applyPresentationHints();
            m_hintsPresentation = presentation;
            m_hintsApplied = true;
        }
    }

    FeatureNavigatorContent::Presentation FeatureNavigatorContent::presentation() const
    {
        return m_presentation;
    }

    void FeatureNavigatorContent::beginBandTransition(const bool expanding, const int contentWidth, const int revealSectionKey)
    {
        // ---- 起点滚动值：中间若有重排，先保持原滚动值不动 ----
        const int startScroll = m_scrollArea->verticalScrollBar()->value();   // startScroll：开始时的滚动值。
        m_railScroll = startScroll;
        m_panelScroll = startScroll;
        const bool filterWasActive = isFilterActive();   // filterWasActive：开始前筛选是否生效（静止窄栏为假）。

        // ---- 过渡状态：宽度固定为 Wc，终点方向即排版方向 ----
        m_transitionActive = true;
        m_expandedLayout = expanding;
        m_transitionWidth = contentWidth > 0 ? contentWidth : width();
        m_revealSectionKey = revealSectionKey;
        if (m_transitionWidth > 0 && width() != m_transitionWidth)
        {
            resize(m_transitionWidth, height());
        }

        // ---- 按终态度量排好表头与轨道；面板专属控件显示（此时被宿主裁剪）----
        layoutHeader();
        layoutScrollArea();
        if (m_heightsWidth != trackLayoutWidth())
        {
            refreshChildHeights();
            syncTrackSections();
        }
        setPanelControlsVisible(true);

        // ---- 从窄栏点分组：清除筛选、该分区展开度直接设为 1（p=0 时不可见，随 u(p) 展开）----
        if (revealSectionKey >= 0)
        {
            ensureBuilt();
            const bool cleared = clearFilterQuietly(m_filterEdit);   // cleared：是否清掉了筛选文字。
            const int index = sectionIndexForKey(revealSectionKey);
            if (index >= 0 && m_sections[index].collapsed)
            {
                setSectionCollapsed(index, false, true);
            }
            else if (cleared)
            {
                applyFilter();
            }
            if (m_motion && index >= 0)
            {
                m_motion->setGroup(revealSectionKey, 1.0);
            }
        }
        else if (filterWasActive != isFilterActive())
        {
            // ---- 从静止窄栏展开且保留了上次的筛选文字：筛选从首帧起重新生效，再按筛选结果计算滚动终点 ----
            applyFilter();
        }

        // ---- 两端滚动：展开 rail = 起点、panel = 终态目标；收起 panel = 起点、rail = 0 ----
        if (expanding)
        {
            m_railScroll = startScroll;
            m_panelScroll = computeScrollTarget(true, revealSectionKey);
        }
        else
        {
            m_panelScroll = startScroll;
            m_railScroll = 0;
        }

        // ---- 按引擎当前色带值应用一帧：p=0 时外观与窄栏一致 ----
        applyBandFrame(currentBand());
    }

    void FeatureNavigatorContent::retargetBandTransition(const bool expanding)
    {
        // 同类型中途反向：只改终点方向；滚动两端对 p 对称，无需重算。
        if (!m_transitionActive)
        {
            return;
        }
        m_expandedLayout = expanding;
    }

    void FeatureNavigatorContent::applyMotionFrame()
    {
        // 每帧（含只有分组动画的帧）按引擎通道重排；重入保护在 applyBandFrame 内。
        applyBandFrame(currentBand());
    }

    void FeatureNavigatorContent::endBandTransition(const bool expanded)
    {
        // ---- 终态滚动：过渡中结束取对应端；收起总是归 0；无过渡的展开落定不改滚动值 ----
        int scroll = -1;   // scroll：落定后的滚动值，-1 表示不改。
        if (m_transitionActive)
        {
            scroll = expanded ? m_panelScroll : m_railScroll;
        }
        if (!expanded)
        {
            scroll = 0;
        }

        // ---- 清除过渡标记，之后 currentBand 按终态取 0 或 1 ----
        const bool filterWasActive = isFilterActive();   // filterWasActive：落定前筛选是否生效。
        m_expandedLayout = expanded;
        m_transitionActive = false;
        m_revealSectionKey = -1;

        // ---- 落定为窄栏：焦点交给开合按钮 ----
        if (!expanded)
        {
            releaseFocusForRail();
        }

        // ---- 筛选是否生效随落定状态变化：窄栏列出全部分组图标、筛选文字保留；瞬时展开时筛选恢复生效 ----
        if (filterWasActive != isFilterActive())
        {
            applyFilter();
        }

        // ---- 最后一帧与滚动值；面板专属控件按终态显隐（窄栏隐藏，Tab 焦点不进被裁剪区域）----
        applyBandFrame(expanded ? 1.0 : 0.0);
        if (scroll >= 0)
        {
            QScrollBar* bar = m_scrollArea->verticalScrollBar();
            if (bar->value() != scroll)
            {
                bar->setValue(scroll);
            }
        }
        setPanelControlsVisible(expanded);
    }

    bool FeatureNavigatorContent::isBandTransitionActive() const
    {
        return m_transitionActive;
    }

    bool FeatureNavigatorContent::isExpandedLayout() const
    {
        return m_expandedLayout;
    }

    void FeatureNavigatorContent::setContentWidth(const int contentWidth)
    {
        // 不经宿主的直接设定入口：宽度变化时 resizeEvent 负责重排表头与轨道。
        if (contentWidth > 0 && contentWidth != width())
        {
            resize(contentWidth, height());
        }
    }

    int FeatureNavigatorContent::contentWidth() const
    {
        return width();
    }

    void FeatureNavigatorContent::layoutHeader()
    {
        const int layoutWidth = width();   // layoutWidth：本体布局宽度 Wc。

        // ---- 图标列：开合 (7, 6)、搜索 (7, 42)，两种状态位置相同 ----
        if (m_toggleButton != nullptr)
        {
            m_toggleButton->move(navmetrics::kIconCellLeft, navmetrics::kHeaderTop);
        }
        if (m_searchButton != nullptr)
        {
            m_searchButton->move(navmetrics::kIconCellLeft, navmetrics::kSearchRowTop);
        }

        // ---- 第 1 行：标题 (48, 6, Wc − 90, 32)｜固定按钮 (Wc − 38, 8) ----
        if (m_titleLabel != nullptr)
        {
            m_titleLabel->setGeometry(navmetrics::kTitleX, navmetrics::kHeaderTop,
                std::max(0, layoutWidth - navmetrics::kTitleX - navmetrics::kTitleRightReserve),
                navmetrics::kHeaderRowHeight);
        }
        if (m_pinButton != nullptr)
        {
            m_pinButton->move(layoutWidth - navmetrics::kPinButtonRightInset, navmetrics::kPinButtonTop);
        }

        // ---- 第 2 行：筛选框 x = 44，宽 Wc − 54，在 42 起的行内纵向居中 ----
        if (m_filterEdit != nullptr)
        {
            const int filterHeight = filterFieldHeight(m_filterEdit);                    // filterHeight：筛选框高。
            const int rowHeight = std::max(navmetrics::kIconCellSize, filterHeight);     // rowHeight：第 2 行高。
            const int top = navmetrics::kSearchRowTop + (rowHeight - filterHeight) / 2;  // top：筛选框顶边。
            m_filterEdit->setGeometry(navmetrics::kFilterLeft, top,
                std::max(0, layoutWidth - navmetrics::kFilterLeft - navmetrics::kContentRightMargin), filterHeight);
        }
    }

    int FeatureNavigatorContent::scrollAreaTop() const
    {
        // scrollTop = 42 + max(32, 筛选框高) + 8；默认字号为 82。
        return navmetrics::kSearchRowTop
            + std::max(navmetrics::kIconCellSize, filterFieldHeight(m_filterEdit))
            + navmetrics::kScrollTopGap;
    }

    void FeatureNavigatorContent::layoutScrollArea()
    {
        // 滚动区 (0, scrollTop, Wc, H − scrollTop − 6)。
        if (m_scrollArea == nullptr)
        {
            return;
        }
        const int top = scrollAreaTop();
        const QRect target(0, top, std::max(0, width()), std::max(0, height() - top - navmetrics::kBottomMargin));
        if (m_scrollArea->geometry() != target)
        {
            m_scrollArea->setGeometry(target);
        }
    }

    void FeatureNavigatorContent::setPanelControlsVisible(const bool visible)
    {
        if (m_titleLabel == nullptr || m_pinButton == nullptr || m_filterEdit == nullptr)
        {
            return;
        }
        // 状态未变且控件显隐一致时直接返回。
        if (visible == m_panelControlsVisible && m_filterEdit->isHidden() != visible)
        {
            return;
        }

        // ---- 隐藏前：焦点若在标题、固定按钮或筛选框上，交给窄栏里仍可见的开合按钮 ----
        if (!visible)
        {
            QWidget* focus = QApplication::focusWidget();   // focus：当前焦点控件。
            const bool focusInPanel = focus != nullptr && (focus == m_titleLabel || focus == m_pinButton
                || focus == m_filterEdit || m_filterEdit->isAncestorOf(focus));
            if (focusInPanel && m_toggleButton != nullptr)
            {
                m_toggleButton->setFocus(Qt::OtherFocusReason);
            }
        }

        // ---- 显隐面板专属控件 ----
        m_titleLabel->setVisible(visible);
        m_pinButton->setVisible(visible);
        m_filterEdit->setVisible(visible);
        m_panelControlsVisible = visible;
    }

    void FeatureNavigatorContent::applyPresentationHints()
    {
        // ---- 开合按钮：三种呈现三种说法，提示与无障碍名一致 ----
        QString toggleText;   // toggleText：开合按钮提示与无障碍名。
        switch (m_presentation)
        {
        case Presentation::Pinned:
            toggleText = ks::i18n::sourceText(QStringLiteral("收起为左侧图标栏"));
            break;
        case Presentation::Overlay:
            toggleText = ks::i18n::sourceText(QStringLiteral("关闭功能目录（Esc）"));
            break;
        case Presentation::Rail:
        default:
            toggleText = ks::i18n::sourceText(QStringLiteral("展开功能目录，按用途查找页面"));
            break;
        }
        if (m_toggleButton != nullptr)
        {
            m_toggleButton->setToolTip(toggleText);
            m_toggleButton->setAccessibleName(toggleText);
        }

        // ---- 分组行：窄栏提示分组名，面板提示“展开或收起此分组”（全部页面为专用文字）----
        const bool rail = m_presentation == Presentation::Rail;   // rail：是否窄栏呈现。
        for (const Section& section : m_sections)
        {
            if (section.header != nullptr)
            {
                section.header->setRailPresentation(rail);
            }
        }
    }

    qreal FeatureNavigatorContent::currentBand() const
    {
        // 过渡中读引擎色带值；静止时按排版方向取 0 或 1（抽屉期间本体已落定为 1）。
        if (m_transitionActive && m_motion)
        {
            return std::clamp(m_motion->band(), 0.0, 1.0);
        }
        return m_expandedLayout ? 1.0 : 0.0;
    }

    int FeatureNavigatorContent::trackLayoutWidth() const
    {
        // 悬浮滚动条不占视口宽度：轨道宽 = 滚动区宽 = Wc；原生滚动条占宽时取视口宽。
        if (m_scrollArea == nullptr)
        {
            return std::max(0, width());
        }
        int layoutWidth = m_scrollArea->width();   // layoutWidth：轨道布局宽度。
        if (!HasFloatingScrollbars(m_scrollArea))
        {
            const int viewportWidth = m_scrollArea->viewport()->width();
            if (viewportWidth > 0 && viewportWidth < layoutWidth)
            {
                layoutWidth = viewportWidth;
            }
        }
        return std::max(0, layoutWidth);
    }

    int FeatureNavigatorContent::trackViewportHeight() const
    {
        // 无框、无横向滚动条：视口高 = 滚动区高（隐藏期间视口几何可能尚未同步，取滚动区自身高度）。
        return m_scrollArea != nullptr ? std::max(0, m_scrollArea->height()) : 0;
    }

    FeatureNavigatorTrackFrame FeatureNavigatorContent::trackFrame(const qreal band, const int minimumHeight) const
    {
        // 轨道输入：色带进度、宽度、视口高、最小高度、筛选状态与展开度回调。
        FeatureNavigatorTrackFrame frame;
        frame.band = band;
        frame.width = trackLayoutWidth();
        frame.viewportHeight = trackViewportHeight();
        frame.minimumHeight = std::max(0, minimumHeight);
        frame.filtering = isFilterActive();
        frame.openness = [this](const int key)
        {
            return sectionOpenness(key);
        };
        return frame;
    }

    void FeatureNavigatorContent::applyBandFrame(const qreal band)
    {
        // 重入保护：轨道改尺寸可能同步触发视口 Resize（原生滚动条显隐），嵌套重排会用旧结果覆盖新几何。
        if (m_applyingFrame || m_track == nullptr || m_scrollArea == nullptr)
        {
            return;
        }
        m_applyingFrame = true;

        // ---- 静止：只重排，不改滚动值 ----
        if (!m_transitionActive)
        {
            m_track->relayout(trackFrame(band, 0));
            m_applyingFrame = false;
            return;
        }

        // ---- 过渡：s(p) = lerp(rail, panel, u(p))；先设轨道高度 max(流式高, s + Hv)，再设滚动值 ----
        const qreal reveal = navmetrics::ChildReveal(band);   // reveal：u(p)。
        const int scroll = std::max(0, roundToInt(navmetrics::Lerp(
            static_cast<qreal>(m_railScroll), static_cast<qreal>(m_panelScroll), reveal)));   // scroll：本帧滚动值。
        m_track->relayout(trackFrame(band, scroll + trackViewportHeight()));
        QScrollBar* bar = m_scrollArea->verticalScrollBar();
        if (bar->value() != scroll)
        {
            bar->setValue(scroll);
        }
        m_applyingFrame = false;
    }

    void FeatureNavigatorContent::syncTrackSections()
    {
        if (m_track == nullptr)
        {
            return;
        }
        const bool filtering = isFilterActive();           // filtering：筛选是否生效（静止窄栏不生效）。
        const int rowWidth = navmetrics::ChildRowWidth(m_heightsWidth > 0 ? m_heightsWidth : trackLayoutWidth());
        int totalVisible = 0;                              // totalVisible：全部分区的逻辑可见子项数。
        QVector<FeatureNavigatorTrackSection> sections;    // sections：交给轨道的分区数据。
        sections.reserve(m_sections.size());

        for (const Section& section : m_sections)
        {
            // ---- 分区显隐：全部页面总在；筛选时只留有命中的分区；平时术语总在，分组看可用数 ----
            FeatureNavigatorTrackSection trackSection;
            trackSection.key = section.key;
            trackSection.header = section.header;
            trackSection.headerHeight = section.header != nullptr ? section.header->rowHeight() : 0;
            trackSection.reference = section.key == kGlossarySectionKey || section.key == kAllPagesSectionKey;
            // 折叠的“全部页面”筛选时不给子项，折角保持折叠，与空结果提示“或展开‘全部页面’”一致。
            trackSection.openWhenFiltering = section.key != kAllPagesSectionKey || !section.collapsed;
            trackSection.containsCurrent = section.containsCurrent;
            // railVisible：不筛选时（窄栏同此）分区是否显示。
            const bool railVisible = section.key == kAllPagesSectionKey || section.key == kGlossarySectionKey
                || !m_hasRecords || section.availableCount > 0;
            if (section.key == kAllPagesSectionKey)
            {
                trackSection.visible = true;
            }
            else if (filtering)
            {
                // 无命中但窄栏会显示的分区仍交给轨道并标记 filteredOut：静止展开时隐藏，
                // 色带过渡中淡出/淡入，保留的筛选文字在展开首帧/收起末帧生效切换时图标不会瞬间消失或跳位。
                const bool hasHits = section.visibleCount > 0;   // hasHits：本分区是否有命中。
                trackSection.visible = hasHits || railVisible;
                trackSection.filteredOut = !hasHits && railVisible;
            }
            else
            {
                trackSection.visible = railVisible;
            }
            totalVisible += section.visibleCount;

            // ---- 子项：全部页面来自树（折叠且筛选时不参与）；其余来自条目表 ----
            if (section.key == kAllPagesSectionKey)
            {
                if (m_pageTree && !(filtering && section.collapsed))
                {
                    trackSection.children = m_pageTree->buildTrackChildren();
                }
            }
            else
            {
                trackSection.children.reserve(section.entryIndices.size());
                for (const int entryIndex : section.entryIndices)
                {
                    const EntryItem& item = m_entries[entryIndex];
                    FeatureNavigatorTrackChild child;
                    child.row = item.button.data();
                    child.height = item.button ? item.button->rowHeight(rowWidth) : 0;
                    child.visible = item.visible;
                    child.current = item.current;
                    trackSection.children.append(child);
                }
            }
            sections.append(trackSection);
        }

        // ---- 交给轨道；空结果提示只在筛选且没有任何命中时显示 ----
        m_track->setSections(std::move(sections));
        m_track->setEmptyLabel(m_emptyLabel, filtering && totalVisible == 0);
    }

    void FeatureNavigatorContent::refreshChildHeights()
    {
        // 记录当前布局宽度，并按子项行宽预热条目/术语的高度缓存（术语按宽度换行）。
        m_heightsWidth = trackLayoutWidth();
        const int rowWidth = navmetrics::ChildRowWidth(m_heightsWidth);
        for (const EntryItem& item : m_entries)
        {
            if (item.button)
            {
                item.button->rowHeight(rowWidth);
            }
        }
    }

    qreal FeatureNavigatorContent::sectionOpenness(const int key) const
    {
        // ---- 回退值：逻辑状态（分区 collapsed ? 0 : 1；Dock 节点取树的展开状态）----
        qreal fallback = 1.0;   // fallback：引擎没有该通道时使用的展开度。
        if (key >= navmetrics::kDockNodeChannelBase)
        {
            const int dockIndex = key - navmetrics::kDockNodeChannelBase;
            fallback = m_pageTree && m_pageTree->isDockExpanded(dockIndex) ? 1.0 : 0.0;
        }
        else
        {
            const int index = sectionIndexForKey(key);
            const bool collapsed = index >= 0 && m_sections[index].collapsed;   // collapsed：分区逻辑上是否折叠。
            // 筛选生效时参与筛选的分区视为展开；折叠的“全部页面”不参与筛选，仍按逻辑状态。
            if (isFilterActive() && !(key == kAllPagesSectionKey && collapsed))
            {
                return 1.0;
            }
            fallback = collapsed ? 0.0 : 1.0;
        }
        return m_motion ? m_motion->group(key, fallback) : fallback;
    }

    bool FeatureNavigatorContent::canAnimateGroups() const
    {
        // 面板态静止（色带为 1）、本体可见、未筛选，且系统与应用都允许界面动画。
        return m_motion && !isFiltering() && currentBand() >= 1.0 && isVisible() && ShouldAnimateUiTransitions();
    }

    void FeatureNavigatorContent::relayoutTrack()
    {
        // 数据、筛选、宽度变化后按当前色带值重排；过渡中同时维持本帧滚动值。
        applyBandFrame(currentBand());
    }

    int FeatureNavigatorContent::computeScrollTarget(const bool expanding, const int revealSectionKey) const
    {
        // 收起总归 0。
        if (!expanding || m_track == nullptr)
        {
            return 0;
        }

        // ---- 终态输入：p = 1，展开度取逻辑终点（动画中的分组按目标状态计算）----
        FeatureNavigatorTrackFrame endFrame = trackFrame(1.0, 0);
        endFrame.openness = [this](const int key) -> qreal
        {
            if (key >= navmetrics::kDockNodeChannelBase)
            {
                const int dockIndex = key - navmetrics::kDockNodeChannelBase;
                return m_pageTree && m_pageTree->isDockExpanded(dockIndex) ? 1.0 : 0.0;
            }
            const int index = sectionIndexForKey(key);
            return index >= 0 && m_sections[index].collapsed ? 0.0 : 1.0;
        };
        const int viewportHeight = endFrame.viewportHeight;                                // viewportHeight：Hv。
        const int maximum = std::max(0, m_track->flowHeight(endFrame) - viewportHeight);   // maximum：终态最大滚动值。

        // ---- 从窄栏点分组：该组滑到顶部 clamp(rowTop − 4, 0, 最大) ----
        if (revealSectionKey >= 0)
        {
            const int index = sectionIndexForKey(revealSectionKey);
            const QWidget* header = index >= 0 ? m_sections[index].header : nullptr;
            const int top = m_track->rowTopAtEnd(header, endFrame);
            return top >= 0 ? std::clamp(top - navmetrics::kRevealScrollMargin, 0, maximum) : 0;
        }

        // ---- 其它入口：当前条目在终态视口外时 clamp(top − Hv/3, 0, 最大)，否则 0 ----
        const QWidget* current = m_track->currentRow();
        if (current == nullptr)
        {
            return 0;
        }
        const int top = m_track->rowTopAtEnd(current, endFrame);
        if (top < 0)
        {
            return 0;
        }
        int rowHeight = current->height();   // rowHeight：当前条目在终态宽度下的行高。
        if (const auto* entry = dynamic_cast<const FeatureNavigatorEntryButton*>(current))
        {
            rowHeight = entry->rowHeight(navmetrics::ChildRowWidth(endFrame.width));
        }
        if (top + rowHeight <= viewportHeight)
        {
            return 0;
        }
        return std::clamp(top - viewportHeight / navmetrics::kCurrentEntryViewportDivisor, 0, maximum);
    }
}
