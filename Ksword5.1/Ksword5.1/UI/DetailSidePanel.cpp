#include "DetailSidePanel.h"

// ============================================================
// DetailSidePanel.cpp
// 作用：右侧外伸详情面板与收起把手的实现。
// - 滑出 / 滑回：窗口左缘固定在主窗口右缘外侧，宽度从 0 到 kPanelWidth，
//   内容层保持 kPanelWidth 宽并放在 x = 宽度 − kPanelWidth，看起来是从主窗口边缘里抽出来；
// - 外形：只圆右侧两角（窗口区域），左缘方角贴住主窗口直边；底色与边框在绘制时读取当前主题；
// - 镜像：卡片镜像由 DetailCardPane 自行同步；普通镜像只在面板可见时随来源更新，显示前补一次；
// - 标题：“详情 · 页面名”，页面名是宿主给出的中文原文，显示时按当前语言翻译；
// - 快捷操作：标题行与正文之间的按钮行（DetailQuickActionStrip），动作由宿主交给它；
// - 把手：独立的细窗口（DetailSideGrabTab.h/.cpp），不接受焦点，点击后由宿主展开面板。
// ============================================================

#include "CodeEditorWidget.h"
#include "DetailCardPane.h"
#include "DetailQuickActionStrip.h"
#include "DetailSideGrabTab.h"
#include "FeatureNavigatorMotion.h"
#include "FlatButtonTheme.h"
#include "MainSurfaceStyle.h"
#include "ShortcutRegistry.h"
#include "StructuredFieldView.h"
#include "ThemeAccentIcon.h"
#include "ThemeBinding.h"
#include "UiAnimationGate.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QByteArray>
#include <QCloseEvent>
#include <QColor>
#include <QEvent>
#include <QFont>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QPainter>
#include <QPainterPath>
#include <QPaintEvent>
#include <QPen>
#include <QRegion>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>
#include <utility>

// Windows.h 放在 Qt 头之后：只用于拦截系统关闭消息与同步截屏屏蔽（工程与本地夹具都定义了 NOMINMAX）。
#include <Windows.h>

namespace
{
    constexpr int kSlideOutMs = 220;        // kSlideOutMs：滑出满程时长（毫秒）。
    constexpr int kSlideInMs = 180;         // kSlideInMs：滑回满程时长（毫秒）。
    constexpr int kContentMargin = 6;       // kContentMargin：面板正文四边留白（只由内容层一层负责）。
    constexpr int kHeaderSpacing = 2;       // kHeaderSpacing：标题行里两个图标按钮之间的间距。
    constexpr DWORD kAffinityNone = 0x00000000;    // kAffinityNone：WDA_NONE，允许截屏。
    constexpr DWORD kAffinityMonitor = 0x00000001; // kAffinityMonitor：WDA_MONITOR，截图中显示为黑块（旧系统可用）。

    // MirrorCaptureAffinity 作用：把主窗口的截屏屏蔽状态（窗口显示亲和性）同步到面板或把手窗口。
    // SetWindowDisplayAffinity 只作用于单个顶层窗口，面板与把手是独立顶层窗口，需要各自设置，
    // 否则主窗口从截图 / 共享屏幕中消失时，右侧面板里的进程详情仍会被录下。
    // 入参 window：面板或把手；mainWindow：主窗口。两者都已创建原生窗口时才处理，不会新建句柄；值相同时不写。
    void MirrorCaptureAffinity(QWidget* window, QWidget* mainWindow)
    {
        if (window == nullptr || mainWindow == nullptr
            || !window->testAttribute(Qt::WA_WState_Created) || !mainWindow->testAttribute(Qt::WA_WState_Created))
        {
            return;
        }
        const HWND ownerHandle = reinterpret_cast<HWND>(mainWindow->winId()); // ownerHandle：主窗口原生句柄（已创建）。
        const HWND handle = reinterpret_cast<HWND>(window->winId());          // handle：面板或把手原生句柄（已创建）。
        // 离屏平台（测试）给出的不是原生句柄：IsWindow 不认时直接跳过。
        if (ownerHandle == nullptr || handle == nullptr || ::IsWindow(ownerHandle) == FALSE || ::IsWindow(handle) == FALSE)
        {
            return;
        }
        DWORD ownerAffinity = kAffinityNone; // ownerAffinity：主窗口当前的显示亲和性。
        if (::GetWindowDisplayAffinity(ownerHandle, &ownerAffinity) == FALSE)
        {
            return;
        }
        DWORD currentAffinity = kAffinityNone; // currentAffinity：本窗口当前的显示亲和性。
        if (::GetWindowDisplayAffinity(handle, &currentAffinity) != FALSE && currentAffinity == ownerAffinity)
        {
            return;
        }
        // 与主窗口取相同值；系统不接受该值时退回“截图显示黑块”，仍不暴露面板内容。
        if (::SetWindowDisplayAffinity(handle, ownerAffinity) == FALSE && ownerAffinity != kAffinityNone)
        {
            ::SetWindowDisplayAffinity(handle, kAffinityMonitor);
        }
    }

    // OpaqueContentColor 作用：读取主工作区数据面色并强制不透明（独立顶层窗口不能露出桌面）。
    // 返回：当前主题下的底色；每次绘制时调用，不缓存。
    QColor OpaqueContentColor()
    {
        QColor color = ks::ui::MainWindowSurfaceColors().content; // color：数据面色。
        color.setAlpha(255);
        return color;
    }

    // ConfigureHeaderButton 作用：标题行纯图标按钮统一接入共享主题、单色主题图标与紧凑尺寸（28/16）。
    // 入参 button：目标按钮；iconPath：qrc 图标路径。
    void ConfigureHeaderButton(QToolButton* button, const QString& iconPath)
    {
        ks::ui::ApplyFlatButtonTheme(button, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Flat);
        ks::ui::SetThemeButtonIcon(button, QIcon(iconPath));
        KswordTheme::ApplyCompactIconButtonMetrics(button);
        button->setAutoRaise(true);
    }
}

namespace ks::ui
{
    DetailSidePanel::DetailSidePanel(QWidget* mainWindow)
        : QWidget(mainWindow, Qt::Tool | Qt::FramelessWindowHint | Qt::NoDropShadowWindowHint)
    {
        // ---- 窗口属性：不激活显示、整窗自绘不透明底色、子控件使用主工作区固定表面层级 ----
        setObjectName(QStringLiteral("ks_detail_side_panel"));
        setAttribute(Qt::WA_ShowWithoutActivating, true);
        setAttribute(Qt::WA_OpaquePaintEvent, true);
        setProperty("ksword_main_surface_hierarchy", true);

        // ---- 内容层与把手窗口 ----
        buildContent();
        m_tab = new DetailSideGrabTab(mainWindow, [this]()
        {
            if (m_expand)
            {
                const std::function<void()> expandCallback = m_expand; // expandCallback：回调副本，回调里替换不影响本次调用。
                expandCallback();
            }
        });
        m_tab->hide();

        // ---- 滑动动画：色带通道 0 = 完全滑回，1 = 完全滑出；静止即停表 ----
        m_motion = new FeatureNavigatorMotion(this);
        m_motion->setFrameCallback([this]()
        {
            applySlideFrame();
        });
        m_motion->setBandFinishedCallback([this]()
        {
            finishSlide();
        });
        m_motion->setBand(0.0);
        retranslate();
    }

    DetailSidePanel::~DetailSidePanel()
    {
        // 先清回调并停止动画，析构期间不回调宿主；把手是主窗口的子窗口，需要单独删除。
        m_collapse = nullptr;
        m_close = nullptr;
        m_expand = nullptr;
        if (m_motion != nullptr)
        {
            m_motion->setFrameCallback({});
            m_motion->setBandFinishedCallback({});
            m_motion->setBand(0.0);
        }
        QObject::disconnect(m_sourceConnection);
        QObject::disconnect(m_actionRefreshConnection);
        if (!m_tab.isNull())
        {
            delete m_tab.data();
        }
    }

    QRect DetailSidePanel::panelRectFor(const QRect& hostGeometry)
    {
        // 紧贴主窗口右缘外侧；上下各让开圆角，只接触主窗口右缘的直线段。
        return QRect(
            hostGeometry.right() + 1,
            hostGeometry.top() + kVerticalInset,
            kPanelWidth,
            std::max(1, hostGeometry.height() - 2 * kVerticalInset));
    }

    void DetailSidePanel::setCollapseCallback(std::function<void()> callback)
    {
        m_collapse = std::move(callback);
    }

    void DetailSidePanel::setCloseCallback(std::function<void()> callback)
    {
        m_close = std::move(callback);
    }

    void DetailSidePanel::setExpandCallback(std::function<void()> callback)
    {
        m_expand = std::move(callback);
    }

    void DetailSidePanel::buildContent()
    {
        // ---- 内容层：固定 kPanelWidth 宽，几何由 applySlideFrame 设置 ----
        m_content = new QWidget(this);
        m_content->setObjectName(QStringLiteral("ks_detail_side_content"));
        auto* const contentLayout = new QVBoxLayout(m_content); // contentLayout：标题行在上、正文在下。
        contentLayout->setContentsMargins(kContentMargin, kContentMargin, kContentMargin, kContentMargin);
        contentLayout->setSpacing(kContentMargin);

        // ---- 标题行：标题 | 伸缩 | 收起 | 关闭 ----
        auto* const headerLayout = new QHBoxLayout(); // headerLayout：标题行布局。
        headerLayout->setContentsMargins(kContentMargin, 0, 0, 0);
        headerLayout->setSpacing(kHeaderSpacing);
        m_title = new QLabel(m_content);
        QFont titleFont = m_title->font(); // titleFont：标题字体，只加重字重，字号沿用应用字体。
        titleFont.setWeight(QFont::DemiBold);
        m_title->setFont(titleFont);
        headerLayout->addWidget(m_title, 1, Qt::AlignVCenter);
        m_collapseButton = new QToolButton(m_content);
        ConfigureHeaderButton(m_collapseButton, QStringLiteral(":/Icon/detail_side_collapse.svg"));
        headerLayout->addWidget(m_collapseButton, 0, Qt::AlignVCenter);
        m_closeButton = new QToolButton(m_content);
        ConfigureHeaderButton(m_closeButton, QStringLiteral(":/Icon/detail_side_close.svg"));
        headerLayout->addWidget(m_closeButton, 0, Qt::AlignVCenter);
        contentLayout->addLayout(headerLayout);

        // ---- 快捷操作按钮行：标题行与正文之间；页面没有登记动作时只有“更多操作”（表格有右键菜单且选中一行时显示），
        //      没有可显示的按钮时整排隐藏、不占高度 ----
        // 焦点顺序：标题行按钮 → 本排按钮 → 正文（按钮按需重建，由按钮行自己串在“关闭”之后）。
        m_quickActions = new DetailQuickActionStrip(m_content);
        m_quickActions->setFocusPredecessor(m_closeButton);
        contentLayout->addWidget(m_quickActions);

        // ---- 正文容器：镜像占满剩余高度 ----
        m_body = new QWidget(m_content);
        m_body->setObjectName(QStringLiteral("ks_detail_side_body"));
        m_bodyLayout = new QVBoxLayout(m_body);
        m_bodyLayout->setContentsMargins(0, 0, 0, 0);
        m_bodyLayout->setSpacing(0);
        contentLayout->addWidget(m_body, 1);

        // ---- 按钮回调：先复制回调再调用，回调里面板可能被宿主删除 ----
        connect(m_collapseButton, &QToolButton::clicked, this, [this]()
        {
            if (m_collapse)
            {
                const std::function<void()> collapseCallback = m_collapse; // collapseCallback：回调副本。
                collapseCallback();
            }
        });
        connect(m_closeButton, &QToolButton::clicked, this, [this]()
        {
            if (m_close)
            {
                const std::function<void()> closeCallback = m_close; // closeCallback：回调副本。
                closeCallback();
            }
        });
    }

    void DetailSidePanel::retranslate()
    {
        // 标题与窗口名复用“详情”词条；收起复用“收起当前行详情”；关闭为本面板新增提示。
        QString titleText = ks::i18n::text(
            QStringLiteral("detail.layout.window.title"),
            QStringLiteral("详情")); // titleText：面板标题，宿主给出页面名时写成“详情 · 页面名”。
        if (!m_contextTitleSource.isEmpty())
        {
            // 页面名是中文原文（已有词条），每次按当前语言翻译后拼接；分隔符不是界面词条。
            titleText += QStringLiteral(" · ") + ks::i18n::sourceText(m_contextTitleSource);
        }
        m_title->setText(titleText);
        setWindowTitle(titleText);
        setAccessibleName(titleText);
        const QString collapseTip = ks::i18n::text(
            QStringLiteral("detail.layout.collapse.tooltip"),
            QStringLiteral("收起当前行详情")); // collapseTip：收起按钮提示。
        m_collapseButton->setToolTip(collapseTip);
        m_collapseButton->setAccessibleName(collapseTip);
        const QString closeTip = ks::i18n::text(
            QStringLiteral("detail.layout.side.close.tooltip"),
            QStringLiteral("关闭右侧详情，改在下方显示")); // closeTip：关闭按钮提示。
        m_closeButton->setToolTip(closeTip);
        m_closeButton->setAccessibleName(closeTip);
    }

    void DetailSidePanel::setContextTitle(const QString& titleSource)
    {
        // 页面名未变时不重写标题；变化时按当前语言重新拼接标题、窗口名与可访问名称。
        const QString normalized = titleSource.trimmed(); // normalized：去掉首尾空白的页面名原文。
        if (m_contextTitleSource == normalized)
        {
            return;
        }
        m_contextTitleSource = normalized;
        retranslate();
    }

    bool DetailSidePanel::isPresented() const
    {
        // 面板窗口（含滑动途中）或收起后的把手任一可见，都算正在显示。
        return !isHidden() || (!m_tab.isNull() && !m_tab->isHidden());
    }

    void DetailSidePanel::setSource(QWidget* source)
    {
        // 来源未变时保留镜像及其滚动、搜索状态；来源变化时旧镜像立即移除。
        if (m_source == source)
        {
            return;
        }
        m_source = source;
        destroyMirror();

        // ---- 来源内容变化通常意味着页面换了当前行：顺带刷新快捷操作按钮行的显隐与可用状态 ----
        // 页面自己也可能在当前行刷新时调用 refreshQuickActions；按钮行只在值变化时写控件，重复刷新没有代价。
        QObject::disconnect(m_actionRefreshConnection);
        m_actionRefreshConnection = QMetaObject::Connection();
        if (auto* const fields = qobject_cast<StructuredFieldView*>(source))
        {
            m_actionRefreshConnection = connect(fields, &StructuredFieldView::documentChanged, this, [this]()
            {
                m_quickActions->refresh();
            });
        }
        else if (auto* const editor = qobject_cast<CodeEditorWidget*>(source))
        {
            m_actionRefreshConnection = connect(editor, &CodeEditorWidget::contentChanged, this, [this](const QString&)
            {
                m_quickActions->refresh();
            });
        }
    }

    void DetailSidePanel::destroyMirror()
    {
        QObject::disconnect(m_sourceConnection);
        m_sourceConnection = QMetaObject::Connection();
        if (!m_mirror.isNull())
        {
            delete m_mirror.data();
        }
        m_mirror.clear();
        m_mirrorSource.clear();
        m_mirrorIsCard = false;
    }

    void DetailSidePanel::ensureMirror()
    {
        // ---- 判断需要的镜像类型：来源已安装卡片视图时用卡片镜像，否则用普通镜像 ----
        QWidget* const source = m_source.data();                              // source：当前来源。
        auto* const fields = qobject_cast<StructuredFieldView*>(source);      // fields：字段视图来源。
        auto* const editor = fields == nullptr ? qobject_cast<CodeEditorWidget*>(source) : nullptr; // editor：文本来源。
        const bool cardWanted = fields != nullptr && HasDetailCardPane(fields); // cardWanted：是否应使用卡片镜像。
        if (!m_mirror.isNull() && m_mirrorSource == source && m_mirrorIsCard == cardWanted)
        {
            // 复用现有镜像；普通镜像隐藏期间不跟随来源，显示前补一次。
            syncPlainMirror();
            return;
        }
        destroyMirror();
        if (source == nullptr)
        {
            return;
        }

        // ---- 卡片镜像：摘要头 + 分组卡片，随来源自动同步，销毁时自动解除 ----
        QWidget* mirror = nullptr; // mirror：新镜像根控件。
        bool card = false;         // card：新镜像是否为卡片镜像。
        if (cardWanted)
        {
            mirror = CreateDetailCardMirror(fields, m_body);
            card = mirror != nullptr;
        }

        // ---- 普通镜像：字段视图沿用来源呈现方式；文本来源使用只读编辑器 ----
        if (mirror == nullptr && fields != nullptr)
        {
            auto* const plain = new StructuredFieldView(m_body); // plain：普通字段镜像。
            plain->setPresentation(fields->presentation());
            plain->setDocument(fields->document());
            mirror = plain;
            m_sourceConnection = connect(fields, &StructuredFieldView::documentChanged, this, [this]()
            {
                if (isVisible())
                {
                    syncPlainMirror();
                }
            });
        }
        else if (mirror == nullptr && editor != nullptr)
        {
            auto* const textMirror = new CodeEditorWidget(m_body); // textMirror：只读文本镜像。
            textMirror->setReadOnly(true);
            textMirror->setRawText(editor->text());
            mirror = textMirror;
            m_sourceConnection = connect(editor, &CodeEditorWidget::contentChanged, this, [this](const QString&)
            {
                if (isVisible())
                {
                    syncPlainMirror();
                }
            });
        }
        if (mirror == nullptr)
        {
            return;
        }

        // ---- 挂到正文容器：镜像的最小尺寸不反向撑大面板 ----
        mirror->setMinimumSize(0, 0);
        m_bodyLayout->addWidget(mirror, 1);
        m_mirror = mirror;
        m_mirrorSource = source;
        m_mirrorIsCard = card;
    }

    void DetailSidePanel::syncPlainMirror()
    {
        // 卡片镜像自行同步；普通镜像按来源类型写入最新文档或文本，相同文本不重写。
        if (m_mirror.isNull() || m_mirrorIsCard || m_mirrorSource.isNull())
        {
            return;
        }
        if (auto* const fields = qobject_cast<StructuredFieldView*>(m_mirrorSource.data()))
        {
            if (auto* const plain = qobject_cast<StructuredFieldView*>(m_mirror.data()))
            {
                plain->setDocument(fields->document());
            }
            return;
        }
        if (auto* const editor = qobject_cast<CodeEditorWidget*>(m_mirrorSource.data()))
        {
            auto* const textMirror = qobject_cast<CodeEditorWidget*>(m_mirror.data()); // textMirror：只读文本镜像。
            const QString value = editor->text();                                // value：来源最新文本。
            if (textMirror != nullptr && textMirror->text() != value)
            {
                textMirror->setRawText(value);
            }
        }
    }

    void DetailSidePanel::present(const QRect& hostGeometry, const bool shown, const bool collapsed, const bool animate)
    {
        // ---- 记录锚点与目标；再次显示时撤销尚未完成的删除 ----
        if (hostGeometry.isValid())
        {
            m_anchor = hostGeometry;
        }
        m_dismissing = false;
        // 每次宿主同步都再核对一次截屏屏蔽：切换屏蔽时主窗口已立即通知过（SyncDetailSidePanelsCaptureAffinity），这里只做复核。
        syncCaptureAffinity();
        const bool slideOut = shown && !collapsed && m_anchor.isValid(); // slideOut：目标为完全滑出。
        m_wantTab = shown && collapsed && m_anchor.isValid();
        QWidget* const owner = parentWidget(); // owner：主窗口。
        // canAnimate：界面动画开启且主窗口可见时才播放滑动。
        const bool canAnimate = animate && ShouldAnimateUiTransitions() && owner != nullptr && owner->isVisible();

        if (slideOut)
        {
            // ---- 滑出：先隐藏把手、准备镜像，再从当前进度驶向 1 ----
            if (!m_tab.isNull())
            {
                m_tab->hide();
            }
            ensureMirror();
            if (!canAnimate)
            {
                m_motion->setBand(1.0);
                applySlideFrame();
                showPanelWindow();
                return;
            }
            if (isHidden())
            {
                m_motion->setBand(0.0);
                applySlideFrame();
                showPanelWindow();
            }
            if (m_motion->bandTarget() < 1.0 || (!m_motion->isBandRunning() && m_motion->band() < 1.0))
            {
                m_motion->animateBand(1.0, kSlideOutMs);
            }
            else
            {
                applySlideFrame();
            }
            return;
        }

        // ---- 滑回（或保持隐藏）：结束后按目标显示把手 ----
        if (isHidden())
        {
            m_motion->setBand(0.0);
            updateTab();
            return;
        }
        if (!canAnimate)
        {
            m_motion->setBand(0.0);
            finishSlide();
            return;
        }
        if (m_motion->bandTarget() > 0.0)
        {
            m_motion->animateBand(0.0, kSlideInMs);
        }
        else if (!m_motion->isBandRunning())
        {
            finishSlide();
        }
    }

    void DetailSidePanel::followAnchor(const QRect& hostGeometry)
    {
        // 只跟随几何，不改变显隐与动画目标。
        if (!hostGeometry.isValid())
        {
            return;
        }
        m_anchor = hostGeometry;
        if (!isHidden())
        {
            applySlideFrame();
        }
        if (!m_tab.isNull() && !m_tab->isHidden())
        {
            static_cast<DetailSideGrabTab*>(m_tab.data())->placeAt(hostGeometry);
        }
    }

    void DetailSidePanel::hideNow()
    {
        // 立即隐藏面板与把手；滑回途中被要求删除时直接删除。
        m_motion->setBand(0.0);
        if (!m_tab.isNull() && !m_tab->isHidden())
        {
            m_tab->hide();
        }
        if (!isHidden())
        {
            hide();
        }
        if (m_dismissing)
        {
            deleteLater();
        }
    }

    void DetailSidePanel::dismiss(const bool animate)
    {
        // ---- 标记删除并隐藏把手；已隐藏时直接删除 ----
        m_dismissing = true;
        m_wantTab = false;
        if (!m_tab.isNull())
        {
            m_tab->hide();
        }
        if (isHidden())
        {
            deleteLater();
            return;
        }

        // ---- 可见时先滑回，finishSlide 在终点删除 ----
        QWidget* const owner = parentWidget(); // owner：主窗口。
        const bool canAnimate = animate && ShouldAnimateUiTransitions() && owner != nullptr && owner->isVisible();
        if (!canAnimate)
        {
            m_motion->setBand(0.0);
            finishSlide();
            return;
        }
        if (m_motion->bandTarget() > 0.0)
        {
            m_motion->animateBand(0.0, kSlideInMs);
        }
        else if (!m_motion->isBandRunning())
        {
            finishSlide();
        }
    }

    void DetailSidePanel::applySlideFrame()
    {
        // ---- 由进度求窗口宽度：左缘固定在主窗口右缘外侧 ----
        if (!m_anchor.isValid())
        {
            return;
        }
        const QRect full = panelRectFor(m_anchor);                               // full：完全滑出时的矩形。
        const qreal progress = std::clamp(m_motion->band(), 0.0, 1.0);           // progress：滑出进度。
        const int frameWidth = std::max(1, static_cast<int>(std::lround(progress * full.width()))); // frameWidth：本帧窗口宽度。
        const QRect target(full.left(), full.top(), frameWidth, full.height());       // target：本帧窗口矩形。
        if (geometry() != target)
        {
            setGeometry(target);
        }

        // ---- 内容层保持完整宽度并右对齐：正文从主窗口边缘里“抽出来”，不逐帧重排 ----
        const QRect contentRect(frameWidth - full.width(), 0, full.width(), full.height()); // contentRect：内容层位置。
        if (m_content->geometry() != contentRect)
        {
            m_content->setGeometry(contentRect);
        }
        updateWindowMask();
    }

    void DetailSidePanel::finishSlide()
    {
        // 滑回终点：隐藏窗口；需要删除时删除，否则按目标显示把手。滑出终点：确保把手隐藏。
        if (m_motion->band() <= 0.0)
        {
            if (!isHidden())
            {
                hide();
            }
            if (m_dismissing)
            {
                deleteLater();
                return;
            }
        }
        updateTab();
    }

    void DetailSidePanel::showPanelWindow()
    {
        // 首帧前消费本窗口的主题绑定（镜像里的按钮、搜索框等），然后不激活地显示；不 raise / activateWindow。
        if (!isHidden())
        {
            return;
        }
        PrepareWidgetThemeBindingsForShow(this);
        // 显示前先建立原生窗口并同步主窗口的截屏屏蔽状态，第一帧就不会被截图或共享屏幕录下。
        winId();
        syncCaptureAffinity();
        show();
    }

    void DetailSidePanel::syncCaptureAffinity()
    {
        // 面板与把手分别跟随主窗口的显示亲和性；尚未创建原生窗口的一方跳过（显示前会再调用）。
        QWidget* const owner = parentWidget(); // owner：主窗口。
        MirrorCaptureAffinity(this, owner);
        if (!m_tab.isNull())
        {
            MirrorCaptureAffinity(m_tab.data(), owner);
        }
    }

    void DetailSidePanel::setToggleShortcutHint(const QString& commandId)
    {
        if (commandId.isEmpty())
        {
            return;
        }
        // 提示说明复用两个按钮原有的词条原文；登记表在说明后另起一行写当前绑定，未绑定时只显示说明。
        ShortcutRegistry& registry = ShortcutRegistry::instance(); // registry：全局快捷键登记表。
        registry.setShortcutHint(commandId, m_collapseButton, QStringLiteral("收起当前行详情"));
        if (!m_tab.isNull())
        {
            registry.setShortcutHint(commandId, m_tab.data(), QStringLiteral("展开当前行详情"));
        }
    }

    void DetailSidePanel::updateTab()
    {
        if (m_tab.isNull())
        {
            return;
        }
        auto* const tab = static_cast<DetailSideGrabTab*>(m_tab.data()); // tab：把手窗口（构造函数创建，类型确定）。
        // tabVisible：目标为“只显示把手”且面板已完全滑回。
        const bool tabVisible = m_wantTab && isHidden() && m_anchor.isValid();
        if (!tabVisible)
        {
            if (!tab->isHidden())
            {
                tab->hide();
            }
            return;
        }
        tab->placeAt(m_anchor);
        if (tab->isHidden())
        {
            PrepareWidgetThemeBindingsForShow(tab);
            // 与面板相同：先建立原生窗口并同步截屏屏蔽，再显示。
            tab->winId();
            MirrorCaptureAffinity(tab, parentWidget());
            tab->show();
        }
    }

    void DetailSidePanel::updateWindowMask()
    {
        // 只圆右侧两角；区域未变化时不写，避免每帧重复提交相同的原生区域。
        const QRegion shape = DetailSideRightRoundedRegion(size(), kCornerRadius); // shape：当前窗口外形。
        if (shape.isEmpty() || mask() == shape)
        {
            return;
        }
        setMask(shape);
    }

    void DetailSidePanel::paintEvent(QPaintEvent*)
    {
        // ---- 不透明底色：整窗填充，绘制时读取当前主题 ----
        QPainter painter(this); // painter：面板画笔。
        painter.fillRect(rect(), OpaqueContentColor());

        // ---- 上、右、下三边细边框；左缘贴住主窗口，不画 ----
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.setBrush(Qt::NoBrush);
        painter.setPen(QPen(MainWindowSurfaceColors().border, 1.0));
        painter.drawPath(DetailSideRightRoundedPath(QRectF(rect()).adjusted(0.0, 0.5, -0.5, -0.5), kCornerRadius, false));
    }

    void DetailSidePanel::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event == nullptr)
        {
            return;
        }
        switch (event->type())
        {
        case QEvent::LanguageChange:
            retranslate();
            break;
        case QEvent::PaletteChange:
        case QEvent::ApplicationPaletteChange:
        case QEvent::StyleChange:
            update();
            break;
        default:
            break;
        }
    }

    bool DetailSidePanel::nativeEvent(const QByteArray& eventType, void* message, qintptr* result)
    {
        // ---- 系统关闭请求：Alt+F4、系统菜单“关闭”都以 WM_CLOSE 到达本窗口 ----
        // 面板看起来是主窗口的一部分：这里不隐藏面板（否则宿主仍处于右侧子状态，详情凭空消失），
        // 而是排队把关闭请求转给主窗口，由主窗口按自己的关闭 / 托盘策略处理；主窗口隐藏时面板随之隐藏。
        // 程序发起的关闭（应用退出时逐个关闭顶层窗口）不经过 WM_CLOSE，仍走 closeEvent，不会被这里拦下。
        if (eventType == QByteArrayLiteral("windows_generic_MSG") && message != nullptr && result != nullptr)
        {
            const MSG* const nativeMessage = static_cast<const MSG*>(message); // nativeMessage：原生消息。
            if (nativeMessage->message == WM_CLOSE)
            {
                QWidget* const owner = parentWidget(); // owner：主窗口。
                if (owner != nullptr && owner->isVisible())
                {
                    // 排队转发：主窗口关闭流程较重（保存布局、可能弹出确认），不在本窗口的消息处理里同步执行。
                    QTimer::singleShot(0, owner, [owner]()
                    {
                        owner->close();
                    });
                }
                *result = 0;
                return true;
            }
        }
        return QWidget::nativeEvent(eventType, message, result);
    }

    void DetailSidePanel::closeEvent(QCloseEvent* event)
    {
        // 程序发起的关闭（例如应用退出时逐个关闭顶层窗口）：照常接受并隐藏，绝不阻止退出；
        // 若主窗口之后仍在（退出被取消），下一轮事件循环按原目标恢复面板或把手，显示状态始终跟随宿主。
        QWidget::closeEvent(event);
        QTimer::singleShot(0, this, [this]()
        {
            restoreAfterClose();
        });
    }

    void DetailSidePanel::restoreAfterClose()
    {
        // ---- 主窗口已隐藏 / 最小化，或面板已显示：不需要恢复 ----
        QWidget* const owner = parentWidget(); // owner：主窗口。
        if (owner == nullptr || !owner->isVisible() || owner->isMinimized() || !isHidden())
        {
            return;
        }
        // ---- 正在滑回并等待删除：直接完成删除 ----
        if (m_dismissing)
        {
            hideNow();
            return;
        }
        // ---- 最近目标是完全滑出：直接落定到滑出位置；否则按“只显示把手”的目标恢复把手 ----
        if (m_motion->bandTarget() >= 1.0 && m_anchor.isValid())
        {
            m_motion->setBand(1.0);
            applySlideFrame();
            showPanelWindow();
            return;
        }
        updateTab();
    }

    void SyncDetailSidePanelsCaptureAffinity(QWidget* mainWindow)
    {
        if (mainWindow == nullptr)
        {
            return;
        }
        // 面板以主窗口为父对象（把手由面板管理）：逐个检查主窗口的直接子对象，类型相符的面板立即同步。
        // DetailSidePanel 不使用 Q_OBJECT，qobject_cast 无法区分，这里用 dynamic_cast 判断真实类型。
        const QObjectList children = mainWindow->children(); // children：主窗口直接子对象快照，同步期间不受增删影响。
        for (QObject* const child : children)
        {
            auto* const panel = dynamic_cast<DetailSidePanel*>(child); // panel：右侧详情面板（其它子对象为空）。
            if (panel != nullptr)
            {
                panel->syncCaptureAffinity();
            }
        }
    }
}
