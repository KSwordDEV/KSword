// ============================================================
// ResultViewStateOverlay.cpp
// 作用：结果视图“读取失败 / 没有结果”状态覆盖层的实现。
// - 构造：标题、说明、重试按钮三段纵向排列，整体水平居中；
// - 摆放：按视口几何计算宽高，宽度设上限，高度按文字换行后的实际高度；
// - 刷新：视图或视口尺寸变化、语言切换时重新摆放 / 重新生成文字。
// ============================================================

#include "./ResultViewStateOverlay.h"

#include "./FlatButtonTheme.h"
#include "./ParameterWorkspace.h"
#include "./ThemeAccentIcon.h"
#include "./ThemeStatusRole.h"

#include <QAbstractScrollArea>
#include <QContextMenuEvent>
#include <QCoreApplication>
#include <QEvent>
#include <QFont>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLatin1String>
#include <QPushButton>
#include <QRect>
#include <QVBoxLayout>

#include <utility>

namespace
{
    // kOverlayObjectName：覆盖层对象名，ensure 按它在视图的直接子对象里查找唯一实例。
    constexpr char kOverlayObjectName[] = "ks_result_view_state_overlay";

    // kOverlayMaxWidth：覆盖层最大宽度（像素），宽视口里说明文字不拉成一长行。
    constexpr int kOverlayMaxWidth = 520;

    // kOverlayMargin：覆盖层与视口边缘的最小留白（像素）。
    constexpr int kOverlayMargin = 16;

    // kOverlaySpacing：标题、说明、按钮之间的行距（像素）。
    constexpr int kOverlaySpacing = 8;
}

namespace ks::ui
{
    ResultViewStateOverlay* ResultViewStateOverlay::ensure(QAbstractScrollArea* view)
    {
        if (view == nullptr)
        {
            return nullptr;
        }
        // 只看直接子对象：覆盖层总是以视图为父对象创建。
        for (QObject* const child : view->children())
        {
            if (child->objectName() == QLatin1String(kOverlayObjectName))
            {
                // existing：已创建的覆盖层；按对象名命中后再用 RTTI 确认类型，避免误认同名控件。
                auto* const existing = dynamic_cast<ResultViewStateOverlay*>(child);
                if (existing != nullptr)
                {
                    return existing;
                }
            }
        }
        return new ResultViewStateOverlay(view);
    }

    ResultViewStateOverlay::ResultViewStateOverlay(QAbstractScrollArea* view)
        : QWidget(view)
        , m_view(view)
    {
        setObjectName(QLatin1String(kOverlayObjectName));
        // 覆盖层本身不铺底色：只在视图没有任何行时显示，底下就是视图自己的底色。
        setAttribute(Qt::WA_NoSystemBackground, true);
        setAutoFillBackground(false);

        // 1) 纵向三段：标题、说明、按钮行；外边距为 0，留白由摆放逻辑统一负责。
        auto* const rootLayout = new QVBoxLayout(this); // rootLayout：覆盖层的三段纵向布局。
        rootLayout->setContentsMargins(0, 0, 0, 0);
        rootLayout->setSpacing(kOverlaySpacing);

        // 2) 标题：写“发生了什么”，加粗；颜色由语义状态色决定（失败为错误色）。
        m_titleLabel = new QLabel(this);
        m_titleLabel->setTextFormat(Qt::PlainText);
        m_titleLabel->setWordWrap(true);
        m_titleLabel->setAlignment(Qt::AlignHCenter | Qt::AlignTop);
        m_titleLabel->setMinimumWidth(0);
        QFont titleFont = m_titleLabel->font(); // titleFont：标题字体，在应用字体基础上加粗。
        titleFont.setBold(true);
        m_titleLabel->setFont(titleFont);
        rootLayout->addWidget(m_titleLabel);

        // 3) 说明：原因、怎么办和末尾错误码；可用鼠标选中复制，颜色走参数区次级文字。
        m_detailLabel = new QLabel(this);
        m_detailLabel->setTextFormat(Qt::PlainText);
        m_detailLabel->setWordWrap(true);
        m_detailLabel->setAlignment(Qt::AlignHCenter | Qt::AlignTop);
        m_detailLabel->setMinimumWidth(0);
        m_detailLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        StyleParameterSecondaryText(m_detailLabel);
        rootLayout->addWidget(m_detailLabel);

        // 4) 重试按钮：主动作语义 + 共享刷新图标，左右弹簧使其居中。
        auto* const buttonRow = new QHBoxLayout();
        buttonRow->setContentsMargins(0, 0, 0, 0);
        buttonRow->setSpacing(0);
        buttonRow->addStretch(1);
        m_retryButton = new QPushButton(this);
        ApplyFlatButtonTheme(m_retryButton, FlatButtonTone::Accent, FlatButtonAppearance::Solid);
        SetThemeButtonIcon(m_retryButton, QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
        buttonRow->addWidget(m_retryButton);
        buttonRow->addStretch(1);
        rootLayout->addLayout(buttonRow);

        // 5) 点击重试：先复制回调再调用——回调里通常会重新读取并 clearState，清掉成员本身。
        connect(m_retryButton, &QPushButton::clicked, this, [this]() {
            const std::function<void()> handler = m_retryHandler; // handler：本次点击要执行的重试回调副本。
            if (handler)
            {
                handler();
            }
        });

        // 6) 监听视图尺寸变化；视口单独监听（表头显隐、滚动条出现都会改变视口几何）。
        view->installEventFilter(this);
        watchViewport();
        hide();
    }

    void ResultViewStateOverlay::showState(
        const ResultViewStateKind kind,
        ContentProvider provider,
        std::function<void()> retryHandler)
    {
        // 没有内容或要求隐藏时，按清除处理，避免显示一块空白覆盖层。
        if (kind == ResultViewStateKind::Hidden || !provider)
        {
            clearState();
            return;
        }
        m_kind = kind;
        m_provider = std::move(provider);
        m_retryHandler = std::move(retryHandler);

        // 失败态标题用错误色；空态（含“结果不完整”）标题用警告色。
        ApplyStatusRole(m_titleLabel, kind == ResultViewStateKind::Failed ? StatusRole::Error : StatusRole::Warning);
        renderContent();
        show();
        // 显示后样式已完成 polish（字号可能随主题变化），再按最终字号摆放一次并置顶。
        updatePlacement();
        raise();
    }

    void ResultViewStateOverlay::clearState()
    {
        m_kind = ResultViewStateKind::Hidden;
        m_provider = {};
        m_retryHandler = {};
        hide();
    }

    ResultViewStateKind ResultViewStateOverlay::state() const
    {
        return m_kind;
    }

    void ResultViewStateOverlay::renderContent()
    {
        if (!m_provider)
        {
            return;
        }
        // content：当前语言下的状态文字。
        const ResultViewStateContent content = m_provider();

        // 标题与说明：为空的那一行整行隐藏，不留空白。
        m_titleLabel->setText(content.title);
        m_titleLabel->setVisible(!content.title.isEmpty());
        m_detailLabel->setText(content.detail);
        m_detailLabel->setVisible(!content.detail.isEmpty());

        // 重试按钮：没有回调或没有文字时不显示；悬停释义没给时沿用按钮文字。
        const bool retryVisible = static_cast<bool>(m_retryHandler) && !content.retryText.isEmpty();
        m_retryButton->setText(content.retryText);
        m_retryButton->setToolTip(content.retryToolTip.isEmpty() ? content.retryText : content.retryToolTip);
        m_retryButton->setVisible(retryVisible);
        updatePlacement();
    }

    void ResultViewStateOverlay::updatePlacement()
    {
        if (m_view.isNull())
        {
            return;
        }
        watchViewport();
        QWidget* const viewport = m_view->viewport(); // viewport：视图当前的视口，覆盖层只摆在它的范围内。
        if (viewport == nullptr)
        {
            return;
        }

        // 1) 视口在视图坐标系中的矩形（视口是视图的直接子控件）。
        const QRect viewportRect = viewport->geometry();

        // 2) 宽度：视口宽度减两侧留白，再受最大宽度约束。
        const int availableWidth = viewportRect.width() - 2 * kOverlayMargin;
        const int panelWidth = qMin(availableWidth, kOverlayMaxWidth);
        if (panelWidth <= 0)
        {
            return;
        }

        // 3) 高度：按该宽度下文字换行后的实际高度，不超过视口可用高度；
        //    先确保样式已应用，避免按未 polish 的默认字号算高。
        ensurePolished();
        QLayout* const panelLayout = layout(); // panelLayout：三段纵向布局，用于计算换行后的高度。
        const int preferredHeight = panelLayout != nullptr && panelLayout->hasHeightForWidth()
            ? panelLayout->heightForWidth(panelWidth)
            : sizeHint().height();
        const int availableHeight = qMax(0, viewportRect.height() - 2 * kOverlayMargin);
        const int panelHeight = qMin(preferredHeight, availableHeight);

        // 4) 位置：水平居中；纵向放在视口上部三分之一处，空视口里更容易看到。
        const int left = viewportRect.left() + (viewportRect.width() - panelWidth) / 2;
        const int top = viewportRect.top() + qMax(kOverlayMargin, (viewportRect.height() - panelHeight) / 3);
        setGeometry(left, top, panelWidth, qMax(0, panelHeight));
        if (isVisible())
        {
            raise();
        }
    }

    void ResultViewStateOverlay::watchViewport()
    {
        if (m_view.isNull())
        {
            return;
        }
        QWidget* const viewport = m_view->viewport(); // viewport：视图当前的视口。
        if (viewport == nullptr || viewport == m_watchedViewport.data())
        {
            return;
        }
        // 旧视口（若仍存在）不再需要监听；新视口装上过滤器。
        if (!m_watchedViewport.isNull())
        {
            m_watchedViewport->removeEventFilter(this);
        }
        m_watchedViewport = viewport;
        viewport->installEventFilter(this);
    }

    bool ResultViewStateOverlay::eventFilter(QObject* watched, QEvent* event)
    {
        // 只在显示时跟随尺寸变化；隐藏状态下下次 showState 会重新摆放。
        const bool watchedObject = watched == m_view.data() || watched == m_watchedViewport.data();
        if (watchedObject && m_kind != ResultViewStateKind::Hidden)
        {
            const QEvent::Type type = event->type(); // type：被监听对象收到的事件类型。
            if (type == QEvent::Resize || type == QEvent::Move || type == QEvent::Show || type == QEvent::LayoutRequest)
            {
                updatePlacement();
            }
        }
        return QWidget::eventFilter(watched, event);
    }

    void ResultViewStateOverlay::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        // 语言切换：用同一个内容提供函数重新生成文字，状态本身不变。
        if (event->type() == QEvent::LanguageChange && m_kind != ResultViewStateKind::Hidden)
        {
            renderContent();
        }
    }

    void ResultViewStateOverlay::contextMenuEvent(QContextMenuEvent* event)
    {
        // 覆盖层盖住的那块视口仍属于视图：把右键事件按视口坐标转给视口，弹出视图自己的菜单。
        QWidget* const viewport = !m_view.isNull() ? m_view->viewport() : nullptr;
        if (viewport == nullptr)
        {
            event->ignore();
            return;
        }
        QContextMenuEvent forwarded(
            event->reason(),
            viewport->mapFromGlobal(event->globalPos()),
            event->globalPos(),
            event->modifiers());
        QCoreApplication::sendEvent(viewport, &forwarded);
        event->accept();
    }
}
