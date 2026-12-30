#include "./SpotlightBubble.h"

#include "./FlatButtonTheme.h"
#include "./ThemeBinding.h"
#include "./ToolbarMetrics.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QPainter>
#include <QPainterPath>
#include <QPushButton>
#include <QVBoxLayout>
#include <QVector>

namespace
{
    // 气泡几何常量：与共享内容卡片保持一致（圆角 8、内边距 16、区内行距 8）。
    constexpr int kBubbleRadius = 8;     // 气泡外沿圆角半径。
    constexpr int kBubblePadding = 16;   // 气泡四边内边距。
    constexpr int kBubbleSpacing = 8;    // 标题、正文、按钮行之间的行距。

    // text：
    // - 作用：按当前语言翻译中文源文；
    // - 传入 source：UTF-8 中文源文字面量；
    // - 传出：当前语言下的显示文本。
    QString text(const QString& source)
    {
        return ks::i18n::sourceText(source);
    }

    // readableFont：
    // - 作用：在基础字体上保证正文不小于 14px / 10pt；
    // - 传入 base：控件当前字体；
    // - 传出：调整后的字体（已更大的字号保持不变）。
    QFont readableFont(QFont base)
    {
        if (base.pixelSize() > 0)
        {
            base.setPixelSize(qMax(14, base.pixelSize()));
        }
        else
        {
            base.setPointSizeF(qMax(10.0, base.pointSizeF()));
        }
        return base;
    }

    // titleFont：
    // - 作用：由正文字体派生标题字体（大一号、半粗）；
    // - 传入 body：正文字体；
    // - 传出：标题字体。
    QFont titleFont(QFont body)
    {
        if (body.pixelSize() > 0)
        {
            body.setPixelSize(body.pixelSize() + 1);
        }
        else
        {
            body.setPointSizeF(body.pointSizeF() + 1.0);
        }
        body.setWeight(QFont::DemiBold);
        return body;
    }

    // isPlainNavigationKey：
    // - 作用：判断按键是否属于引导导航键，且没有附带 Ctrl/Alt/Meta（Shift 也视为非导航）；
    // - 传入 keyEvent：键盘事件；
    // - 传出：Esc、←、→、Enter、Return 且无修饰键时返回 true。
    bool isPlainNavigationKey(const QKeyEvent* keyEvent)
    {
        const Qt::KeyboardModifiers modifiers = keyEvent->modifiers() & ~Qt::KeypadModifier;
        if (modifiers != Qt::NoModifier)
        {
            return false;
        }
        switch (keyEvent->key())
        {
        case Qt::Key_Escape:
        case Qt::Key_Left:
        case Qt::Key_Right:
        case Qt::Key_Return:
        case Qt::Key_Enter:
            return true;
        default:
            return false;
        }
    }
}

namespace ks::ui
{
    SpotlightBubble::SpotlightBubble(QWidget* parent)
        : QFrame(parent)
    {
        // 气泡本身：不自动填充背景（由 paintEvent 自绘），避免被当成不透明兄弟影响目标可见区计算。
        setObjectName(QStringLiteral("ksSpotlightBubble"));
        setFrameShape(QFrame::NoFrame);
        setAutoFillBackground(false);
        setFocusPolicy(Qt::NoFocus);
        setFont(readableFont(font()));

        // 无鼠标模式键盘分区：F6/Alt 编号可直接到达气泡按钮。
        setProperty("ksword_keyboard_region", true);
        setProperty("ksword_keyboard_region_name", QStringLiteral("新手引导"));
        setProperty("ksword_keyboard_region_order", 35);
        setAccessibleName(text(QStringLiteral("新手引导")));

        // 气泡文字全部由 present() 在语言切换时重新生成，运行时兼容扫描不必再处理此子树。
        ks::i18n::LanguageManager::instance().setRuntimeTranslationManaged(this);

        // 根布局：标题行 → 正文 → 状态行 → 按钮行。
        auto* rootLayout = new QVBoxLayout(this);
        rootLayout->setContentsMargins(kBubblePadding, kBubblePadding, kBubblePadding, kBubblePadding);
        rootLayout->setSpacing(kBubbleSpacing);

        // 标题行：标题占满剩余宽度，计数靠右上对齐。
        auto* titleRow = new QHBoxLayout();
        titleRow->setContentsMargins(0, 0, 0, 0);
        titleRow->setSpacing(kBubbleSpacing);
        m_titleLabel = new QLabel(this);
        m_titleLabel->setProperty("ksword_spotlight_role", QStringLiteral("title"));
        m_titleLabel->setFont(titleFont(font()));
        m_counterLabel = new QLabel(this);
        m_counterLabel->setProperty("ksword_spotlight_role", QStringLiteral("counter"));
        m_counterLabel->setAlignment(Qt::AlignRight | Qt::AlignTop);
        titleRow->addWidget(m_titleLabel, 1);
        titleRow->addWidget(m_counterLabel, 0, Qt::AlignTop);
        rootLayout->addLayout(titleRow);

        // 正文与状态行：纯文本、自动换行，避免富文本解析与 palette 动态色失效问题。
        m_bodyLabel = new QLabel(this);
        m_bodyLabel->setProperty("ksword_spotlight_role", QStringLiteral("body"));
        m_statusLabel = new QLabel(this);
        m_statusLabel->setProperty("ksword_spotlight_role", QStringLiteral("status"));
        // 自动换行会让 QLabel 自行打开“按宽度求高度”，气泡据此计算所需高度。
        for (QLabel* label : {m_titleLabel, m_bodyLabel, m_statusLabel})
        {
            label->setWordWrap(true);
            label->setTextFormat(Qt::PlainText);
        }
        m_counterLabel->setTextFormat(Qt::PlainText);
        m_statusLabel->hide();
        rootLayout->addWidget(m_bodyLabel);
        rootLayout->addWidget(m_statusLabel);

        // 按钮行：跳过在左，上一步 / 下一步在右；统一工具行高度与 8px 间距。
        auto* actionRow = new QHBoxLayout();
        actionRow->setContentsMargins(0, kBubbleSpacing / 2, 0, 0);
        m_skipButton = new QPushButton(this);
        m_skipButton->setObjectName(QStringLiteral("ksSpotlightSkipButton"));
        m_backButton = new QPushButton(this);
        m_backButton->setObjectName(QStringLiteral("ksSpotlightBackButton"));
        m_nextButton = new QPushButton(this);
        m_nextButton->setObjectName(QStringLiteral("ksSpotlightNextButton"));
        actionRow->addWidget(m_skipButton);
        actionRow->addStretch(1);
        actionRow->addWidget(m_backButton);
        actionRow->addWidget(m_nextButton);
        NormalizeToolbarRow(actionRow);
        rootLayout->addLayout(actionRow);

        // 按钮配色：主动作强调色，上一步中性实底，跳过为中性轻按钮（始终可见但不抢主动作）。
        ApplyFlatButtonTheme(m_nextButton, FlatButtonTone::Accent, FlatButtonAppearance::Solid);
        ApplyFlatButtonTheme(m_backButton, FlatButtonTone::Neutral, FlatButtonAppearance::Solid);
        ApplyFlatButtonTheme(m_skipButton, FlatButtonTone::Neutral, FlatButtonAppearance::Flat);

        // 按钮可以接收 Tab 焦点；导航键在按钮层面先行拦截。
        for (QPushButton* button : {m_skipButton, m_backButton, m_nextButton})
        {
            button->setFocusPolicy(Qt::StrongFocus);
            button->setAutoDefault(false);
            button->installEventFilter(this);
        }

        // 点击信号直接转为引导意图，由 SpotlightTour 决定后续动作。
        connect(m_skipButton, &QPushButton::clicked, this, &SpotlightBubble::skipRequested);
        connect(m_backButton, &QPushButton::clicked, this, &SpotlightBubble::backRequested);
        connect(m_nextButton, &QPushButton::clicked, this, &SpotlightBubble::nextRequested);

        // 主题绑定：换肤时刷新局部 palette 与标签颜色，首次显示前由引导统一准备。
        const QPointer<SpotlightBubble> guard(this);
        BindWidgetTheme(this, [guard]()
        {
            if (guard)
            {
                guard->applyTheme();
            }
        });
        hide();
    }

    void SpotlightBubble::present(const SpotlightBubbleState& state)
    {
        // 退出保存失败提示状态，恢复正常的三按钮布局。
        m_failureMode = false;
        m_statusLabel->clear();
        m_statusLabel->hide();

        // 标题、正文与计数；计数是纯数字模板，不需要翻译。
        m_titleLabel->setText(state.title);
        m_titleLabel->setVisible(!state.title.isEmpty());
        m_bodyLabel->setText(state.body);
        m_bodyLabel->setVisible(!state.body.isEmpty());
        m_counterLabel->setText(QStringLiteral("%1 / %2").arg(qMax(1, state.position)).arg(qMax(1, state.total)));
        m_counterLabel->show();

        // 跳过：始终可见；提示说明结束后是否还会自动出现。
        m_skipButton->setText(text(QStringLiteral("跳过")));
        m_skipButton->setToolTip(state.persistent
            ? text(QStringLiteral("结束引导，之后不再自动显示（Esc）"))
            : text(QStringLiteral("结束引导（Esc）")));
        m_skipButton->show();

        // 上一步：首个可见步骤隐藏，避免出现一个点了没反应的按钮。
        m_backButton->setText(text(QStringLiteral("上一步")));
        m_backButton->setToolTip(text(QStringLiteral("回到上一步（←）")));
        m_backButton->setVisible(state.canGoBack);

        // 下一步 / 完成：末步改为“完成”，悬停提示说明结束后的效果。
        if (state.isLast)
        {
            m_nextButton->setText(text(QStringLiteral("完成")));
            m_nextButton->setToolTip(state.persistent
                ? text(QStringLiteral("完成引导，之后不再自动显示（Enter）"))
                : text(QStringLiteral("完成引导（Enter）")));
        }
        else
        {
            m_nextButton->setText(text(QStringLiteral("下一步")));
            m_nextButton->setToolTip(text(QStringLiteral("前往下一步（→ 或 Enter）")));
        }
        m_nextButton->show();
        setAccessibleName(text(QStringLiteral("新手引导")));
    }

    void SpotlightBubble::showSaveFailure(const QString& statusText)
    {
        // 提示状态：只保留状态文字与“关闭”，计数和导航按钮全部隐藏。
        m_failureMode = true;
        m_statusLabel->setText(statusText);
        m_statusLabel->show();
        m_counterLabel->hide();
        m_backButton->hide();
        m_nextButton->hide();

        // 跳过按钮改为关闭，继续承担 Esc / Enter。
        m_skipButton->setText(text(QStringLiteral("关闭")));
        m_skipButton->setToolTip(text(QStringLiteral("关闭引导（Esc）")));
        m_skipButton->show();
    }

    int SpotlightBubble::heightForBubbleWidth(const int width) const
    {
        // 自动换行标签使布局具备“按宽度求高度”能力；否则退回尺寸提示。
        QLayout* rootLayout = layout();
        if (rootLayout == nullptr)
        {
            return sizeHint().height();
        }
        const int contentHeight = rootLayout->hasHeightForWidth()
            ? rootLayout->totalHeightForWidth(width)
            : rootLayout->totalSizeHint().height();
        return qMax(contentHeight, rootLayout->totalMinimumSize().height());
    }

    void SpotlightBubble::focusPrimaryButton()
    {
        // 正常状态聚焦“下一步/完成”，提示状态或主按钮不可见时聚焦“跳过/关闭”。
        QPushButton* primary = (!m_failureMode && m_nextButton->isVisibleTo(this)) ? m_nextButton : m_skipButton;
        if (primary != nullptr && primary->isVisibleTo(this) && !primary->hasFocus())
        {
            primary->setFocus(Qt::OtherFocusReason);
        }
    }

    void SpotlightBubble::paintEvent(QPaintEvent* event)
    {
        Q_UNUSED(event);
        // 绘制时求值静态主题色：气泡必须是不透明实底，不能依赖可能透明的 palette(base)。
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        const QRectF surfaceRect = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5); // 半像素对齐细边框。
        QPainterPath surfacePath;
        surfacePath.addRoundedRect(surfaceRect, kBubbleRadius, kBubbleRadius);
        QColor surface = KswordTheme::SurfaceColor(); // 气泡表面色，强制不透明。
        surface.setAlpha(255);
        painter.fillPath(surfacePath, surface);

        // 细边框把气泡与变暗的页面分开；暗色/浅色都使用强边框色。
        painter.setPen(QPen(KswordTheme::BorderStrongColor(), 1.0));
        painter.setBrush(Qt::NoBrush);
        painter.drawPath(surfacePath);
    }

    bool SpotlightBubble::eventFilter(QObject* watched, QEvent* event)
    {
        // 只处理按钮上的键盘事件，其余事件按原样传递。
        if (event->type() != QEvent::ShortcutOverride && event->type() != QEvent::KeyPress)
        {
            return QFrame::eventFilter(watched, event);
        }
        auto* keyEvent = static_cast<QKeyEvent*>(event);
        if (!isPlainNavigationKey(keyEvent))
        {
            return QFrame::eventFilter(watched, event);
        }

        // ShortcutOverride 阶段接受导航键，让它们以普通按键送达，而不是触发窗口级快捷方式。
        if (event->type() == QEvent::ShortcutOverride)
        {
            keyEvent->accept();
            return true;
        }
        return handleNavigationKey(watched, keyEvent->key(), keyEvent->isAutoRepeat());
    }

    bool SpotlightBubble::handleNavigationKey(QObject* watched, const int key, const bool autoRepeat)
    {
        // 自动重复的按键一律吞掉，避免按住方向键一口气跳过多步。
        if (autoRepeat)
        {
            return true;
        }

        // Esc：任何状态下都等同于“跳过/关闭”。
        if (key == Qt::Key_Escape)
        {
            emit skipRequested();
            return true;
        }

        // Enter：激活当前获得焦点的气泡按钮；默认焦点在“下一步”，因此通常等同下一步。
        if (key == Qt::Key_Return || key == Qt::Key_Enter)
        {
            auto* focusedButton = qobject_cast<QPushButton*>(watched);
            if (focusedButton != nullptr && focusedButton->isVisible() && focusedButton->isEnabled())
            {
                focusedButton->click();
            }
            else if (m_failureMode)
            {
                emit skipRequested();
            }
            else
            {
                emit nextRequested();
            }
            return true;
        }

        // 提示状态下方向键不再导航，只吞掉避免焦点移出气泡。
        if (m_failureMode)
        {
            return true;
        }

        // →：下一步；←：仅在“上一步”可见时返回。
        if (key == Qt::Key_Right)
        {
            emit nextRequested();
        }
        else if (key == Qt::Key_Left && m_backButton->isVisible())
        {
            emit backRequested();
        }
        return true;
    }

    bool SpotlightBubble::focusNextPrevChild(const bool next)
    {
        // 收集当前可见且可用的按钮，按界面从左到右的顺序循环。
        QVector<QPushButton*> buttons;
        for (QPushButton* button : {m_skipButton, m_backButton, m_nextButton})
        {
            if (button->isVisibleTo(this) && button->isEnabled())
            {
                buttons.append(button);
            }
        }
        if (buttons.isEmpty())
        {
            return true;
        }

        // 找到当前焦点所在按钮，计算下一个/上一个索引并环绕。
        int currentIndex = -1; // 当前焦点按钮在列表中的位置，-1 表示焦点不在按钮上。
        for (int index = 0; index < buttons.size(); ++index)
        {
            if (buttons.at(index)->hasFocus())
            {
                currentIndex = index;
                break;
            }
        }
        const int count = static_cast<int>(buttons.size()); // 可循环按钮数量。
        const int targetIndex = currentIndex < 0
            ? (next ? 0 : count - 1)
            : (currentIndex + (next ? 1 : count - 1)) % count;
        buttons.at(targetIndex)->setFocus(next ? Qt::TabFocusReason : Qt::BacktabFocusReason);
        return true;
    }

    void SpotlightBubble::applyTheme()
    {
        // 气泡局部 palette 全部使用不透明主题色，按钮会以此为底色校准文字与状态色。
        QColor surface = KswordTheme::SurfaceColor(); // 气泡表面色，强制不透明。
        surface.setAlpha(255);
        const QColor primaryText = KswordTheme::EnsureTextContrast(KswordTheme::TextPrimaryColor(), surface);
        const QColor secondaryText = KswordTheme::EnsureTextContrast(KswordTheme::TextSecondaryColor(), surface, 4.5);
        QPalette bubblePalette = palette();
        bubblePalette.setColor(QPalette::Window, surface);
        bubblePalette.setColor(QPalette::Base, surface);
        bubblePalette.setColor(QPalette::WindowText, primaryText);
        bubblePalette.setColor(QPalette::Text, primaryText);
        bubblePalette.setColor(QPalette::ButtonText, primaryText);
        bubblePalette.setColor(QPalette::PlaceholderText, secondaryText);
        if (bubblePalette != palette())
        {
            setPalette(bubblePalette);
        }

        // 标签颜色由气泡局部样式明确下发，压过任何祖先样式；背景保持透明露出自绘表面。
        // 每段字面量都带 “{”，避免选择器片段被文案抽取当成待翻译文本。
        const QString labelStyle = QStringLiteral(
            "QLabel[ksword_spotlight_role=\"title\"]{color:%1;background:transparent;}"
            "QLabel[ksword_spotlight_role=\"body\"]{color:%1;background:transparent;}"
            "QLabel[ksword_spotlight_role=\"counter\"]{color:%2;background:transparent;}"
            "QLabel[ksword_spotlight_role=\"status\"]{color:%2;background:transparent;}")
            .arg(primaryText.name(), secondaryText.name());
        if (styleSheet() != labelStyle)
        {
            setStyleSheet(labelStyle);
        }
        update();
    }
}
