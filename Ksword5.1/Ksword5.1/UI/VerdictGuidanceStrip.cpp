#include "VerdictGuidanceStrip.h"

// ============================================================
// VerdictGuidanceStrip.cpp
// 作用：实现列表页表格下方的“原因 / 建议”说明条（只在选中被标出的行时出现），
//      以及所有说明条共用的全局显示偏好（右上角关闭按钮写入，设置页可重新打开）。
// 要点：
// - 内容没变时不碰控件，周期刷新不会引发重新布局或滚动；
// - 显隐或换行改变高度时，按变化前“当前行是否可见”决定是否在布局完成后把它滚回可见区；
// - 颜色全部走共享工具带绑定、状态色角色与共享扁平图标按钮，主题切换由共享入口刷新；
// - 偏好关闭时说明条照常保存内容但保持隐藏，重新打开后当前行的说明立即出现。
// ============================================================

#include "FlatButtonTheme.h"
#include "PrimaryPageStyle.h"
#include "ThemeAccentIcon.h"
#include "ThemeBinding.h"
#include "ThemeStatusRole.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QAbstractItemModel>
#include <QAbstractItemView>
#include <QCoreApplication>
#include <QEvent>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QPersistentModelIndex>
#include <QRect>
#include <QScrollBar>
#include <QSettings>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

namespace
{
    // 设置键：默认 QSettings（HKCU\Software\Ksword\Ksword5.1）下的“已关闭”标记；整串含“/”，不属于界面文本。
    const char* const kStripHiddenKey = "VerdictGuidance/stripHidden";

    // 关闭按钮图标：与右侧详情面板的关闭按钮同一个单色图标。
    const char* const kCloseIconPath = ":/Icon/detail_side_close.svg";

    // 布局留白：原因/建议两行的左、上、下留白与改动前一致（左 8、上下 6），
    // 关闭按钮贴右上角 2px；28px 按钮加上下 2px 共 32px，与单行文字的条高相近，说明条基本不因按钮变高。
    constexpr int kTextLeftMargin = 8;       // kTextLeftMargin：文字列距说明条左缘的留白。
    constexpr int kButtonInset = 2;          // kButtonInset：关闭按钮距说明条上、右、下缘的留白。
    constexpr int kTextVerticalMargin = 4;   // kTextVerticalMargin：文字列自身的上下留白（加上 kButtonInset 共 6px）。
    constexpr int kTextButtonSpacing = 6;    // kTextButtonSpacing：文字列与关闭按钮之间的间距。
    constexpr int kLineSpacing = 2;          // kLineSpacing：原因行与建议行之间的行距。

    // currentRowAnchor 作用：取表格当前行上一个未隐藏列的索引，作为纵向滚动锚点。
    // - 调用方式：setGuidance 在改动说明条之前调用，此时表格仍是旧高度；
    // - 入参 view：表格视图，可为空；
    // - 返回：当前列可见时返回当前索引；当前列被隐藏（如用户在列选择里隐藏了它）时
    //   返回同一行第一个可见列；没有当前行或整行没有可见列时返回无效索引。
    QModelIndex currentRowAnchor(const QAbstractItemView* view)
    {
        if (view == nullptr || view->model() == nullptr)
        {
            return QModelIndex();
        }
        const QModelIndex current = view->currentIndex();
        if (!current.isValid())
        {
            return QModelIndex();
        }

        // visualRect 对隐藏列返回空矩形，宽度大于 0 即说明该列在表格里实际存在。
        if (view->visualRect(current).width() > 0)
        {
            return current;
        }

        // 当前列被隐藏：在同一行里找第一个可见列代替，scrollTo 对隐藏列不会滚动。
        const int columnCount = view->model()->columnCount(current.parent());
        for (int column = 0; column < columnCount; ++column)
        {
            const QModelIndex sibling = current.siblingAtColumn(column);
            if (view->visualRect(sibling).width() > 0)
            {
                return sibling;
            }
        }
        return QModelIndex();
    }

    // isRowVerticallyVisible 作用：判断锚点所在行是否至少有一部分落在视口纵向范围内。
    // - 调用方式：setGuidance 在改动说明条之前调用；
    // - 入参 view：表格视图；入参 anchor：currentRowAnchor 求得的锚点；
    // - 返回：行与视口纵向有交集时为 true；只看纵向，横向滚出视口的列不影响结果。
    bool isRowVerticallyVisible(const QAbstractItemView* view, const QModelIndex& anchor)
    {
        if (view == nullptr || view->viewport() == nullptr || !anchor.isValid())
        {
            return false;
        }
        const QRect cellRect = view->visualRect(anchor);
        if (cellRect.height() <= 0)
        {
            return false;
        }
        return cellRect.bottom() >= 0 && cellRect.top() < view->viewport()->height();
    }
}

namespace ks::ui
{
    // ==================== VerdictGuidancePreference ====================

    VerdictGuidancePreference& VerdictGuidancePreference::instance()
    {
        // 单例不设父对象、进程退出前不销毁：说明条与设置页在任何时候连接或断开都不会碰到已析构对象。
        static VerdictGuidancePreference* const preference = new VerdictGuidancePreference();
        return *preference;
    }

    VerdictGuidancePreference::VerdictGuidancePreference(QObject* parent)
        : QObject(parent)
    {
        // 首次访问时读取一次；没有保存过（默认）视为显示。
        QSettings settings; // settings：默认设置（HKCU\Software\Ksword\Ksword5.1）。
        const bool hidden = settings.value(QString::fromLatin1(kStripHiddenKey), false).toBool(); // hidden：用户是否关闭过说明条。
        m_guidanceVisible = !hidden;
    }

    bool VerdictGuidancePreference::isGuidanceVisible() const
    {
        return m_guidanceVisible;
    }

    void VerdictGuidancePreference::setGuidanceVisible(const bool visible)
    {
        // 值没变：不写设置也不广播，避免设置页“应用”时重复刷新所有说明条。
        if (m_guidanceVisible == visible)
        {
            return;
        }
        m_guidanceVisible = visible;
        writeHiddenSetting(!visible);
        emit guidanceVisibleChanged(visible);
    }

    void VerdictGuidancePreference::writeHiddenSetting(const bool hidden)
    {
        // 救援实例不写任何持久状态：本次运行照常关闭说明条，下次启动恢复已保存的偏好。
        const QCoreApplication* const application = QCoreApplication::instance(); // application：当前应用对象。
        if (application != nullptr && application->property("ksword_rescue_desktop").toBool())
        {
            return;
        }

        // 关闭时写入标记；重新打开时删除该值，回到“没有保存过”的默认状态。
        QSettings settings; // settings：默认设置。
        if (hidden)
        {
            settings.setValue(QString::fromLatin1(kStripHiddenKey), true);
        }
        else
        {
            settings.remove(QString::fromLatin1(kStripHiddenKey));
        }
    }

    // ==================== VerdictGuidanceStrip ====================

    VerdictGuidanceStrip::VerdictGuidanceStrip(QWidget* parent)
        : QWidget(parent)
    {
        // 共享工具带底面：与页面工具行同一套圆角底色，主题变化由 StylePrimaryToolbar 的绑定刷新。
        setObjectName(QStringLiteral("ksVerdictGuidanceStrip"));
        StylePrimaryToolbar(this);

        // 根布局：左侧文字列占满剩余宽度，右侧关闭按钮贴右上角。
        auto* rootLayout = new QHBoxLayout(this);
        rootLayout->setContentsMargins(kTextLeftMargin, kButtonInset, kButtonInset, kButtonInset);
        rootLayout->setSpacing(kTextButtonSpacing);

        // 文字列：原因在上、建议在下，上下各再留 kTextVerticalMargin，与改动前的 6px 留白一致。
        auto* textLayout = new QVBoxLayout();
        textLayout->setContentsMargins(0, kTextVerticalMargin, 0, kTextVerticalMargin);
        textLayout->setSpacing(kLineSpacing);

        // 原因行：纯文本、自动换行、可用鼠标选中复制（路径等证据常需要复制出去核对）。
        m_whyLabel = new QLabel(this);
        m_whyLabel->setWordWrap(true);
        m_whyLabel->setTextFormat(Qt::PlainText);
        m_whyLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);

        // 建议行：与原因行同样的文字属性，建议为空时单独隐藏。
        m_adviceLabel = new QLabel(this);
        m_adviceLabel->setWordWrap(true);
        m_adviceLabel->setTextFormat(Qt::PlainText);
        m_adviceLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        textLayout->addWidget(m_whyLabel);
        textLayout->addWidget(m_adviceLabel);
        rootLayout->addLayout(textLayout, 1);

        // 关闭按钮：共享中性扁平按钮 + 单色主题图标 + 紧凑图标尺寸（28/16）；
        // 只接受键盘 Tab 焦点，鼠标点击不抢走表格焦点；悬停说明写明后果与重新打开的位置。
        m_closeButton = new QToolButton(this);
        ApplyFlatButtonTheme(m_closeButton, FlatButtonTone::Neutral, FlatButtonAppearance::Flat);
        SetThemeButtonIcon(m_closeButton, QIcon(QString::fromLatin1(kCloseIconPath)));
        KswordTheme::ApplyCompactIconButtonMetrics(m_closeButton);
        m_closeButton->setAutoRaise(true);
        m_closeButton->setFocusPolicy(Qt::TabFocus);
        retranslateCloseButton();
        rootLayout->addWidget(m_closeButton, 0, Qt::AlignTop);

        // 点击关闭：写全局偏好，偏好广播让所有列表页的说明条（包括本条）一起隐藏。
        connect(m_closeButton, &QToolButton::clicked, this, []()
        {
            VerdictGuidancePreference::instance().setGuidanceVisible(false);
        });

        // 订阅全局偏好：别处关闭或设置页重新打开时，本条按当前内容重新决定显隐。
        connect(&VerdictGuidancePreference::instance(), &VerdictGuidancePreference::guidanceVisibleChanged,
            this, [this](const bool /*visible*/)
            {
                syncPreferenceVisibility();
            });

        // 默认显式隐藏：父页面显示时不会把它带出来，表格下方不留空白带。
        setVisible(false);
    }

    void VerdictGuidanceStrip::setGuidance(
        const VerdictLevel level,
        const QString& why,
        const QString& advice,
        QAbstractItemView* view)
    {
        // 记住所属表格：偏好重新打开时要用它把当前行滚回可见区。
        m_view = view;

        // whyText/adviceText：去掉首尾空白后的新内容；没有原因时建议一并丢弃。
        const QString whyText = why.trimmed();
        const QString adviceText = whyText.isEmpty() ? QString() : advice.trimmed();
        // hasGuidance：新内容是否有说明；shouldShow：有说明且用户没有关闭说明条；wasShown：当前是否处于显示状态。
        const bool hasGuidance = !whyText.isEmpty();
        const bool shouldShow = hasGuidance && VerdictGuidancePreference::instance().isGuidanceVisible();
        const bool wasShown = !isHidden();
        const VerdictLevel newLevel = hasGuidance ? level : VerdictLevel::NotChecked;

        // 内容与等级都没变（周期刷新的常见情况）：不碰控件，不重新布局，也不滚动表格。
        const bool textChanged = whyText != m_whyText || adviceText != m_adviceText;
        const bool visibilityChanged = wasShown != shouldShow;
        if (!textChanged && !visibilityChanged && newLevel == m_level)
        {
            return;
        }

        // 说明条高度可能变化（出现、消失、或显示中换了文字）：趁表格还是旧高度，
        // 记下当前行此刻是否可见；原本就不在可见区的行不去拉回，避免打断用户滚动。
        const bool heightMayChange = visibilityChanged || (shouldShow && textChanged);
        const QModelIndex anchor = heightMayChange ? currentRowAnchor(view) : QModelIndex();
        const bool keepRowVisible = anchor.isValid() && isRowVerticallyVisible(view, anchor);

        // 保存原文并重写两行文字（偏好关闭时也保存，重新打开可直接显示），再切换整条显隐。
        m_level = newLevel;
        m_whyText = whyText;
        m_adviceText = adviceText;
        renderTexts();
        if (visibilityChanged)
        {
            setVisible(shouldShow);
            // 出现时先消费本条主题绑定，首帧直接使用当前主题底色；页面不可见时留给首次显示处理。
            if (shouldShow && isVisible())
            {
                PrepareWidgetThemeBindingsForShow(this);
            }
        }

        // 布局完成后把原本可见的当前行滚回可见区。
        if (keepRowVisible)
        {
            scheduleKeepRowVisible(view, anchor);
        }
    }

    void VerdictGuidanceStrip::changeEvent(QEvent* event)
    {
        // 语言切换：只按新语言重拼前缀与按钮提示；原因/建议正文由调用方下次刷新时按新语言给出。
        if (event != nullptr && event->type() == QEvent::LanguageChange)
        {
            renderTexts();
            retranslateCloseButton();
        }
        QWidget::changeEvent(event);
    }

    void VerdictGuidanceStrip::renderTexts()
    {
        // 没有说明时整条已隐藏，标签保持原样即可。
        if (m_whyText.isEmpty())
        {
            return;
        }

        // 原因行按判定着色：高危红、可疑橙；提示与其它等级用正文色，避免整条说明花哨。
        StatusRole whyRole = StatusRole::None;
        if (m_level == VerdictLevel::Danger)
        {
            whyRole = StatusRole::Error;
        }
        else if (m_level == VerdictLevel::Suspicious)
        {
            whyRole = StatusRole::Warning;
        }
        ApplyStatusRole(m_whyLabel, whyRole);
        m_whyLabel->setText(ks::i18n::sourceText(QStringLiteral("原因：%1")).arg(m_whyText));

        // 建议行：有建议才显示；为空时隐藏，整条只剩原因一行。
        const bool hasAdvice = !m_adviceText.isEmpty();
        m_adviceLabel->setText(hasAdvice
            ? ks::i18n::sourceText(QStringLiteral("建议：%1")).arg(m_adviceText)
            : QString());
        m_adviceLabel->setVisible(hasAdvice);
    }

    void VerdictGuidanceStrip::retranslateCloseButton()
    {
        if (m_closeButton == nullptr)
        {
            return;
        }

        // closeTip：悬停提示与无障碍名称共用一句，写明作用范围与重新打开的位置。
        const QString closeTip = ks::i18n::sourceText(
            QStringLiteral("所有列表都不再显示原因与建议，可在设置-外观中重新开启"));
        m_closeButton->setToolTip(closeTip);
        m_closeButton->setAccessibleName(closeTip);
    }

    void VerdictGuidanceStrip::syncPreferenceVisibility()
    {
        // shouldShow：有说明且偏好允许显示；wasShown：本条当前是否处于显示状态。
        const bool shouldShow = !m_whyText.isEmpty() && VerdictGuidancePreference::instance().isGuidanceVisible();
        const bool wasShown = !isHidden();
        if (shouldShow == wasShown)
        {
            return;
        }

        // view：最近一次说明所属的表格（可能已销毁）。重新出现会让表格变矮：
        // 趁表格还是旧高度记下当前行是否可见；关闭时表格变高，当前行不会被挡住，不需要滚动。
        QAbstractItemView* const view = m_view.data();
        const QModelIndex anchor = shouldShow ? currentRowAnchor(view) : QModelIndex();
        const bool keepRowVisible = anchor.isValid() && isRowVerticallyVisible(view, anchor);

        // 键盘按下关闭按钮时焦点在按钮上：先还给表格，隐藏后焦点不会跳到页面别处。
        if (!shouldShow && m_closeButton != nullptr && m_closeButton->hasFocus()
            && view != nullptr && view->isVisible())
        {
            view->setFocus(Qt::OtherFocusReason);
        }

        setVisible(shouldShow);
        // 重新出现时先消费本条主题绑定，首帧直接使用当前主题底色；页面不可见时留给首次显示处理。
        if (shouldShow && isVisible())
        {
            PrepareWidgetThemeBindingsForShow(this);
        }
        if (keepRowVisible)
        {
            scheduleKeepRowVisible(view, anchor);
        }
    }

    void VerdictGuidanceStrip::scheduleKeepRowVisible(QAbstractItemView* view, const QModelIndex& anchor)
    {
        if (view == nullptr || !anchor.isValid())
        {
            return;
        }

        // viewGuard/anchorGuard：回调执行时确认视图仍存活、锚点未因模型重置或删行失效。
        const QPointer<QAbstractItemView> viewGuard(view);
        const QPersistentModelIndex anchorGuard(anchor);

        // 显隐与换行都会投递布局请求；零延时回调排在它之后执行，此时表格已是新高度。
        QTimer::singleShot(0, this, [viewGuard, anchorGuard]() {
            if (viewGuard == nullptr || !anchorGuard.isValid() || anchorGuard.model() != viewGuard->model())
            {
                return;
            }

            // 期间用户换了当前行：新行会再走一次 setGuidance，这里不再滚动。
            const QModelIndex current = viewGuard->currentIndex();
            if (!current.isValid()
                || current.row() != anchorGuard.row()
                || current.parent() != anchorGuard.parent())
            {
                return;
            }

            // 只纵向滚回：记下横向位置，scrollTo 之后恢复，避免表格横向跳到锚点列。
            QScrollBar* horizontalBar = viewGuard->horizontalScrollBar();
            const int horizontalValue = horizontalBar != nullptr ? horizontalBar->value() : 0;
            viewGuard->scrollTo(anchorGuard, QAbstractItemView::EnsureVisible);
            if (horizontalBar != nullptr && horizontalBar->value() != horizontalValue)
            {
                horizontalBar->setValue(horizontalValue);
            }
        });
    }
}
