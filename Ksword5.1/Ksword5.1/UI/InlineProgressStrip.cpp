#include "InlineProgressStrip.h"

#include "CollectionSummaryLine.h"
#include "ThemeStatusRole.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QEvent>
#include <QHBoxLayout>
#include <QHideEvent>
#include <QIcon>
#include <QLabel>
#include <QLocale>
#include <QPointer>
#include <QProgressBar>
#include <QShowEvent>
#include <QSizePolicy>
#include <QTimer>
#include <QToolButton>

#include <algorithm>

namespace ks::ui
{
    namespace
    {
        // kBarScale：确定进度换算到 QProgressBar 整数范围的刻度，总量超过 int 也能正确显示比例。
        constexpr int kBarScale = 10000;
        // kMinimumBarWidth：窄窗口下进度轨道保留的最小宽度。
        constexpr int kMinimumBarWidth = 96;
        // kMinimumStageWidth：阶段文字可压缩到的最小宽度，超长无空格文字不会撑宽页面。
        constexpr int kMinimumStageWidth = 48;
        // kElapsedTickSlackMs：按整秒刷新时多等的毫秒数，保证刷新落在新的一秒之后。
        constexpr int kElapsedTickSlackMs = 5;

        // defaultCancelToolTip 作用：返回当前语言下的默认取消说明。
        // 返回：已翻译的一句话悬停说明。
        QString defaultCancelToolTip()
        {
            return ks::i18n::sourceText(QStringLiteral("停止正在进行的操作，结果可能不完整"));
        }
    }

    InlineProgressStrip::InlineProgressStrip(QWidget* parent)
        : QWidget(parent)
    {
        setObjectName(QStringLiteral("ksInlineProgressStrip"));

        // 根布局：单行、零外边距，留白交给宿主布局；控件间距沿用普通动作间距 8px。
        auto* layout = new QHBoxLayout(this);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(8);

        // 阶段文字：自动换行，次级文字色由全局语义状态色下发，控件不持有样式表。
        m_stageLabel = new QLabel(this);
        m_stageLabel->setObjectName(QStringLiteral("ksInlineProgressStage"));
        m_stageLabel->setWordWrap(true);
        m_stageLabel->setMinimumWidth(kMinimumStageWidth);
        m_stageLabel->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
        m_stageLabel->hide();
        ApplyStatusRole(m_stageLabel, StatusRole::Idle);

        // 进度条：关闭内置文字，由标准主题绘制 6px 细轨道；初始为忙碌滑块。
        m_bar = new QProgressBar(this);
        m_bar->setObjectName(QStringLiteral("ksInlineProgressBar"));
        m_bar->setTextVisible(false);
        m_bar->setRange(0, 0);
        m_bar->setMinimumWidth(kMinimumBarWidth);
        m_bar->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);

        // 数值：右对齐的计数/百分比与用时，写在进度条外侧。
        m_valueLabel = new QLabel(this);
        m_valueLabel->setObjectName(QStringLiteral("ksInlineProgressValue"));
        m_valueLabel->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
        m_valueLabel->setSizePolicy(QSizePolicy::Minimum, QSizePolicy::Preferred);
        m_valueLabel->hide();

        // 取消按钮：纯图标加悬停说明，紧凑图标尺寸与共享中性实底；没有取消回调时隐藏。
        m_cancelButton = new QToolButton(this);
        m_cancelButton->setObjectName(QStringLiteral("ksInlineProgressCancel"));
        m_cancelButton->setIcon(QIcon(QStringLiteral(":/Icon/process_stop.svg")));
        KswordTheme::ApplyCompactIconButtonMetrics(m_cancelButton);
        ApplyFlatButtonTheme(m_cancelButton, FlatButtonTone::Neutral, FlatButtonAppearance::Solid);
        m_cancelButton->hide();
        connect(m_cancelButton, &QToolButton::clicked, this, [this]()
        {
            handleCancelClicked();
        });

        // 阶段文字与进度条按 2:3 分配剩余宽度；数值与按钮按内容宽度靠右。
        layout->addWidget(m_stageLabel, 2);
        layout->addWidget(m_bar, 3, Qt::AlignVCenter);
        layout->addWidget(m_valueLabel, 0, Qt::AlignVCenter);
        layout->addWidget(m_cancelButton, 0, Qt::AlignVCenter);

        // 延迟显示计时器：start() 后到期仍在运行才显示，短操作不闪烁。
        m_showTimer = new QTimer(this);
        m_showTimer->setSingleShot(true);
        connect(m_showTimer, &QTimer::timeout, this, [this]()
        {
            revealAfterDelay();
        });

        // 用时计时器：单次触发，每次按下一个整秒边界重新安排，只在可见时运行。
        m_elapsedTimer = new QTimer(this);
        m_elapsedTimer->setSingleShot(true);
        connect(m_elapsedTimer, &QTimer::timeout, this, [this]()
        {
            refreshValueText();
            scheduleElapsedTick();
        });

        // 默认隐藏：宿主显示时本行不占位，直到 start() 的延迟到期。
        refreshCancelButton();
        hide();
    }

    InlineProgressStrip::~InlineProgressStrip() = default;

    void InlineProgressStrip::start(const QString& stageText, const qint64 total)
    {
        // 重置本次操作的全部状态，用时从现在开始计算。
        m_active = true;
        m_cancelRequested = false;
        m_stageText = stageText;
        m_stageIndex = -1;
        m_stageCount = -1;
        m_done = 0;
        m_total = std::max<qint64>(0, total);
        m_valueMinimumWidth = 0;
        m_valueLabel->setMinimumWidth(0);
        m_clock.start();
        m_elapsedTimer->stop();

        // 先把内容准备好，显示时首帧即为正确状态。
        applyBarRange();
        refreshStageText();
        refreshValueText();
        refreshCancelButton();

        // 已显示（重新开始）时保持显示，只重新安排用时刷新。
        if (!isHidden())
        {
            m_showTimer->stop();
            scheduleElapsedTick();
            return;
        }

        // 未显示时按延迟显示；延迟为 0 立即显示。
        if (m_showDelayMs <= 0)
        {
            m_showTimer->stop();
            show();
            return;
        }
        m_showTimer->start(m_showDelayMs);
    }

    void InlineProgressStrip::setStage(const QString& stageText)
    {
        // 已结束的操作不接受迟到的阶段更新，避免重新打开进度行。
        if (!m_active || stageText == m_stageText)
        {
            return;
        }
        m_stageText = stageText;
        refreshStageText();
    }

    void InlineProgressStrip::setProgress(const qint64 done, const qint64 total)
    {
        // 已结束的操作不接受迟到的计数更新。
        if (!m_active)
        {
            return;
        }
        m_done = std::max<qint64>(0, done);
        m_total = std::max<qint64>(0, total);
        applyBarRange();
        refreshValueText();
    }

    void InlineProgressStrip::setProgress(const AsyncProgress& progress)
    {
        // 已结束的操作不接受迟到的进度投递。
        if (!m_active)
        {
            return;
        }

        // 阶段文字：只有提供且发生变化时才重新翻译，计数更新不重复查语言包。
        bool stageChanged = false;
        if (!progress.stageSource.isEmpty() && progress.stageSource != m_stageText)
        {
            m_stageText = progress.stageSource;
            stageChanged = true;
        }

        // 阶段序号：无效组合统一视为没有阶段信息。
        const int stageIndex = progress.hasStage() ? progress.stageIndex : -1;
        const int stageCount = progress.hasStage() ? progress.stageCount : -1;
        if (stageIndex != m_stageIndex || stageCount != m_stageCount)
        {
            m_stageIndex = stageIndex;
            m_stageCount = stageCount;
            stageChanged = true;
        }

        // 计数与进度条：总量未知但有阶段信息时由 applyBarRange 按阶段比例显示。
        m_done = std::max<qint64>(0, progress.done);
        m_total = std::max<qint64>(0, progress.total);
        applyBarRange();
        if (stageChanged)
        {
            refreshStageText();
        }
        refreshValueText();
    }

    void InlineProgressStrip::setCancelHandler(std::function<void()> handler)
    {
        // 回调决定按钮是否出现；空函数隐藏按钮。
        m_cancelHandler = std::move(handler);
        refreshCancelButton();
    }

    void InlineProgressStrip::setCancelToolTip(const QString& toolTip)
    {
        // 空字符串恢复默认说明。
        m_cancelToolTip = toolTip;
        refreshCancelButton();
    }

    void InlineProgressStrip::setValueFormat(const ValueFormat format)
    {
        if (m_valueFormat == format)
        {
            return;
        }
        m_valueFormat = format;
        refreshValueText();
    }

    void InlineProgressStrip::setUnknownTotalCountText(const QString& sourcePattern)
    {
        // 只保存源文，显示时按当前语言翻译，语言切换后自然更新。
        if (m_unknownTotalCountText == sourcePattern)
        {
            return;
        }
        m_unknownTotalCountText = sourcePattern;
        refreshValueText();
    }

    void InlineProgressStrip::setShowDelay(const int milliseconds)
    {
        // 负数按 0 处理，即 start() 后立即显示。
        m_showDelayMs = std::max(0, milliseconds);
    }

    void InlineProgressStrip::finish()
    {
        // 结束本次操作：停掉全部计时器并立即隐藏，迟到的进度会被 m_active 拦下。
        m_active = false;
        m_cancelRequested = false;
        m_showTimer->stop();
        m_elapsedTimer->stop();
        hide();
        refreshCancelButton();
    }

    bool InlineProgressStrip::isActive() const
    {
        return m_active;
    }

    qint64 InlineProgressStrip::elapsedMilliseconds() const
    {
        // 未运行时返回 0，避免把上一次操作的用时当作当前用时。
        if (!m_active || !m_clock.isValid())
        {
            return 0;
        }
        return m_clock.elapsed();
    }

    void InlineProgressStrip::showEvent(QShowEvent* event)
    {
        QWidget::showEvent(event);
        // 重新可见时先补齐用时文字，再恢复按秒刷新。
        if (m_active)
        {
            refreshValueText();
            scheduleElapsedTick();
        }
    }

    void InlineProgressStrip::hideEvent(QHideEvent* event)
    {
        QWidget::hideEvent(event);
        // 自身或宿主页面隐藏时停止用时刷新，后台页面不空转。
        m_elapsedTimer->stop();
    }

    void InlineProgressStrip::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        // 语言切换：阶段文字按源文重新翻译，用时单位与按钮说明同步更新。
        if (event != nullptr && event->type() == QEvent::LanguageChange)
        {
            refreshStageText();
            refreshValueText();
            refreshCancelButton();
        }
    }

    void InlineProgressStrip::revealAfterDelay()
    {
        // 延迟期间已经 finish() 的操作不再显示。
        if (!m_active)
        {
            return;
        }
        refreshValueText();
        show();
    }

    void InlineProgressStrip::scheduleElapsedTick()
    {
        // 只在运行且可见时安排刷新；否则停掉计时器。
        if (!m_active || !isVisible() || !m_clock.isValid())
        {
            m_elapsedTimer->stop();
            return;
        }

        // 对齐到下一个整秒边界，显示的秒数不会因计时器漂移而跳号。
        const qint64 elapsed = m_clock.elapsed();
        const int untilNextSecond = static_cast<int>(1000 - (elapsed % 1000)) + kElapsedTickSlackMs;
        m_elapsedTimer->start(untilNextSecond);
    }

    void InlineProgressStrip::applyBarRange()
    {
        // fraction：确定进度比例；小于 0 表示总量与阶段都未知，使用忙碌滑块。
        double fraction = -1.0;
        if (m_total > 0)
        {
            const qint64 done = qBound<qint64>(0, m_done, m_total);
            fraction = static_cast<double>(done) / static_cast<double>(m_total);
        }
        else if (m_stageIndex >= 0 && m_stageCount > 0)
        {
            // 只有阶段信息时，按已完成的阶段数换算比例。
            const int finishedStages = std::min(m_stageIndex, m_stageCount);
            fraction = static_cast<double>(finishedStages) / static_cast<double>(m_stageCount);
        }

        // 忙碌滑块：range(0,0) 交给标准主题绘制动画，只在范围变化时写入。
        if (fraction < 0.0)
        {
            if (m_bar->minimum() != 0 || m_bar->maximum() != 0)
            {
                m_bar->setRange(0, 0);
            }
            return;
        }

        // 确定进度：固定刻度换算，QProgressBar 对相同值不会重复重绘。
        if (m_bar->minimum() != 0 || m_bar->maximum() != kBarScale)
        {
            m_bar->setRange(0, kBarScale);
        }
        const double bounded = std::clamp(fraction, 0.0, 1.0);
        m_bar->setValue(static_cast<int>(bounded * kBarScale + 0.5));
    }

    void InlineProgressStrip::refreshStageText()
    {
        // 阶段文字统一经 displayText：中文源文与上一种语言的已译文字都能翻成当前语言。
        QString text;
        if (!m_stageText.isEmpty())
        {
            text = ks::i18n::displayText(m_stageText);
        }

        // 有阶段信息时追加“（第几/共几）”，序号从 1 开始显示。
        if (m_stageIndex >= 0 && m_stageCount > 0)
        {
            const int currentStage = std::min(m_stageIndex + 1, m_stageCount);
            text = CollectionSummaryLine::formatStageProgress(text, currentStage, m_stageCount);
        }

        // 只在文字变化时写入；空文字隐藏标签，把宽度让给进度条。
        if (m_stageLabel->text() != text)
        {
            m_stageLabel->setText(text);
        }
        m_stageLabel->setVisible(!text.isEmpty());
        m_bar->setAccessibleName(text);
    }

    void InlineProgressStrip::refreshValueText()
    {
        // 计数部分：总量已知时写“已完成/总量”或百分比；未知时不写计数。
        QString value;
        if (m_total > 0)
        {
            const qint64 done = qBound<qint64>(0, m_done, m_total);
            if (m_valueFormat == ValueFormat::Percent)
            {
                // 向下取整，只有全部完成才显示 100%。
                const qint64 percent = (done * 100) / m_total;
                value = QStringLiteral("%1%").arg(percent);
            }
            else
            {
                const QLocale locale;
                value = locale.toString(done) + QStringLiteral("/") + locale.toString(m_total);
            }
        }
        else if (!m_unknownTotalCountText.isEmpty() && m_done > 0)
        {
            // 总量未知但页面登记了计数写法：显示“已读 N 条”一类的已完成量。
            value = ks::i18n::sourceText(m_unknownTotalCountText).arg(QLocale().toString(m_done));
        }

        // 用时部分：满 1 秒后才显示，避免短操作出现“0 秒”。
        const qint64 seconds = (m_active && m_clock.isValid()) ? m_clock.elapsed() / 1000 : 0;
        if (seconds >= 1)
        {
            const QString elapsedText = ks::i18n::sourceText(QStringLiteral("%1 秒")).arg(seconds);
            if (value.isEmpty())
            {
                value = elapsedText;
            }
            else
            {
                value += QStringLiteral(" · ") + elapsedText;
            }
        }

        // 写入文字；空文字隐藏标签。
        if (m_valueLabel->text() != value)
        {
            m_valueLabel->setText(value);
        }
        m_valueLabel->setVisible(!value.isEmpty());

        // 宽度只增不减：秒数与计数位数变化时进度条不来回伸缩，start() 时重置。
        if (!value.isEmpty())
        {
            const int width = m_valueLabel->sizeHint().width();
            if (width > m_valueMinimumWidth)
            {
                m_valueMinimumWidth = width;
                m_valueLabel->setMinimumWidth(width);
            }
        }
    }

    void InlineProgressStrip::refreshCancelButton()
    {
        // 显隐由是否设置取消回调决定；可用状态只在运行中且尚未点过取消时为真。
        m_cancelButton->setVisible(static_cast<bool>(m_cancelHandler));
        m_cancelButton->setEnabled(m_active && !m_cancelRequested);

        // 悬停说明：页面自定义优先，否则使用默认说明。
        QString toolTip = m_cancelToolTip;
        if (toolTip.isEmpty())
        {
            toolTip = defaultCancelToolTip();
        }
        if (m_cancelButton->toolTip() != toolTip)
        {
            m_cancelButton->setToolTip(toolTip);
        }
    }

    void InlineProgressStrip::handleCancelClicked()
    {
        // 同一次操作只响应一次取消，按钮随即禁用。
        if (!m_active || m_cancelRequested)
        {
            return;
        }
        m_cancelRequested = true;
        refreshCancelButton();

        // 回调可能同步 finish() 或销毁本控件：局部保存回调，调用后先确认控件仍在再发信号。
        const auto handler = m_cancelHandler;
        const QPointer<InlineProgressStrip> guard(this);
        if (handler)
        {
            handler();
        }
        if (!guard.isNull())
        {
            emit cancelRequested();
        }
    }
}
