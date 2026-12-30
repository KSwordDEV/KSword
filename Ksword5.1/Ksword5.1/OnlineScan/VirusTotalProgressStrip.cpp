#include "VirusTotalProgressStrip.h"

// ============================================================
// VirusTotalProgressStrip.cpp
// 作用：实现 VirusTotal 结果窗口顶部进度行的阶段切换、计数更新与限流倒计时。
// 说明：倒计时定时器挂在进度行下，随进度行一起销毁；所有调用都在 UI 线程。
// ============================================================

#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/InlineProgressStrip.h"

#include <QBoxLayout>
#include <QDeadlineTimer>
#include <QList>
#include <QPointer>
#include <QTimer>
#include <QVariant>
#include <QWidget>

#include <algorithm>

namespace ks::online_scan::vt_progress
{
    namespace
    {
        // kCountdownTimerProperty：标记“限流倒计时定时器”的动态属性名（下划线命名，不进入翻译审计）。
        constexpr const char* kCountdownTimerProperty = "vt_retry_countdown_timer";

        // kCountdownIntervalMs：倒计时文字的刷新间隔。
        constexpr int kCountdownIntervalMs = 1000;

        // kStripStretch：进度行在工具行中的伸缩比例，比行尾留白更宽，避免阶段文字过早换行。
        constexpr int kStripStretch = 3;

        // stopRetryCountdown 作用：停止并释放进度行下的全部倒计时定时器。
        // 传入：strip 为进度行（非空）。
        void stopRetryCountdown(ks::ui::InlineProgressStrip* strip)
        {
            const QList<QTimer*> timers = strip->findChildren<QTimer*>(QString(), Qt::FindDirectChildrenOnly);
            for (QTimer* timer : timers)
            {
                // 只处理带标记的倒计时定时器，进度行自身的显示/用时定时器保持不动。
                if (!timer->property(kCountdownTimerProperty).toBool())
                {
                    continue;
                }
                timer->stop();
                timer->deleteLater();
            }
        }
    }

    ks::ui::InlineProgressStrip* createDialogStrip(QWidget* dialog, QBoxLayout* row)
    {
        // 窗口或工具行缺失时不创建，后续查找返回空，扫描流程照常运行。
        if (dialog == nullptr || row == nullptr)
        {
            return nullptr;
        }

        // 进度行默认隐藏不占位；紧跟“调用所有 API”等按钮，运行超过约 400ms 才显示。
        auto* strip = new ks::ui::InlineProgressStrip(dialog);
        row->addWidget(strip, kStripStretch);
        return strip;
    }

    ks::ui::InlineProgressStrip* findDialogStrip(QWidget* dialog)
    {
        // 窗口已关闭（弱指针为空）时直接返回空。
        if (dialog == nullptr)
        {
            return nullptr;
        }
        return dialog->findChild<ks::ui::InlineProgressStrip*>(QString(), Qt::FindDirectChildrenOnly);
    }

    AllApiPosition allApiPosition(const QObject* scanner, const bool allApisMode, const qsizetype queuedAllApis)
    {
        // position：默认不显示序号。
        AllApiPosition position;
        if (scanner == nullptr || !allApisMode)
        {
            return position;
        }

        // 当前序号 = 总数 - 队列剩余 - 1；队列尚未开始出队时结果为负，不显示序号。
        const int total = scanner->property(kAllApiTotalProperty).toInt();
        const int index = total - static_cast<int>(queuedAllApis) - 1;
        if (total > 1 && index >= 0 && index < total)
        {
            position.index = index;
            position.count = total;
        }
        return position;
    }

    void showStage(
        ks::ui::InlineProgressStrip* strip,
        const QString& stageText,
        const qint64 done,
        const qint64 total,
        const bool percent,
        const AllApiPosition& position)
    {
        if (strip == nullptr)
        {
            return;
        }

        // 进入新阶段即结束限流等待提示。
        stopRetryCountdown(strip);
        strip->setValueFormat(percent
            ? ks::ui::InlineProgressStrip::ValueFormat::Percent
            : ks::ui::InlineProgressStrip::ValueFormat::Count);

        // 未运行时开始新一轮（重置用时）；串行模式下各 API 之间保持同一轮，用时连续累计。
        if (!strip->isActive())
        {
            strip->start(stageText, total);
        }

        // progress：本阶段快照；全部 API 模式下附带“第几个/共几个”。
        ks::ui::AsyncProgress progress;
        progress.done = done;
        progress.total = total;
        progress.stageSource = stageText;
        if (position.count > 1 && position.index >= 0)
        {
            progress.stageIndex = position.index;
            progress.stageCount = position.count;
        }
        strip->setProgress(progress);
    }

    void updateCount(ks::ui::InlineProgressStrip* strip, const qint64 done, const qint64 total)
    {
        // 进度行自身会忽略未运行时的更新，这里只做空指针保护。
        if (strip == nullptr)
        {
            return;
        }
        strip->setProgress(done, total);
    }

    void startRetryCountdown(ks::ui::InlineProgressStrip* strip, const int delayMs)
    {
        // 只在进度行运行时显示倒计时；未运行（例如窗口刚重建）时不重新打开进度行。
        if (strip == nullptr || !strip->isActive())
        {
            return;
        }
        stopRetryCountdown(strip);

        // countdownTimer：每秒刷新剩余秒数，挂在进度行下随之销毁。
        auto* countdownTimer = new QTimer(strip);
        countdownTimer->setProperty(kCountdownTimerProperty, true);
        countdownTimer->setInterval(kCountdownIntervalMs);

        // deadline：本次重试的截止时刻；guard：进度行弱指针，定时器回调前核对存活。
        const QDeadlineTimer deadline(std::max(0, delayMs));
        const QPointer<ks::ui::InlineProgressStrip> guard(strip);
        const QPointer<QTimer> timerGuard(countdownTimer);
        const auto refreshCountdown = [guard, timerGuard, deadline]()
        {
            if (guard.isNull())
            {
                return;
            }

            // 剩余秒数向上取整；到点后停在 0，等待重试请求切换到下一阶段。
            const qint64 remainingMs = std::max<qint64>(0, deadline.remainingTime());
            const qint64 remainingSeconds = (remainingMs + 999) / 1000;
            guard->setStage(ks::i18n::sourceText(QStringLiteral("VirusTotal 限流，%1 秒后重试")).arg(remainingSeconds));
            if (remainingMs <= 0 && !timerGuard.isNull())
            {
                timerGuard->stop();
            }
        };
        QObject::connect(countdownTimer, &QTimer::timeout, strip, refreshCountdown);

        // 等待期间没有可计数的工作量：切换为忙碌滑块，并立即写出第一条剩余秒数。
        strip->setProgress(0, 0);
        refreshCountdown();
        countdownTimer->start();
    }

    void finish(ks::ui::InlineProgressStrip* strip)
    {
        if (strip == nullptr)
        {
            return;
        }
        stopRetryCountdown(strip);
        strip->finish();
    }
}
