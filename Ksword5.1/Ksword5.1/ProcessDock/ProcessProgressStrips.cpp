#include "ProcessProgressStrips.h"

// ============================================================
// ProcessProgressStrips.cpp
// 作用：实现进程详情模块页与进程列表页的页内进度行查找、创建、取消标记和签名校验进度。
// 约束：
// - 不改共享 InlineProgressStrip 的 objectName，用动态属性区分各条进度行；
// - 所有函数只在 UI 线程调用；取消标记本身是原子量，worker 线程只读取它。
// ============================================================

#include "../UI/InlineProgressStrip.h"
#include "../UI/InlineProgressRun.h"
#include "../UI/InlineProgressStripHost.h"

#include <QBoxLayout>
#include <QCoreApplication>
#include <QLayoutItem>
#include <QMetaObject>
#include <QList>
#include <QObject>
#include <QString>
#include <QTimer>
#include <QVariant>
#include <QWidget>

#include <algorithm>
#include <utility>

namespace process_progress_strips
{
    namespace
    {
        // kModuleTabTaskProperty：模块页进度行上记录操作类别的动态属性名。
        constexpr const char* kModuleTabTaskProperty = "ks_module_tab_task";
        // kSignatureFillProperty：进程列表页“签名校验”进度行的标记属性名。
        constexpr const char* kSignatureFillProperty = "ks_signature_fill_strip";
        // kSignatureFillVerifiedProperty：上一次统计到的已校验数量，用于判断这一轮是否有进展。
        constexpr const char* kSignatureFillVerifiedProperty = "ks_signature_fill_verified";
        // kSignatureFillMarkerValue：签名校验进度行标记属性的取值。
        constexpr int kSignatureFillMarkerValue = 1;
        // kStallWindowCycles：连续多少个刷新周期没有进展就收起签名校验进度行。
        constexpr int kStallWindowCycles = 3;
        // kStallWindowMinimumMs：停滞判断窗口的下限，刷新间隔很短时避免进度行频繁开合。
        constexpr qint64 kStallWindowMinimumMs = 5000;
        // kStallWindowMaximumMs：停滞判断窗口的上限，刷新间隔很长时也能在几分钟内收起。
        constexpr qint64 kStallWindowMaximumMs = 300000;
        // kRelayThrottleMs：后台计数投递的合并间隔（毫秒），与 AsyncOperation 的进度合并窗口一致。
        constexpr qint64 kRelayThrottleMs = 100;
        // kStripRunOwnerTag：StripRun 开始新一轮时写入的所有者标签，只用于区分本模块发起的轮次。
        constexpr const char* kStripRunOwnerTag = "process_strip_run";

        // signatureFillWatchdogName 作用：返回签名校验停滞计时器的 objectName。
        // 返回：固定标识字符串（小写下划线，不属于界面文字）。
        QString signatureFillWatchdogName()
        {
            return QStringLiteral("ks_signature_fill_watchdog");
        }

        // runCancelHolderName 作用：返回取消标记持有者的 objectName。
        // 返回：固定标识字符串（小写下划线，不属于界面文字）。
        QString runCancelHolderName()
        {
            return QStringLiteral("ks_progress_run_cancel");
        }

        // ============================================================
        // RunCancelHolder
        // 作用：挂在进度行下的取消标记持有者；析构时把本轮标记置位。
        // 调用方式：BeginStripRunCancel 创建，EndStripRunCancel 或进度行销毁时随之析构；
        //          窗口关闭时进度行随窗口销毁，仍在运行的后台扫描因此尽快结束。
        // ============================================================
        class RunCancelHolder final : public QObject
        {
        public:
            // 构造函数作用：登记父对象与本轮取消标记，并设置固定 objectName 便于查找。
            // 传入：parent 为进度行；flag 为本轮取消标记。
            RunCancelHolder(QObject* parent, RunCancelFlag flag)
                : QObject(parent)
                , m_flag(std::move(flag))
            {
                setObjectName(runCancelHolderName());
            }

            // 析构函数作用：置位本轮取消标记，通知仍在运行的后台扫描停止。
            ~RunCancelHolder() override
            {
                if (m_flag)
                {
                    m_flag->store(true);
                }
            }

        private:
            RunCancelFlag m_flag; // m_flag：本轮运行的取消标记，与 worker 共享。
        };

        // findStripByProperty 作用：在宿主的直接子控件中查找带指定标记属性值的进度行。
        // 传入：host 为宿主页面；propertyName 为标记属性名；expectedValue 为期望的属性值。
        // 传出：找到返回进度行，否则返回 nullptr。
        ks::ui::InlineProgressStrip* findStripByProperty(
            QWidget* host,
            const char* propertyName,
            const int expectedValue)
        {
            if (host == nullptr)
            {
                return nullptr;
            }

            // 只看直接子控件：进度行都由本模块直接挂在页面下，不需要递归整棵控件树。
            const QList<ks::ui::InlineProgressStrip*> strips =
                host->findChildren<ks::ui::InlineProgressStrip*>(QString(), Qt::FindDirectChildrenOnly);
            for (ks::ui::InlineProgressStrip* strip : strips)
            {
                const QVariant value = strip->property(propertyName);
                if (value.isValid() && value.toInt() == expectedValue)
                {
                    return strip;
                }
            }
            return nullptr;
        }

        // insertionIndexAfter 作用：计算新进度行在布局中的插入位置。
        // 规则：紧跟在锚点之后；锚点后面已经有同类进度行时排在它们之后，保持先建先显示的顺序。
        // 传入：layout 为宿主布局；anchor 为锚点控件；markerProperty 为同类进度行的标记属性名。
        // 传出：插入下标；锚点不在该布局中时返回 -1。
        int insertionIndexAfter(QBoxLayout* layout, QWidget* anchor, const char* markerProperty)
        {
            if (layout == nullptr || anchor == nullptr)
            {
                return -1;
            }
            const int anchorIndex = layout->indexOf(anchor);
            if (anchorIndex < 0)
            {
                return -1;
            }

            // 跳过锚点后连续排列的同类进度行。
            int index = anchorIndex + 1;
            while (index < layout->count())
            {
                QLayoutItem* const item = layout->itemAt(index);
                QWidget* const widget = item != nullptr ? item->widget() : nullptr;
                if (widget == nullptr || !widget->property(markerProperty).isValid())
                {
                    break;
                }
                ++index;
            }
            return index;
        }

        // stallWindowMs 作用：按刷新间隔推算“签名校验停滞”的判断窗口。
        // 传入：refreshIntervalMs 为当前刷新间隔毫秒数。
        // 传出：窗口毫秒数，限制在 5 秒到 5 分钟之间。
        int stallWindowMs(const int refreshIntervalMs)
        {
            const qint64 cycles = static_cast<qint64>(std::max(refreshIntervalMs, 0)) * kStallWindowCycles;
            return static_cast<int>(std::clamp(cycles, kStallWindowMinimumMs, kStallWindowMaximumMs));
        }

        // createSignatureFillStrip 作用：创建进程列表页的签名校验进度行与它的停滞计时器。
        // 传入：page 为进程列表页；pageLayout 为页主布局；anchor 为判定说明条。
        // 传出：新建的进度行（默认隐藏，不占位）。
        ks::ui::InlineProgressStrip* createSignatureFillStrip(
            QWidget* page,
            QBoxLayout* pageLayout,
            QWidget* anchor)
        {
            // 进度行：标记属性用于后续查找；放在判定说明条正下方，找不到说明条时追加到页尾。
            auto* const strip = new ks::ui::InlineProgressStrip(page);
            strip->setProperty(kSignatureFillProperty, kSignatureFillMarkerValue);
            const int insertIndex = insertionIndexAfter(pageLayout, anchor, kSignatureFillProperty);
            if (insertIndex >= 0)
            {
                pageLayout->insertWidget(insertIndex, strip, 0);
            }
            else
            {
                pageLayout->addWidget(strip, 0);
            }

            // 停滞计时器：每次已校验数增长时重新计时；到期说明暂停了刷新或剩余项无法校验，收起进度行。
            auto* const watchdog = new QTimer(strip);
            watchdog->setObjectName(signatureFillWatchdogName());
            watchdog->setSingleShot(true);
            QObject::connect(watchdog, &QTimer::timeout, strip, [strip]()
            {
                strip->finish();
            });
            return strip;
        }
    }

    ks::ui::InlineProgressStrip* FindModuleTabStrip(QWidget* moduleTab, const ModuleTabTask task)
    {
        return findStripByProperty(moduleTab, kModuleTabTaskProperty, static_cast<int>(task));
    }

    ks::ui::InlineProgressStrip* EnsureModuleTabStrip(
        QWidget* moduleTab,
        QBoxLayout* moduleLayout,
        QWidget* anchor,
        const ModuleTabTask task)
    {
        // 已创建过就直接复用，同一类操作跨次运行只保留一条进度行。
        if (ks::ui::InlineProgressStrip* const existing = FindModuleTabStrip(moduleTab, task))
        {
            return existing;
        }
        if (moduleTab == nullptr || moduleLayout == nullptr || anchor == nullptr)
        {
            return nullptr;
        }

        // 插在状态标签之后；状态标签不在模块页布局里时不强行放到表格下方。
        const int insertIndex = insertionIndexAfter(moduleLayout, anchor, kModuleTabTaskProperty);
        if (insertIndex < 0)
        {
            return nullptr;
        }
        auto* const strip = new ks::ui::InlineProgressStrip(moduleTab);
        strip->setProperty(kModuleTabTaskProperty, static_cast<int>(task));
        moduleLayout->insertWidget(insertIndex, strip, 0);
        return strip;
    }

    RunCancelFlag BeginStripRunCancel(ks::ui::InlineProgressStrip* strip)
    {
        // 每轮使用新的标记：旧轮次的标记与新轮次互不影响。
        RunCancelFlag flag = std::make_shared<std::atomic_bool>(false);
        if (strip == nullptr)
        {
            return flag;
        }

        // 先移除上一轮遗留的持有者，再登记本轮；持有者归进度行所有，随窗口一起销毁。
        EndStripRunCancel(strip);
        RunCancelHolder* const holder = new RunCancelHolder(strip, flag);
        static_cast<void>(holder);
        return flag;
    }

    void EndStripRunCancel(ks::ui::InlineProgressStrip* strip)
    {
        if (strip == nullptr)
        {
            return;
        }

        // 持有者析构即置位本轮标记；扫描已结束时置位没有任何影响。
        const QList<QObject*> holders =
            strip->findChildren<QObject*>(runCancelHolderName(), Qt::FindDirectChildrenOnly);
        for (QObject* const holder : holders)
        {
            delete holder;
        }
    }

    void UpdateSignatureFillProgress(
        QWidget* page,
        QBoxLayout* pageLayout,
        QWidget* anchor,
        const int verifiedCount,
        const int checkableCount,
        const int refreshIntervalMs)
    {
        if (page == nullptr)
        {
            return;
        }

        // complete：没有需要校验的进程，或已经全部校验完成。
        const bool complete = checkableCount <= 0 || verifiedCount >= checkableCount;
        ks::ui::InlineProgressStrip* strip =
            findStripByProperty(page, kSignatureFillProperty, kSignatureFillMarkerValue);
        if (strip == nullptr)
        {
            // 尚未创建且无事可做时不创建控件；布局缺失时同样跳过。
            if (complete || pageLayout == nullptr)
            {
                return;
            }
            strip = createSignatureFillStrip(page, pageLayout, anchor);
        }

        // 读取并更新“上一次已校验数”：只有数量增长才算有进展。
        // 第一次统计只记下基线、不算进展：快速模式不做签名校验时，已校验数一直不变，
        // 若把首轮当成“有进展”，启动时会误显示几秒“签名校验 0/N”。
        QTimer* const watchdog =
            strip->findChild<QTimer*>(signatureFillWatchdogName(), Qt::FindDirectChildrenOnly);
        const QVariant previousValue = strip->property(kSignatureFillVerifiedProperty);
        const int previousVerified = previousValue.isValid() ? previousValue.toInt() : verifiedCount;
        strip->setProperty(kSignatureFillVerifiedProperty, verifiedCount);

        // 全部完成：停掉停滞计时器并收起进度行。
        if (complete)
        {
            if (watchdog != nullptr)
            {
                watchdog->stop();
            }
            strip->finish();
            return;
        }

        // 未显示时只在有进展时开始；停滞的剩余项不显示成“正在进行”。
        const bool advanced = verifiedCount > previousVerified;
        if (!strip->isActive())
        {
            if (!advanced)
            {
                return;
            }
            strip->start(QStringLiteral("签名校验"), checkableCount);
        }

        // 更新计数；有进展时重新计时，连续几个刷新周期没有进展就由计时器收起。
        strip->setProgress(verifiedCount, checkableCount);
        if (advanced && watchdog != nullptr)
        {
            watchdog->start(stallWindowMs(refreshIntervalMs));
        }
    }

    StripRun BeginStripRun(ks::ui::InlineProgressStrip* strip, const QString& stageSource, const qint64 total)
    {
        // 没有进度行时返回空句柄，调用方后续的投递与收尾全部安全忽略。
        StripRun handle;
        if (strip == nullptr)
        {
            return handle;
        }

        // 共享轮次号：同一进度行被多种操作复用时，旧轮次的迟到更新与收尾会被丢弃。
        handle.strip = strip;
        handle.run = ks::ui::BeginInlineProgressRun(
            strip,
            QString::fromLatin1(kStripRunOwnerTag),
            stageSource,
            total);
        return handle;
    }

    StripRun BeginStripRunAfter(
        QWidget* owner,
        const QString& key,
        QWidget* anchor,
        const QString& stageSource,
        const qint64 total)
    {
        // 取得或创建登记的进度行：插在锚点所在行之后，找不到纵向布局时不创建悬浮控件。
        ks::ui::InlineProgressStrip* const strip =
            ks::ui::InsertInlineProgressStripAfter(owner, key, anchor);
        return BeginStripRun(strip, stageSource, total);
    }

    bool IsStripRunCurrent(const StripRun& run)
    {
        // 进度行已销毁、空句柄或轮次已被取代都视为“不是当前轮”。
        if (run.strip.isNull() || run.run == 0)
        {
            return false;
        }
        return ks::ui::IsInlineProgressRunCurrent(run.strip.data(), run.run);
    }

    void SetStripRunStage(const StripRun& run, const QString& stageSource)
    {
        // 只更新仍在运行的本轮，避免迟到的阶段文字重新打开已收起的进度行。
        if (!IsStripRunCurrent(run))
        {
            return;
        }
        run.strip->setStage(stageSource);
    }

    void FinishStripRun(const StripRun& run)
    {
        // 轮次核对由共享入口完成；旧轮次的收尾不会隐藏新一轮。
        if (run.strip.isNull() || run.run == 0)
        {
            return;
        }
        ks::ui::FinishInlineProgressRun(run.strip.data(), run.run);
    }

    void FinishRegisteredStrip(const QObject* owner, const QString& key)
    {
        // 按登记名取回；未登记或已销毁时什么都不做。
        ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(owner, key);
        if (strip != nullptr)
        {
            strip->finish();
        }
    }

    StripRun BeginKeyedStripRun(
        QWidget* owner,
        const char* key,
        QWidget* anchor,
        const QString& stageSource,
        const qint64 total)
    {
        // 登记名为空时不创建进度行，返回空句柄。
        if (key == nullptr)
        {
            return StripRun{};
        }
        return BeginStripRunAfter(owner, QString::fromLatin1(key), anchor, stageSource, total);
    }

    void FinishKeyedStrip(const QObject* owner, const char* key)
    {
        // 登记名为空时什么都不做。
        if (key == nullptr)
        {
            return;
        }
        FinishRegisteredStrip(owner, QString::fromLatin1(key));
    }

    StripProgressRelay::StripProgressRelay(StripRun run, const int stageCount)
        : m_run(std::move(run))
        , m_stageCount(stageCount > 0 ? stageCount : -1)
    {
    }

    void StripProgressRelay::stage(const int stageIndex, const QString& stageSource)
    {
        // 阶段切换总是立即投递；计数归零，界面显示忙碌滑块或按阶段比例前进。
        m_stageIndex = stageIndex;
        m_stageSource = stageSource;
        post(0, 0, true);
    }

    void StripProgressRelay::report(const qint64 done, const qint64 total)
    {
        // 计数完成时立即投递，其余按节流间隔合并。
        const bool completed = total > 0 && done >= total;
        post(done, total, completed);
    }

    void StripProgressRelay::post(const qint64 done, const qint64 total, const bool force)
    {
        // 没有进度行参与时不排队任何事件。
        if (m_run.run == 0)
        {
            return;
        }

        // 节流：首次与强制投递立即放行，其余至少间隔 kRelayThrottleMs。
        const std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();
        if (!force && m_hasPosted)
        {
            const qint64 elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                now - m_lastPostTime).count();
            if (elapsedMs < kRelayThrottleMs)
            {
                return;
            }
        }
        m_hasPosted = true;
        m_lastPostTime = now;

        // 组装值类型快照：只有分阶段时才携带“第几/共几”。
        ks::ui::AsyncProgress progress;
        progress.done = done;
        progress.total = total;
        progress.stageSource = m_stageSource;
        const bool staged = m_stageCount > 0 && m_stageIndex >= 0;
        progress.stageIndex = staged ? m_stageIndex : -1;
        progress.stageCount = staged ? m_stageCount : -1;

        // 排队到应用对象所在的 UI 线程；进度行已销毁或轮次已被取代时在那里直接丢弃。
        const QPointer<ks::ui::InlineProgressStrip> strip = m_run.strip;
        const quint64 runId = m_run.run;
        QMetaObject::invokeMethod(
            QCoreApplication::instance(),
            [strip, runId, progress]()
            {
                if (strip.isNull() || !ks::ui::IsInlineProgressRunCurrent(strip.data(), runId))
                {
                    return;
                }
                strip->setProgress(progress);
            },
            Qt::QueuedConnection);
    }
}
