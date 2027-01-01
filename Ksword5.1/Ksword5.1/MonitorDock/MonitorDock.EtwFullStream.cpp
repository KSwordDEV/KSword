#include "MonitorDock.h"

// ============================================================
// MonitorDock.EtwFullStream.cpp
// 作用：ETW 监控页“完整信息流”开关——开启后不限显示条数、不丢弃积压事件，关闭后恢复原上限。
// 涉及的四处原上限（常量定义在 MonitorDock.h）：
// 1) 回调入队：UI 待刷入队列最多 kEtwUiPendingRowLimit 条，try_lock 拿不到锁就跳过本条；
// 2) 实时表格：超过 kEtwLiveTrimThresholdRows 行后裁回 kEtwLiveRowLimit 行；
// 3) 归档筛选扫描：只保留最近 kEtwArchiveVisibleRowLimit 条命中；
// 4) 快照投影：接续实时行时同样只保留最近 kEtwArchiveVisibleRowLimit 条。
// 开关只改变“是否限制条数和丢弃积压”，采集会话、前置/后置筛选、磁盘归档都不变。
//
// 回调线程不丢又不阻塞的做法（enqueueEtwMirrorRow）：
// - 主队列 m_etwPendingRows 仍用 try_lock，拿到锁就直接入队（与原写法一致）；
// - 开启时拿不到锁不再跳过，改放进独立的中转队列 m_etwFullStreamSpillRows。中转队列有自己的互斥锁，
//   UI 线程只在“整个队列交换”的 O(1) 时间里持有它，回调线程最多等一次交换；
// - 中转队列非空时，后续事件一律排在它后面，UI 线程接回时整体追加到主队列尾部，显示顺序与采集顺序一致；
// - 取舍：开启期间两个队列都没有上限，界面每 50ms 仍只显示 32 条，事件量大时积压和内存会持续增长，
//   这正是开启前确认框提示的风险；关闭开关时立即按原上限裁掉多余积压（计入“UI镜像跳过”，磁盘归档仍完整）。
// ============================================================

#include "../UI/FullEventStreamConfirm.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/ThemeStatusRole.h"
#include "../Internationalization/LanguageManager.h"

#include <QAbstractItemModel>
#include <QLabel>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTableView>
#include <QThreadPool>

#include <algorithm>   // std::min：时间轴刷新间隔上限。
#include <cstddef>     // std::ptrdiff_t：deque 迭代器偏移。
#include <deque>       // std::deque：待刷入队列与中转队列。
#include <memory>      // std::shared_ptr：把淘汰的旧事件交给线程池析构。
#include <mutex>       // std::lock_guard / std::unique_lock：队列互斥。

void MonitorDock::createEtwFullStreamControls(QWidget* const parentWidget)
{
    // 开关按钮：可勾选文字按钮，默认关、不持久化；中性实底，勾选后由共享按钮主题显示强调色选中态。
    m_etwFullStreamButton = new QPushButton(ks::ui::FullEventStreamButtonText(), parentWidget);
    m_etwFullStreamButton->setCheckable(true);
    m_etwFullStreamButton->setChecked(false);
    m_etwFullStreamButton->setToolTip(ks::ui::FullEventStreamToolTip());
    ks::ui::ApplyFlatButtonTheme(m_etwFullStreamButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);

    // 状态行：开启期间常驻显示风险提示与条数；自动换行适配窄窗，左右留白与工具行内容对齐。
    m_etwFullStreamStatusLabel = new QLabel(parentWidget);
    m_etwFullStreamStatusLabel->setWordWrap(true);
    m_etwFullStreamStatusLabel->setContentsMargins(8, 0, 8, 0);
    ks::ui::ApplyStatusRole(m_etwFullStreamStatusLabel, ks::ui::StatusRole::Warning);
    m_etwFullStreamStatusLabel->setVisible(false);

    // 只响应用户点击（含键盘空格）；代码里用 QSignalBlocker 恢复勾选状态时不会再次进入。
    connect(m_etwFullStreamButton, &QPushButton::clicked, this, [this](const bool checked) {
        setEtwFullEventStreamEnabled(checked);
    });
}

void MonitorDock::setEtwFullEventStreamEnabled(const bool enabled)
{
    // 状态未变化（例如重复点击被合并）时只同步状态行。
    if (enabled == m_etwFullStreamEnabled.load(std::memory_order_acquire))
    {
        updateEtwFullStreamStatus(true);
        return;
    }

    kLogEvent event;
    if (enabled)
    {
        // 第一步：开启前风险确认；取消则把开关恢复为关，任何上限都不改。
        const QString pageName = ks::i18n::sourceText(QStringLiteral("ETW监控"));
        if (!ks::ui::ConfirmFullEventStream(this, pageName))
        {
            if (m_etwFullStreamButton != nullptr)
            {
                const QSignalBlocker blocker(m_etwFullStreamButton);
                m_etwFullStreamButton->setChecked(false);
            }
            info << event << "[MonitorDock] 用户取消开启ETW完整信息流。" << eol;
            return;
        }

        // 第二步：放开上限。release 与回调线程 / 归档扫描线程的 acquire 读取配对。
        m_etwFullStreamEnabled.store(true, std::memory_order_release);
        info << event << "[MonitorDock] ETW完整信息流已开启。" << eol;

        // 第三步：之前因上限没显示的事件仍在磁盘归档里；本轮有归档且显示确实受过限制时，
        // 复用原有后台归档重建（带进度与取消）把完整结果载入表格，仍按用户当前的后置筛选与时间窗过滤。
        const bool archiveAvailable = !m_etwArchiveMetadata.snapshot().directory.trimmed().isEmpty();
        const bool displayWasLimited = m_etwUiSkippedRows.load(std::memory_order_relaxed) > 0
            || m_etwCapturedRows.size() >= static_cast<std::size_t>(kEtwLiveRowLimit);
        if (archiveAvailable && displayWasLimited)
        {
            scheduleEtwArchiveFilterRebuild();
        }
    }
    else
    {
        // 第一步：先恢复上限，之后入队的事件立即按原规则处理。
        m_etwFullStreamEnabled.store(false, std::memory_order_release);

        // 第二步：把中转队列接回主队列，再按原上限只保留最新的积压（被裁掉的计入 UI 镜像跳过数）。
        {
            std::lock_guard<std::mutex> lock(m_etwPendingMutex);
            absorbEtwFullStreamSpillLocked();
            trimEtwPendingRowsToLimitLocked();
        }

        // 第三步：表格与时间轴点裁回原上限；后台筛选结果正在投影时由投影结束后再裁。
        const std::size_t rowCountBeforeTrim = m_etwCapturedRows.size();
        trimEtwLiveRowsToCount(kEtwLiveRowLimit);
        if (m_etwCapturedRows.size() != rowCountBeforeTrim)
        {
            refreshEtwTimelinePoints();
            m_etwTimelineRefreshTimer.restart();
        }
        info << event
            << "[MonitorDock] ETW完整信息流已关闭，表格保留行数="
            << m_etwCapturedRows.size()
            << eol;
    }

    updateEtwFullStreamStatus(true);
}

void MonitorDock::updateEtwFullStreamStatus(const bool force)
{
    if (m_etwFullStreamStatusLabel == nullptr)
    {
        return;
    }

    // 关闭时隐藏状态行，不占用页面高度。
    const bool fullStreamEnabled = m_etwFullStreamEnabled.load(std::memory_order_acquire);
    if (!fullStreamEnabled)
    {
        if (!m_etwFullStreamStatusLabel->isHidden())
        {
            m_etwFullStreamStatusLabel->clear();
            m_etwFullStreamStatusLabel->hide();
        }
        return;
    }

    // 开启时按 250ms 节流，避免每个刷新批次都重排文字。
    constexpr qint64 kStatusRefreshIntervalMs = 250;
    if (!force
        && m_etwFullStreamStatusTimer.isValid()
        && !m_etwFullStreamStatusTimer.hasExpired(kStatusRefreshIntervalMs))
    {
        return;
    }
    m_etwFullStreamStatusTimer.restart();

    // waitingRowCount：尚未进入表格的事件数（主队列 + 中转队列）；UI 线程短暂持锁只读条数。
    std::size_t waitingRowCount = 0;
    {
        std::lock_guard<std::mutex> lock(m_etwPendingMutex);
        waitingRowCount = m_etwPendingRows.size();
    }
    waitingRowCount += m_etwFullStreamSpillRowCount.load(std::memory_order_acquire);

    // shownRowCount：表格当前行数。
    const int shownRowCount = m_etwEventTable != nullptr && m_etwEventTable->model() != nullptr
        ? m_etwEventTable->model()->rowCount()
        : 0;

    // statusText：共享提示文字 + 本页条数；文字相同时不重复 setText。
    const QString statusText = ks::ui::FullEventStreamActiveText()
        + QStringLiteral(" ")
        + ks::i18n::sourceText(QStringLiteral("已显示 %1 条，待显示 %2 条。"))
            .arg(shownRowCount)
            .arg(static_cast<qulonglong>(waitingRowCount));
    if (m_etwFullStreamStatusLabel->text() != statusText)
    {
        m_etwFullStreamStatusLabel->setText(statusText);
    }
    if (m_etwFullStreamStatusLabel->isHidden())
    {
        m_etwFullStreamStatusLabel->show();
    }
}

void MonitorDock::enqueueEtwMirrorRow(EtwCapturedEventRow&& rowData)
{
    // fullStreamEnabled：本条事件入队时的开关状态，与 UI 线程切换开关时的 release 写入配对。
    const bool fullStreamEnabled = m_etwFullStreamEnabled.load(std::memory_order_acquire);

    // 第一步：中转队列里已有更早的事件时，本条必须排在它们后面，保证显示顺序与采集顺序一致。
    // 原子计数为 0 时跳过，不碰中转锁；只有回调线程会往中转队列加事件，所以读到 0 就确实为空。
    if (m_etwFullStreamSpillRowCount.load(std::memory_order_acquire) != 0)
    {
        std::lock_guard<std::mutex> spillLock(m_etwFullStreamSpillMutex);
        if (!m_etwFullStreamSpillRows.empty())
        {
            // 刚关闭开关、中转队列还没被接回时，中转队列也按原上限丢弃最旧事件，避免页面隐藏期间无限增长。
            if (!fullStreamEnabled && m_etwFullStreamSpillRows.size() >= kEtwUiPendingRowLimit)
            {
                m_etwFullStreamSpillRows.pop_front();
                m_etwUiSkippedRows.fetch_add(1, std::memory_order_relaxed);
            }
            m_etwFullStreamSpillRows.push_back(std::move(rowData));
            m_etwFullStreamSpillRowCount.store(m_etwFullStreamSpillRows.size(), std::memory_order_release);
            return;
        }
    }

    // 第二步：非阻塞尝试进入主队列，与原写法相同；关闭时沿用原上限丢弃最旧事件。
    {
        std::unique_lock<std::mutex> pendingLock(m_etwPendingMutex, std::try_to_lock);
        if (pendingLock.owns_lock())
        {
            if (!fullStreamEnabled && m_etwPendingRows.size() >= kEtwUiPendingRowLimit)
            {
                m_etwPendingRows.pop_front();
                m_etwUiSkippedRows.fetch_add(1, std::memory_order_relaxed);
            }
            m_etwPendingRows.push_back(std::move(rowData));
            return;
        }
    }

    // 第三步：主队列正被 UI 线程占用。关闭时沿用原行为跳过本条（磁盘归档已完整写入）。
    if (!fullStreamEnabled)
    {
        m_etwUiSkippedRows.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    // 开启时放进中转队列：UI 线程只在交换整个中转队列时持有这把锁，这里最多等一次 O(1) 交换。
    std::lock_guard<std::mutex> spillLock(m_etwFullStreamSpillMutex);
    m_etwFullStreamSpillRows.push_back(std::move(rowData));
    m_etwFullStreamSpillRowCount.store(m_etwFullStreamSpillRows.size(), std::memory_order_release);
}

void MonitorDock::absorbEtwFullStreamSpillLocked()
{
    // 中转队列为空时只读一个原子计数就返回，关闭完整信息流时的常规刷新几乎没有额外开销。
    if (m_etwFullStreamSpillRowCount.load(std::memory_order_acquire) == 0)
    {
        return;
    }

    // 第一步：中转锁内只做整体交换，回调线程最多等这一次交换。
    std::deque<EtwCapturedEventRow> spilledRows;
    {
        std::lock_guard<std::mutex> spillLock(m_etwFullStreamSpillMutex);
        spilledRows.swap(m_etwFullStreamSpillRows);
        m_etwFullStreamSpillRowCount.store(0, std::memory_order_release);
    }

    // 第二步：按原顺序接到主队列尾部（调用方已持有主队列锁，此期间回调线程会改放中转队列，不会丢）。
    // 移动量取两者较小者：页面隐藏期间中转队列可能积累很多，而主队列通常很短。
    if (spilledRows.size() > m_etwPendingRows.size())
    {
        // 主队列较短：把主队列事件逆序插到中转事件前面，再把整体换回主队列，顺序仍是“主队列在前”。
        while (!m_etwPendingRows.empty())
        {
            spilledRows.push_front(std::move(m_etwPendingRows.back()));
            m_etwPendingRows.pop_back();
        }
        m_etwPendingRows.swap(spilledRows);
    }
    else
    {
        // 中转队列较短：逐条追加到主队列尾部。
        for (EtwCapturedEventRow& spilledRow : spilledRows)
        {
            m_etwPendingRows.push_back(std::move(spilledRow));
        }
    }

    // 第三步：开关已关闭时，接回后按原上限裁剪主队列。
    if (!m_etwFullStreamEnabled.load(std::memory_order_acquire))
    {
        trimEtwPendingRowsToLimitLocked();
    }
}

void MonitorDock::trimEtwPendingRowsToLimitLocked()
{
    if (m_etwPendingRows.size() <= kEtwUiPendingRowLimit)
    {
        return;
    }

    // droppedRowCount：被丢弃的旧事件数，计入 UI 镜像跳过数（这些事件已在磁盘归档中）。
    const std::size_t droppedRowCount = m_etwPendingRows.size() - kEtwUiPendingRowLimit;

    // 只把最新的 kEtwUiPendingRowLimit 条移到新容器，旧容器整体交给线程池析构，不在锁内逐条释放。
    std::deque<EtwCapturedEventRow> keptRows;
    const auto keptRowBegin = m_etwPendingRows.end() - static_cast<std::ptrdiff_t>(kEtwUiPendingRowLimit);
    for (auto rowIterator = keptRowBegin; rowIterator != m_etwPendingRows.end(); ++rowIterator)
    {
        keptRows.push_back(std::move(*rowIterator));
    }
    // retiredRows：被淘汰的旧积压容器。
    auto retiredRows = std::make_shared<std::deque<EtwCapturedEventRow>>();
    retiredRows->swap(m_etwPendingRows);
    m_etwPendingRows.swap(keptRows);
    m_etwUiSkippedRows.fetch_add(static_cast<std::uint64_t>(droppedRowCount), std::memory_order_relaxed);
    QThreadPool::globalInstance()->start([retiredRows = std::move(retiredRows)]() {});
}

qint64 MonitorDock::etwTimelineRefreshIntervalMs() const
{
    // kBaseIntervalMs：原有时间轴刷新间隔；kMaximumIntervalMs：点数极多时的最长间隔。
    constexpr qint64 kBaseIntervalMs = 250;
    constexpr qint64 kMaximumIntervalMs = 5000;
    if (!m_etwFullStreamEnabled.load(std::memory_order_acquire))
    {
        return kBaseIntervalMs;
    }

    // 点数不超过原上限时与关闭状态完全一致。
    const std::size_t pointCount = m_etwTimelineEventPoints.size();
    if (pointCount <= static_cast<std::size_t>(kEtwLiveRowLimit))
    {
        return kBaseIntervalMs;
    }

    // 每次重推都要复制全量点集：每多 1000 个点放宽 1ms，100 万点约 1.25 秒一次，最长 5 秒。
    const qint64 scaledIntervalMs = kBaseIntervalMs + static_cast<qint64>(pointCount / 1000U);
    return std::min(scaledIntervalMs, kMaximumIntervalMs);
}
