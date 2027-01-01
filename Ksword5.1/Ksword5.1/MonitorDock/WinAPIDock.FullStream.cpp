#include "WinAPIDock.h"
#include "WinAPIEventTableModel.h"                 // 读取事件表当前行数，写进状态提示。
#include "../UI/FullEventStreamConfirm.h"          // “完整信息流”共享文字与开启前风险确认。
#include "../Internationalization/LanguageManager.h" // ks::i18n::sourceText：页面名与状态文字翻译。

// ============================================================
// WinAPIDock.FullStream.cpp
// 作用：
// 1) 实现“API 事件”页的“完整信息流”开关：开启前风险确认，切换表格条数上限与后台积压丢弃；
// 2) 提供开启期间追加到会话状态文字末尾的常驻提示；
// 3) 导出冻结前按冻结序号排空后台积压，完整信息流开启时导出也不漏掉已收到的事件。
// 边界：只改变界面侧的保留与丢弃规则，不改变 Agent 注入、命名管道读取、磁盘归档和用户筛选。
// ============================================================

#include <QPointer>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSpinBox>

#include <mutex>

void WinAPIDock::initializeFullEventStreamToggle()
{
    // initializeFullEventStreamToggle：
    // - 作用：连接“完整信息流”开关的信号；开关按钮由 initializeUi 放进事件工具行；
    // - 调用方式：构造函数在 initializeConnections 之后调用一次；
    // - 入参/返回：无。按钮缺失时不连接。
    if (m_fullEventStreamButton == nullptr)
    {
        return;
    }

    // toggled：鼠标点击与键盘空格都会触发；确认被取消时用 QSignalBlocker 恢复开关，不会再次进入。
    connect(m_fullEventStreamButton, &QPushButton::toggled, this, [this](const bool enabled) {
        setFullEventStreamEnabled(enabled);
    });
}

void WinAPIDock::setFullEventStreamEnabled(const bool enabled)
{
    // setFullEventStreamEnabled：
    // - 作用：切换完整信息流；从关变开先确认风险，确认后放开表格条数上限与后台积压丢弃；
    //   从开变关不需要确认，立即恢复原上限（表格不再增长，多出的旧事件按原来的先进先出规则分批移出）；
    // - 调用方式：开关 toggled 信号触发；
    // - 入参 enabled：开关的新状态；
    // - 返回：无。
    if (enabled == m_fullEventStream)
    {
        return;
    }

    // 1) 从关变开：先弹共享风险确认；取消、Esc 或关窗都把开关恢复为关，不改任何上限。
    if (enabled)
    {
        // guard：确认框是模态的，期间页面若被销毁，返回后不再访问任何成员。
        const QPointer<WinAPIDock> guard(this);
        // confirmed：用户是否点了“开启完整信息流”。
        const bool confirmed = ks::ui::ConfirmFullEventStream(
            this,
            ks::i18n::sourceText(QStringLiteral("WinAPI 事件")));
        if (guard.isNull())
        {
            return;
        }
        if (!confirmed)
        {
            if (m_fullEventStreamButton != nullptr)
            {
                // blocker：恢复开关时屏蔽 toggled，避免再次进入本函数。
                const QSignalBlocker blocker(m_fullEventStreamButton);
                m_fullEventStreamButton->setChecked(false);
            }
            return;
        }
    }

    // 2) 记录新状态，同步给保留记录（表格条数上限）与当前后台会话（积压丢弃）。
    m_fullEventStream = enabled;
    m_eventArchive.setUnbounded(enabled);
    if (m_sessionBackend)
    {
        m_sessionBackend->keepAllPending.store(enabled, std::memory_order_release);
    }

    // 3) 文本预算在开启期间不生效：置灰并在悬停里说明原因；关闭后恢复可编辑并清掉说明。
    if (m_eventMemoryBudget != nullptr)
    {
        m_eventMemoryBudget->setEnabled(!enabled);
        m_eventMemoryBudget->setToolTip(enabled
            ? ks::i18n::sourceText(QStringLiteral("完整信息流开启期间不按文本预算移出事件，关闭开关后恢复"))
            : QString());
    }

    // 4) 刷新状态文字：开启时追加常驻提示，关闭时移除。
    updateStatusLabel();
}

QString WinAPIDock::fullEventStreamStatusText()
{
    // fullEventStreamStatusText：
    // - 作用：生成完整信息流开启期间追加到会话状态文字末尾的提示，另起一行；
    // - 调用方式：updateStatusLabel 每次刷新状态时调用；
    // - 入参：无；
    // - 返回：未开启返回空串；开启时返回“共享常驻提示 已显示 N 条，待显示 M 条。”（与 ETW 页同一句式）。
    if (!m_fullEventStream)
    {
        return QString();
    }

    // shownRows：事件表当前已放入的行数（与“筛选结果：x / y”的 y 相同）。
    const qulonglong shownRows = m_eventModel != nullptr
        ? static_cast<qulonglong>(m_eventModel->rowCount())
        : 0;
    // archivedRows：界面已保留的事件条数。
    const qulonglong archivedRows = static_cast<qulonglong>(m_eventArchive.size());

    // waitingRows：已收到但还没进表格的事件 = 保留记录里尚未放进表格的 + 界面队列 + 后台队列。
    qulonglong waitingRows = archivedRows > shownRows ? archivedRows - shownRows : 0;
    {
        // 界面队列只在界面线程读写，这里与其它读取一样持锁。
        const std::lock_guard<std::mutex> lock(m_pendingMutex);
        waitingRows += static_cast<qulonglong>(m_pendingRows.size());
    }
    if (const auto backend = m_sessionBackend;
        backend && backend->config.generation == m_sessionGeneration.load())
    {
        // 后台队列由读取线程写入；只读一次长度，持锁时间很短，不与界面队列锁嵌套。
        const std::lock_guard<std::mutex> lock(backend->pendingMutex);
        waitingRows += static_cast<qulonglong>(backend->pendingRows.size());
    }

    // 拼接：共享常驻提示在前，条数在后，中间一个空格；两段都已按当前语言翻译。
    return QStringLiteral("\n")
        + ks::ui::FullEventStreamActiveText()
        + QStringLiteral(" ")
        + ks::i18n::sourceText(QStringLiteral("已显示 %1 条，待显示 %2 条。"))
            .arg(shownRows)
            .arg(waitingRows);
}

void WinAPIDock::drainPendingEventsForSnapshot()
{
    // drainPendingEventsForSnapshot：
    // - 作用：导出冻结前，把冻结时刻之前收到的事件全部排进保留记录；
    // - 调用方式：freezeVisibleEventRowsForExport 开头调用；
    // - 入参/返回：无。
    // backend：冻结时的当前会话；frozenSequence：此刻后台已分配的最后一个事件序号，之后收到的不属于本次快照。
    const auto backend = m_sessionBackend;
    std::uint64_t frozenSequence = 0;
    if (backend)
    {
        const std::lock_guard<std::mutex> lock(backend->pendingMutex);
        frozenSequence = backend->nextEventSequence;
    }

    // 原有两轮搬运保持不变：有上限时两级队列各最多 kPendingRowCapacity 条，两轮即可排空。
    pollSessionBackend();
    acceptPendingEventRows(true);
    // The bounded UI inbox may have left a full backend inbox behind.
    pollSessionBackend();
    acceptPendingEventRows(true);
    if (!backend)
    {
        return;
    }

    // 完整信息流开启期间后台队列没有上限，两轮可能取不完：继续分轮搬运，每轮仍受 kPendingRowCapacity 约束。
    // 只追到冻结序号为止，采集持续进来时也会结束；会话被替换或代次变化时 pollSessionBackend 不再搬运，这里随之退出。
    while (backend == m_sessionBackend && backend->config.generation == m_sessionGeneration.load())
    {
        // frozenRemaining：后台队列最前面仍是冻结前收到的事件（队列按序号先进先出）。
        bool frozenRemaining = false;
        {
            const std::lock_guard<std::mutex> lock(backend->pendingMutex);
            frozenRemaining = !backend->pendingRows.empty()
                && backend->pendingRows.front()->sequence <= frozenSequence;
        }
        if (!frozenRemaining)
        {
            break;
        }
        // 上一轮 acceptPendingEventRows(true) 已清空界面队列，本轮至少能搬走一条，循环一定前进。
        pollSessionBackend();
        acceptPendingEventRows(true);
    }
}
