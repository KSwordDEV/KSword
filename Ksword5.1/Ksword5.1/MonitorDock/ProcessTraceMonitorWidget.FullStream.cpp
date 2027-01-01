#include "ProcessTraceMonitorWidget.h"
#include "../Internationalization/LanguageManager.h" // 提示行与确认框页面名的翻译。
#include "../UI/FullEventStreamConfirm.h"            // 完整信息流开关的共享文字与开启前风险确认。
#include "../UI/FlatButtonTheme.h"                   // 开关按钮的中性实底主题（含勾选态）。
#include "../UI/ThemeStatusRole.h"                   // 提示行的状态色。

// ============================================================
// ProcessTraceMonitorWidget.FullStream.cpp
// 作用：
// 1) 进程定向页“完整信息流”开关：开启后采集线程的待刷入队列不再因积压丢弃最旧事件，
//    归档与事件表不再限制 12000 条；用户自己设的筛选条件照常生效；
// 2) 关闭后恢复原上限：超出不多时按平时的淘汰规则逐批移除，超出很多时分批整表重建，
//    避免一次释放大量行卡住界面；
// 3) 开启期间事件表仍按原来的每批上限写入，时间轴按上次重建耗时拉长重建间隔。
// 调用方式：
// - initializeUi 调用 createFullEventStreamToggle / createFullEventStreamNotice 创建控件；
// - updateStatusLabel 每次刷新时调用 updateFullEventStreamNotice；
// - flushPendingRows 用 timelineRefreshIntervalMs 决定时间轴重建节奏。
// ============================================================

#include <QAbstractItemModel>
#include <QHBoxLayout>
#include <QItemSelectionModel>
#include <QLabel>
#include <QModelIndex>
#include <QPoint>
#include <QPointer>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <cstddef>
#include <deque>

namespace
{
    // kTimelineNormalIntervalMs：采集中两次重建时间轴事件点的常规最短间隔（毫秒），与原来的节奏一致。
    constexpr qint64 kTimelineNormalIntervalMs = 250;

    // kTimelineCostFactor：完整信息流下，重建间隔至少是上次重建耗时的这么多倍，
    // 使时间轴重建占用界面线程的时间不超过约二十分之一；事件少时仍按常规间隔。
    constexpr qint64 kTimelineCostFactor = 20;
}

// createFullEventStreamToggle：
// - 作用：创建“完整信息流”可勾选开关，放进控制栏（与开始、暂停、导出同排）；
// - 调用方式：initializeUi 在 NormalizeToolbarRow(controlLayout) 之前调用，保证开关参与统一工具行尺寸；
// - 入参 parentWidget：按钮父控件（控制栏面板）；rowLayout：控制栏水平布局；
// - 出参：无，创建结果写入 m_fullEventStreamButton。开关默认关，不持久化。
void ProcessTraceMonitorWidget::createFullEventStreamToggle(QWidget* const parentWidget, QHBoxLayout* const rowLayout)
{
    if (parentWidget == nullptr || rowLayout == nullptr)
    {
        return;
    }

    // 开关按钮：文字和悬停说明来自共享入口，四个页面说法一致。
    m_fullEventStreamButton = new QPushButton(ks::ui::FullEventStreamButtonText(), parentWidget);
    m_fullEventStreamButton->setCheckable(true);
    m_fullEventStreamButton->setChecked(false);
    m_fullEventStreamButton->setToolTip(ks::ui::FullEventStreamToolTip());
    m_fullEventStreamButton->setStyleSheet(blueButtonStyle());
    // 与同排按钮一样使用中性实底；勾选态由共享主题给出明显底色。
    ks::ui::ApplyFlatButtonTheme(m_fullEventStreamButton,
        ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    rowLayout->addWidget(m_fullEventStreamButton, 0);

    // clicked 只响应用户操作；取消确认时用 QSignalBlocker 恢复勾选状态，不会再次进入处理。
    connect(m_fullEventStreamButton, &QPushButton::clicked, this, [this](const bool checked) {
        onFullEventStreamClicked(checked);
    });
}

// createFullEventStreamNotice：
// - 作用：创建完整信息流提示行，开启期间常驻显示风险提示与事件表行数，恢复上限期间显示进度说明；
// - 调用方式：initializeUi 在时间轴加入根布局之后、事件表加入之前调用，提示行位于折叠段外；
// - 入参：无；出参：无，创建结果写入 m_fullEventStreamNoticeLabel，默认隐藏、不占位置。
void ProcessTraceMonitorWidget::createFullEventStreamNotice()
{
    if (m_rootLayout == nullptr)
    {
        return;
    }

    // 提示行：纯文字、自动换行，窄窗时折成多行而不是撑宽页面。
    m_fullEventStreamNoticeLabel = new QLabel(this);
    m_fullEventStreamNoticeLabel->setTextFormat(Qt::PlainText);
    m_fullEventStreamNoticeLabel->setWordWrap(true);
    ks::ui::ApplyStatusRole(m_fullEventStreamNoticeLabel, ks::ui::StatusRole::Warning);
    m_fullEventStreamNoticeLabel->setVisible(false);
    m_rootLayout->addWidget(m_fullEventStreamNoticeLabel, 0);
}

// onFullEventStreamClicked：
// - 作用：处理开关点击。从关到开先弹共享风险确认，确认后才放开上限；从开到关立即恢复原上限；
// - 调用方式：只由开关的 clicked 信号调用；
// - 入参 checked：点击后的勾选状态；出参：无。
void ProcessTraceMonitorWidget::onFullEventStreamClicked(const bool checked)
{
    if (m_fullEventStreamButton == nullptr || checked == m_fullEventStreamEnabled)
    {
        return;
    }

    if (checked)
    {
        // guard：确认框是模态的，等待期间页面可能被关闭，返回后先确认页面仍在。
        const QPointer<ProcessTraceMonitorWidget> guard(this);
        // pageName：写进确认框第一行的页面名称，已按当前语言翻译。
        const QString pageName = ks::i18n::sourceText(QStringLiteral("进程定向"));
        // confirmed：用户是否点了“开启完整信息流”；取消、Esc、关窗都是 false。
        const bool confirmed = ks::ui::ConfirmFullEventStream(this, pageName);
        if (!guard)
        {
            return;
        }
        if (!confirmed)
        {
            // 用户取消：恢复为关，什么都不改。
            const QSignalBlocker blocker(m_fullEventStreamButton);
            m_fullEventStreamButton->setChecked(false);
            return;
        }
    }

    // 三处上限一起切换：页面状态、归档条数上限、采集线程待刷入队列的丢弃规则。
    // 采集方式（ETW 会话、Provider、目标进程过滤）不变。
    m_fullEventStreamEnabled = checked;
    m_eventArchive.setUnbounded(checked);
    m_capture->m_fullEventStream.store(checked);

    // toggleEvent：本次开关操作的日志事件。
    kLogEvent toggleEvent;
    if (checked)
    {
        info << toggleEvent << "[ProcessTraceMonitorWidget] 已开启完整信息流，事件不再限条数，积压不再丢弃。" << eol;
    }
    else
    {
        info << toggleEvent << "[ProcessTraceMonitorWidget] 已关闭完整信息流，恢复原上限，当前归档事件数="
            << m_eventArchive.size() << eol;
        beginFullEventStreamTrim();
    }

    // 刷新整体状态，同时刷新提示行。
    updateStatusLabel();
}

// updateFullEventStreamNotice：
// - 作用：按开关与裁剪状态刷新提示行文字、状态色和显隐；
// - 调用方式：updateStatusLabel 每次调用；内部只在文字或显隐变化时写控件，不会每个节拍重刷样式；
// - 入参：无；出参：无。
void ProcessTraceMonitorWidget::updateFullEventStreamNotice()
{
    if (m_fullEventStreamNoticeLabel == nullptr)
    {
        return;
    }

    // noticeText：本次应显示的提示；为空表示隐藏提示行。
    QString noticeText;
    // noticeRole：提示行状态色。开启期间用警告色提醒内存风险，恢复上限期间用进行中色。
    ks::ui::StatusRole noticeRole = ks::ui::StatusRole::Warning;
    if (m_fullEventStreamEnabled)
    {
        // tableRowCount：事件表当前已载入的行数（含被筛选条件暂时隐藏的行）。
        const int tableRowCount = m_eventTable != nullptr ? m_eventTable->rowCount() : 0;
        noticeText = QStringLiteral("%1 %2").arg(
            ks::ui::FullEventStreamActiveText(),
            ks::i18n::sourceText(QStringLiteral("事件表已有 %1 条。")).arg(tableRowCount));
    }
    else if (m_fullEventStreamTrimActive)
    {
        // 恢复上限期间事件表会先清空再载入，说明原因，避免被当成数据丢失。
        noticeText = ks::i18n::sourceText(QStringLiteral("正在恢复显示上限，释放多余事件后事件表会重新载入最新 %1 条。"))
            .arg(static_cast<qulonglong>(ks::monitor::ProcessTraceEventArchive::capacity));
        noticeRole = ks::ui::StatusRole::Info;
    }

    // 文字变化时才写控件；状态色函数在状态未变时自行直接返回。
    if (!noticeText.isEmpty() && m_fullEventStreamNoticeLabel->text() != noticeText)
    {
        m_fullEventStreamNoticeLabel->setText(noticeText);
        ks::ui::ApplyStatusRole(m_fullEventStreamNoticeLabel, noticeRole);
    }

    // shouldShow：是否应显示提示行；用 isHidden 判断显式隐藏标记，页面切走时不会误判。
    const bool shouldShow = !noticeText.isEmpty();
    if (m_fullEventStreamNoticeLabel->isHidden() == shouldShow)
    {
        m_fullEventStreamNoticeLabel->setVisible(shouldShow);
    }
}

// beginFullEventStreamTrim：
// - 作用：关闭完整信息流后，把归档和事件表裁回原上限（保留最新 12000 条）；
// - 调用方式：onFullEventStreamClicked 在关闭时调用；裁剪中再次调用只会接着原来的裁剪；
// - 入参：无；出参：无。
void ProcessTraceMonitorWidget::beginFullEventStreamTrim()
{
    // capacityValue：原上限，即归档平时最多保留的条数。
    constexpr std::size_t capacityValue = ks::monitor::ProcessTraceEventArchive::capacity;

    // 已在分批裁剪（例如裁剪中又开又关）：继续原来的裁剪即可。
    if (m_fullEventStreamTrimActive)
    {
        scheduleFullEventStreamTrimPass();
        return;
    }

    // 没有超出原上限：不需要裁剪。
    if (m_eventArchive.size() <= capacityValue)
    {
        return;
    }

    // excessCount：超出原上限的条数。
    const std::size_t excessCount = m_eventArchive.size() - capacityValue;
    if (excessCount <= capacityValue)
    {
        // 小幅超出：和平时的淘汰规则一样。被淘汰且仍在表上的行交给投影按原批次上限逐批移除；
        // 表格此时不超过原上限的两倍，每批移除都很轻。
        std::deque<EventRef> evictedRows = m_eventArchive.trimOldest(excessCount);
        // tableVisible：事件表是否可见；不可见或投影待重建时，重建会按归档自行找出已淘汰的行。
        const bool tableVisible = m_eventTable != nullptr && m_eventTable->isVisible();
        for (EventRef& record : evictedRows)
        {
            if (tableVisible && !m_eventProjectionStale && m_projectedEvents.contains(record.get()))
            {
                m_expiredEventProjection.push_back(std::move(record));
            }
        }
        flushPendingRows();
        return;
    }

    // 大幅超出：从表格顶部逐批删行时每批都要挪动后面的全部行，总代价随行数平方增长。
    // 改为分批整表重建：先记下选中与滚动位置，把投影表整体移出；之后每轮从表格底部删一批行、
    // 从归档淘汰一批最旧事件、释放一批旧引用，全部完成后再按原批次上限重新载入最新事件。
    captureEventViewRestorePoint();
    m_fullEventStreamTrimActive = true;
    m_eventProjectionStale = true;
    m_eventProjectionQueue.clear();
    m_expiredEventProjection.clear();
    m_fullEventStreamRetiredRows = std::move(m_projectedEvents);
    m_projectedEvents.clear();

    // trimEvent：分批裁剪开始的日志事件。
    kLogEvent trimEvent;
    info << trimEvent << "[ProcessTraceMonitorWidget] 开始分批裁回原上限，待淘汰事件数="
        << excessCount << eol;
    scheduleFullEventStreamTrimPass();
}

// scheduleFullEventStreamTrimPass：
// - 作用：排队执行下一轮分批裁剪；已排队时不重复排队；
// - 调用方式：beginFullEventStreamTrim 与 runFullEventStreamTrimPass 调用；
// - 入参：无；出参：无。用 0 毫秒单次定时器，每轮之间回到事件循环，界面保持可操作。
void ProcessTraceMonitorWidget::scheduleFullEventStreamTrimPass()
{
    if (m_fullEventStreamTrimScheduled)
    {
        return;
    }
    m_fullEventStreamTrimScheduled = true;

    // 定时器以本页为上下文，页面销毁后不会再执行。
    QTimer::singleShot(0, this, [this]() {
        runFullEventStreamTrimPass();
    });
}

// runFullEventStreamTrimPass：
// - 作用：执行一轮分批裁剪：释放一批旧引用、淘汰一批归档事件、从表格底部删除一批行；
//   全部完成后结束裁剪并让事件表按原批次重新载入最新事件；
// - 调用方式：只由 scheduleFullEventStreamTrimPass 排队调用；
// - 入参：无；出参：无。
void ProcessTraceMonitorWidget::runFullEventStreamTrimPass()
{
    m_fullEventStreamTrimScheduled = false;
    if (!m_fullEventStreamTrimActive)
    {
        return;
    }

    // rowsPerPass：本轮每一步最多处理的条数。
    const int rowsPerPass = kFullEventStreamTrimRowsPerPass;

    // 第一步：释放一批退役的旧引用。先做这一步，随后删行时模型需要更新的持久索引更少。
    int releasedCount = 0;
    while (releasedCount < rowsPerPass && !m_fullEventStreamRetiredRows.empty())
    {
        m_fullEventStreamRetiredRows.erase(m_fullEventStreamRetiredRows.begin());
        ++releasedCount;
    }

    // 第二步：从归档淘汰一批最旧事件，返回的临时容器在本语句结束时释放它们。
    // 裁剪中若又重新开启了完整信息流，归档不限条数，这一步不淘汰任何事件。
    m_eventArchive.trimOldest(static_cast<std::size_t>(rowsPerPass));

    // 第三步：从表格底部删除一批行。底部删除不用挪动前面的行；删除期间暂停重绘。
    if (m_eventTable != nullptr && m_eventTable->rowCount() > 0)
    {
        // tableRowCount：删除前的总行数；removeCount：本轮删除的行数。
        const int tableRowCount = m_eventTable->rowCount();
        const int removeCount = (std::min)(tableRowCount, rowsPerPass);
        // updatesWereEnabled：删除前的重绘开关，删除后原样恢复。
        const bool updatesWereEnabled = m_eventTable->updatesEnabled();
        m_eventTable->setUpdatesEnabled(false);
        m_eventTable->model()->removeRows(tableRowCount - removeCount, removeCount);
        m_eventTable->setUpdatesEnabled(updatesWereEnabled);
    }

    // 三项都完成才结束：归档回到原上限（或已重新开启不限条数）、表格已清空、旧引用已释放。
    const bool archiveDone = m_eventArchive.unbounded()
        || m_eventArchive.size() <= ks::monitor::ProcessTraceEventArchive::capacity;
    const bool tableDone = m_eventTable == nullptr || m_eventTable->rowCount() == 0;
    const bool retiredDone = m_fullEventStreamRetiredRows.empty();
    if (!archiveDone || !tableDone || !retiredDone)
    {
        updateStatusLabel();
        scheduleFullEventStreamTrimPass();
        return;
    }

    // 裁剪完成：事件表按归档重新载入（沿用原来的分批写入与选中、滚动位置恢复）。
    m_fullEventStreamTrimActive = false;
    m_eventProjectionStale = true;
    m_eventProjectionQueue.clear();
    m_expiredEventProjection.clear();

    // doneEvent：分批裁剪完成的日志事件。
    kLogEvent doneEvent;
    info << doneEvent << "[ProcessTraceMonitorWidget] 已裁回原上限，当前归档事件数="
        << m_eventArchive.size() << eol;

    // 采集已停止时刷新定时器可能已停，重新启动它把重新载入做完（做完后会自行停止）。
    if (m_uiUpdateTimer != nullptr && !m_uiUpdateTimer->isActive())
    {
        m_uiUpdateTimer->start();
    }
    flushPendingRows();
}

// captureEventViewRestorePoint：
// - 作用：记下事件表当前的选中行、当前行和顶部行对应的事件；事件表重新载入时，
//   这些事件若仍在归档里就恢复选中与滚动位置（恢复逻辑在 projectEventRows 里）；
// - 调用方式：整表重建前调用（与页面隐藏时记下位置的做法一致）；
// - 入参：无；出参：无，结果写入 m_restoreSelectedEvents / m_restoreCurrentEvent / m_restoreTopEvent。
void ProcessTraceMonitorWidget::captureEventViewRestorePoint()
{
    if (m_eventTable == nullptr)
    {
        return;
    }

    // 选中行：逐行换成事件引用，找不到引用的行跳过。
    m_restoreSelectedEvents.clear();
    if (QItemSelectionModel* const selectionModel = m_eventTable->selectionModel())
    {
        for (const QModelIndex& selectedIndex : selectionModel->selectedRows())
        {
            EventRef selectedRecord = eventRecordAt(selectedIndex.row());
            if (selectedRecord)
            {
                m_restoreSelectedEvents.push_back(std::move(selectedRecord));
            }
        }
    }

    // 当前行与可视区顶部行。
    m_restoreCurrentEvent = eventRecordAt(m_eventTable->currentRow());
    m_restoreTopEvent = eventRecordAt(m_eventTable->indexAt(QPoint(0, 0)).row());
}

// timelineRefreshIntervalMs：
// - 作用：返回采集中两次重建时间轴事件点的最短间隔（毫秒）；
// - 调用方式：flushPendingRows 判断本节拍是否重建时间轴时调用；
// - 入参：无；返回：平时固定 250 毫秒；完整信息流下取 250 毫秒与“上次重建耗时 × 20”中较大的一个。
//   重建要复制全部事件点，不限条数后耗时随事件数增长，按耗时拉长间隔可避免界面线程被占满。
qint64 ProcessTraceMonitorWidget::timelineRefreshIntervalMs() const
{
    if (!m_fullEventStreamEnabled)
    {
        return kTimelineNormalIntervalMs;
    }
    return (std::max)(kTimelineNormalIntervalMs, m_timelineRefreshCostMs * kTimelineCostFactor);
}
