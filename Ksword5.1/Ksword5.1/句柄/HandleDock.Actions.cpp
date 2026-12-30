#include "HandleDock.h"
#include <utility>
#include "../UI/StructuredFieldView.h"

// ============================================================
// HandleDock.Actions.cpp
// 作用：
// - 承载句柄模块的交互动作实现；
// - 承载对象类型详情、复制、跳转和逐行 R3/R0 关闭动作；
// - 与主 UI 文件拆开，控制单文件规模。
// ============================================================

#include <QApplication>
#include <QClipboard>
#include <QElapsedTimer>
#include <QMessageBox>
#include <QMetaObject>
#include <QPointer>
#include <QStringList>
#include <QThreadPool>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QFutureWatcher>
#include <QtConcurrent/QtConcurrentRun>
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/InlineProgressRun.h"
#include "../UI/InlineProgressStrip.h"
#include "HandleDockProgress.h"

#include <atomic>
#include <memory>

namespace
{
    // boolText：
    // - 作用：把布尔值转成中文“是/否”；
    // - 本文件单独实现，避免依赖 UI cpp 内部匿名命名空间。
    QString boolText(const bool value)
    {
        return value ? QStringLiteral("是") : QStringLiteral("否");
    }

    // kBatchCloseProgressIntervalMs：批量关闭后台向 UI 投递进度的最小间隔，约 100ms 合并一次。
    constexpr qint64 kBatchCloseProgressIntervalMs = 100;

    // BatchCloseOutcome：
    // - 作用：批量关闭后台任务的执行统计，结束后按值交回 UI 线程；
    // - 不含任何控件或页面指针，可安全跨线程复制。
    struct BatchCloseOutcome
    {
        std::size_t attemptedCount = 0; // attemptedCount：已实际尝试关闭的句柄数（成功 + 失败）。
        std::size_t successCount = 0;   // successCount：关闭成功（含进程恢复成功）的句柄数。
        std::size_t failCount = 0;      // failCount：关闭失败或恢复失败的句柄数。
        std::string lastErrorText;      // lastErrorText：最后一次失败的详细说明。
        bool canceled = false;          // canceled：是否因用户取消或页面关闭而在中途停止。
    };
}

void HandleDock::showObjectTypeDetailByCurrentRow()
{
    if (m_objectTypeTable == nullptr || m_objectTypeTable->currentItem() == nullptr)
    {
        m_objectTypeDetailFields->setDocument(ks::ui::FieldDocument{});
        return;
    }

    const QVariant rowIndexValue =
        m_objectTypeTable->currentItem()->data(static_cast<int>(ObjectTypeTableColumn::TypeIndex), Qt::UserRole);
    if (!rowIndexValue.isValid())
    {
        m_objectTypeDetailFields->setDocument(ks::ui::FieldDocument{});
        return;
    }
    const std::size_t rowIndex = static_cast<std::size_t>(rowIndexValue.toULongLong());
    if (rowIndex >= m_objectTypeRows.size())
    {
        m_objectTypeDetailFields->setDocument(ks::ui::FieldDocument{});
        return;
    }

    const HandleObjectTypeEntry& row = m_objectTypeRows[rowIndex];
    // 类型列表保持原模型，选中对象的字段直接投影为统一卡片。
    ks::ui::FieldDocument document;
    document.section(QStringLiteral("Object Type"));
    auto addDetailRow = [&document](const QString& keyText, const QString& valueText)
        {
            document.field(keyText, valueText);
        };

    addDetailRow(QStringLiteral("类型编号"), QString::number(row.typeIndex));
    addDetailRow(QStringLiteral("类型名称"), row.typeNameText);
    addDetailRow(QStringLiteral("对象总数"), QString::number(row.totalObjectCount));
    addDetailRow(QStringLiteral("句柄总数"), QString::number(row.totalHandleCount));
    addDetailRow(QStringLiteral("访问掩码"), formatHex(row.validAccessMask, 0));
    addDetailRow(QStringLiteral("安全要求"), boolText(row.securityRequired));
    addDetailRow(QStringLiteral("维护句柄计数"), boolText(row.maintainHandleCount));
    addDetailRow(QStringLiteral("池类型"), QString::number(row.poolType));
    addDetailRow(QStringLiteral("默认分页池配额"), QString::number(row.defaultPagedPoolCharge));
    addDetailRow(QStringLiteral("默认非分页池配额"), QString::number(row.defaultNonPagedPoolCharge));
    m_objectTypeDetailFields->setDocument(document);
}

const HandleDock::HandleRow* HandleDock::selectedHandleRow()
{
    if (m_handleFilterPreparationPending || m_handleFilterProjectionDirty) return nullptr;
    QTreeWidgetItem* currentItem = m_tableWidget->currentItem();
    if (currentItem == nullptr)
    {
        return nullptr;
    }
    if (currentItem->data(0, ks::handle::HandleTreeItemKindRole).toInt() !=
        static_cast<int>(ks::handle::HandleTreeItemKind::HandleRow))
    {
        return nullptr;
    }
    const QVariant rowIndexValue = currentItem->data(0, ks::handle::HandleTreeSourceRowIndexRole);
    if (!rowIndexValue.isValid())
    {
        return nullptr;
    }
    const std::size_t rowIndex = static_cast<std::size_t>(rowIndexValue.toULongLong());
    if (rowIndex >= static_cast<std::size_t>(m_allRows.size()))
    {
        return nullptr;
    }
    return &m_allRows.at(static_cast<qsizetype>(rowIndex));
}

void HandleDock::copyCurrentHandleCell()
{
    QTreeWidgetItem* currentItem = m_tableWidget->currentItem();
    if (currentItem == nullptr)
    {
        return;
    }
    const int columnIndex = m_tableWidget->currentColumn();
    if (columnIndex < 0)
    {
        return;
    }
    QApplication::clipboard()->setText(currentItem->text(columnIndex));
}

void HandleDock::copyCurrentHandleRow()
{
    QTreeWidgetItem* currentItem = m_tableWidget->currentItem();
    if (currentItem == nullptr)
    {
        return;
    }
    QStringList textList;
    for (int columnIndex = 0; columnIndex < static_cast<int>(HandleTableColumn::Count); ++columnIndex)
    {
        textList.push_back(currentItem->text(columnIndex));
    }
    QApplication::clipboard()->setText(textList.join('\t'));
}

void HandleDock::closeHandleRow(const HandleRow& selectedRow, const bool useDriver)
{
    // Menus and confirmation dialogs run nested event loops; hold values, never a pointer into m_allRows.
    const HandleRow row = selectedRow;
    const QString actionTitle = useDriver ? QStringLiteral("R0关闭句柄") : QStringLiteral("R3关闭句柄");

    const QString confirmText = QStringLiteral(
        "确认关闭目标句柄？\nPID=%1\nHandle=%2\nTypeIndex=%3\n类型=%4\n对象名=%5")
        .arg(row.processId)
        .arg(formatHex(row.handleValue, 0))
        .arg(row.typeIndex)
        .arg(row.typeName)
        .arg(formatObjectNameDisplayText(row));
    if (QMessageBox::question(
            this,
            actionTitle,
            confirmText,
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No) != QMessageBox::Yes)
    {
        return;
    }

    // Native suspend/close and driver I/O may block. The worker owns only the captured identity.
    using CloseResult = std::pair<bool, std::string>;
    auto* watcher = new QFutureWatcher<CloseResult>(this);
    connect(watcher, &QFutureWatcher<CloseResult>::finished, this, [this, watcher, row, actionTitle]()
    {
        const CloseResult result = watcher->result();
        watcher->deleteLater();
        kLogEvent closeEvent;
        (result.first ? info : err) << closeEvent
            << "[HandleDock] close: pid=" << row.processId
            << ", handle=" << formatHex(row.handleValue, 0).toStdString()
            << ", backend=" << actionTitle.toStdString()
            << ", detail=" << result.second << eol;
        // Refresh failures too: the handle may have disappeared, or close succeeded but resume failed.
        requestAsyncRefresh(true);
        if (result.first)
        {
            QMessageBox::information(this, actionTitle,
                QStringLiteral("句柄关闭成功。\n%1").arg(QString::fromStdString(result.second)));
        }
        else
        {
            QMessageBox::warning(this, actionTitle,
                QStringLiteral("句柄关闭操作未完整完成。\n%1").arg(QString::fromStdString(result.second)));
        }
    });
    watcher->setFuture(QtConcurrent::run([row, useDriver]() -> CloseResult
    {
        if (useDriver)
        {
            const auto result = ksword::ark::DriverClient().closeHandle(
                row.processId, row.handleValue, row.processCreationTime, row.objectAddress);
            return { result.ok, result.message };
        }
        std::string detail;
        const bool ok = closeRemoteHandle(row, detail);
        return { ok, std::move(detail) };
    }));
}

void HandleDock::closeSameTypeHandlesInCurrentProcess()
{
    // 批量关闭已在后台执行时不重复启动，避免同一批句柄被两个任务交替处理。
    if (property(ks::handle::progress::kBatchCloseRunningProperty).toBool())
    {
        QMessageBox::information(
            this,
            QStringLiteral("批量关闭句柄"),
            QStringLiteral("已有批量关闭正在进行，请等待完成。"));
        return;
    }

    const HandleRow* selectedRow = selectedHandleRow();
    if (selectedRow == nullptr)
    {
        return;
    }

    // 确认框会运行嵌套事件循环，期间列表刷新可能替换 m_allRows；
    // 先把目标身份复制成值，之后不再解引用 selectedRow。
    const std::uint32_t targetProcessId = selectedRow->processId; // targetProcessId：目标进程 PID。
    const std::uint16_t targetTypeIndex = selectedRow->typeIndex; // targetTypeIndex：目标对象类型索引。
    const QString targetTypeName = selectedRow->typeName;         // targetTypeName：目标类型名，只用于确认文本。

    std::vector<HandleRow> targetRows;
    targetRows.reserve(128);
    // 批量关闭范围使用完整快照 m_allRows，避免受当前过滤条件影响。
    for (const HandleRow& row : std::as_const(m_allRows))
    {
        if (row.processId == targetProcessId && row.typeIndex == targetTypeIndex)
        {
            targetRows.push_back(row);
        }
    }
    if (targetRows.empty())
    {
        return;
    }

    const QString confirmText = QStringLiteral(
        "确认批量关闭同类型句柄？\nPID=%1\nTypeIndex=%2\n类型=%3\n目标数量=%4")
        .arg(targetProcessId)
        .arg(targetTypeIndex)
        .arg(targetTypeName)
        .arg(targetRows.size());
    if (QMessageBox::question(
            this,
            QStringLiteral("批量关闭句柄"),
            confirmText,
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No) != QMessageBox::Yes)
    {
        return;
    }

    // ===================== 后台执行与进度 =====================
    // 每次关闭都会挂起目标进程、核对身份、关闭后恢复，且要刷新一次系统句柄表；
    // 逐项放在后台执行，界面保持响应，进度行显示“已处理/总数”。
    const qint64 totalCount = static_cast<qint64>(targetRows.size()); // totalCount：本批目标句柄总数。
    const auto cancelFlag = std::make_shared<std::atomic_bool>(false); // cancelFlag：取消标记，只在两项之间检查。
    const auto batchEvent = std::make_shared<kLogEvent>();            // batchEvent：本次批量关闭从开始到结束共用的日志事件。
    setProperty(ks::handle::progress::kBatchCloseRunningProperty, true);

    // strip / progressRun：列表页进度行与本轮轮次号；批量关闭优先占用进度行。
    const QPointer<ks::ui::InlineProgressStrip> strip(
        ks::ui::FindInlineProgressSlot(m_handleListPage, ks::handle::progress::kListSlot));
    const quint64 progressRun = ks::ui::BeginInlineProgressRun(strip.data(),
        ks::handle::progress::batchCloseOwner(), QStringLiteral("正在关闭同类型句柄"), totalCount);
    if (!strip.isNull() && progressRun != 0)
    {
        // 取消只阻止剩余句柄的关闭；已关闭的句柄无法恢复，正在处理的那一项会完整结束（含恢复进程）。
        strip->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("停止关闭剩余句柄，已关闭的无法恢复")));
        strip->setCancelHandler([cancelFlag]() { cancelFlag->store(true); });
    }

    const QPointer<HandleDock> guardThis(this);
    QThreadPool::globalInstance()->start(
        [guardThis, strip, progressRun, cancelFlag, batchEvent, totalCount,
            targetProcessId, targetTypeIndex, rows = std::move(targetRows)]()
        {
            // outcome：本批执行统计，结束后整体交回 UI 线程。
            BatchCloseOutcome outcome;
            // progressClock / lastPostedMs：节流计时，约每 100ms 才向 UI 线程投递一次进度。
            QElapsedTimer progressClock;
            progressClock.start();
            qint64 lastPostedMs = -kBatchCloseProgressIntervalMs;

            for (const HandleRow& targetRow : rows)
            {
                // 每项开始前检查取消与页面存活。closeRemoteHandle 自身保证挂起与恢复成对完成，
                // 因此只在两项之间停止，不会留下被挂起的目标进程。
                if (cancelFlag->load() || guardThis.isNull())
                {
                    outcome.canceled = true;
                    break;
                }

                // 逐项关闭：与原同步实现调用同一个身份校验关闭例程。
                std::string detailText;
                const bool closeOk = HandleDock::closeRemoteHandle(targetRow, detailText);
                ++outcome.attemptedCount;
                if (closeOk)
                {
                    ++outcome.successCount;
                }
                else
                {
                    ++outcome.failCount;
                    outcome.lastErrorText = detailText;
                }

                // 节流投递进度，最后一项总会投递；只携带数值与弱引用。
                const qint64 nowMs = progressClock.elapsed();
                const qint64 doneCount = static_cast<qint64>(outcome.attemptedCount);
                if (nowMs - lastPostedMs >= kBatchCloseProgressIntervalMs || doneCount == totalCount)
                {
                    lastPostedMs = nowMs;
                    QMetaObject::invokeMethod(qApp, [strip, progressRun, doneCount, totalCount]()
                    {
                        if (!strip.isNull() && ks::ui::IsInlineProgressRunCurrent(strip.data(), progressRun))
                        {
                            strip->setProgress(doneCount, totalCount);
                        }
                    }, Qt::QueuedConnection);
                }
            }

            // 全部结束（或已停止）：回到 UI 线程收尾、记录日志、提示结果并刷新列表。
            QMetaObject::invokeMethod(qApp,
                [guardThis, strip, progressRun, batchEvent, outcome, totalCount, targetProcessId, targetTypeIndex]()
            {
                if (!strip.isNull())
                {
                    ks::ui::FinishInlineProgressRun(strip.data(), progressRun);
                }
                if (guardThis.isNull())
                {
                    return;
                }
                guardThis->setProperty(ks::handle::progress::kBatchCloseRunningProperty, false);

                // 日志沿用原字段，并记录是否中途停止。
                info << *batchEvent
                    << "[HandleDock] closeSameTypeHandlesInCurrentProcess: pid="
                    << targetProcessId
                    << ", typeIndex="
                    << targetTypeIndex
                    << ", total="
                    << totalCount
                    << ", success="
                    << outcome.successCount
                    << ", fail="
                    << outcome.failCount
                    << ", canceled="
                    << (outcome.canceled ? "true" : "false")
                    << ", lastError="
                    << outcome.lastErrorText
                    << eol;

                // 结果提示：完整执行沿用原文案；中途停止时额外写出未执行数量。
                const QString lastErrorText = QString::fromStdString(outcome.lastErrorText);
                if (outcome.canceled)
                {
                    const qint64 notRunCount = totalCount - static_cast<qint64>(outcome.attemptedCount);
                    QMessageBox::information(
                        guardThis,
                        QStringLiteral("批量关闭句柄"),
                        QStringLiteral("已停止。\n成功: %1\n失败: %2\n未执行: %3\n最后错误: %4")
                        .arg(outcome.successCount)
                        .arg(outcome.failCount)
                        .arg(notRunCount)
                        .arg(lastErrorText));
                }
                else
                {
                    QMessageBox::information(
                        guardThis,
                        QStringLiteral("批量关闭句柄"),
                        QStringLiteral("执行完成。\n成功: %1\n失败: %2\n最后错误: %3")
                        .arg(outcome.successCount)
                        .arg(outcome.failCount)
                        .arg(lastErrorText));
                }
                if (guardThis.isNull())
                {
                    return;
                }

                // 批量关闭期间若已有列表刷新在进行，把进度行交还给该刷新。
                if (guardThis->m_refreshInProgress && !strip.isNull())
                {
                    ks::ui::BeginInlineProgressRun(strip.data(), ks::handle::progress::refreshOwner(),
                        QStringLiteral("正在枚举系统句柄"), 0);
                }
                guardThis->requestAsyncRefresh(true);
            }, Qt::QueuedConnection);
        });
}
