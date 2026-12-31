#include "MonitorEventFilterProjection.h"
#include "MonitorCanonicalExport.h"
#include <QPushButton>
#include "ProcessTraceMonitorWidget.h"
#include "../UI/TableContextMenu.h"
#include "../UI/InlineProgressStripHost.h" // 导出进度行登记在页面名下。
#include "../theme.h"

// ============================================================
// ProcessTraceMonitorWidget.Export.cpp
// 作用：
// 1) 实现事件表右键菜单与结果导出；
// 2) 保持 Actions.cpp 低于 1000 行，满足项目拆分规范；
// 3) 复用进程详情跳转逻辑，便于结果联动。
// ============================================================

#include "MonitorTextViewer.h"
#include "MonitorNavigationSchema.h"
#include "../OnlineScan/SandboxUploadActions.h"
#include "../ProcessDock/ProcessDetailWindow.h"
#include "../UI/MainWindowNavigation.h"

#include <QApplication>
#include <QClipboard>
#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QMenu>
#include <QMessageBox>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTextStream>

#include <algorithm>
#include <string>

namespace
{
    // openProcessDetailWindow：
    // - 作用：按 PID 打开进程详情窗口；
    // - 调用：事件表右键“转到进程详情”复用该辅助函数。
    void openProcessDetailWindow(QWidget* parentWidget, const std::uint32_t pidValue)
    {
        if (pidValue == 0)
        {
            return;
        }

        // 事件表右键跳转必须快速返回 UI：
        // - 不在这里做 QueryProcessStaticDetailByPid；
        // - 详情窗口后台补齐慢字段并按需加载重型页。
        ks::process::ProcessRecord record;
        record.pid = pidValue;
        record.processName = ks::process::GetProcessNameByPID(pidValue);
        if (record.processName.empty())
        {
            record.processName = "PID_" + std::to_string(pidValue);
        }

        ProcessDetailWindow* detailWindow = new ProcessDetailWindow(record, nullptr);
        detailWindow->setAttribute(Qt::WA_DeleteOnClose, true);
        detailWindow->show();
        detailWindow->raise();
        detailWindow->activateWindow();
    }

    // extractPidFromPidTidText：
    // - 作用：从“PID / TID”文本中提取前半段 PID；
    // - 调用：事件表右键跳转进程详情时使用。
    bool extractPidFromPidTidText(const QString& pidTidText, std::uint32_t* pidOut)
    {
        if (pidOut == nullptr)
        {
            return false;
        }

        const QString pidText = pidTidText.section('/', 0, 0).trimmed();
        bool parseOk = false;
        const std::uint32_t pidValue = pidText.toUInt(&parseOk, 10);
        if (!parseOk || pidValue == 0)
        {
            return false;
        }

        *pidOut = pidValue;
        return true;
    }

    // processTracePropertyValue：
    // - 作用：在事件详情的 Properties 分区里按 ETW 属性名（不区分大小写）取值；
    // - 调用：事件表右键构建“转到文件 / 转到注册表”前使用；
    // - 入参 document：采集时生成的事件字段文档；入参 propertyName：属性名，例如 FileName；
    // - 返回：第一个同名属性的值；没有时返回空串。
    QString processTracePropertyValue(const ks::ui::FieldDocument& document, const QString& propertyName)
    {
        // sectionNode：文档顶层分区；ETW 属性都挂在名为 Properties 的分区下。
        for (const ks::ui::FieldNode& sectionNode : document.nodes)
        {
            if (sectionNode.kind != ks::ui::FieldNode::Kind::Section
                || sectionNode.name != QStringLiteral("Properties"))
            {
                continue;
            }
            // fieldNode：单个 ETW 属性，name 是属性名原文，value 是格式化后的值。
            for (const ks::ui::FieldNode& fieldNode : sectionNode.children)
            {
                if (fieldNode.name.compare(propertyName, Qt::CaseInsensitive) == 0)
                {
                    return fieldNode.value.trimmed();
                }
            }
        }
        return QString();
    }
}

void ProcessTraceMonitorWidget::showEventContextMenu(const QPoint& position)
{
    if (m_eventTable == nullptr)
    {
        return;
    }

    const QModelIndex index = m_eventTable->indexAt(position);
    if (!index.isValid())
    {
        return;
    }

    const int row = index.row();
    const int column = index.column();

    QMenu menu(this);
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* viewDetailAction = menu.addAction(QIcon(":/Icon/process_details.svg"), QStringLiteral("查看返回详情"));
    menu.addSeparator();
    QAction* copyDetailAction = menu.addAction(QIcon(":/Icon/log_copy.svg"), QStringLiteral("复制返回详情文本"));
    QAction* copyCellAction = menu.addAction(QIcon(":/Icon/log_copy.svg"), QStringLiteral("复制单元格"));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyCellAction, ks::ui::TableContextActionRole::CopyCell);
    QAction* copyRowAction = menu.addAction(QIcon(":/Icon/log_clipboard.svg"), QStringLiteral("复制整行"));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
    menu.addSeparator();
    QAction* gotoProcessAction = menu.addAction(QIcon(":/Icon/process_details.svg"), QStringLiteral("转到进程详细信息"));
    ks::online_scan::addVirusTotalSandboxMenu(
        &menu,
        this,
        [this, row]() -> ks::online_scan::SandboxUploadTarget {
            // 输入：进程定向事件表当前右键行。
            // 处理：优先从 PID/TID 列提取进程 PID；失败时再尝试 Root PID 列。
            // 返回：PID 对应进程镜像路径和来源文本；无法解析时返回 errorText，统一菜单 helper 负责弹窗。
            const auto itemTextAt = [this, row](const int column) -> QString {
                QTableWidgetItem* itemPointer = m_eventTable != nullptr ? m_eventTable->item(row, column) : nullptr;
                return itemPointer != nullptr ? itemPointer->text() : QString();
            };

            std::uint32_t pidValue = 0;
            if (!extractPidFromPidTidText(itemTextAt(EventColumnPidTid), &pidValue) &&
                !ks::online_scan::tryParsePidFromText(itemTextAt(EventColumnRootPid), &pidValue))
            {
                return {
                    QString(),
                    QStringLiteral("进程定向事件"),
                    QStringLiteral("当前事件行未解析出有效 PID 或 Root PID，无法上传发起进程文件。")
                };
            }

            const QString processPath = QString::fromStdString(ks::process::QueryProcessPathByPid(pidValue)).trimmed();
            if (processPath.isEmpty())
            {
                return {
                    QString(),
                    QStringLiteral("进程定向事件 PID=%1").arg(pidValue),
                    QStringLiteral("无法解析 PID=%1 的进程镜像路径。进程可能已退出，或当前权限不足。").arg(pidValue)
                };
            }

            return {
                processPath,
                QStringLiteral("进程定向事件 PID=%1").arg(pidValue),
                QString()
            };
        });

    // traceJumpFilePath / traceJumpRegistryPath：本行事件涉及的文件与注册表键，弹出菜单前一次取好；
    // 取不到时对应菜单项置灰。
    QString traceJumpFilePath;
    QString traceJumpRegistryPath;
    // jumpRecord：右键所在行对应的不可变事件记录，类别与 ETW 属性都从这里读。
    const auto jumpRecord = eventRecordAt(row);
    if (jumpRecord)
    {
        // detailDocument：采集时生成的字段文档，ETW 属性在 Properties 分区下。
        const ks::ui::FieldDocument& detailDocument = jumpRecord->value.detailDocument;
        // 文件：Kernel-File 与 Kernel-Image 用 FileName，Kernel-Process 的进程启动事件用 ImageName。
        for (const QString& propertyName : {
            QStringLiteral("FileName"), QStringLiteral("OpenPath"), QStringLiteral("FilePath"),
            QStringLiteral("ImageName"), QStringLiteral("ImageFileName")})
        {
            traceJumpFilePath = ks::monitor::ResultJumpFilePath(processTracePropertyValue(detailDocument, propertyName));
            if (!traceJumpFilePath.isEmpty())
            {
                break;
            }
        }
        // 注册表：只在注册表类事件里取。KeyName 是完整键路径；打开/创建键事件给的是
        // RelativeName，可能相对于 BaseName，相对时把两者拼起来再判断。
        if (jumpRecord->value.typeText == QStringLiteral("注册表"))
        {
            traceJumpRegistryPath = ks::monitor::ResultJumpRegistryKeyPath(
                processTracePropertyValue(detailDocument, QStringLiteral("KeyName")));
            // relativeName / baseName：打开或创建键时的相对名与基准键。
            const QString relativeName = processTracePropertyValue(detailDocument, QStringLiteral("RelativeName"));
            const QString baseName = processTracePropertyValue(detailDocument, QStringLiteral("BaseName"));
            if (traceJumpRegistryPath.isEmpty())
            {
                traceJumpRegistryPath = ks::monitor::ResultJumpRegistryKeyPath(relativeName);
            }
            if (traceJumpRegistryPath.isEmpty() && !relativeName.isEmpty() && !baseName.isEmpty())
            {
                traceJumpRegistryPath = ks::monitor::ResultJumpRegistryKeyPath(
                    baseName + QLatin1Char('\\') + relativeName);
            }
        }
    }
    menu.addSeparator();
    // gotoFileAction / gotoRegistryAction：追加在菜单末尾的两个跳转项，本行没有对应目标时置灰。
    QAction* gotoFileAction = menu.addAction(
        QIcon(":/Icon/process_details.svg"),
        ks::i18n::sourceText(QStringLiteral("转到文件")));
    gotoFileAction->setEnabled(!traceJumpFilePath.isEmpty());
    QAction* gotoRegistryAction = menu.addAction(ks::i18n::sourceText(QStringLiteral("转到注册表")));
    gotoRegistryAction->setEnabled(!traceJumpRegistryPath.isEmpty());

    QAction* selectedAction = menu.exec(m_eventTable->viewport()->mapToGlobal(position));
    if (selectedAction == nullptr)
    {
        return;
    }

    // 跳转动作：打开文件详情或定位注册表键，跳转本身由主窗口异步完成。
    if (selectedAction == gotoFileAction)
    {
        ks::ui::RequestOpenFileDetailByPath(traceJumpFilePath);
        return;
    }
    if (selectedAction == gotoRegistryAction)
    {
        ks::ui::RequestFocusRegistryPath(traceJumpRegistryPath);
        return;
    }

    if (selectedAction == viewDetailAction)
    {
        openEventDetailViewerForRow(row);
        return;
    }

    if (selectedAction == copyDetailAction)
    {
        QApplication::clipboard()->setText(eventDocumentForRow(row).toPlainText(true));
        return;
    }

    if (selectedAction == copyCellAction)
    {
        QTableWidgetItem* itemPointer = m_eventTable->item(row, column);
        if (itemPointer != nullptr)
        {
            QApplication::clipboard()->setText(itemPointer->text());
        }
        return;
    }

    if (selectedAction == copyRowAction)
    {
        QStringList rowTextList;
        for (int currentColumn = 0; currentColumn < EventColumnCount; ++currentColumn)
        {
            QTableWidgetItem* itemPointer = m_eventTable->item(row, currentColumn);
            rowTextList << (itemPointer != nullptr ? itemPointer->text() : QString());
        }
        QApplication::clipboard()->setText(rowTextList.join('\t'));
        return;
    }

    if (selectedAction == gotoProcessAction)
    {
        QTableWidgetItem* pidItem = m_eventTable->item(row, EventColumnPidTid);
        std::uint32_t pidValue = 0;
        if (pidItem == nullptr || !extractPidFromPidTidText(pidItem->text(), &pidValue))
        {
            QMessageBox::information(this, QStringLiteral("进程跳转"), QStringLiteral("当前行未解析出有效 PID。"));
            return;
        }
        openProcessDetailWindow(this, pidValue);
    }
}

ks::ui::FieldDocument ProcessTraceMonitorWidget::eventDocumentForRow(const int row) const
{
    if (m_eventTable == nullptr || row < 0 || row >= m_eventTable->rowCount()) return {};
    const auto itemTextAt = [this, row](const int column) -> QString {
        const QTableWidgetItem* item = m_eventTable->item(row, column);
        return item != nullptr ? item->text() : QString();
    };
    ks::ui::FieldDocument document;
    document.section(QStringLiteral("事件"));
    document.field(QStringLiteral("时间(100ns)"), itemTextAt(EventColumnTime100ns));
    document.field(QStringLiteral("类型"), itemTextAt(EventColumnType));
    document.field(QStringLiteral("Provider"), itemTextAt(EventColumnProvider));
    document.field(QStringLiteral("事件ID"), itemTextAt(EventColumnEventId));
    document.field(QStringLiteral("事件名"), itemTextAt(EventColumnEventName));
    document.field(QStringLiteral("PID / TID"), itemTextAt(EventColumnPidTid));
    document.field(QStringLiteral("进程"), itemTextAt(EventColumnProcess));
    document.field(QStringLiteral("根PID"), itemTextAt(EventColumnRootPid));
    document.field(QStringLiteral("关系"), itemTextAt(EventColumnRelation));
    document.field(QStringLiteral("ActivityId"), itemTextAt(EventColumnActivityId));
    if (const QTableWidgetItem* item = m_eventTable->item(row, EventColumnTime100ns))
        document.nodes += item->data(Qt::UserRole + 4).value<ks::ui::FieldDocument>().nodes;
    return document;
}

void ProcessTraceMonitorWidget::openEventDetailViewerForRow(const int row) const
{
    if (m_eventTable == nullptr || row < 0 || row >= m_eventTable->rowCount()) return;
    const QTableWidgetItem* event = m_eventTable->item(row, EventColumnEventName);
    monitor_text_viewer::showReadOnlyDocumentWindow(
        const_cast<ProcessTraceMonitorWidget*>(this),
        QStringLiteral("进程定向监控详情 - %1").arg(event ? event->text() : QString()),
        eventDocumentForRow(row),
        QStringLiteral("monitor://process-trace/row-%1.txt").arg(row + 1));
}

void ProcessTraceMonitorWidget::updateEventExportAction()
{
    if (!m_exportButton) return;
    const bool preparing = m_eventExport && m_eventExport->isPreparing();
    const bool busy = m_eventExport && m_eventExport->isBusy();
    m_exportButton->setEnabled(preparing || (!busy && m_eventArchive.size() > 0));
    auto& language = ks::i18n::LanguageManager::instance();
    m_exportButton->setToolTip(preparing
        ? language.text(QStringLiteral("monitor.export.preparing_hint"), QStringLiteral("正在准备完整导出；再次点击可取消准备。"))
        : busy ? language.text(QStringLiteral("monitor.export.in_progress"), QStringLiteral("导出进行中"))
        : ks::i18n::sourceText(QStringLiteral("导出当前事件表中可见的结果")));
}

void ProcessTraceMonitorWidget::exportVisibleRowsToTsv()
{
    const QPointer<ProcessTraceMonitorWidget> guard(this);
    if (m_eventExport) m_eventExport->reconcile();
    if (!guard) return;
    if (m_eventExport && m_eventExport->isPreparing()) { m_eventExport->cancelPreparation(); return; }
    if (m_eventExport && m_eventExport->isBusy()) return;
    const QString defaultFileName = QStringLiteral("process_trace_%1.tsv")
        .arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd_HHmmss")));
    const QString path = QFileDialog::getSaveFileName(this, QStringLiteral("导出进程定向监控结果"), defaultFileName,
        QStringLiteral("TSV 文件 (*.tsv);;文本文件 (*.txt)"));
    if (!guard || path.trimmed().isEmpty() || (m_eventExport && m_eventExport->isBusy())) return;
    try {
        const auto snapshot = ks::monitor::MakeCanonicalExportSnapshot(freezeVisibleEventRowsForExport());
        if (!guard) return;
        if (snapshot->rows.empty()) {
            QMessageBox::information(this, QStringLiteral("导出结果"), QStringLiteral("当前没有可导出的事件。")); return;
        }
        if (!m_eventExport) {
            m_eventExport = new ks::monitor::MonitorCanonicalExport(this);
            m_eventExport->setStateChangedCallback([guard]() { if (guard) guard->updateEventExportAction(); });
            // 导出进度行放在时间轴之后、事件表之上；配置折叠收起时仍可见。
            if (m_eventTimelineWidget)
            {
                m_eventExport->setProgressStrip(ks::ui::InsertInlineProgressStripAfter(
                    this, QStringLiteral("process_trace_export_progress"), m_eventTimelineWidget));
            }
        }
        const bool started = m_eventExport->start(snapshot, QStringLiteral("monitor/process-trace/session-%1/retained-events").arg(snapshot->sessionGeneration), path, QString(),
            [guard](const ks::monitor::CanonicalExportOutcome& result) {
                if (!guard || result.kind == ks::monitor::CanonicalExportOutcomeKind::Canceled) return;
                auto& language = ks::i18n::LanguageManager::instance();
                if (result.kind == ks::monitor::CanonicalExportOutcomeKind::Empty) {
                    QMessageBox::information(guard, QStringLiteral("导出结果"), QStringLiteral("当前筛选结果为空，没有可导出的可见行。")); return;
                }
                if (result.kind != ks::monitor::CanonicalExportOutcomeKind::FileFinished) {
                    QMessageBox::warning(guard, QStringLiteral("导出结果"), language.text(QStringLiteral("monitor.export.not_accepted"),
                        QStringLiteral("未开始写入文件，请重试导出。"))); return;
                }
                const auto& receipt = result.receipt;
                if (receipt.phase == ks::ui::CompleteExportPhase::OutcomeUnavailable) {
                    QMessageBox::warning(guard, language.text(QStringLiteral("monitor.export.result_unconfirmed_title"), QStringLiteral("导出结果待确认")),
                        language.text(QStringLiteral("monitor.export.result_unconfirmed"), QStringLiteral("导出结果尚未确认，请核对目标文件：%1")).arg(receipt.outputPath)); return;
                }
                if (!receipt.succeeded()) QMessageBox::warning(guard, QStringLiteral("导出结果"),
                    language.text(QStringLiteral("monitor.export.write_failed"), QStringLiteral("导出失败：%1")).arg(receipt.nativeError));
                else {
                    kLogEvent event;
                    info << event << "[ProcessTraceMonitorWidget] 导出可见事件完成, path="
                        << receipt.outputPath.toStdString() << ", visibleCount=" << receipt.rows << eol;
                    QMessageBox::information(guard, QStringLiteral("导出结果"), QStringLiteral("导出完成：%1").arg(receipt.outputPath));
                }
            });
        if (!guard) return;
        if (!started) QMessageBox::information(this, QStringLiteral("导出结果"),
            ks::i18n::LanguageManager::instance().text(QStringLiteral("monitor.export.not_accepted"), QStringLiteral("未开始写入文件，请重试导出。")));
    } catch (...) {
        if (guard) QMessageBox::warning(guard, QStringLiteral("导出结果"),
            ks::i18n::LanguageManager::instance().text(QStringLiteral("monitor.export.not_accepted"), QStringLiteral("未开始写入文件，请重试导出。")));
    }
    if (guard) updateEventExportAction();
}
