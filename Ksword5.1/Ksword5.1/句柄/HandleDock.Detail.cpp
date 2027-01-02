#include "HandleDock.h"
#include "../UI/TableInteractionSupport.h"
#include "../ksword/log/log.h"
#include "../theme.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/InlineProgressRun.h" // ks::ui::BeginInlineProgressRun：对象头页详情查询进度行的轮次管理
#include "../UI/InlineProgressStrip.h" // ks::ui::InlineProgressStrip：对象头页的共享页内进度行
#include "HandleDockProgress.h" // ks::handle::progress::kDetailSlot：对象头页进度行槽位与所有者标签

// ============================================================
// HandleDock.Detail.cpp
// 作用：
// - 承载句柄详情异步刷新与详情表回填逻辑；
// - 承载句柄表头的列管理菜单；
// - 与主 UI 文件拆开，控制单文件规模。
// ============================================================

#include <QHeaderView>
#include <QLabel>
#include <QMenu>
#include <QMetaObject>
#include <QPointer>
#include <QRunnable>
#include <QThreadPool>
#include <QTreeWidget>
#include <QTreeWidgetItem>

#include <memory>

// syncHandleDetailBusyIndicators 作用：按句柄详情查询是否仍在后台执行，同步任务卡片与对象头页进度行。
// 调用方式：requestHandleDetailRefresh 登记的控制器状态回调内调用（忙碌状态每次变化都会触发）。
// 传入传出：无。查询只读且很快被新选择取代，不提供取消；忙碌期间被新请求接替时进度行继续显示。
void HandleDock::syncHandleDetailBusyIndicators()
{
    // detailStrip：对象头页状态文字下方的进度行；页面尚未构建时为空。
    ks::ui::InlineProgressStrip* const detailStrip =
        ks::ui::FindInlineProgressSlot(m_objectHeaderPage, ks::handle::progress::kDetailSlot);
    if (m_handleDetailRefreshInProgress)
    {
        if (m_handleDetailRefreshProgressPid > 0)
        {
            // 详情字段数量在查询完成前未知：卡片显示忙碌状态。
            kPro.set(m_handleDetailRefreshProgressPid, "后台查询句柄详情", 0, kProgress::kIndeterminateProgress);
        }
        if (detailStrip != nullptr && ks::ui::InlineProgressRunOwner(detailStrip) != ks::handle::progress::detailOwner())
        {
            ks::ui::BeginInlineProgressRun(detailStrip, ks::handle::progress::detailOwner(),
                QStringLiteral("正在查询句柄详情"), 0);
        }
        return;
    }
    // 查询结束（完成、失败、取消或被取代后空闲）：收起进度行。
    ks::ui::FinishInlineProgressOwner(detailStrip, ks::handle::progress::detailOwner());
}

// 析构先关闭详情投递门禁，再让派生成员和子控件开始销毁。
HandleDock::~HandleDock()
{
    if (m_handleFilterOperation) m_handleFilterOperation->close();
    if (m_exportOperation) m_exportOperation->close();
    if (m_handleDetailOperation)
    {
        m_handleDetailOperation->close();
    }
}

void HandleDock::requestHandleDetailRefresh(const bool forceRefresh)
{
    (void)forceRefresh; // 选择变化与手动请求都保留最新行快照，最多一个待执行请求。
    if (!m_handleDetailOperation)
    {
        m_handleDetailOperation = std::make_unique<ks::ui::AsyncOperation>(this);
        m_handleDetailOperation->setStateChangedCallback([this]()
        {
            m_handleDetailRefreshInProgress = m_handleDetailOperation->isBusy();
            // 任务卡片与对象头页进度行统一在此同步：卡片显示忙碌状态，不再写固定的假百分比。
            syncHandleDetailBusyIndicators();
        });
    }
    const HandleRow* const row = selectedHandleRow(); // 只在 UI 线程取得当前行。
    if (row == nullptr)
    {
        m_handleDetailOperation->cancel();
        m_handleDetailRefreshTicket = m_handleDetailOperation->generation();
        // 状态标签位于 Object Header 页：与该页初始占位同一句，说明要去 Handle Table 页选句柄。
        showHandleDetailPlaceholder(QStringLiteral("● 请先在 Handle Table 页选中一个句柄，这里会显示它的对象头。"));
        return;
    }
    const HandleRow rowSnapshot = *row; // 后台查询和延期重放共用不可变身份快照。
    if (m_handleDetailStatusLabel != nullptr)
    {
        m_handleDetailStatusLabel->setText(QStringLiteral("● 正在刷新句柄详情..."));
    }
    if (m_handleDetailRefreshProgressPid <= 0)
    {
        m_handleDetailRefreshProgressPid = kPro.addReusable(this, "句柄详情", "准备读取句柄详情");
    }
    const int progressPid = m_handleDetailRefreshProgressPid; // 收尾不得借用页面成员。
    m_handleDetailRefreshTicket = m_handleDetailOperation->submit<HandleRow, HandleDetailRefreshResult>(
        rowSnapshot,
        [](const HandleRow& snapshot, const ks::ui::AsyncOperationToken& token)
        {
            if (token.isCanceled())
            {
                return HandleDetailRefreshResult{};
            }
            return buildHandleDetailRefreshResult(snapshot);
        },
        [this, rowSnapshot](const HandleDetailRefreshResult& result, const std::uint64_t ticket)
        {
            return tryApplyHandleDetailRefreshResult(ticket, rowSnapshot, result);
        },
        [this](std::exception_ptr)
        {
            if (m_handleDetailStatusLabel != nullptr)
            {
                m_handleDetailStatusLabel->setText(QStringLiteral("● 句柄详情刷新失败。"));
            }
        },
        [progressPid](const ks::ui::AsyncOperationOutcome outcome)
        {
            kPro.set(progressPid, outcome == ks::ui::AsyncOperationOutcome::Applied
                ? "句柄详情刷新完成" : "句柄详情查询已结束", 0, 100.0f);
        });
}

bool HandleDock::tryApplyHandleDetailRefreshResult(const std::uint64_t refreshTicket,
    const HandleRow& expectedRow, const HandleDetailRefreshResult& refreshResult)
{
    // 代次和当前选择身份都必须匹配；对象地址和进程创建时间避免复用旧句柄行。
    const HandleRow* const selected = selectedHandleRow(); // 仅主线程读取当前缓存。
    if (!m_handleDetailOperation || !m_handleDetailOperation->isCurrent(refreshTicket)
        || refreshTicket != m_handleDetailRefreshTicket || selected == nullptr
        || selected->processId != expectedRow.processId
        || selected->processCreationTime != expectedRow.processCreationTime
        || selected->handleValue != expectedRow.handleValue
        || selected->objectAddress != expectedRow.objectAddress
        || selected->typeIndex != expectedRow.typeIndex)
    {
        return true;
    }
    // 详情已是稳定字段文档；旧隐藏树不存在，不再为它执行无意义的菜单延期与重建。
    applyHandleDetailRefreshResult(refreshTicket, refreshResult);
    return true;
}

void HandleDock::applyHandleDetailRefreshResult(
    const std::uint64_t refreshTicket,
    const HandleDetailRefreshResult& refreshResult)
{
    if (refreshTicket < m_handleDetailRefreshTicket)
    {
        return;
    }

    if (m_handleDetailFields == nullptr)
    {
        return;
    }
    // 唯一文档直接来自同一异步结果，投影原位更新真实变化字段。
    ks::ui::FieldDocument document;
    document.section(QStringLiteral("Object Header"));
    for (const HandleDetailField& field : refreshResult.fields)
    {
        document.field(field.keyText, field.valueText);
    }
    m_handleDetailFields->setDocument(document);

    QString statusText = QStringLiteral("● 详情刷新完成 %1 ms").arg(refreshResult.elapsedMs);
    if (!refreshResult.diagnosticText.trimmed().isEmpty())
    {
        statusText += QStringLiteral(" | 存在诊断；详情已写入日志。");
        kLogEvent diagnosticEvent;
        warn << diagnosticEvent
            << "[HandleDock] detail refresh completed with diagnostics, fieldCount="
            << refreshResult.fields.size()
            << ", detail=" << refreshResult.diagnosticText.toStdString()
            << eol;
    }
    if (m_handleDetailStatusLabel != nullptr)
    {
        m_handleDetailStatusLabel->setText(statusText);
    }


}

void HandleDock::showHandleHeaderContextMenu(const QPoint& localPosition)
{
    if (m_tableWidget == nullptr || m_tableWidget->header() == nullptr)
    {
        return;
    }

    QHeaderView* header = m_tableWidget->header();
    QMenu menu(this);
    // 显式填充菜单背景，避免浅色模式下继承透明样式出现黑底。
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    for (int columnIndex = 0; columnIndex < static_cast<int>(HandleTableColumn::Count); ++columnIndex)
    {
        const QString columnTitle = m_tableWidget->headerItem()->text(columnIndex);
        QAction* columnAction = menu.addAction(columnTitle);
        columnAction->setCheckable(true);
        columnAction->setChecked(!header->isSectionHidden(columnIndex));
        connect(columnAction, &QAction::toggled, this, [this, header, columnIndex](const bool checked)
            {
                header->setSectionHidden(columnIndex, !checked);
                // 用户手动切换过“差异”列后，本次会话不再按枚举来源自动显隐它。
                if (columnIndex == static_cast<int>(HandleTableColumn::DiffStatus))
                {
                    m_diffColumnUserToggled = true;
                }
            });
    }
    menu.exec(header->viewport()->mapToGlobal(localPosition));
}

void HandleDock::applyDiffColumnVisibilityForEnumMode()
{
    // 表格尚未创建，或用户本次会话已手动决定过“差异”列，都不做自动调整。
    if (m_tableWidget == nullptr || m_diffColumnUserToggled)
    {
        return;
    }

    // compareModeActive：当前枚举来源是否会产生用户态/内核双源差异结果。
    // 只有 Kernel HandleTable 会同时比对用户态快照，其它来源每行都是“未对比”。
    const bool compareModeActive =
        m_filterDocument.globalSettings.enumMode == ks::handle::FilterEnumMode::KernelHandleTable;
    m_tableWidget->setColumnHidden(static_cast<int>(HandleTableColumn::DiffStatus), !compareModeActive);
}

void HandleDock::showHandleDetailPlaceholder(const QString& messageText)
{
    if (m_handleDetailStatusLabel != nullptr)
    {
        m_handleDetailStatusLabel->setText(messageText);
    }
    // 状态提示已有单独标签，选择清空时只清空规范文档，不制造占位字段。
    if (m_handleDetailFields != nullptr)
    {
        m_handleDetailFields->setDocument(ks::ui::FieldDocument{});
    }
}
