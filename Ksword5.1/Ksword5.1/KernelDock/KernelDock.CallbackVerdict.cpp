#include "KernelDockVerdictUi.h"

// ============================================================
// KernelDock.CallbackVerdict.cpp
// 作用：内核审计 › 回调遍历页接入统一列表骨架（通用部分见 KernelDock.HookVerdict.cpp）：
// - 判定列只加在“回调列表”；本轮 Minifilter 回调树不接判定，树为当前页签时隐藏筛选标签与说明条，
//   摘要行保留并随页签移到树的底部（显示行数一段不写，树是另一种范围）；
// - 筛选标签放在搜索框右侧；说明条插在结果区与手动移除面板之间，摘要行浮在当前结果视图底部（覆盖层）；
// - 工具栏状态标签只保留复制、打开目录、安全移除等操作回执（为空时隐藏），采集状态改由摘要行显示；
// - 摘要行的不完整原因：响应截断、快照没有通过一致性校验、当前不支持与查询失败的行数。
// ============================================================

#include "KernelDock.h"
#include "KernelCallbackVerdict.h"
#include "../UI/CollectionSummaryOverlay.h"

#include "../../../shared/driver/KswordArkCallbackIoctl.h"

#include <QAbstractItemView>
#include <QBoxLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>

void KernelDockVerdictAccess::initializeCallbackEnumPage(KernelDock& dock, const int verdictColumn, QTabWidget* resultTabs)
{
    if (dock.m_callbackEnumLayout == nullptr || dock.m_callbackEnumToolLayout == nullptr
        || dock.m_callbackEnumFilterEdit == nullptr)
    {
        return;
    }
    // definitions：筛选标签；“无法检查”包括查询失败、当前不支持、截断与未知状态的项（未注册是查询成功的空结果，不在其中）。
    const QVector<ks::ui::ResultFilterDefinition> definitions = {
        { QString::fromLatin1(ks::ui::kVerdictFilterAll), ks::i18n::sourceText(QStringLiteral("全部")), QString() },
        { QString::fromLatin1(ks::ui::kVerdictFilterAttention), ks::i18n::sourceText(QStringLiteral("需关注")),
            ks::i18n::sourceText(QStringLiteral("可疑与高危的回调")) },
        { QString::fromLatin1(ksword::kernel_callback_verdict::kCallbackFilterUnresolved),
            ks::i18n::sourceText(QStringLiteral("模块未解析")),
            ks::i18n::sourceText(QStringLiteral("回调地址没有匹配到已加载模块")) },
        { QString::fromLatin1(ks::ui::kVerdictFilterUnverifiable), ks::i18n::sourceText(QStringLiteral("无法检查")),
            ks::i18n::sourceText(QStringLiteral("查询失败或当前不支持的项")) }
    };
    // 判定列显示在“类别”（默认隐藏）与“注册类型”之后（显示位置 2），保持在分隔行合并单元格的右侧。
    KernelVerdictPageState* state = installPage(dock, KernelVerdictPage::CallbackEnum, verdictColumn, 2,
        definitions, ksword::kernel_callback_verdict::CallbackEnumVerdictFilters());
    if (state == nullptr)
    {
        return;
    }
    state->resultTabs = resultTabs;

    // 回调列表是完整清单，大多数行判定为“可信”：判定列改成窄的小图标列，
    // 可信行留空，只有需要留意的行出现图标，判定文字与原因放进悬停提示；筛选与计数仍按判定等级。
    // 须在 installPage 设置着色文字委托之后调用，由它替换委托并把该列设为固定窄宽。
    ks::ui::UseVerdictMarkerColumn(dock.m_callbackEnumTable, verdictColumn);

    // 筛选标签紧跟搜索框；操作回执标签仍在行尾。
    const int filterEditIndex = dock.m_callbackEnumToolLayout->indexOf(dock.m_callbackEnumFilterEdit);
    dock.m_callbackEnumToolLayout->insertWidget(filterEditIndex + 1, state->filterBar.data());

    // 手动刷新（刷新按钮，右键“刷新”也转到按钮）时清掉上一次的操作回执，旧回执不会跨多次刷新一直留在工具栏。
    // 不放在 markCollecting 里：安全移除完成后会立刻自动刷新，“安全移除完成”回执需要保留。
    if (dock.m_refreshCallbackEnumButton != nullptr && dock.m_callbackEnumStatusLabel != nullptr)
    {
        // receiptLabel：回执标签，同时作为连接的上下文对象，标签释放后连接自动断开。
        QLabel* receiptLabel = dock.m_callbackEnumStatusLabel;
        QObject::connect(dock.m_refreshCallbackEnumButton, &QPushButton::clicked, receiptLabel, [receiptLabel]() {
            ksword::kernel_dock_internal::ShowKernelActionFeedback(receiptLabel, QString());
        });
    }

    // 说明条：结果区（布局第 0 项）之后、手动移除面板之前；用固定下标，与移除面板的创建先后无关。
    // 摘要行已由 installPage 浮在回调列表底部（覆盖层），不进布局。
    dock.m_callbackEnumLayout->insertWidget(1, state->guidanceStrip.data(), 0);

    // moveSummaryOverlay：按当前页签把摘要覆盖层挂到回调列表或 Minifilter 回调树底部。
    // 调用方式：moveSummaryOverlay(dock, state)；首次接入与页签切换时调用，宿主未变时覆盖层不做事。
    const auto moveSummaryOverlay = [](KernelDock& targetDock, KernelVerdictPageState& targetState) {
        QAbstractItemView* host = targetDock.m_callbackEnumTable; // host：覆盖层的新宿主，默认回调列表。
        if (callbackTreeCurrent(targetDock, targetState))
        {
            host = targetDock.m_minifilterCallbackTree;
        }
        ks::ui::SetCollectionSummaryOverlayHost(targetState.summaryLine.data(), host);
    };

    // 页签切换：Minifilter 回调树为当前页签时隐藏筛选标签，摘要行移到树的底部并改写显示行数，说明条随之隐藏。
    if (resultTabs != nullptr)
    {
        KernelDock* dockPointer = &dock;
        QObject::connect(resultTabs, &QTabWidget::currentChanged, state, [dockPointer, moveSummaryOverlay]() {
            KernelVerdictPageState* currentState = pageState(*dockPointer, KernelVerdictPage::CallbackEnum);
            if (currentState == nullptr)
            {
                return;
            }
            if (currentState->filterBar != nullptr)
            {
                currentState->filterBar->setVisible(!callbackTreeCurrent(*dockPointer, *currentState));
            }
            moveSummaryOverlay(*dockPointer, *currentState);
            refreshSummary(*dockPointer, KernelVerdictPage::CallbackEnum);
            refreshGuidance(*dockPointer, KernelVerdictPage::CallbackEnum);
        });
        state->filterBar->setVisible(!callbackTreeCurrent(dock, *state));
        moveSummaryOverlay(dock, *state);
    }
    refreshSummary(dock, KernelVerdictPage::CallbackEnum);
}

bool KernelDockVerdictAccess::callbackTreeCurrent(const KernelDock& dock, const KernelVerdictPageState& state)
{
    // 页签控件或树尚未创建时视为显示回调列表。
    return state.resultTabs != nullptr
        && dock.m_minifilterCallbackTree != nullptr
        && state.resultTabs->currentWidget() == dock.m_minifilterCallbackTree;
}

QStringList KernelDockVerdictAccess::callbackPartialReasons(const KernelDock& dock, const KernelVerdictPageState& state)
{
    // reasons：按“截断 → 快照校验 → 当前不支持 → 查询失败”的顺序拼接。
    QStringList reasons;
    if (state.report.truncated)
    {
        reasons << ks::i18n::sourceText(QStringLiteral("结果被截断"));
    }
    if (callbackSnapshotUnverified(state.report))
    {
        reasons << ks::i18n::sourceText(QStringLiteral("快照未通过一致性校验"));
    }

    // unsupportedCount / queryFailedCount：当前快照里没有枚举成的两类状态行数。
    int unsupportedCount = 0;
    int queryFailedCount = 0;
    for (const KernelCallbackEnumEntry& entry : dock.m_callbackEnumRows)
    {
        if (entry.status == KSWORD_ARK_CALLBACK_ENUM_STATUS_UNSUPPORTED)
        {
            ++unsupportedCount;
        }
        else if (entry.status == KSWORD_ARK_CALLBACK_ENUM_STATUS_QUERY_FAILED)
        {
            ++queryFailedCount;
        }
    }
    if (unsupportedCount > 0)
    {
        reasons << ks::i18n::sourceText(QStringLiteral("%1 项当前不支持")).arg(unsupportedCount);
    }
    if (queryFailedCount > 0)
    {
        reasons << ks::i18n::sourceText(QStringLiteral("%1 项查询失败")).arg(queryFailedCount);
    }
    return reasons;
}

bool KernelDockVerdictAccess::callbackSnapshotUnverified(const KernelVerdictCollectReport& report)
{
    // 旧协议没有提供快照一致性校验，与校验不一致同样按“没有通过”处理。
    return report.protocolVersion < KSWORD_ARK_CALLBACK_ENUM_PROTOCOL_VERSION || !report.snapshotConsistent;
}

QString KernelDockVerdictAccess::callbackStatusToolTip(const KernelDock& dock, const KernelVerdictCollectReport& report)
{
    // unsupportedCount：驱动不支持的私有来源行数（与原工具栏状态的计数方式相同）。
    qulonglong unsupportedCount = 0ULL;
    for (const KernelCallbackEnumEntry& entry : dock.m_callbackEnumRows)
    {
        if (entry.status == KSWORD_ARK_CALLBACK_ENUM_STATUS_UNSUPPORTED)
        {
            ++unsupportedCount;
        }
    }

    // snapshotSuffix：快照一致时写页数、重试次数与哈希，否则说明旧协议没有提供一致性校验。
    const QString snapshotSuffix = !callbackSnapshotUnverified(report)
        ? ksword::kernel_dock_internal::kernelText(
            "kernel.callback.enum.status.snapshot_consistent_suffix",
            QStringLiteral("，快照一致（%1 页，重试 %2 次，Hash %3）"))
            .arg(report.snapshotPageCount)
            .arg(report.snapshotRetryCount)
            .arg(ksword::kernel_dock_internal::FormatKernelVerdictAddress(report.snapshotHash))
        : ksword::kernel_dock_internal::kernelText(
            "kernel.callback.enum.status.snapshot_legacy_suffix",
            QStringLiteral("，旧协议未提供快照一致性校验（%1 页）"))
            .arg(report.snapshotPageCount);

    // 原工具栏状态全文：已刷新项数、私有未支持项数、截断后缀与快照后缀。
    const QString truncatedSuffix = report.truncated
        ? ksword::kernel_dock_internal::kernelText(
            "kernel.callback.enum.status.truncated_suffix", QStringLiteral("，响应截断"))
        : QString();
    return ksword::kernel_dock_internal::kernelText(
        "kernel.callback.enum.status.summary", QStringLiteral("状态：已刷新 %1 项，私有未支持 %2 项%3%4"))
        .arg(static_cast<qulonglong>(report.returnedCount))
        .arg(unsupportedCount)
        .arg(truncatedSuffix)
        .arg(snapshotSuffix);
}

ksword::kernel_dock_internal::KernelVerdictGuidance KernelDockVerdictAccess::callbackGuidance(const KernelDock& dock)
{
    // entry：回调列表当前行对应的记录；分隔行、被筛掉的行或没有选中时为空。
    const KernelCallbackEnumEntry* entry = dock.currentCallbackEnumEntry();
    if (entry == nullptr)
    {
        return {};
    }
    return ksword::kernel_callback_verdict::BuildCallbackEnumGuidance(*entry);
}
