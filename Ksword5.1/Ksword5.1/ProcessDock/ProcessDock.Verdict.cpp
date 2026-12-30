#include "ProcessDock.h"

// ============================================================
// ProcessDock.Verdict.cpp
// 作用：进程›进程列表接入统一列表骨架——带计数的判定筛选标签（全部 / 需关注 / 无签名 / 隐藏）、
//      被标出进程的“原因 / 建议”说明条与页底摘要行，以及首页体检跳转时的筛选。
// 判定口径（只读已采集的缓存，不新增查询）：
// - 无签名：签名已完成校验但不受信任，且有映像路径；
// - 隐藏：本轮只在内核枚举中出现；
// - 需关注 = 无签名 或 隐藏。
// 说明：选中“全部”以外的筛选时，列表与搜索一样切到扁平视图。周期刷新不登记任务卡片。
//      处置动作只走原右键菜单，说明条不放按钮。
//      签名按轮次补齐期间，摘要行下方显示“签名校验 已校验/需校验”的页内进度（同样不登记任务卡片）。
// ============================================================

#include "../Internationalization/LanguageManager.h"
#include "../UI/CollectionSummaryLine.h"
#include "../UI/FlowLayout.h"
#include "../UI/ResultFilterBar.h"
#include "../UI/VerdictGuidanceStrip.h"
#include "ProcessProgressStrips.h"

#include <QItemSelectionModel>
#include <QTableView>
#include <QVBoxLayout>

namespace
{
    // 判定筛选 id：与首页体检卡片、“需要关注”行携带的筛选 id 一致。
    const QString kFilterAll = QStringLiteral("all");
    const QString kFilterAttention = QStringLiteral("attention");
    const QString kFilterUnsigned = QStringLiteral("unsigned");
    const QString kFilterHidden = QStringLiteral("hidden");

    // isUnsignedRecord 作用：签名校验已完成但不受信任，且确有映像路径。
    bool isUnsignedRecord(const ks::process::ProcessRecord& record)
    {
        return record.signatureEvaluated && !record.signatureTrusted && !record.imagePath.empty();
    }
}

void ProcessDock::initializeProcessVerdictUi()
{
    if (m_controlLayout == nullptr || m_processPageLayout == nullptr || m_processTable == nullptr)
    {
        return;
    }
    // 筛选标签放进进程工具行（FlowLayout，窄窗自动换行）。
    m_processVerdictFilterBar = new ks::ui::ResultFilterBar(m_processListPage);
    m_processVerdictFilterBar->setFilters({
        {kFilterAll, ks::i18n::sourceText(QStringLiteral("全部")), QString()},
        {kFilterAttention, ks::i18n::sourceText(QStringLiteral("需关注")),
            ks::i18n::sourceText(QStringLiteral("无签名或只在内核枚举中出现的进程"))},
        {kFilterUnsigned, ks::i18n::sourceText(QStringLiteral("无签名")), QString()},
        {kFilterHidden, ks::i18n::sourceText(QStringLiteral("隐藏")),
            ks::i18n::sourceText(QStringLiteral("本轮只在内核枚举中出现的进程"))}
    });
    m_controlLayout->addWidget(m_processVerdictFilterBar);

    // 说明条与摘要行放在进程表格下方；说明条默认隐藏，只在选中被标出的进程时出现。
    m_processGuidanceStrip = new ks::ui::VerdictGuidanceStrip(m_processListPage);
    m_processSummaryLine = new ks::ui::CollectionSummaryLine(m_processListPage);
    m_processSummaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("刷新后显示进程判定。")));
    m_processPageLayout->addWidget(m_processGuidanceStrip, 0);
    m_processPageLayout->addWidget(m_processSummaryLine, 0);

    connect(m_processVerdictFilterBar, &ks::ui::ResultFilterBar::currentFilterChanged, this, [this]() {
        // 筛选变化：沿用原有重建流程，计数与摘要在重建末尾刷新。
        rebuildTable();
    });
    if (m_processTable->selectionModel() != nullptr)
    {
        // 选中变化：按新的当前行刷新说明条（正常进程会把说明条隐藏）。
        connect(m_processTable->selectionModel(), &QItemSelectionModel::selectionChanged, this,
            [this](const QItemSelection&, const QItemSelection&) {
                refreshProcessActionFooter();
            });
    }
}

bool ProcessDock::isProcessVerdictFilterActive() const
{
    if (m_processVerdictFilterBar == nullptr)
    {
        return false;
    }
    const QString filterId = m_processVerdictFilterBar->currentFilter();
    return !filterId.isEmpty() && filterId != kFilterAll;
}

bool ProcessDock::processEntryMatchesVerdictFilter(const CacheEntry& entry) const
{
    if (!isProcessVerdictFilterActive())
    {
        return true;
    }
    const QString filterId = m_processVerdictFilterBar->currentFilter();
    const bool unsignedRecord = isUnsignedRecord(entry.record);
    const bool hiddenRecord = entry.isKernelOnlyInLatestRound;
    if (filterId == kFilterAttention)
    {
        return unsignedRecord || hiddenRecord;
    }
    if (filterId == kFilterUnsigned)
    {
        return unsignedRecord;
    }
    if (filterId == kFilterHidden)
    {
        return hiddenRecord;
    }
    return true;
}

void ProcessDock::refreshProcessVerdictSummary(const int shownRows)
{
    if (m_processVerdictFilterBar == nullptr || m_processSummaryLine == nullptr)
    {
        return;
    }
    // 计数按当前缓存中仍在运行的全部进程统计（不受文字搜索影响），退出保留行不计入。
    int total = 0;
    int unsignedCount = 0;
    int hiddenCount = 0;
    int attention = 0;
    int pendingSignatures = 0;
    int signatureCheckable = 0; // signatureCheckable：有映像路径、需要做签名校验的进程数（“签名校验 n/N”的 N）。
    for (const auto& cachePair : displayProcessCache())
    {
        const CacheEntry& entry = cachePair.second;
        if (entry.isExitedInLatestRound)
        {
            continue;
        }
        ++total;
        const bool unsignedRecord = isUnsignedRecord(entry.record);
        const bool hiddenRecord = entry.isKernelOnlyInLatestRound;
        if (unsignedRecord)
        {
            ++unsignedCount;
        }
        if (hiddenRecord)
        {
            ++hiddenCount;
        }
        if (unsignedRecord || hiddenRecord)
        {
            ++attention;
        }
        if (!entry.record.imagePath.empty())
        {
            // 有映像路径才需要签名校验；其中尚未校验完成的计入待校验。
            ++signatureCheckable;
            if (!entry.record.signatureEvaluated)
            {
                ++pendingSignatures;
            }
        }
    }
    m_processVerdictFilterBar->setCounts({
        {kFilterAll, total},
        {kFilterAttention, attention},
        {kFilterUnsigned, unsignedCount},
        {kFilterHidden, hiddenCount}
    });

    // 签名校验进度：摘要行下方显示“签名校验 已校验/需校验”，只在已校验数增长时出现，
    // 全部完成或连续几个刷新周期没有进展时收起；周期刷新不登记 kPro 任务。
    process_progress_strips::UpdateSignatureFillProgress(
        m_processListPage,
        m_processPageLayout,
        m_processSummaryLine,
        signatureCheckable - pendingSignatures,
        signatureCheckable,
        refreshIntervalMillisecondsFromInput());
    if (total == 0)
    {
        m_processSummaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("刷新后显示进程判定。")));
        return;
    }
    ks::ui::CollectionSummary summary;
    summary.total = total;
    summary.attention = attention;
    if (unsignedCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("无签名 %1")).arg(unsignedCount);
    }
    if (hiddenCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("隐藏 %1")).arg(hiddenCount);
    }
    summary.shown = shownRows;
    // 签名按轮次补齐：尚有未校验的进程时如实标为不完整。
    summary.partial = pendingSignatures > 0;
    if (summary.partial)
    {
        summary.partialReason = ks::i18n::sourceText(QStringLiteral("%1 个进程的签名尚未校验")).arg(pendingSignatures);
    }
    m_processSummaryLine->setSummary(summary);
}

void ProcessDock::refreshProcessActionFooter()
{
    // 函数名沿用旧“动作栏”的名字：表格重建末尾与选中变化都调用它，现在只刷新说明条。
    if (m_processGuidanceStrip == nullptr)
    {
        return;
    }
    // guidanceLevel/why/advice：选中进程的页内说明；正常进程不显示说明，说明条整条隐藏。
    ks::ui::VerdictLevel guidanceLevel = ks::ui::VerdictLevel::NotChecked;
    QString why;
    QString advice;
    if (const ks::process::ProcessRecord* record = selectedRecord())
    {
        const QString imagePath = QString::fromStdString(record->imagePath);
        // 视图来源取缓存条目：本轮只在内核枚举中出现的进程优先说明。
        const auto& cache = displayProcessCache();
        const auto cacheIt = cache.find(selectedIdentityKey());
        const bool kernelOnly = cacheIt != cache.end() && cacheIt->second.isKernelOnlyInLatestRound;
        if (kernelOnly)
        {
            guidanceLevel = ks::ui::VerdictLevel::Suspicious;
            why = ks::i18n::sourceText(QStringLiteral("常规进程枚举看不到这个进程，只在内核枚举中出现。"));
            advice = ks::i18n::sourceText(QStringLiteral(
                "可能是刚退出或受保护的进程，也可能被刻意隐藏。在“深度隐藏进程检测”中复核后再处理。"));
        }
        else if (isUnsignedRecord(*record))
        {
            // signatureState 为 "Unsigned" 表示没有任何签名；其它值表示有签名但校验失败。
            const bool noSignature = record->signatureState == "Unsigned";
            guidanceLevel = noSignature ? ks::ui::VerdictLevel::Notice : ks::ui::VerdictLevel::Suspicious;
            if (noSignature)
            {
                why = ks::i18n::sourceText(QStringLiteral("映像没有签名，也不在系统签名目录中：%1")).arg(imagePath);
                advice = ks::i18n::sourceText(QStringLiteral(
                    "很多小工具没有签名。认识这个程序就不用处理；不认识时上传沙箱或打开文件位置查看。"));
            }
            else
            {
                why = ks::i18n::sourceText(QStringLiteral("文件有签名，但签名损坏、证书不受信任或已吊销：%1"))
                    .arg(imagePath);
                advice = ks::i18n::sourceText(QStringLiteral(
                    "核对文件来源和发布者；不认识时先上传沙箱，再决定是否结束进程。"));
            }
        }
    }
    // 传入进程表：说明条出现或消失改变表格高度时，原本可见的当前行会被滚回可见区。
    m_processGuidanceStrip->setGuidance(guidanceLevel, why, advice, m_processTable);
}

bool ProcessDock::applyNavigationFilter(const QString& pageId, const QString& filterId)
{
    // 只有进程列表页有判定筛选；其它页只完成跳转。
    if (pageId != QStringLiteral("list") || m_processVerdictFilterBar == nullptr)
    {
        return false;
    }
    return m_processVerdictFilterBar->setCurrentFilter(filterId);
}
