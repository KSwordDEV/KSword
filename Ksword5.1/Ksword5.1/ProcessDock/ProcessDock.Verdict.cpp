#include "ProcessDock.h"

// ============================================================
// ProcessDock.Verdict.cpp
// 作用：进程›进程列表接入统一列表骨架——带计数的判定筛选标签（全部 / 需关注 / 无签名 / 隐藏）、
//      “下一步”动作栏与页底摘要行，以及首页体检跳转时的筛选。
// 判定口径（只读已采集的缓存，不新增查询）：
// - 无签名：签名已完成校验但不受信任，且有映像路径；
// - 隐藏：本轮只在内核枚举中出现；
// - 需关注 = 无签名 或 隐藏。
// 说明：选中“全部”以外的筛选时，列表与搜索一样切到扁平视图。周期刷新不登记任务卡片。
// ============================================================

#include "../Internationalization/LanguageManager.h"
#include "../UI/CollectionSummaryLine.h"
#include "../UI/DetailActionFooter.h"
#include "../UI/FlowLayout.h"
#include "../UI/ResultFilterBar.h"

#include <QDir>
#include <QFileInfo>
#include <QIcon>
#include <QItemSelectionModel>
#include <QProcess>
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

    // 动作栏与摘要行放在进程表格下方。
    m_processActionFooter = new ks::ui::DetailActionFooter(m_processListPage);
    m_processSummaryLine = new ks::ui::CollectionSummaryLine(m_processListPage);
    m_processSummaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("刷新后显示进程判定。")));
    m_processPageLayout->addWidget(m_processActionFooter, 0);
    m_processPageLayout->addWidget(m_processSummaryLine, 0);

    m_processActionFooter->setActions({
        {ks::i18n::sourceText(QStringLiteral("进程详细信息")),
            ks::i18n::sourceText(QStringLiteral("打开该进程的详情窗口")),
            QIcon(QStringLiteral(":/Icon/process_details.svg")), false,
            [this]() {
                if (const ks::process::ProcessRecord* record = selectedRecord())
                {
                    openProcessDetailWindowByPid(record->pid);
                }
            }},
        {ks::i18n::sourceText(QStringLiteral("打开所在目录")),
            ks::i18n::sourceText(QStringLiteral("在资源管理器中定位进程映像")),
            QIcon(QStringLiteral(":/Icon/process_open_folder.svg")), false,
            [this]() {
                const ks::process::ProcessRecord* record = selectedRecord();
                if (record == nullptr || record->imagePath.empty())
                {
                    return;
                }
                const QString path = QString::fromStdString(record->imagePath);
                if (QFileInfo::exists(path))
                {
                    QProcess::startDetached(QStringLiteral("explorer.exe"),
                        {QStringLiteral("/select,") + QDir::toNativeSeparators(path)});
                }
            }}
    });
    m_processActionFooter->setMoreHandler([this](const QPoint&) {
        // “更多…”在当前行位置打开原右键菜单（结束、挂起、保护、注入面等都在里面，确认框照旧）。
        if (m_processTable == nullptr || !m_processTable->currentIndex().isValid())
        {
            return;
        }
        showTableContextMenu(m_processTable->visualRect(m_processTable->currentIndex()).center());
    });

    connect(m_processVerdictFilterBar, &ks::ui::ResultFilterBar::currentFilterChanged, this, [this]() {
        // 筛选变化：沿用原有重建流程，计数与摘要在重建末尾刷新。
        rebuildTable();
    });
    if (m_processTable->selectionModel() != nullptr)
    {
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
        if (!entry.record.signatureEvaluated && !entry.record.imagePath.empty())
        {
            ++pendingSignatures;
        }
    }
    m_processVerdictFilterBar->setCounts({
        {kFilterAll, total},
        {kFilterAttention, attention},
        {kFilterUnsigned, unsignedCount},
        {kFilterHidden, hiddenCount}
    });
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
    if (m_processActionFooter == nullptr)
    {
        return;
    }
    QString targetText;
    // guidanceLevel/why/advice：选中进程的页内说明；正常进程不显示说明。
    ks::ui::VerdictLevel guidanceLevel = ks::ui::VerdictLevel::NotChecked;
    QString why;
    QString advice;
    if (const ks::process::ProcessRecord* record = selectedRecord())
    {
        targetText = QStringLiteral("%1 (PID %2)")
            .arg(QString::fromStdString(record->processName))
            .arg(record->pid);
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
    m_processActionFooter->setTargetText(targetText);
    m_processActionFooter->setGuidance(guidanceLevel, why, advice);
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
