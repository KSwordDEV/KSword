#include "ProcessDock.h"

// ============================================================
// ProcessDock.Verdict.cpp
// 作用：进程›进程列表接入统一列表骨架——带计数的判定筛选标签
//      （全部 / 需关注 / 签名不可信 / 隐藏 / 无签名）、被标出进程的“原因 / 建议”说明条、
//      浮在进程表底部的摘要覆盖层（带 ⓘ 图标），以及首页体检跳转时的筛选。
// 判定规则（只读已采集的缓存与快速视图比对结果，不新增查询）：
// - 无签名（unsigned）：映像没有任何签名，也不在系统签名目录中；等级 Notice，不计入需关注；
// - 签名不可信（untrusted）：有签名，但签名损坏或证书不受信任；等级 Suspicious；
// - 隐藏（hidden）：本轮只在内核枚举中出现，或快速视图比对中至少一种进程视图看不到（检测结果列写“疑似隐藏”）；
//   不在缓存里、只出现在检测结果中的独立检测行，疑似隐藏的同样计入；等级 Suspicious；
// - 需关注（attention）：等级满足 ks::ui::IsAttentionVerdict（可疑或高危），即签名不可信或隐藏。
// 计数与表格行使用同一套规则：退出保留行、按设置不显示的 KSword 隐藏进程都不计入，筛选视图里也不显示；
//      独立检测行计入“全部”，疑似隐藏的再计入“隐藏 / 需关注”。
// 签名结论读签名列文字（"Unsigned" / "发布者 (Untrusted)" / "发布者 (Trusted)"）：
//      这段文字在复用旧字段时随缓存跨轮保留；signatureEvaluated 只在补齐签名的那一轮为 true，
//      下一轮复用时不会带过来，单独依赖它会让计数在下一次刷新后掉回 0。
//      监视视图默认不校验签名；当前筛选需要签名结论时，刷新会补做签名校验（结果按进程身份缓存）。
// 摘要行：常规枚举失败写“采集失败”；签名未校验完、内核对比关闭 / 失败 / 不完整时写“采集不完整”及原因。
//      摘要行的 toolTip 放 ⓘ 图标显示的诊断细节：签名校验 已校验/需校验，以及内核对比是否正常完成。
// 说明：选中“全部”以外的筛选时，列表与搜索一样切到扁平视图。周期刷新不登记任务卡片。
//      处置动作只走原右键菜单，说明条不放按钮。
//      签名按轮次补齐期间，说明条下方显示“签名校验 已校验/需校验”的页内进度（同样不登记任务卡片）。
// 首页跳转：list 页切判定筛选；deep_detection 页与 Process Cross-View 页（含两张内层页）分派给
//      ProcessDock::VerdictPages（ProcessDockVerdictPages.h），deep_detection 的 attention 仍启动与首页相同的快速视图比对。
//      所有跳转都先清空目标页的文字搜索。
// 判定列：stampProcessRowVerdicts 在表格重建时用同一套规则给每行写入判定种类与等级
//      （单元格呈现见 ProcessDock.VerdictColumn.cpp）；说明条与页内详情共用 currentProcessVerdictGuidance。
// ============================================================

#include "../Internationalization/LanguageManager.h"
#include "../UI/CollectionSummaryLine.h"
#include "../UI/CollectionSummaryOverlay.h"
#include "../UI/FlowLayout.h"
#include "../UI/ResultFilterBar.h"
#include "../UI/VerdictGuidanceStrip.h"
#include "../UI/VerdictPresentation.h"
#include "ProcessDockVerdictPages.h"
#include "ProcessProgressStrips.h"

#include <QItemSelectionModel>
#include <QLineEdit>
#include <QStringList>
#include <QTableView>
#include <QVBoxLayout>

#include <string>

namespace
{
    // 判定筛选 id：与首页体检卡片、“需要关注”行携带的筛选 id 一致。
    const QString kFilterAll = QStringLiteral("all");
    const QString kFilterAttention = QStringLiteral("attention");
    const QString kFilterUnsigned = QStringLiteral("unsigned");
    const QString kFilterUntrusted = QStringLiteral("untrusted");
    const QString kFilterHidden = QStringLiteral("hidden");

    // 页 id：与 ProcessDock 导航目录登记的 id 一致（首页跳转用）。
    const QString kPageList = QStringLiteral("list");
    const QString kPageDeepDetection = QStringLiteral("deep_detection");
    const QString kPageCrossView = QStringLiteral("cross_view");                // Process Cross-View 外层页。
    const QString kPageCrossViewProcess = QStringLiteral("cross_view.process"); // 内层“进程”来源矩阵页。
    const QString kPageCrossViewThread = QStringLiteral("cross_view.thread");   // 内层“线程”来源矩阵页。

    // ProcessSignatureClass 作用：进程映像签名的几种结论，筛选、计数与说明条共用这一份。
    enum class ProcessSignatureClass
    {
        NoImage,      // NoImage：没有映像路径（如 Idle 进程），不需要签名校验。
        Pending,      // Pending：还没有校验（监视视图未校验、预算未轮到、历史快照未记录签名）。
        Unverifiable, // Unverifiable：校验过但没有结论（无权打开进程、签名状态未知）。
        Trusted,      // Trusted：签名有效且受信任（含系统签名目录）。
        NoSignature,  // NoSignature：没有任何签名，也不在系统签名目录中。
        Untrusted     // Untrusted：有签名，但签名损坏或证书不受信任。
    };

    // classifyProcessSignature 作用：按已采集的签名列文字给出签名结论。
    // 调用方式：classifyProcessSignature(entry.record)。
    // 入参 record：缓存中的进程记录。
    // 返回：签名结论；没有映像路径为 NoImage，尚未校验为 Pending，校验后没有结论为 Unverifiable。
    // 说明：签名校验写入的文字只有三种结论——"Unsigned"、"发布者 (Untrusted)"、"发布者 (Trusted)"；
    //      这段文字复用旧字段时随缓存保留，signatureEvaluated 只在校验那一轮为 true，不能单独作依据。
    ProcessSignatureClass classifyProcessSignature(const ks::process::ProcessRecord& record)
    {
        // 没有映像路径就没有可校验的文件（如 Idle 进程）。
        if (record.imagePath.empty())
        {
            return ProcessSignatureClass::NoImage;
        }

        // signatureText：签名列文字，按校验函数写入的三种结论逐一匹配。
        const std::string& signatureText = record.signatureState;
        if (signatureText == "Unsigned")
        {
            return ProcessSignatureClass::NoSignature;
        }
        if (signatureText.ends_with(" (Untrusted)"))
        {
            return ProcessSignatureClass::Untrusted;
        }
        if (signatureText.ends_with(" (Trusted)") || record.signatureTrusted)
        {
            return ProcessSignatureClass::Trusted;
        }

        // 空文字或 Pending：还没轮到校验（后续轮次会补齐）。
        if (signatureText.empty() || signatureText == "Pending")
        {
            return ProcessSignatureClass::Pending;
        }

        // 其余文字（No Access、Unknown 等）：已经尝试过，但得不到签名结论，不会自动重试成功。
        return ProcessSignatureClass::Unverifiable;
    }

    // processVerdictLevel 作用：把视图来源与签名结论合成统一判定等级。
    // 调用方式：processVerdictLevel(entry.record, isProcessEntryHidden(key, entry))。
    // 入参 record：进程记录；hidden：是否属于“隐藏”（只在内核枚举中出现，或部分视图看不到）。
    // 返回：隐藏与签名不可信为 Suspicious，无签名为 Notice，可信为 Trusted，
    //      校验后没有结论为 Unverifiable，其余为 NotChecked。
    // 说明：“需关注”统一用 ks::ui::IsAttentionVerdict(返回值) 判断，与首页同一规则。
    ks::ui::VerdictLevel processVerdictLevel(const ks::process::ProcessRecord& record, const bool hidden)
    {
        // 隐藏进程优先按可疑处理，不再看签名。
        if (hidden)
        {
            return ks::ui::VerdictLevel::Suspicious;
        }

        // 其余进程按签名结论分级。
        switch (classifyProcessSignature(record))
        {
        case ProcessSignatureClass::Untrusted:
            return ks::ui::VerdictLevel::Suspicious;
        case ProcessSignatureClass::NoSignature:
            return ks::ui::VerdictLevel::Notice;
        case ProcessSignatureClass::Trusted:
            return ks::ui::VerdictLevel::Trusted;
        case ProcessSignatureClass::Unverifiable:
            return ks::ui::VerdictLevel::Unverifiable;
        case ProcessSignatureClass::NoImage:
        case ProcessSignatureClass::Pending:
            break;
        }
        return ks::ui::VerdictLevel::NotChecked;
    }

    // applySummaryDiagnostics 作用：把诊断细节写进摘要行的 toolTip；覆盖层的 ⓘ 图标悬停时显示在完整摘要下方，
    //       单击图标时与摘要一起复制。
    // 调用方式：applySummaryDiagnostics(m_processSummaryLine, 多行诊断文字)；没有诊断时传空串清除。
    // 入参 line：进程页摘要行，可为空（为空时不做任何事）；text：已翻译的多行纯文本。
    // 说明：摘要行对鼠标透明，自身不会弹出这段提示；
    //      与当前值相同时不重写，避免每轮表格重建都发出 ToolTipChange。
    void applySummaryDiagnostics(ks::ui::CollectionSummaryLine* line, const QString& text)
    {
        if (line == nullptr || line->toolTip() == text)
        {
            return;
        }
        line->setToolTip(text);
    }

    // hiddenProcessAdvice 作用：隐藏进程（只在内核枚举中出现或部分视图看不到）的处理建议。
    // 返回：已翻译的建议文字。
    QString hiddenProcessAdvice()
    {
        return ks::i18n::sourceText(QStringLiteral(
            "可能是刚退出或受保护的进程，也可能被刻意隐藏。在“深度隐藏进程检测”中复核后再处理。"));
    }

    // viewMissingReason 作用：生成“部分进程视图看不到”的原因文字，引用检测结果记录的发现方式。
    // 入参 methodsText：能看到这个进程的方式（检测方式列文字），可为空。
    // 返回：已翻译的原因文字；没有发现方式时只写结论。
    QString viewMissingReason(const QString& methodsText)
    {
        const QString methods = methodsText.trimmed();
        if (methods.isEmpty())
        {
            return ks::i18n::sourceText(QStringLiteral("部分进程视图看不到这个进程。"));
        }
        return ks::i18n::sourceText(QStringLiteral("部分进程视图看不到这个进程，能看到它的方式：%1")).arg(methods);
    }
}

void ProcessDock::initializeProcessVerdictUi()
{
    if (m_controlLayout == nullptr || m_processPageLayout == nullptr || m_processTable == nullptr)
    {
        return;
    }
    // 筛选标签放进进程工具行（FlowLayout，窄窗自动换行）。
    // 顺序与启动项页一致：需关注的两个组成部分（签名不可信、隐藏）紧跟“需关注”，提示级的“无签名”放最后。
    // 五个 id 在这里一次登记完整，首页带筛选跳转（applyNavigationFilter）只接受这里出现过的 id。
    m_processVerdictFilterBar = new ks::ui::ResultFilterBar(m_processListPage);
    m_processVerdictFilterBar->setFilters({
        {kFilterAll, ks::i18n::sourceText(QStringLiteral("全部")), QString()},
        {kFilterAttention, ks::i18n::sourceText(QStringLiteral("需关注")),
            ks::i18n::sourceText(QStringLiteral("签名不可信或部分视图看不到的进程"))},
        {kFilterUntrusted, ks::i18n::sourceText(QStringLiteral("签名不可信")),
            ks::i18n::sourceText(QStringLiteral("有签名，但签名损坏或证书不受信任的进程"))},
        // “隐藏”在这里是筛选名（名词，英文 Hidden）：一并给出源串与语境词条键，切换语言时筛选条按词条重新翻译。
        {kFilterHidden, ks::ui::HiddenVerdictText(),
            ks::i18n::sourceText(QStringLiteral("只在内核枚举或部分进程视图中出现的进程")),
            ks::ui::HiddenVerdictSourceText(),
            ks::ui::HiddenVerdictContextKey()},
        {kFilterUnsigned, ks::i18n::sourceText(QStringLiteral("无签名")),
            ks::i18n::sourceText(QStringLiteral("映像没有签名，也不在系统签名目录中；不计入需关注"))}
    });
    m_controlLayout->addWidget(m_processVerdictFilterBar);

    // 说明条放在进程表格下方；默认隐藏，只在选中被标出的进程时出现。
    m_processGuidanceStrip = new ks::ui::VerdictGuidanceStrip(m_processListPage);
    m_processPageLayout->addWidget(m_processGuidanceStrip, 0);

    // 摘要行不再单独占一行布局高度：改为浮在进程表视口底部的覆盖层（UI/CollectionSummaryOverlay），
    // 指针靠近摘要文字时淡出，下面的行照常可点；摘要起点处随之出现 ⓘ 图标，悬停显示完整摘要与
    // toolTip 里的诊断细节，单击复制这两部分。
    // 覆盖层挂在表格本身上（不挂视口、不进页面布局）：GPU 开关替换视口时摘要行照常保留。
    // 摘要行对鼠标透明，点击落到下面的表格视口（空白处照常清空选择）；ⓘ 图标是表格子控件，点击不清空选择。
    // 先写空闲文字再接入，覆盖层首次布局即按文字定宽。
    m_processSummaryLine = new ks::ui::CollectionSummaryLine(m_processTable);
    m_processSummaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("刷新后显示进程判定。")));
    ks::ui::AttachCollectionSummaryOverlay(m_processSummaryLine, m_processTable);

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

bool ProcessDock::processVerdictFilterNeedsSignature() const
{
    if (!isProcessVerdictFilterActive())
    {
        return false;
    }
    // 需关注含“签名不可信”，签名不可信、无签名都直接依赖签名结论；“隐藏”不需要签名。
    const QString filterId = m_processVerdictFilterBar->currentFilter();
    return filterId == kFilterAttention || filterId == kFilterUntrusted || filterId == kFilterUnsigned;
}

bool ProcessDock::isProcessEntryHidden(const std::string& identityKey, const CacheEntry& entry) const
{
    // 只在内核枚举中出现：隐藏。
    if (entry.isKernelOnlyInLatestRound)
    {
        return true;
    }
    // 快速视图比对中部分视图看不到（表格检测结果列写“疑似隐藏”）：同样计入隐藏。
    return m_fastViewHiddenIdentityKeys.find(identityKey) != m_fastViewHiddenIdentityKeys.end();
}

ProcessDock::ProcessVerdictKind ProcessDock::processVerdictKindFor(
    const ks::process::ProcessRecord& record,
    const bool hidden)
{
    // 隐藏优先，与 processVerdictLevel 相同：只在内核枚举中出现或部分视图看不到的进程不再看签名。
    if (hidden)
    {
        return ProcessVerdictKind::Hidden;
    }

    // 其余进程按签名结论一一对应；没有映像路径（如 Idle）不做签名校验，判定留空。
    switch (classifyProcessSignature(record))
    {
    case ProcessSignatureClass::Untrusted:
        return ProcessVerdictKind::Untrusted;
    case ProcessSignatureClass::NoSignature:
        return ProcessVerdictKind::NoSignature;
    case ProcessSignatureClass::Trusted:
        return ProcessVerdictKind::Trusted;
    case ProcessSignatureClass::Unverifiable:
        return ProcessVerdictKind::Unverifiable;
    case ProcessSignatureClass::Pending:
        return ProcessVerdictKind::Pending;
    case ProcessSignatureClass::NoImage:
        break;
    }
    return ProcessVerdictKind::None;
}

void ProcessDock::stampProcessRowVerdicts(std::vector<ProcessTableRow>& rows) const
{
    // cache：本次显示所用的缓存（实时缓存或历史快照记录），与筛选、计数读的是同一份。
    const auto& cache = displayProcessCache();
    for (ProcessTableRow& row : rows)
    {
        // 先清成“没有判定”，分类标题与应用聚合行保持这个状态。
        row.verdictKind = ProcessVerdictKind::None;
        row.verdictLevel = ks::ui::VerdictLevel::NotChecked;

        // 独立检测行没有映像签名结论：只有部分视图看不到的观测才判定为隐藏（与计数规则一致）。
        if (row.rowKind == ProcessTableRowKind::DetectionOnly)
        {
            if (row.suspectedHidden)
            {
                row.verdictKind = ProcessVerdictKind::Hidden;
                row.verdictLevel = ks::ui::VerdictLevel::Suspicious;
            }
            continue;
        }
        if (row.rowKind != ProcessTableRowKind::Process)
        {
            continue;
        }

        // hidden：缓存条目按筛选规则判断；条目缺失时退回行上的“仅内核可见”标记。
        const auto cacheIt = cache.find(row.identityKey);
        const bool hidden = cacheIt != cache.end()
            ? isProcessEntryHidden(row.identityKey, cacheIt->second)
            : row.isKernelOnly;
        row.verdictLevel = processVerdictLevel(row.record, hidden);
        row.verdictKind = processVerdictKindFor(row.record, hidden);
    }
}

int ProcessDock::processVerdictSortRank(const std::string& identityKey, const CacheEntry& entry) const
{
    // hidden：与表格判定列相同的“隐藏”判断；排序键与列表模式共用 processVerdictOrderKey，
    // 没有判定（无映像）的进程为 -1，排在最前（升序时）。
    const bool hidden = isProcessEntryHidden(identityKey, entry);
    return processVerdictOrderKey(
        processVerdictLevel(entry.record, hidden),
        processVerdictKindFor(entry.record, hidden));
}

bool ProcessDock::detectionOnlyObservationMatchesVerdictFilter(const bool suspectedHidden) const
{
    if (!isProcessVerdictFilterActive())
    {
        return true;
    }
    // 独立检测行没有映像签名结论：只可能属于“隐藏 / 需关注”，不出现在签名类筛选中。
    const QString filterId = m_processVerdictFilterBar->currentFilter();
    if (filterId == kFilterHidden || filterId == kFilterAttention)
    {
        return suspectedHidden;
    }
    return false;
}

void ProcessDock::refreshFastViewVerdictIndex()
{
    // 每次重建都从头重算，避免沿用上一轮已退出进程的标记。
    m_fastViewHiddenIdentityKeys.clear();
    m_fastViewDetectionOnlyRows = 0;
    m_fastViewDetectionOnlyHidden = 0;

    // 历史快照不叠加实时检测结果（表格重建同样跳过检测行合并）。
    if (isProcessActivityTableSnapshotActive())
    {
        return;
    }

    // cacheIndex：实时缓存的对照索引，与 mergeDetectionRows 追加检测行时用的是同一套规则。
    const FastViewCacheIndex cacheIndex = buildFastViewCacheIndex();
    for (auto it = m_fastDetection.rows.cbegin(); it != m_fastDetection.rows.cend(); ++it)
    {
        // suspectedHidden：这条观测是否表示部分视图看不到；identityKey：对应的缓存进程（空为不在缓存里）。
        const bool suspectedHidden = fastObservationSuspectedHidden(it.key(), it.value());
        const std::string identityKey =
            fastObservationCacheIdentity(cacheIndex, it.key(), m_fastDetection.startFileTime);
        if (!identityKey.empty())
        {
            // 对应缓存进程：标记在该进程上，筛选和计数都按进程算，不另起一行。
            if (suspectedHidden)
            {
                m_fastViewHiddenIdentityKeys.insert(identityKey);
            }
            continue;
        }

        // 不在缓存里：表格会追加一行独立检测行，计入“全部”；疑似隐藏的再计入“隐藏 / 需关注”。
        ++m_fastViewDetectionOnlyRows;
        if (suspectedHidden)
        {
            ++m_fastViewDetectionOnlyHidden;
        }
    }
}

bool ProcessDock::processEntryMatchesVerdictFilter(const std::string& identityKey, const CacheEntry& entry) const
{
    if (!isProcessVerdictFilterActive())
    {
        return true;
    }
    // 退出保留行不计入任何判定计数，筛选视图里也不显示，避免标签数字与行数对不上。
    if (entry.isExitedInLatestRound)
    {
        return false;
    }
    // filterId：当前筛选；hiddenRecord：是否属于“隐藏”；signatureClass：映像签名结论。
    const QString filterId = m_processVerdictFilterBar->currentFilter();
    const bool hiddenRecord = isProcessEntryHidden(identityKey, entry);
    const ProcessSignatureClass signatureClass = classifyProcessSignature(entry.record);
    if (filterId == kFilterAttention)
    {
        // 需关注与首页、计数同一规则：判定等级为可疑或高危。
        return ks::ui::IsAttentionVerdict(processVerdictLevel(entry.record, hiddenRecord));
    }
    if (filterId == kFilterUnsigned)
    {
        // 无签名：只含完全没有签名的映像，签名损坏的归入“签名不可信”。
        return signatureClass == ProcessSignatureClass::NoSignature;
    }
    if (filterId == kFilterUntrusted)
    {
        // 签名不可信：有签名，但签名损坏或证书不受信任。
        return signatureClass == ProcessSignatureClass::Untrusted;
    }
    if (filterId == kFilterHidden)
    {
        return hiddenRecord;
    }
    return true;
}

void ProcessDock::refreshProcessVerdictSummary()
{
    if (m_processVerdictFilterBar == nullptr || m_processSummaryLine == nullptr)
    {
        return;
    }
    // liveView：是否为实时列表；历史快照不套用实时枚举与内核对比的状态。
    const bool liveView = !isProcessActivityTableSnapshotActive();

    // 计数按当前缓存中仍在运行的全部进程统计（不受文字搜索影响），
    // 退出保留行与按设置不显示的 KSword 隐藏进程不计入（表格里同样不显示）。
    int total = 0;                  // total：仍在运行的进程数加独立检测行数（“全部”标签计数）。
    int unsignedCount = 0;          // unsignedCount：完全没有签名的进程数（“无签名”，提示级）。
    int untrustedCount = 0;         // untrustedCount：有签名但签名损坏或证书不受信任的进程数（“签名不可信”）。
    int hiddenCount = 0;            // hiddenCount：只在内核枚举中出现或部分视图看不到的进程数（“隐藏”）。
    int attention = 0;              // attention：判定等级为可疑或高危的进程数（“需关注”）。
    int pendingSignatures = 0;      // pendingSignatures：需要签名校验但还没轮到校验的进程数。
    int unverifiableSignatures = 0; // unverifiableSignatures：校验过但没有签名结论的进程数（“无法检查”）。
    int signatureCheckable = 0;     // signatureCheckable：有映像文件、需要做签名校验的进程数（“签名校验 n/N”的 N）。
    for (const auto& cachePair : displayProcessCache())
    {
        const CacheEntry& entry = cachePair.second;
        if (entry.isExitedInLatestRound || isProcessEntrySuppressedByKswordHide(entry))
        {
            continue;
        }
        ++total;

        // hiddenRecord：是否属于“隐藏”；signatureClass：映像签名结论。
        const bool hiddenRecord = isProcessEntryHidden(cachePair.first, entry);
        const ProcessSignatureClass signatureClass = classifyProcessSignature(entry.record);
        if (signatureClass == ProcessSignatureClass::NoSignature)
        {
            ++unsignedCount;
        }
        if (signatureClass == ProcessSignatureClass::Untrusted)
        {
            ++untrustedCount;
        }
        if (hiddenRecord)
        {
            ++hiddenCount;
        }
        // 需关注与筛选同一规则：判定等级为可疑或高危，同一进程只计一次。
        if (ks::ui::IsAttentionVerdict(processVerdictLevel(entry.record, hiddenRecord)))
        {
            ++attention;
        }

        // 有映像文件才需要签名校验；只在内核枚举中出现的进程只有占位路径，不计入。
        // 还没轮到的计入待校验；校验过但没有结论的计入无法检查（它们不会自己变成有结论）。
        if (!entry.record.imagePath.empty() && !entry.isKernelOnlyInLatestRound)
        {
            ++signatureCheckable;
            if (signatureClass == ProcessSignatureClass::Pending)
            {
                ++pendingSignatures;
            }
            else if (signatureClass == ProcessSignatureClass::Unverifiable)
            {
                ++unverifiableSignatures;
            }
        }
    }

    // 表格追加的独立检测行：计入“全部”；其中部分视图看不到的计入“隐藏”与“需关注”。
    total += m_fastViewDetectionOnlyRows;
    hiddenCount += m_fastViewDetectionOnlyHidden;
    attention += m_fastViewDetectionOnlyHidden;
    m_processVerdictFilterBar->setCounts({
        {kFilterAll, total},
        {kFilterAttention, attention},
        {kFilterUntrusted, untrustedCount},
        {kFilterHidden, hiddenCount},
        {kFilterUnsigned, unsignedCount}
    });

    // 签名校验进度：说明条下方显示“签名校验 已校验/需校验”，只在已校验数增长时出现，
    // 全部完成或连续几个刷新周期没有进展时收起；周期刷新不登记 kPro 任务。
    // 锚点是说明条：摘要行已改为表格上的覆盖层，不在页面布局里；说明条隐藏时仍留在布局中（只是不占高度），
    // 进度行因此紧跟在表格区域与说明条之后，排在批量动作进度行之前。
    process_progress_strips::UpdateSignatureFillProgress(
        m_processListPage,
        m_processPageLayout,
        m_processGuidanceStrip,
        signatureCheckable - pendingSignatures,
        signatureCheckable,
        refreshIntervalMillisecondsFromInput());

    // 实时列表：最近一轮常规枚举一个进程都没返回时如实写失败，不显示成“尚未刷新”。
    // 失败与尚无结果时没有可信的诊断细节，同时清掉上一轮留下的 toolTip。
    if (liveView && m_processEnumerationFailed)
    {
        applySummaryDiagnostics(m_processSummaryLine, QString());
        m_processSummaryLine->setFailed(ks::i18n::sourceText(QStringLiteral("进程枚举没有返回结果，请刷新重试")));
        return;
    }
    if (total == 0)
    {
        applySummaryDiagnostics(m_processSummaryLine, QString());
        m_processSummaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("刷新后显示进程判定。")));
        return;
    }
    ks::ui::CollectionSummary summary;
    summary.total = total;
    summary.attention = attention;
    // 分项顺序与筛选标签一致：先列计入需关注的签名不可信、隐藏，再列提示级的无签名，最后是无法检查。
    if (untrustedCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("签名不可信 %1")).arg(untrustedCount);
    }
    if (hiddenCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("隐藏 %1")).arg(hiddenCount);
    }
    if (unsignedCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("无签名 %1")).arg(unsignedCount);
    }
    if (unverifiableSignatures > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("无法检查 %1")).arg(unverifiableSignatures);
    }

    // shownRows：表格里实际显示的进程行与独立检测行（不含分组标题与应用聚合行）。
    int shownRows = 0;
    if (m_processTableModel != nullptr)
    {
        for (const ProcessTableRow& tableRow : m_processTableModel->rows())
        {
            if (tableRow.rowKind == ProcessTableRowKind::Process ||
                tableRow.rowKind == ProcessTableRowKind::DetectionOnly)
            {
                ++shownRows;
            }
        }
    }
    summary.shown = shownRows;

    // partialReasons：结果不完整的原因，按出现顺序拼在摘要末尾。
    QStringList partialReasons;
    // 签名按轮次补齐：尚有未校验的进程时如实标为不完整。
    if (pendingSignatures > 0)
    {
        partialReasons << ks::i18n::sourceText(QStringLiteral("%1 个进程的签名尚未校验")).arg(pendingSignatures);
    }
    // 内核对比关闭、失败或列表不完整：“隐藏”只来自快速视图比对，标为不完整。
    if (liveView)
    {
        if (!m_processKernelCompareEnabled)
        {
            partialReasons << ks::i18n::sourceText(QStringLiteral("未对比内核进程"));
        }
        else if (!m_processKernelQuerySucceeded)
        {
            partialReasons << ks::i18n::sourceText(QStringLiteral("未能对比内核进程"));
        }
        else if (!m_processKernelEnumerationComplete)
        {
            partialReasons << ks::i18n::sourceText(QStringLiteral("内核进程列表不完整"));
        }
    }
    summary.partial = !partialReasons.isEmpty();
    if (summary.partial)
    {
        summary.partialReason = partialReasons.join(QStringLiteral(" · "));
    }

    // diagnosticLines：ⓘ 图标显示的诊断细节，只放摘要正文里没有的信息，一项一行。
    QStringList diagnosticLines;
    // 签名校验覆盖度：写成“签名校验（已校验/需校验）”，与说明条下方的页内进度同一写法。
    if (signatureCheckable > 0)
    {
        diagnosticLines << ks::ui::CollectionSummaryLine::formatStageProgress(
            ks::i18n::sourceText(QStringLiteral("签名校验")),
            signatureCheckable - pendingSignatures,
            signatureCheckable);
    }
    // 内核对比正常完成时写明；关闭、失败或不完整的原因已写在摘要正文里，这里不重复。
    if (liveView && m_processKernelCompareEnabled && m_processKernelQuerySucceeded && m_processKernelEnumerationComplete)
    {
        diagnosticLines << ks::i18n::sourceText(QStringLiteral("已对比内核进程"));
    }
    applySummaryDiagnostics(m_processSummaryLine, diagnosticLines.join(QLatin1Char('\n')));
    m_processSummaryLine->setSummary(summary);
}

ProcessDock::ProcessVerdictGuidance ProcessDock::currentProcessVerdictGuidance()
{
    // guidance：选中行的页内说明（等级 / 原因 / 建议）；正常进程不写说明，说明条整条隐藏。
    ProcessVerdictGuidance guidance;
    guidance.level = ks::ui::VerdictLevel::NotChecked;
    // currentRow：表格当前行；独立检测行没有缓存记录，说明所需的证据（发现方式）只能从行本身读取。
    const ProcessTableRow* currentRow = nullptr;
    if (m_processTable != nullptr && m_processTable->selectionModel() != nullptr)
    {
        currentRow = processTableRowForViewIndex(m_processTable->selectionModel()->currentIndex());
    }
    if (currentRow != nullptr && currentRow->rowKind == ProcessTableRowKind::DetectionOnly)
    {
        // 独立检测行：只有部分视图看不到的观测才被标出（计入隐藏与需关注），其余不显示说明。
        guidance.detectionRow = true;
        if (currentRow->suspectedHidden)
        {
            guidance.level = ks::ui::VerdictLevel::Suspicious;
            guidance.why = viewMissingReason(currentRow->detectionMethods);
            guidance.advice = hiddenProcessAdvice();
        }
    }
    else if (const ks::process::ProcessRecord* record = selectedRecord())
    {
        const QString imagePath = QString::fromStdString(record->imagePath);
        // 视图来源取缓存条目：本轮只在内核枚举中出现的进程优先说明，其次是部分视图看不到的进程。
        const std::string identityKey = selectedIdentityKey();
        guidance.identityKey = identityKey;
        const auto& cache = displayProcessCache();
        const auto cacheIt = cache.find(identityKey);
        const bool kernelOnly = cacheIt != cache.end() && cacheIt->second.isKernelOnlyInLatestRound;
        const bool viewMissing = !kernelOnly && cacheIt != cache.end() && isProcessEntryHidden(identityKey, cacheIt->second);
        // 判定等级与筛选、计数同一来源；可信与尚未校验的进程没有说明文字，说明条保持隐藏。
        guidance.level = processVerdictLevel(*record, kernelOnly || viewMissing);
        // signatureClass：选中进程的映像签名结论，决定显示哪一组说明。
        const ProcessSignatureClass signatureClass = classifyProcessSignature(*record);
        if (kernelOnly)
        {
            guidance.why = ks::i18n::sourceText(QStringLiteral("常规进程枚举看不到这个进程，只在内核枚举中出现。"));
            guidance.advice = hiddenProcessAdvice();
        }
        else if (viewMissing)
        {
            // rowMethods：当前行就是这个进程时，引用检测结果记录的发现方式作为证据。
            const QString rowMethods = currentRow != nullptr && currentRow->identityKey == identityKey
                ? currentRow->detectionMethods
                : QString();
            guidance.why = viewMissingReason(rowMethods);
            guidance.advice = hiddenProcessAdvice();
        }
        else if (signatureClass == ProcessSignatureClass::NoSignature)
        {
            // 无签名：提示级，“无签名”标签可筛出，但不计入需关注。
            guidance.why = ks::i18n::sourceText(QStringLiteral("映像没有签名，也不在系统签名目录中：%1")).arg(imagePath);
            guidance.advice = ks::i18n::sourceText(QStringLiteral(
                "很多小工具没有签名。认识这个程序就不用处理；不认识时上传沙箱或打开文件位置查看。"));
        }
        else if (signatureClass == ProcessSignatureClass::Untrusted)
        {
            // 签名不可信：可疑，计入需关注。
            guidance.why = ks::i18n::sourceText(QStringLiteral("文件有签名，但签名损坏、证书不受信任或已吊销：%1"))
                .arg(imagePath);
            guidance.advice = ks::i18n::sourceText(QStringLiteral(
                "核对文件来源和发布者；不认识时先上传沙箱，再决定是否结束进程。"));
        }
    }
    return guidance;
}

void ProcessDock::refreshProcessActionFooter()
{
    // 函数名沿用旧“动作栏”的名字：表格重建末尾、选中变化与语言切换都调用它，
    // 现在刷新说明条与页内详情，两者读同一份“原因 / 建议”。
    const ProcessVerdictGuidance guidance = currentProcessVerdictGuidance();
    if (m_processGuidanceStrip != nullptr)
    {
        // 传入进程表：说明条出现或消失改变表格高度时，原本可见的当前行会被滚回可见区。
        m_processGuidanceStrip->setGuidance(guidance.level, guidance.why, guidance.advice, m_processTable);
    }
    // 页内详情：同一对象只更新字段值，换对象才重置滚动与展开。
    refreshProcessListDetail(guidance);
}

bool ProcessDock::applyNavigationFilter(const QString& pageId, const QString& filterId)
{
    // 深度检测页：全部 / 需关注 / 差异；需关注（首页“隐藏进程（快速）”）会启动快速视图比对。
    if (pageId == kPageDeepDetection)
    {
        return VerdictPages::applyDeepDetectionNavigation(*this, filterId);
    }
    // Process Cross-View 页与两张内层页：判定筛选在两张矩阵共用的工具行上（内层页签已由目录跳转选中）。
    if (pageId == kPageCrossView || pageId == kPageCrossViewProcess || pageId == kPageCrossViewThread)
    {
        return VerdictPages::applyCrossViewNavigation(*this, filterId);
    }
    // 其余页面只有进程列表页有判定筛选；别的页只完成跳转。
    if (pageId != kPageList || m_processVerdictFilterBar == nullptr)
    {
        return false;
    }
    // knownFilter：只接受在 initializeProcessVerdictUi 中登记过的五个 id；
    // 不认识的 id 返回 false，不清搜索也不改筛选。
    const bool knownFilter =
        filterId == kFilterAll ||
        filterId == kFilterAttention ||
        filterId == kFilterUntrusted ||
        filterId == kFilterHidden ||
        filterId == kFilterUnsigned;
    if (!knownFilter)
    {
        return false;
    }
    // 先清空文字搜索：搜索会藏掉计数里的行，落地标签的数字就和表格行数对不上了。
    // 清空会触发搜索框的重建；筛选变化再触发一次，最终状态以筛选后的重建为准。
    if (m_processSearchLineEdit != nullptr && !m_processSearchLineEdit->text().isEmpty())
    {
        m_processSearchLineEdit->clear();
    }
    return m_processVerdictFilterBar->setCurrentFilter(filterId);
}
