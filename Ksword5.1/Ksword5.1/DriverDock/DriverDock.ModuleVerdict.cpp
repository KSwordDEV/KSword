#include "DriverDock.Internal.h"
// 带筛选跳转到“驱动完整性”“Module Cross-View”两页时转交它们的共用骨架。
#include "DriverDock.IntegrityVerdict.h"

// ============================================================
// DriverDock.ModuleVerdict.cpp
// 作用：驱动›内核模块接入统一列表骨架——判定徽章列、带计数筛选标签、
//      被标出模块的“原因 / 建议”说明条与浮在模块表底部的采集摘要覆盖层，以及首页体检跳转时的筛选。
// 判定规则（只读已采集的证据，不新增查询）：
// - 证据可疑：存在未经本功能致盲的 MajorFunction 外跳，或 IAT/EAT、Inline Hook 可疑项 → 高危；
// - 签名无效：已完成校验但信任链失败 → 可疑；
// - 路径无法解析或系统没有返回模块地址 → 无法检查；尚未校验 → 待检查；其余 → 可信。
// 判定文字只显示一个结论（证据可疑优先），签名结论另存一份：
// “签名无效”“无法检查”两个筛选按签名结论计数，与首页驱动行的计数规则相同，同时证据可疑的模块也算在内。
// 处置动作只走原右键菜单，说明条不放按钮。
// 摘要行（模块表底部覆盖层）是本页唯一的采集状态显示（工具栏不再另放证据状态文字）。
// ============================================================

#include "../UI/CollectionSummaryLine.h"
#include "../UI/CollectionSummaryOverlay.h"
#include "../UI/ResultFilterBar.h"
#include "../UI/VerdictGuidanceStrip.h"
#include "../UI/VerdictPresentation.h"

#include <QBrush>
#include <QHeaderView>
#include <QSignalBlocker>
#include <QStringList>
#include <QTableWidget>
#include <QVBoxLayout>

#include <array>
#include <cstddef>
#include <cstdint>

// 模块表列号、数据角色与 createReadOnlyItem 都定义在 driver_dock_internal 命名空间（DriverDock.Internal.h）。
using namespace ksword::driver_dock_internal;

namespace
{
    // ModuleVerdictKind：内核模块判定类别。
    enum class ModuleVerdictKind : int
    {
        Pending = 0,      // 尚未校验。
        Unverifiable,     // 路径无法解析或系统没有返回模块地址。
        Trusted,          // 签名可信且没有可疑证据。
        InvalidSignature, // 签名无效。
        SuspiciousEvidence // 存在可疑证据（外跳、IAT/EAT、Inline Hook）。
    };

    // ModuleSignatureOutcome：签名检查结论，与判定类别分开保存在判定单元格上。
    // 用途：一个模块可以同时证据可疑又签名无效，判定文字只显示前者，签名筛选与计数按这里的结论。
    enum class ModuleSignatureOutcome : int
    {
        Other = 0,    // 尚未校验或签名可信。
        Invalid,      // 已完成校验但信任链失败（与首页“签名无效”同一条件）。
        Unverifiable  // 找不到驱动文件或系统没有返回模块地址，签名没有检查（与首页“无法检查”同一条件）。
    };

    // 判定筛选 id：与首页体检卡片携带的筛选 id 一致。
    const QString kFilterAll = QStringLiteral("all");
    const QString kFilterAttention = QStringLiteral("attention");
    const QString kFilterInvalidSignature = QStringLiteral("invalid_signature");
    const QString kFilterSuspiciousEvidence = QStringLiteral("suspicious_evidence");
    const QString kFilterUnverifiable = QStringLiteral("unverifiable");

    // moduleVerdictLevel 作用：判定类别 → 统一判定等级。
    ks::ui::VerdictLevel moduleVerdictLevel(const ModuleVerdictKind kind)
    {
        switch (kind)
        {
        case ModuleVerdictKind::SuspiciousEvidence:
            return ks::ui::VerdictLevel::Danger;
        case ModuleVerdictKind::InvalidSignature:
            return ks::ui::VerdictLevel::Suspicious;
        case ModuleVerdictKind::Trusted:
            return ks::ui::VerdictLevel::Trusted;
        case ModuleVerdictKind::Unverifiable:
            return ks::ui::VerdictLevel::Unverifiable;
        case ModuleVerdictKind::Pending:
        default:
            return ks::ui::VerdictLevel::NotChecked;
        }
    }

    // moduleVerdictText 作用：判定徽章短文字（当前语言）。
    QString moduleVerdictText(const ModuleVerdictKind kind)
    {
        switch (kind)
        {
        case ModuleVerdictKind::SuspiciousEvidence:
            return ks::i18n::sourceText(QStringLiteral("证据可疑"));
        case ModuleVerdictKind::InvalidSignature:
            return ks::i18n::sourceText(QStringLiteral("签名无效"));
        case ModuleVerdictKind::Trusted:
            return ks::i18n::sourceText(QStringLiteral("可信"));
        case ModuleVerdictKind::Unverifiable:
            return ks::i18n::sourceText(QStringLiteral("无法检查"));
        case ModuleVerdictKind::Pending:
        default:
            return ks::i18n::sourceText(QStringLiteral("待检查"));
        }
    }

    // moduleVerdictNeedsAttention 作用：是否计入“需关注”。
    // 调用方式：计数与“需关注”筛选共用；规则统一交给 IsAttentionVerdict（只有可疑与高危计入），
    // 与首页体检和其它列表页使用同一条规则，本页不另写判断。
    // 入参 kind：判定类别；返回 true 表示该模块需要关注。
    bool moduleVerdictNeedsAttention(const ModuleVerdictKind kind)
    {
        return ks::ui::IsAttentionVerdict(moduleVerdictLevel(kind));
    }

    // moduleVerdictKindOfRow 作用：读取某行判定单元格上保存的判定类别；没有判定单元格时视为待检查。
    // 入参 table：内核模块表；rowIndex：行号。返回：该行的判定类别。
    ModuleVerdictKind moduleVerdictKindOfRow(const QTableWidget* table, const int rowIndex)
    {
        const QTableWidgetItem* verdictItem = table != nullptr ? table->item(rowIndex, ModuleVerdictColumn) : nullptr;
        if (verdictItem == nullptr)
        {
            return ModuleVerdictKind::Pending;
        }
        return static_cast<ModuleVerdictKind>(verdictItem->data(ModuleVerdictKindRole).toInt());
    }

    // moduleSignatureOutcomeOfRow 作用：读取某行判定单元格上保存的签名检查结论；没有判定单元格时视为尚未校验。
    // 调用方式：“签名无效”“无法检查”两个筛选与计数共用，保证标签计数与筛出的行数一致。
    // 入参 table：内核模块表；rowIndex：行号。返回：该行的签名检查结论。
    ModuleSignatureOutcome moduleSignatureOutcomeOfRow(const QTableWidget* table, const int rowIndex)
    {
        const QTableWidgetItem* verdictItem = table != nullptr ? table->item(rowIndex, ModuleVerdictColumn) : nullptr;
        if (verdictItem == nullptr)
        {
            return ModuleSignatureOutcome::Other;
        }
        return static_cast<ModuleSignatureOutcome>(verdictItem->data(ModuleSignatureOutcomeRole).toInt());
    }

    // applyVerdictRowTint 作用：给一整行设置判定淡底色；高危/可疑着色，其余等级清除底色。
    // 调用方式：写入判定时与主题切换重新着色时共用；颜色在调用时按当前主题取值。
    // 入参 table：内核模块表；rowIndex：行号；level：该行的判定等级。
    void applyVerdictRowTint(QTableWidget* table, const int rowIndex, const ks::ui::VerdictLevel level)
    {
        if (table == nullptr)
        {
            return;
        }
        // rowTint：当前主题的判定底色；无效颜色表示该等级不着底色，用空画刷清除旧底色。
        const QColor rowTint = ks::ui::VerdictRowTint(level);
        const QBrush rowBrush = rowTint.isValid() ? QBrush(rowTint) : QBrush();
        for (int columnIndex = 0; columnIndex < table->columnCount(); ++columnIndex)
        {
            QTableWidgetItem* rowItem = table->item(rowIndex, columnIndex);
            if (rowItem != nullptr)
            {
                rowItem->setBackground(rowBrush);
            }
        }
    }

    // currentModuleThemeColors 作用：收集内核模块表着色用到的全部主题颜色，判断主题是否真的变了。
    // 返回：固定顺序的 ARGB 值——高危底色、可疑底色、次要文字色、错误色、警告色、成功色。
    std::array<std::uint32_t, 6> currentModuleThemeColors()
    {
        return {
            ks::ui::VerdictRowTint(ks::ui::VerdictLevel::Danger).rgba(),
            ks::ui::VerdictRowTint(ks::ui::VerdictLevel::Suspicious).rgba(),
            KswordTheme::TextSecondaryColor().rgba(),
            KswordTheme::ErrorColor().rgba(),
            KswordTheme::WarningColor().rgba(),
            KswordTheme::SuccessColor().rgba()
        };
    }
}

void DriverDock::initializeModuleVerdictUi()
{
    if (m_moduleTable == nullptr || m_kernelModuleToolLayout == nullptr || m_kernelModuleLayout == nullptr)
    {
        return;
    }
    // 判定列：逻辑列在最后，显示时移到模块名右侧。
    // 绝大多数模块判定为“可信”，判定列改成窄的小图标列：可信与待检查的行留空，
    // 只有需要留意的模块出现图标，判定文字与原因放进悬停提示；排序、筛选仍按判定等级。
    QHeaderView* header = m_moduleTable->horizontalHeader();
    header->moveSection(header->visualIndex(ModuleVerdictColumn), 1);
    ks::ui::UseVerdictMarkerColumn(m_moduleTable, ModuleVerdictColumn);

    // 筛选标签：紧跟搜索框。“签名无效”“无法检查”按签名结论筛选，同时证据可疑的模块也会列出。
    m_moduleVerdictFilterBar = new ks::ui::ResultFilterBar(m_kernelModulePage);
    m_moduleVerdictFilterBar->setFilters({
        {kFilterAll, ks::i18n::sourceText(QStringLiteral("全部")), QString()},
        {kFilterAttention, ks::i18n::sourceText(QStringLiteral("需关注")),
            ks::i18n::sourceText(QStringLiteral("签名无效或证据可疑的模块"))},
        {kFilterInvalidSignature, ks::i18n::sourceText(QStringLiteral("签名无效")),
            ks::i18n::sourceText(QStringLiteral("签名校验失败的模块，包括证据也可疑的模块"))},
        {kFilterSuspiciousEvidence, ks::i18n::sourceText(QStringLiteral("证据可疑")),
            ks::i18n::sourceText(QStringLiteral("存在外跳、IAT/EAT 或 Inline Hook 可疑项"))},
        {kFilterUnverifiable, ks::i18n::sourceText(QStringLiteral("无法检查")),
            ks::i18n::sourceText(QStringLiteral("找不到驱动文件或拿不到模块地址，签名没有检查"))}
    });
    const int filterIndex = m_kernelModuleToolLayout->indexOf(m_moduleFilterEdit);
    m_kernelModuleToolLayout->insertWidget(filterIndex + 1, m_moduleVerdictFilterBar);

    // 说明条放在详情区下方；默认隐藏，只在选中被标出的模块时出现。
    m_moduleGuidanceStrip = new ks::ui::VerdictGuidanceStrip(m_kernelModulePage);
    m_kernelModuleLayout->addWidget(m_moduleGuidanceStrip, 0);

    // 摘要行不单独占一行布局高度：浮在模块表视口底部（覆盖层，不进页面布局），指针靠近时淡出，
    // 摘要起点处出现 ⓘ 图标，悬停查看、单击复制完整摘要。先写空闲文字再接入，首次布局即按文字定宽。
    m_moduleSummaryLine = new ks::ui::CollectionSummaryLine(m_moduleTable);
    m_moduleSummaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("刷新模块证据后显示判定。")));
    ks::ui::AttachCollectionSummaryOverlay(m_moduleSummaryLine, m_moduleTable);

    connect(m_moduleVerdictFilterBar, &ks::ui::ResultFilterBar::currentFilterChanged, this, [this]() {
        // 筛选变化走原有的模块过滤流程（文字筛选在后台，判定筛选在提交时叠加）。
        queueDriverTableFilter(TableFilterTarget::Modules, true);
        refreshModuleVerdictSummary();
    });
    // 选中变化：按新的当前行刷新说明条（可信或待检查的模块会把说明条隐藏）。
    connect(m_moduleTable, &QTableWidget::itemSelectionChanged, this, [this]() { refreshModuleActionFooter(); });
}

void DriverDock::applyModuleVerdictItem(const int rowIndex, const LoadedModuleEvidenceRecord& evidence)
{
    if (m_moduleTable == nullptr || rowIndex < 0)
    {
        return;
    }
    // 判定合成：可疑证据优先，其次签名结论。
    ModuleVerdictKind kind = ModuleVerdictKind::Pending;
    const bool unexplainedExternalJump = evidence.hasMajorFunctionExternalJump
        && evidence.majorFunctionExternalCount > evidence.majorFunctionIntentionalBlindCount;
    if (evidence.queryAttempted
        && (unexplainedExternalJump || evidence.hasIatEatSuspicious || evidence.hasInlineHookSuspicious))
    {
        kind = ModuleVerdictKind::SuspiciousEvidence;
    }
    else if (evidence.signatureEvidence.state == LoadedModuleSignatureState::InvalidTrust)
    {
        kind = ModuleVerdictKind::InvalidSignature;
    }
    else if (evidence.signatureEvidence.state == LoadedModuleSignatureState::PathUnavailable)
    {
        kind = ModuleVerdictKind::Unverifiable;
    }
    else if (evidence.signatureEvidence.state == LoadedModuleSignatureState::TrustedEmbedded
        || evidence.signatureEvidence.state == LoadedModuleSignatureState::TrustedCatalog)
    {
        kind = ModuleVerdictKind::Trusted;
    }

    // signatureOutcome：签名检查结论，不受“证据可疑优先”影响；签名筛选与计数按它判断，与首页驱动行一致。
    ModuleSignatureOutcome signatureOutcome = ModuleSignatureOutcome::Other;
    if (evidence.signatureEvidence.state == LoadedModuleSignatureState::InvalidTrust)
    {
        signatureOutcome = ModuleSignatureOutcome::Invalid;
    }
    else if (evidence.signatureEvidence.state == LoadedModuleSignatureState::PathUnavailable)
    {
        signatureOutcome = ModuleSignatureOutcome::Unverifiable;
    }

    const ks::ui::VerdictLevel level = moduleVerdictLevel(kind);
    // 判定单元格使用 VerdictTableItem：点击表头排序时按严重度排列，而不是按判定文字的字典序。
    ks::ui::VerdictTableItem* item =
        dynamic_cast<ks::ui::VerdictTableItem*>(m_moduleTable->item(rowIndex, ModuleVerdictColumn));
    if (item == nullptr)
    {
        // 尚未创建或旧单元格不是判定类型：换成新的只读判定单元格（setItem 会释放旧单元格）。
        item = new ks::ui::VerdictTableItem();
        item->setFlags(item->flags() & ~Qt::ItemIsEditable);
        m_moduleTable->setItem(rowIndex, ModuleVerdictColumn, item);
    }
    item->setText(moduleVerdictText(kind));
    item->setData(ks::ui::kVerdictLevelRole, static_cast<int>(level));
    item->setData(ks::ui::kVerdictSortRole, ks::ui::VerdictSeverityRank(level));
    item->setData(ModuleVerdictKindRole, static_cast<int>(kind));
    item->setData(ModuleSignatureOutcomeRole, static_cast<int>(signatureOutcome));

    // 高危/可疑行加整行淡底色，其余行清除底色；颜色取当前主题判定色，主题切换后由 refreshModuleVerdictTheme 重设。
    applyVerdictRowTint(m_moduleTable, rowIndex, level);
}

bool DriverDock::moduleRowMatchesVerdictFilter(const int rowIndex) const
{
    if (m_moduleVerdictFilterBar == nullptr || m_moduleTable == nullptr)
    {
        return true;
    }
    const QString filterId = m_moduleVerdictFilterBar->currentFilter();
    if (filterId.isEmpty() || filterId == kFilterAll)
    {
        return true;
    }
    // kind：该行判定类别；“需关注”走统一规则，“证据可疑”按类别精确匹配。
    const ModuleVerdictKind kind = moduleVerdictKindOfRow(m_moduleTable, rowIndex);
    if (filterId == kFilterAttention)
    {
        return moduleVerdictNeedsAttention(kind);
    }
    if (filterId == kFilterSuspiciousEvidence)
    {
        return kind == ModuleVerdictKind::SuspiciousEvidence;
    }
    // signatureOutcome：该行签名检查结论；“签名无效”“无法检查”按它匹配，同时证据可疑的模块也会列出。
    const ModuleSignatureOutcome signatureOutcome = moduleSignatureOutcomeOfRow(m_moduleTable, rowIndex);
    if (filterId == kFilterInvalidSignature)
    {
        return signatureOutcome == ModuleSignatureOutcome::Invalid;
    }
    if (filterId == kFilterUnverifiable)
    {
        return signatureOutcome == ModuleSignatureOutcome::Unverifiable;
    }
    return true;
}

void DriverDock::refreshModuleVerdictSummary()
{
    if (m_moduleVerdictFilterBar == nullptr || m_moduleSummaryLine == nullptr || m_moduleTable == nullptr)
    {
        return;
    }
    // 计数按全部模块统计（不受文字搜索影响）；shown 取当前未被筛掉的行。
    int total = 0;              // total：表中模块总数。
    int attention = 0;          // attention：需关注的模块数（统一规则：可疑或高危）。
    int invalidSignature = 0;   // invalidSignature：签名无效的模块数（含同时证据可疑的模块，与首页同一条件）。
    int suspiciousEvidence = 0; // suspiciousEvidence：证据可疑的模块数。
    int unverifiable = 0;       // unverifiable：找不到驱动文件或拿不到模块地址、签名没有检查的模块数（与首页同一条件）。
    int pending = 0;            // pending：尚未检查的模块数。

    for (int row = 0; row < m_moduleTable->rowCount(); ++row)
    {
        // kind：判定类别，决定需关注、证据可疑与待检查；signatureOutcome：签名结论，决定签名无效与无法检查。
        const ModuleVerdictKind kind = moduleVerdictKindOfRow(m_moduleTable, row);
        const ModuleSignatureOutcome signatureOutcome = moduleSignatureOutcomeOfRow(m_moduleTable, row);
        ++total;
        if (moduleVerdictNeedsAttention(kind))
        {
            ++attention;
        }
        if (signatureOutcome == ModuleSignatureOutcome::Invalid)
        {
            ++invalidSignature;
        }
        if (kind == ModuleVerdictKind::SuspiciousEvidence)
        {
            ++suspiciousEvidence;
        }
        if (signatureOutcome == ModuleSignatureOutcome::Unverifiable)
        {
            ++unverifiable;
        }
        if (kind == ModuleVerdictKind::Pending)
        {
            ++pending;
        }
    }

    // scanErrorCount：已采集但有证据来源读取出错的模块数（如内核扫描失败），这些模块的判定只基于部分证据。
    // addressMissingCount：系统没有返回加载地址的模块数；这些模块的签名和内核证据都没有查，本次结果不完整。
    int scanErrorCount = 0;
    int addressMissingCount = 0;
    for (std::size_t sourceIndex = 0U; sourceIndex < m_loadedModuleEvidenceCache.size(); ++sourceIndex)
    {
        // 只统计已经走过本轮采集的记录；尚未采集的模块已计入“尚未检查”。
        const LoadedModuleEvidenceRecord& evidence = m_loadedModuleEvidenceCache[sourceIndex];
        if (!evidence.queryAttempted)
        {
            continue;
        }
        if (evidence.hasScanError)
        {
            ++scanErrorCount;
        }
        // 证据缓存与模块缓存按同一下标对应；基址为 0 表示系统没有返回地址，采集时整行跳过。
        if (sourceIndex < m_loadedModuleCache.size() && m_loadedModuleCache[sourceIndex].baseAddress == 0U)
        {
            ++addressMissingCount;
        }
    }

    m_moduleVerdictFilterBar->setCounts({
        {kFilterAll, total},
        {kFilterAttention, attention},
        {kFilterInvalidSignature, invalidSignature},
        {kFilterSuspiciousEvidence, suspiciousEvidence},
        {kFilterUnverifiable, unverifiable}
    });

    // 模块枚举失败优先显示：表已清空，后续证据刷新也不会再启动，原因写在摘要行。
    if (m_moduleEnumerationFailed)
    {
        m_moduleSummaryLine->setFailed(ks::i18n::sourceText(
            QStringLiteral("无法列出已加载模块，可点刷新重试（%1）")).arg(m_moduleEnumerationErrorText));
        return;
    }
    // 证据刷新进行中：只提示采集中，阶段与已校验数量由工具栏下方的进度行显示。
    if (m_moduleEvidenceQuerying)
    {
        m_moduleSummaryLine->setCollecting();
        return;
    }
    if (total == 0)
    {
        m_moduleSummaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("刷新模块证据后显示判定。")));
        return;
    }

    // summary：完成或不完整的摘要；采集时间标明当前显示的是哪一次证据。
    ks::ui::CollectionSummary summary;
    summary.total = total;
    summary.attention = attention;
    if (invalidSignature > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("签名无效 %1")).arg(invalidSignature);
    }
    if (suspiciousEvidence > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("证据可疑 %1")).arg(suspiciousEvidence);
    }
    // 无法检查：与首页驱动行“N 个无法检查”同一条件，页面上也给出总数。
    if (unverifiable > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("无法检查 %1")).arg(unverifiable);
    }
    summary.shown = m_visibleModuleCount;
    summary.sampledAt = m_moduleEvidenceSampledAt;

    // partialReasons：本次结果不完整的全部原因，按“刷新中断 → 尚未检查 → 拿不到地址 → 读取出错”的顺序拼接。
    QStringList partialReasons;
    if (m_moduleEvidenceInterruption == ModuleEvidenceInterruption::Failed)
    {
        partialReasons << ks::i18n::sourceText(QStringLiteral("证据刷新失败"));
    }
    else if (m_moduleEvidenceInterruption == ModuleEvidenceInterruption::Canceled)
    {
        partialReasons << ks::i18n::sourceText(QStringLiteral("证据刷新已取消"));
    }
    if (pending > 0)
    {
        partialReasons << ks::i18n::sourceText(QStringLiteral("%1 个模块尚未检查")).arg(pending);
    }
    // 拿不到地址的模块虽然计入“无法检查”，但签名和内核证据都没有查，不能写成采集完成。
    if (addressMissingCount > 0)
    {
        partialReasons << ks::i18n::sourceText(QStringLiteral("%1 个模块拿不到地址，没有检查")).arg(addressMissingCount);
    }
    if (scanErrorCount > 0)
    {
        partialReasons << ks::i18n::sourceText(QStringLiteral("%1 个模块的部分证据读取失败")).arg(scanErrorCount);
    }
    summary.partial = !partialReasons.isEmpty();
    summary.partialReason = partialReasons.join(QStringLiteral(" · "));
    m_moduleSummaryLine->setSummary(summary);
}

void DriverDock::refreshModuleVerdictTheme()
{
    if (m_moduleTable == nullptr)
    {
        return;
    }
    // themeColors：当前主题下着色用到的颜色；与上次着色一致说明主题没变，直接返回。
    const std::array<std::uint32_t, 6> themeColors = currentModuleThemeColors();
    if (m_hasModuleVerdictTheme && m_moduleVerdictThemeColors == themeColors)
    {
        return;
    }

    // 只改颜色：屏蔽表格信号并暂停排序，单元格文字、判定排序键和选中行保持不变。
    const QSignalBlocker blocker(m_moduleTable);
    const bool sortingEnabled = m_moduleTable->isSortingEnabled();
    m_moduleTable->setSortingEnabled(false);
    for (int rowIndex = 0; rowIndex < m_moduleTable->rowCount(); ++rowIndex)
    {
        // 整行底色：按判定单元格上保存的等级重新取当前主题的判定底色。
        const QTableWidgetItem* verdictItem = m_moduleTable->item(rowIndex, ModuleVerdictColumn);
        const ks::ui::VerdictLevel level = verdictItem != nullptr
            ? ks::ui::VerdictLevelFromVariant(verdictItem->data(ks::ui::kVerdictLevelRole))
            : ks::ui::VerdictLevel::NotChecked;
        applyVerdictRowTint(m_moduleTable, rowIndex, level);

        // 文字色：按该行对应的证据记录重新取色，规则与建表回填相同。
        const QTableWidgetItem* moduleItem = m_moduleTable->item(rowIndex, ModuleNameColumn);
        if (moduleItem == nullptr)
        {
            continue;
        }
        const std::size_t sourceIndex = static_cast<std::size_t>(
            moduleItem->data(ModuleRecordIndexRole).toULongLong());
        if (sourceIndex >= m_loadedModuleEvidenceCache.size())
        {
            continue;
        }
        const LoadedModuleEvidenceRecord& evidence = m_loadedModuleEvidenceCache[sourceIndex];
        QTableWidgetItem* signatureItem = m_moduleTable->item(rowIndex, ModuleSignatureColumn);
        if (signatureItem != nullptr)
        {
            signatureItem->setForeground(QBrush(moduleSignatureForegroundColor(evidence)));
        }
        // evidenceBrush：DriverObject 到 Callback 六个证据列共用的文字色。
        const QBrush evidenceBrush(moduleEvidenceStatusColor(evidence));
        for (int columnIndex = ModuleEvidenceFirstColumn; columnIndex <= ModuleEvidenceLastColumn; ++columnIndex)
        {
            QTableWidgetItem* evidenceItem = m_moduleTable->item(rowIndex, columnIndex);
            if (evidenceItem != nullptr)
            {
                evidenceItem->setForeground(evidenceBrush);
            }
        }
    }
    m_moduleTable->setSortingEnabled(sortingEnabled);

    // 记录本次着色颜色，后续颜色未变的调色板事件不再重复遍历。
    m_moduleVerdictThemeColors = themeColors;
    m_hasModuleVerdictTheme = true;
}

void DriverDock::refreshModuleActionFooter()
{
    // 函数名沿用旧“动作栏”的名字：证据刷新末尾与选中变化都调用它，现在只刷新说明条。
    if (m_moduleGuidanceStrip == nullptr || m_moduleTable == nullptr)
    {
        return;
    }
    // guidanceLevel/why/advice：选中行的判定与页内说明；可信或待检查的行不显示说明，说明条整条隐藏。
    ks::ui::VerdictLevel guidanceLevel = ks::ui::VerdictLevel::NotChecked;
    QString why;
    QString advice;
    const int rowIndex = m_moduleTable->currentRow();
    if (rowIndex >= 0 && !m_moduleTable->selectedItems().isEmpty())
    {
        const QTableWidgetItem* recordItem = m_moduleTable->item(rowIndex, 0);
        const QTableWidgetItem* verdictItem = m_moduleTable->item(rowIndex, ModuleVerdictColumn);
        const std::size_t sourceIndex = recordItem != nullptr
            ? static_cast<std::size_t>(recordItem->data(ModuleRecordIndexRole).toULongLong())
            : m_loadedModuleEvidenceCache.size();
        if (verdictItem != nullptr && sourceIndex < m_loadedModuleEvidenceCache.size())
        {
            // 说明直接引用已采集的证据：派遣函数外跳、导入/导出表、内联钩子摘要与签名校验结论。
            const LoadedModuleEvidenceRecord& evidence = m_loadedModuleEvidenceCache[sourceIndex];
            const ModuleVerdictKind kind = static_cast<ModuleVerdictKind>(verdictItem->data(ModuleVerdictKindRole).toInt());
            const QString imagePath = evidence.signatureEvidence.verificationPath;
            guidanceLevel = moduleVerdictLevel(kind);
            if (kind == ModuleVerdictKind::SuspiciousEvidence)
            {
                QStringList evidenceParts;
                const bool unexplainedExternalJump = evidence.hasMajorFunctionExternalJump
                    && evidence.majorFunctionExternalCount > evidence.majorFunctionIntentionalBlindCount;
                if (unexplainedExternalJump)
                {
                    evidenceParts << ks::i18n::sourceText(QStringLiteral("派遣函数：%1"))
                        .arg(localizedModuleEvidenceText(evidence.majorFunctionStatusText));
                }
                if (evidence.hasIatEatSuspicious)
                {
                    evidenceParts << ks::i18n::sourceText(QStringLiteral("导入/导出表：%1"))
                        .arg(localizedModuleEvidenceText(evidence.iatEatStatusText));
                }
                if (evidence.hasInlineHookSuspicious)
                {
                    evidenceParts << ks::i18n::sourceText(QStringLiteral("内联钩子：%1"))
                        .arg(localizedModuleEvidenceText(evidence.inlineHookStatusText));
                }
                // 签名也没通过时一并写出：这类模块同时列在“签名无效”或“无法检查”筛选里，说明要对得上。
                const ModuleSignatureOutcome signatureOutcome =
                    static_cast<ModuleSignatureOutcome>(verdictItem->data(ModuleSignatureOutcomeRole).toInt());
                if (signatureOutcome != ModuleSignatureOutcome::Other)
                {
                    evidenceParts << ks::i18n::sourceText(QStringLiteral("签名：%1"))
                        .arg(moduleSignatureStatusText(evidence));
                }
                why = evidenceParts.join(QStringLiteral("\n"));
                advice = ks::i18n::sourceText(QStringLiteral(
                    "安全软件、虚拟化和反作弊驱动常有这类改动。先看签名与发布者；不认识时读取签名证据并上传沙箱，不要直接卸载系统驱动。"));
            }
            else if (kind == ModuleVerdictKind::InvalidSignature)
            {
                why = ks::i18n::sourceText(QStringLiteral("%1：%2")).arg(moduleSignatureStatusText(evidence), imagePath);
                advice = ks::i18n::sourceText(QStringLiteral(
                    "正常系统里已加载的驱动都应有有效签名。核对文件来源和发布者；卸载驱动可能导致系统不稳定，先确认它的用途。"));
            }
            else if (kind == ModuleVerdictKind::Unverifiable)
            {
                // baseUnknown：系统没有返回这个模块的加载地址，认不出是哪个模块，签名和内核证据都没有查。
                const bool baseUnknown = sourceIndex < m_loadedModuleCache.size()
                    && m_loadedModuleCache[sourceIndex].baseAddress == 0U;
                if (baseUnknown)
                {
                    why = ks::i18n::sourceText(QStringLiteral("系统没有返回模块地址，签名和内核证据都没有检查"));
                    advice = ks::i18n::sourceText(QStringLiteral("以管理员身份运行后点刷新重试。"));
                }
                else
                {
                    why = ks::i18n::sourceText(QStringLiteral("找不到驱动文件，签名没有检查：%1")).arg(imagePath);
                    advice = ks::i18n::sourceText(QStringLiteral(
                        "驱动文件可能已被删除或路径被改写。文件不存在却仍在内存中运行的驱动值得进一步检查。"));
                }
            }
        }
    }
    // 传入模块表：说明条出现或消失改变表格高度时，原本可见的当前行会被滚回可见区。
    m_moduleGuidanceStrip->setGuidance(guidanceLevel, why, advice, m_moduleTable);
}

bool DriverDock::applyNavigationFilter(const QString& pageId, const QString& filterId)
{
    // 驱动完整性与 Module Cross-View 两页的判定筛选由共用骨架处理（DriverDock.IntegrityVerdict.cpp）：
    // 两页没有页内搜索框，只切换筛选标签并刷新计数与摘要；不认识的 id 返回 false，页面保持原样。
    if (pageId == QStringLiteral("integrity"))
    {
        return DriverIntegrityVerdictPages::applyNavigationFilter(
            *this, DriverIntegrityVerdictPage::Integrity, filterId);
    }
    if (pageId == QStringLiteral("module_cross_view"))
    {
        return DriverIntegrityVerdictPages::applyNavigationFilter(
            *this, DriverIntegrityVerdictPage::CrossView, filterId);
    }
    // 其余页里只有“内核模块”页有判定筛选；其他页只完成跳转。
    if (pageId != QStringLiteral("kernel_modules") || m_moduleVerdictFilterBar == nullptr)
    {
        return false;
    }
    // 首页带筛选跳转：先清空文字搜索，旧搜索词不能把首页计入的模块藏起来。
    // clear 会触发 textChanged，按空搜索词重新排队过滤；判定筛选在过滤结果提交时叠加。
    if (m_moduleFilterEdit != nullptr && !m_moduleFilterEdit->text().isEmpty())
    {
        m_moduleFilterEdit->clear();
    }
    return m_moduleVerdictFilterBar->setCurrentFilter(filterId);
}
