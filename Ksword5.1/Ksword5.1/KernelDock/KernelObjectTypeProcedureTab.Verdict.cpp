#include "KernelObjectTypeProcedureTab.h"

// ============================================================
// KernelObjectTypeProcedureTab.Verdict.cpp
// 作用：内核›对象命名空间›ObjectType 方法指针接入统一列表骨架——
//      判定列、带计数筛选标签、被标出行的“原因 / 建议”说明条、浮在表格底部的采集摘要覆盖层，
//      以及首页或功能目录带筛选跳转时切换筛选标签。
// 判定规则（只读已采集的风险位，不新增查询）：
// - 等级统一交给 ks::ui::integrity::verdictLevelOf(有效风险位)，即 shared/evidence 判定表只按风险位的判定，
//   与统一审计页的 ObjectType 行同一规则；
//   有效风险位见 effectiveRisk：布局没通过运行时自验证时只剩 LAYOUT_UNVERIFIED，于是整页都是“无法检查”；
// - 高危行再按 HIDDEN_HOOK 分成“隐藏行为”与“高危”两种文字，等级都是高危，都计入需关注；
//   判定表给出可疑的行（如单独的“目标不在可执行节”）判“可疑”，同样计入需关注；
//   （“存在隐藏行为”在语言包里是风险文字的前缀片段，英文为小写短语，不适合作标签，这里用“隐藏行为”）；
// - 风险位为 0：读取失败 → 无法检查；空指针或本类型做过类型内一致性检查 → 正常；其余 → 未见异常。
// 处置动作只走原右键菜单（复制当前行 / 复制全部行 / 反汇编此处 / 在驱动页定位模块），说明条不放按钮。
// 摘要行（表格底部覆盖层）是本页唯一的采集状态显示（工具栏不再放状态文字）。
// ============================================================

#include "KernelDock.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/CollectionSummaryLine.h"
#include "../UI/CollectionSummaryOverlay.h"
#include "../UI/IntegrityRiskPresentation.h"
#include "../UI/ResultFilterBar.h"
#include "../UI/VerdictGuidanceStrip.h"
#include "../UI/VerdictPresentation.h"
#include "../UI/VerdictTableSupport.h"

#include <QChar>
#include <QHeaderView>
#include <QLatin1Char>
#include <QLineEdit>
#include <QSet>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <cstddef>
#include <cstdint>

using ksword::kernel_dock_internal::kernelText;

namespace
{
    // ProcedureVerdictKind：方法指针行的判定类别，写在判定单元格上，筛选标签与说明条据此区分文字。
    enum class ProcedureVerdictKind : int
    {
        NoFinding = 0,  // 风险位为 0、非空指针，本类型没有类型内一致性检查：未见异常。
        Trusted,        // 风险位为 0，且为空指针或本类型做过一致性检查：正常。
        Unverifiable,   // 读取失败、布局未通过自验证，或只带“本机做不了”的风险位：无法检查。
        Notice,         // 判定表给出提示的风险位（如指针不在任何已加载模块内）：提示。
        Danger,         // 判定表给出高危但没有 HIDDEN_HOOK（如入口跳板）：高危。
        HiddenBehavior, // 高危且带 HIDDEN_HOOK（二级方法指针被改到别处）：隐藏行为。
        Suspicious      // 判定表给出可疑（如单独的“目标不在可执行节”）：可疑。追加在末尾，已有类别的整数值不变。
    };

    // kProcedureVerdictKindRole：判定单元格上保存判定类别（int）的数据角色；
    // 只在本页判定列使用，与判定等级角色、排序角色不冲突。
    constexpr int kProcedureVerdictKindRole = Qt::UserRole + 43;

    // kVerdictVisualIndex：判定列的显示位置，紧跟“类型索引 / 类型名 / 方法”三列。
    constexpr int kVerdictVisualIndex = 3;

    // kFilterHiddenHook：本页专有的筛选 id“隐藏行为”；其余三个 id 复用通用筛选 id。
    const QString kFilterHiddenHook = QStringLiteral("hidden_hook");

    // procedureVerdictKindOf 作用：由有效风险位与条目标志得出判定类别。
    // 调用方式：填表时每行调用一次；纯函数，不读主题与语言。
    // 入参 effectiveRiskFlags：effectiveRisk 收口后的风险位；entryFlags：KSWORD_ARK_OBJTYPE_ENTRY_FLAG_*。
    // 返回：判定类别。
    ProcedureVerdictKind procedureVerdictKindOf(const std::uint32_t effectiveRiskFlags, const std::uint32_t entryFlags)
    {
        // level：完整性风险位的统一判定等级（共享判定表只按风险位的判定，可能是提示 / 可疑 / 高危）。
        const ks::ui::VerdictLevel level = ks::ui::integrity::verdictLevelOf(effectiveRiskFlags);
        switch (level)
        {
        case ks::ui::VerdictLevel::Danger:
            // 高危行里带 HIDDEN_HOOK 的单独标出：一级地址看起来干净，只核对类型地址的检测看不到。
            return (effectiveRiskFlags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_HIDDEN_HOOK) != 0U
                ? ProcedureVerdictKind::HiddenBehavior
                : ProcedureVerdictKind::Danger;
        case ks::ui::VerdictLevel::Suspicious:
            // 判定表给出可疑（如单独的“目标不在可执行节”）：计入需关注，不能降成提示。
            return ProcedureVerdictKind::Suspicious;
        case ks::ui::VerdictLevel::Notice:
            return ProcedureVerdictKind::Notice;
        case ks::ui::VerdictLevel::Unverifiable:
            return ProcedureVerdictKind::Unverifiable;
        case ks::ui::VerdictLevel::NotChecked:
        case ks::ui::VerdictLevel::Trusted:
        default:
            break;
        }

        // 风险位为 0：读取失败的槽位没有可核对的指针，不能算作正常。
        if ((entryFlags & KSWORD_ARK_OBJTYPE_ENTRY_FLAG_READ_FAILED) != 0U)
        {
            return ProcedureVerdictKind::Unverifiable;
        }
        // 空指针是很多类型的合法常态；TYPE_JUDGED 表示本类型做过类型内一致性检查。
        if ((entryFlags & (KSWORD_ARK_OBJTYPE_ENTRY_FLAG_NULL_POINTER | KSWORD_ARK_OBJTYPE_ENTRY_FLAG_TYPE_JUDGED)) != 0U)
        {
            return ProcedureVerdictKind::Trusted;
        }
        // 其余非空指针只是没查出问题（状态列同样写明本类型没有一致性检查）。
        return ProcedureVerdictKind::NoFinding;
    }

    // procedureVerdictLevel 作用：判定类别 → 统一判定等级（决定着色、计数与需关注）。
    ks::ui::VerdictLevel procedureVerdictLevel(const ProcedureVerdictKind kind)
    {
        switch (kind)
        {
        case ProcedureVerdictKind::HiddenBehavior:
        case ProcedureVerdictKind::Danger:
            return ks::ui::VerdictLevel::Danger;
        case ProcedureVerdictKind::Suspicious:
            return ks::ui::VerdictLevel::Suspicious;
        case ProcedureVerdictKind::Notice:
            return ks::ui::VerdictLevel::Notice;
        case ProcedureVerdictKind::Unverifiable:
            return ks::ui::VerdictLevel::Unverifiable;
        case ProcedureVerdictKind::Trusted:
        case ProcedureVerdictKind::NoFinding:
        default:
            return ks::ui::VerdictLevel::Trusted;
        }
    }

    // procedureVerdictText 作用：判定列短文字（当前语言，只在界面线程调用）。
    QString procedureVerdictText(const ProcedureVerdictKind kind)
    {
        switch (kind)
        {
        case ProcedureVerdictKind::HiddenBehavior:
            return ks::i18n::sourceText(QStringLiteral("隐藏行为"));
        case ProcedureVerdictKind::Danger:
            return ks::i18n::sourceText(QStringLiteral("高危"));
        case ProcedureVerdictKind::Suspicious:
            return ks::i18n::sourceText(QStringLiteral("可疑"));
        case ProcedureVerdictKind::Notice:
            return ks::i18n::sourceText(QStringLiteral("提示"));
        case ProcedureVerdictKind::Unverifiable:
            return ks::i18n::sourceText(QStringLiteral("无法检查"));
        case ProcedureVerdictKind::Trusted:
            // 与风险列“正常”一致：风险位为 0 且检查做得了。
            return ks::i18n::sourceText(QStringLiteral("正常"));
        case ProcedureVerdictKind::NoFinding:
        default:
            return ks::i18n::sourceText(QStringLiteral("未见异常"));
        }
    }

    // procedureVerdictKindOfCell 作用：读取判定单元格上保存的判定类别；单元格为空时按“未见异常”处理。
    // 调用方式：筛选谓词、计数与说明条共用；只读单元格数据角色，不访问主题。
    ProcedureVerdictKind procedureVerdictKindOfCell(const QTableWidgetItem* verdictCell)
    {
        if (verdictCell == nullptr)
        {
            return ProcedureVerdictKind::NoFinding;
        }
        return static_cast<ProcedureVerdictKind>(verdictCell->data(kProcedureVerdictKindRole).toInt());
    }

    // labeledField 作用：把“字段名：值”拼成一段说明文字（冒号随界面语言）。
    // 入参 label：已翻译的字段名（复用表头文字）；value：字段值。返回：拼好的文字。
    QString labeledField(const QString& label, const QString& value)
    {
        return ks::i18n::sourceText(QStringLiteral("%1：%2")).arg(label, value);
    }

    // trimSentenceEnd 作用：去掉整句说明末尾的句号，便于作为摘要行里以“ · ”分隔的一段。
    // 入参 text：已翻译的整句；返回：去掉末尾全角或半角句号后的文字。
    QString trimSentenceEnd(QString text)
    {
        text = text.trimmed();
        // 0x3002 为全角句号；用字符码写，避免在源码里多出一个需要登记的中文字面量。
        while (text.endsWith(QChar(0x3002)) || text.endsWith(QLatin1Char('.')))
        {
            text.chop(1);
        }
        return text;
    }
}

QWidget* KernelObjectTypeProcedureTab::createVerdictFilterBar()
{
    // m_verdictFilters：与标签顺序一致的谓词；计数、行筛选与带筛选跳转的 id 校验共用这一份。
    m_verdictFilters.clear();
    m_verdictFilters.push_back(ks::ui::MakeAllVerdictCellFilter());
    m_verdictFilters.push_back(ks::ui::MakeAttentionVerdictCellFilter());
    // hiddenHookFilter：“隐藏行为”只接受带 HIDDEN_HOOK 的高危行，按判定单元格上的类别判断。
    ks::ui::VerdictCellFilter hiddenHookFilter;
    hiddenHookFilter.id = kFilterHiddenHook;
    hiddenHookFilter.accepts = [](const QTableWidgetItem* verdictCell) {
        return procedureVerdictKindOfCell(verdictCell) == ProcedureVerdictKind::HiddenBehavior;
    };
    m_verdictFilters.push_back(hiddenHookFilter);
    m_verdictFilters.push_back(ks::ui::MakeLevelVerdictCellFilter(
        QString::fromLatin1(ks::ui::kVerdictFilterUnverifiable),
        ks::ui::VerdictLevel::Unverifiable));

    // 标签：默认“全部”，与旧页面默认显示全部行一致；需关注含隐藏行为、高危与可疑（统一规则）。
    m_verdictFilterBar = new ks::ui::ResultFilterBar(this);
    m_verdictFilterBar->setFilters({
        {QString::fromLatin1(ks::ui::kVerdictFilterAll), ks::i18n::sourceText(QStringLiteral("全部")), QString()},
        {QString::fromLatin1(ks::ui::kVerdictFilterAttention), ks::i18n::sourceText(QStringLiteral("需关注")),
            ks::i18n::sourceText(QStringLiteral("隐藏行为、高危或可疑的方法指针"))},
        {kFilterHiddenHook, ks::i18n::sourceText(QStringLiteral("隐藏行为")),
            ks::i18n::sourceText(QStringLiteral("方法指针被改到别处，只查类型地址看不出"))},
        {QString::fromLatin1(ks::ui::kVerdictFilterUnverifiable), ks::i18n::sourceText(QStringLiteral("无法检查")),
            ks::i18n::sourceText(QStringLiteral("读取失败或布局未通过自验证"))}
    });

    // 筛选变化走原有的文字筛选流程：文字匹配与判定筛选在 applyFilter 中叠加，并刷新计数与摘要行。
    connect(m_verdictFilterBar, &ks::ui::ResultFilterBar::currentFilterChanged, this, [this](const QString&) {
        applyFilter();
    });
    return m_verdictFilterBar;
}

void KernelObjectTypeProcedureTab::installVerdictPanels(QVBoxLayout* rootLayout)
{
    if (m_table == nullptr || rootLayout == nullptr)
    {
        return;
    }

    // 判定列：逻辑列在最后（保持既有列号不变），显示时移到“方法”右侧，统一着色文字绘制。
    m_table->setItemDelegateForColumn(kVerdictColumn, new ks::ui::VerdictBadgeDelegate(m_table));
    QHeaderView* header = m_table->horizontalHeader();
    header->moveSection(header->visualIndex(kVerdictColumn), kVerdictVisualIndex);
    // 主题切换后按判定列重新给高危行着底色；颜色没变时共享实现直接返回。
    ks::ui::InstallVerdictRowTintRefresh(m_table, kVerdictColumn);

    // 说明条放在表格下方；默认隐藏，只在选中被标出的行时出现。
    m_guidanceStrip = new ks::ui::VerdictGuidanceStrip(this);
    rootLayout->addWidget(m_guidanceStrip, 0);

    // 摘要行不进页面布局：浮在方法指针表视口底部（覆盖层），指针靠近时淡出，摘要起点处出现 ⓘ 图标，
    // 悬停查看、单击复制完整摘要（含 toolTip 里的诊断细节）。文字由摘要刷新写入，覆盖层随文字重排。
    m_summaryLine = new ks::ui::CollectionSummaryLine(m_table);
    ks::ui::AttachCollectionSummaryOverlay(m_summaryLine, m_table);

    // 选中变化：按新的当前行刷新说明条（正常、未见异常的行会把说明条隐藏）。
    connect(m_table, &QTableWidget::itemSelectionChanged, this, [this]() {
        refreshVerdictGuidance();
    });
}

void KernelObjectTypeProcedureTab::applyProcedureVerdict(const int tableRow, const ProcedureRow& row)
{
    if (m_table == nullptr || tableRow < 0 || tableRow >= m_table->rowCount())
    {
        return;
    }

    // risk：显示用的有效风险位；kind/level：该行判定类别与统一等级。
    const std::uint32_t risk = effectiveRisk(row);
    const ProcedureVerdictKind kind = procedureVerdictKindOf(risk, row.entryFlags);
    const ks::ui::VerdictLevel level = procedureVerdictLevel(kind);
    // detailText：沿用旧整行提示（风险说明 + 原始风险位 / 跳板落点 / NTSTATUS）；风险位为 0 的行不挂提示。
    const QString detailText = risk == 0U ? QString() : rowDetailText(row);

    // 判定单元格：点击表头排序时按严重度排列；判定类别另存一份给“隐藏行为”筛选与说明条。
    ks::ui::VerdictTableItem* verdictCell = ks::ui::ApplyVerdictCell(
        m_table, tableRow, kVerdictColumn, level, procedureVerdictText(kind), detailText);
    if (verdictCell != nullptr)
    {
        verdictCell->setData(kProcedureVerdictKindRole, static_cast<int>(kind));
    }

    // 高危行加整行淡底色，其余行清除底色；主题切换后的重新着色由 InstallVerdictRowTintRefresh 负责。
    ks::ui::ApplyVerdictRowTint(m_table, tableRow, level);

    // 其余单元格的悬停说明与判定单元格一致，鼠标停在哪一格都能看到原因。
    for (int column = 0; column < m_table->columnCount(); ++column)
    {
        QTableWidgetItem* cell = m_table->item(tableRow, column);
        if (cell != nullptr && column != kVerdictColumn)
        {
            cell->setToolTip(detailText);
        }
    }
}

bool KernelObjectTypeProcedureTab::verdictRowVisible(const int tableRow) const
{
    if (m_verdictFilterBar == nullptr || m_table == nullptr)
    {
        return true;
    }
    // 当前标签的谓词只读判定单元格；“全部”或未知 id 一律接受。
    return ks::ui::VerdictRowMatchesFilter(
        m_table, tableRow, kVerdictColumn, m_verdictFilters, m_verdictFilterBar->currentFilter());
}

void KernelObjectTypeProcedureTab::refreshVerdictSummary()
{
    if (m_summaryLine == nullptr || m_verdictFilterBar == nullptr || m_table == nullptr)
    {
        return;
    }

    // 标签计数按全部行统计，不受文字搜索与行隐藏影响。
    m_verdictFilterBar->setCounts(ks::ui::CountVerdictCellFilters(m_table, kVerdictColumn, m_verdictFilters));

    // 查询进行中：只提示采集中，上一轮的表格与计数保留到新结果提交。
    if (m_refreshRunning)
    {
        m_summaryLine->setCollecting();
        m_summaryLine->setToolTip(QString());
        return;
    }
    // 还没有收到过任何结果：沿用旧状态标签的初始提示。
    if (!m_hasResult)
    {
        m_summaryLine->setIdleText(kernelText(
            "kernel.object_type_proc.loading",
            QStringLiteral("等待查询 ObjectType 方法指针。")));
        m_summaryLine->setToolTip(QString());
        return;
    }
    // IOCTL 本身失败（含驱动缺入口）：表格为空，原因写在摘要行，诊断串放进悬停说明。
    if (m_queryFailed)
    {
        const QString failureReason = m_unsupported
            ? kernelText(
                "kernel.object_type_proc.unsupported",
                QStringLiteral("当前驱动不支持 ObjectType 方法指针查询（驱动版本较旧）。"))
            : (m_ioMessage.isEmpty() ? QStringLiteral("-") : m_ioMessage);
        m_summaryLine->setFailed(failureReason);
        m_summaryLine->setToolTip(m_ioMessage);
        return;
    }

    // 逐行统计判定：分项计数互不重叠，“高危”不含已单列的“隐藏行为”。
    int hiddenCount = 0;       // hiddenCount：隐藏行为（带 HIDDEN_HOOK 的高危）行数。
    int dangerCount = 0;       // dangerCount：不带 HIDDEN_HOOK 的高危行数。
    int suspiciousCount = 0;   // suspiciousCount：可疑行数（判定表给出可疑，如单独的“目标不在可执行节”）。
    int noticeCount = 0;       // noticeCount：提示行数。
    int unverifiableCount = 0; // unverifiableCount：无法检查的行数。
    int attentionCount = 0;    // attentionCount：需关注行数（统一规则：可疑或高危）。
    int shownCount = 0;        // shownCount：文字搜索与判定筛选后仍显示的行数。
    for (int row = 0; row < m_table->rowCount(); ++row)
    {
        // verdictCell：该行判定单元格；kind：判定类别；等级直接读单元格，与标签计数同一来源。
        const QTableWidgetItem* verdictCell = m_table->item(row, kVerdictColumn);
        const ProcedureVerdictKind kind = procedureVerdictKindOfCell(verdictCell);
        if (ks::ui::IsAttentionVerdict(ks::ui::VerdictLevelOfCell(verdictCell)))
        {
            ++attentionCount;
        }
        if (kind == ProcedureVerdictKind::HiddenBehavior)
        {
            ++hiddenCount;
        }
        else if (kind == ProcedureVerdictKind::Danger)
        {
            ++dangerCount;
        }
        else if (kind == ProcedureVerdictKind::Suspicious)
        {
            ++suspiciousCount;
        }
        else if (kind == ProcedureVerdictKind::Notice)
        {
            ++noticeCount;
        }
        else if (kind == ProcedureVerdictKind::Unverifiable)
        {
            ++unverifiableCount;
        }
        if (!m_table->isRowHidden(row))
        {
            ++shownCount;
        }
    }

    // 旧状态文字里的统计（可疑行按原分级口径、隐藏行为行、类型覆盖度）保留在摘要行悬停说明里。
    std::uint32_t legacyFlaggedRows = 0; // legacyFlaggedRows：原分级下非 Clean 的行数（旧“可疑”计数）。
    std::uint32_t legacyHiddenRows = 0;  // legacyHiddenRows：带 HIDDEN_HOOK 的行数。
    int readFailedCount = 0;             // readFailedCount：槽位读取失败的行数。
    QSet<std::uint32_t> judgedTypeIndices; // judgedTypeIndices：做过类型内一致性检查的类型。
    QSet<std::uint32_t> seenTypeIndices;   // seenTypeIndices：本次见过的全部类型。
    for (const ProcedureRow& procedure : m_rows)
    {
        const std::uint32_t risk = effectiveRisk(procedure);
        if (ks::ui::integrity::tierOf(risk) != ks::ui::integrity::Tier::Clean)
        {
            ++legacyFlaggedRows;
        }
        if ((risk & KSWORD_ARK_DRIVER_INTEGRITY_RISK_HIDDEN_HOOK) != 0U)
        {
            ++legacyHiddenRows;
        }
        if ((procedure.entryFlags & KSWORD_ARK_OBJTYPE_ENTRY_FLAG_READ_FAILED) != 0U)
        {
            ++readFailedCount;
        }
        seenTypeIndices.insert(procedure.typeIndex);
        if ((procedure.entryFlags & KSWORD_ARK_OBJTYPE_ENTRY_FLAG_TYPE_JUDGED) != 0U)
        {
            judgedTypeIndices.insert(procedure.typeIndex);
        }
    }

    // summary：完成或不完整的摘要；分项只列非零项。
    ks::ui::CollectionSummary summary;
    summary.total = m_table->rowCount();
    summary.attention = attentionCount;
    if (hiddenCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("隐藏行为 %1")).arg(hiddenCount);
    }
    if (dangerCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("高危 %1")).arg(dangerCount);
    }
    if (suspiciousCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("可疑 %1")).arg(suspiciousCount);
    }
    if (noticeCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("提示 %1")).arg(noticeCount);
    }
    if (unverifiableCount > 0)
    {
        summary.breakdown << ks::i18n::sourceText(QStringLiteral("无法检查 %1")).arg(unverifiableCount);
    }
    summary.shown = shownCount;
    summary.sampledAt = m_sampledAt;

    // partialReasons：本次结果不完整的全部原因，按“布局 → 截断 → 跳过类型 → 槽位读失败”的顺序拼接。
    QStringList partialReasons;
    if (!layoutVerified())
    {
        partialReasons << ks::i18n::sourceText(QStringLiteral("布局未通过自验证"));
    }
    if (m_truncated)
    {
        partialReasons << trimSentenceEnd(kernelText(
            "kernel.object_type_proc.truncated",
            QStringLiteral("结果被截断，未取完全部对象类型。")));
    }
    if (m_skippedTypes)
    {
        // 表槽读失败的类型没有任何行：不说明的话，“需关注 0”会被当成全部正常。
        partialReasons << trimSentenceEnd(kernelText(
            "kernel.object_type_proc.skipped_types",
            QStringLiteral("部分对象类型的表槽读取失败被跳过，结果不完整。")));
    }
    if (readFailedCount > 0)
    {
        partialReasons << ks::i18n::sourceText(QStringLiteral("%1 个槽位读取失败")).arg(readFailedCount);
    }
    summary.partial = !partialReasons.isEmpty();
    summary.partialReason = partialReasons.join(QStringLiteral(" · "));
    m_summaryLine->setSummary(summary);

    // 悬停说明：布局已验证时是偏移、锚点与覆盖度统计；没验证时是完整的未启用说明；末尾附驱动诊断串。
    QString summaryToolTip;
    if (layoutVerified())
    {
        summaryToolTip = kernelText(
            "kernel.object_type_proc.summary_v2",
            QStringLiteral("布局已验证（方法指针块偏移 %1，参与统计 %2 个对象类型，其中 %3 个共享锚点指针）。类型 %4 个，可疑 %5 行，存在隐藏行为 %6 行，有硬判据覆盖的类型 %7/%8。"))
            .arg(hex32(m_procedureBlockOffset))
            .arg(m_layoutAnchorTypes)
            .arg(m_layoutAnchorAgree)
            .arg(m_typeCount)
            .arg(legacyFlaggedRows)
            .arg(legacyHiddenRows)
            .arg(judgedTypeIndices.size())
            .arg(seenTypeIndices.size());
    }
    else
    {
        summaryToolTip = layoutDiagnosticText();
    }
    if (!m_ioMessage.isEmpty())
    {
        summaryToolTip += QStringLiteral("\n") + m_ioMessage;
    }
    m_summaryLine->setToolTip(summaryToolTip);
}

void KernelObjectTypeProcedureTab::refreshVerdictGuidance()
{
    if (m_guidanceStrip == nullptr || m_table == nullptr)
    {
        return;
    }

    // guidanceLevel/why/advice：选中行的判定与页内说明；正常或未见异常的行不显示说明，说明条整条隐藏。
    ks::ui::VerdictLevel guidanceLevel = ks::ui::VerdictLevel::NotChecked;
    QString why;
    QString advice;
    // tableRow：当前行号；没有当前行时为 -1。
    const int tableRow = m_table->currentRow();
    if (tableRow >= 0 && !m_table->selectedItems().isEmpty())
    {
        // verdictCell：该行判定单元格；rowRecord：与显示一致的记录（表头排序后仍按下标核对）。
        const QTableWidgetItem* verdictCell = m_table->item(tableRow, kVerdictColumn);
        const ProcedureRow* rowRecord = procedureRowAt(tableRow);
        if (verdictCell != nullptr && rowRecord != nullptr)
        {
            // row：选中行对应的方法指针记录；kind：判定单元格里的细分判定（隐藏行为 / 高危 / 提示 / 无法检查等）。
            const ProcedureRow& row = *rowRecord;
            const ProcedureVerdictKind kind = procedureVerdictKindOfCell(verdictCell);
            guidanceLevel = procedureVerdictLevel(kind);

            // 证据行直接引用已采集的字段，字段名复用表头文字：类型名 · 方法 · 目标地址 · 归属模块 · 所在节。
            // hasTarget：目标地址是否可信（空指针或读取失败时地址显示“-”）。
            const bool hasTarget =
                (row.entryFlags & (KSWORD_ARK_OBJTYPE_ENTRY_FLAG_NULL_POINTER |
                                   KSWORD_ARK_OBJTYPE_ENTRY_FLAG_READ_FAILED)) == 0U;
            // fieldParts：按“字段名：值”拼好的证据片段，最后用“ · ”连成一行。
            QStringList fieldParts;
            fieldParts << labeledField(
                kernelText("kernel.object_type_proc.header.type_name", QStringLiteral("类型名")),
                row.typeName.isEmpty() ? QStringLiteral("-") : row.typeName);
            fieldParts << labeledField(
                kernelText("kernel.object_type_proc.header.method", QStringLiteral("方法")),
                methodText(row.procedureKind));
            fieldParts << labeledField(
                kernelText("kernel.object_type_proc.header.target", QStringLiteral("目标地址")),
                hasTarget ? hex64(row.targetAddress) : QStringLiteral("-"));
            fieldParts << labeledField(
                kernelText("kernel.object_type_proc.header.module", QStringLiteral("归属模块")),
                row.ownerModule.isEmpty() ? QStringLiteral("-") : row.ownerModule);
            if (!row.sectionName.isEmpty())
            {
                fieldParts << labeledField(
                    kernelText("kernel.object_type_proc.header.section", QStringLiteral("所在节")),
                    row.sectionName);
            }
            // evidenceText：风险说明（带 HIDDEN_HOOK 时含“只查一级地址会漏”的解释）+ 字段行 + 状态行。
            const QString evidenceText = ks::ui::integrity::tooltipText(effectiveRisk(row))
                + QStringLiteral("\n")
                + fieldParts.join(QStringLiteral(" · "))
                + QStringLiteral("\n")
                + labeledField(
                    kernelText("kernel.object_type_proc.header.state", QStringLiteral("状态")),
                    stateText(row));

            if (kind == ProcedureVerdictKind::HiddenBehavior
                || kind == ProcedureVerdictKind::Danger
                || kind == ProcedureVerdictKind::Suspicious)
            {
                why = evidenceText;
                advice = ks::i18n::sourceText(QStringLiteral("右键反汇编此处查看落点，再在驱动页定位模块核对签名。"));
            }
            else if (kind == ProcedureVerdictKind::Notice)
            {
                why = evidenceText;
                advice = ks::i18n::sourceText(QStringLiteral("右键反汇编此处查看落点；来历不明的代码值得进一步检查。"));
            }
            else if (kind == ProcedureVerdictKind::Unverifiable)
            {
                // 布局没通过自验证时整页都无法检查，原因写完整的未启用说明；否则写这一行读不到的证据。
                if (!layoutVerified())
                {
                    why = layoutDiagnosticText();
                    advice = ks::i18n::sourceText(QStringLiteral("这项检查在本机不可用，可点刷新方法指针重试。"));
                }
                else
                {
                    why = evidenceText;
                    advice = ks::i18n::sourceText(QStringLiteral("点刷新方法指针重试。"));
                }
            }
        }
    }
    // 传入表格：说明条出现或消失改变表格高度时，原本可见的当前行会被滚回可见区。
    m_guidanceStrip->setGuidance(guidanceLevel, why, advice, m_table);
}

QString KernelObjectTypeProcedureTab::layoutDiagnosticText() const
{
    // 布局没通过自验证：必须明说检查没有启用，行只作参考。
    QString text = kernelText(
        "kernel.object_type_proc.layout_unverified",
        QStringLiteral("本机 ObjectType 方法指针布局未通过运行时自验证，检查未启用（这不代表没有 Hook）。"));
    // 说明为什么没验证过：这项检查既不依赖 DynData 也不依赖任何导出符号，别让人去错误的方向查。
    QString reasonText;
    switch (m_layoutReason)
    {
    case KSWORD_ARK_OBJTYPE_LAYOUT_REASON_NO_MODULE_SNAPSHOT:
        reasonText = kernelText(
            "kernel.object_type_proc.reason.no_module_snapshot",
            QStringLiteral("原因：没有取到已加载模块快照，无法把任何指针归属到模块。"));
        break;
    case KSWORD_ARK_OBJTYPE_LAYOUT_REASON_TOO_FEW_TYPES:
        reasonText = kernelText(
            "kernel.object_type_proc.reason.too_few_types",
            QStringLiteral("原因：能读到的对象类型太少，统计没有意义。"));
        break;
    case KSWORD_ARK_OBJTYPE_LAYOUT_REASON_NO_DOMINANT_ANCHOR:
        reasonText = kernelText(
            "kernel.object_type_proc.reason.no_dominant_anchor",
            QStringLiteral("原因：没有哪个偏移上出现足够多类型共享的 ntoskrnl 内指针（找不到唯一的锚点偏移）。"));
        break;
    case KSWORD_ARK_OBJTYPE_LAYOUT_REASON_BLOCK_SHAPE_FAILED:
        reasonText = kernelText(
            "kernel.object_type_proc.reason.block_shape_failed",
            QStringLiteral("原因：锚点找到了，但八槽方法指针块没有通过全体对象类型的一致性核对。"));
        break;
    case KSWORD_ARK_OBJTYPE_LAYOUT_REASON_OUT_OF_MEMORY:
        reasonText = kernelText(
            "kernel.object_type_proc.reason.out_of_memory",
            QStringLiteral("原因：驱动分配验证工作区失败。"));
        break;
    default:
        break;
    }
    if (!reasonText.isEmpty())
    {
        text += QStringLiteral(" ") + reasonText;
    }
    // 锚点统计：有参与统计的类型时附上，便于判断离通过还差多少。
    if (m_layoutAnchorTypes > 0U)
    {
        text += QStringLiteral(" ") + kernelText(
            "kernel.object_type_proc.layout_anchors_v2",
            QStringLiteral("参与统计的对象类型 %1 个，锚点偏移上共享同一个内核指针的类型 %2 个。"))
            .arg(m_layoutAnchorTypes)
            .arg(m_layoutAnchorAgree);
    }
    return text;
}

const KernelObjectTypeProcedureTab::ProcedureRow* KernelObjectTypeProcedureTab::procedureRowAt(const int tableRow) const
{
    if (m_table == nullptr || tableRow < 0 || tableRow >= m_table->rowCount())
    {
        return nullptr;
    }

    // typeIndexItem：保存数据下标的第 0 列；methodItem / targetItem：方法列与目标地址列，用于一致性核对。
    const QTableWidgetItem* typeIndexItem = m_table->item(tableRow, 0);
    const QTableWidgetItem* methodItem = m_table->item(tableRow, 2);
    const QTableWidgetItem* targetItem = m_table->item(tableRow, 4);
    if (typeIndexItem == nullptr || methodItem == nullptr || targetItem == nullptr)
    {
        return nullptr;
    }

    // indexValid：UserRole 是否存有下标；sourceIndex：该行在 m_rows 中的下标（表头排序会打乱行号）。
    bool indexValid = false;
    const qulonglong sourceIndex = typeIndexItem->data(Qt::UserRole).toULongLong(&indexValid);
    if (!indexValid || sourceIndex >= static_cast<qulonglong>(m_rows.size()))
    {
        return nullptr;
    }
    const ProcedureRow& row = m_rows[static_cast<std::size_t>(sourceIndex)];

    // 按 populateTable 的同一规则得到期望显示文字：空指针与读取失败的目标地址列为 "-"。
    const bool hasTarget =
        (row.entryFlags & (KSWORD_ARK_OBJTYPE_ENTRY_FLAG_NULL_POINTER |
                           KSWORD_ARK_OBJTYPE_ENTRY_FLAG_READ_FAILED)) == 0U;
    // expectedTargetText：这条记录在目标地址列应显示的文字；三列都对得上才算同一条。
    const QString expectedTargetText = hasTarget ? hex64(row.targetAddress) : QStringLiteral("-");
    if (typeIndexItem->text() != QString::number(row.typeIndex) ||
        methodItem->text() != methodText(row.procedureKind) ||
        targetItem->text() != expectedTargetText)
    {
        return nullptr;
    }
    return &row;
}

bool KernelObjectTypeProcedureTab::applyVerdictFilter(const QString& filterId)
{
    // 不认识的 id 直接返回 false，搜索词保持不变。
    if (m_verdictFilterBar == nullptr || ks::ui::FindVerdictCellFilter(m_verdictFilters, filterId) == nullptr)
    {
        return false;
    }
    // 带筛选跳转：先清空文字搜索，旧搜索词不能把跳转来源计入的行藏起来（clear 会触发一次 applyFilter）。
    if (m_filterEdit != nullptr && !m_filterEdit->text().isEmpty())
    {
        m_filterEdit->clear();
    }
    // switched：标签是否切换成功；同一标签再次选中也算成功。之后按当前条件重新筛选并刷新摘要。
    const bool switched = m_verdictFilterBar->setCurrentFilter(filterId);
    applyFilter();
    return switched;
}
