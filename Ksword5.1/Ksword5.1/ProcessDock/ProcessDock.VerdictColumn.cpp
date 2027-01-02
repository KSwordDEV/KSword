#include "ProcessDock.h"

// ============================================================
// ProcessDock.VerdictColumn.cpp
// 作用：进程›进程列表与深度隐藏进程检测“进程列表”结果页“判定”列的单元格呈现。
// - 判定种类与等级由 ProcessDock.Verdict.cpp 的 stampProcessRowVerdicts 在重建表格时写在行上，
//   规则与判定筛选计数、“原因 / 建议”说明条是同一套（不新增查询）；
//   深度检测页由 ProcessDock.DeepDetectionVerdict.cpp 的 stampDeepDetectionRows 写入（含“视图差异”）；
// - 本文件只把行上的判定转成显示文字、悬停说明、文字颜色、排序键与导出文字；
// - 只画着色文字（ks::ui::VerdictTextColor），不画胶囊；不加整行判定底色：
//   进程表的整行底色已经承担新增（绿）、退出（灰）、仅内核可见（红）与占用热度，判定单元格沿用这些底色。
// - 进程列表不再显示判定列，改在进程名前画小图标（绘制在 ProcessDock.cpp 的进程名代理里），
//   判定、检测结果、发现方式三列只在右侧详情显示；深度检测页仍保留判定列；
// - 图标始终显示，刷新始终需要签名结论，与判定筛选走同一条后台补齐路径（按进程身份缓存）。
// ============================================================

#include "../Internationalization/LanguageManager.h"
#include "../UI/VerdictPresentation.h"

#include <QBrush>
#include <QString>
#include <QVariant>

#include <optional>

bool ProcessDock::processVerdictNeedsSignature() const
{
    // 进程列表在进程名前用小图标标出判定（签名不可信、隐藏、无签名），图标始终显示，
    // 每轮刷新都需要签名结论；签名校验在后台按进程身份缓存复用，与原先默认显示判定列时的开销相同。
    return true;
}

bool ProcessDock::isProcessListDetailOnlyColumn(const TableColumn column)
{
    // 判定：改为进程名前的小图标；检测结果、发现方式：大多数进程没有内容，只在右侧详情显示。
    return column == TableColumn::Verdict || column == TableColumn::DetectionResult
        || column == TableColumn::DetectionMethods;
}

void ProcessDock::hideProcessListDetailOnlyColumns()
{
    // 输入：进程列表表格；处理：逐列隐藏只在详情显示的列；返回：无。
    if (m_processTable == nullptr)
    {
        return;
    }
    for (const TableColumn column : {TableColumn::Verdict, TableColumn::DetectionResult, TableColumn::DetectionMethods})
    {
        m_processTable->setColumnHidden(static_cast<int>(column), true);
    }
}

QString ProcessDock::processVerdictTooltipSource(const ProcessVerdictKind kind)
{
    // 输入：判定种类；返回：悬停说明的中文源串，复用判定筛选标签的说明文字。
    switch (kind)
    {
    case ProcessVerdictKind::Untrusted:
        return QStringLiteral("有签名，但签名损坏或证书不受信任的进程");
    case ProcessVerdictKind::Hidden:
        return QStringLiteral("只在内核枚举或部分进程视图中出现的进程");
    case ProcessVerdictKind::NoSignature:
        return QStringLiteral("映像没有签名，也不在系统签名目录中；不计入需关注");
    default:
        break;
    }
    return QString();
}

QString ProcessDock::processVerdictSourceText(const ProcessVerdictKind kind)
{
    // 输入：判定种类。
    // 处理：返回该种类的中文源串；“隐藏”作名词时英文是 Hidden，源串与语境词条由共享函数提供。
    // 返回：中文源串；None 返回空串（单元格留空）。
    switch (kind)
    {
    case ProcessVerdictKind::Pending:
        return QStringLiteral("待检查");
    case ProcessVerdictKind::Unverifiable:
        return QStringLiteral("无法检查");
    case ProcessVerdictKind::Trusted:
        return QStringLiteral("可信");
    case ProcessVerdictKind::NoSignature:
        return QStringLiteral("无签名");
    case ProcessVerdictKind::Untrusted:
        return QStringLiteral("签名不可信");
    case ProcessVerdictKind::Hidden:
        return ks::ui::HiddenVerdictSourceText();
    case ProcessVerdictKind::ViewDifference:
        // 只用于深度检测页：记录不一致但没有视图看不到它。
        return QStringLiteral("视图差异");
    case ProcessVerdictKind::None:
        break;
    }
    return QString();
}

QString ProcessDock::processVerdictDisplayText(const ProcessVerdictKind kind)
{
    // 输入：判定种类；只在界面线程调用（读取当前语言）。
    // 处理：“隐藏”走语境词条 verdict.hidden（避免英文显示成动词 Hide），其余走普通源串翻译。
    // 返回：当前语言的判定文字；None 返回空串。
    if (kind == ProcessVerdictKind::Hidden)
    {
        return ks::ui::HiddenVerdictText();
    }
    // sourceText：该种类的中文源串，为空表示没有判定。
    const QString sourceText = processVerdictSourceText(kind);
    if (sourceText.isEmpty())
    {
        return QString();
    }
    return ks::i18n::sourceText(sourceText);
}

QString ProcessDock::processVerdictExportText(
    const ProcessVerdictKind kind,
    const ks::i18n::SourceTextSnapshot& translator)
{
    // 输入：判定种类与导出开始时冻结的翻译快照；可在后台导出线程调用。
    // 处理：与 processVerdictDisplayText 相同的分流，只是改用冻结快照翻译。
    // 返回：导出时语言的判定文字；None 返回空串。
    const QString sourceText = processVerdictSourceText(kind);
    if (sourceText.isEmpty())
    {
        return QString();
    }
    if (kind == ProcessVerdictKind::Hidden)
    {
        return translator.contextText(ks::ui::HiddenVerdictContextKey(), sourceText);
    }
    return translator.sourceText(sourceText);
}

int ProcessDock::processVerdictOrderKey(const ks::ui::VerdictLevel level, const ProcessVerdictKind kind)
{
    // 输入：判定等级与判定种类。
    // 处理：没有判定为 -1；其余先比严重度（高危最大），严重度相同再按判定种类分组，
    //      例如“隐藏”与“签名不可信”同属可疑，各自排在一起。列表模式与友好视图都用这个键。
    // 返回：整数排序键；种类取值小于 16，乘 16 后不会越过下一档严重度。
    if (kind == ProcessVerdictKind::None)
    {
        return -1;
    }
    return ks::ui::VerdictSeverityRank(level) * 16 + static_cast<int>(kind);
}

double ProcessDock::processVerdictSortKey(const ProcessTableRow& tableRow)
{
    // 输入：表格行。
    // 处理：取与友好视图相同的排序键；没有判定的行排在最前（升序）。
    // 返回：数值排序键。
    return static_cast<double>(processVerdictOrderKey(tableRow.verdictLevel, tableRow.verdictKind));
}

std::optional<QVariant> ProcessDock::processVerdictCellData(const ProcessTableRow& tableRow, const int role) const
{
    // 输入：表格行与数据角色；调用方 processTableData 已排除分类标题行，并先处理了“疑似隐藏”的红色文字。
    // 处理：按角色给出判定列数据；其它角色返回 nullopt，交回原有流程（如 UserRole 身份键）。
    // 返回：有值表示已处理。
    switch (role)
    {
    case Qt::DisplayRole:
        // 显示文字：已翻译的短判定；没有判定为空串。
        return QVariant(processVerdictDisplayText(tableRow.verdictKind));
    case Qt::ToolTipRole:
    {
        // 悬停说明：复用判定筛选标签的说明文字；可信 / 待检查 / 无法检查不需要额外说明。
        const QString tooltipSource = processVerdictTooltipSource(tableRow.verdictKind); // 说明源串。
        if (tooltipSource.isEmpty())
        {
            return std::nullopt;
        }
        return QVariant(ks::i18n::sourceText(tooltipSource));
    }
    case Qt::ForegroundRole:
        // 文字颜色：退出保留行与仅内核可见行沿用整行的灰色 / 红色，其余按判定等级着色（绘制时取当前主题色）。
        if (tableRow.isExited || tableRow.isKernelOnly)
        {
            return processTableBrush(tableRow, TableColumn::Verdict, role, m_processUsageHighlightMaximums);
        }
        return QVariant(QBrush(ks::ui::VerdictTextColor(tableRow.verdictLevel)));
    case Qt::BackgroundRole:
        // 底色：沿用整行的新增 / 退出 / 仅内核可见底色，不另加判定底色，避免盖住这些高亮。
        return processTableBrush(tableRow, TableColumn::Verdict, role, m_processUsageHighlightMaximums);
    case ks::ui::kVerdictLevelRole:
        // 判定等级：供共享判定组件按需读取。
        return QVariant(static_cast<int>(tableRow.verdictLevel));
    default:
        break;
    }
    return std::nullopt;
}
