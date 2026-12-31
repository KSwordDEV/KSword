#include "DriverDock.Internal.h"
#include "DriverDock.IntegrityVerdict.h"

// ============================================================
// DriverDock.CrossViewVerdict.cpp
// 作用：驱动›Module Cross-View 页接入统一列表骨架：
// - 页面没有自己的查询，只从完整性查询缓存（m_driverIntegrityCache）投影六类模块来源证据
//   （ModuleView / PsLoadedModules / DriverObject / DriverSection / DeviceChain / Service）；
// - 判定列、筛选标签（全部 / 需关注 / 来源不一致 / 无法检查）、说明条、页底摘要行与右键菜单
//   都复用 DriverDock.IntegrityVerdict.cpp 的共用实现，判定规则与完整性页相同；
// - 没有证据时表格为空，原因写在页底摘要行，不再插入“正常”占位行；
// - 来源、置信度、Detail 三列分别显示来源摘要、置信度数值与证据摘要。
// 本文件还放完整性证据的状态 / 来源 / 摘要文字工具（原在 DriverDock.Integrity.cpp），两张表共用。
// ============================================================

#include "../UI/IntegrityRiskPresentation.h"

#include <QSignalBlocker>
#include <QStringList>
#include <QTableWidget>
#include <QVariant>

#include <cstddef>
#include <cstdint>
#include <vector>

// 列号、数据角色、createReadOnlyItem、formatAddress 与 driverText 都定义在 driver_dock_internal 命名空间。
using namespace ksword::driver_dock_internal;

namespace
{
    // Cross-View 表的列号（与 driverModuleCrossViewTableHeaders 的顺序一致），判定列追加在最后。
    constexpr int CrossViewEvidenceColumn = 0;   // CrossViewEvidenceColumn：证据类别，单元格保存缓存下标。
    constexpr int CrossViewObjectColumn = 1;     // CrossViewObjectColumn：对象地址。
    constexpr int CrossViewTargetColumn = 2;     // CrossViewTargetColumn：目标地址。
    constexpr int CrossViewRiskColumn = 3;       // CrossViewRiskColumn：风险位文字。
    constexpr int CrossViewSourceColumn = 4;     // CrossViewSourceColumn：证据来源摘要。
    constexpr int CrossViewConfidenceColumn = 5; // CrossViewConfidenceColumn：置信度（按数值排序）。
    constexpr int CrossViewDetailColumn = 6;     // CrossViewDetailColumn：证据摘要。
    // 判定列必须紧跟在原有列之后（逻辑列追加在最后），与 DriverDock.Internal.h 的常量一致。
    static_assert(CrossViewDetailColumn + 1 == CrossViewVerdictColumn);
}

namespace ksword::driver_dock_internal
{
    QString integrityEntryStatusText(const std::uint32_t statusValue)
    {
        // 输入：单条完整性证据的 entryStatus。
        // 处理：把常见协议状态映射为人可读文字，未知值保留数字。
        // 返回：表格摘要使用的短状态。
        switch (statusValue)
        {
        case KSWORD_ARK_DRIVER_INTEGRITY_STATUS_OK:
            return QStringLiteral("OK");
        case KSWORD_ARK_DRIVER_INTEGRITY_STATUS_PARTIAL:
            return QStringLiteral("Partial");
        case KSWORD_ARK_DRIVER_INTEGRITY_STATUS_NOT_FOUND:
            return QStringLiteral("NotFound");
        case KSWORD_ARK_DRIVER_INTEGRITY_STATUS_BUFFER_TOO_SMALL:
            return QStringLiteral("BufferTooSmall");
        case KSWORD_ARK_DRIVER_INTEGRITY_STATUS_QUERY_FAILED:
            return QStringLiteral("QueryFailed");
        case KSWORD_ARK_DRIVER_INTEGRITY_STATUS_UNAVAILABLE:
            return QStringLiteral("Unavailable");
        default:
            return QStringLiteral("Status(%1)").arg(statusValue);
        }
    }

    QString integritySourceText(const std::uint32_t sourceMask)
    {
        // 输入：KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_* 位集合。
        // 处理：转换为来源摘要，帮助阅读而不是只看十六进制掩码。
        // 返回：来源文本；没有来源位时返回“无来源”。
        if (sourceMask == 0U)
        {
            return driverText("driver.integrity.source.none", QStringLiteral("无来源"));
        }

        // parts：按固定顺序收集命中的来源名称。
        QStringList parts;
        if ((sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_SYSTEM_MODULE) != 0U)
        {
            parts << QStringLiteral("SystemModule");
        }
        if ((sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_AUXKLIB) != 0U)
        {
            parts << QStringLiteral("AuxKlib");
        }
        if ((sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_PS_LOADED_MODULES) != 0U)
        {
            parts << QStringLiteral("PsLoadedModules");
        }
        if ((sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_DRIVER_OBJECT) != 0U)
        {
            parts << QStringLiteral("DriverObject");
        }
        if ((sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_DRIVER_SECTION) != 0U)
        {
            parts << QStringLiteral("DriverSection");
        }
        if ((sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_SERVICE_REGISTRY) != 0U)
        {
            parts << QStringLiteral("ServiceRegistry");
        }
        // CPU 侧来源：寄存器、IDT、GDT、MSR 与动态偏移数据。
        if ((sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_CPU_REGISTER) != 0U)
        {
            parts << QStringLiteral("CPU");
        }
        if ((sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_IDT) != 0U)
        {
            parts << QStringLiteral("IDT");
        }
        if ((sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_GDT) != 0U)
        {
            parts << QStringLiteral("GDT");
        }
        if ((sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_MSR) != 0U)
        {
            parts << QStringLiteral("MSR");
        }
        if ((sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_DYNDATA) != 0U)
        {
            parts << QStringLiteral("DynData");
        }
        return parts.join(QStringLiteral(" | "));
    }

    QString integritySummaryText(const ksword::ark::DriverIntegrityEvidenceEntry& row)
    {
        // 输入：完整性证据行。
        // 处理：生成表格末列摘要，避免把 R0 原始 detail 直接塞入表格。
        // 返回：一行说明；完整原始 detail 保留在详情区。
        const QString rawDetailText = QString::fromStdWString(row.detail).trimmed();
        const QString detailSummaryText = rawDetailText.isEmpty()
            ? driverText("driver.integrity.detail.no_extra_detail", QStringLiteral("驱动未返回额外说明"))
            : rawDetailText.left(160);
        return driverText("driver.integrity.detail.summary", QStringLiteral("%1；状态=%2；来源=%3；%4"))
            .arg(ks::ui::integrity::riskText(row.riskFlags))
            .arg(integrityEntryStatusText(row.entryStatus))
            .arg(integritySourceText(row.sourceMask))
            .arg(detailSummaryText);
    }
}

bool DriverIntegrityVerdictPages::isCrossViewClass(const std::uint32_t evidenceClass)
{
    // 只有六类模块来源证据参与各来源对比；CPU 与派遣函数等证据只在完整性页显示。
    return evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_MODULE_VIEW
        || evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_PS_LOADED_MODULES
        || evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DRIVER_OBJECT
        || evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DRIVER_SECTION
        || evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DEVICE_CHAIN
        || evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_SERVICE;
}

void DriverIntegrityVerdictPages::initializeCrossViewPage(DriverDock& dock)
{
    if (dock.m_moduleCrossViewTable == nullptr
        || dock.m_moduleCrossViewPage == nullptr
        || dock.m_moduleCrossViewLayout == nullptr)
    {
        return;
    }
    // 骨架与完整性页共用一套：判定列、筛选行、说明条、摘要行与右键菜单。
    installPageSkeleton(
        dock,
        DriverIntegrityVerdictPage::CrossView,
        dock.m_moduleCrossViewPage,
        dock.m_moduleCrossViewLayout,
        dock.m_moduleCrossViewTable,
        CrossViewVerdictColumn);
    // 首次按当前缓存建表（通常还没有查询结果，表格为空、摘要行显示空闲提示）。
    dock.rebuildModuleCrossViewTable();
}

void DriverDock::rebuildModuleCrossViewTable()
{
    // 输入：当前完整性缓存与本页判定筛选标签。
    // 处理：只投影六类模块来源证据，按筛选过滤后重建表格，并写判定列与整行淡底色；
    //       没有证据时表格为空，原因由页底摘要行说明。
    // 返回：无；不访问驱动。
    if (m_moduleCrossViewTable == nullptr)
    {
        return;
    }

    // previousCacheIndex：重建前选中证据的缓存下标；同一份缓存内换筛选或切换语言时选回它。
    const qint64 previousCacheIndex = DriverIntegrityVerdictPages::captureSelectedCacheIndex(
        *this, DriverIntegrityVerdictPage::CrossView);
    // visibleIndexes：属于本页且满足当前筛选的证据下标，按缓存顺序排列。
    std::vector<std::size_t> visibleIndexes;
    for (std::size_t cacheIndex = 0; cacheIndex < m_driverIntegrityCache.size(); ++cacheIndex)
    {
        const ksword::ark::DriverIntegrityEvidenceEntry& entry = m_driverIntegrityCache[cacheIndex];
        if (!DriverIntegrityVerdictPages::isCrossViewClass(entry.evidenceClass))
        {
            continue;
        }
        if (!DriverIntegrityVerdictPages::entryMatchesFilter(*this, DriverIntegrityVerdictPage::CrossView, entry))
        {
            continue;
        }
        visibleIndexes.push_back(cacheIndex);
    }

    // 重建期间屏蔽信号并暂停排序：写单元格不会触发重排，行号保持有效。
    const QSignalBlocker blocker(m_moduleCrossViewTable);
    m_moduleCrossViewTable->setSortingEnabled(false);
    m_moduleCrossViewTable->setRowCount(0);
    m_moduleCrossViewTable->setRowCount(static_cast<int>(visibleIndexes.size()));
    for (int rowIndex = 0; rowIndex < static_cast<int>(visibleIndexes.size()); ++rowIndex)
    {
        // cacheIndex / entry：本行对应的缓存下标与证据。
        const std::size_t cacheIndex = visibleIndexes[static_cast<std::size_t>(rowIndex)];
        const ksword::ark::DriverIntegrityEvidenceEntry& entry = m_driverIntegrityCache[cacheIndex];

        // 证据列保存缓存下标，说明条与右键菜单据此找回证据。
        QTableWidgetItem* evidenceItem = createReadOnlyItem(ks::ui::integrity::classText(entry.evidenceClass));
        evidenceItem->setData(IntegrityCacheIndexRole, QVariant::fromValue<qulonglong>(static_cast<qulonglong>(cacheIndex)));
        m_moduleCrossViewTable->setItem(rowIndex, CrossViewEvidenceColumn, evidenceItem);
        m_moduleCrossViewTable->setItem(rowIndex, CrossViewObjectColumn, createReadOnlyItem(formatAddress(entry.objectAddress)));
        m_moduleCrossViewTable->setItem(rowIndex, CrossViewTargetColumn, createReadOnlyItem(formatAddress(entry.targetAddress)));
        m_moduleCrossViewTable->setItem(rowIndex, CrossViewRiskColumn,
            createReadOnlyItem(ks::ui::integrity::riskText(entry.riskFlags)));
        m_moduleCrossViewTable->setItem(rowIndex, CrossViewSourceColumn, createReadOnlyItem(integritySourceText(entry.sourceMask)));

        // 置信度写成整数显示值，点击表头时按数值大小排序。
        QTableWidgetItem* confidenceItem = createReadOnlyItem(QString());
        confidenceItem->setData(Qt::DisplayRole, static_cast<int>(entry.confidence));
        m_moduleCrossViewTable->setItem(rowIndex, CrossViewConfidenceColumn, confidenceItem);
        m_moduleCrossViewTable->setItem(rowIndex, CrossViewDetailColumn, createReadOnlyItem(integritySummaryText(entry)));

        // 判定列与整行淡底色（只有高危 / 可疑着色）；悬停说明沿用风险位解释。此时排序已关闭。
        DriverIntegrityVerdictPages::applyEvidenceVerdict(m_moduleCrossViewTable, rowIndex, CrossViewVerdictColumn, entry);
    }

    // 选回原证据；找不到时不自动选中（与原先本页不自动选行一致）。
    DriverIntegrityVerdictPages::restoreSelectedCacheIndex(
        *this, DriverIntegrityVerdictPage::CrossView, previousCacheIndex, false);
    m_moduleCrossViewTable->setSortingEnabled(true);

    // 重建屏蔽了表格信号：计数、摘要与说明条在这里显式刷新一次。
    DriverIntegrityVerdictPages::refreshPageViews(*this, DriverIntegrityVerdictPage::CrossView);
}
