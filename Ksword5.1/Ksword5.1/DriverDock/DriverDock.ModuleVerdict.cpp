#include "DriverDock.Internal.h"

// ============================================================
// DriverDock.ModuleVerdict.cpp
// 作用：驱动›内核模块接入统一列表骨架——判定徽章列、带计数筛选标签、
//      “下一步”动作栏与页底采集摘要行，以及首页体检跳转时的筛选。
// 判定规则（只读已采集的证据，不新增查询）：
// - 证据可疑：存在未经本功能致盲的 MajorFunction 外跳，或 IAT/EAT、Inline Hook 可疑项 → 高危；
// - 签名无效：已完成校验但信任链失败 → 可疑；
// - 路径无法解析 → 无法检查；尚未校验 → 待检查；其余 → 可信。
// ============================================================

#include "../OnlineScan/SandboxUploadActions.h"
#include "../UI/CollectionSummaryLine.h"
#include "../UI/DetailActionFooter.h"
#include "../UI/ResultFilterBar.h"
#include "../UI/VerdictPresentation.h"

#include <QClipboard>
#include <QDir>
#include <QFileInfo>
#include <QGuiApplication>
#include <QHeaderView>
#include <QIcon>
#include <QProcess>
#include <QStringList>
#include <QTableWidget>
#include <QVBoxLayout>

// 模块表列号、数据角色与 createReadOnlyItem 都定义在 driver_dock_internal 命名空间（DriverDock.Internal.h）。
using namespace ksword::driver_dock_internal;

namespace
{
    // ModuleVerdictKind：内核模块判定类别。
    enum class ModuleVerdictKind : int
    {
        Pending = 0,      // 尚未校验。
        Unverifiable,     // 路径无法解析。
        Trusted,          // 签名可信且没有可疑证据。
        InvalidSignature, // 签名无效。
        SuspiciousEvidence // 存在可疑证据（外跳、IAT/EAT、Inline Hook）。
    };

    // 判定筛选 id：与首页体检卡片携带的筛选 id 一致。
    const QString kFilterAll = QStringLiteral("all");
    const QString kFilterAttention = QStringLiteral("attention");
    const QString kFilterInvalidSignature = QStringLiteral("invalid_signature");
    const QString kFilterSuspiciousEvidence = QStringLiteral("suspicious_evidence");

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
    bool moduleVerdictNeedsAttention(const ModuleVerdictKind kind)
    {
        return kind == ModuleVerdictKind::SuspiciousEvidence || kind == ModuleVerdictKind::InvalidSignature;
    }
}

void DriverDock::initializeModuleVerdictUi()
{
    if (m_moduleTable == nullptr || m_kernelModuleToolLayout == nullptr || m_kernelModuleLayout == nullptr)
    {
        return;
    }
    // 判定列：逻辑列在最后，显示时移到模块名右侧，统一徽章绘制。
    m_moduleTable->setItemDelegateForColumn(ModuleVerdictColumn, new ks::ui::VerdictBadgeDelegate(m_moduleTable));
    QHeaderView* header = m_moduleTable->horizontalHeader();
    header->moveSection(header->visualIndex(ModuleVerdictColumn), 1);

    // 筛选标签：紧跟搜索框。
    m_moduleVerdictFilterBar = new ks::ui::ResultFilterBar(m_kernelModulePage);
    m_moduleVerdictFilterBar->setFilters({
        {kFilterAll, ks::i18n::sourceText(QStringLiteral("全部")), QString()},
        {kFilterAttention, ks::i18n::sourceText(QStringLiteral("需关注")),
            ks::i18n::sourceText(QStringLiteral("签名无效或证据可疑的模块"))},
        {kFilterInvalidSignature, ks::i18n::sourceText(QStringLiteral("签名无效")), QString()},
        {kFilterSuspiciousEvidence, ks::i18n::sourceText(QStringLiteral("证据可疑")),
            ks::i18n::sourceText(QStringLiteral("存在外跳、IAT/EAT 或 Inline Hook 可疑项"))}
    });
    const int filterIndex = m_kernelModuleToolLayout->indexOf(m_moduleFilterEdit);
    m_kernelModuleToolLayout->insertWidget(filterIndex + 1, m_moduleVerdictFilterBar);

    // 动作栏与摘要行放在详情区下方。
    m_moduleActionFooter = new ks::ui::DetailActionFooter(m_kernelModulePage);
    m_moduleSummaryLine = new ks::ui::CollectionSummaryLine(m_kernelModulePage);
    m_moduleSummaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("刷新模块证据后显示判定。")));
    m_kernelModuleLayout->addWidget(m_moduleActionFooter, 0);
    m_kernelModuleLayout->addWidget(m_moduleSummaryLine, 0);

    // selectedImagePath：当前选中模块的映像路径（已规范成磁盘路径）。
    const auto selectedImagePath = [this]() -> QString {
        if (m_moduleTable == nullptr || m_moduleTable->currentRow() < 0) return QString();
        const QTableWidgetItem* pathItem = m_moduleTable->item(m_moduleTable->currentRow(), ModuleImagePathColumn);
        if (pathItem == nullptr) return QString();
        return ks::online_scan::normalizeKernelImagePathForUpload(pathItem->text()).trimmed();
    };
    m_moduleActionFooter->setActions({
        {ks::i18n::sourceText(QStringLiteral("打开文件位置")),
            ks::i18n::sourceText(QStringLiteral("在资源管理器中定位驱动文件")),
            QIcon(QStringLiteral(":/Icon/process_open_folder.svg")), false,
            [selectedImagePath]() {
                const QString path = selectedImagePath();
                if (!path.isEmpty() && QFileInfo::exists(path))
                {
                    QProcess::startDetached(QStringLiteral("explorer.exe"),
                        {QStringLiteral("/select,") + QDir::toNativeSeparators(path)});
                }
            }},
        {ks::i18n::sourceText(QStringLiteral("复制路径")),
            ks::i18n::sourceText(QStringLiteral("复制驱动文件的完整路径")),
            QIcon(QStringLiteral(":/Icon/log_copy.svg")), false,
            [selectedImagePath]() {
                const QString path = selectedImagePath();
                if (!path.isEmpty() && QGuiApplication::clipboard() != nullptr)
                {
                    QGuiApplication::clipboard()->setText(QDir::toNativeSeparators(path));
                }
            }}
    });
    m_moduleActionFooter->setMoreHandler([this](const QPoint&) {
        // “更多…”在当前行位置打开原右键菜单（R0 Dump、签名证据、卸载等都在里面）。
        if (m_moduleTable == nullptr || m_moduleTable->currentRow() < 0) return;
        QTableWidgetItem* anchorItem = m_moduleTable->item(m_moduleTable->currentRow(), ModuleNameColumn);
        if (anchorItem == nullptr) return;
        showModuleTableContextMenu(m_moduleTable->visualItemRect(anchorItem).center());
    });

    connect(m_moduleVerdictFilterBar, &ks::ui::ResultFilterBar::currentFilterChanged, this, [this]() {
        // 筛选变化走原有的模块过滤流程（文字筛选在后台，判定筛选在提交时叠加）。
        queueDriverTableFilter(TableFilterTarget::Modules, true);
        refreshModuleVerdictSummary();
    });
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

    const ks::ui::VerdictLevel level = moduleVerdictLevel(kind);
    QTableWidgetItem* item = m_moduleTable->item(rowIndex, ModuleVerdictColumn);
    if (item == nullptr)
    {
        item = createReadOnlyItem(QString());
        m_moduleTable->setItem(rowIndex, ModuleVerdictColumn, item);
    }
    item->setText(moduleVerdictText(kind));
    item->setData(ks::ui::kVerdictLevelRole, static_cast<int>(level));
    item->setData(ks::ui::kVerdictSortRole, ks::ui::VerdictSeverityRank(level));
    item->setData(ModuleVerdictKindRole, static_cast<int>(kind));

    // 高危/可疑行加整行淡底色，其余行清除底色；颜色取当前主题判定色。
    const QColor rowTint = ks::ui::VerdictRowTint(level);
    for (int columnIndex = 0; columnIndex < m_moduleTable->columnCount(); ++columnIndex)
    {
        QTableWidgetItem* rowItem = m_moduleTable->item(rowIndex, columnIndex);
        if (rowItem != nullptr)
        {
            rowItem->setBackground(rowTint.isValid() ? QBrush(rowTint) : QBrush());
        }
    }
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
    const QTableWidgetItem* item = m_moduleTable->item(rowIndex, ModuleVerdictColumn);
    const ModuleVerdictKind kind = item != nullptr
        ? static_cast<ModuleVerdictKind>(item->data(ModuleVerdictKindRole).toInt())
        : ModuleVerdictKind::Pending;
    if (filterId == kFilterAttention)
    {
        return moduleVerdictNeedsAttention(kind);
    }
    if (filterId == kFilterInvalidSignature)
    {
        return kind == ModuleVerdictKind::InvalidSignature;
    }
    if (filterId == kFilterSuspiciousEvidence)
    {
        return kind == ModuleVerdictKind::SuspiciousEvidence;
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
    int total = 0;
    int attention = 0;
    int invalidSignature = 0;
    int suspiciousEvidence = 0;
    int pending = 0;

    for (int row = 0; row < m_moduleTable->rowCount(); ++row)
    {
        const QTableWidgetItem* item = m_moduleTable->item(row, ModuleVerdictColumn);
        const ModuleVerdictKind kind = item != nullptr
            ? static_cast<ModuleVerdictKind>(item->data(ModuleVerdictKindRole).toInt())
            : ModuleVerdictKind::Pending;
        ++total;
        if (moduleVerdictNeedsAttention(kind)) ++attention;
        if (kind == ModuleVerdictKind::InvalidSignature) ++invalidSignature;
        if (kind == ModuleVerdictKind::SuspiciousEvidence) ++suspiciousEvidence;
        if (kind == ModuleVerdictKind::Pending) ++pending;

    }
    m_moduleVerdictFilterBar->setCounts({
        {kFilterAll, total},
        {kFilterAttention, attention},
        {kFilterInvalidSignature, invalidSignature},
        {kFilterSuspiciousEvidence, suspiciousEvidence}
    });
    if (total == 0)
    {
        m_moduleSummaryLine->setIdleText(ks::i18n::sourceText(QStringLiteral("刷新模块证据后显示判定。")));
        return;
    }
    ks::ui::CollectionSummary summary;
    summary.total = total;
    summary.attention = attention;
    if (invalidSignature > 0) summary.breakdown << ks::i18n::sourceText(QStringLiteral("签名无效 %1")).arg(invalidSignature);
    if (suspiciousEvidence > 0) summary.breakdown << ks::i18n::sourceText(QStringLiteral("证据可疑 %1")).arg(suspiciousEvidence);
    summary.shown = m_visibleModuleCount;
    summary.partial = pending > 0;
    if (summary.partial)
    {
        summary.partialReason = ks::i18n::sourceText(QStringLiteral("%1 个模块尚未检查")).arg(pending);
    }
    m_moduleSummaryLine->setSummary(summary);
}

void DriverDock::refreshModuleActionFooter()
{
    if (m_moduleActionFooter == nullptr || m_moduleTable == nullptr)
    {
        return;
    }
    QString targetText;
    // guidanceLevel/why/advice：选中行的判定与页内说明；可信或待检查的行不显示说明。
    ks::ui::VerdictLevel guidanceLevel = ks::ui::VerdictLevel::NotChecked;
    QString why;
    QString advice;
    const int rowIndex = m_moduleTable->currentRow();
    if (rowIndex >= 0 && !m_moduleTable->selectedItems().isEmpty())
    {
        if (const QTableWidgetItem* nameItem = m_moduleTable->item(rowIndex, ModuleNameColumn))
        {
            targetText = nameItem->text();
        }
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
                why = ks::i18n::sourceText(QStringLiteral("找不到驱动文件，签名没有检查：%1")).arg(imagePath);
                advice = ks::i18n::sourceText(QStringLiteral(
                    "驱动文件可能已被删除或路径被改写。文件不存在却仍在内存中运行的驱动值得进一步检查。"));
            }
        }
    }
    m_moduleActionFooter->setTargetText(targetText);
    m_moduleActionFooter->setGuidance(guidanceLevel, why, advice);
}

bool DriverDock::applyNavigationFilter(const QString& pageId, const QString& filterId)
{
    // 只有“内核模块”页有判定筛选；其他页只完成跳转。
    if (pageId != QStringLiteral("kernel_modules") || m_moduleVerdictFilterBar == nullptr)
    {
        return false;
    }
    return m_moduleVerdictFilterBar->setCurrentFilter(filterId);
}
