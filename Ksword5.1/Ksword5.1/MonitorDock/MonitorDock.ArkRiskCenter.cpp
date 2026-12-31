#include "../UI/CompleteExport.h"
#include "MonitorNavigationSchema.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/TableContextMenu.h"
#include "MonitorDock.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/InlineProgressStripHost.h" // 风险导出进度行登记在风险中心页名下。
#include "../UI/ResultFilterBar.h"
#include "../UI/VerdictPresentation.h"
#include "../Internationalization/LanguageManager.h"

#include "../ArkDriverClient/ArkDriverClient.h"
#include "ArkRiskDriverSweep.h" // “驱动完整性”来源：逐个已加载驱动查询，只保留可疑及以上的行。
#include "../ProcessDock/ProcessDetectionMethods.h"
#include "../UI/CodeEditorWidget.h"
#include "../UI/TableColumnAutoFit.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/KernelDisassemblyDialog.h"
#include "../UI/MainWindowNavigation.h"
#include "../ksword/process/process.h"
#include "../theme.h"

// F-09 / F-12：本文件是把这两条判据接进生产调用点的第一处。
// 判据本身留在 shared/evidence 里（Qt-free / Win32-free），这边只做值转换和提示文案，
// 不在 Qt 侧另造一套“像不像同一个进程”的土办法。
#include "../../../shared/evidence/LiveNavigation.h"
#include "../../../shared/evidence/ObjectIdentity.h"
// 判定表：驱动 / CPU 完整性行与回调行的等级与列表页、首页共用同一张表。
#include "../../../shared/evidence/ArkRiskVerdictRules.h"

#include <QAbstractItemView>
#include <QAbstractTableModel>
#include <QItemSelectionModel>
#include <QEvent>
#include <QTableView>
#include <QTimer>
#include <QAction>
#include <QApplication>
#include <QBrush>
#include <QByteArray>
#include <QCheckBox>
#include <QColor>
#include <QClipboard>
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QIcon>
#include <QIODevice>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QMetaMethod>
#include <QMetaObject>
#include <QModelIndex>
#include <QPointer>
#include <QPushButton>
#include <QRunnable>
#include <QSignalBlocker>
#include <QSplitter>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QThreadPool>
#include <QVariant>
#include <QVBoxLayout>
#include <QWidget>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

// evidence：分析层判据的短别名。生产侧只往里传值、只读它的枚举结论。
namespace evidence = Ksword::Evidence;

// ============================================================
// 协议镜像核对：shared/evidence/ArkRiskScore.h 为保持 Qt-free / Win32-free 不 include
// shared/driver，而是在 ArkRiskBits 里镜像计分要用的 KSWORD_ARK_* 值。
// 这里逐个对照协议宏；驱动协议一改，本文件就编译失败，两边不会悄悄分叉。
// ============================================================

// 内存证据风险位。
static_assert(evidence::ArkRiskBits::kMemoryRwx == KSWORD_ARK_MEMORY_EVIDENCE_RISK_RWX, "ArkRiskBits memory RWX drift");
static_assert(evidence::ArkRiskBits::kMemoryNonModuleExecutable == KSWORD_ARK_MEMORY_EVIDENCE_RISK_NONMODULE_EXECUTABLE, "ArkRiskBits memory non-module drift");
static_assert(evidence::ArkRiskBits::kMemoryModuleNonTextExecutable == KSWORD_ARK_MEMORY_EVIDENCE_RISK_MODULE_NON_TEXT_EXECUTABLE, "ArkRiskBits memory non-text drift");
static_assert(evidence::ArkRiskBits::kMemoryExecutablePool == KSWORD_ARK_MEMORY_EVIDENCE_RISK_EXECUTABLE_POOL, "ArkRiskBits memory pool drift");
static_assert(evidence::ArkRiskBits::kMemoryLargeExecutable == KSWORD_ARK_MEMORY_EVIDENCE_RISK_LARGE_EXECUTABLE, "ArkRiskBits memory large drift");
static_assert(evidence::ArkRiskBits::kMemoryOwnerMissing == KSWORD_ARK_MEMORY_EVIDENCE_RISK_OWNER_MISSING, "ArkRiskBits memory owner drift");
static_assert(evidence::ArkRiskBits::kMemoryRxPrivate == KSWORD_ARK_MEMORY_EVIDENCE_RISK_RX_PRIVATE, "ArkRiskBits memory RX private drift");
static_assert(evidence::ArkRiskBits::kMemoryImageLikeMemory == KSWORD_ARK_MEMORY_EVIDENCE_RISK_IMAGE_LIKE_MEMORY, "ArkRiskBits memory image-like drift");

// 交叉视图异常位。
static_assert(evidence::ArkRiskBits::kCrossViewCidOnly == KSWORD_ARK_CROSSVIEW_ANOMALY_CID_ONLY, "ArkRiskBits cross-view CID-only drift");
static_assert(evidence::ArkRiskBits::kCrossViewActiveOnly == KSWORD_ARK_CROSSVIEW_ANOMALY_ACTIVE_ONLY, "ArkRiskBits cross-view active-only drift");
static_assert(evidence::ArkRiskBits::kCrossViewMissingFromActiveList == KSWORD_ARK_CROSSVIEW_ANOMALY_MISSING_FROM_ACTIVE_LIST, "ArkRiskBits cross-view active-list drift");
static_assert(evidence::ArkRiskBits::kCrossViewMissingFromCidTable == KSWORD_ARK_CROSSVIEW_ANOMALY_MISSING_FROM_CID_TABLE, "ArkRiskBits cross-view CID-table drift");
static_assert(evidence::ArkRiskBits::kCrossViewThreadOrphan == KSWORD_ARK_CROSSVIEW_ANOMALY_THREAD_ORPHAN, "ArkRiskBits cross-view orphan drift");
static_assert(evidence::ArkRiskBits::kCrossViewThreadNotInProcessList == KSWORD_ARK_CROSSVIEW_ANOMALY_THREAD_NOT_IN_PROCESS_LIST, "ArkRiskBits cross-view thread-list drift");
static_assert(evidence::ArkRiskBits::kCrossViewStartAddressOutsideModule == KSWORD_ARK_CROSSVIEW_ANOMALY_START_ADDRESS_OUTSIDE_MODULE, "ArkRiskBits cross-view start-address drift");
static_assert(evidence::ArkRiskBits::kCrossViewDanglingObject == KSWORD_ARK_CROSSVIEW_ANOMALY_DANGLING_OBJECT, "ArkRiskBits cross-view dangling drift");
static_assert(evidence::ArkRiskBits::kCrossViewPidFieldMismatch == KSWORD_ARK_CROSSVIEW_ANOMALY_PID_FIELD_MISMATCH, "ArkRiskBits cross-view PID mismatch drift");

// 驱动 / CPU 完整性风险位。
static_assert(evidence::ArkRiskBits::kDriverOwnerMismatch == KSWORD_ARK_DRIVER_INTEGRITY_RISK_OWNER_MISMATCH, "ArkRiskBits driver owner drift");
static_assert(evidence::ArkRiskBits::kDriverOutsideDriverImage == KSWORD_ARK_DRIVER_INTEGRITY_RISK_OUTSIDE_DRIVER_IMAGE, "ArkRiskBits driver outside-image drift");
static_assert(evidence::ArkRiskBits::kDriverSectionMismatch == KSWORD_ARK_DRIVER_INTEGRITY_RISK_SECTION_MISMATCH, "ArkRiskBits driver section drift");
static_assert(evidence::ArkRiskBits::kDriverCrossDriverAttach == KSWORD_ARK_DRIVER_INTEGRITY_RISK_CROSS_DRIVER_ATTACH, "ArkRiskBits driver attach drift");
static_assert(evidence::ArkRiskBits::kDriverIdtNonCoreOwner == KSWORD_ARK_DRIVER_INTEGRITY_RISK_IDT_NON_CORE_OWNER, "ArkRiskBits driver IDT owner drift");
static_assert(evidence::ArkRiskBits::kDriverCpuWpDisabled == KSWORD_ARK_DRIVER_INTEGRITY_RISK_CPU_WP_DISABLED, "ArkRiskBits driver WP drift");
static_assert(evidence::ArkRiskBits::kDriverCpuNxeDisabled == KSWORD_ARK_DRIVER_INTEGRITY_RISK_CPU_NXE_DISABLED, "ArkRiskBits driver NXE drift");
static_assert(evidence::ArkRiskBits::kDriverCpuSmepDisabled == KSWORD_ARK_DRIVER_INTEGRITY_RISK_CPU_SMEP_DISABLED, "ArkRiskBits driver SMEP drift");
static_assert(evidence::ArkRiskBits::kDriverCpuSmapDisabled == KSWORD_ARK_DRIVER_INTEGRITY_RISK_CPU_SMAP_DISABLED, "ArkRiskBits driver SMAP drift");
static_assert(evidence::ArkRiskBits::kDriverDescriptorInvalid == KSWORD_ARK_DRIVER_INTEGRITY_RISK_DESCRIPTOR_INVALID, "ArkRiskBits driver descriptor drift");
static_assert(evidence::ArkRiskBits::kDriverIdtBaselineChanged == KSWORD_ARK_DRIVER_INTEGRITY_RISK_IDT_BASELINE_CHANGED, "ArkRiskBits driver IDT baseline drift");
static_assert(evidence::ArkRiskBits::kDriverIdtTableDiverged == KSWORD_ARK_DRIVER_INTEGRITY_RISK_IDT_TABLE_DIVERGED, "ArkRiskBits driver IDT diverged drift");
static_assert(evidence::ArkRiskBits::kDriverIdtTableRelocated == KSWORD_ARK_DRIVER_INTEGRITY_RISK_IDT_TABLE_RELOCATED, "ArkRiskBits driver IDT relocated drift");
static_assert(evidence::ArkRiskBits::kDriverTargetNonExec == KSWORD_ARK_DRIVER_INTEGRITY_RISK_TARGET_NON_EXEC, "ArkRiskBits driver non-exec drift");
static_assert(evidence::ArkRiskBits::kDriverHiddenHook == KSWORD_ARK_DRIVER_INTEGRITY_RISK_HIDDEN_HOOK, "ArkRiskBits driver hidden-hook drift");
static_assert(evidence::ArkRiskBits::kDriverObjTypeProcNonCore == KSWORD_ARK_DRIVER_INTEGRITY_RISK_OBJTYPE_PROC_NON_CORE, "ArkRiskBits driver object-type drift");
static_assert(evidence::ArkRiskBits::kDriverProcDetour == KSWORD_ARK_DRIVER_INTEGRITY_RISK_PROC_DETOUR, "ArkRiskBits driver detour drift");
static_assert(evidence::ArkRiskBits::kDriverLayoutUnverified == KSWORD_ARK_DRIVER_INTEGRITY_RISK_LAYOUT_UNVERIFIED, "ArkRiskBits driver layout drift");

// 内核钩子状态。
static_assert(evidence::ArkRiskBits::kHookStatusSuspicious == KSWORD_ARK_KERNEL_HOOK_STATUS_SUSPICIOUS, "ArkRiskBits hook suspicious drift");
static_assert(evidence::ArkRiskBits::kHookStatusInternalBranch == KSWORD_ARK_KERNEL_HOOK_STATUS_INTERNAL_BRANCH, "ArkRiskBits hook internal-branch drift");
static_assert(evidence::ArkRiskBits::kHookStatusReadFailed == KSWORD_ARK_KERNEL_HOOK_STATUS_READ_FAILED, "ArkRiskBits hook read-failed drift");
static_assert(evidence::ArkRiskBits::kHookStatusParseFailed == KSWORD_ARK_KERNEL_HOOK_STATUS_PARSE_FAILED, "ArkRiskBits hook parse-failed drift");
static_assert(evidence::ArkRiskBits::kHookStatusForceRequired == KSWORD_ARK_KERNEL_HOOK_STATUS_FORCE_REQUIRED, "ArkRiskBits hook force-required drift");

// 回调枚举状态、来源、字段与可信位。
static_assert(evidence::ArkRiskBits::kCallbackStatusQueryFailed == KSWORD_ARK_CALLBACK_ENUM_STATUS_QUERY_FAILED, "ArkRiskBits callback query-failed drift");
static_assert(evidence::ArkRiskBits::kCallbackSourcePrivateUnsupported == KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_UNSUPPORTED, "ArkRiskBits callback private-unsupported drift");
static_assert(evidence::ArkRiskBits::kCallbackSourcePrivatePatternScan == KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_PATTERN_SCAN, "ArkRiskBits callback pattern-scan drift");
static_assert(evidence::ArkRiskBits::kCallbackSourcePrivateNotifyArray == KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_NOTIFY_ARRAY, "ArkRiskBits callback notify-array drift");
static_assert(evidence::ArkRiskBits::kCallbackSourcePrivateRegistryList == KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_REGISTRY_LIST, "ArkRiskBits callback registry-list drift");
static_assert(evidence::ArkRiskBits::kCallbackSourcePrivateObjectTypeList == KSWORD_ARK_CALLBACK_ENUM_SOURCE_PRIVATE_OBJECT_TYPE_LIST, "ArkRiskBits callback object-type drift");
static_assert(evidence::ArkRiskBits::kCallbackFieldModule == KSWORD_ARK_CALLBACK_ENUM_FIELD_MODULE, "ArkRiskBits callback field-module drift");
static_assert(evidence::ArkRiskBits::kCallbackTrustPdbProfile == KSWORD_ARK_CALLBACK_TRUST_PDB_PROFILE, "ArkRiskBits callback PDB trust drift");
static_assert(evidence::ArkRiskBits::kCallbackTrustPublicApi == KSWORD_ARK_CALLBACK_TRUST_PUBLIC_API, "ArkRiskBits callback public-API trust drift");
static_assert(evidence::ArkRiskBits::kCallbackTrustRevalidated == KSWORD_ARK_CALLBACK_TRUST_REVALIDATED, "ArkRiskBits callback revalidated trust drift");

// 写入审计操作、状态与标志。
static_assert(evidence::ArkRiskBits::kMutationOperationCommit == KSWORD_ARK_MUTATION_OPERATION_COMMIT, "ArkRiskBits mutation commit drift");
static_assert(evidence::ArkRiskBits::kMutationOperationRollback == KSWORD_ARK_MUTATION_OPERATION_ROLLBACK, "ArkRiskBits mutation rollback drift");
static_assert(evidence::ArkRiskBits::kMutationStatusCommitted == KSWORD_ARK_MUTATION_STATUS_COMMITTED, "ArkRiskBits mutation committed drift");
static_assert(evidence::ArkRiskBits::kMutationStatusRejectedBeforeMismatch == KSWORD_ARK_MUTATION_STATUS_REJECTED_BEFORE_MISMATCH, "ArkRiskBits mutation before-mismatch drift");
static_assert(evidence::ArkRiskBits::kMutationStatusRejectedTargetChanged == KSWORD_ARK_MUTATION_STATUS_REJECTED_TARGET_CHANGED, "ArkRiskBits mutation target-changed drift");
static_assert(evidence::ArkRiskBits::kMutationStatusWriteFailed == KSWORD_ARK_MUTATION_STATUS_WRITE_FAILED, "ArkRiskBits mutation write-failed drift");
static_assert(evidence::ArkRiskBits::kMutationFlagDryRun == KSWORD_ARK_MUTATION_FLAG_DRY_RUN, "ArkRiskBits mutation dry-run drift");

// 来源名镜像：条目 sourceName 用 QStringLiteral 写死，与共享分组表逐字相同才能分到正确的组。
static_assert(evidence::kArkSourceMemoryEvidence == "Memory Evidence", "ArkRisk source name drift");
static_assert(evidence::kArkSourceProcessCrossView == "Process Cross-View", "ArkRisk source name drift");
static_assert(evidence::kArkSourceThreadCrossView == "Thread Cross-View", "ArkRisk source name drift");
static_assert(evidence::kArkSourceDriverIntegrity == "Driver Integrity", "ArkRisk source name drift");
static_assert(evidence::kArkSourceCpuIntegrity == "CPU Integrity", "ArkRisk source name drift");
static_assert(evidence::kArkSourceInlineHook == "Inline Hook", "ArkRisk source name drift");
static_assert(evidence::kArkSourceIatEatHook == "IAT/EAT Hook", "ArkRisk source name drift");
static_assert(evidence::kArkSourceCallback == "Callback", "ArkRisk source name drift");
static_assert(evidence::kArkSourceMutationAudit == "Mutation Audit", "ArkRisk source name drift");

namespace
{
    ks::ui::FieldNode nativeJsonNode(const QString& name, const QJsonValue& value)
    {
        ks::ui::FieldNode node;
        node.name = name;
        if (value.isObject()) {
            node.kind = ks::ui::FieldNode::Kind::Section;
            const auto object = value.toObject();
            for (auto it = object.constBegin(); it != object.constEnd(); ++it) node.children.append(nativeJsonNode(it.key(), it.value()));
        } else if (value.isArray()) {
            node.kind = ks::ui::FieldNode::Kind::Section;
            const auto array = value.toArray();
            for (qsizetype i = 0; i < array.size(); ++i) node.children.append(nativeJsonNode(QString::number(i), array[i]));
        } else if (value.isBool()) node.value = value.toBool() ? QStringLiteral("true") : QStringLiteral("false");
        else if (value.isDouble()) node.value = QString::number(value.toDouble(), 'g', 17);
        else if (value.isString()) node.value = value.toString();
        else node.value = QStringLiteral("null");
        return node;
    }

    // RiskColumn：风险表逻辑列。判定列在最前且始终显示，表头右键菜单只控制其后各列。
    enum class RiskColumn : int { Verdict = 0, Score, Source, Category, Title, Detail, Count };

    constexpr int kRiskEntryIndexRole = Qt::UserRole + 1;
    constexpr int kRiskProcessIdRole = Qt::UserRole + 2;
    // kRiskEvidenceIdRole：F-12 的证据 id 随表格行走。
    // 为什么不复用 kRiskEntryIndexRole 去查缓存：下标在快照被换掉之后仍然“有效”，
    // 会静默指向另一条记录；证据 id 查不到就是查不到，能把这种情况显式暴露出来。
    constexpr int kRiskEvidenceIdRole = Qt::UserRole + 3;

    // ERROR_ACCESS_DENIED / ERROR_INVALID_PARAMETER。
    // 这里不引 Windows.h：本文件只需要区分“读不到”和“不存在”两种失败，
    // 用两个常量比拖进整个 Win32 头更清楚。
    constexpr std::uint64_t kWin32ErrorAccessDenied = 5U;
    constexpr std::uint64_t kWin32ErrorInvalidParameter = 87U;

    int riskColumnIndex(const RiskColumn column)
    {
        // Input: risk-center logical column. Processing: cast to Qt table column. Return: integer index.
        return static_cast<int>(column);
    }

    QString hex64(const std::uint64_t value)
    {
        // Input: 64-bit address/hash/mask. Processing: render fixed-width uppercase hex. Return: display text.
        return QStringLiteral("0x%1").arg(static_cast<qulonglong>(value), 16, 16, QChar('0')).toUpper();
    }

    QString hex32(const std::uint32_t value)
    {
        // Input: 32-bit flags/status. Processing: render fixed-width uppercase hex. Return: display text.
        return QStringLiteral("0x%1").arg(value, 8, 16, QChar('0')).toUpper();
    }

    QString wideText(const std::wstring& value)
    {
        // Input: ArkDriverClient wide string. Processing: convert to QString. Return: empty or display text.
        return value.empty() ? QString() : QString::fromStdWString(value);
    }

    QString narrowText(const std::string& value)
    {
        // Input: ArkDriverClient narrow string. Processing: convert to QString. Return: empty or display text.
        return value.empty() ? QString() : QString::fromStdString(value);
    }

    QString friendlyIoMessage(const std::string& value)
    {
        // 输入：ArkDriverClient io.message 原始文本。
        // 处理：把 DeviceIoControl/unsupported/空消息转换为适合状态栏和风险明细的中文说明。
        // 返回：可直接拼入 ARK 风险中心摘要行的短文本。
        const QString rawText = narrowText(value).trimmed();
        if (rawText.isEmpty())
        {
            return QStringLiteral("无额外驱动消息");
        }
        if (rawText.contains(QStringLiteral("DeviceIoControl"), Qt::CaseInsensitive))
        {
            return QStringLiteral("驱动接口调用失败或当前驱动版本不支持该审计入口");
        }
        if (rawText.contains(QStringLiteral("unsupported"), Qt::CaseInsensitive) ||
            rawText.contains(QStringLiteral("not implemented"), Qt::CaseInsensitive))
        {
            return QStringLiteral("当前驱动版本尚未提供该审计入口");
        }
        return rawText;
    }

    QString scoreText(const double score)
    {
        // 输入：风险分数。处理：先按共享规则截断到 0..100，再保留一位小数。返回：可排序的显示文字。
        return QString::number(evidence::ClampArkRiskScore(score), 'f', 1);
    }

    // arkRiskSourceGroupOf：
    // - 作用：按来源名（固定英文原文）查共享来源分组；
    // - 调用方式：追加条目与来源状态时调用，可在工作线程运行；
    // - 入参 source：条目或状态的 sourceName；
    // - 返回：所属分组，未知来源归入 Other。
    evidence::ArkRiskSourceGroup arkRiskSourceGroupOf(const QString& source)
    {
        // sourceUtf8：来源名的 UTF-8 字节，生命周期覆盖下面的 string_view。
        const QByteArray sourceUtf8 = source.toUtf8();
        return evidence::ArkRiskSourceGroupForSource(
            std::string_view(sourceUtf8.constData(), static_cast<std::size_t>(sourceUtf8.size())));
    }

    // arkRiskSourceGroupPayloadId：
    // - 作用：写入导出 JSON 的来源分组 id；有筛选 id 的分组用筛选 id，其余写 other；
    // - 入参 group：来源分组；返回：稳定的英文 id。
    QString arkRiskSourceGroupPayloadId(const evidence::ArkRiskSourceGroup group)
    {
        // filterId：共享层给出的筛选 id；Other 返回空串。
        const char* filterId = evidence::ArkRiskSourceGroupFilterId(group);
        if (filterId == nullptr || *filterId == '\0')
        {
            return QStringLiteral("other");
        }
        return QString::fromLatin1(filterId);
    }

    // arkRiskVerdictSourceText：
    // - 作用：判定列与详情区使用的中文源串（未翻译），搜索字段也收录它；
    // - 调用方式：纯函数，可在工作线程调用；界面显示前再经 ks::i18n::sourceText 翻译；
    // - 入参 verdict：风险判定；返回：判定短文字源串。
    QString arkRiskVerdictSourceText(const evidence::ArkRiskVerdict verdict)
    {
        switch (verdict)
        {
        case evidence::ArkRiskVerdict::Danger:
            return QStringLiteral("高危");
        case evidence::ArkRiskVerdict::Suspicious:
            return QStringLiteral("可疑");
        case evidence::ArkRiskVerdict::Notice:
            return QStringLiteral("提示");
        case evidence::ArkRiskVerdict::LowRisk:
            return QStringLiteral("低风险");
        case evidence::ArkRiskVerdict::Unavailable:
            break;
        }
        // 状态行与超出范围的值都显示“无法检查”。
        return QStringLiteral("无法检查");
    }

    QString ioSummary(const ksword::ark::IoResult& io)
    {
        // Input: ArkDriverClient I/O result. Processing: compact transport/protocol diagnostics. Return: one line.
        return QStringLiteral("ok=%1 win32=%2 nt=%3 bytes=%4 说明=%5")
            .arg(io.ok ? QStringLiteral("true") : QStringLiteral("false"))
            .arg(io.win32Error)
            .arg(hex32(static_cast<std::uint32_t>(io.ntStatus)))
            .arg(io.bytesReturned)
            .arg(friendlyIoMessage(io.message));
    }

    QString arkRiskTableMenuStyle()
    {
        // 输入：无。
        // 处理：生成不透明 QMenu 样式，避免深色主题下右键菜单透明或文字不可读。
        // 返回：可直接 setStyleSheet 到表格右键菜单的样式文本。
        return QStringLiteral(
            "QMenu{background:%1;color:%2;border:1px solid %3;}"
            "QMenu::item{padding:5px 24px 5px 24px;background:transparent;}"
            "QMenu::item:selected{background:%4;color:%6;}"
            "QMenu::item:disabled{color:%5;}")
            .arg(KswordTheme::SurfaceHex())
            .arg(KswordTheme::TextPrimaryHex())
            .arg(KswordTheme::BorderHex())
            .arg(KswordTheme::AccentHex(KswordTheme::AccentRole::Blue))
            .arg(KswordTheme::TextSecondaryHex())
            .arg(KswordTheme::OnAccentDynamicHex());
    }

    void copyArkRiskTableCurrentRow(QTableView* table)
    {
        // 输入：风险中心表格。
        // 处理：读取当前显示行的所有列，按 TSV 写入剪贴板。
        // 返回：无返回值；无当前行或剪贴板不可用时静默返回。
        if (table == nullptr || QApplication::clipboard() == nullptr)
        {
            return;
        }

        const int rowIndex = table->currentIndex().row();
        if (rowIndex < 0 || rowIndex >= table->model()->rowCount())
        {
            return;
        }

        QStringList fields;
        fields.reserve(table->model()->columnCount());
        for (int columnIndex = 0; columnIndex < table->model()->columnCount(); ++columnIndex)
        {
            fields.push_back(table->model()->index(rowIndex, columnIndex).data().toString());
        }
        QApplication::clipboard()->setText(fields.join(QChar('\t')));
    }

    // ArkRiskJumpPlan：
    // - 作用：一行风险记录在右键菜单和双击里能去的下一步，在弹出菜单前一次算好；
    // - 调用方式：buildArkRiskJumpPlan 生成，菜单与双击处理只读不写；
    // - 字段为空或为 0 表示这一行没有对应的跳转目标。
    struct ArkRiskJumpPlan final
    {
        std::uint64_t codeAddress = 0U; // codeAddress：可反汇编的内核地址；0 表示这一行没有。
        QString addressLabel;           // addressLabel：反汇编窗口里说明地址来自哪条风险记录。
        QString moduleText;             // moduleText：所属模块名或路径，作为驱动页过滤词；空表示没有。
        QString sourceDockKey;          // sourceDockKey：来源页所在 Dock 的布局键；空表示没有来源页。
        QString sourcePageId;           // sourcePageId：来源页在页面目录里的 id。
        bool processRow = false;        // processRow：这一行是否指向某个进程，口径与“转到进程详细信息”一致。

        // hasAnyTarget：
        // - 作用：判断三个跳转目标里是否至少有一个；
        // - 返回：有任一目标时为 true，菜单据此决定要不要加分隔线。
        bool hasAnyTarget() const
        {
            return codeAddress != 0U || !moduleText.isEmpty() || !sourcePageId.isEmpty();
        }
    };

    // buildArkRiskJumpPlan：
    // - 作用：按风险表的显示行读出该行的来源、代码地址与所属模块，换算成跳转目标；
    // - 调用方式：右键菜单弹出前、双击时各调用一次；定义在 ArkRiskSnapshotModel 之后；
    // - 入参 table：风险中心结果表；入参 row：显示行号；
    // - 返回：跳转目标；行号无效时返回全空的计划。
    ArkRiskJumpPlan buildArkRiskJumpPlan(const QTableView* table, int row);

    // openArkRiskJumpDisassembly：
    // - 作用：在内核反汇编窗口里打开计划中的地址；
    // - 调用方式：右键“反汇编此处”和双击非进程行时调用；
    // - 入参 parent：反汇编窗口的父控件；入参 plan：已算好的跳转目标；
    // - 返回：无；计划里没有地址时直接返回。
    void openArkRiskJumpDisassembly(QWidget* parent, const ArkRiskJumpPlan& plan)
    {
        if (plan.codeAddress == 0U)
        {
            return;
        }
        ks::ui::KernelDisassemblyDialog::openKernelAddress(
            parent,
            plan.codeAddress,
            plan.addressLabel);
    }

    void installArkRiskTableCopyMenu(MonitorDock* dock, QTableView* table)
    {
        // 输入：风险中心所属 Dock 与结果表格。
        // 处理：安装“复制当前行”和“转到进程详细信息”的右键菜单；右键点击行时同步当前单元格。
        //       跳转本身交给 MonitorDock::navigateToProcessDetailFromArkRiskRow，因为
        //       F-09/F-12 的判据需要读 Dock 的快照缓存（证据 id 反查），菜单这层拿不到。
        //       之后按行追加“反汇编此处 / 在驱动页定位模块 / 转到来源页”，并安装双击跳转。
        // 返回：无返回值；不触发任何审计动作或系统修改。
        if (dock == nullptr || table == nullptr)
        {
            return;
        }

        table->setContextMenuPolicy(Qt::CustomContextMenu);
        QPointer<MonitorDock> guardDock(dock);
        QObject::connect(table, &QTableView::customContextMenuRequested, table, [guardDock, table](const QPoint& localPosition) {
            const QModelIndex clickedIndex = table->indexAt(localPosition);
            if (clickedIndex.isValid())
            {
                table->setCurrentIndex(clickedIndex);
            }

            QMenu menu(table);
            menu.setStyleSheet(arkRiskTableMenuStyle());
            QAction* copyRowAction = menu.addAction(QStringLiteral("复制当前行"));
            // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
            ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
            copyRowAction->setEnabled(table->currentIndex().row() >= 0);

            quint32 processId = 0U;
            // verdictItem：判定列单元格，行号、PID 与证据 id 角色都挂在这一列上。
            const QModelIndex verdictItem = table->model()->index(table->currentIndex().row(), riskColumnIndex(RiskColumn::Verdict));
            bool processIdOk = false;
            const qulonglong storedProcessId = verdictItem.isValid()
                ? verdictItem.data(kRiskProcessIdRole).toULongLong(&processIdOk)
                : 0ULL;
            if (processIdOk && storedProcessId > 0ULL &&
                storedProcessId <= static_cast<qulonglong>(std::numeric_limits<quint32>::max()))
            {
                processId = static_cast<quint32>(storedProcessId);
            }

            QAction* openProcessAction = menu.addAction(
                QIcon(QStringLiteral(":/Icon/process_details.svg")),
                QStringLiteral("转到进程详细信息"));
            // 只要这行指向某个 PID 就允许点击：身份够不够由判据说了算，
            // 说明也由判据给。菜单这层提前灰掉只会让用户不知道为什么不能跳。
            openProcessAction->setEnabled(processId != 0U);

            // jumpPlan：本行反汇编、定位模块、来源页三个目标，弹出菜单前一次算好，
            // 菜单打开期间快照被替换也不影响已显示的选项。
            const ArkRiskJumpPlan jumpPlan = buildArkRiskJumpPlan(table, table->currentIndex().row());
            // disassembleAction / locateModuleAction / openSourcePageAction：三个跳转动作，
            // 只在本行确有对应数据时才创建；保持空指针时不参与下面的比较。
            QAction* disassembleAction = nullptr;
            QAction* locateModuleAction = nullptr;
            QAction* openSourcePageAction = nullptr;
            if (jumpPlan.hasAnyTarget())
            {
                menu.addSeparator();
            }
            if (jumpPlan.codeAddress != 0U)
            {
                disassembleAction = menu.addAction(
                    QIcon(QStringLiteral(":/Icon/memwb_tab_disasm.svg")),
                    ks::i18n::sourceText(QStringLiteral("反汇编此处")));
            }
            if (!jumpPlan.moduleText.isEmpty())
            {
                locateModuleAction = menu.addAction(ks::i18n::sourceText(QStringLiteral("在驱动页定位模块")));
            }
            if (!jumpPlan.sourcePageId.isEmpty())
            {
                openSourcePageAction = menu.addAction(ks::i18n::sourceText(QStringLiteral("转到来源页")));
            }

            const int currentRow = table->currentIndex().row();
            const QAction* selectedAction = menu.exec(table->viewport()->mapToGlobal(localPosition));
            if (selectedAction == copyRowAction)
            {
                copyArkRiskTableCurrentRow(table);
            }
            else if (selectedAction == openProcessAction && guardDock != nullptr)
            {
                guardDock->navigateToProcessDetailFromArkRiskRow(currentRow);
            }
            // 取消菜单时 selectedAction 为空，必须先排除，否则会和未创建的跳转动作相等。
            else if (selectedAction == nullptr)
            {
                return;
            }
            else if (selectedAction == disassembleAction)
            {
                openArkRiskJumpDisassembly(table, jumpPlan);
            }
            else if (selectedAction == locateModuleAction)
            {
                ks::ui::RequestFocusDriverKernelModule(jumpPlan.moduleText);
            }
            else if (selectedAction == openSourcePageAction)
            {
                ks::ui::RequestFocusRegisteredPage(jumpPlan.sourceDockKey, jumpPlan.sourcePageId);
            }
        });

        // 双击：指向进程的行与“转到进程详细信息”走同一条判据；
        // 其它行有内核地址就反汇编，没有地址时在驱动页定位所属模块，两者都没有则不动作。
        QObject::connect(table, &QTableView::doubleClicked, table, [guardDock, table](const QModelIndex& index) {
            if (!index.isValid())
            {
                return;
            }

            // jumpPlan：双击这一行的跳转目标，processRow 与右键菜单读的是同一个 PID 字段。
            const ArkRiskJumpPlan jumpPlan = buildArkRiskJumpPlan(table, index.row());
            if (jumpPlan.processRow)
            {
                if (guardDock != nullptr)
                {
                    guardDock->navigateToProcessDetailFromArkRiskRow(index.row());
                }
                return;
            }

            // 非进程行：反汇编优先，其次定位模块。
            if (jumpPlan.codeAddress != 0U)
            {
                openArkRiskJumpDisassembly(table, jumpPlan);
            }
            else if (!jumpPlan.moduleText.isEmpty())
            {
                ks::ui::RequestFocusDriverKernelModule(jumpPlan.moduleText);
            }
        });
    }

    quint32 payloadProcessId(const QJsonObject& payload)
    {
        const QJsonValue processIdValue = payload.value(QStringLiteral("processId"));
        bool processIdOk = false;
        const qulonglong processId = processIdValue.toVariant().toULongLong(&processIdOk);
        return processIdOk && processId > 0ULL &&
            processId <= static_cast<qulonglong>(std::numeric_limits<quint32>::max())
            ? static_cast<quint32>(processId)
            : 0U;
    }

    QString arkRiskSessionBootId()
    {
        // 输入：无。
        // 处理：返回本次 KSword 运行的会话标识，用作 ProcessInstanceId::bootId 的保守替身。
        //       为什么可以这么用（F-03/F-09）：
        //         1) ObjectIdentity.h 要求两侧 bootId 非空且相等才可能判 Confirmed，这一位
        //            是用来挡“跨启动的同 PID”的；
        //         2) 风险中心快照只存在于内存，采集与点击必然发生在同一次进程运行内，而一
        //            次进程运行不可能跨越重启，所以“同一运行 ⇒ 同一启动周期”不是过度声称；
        //         3) 反向的偏差是安全的：两次运行即使同属一次系统启动也会拿到不同 token，
        //            结果只会退化成 Candidate 并拒绝跳转，不会放行错误目标。
        // 返回：进程内恒定的会话标识文本。
        static const QString sessionBootId = QStringLiteral("ksword-run-%1-%2")
            .arg(static_cast<qulonglong>(QCoreApplication::applicationPid()))
            .arg(static_cast<qulonglong>(QDateTime::currentMSecsSinceEpoch()));
        return sessionBootId;
    }

    bool parseWin32CodeFromDetail(const std::string& detailText, std::uint64_t& codeOut)
    {
        // 输入：ks::process::QueryProcessCreationTimeByPid 的诊断原文，形如 "OpenProcess failed(5)"。
        // 处理：取最后一对括号里的十进制数。解析失败绝不编一个 0 出来——那会把“错误码未知”
        //       伪装成“错误码是 0（成功）”。
        // 返回：解析成功为 true 且写 codeOut，否则 false 且不改 codeOut。
        const std::size_t openIndex = detailText.rfind('(');
        if (openIndex == std::string::npos)
        {
            return false;
        }
        const std::size_t closeIndex = detailText.find(')', openIndex + 1U);
        if (closeIndex == std::string::npos || closeIndex <= openIndex + 1U)
        {
            return false;
        }
        const std::string_view codeText =
            std::string_view(detailText).substr(openIndex + 1U, closeIndex - openIndex - 1U);
        return evidence::ParseU64(codeText, codeOut);
    }

    struct LiveProcessProbe final
    {
        // present：是否有正面证据表明该 PID 当前确实绑着一个进程对象。
        // 注意它不等于 createTimeKnown：权限不足读不到创建时间，恰恰说明对象存在。
        bool present = false;
        bool createTimeKnown = false;
        std::uint64_t createTime100ns = 0U;
        evidence::CollectionOutcome outcome;
    };

    LiveProcessProbe probeProcessCreateTime(const std::uint32_t processId)
    {
        // 输入：目标 PID。
        // 处理：读一次当前进程实例的创建时间，并把失败语义拆开（F-05）：
        //         * 成功                       -> present + createTimeKnown
        //         * ERROR_INVALID_PARAMETER(87) -> 这个 PID 上没有进程，present=false
        //         * ERROR_ACCESS_DENIED(5) 及其它 -> 对象在，但创建时间读不到，present=true
        //       为什么默认落在“读不到”而不是“已退出”：ResolveProcessNavigation 把
        //       !found 直接判成 RejectObjectExited；如果把权限失败也算作 !found，就会
        //       对一个还活着的进程宣称“已退出”，那是凭空捏造的结论。
        //       两条路径都会拒绝跳转，差别只在给用户的说明是否属实。
        // 返回：探测结果；原始错误码与原文一并保留在 outcome 里。
        LiveProcessProbe probe;
        if (processId == 0U)
        {
            probe.outcome = evidence::CollectionOutcome::notCollected();
            return probe;
        }

        std::uint64_t createTime100ns = 0U;
        std::string detailText;
        if (ks::process::QueryProcessCreationTimeByPid(processId, &createTime100ns, &detailText))
        {
            probe.present = true;
            probe.createTimeKnown = true;
            probe.createTime100ns = createTime100ns;
            probe.outcome = evidence::CollectionOutcome::success();
            return probe;
        }

        std::uint64_t win32Code = 0U;
        const bool codeKnown = parseWin32CodeFromDetail(detailText, win32Code);
        if (!codeKnown)
        {
            // 错误码解析不出来：状态记 Error，nativeCode 保持 unset（“未知”不是 0）。
            probe.present = true;
            probe.outcome.status = evidence::CollectionStatus::Error;
            probe.outcome.message = detailText;
            return probe;
        }

        probe.present = win32Code != kWin32ErrorInvalidParameter;
        probe.outcome = evidence::CollectionOutcome::failure(
            win32Code == kWin32ErrorAccessDenied
                ? evidence::CollectionStatus::AccessDenied
                : evidence::CollectionStatus::Error,
            std::string("WIN32"),
            win32Code,
            detailText);
        return probe;
    }

    evidence::ProcessInstanceId makeSavedProcessIdentity(const MonitorDock::ArkRiskCenterEntry& entry)
    {
        // 输入：一行风险记录。
        // 处理：把采集期固定下来的字段翻译成分析层的 ProcessInstanceId。只做值转换，
        //       不把 Qt 类型塞进 shared/evidence。
        //       pid / createTime 缺失时保持 OptionalU64 的 unset 状态：那会让 strength()
        //       落到 Weak/Unusable，crossSessionKey() 返回空串，导航随即被判 IdentityUnusable。
        //       这正是我们想要的——身份不足就不许跳。
        // 返回：采集期身份。
        evidence::ProcessInstanceId identity;
        identity.bootId = entry.identityBootId.toStdString();
        if (entry.processId != 0U)
        {
            identity.pid = evidence::OptionalU64::of(static_cast<std::uint64_t>(entry.processId));
        }
        if (entry.processCreateTimeKnown)
        {
            identity.createTime100ns = evidence::OptionalU64::of(entry.processCreateTime100ns);
        }
        identity.imageName = entry.payload.value(QStringLiteral("imageName")).toString().toStdString();
        return identity;
    }

    QJsonValue optionalU64Json(const evidence::OptionalU64& value, const evidence::U64Format format)
    {
        // 输入：可能未知的 64 位值与持久化格式。
        // 处理：未知写 JSON null，已知写十进制/十六进制字符串。
        //       F-08：全程走字符串，不经过 double；“未知”也绝不退化成 "0"。
        // 返回：可直接插入 payload 的 JSON 值。
        const std::string text = evidence::FormatOptionalU64(value, format);
        return text.empty() ? QJsonValue(QJsonValue::Null) : QJsonValue(QString::fromStdString(text));
    }

    QJsonObject collectionOutcomeJson(const evidence::CollectionOutcome& outcome)
    {
        // 输入：一次采集的结果。
        // 处理：把状态、原始错误码域、原始错误码和原文一起写进导出，
        //       让“权限不足 / 不存在 / 其它失败”在 JSON/CSV 里也保持可区分（F-05）。
        // 返回：payload 子对象。
        QJsonObject json;
        json.insert(QStringLiteral("status"),
            QString::fromLatin1(evidence::CollectionStatusName(outcome.status)));
        json.insert(QStringLiteral("nativeCodeDomain"),
            outcome.nativeCodeDomain.empty() ? QJsonValue(QJsonValue::Null)
                                             : QJsonValue(QString::fromStdString(outcome.nativeCodeDomain)));
        json.insert(QStringLiteral("nativeCode"),
            optionalU64Json(outcome.nativeCode, evidence::U64Format::Decimal));
        json.insert(QStringLiteral("message"),
            outcome.message.empty() ? QJsonValue(QJsonValue::Null)
                                    : QJsonValue(QString::fromStdString(outcome.message)));
        return json;
    }

    void attachArkRiskNavigationIdentity(
        std::vector<MonitorDock::ArkRiskCenterEntry>& entries,
        const QString& sessionBootId,
        const std::uint64_t refreshTicket)
    {
        // 输入：已排好序的风险行、本次运行的会话标识、本轮刷新票据。
        // 处理：F-12 给每行发一个证据 id；F-09 在**采集瞬间**就把该行指向的进程实例
        //       身份（PID + 创建时间）固定下来。
        //       为什么创建时间必须在这里读：等用户点击时再读，读到的是“此刻占着这个
        //       PID 的进程”，那就没有任何东西能证明它和风险行说的是同一个实例——PID
        //       复用会被完全漏掉。
        //       读不到时保持 processCreateTimeKnown=false，绝不写 0 顶替。
        // 返回：无返回值。本函数在工作线程运行，只写源文本与数值，不调用 LanguageManager。
        std::unordered_map<std::uint32_t, LiveProcessProbe> probeCache;
        for (std::size_t index = 0; index < entries.size(); ++index)
        {
            MonitorDock::ArkRiskCenterEntry& entry = entries[index];
            // 证据 id 带上票据：旧快照的行不会和新快照的行撞号，
            // 于是“菜单还开着但快照已换”能被查出来而不是静默指向别人。
            entry.evidenceId = QStringLiteral("ark-risk/%1/%2")
                .arg(static_cast<qulonglong>(refreshTicket))
                .arg(static_cast<qulonglong>(index));
            entry.payload.insert(QStringLiteral("evidenceId"), entry.evidenceId);

            entry.identityBootId = sessionBootId;
            entry.processId = static_cast<std::uint32_t>(payloadProcessId(entry.payload));
            if (entry.processId == 0U)
            {
                // 这行本来就不指向进程（驱动 / CPU / Hook 类）。
                // 保持 NotCollected：不是“采集失败”，也不是“没有身份问题”。
                entry.processIdentityOutcome = evidence::CollectionOutcome::notCollected();
                continue;
            }

            auto cached = probeCache.find(entry.processId);
            if (cached == probeCache.end())
            {
                cached = probeCache.emplace(entry.processId, probeProcessCreateTime(entry.processId)).first;
            }
            const LiveProcessProbe& probe = cached->second;
            entry.processCreateTimeKnown = probe.createTimeKnown;
            entry.processCreateTime100ns = probe.createTime100ns;
            entry.processIdentityOutcome = probe.outcome;

            evidence::OptionalU64 createTime;
            if (probe.createTimeKnown)
            {
                createTime = evidence::OptionalU64::of(probe.createTime100ns);
            }
            QJsonObject identityJson;
            identityJson.insert(QStringLiteral("bootId"), sessionBootId);
            identityJson.insert(QStringLiteral("pid"),
                QString::fromStdString(evidence::FormatU64(entry.processId, evidence::U64Format::Decimal)));
            identityJson.insert(QStringLiteral("createTime100ns"),
                optionalU64Json(createTime, evidence::U64Format::Decimal));
            identityJson.insert(QStringLiteral("createTimeCollection"), collectionOutcomeJson(probe.outcome));
            entry.payload.insert(QStringLiteral("processIdentity"), identityJson);
        }
    }

    bool processDetailRouteAvailable()
    {
        // 输入：无。
        // 处理：只读探测是否存在能接收带身份进程详情导航的顶层窗口。
        //       为什么不用 invokeMethod 试探：那会真的把导航发出去，无法先判断再决定；
        //       F-12 要求“目标缺失时准确解释”，就必须把“目标页不在”和“对象不在页面里”
        //       分成两个可区分的结论。
        // 返回：存在可接收该导航的窗口为 true。
        const QWidgetList topLevelWidgetList = QApplication::topLevelWidgets();
        for (const QWidget* topLevelWidget : topLevelWidgetList)
        {
            if (topLevelWidget == nullptr)
            {
                continue;
            }
            const QMetaObject* metaObject = topLevelWidget->metaObject();
            for (int methodIndex = 0; methodIndex < metaObject->methodCount(); ++methodIndex)
            {
                const QMetaMethod method = metaObject->method(methodIndex);
                // 按方法名 + 形参个数匹配，不拼签名字符串：moc 记录的是头文件里写的
                // 类型名（quint32/quint64），拼签名一旦和它对不上就会误判成“目标页不在”。
                if (method.parameterCount() == 2 &&
                    method.name() == QByteArrayLiteral("openProcessDetailByIdentity"))
                {
                    return true;
                }
            }
        }
        return false;
    }

    QString arkRiskNavigationRejectionText(
        const evidence::NavigationOutcome outcome,
        const evidence::LiveNavigationDecision liveDecision,
        const bool liveDecisionEvaluated,
        const bool noProcessBinding)
    {
        // 输入：F-12 的请求判定、F-09 的现场复核判定、后者是否真的跑过，
        //       以及这行是否压根不指向任何进程。
        // 处理：把两条判据的结论翻译成用户能读懂的一句话。只在 GUI 线程调用，
        //       所以这里可以走 LanguageManager。
        // 返回：拒绝原因文本。
        if (noProcessBinding)
        {
            // 判据同样是 IdentityUnusable，但原因是"没有对象"而不是"创建时间没取到"。
            // 复用后者的文案会让用户去查一个根本不存在的权限问题。
            return ks::i18n::contextText(
                QStringLiteral("monitor.ark_risk.nav.no_process"),
                QStringLiteral("该风险记录没有关联到任何进程实例，无法转到进程详情。"));
        }
        if (!liveDecisionEvaluated)
        {
            switch (outcome)
            {
            case evidence::NavigationOutcome::IdentityUnusable:
                return ks::i18n::contextText(
                    QStringLiteral("monitor.ark_risk.nav.identity_unusable"),
                    QStringLiteral(
                        "该风险记录在采集时没能取到进程创建时间，身份不足以确认是同一个进程实例。"
                        "为避免 PID 被复用后打开无关进程，本次跳转已取消。"));
            case evidence::NavigationOutcome::EvidenceIdMissing:
                return ks::i18n::contextText(
                    QStringLiteral("monitor.ark_risk.nav.evidence_id_missing"),
                    QStringLiteral("该行没有携带证据 id，跳转后无法回到原始证据，本次跳转已取消。"));
            case evidence::NavigationOutcome::EvidenceNotSaved:
                return ks::i18n::contextText(
                    QStringLiteral("monitor.ark_risk.nav.evidence_not_saved"),
                    QStringLiteral(
                        "这条证据已不在当前风险快照中（快照可能已被重新刷新）。请重新刷新风险后再试。"));
            case evidence::NavigationOutcome::TargetPageMissing:
                return ks::i18n::contextText(
                    QStringLiteral("monitor.ark_risk.nav.target_page_missing"),
                    QStringLiteral("找不到可接收进程详情导航的主窗口，目标页可能已关闭。"));
            case evidence::NavigationOutcome::ObjectNotPresent:
                return ks::i18n::contextText(
                    QStringLiteral("monitor.ark_risk.nav.object_not_present"),
                    QStringLiteral("该 PID 对应的进程当前已不存在，无法转到进程详情。"));
            case evidence::NavigationOutcome::Delivered:
                // Delivered 一定会进入现场复核，走不到这里；留着是为了穷尽枚举。
                break;
            }
            // 兜底只说"无法确认"，不替判据编一个更确定的结论。
            return ks::i18n::contextText(
                QStringLiteral("monitor.ark_risk.nav.identity_unverifiable"),
                QStringLiteral(
                    "现场无法确认该 PID 仍是采集时的那个进程实例（例如权限不足读不到创建时间）。"
                    "本次跳转已取消。"));
        }

        switch (liveDecision)
        {
        case evidence::LiveNavigationDecision::RejectObjectExited:
            return ks::i18n::contextText(
                QStringLiteral("monitor.ark_risk.nav.object_exited"),
                QStringLiteral("该风险记录对应的进程实例已退出，本次跳转已取消。"));
        case evidence::LiveNavigationDecision::RejectIdentityMismatch:
            return ks::i18n::contextText(
                QStringLiteral("monitor.ark_risk.nav.identity_mismatch"),
                QStringLiteral(
                    "该 PID 现在属于另一个进程实例（创建时间不一致，PID 已被复用）。"
                    "本次跳转已取消，不会把操作交给新进程。"));
        case evidence::LiveNavigationDecision::RejectIdentityUnverifiable:
            return ks::i18n::contextText(
                QStringLiteral("monitor.ark_risk.nav.identity_unverifiable"),
                QStringLiteral(
                    "现场无法确认该 PID 仍是采集时的那个进程实例（例如权限不足读不到创建时间）。"
                    "本次跳转已取消。"));
        case evidence::LiveNavigationDecision::Allow:
            // Allow 时调用方已经跳走，不会来要拒绝文案；同样只为穷尽枚举。
            break;
        }
        return ks::i18n::contextText(
            QStringLiteral("monitor.ark_risk.nav.identity_unverifiable"),
            QStringLiteral(
                "现场无法确认该 PID 仍是采集时的那个进程实例（例如权限不足读不到创建时间）。"
                "本次跳转已取消。"));
    }

    QJsonObject payloadBase(const QString& source, const QString& category, const QString& title, const QString& detail, const double score)
    {
        // 输入：风险来源、分类、标题、详情和分数。
        // 处理：构造导出和详情区复用的 JSON 根对象。
        // 返回：包含风险基础字段的 payload 对象。
        QJsonObject payload;
        payload.insert(QStringLiteral("source"), source);
        payload.insert(QStringLiteral("category"), category);
        payload.insert(QStringLiteral("title"), title);
        payload.insert(QStringLiteral("detail"), detail);
        payload.insert(QStringLiteral("riskScore"), evidence::ClampArkRiskScore(score));
        return payload;
    }

    // makeEntryWithVerdict：
    // - 作用：把一条风险记录的显示字段、证据 payload 与已算好的判定合成缓存行；
    // - 调用方式：驱动 / CPU 完整性与回调来源（判定来自共享判定表）直接调用，其它来源经 makeEntry 调用，
    //   在采集线程运行；
    // - 入参 source/category/title/detail：显示字段（中文源串或原始英文）；score：未截断分数（只用于排序与导出）；
    //   payload：结构化证据；verdict：行判定；noticeFlags：只产生“提示”的风险位；statusRow：是否为来源状态行；
    // - 返回：已填好来源分组与判定的风险条目；判定在采集线程定稿，首页与风险中心读同一个值。
    MonitorDock::ArkRiskCenterEntry makeEntryWithVerdict(
        const QString& source,
        const QString& category,
        const QString& title,
        const QString& detail,
        const double score,
        QJsonObject payload,
        const evidence::ArkRiskVerdict verdict,
        const std::uint32_t noticeFlags,
        const bool statusRow)
    {
        MonitorDock::ArkRiskCenterEntry entry;
        entry.sourceName = source;
        entry.category = category;
        entry.title = title;
        entry.detail = detail;
        entry.riskScore = evidence::ClampArkRiskScore(score);
        entry.riskScoreText = scoreText(entry.riskScore);

        // 判定与来源分组：判定由调用方给出（分数判定或共享判定表），这里只记录。
        entry.sourceGroup = arkRiskSourceGroupOf(source);
        entry.statusRow = statusRow;
        entry.noticeFlags = noticeFlags;
        entry.verdict = verdict;

        // payload：基础字段之外再写判定英文名与分组 id，导出 JSON 能按判定和分组筛选。
        payload.insert(QStringLiteral("source"), source);
        payload.insert(QStringLiteral("category"), category);
        payload.insert(QStringLiteral("title"), title);
        payload.insert(QStringLiteral("detail"), detail);
        payload.insert(QStringLiteral("riskScore"), entry.riskScore);
        payload.insert(QStringLiteral("verdict"), QString::fromLatin1(evidence::ArkRiskVerdictName(entry.verdict)));
        payload.insert(QStringLiteral("sourceGroup"), arkRiskSourceGroupPayloadId(entry.sourceGroup));
        entry.payload = std::move(payload);
        return entry;
    }

    // makeEntry：
    // - 作用：按分数判定的来源（内存、交叉视图、钩子、写入审计与来源状态行）合成缓存行；
    // - 调用方式：各来源追加条目与 addStatusEntry 调用，在采集线程运行；
    // - 入参：同 makeEntryWithVerdict，但没有 verdict——判定按“状态行 → 分数线 → 提示位”由共享层算出；
    // - 返回：已填好来源分组与判定的风险条目。
    MonitorDock::ArkRiskCenterEntry makeEntry(
        const QString& source,
        const QString& category,
        const QString& title,
        const QString& detail,
        const double score,
        QJsonObject payload,
        const std::uint32_t noticeFlags,
        const bool statusRow)
    {
        // verdict：提示位不加分，只决定低于 50 分的行显示“提示”还是“低风险”。
        const evidence::ArkRiskVerdict verdict =
            evidence::ClassifyArkRiskVerdict(evidence::ClampArkRiskScore(score), statusRow, noticeFlags);
        return makeEntryWithVerdict(source, category, title, detail, score, std::move(payload), verdict, noticeFlags, statusRow);
    }

    QString csvEscape(const QString& value)
    {
        // Input: CSV field. Processing: quote when needed and double embedded quotes. Return: CSV-safe text.
        QString escaped = value;
        escaped.replace(QChar('"'), QStringLiteral("\"\""));
        if (escaped.contains(QChar(',')) || escaped.contains(QChar('"')) || escaped.contains(QChar('\n')) || escaped.contains(QChar('\r')))
        {
            escaped = QStringLiteral("\"%1\"").arg(escaped);
        }
        return escaped;
    }

    struct ArkRiskExportSnapshot
    {
        std::shared_ptr<const std::vector<MonitorDock::ArkRiskCenterEntry>> entries;
        bool asCsv = false;
    };

    template<class Sink>
    bool formatArkRiskExport(const ArkRiskExportSnapshot& snapshot, Sink& sink)
    {
        if (!snapshot.entries) return false;
        if (!snapshot.asCsv)
        {
            QJsonArray rows;
            for (const auto& entry : *snapshot.entries) rows.append(entry.payload);
            return sink.writeUtf8(QJsonDocument(rows).toJson(QJsonDocument::Indented))
                && sink.rowsCompleted(static_cast<std::uint64_t>(snapshot.entries->size()));
        }
        if (!sink.writeUtf8(QByteArrayView("riskScore,source,category,title,detail,json\n"))) return false;
        for (const auto& entry : *snapshot.entries)
        {
            const QString jsonText = QString::fromUtf8(QJsonDocument(entry.payload).toJson(QJsonDocument::Compact));
            const QString line = QStringLiteral("%1,%2,%3,%4,%5,%6\n")
                .arg(csvEscape(entry.riskScoreText), csvEscape(entry.sourceName), csvEscape(entry.category),
                    csvEscape(entry.title), csvEscape(entry.detail), csvEscape(jsonText));
            if (!sink.writeUtf8(line.toUtf8()) || !sink.rowsCompleted()) return false;
        }
        return true;
    }

    bool matchesFilter(const MonitorDock::ArkRiskCenterEntry& entry, const QString& filter)
    {
        // Input: cache row and filter text. Processing: case-insensitive scan across display fields and JSON. Return: match flag.
        if (filter.isEmpty())
        {
            return true;
        }
        for (const QString& field : entry.searchFields)
        {
            if (field.contains(filter, Qt::CaseInsensitive))
            {
                return true;
            }
        }
        return false;
    }

    // arkRiskColumnText：
    // - 作用：返回某一逻辑列的显示源串（判定列为判定中文源串，其余为采集时写入的文字）；
    // - 调用方式：模型显示与投影排序共用；入参 entry：风险条目；column：逻辑列号；
    // - 返回：未翻译的列文字，越界列返回空串。
    QString arkRiskColumnText(const MonitorDock::ArkRiskCenterEntry& entry, const int column)
    {
        switch (static_cast<RiskColumn>(column))
        {
        case RiskColumn::Verdict: return arkRiskVerdictSourceText(entry.verdict);
        case RiskColumn::Score: return entry.riskScoreText;
        case RiskColumn::Source: return entry.sourceName;
        case RiskColumn::Category: return entry.category;
        case RiskColumn::Title: return entry.title;
        case RiskColumn::Detail: return entry.detail;
        case RiskColumn::Count: break;
        }
        return {};
    }

    // arkRiskRowFacts：把风险条目换成共享筛选规则需要的三项事实（分组、判定、是否状态行）。
    evidence::ArkRiskRowFacts arkRiskRowFacts(const MonitorDock::ArkRiskCenterEntry& entry)
    {
        evidence::ArkRiskRowFacts facts;
        facts.group = entry.sourceGroup;
        facts.verdict = entry.verdict;
        facts.statusRow = entry.statusRow;
        return facts;
    }

    // kArkRiskCountedFilterCount：筛选标签个数（全部、需关注与五个来源分组）。
    constexpr std::size_t kArkRiskCountedFilterCount = 7U;

    // arkRiskCountedFilterIds：
    // - 作用：按筛选标签顺序列出 7 个筛选 id，计数与标签共用同一份；
    // - 返回：固定顺序的 id 数组，分组 id 直接取共享层的筛选 id。
    std::array<std::string_view, kArkRiskCountedFilterCount> arkRiskCountedFilterIds()
    {
        return {
            evidence::kArkRiskFilterAll,
            evidence::kArkRiskFilterAttention,
            std::string_view(evidence::ArkRiskSourceGroupFilterId(evidence::ArkRiskSourceGroup::CrossView)),
            std::string_view(evidence::ArkRiskSourceGroupFilterId(evidence::ArkRiskSourceGroup::Hooks)),
            std::string_view(evidence::ArkRiskSourceGroupFilterId(evidence::ArkRiskSourceGroup::Callbacks)),
            std::string_view(evidence::ArkRiskSourceGroupFilterId(evidence::ArkRiskSourceGroup::DriverIntegrity)),
            std::string_view(evidence::ArkRiskSourceGroupFilterId(evidence::ArkRiskSourceGroup::Memory))
        };
    }

    struct ArkRiskProjection
    {
        // 模型只保留索引根，不持有本次准备所借用的旧快照。
        std::shared_ptr<const std::vector<std::size_t>> indexes;
        std::vector<int> rowsBySource;
        std::shared_ptr<const std::vector<MonitorDock::ArkRiskCenterEntry>> previousEntries;
        std::shared_ptr<const std::vector<std::size_t>> previousIndexes;
        bool sameMembers = false;
        // counts：7 个筛选 id 各自能筛出的行数，按共享筛选规则逐行判断，不受搜索词影响。
        QHash<QString, int> counts;
        // tally：整份快照非状态行的判定计数（高危 / 可疑 / 提示 / 低风险，另计无法检查），摘要行使用。
        evidence::ArkRiskTally tally;
    };

    // buildArkRiskProjection：
    // - 作用：在工作线程上按判定筛选与搜索词挑出显示行并排序，同时统计筛选标签计数；
    // - 入参 entriesRoot：已发布快照的条目；filter：搜索词；verdictFilterId：当前判定筛选 id；
    //   sortColumn/sortOrder：表头排序；previousEntries/previousIndexes：模型当前持有的根，用于保留选择；
    // - 返回：投影结果（显示行索引、源行到显示行的映射、计数与判定计数）。
    ArkRiskProjection buildArkRiskProjection(
        const std::shared_ptr<const std::vector<MonitorDock::ArkRiskCenterEntry>>& entriesRoot,
        const QString& filter, const std::string& verdictFilterId, const int sortColumn, const Qt::SortOrder sortOrder,
        std::shared_ptr<const std::vector<MonitorDock::ArkRiskCenterEntry>> previousEntries,
        std::shared_ptr<const std::vector<std::size_t>> previousIndexes)
    {
        const auto& entries = *entriesRoot;
        // countedIds / countedRows：7 个筛选 id 与各自的行数，计数忽略搜索词。
        const std::array<std::string_view, kArkRiskCountedFilterCount> countedIds = arkRiskCountedFilterIds();
        std::array<int, kArkRiskCountedFilterCount> countedRows{};
        evidence::ArkRiskTally tally;
        std::vector<std::size_t> indexes;
        indexes.reserve(entries.size());
        for (std::size_t i = 0; i < entries.size(); ++i)
        {
            // facts：本行的分组、判定与状态行标记，筛选与计数都只看它。
            const evidence::ArkRiskRowFacts facts = arkRiskRowFacts(entries[i]);
            for (std::size_t filterIndex = 0; filterIndex < countedIds.size(); ++filterIndex)
            {
                if (evidence::ArkRiskRowMatchesFilter(facts, countedIds[filterIndex]))
                {
                    ++countedRows[filterIndex];
                }
            }
            if (!facts.statusRow)
            {
                evidence::AccumulateArkRiskTally(tally, facts.verdict);
            }
            // 显示行：判定筛选与搜索词同时通过。
            if (evidence::ArkRiskRowMatchesFilter(facts, verdictFilterId) && matchesFilter(entries[i], filter))
            {
                indexes.push_back(i);
            }
        }
        // 排序：判定列先按判定等级（枚举数值即严重程度）再按分数比较；评分列按分数比较；其余列按文字比较。
        // 提示与无法检查不由分数决定，判定列只比分数会让低风险排到提示前面。
        const int columnCount = riskColumnIndex(RiskColumn::Count);
        // verdictColumn：当前排序列是判定列。
        const bool verdictColumn = sortColumn == riskColumnIndex(RiskColumn::Verdict);
        // scoreColumn：当前排序列是评分列。
        const bool scoreColumn = sortColumn == riskColumnIndex(RiskColumn::Score);
        if (sortColumn >= 0 && sortColumn < columnCount)
        {
            std::stable_sort(indexes.begin(), indexes.end(), [&entries, sortColumn, sortOrder, verdictColumn, scoreColumn](const auto left, const auto right) {
                // compareScores：两行分数的三态比较结果（-1 / 0 / 1）。
                const auto compareScores = [&entries, left, right]() {
                    if (entries[left].riskScore < entries[right].riskScore)
                    {
                        return -1;
                    }
                    return entries[left].riskScore > entries[right].riskScore ? 1 : 0;
                };
                // comparison：本次比较的三态结果，按升降序换算成严格弱序。
                int comparison = 0;
                if (verdictColumn)
                {
                    // leftLevel / rightLevel：两行判定等级的数值。
                    const int leftLevel = static_cast<int>(entries[left].verdict);
                    const int rightLevel = static_cast<int>(entries[right].verdict);
                    comparison = leftLevel != rightLevel ? (leftLevel < rightLevel ? -1 : 1) : compareScores();
                }
                else if (scoreColumn)
                {
                    comparison = compareScores();
                }
                else
                {
                    comparison = QString::localeAwareCompare(arkRiskColumnText(entries[left], sortColumn), arkRiskColumnText(entries[right], sortColumn));
                }
                return sortOrder == Qt::AscendingOrder ? comparison < 0 : comparison > 0;
            });
        }
        ArkRiskProjection projection;
        // 计数写成以筛选 id 为键的表，直接交给筛选标签。
        for (std::size_t filterIndex = 0; filterIndex < countedIds.size(); ++filterIndex)
        {
            projection.counts.insert(
                QString::fromLatin1(countedIds[filterIndex].data(), static_cast<qsizetype>(countedIds[filterIndex].size())),
                countedRows[filterIndex]);
        }
        projection.tally = tally;
        projection.previousEntries = std::move(previousEntries);
        projection.previousIndexes = std::move(previousIndexes);
        const bool sameRoot = projection.previousEntries == entriesRoot;
        if (sameRoot)
        {
            // 跨根发布既不会做同成员置换，也不会按旧源下标恢复新根选择。
            projection.rowsBySource.assign(entries.size(), -1);
            for (std::size_t row = 0; row < indexes.size(); ++row)
                projection.rowsBySource[indexes[row]] = static_cast<int>(row);
        }
        projection.sameMembers = sameRoot && projection.previousIndexes
            && projection.previousIndexes->size() == indexes.size();
        if (projection.sameMembers)
            for (const auto source : *projection.previousIndexes)
                if (source >= projection.rowsBySource.size() || projection.rowsBySource[source] < 0)
                {
                    projection.sameMembers = false;
                    break;
                }
        // 已发布索引根与临时旧快照保持独立，避免反复排序保留所有历史准备结果。
        projection.indexes = ks::ui::RetainCompleteExportSnapshot<std::vector<std::size_t>>(
            std::make_shared<const std::vector<std::size_t>>(std::move(indexes)));
        return projection;
    }

    class ArkRiskSnapshotModel final : public QAbstractTableModel
    {
    public:
        ArkRiskSnapshotModel(QObject* table, std::function<void()> request)
            : QAbstractTableModel(table), m_request(std::move(request)) { table->installEventFilter(this); }
        int rowCount(const QModelIndex& parent = {}) const override
        { return parent.isValid() || !m_indexes ? 0 : static_cast<int>(m_indexes->size()); }
        // columnCount：判定、评分、来源、分类、标题、详情共 6 列。
        int columnCount(const QModelIndex& parent = {}) const override
        { return parent.isValid() ? 0 : riskColumnIndex(RiskColumn::Count); }
        const MonitorDock::ArkRiskCenterEntry* entryAt(const int row) const
        {
            if (!m_entries || row < 0 || row >= rowCount()) return nullptr;
            const auto source = (*m_indexes)[static_cast<std::size_t>(row)];
            return source < m_entries->size() ? &(*m_entries)[source] : nullptr;
        }
        std::shared_ptr<const MonitorDock::ArkRiskCenterEntry> snapshotEntryAt(const int row) const
        {
            const auto* entry = entryAt(row);
            return entry ? std::shared_ptr<const MonitorDock::ArkRiskCenterEntry>(m_entries, entry)
                : std::shared_ptr<const MonitorDock::ArkRiskCenterEntry>{};
        }
        std::shared_ptr<const std::vector<MonitorDock::ArkRiskCenterEntry>> entriesSnapshot() const
        { return m_entries; }
        std::shared_ptr<const std::vector<std::size_t>> indexesSnapshot() const
        { return m_indexes; }
        std::size_t sourceIndexAt(const int row) const
        {
            return m_indexes && row >= 0 && row < rowCount()
                ? (*m_indexes)[static_cast<std::size_t>(row)] : std::numeric_limits<std::size_t>::max();
        }
        QVariant data(const QModelIndex& index, const int role) const override
        {
            const auto* entry = index.isValid() ? entryAt(index.row()) : nullptr;
            if (!entry || index.column() < 0 || index.column() >= riskColumnIndex(RiskColumn::Count)) return {};
            // level：本行的界面判定等级，判定列着色文字与整行淡底色都用它。
            const ks::ui::VerdictLevel level = MonitorDock::arkRiskVerdictLevel(entry->verdict);
            if (role == Qt::DisplayRole || role == Qt::ToolTipRole) return ks::i18n::sourceText(arkRiskColumnText(*entry, index.column()));
            if (role == Qt::TextAlignmentRole)
            {
                const bool rightAligned = index.column() == riskColumnIndex(RiskColumn::Score);
                return int(Qt::AlignVCenter | (rightAligned ? Qt::AlignRight : Qt::AlignLeft));
            }
            if (role == Qt::BackgroundRole)
            {
                // 整行淡底色只给高危/可疑；在 data() 里按当前主题取色，换主题后重绘即跟随。
                const QColor rowTint = ks::ui::VerdictRowTint(level);
                return rowTint.isValid() ? QVariant(QBrush(rowTint)) : QVariant();
            }
            if (index.column() == riskColumnIndex(RiskColumn::Score)
                && (role == Qt::UserRole || role == ks::ui::NumericSortRole))
            {
                return entry->riskScore;
            }
            if (index.column() == riskColumnIndex(RiskColumn::Verdict))
            {
                // 判定列：着色文字委托读等级；行号、PID 与证据 id 也挂在这一列。
                if (role == ks::ui::kVerdictLevelRole) return static_cast<int>(level);
                if (role == Qt::UserRole || role == ks::ui::NumericSortRole)
                {
                    // 排序键：判定等级优先（每级相差 1000，分数截断在 0..100），同级再按分数；
                    // 与投影里判定列的比较规则一致，共享表格工具按此排序不会把低风险排到提示前面。
                    return static_cast<double>(static_cast<int>(entry->verdict)) * 1000.0 + entry->riskScore;
                }
                if (role == kRiskEntryIndexRole) return QVariant::fromValue<qulonglong>((*m_indexes)[static_cast<std::size_t>(index.row())]);
                if (role == kRiskProcessIdRole) return QVariant::fromValue<qulonglong>(entry->processId);
                if (role == kRiskEvidenceIdRole) return entry->evidenceId;
            }
            return {};
        }
        QVariant headerData(int section, Qt::Orientation orientation, int role) const override
        {
            if (role != Qt::DisplayRole) return {};
            if (orientation == Qt::Vertical) return section + 1;
            // headers：与 RiskColumn 顺序一致的表头源串。
            static const QStringList headers{QStringLiteral("判定"), QStringLiteral("评分"), QStringLiteral("来源"),
                QStringLiteral("分类"), QStringLiteral("标题"), QStringLiteral("详情")};
            return section >= 0 && section < headers.size() ? QVariant(ks::i18n::sourceText(headers[section])) : QVariant();
        }
        void sort(int, Qt::SortOrder) override { m_request(); }
        bool replace(std::shared_ptr<const std::vector<MonitorDock::ArkRiskCenterEntry>> entries,
            const std::shared_ptr<const ArkRiskProjection>& projection)
        {
            // 结构通知必须成对完成，不能嵌套；同步观察者重入时，调用方复用既有合并准备路径。
            if (m_publishing || !projection || !projection->indexes) return false;
            m_publishing = true;
            const QPointer<ArkRiskSnapshotModel> alive(this);
            const bool permutation = projection->sameMembers
                && m_entries == projection->previousEntries && m_indexes == projection->previousIndexes;
            if (permutation) emit layoutAboutToBeChanged({}, QAbstractItemModel::VerticalSortHint);
            else beginResetModel();
            if (!alive) return false;
            // 选择模型会在上述信号中创建持久索引，必须等信号返回后再取列表。
            const auto before = permutation ? persistentIndexList() : QModelIndexList{};
            auto previousEntries = std::move(m_entries); auto previousIndexes = std::move(m_indexes);
            m_entries = std::move(entries); m_indexes = projection->indexes;
            if (permutation)
            {
                QModelIndexList after;
                after.reserve(before.size());
                for (const auto& index : before)
                {
                    int row = -1;
                    if (index.isValid() && index.row() >= 0
                        && static_cast<std::size_t>(index.row()) < previousIndexes->size())
                    {
                        const auto source = (*previousIndexes)[static_cast<std::size_t>(index.row())];
                        if (source < projection->rowsBySource.size()) row = projection->rowsBySource[source];
                    }
                    after.push_back(row >= 0 ? this->index(row, index.column()) : QModelIndex{});
                }
                changePersistentIndexList(before, after);
                emit layoutChanged({}, QAbstractItemModel::VerticalSortHint);
            }
            else endResetModel();
            if (!alive) return false;
            m_publishing = false;
            // Both publication roots already own retirement aliases. Releasing
            // these small handles cannot destroy the full archive on this thread.
            return true;
        }
    protected:
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (event->type() == QEvent::Show) QTimer::singleShot(0, this, m_request);
            return QAbstractTableModel::eventFilter(watched, event);
        }
    private:
        std::function<void()> m_request;
        std::shared_ptr<const std::vector<MonitorDock::ArkRiskCenterEntry>> m_entries;
        std::shared_ptr<const std::vector<std::size_t>> m_indexes;
        bool m_publishing = false;
    };

    // parseArkRiskHexField：
    // - 作用：从风险记录的结构化证据里读出一个十六进制地址字段；
    // - 调用方式：buildArkRiskJumpPlan 按来源挑字段时调用；
    // - 入参 payload：风险记录的 payload；入参 key：字段名，例如 targetAddress；
    // - 返回：解析出的地址；字段不存在或不是合法十六进制时返回 0。
    std::uint64_t parseArkRiskHexField(const QJsonObject& payload, const QString& key)
    {
        // hexText：hex64 生成的文本整串大写，前缀是 0X，这里大小写都接受。
        QString hexText = payload.value(key).toString().trimmed();
        if (hexText.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
        {
            hexText = hexText.mid(2);
        }

        // parseOk：十六进制解析是否成功；失败时按“没有地址”处理。
        bool parseOk = false;
        // value：解析出的 64 位地址值。
        const qulonglong value = hexText.toULongLong(&parseOk, 16);
        return parseOk ? static_cast<std::uint64_t>(value) : 0U;
    }

    // arkRiskModuleTextUsable：
    // - 作用：排除驱动用来占位的模块名，避免拿“NonModule”这类文字去驱动页过滤出空表；
    // - 调用方式：buildArkRiskJumpPlan 填写 moduleText 前调用；
    // - 入参 moduleText：payload 里的模块名或路径；
    // - 返回：可以作为驱动页过滤词时为 true。
    bool arkRiskModuleTextUsable(const QString& moduleText)
    {
        // trimmedText：去掉首尾空白后的模块文字。
        const QString trimmedText = moduleText.trimmed();
        if (trimmedText.isEmpty())
        {
            return false;
        }

        // 内存证据对非模块区域写 NonModule / BigPool，其它来源解析不到时可能留下这几种占位。
        for (const QString& placeholder : {
            QStringLiteral("NonModule"), QStringLiteral("BigPool"), QStringLiteral("-"),
            QStringLiteral("<unknown>"), QStringLiteral("unknown")})
        {
            if (trimmedText.compare(placeholder, Qt::CaseInsensitive) == 0)
            {
                return false;
            }
        }
        return true;
    }

    ArkRiskJumpPlan buildArkRiskJumpPlan(const QTableView* table, const int row)
    {
        // plan：返回给菜单和双击的跳转目标，默认全空。
        ArkRiskJumpPlan plan;
        if (table == nullptr)
        {
            return plan;
        }

        // model：风险表直接挂 ArkRiskSnapshotModel，没有代理，显示行号就是模型行号。
        const auto* model = static_cast<const ArkRiskSnapshotModel*>(table->model());
        // entry：显示行对应的风险记录，指向当前已发布快照里的条目。
        const MonitorDock::ArkRiskCenterEntry* entry = model != nullptr ? model->entryAt(row) : nullptr;
        if (entry == nullptr)
        {
            return plan;
        }
        plan.processRow = entry->processId != 0U;

        // source：采集时写入的来源名（未翻译的固定英文），按它决定读哪些字段、去哪个来源页。
        const QString& source = entry->sourceName;
        // addressKey / fallbackAddressKey / moduleKey：本来源存放代码地址与所属模块的 payload 字段名。
        QString addressKey;
        QString fallbackAddressKey;
        QString moduleKey;
        if (source == QStringLiteral("Memory Evidence"))
        {
            addressKey = QStringLiteral("virtualAddress");
            moduleKey = QStringLiteral("ownerName");
        }
        else if (source == QStringLiteral("Driver Integrity") || source == QStringLiteral("CPU Integrity"))
        {
            // objectAddress 是驱动对象本身，不是代码；反汇编取被指向的 targetAddress。
            addressKey = QStringLiteral("targetAddress");
            moduleKey = QStringLiteral("ownerModule");
            plan.sourceDockKey = QStringLiteral("driver");
            plan.sourcePageId = QStringLiteral("integrity");
        }
        else if (source == QStringLiteral("Inline Hook"))
        {
            // 反汇编被改写的函数入口，能直接看到跳转指令；函数地址缺失时退到跳转目标。
            addressKey = QStringLiteral("functionAddress");
            fallbackAddressKey = QStringLiteral("targetAddress");
            moduleKey = QStringLiteral("moduleName");
            plan.sourceDockKey = QStringLiteral("kernel");
            plan.sourcePageId = QStringLiteral("audit.inline");
        }
        else if (source == QStringLiteral("IAT/EAT Hook"))
        {
            // thunkAddress 是指针槽（数据），反汇编取它当前指向的代码。
            addressKey = QStringLiteral("currentTarget");
            moduleKey = QStringLiteral("moduleName");
            plan.sourceDockKey = QStringLiteral("kernel");
            plan.sourcePageId = QStringLiteral("audit.iat");
        }
        else if (source == QStringLiteral("Callback"))
        {
            addressKey = QStringLiteral("callbackAddress");
            moduleKey = QStringLiteral("modulePath");
            plan.sourceDockKey = QStringLiteral("kernel");
            plan.sourcePageId = QStringLiteral("audit.callbacks");
        }
        else if (source == QStringLiteral("Process Cross-View") || source == QStringLiteral("Thread Cross-View"))
        {
            // 交叉视图只带对象地址（EPROCESS / ETHREAD），不是代码，只提供来源页。
            plan.sourceDockKey = QStringLiteral("process");
            plan.sourcePageId = QStringLiteral("cross_view");
        }
        else if (source == QStringLiteral("Mutation Audit"))
        {
            // 写入审计没有对应的来源页，只提供被写入位置的反汇编。
            addressKey = QStringLiteral("targetAddress");
        }

        // address：按主字段、备用字段的顺序取第一个非零地址；只接受内核半区地址。
        std::uint64_t address = addressKey.isEmpty() ? 0U : parseArkRiskHexField(entry->payload, addressKey);
        if (address == 0U && !fallbackAddressKey.isEmpty())
        {
            address = parseArkRiskHexField(entry->payload, fallbackAddressKey);
        }
        if (address != 0U && ks::ui::IsKernelAddress(address))
        {
            plan.codeAddress = address;
            plan.addressLabel = QStringLiteral("%1 · %2").arg(source, entry->title);
        }

        // moduleText：占位文字不填，菜单里就不会出现“在驱动页定位模块”。
        if (!moduleKey.isEmpty())
        {
            // moduleText：payload 里记录的模块名或完整路径。
            const QString moduleText = entry->payload.value(moduleKey).toString().trimmed();
            if (arkRiskModuleTextUsable(moduleText))
            {
                plan.moduleText = moduleText;
            }
        }
        return plan;
    }

    void addStatusEntry(std::vector<MonitorDock::ArkRiskCenterEntry>& entries, QStringList& statusLines, const QString& source, const QString& category, const bool ok, const bool unsupported, const ksword::ark::IoResult& io)
    {
        // 输入：一路只读查询的状态。处理：追加状态原文；失败时再追加一条状态行（判定恒为“无法检查”）。
        // 返回：无。状态行不计入任何分组计数，只在“全部”筛选里显示。
        const QString summary = unsupported ? QStringLiteral("%1: 未集成/驱动过旧/能力缺失").arg(source) : QStringLiteral("%1: %2").arg(source, ioSummary(io));
        statusLines << summary;
        if (ok)
        {
            return;
        }
        // risk：状态行分数沿用原规则（不支持 0 分、查询失败 5 分），由共享层给出。
        const double risk = evidence::ArkStatusRowRiskScore(unsupported);
        QJsonObject payload = payloadBase(source, category, unsupported ? QStringLiteral("等待 R0 支持") : QStringLiteral("查询失败"), summary, risk);
        payload.insert(QStringLiteral("unsupported"), unsupported);
        payload.insert(QStringLiteral("win32Error"), static_cast<int>(io.win32Error));
        payload.insert(QStringLiteral("ntStatus"), hex32(static_cast<std::uint32_t>(io.ntStatus)));
        entries.push_back(makeEntry(source, category, unsupported ? QStringLiteral("未集成/驱动过旧") : QStringLiteral("查询失败"), summary, risk, payload, 0U, true));
    }

    // 计分说明：memoryScore / crossViewScore / driverScore / hookScore / callbackScore / mutationScore
    // 已逐字移到 shared/evidence/ArkRiskScore（首页与风险中心共用），本文件只调用共享函数。

    QString memoryRiskText(const std::uint32_t flags)
    {
        // 输入：内存证据风险位。处理：按已知位拼出短标签（含两个只产生“提示”的位）。返回：标题用短文字。
        QStringList parts;
        if (flags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_RWX) parts << QStringLiteral("RWX");
        if (flags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_NONMODULE_EXECUTABLE) parts << QStringLiteral("非模块执行");
        if (flags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_MODULE_NON_TEXT_EXECUTABLE) parts << QStringLiteral("模块非text执行");
        if (flags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_EXECUTABLE_POOL) parts << QStringLiteral("执行池");
        if (flags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_LARGE_EXECUTABLE) parts << QStringLiteral("大页执行");
        if (flags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_OWNER_MISSING) parts << QStringLiteral("Owner缺失");
        // 提示位：不加分，只让这类行显示为“提示”而不是笼统的“正常”。
        if (flags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_RX_PRIVATE) parts << QStringLiteral("私有可执行");
        if (flags & KSWORD_ARK_MEMORY_EVIDENCE_RISK_IMAGE_LIKE_MEMORY) parts << QStringLiteral("类映像内存");
        return parts.isEmpty() ? QStringLiteral("正常") : parts.join(QStringLiteral(" | "));
    }

    QString crossViewText(const std::uint32_t flags)
    {
        // Input: cross-view anomaly bits. Processing: map known DKOM indicators. Return: compact text.
        QStringList parts;
        if (flags & KSWORD_ARK_CROSSVIEW_ANOMALY_CID_ONLY) parts << QStringLiteral("CID-only");
        if (flags & KSWORD_ARK_CROSSVIEW_ANOMALY_ACTIVE_ONLY) parts << QStringLiteral("Active-only");
        if (flags & KSWORD_ARK_CROSSVIEW_ANOMALY_MISSING_FROM_ACTIVE_LIST) parts << QStringLiteral("缺ActiveList");
        if (flags & KSWORD_ARK_CROSSVIEW_ANOMALY_MISSING_FROM_CID_TABLE) parts << QStringLiteral("缺CID");
        if (flags & KSWORD_ARK_CROSSVIEW_ANOMALY_THREAD_ORPHAN) parts << QStringLiteral("孤儿线程");
        if (flags & KSWORD_ARK_CROSSVIEW_ANOMALY_THREAD_NOT_IN_PROCESS_LIST) parts << QStringLiteral("线程进程缺失");
        if (flags & KSWORD_ARK_CROSSVIEW_ANOMALY_START_ADDRESS_OUTSIDE_MODULE) parts << QStringLiteral("入口出模块");
        if (flags & KSWORD_ARK_CROSSVIEW_ANOMALY_DANGLING_OBJECT) parts << QStringLiteral("悬空对象");
        // 提示位：不加分，只让这类行显示为“提示”。
        if (flags & KSWORD_ARK_CROSSVIEW_ANOMALY_PID_FIELD_MISMATCH) parts << QStringLiteral("PID 字段不一致");
        return parts.isEmpty() ? QStringLiteral("正常") : parts.join(QStringLiteral(" | "));
    }

    // 驱动完整性的分数与判定：
    // - 分数由 evidence::ArkDriverIntegrityRiskScore 给出，只用于排序与导出；驱动侧
    //   driver_integrity.c::KswordARKDriverIntegrityScoreRisk 写进 row.riskScore 的是另一套权重，风险中心不读它；
    // - 行判定来自共享判定表 evidence::ClassifyArkDriverIntegrityRow（判定表下限与分数判定取更严重者），
    //   与驱动完整性页、首页同一规则。

    QString driverRiskText(const std::uint32_t flags)
    {
        // 输入：驱动 / CPU 完整性风险位。处理：已知位逐个换成短标签（与完整性页同一批源串），一个都不认识时写十六进制。
        // 返回：标题用短文字；在采集线程调用，只返回源串，显示时再翻译。
        QStringList parts;
        // 检查没做成的位：不可用、查询失败、截断。
        if ((flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_UNAVAILABLE) != 0U)
        {
            parts << QStringLiteral("不可用");
        }
        if ((flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_QUERY_FAILED) != 0U)
        {
            parts << QStringLiteral("查询失败");
        }
        if ((flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_TRUNCATED) != 0U)
        {
            parts << QStringLiteral("截断");
        }
        // 驱动对象、服务与设备链。
        if ((flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_SERVICE_MISSING) != 0U)
        {
            parts << QStringLiteral("服务缺失");
        }
        if ((flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_EMPTY_UNLOAD) != 0U)
        {
            parts << QStringLiteral("Unload为空");
        }
        if ((flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_DEVICE_LOOP) != 0U)
        {
            parts << QStringLiteral("Device环");
        }
        if ((flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_ATTACHED_LOOP) != 0U)
        {
            parts << QStringLiteral("Attached环");
        }
        if ((flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_NULL_POINTER) != 0U)
        {
            parts << QStringLiteral("空指针");
        }
        if (flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_OWNER_MISMATCH) parts << QStringLiteral("Owner不匹配");
        if (flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_OUTSIDE_DRIVER_IMAGE) parts << QStringLiteral("外跳");
        if (flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_IDT_NON_CORE_OWNER) parts << QStringLiteral("IDT外部Owner");
        if (flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_CPU_WP_DISABLED) parts << QStringLiteral("WP关闭");
        if (flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_CPU_NXE_DISABLED) parts << QStringLiteral("NXE关闭");
        if (flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_CPU_SMEP_DISABLED) parts << QStringLiteral("SMEP关闭");
        if (flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_CPU_SMAP_DISABLED) parts << QStringLiteral("SMAP关闭");
        if (flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_DESCRIPTOR_INVALID) parts << QStringLiteral("描述符异常");
        if (flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_SECTION_MISMATCH) parts << QStringLiteral("Section不匹配");
        if (flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_CROSS_DRIVER_ATTACH) parts << QStringLiteral("跨驱动挂接");
        if (flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_MODULE_UNRESOLVED) parts << QStringLiteral("模块未解析");
        if (flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_DYNDATA_UNAVAILABLE) parts << QStringLiteral("DynData缺失");
        if (flags & (KSWORD_ARK_DRIVER_INTEGRITY_RISK_IDT_BASELINE_CHANGED |
            KSWORD_ARK_DRIVER_INTEGRITY_RISK_IDT_TABLE_DIVERGED |
            KSWORD_ARK_DRIVER_INTEGRITY_RISK_IDT_TABLE_RELOCATED)) parts << QStringLiteral("IDT基线偏离");
        if (flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_TARGET_NON_EXEC) parts << QStringLiteral("目标非可执行节");
        if (flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_OBJTYPE_PROC_NON_CORE) parts << QStringLiteral("方法指针非核心归属");
        if (flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_PROC_DETOUR) parts << QStringLiteral("入口跳板");
        if (flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_HIDDEN_HOOK) parts << QStringLiteral("存在隐藏行为");
        if (flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_LAYOUT_UNVERIFIED) parts << QStringLiteral("布局未验证");
        return parts.isEmpty() ? hex32(flags) : parts.join(QStringLiteral(" | "));
    }

    QString hookStatusText(const std::uint32_t status)
    {
        // Input: kernel hook status. Processing: map known status codes. Return: display text.
        switch (status)
        {
        case KSWORD_ARK_KERNEL_HOOK_STATUS_CLEAN: return QStringLiteral("Clean");
        case KSWORD_ARK_KERNEL_HOOK_STATUS_SUSPICIOUS: return QStringLiteral("Suspicious");
        case KSWORD_ARK_KERNEL_HOOK_STATUS_INTERNAL_BRANCH: return QStringLiteral("InternalBranch");
        case KSWORD_ARK_KERNEL_HOOK_STATUS_READ_FAILED: return QStringLiteral("ReadFailed");
        case KSWORD_ARK_KERNEL_HOOK_STATUS_PARSE_FAILED: return QStringLiteral("ParseFailed");
        case KSWORD_ARK_KERNEL_HOOK_STATUS_FORCE_REQUIRED: return QStringLiteral("ForceRequired");
        default: return QStringLiteral("Status(%1)").arg(status);
        }
    }

    QString callbackClassText(const std::uint32_t callbackClass)
    {
        // Input: callback class id. Processing: map shared protocol constants. Return: display text.
        switch (callbackClass)
        {
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_REGISTRY: return QStringLiteral("Registry");
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_PROCESS: return QStringLiteral("Process");
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_THREAD: return QStringLiteral("Thread");
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_IMAGE: return QStringLiteral("Image");
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_OBJECT: return QStringLiteral("Object");
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_MINIFILTER: return QStringLiteral("Minifilter");
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_WFP_CALLOUT: return QStringLiteral("WFP");
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_ETW_PROVIDER: return QStringLiteral("ETW");
        default: return QStringLiteral("Callback(%1)").arg(callbackClass);
        }
    }

    // callbackScoreInput：把回调枚举行里参与计分的字段拷进共享计分输入（字段一一同名）。
    evidence::ArkCallbackScoreInput callbackScoreInput(const ksword::ark::CallbackEnumEntry& row)
    {
        evidence::ArkCallbackScoreInput input;
        input.status = row.status;
        input.source = row.source;
        input.moduleBase = row.moduleBase;
        input.callbackAddress = row.callbackAddress;
        input.fieldFlags = row.fieldFlags;
        input.trustFlags = row.trustFlags;
        return input;
    }

    QString mutationOperationText(const std::uint32_t operation)
    {
        // Input: mutation operation id. Processing: map known audit operation. Return: display text.
        switch (operation)
        {
        case KSWORD_ARK_MUTATION_OPERATION_PREPARE: return QStringLiteral("Prepare");
        case KSWORD_ARK_MUTATION_OPERATION_COMMIT: return QStringLiteral("Commit");
        case KSWORD_ARK_MUTATION_OPERATION_ROLLBACK: return QStringLiteral("Rollback");
        case KSWORD_ARK_MUTATION_OPERATION_QUERY_AUDIT: return QStringLiteral("QueryAudit");
        default: return QStringLiteral("Operation(%1)").arg(operation);
        }
    }

    QString mutationStatusText(const std::uint32_t status)
    {
        // Input: mutation status id. Processing: map common audit status. Return: display text.
        switch (status)
        {
        case KSWORD_ARK_MUTATION_STATUS_PREPARED: return QStringLiteral("Prepared");
        case KSWORD_ARK_MUTATION_STATUS_DRY_RUN: return QStringLiteral("DryRun");
        case KSWORD_ARK_MUTATION_STATUS_COMMITTED: return QStringLiteral("Committed");
        case KSWORD_ARK_MUTATION_STATUS_ROLLED_BACK: return QStringLiteral("RolledBack");
        case KSWORD_ARK_MUTATION_STATUS_REJECTED_SAFETY_POLICY: return QStringLiteral("RejectedSafetyPolicy");
        case KSWORD_ARK_MUTATION_STATUS_REJECTED_BEFORE_MISMATCH: return QStringLiteral("RejectedBeforeMismatch");
        case KSWORD_ARK_MUTATION_STATUS_REJECTED_TARGET_CHANGED: return QStringLiteral("RejectedTargetChanged");
        case KSWORD_ARK_MUTATION_STATUS_WRITE_FAILED: return QStringLiteral("WriteFailed");
        case KSWORD_ARK_MUTATION_STATUS_READ_FAILED: return QStringLiteral("ReadFailed");
        default: return QStringLiteral("Status(%1)").arg(status);
        }
    }

    // mutationScoreInput：把写入审计行里参与计分的字段拷进共享计分输入（字段一一同名）。
    evidence::ArkMutationScoreInput mutationScoreInput(const ksword::ark::MutationAuditEntry& row)
    {
        evidence::ArkMutationScoreInput input;
        input.operation = row.operation;
        input.status = row.status;
        input.flags = row.flags;
        input.riskFlags = row.riskFlags;
        return input;
    }

    void appendMemory(std::vector<MonitorDock::ArkRiskCenterEntry>& entries, const ksword::ark::KernelMemoryEvidenceResult& result)
    {
        // 输入：内存证据结果。处理：只追加风险位非零的行；提示位不加分，只把低于 50 分的行标成“提示”。返回：无。
        for (const auto& row : result.entries)
        {
            if (row.riskFlags == 0U) continue;
            const double risk = evidence::ArkMemoryRiskScore(row.riskFlags, row.confidence);
            // noticeFlags：私有可执行 / 类映像内存两个提示位。
            const std::uint32_t noticeFlags = evidence::ArkMemoryNoticeFlags(row.riskFlags);
            const QString title = QStringLiteral("%1 %2").arg(memoryRiskText(row.riskFlags), hex64(row.virtualAddress));
            const QString detail = QStringLiteral("owner=%1 size=%2 confidence=%3 %4")
                .arg(wideText(row.ownerName), hex64(row.regionSize)).arg(row.confidence).arg(wideText(row.detail));
            QJsonObject payload = payloadBase(QStringLiteral("Memory Evidence"), QStringLiteral("Memory"), title, detail, risk);
            payload.insert(QStringLiteral("virtualAddress"), hex64(row.virtualAddress));
            payload.insert(QStringLiteral("regionSize"), hex64(row.regionSize));
            payload.insert(QStringLiteral("riskFlags"), hex32(row.riskFlags));
            payload.insert(QStringLiteral("permissionFlags"), hex32(row.permissionFlags));
            payload.insert(QStringLiteral("ownerName"), wideText(row.ownerName));
            payload.insert(QStringLiteral("contentHash"), hex64(row.contentHash));
            entries.push_back(makeEntry(QStringLiteral("Memory Evidence"), QStringLiteral("Memory"), title, detail, risk, payload, noticeFlags, false));
        }
    }

    // appendProcessCrossView 作用：把进程交叉视图里可比较的异常行加入风险条目。
    // - 入参 comparableScope：只含本次进程交叉视图结果的检测范围，用于 ComparableAnomalies；
    // - “缺失”类异常位只有在两侧来源都真实查询成功时才成立（与进程页深度检测同一规则），
    //   采集不完整、来源能力缺失或行带降噪标记时去掉这些位，避免把采集缺口当成隐藏进程；
    // - 打分与标题用可比较位，payload 同时保留驱动给出的原始位 anomalyFlags。
    void appendProcessCrossView(
        std::vector<MonitorDock::ArkRiskCenterEntry>& entries,
        const ksword::ark::ProcessCrossViewResult& result,
        const ksword::detection::ScanResult& comparableScope)
    {
        for (const auto& row : result.entries)
        {
            const std::uint32_t comparableFlags = ksword::detection::ComparableAnomalies(comparableScope, row);
            if (comparableFlags == 0U)
            {
                continue;
            }
            const double risk = evidence::ArkCrossViewRiskScore(comparableFlags, row.confidence);
            // noticeFlags：可比较位里的 PID 字段不一致提示位，不加分。
            const std::uint32_t noticeFlags = evidence::ArkCrossViewNoticeFlags(comparableFlags);
            const QString title = QStringLiteral("PID %1 %2").arg(row.processId).arg(crossViewText(comparableFlags));
            const QString detail = QStringLiteral("image=%1 object=%2 source=%3 %4")
                .arg(narrowText(row.imageName), hex64(row.objectAddress), hex32(row.sourceMask), narrowText(row.detail));
            QJsonObject payload = payloadBase(QStringLiteral("Process Cross-View"), QStringLiteral("Process"), title, detail, risk);
            payload.insert(QStringLiteral("processId"), static_cast<int>(row.processId));
            payload.insert(QStringLiteral("imageName"), narrowText(row.imageName));
            payload.insert(QStringLiteral("objectAddress"), hex64(row.objectAddress));
            payload.insert(QStringLiteral("anomalyFlags"), hex32(row.anomalyFlags));
            payload.insert(QStringLiteral("comparableFlags"), hex32(comparableFlags));
            payload.insert(QStringLiteral("sourceMask"), hex32(row.sourceMask));
            entries.push_back(makeEntry(QStringLiteral("Process Cross-View"), QStringLiteral("Process"), title, detail, risk, payload, noticeFlags, false));
        }
    }

    // appendThreadCrossView 作用：把线程交叉视图里可比较的异常行加入风险条目（规则同 appendProcessCrossView）。
    void appendThreadCrossView(
        std::vector<MonitorDock::ArkRiskCenterEntry>& entries,
        const ksword::ark::ThreadCrossViewResult& result,
        const ksword::detection::ScanResult& comparableScope)
    {
        for (const auto& row : result.entries)
        {
            const std::uint32_t comparableFlags = ksword::detection::ComparableAnomalies(comparableScope, row);
            if (comparableFlags == 0U)
            {
                continue;
            }
            const double risk = evidence::ArkCrossViewRiskScore(comparableFlags, row.confidence);
            // noticeFlags：可比较位里的 PID 字段不一致提示位，不加分。
            const std::uint32_t noticeFlags = evidence::ArkCrossViewNoticeFlags(comparableFlags);
            const QString title = QStringLiteral("TID %1/PID %2 %3").arg(row.threadId).arg(row.processId).arg(crossViewText(comparableFlags));
            const QString detail = QStringLiteral("thread=%1 process=%2 start=%3 %4")
                .arg(hex64(row.objectAddress), hex64(row.processObjectAddress), hex64(row.startAddress), narrowText(row.detail));
            QJsonObject payload = payloadBase(QStringLiteral("Thread Cross-View"), QStringLiteral("Thread"), title, detail, risk);
            payload.insert(QStringLiteral("threadId"), static_cast<int>(row.threadId));
            payload.insert(QStringLiteral("processId"), static_cast<int>(row.processId));
            payload.insert(QStringLiteral("objectAddress"), hex64(row.objectAddress));
            payload.insert(QStringLiteral("anomalyFlags"), hex32(row.anomalyFlags));
            payload.insert(QStringLiteral("comparableFlags"), hex32(comparableFlags));
            payload.insert(QStringLiteral("sourceMask"), hex32(row.sourceMask));
            entries.push_back(makeEntry(QStringLiteral("Thread Cross-View"), QStringLiteral("Thread"), title, detail, risk, payload, noticeFlags, false));
        }
    }

    // appendDriverIntegrityEntry：
    // - 作用：把一行驱动 / CPU 完整性证据写成风险条目，判定由调用方用共享判定表算好传入；
    // - 调用方式：appendDriverIntegritySweep 与 appendCpuIntegrity 调用，在采集线程运行；
    // - 入参 entries：条目列表；source：来源名；row：证据行；verdict：行判定；
    //   moduleName：逐驱动采集时的驱动模块文件名（写进标题与 payload），CPU 行传空串；
    // - 返回：无。分数只用于排序与导出，不参与判定。
    void appendDriverIntegrityEntry(
        std::vector<MonitorDock::ArkRiskCenterEntry>& entries,
        const QString& source,
        const ksword::ark::DriverIntegrityEvidenceEntry& row,
        const evidence::ArkRiskVerdict verdict,
        const QString& moduleName)
    {
        // risk：与列表页同一套加法分数；riskLabel：标题里的风险位短文字。
        const double risk = evidence::ArkDriverIntegrityRiskScore(row.riskFlags, row.confidence);
        const QString riskLabel = driverRiskText(row.riskFlags);
        // title：逐驱动采集的行带上驱动模块名，一眼看出是哪个驱动；CPU 行没有驱动目标。
        QString title = QStringLiteral("%1 %2").arg(source, riskLabel);
        if (!moduleName.isEmpty())
        {
            title = QStringLiteral("%1 %2 %3").arg(source, moduleName, riskLabel);
        }
        const QString detail = QStringLiteral("owner=%1 object=%2 target=%3 cpu=G%4/%5/V%6 %7")
            .arg(wideText(row.ownerModule), hex64(row.objectAddress), hex64(row.targetAddress))
            .arg(row.processorGroup).arg(row.processorNumber).arg(row.vector).arg(wideText(row.detail));
        QJsonObject payload = payloadBase(source, QStringLiteral("Driver"), title, detail, risk);
        payload.insert(QStringLiteral("riskFlags"), hex32(row.riskFlags));
        payload.insert(QStringLiteral("objectAddress"), hex64(row.objectAddress));
        payload.insert(QStringLiteral("targetAddress"), hex64(row.targetAddress));
        payload.insert(QStringLiteral("ownerModule"), wideText(row.ownerModule));
        payload.insert(QStringLiteral("processorGroup"), static_cast<int>(row.processorGroup));
        payload.insert(QStringLiteral("processorNumber"), static_cast<int>(row.processorNumber));
        payload.insert(QStringLiteral("vector"), static_cast<int>(row.vector));
        // 判定依据：证据类决定 OWNER_MISMATCH / DESCRIPTOR_INVALID 的等级下限，置信度参与分数。
        payload.insert(QStringLiteral("evidenceClass"), static_cast<int>(row.evidenceClass));
        payload.insert(QStringLiteral("confidence"), static_cast<int>(row.confidence));
        if (!moduleName.isEmpty())
        {
            payload.insert(QStringLiteral("moduleName"), moduleName);
        }
        entries.push_back(makeEntryWithVerdict(source, QStringLiteral("Driver"), title, detail, risk, payload, verdict, 0U, false));
    }

    // appendDriverIntegritySweep：
    // - 作用：把逐驱动采集保留下来的行（判定已达可疑或高危）写成“驱动完整性”来源的条目；
    // - 调用方式：采集线程在逐驱动采集结束、来源状态记录之后调用；
    // - 入参 entries：条目列表；sweep：逐驱动采集结果；返回：无。
    void appendDriverIntegritySweep(
        std::vector<MonitorDock::ArkRiskCenterEntry>& entries,
        const ks::monitor::ArkRiskDriverSweepResult& sweep)
    {
        for (const ks::monitor::ArkRiskDriverSweepRow& sweepRow : sweep.rows)
        {
            appendDriverIntegrityEntry(entries, QStringLiteral("Driver Integrity"), sweepRow.evidence, sweepRow.verdict, sweepRow.moduleName);
        }
    }

    // appendCpuIntegrity：
    // - 作用：把 CPU / IDT / GDT 完整性结果里被标出（提示、可疑、高危）的行写成“CPU 完整性”来源的条目；
    // - 调用方式：采集线程在 CPU 来源查询成功后调用；这是 CPU / IDT 证据进入风险中心的唯一入口；
    // - 处理：判定来自共享判定表；低风险行与“检查没做成”的行不入列——后者多是同一协议顺带返回的
    //   模块视图行（目标为 0），与 CPU 无关，在驱动完整性页的“只查 CPU”结果里仍可查看；
    //   CPU 相关的行没查成时由 cpuIntegrityHasUnverifiableRows 把来源标为不完整；
    // - 入参 entries：条目列表；result：CPU 完整性查询结果；返回：无。
    void appendCpuIntegrity(std::vector<MonitorDock::ArkRiskCenterEntry>& entries, const ksword::ark::DriverIntegrityResult& result)
    {
        for (const auto& row : result.entries)
        {
            if (row.riskFlags == 0U)
            {
                continue;
            }
            // verdict：与描述符表页、完整性页同一张判定表（IDT 的描述符异常为可疑，GDT 为提示）。
            const evidence::ArkRiskVerdict verdict =
                evidence::ClassifyArkDriverIntegrityRow(row.riskFlags, row.confidence, row.evidenceClass);
            if (!evidence::ArkRiskVerdictIsFlagged(verdict))
            {
                continue;
            }
            appendDriverIntegrityEntry(entries, QStringLiteral("CPU Integrity"), row, verdict, QString());
        }
    }

    // cpuIntegrityHasUnverifiableRows：
    // - 作用：判断 CPU 完整性结果里是否有 CPU 相关的检查没做成（控制寄存器、描述符表、MSR、IDT、GDT 行上带
    //   不可用、查询失败、DynData 缺失、截断或布局未验证位，例如某个 IDT 项读取失败）；
    // - 调用方式：采集线程记录“CPU 完整性”来源后调用，返回 true 时把来源标为不完整，不把“没查成”当成“查过且干净”；
    // - 处理：同一协议顺带返回的模块视图行（目标为 0）与 CPU 无关，不计；
    // - 入参 result：CPU 完整性查询结果；返回：true 表示有 CPU 相关的检查没做成。
    bool cpuIntegrityHasUnverifiableRows(const ksword::ark::DriverIntegrityResult& result)
    {
        // unverifiableMask：表示“这一项检查没做成”的风险位，与判定表里定为“无法检查”的位相同。
        constexpr std::uint32_t unverifiableMask =
            evidence::ArkRiskBits::kDriverUnavailable
            | evidence::ArkRiskBits::kDriverQueryFailed
            | evidence::ArkRiskBits::kDriverDynDataUnavailable
            | evidence::ArkRiskBits::kDriverTruncated
            | evidence::ArkRiskBits::kDriverLayoutUnverified;
        for (const auto& row : result.entries)
        {
            // cpuClass：本行是否属于 CPU 相关的证据类。
            const bool cpuClass = row.evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_CPU_CONTROL
                || row.evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DESCRIPTOR_TABLE
                || row.evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_MSR_ENTRY
                || row.evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_IDT_HANDLER
                || row.evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_GDT_DESCRIPTOR;
            if (cpuClass && (row.riskFlags & unverifiableMask) != 0U)
            {
                return true;
            }
        }
        return false;
    }

    void appendInlineHooks(std::vector<MonitorDock::ArkRiskCenterEntry>& entries, const ksword::ark::KernelInlineHookScanResult& result)
    {
        // Input: inline hook scan result. Processing: append suspicious or patched rows. Return: no value.
        for (const auto& row : result.entries)
        {
            const bool hasPatch = row.hookType != KSWORD_ARK_INLINE_HOOK_TYPE_NONE;
            const double risk = evidence::ArkKernelHookRiskScore(row.status, hasPatch);
            if (risk <= 0.0) continue;
            const QString functionName = narrowText(row.functionName).trimmed();
            const QString title = QStringLiteral("%1 %2").arg(hookStatusText(row.status), functionName.isEmpty() ? hex64(row.functionAddress) : functionName);
            const QString detail = QStringLiteral("module=%1 targetModule=%2 function=%3 target=%4")
                .arg(wideText(row.moduleName), wideText(row.targetModuleName), hex64(row.functionAddress), hex64(row.targetAddress));
            QJsonObject payload = payloadBase(QStringLiteral("Inline Hook"), QStringLiteral("Hook"), title, detail, risk);
            payload.insert(QStringLiteral("status"), hookStatusText(row.status));
            payload.insert(QStringLiteral("hookType"), static_cast<int>(row.hookType));
            payload.insert(QStringLiteral("functionAddress"), hex64(row.functionAddress));
            payload.insert(QStringLiteral("targetAddress"), hex64(row.targetAddress));
            payload.insert(QStringLiteral("moduleName"), wideText(row.moduleName));
            entries.push_back(makeEntry(QStringLiteral("Inline Hook"), QStringLiteral("Hook"), title, detail, risk, payload, 0U, false));
        }
    }

    void appendIatEatHooks(std::vector<MonitorDock::ArkRiskCenterEntry>& entries, const ksword::ark::KernelIatEatHookScanResult& result)
    {
        // Input: IAT/EAT hook scan result. Processing: append suspicious or pointer-diff rows. Return: no value.
        for (const auto& row : result.entries)
        {
            const bool differs = row.currentTarget != 0U && row.expectedTarget != 0U && row.currentTarget != row.expectedTarget;
            const double risk = evidence::ArkKernelHookRiskScore(row.status, differs);
            if (risk <= 0.0) continue;
            const QString hookClass = row.hookClass == KSWORD_ARK_IAT_EAT_HOOK_CLASS_EAT ? QStringLiteral("EAT") : QStringLiteral("IAT");
            const QString title = QStringLiteral("%1 %2 %3").arg(hookClass, hookStatusText(row.status), narrowText(row.functionName));
            const QString detail = QStringLiteral("module=%1 import=%2 current=%3 expected=%4")
                .arg(wideText(row.moduleName), wideText(row.importModuleName), hex64(row.currentTarget), hex64(row.expectedTarget));
            QJsonObject payload = payloadBase(QStringLiteral("IAT/EAT Hook"), QStringLiteral("Hook"), title, detail, risk);
            payload.insert(QStringLiteral("hookClass"), hookClass);
            payload.insert(QStringLiteral("status"), hookStatusText(row.status));
            payload.insert(QStringLiteral("thunkAddress"), hex64(row.thunkAddress));
            payload.insert(QStringLiteral("currentTarget"), hex64(row.currentTarget));
            payload.insert(QStringLiteral("expectedTarget"), hex64(row.expectedTarget));
            payload.insert(QStringLiteral("moduleName"), wideText(row.moduleName));
            entries.push_back(makeEntry(QStringLiteral("IAT/EAT Hook"), QStringLiteral("Hook"), title, detail, risk, payload, 0U, false));
        }
    }

    // appendCallbacks：
    // - 作用：把回调枚举里需要列出的行写成“内核回调”来源的条目；
    // - 调用方式：采集线程在回调来源查询成功后调用；
    // - 处理：类别、判定、分数与是否入列全部来自共享回调判定（与回调列表页同一规则）：R0 标出的 SUSPICIOUS
    //   （所属模块与注册驱动不符）至少可疑，私有特征定位行为提示，查询失败 / 不支持 / 截断为无法检查；
    //   入列用 listInRiskCenter（判定达到提示或分数达到 20，未注册行从不入列），与内存、Hook 等来源一样在“全部”里能看到提示行；
    //   “需关注”只数可疑与高危。驱动完整性来源逐个驱动查询、提示行数量太大，才单独只记录可疑及以上；
    // - 入参 entries：条目列表；result：回调枚举结果；返回：无。分数只用于排序与导出。
    void appendCallbacks(std::vector<MonitorDock::ArkRiskCenterEntry>& entries, const ksword::ark::CallbackEnumResult& result)
    {
        for (const auto& row : result.entries)
        {
            // rowVerdict：共享回调判定（类别、判定、加法分数、是否入列）。
            const evidence::ArkCallbackRowVerdict rowVerdict = evidence::ClassifyArkCallbackRow(callbackScoreInput(row));
            if (!rowVerdict.listInRiskCenter)
            {
                continue;
            }
            const double risk = rowVerdict.score;
            const QString callbackClass = callbackClassText(row.callbackClass);
            const QString title = QStringLiteral("%1 %2").arg(callbackClass, hex64(row.callbackAddress));
            const QString detail = QStringLiteral("module=%1 name=%2 altitude=%3 source=%4 trust=%5")
                .arg(wideText(row.modulePath), wideText(row.name), wideText(row.altitude)).arg(row.source).arg(hex32(row.trustFlags));
            QJsonObject payload = payloadBase(QStringLiteral("Callback"), QStringLiteral("Callback"), title, detail, risk);
            payload.insert(QStringLiteral("callbackClass"), callbackClass);
            payload.insert(QStringLiteral("source"), static_cast<int>(row.source));
            payload.insert(QStringLiteral("fieldFlags"), hex32(row.fieldFlags));
            payload.insert(QStringLiteral("trustFlags"), hex32(row.trustFlags));
            payload.insert(QStringLiteral("callbackAddress"), hex64(row.callbackAddress));
            payload.insert(QStringLiteral("modulePath"), wideText(row.modulePath));
            payload.insert(QStringLiteral("name"), wideText(row.name));
            payload.insert(QStringLiteral("altitude"), wideText(row.altitude));
            // status：R0 给出的枚举状态（SUSPICIOUS 等），导出时能看出判定依据。
            payload.insert(QStringLiteral("status"), static_cast<int>(row.status));
            entries.push_back(makeEntryWithVerdict(
                QStringLiteral("Callback"), QStringLiteral("Callback"), title, detail, risk, payload, rowVerdict.verdict, 0U, false));
        }
    }

    void appendMutationAudit(std::vector<MonitorDock::ArkRiskCenterEntry>& entries, const ksword::ark::MutationAuditResult& result)
    {
        // Input: read-only mutation audit result. Processing: append audit rows without exposing write controls. Return: no value.
        for (const auto& row : result.entries)
        {
            const double risk = evidence::ArkMutationRiskScore(mutationScoreInput(row));
            if (risk <= 0.0) continue;
            const QString operation = mutationOperationText(row.operation);
            const QString status = mutationStatusText(row.status);
            const QString title = QStringLiteral("TX %1 %2 %3").arg(static_cast<qulonglong>(row.transactionId)).arg(operation, status);
            const QString detail = QStringLiteral("target=%1 bytes=%2 pid=%3 flags=%4 risk=%5")
                .arg(hex64(row.targetAddress)).arg(row.bytes).arg(row.processId).arg(hex32(row.flags), hex32(row.riskFlags));
            QJsonObject payload = payloadBase(QStringLiteral("Mutation Audit"), QStringLiteral("Mutation"), title, detail, risk);
            payload.insert(QStringLiteral("operation"), operation);
            payload.insert(QStringLiteral("status"), status);
            payload.insert(QStringLiteral("transactionId"), QString::number(static_cast<qulonglong>(row.transactionId)));
            payload.insert(QStringLiteral("sequence"), QString::number(static_cast<qulonglong>(row.sequence)));
            payload.insert(QStringLiteral("targetAddress"), hex64(row.targetAddress));
            payload.insert(QStringLiteral("bytes"), static_cast<int>(row.bytes));
            payload.insert(QStringLiteral("processId"), static_cast<int>(row.processId));
            payload.insert(QStringLiteral("flags"), hex32(row.flags));
            payload.insert(QStringLiteral("riskFlags"), hex32(row.riskFlags));
            entries.push_back(makeEntry(QStringLiteral("Mutation Audit"), QStringLiteral("Mutation"), title, detail, risk, payload, 0U, false));
        }
    }

    // ArkRiskCollectionAbandonGuard：
    // - 作用：采集登记为进行中之后、发布之前若抛出异常，析构时撤销进行中登记，
    //   风险中心不会一直停在“等首页结果”；
    // - 调用方式：collectArkRiskEntries 取得票据后立即构造，发布成功后调用 release；
    // - 撤销函数由调用方传入（MonitorDock 的私有静态函数只能在成员函数里取地址）。
    class ArkRiskCollectionAbandonGuard final
    {
    public:
        // AbandonFunction：撤销进行中登记的函数类型，入参为票据。
        using AbandonFunction = void (*)(std::uint64_t);

        // 构造函数：入参 ticket 为采集票据；abandon 为撤销函数。
        ArkRiskCollectionAbandonGuard(const std::uint64_t ticket, const AbandonFunction abandon)
            : m_ticket(ticket)
            , m_abandon(abandon)
        {
        }

        // 析构函数：尚未 release 时撤销进行中登记（撤销函数自身不抛异常）。
        ~ArkRiskCollectionAbandonGuard()
        {
            if (m_ticket != 0U && m_abandon != nullptr)
            {
                m_abandon(m_ticket);
            }
        }

        // 禁止复制：一张票据只能由一个守卫撤销一次。
        ArkRiskCollectionAbandonGuard(const ArkRiskCollectionAbandonGuard&) = delete;
        ArkRiskCollectionAbandonGuard& operator=(const ArkRiskCollectionAbandonGuard&) = delete;

        // release：发布成功后调用，析构时不再撤销。
        void release()
        {
            m_ticket = 0U;
        }

    private:
        std::uint64_t m_ticket = 0U;          // m_ticket：待撤销的票据；0 表示已发布。
        AbandonFunction m_abandon = nullptr;  // m_abandon：撤销进行中登记的函数。
    };
}

QString MonitorDock::arkRiskCollectionSessionBootId()
{
    // 直接复用页面原有的会话标识，保证首页与风险中心同一运行内身份一致。
    return arkRiskSessionBootId();
}

MonitorDock::ArkRiskCollection MonitorDock::collectArkRiskEntries(
    const QString& sessionBootId,
    const ArkRiskSnapshotOrigin origin,
    const std::function<bool()>& canceled,
    const ArkRiskProgressCallback& progress)
{
    // 输入：会话标识、发起方、可选取消回调、可选逐来源进度回调。
    // 处理：向共享快照仓登记一次采集（拿到进程内唯一票据），按原有顺序串行查询九路只读来源，
    //       逐路记录状态行与结构化状态，判定、排序后固定导航身份并准备搜索字段；
    //       计分规则来自 shared/evidence/ArkRiskScore，驱动 / CPU 完整性与回调的行判定来自
    //       shared/evidence/ArkRiskVerdictRules（与列表页同一张判定表），排序先按判定再按分数。
    //       “驱动完整性”逐个已加载驱动查询，CPU / IDT 只由“CPU 完整性”查一次。
    //       每路来源的条目写入后回调一次进度，回调不改变查询顺序与结果。
    //       最后把结果发布到快照仓；取消的结果同样发布，快照仓按分组沿用上一份里没查到的部分。
    // 返回：本次原始采集结果（不含沿用的分组）；取消时 canceled=true，已查询的来源照常保留。
    const std::uint64_t ticket = beginArkRiskCollection(origin);
    // abandonGuard：发布前出异常时撤销进行中登记，风险中心不会一直等一轮永远不来的结果。
    ArkRiskCollectionAbandonGuard abandonGuard(ticket, &MonitorDock::abandonArkRiskCollection);
    ArkRiskCollection collection;
    collection.collectionTicket = ticket;
    const ksword::ark::DriverClient client;
    // collectionEvent：本次采集的日志事件，一次采集只用这一个（逐驱动查询的耗时与计数写在它名下）。
    kLogEvent collectionEvent;

    // kArkRiskSourceCount：本函数串行查询的来源总数（与下面 do 块里的来源一一对应），作为进度分母。
    constexpr int kArkRiskSourceCount = 9;
    // reportSourceDone：最近一路来源（状态与条目）写完后报告进度；partial 只在回调期间有效。
    const auto reportSourceDone = [&progress, &collection]()
    {
        if (!progress)
        {
            return;
        }
        ArkRiskCollectionProgress value;
        value.doneSources = static_cast<int>(collection.sources.size());
        value.totalSources = kArkRiskSourceCount;
        value.sourceName = collection.sources.empty() ? QString() : collection.sources.back().sourceName;
        value.sourceGroup = collection.sources.empty()
            ? evidence::ArkRiskSourceGroup::Other
            : collection.sources.back().sourceGroup;
        value.partial = &collection;
        progress(value);
    };

    // recordSource：保留原有状态行与失败行，同时追加结构化来源状态（含来源分组）。
    const auto recordSource = [&collection](const QString& source, const QString& category,
        const bool ok, const bool unsupported, const ksword::ark::IoResult& io)
    {
        addStatusEntry(collection.entries, collection.statusLines, source, category, ok, unsupported, io);
        ArkRiskSourceStatus status;
        status.sourceName = source;
        status.category = category;
        status.ok = ok;
        status.unsupported = unsupported;
        status.deviceMissing = !ok && io.deviceOpenFailed;
        status.win32Error = io.win32Error;
        status.sourceGroup = arkRiskSourceGroupOf(source);
        collection.sources.push_back(status);
    };
    // markPartialCrossView：交叉视图查询成功但结果不完整时，把最近一条来源状态标为“不完整”。
    // 不完整时 ComparableAnomalies 会去掉无法比较的缺失位，可能一行都不剩；
    // 标记后首页与风险中心才不会把这种结果当成完整的干净扫描。
    const auto markPartialCrossView = [&collection](const std::uint32_t status, const std::uint32_t returnedCount,
        const std::uint32_t totalCount, const std::uint64_t missingCapabilityMask)
    {
        if (collection.sources.empty())
        {
            return;
        }
        const bool partial = status != KSWORD_ARK_CROSSVIEW_STATUS_OK
            || returnedCount != totalCount
            || missingCapabilityMask != 0;
        collection.sources.back().partial = partial;
    };
    // stopRequested：第一路来源之前与来源之间各检查一次取消，已进入的 IOCTL 照常返回。
    const auto stopRequested = [&canceled, &collection]()
    {
        if (canceled && canceled())
        {
            collection.canceled = true;
            return true;
        }
        return false;
    };

    const unsigned long memoryFlags =
        KSWORD_ARK_MEMORY_EVIDENCE_FLAG_INCLUDE_LOADED_MODULE_EXECUTABLE |
        KSWORD_ARK_MEMORY_EVIDENCE_FLAG_INCLUDE_BIGPOOL |
        KSWORD_ARK_MEMORY_EVIDENCE_FLAG_INCLUDE_TEXT_SECTION_SAMPLES |
        KSWORD_ARK_MEMORY_EVIDENCE_FLAG_INCLUDE_SUSPECTED_BIGPOOL;
    do
    {
        // 开始前就已取消（例如刚点刷新就点了取消）：一路都不查，直接发布取消结果。
        if (stopRequested()) break;

        const auto memory = client.queryKernelMemoryEvidence(memoryFlags);
        recordSource(QStringLiteral("Memory Evidence"), QStringLiteral("Memory"), memory.io.ok, memory.unsupported, memory.io);
        if (memory.io.ok) appendMemory(collection.entries, memory);
        reportSourceDone();
        if (stopRequested()) break;

        const auto process = client.queryProcessCrossView();
        recordSource(QStringLiteral("Process Cross-View"), QStringLiteral("Process"), process.io.ok, process.unsupported, process.io);
        if (process.io.ok)
        {
            markPartialCrossView(process.status, process.returnedCount, process.totalCount, process.missingCapabilityMask);
            // 可比较范围：只声明本次真正查询过的三路进程内核来源。
            ksword::detection::ScanResult processScope;
            processScope.selected = ksword::detection::ProcessKernelMethods;
            processScope.processCrossView = process;
            appendProcessCrossView(collection.entries, process, processScope);
        }
        reportSourceDone();
        if (stopRequested()) break;

        const auto thread = client.queryThreadCrossView();
        recordSource(QStringLiteral("Thread Cross-View"), QStringLiteral("Thread"), thread.io.ok, thread.unsupported, thread.io);
        if (thread.io.ok)
        {
            markPartialCrossView(thread.status, thread.returnedCount, thread.totalCount, thread.missingCapabilityMask);
            // 可比较范围：只声明本次真正查询过的三路线程内核来源。
            ksword::detection::ScanResult threadScope;
            threadScope.selected = ksword::detection::ThreadKernelMethods;
            threadScope.threadCrossView = thread;
            appendThreadCrossView(collection.entries, thread, threadScope);
        }
        reportSourceDone();
        if (stopRequested()) break;

        // 驱动完整性：逐个已加载驱动查询（只查驱动对象相关证据，不带 CPU / IDT），每行按共享判定表定级，
        // 只记录可疑及以上；逐驱动的失败折成一个来源状态。两次查询之间也检查取消。
        const ks::monitor::ArkRiskDriverSweepResult driverSweep =
            ks::monitor::RunArkRiskDriverIntegritySweep(client, [&canceled]() { return canceled && canceled(); });
        info << collectionEvent << ks::monitor::ArkRiskDriverSweepLogText(driverSweep) << eol;
        if (driverSweep.canceled)
        {
            // 查到一半被取消：不记录本来源，整组按合并规则沿用上一份快照（CPU 来源也还没查）。
            collection.canceled = true;
            break;
        }
        const ksword::ark::IoResult driverSweepIo = ks::monitor::ArkRiskDriverSweepStatusIo(driverSweep);
        // driverSweepUnsupported：一次都没成功且原因是驱动不支持完整性查询。
        const bool driverSweepUnsupported = driverSweep.unsupported && !driverSweep.anyQuerySucceeded();
        recordSource(QStringLiteral("Driver Integrity"), QStringLiteral("Driver"), driverSweepIo.ok, driverSweepUnsupported, driverSweepIo);
        if (driverSweepIo.ok)
        {
            collection.sources.back().partial = driverSweep.partial();
            appendDriverIntegritySweep(collection.entries, driverSweep);
        }
        reportSourceDone();
        if (stopRequested()) break;

        // CPU 完整性：CPU / IDT / GDT 证据只在这里查一次（驱动完整性来源不再顺带查），首页与风险中心不会重复计数。
        const auto cpu = client.queryKernelCpuIntegrity();
        recordSource(QStringLiteral("CPU Integrity"), QStringLiteral("Driver"), cpu.io.ok, cpu.unsupported, cpu.io);
        if (cpu.io.ok)
        {
            // 响应被截断，或 CPU 相关的某项检查没做成（例如某个 IDT 项读取失败）时覆盖不完整。
            collection.sources.back().partial = (cpu.flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_TRUNCATED) != 0U
                || cpuIntegrityHasUnverifiableRows(cpu);
            appendCpuIntegrity(collection.entries, cpu);
        }
        reportSourceDone();
        if (stopRequested()) break;

        const auto inlineHooks = client.scanInlineHooks();
        recordSource(QStringLiteral("Inline Hook"), QStringLiteral("Hook"), inlineHooks.io.ok, false, inlineHooks.io);
        if (inlineHooks.io.ok) appendInlineHooks(collection.entries, inlineHooks);
        reportSourceDone();
        if (stopRequested()) break;

        const auto iatEatHooks = client.enumerateIatEatHooks();
        recordSource(QStringLiteral("IAT/EAT Hook"), QStringLiteral("Hook"), iatEatHooks.io.ok, false, iatEatHooks.io);
        if (iatEatHooks.io.ok) appendIatEatHooks(collection.entries, iatEatHooks);
        reportSourceDone();
        if (stopRequested()) break;

        const auto callbacks = client.enumerateCallbacks();
        recordSource(QStringLiteral("Callback"), QStringLiteral("Callback"), callbacks.io.ok, false, callbacks.io);
        if (callbacks.io.ok) appendCallbacks(collection.entries, callbacks);
        reportSourceDone();
        if (stopRequested()) break;

        const auto mutation = client.queryMutationAudit();
        recordSource(QStringLiteral("Mutation Audit"), QStringLiteral("Mutation"), mutation.io.ok, mutation.unsupported, mutation.io);
        if (mutation.io.ok) appendMutationAudit(collection.entries, mutation);
        reportSourceDone();
    } while (false);

    // 排序：先按判定（高危在前），同一判定再按分数降序；判定表下限抬上来的低分高危行不会落到高分可疑行后面。
    // 与快照合并用同一条共享规则；稳定排序让判定与分数都相同的条目保持来源顺序。
    std::stable_sort(collection.entries.begin(), collection.entries.end(), [](const auto& left, const auto& right) {
        return evidence::ArkRiskRowRanksBefore(left.verdict, left.riskScore, right.verdict, right.riskScore);
    });

    // F-09/F-12：排序定稿后再发证据 id 并固定进程身份，让 id 与最终顺序一一对应。
    // 票据由快照仓分配、进程内唯一，首页与风险中心两边的证据 id 不会撞号。
    attachArkRiskNavigationIdentity(collection.entries, sessionBootId, ticket);
    // 搜索字段：判定源串、显示字段与完整 JSON（JSON 里已带 verdict 与 sourceGroup）。
    for (auto& entry : collection.entries)
        entry.searchFields = {arkRiskVerdictSourceText(entry.verdict), entry.sourceName, entry.category, entry.title,
            entry.detail, entry.riskScoreText, QString::fromUtf8(QJsonDocument(entry.payload).toJson(QJsonDocument::Compact))};

    // 发布：本次查到的来源统一记采集完成时刻，再交给快照仓（取消时由快照仓按分组合并）。
    const QDateTime sampledAtUtc = QDateTime::currentDateTimeUtc();
    for (ArkRiskSourceStatus& status : collection.sources)
    {
        status.sampledAtUtc = sampledAtUtc;
    }
    collection.publishSequence = publishArkRiskCollection(collection, origin, sampledAtUtc);
    abandonGuard.release();
    return collection;
}

void MonitorDock::initializeArkRiskCenterTab()
{
    // 输入：无，由 initializeUi 调用。
    // 处理：创建只读 ARK 风险中心页；所有驱动访问都在 ArkDriverClient 中完成。
    // 返回：无返回值，控件由 Qt 父子树释放。
    m_arkRiskCenterPage = new QWidget(m_sideTabWidget);
    QVBoxLayout* pageLayout = new QVBoxLayout(m_arkRiskCenterPage);
    pageLayout->setContentsMargins(6, 6, 6, 6);
    pageLayout->setSpacing(6);

    // 只读风险查询与导出属于同一工具面：第一行放刷新、搜索与导出，第二行放判定筛选标签。
    // 页面状态统一由页底采集摘要行显示，工具栏不再另放状态文字。
    QWidget* toolbar = new QWidget(m_arkRiskCenterPage);
    ks::ui::StylePrimaryToolbar(toolbar);
    QVBoxLayout* toolbarLayout = new QVBoxLayout(toolbar);
    toolbarLayout->setContentsMargins(8, 6, 8, 6);
    toolbarLayout->setSpacing(6);
    // actionRow：第一行（刷新、搜索、导出）；filterRow：第二行（判定筛选标签，由判定界面填充）。
    QHBoxLayout* actionRow = new QHBoxLayout();
    actionRow->setContentsMargins(0, 0, 0, 0);
    QHBoxLayout* filterRow = new QHBoxLayout();
    filterRow->setContentsMargins(0, 0, 0, 0);
    toolbarLayout->addLayout(actionRow);
    toolbarLayout->addLayout(filterRow);

    m_arkRiskRefreshButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_refresh.svg")), QStringLiteral("刷新风险"), m_arkRiskCenterPage);
    // 逐页引导目标：刷新风险按钮
    m_arkRiskRefreshButton->setProperty("ks_tour_target", QStringLiteral("ks_ark_risk_refresh"));
    m_arkRiskRefreshButton->setToolTip(QStringLiteral("只读聚合 Memory / Process / Driver / Callback / Hook / Mutation 发现"));
    m_arkRiskFilterEdit = new QLineEdit(m_arkRiskCenterPage);
    ks::ui::StyleSearchField(m_arkRiskFilterEdit);
    m_arkRiskFilterEdit->setClearButtonEnabled(true);
    m_arkRiskFilterEdit->setPlaceholderText(QStringLiteral("过滤来源/分类/标题/详情/JSON"));
    m_arkRiskExportJsonButton = new QPushButton(QStringLiteral("导出 JSON"), m_arkRiskCenterPage);
    m_arkRiskExportCsvButton = new QPushButton(QStringLiteral("导出 CSV"), m_arkRiskCenterPage);
    for (QPushButton* button : {m_arkRiskRefreshButton, m_arkRiskExportJsonButton, m_arkRiskExportCsvButton})
    {
        ks::ui::ApplyFlatButtonTheme(button, ks::ui::FlatButtonTone::Neutral,
            ks::ui::FlatButtonAppearance::Solid);
    }

    actionRow->addWidget(m_arkRiskRefreshButton);
    actionRow->addWidget(m_arkRiskFilterEdit, 1);
    actionRow->addWidget(m_arkRiskExportJsonButton);
    actionRow->addWidget(m_arkRiskExportCsvButton);
    ks::ui::NormalizeToolbarRow(actionRow);
    pageLayout->addWidget(toolbar);

    // 逐来源进度行：刷新时显示“第几路/共几路”，默认隐藏不占位。
    // 取消按钮只在运行时出现：点了以后正在进行的那一路照常返回，之后不再开始新的来源。
    m_arkRiskProgressStrip = new ks::ui::InlineProgressStrip(m_arkRiskCenterPage);
    m_arkRiskProgressStrip->setCancelHandler([this]() { cancelArkRiskRefresh(); });
    pageLayout->addWidget(m_arkRiskProgressStrip);

    QSplitter* splitter = new QSplitter(Qt::Vertical, m_arkRiskCenterPage);
    pageLayout->addWidget(splitter, 1);

    m_arkRiskTable = new ks::ui::TableActionTableView(splitter);
    // 逐页引导目标：风险列表
    m_arkRiskTable->setProperty("ks_tour_target", QStringLiteral("ks_ark_risk_table"));
    m_arkRiskDispatcher = std::make_shared<ks::ui::AsyncUiDispatcher>(this);
    m_arkRiskTable->setModel(new ArkRiskSnapshotModel(m_arkRiskTable, [this]() { rebuildArkRiskCenterTable(); }));
    // 判定列：着色文字（高危红、可疑橙），不画胶囊；整行淡底色由模型的 BackgroundRole 提供。
    m_arkRiskTable->setItemDelegateForColumn(riskColumnIndex(RiskColumn::Verdict), new ks::ui::VerdictBadgeDelegate(m_arkRiskTable));
    // 风险聚合自带 CSV/JSON 导出，紧凑模式避免再占一行对比入口。
    ks::ui::SetTableActionBarMode(m_arkRiskTable, ks::ui::TableActionBarMode::Compact);
    m_arkRiskTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_arkRiskTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_arkRiskTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_arkRiskTable->setAlternatingRowColors(true);
    m_arkRiskTable->setSortingEnabled(true);
    m_arkRiskTable->verticalHeader()->setVisible(false);
    m_arkRiskTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_arkRiskTable->horizontalHeader()->setSectionResizeMode(riskColumnIndex(RiskColumn::Detail), QHeaderView::Stretch);
    installArkRiskTableCopyMenu(this, m_arkRiskTable);
    splitter->addWidget(m_arkRiskTable);

    m_arkRiskDetailEdit = new ks::ui::StructuredFieldView(splitter);

    m_arkRiskDetailEdit->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("ARK 风险中心为只读聚合页。\n不提供任意写、修复、提交 mutation 或驱动卸载按钮；Mutation 仅展示 dry-run/audit/rollback 状态。")));
    splitter->addWidget(m_arkRiskDetailEdit);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);

    ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_arkRiskTable, m_arkRiskDetailEdit, m_arkRiskCenterPage);
    // 自适应详情：条件满足时风险详情显示在主窗口右侧面板（标题“详情 · ARK 风险中心”），否则仍在下方折叠。
    ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
        m_arkRiskDetailEdit,
        QStringLiteral("monitor.ark_risk"),
        QStringLiteral("ARK 风险中心"));

    // 判定筛选标签（工具栏第二行，默认“需关注”）、说明条与采集摘要行（结果区下方）、表头列菜单。
    initializeArkRiskVerdictUi(filterRow, pageLayout);

    connect(m_arkRiskRefreshButton, &QPushButton::clicked, this, [this]() { refreshArkRiskCenterAsync(); });
    connect(m_arkRiskFilterEdit, &QLineEdit::textChanged, this, [this]() { rebuildArkRiskCenterTable(); });
    connect(m_arkRiskTable->selectionModel(), &QItemSelectionModel::currentChanged, this, [this](const QModelIndex&, const QModelIndex&) { showArkRiskCenterDetailForCurrentRow(); });
    connect(m_arkRiskExportJsonButton, &QPushButton::clicked, this, [this]() { exportArkRiskCenterAsJson(); });
    connect(m_arkRiskExportCsvButton, &QPushButton::clicked, this, [this]() { exportArkRiskCenterAsCsv(); });

    // 共享快照监听：首页或本页任何一次采集开始、发布或撤销时，投递到界面线程接手最新快照。
    // 监听者只持有投递器与弱指针；本页析构先关投递器再注销，迟到的通知不会碰到已销毁的对象。
    const std::shared_ptr<ks::ui::AsyncUiDispatcher> snapshotDispatcher = m_arkRiskDispatcher;
    const QPointer<MonitorDock> snapshotGuard(this);
    m_arkRiskSnapshotListenerId = addArkRiskSnapshotListener([snapshotDispatcher, snapshotGuard]() {
        snapshotDispatcher->post([snapshotGuard]() {
            if (snapshotGuard != nullptr)
            {
                snapshotGuard->onArkRiskSnapshotPublished();
            }
        });
    });

    ks::monitor::AddMonitorNavigationTab(m_sideTabWidget, m_arkRiskCenterPage, QStringLiteral("ark-risk"));
}

void MonitorDock::refreshArkRiskCenterAsync()
{
    // 输入：刷新按钮或首次进入页面（完全没有数据时）触发。
    // 处理：后台通过 ArkDriverClient 只读查询多路证据并发布到共享快照仓；
    //       结果到达后本页按发布序号接手最新快照，再由投影重建表格。
    // 返回：无返回值。
    if (m_arkRiskRefreshInProgress)
    {
        return;
    }

    const QPointer<MonitorDock> guardThis(this);
    const auto dispatcher = m_arkRiskDispatcher;
    m_arkRiskRefreshInProgress = true;
    const std::uint64_t ticket = ++m_arkRiskRefreshTicket;
    // cancelFlag：本次刷新的取消标记，每次刷新新建一份；进度行取消按钮与析构都只置位它。
    m_arkRiskCancelFlag = std::make_shared<std::atomic_bool>(false);
    const std::shared_ptr<std::atomic_bool> cancelFlag = m_arkRiskCancelFlag;
    if (m_arkRiskRefreshButton != nullptr)
    {
        m_arkRiskRefreshButton->setEnabled(false);
    }
    if (!guardThis || guardThis->m_arkRiskRefreshTicket != ticket) return;

    // 本页自己开始刷新：不再等首页那一轮，摘要行改为“正在采集”。
    updateArkRiskWaitingState();
    refreshArkRiskSummary();
    if (!guardThis || guardThis->m_arkRiskRefreshTicket != ticket) return;

    // 逐来源进度行：九路来源串行查询，总数在第一路回报后修正；文字为中文源文，由控件统一翻译。
    if (m_arkRiskProgressStrip != nullptr)
    {
        m_arkRiskProgressStrip->start(QStringLiteral("正在查询风险来源"), 0);
    }

    // sessionBootId 在 GUI 线程先取一次：进程内恒定，工作线程直接用值，
    // 免得静态初始化和采集在不同线程上竞争。
    const QString sessionBootId = arkRiskSessionBootId();
    QRunnable* task = QRunnable::create([guardThis, dispatcher, ticket, sessionBootId, cancelFlag]() {
        // sourceProgress：每路来源查完投递一次计数；只带整数，界面线程按票据丢弃过期刷新。
        const MonitorDock::ArkRiskProgressCallback sourceProgress =
            [guardThis, dispatcher, ticket](const MonitorDock::ArkRiskCollectionProgress& value)
            {
                const int doneSources = value.doneSources;
                const int totalSources = value.totalSources;
                dispatcher->post([guardThis, ticket, doneSources, totalSources]()
                {
                    if (guardThis == nullptr || guardThis->m_arkRiskRefreshTicket != ticket)
                    {
                        return;
                    }
                    if (guardThis->m_arkRiskProgressStrip != nullptr)
                    {
                        guardThis->m_arkRiskProgressStrip->setProgress(doneSources, totalSources);
                    }
                });
            };

        // 采集、打分、排序、身份固定与发布统一由 collectArkRiskEntries 完成，首页深度体检共用同一实现。
        // 取消时正在进行的那一路照常返回，之后不再开始新的来源；取消的结果同样发布，
        // 快照仓按分组沿用上一份里没查到的部分，取消不会清掉已有的完整数据。
        // 返回的原始结果在这里直接丢弃（在本工作线程上释放），界面只接手快照仓里发布的那一份。
        static_cast<void>(MonitorDock::collectArkRiskEntries(
            sessionBootId,
            MonitorDock::ArkRiskSnapshotOrigin::RiskCenterRefresh,
            [cancelFlag]() { return cancelFlag->load(); },
            sourceProgress));

        // 复用既有投递器与析构同步；后台线程不再检查后借用可能已销毁的 QObject。
        dispatcher->post([guardThis, ticket]() {
            if (guardThis == nullptr || guardThis->m_arkRiskRefreshTicket != ticket)
            {
                return;
            }

            guardThis->m_arkRiskRefreshInProgress = false;
            // 结果已到：收起逐来源进度行，迟到的进度投递会被控件忽略。
            if (guardThis->m_arkRiskProgressStrip != nullptr)
            {
                guardThis->m_arkRiskProgressStrip->finish();
            }
            if (guardThis->m_arkRiskRefreshButton != nullptr)
            {
                guardThis->m_arkRiskRefreshButton->setEnabled(true);
            }
            // 接手快照仓里最新的一份（通常就是本次发布的；表格提交在右键菜单打开时由投影自行推迟）。
            guardThis->adoptLatestArkRiskSnapshotIfNewer();
            if (guardThis == nullptr)
            {
                return;
            }
            guardThis->updateArkRiskWaitingState();
            guardThis->refreshArkRiskSummary();
        });
    });
    task->setAutoDelete(true);
    QThreadPool::globalInstance()->start(task);
}

void MonitorDock::rebuildArkRiskCenterTable()
{
    if (!m_arkRiskTable || !m_arkRiskDispatcher) return;
    const auto ticket = ++m_arkRiskProjectionTicket;
    if (!m_arkRiskTable->isVisible()) return;
    if (!m_arkRiskProjectionDue)
    {
        if (!m_arkRiskProjectionScheduled)
        {
            m_arkRiskProjectionScheduled = true;
            QTimer::singleShot(120, this, [this]() {
                m_arkRiskProjectionScheduled = false;
                m_arkRiskProjectionDue = true;
                rebuildArkRiskCenterTable();
            });
        }
        return;
    }
    m_arkRiskProjectionDue = false;
    if (m_arkRiskProjectionRunning) return;
    m_arkRiskProjectionRunning = true;
    const auto entries = m_arkRiskCenterEntries;
    const QString filter = m_arkRiskFilterEdit ? m_arkRiskFilterEdit->text().trimmed() : QString();
    // verdictFilterId：当前判定筛选 id；筛选标签尚未创建时按老用户默认的“需关注”。
    const std::string verdictFilterId = m_arkRiskVerdictFilterBar != nullptr
        ? m_arkRiskVerdictFilterBar->currentFilter().toStdString()
        : std::string(evidence::kArkRiskFilterAttention);
    const int sortColumn = m_arkRiskTable->horizontalHeader()->sortIndicatorSection();
    const auto sortOrder = m_arkRiskTable->horizontalHeader()->sortIndicatorOrder();
    const auto dispatcher = m_arkRiskDispatcher;
    const auto model = static_cast<ArkRiskSnapshotModel*>(m_arkRiskTable->model());
    const auto previousEntries = model->entriesSnapshot();
    const auto previousIndexes = model->indexesSnapshot();
    QThreadPool::globalInstance()->start(QRunnable::create([this, entries, previousEntries, previousIndexes,
        filter, verdictFilterId, sortColumn, sortOrder, ticket, dispatcher]() {
        const auto projection = ks::ui::RetainCompleteExportSnapshot<ArkRiskProjection>(
            std::make_shared<const ArkRiskProjection>(
                buildArkRiskProjection(entries, filter, verdictFilterId, sortColumn, sortOrder, previousEntries, previousIndexes)));
        dispatcher->post([this, entries, projection, ticket]() {
            m_arkRiskProjectionRunning = false;
            if (ticket != m_arkRiskProjectionTicket) { rebuildArkRiskCenterTable(); return; }
            if (!m_arkRiskTable->isVisible()) return;
            auto commit = [this, entries, projection, ticket]() {
                if (ticket != m_arkRiskProjectionTicket || !m_arkRiskTable->isVisible()) return;
                const QPointer<MonitorDock> alive(this);
                ks::ui::DetailLayoutRegistry::prepareDataRebuild(m_arkRiskDetailEdit);
                if (!alive || ticket != m_arkRiskProjectionTicket) return;
                auto* model = static_cast<ArkRiskSnapshotModel*>(m_arkRiskTable->model());
                const QPointer<ArkRiskSnapshotModel> modelOwner(model);
                // 在后台准备和菜单等待结束后的提交时读取当前选择。
                const auto current = m_arkRiskTable->currentIndex();
                const auto selectedEntries = model->entriesSnapshot();
                const auto selectedSource = model->sourceIndexAt(current.row());
                const int selectedColumn = current.isValid() ? current.column() : riskColumnIndex(RiskColumn::Verdict);
                if (current.isValid() && selectedEntries == entries && projection->previousEntries != entries)
                {
                    // 同步重入若已发布目标根，复用原准备路径补齐当前根映射，保留最新选择。
                    rebuildArkRiskCenterTable();
                    return;
                }
                if (!model->replace(entries, projection))
                {
                    if (alive && modelOwner && ticket == m_arkRiskProjectionTicket) rebuildArkRiskCenterTable();
                    return;
                }
                if (!alive || !modelOwner || ticket != m_arkRiskProjectionTicket) return;
                // 计数与摘要：筛选标签计数、显示行数与判定计数都来自这一次投影，与表格内容同步更新。
                m_arkRiskVisibleRowCount = model->rowCount();
                m_arkRiskFilterCounts = projection->counts;
                m_arkRiskTally = projection->tally;
                if (m_arkRiskVerdictFilterBar != nullptr)
                {
                    m_arkRiskVerdictFilterBar->setCounts(projection->counts);
                }
                refreshArkRiskSummary();
                if (!alive || !modelOwner || ticket != m_arkRiskProjectionTicket) return;
                if (!m_arkRiskTable->currentIndex().isValid())
                {
                    // 成员变化使用重置；以 O(1) 恢复仍可见的选中源项，保留重置观察者的新选择。
                    int row = selectedEntries == entries && selectedSource < projection->rowsBySource.size()
                        ? projection->rowsBySource[selectedSource] : -1;
                    if (row < 0 && model->rowCount() > 0) row = 0;
                    if (row >= 0) m_arkRiskTable->setCurrentIndex(model->index(row, selectedColumn));
                }
                if (!alive || !modelOwner || ticket != m_arkRiskProjectionTicket) return;
                showArkRiskCenterDetailForCurrentRow();
            };
            if (!ks::ui::DeferTableUiCommitIfContextMenuOpen(this,
                QStringLiteral("monitor-ark-risk-filter-apply"), {m_arkRiskTable}, commit)) commit();
        });
    }));
}

void MonitorDock::showArkRiskCenterDetailForCurrentRow() const
{
    // 输入：无，读取当前表格选择。
    // 处理：通过缓存索引展开摘要和 JSON payload，并同步刷新原因/建议说明条。
    // 返回：无返回值。
    if (m_arkRiskDetailEdit == nullptr || m_arkRiskTable == nullptr)
    {
        return;
    }
    // 说明条与详情区读同一条当前行：被标出的行显示原因与建议，其余隐藏。
    refreshArkRiskGuidance();
    const ArkRiskCenterEntry* source = currentArkRiskEntry();
    if (source == nullptr)
    {
        m_arkRiskDetailEdit->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("请选择一条风险记录。")));
        return;
    }
    const auto& entry = *source;
    ks::ui::FieldDocument detail;
    detail.section(QStringLiteral("ARK 风险详情"));
    // 判定放在第一项，与判定列的文字一致。
    detail.field(QStringLiteral("判定"), ks::i18n::sourceText(arkRiskVerdictSourceText(entry.verdict)));
    detail.field(QStringLiteral("riskScore"), entry.riskScoreText);
    detail.field(QStringLiteral("source"), entry.sourceName);
    detail.field(QStringLiteral("category"), entry.category);
    detail.field(QStringLiteral("title"), entry.title);
    detail.field(QStringLiteral("detail"), entry.detail);
    detail.nodes.append(nativeJsonNode(QStringLiteral("Evidence"), entry.payload));
    m_arkRiskDetailEdit->setDocument(detail);
}

const MonitorDock::ArkRiskCenterEntry* MonitorDock::currentArkRiskEntry() const
{
    // 输入：无，读取结果表当前行。
    // 处理：风险表直接挂 ArkRiskSnapshotModel（无代理），显示行号就是模型行号。
    // 返回：指向模型当前持有的已发布快照里的条目；没有表格或当前行时返回空。
    if (m_arkRiskTable == nullptr)
    {
        return nullptr;
    }
    const auto* model = static_cast<const ArkRiskSnapshotModel*>(m_arkRiskTable->model());
    return model != nullptr ? model->entryAt(m_arkRiskTable->currentIndex().row()) : nullptr;
}

void MonitorDock::navigateToProcessDetailFromArkRiskRow(const int tableRow)
{
    // 输入：风险中心表格的显示行号。
    // 处理：F-12 + F-09 的双重判据，本轮第一个把这两条判据接进生产的调用点。
    //       原实现是 ks::ui::OpenProcessDetailByPid(processId) —— 裸 PID 跳转，
    //       风险行是异步采集的，从采集到点击之间目标随时可能退出并让出 PID，
    //       裸 PID 会把操作交给恰好占用该号码的新进程。
    // 返回：无返回值。判据不过时只弹说明，绝不退回裸 PID 跳转。
    if (m_arkRiskTable == nullptr || tableRow < 0 || tableRow >= m_arkRiskTable->model()->rowCount())
    {
        return;
    }

    // 采集完成后的规范根可能已经前进，异步投影仍在显示上一版完整快照。
    // 从可见模型的源索引 O(1) 取得该行，并强持它所属的不可变根直至导航结束。
    // 证据 id、PID 和创建身份始终来自同一份已发布证据，不能反查较新的规范根。
    const auto entry = static_cast<ArkRiskSnapshotModel*>(m_arkRiskTable->model())->snapshotEntryAt(tableRow);
    const QString evidenceId = entry ? entry->evidenceId : QString();

    // outcome / liveDecision：两条判据各自的原始结论，一路带进提示文本，便于对照日志排障。
    evidence::NavigationOutcome outcome = evidence::NavigationOutcome::EvidenceIdMissing;
    evidence::LiveNavigationDecision liveDecision = evidence::LiveNavigationDecision::Allow;
    bool liveDecisionEvaluated = false;
    // identityDiagnosticParts：采集期与现场复核各自的原始诊断都留着。
    // 两者说的是不同时刻的不同失败，塌成一条就分不清是“当初没取到”还是“现在读不到”。
    QStringList identityDiagnosticParts;
    quint32 rejectedProcessId = 0U;
    bool noProcessBinding = false;

    if (evidenceId.isEmpty())
    {
        // 请求根本没带证据 id：DecideNavigation 对这种请求也是判 EvidenceIdMissing，
        // 这里没有可构造的请求对象，所以直接用同一个枚举值表达，不另造语义。
        outcome = evidence::NavigationOutcome::EvidenceIdMissing;
    }
    else if (entry == nullptr)
    {
        // 带了 id 但当前快照里查不到：这条证据不在会话中，不能现场“猜”一条补上。
        outcome = evidence::NavigationOutcome::EvidenceNotSaved;
    }
    else if (entry->processId == 0U)
    {
        // 这行本来就不指向进程（驱动 / CPU / Hook 类）。身份判定同样是 IdentityUnusable
        // ——ProcessInstanceId 没有 pid 就是 Unusable——但拒绝理由要说清是"没有对象"。
        outcome = evidence::NavigationOutcome::IdentityUnusable;
        noProcessBinding = true;
    }
    else
    {
        rejectedProcessId = entry->processId;
        if (!entry->processIdentityOutcome.message.empty())
        {
            identityDiagnosticParts << QStringLiteral("capture=%1(%2)")
                .arg(QString::fromStdString(entry->processIdentityOutcome.message),
                    QString::fromLatin1(
                        evidence::CollectionStatusName(entry->processIdentityOutcome.status)));
        }

        // 采集期身份（离线侧）。
        const evidence::ProcessInstanceId savedIdentity = makeSavedProcessIdentity(*entry);

        // 现场复核（F-09）：跳转瞬间重新读一次，绝不复用采集期结果——
        // 复用等于没有复核。
        const LiveProcessProbe liveProbe = probeProcessCreateTime(entry->processId);
        evidence::LiveResolution liveResolution;
        liveResolution.found = liveProbe.present;
        if (liveProbe.present)
        {
            // 现场这一侧填**当前**运行会话，而不是抄采集行里的那个。
            // 抄过来等于无条件宣称“两边同属一个启动周期”；一旦以后支持从文件载入
            // 旧快照，那个假设就会悄悄放行跨启动的同 PID。分开填之后，两个 bootId
            // 不同就会被 MatchProcessInstance 判 NoMatch，正是我们要的拒绝（F-03）。
            liveResolution.liveProcess.bootId = arkRiskSessionBootId().toStdString();
            liveResolution.liveProcess.pid =
                evidence::OptionalU64::of(static_cast<std::uint64_t>(entry->processId));
            if (liveProbe.createTimeKnown)
            {
                liveResolution.liveProcess.createTime100ns =
                    evidence::OptionalU64::of(liveProbe.createTime100ns);
            }
            liveResolution.liveProcess.imageName = savedIdentity.imageName;
        }
        if (!liveProbe.outcome.message.empty())
        {
            identityDiagnosticParts << QStringLiteral("live=%1(%2)")
                .arg(QString::fromStdString(liveProbe.outcome.message),
                    QString::fromLatin1(evidence::CollectionStatusName(liveProbe.outcome.status)));
        }

        evidence::NavigationRequest request;
        request.page = evidence::NavigationPage::Process;
        // MakeProcessRef 的 key 来自 crossSessionKey()：身份不到 Strong 就是空串，
        // ObjectRef::navigable() 随即为假，DecideNavigation 判 IdentityUnusable。
        // 这正是“创建时间取不到就不许跳”的落点。
        request.object = evidence::MakeProcessRef(savedIdentity, evidenceId.toStdString());
        request.evidenceId = evidenceId.toStdString();
        request.anchor = evidence::FormatU64(entry->processId, evidence::U64Format::Decimal);
        request.requireExactMatch = true;

        outcome = evidence::DecideNavigation(
            request,
            processDetailRouteAvailable(),
            // 对象是否还在：以现场探测为准。权限不足读不到创建时间时对象仍然在，
            // 那种情况要落到下面的身份复核去解释，而不是谎称“对象不在”。
            liveProbe.present,
            // 当前可见模型的不可变根仍持有这段证据，整次导航都保留其所有权。
            true);

        if (outcome == evidence::NavigationOutcome::Delivered)
        {
            liveDecision = evidence::ResolveProcessNavigation(savedIdentity, liveResolution);
            liveDecisionEvaluated = true;
            if (liveDecision == evidence::LiveNavigationDecision::Allow)
            {
                // Allow 蕴含 MatchProcessInstance == Confirmed，而 Confirmed 要求两侧
                // 创建时间都在场且相等，所以这里的 processCreateTime100ns 必然是真值。
                // 即便未来有人破坏了这个前提，OpenProcessDetailByIdentity 对
                // creationTime==0 也会直接拒绝，不会退化成裸 PID 跳转。
                ks::ui::OpenProcessDetailByIdentity(entry->processId, entry->processCreateTime100ns);
                return;
            }
        }
    }

    QString messageText =
        arkRiskNavigationRejectionText(outcome, liveDecision, liveDecisionEvaluated, noProcessBinding);
    messageText += QStringLiteral("\n\n");
    messageText += ks::i18n::contextText(
        QStringLiteral("monitor.ark_risk.nav.context"),
        QStringLiteral("证据 id：%1\nPID：%2\n判据：%3 / %4"))
        .arg(evidenceId.isEmpty() ? QStringLiteral("-") : evidenceId)
        .arg(rejectedProcessId)
        .arg(QString::fromLatin1(evidence::NavigationOutcomeName(outcome)),
            liveDecisionEvaluated
                ? QString::fromLatin1(evidence::LiveNavigationDecisionName(liveDecision))
                : QStringLiteral("-"));
    if (!identityDiagnosticParts.isEmpty())
    {
        messageText += QStringLiteral("\n");
        messageText += ks::i18n::contextText(
            QStringLiteral("monitor.ark_risk.nav.diagnostic"),
            QStringLiteral("身份查询诊断：%1"))
            .arg(identityDiagnosticParts.join(QStringLiteral(" | ")));
    }

    QMessageBox::information(
        this,
        ks::i18n::contextText(
            QStringLiteral("monitor.ark_risk.nav.title"),
            QStringLiteral("无法转到进程详情")),
        messageText);
}

void MonitorDock::updateArkRiskExportActions()
{
    const bool busy = m_arkRiskExportOperation && m_arkRiskExportOperation->isBusy();
    for (auto* button : { m_arkRiskExportJsonButton, m_arkRiskExportCsvButton })
        if (button) {
            button->setEnabled(!busy);
            button->setToolTip(busy ? ks::i18n::LanguageManager::instance().text(
                QStringLiteral("monitor.export.in_progress"), QStringLiteral("导出进行中")) : QString());
        }
}

void MonitorDock::startArkRiskCenterExport(const bool asCsv)
{
    const QPointer<MonitorDock> guard(this);
    if (m_arkRiskExportOperation) m_arkRiskExportOperation->reconcile();
    if (!guard) return;
    if (m_arkRiskExportOperation && m_arkRiskExportOperation->isBusy()) return;
    if (m_arkRiskCenterEntries->empty()) {
        QMessageBox::information(this, QStringLiteral("ARK 风险中心"), QStringLiteral("当前没有可导出的风险记录。"));
        return;
    }
    const QString suffix = asCsv ? QStringLiteral("csv") : QStringLiteral("json");
    const QString defaultPath = QDir::home().filePath(QStringLiteral("ark-risk-center-%1.%2")
        .arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-hhmmss")), suffix));
    const QString filePath = QFileDialog::getSaveFileName(this,
        asCsv ? QStringLiteral("导出 ARK 风险 CSV") : QStringLiteral("导出 ARK 风险 JSON"), defaultPath,
        asCsv ? QStringLiteral("CSV (*.csv)") : QStringLiteral("JSON (*.json)"));
    if (!guard || filePath.isEmpty() || (m_arkRiskExportOperation && m_arkRiskExportOperation->isBusy())) return;
    if (!m_arkRiskExportOperation)
    {
        m_arkRiskExportOperation = new ks::ui::CompleteExportOperation(this);
        m_arkRiskExportOperation->setStateChangedCallback([guard]() {
            if (!guard)
            {
                return;
            }
            guard->updateArkRiskExportActions();
            // 写入事务结束（含回执丢失后由对账恢复的情况）：导出进度行收起。
            if (guard->m_arkRiskExportOperation && !guard->m_arkRiskExportOperation->isBusy())
            {
                if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(
                        guard->m_arkRiskCenterPage, QStringLiteral("ark_risk_export_progress")))
                {
                    strip->finish();
                }
            }
        });
    }
    // O(1) publication root retains the complete canonical cache, including rows
    // outside the current search/high-risk projection. No GUI model traversal.
    const auto frozen = std::make_shared<const ArkRiskExportSnapshot>(ArkRiskExportSnapshot{m_arkRiskCenterEntries, asCsv});
    auto input = ks::ui::MakeCompleteExportInput(frozen, QStringLiteral("monitor/ark-risk"),
        m_arkRiskEntriesVersion, std::optional<std::uint64_t>(frozen->entries->size()),
        ks::i18n::LanguageManager::instance().sourceTextSnapshot(),
        [](const ArkRiskExportSnapshot& snapshot, ks::ui::CompleteExportSink& sink,
            const ks::i18n::SourceTextSnapshot&) { return formatArkRiskExport(snapshot, sink); });
    input.fileMode = asCsv ? ks::ui::CompleteExportFileMode::NativeText : ks::ui::CompleteExportFileMode::Binary;
    const int progress = kPro.add(this, "监控", "导出");
    const auto accepted = m_arkRiskExportOperation->startFile(filePath, std::move(input),
        [guard, progress](const ks::ui::CompleteExportReceipt& receipt) {
            // 收到写入回执：页内导出进度行收起，结果由任务卡片与提示框说明。
            if (guard)
            {
                if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(
                        guard->m_arkRiskCenterPage, QStringLiteral("ark_risk_export_progress")))
                {
                    strip->finish();
                }
            }
            const bool unavailable = receipt.phase == ks::ui::CompleteExportPhase::OutcomeUnavailable;
            kPro.finish(progress, unavailable ? kProgressState::LegacyCompleted
                    : receipt.succeeded() ? kProgressState::Success : kProgressState::Failure,
                unavailable ? "导出结果待确认" : receipt.succeeded() ? "导出完成" : "导出失败");
            if (guard && unavailable) {
                auto& language = ks::i18n::LanguageManager::instance();
                QMessageBox::warning(guard, language.text(QStringLiteral("monitor.export.result_unconfirmed_title"),
                    QStringLiteral("导出结果待确认")),
                    language.text(QStringLiteral("monitor.export.result_unconfirmed"),
                        QStringLiteral("导出结果尚未确认，请核对目标文件：%1")).arg(receipt.outputPath));
                return;
            }
            if (guard && !receipt.succeeded())
                QMessageBox::warning(guard, QStringLiteral("导出失败"),
                    receipt.nativeError.isEmpty() ? QStringLiteral("导出失败") : receipt.nativeError);
        });
    if (!accepted) kPro.finish(progress, kProgressState::Canceled, "导出已取消");
    // 写入已受理：页内进度行紧跟刷新进度行显示；写入器不报告行数，显示忙碌滑块，写入事务不可取消。
    if (accepted && m_arkRiskProgressStrip != nullptr)
    {
        if (ks::ui::InlineProgressStrip* const strip = ks::ui::InsertInlineProgressStripAfter(
                m_arkRiskCenterPage, QStringLiteral("ark_risk_export_progress"), m_arkRiskProgressStrip))
        {
            strip->start(asCsv ? QStringLiteral("正在导出风险记录 CSV") : QStringLiteral("正在导出风险记录 JSON"), 0);
        }
    }
    updateArkRiskExportActions();
}

void MonitorDock::exportArkRiskCenterAsJson() const
{
    const_cast<MonitorDock*>(this)->startArkRiskCenterExport(false);
}

void MonitorDock::exportArkRiskCenterAsCsv() const
{
    const_cast<MonitorDock*>(this)->startArkRiskCenterExport(true);
}
