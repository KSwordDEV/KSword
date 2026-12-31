#include "IntegrityRiskPresentation.h"

#include "VerdictAdapters.h"
#include "VerdictPresentation.h"
#include "VerdictTableSupport.h"
#include "../ArkDriverClient/ArkDriverTypes.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"
#include "../../../shared/evidence/ArkRiskScore.h"
#include "../../../shared/evidence/ArkRiskVerdictRules.h"

#include <QBrush>
#include <QColor>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>

// ============================================================
// 判定表新增镜像值的协议核对：shared/evidence 不能 include shared/driver，
// 所以 ArkRiskVerdictRules 用到的完整性位与证据类在这里逐个对照协议宏，协议一改就编译失败。
// （其余镜像值由 MonitorDock.ArkRiskCenter.cpp 核对。）
// ============================================================
namespace integrity_mirror_check
{
    namespace bits = Ksword::Evidence::ArkRiskBits;

    // 判定表用到、风险中心没有核对过的完整性风险位。
    static_assert(bits::kDriverUnavailable == KSWORD_ARK_DRIVER_INTEGRITY_RISK_UNAVAILABLE, "ArkRiskBits driver unavailable drift");
    static_assert(bits::kDriverQueryFailed == KSWORD_ARK_DRIVER_INTEGRITY_RISK_QUERY_FAILED, "ArkRiskBits driver query-failed drift");
    static_assert(bits::kDriverModuleUnresolved == KSWORD_ARK_DRIVER_INTEGRITY_RISK_MODULE_UNRESOLVED, "ArkRiskBits driver module drift");
    static_assert(bits::kDriverServiceMissing == KSWORD_ARK_DRIVER_INTEGRITY_RISK_SERVICE_MISSING, "ArkRiskBits driver service drift");
    static_assert(bits::kDriverEmptyUnload == KSWORD_ARK_DRIVER_INTEGRITY_RISK_EMPTY_UNLOAD, "ArkRiskBits driver unload drift");
    static_assert(bits::kDriverDeviceLoop == KSWORD_ARK_DRIVER_INTEGRITY_RISK_DEVICE_LOOP, "ArkRiskBits driver device-loop drift");
    static_assert(bits::kDriverAttachedLoop == KSWORD_ARK_DRIVER_INTEGRITY_RISK_ATTACHED_LOOP, "ArkRiskBits driver attached-loop drift");
    static_assert(bits::kDriverNullPointer == KSWORD_ARK_DRIVER_INTEGRITY_RISK_NULL_POINTER, "ArkRiskBits driver null-pointer drift");
    static_assert(bits::kDriverDynDataUnavailable == KSWORD_ARK_DRIVER_INTEGRITY_RISK_DYNDATA_UNAVAILABLE, "ArkRiskBits driver DynData drift");
    static_assert(bits::kDriverTruncated == KSWORD_ARK_DRIVER_INTEGRITY_RISK_TRUNCATED, "ArkRiskBits driver truncated drift");

    // 判定表按证据类区分等级时用到的证据类。
    static_assert(bits::kDriverClassPsLoadedModules == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_PS_LOADED_MODULES, "ArkRiskBits class KLDR drift");
    static_assert(bits::kDriverClassDriverObject == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DRIVER_OBJECT, "ArkRiskBits class driver-object drift");
    static_assert(bits::kDriverClassDriverSection == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DRIVER_SECTION, "ArkRiskBits class driver-section drift");
    static_assert(bits::kDriverClassMajorFunction == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_MAJOR_FUNCTION, "ArkRiskBits class major-function drift");
    static_assert(bits::kDriverClassFastIo == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_FAST_IO, "ArkRiskBits class FastIo drift");
    static_assert(bits::kDriverClassDeviceChain == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DEVICE_CHAIN, "ArkRiskBits class device-chain drift");
    static_assert(bits::kDriverClassIdtHandler == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_IDT_HANDLER, "ArkRiskBits class IDT drift");
    static_assert(bits::kDriverClassGdtDescriptor == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_GDT_DESCRIPTOR, "ArkRiskBits class GDT drift");
    static_assert(bits::kDriverClassStartIo == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_START_IO, "ArkRiskBits class StartIo drift");
    static_assert(bits::kDriverClassInterruptObject == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_INTERRUPT_OBJECT, "ArkRiskBits class interrupt-object drift");
}

namespace
{
    // riskSeparator：多个风险位之间的统一分隔符（原四份实现里有三份用它，Descriptor 页原先用 " / "）。
    const QString& riskSeparator()
    {
        static const QString separator = QStringLiteral(" | ");
        return separator;
    }

    // 分级不再在本文件维护“高危位集合”：Tier 与 VerdictLevel 都由 shared/evidence 的判定表推出。

    constexpr quint32 kHiddenHookBit =
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_HIDDEN_HOOK);
    constexpr quint32 kLayoutUnverifiedBit =
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_LAYOUT_UNVERIFIED);

    // kUnverifiableMask：“这一项检查在本机做不了”的风险位集合（不可用、查询失败、DynData 缺失、截断、布局未验证）。
    // 这些位只说明没有检查成功，不能当作证据；verdictLevelOf 只剩这些位时给出“无法检查”。
    constexpr quint32 kUnverifiableMask =
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_UNAVAILABLE) |
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_QUERY_FAILED) |
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_DYNDATA_UNAVAILABLE) |
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_TRUNCATED) |
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_LAYOUT_UNVERIFIED);

    // kOrdinaryRiskBits：除 HIDDEN_HOOK 之外的全部已知位，按位值升序，也是风险文字里的出现顺序。
    // HIDDEN_HOOK 不在此表：它要排在文字最前面，由 riskText 单独处理。
    constexpr quint32 kOrdinaryRiskBits[] = {
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_UNAVAILABLE),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_QUERY_FAILED),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_MODULE_UNRESOLVED),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_OWNER_MISMATCH),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_OUTSIDE_DRIVER_IMAGE),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_SECTION_MISMATCH),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_SERVICE_MISSING),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_EMPTY_UNLOAD),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_DEVICE_LOOP),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_ATTACHED_LOOP),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_CROSS_DRIVER_ATTACH),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_NULL_POINTER),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_IDT_NON_CORE_OWNER),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_CPU_WP_DISABLED),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_CPU_NXE_DISABLED),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_CPU_SMEP_DISABLED),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_CPU_SMAP_DISABLED),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_DESCRIPTOR_INVALID),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_DYNDATA_UNAVAILABLE),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_TRUNCATED),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_IDT_BASELINE_CHANGED),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_IDT_TABLE_DIVERGED),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_IDT_TABLE_RELOCATED),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_TARGET_NON_EXEC),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_OBJTYPE_PROC_NON_CORE),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_PROC_DETOUR),
        static_cast<quint32>(KSWORD_ARK_DRIVER_INTEGRITY_RISK_LAYOUT_UNVERIFIED)
    };

    // riskLabel：
    // - 输入：单个风险位；
    // - 处理：查该位的界面文字（键沿用原 DriverDock / KernelDescriptorTableTab 已有的词条，
    //   四个 IDT 位沿用 kernel.descriptor.risk.*，其余沿用 driver.integrity.risk.*）；
    // - 返回：文字；不是已知位时返回空串，由调用方走十六进制兜底。
    QString riskLabel(const quint32 riskBit)
    {
        switch (riskBit)
        {
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_HIDDEN_HOOK:
            return ks::i18n::contextText(
                QStringLiteral("driver.integrity.risk.hidden_hook"),
                QStringLiteral("存在隐藏行为：二级指针被劫持"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_UNAVAILABLE:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.unavailable"), QStringLiteral("不可用"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_QUERY_FAILED:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.query_failed"), QStringLiteral("查询失败"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_MODULE_UNRESOLVED:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.module_unresolved"), QStringLiteral("模块未解析"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_OWNER_MISMATCH:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.owner_mismatch"), QStringLiteral("Owner不匹配"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_OUTSIDE_DRIVER_IMAGE:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.outside_image"), QStringLiteral("外跳"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_SECTION_MISMATCH:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.section_mismatch"), QStringLiteral("Section不匹配"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_SERVICE_MISSING:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.service_missing"), QStringLiteral("服务缺失"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_EMPTY_UNLOAD:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.empty_unload"), QStringLiteral("Unload为空"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_DEVICE_LOOP:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.device_loop"), QStringLiteral("Device环"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_ATTACHED_LOOP:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.attached_loop"), QStringLiteral("Attached环"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_CROSS_DRIVER_ATTACH:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.cross_driver_attach"), QStringLiteral("跨驱动挂接"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_NULL_POINTER:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.null_pointer"), QStringLiteral("空指针"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_IDT_NON_CORE_OWNER:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.idt_external_owner"), QStringLiteral("IDT外部Owner"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_CPU_WP_DISABLED:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.wp_disabled"), QStringLiteral("WP关闭"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_CPU_NXE_DISABLED:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.nxe_disabled"), QStringLiteral("NXE关闭"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_CPU_SMEP_DISABLED:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.smep_disabled"), QStringLiteral("SMEP关闭"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_CPU_SMAP_DISABLED:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.smap_disabled"), QStringLiteral("SMAP关闭"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_DESCRIPTOR_INVALID:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.descriptor_invalid"), QStringLiteral("描述符异常"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_DYNDATA_UNAVAILABLE:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.dyndata_unavailable"), QStringLiteral("DynData缺失"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_TRUNCATED:
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.truncated"), QStringLiteral("截断"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_IDT_BASELINE_CHANGED:
            return ks::i18n::contextText(QStringLiteral("kernel.descriptor.risk.baseline_changed"), QStringLiteral("偏离启动期基线"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_IDT_TABLE_DIVERGED:
            return ks::i18n::contextText(QStringLiteral("kernel.descriptor.risk.table_diverged"), QStringLiteral("IDT 表与多数 CPU 不一致"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_IDT_TABLE_RELOCATED:
            return ks::i18n::contextText(QStringLiteral("kernel.descriptor.risk.table_relocated"), QStringLiteral("IDT 表被重定位"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_TARGET_NON_EXEC:
            return ks::i18n::contextText(QStringLiteral("kernel.descriptor.risk.target_non_exec"), QStringLiteral("目标不在可执行节"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_OBJTYPE_PROC_NON_CORE:
            return ks::i18n::contextText(
                QStringLiteral("driver.integrity.risk.objtype_proc_non_core"),
                QStringLiteral("核心对象类型的方法指针落在 ntoskrnl 之外"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_PROC_DETOUR:
            return ks::i18n::contextText(
                QStringLiteral("driver.integrity.risk.proc_detour"),
                QStringLiteral("函数入口是跳板（内联绕行）"));
        case KSWORD_ARK_DRIVER_INTEGRITY_RISK_LAYOUT_UNVERIFIED:
            return ks::i18n::contextText(
                QStringLiteral("driver.integrity.risk.layout_unverified"),
                QStringLiteral("结构布局未验证（本机无法做此项检查）"));
        default:
            return QString();
        }
    }

    // knownRiskMask：全部已知风险位的并集，用来找出“未识别的残余位”。
    quint32 knownRiskMask()
    {
        quint32 mask = kHiddenHookBit;
        for (const quint32 riskBit : kOrdinaryRiskBits)
        {
            mask |= riskBit;
        }
        return mask;
    }

    // hex32Text：残余位的十六进制兜底文字，固定 8 位、数字部分大写，前缀保持小写 0x。
    QString hex32Text(const quint32 value)
    {
        return QStringLiteral("0x")
            + QString::number(value, 16).rightJustified(8, QLatin1Char('0')).toUpper();
    }

    // tierFromArkVerdict 作用：共享行判定 → 老三档颜色。
    // - 入参 verdict：shared/evidence 判定表给出的行判定；riskFlags：该行风险位（区分“检查没做成”的具体原因）；
    // - 处理：高危 → Danger；可疑、提示 → Notice（老三档没有“可疑”一级，颜色上与可疑行同为警示色）；
    //   检查没做成时，只带 LAYOUT_UNVERIFIED（本机做不了这项检查）归 Clean，带查询失败等其它原因归 Notice；
    //   低风险（含只带不贡献等级的 CROSS_DRIVER_ATTACH）归 Clean；
    // - 返回：老三档分级。纯函数，工作线程可调用。
    ks::ui::integrity::Tier tierFromArkVerdict(const Ksword::Evidence::ArkRiskVerdict verdict, const quint32 riskFlags)
    {
        switch (verdict)
        {
        case Ksword::Evidence::ArkRiskVerdict::Danger:
            return ks::ui::integrity::Tier::Danger;
        case Ksword::Evidence::ArkRiskVerdict::Suspicious:
        case Ksword::Evidence::ArkRiskVerdict::Notice:
            return ks::ui::integrity::Tier::Notice;
        case Ksword::Evidence::ArkRiskVerdict::Unavailable:
            // 看除“布局未验证”外的其它检查没做成位（不可用、查询失败、DynData 缺失、截断）。
            return (riskFlags & kUnverifiableMask & ~kLayoutUnverifiedBit) != 0U
                ? ks::ui::integrity::Tier::Notice
                : ks::ui::integrity::Tier::Clean;
        case Ksword::Evidence::ArkRiskVerdict::LowRisk:
        default:
            return ks::ui::integrity::Tier::Clean;
        }
    }
}

namespace ks::ui::integrity
{
    QString classText(const quint32 evidenceClass)
    {
        // 输入：KSWORD_ARK_DRIVER_INTEGRITY_CLASS_*。
        // 处理：映射为各页统一的证据类名称（与 DriverDock 既有写法一致，都是不需要翻译的标识名）。
        // 返回：类名称；未知类回退成 Class(N)。
        switch (evidenceClass)
        {
        case KSWORD_ARK_DRIVER_INTEGRITY_CLASS_MODULE_VIEW: return QStringLiteral("ModuleView");
        case KSWORD_ARK_DRIVER_INTEGRITY_CLASS_PS_LOADED_MODULES: return QStringLiteral("PsLoadedModules");
        case KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DRIVER_OBJECT: return QStringLiteral("DriverObject");
        case KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DRIVER_SECTION: return QStringLiteral("DriverSection");
        case KSWORD_ARK_DRIVER_INTEGRITY_CLASS_MAJOR_FUNCTION: return QStringLiteral("MajorFunction");
        case KSWORD_ARK_DRIVER_INTEGRITY_CLASS_FAST_IO: return QStringLiteral("FastIo");
        case KSWORD_ARK_DRIVER_INTEGRITY_CLASS_START_IO: return QStringLiteral("StartIo");
        case KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DEVICE_CHAIN: return QStringLiteral("DeviceChain");
        case KSWORD_ARK_DRIVER_INTEGRITY_CLASS_SERVICE: return QStringLiteral("Service");
        case KSWORD_ARK_DRIVER_INTEGRITY_CLASS_CPU_CONTROL: return QStringLiteral("CPU");
        case KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DESCRIPTOR_TABLE: return QStringLiteral("Descriptor");
        case KSWORD_ARK_DRIVER_INTEGRITY_CLASS_MSR_ENTRY: return QStringLiteral("MSR");
        case KSWORD_ARK_DRIVER_INTEGRITY_CLASS_IDT_HANDLER: return QStringLiteral("IDT");
        case KSWORD_ARK_DRIVER_INTEGRITY_CLASS_OPTIONAL_GLOBAL: return QStringLiteral("OptionalGlobal");
        case KSWORD_ARK_DRIVER_INTEGRITY_CLASS_GDT_DESCRIPTOR: return QStringLiteral("GDT");
        case KSWORD_ARK_DRIVER_INTEGRITY_CLASS_INTERRUPT_OBJECT: return QStringLiteral("InterruptObject");
        default: return QStringLiteral("Class(%1)").arg(evidenceClass);
        }
    }

    QString riskText(const quint32 riskFlags)
    {
        // 输入：KSWORD_ARK_DRIVER_INTEGRITY_RISK_* 位集合。
        // 处理：HIDDEN_HOOK 永远排在最前面（“存在隐藏行为”开头），其余已知位按位值升序，
        //       未识别的残余位以十六进制追加在最后，保证“有位但文字为空”的情况不会再出现。
        // 返回：无风险返回“正常”。
        if (riskFlags == 0U)
        {
            return ks::i18n::contextText(QStringLiteral("driver.integrity.risk.normal"), QStringLiteral("正常"));
        }

        QStringList parts;
        if ((riskFlags & kHiddenHookBit) != 0U)
        {
            parts.push_back(riskLabel(kHiddenHookBit));
        }
        for (const quint32 riskBit : kOrdinaryRiskBits)
        {
            if ((riskFlags & riskBit) != 0U)
            {
                parts.push_back(riskLabel(riskBit));
            }
        }
        const quint32 residualBits = riskFlags & ~knownRiskMask();
        if (residualBits != 0U)
        {
            parts.push_back(hex32Text(residualBits));
        }
        return parts.join(riskSeparator());
    }

    Tier tierOf(const quint32 riskFlags)
    {
        // 输入：风险位集合（证据类未知、没有置信度）。
        // 处理：交给共享判定表只按风险位判定，再映射成老三档（规则见 tierFromArkVerdict）。
        // 返回：分级。
        if (riskFlags == 0U)
        {
            return Tier::Clean;
        }
        const Ksword::Evidence::ArkRiskVerdict verdict = Ksword::Evidence::ClassifyArkDriverIntegrityFlags(
            riskFlags, Ksword::Evidence::kArkEvidenceClassAny); // verdict：只看风险位的共享判定。
        return tierFromArkVerdict(verdict, riskFlags);
    }

    Tier tierOf(const quint32 riskFlags, const quint32 confidence, const quint32 evidenceClass)
    {
        // 输入：风险位、置信度与证据类。
        // 处理：与完整性页同一套行判定（判定表下限与分数取更严重者），再映射成老三档。
        // 返回：分级。
        if (riskFlags == 0U)
        {
            return Tier::Clean;
        }
        const Ksword::Evidence::ArkRiskVerdict verdict = Ksword::Evidence::ClassifyArkDriverIntegrityRow(
            riskFlags, confidence, evidenceClass); // verdict：带分数的共享行判定。
        return tierFromArkVerdict(verdict, riskFlags);
    }

    static QVariant tierRoleData(const Tier tier, const int role)
    {
        QBrush foregroundBrush;
        QBrush backgroundBrush;
        switch (tier)
        {
        case Tier::Danger:
            foregroundBrush = QBrush(KswordTheme::ErrorColor());
            backgroundBrush = QBrush(KswordTheme::WithAlpha(
                KswordTheme::ErrorBackgroundColor(),
                KswordTheme::IsDarkModeEnabled() ? 140 : 255));
            break;
        case Tier::Notice:
            foregroundBrush = QBrush(KswordTheme::WarningColor());
            backgroundBrush = QBrush(KswordTheme::WithAlpha(
                KswordTheme::WarningBackgroundColor(),
                KswordTheme::IsDarkModeEnabled() ? 110 : 255));
            break;
        case Tier::Clean:
        default:
            break;
        }

        return role == Qt::ForegroundRole ? foregroundBrush : backgroundBrush;
    }

    QVariant riskRoleData(const quint32 riskFlags, const int role)
    {
        if (role == Qt::ToolTipRole)
            return riskFlags == 0U ? QString() : tooltipText(riskFlags);
        if (role == Qt::ForegroundRole || role == Qt::BackgroundRole)
            return tierRoleData(tierOf(riskFlags), role);
        return {};
    }

    QVariant riskRoleData(const Tier tier, const quint32 riskFlags, const int role)
    {
        // 输入：已算好的分级、该行风险位与数据角色。
        // 处理：悬停说明由风险位生成；颜色按分级取当前主题色，Clean 返回无效值让视图调色板生效
        //       （有效的空画刷会把文字色替换成默认黑色）。
        // 返回：该角色的数据；其它角色返回无效 QVariant。
        if (role == Qt::ToolTipRole)
        {
            return riskFlags == 0U ? QString() : tooltipText(riskFlags);
        }
        if (role == Qt::ForegroundRole || role == Qt::BackgroundRole)
        {
            if (tier == Tier::Clean)
            {
                return {};
            }
            return tierRoleData(tier, role);
        }
        return {};
    }

    void applyRowHighlight(
        QTableWidget* const table,
        const int row,
        const Tier tier,
        const QString& detailText)
    {
        // 输入：表格、行号、分级和 tooltip 文字。
        // 处理：Danger/Notice 对整行每个单元格设前景色+底色；Clean 清回 QBrush()，
        //       这样行被复用或表格被重建时不会残留旧颜色，交替行底色也能透出来。
        //       颜色走绘制路径令牌（QColor），换主题后由调用方重建表格即可刷新。
        // 返回：无。
        if (table == nullptr || row < 0 || row >= table->rowCount())
        {
            return;
        }

        const QBrush foregroundBrush = qvariant_cast<QBrush>(tierRoleData(tier, Qt::ForegroundRole));
        const QBrush backgroundBrush = qvariant_cast<QBrush>(tierRoleData(tier, Qt::BackgroundRole));

        for (int column = 0; column < table->columnCount(); ++column)
        {
            QTableWidgetItem* const item = table->item(row, column);
            if (item == nullptr)
            {
                continue;
            }
            // 值没变就不写：绝大多数行是 Clean 且单元格是新建的，逐格写三次空值会白白触发大量 dataChanged；
            // 而复用行上残留的旧颜色/旧 tooltip 与目标值不等，仍会被清掉。
            if (item->foreground() != foregroundBrush)
            {
                item->setForeground(foregroundBrush);
            }
            if (item->background() != backgroundBrush)
            {
                item->setBackground(backgroundBrush);
            }
            if (item->toolTip() != detailText)
            {
                item->setToolTip(detailText);
            }
        }
    }

    QString tooltipText(const quint32 riskFlags)
    {
        // 输入：风险位集合。
        // 处理：基础内容是 riskText；带 HIDDEN_HOOK 时追加一句解释，让用户明白为什么这一项值得警惕。
        // 返回：tooltip 文字。
        QString text = riskText(riskFlags);
        if ((riskFlags & kHiddenHookBit) != 0U)
        {
            text += QStringLiteral("\n")
                + ks::i18n::contextText(
                    QStringLiteral("driver.integrity.tooltip.hidden_hook"),
                    QStringLiteral("一级地址（IDT 网关 / 对象类型地址）看起来是干净的，但沿它走到的二级指针被改到了别处，只核对一级地址的检测会漏掉这一项。"));
        }
        return text;
    }

    void applyRiskRowHighlight(QTableWidget* const table, const int row, const quint32 riskFlags)
    {
        // 输入：表格、行号和该行的风险位。
        // 处理：分级、tooltip 都由风险位推出，再交给 applyRowHighlight；
        //       风险位为 0 的行不挂“正常”tooltip（每格都弹一句“正常”只是噪音）。
        // 返回：无。
        applyRowHighlight(
            table,
            row,
            tierOf(riskFlags),
            riskFlags == 0U ? QString() : tooltipText(riskFlags));
    }

    void applyRiskRowHighlight(
        QTableWidget* const table,
        const int row,
        const quint32 riskFlags,
        const quint32 confidence,
        const quint32 evidenceClass)
    {
        // 输入：表格、行号、该行风险位、置信度与证据类。
        // 处理：分级用带置信度与证据类的共享判定，tooltip 仍由风险位推出；风险位为 0 的行不挂 tooltip。
        // 返回：无。
        applyRowHighlight(
            table,
            row,
            tierOf(riskFlags, confidence, evidenceClass),
            riskFlags == 0U ? QString() : tooltipText(riskFlags));
    }

    double sharedRiskScore(const quint32 riskFlags, const quint32 confidence)
    {
        // 输入：风险位与置信度。处理：调用风险中心同一套加法计分。返回：0..100 分。
        return Ksword::Evidence::ArkDriverIntegrityRiskScore(riskFlags, confidence);
    }

    QString sharedRiskScoreText(const quint32 riskFlags, const quint32 confidence)
    {
        // 输入：风险位与置信度。处理：共享分数保留一位小数。返回：显示文字（如“43.5”）。
        return QString::number(sharedRiskScore(riskFlags, confidence), 'f', 1);
    }

    // ---- 列表骨架接入用的判定接口（与 tierOf 同源于 shared/evidence 判定表）----

    quint32 unverifiableRiskMask()
    {
        // 输入：无。处理：返回文件内常量。返回：“本机做不了这一项检查”的风险位集合。
        return kUnverifiableMask;
    }

    VerdictLevel verdictLevelOf(const quint32 riskFlags)
    {
        // 输入：完整性风险位（证据类未知、没有置信度）。
        // 处理：共享判定表只按风险位判定（各位下限取最高），再映射成界面等级：
        //       低风险 → Trusted，检查没做成 → Unverifiable（不计入需关注）。
        // 返回：界面判定等级（纯函数，工作线程可调用）。
        return VerdictLevelFromArkRiskVerdict(Ksword::Evidence::ClassifyArkDriverIntegrityFlags(
            riskFlags, Ksword::Evidence::kArkEvidenceClassAny));
    }

    VerdictLevel verdictLevelOf(const quint32 riskFlags, const quint32 confidence)
    {
        // 输入：完整性风险位与该行置信度（证据类未知）。处理：转到三参版本。返回：界面判定等级。
        return verdictLevelOf(riskFlags, confidence, Ksword::Evidence::kArkEvidenceClassAny);
    }

    VerdictLevel verdictLevelOf(const quint32 riskFlags, const quint32 confidence, const quint32 evidenceClass)
    {
        // 输入：完整性风险位、置信度与证据类。
        // 处理：与风险中心、首页同一套行判定（判定表下限与分数判定取更严重者，阈值只在 ArkRiskScore.h），
        //       再映射成界面等级。
        // 返回：界面判定等级（纯函数，工作线程可调用）。
        return VerdictLevelFromArkRiskVerdict(Ksword::Evidence::ClassifyArkDriverIntegrityRow(
            riskFlags, confidence, evidenceClass));
    }

    void applyRiskVerdictRow(
        QTableWidget* const table,
        const int row,
        const int verdictColumn,
        const quint32 riskFlags,
        const VerdictLevel level,
        const QString& verdictText,
        const QString& detailText)
    {
        // 输入：表格、行号、判定列、该行风险位、判定等级、已翻译的判定文字与可选悬停说明。
        // 处理：写判定单元格、按等级设整行淡底色（只有高危/可疑着色），再统一每格的悬停说明；不改前景色。
        // 返回：无。调用前请暂停表格排序，否则改到排序列会让行号失效。
        if (table == nullptr || row < 0 || row >= table->rowCount())
        {
            return;
        }

        // rowToolTip：该行每个单元格的悬停说明；detailText 为空时用风险位说明，风险位为 0 时清空。
        const QString rowToolTip = !detailText.isEmpty()
            ? detailText
            : (riskFlags == 0U ? QString() : tooltipText(riskFlags));
        ApplyVerdictCell(table, row, verdictColumn, level, verdictText, rowToolTip);
        ApplyVerdictRowTint(table, row, level);

        // 统一悬停说明：值没变就不写，复用行上残留的旧说明会被替换或清空。
        for (int column = 0; column < table->columnCount(); ++column)
        {
            QTableWidgetItem* const item = table->item(row, column); // item：该行第 column 列的单元格，可能为空。
            if (item != nullptr && item->toolTip() != rowToolTip)
            {
                item->setToolTip(rowToolTip);
            }
        }
    }
}
