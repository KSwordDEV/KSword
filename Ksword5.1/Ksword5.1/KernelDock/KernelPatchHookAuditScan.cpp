// KernelPatchHookAuditScan.cpp
// 作用：统一内核修改审计页的后台子扫描（Inline Hook、IAT/EAT、SSDT/ShadowSSDT、
//      ObjectType 方法指针、驱动完整性）与格式化工具函数。
// 说明：
// - 从 KernelPatchHookAuditTab.cpp 原样拆出，函数全部为 static，不访问页面成员，可在后台线程调用；
// - 每条结果除原有显示字段外，还保存判定所需的原始字段（hookStatus / ownership / riskFlags），
//   统一判定等级由后台线程在全部子扫描结束后调用 verdictLevelForEntry 计算；
//   驱动完整性行需要置信度与证据类（AuditEntry 不保存），在子扫描里按共享判定表预先算好，verdictLevelForEntry 沿用；
// - 不访问语言管理器与主题：中文原因保存为源文本，显示时才翻译。

#include "KernelPatchHookAuditTab.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../UI/IntegrityRiskPresentation.h"
#include "../UI/VerdictPresentation.h"

#include <QLatin1Char>
#include <QString>

#include <algorithm>
#include <atomic>
#include <memory>
#include <utility>
#include <vector>

namespace audit = ks::kernel::audit;

// ================================================================
// 子扫描函数——均为 static，不访问成员，可在后台线程安全调用。
// ================================================================

// ----------------------------------------------------------------
// scanInlineHooks：扫描内核 Inline Hook。
// 将 status 非 CLEAN 的条目视为可疑并追加到 out。
// ----------------------------------------------------------------

void KernelPatchHookAuditTab::scanInlineHooks(
    std::vector<AuditEntry>& out,
    const std::shared_ptr<std::atomic_bool>& cancel,
    std::vector<audit::QueryIssue>& issues)
{
    if (cancel->load())
    {
        return;
    }

    // 栈构造 DriverClient——无单例。
    const ksword::ark::DriverClient client;
    auto result = client.scanInlineHooks();
    if (!audit::CheckQuery(issues, QStringLiteral("Inline Hook"), result.io.ok,
        result.status == KSWORD_ARK_KERNEL_HOOK_STATUS_CLEAN && result.lastStatus >= 0
            && result.entries.size() == result.returnedCount
            && result.returnedCount >= result.totalCount, result.lastStatus, result.io.win32Error))
    {
        return;
    }

    if (std::any_of(result.entries.begin(), result.entries.end(), [](const auto& entry)
        { return entry.status == KSWORD_ARK_KERNEL_HOOK_STATUS_READ_FAILED; }))
    {
        issues.push_back({QStringLiteral("Inline Hook"), QStringLiteral("查询结果不完整"), result.lastStatus, 0});
    }
    for (const auto& e : result.entries)
    {
        if (cancel->load())
        {
            return;
        }
        // CLEAN 不报告；读取失败保留覆盖缺口和参考行。
        if (e.status == KSWORD_ARK_KERNEL_HOOK_STATUS_CLEAN)
        {
            continue;
        }

        AuditEntry entry;
        entry.category = audit::Category::Inline;
        entry.moduleName = QString::fromStdWString(e.moduleName);
        entry.targetName = QString::fromStdString(e.functionName);
        entry.address = e.targetAddress;
        entry.expected = e.functionAddress;
        entry.currentBytes = bytesToHex(e.currentBytes);
        entry.baselineBytes = bytesToHex(e.expectedBytes);
        // 原始行状态：统一判定按它区分高危 / 提示 / 无法检查。
        entry.hookStatus = e.status;

        // 风险分级：SUSPICIOUS 和 PATCHED 视为 Critical，其余 Warning。
        if (e.status == KSWORD_ARK_KERNEL_HOOK_STATUS_SUSPICIOUS
            || e.status == KSWORD_ARK_KERNEL_HOOK_STATUS_PATCHED)
        {
            entry.riskLevel = QStringLiteral("Critical");
        }
        else
        {
            entry.riskLevel = QStringLiteral("Warning");
        }

        // 目标模块名作为详情补充。
        entry.detail = QString::fromStdWString(e.targetModuleName);
        out.push_back(std::move(entry));
    }
}

// ----------------------------------------------------------------
// scanIatEatHooks：扫描内核 IAT/EAT 重定向。
// status 非 CLEAN 的条目视为可疑。
// ----------------------------------------------------------------

void KernelPatchHookAuditTab::scanIatEatHooks(
    std::vector<AuditEntry>& out,
    const std::shared_ptr<std::atomic_bool>& cancel,
    std::vector<audit::QueryIssue>& issues)
{
    if (cancel->load())
    {
        return;
    }

    const ksword::ark::DriverClient client;
    auto result = client.enumerateIatEatHooks();
    if (!audit::CheckQuery(issues, QStringLiteral("IAT/EAT"), result.io.ok,
        result.status == KSWORD_ARK_KERNEL_HOOK_STATUS_CLEAN && result.lastStatus >= 0
            && result.entries.size() == result.returnedCount
            && result.returnedCount >= result.totalCount, result.lastStatus, result.io.win32Error))
    {
        return;
    }

    if (std::any_of(result.entries.begin(), result.entries.end(), [](const auto& entry)
        { return entry.status == KSWORD_ARK_KERNEL_HOOK_STATUS_READ_FAILED; }))
    {
        issues.push_back({QStringLiteral("IAT/EAT"), QStringLiteral("查询结果不完整"), result.lastStatus, 0});
    }
    for (const auto& e : result.entries)
    {
        if (cancel->load())
        {
            return;
        }
        if (e.status == KSWORD_ARK_KERNEL_HOOK_STATUS_CLEAN)
        {
            continue;
        }

        AuditEntry entry;
        // IAT 和 EAT 分别标注类别。
        entry.category =
            (e.hookClass == KSWORD_ARK_IAT_EAT_HOOK_CLASS_EAT)
                ? audit::Category::Eat
                : audit::Category::Iat;
        entry.moduleName = QString::fromStdWString(e.moduleName);
        entry.targetName = QString::fromStdString(e.functionName);
        entry.address = e.currentTarget;
        entry.expected = e.expectedTarget;
        // 原始行状态：统一判定与 Inline Hook 使用同一张状态映射。
        entry.hookStatus = e.status;

        // 风险分级——与 Inline Hook 一致。
        if (e.status == KSWORD_ARK_KERNEL_HOOK_STATUS_SUSPICIOUS
            || e.status == KSWORD_ARK_KERNEL_HOOK_STATUS_PATCHED)
        {
            entry.riskLevel = QStringLiteral("Critical");
        }
        else
        {
            entry.riskLevel = QStringLiteral("Warning");
        }

        // 导入来源模块 + 目标模块。
        entry.detail = QString::fromStdWString(e.importModuleName)
            + QStringLiteral(" -> ")
            + QString::fromStdWString(e.targetModuleName);
        out.push_back(std::move(entry));
    }
}

// ----------------------------------------------------------------
// scanSsdtEntries：扫描 SSDT 和 ShadowSSDT。
// 服务例程不属于期望内核模块的条目视为可疑。
// ----------------------------------------------------------------

void KernelPatchHookAuditTab::scanSsdtEntries(
    std::vector<AuditEntry>& out,
    const std::shared_ptr<std::atomic_bool>& cancel,
    std::vector<audit::QueryIssue>& issues)
{
    if (cancel->load())
    {
        return;
    }

    const ksword::ark::DriverClient client;
    for (const bool shadow : {false, true})
    {
        if (cancel->load())
        {
            return;
        }
        const QString stage = shadow ? QStringLiteral("ShadowSSDT") : QStringLiteral("SSDT");
        const auto before = audit::QueryModules(); // 查询前冻结加载范围。
        const auto result = shadow ? client.enumerateShadowSsdt() : client.enumerateSsdt(0UL);
        const auto after = audit::QueryModules(); // 查询后排除卸载/重载后的旧范围。
        if (!audit::CheckQuery(issues, stage, result.io.ok,
            result.serviceTableBase != 0 && result.serviceCountFromTable != 0
                && result.entries.size() == result.returnedCount
                && result.returnedCount >= result.totalCount, result.io.ntStatus, result.io.win32Error))
        {
            continue;
        }
        bool unknown = false; // 无法定位的服务必须保留未知状态。
        for (const auto& source : result.entries)
        {
            if (cancel->load())
            {
                return;
            }
            const auto owner = audit::ResolveServiceOwner(source.serviceRoutineAddress,
                (source.flags & KSWORD_ARK_SSDT_ENTRY_FLAG_TABLE_ADDRESS_VALID) != 0,
                shadow, before, after);
            if (owner.ownership == audit::Ownership::Expected)
            {
                continue;
            }
            AuditEntry entry; // 导出源模块名不参与目标地址归属。
            entry.category = shadow ? audit::Category::ShadowSsdt : audit::Category::Ssdt;
            entry.moduleName = QString::fromStdString(owner.moduleName);
            entry.targetName = QString::fromStdString(source.serviceName);
            entry.address = source.serviceRoutineAddress;
            // 服务归属：统一判定按它区分高危（归属意外模块）与无法检查（归属无法确认）。
            entry.ownership = owner.ownership;
            entry.riskLevel = owner.ownership == audit::Ownership::Unknown
                ? QStringLiteral("Info") : QStringLiteral("Critical");
            entry.detail = owner.ownership == audit::Ownership::Unknown
                ? QStringLiteral("未验证") : QStringLiteral("#%1").arg(source.serviceIndex);
            unknown = unknown || owner.ownership == audit::Ownership::Unknown;
            out.push_back(std::move(entry));
        }
        if (unknown || !before.available || !after.available)
        {
            issues.push_back({stage, QStringLiteral("模块范围不可用或已变化"), after.status, 0});
        }
    }
}

// ----------------------------------------------------------------
// scanObjectTypeProcedures：扫描 ObjectType 方法指针完整性。
// riskFlags 非零的条目视为可疑。
// ----------------------------------------------------------------

void KernelPatchHookAuditTab::scanObjectTypeProcedures(
    std::vector<AuditEntry>& out,
    const std::shared_ptr<std::atomic_bool>& cancel,
    std::vector<audit::QueryIssue>& issues)
{
    if (cancel->load())
    {
        return;
    }

    const ksword::ark::DriverClient client;
    auto result = client.enumObjectTypeProcedures();
    if (!audit::CheckQuery(issues, QStringLiteral("ObjectType"), result.io.ok && !result.unsupported,
        !result.truncated && !result.skippedTypes && result.lastStatus >= 0
            && result.entries.size() == result.returnedCount
            && result.status == KSWORD_ARK_OBJECT_TYPE_TABLE_STATUS_OK
            && result.layoutState == KSWORD_ARK_OBJTYPE_LAYOUT_VALIDATED,
        result.lastStatus, result.io.win32Error))
    {
        return;
    }
    if (result.layoutState != KSWORD_ARK_OBJTYPE_LAYOUT_VALIDATED)
    {
        return; // 未验证的结构不得据此给出确定的劫持结论。
    }


    // 响应级状态不影响逐条判断——只要有 entries 就处理。
    for (const auto& e : result.entries)
    {
        if (cancel->load())
        {
            return;
        }
        // 只报告有风险标志的条目。
        if (e.riskFlags == KSWORD_ARK_DRIVER_INTEGRITY_RISK_NONE)
        {
            continue;
        }

        AuditEntry entry;
        entry.category = audit::Category::ObjectType;
        entry.moduleName = QString::fromStdWString(e.ownerModule);
        entry.targetName = QString::fromStdWString(e.typeName);
        entry.address = e.targetAddress;
        // 原始风险位：统一判定与 ObjectType 方法指针页同一规则（verdictLevelOf）。
        entry.riskFlags = e.riskFlags;

        // 有 detour 跳板的视为 Critical，其余 Warning。
        if (e.detourTargetAddress != 0
            || (e.riskFlags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_HIDDEN_HOOK) != 0)
        {
            entry.riskLevel = QStringLiteral("Critical");
        }
        else
        {
            entry.riskLevel = QStringLiteral("Warning");
        }

        // 节名和 detour 落点作为详情。
        entry.detail = QString::fromStdWString(e.sectionName);
        if (e.detourTargetAddress != 0)
        {
            entry.detail += QStringLiteral(" detour=")
                + hex64(e.detourTargetAddress);
        }
        out.push_back(std::move(entry));
    }
}

// ----------------------------------------------------------------
// scanDriverIntegrity：查询驱动 / IDT 完整性证据。
// riskFlags 非零的证据行追加。
// ----------------------------------------------------------------

void KernelPatchHookAuditTab::scanDriverIntegrity(
    std::vector<AuditEntry>& out,
    const std::shared_ptr<std::atomic_bool>& cancel,
    std::vector<audit::QueryIssue>& issues)
{
    if (cancel->load())
    {
        return;
    }

    const ksword::ark::DriverClient client;

    // queryDriverIntegrity 聚合 DriverObject/LDR/FastIo/CPU/IDT 证据。
    auto result = client.queryDriverIntegrity();

    if (!audit::CheckQuery(issues, QStringLiteral("Driver integrity"), result.io.ok && !result.unsupported,
        result.queryStatus == KSWORD_ARK_DRIVER_INTEGRITY_STATUS_OK && result.statusFlags == 0
            && result.entries.size() == result.returnedCount
            && result.returnedCount >= result.totalCount && result.lastStatus >= 0,
        result.lastStatus, result.io.win32Error))
    {
        return;
    }

    for (const auto& e : result.entries)
    {
        if (cancel->load())
        {
            return;
        }
        // 只报告有风险标志的行。
        if (e.riskFlags == KSWORD_ARK_DRIVER_INTEGRITY_RISK_NONE)
        {
            continue;
        }

        AuditEntry entry;
        entry.category = audit::Category::Integrity;
        entry.moduleName = QString::fromStdWString(e.ownerModule);
        entry.address = e.targetAddress;
        // 原始风险位：保存给风险说明与搜索使用。
        entry.riskFlags = e.riskFlags;

        // 判定在这里按共享判定表一次算好（风险位 + 置信度 + 证据类，与完整性页、风险中心同一规则）：
        // AuditEntry 不保存置信度与证据类，verdictLevelForEntry 对完整性行直接沿用这个预先算好的等级。
        entry.verdictLevel = ks::ui::integrity::verdictLevelOf(e.riskFlags, e.confidence, e.evidenceClass);

        // 风险列文字随统一判定：高危 Critical，可疑 / 提示 Warning，其余（检查没做成、只带跨驱动挂接）Info。
        if (entry.verdictLevel == ks::ui::VerdictLevel::Danger)
        {
            entry.riskLevel = QStringLiteral("Critical");
        }
        else if (entry.verdictLevel == ks::ui::VerdictLevel::Suspicious
            || entry.verdictLevel == ks::ui::VerdictLevel::Notice)
        {
            entry.riskLevel = QStringLiteral("Warning");
        }
        else
        {
            entry.riskLevel = QStringLiteral("Info");
        }

        entry.detail = QString::fromStdWString(e.detail);
        out.push_back(std::move(entry));
    }
}

// ================================================================
// 工具函数
// ================================================================

// hex64：格式化 64 位值为 "0x" 前缀十六进制。
QString KernelPatchHookAuditTab::hex64(const std::uint64_t value)
{
    return QStringLiteral("0x%1")
        .arg(value, 16, 16, QLatin1Char('0'));
}

// bytesToHex：字节向量转为空格分隔的十六进制（最多显示 16 字节）。
QString KernelPatchHookAuditTab::bytesToHex(
    const std::vector<std::uint8_t>& bytes)
{
    if (bytes.empty())
    {
        return {};
    }
    QString result;
    const int limit = std::min(static_cast<int>(bytes.size()), 16);
    for (int i = 0; i < limit; ++i)
    {
        if (i > 0)
        {
            result += QLatin1Char(' ');
        }
        result += QStringLiteral("%1")
            .arg(bytes[i], 2, 16, QLatin1Char('0'));
    }
    // 超过 16 字节时追加省略号。
    if (static_cast<int>(bytes.size()) > limit)
    {
        result += QStringLiteral("...");
    }
    return result;
}

// riskSortKey：Critical=0, Warning=1, Info=2。
int KernelPatchHookAuditTab::riskSortKey(const QString& risk)
{
    if (risk == QStringLiteral("Critical"))
    {
        return 0;
    }
    if (risk == QStringLiteral("Warning"))
    {
        return 1;
    }
    return 2;
}
