// KernelPatchHookAuditScan.cpp
// 作用：统一内核修改审计页的后台子扫描（Inline Hook、IAT/EAT、SSDT/ShadowSSDT、
//      ObjectType 方法指针、驱动完整性）与格式化工具函数。
// 说明：
// - 从 KernelPatchHookAuditTab.cpp 原样拆出，函数全部为 static，不访问页面成员，可在后台线程调用；
// - 每条结果除原有显示字段外，还保存判定所需的原始字段（hookStatus / ownership / riskFlags），
//   统一判定等级由后台线程在全部子扫描结束后调用 verdictLevelForEntry 计算；
//   驱动完整性行需要置信度与证据类（AuditEntry 不保存），在子扫描里按共享判定表预先算好，verdictLevelForEntry 沿用；
// - 驱动完整性子扫描逐个已加载驱动查询（复用 MonitorDock/ArkRiskDriverSweep），CPU / IDT 单独查一次；
// - 不访问语言管理器与主题：中文原因保存为源文本，显示时才翻译。

#include "KernelPatchHookAuditTab.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../Framework.h"
#include "../MonitorDock/ArkRiskDriverSweep.h" // 驱动完整性子扫描复用风险中心的逐驱动采集。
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
// scanDriverIntegrity：查询 CPU / IDT 完整性与逐个驱动的完整性证据。
// - CPU / IDT：一次查询（不带驱动名，R0 只采 CPU 证据），riskFlags 非零的行全部追加；
// - 驱动对象：复用风险中心的逐驱动采集 ks::monitor::RunArkRiskDriverIntegritySweep，
//   每个已加载模块按“文件名去掉 .sys”单独查询，只追加共享判定表定为可疑或高危的行；
//   提示级的行（例如派遣表槽位指向 ntoskrnl / Wdf01000）每个驱动二十多行，留在驱动完整性页查看。
// - 原先无参调用 queryDriverIntegrity()：驱动名为空，R0 引用驱动对象必然失败，
//   驱动部分只能拿到一行“驱动对象引用失败”，实际一个驱动都没查。
// - 两部分合计为“驱动完整性”一个来源：都失败记“查询失败”，任一部分失败或覆盖不完整记“查询结果不完整”。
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

    // integrityStage：本来源在 QueryIssue 里的稳定名，页面显示时换成“驱动完整性”（见 Verdict.cpp）。
    const QString integrityStage = QStringLiteral("Driver integrity");
    // client：栈构造的驱动客户端（无单例），CPU 查询与逐驱动查询共用。
    const ksword::ark::DriverClient client;
    // sweepEvent：本次驱动完整性子扫描的日志事件，同一轮只用这一个。
    kLogEvent sweepEvent;

    // appendIntegrityRow 作用：把一行完整性证据转成审计条目，CPU 行与逐驱动行共用同一套判定与风险列文字。
    // 调用方式：本函数内部调用；入参 e：R0 证据行；checkedModule：被逐个查询的驱动模块文件名（CPU 行传空）。
    // 返回：无，条目直接追加到 out。
    const auto appendIntegrityRow = [&out](
        const ksword::ark::DriverIntegrityEvidenceEntry& e,
        const QString& checkedModule)
    {
        AuditEntry entry;
        entry.category = audit::Category::Integrity;
        // moduleName：证据目标地址所在的模块（与原先一致）；targetName：被检查的驱动，CPU 行为空。
        entry.moduleName = QString::fromStdWString(e.ownerModule);
        entry.targetName = checkedModule;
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
    };

    // ---- 第一部分：CPU / IDT 完整性（一次查询，与风险中心“CPU 完整性”来源同一请求） ----
    const ksword::ark::DriverIntegrityResult cpuResult = client.queryKernelCpuIntegrity();
    // cpuTransportOk：CPU 查询传输成功且驱动支持；cpuComplete：响应完整、没有截断或部分失败。
    const bool cpuTransportOk = cpuResult.io.ok && !cpuResult.unsupported;
    const bool cpuComplete = cpuResult.queryStatus == KSWORD_ARK_DRIVER_INTEGRITY_STATUS_OK
        && cpuResult.statusFlags == 0
        && cpuResult.entries.size() == cpuResult.returnedCount
        && cpuResult.returnedCount >= cpuResult.totalCount
        && cpuResult.lastStatus >= 0;
    if (cpuTransportOk)
    {
        for (const auto& e : cpuResult.entries)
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
            appendIntegrityRow(e, QString());
        }
    }
    if (cancel->load())
    {
        return;
    }

    // ---- 第二部分：逐个已加载驱动查询（串行数百次 IOCTL，两次查询之间检查取消） ----
    const ks::monitor::ArkRiskDriverSweepResult sweep = ks::monitor::RunArkRiskDriverIntegritySweep(
        client,
        [&cancel]()
        {
            return cancel->load();
        });
    // 已查到的可疑 / 高危行即使本轮被取消也保留（与其它子扫描取消时保留已追加的结果一致）。
    for (const ks::monitor::ArkRiskDriverSweepRow& sweepRow : sweep.rows)
    {
        appendIntegrityRow(sweepRow.evidence, sweepRow.moduleName);
    }
    if (sweep.canceled)
    {
        // 取消：整轮审计标为已取消，覆盖缺口不再单独记录。
        return;
    }

    // 一条日志记下规模与耗时：逐驱动查询的真机耗时只能从这里读到。
    info << sweepEvent
        << QStringLiteral("[KernelPatchHookAudit] 驱动完整性逐个查询：模块 %1 个，已查询 %2 个，引用到驱动对象 %3 个，查询失败 %4 个，可疑及以上 %5 行，提示 %6 行，耗时 %7 毫秒")
            .arg(sweep.moduleCount)
            .arg(sweep.queriedCount)
            .arg(sweep.resolvedCount)
            .arg(sweep.failedCount)
            .arg(static_cast<qulonglong>(sweep.rows.size()))
            .arg(sweep.noticeRowCount)
            .arg(sweep.elapsedMs)
        << eol;

    // ---- 来源状态：两部分合成“驱动完整性”一个来源 ----
    // sweepTransportOk：已取得模块列表且至少一次逐驱动查询传输成功；sweepIo：逐驱动采集折成的状态（含错误码）。
    const bool sweepTransportOk = sweep.enumerated && sweep.anyQuerySucceeded();
    const ksword::ark::IoResult sweepIo = ks::monitor::ArkRiskDriverSweepStatusIo(sweep);
    if (!cpuTransportOk && !sweepTransportOk)
    {
        // 两部分都失败：记“查询失败”，CPU 与逐驱动各留一条错误码供悬停诊断（同一来源名只计一个失败来源）。
        audit::CheckQuery(issues, integrityStage, false, false, cpuResult.lastStatus, cpuResult.io.win32Error);
        audit::CheckQuery(issues, integrityStage, false, false, sweepIo.ntStatus, sweepIo.win32Error);
        return;
    }
    // 至少一部分成功：失败或不完整的部分只记“查询结果不完整”，不让本来源被算成整体失败。
    audit::CheckQuery(issues, integrityStage, true, cpuTransportOk && cpuComplete,
        cpuResult.lastStatus, cpuResult.io.win32Error);
    audit::CheckQuery(issues, integrityStage, true, sweepTransportOk && !sweep.partial(),
        sweepIo.ntStatus, sweepIo.win32Error);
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
