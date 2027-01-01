// ============================================================
// ProcessDetectionDriverIntegrity.cpp
// 作用：深度隐藏进程检测“R0 驱动对象与模块完整性”方法（KernelIntegrity）的采集。
// 为什么单独成文件：原先在 ProcessDetectionExtra.cpp 里用空驱动名调用一次 queryDriverIntegrity，
//                  R0 引用驱动对象必然失败，只能拿到一行“驱动对象引用失败”，实际一个驱动都没查。
// 现在的做法：
// - 驱动对象部分复用风险中心的逐驱动采集 ks::monitor::RunArkRiskDriverIntegritySweep：
//   枚举已加载内核模块，按“文件名去掉 .sys”逐个查询，只保留共享判定表定为可疑或高危的行；
//   提示级的行（派遣表指向 ntoskrnl / Wdf01000 等）留在驱动完整性页，不当作检测证据。
// - 可选全局变量（MmUnloadedDrivers、PiDDBCacheTable 摘要）与驱动无关，只单独查一次，不随每个驱动重复。
// 约定：只在检测后台线程调用；驱动访问只经 ArkDriverClient；状态原文用小写英文键值，证据分类沿用既有源串。
// ============================================================

#include "ProcessDetectionForensics.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../MonitorDock/ArkRiskDriverSweep.h" // 逐驱动采集与风险中心共用同一实现与判定表。

#include <QString>

#include <cstdint>
#include <string>
#include <utility>

namespace ksword::detection
{
    namespace
    {
        // kGlobalsQueryFlags：只请求可选全局变量行。不带 DRIVER_OBJECT，
        // R0 就不会按空名去引用驱动对象，也不会再产生“驱动对象引用失败”行。
        constexpr unsigned long kGlobalsQueryFlags = KSWORD_ARK_DRIVER_INTEGRITY_FLAG_OPTIONAL_GLOBALS;

        // kGlobalsQueryMaxRows：全局变量查询的行数预算。实际只有模块视图与全局变量共六行左右，
        // 给小预算让 R3 响应缓冲按小尺寸分配；被截断时状态记为不完整。
        constexpr unsigned long kGlobalsQueryMaxRows = 64UL;

        // kGlobalsUnverifiableMask：全局变量行上表示“没能解析出这个全局变量”的风险位（地址为 0 时 R0 写这两个位）。
        constexpr std::uint32_t kGlobalsUnverifiableMask =
            KSWORD_ARK_DRIVER_INTEGRITY_RISK_UNAVAILABLE | KSWORD_ARK_DRIVER_INTEGRITY_RISK_DYNDATA_UNAVAILABLE;

        // kGlobalsIncompleteStatusMask：全局变量地址解析到、但内容没检查全时 R0 写在行 statusFlags 上的位
        // （部分、不支持、截断、需要 PDB）。这些行的风险位为 0，只看风险位会把“没读全”当成“检查完整”；
        // 例如 PiDDBCacheTable 摘要目前不解析条目结构，R0 总会带 PARTIAL。
        constexpr std::uint32_t kGlobalsIncompleteStatusMask =
            KSWORD_ARK_DRIVER_INTEGRITY_STATUS_FLAG_PARTIAL
            | KSWORD_ARK_DRIVER_INTEGRITY_STATUS_FLAG_UNSUPPORTED
            | KSWORD_ARK_DRIVER_INTEGRITY_STATUS_FLAG_TRUNCATED
            | KSWORD_ARK_DRIVER_INTEGRITY_STATUS_FLAG_PDB_REQUIRED;

        // rowDetailText 作用：一行完整性证据的通用字段原文（与 CPU 完整性方法的证据同一格式）。
        // 调用方式：生成证据详情时调用；入参 row：R0 证据行；返回：详情原文（不翻译）。
        QString rowDetailText(const ark::DriverIntegrityEvidenceEntry& row)
        {
            return QStringLiteral("%1 | target=0x%2 | class=%3 | risk=0x%4 | CPU=%5:%6 | vector=%7 | status=%8")
                .arg(QString::fromStdWString(row.detail))
                .arg(row.targetAddress, 0, 16)
                .arg(row.evidenceClass)
                .arg(row.riskFlags, 0, 16)
                .arg(row.processorGroup)
                .arg(row.processorNumber)
                .arg(row.vector)
                .arg(row.entryStatus);
        }

        // appendDriverEvidence 作用：把逐驱动采集保留下来的一行（可疑或高危）追加为检测证据。
        // 调用方式：采集结束后逐行调用；入参 scan：检测结果；report：本方法回执；sweepRow：保留下来的行。
        // 返回：无；证据数计入 report.count。
        void appendDriverEvidence(
            ScanResult& scan,
            MethodReport& report,
            const ks::monitor::ArkRiskDriverSweepRow& sweepRow)
        {
            // evidence：一条检测证据；image 写被检查的驱动模块，目标所属模块与共享判定写进详情。
            Evidence evidence;
            evidence.methods = report.method;
            evidence.category = QStringLiteral("内核完整性证据");
            evidence.image = sweepRow.moduleName;
            evidence.objectAddress = sweepRow.evidence.objectAddress;
            evidence.detail = QStringLiteral("driver=%1 | owner=%2 | verdict=%3 | %4")
                .arg(sweepRow.moduleName)
                .arg(QString::fromStdWString(sweepRow.evidence.ownerModule))
                .arg(QString::fromLatin1(Ksword::Evidence::ArkRiskVerdictName(sweepRow.verdict)))
                .arg(rowDetailText(sweepRow.evidence));
            scan.evidence.append(std::move(evidence));
            ++report.count;
        }

        // GlobalsOutcome：可选全局变量查询的结果摘要。
        struct GlobalsOutcome final
        {
            bool transportOk = false; // transportOk：查询传输成功且驱动支持。
            bool complete = false;    // complete：两个全局变量都解析到、内容都检查完整（行状态位为 0），且响应没有截断。
            int rowCount = 0;         // rowCount：返回的全局变量行数（应为 2）。
            int resolvedCount = 0;    // resolvedCount：解析到地址、作为证据追加的全局变量行数。
            int partialCount = 0;     // partialCount：解析到地址但内容没检查全（行状态位非 0）的全局变量行数。
            long lastStatus = 0;      // lastStatus：响应里的最后状态，写进状态原文。
        };

        // readOptionalGlobals 作用：单独查一次可选全局变量，解析到的行追加为证据。
        // 调用方式：逐驱动采集之后调用；入参 client：驱动客户端；scan / report：检测结果与回执。
        // 返回：查询结果摘要（用于合成本方法状态与状态原文）。
        GlobalsOutcome readOptionalGlobals(const ark::DriverClient& client, ScanResult& scan, MethodReport& report)
        {
            // outcome：返回值；globals：R0 响应（模块基址传 0，只取全局变量行）。
            GlobalsOutcome outcome;
            const ark::DriverIntegrityResult globals = client.queryDriverIntegrity(
                std::wstring(),
                0U,
                kGlobalsQueryFlags,
                kGlobalsQueryMaxRows,
                KSWORD_ARK_DRIVER_INTEGRITY_DEFAULT_IDT_VECTORS);
            outcome.transportOk = globals.io.ok && !globals.unsupported;
            outcome.lastStatus = globals.lastStatus;
            if (!outcome.transportOk)
            {
                return outcome;
            }

            // allChecked：每个全局变量行都解析到地址，且内容检查完整。
            bool allChecked = true;
            for (const ark::DriverIntegrityEvidenceEntry& row : globals.entries)
            {
                // 同一次响应里还有以 0 为目标的模块视图行，它们不属于任何驱动，不作为证据。
                if (row.evidenceClass != KSWORD_ARK_DRIVER_INTEGRITY_CLASS_OPTIONAL_GLOBAL)
                {
                    continue;
                }
                ++outcome.rowCount;
                if ((row.riskFlags & kGlobalsUnverifiableMask) != 0U)
                {
                    // 没解析到这个全局变量：只影响完整性状态，不当作证据。
                    allChecked = false;
                    continue;
                }
                if ((row.statusFlags & kGlobalsIncompleteStatusMask) != 0U)
                {
                    // 地址解析到但内容没读全（缺结构偏移、读取失败、需要 PDB）：摘要仍作为证据保留，状态记为不完整。
                    allChecked = false;
                    ++outcome.partialCount;
                }

                // evidence：一个全局变量的摘要证据（与原先一样逐行追加）。
                Evidence evidence;
                evidence.methods = report.method;
                evidence.category = QStringLiteral("内核完整性证据");
                evidence.image = QString::fromStdWString(row.ownerModule);
                evidence.objectAddress = row.objectAddress;
                evidence.detail = rowDetailText(row);
                scan.evidence.append(std::move(evidence));
                ++report.count;
                ++outcome.resolvedCount;
            }
            // truncated：R0 响应是否被行数预算截断。
            const bool truncated = (globals.flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_TRUNCATED) != 0U;
            outcome.complete = allChecked && outcome.rowCount > 0 && !truncated;
            return outcome;
        }

        // sweepStatus 作用：逐驱动采集结果 → 本方法的基础状态。
        // 调用方式：采集结束（未取消）后调用；入参 sweep：采集结果；返回：状态。
        Status sweepStatus(const ks::monitor::ArkRiskDriverSweepResult& sweep)
        {
            if (sweep.unsupported || sweep.deviceMissing)
            {
                // 驱动没加载或不支持完整性查询：与原先“传输失败记不可用”一致。
                return Status::Unavailable;
            }
            if (!sweep.enumerated || !sweep.anyQuerySucceeded())
            {
                // 模块枚举失败，或每一次查询都失败：本方法没有拿到任何结果。
                return Status::Failed;
            }
            return sweep.partial() ? Status::Partial : Status::Complete;
        }
    }

    void ReadDriverObjectIntegrity(ScanResult& scan, MethodReport& report, const CancelCheck& stop)
    {
        // client：本方法共用的驱动客户端（栈构造，无单例）。
        const ark::DriverClient client;

        // ---- 第一步：逐个已加载驱动查询（两次查询之间检查取消） ----
        const ks::monitor::ArkRiskDriverSweepResult sweep = ks::monitor::RunArkRiskDriverIntegritySweep(client, stop);
        for (const ks::monitor::ArkRiskDriverSweepRow& sweepRow : sweep.rows)
        {
            appendDriverEvidence(scan, report, sweepRow);
        }
        // sweepIo：采集折成的状态原文（成功时为各项计数与耗时，失败时为第一次失败的原文）。
        const ark::IoResult sweepIo = ks::monitor::ArkRiskDriverSweepStatusIo(sweep);
        if (sweep.canceled || (stop && stop()))
        {
            report.status = Status::Cancelled;
            report.detail = QString::fromStdString(sweepIo.message);
            return;
        }
        report.status = sweepStatus(sweep);

        // ---- 第二步：可选全局变量只查一次（驱动不可用时不再发请求） ----
        GlobalsOutcome globals;
        if (report.status != Status::Unavailable)
        {
            globals = readOptionalGlobals(client, scan, report);
            if (report.status == Status::Complete && !globals.complete)
            {
                // 驱动部分完整但全局变量没查成：整体按不完整记。
                report.status = Status::Partial;
            }
        }

        // ---- 第三步：状态原文（小写英文键值，不翻译） ----
        report.detail = QStringLiteral("%1 | optional_globals rows=%2 resolved=%3 partial=%4 transport=%5 | status=0x%6")
            .arg(QString::fromStdString(sweepIo.message))
            .arg(globals.rowCount)
            .arg(globals.resolvedCount)
            .arg(globals.partialCount)
            .arg(globals.transportOk ? 1 : 0)
            .arg(static_cast<quint32>(globals.lastStatus), 8, 16, QLatin1Char('0'));
    }
}
