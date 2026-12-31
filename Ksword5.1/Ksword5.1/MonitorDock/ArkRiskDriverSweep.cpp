#include "ArkRiskDriverSweep.h"

// ============================================================
// ArkRiskDriverSweep.cpp
// 作用：ARK 风险中心“驱动完整性”来源的逐驱动采集实现（说明见头文件）。
// 为什么逐个查：完整性 IOCTL 一次只检查一个驱动对象；原先传空驱动名，R0 引用驱动对象必然失败，
//             派遣表 / FastIo / 设备链 / KLDR 对齐这些证据一条都到不了风险中心与首页。
// 状态原文只用小写英文键值（如 modules=12），不进界面翻译；日志原文是一条中文源串。
// ============================================================

#include "../../../shared/evidence/ArkRiskVerdictRules.h"

#include <QElapsedTimer>
#include <QSet>

#include <Psapi.h>

#include <cstddef>
#include <iterator>
#include <string>
#include <utility>

#pragma comment(lib, "Psapi.lib")

namespace ks::monitor
{
    namespace
    {
        // evidence：共享分析层的短别名，判定规则全部从这里取。
        namespace evidence = Ksword::Evidence;

        // R0 引用驱动对象失败时 lastStatus 的三种“没有这个名字的驱动对象”：
        // 导出库（如 hal.dll、ci.dll）、内核本体与服务名不同于文件名的驱动都会落到这里，属正常。
        constexpr long kStatusObjectNameNotFound = static_cast<long>(0xC0000034UL); // STATUS_OBJECT_NAME_NOT_FOUND
        constexpr long kStatusObjectPathNotFound = static_cast<long>(0xC000003AUL); // STATUS_OBJECT_PATH_NOT_FOUND
        constexpr long kStatusNotFound = static_cast<long>(0xC0000225UL);           // STATUS_NOT_FOUND

        // kSweepQueryFlags：只请求驱动对象相关证据（DriverObject、派遣表、FastIo、StartIo、设备链、KLDR 对齐）。
        // 不带 CPU / IDT（由“CPU 完整性”来源单独查一次），也不带服务与可选全局变量（它们到不了可疑）。
        constexpr unsigned long kSweepQueryFlags = KSWORD_ARK_DRIVER_INTEGRITY_FLAG_DRIVER_OBJECT;

        // kSweepFirstPassMaxRows：逐个驱动查询的首轮行数预算。一个驱动通常只有几十行
        // （DriverObject、KLDR 两行、28 个派遣、FastIo、StartIo 与少量设备），512 行足够；被截断时按默认预算重查。
        constexpr unsigned long kSweepFirstPassMaxRows = 512UL;

        // kUnverifiableRowMask：表示“这一项检查没做成”的风险位（不可用、查询失败、DynData 缺失、截断、布局未验证），
        // 与判定表里定为“无法检查”的位相同。驱动对象已引用时行上出现任一位，来源就标为不完整。
        constexpr std::uint32_t kUnverifiableRowMask =
            evidence::ArkRiskBits::kDriverUnavailable
            | evidence::ArkRiskBits::kDriverQueryFailed
            | evidence::ArkRiskBits::kDriverDynDataUnavailable
            | evidence::ArkRiskBits::kDriverTruncated
            | evidence::ArkRiskBits::kDriverLayoutUnverified;

        // kEnumerateAttempts：EnumDeviceDrivers 扩容重试的次数上限，避免模块数持续变化时无限循环。
        constexpr int kEnumerateAttempts = 4;

        // kInitialModuleCapacity：第一次枚举时准备的基址个数。
        constexpr std::size_t kInitialModuleCapacity = 1024U;

        // kModuleCapacitySlack：扩容时在系统要求的个数之上多留的基址个数。
        constexpr std::size_t kModuleCapacitySlack = 64U;

        // LoadedModuleName：一个待查的已加载模块。
        struct LoadedModuleName final
        {
            QString moduleName; // moduleName：模块文件名（如 disk.sys）。
            QString driverName; // driverName：传给 R0 的驱动名（去掉 .sys）。
        };

        // isDriverObjectMissingStatus 作用：判断 R0 的引用结果是否表示“没有这个名字的驱动对象”。
        // 调用方式：纯函数；入参 status：响应里的 lastStatus；返回 true 表示对象不存在（不计为失败）。
        bool isDriverObjectMissingStatus(const long status)
        {
            return status == kStatusObjectNameNotFound
                || status == kStatusObjectPathNotFound
                || status == kStatusNotFound;
        }

        // driverNameFromModule 作用：与驱动页模块证据同一规则——模块文件名去掉 .sys 后缀作为驱动名候选。
        // 调用方式：纯函数；入参 moduleName：模块文件名；返回：驱动名，可能为空。
        QString driverNameFromModule(const QString& moduleName)
        {
            // driverName：去掉首尾空白与 .sys 后缀后的名字。
            QString driverName = moduleName.trimmed();
            if (driverName.endsWith(QStringLiteral(".sys"), Qt::CaseInsensitive))
            {
                driverName.chop(4);
            }
            return driverName.trimmed();
        }

        // enumerateDriverBases 作用：取全部已加载内核模块基址，按需扩容避免被固定长度截断。
        // 调用方式：后台线程调用；入参 basesOut：输出基址数组；errorOut：失败时写入 Win32 错误码。
        // 返回：枚举成功为 true。
        bool enumerateDriverBases(std::vector<LPVOID>& basesOut, unsigned long& errorOut)
        {
            basesOut.assign(kInitialModuleCapacity, nullptr);
            for (int attempt = 0; attempt < kEnumerateAttempts; ++attempt)
            {
                // bufferBytes：本次传给系统的缓冲字节数；bytesNeeded：系统实际需要的字节数。
                const DWORD bufferBytes = static_cast<DWORD>(basesOut.size() * sizeof(LPVOID));
                DWORD bytesNeeded = 0;
                if (::EnumDeviceDrivers(basesOut.data(), bufferBytes, &bytesNeeded) == FALSE)
                {
                    errorOut = ::GetLastError();
                    return false;
                }
                if (bytesNeeded <= bufferBytes)
                {
                    basesOut.resize(bytesNeeded / sizeof(LPVOID));
                    return true;
                }
                // 模块比缓冲多：按系统要求的个数再多留一些，下一轮重试。
                basesOut.assign(bytesNeeded / sizeof(LPVOID) + kModuleCapacitySlack, nullptr);
            }
            errorOut = ERROR_INSUFFICIENT_BUFFER;
            return false;
        }

        // enumerateLoadedModuleNames 作用：枚举已加载内核模块的文件名，按驱动名去重。
        // 调用方式：后台线程调用；入参 namesOut：输出模块列表；errorOut：失败时写入 Win32 错误码。
        // 返回：至少得到一个带名字的模块时为 true。
        bool enumerateLoadedModuleNames(std::vector<LoadedModuleName>& namesOut, unsigned long& errorOut)
        {
            namesOut.clear();
            errorOut = 0;
            // bases：系统返回的模块基址。
            std::vector<LPVOID> bases;
            if (!enumerateDriverBases(bases, errorOut))
            {
                return false;
            }

            // seenDriverNames：已加入列表的驱动名（小写），同名模块只查一次。
            QSet<QString> seenDriverNames;
            // lastNameError：最近一次取模块名失败的错误码，一个名字都没取到时作为失败原因。
            DWORD lastNameError = ERROR_SUCCESS;
            for (LPVOID base : bases)
            {
                if (base == nullptr)
                {
                    continue;
                }
                // baseName：模块文件名缓冲；nameLength：写入的字符数（不含结尾 0）。
                wchar_t baseName[MAX_PATH] = {};
                const DWORD nameLength = ::GetDeviceDriverBaseNameW(
                    base,
                    baseName,
                    static_cast<DWORD>(std::size(baseName)));
                if (nameLength == 0)
                {
                    lastNameError = ::GetLastError();
                    continue;
                }

                // name：本模块的文件名与驱动名；驱动名为空或已查过时跳过。
                LoadedModuleName name;
                name.moduleName = QString::fromWCharArray(baseName, static_cast<qsizetype>(nameLength));
                name.driverName = driverNameFromModule(name.moduleName);
                if (name.driverName.isEmpty())
                {
                    continue;
                }
                const QString dedupKey = name.driverName.toLower();
                if (seenDriverNames.contains(dedupKey))
                {
                    continue;
                }
                seenDriverNames.insert(dedupKey);
                namesOut.push_back(std::move(name));
            }
            if (namesOut.empty())
            {
                errorOut = lastNameError;
                return false;
            }
            return true;
        }

        // isDuplicateKldrRow 作用：判断一行 DRIVER_SECTION 证据是否只是同一 KLDR 条目的 PS_LOADED_MODULES 行的重复。
        // 说明：R0 对同一个 KLDR 条目用同一组风险位写两行（PsLoadedModuleList 视角与 DriverSection 视角），
        //      两行都按“可疑”入列会让一次尺寸 / 基址不符在风险中心与首页计成两项；只保留 PS_LOADED_MODULES 那一行。
        // 入参 row：待判断的行；queried：同一次查询的全部行。返回：true 表示应跳过这一行。
        bool isDuplicateKldrRow(
            const ksword::ark::DriverIntegrityEvidenceEntry& row,
            const ksword::ark::DriverIntegrityResult& queried)
        {
            if (row.evidenceClass != KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DRIVER_SECTION || row.kldrEntryAddress == 0U)
            {
                return false;
            }
            // other：同一次查询里的另一行；同一 KLDR 条目、同一组风险位的 PS_LOADED_MODULES 行存在即为重复。
            for (const ksword::ark::DriverIntegrityEvidenceEntry& other : queried.entries)
            {
                if (other.evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_PS_LOADED_MODULES
                    && other.kldrEntryAddress == row.kldrEntryAddress
                    && other.riskFlags == row.riskFlags)
                {
                    return true;
                }
            }
            return false;
        }

        // appendAttentionRows 作用：把一次查询里判定达到可疑或高危的行加入结果，提示级只计数；同一 KLDR 条目的重复行只算一次。
        // 调用方式：查询成功且驱动对象已引用时调用；入参 result：累加目标；loadedModule：本模块；queried：查询结果。
        // 返回：无。
        void appendAttentionRows(
            ArkRiskDriverSweepResult& result,
            const LoadedModuleName& loadedModule,
            const ksword::ark::DriverIntegrityResult& queried)
        {
            // driverHasUnverifiable：本驱动是否有检查没做成的行（只计一次驱动数）。
            bool driverHasUnverifiable = false;
            for (const ksword::ark::DriverIntegrityEvidenceEntry& row : queried.entries)
            {
                if (row.riskFlags == 0U)
                {
                    continue;
                }
                if (isDuplicateKldrRow(row, queried))
                {
                    // 同一 KLDR 条目的第二行：判定与 PS_LOADED_MODULES 行相同，不重复入列也不重复计数。
                    continue;
                }
                if ((row.riskFlags & kUnverifiableRowMask) != 0U)
                {
                    // 驱动对象已引用但这一项检查没做成（不论这一行最终判成什么）：来源要标为不完整，
                    // 不能把“没查成”当成“查过且干净”。
                    ++result.unverifiableRowCount;
                    driverHasUnverifiable = true;
                }
                // verdict：与驱动完整性页同一张判定表（判定表下限与分数判定取更严重者）。
                const evidence::ArkRiskVerdict verdict = evidence::ClassifyArkDriverIntegrityRow(
                    row.riskFlags, row.confidence, row.evidenceClass);
                if (!evidence::ArkRiskVerdictNeedsAttention(verdict))
                {
                    // 提示级的行留在驱动完整性页，不进风险中心（否则每个驱动二十多行派遣表提示会淹没列表）。
                    if (evidence::ArkRiskVerdictIsFlagged(verdict))
                    {
                        ++result.noticeRowCount;
                    }
                    continue;
                }
                // sweepRow：保留下来的一行证据。
                ArkRiskDriverSweepRow sweepRow;
                sweepRow.moduleName = loadedModule.moduleName;
                sweepRow.driverName = loadedModule.driverName;
                sweepRow.evidence = row;
                sweepRow.verdict = verdict;
                result.rows.push_back(std::move(sweepRow));
            }
            if (driverHasUnverifiable)
            {
                ++result.unverifiableDriverCount;
            }
        }

        // appendStatusCount 作用：向状态原文追加一个“键=值”字段（键为小写英文，不进界面翻译）。
        // 调用方式：ArkRiskDriverSweepStatusIo 拼接原文时调用；入参 text：原文；key：带等号的键；value：计数。
        void appendStatusCount(std::string& text, const char* key, const long long value)
        {
            text.push_back(' ');
            text += key;
            text += std::to_string(value);
        }
    }

    bool ArkRiskDriverSweepResult::anyQuerySucceeded() const
    {
        // 每次传输失败只计一次 failedCount，因此发起数多于失败数即至少一次成功。
        return queriedCount > failedCount;
    }

    bool ArkRiskDriverSweepResult::partial() const
    {
        // 查询失败、引用失败、响应截断、已引用驱动上有检查没做成的行，或查询都成功却一个驱动对象都没引用到，
        // 都说明覆盖不完整（没有同名驱动对象的模块属正常，不在这里计）。
        return failedCount > 0
            || referenceFailedCount > 0
            || truncatedCount > 0
            || unverifiableRowCount > 0
            || (anyQuerySucceeded() && resolvedCount == 0);
    }

    ArkRiskDriverSweepResult RunArkRiskDriverIntegritySweep(
        const ksword::ark::DriverClient& client,
        const std::function<bool()>& canceled)
    {
        // result：返回值；timer：整轮耗时计时器。
        ArkRiskDriverSweepResult result;
        QElapsedTimer timer;
        timer.start();

        // ---- 第一步：枚举已加载内核模块 ----
        std::vector<LoadedModuleName> modules;
        result.enumerated = enumerateLoadedModuleNames(modules, result.enumerateError);
        result.moduleCount = static_cast<int>(modules.size());
        if (!result.enumerated)
        {
            result.elapsedMs = timer.elapsed();
            return result;
        }

        // ---- 第二步：逐个模块查询完整性，两次查询之间检查取消 ----
        for (const LoadedModuleName& loadedModule : modules)
        {
            if (canceled && canceled())
            {
                result.canceled = true;
                break;
            }
            // queried：本模块的完整性查询结果（模块基址传 0：没有驱动对象时不拿模块基址去比 KLDR，避免误报尺寸不符）。
            // 先按小预算查询（响应缓冲按行数预算分配，几百个驱动逐个查也不会每次清零 4 MiB）；
            // 被截断的少数驱动（设备很多）再按默认预算重查一次，保证不因预算漏掉行。
            const std::wstring driverName = loadedModule.driverName.toStdWString(); // driverName：本模块的驱动对象名。
            ksword::ark::DriverIntegrityResult queried = client.queryDriverIntegrity(
                driverName,
                0U,
                kSweepQueryFlags,
                kSweepFirstPassMaxRows,
                KSWORD_ARK_DRIVER_INTEGRITY_DEFAULT_IDT_VECTORS);
            if (queried.io.ok && (queried.flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_TRUNCATED) != 0U)
            {
                queried = client.queryDriverIntegrity(
                    driverName,
                    0U,
                    kSweepQueryFlags,
                    KSWORD_ARK_DRIVER_INTEGRITY_DEFAULT_MAX_ROWS,
                    KSWORD_ARK_DRIVER_INTEGRITY_DEFAULT_IDT_VECTORS);
            }
            ++result.queriedCount;

            if (!queried.io.ok)
            {
                // 传输或协议失败：记下第一次的结果；不支持或设备打不开时后面的查询也不会成功，直接停止。
                if (result.failedCount == 0)
                {
                    result.firstFailureIo = queried.io;
                }
                ++result.failedCount;
                if (queried.unsupported)
                {
                    result.unsupported = true;
                    break;
                }
                if (queried.io.deviceOpenFailed)
                {
                    result.deviceMissing = true;
                    break;
                }
                continue;
            }

            if ((queried.flags & KSWORD_ARK_DRIVER_INTEGRITY_RISK_TRUNCATED) != 0U)
            {
                ++result.truncatedCount;
            }
            if (queried.lastStatus < 0)
            {
                // 驱动对象没有引用到：其余行只是以 0 为目标的模块视图，不属于任何驱动，不参与判定。
                if (isDriverObjectMissingStatus(queried.lastStatus))
                {
                    ++result.noDriverObjectCount;
                }
                else
                {
                    ++result.referenceFailedCount;
                }
                continue;
            }
            ++result.resolvedCount;
            appendAttentionRows(result, loadedModule, queried);
        }

        result.elapsedMs = timer.elapsed();
        return result;
    }

    ksword::ark::IoResult ArkRiskDriverSweepStatusIo(const ArkRiskDriverSweepResult& sweep)
    {
        // io：返回的来源状态。
        ksword::ark::IoResult io;
        if (!sweep.enumerated)
        {
            // 枚举失败：没有可查的模块，来源记为查询失败，错误码写枚举失败的原因。
            io.ok = false;
            io.win32Error = sweep.enumerateError;
            io.message = "enum_device_drivers_failed";
            appendStatusCount(io.message, "error=", static_cast<long long>(sweep.enumerateError));
            return io;
        }
        if (!sweep.anyQuerySucceeded())
        {
            // 一次都没成功：沿用第一次失败的结果（含“不支持”“设备打不开”的错误码与原文）。
            io = sweep.firstFailureIo;
            io.ok = false;
            return io;
        }

        // 至少一次成功：来源记为成功，原文写各项计数，供状态悬停提示与导出核对。
        io.ok = true;
        io.win32Error = ERROR_SUCCESS;
        io.message = "driver_sweep";
        appendStatusCount(io.message, "modules=", sweep.moduleCount);
        appendStatusCount(io.message, "queried=", sweep.queriedCount);
        appendStatusCount(io.message, "resolved=", sweep.resolvedCount);
        appendStatusCount(io.message, "no_driver_object=", sweep.noDriverObjectCount);
        appendStatusCount(io.message, "reference_failed=", sweep.referenceFailedCount);
        appendStatusCount(io.message, "failed=", sweep.failedCount);
        appendStatusCount(io.message, "truncated=", sweep.truncatedCount);
        appendStatusCount(io.message, "unverifiable_rows=", sweep.unverifiableRowCount);
        appendStatusCount(io.message, "unverifiable_drivers=", sweep.unverifiableDriverCount);
        appendStatusCount(io.message, "attention_rows=", static_cast<long long>(sweep.rows.size()));
        appendStatusCount(io.message, "notice_rows=", sweep.noticeRowCount);
        appendStatusCount(io.message, "elapsed_ms=", sweep.elapsedMs);
        return io;
    }

    QString ArkRiskDriverSweepLogText(const ArkRiskDriverSweepResult& sweep)
    {
        // 一条日志写清本轮规模与耗时，逐驱动查询的耗时需要真机读数，日志是唯一的记录处。
        return QStringLiteral("[MonitorDock] 驱动完整性逐个查询：模块 %1 个，已查询 %2 个，引用到驱动对象 %3 个，查询失败 %4 个，记录 %5 行，耗时 %6 毫秒")
            .arg(sweep.moduleCount)
            .arg(sweep.queriedCount)
            .arg(sweep.resolvedCount)
            .arg(sweep.failedCount)
            .arg(static_cast<qulonglong>(sweep.rows.size()))
            .arg(sweep.elapsedMs);
    }
}
