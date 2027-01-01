// ============================================================
// KswordMemoryDumpParser.cpp
// 作用：
// - 实现 KMDUMP1 进程内存转储的识别与解析（布局见 KswordMemoryDumpParser.h）；
// - 逐个区域顺序走读：每个区域先校验区域头与数据长度是否完整落在文件内，
//   再把区域属性写进“内存区域”表，把区域字节登记为可按地址重读的捕获范围；
// - 任何越界、溢出或超上限都只会停止走读并写入诊断，不会越界读取，也不会抛出。
// ============================================================

#include "KswordMemoryDumpParser.h"

#include "DumpMemoryReader.h"
#include "MinidumpCodeText.h"
#include "MinidumpParser.Internal.h"

#include <QDateTime>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <limits>
#include <utility>

namespace ks::minidump
{
    namespace
    {
        using namespace detail;

        // KmdumpFileHeader：KMDUMP1 文件头，字段顺序与宽度必须和写入方的 DumpFileHeader 完全一致。
        struct KmdumpFileHeader
        {
            char magic[8];                    // magic：签名 "KMDUMP1" 加结尾 0 字节。
            std::uint32_t version;            // version：格式版本，当前只有 1。
            std::uint32_t pid;                // pid：被导出进程的 PID。
            std::uint64_t timestamp100ns;     // timestamp100ns：导出时刻的 UTC FILETIME（100ns 单位）。
            std::uint32_t regionCount;        // regionCount：写入方统计的有数据区域数，仅作核对参考。
            std::uint32_t reserved;           // reserved：保留字段，写入方恒为 0。
        };

        // KmdumpRegionHeader：每个区域的区域头，紧跟其后的是 dumpedBytes 字节原始内存。
        struct KmdumpRegionHeader
        {
            std::uint64_t baseAddress;        // baseAddress：区域起始虚拟地址。
            std::uint64_t declaredRegionSize; // declaredRegionSize：导出时查询到的区域大小。
            std::uint64_t dumpedBytes;        // dumpedBytes：实际写入文件的字节数。
            std::uint32_t protect;            // protect：PAGE_* 保护属性。
            std::uint32_t state;              // state：MEM_COMMIT 等状态。
            std::uint32_t type;               // type：MEM_IMAGE/MAPPED/PRIVATE 类型。
            std::uint32_t reserved;           // reserved：保留字段。
        };

        // 布局断言：一旦写入方或这里的结构体被改动导致布局不一致，编译期直接失败。
        // 文件头 32 字节：version 在 8、timestamp100ns 在 16、regionCount 在 24。
        static_assert(sizeof(KmdumpFileHeader) == 32);
        static_assert(offsetof(KmdumpFileHeader, version) == 8);
        static_assert(offsetof(KmdumpFileHeader, timestamp100ns) == 16);
        static_assert(offsetof(KmdumpFileHeader, regionCount) == 24);
        // 区域头 40 字节：dumpedBytes 在 16、protect 在 24。
        static_assert(sizeof(KmdumpRegionHeader) == 40);
        static_assert(offsetof(KmdumpRegionHeader, dumpedBytes) == 16);
        static_assert(offsetof(KmdumpRegionHeader, protect) == 24);

        // kKmdumpMagic：完整 8 字节签名，含结尾 0 字节。
        constexpr char kKmdumpMagic[8] = { 'K', 'M', 'D', 'U', 'M', 'P', '1', '\0' };
        // kSupportedVersion：本解析器能读取的唯一格式版本。
        constexpr std::uint32_t kSupportedVersion = 1;
        // kMaxKmdumpRegions：区域记录解析上限，与其它列表共用上限，防止畸形文件拖垮界面。
        constexpr std::uint64_t kMaxKmdumpRegions = kMaxListEntries;
        // kFileTimeUnixEpoch：1970-01-01 对应的 FILETIME 值（100ns 单位）。
        constexpr std::uint64_t kFileTimeUnixEpoch = 116444736000000000ULL;

        // kmdumpSourceText 作用：返回区域与捕获范围的来源说明（中文规范文本，渲染层按整串翻译）。
        QString kmdumpSourceText()
        {
            return QStringLiteral("KSword 进程内存转储");
        }

        // saturatingAdd 作用：无符号加法，溢出时停在最大值，避免畸形字节数累计绕回。
        // 传入 left/right 两个加数；返回饱和后的和。
        std::uint64_t saturatingAdd(const std::uint64_t left, const std::uint64_t right)
        {
            const std::uint64_t maximum = (std::numeric_limits<std::uint64_t>::max)();
            return right > maximum - left ? maximum : left + right;
        }

        // fileTimeText 作用：把 UTC FILETIME 转成本地时间文本。
        // 传入 fileTime100ns：FILETIME 数值；早于 1970 年（含 0）时返回空串。
        QString fileTimeText(const std::uint64_t fileTime100ns)
        {
            if (fileTime100ns < kFileTimeUnixEpoch)
            {
                return QString();
            }
            // milliseconds：自 1970 年起的毫秒数；u64 除以 10000 后必定落在 qint64 范围内。
            const std::uint64_t milliseconds = (fileTime100ns - kFileTimeUnixEpoch) / 10000ULL;
            return QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(milliseconds))
                .toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
        }

        // appendRegionRow 作用：受展示行数上限约束地追加一行内存区域，并累计区域总数。
        // 传入 result：输出结构；entry：待追加的区域行。
        void appendRegionRow(DumpParseResult& result, MemoryRegionEntry entry)
        {
            ++result.memoryRegionTotal;
            if (result.memoryRegionShown >= kMaxMemoryRows)
            {
                return;
            }
            ++result.memoryRegionShown;
            result.memoryRegions.push_back(std::move(entry));
        }
    }

    bool IsKswordMemoryDump(const DumpFileView& view)
    {
        // magic：文件首 8 字节；文件不足 8 字节时 at 返回空指针。
        const unsigned char* const magic = view.at(0, sizeof(kKmdumpMagic));
        return magic != nullptr && std::memcmp(magic, kKmdumpMagic, sizeof(kKmdumpMagic)) == 0;
    }

    void ParseKswordMemoryDump(const DumpFileView& view, DumpParseResult& result)
    {
        result.kind = DumpKind::KswordProcessMemory;
        result.recognized = true;
        // 文件没有记录目标架构；按 x64 进程处理，内存查看器只把它当默认反汇编宽度。
        result.pointerSize = 8;

        // ---------- 1) 文件头 ----------
        KmdumpFileHeader header{};
        if (!view.readStruct(0, &header))
        {
            result.errorText = QStringLiteral("文件不足 32 字节，读不到 KSword 进程内存转储的文件头，文件可能被截断。");
            return;
        }
        if (header.version != kSupportedVersion)
        {
            result.errorText = QStringLiteral("KSword 进程内存转储的格式版本 %1 不受支持，当前只能读取版本 1。")
                .arg(header.version);
            return;
        }

        // ---------- 2) 顺序走读区域 ----------
        // memory：虚拟地址 → 文件偏移索引；finalize 时再按文件边界复核一次并排序。
        DumpMemoryReader memory;
        // offset：当前区域头在文件中的偏移，从文件头之后开始。
        std::uint64_t offset = sizeof(KmdumpFileHeader);
        std::uint64_t regionRecords = 0;    // regionRecords：已完整读取的区域记录数（含无数据的记录）。
        std::uint64_t dataRegions = 0;      // dataRegions：保存了字节的区域数，用于与文件头核对。
        std::uint64_t savedBytes = 0;       // savedBytes：全部区域实际保存的字节数（饱和累计）。
        std::uint64_t unsavedBytes = 0;     // unsavedBytes：区域大小中没有保存下来的部分（饱和累计）。
        std::uint64_t previousEnd = 0;      // previousEnd：已读区域中最大的结束地址，用于检测重叠。
        std::uint64_t overlapCount = 0;     // overlapCount：与前面区域地址重叠的区域数。
        std::uint64_t invalidRangeCount = 0; // invalidRangeCount：基址加大小溢出、无法按地址查看的区域数。
        std::uint64_t oversizedCount = 0;   // oversizedCount：保存字节数大于区域大小的区域数。

        while (offset < view.size)
        {
            // remaining：当前偏移之后还剩多少字节；循环条件保证不为 0。
            const std::uint64_t remaining = view.size - offset;
            if (regionRecords >= kMaxKmdumpRegions)
            {
                result.diagnostics.append(
                    QStringLiteral("内存区域记录超过 %1 条，其余记录已跳过。").arg(kMaxKmdumpRegions));
                break;
            }
            if (remaining < sizeof(KmdumpRegionHeader))
            {
                result.diagnostics.append(
                    QStringLiteral("文件末尾剩余 %1 字节，不足一个区域头，已跳过；文件可能被截断。").arg(remaining));
                break;
            }

            // region：当前区域头；上面已确认剩余字节足够，readStruct 仍会再做一次边界检查。
            KmdumpRegionHeader region{};
            if (!view.readStruct(offset, &region))
            {
                break;
            }
            // dataOffset/dataRemaining：区域数据的文件偏移与区域头之后的剩余字节数。
            const std::uint64_t dataOffset = offset + sizeof(KmdumpRegionHeader);
            const std::uint64_t dataRemaining = remaining - sizeof(KmdumpRegionHeader);
            if (region.dumpedBytes > dataRemaining)
            {
                // 下一个区域头的位置取决于本区域的数据长度；长度不可信时后面的内容都无法定位。
                result.diagnostics.append(
                    QStringLiteral("第 %1 个区域（基址 %2）记录保存了 %3 字节，文件只剩 %4 字节；该区域及之后的内容已跳过，文件可能被截断。")
                        .arg(regionRecords + 1)
                        .arg(detail::Hex(region.baseAddress))
                        .arg(region.dumpedBytes)
                        .arg(dataRemaining));
                break;
            }
            ++regionRecords;

            // spanBytes：区域在地址空间里占用的长度，取区域大小与保存字节数中较大者做溢出与重叠检查。
            const std::uint64_t spanBytes = (std::max)(region.declaredRegionSize, region.dumpedBytes);
            const bool rangeValid =
                spanBytes <= (std::numeric_limits<std::uint64_t>::max)() - region.baseAddress;
            if (!rangeValid)
            {
                ++invalidRangeCount;
            }
            else
            {
                // 写入方按地址升序导出；出现回退说明区域重叠，查看器会以先找到的区域为准。
                if (regionRecords > 1 && region.baseAddress < previousEnd)
                {
                    ++overlapCount;
                }
                previousEnd = (std::max)(previousEnd, region.baseAddress + spanBytes);
            }
            if (region.dumpedBytes > region.declaredRegionSize)
            {
                ++oversizedCount;
            }
            else
            {
                unsavedBytes = saturatingAdd(unsavedBytes, region.declaredRegionSize - region.dumpedBytes);
            }

            // 区域属性进“内存区域”表；状态/保护/类型用与 MDMP 内存信息列表相同的常量名文本。
            MemoryRegionEntry entry{};
            entry.base = region.baseAddress;
            entry.size = region.declaredRegionSize;
            entry.state = MemoryStateText(region.state);
            entry.protect = MemoryProtectText(region.protect);
            entry.type = MemoryTypeText(region.type);
            entry.source = kmdumpSourceText();
            appendRegionRow(result, std::move(entry));

            // 有数据的区域登记为可按地址重读的捕获范围；地址溢出的区域只列属性，不提供字节。
            if (region.dumpedBytes > 0)
            {
                ++dataRegions;
                savedBytes = saturatingAdd(savedBytes, region.dumpedBytes);
                if (rangeValid)
                {
                    memory.addRange(region.baseAddress, dataOffset, region.dumpedBytes, kmdumpSourceText());
                }
            }

            // 前进到下一个区域头：dumpedBytes 不超过 dataRemaining，相加不会越过文件末尾也不会溢出。
            offset = dataOffset + region.dumpedBytes;
        }

        if (regionRecords == 0)
        {
            result.errorText = QStringLiteral("文件里没有任何内存区域记录，文件可能在导出完成前被截断。");
            return;
        }

        // ---------- 3) 定型捕获范围并汇总诊断 ----------
        memory.finalize(view);
        memory.appendCapturedRanges(&result.capturedMemoryRanges);

        if (header.regionCount != dataRegions)
        {
            result.diagnostics.append(
                QStringLiteral("文件头记录 %1 个区域，实际读到 %2 个有数据的区域。")
                    .arg(header.regionCount)
                    .arg(dataRegions));
        }
        if (overlapCount != 0)
        {
            result.diagnostics.append(
                QStringLiteral("有 %1 个区域与前面的区域地址重叠，按地址查看时只显示先找到的区域。").arg(overlapCount));
        }
        if (invalidRangeCount != 0)
        {
            result.diagnostics.append(
                QStringLiteral("有 %1 个区域的基址加大小超出 64 位地址范围，这些区域的字节无法按地址查看。").arg(invalidRangeCount));
        }
        if (oversizedCount != 0)
        {
            result.diagnostics.append(
                QStringLiteral("有 %1 个区域保存的字节数大于区域大小，文件可能已被改动。").arg(oversizedCount));
        }

        // ---------- 4) 概览 ----------
        result.overview.push_back({ QStringLiteral("转储类别"),
            QStringLiteral("KSword 进程内存转储（KMDUMP1）") });
        result.overview.push_back({ QStringLiteral("文件大小"), detail::ByteCountText(result.fileSize) });
        result.overview.push_back({ QStringLiteral("格式版本"), QString::number(header.version) });
        result.overview.push_back({ QStringLiteral("进程 ID"), QString::number(header.pid) });
        // exportTime：导出时刻的本地时间文本；文件头时间无效时不显示这一行。
        const QString exportTime = fileTimeText(header.timestamp100ns);
        if (!exportTime.isEmpty())
        {
            result.overview.push_back({ QStringLiteral("写入时间"), exportTime });
        }
        result.overview.push_back({ QStringLiteral("内存区域数"), QString::number(regionRecords) });
        result.overview.push_back({ QStringLiteral("已保存字节数"), detail::ByteCountText(savedBytes) });
        if (unsavedBytes != 0)
        {
            result.overview.push_back({ QStringLiteral("未保存字节数"), detail::ByteCountText(unsavedBytes) });
        }
        result.overview.push_back({ QStringLiteral("内容范围"),
            QStringLiteral("导出时可读的已提交内存区域；不含模块、线程和寄存器信息。") });
        result.success = true;
    }
}
