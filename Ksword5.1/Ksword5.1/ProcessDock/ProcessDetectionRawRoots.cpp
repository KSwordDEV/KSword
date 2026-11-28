#include "ProcessDetectionForensics.h"
#include "../MinidumpDock/DumpPhysicalMemory.h"
#include <QFile>
#include <QScopeGuard>
#include <QFileInfo>
#include <QtEndian>

namespace ksword::detection
{
    namespace
    {
        constexpr quint64 pageSize = 4096;
        constexpr quint64 pfnMask = 0x000ffffffffff000ULL;
        constexpr quint64 userPresent = 5;
        constexpr quint64 large = 1ULL << 7;
        quint64 entry(const char* page, int index)
        {
            return qFromLittleEndian<quint64>(page + sizeof(quint64) * index);
        }

        // Resolve only pages present in the capture. Bitmap holes leave the candidate unconfirmed.
        struct PageView
        {
            ks::minidump::DumpFileView file;
            const ks::minidump::PhysicalMemoryMap* physicalMap = nullptr;
            const unsigned char* page(quint64 address) const
            {
                std::uint64_t offset = address;
                if (physicalMap && !physicalMap->translate(address, &offset)) return nullptr;
                return file.at(offset, pageSize);
            }
        };

        bool userMapping(const PageView& view, quint64 address, int level, int& budget)
        {
            if (budget <= 0) return false;
            --budget;
            const auto* page = reinterpret_cast<const char*>(view.page(address));
            if (!page) return false;
            for (int i = 0; i < 512; ++i)
            {
                const auto value = entry(page, i);
                if ((value & userPresent) != userPresent) continue;
                const auto pa = value & pfnMask;
                if (level == 1 && view.page(pa)) return true;
                if (level > 1 && (value & large))
                {
                    const quint64 leafSize = level == 3 ? (1ULL << 30) : (1ULL << 21);
                    // Bit 12 is PAT for a large leaf. Other low physical bits are reserved.
                    if (!(pa & (leafSize - 1) & ~quint64(0x1000)) && view.page(pa & ~(leafSize - 1))) return true;
                }
                else if (level > 1 && userMapping(view, pa, level - 1, budget)) return true;
                if (budget <= 0) break;
            }
            return false;
        }
    }

    void ScanRawPageRoots(ScanResult& result, MethodReport& report, const QString& path, const CancelCheck& stop, const QString& scope)
    {
        QFile file(path);
        if (!QFileInfo(path).isAbsolute() || !QFileInfo(path).isFile() || !file.open(QIODevice::ReadOnly))
        {
            report.status = Status::Unavailable;
            report.detail = QStringLiteral("此方法需要可读的物理内存转储。");
            return;
        }
        const auto prefix = file.peek(8);
        const auto size = file.size();
        const bool kernelDump = prefix.startsWith("PAGEDU64");
        if (size <= 0 || (!kernelDump && (size % pageSize || prefix.startsWith("PAGEDUMP") ||
            prefix.startsWith("MDMP") || prefix.startsWith("\x7f" "ELF") || prefix.startsWith("EVF") ||
            prefix.startsWith("QFI\xfb") || prefix.startsWith("vhdxfile"))))
        {
            report.status = Status::Failed;
            report.detail = QStringLiteral("该输入不符合平坦物理镜像的格式。");
            return;
        }
        auto* mapped = file.map(0, size);
        if (!mapped)
        {
            report.status = Status::Failed;
            report.detail = file.errorString();
            return;
        }
        const auto unmap = qScopeGuard([&] { file.unmap(mapped); });
        PageView view{{mapped, static_cast<quint64>(size)}};
        ks::minidump::PhysicalMemoryMap physical;
        ks::minidump::DumpParseResult ranges;
        quint64 totalPages = static_cast<quint64>(size) / pageSize;
        if (kernelDump)
        {
            quint32 type = 0;
            const bool hasType = view.file.readStruct(0xf98, &type);
            const bool indexed = hasType && ((type == 5 || type == 6)
                ? physical.buildBitmap(view.file, 0x2000)
                : (type == 1 || type == 2 || type == 7) && physical.buildClassic(view.file, 0x88, 0x2000));
            if (!indexed)
            {
                report.status = Status::Failed;
                report.detail = QStringLiteral("此转储的物理页布局无法用于页表根扫描。");
                return;
            }
            physical.appendRegions(ranges);
            totalPages = physical.pageCount();
            view.physicalMap = &physical;
        }
        else
        {
            auto& region = ranges.memoryRegions.emplace_back();
            region.size = size;
        }

        quint64 scanned = 0, unresolved = 0;
        for (const auto& region : ranges.memoryRegions)
        {
            for (quint64 offset = 0; offset < region.size && report.count < 8192; offset += pageSize)
            {
                if (stop()) { report.status = Status::Cancelled; break; }
                if (scanned % 256 == 0) result.checkpoint(scanned, totalPages, QStringLiteral("物理页"));
                ++scanned;
                const auto phys = region.base + offset;
                if (!phys) continue;
                const auto* page = reinterpret_cast<const char*>(view.page(phys));
                if (!page) { report.status = Status::Partial; continue; }
                int self = 256;
                for (; self < 512; ++self)
                {
                    const auto val = entry(page, self);
                    if ((val & (userPresent | large | pfnMask)) == (phys | 1)) break;
                }
                if (self == 512) continue;
                int budget = 32;
                bool valid = false;
                for (int i = 0; i < 256 && budget; ++i)
                {
                    const auto val = entry(page, i);
                    if ((val & (userPresent | large)) == userPresent &&
                        userMapping(view, val & pfnMask, 3, budget)) { valid = true; break; }
                }
                if (!valid) { ++unresolved; continue; }
                Evidence evidence;
                evidence.methods = report.method;
                evidence.category = QStringLiteral("自引用页表根候选");
                evidence.scope = scope.isEmpty() ? path : scope;
                evidence.detail = QStringLiteral("PML4=0x%1 | self[%2] | user mapping").arg(phys, 0, 16).arg(self);
                result.evidence.append(std::move(evidence));
                ++report.count;
            }
            if (report.status == Status::Cancelled || report.count >= 8192) break;
        }
        if (report.status != Status::Cancelled && (scanned < totalPages || kernelDump))
            report.status = Status::Partial;
        report.detail = QStringLiteral("已检查 %1/%2 页，自引用但未验证用户映射 %3 页。")
            .arg(scanned).arg(totalPages).arg(unresolved);
    }
}
