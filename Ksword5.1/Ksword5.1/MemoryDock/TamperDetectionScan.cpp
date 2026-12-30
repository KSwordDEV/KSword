#include "TamperDetectionScan.h"

// ============================================================
// TamperDetectionScan.cpp
// 作用：采集多条读取路径的字节，交给 shared/evidence 的判定层。
// 本文件不含任何判定逻辑——判定错了不会报错、只会安静地说"干净"，所以那部分
// 必须待在能被离线穷举测试覆盖的地方。
// 采集代码从 TamperDetectionPage.cpp 原样迁入，仅增加进度计数与停止检查。
// ============================================================

#include "../ArkDriverClient/ArkDriverClient.h"
#include "../../../shared/evidence/PeImageMap.h"

#include <QByteArray>
#include <QFile>
#include <QIODevice>

#include <cstddef>
#include <string>
#include <utility>

using namespace Ksword::Evidence;

namespace ksword::memory_dock
{
    namespace
    {
        // collectOneRound：对一页做一轮采样。
        //
        // 物理地址由调用方翻译好再传进来，且**只翻译一次**：R0 物理读与 DDMA 读
        // 必须落在同一个物理页上。若在这里各自翻译，两次翻译之间的任何变化都会
        // 被算成内容差异——那是个凭空的读数，而且恰好长得像我们要找的东西。
        // 传入：request 为扫描参数；client 为驱动客户端；diskImageMap 为整轮只解析一次的磁盘映像；
        //       virtualAddress/physicalAddress/physicalValid 为本页地址与翻译结果。
        // 传出：本轮全部路径的样本。
        TamperRound collectOneRound(
            const TamperScanRequest& request,
            const ksword::ark::DriverClient& client,
            const Ksword::Evidence::PeImageMap& diskImageMap,
            const std::uint64_t virtualAddress,
            const std::uint64_t physicalAddress,
            const bool physicalValid)
        {
            TamperRound round;

            // pushSample：把一次读取结果写成样本；成功保存字节，失败保存原因。
            const auto pushSample = [&round](
                const TamperReadPath path,
                const ksword::memory_backend::AccessOutcome& outcome)
            {
                TamperViewSample sample;
                sample.path = path;
                if (outcome.ok)
                {
                    sample.status = TamperSampleStatus::Read;
                    sample.bytes.assign(
                        reinterpret_cast<const std::uint8_t*>(outcome.data.constData()),
                        reinterpret_cast<const std::uint8_t*>(outcome.data.constData())
                            + outcome.data.size());
                }
                else
                {
                    sample.status = TamperSampleStatus::Failed;
                    sample.failureText = outcome.failureText.toStdString();
                }
                round.views.push_back(std::move(sample));
            };

            // pushUnavailable：路径本轮无法执行（如没有物理地址）时记为不可用，绝不当成一致。
            const auto pushUnavailable = [&round](
                const TamperReadPath path, const QString& reason)
            {
                TamperViewSample sample;
                sample.path = path;
                sample.status = TamperSampleStatus::Unavailable;
                sample.failureText = reason.toStdString();
                round.views.push_back(std::move(sample));
            };

            // 活体路径一：R3 用户态虚拟地址读。
            if (request.useUserMode)
            {
                pushSample(
                    TamperReadPath::UserModeVirtual,
                    ksword::memory_backend::readVirtual(
                        ksword::memory_backend::MemoryAccessBackend::UserMode,
                        request.ddmaSession,
                        request.processId,
                        virtualAddress,
                        kTamperPageBytes));
            }
            // 活体路径二：R0 虚拟地址读。
            if (request.useKernelVirtual)
            {
                pushSample(
                    TamperReadPath::KernelVirtual,
                    ksword::memory_backend::readVirtual(
                        ksword::memory_backend::MemoryAccessBackend::StandardDriver,
                        request.ddmaSession,
                        request.processId,
                        virtualAddress,
                        kTamperPageBytes));
            }
            // 活体路径三：R0 物理地址读，使用本页唯一一次翻译出的物理地址。
            if (request.useKernelPhysical)
            {
                if (!physicalValid)
                {
                    pushUnavailable(
                        TamperReadPath::KernelPhysical,
                        QStringLiteral("该页的虚拟地址翻译不出物理地址"));
                }
                else
                {
                    pushSample(
                        TamperReadPath::KernelPhysical,
                        ksword::memory_backend::readPhysical(
                            ksword::memory_backend::MemoryAccessBackend::StandardDriver,
                            request.ddmaSession,
                            physicalAddress,
                            kTamperPageBytes));
                }
            }
            // HVM 走虚拟地址而不是物理地址：它的独立性来自"不调内存管理器例程"，
            // 那条性质在虚拟地址读上才成立且才有对比意义——与 R0 虚拟读比对，分歧
            // 说明 MmCopyVirtualMemory 被挂了钩。
            if (request.useHvm)
            {
                pushSample(
                    TamperReadPath::HvmPrivateWindow,
                    ksword::memory_backend::readVirtual(
                        ksword::memory_backend::MemoryAccessBackend::Hvm,
                        request.ddmaSession,
                        request.processId,
                        virtualAddress,
                        kTamperPageBytes));
            }
            // 活体路径五：DDMA 物理读，与 R0 物理读共用同一个物理地址。
            if (request.useDma)
            {
                if (!physicalValid)
                {
                    pushUnavailable(
                        TamperReadPath::DmaPhysical,
                        QStringLiteral("该页的虚拟地址翻译不出物理地址"));
                }
                else
                {
                    pushSample(
                        TamperReadPath::DmaPhysical,
                        ksword::memory_backend::readPhysical(
                            ksword::memory_backend::MemoryAccessBackend::Ddma,
                            request.ddmaSession,
                            physicalAddress,
                            kTamperPageBytes));
                }
            }

            // 节对象干净页：内存管理器自己持有的那份"这个映像本来该是什么样"，
            // 与磁盘文件是两个**互相独立**的来源。文件被一起改掉时它还在，
            // 所以两条静态参考都留着，不用其中一条顶替另一条。
            if (request.useImageSection)
            {
                TamperViewSample sample;
                sample.path = TamperReadPath::ImageSectionClean;
                const ksword::ark::ImageSectionPagesResult sectionResult =
                    client.readImageSectionPages(
                        request.processId,
                        virtualAddress,
                        virtualAddress + kTamperPageBytes,
                        0ULL,
                        1UL,
                        KSWORD_ARK_INJECTION_SECTION_FLAG_INCLUDE_BYTES);
                if (!sectionResult.io.ok)
                {
                    sample.status = TamperSampleStatus::Failed;
                    sample.failureText = sectionResult.io.message;
                }
                else if (sectionResult.entries.empty()
                    || !sectionResult.entries.front().valid()
                    || !sectionResult.entries.front().bytesPresent()
                    || sectionResult.pageBytes.size() < kTamperPageBytes)
                {
                    // 原型 PTE 不在架构有效形式上（transition / pagefile 编码）时驱动
                    // 只报"未驻留"而不去解码，也不会把页读进来。那是覆盖缺口，
                    // 不是"这一页和参考一致"。
                    sample.status = TamperSampleStatus::OutOfCoverage;
                    sample.failureText = "节对象未给出该页的干净字节（原型 PTE 未驻留或不可解码）";
                }
                else
                {
                    sample.status = TamperSampleStatus::Read;
                    sample.bytes.assign(
                        sectionResult.pageBytes.begin(),
                        sectionResult.pageBytes.begin() + static_cast<std::ptrdiff_t>(kTamperPageBytes));
                }
                round.views.push_back(std::move(sample));
            }

            // 磁盘映像：按**当前加载基址**归一化之后再取。同一份文件在不同基址上
            // 的字节并不相同（重定位），拿文件原样去比，每一次正常加载都会被报成
            // 一大片差异。归一化、零填充区与不可比较区的判定全部复用 PeImageMap，
            // 本文件不自己解析 PE。
            if (request.useOnDiskImage)
            {
                TamperViewSample sample;
                sample.path = TamperReadPath::OnDiskImage;
                if (!diskImageMap.valid())
                {
                    sample.status = TamperSampleStatus::Unavailable;
                    sample.failureText = std::string("磁盘映像不可用：")
                        + Ksword::Evidence::PeParseStatusName(diskImageMap.status);
                }
                else if (virtualAddress < request.moduleBaseAddress)
                {
                    sample.status = TamperSampleStatus::OutOfCoverage;
                    sample.failureText = "该页在模块基址之前，不属于这个映像";
                }
                else
                {
                    const std::uint64_t rva64 = virtualAddress - request.moduleBaseAddress;
                    std::vector<std::uint8_t> normalized;
                    if (rva64 > 0xFFFFFFFFULL
                        || !Ksword::Evidence::ReadNormalizedBytes(
                            diskImageMap,
                            static_cast<std::uint32_t>(rva64),
                            static_cast<std::uint32_t>(kTamperPageBytes),
                            normalized))
                    {
                        // ReadNormalizedBytes 返回 false 的含义是"这段没有文件字节
                        // 支撑，或落在不可比较范围里"——零填充区、节间隙、畸形节、
                        // 不支持的重定位都在此列。它**不是**"没有差异"。
                        sample.status = TamperSampleStatus::OutOfCoverage;
                        sample.failureText = "该页在磁盘映像里没有可比较的字节支撑（零填充区、节间隙或不可归一化范围）";
                    }
                    else
                    {
                        sample.status = TamperSampleStatus::Read;
                        sample.bytes = std::move(normalized);
                    }
                }
                round.views.push_back(std::move(sample));
            }
            return round;
        }
    }

    TamperScanOutcome RunTamperScan(const TamperScanRequest& request, TamperScanControl& control)
    {
        TamperScanOutcome outcome;
        const ksword::ark::DriverClient client;

        // 磁盘映像**整轮只解析一次**：它是静态的，每页重读一次文件只会让一次
        // 扫描多出成百上千次磁盘 I/O，而且中途文件被替换还会让前后几页的参考
        // 不是同一份。解析放在工作线程里，主线程不受影响。
        Ksword::Evidence::PeImageMap diskImageMap;
        if (request.useOnDiskImage)
        {
            QFile imageFile(request.moduleFilePath);
            if (!imageFile.open(QIODevice::ReadOnly))
            {
                outcome.abortReason = QStringLiteral("打不开模块文件 %1：%2")
                    .arg(request.moduleFilePath)
                    .arg(imageFile.errorString());
            }
            else
            {
                const QByteArray fileBytes = imageFile.readAll();
                diskImageMap = Ksword::Evidence::BuildPeImageMap(
                    reinterpret_cast<const std::uint8_t*>(fileBytes.constData()),
                    static_cast<std::size_t>(fileBytes.size()),
                    request.moduleBaseAddress);
            }
        }

        // 逐页采样：每页先翻译一次物理地址，再按轮次采样，最后交给判定层。
        for (std::uint64_t pageIndex = 0; pageIndex < request.pageCount; ++pageIndex)
        {
            // 页与页之间检查停止：已完成的页保持完整结论。
            if (control.cancelRequested.load(std::memory_order_relaxed))
            {
                outcome.cancelled = true;
                break;
            }

            TamperPageResult pageResult;
            pageResult.virtualAddress = request.startAddress + pageIndex * kTamperPageBytes;

            // 翻译一次，本页的两条物理读共用。
            const ksword::ark::VirtualAddressTranslateResult translation =
                client.translateVirtualAddress(
                    request.processId, pageResult.virtualAddress, 0UL);
            if (translation.io.ok && translation.resolved)
            {
                pageResult.physicalAddress = translation.physicalAddress;
                pageResult.physicalAddressValid = true;
            }
            else
            {
                pageResult.translateFailureText = translation.io.ok
                    ? QStringLiteral("驱动未返回物理地址，该页可能未驻留")
                    : QString::fromStdString(translation.io.message);
            }

            // 多轮采样：轮与轮之间同样检查停止；缺轮的页整页丢弃，不用少于请求轮数的样本下结论。
            std::vector<TamperRound> rounds;
            rounds.reserve(static_cast<std::size_t>(request.roundCount));
            bool pageCancelled = false;
            for (int round = 0; round < request.roundCount; ++round)
            {
                if (round > 0 && control.cancelRequested.load(std::memory_order_relaxed))
                {
                    pageCancelled = true;
                    break;
                }
                rounds.push_back(collectOneRound(
                    request,
                    client,
                    diskImageMap,
                    pageResult.virtualAddress,
                    pageResult.physicalAddress,
                    pageResult.physicalAddressValid));
            }
            if (pageCancelled)
            {
                outcome.cancelled = true;
                break;
            }

            // 判定交给 shared/evidence，本文件不下结论；完成后才计入进度。
            pageResult.finding = AnalyzeTamperRounds(rounds);
            outcome.results.push_back(std::move(pageResult));
            control.completedPages.store(pageIndex + 1, std::memory_order_relaxed);
        }
        return outcome;
    }
}
