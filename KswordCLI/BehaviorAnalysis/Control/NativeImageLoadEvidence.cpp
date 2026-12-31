#include "NativeImageLoadEvidence.h"
#include "NativeExecutionEvidence.h"
#include "NativeImageWriteDecoder.h"
#include "../../../shared/evidence/ApiMemoryLifecycleFields.h"

#include <algorithm>
#include <bit>
#include <cstring>
#include <utility>

namespace ks::cli::behavior_analysis::control {
namespace {
bool IdentityValid(const NativeMappingOwnerLocalIdentity& identity) noexcept
{
    const auto& owner = identity.owner;
    return identity.pid && identity.creationFileTime && !owner.sampleId.empty() && !owner.sessionId.empty() &&
        !owner.epoch.empty() && !owner.backendInstanceId.empty();
}
bool Base(std::uint64_t address) noexcept
{
    return address && address < 0x0000800000000000ULL && address % 4096 == 0;
}
bool DeclaredRange(std::uint64_t base, std::uint32_t size) noexcept
{
    return Base(base) && size && size % 512 == 0 && size <= 0x0000800000000000ULL - base;
}

// File-backed data can become unreadable even after MapViewOfFile succeeds.
// Keep the SEH block separate from C++ objects with destructors.
bool CopyHeader(void* target, const void* source, std::size_t bytes) noexcept
{
    __try {
        std::memcpy(target, source, bytes);
        return true;
    } __except (GetExceptionCode() == EXCEPTION_IN_PAGE_ERROR ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return false;
    }
}

struct HeaderReader {
    HANDLE mapping;
    std::uint64_t fileBytes;
    DWORD granularity;

    bool Read(std::uint64_t offset, void* target, std::size_t bytes) const noexcept
    {
        if (offset > fileBytes || bytes > fileBytes - offset || !granularity) return false;
        const auto skip = static_cast<std::size_t>(offset % granularity);
        const auto start = offset - skip;
        if (bytes > SIZE_MAX - skip) return false;
        const auto* view = static_cast<const unsigned char*>(MapViewOfFile(mapping, FILE_MAP_READ,
            static_cast<DWORD>(start >> 32), static_cast<DWORD>(start), skip + bytes));
        if (!view) return false;
        const bool copied = CopyHeader(target, view + skip, bytes);
        UnmapViewOfFile(view);
        return copied;
    }

    template<class OptionalHeader>
    std::optional<std::uint32_t> Size(std::uint64_t offset, const IMAGE_FILE_HEADER& file,
        WORD magic, std::uint64_t base) const noexcept
    {
        OptionalHeader header{};
        if (file.SizeOfOptionalHeader != sizeof(header) || !Read(offset, &header, sizeof(header)) ||
            header.Magic != magic || header.NumberOfRvaAndSizes > IMAGE_NUMBEROF_DIRECTORY_ENTRIES ||
            !DeclaredRange(base, header.SizeOfImage)) return {};
        const auto alignment = header.SectionAlignment;
        const auto rawAlignment = header.FileAlignment;
        if (!std::has_single_bit(alignment) || !std::has_single_bit(rawAlignment) ||
            rawAlignment < 512 || rawAlignment > 65536 || alignment < rawAlignment ||
            (alignment < 4096 && alignment != rawAlignment) ||
            header.SizeOfImage % alignment || header.SizeOfHeaders % rawAlignment ||
            header.SizeOfHeaders > header.SizeOfImage || header.SizeOfHeaders > fileBytes) return {};

        // Check the virtual extent against the section table. Never allocate
        // SizeOfImage or access any section contents, imports or instructions.
        IMAGE_SECTION_HEADER sections[96]{};
        const auto table = offset + sizeof(header);
        const auto bytes = file.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
        if (!file.NumberOfSections || bytes > sizeof(sections) || table + bytes > header.SizeOfHeaders ||
            !Read(table, sections, bytes)) return {};
        std::uint64_t end = header.SizeOfHeaders;
        for (unsigned i = 0; i < file.NumberOfSections; ++i) {
            const auto& section = sections[i];
            const auto size = (std::max)(section.Misc.VirtualSize, section.SizeOfRawData);
            if (!size || section.VirtualAddress % alignment || section.VirtualAddress < end ||
                section.VirtualAddress >= header.SizeOfImage || size > header.SizeOfImage - section.VirtualAddress)
                return {};
            if (section.SizeOfRawData && (section.PointerToRawData < header.SizeOfHeaders ||
                section.PointerToRawData % rawAlignment || section.SizeOfRawData % rawAlignment ||
                section.PointerToRawData > fileBytes || section.SizeOfRawData > fileBytes - section.PointerToRawData))
                return {};
            end = static_cast<std::uint64_t>(section.VirtualAddress) + size;
        }
        if (header.SizeOfImage - end >= alignment) return {};
        return header.SizeOfImage;
    }

    std::optional<std::uint32_t> DeclaredSize(std::uint64_t base) const noexcept
    {
        IMAGE_DOS_HEADER dos{};
        if (!Read(0, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
            dos.e_lfanew < static_cast<LONG>(sizeof(dos))) return {};
        const auto offset = static_cast<std::uint64_t>(dos.e_lfanew);
        struct { DWORD signature; IMAGE_FILE_HEADER file; } nt{};
        static_assert(sizeof(nt) == sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER));
        if (!Read(offset, &nt, sizeof(nt)) || nt.signature != IMAGE_NT_SIGNATURE ||
            !(nt.file.Characteristics & IMAGE_FILE_EXECUTABLE_IMAGE)) return {};
        if (nt.file.Machine == IMAGE_FILE_MACHINE_I386) {
            auto size = Size<IMAGE_OPTIONAL_HEADER32>(offset + sizeof(nt), nt.file, IMAGE_NT_OPTIONAL_HDR32_MAGIC, base);
            if (size && base + *size <= (std::uint64_t{1} << 32)) return size;
        } else if (nt.file.Machine == IMAGE_FILE_MACHINE_AMD64) {
            return Size<IMAGE_OPTIONAL_HEADER64>(offset + sizeof(nt), nt.file, IMAGE_NT_OPTIONAL_HDR64_MAGIC, base);
        }
        return {};
    }
};

NativeImageLoadGap Valid(const NativeImageLoadObservation& value) noexcept
{
    switch (value.kind) {
    case NativeImageLoadKind::Other: case NativeImageLoadKind::ProcessCreate: case NativeImageLoadKind::ModuleLoad:
    case NativeImageLoadKind::ModuleUnload: case NativeImageLoadKind::ProcessExit: break;
    default: return NativeImageLoadGap::InvalidEvent;
    }
    if (value.source.trust != NativeMappingOwnerLocalTrust::Verified) return NativeImageLoadGap::UnverifiedSource;
    if (!IdentityValid(value.source.identity) || !value.source.event.serial ||
        value.source.event.backendInstanceId != value.source.identity.owner.backendInstanceId || !value.tid)
        return NativeImageLoadGap::InvalidEvent;
    const bool load = value.kind == NativeImageLoadKind::ProcessCreate || value.kind == NativeImageLoadKind::ModuleLoad;
    const bool unload = value.kind == NativeImageLoadKind::ModuleUnload;
    const bool exit = value.kind == NativeImageLoadKind::ProcessExit;
    const auto code = value.kind == NativeImageLoadKind::ProcessCreate ? CREATE_PROCESS_DEBUG_EVENT :
        value.kind == NativeImageLoadKind::ModuleLoad ? LOAD_DLL_DEBUG_EVENT : unload ? UNLOAD_DLL_DEBUG_EVENT :
        exit ? EXIT_PROCESS_DEBUG_EVENT : value.debugEventCode;
    if (!value.debugEventCode || value.debugEventCode > RIP_EVENT || value.debugEventCode != code ||
        (value.kind == NativeImageLoadKind::Other && (code == CREATE_PROCESS_DEBUG_EVENT || code == LOAD_DLL_DEBUG_EVENT ||
            code == UNLOAD_DLL_DEBUG_EVENT || code == EXIT_PROCESS_DEBUG_EVENT))) return NativeImageLoadGap::InvalidEvent;
    if ((load || unload) && (!value.imageBase || !Base(*value.imageBase))) return NativeImageLoadGap::InvalidBase;
    if (value.fileDeclaredSizeOfImage && (!load || value.file != NativeImageLoadFile::PresentInOriginalEvent ||
        !DeclaredRange(*value.imageBase, *value.fileDeclaredSizeOfImage))) return NativeImageLoadGap::InvalidEvent;
    if ((!load && !unload && value.imageBase) || value.exitCode.has_value() != exit ||
        value.debugInfoFileOffset.has_value() != load || value.debugInfoBytes.has_value() != load ||
        (load ? value.file != NativeImageLoadFile::Missing && value.file != NativeImageLoadFile::PresentInOriginalEvent :
            value.file != NativeImageLoadFile::NotApplicable)) return NativeImageLoadGap::InvalidEvent;
    return NativeImageLoadGap::None;
}
} // namespace

std::optional<std::uint32_t> ReadFileDeclaredSizeOfImage(HANDLE file, std::uint64_t imageBase) noexcept
{
    if (!file || file == INVALID_HANDLE_VALUE || !Base(imageBase)) return {};
    const auto saved = GetLastError();
    std::optional<std::uint32_t> size;
    LARGE_INTEGER length{};
    if (GetFileType(file) == FILE_TYPE_DISK && GetFileSizeEx(file, &length) && length.QuadPart > 0) {
        // Data only. Never create an image mapping or change the borrowed file pointer.
        if (const HANDLE mapping = CreateFileMappingW(file, nullptr, PAGE_READONLY, 0, 0, nullptr)) {
            SYSTEM_INFO info{};
            GetSystemInfo(&info);
            size = HeaderReader{mapping, static_cast<std::uint64_t>(length.QuadPart),
                info.dwAllocationGranularity}.DeclaredSize(imageBase);
            CloseHandle(mapping);
        }
    }
    SetLastError(saved);
    return size;
}

NativeImageLoadCapture CaptureNativeImageLoadEvent(const NativeImageLoadSource& source, const DEBUG_EVENT& event) noexcept
{
    NativeImageLoadCapture out;
    try {
        if (event.dwProcessId != source.identity.pid) { out.gap = NativeImageLoadGap::IdentityMismatch; return out; }
        NativeImageLoadObservation value;
        value.source = source; value.debugEventCode = event.dwDebugEventCode; value.tid = event.dwThreadId;
        HANDLE file = nullptr;
        if (event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
            value.kind = NativeImageLoadKind::ProcessCreate;
            value.imageBase = reinterpret_cast<std::uintptr_t>(event.u.CreateProcessInfo.lpBaseOfImage);
            file = event.u.CreateProcessInfo.hFile;
            value.debugInfoFileOffset = event.u.CreateProcessInfo.dwDebugInfoFileOffset;
            value.debugInfoBytes = event.u.CreateProcessInfo.nDebugInfoSize;
        } else if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
            value.kind = NativeImageLoadKind::ModuleLoad;
            value.imageBase = reinterpret_cast<std::uintptr_t>(event.u.LoadDll.lpBaseOfDll);
            file = event.u.LoadDll.hFile;
            value.debugInfoFileOffset = event.u.LoadDll.dwDebugInfoFileOffset;
            value.debugInfoBytes = event.u.LoadDll.nDebugInfoSize;
        } else if (event.dwDebugEventCode == UNLOAD_DLL_DEBUG_EVENT) {
            value.kind = NativeImageLoadKind::ModuleUnload;
            value.imageBase = reinterpret_cast<std::uintptr_t>(event.u.UnloadDll.lpBaseOfDll);
        } else if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            value.kind = NativeImageLoadKind::ProcessExit; value.exitCode = event.u.ExitProcess.dwExitCode;
        }
        if (value.kind == NativeImageLoadKind::ProcessCreate || value.kind == NativeImageLoadKind::ModuleLoad)
            value.file = file && file != INVALID_HANDLE_VALUE ? NativeImageLoadFile::PresentInOriginalEvent : NativeImageLoadFile::Missing;
        out.gap = Valid(value);
        if (out.gap == NativeImageLoadGap::None) out.observation = std::move(value);
    } catch (...) { out.observation.reset(); out.gap = NativeImageLoadGap::ResourceFailure; }
    return out;
}

NativeImageLoadEvidence::NativeImageLoadEvidence(NativeMappingOwnerLocalIdentity identity) : identity_(std::move(identity))
{
    closed_ = !IdentityValid(identity_);
}

bool ValidNativeMappingInvalidation(const NativeMappingInvalidationObservation& value,
    const NativeMappingOwnerLocalIdentity& identity) noexcept
{
    if (!IdentityValid(identity) || !value.sequence || !value.anchor.serial || value.anchor.backendInstanceId != identity.owner.backendInstanceId)
        return false;
    const auto range = [](const std::optional<NativeMappingSpan>& item) {
        return item && item->base && item->base < 0x0000800000000000ULL && item->bytes &&
            item->bytes <= 0x0000800000000000ULL - item->base;
    };
    if (value.source == NativeMappingInvalidationSource::HeldMemFreeQuery) {
        if (value.packet || value.actorPid || value.actorCreation || value.actorSession || value.conflict ||
            !value.querySequence ||
            value.queryReturnedBytes != sizeof(MEMORY_BASIC_INFORMATION) || value.memoryState != MEM_FREE ||
            !range(value.queriedRegion) || !range(value.registeredRange) ||
            value.registeredRange->base < value.queriedRegion->base ||
            value.registeredRange->base - value.queriedRegion->base > value.queriedRegion->bytes ||
            value.registeredRange->bytes > value.queriedRegion->bytes - (value.registeredRange->base - value.queriedRegion->base)) return false;
        return (!value.beginQpc || *value.beginQpc) && (!value.endQpc || *value.endQpc); // 逆序原时钟保诊断，不换事件序。
    }
    if (value.source != NativeMappingInvalidationSource::ApiFree && value.source != NativeMappingInvalidationSource::ApiUnmap) return false;
    if (!value.packet || value.queriedRegion || value.registeredRange || value.querySequence ||
        value.queryReturnedBytes || value.memoryState || value.beginQpc || value.endQpc) return false;
    const auto fields = Ksword::Evidence::ReadApiMemoryLifecycleFields(*value.packet);
    namespace e = Ksword::Evidence;
    return fields && value.actorPid == value.packet->pid && value.actorCreation && value.actorSession &&
        (!value.qualificationRevoked || value.conflict || e::ApiMemoryLifecycleSucceeded(*fields)) &&
        value.actorSession == value.packet->sessionIdentity && (fields->flags & e::ApiMemoryActorIdentity) &&
        fields->actorCreationFileTime == value.actorCreation && (fields->flags & e::ApiMemoryTargetIdentity) &&
        (fields->flags & e::ApiMemoryTargetStable) && fields->targetPid == identity.pid &&
        fields->targetCreationFileTime == identity.creationFileTime &&
        (value.source == NativeMappingInvalidationSource::ApiFree ? e::IsApiMemoryFree(*fields) :
            e::IsApiMemoryUnmap(*fields)) &&
        (!value.qualificationRevoked || value.conflict || !e::IsApiMemoryUnmap(*fields) ||
            e::HasOrdinaryApiMemoryUnmapSemantics(*fields));
}

bool NativeImageLoadEvidence::ObserveMappingInvalidation(NativeMappingInvalidationObservation observation) noexcept
{
    try {
        const auto through = ObservedThrough();
        if (!journalComplete_ || !through || observation.anchor.backendInstanceId != through->backendInstanceId ||
            observation.anchor.serial > through->serial || mappingInvalidations_.size() == UINT64_MAX) return false;
        if (!observation.sequence) observation.sequence = mappingInvalidations_.size() + 1;
        if (observation.sequence != mappingInvalidations_.size() + 1 || !ValidNativeMappingInvalidation(observation, identity_)) return false;
        bool observedAnchor = false;
        for (const auto& entry : journal_) if (entry.observation && entry.firstSerial <= observation.anchor.serial &&
            observation.anchor.serial <= entry.observation->source.event.serial) { observedAnchor = true; break; }
        if (!observedAnchor || (!mappingInvalidations_.empty() && mappingInvalidations_.back().anchor.serial > observation.anchor.serial)) return false;
        if (observation.source == NativeMappingInvalidationSource::HeldMemFreeQuery) {
            for (auto prior = mappingInvalidations_.rbegin(); prior != mappingInvalidations_.rend(); ++prior)
                if (prior->source == NativeMappingInvalidationSource::HeldMemFreeQuery) {
                    if (prior->querySequence >= observation.querySequence) return false;
                    break;
                }
        }
        mappingInvalidations_.push_back(std::move(observation));
        return true;
    } catch (...) {
        journalComplete_ = false; // 已经发生的控制撤销不因留档失败回滚；不可发布漏失事实的完整终档。
        return false;
    }
}

void NativeImageLoadEvidence::EndAll(NativeImageLoadRecordState state, NativeImageLoadGap gap,
    const std::optional<NativeEventKey>& event) noexcept
{
    // event字符串复制可能分配；先撤资格，复制失败仅缺终止坐标，绝不保留旧positive。
    for (const auto& [base, index] : active_) {
        (void)base;
        auto& record = loads_[index];
        record.state = state; record.endGap = gap;
        try { record.endedBy = event; }
        catch (...) { record.endedBy.reset(); journalComplete_ = false; }
    }
    active_.clear();
}

void NativeImageLoadEvidence::Invalidate(NativeImageLoadGap reason, std::optional<NativeEventKey> at) noexcept
{
    if (reason == NativeImageLoadGap::None) reason = NativeImageLoadGap::ExplicitLoss;
    EndAll(NativeImageLoadRecordState::StreamUncertain, reason, at);
    try { journal_.push_back({NativeImageLoadJournalKind::Invalidate, 0, {}, reason, std::move(at)}); }
    catch (...) { journalComplete_ = false; closed_ = true; }
}
void NativeImageLoadEvidence::Close() noexcept
{
    if (closed_) return;
    EndAll(NativeImageLoadRecordState::ObserverEnded, NativeImageLoadGap::ObserverClosed, {});
    closed_ = true;
    try { journal_.push_back({NativeImageLoadJournalKind::Close, 0, {}, NativeImageLoadGap::None, {}}); }
    catch (...) { journalComplete_ = false; }
}

void NativeImageLoadEvidence::AppendEvent(const NativeImageLoadObservation& value)
{
    if (!journal_.empty()) {
        auto& previous = journal_.back();
        if (previous.kind == NativeImageLoadJournalKind::Events && previous.observation &&
            value.kind == NativeImageLoadKind::Other && previous.observation->kind == value.kind &&
            previous.observation->tid == value.tid && previous.observation->debugEventCode == value.debugEventCode &&
            previous.observation->source.identity == value.source.identity && previous.observation->source.trust == value.source.trust &&
            value.source.event.serial > previous.observation->source.event.serial &&
            value.source.event.serial - previous.observation->source.event.serial == 1) {
            previous.observation = value;
            return;
        }
    }
    journal_.push_back({NativeImageLoadJournalKind::Events, value.source.event.serial, value, NativeImageLoadGap::None, {}});
}

NativeImageLoadApply NativeImageLoadEvidence::Observe(const NativeImageLoadObservation& value) noexcept
{
    NativeImageLoadApply result;
    if (closed_) { result.gap = NativeImageLoadGap::ObserverClosed; return result; }
    try {
        result.gap = Valid(value);
        if (value.source.identity != identity_) result.gap = NativeImageLoadGap::IdentityMismatch;
        if (result.gap != NativeImageLoadGap::None) { Invalidate(result.gap); return result; }
        if (last_ && value == *last_) { result.applied = result.duplicate = true; return result; }
        AppendEvent(value);
        if (last_ && value.source.event.serial <= last_->source.event.serial) {
            result.gap = value.source.event == last_->source.event ? NativeImageLoadGap::ConflictingEvent : NativeImageLoadGap::ReorderedEvent;
            EndAll(NativeImageLoadRecordState::StreamUncertain, result.gap, value.source.event);
            // 保留收到的真实loader值供诊断；乱序LOAD不成为可关联候选，也不倒退高水位。
            if (value.kind != NativeImageLoadKind::Other) history_.push_back(value);
            return result;
        }
        if (last_ && value.source.event.serial - last_->source.event.serial != 1) {
            result.gap = NativeImageLoadGap::EventGap;
            EndAll(NativeImageLoadRecordState::StreamUncertain, result.gap, value.source.event);
        }
        last_ = value;
        if (value.kind == NativeImageLoadKind::Other) { result.applied = true; return result; }
        if (value.kind == NativeImageLoadKind::ProcessCreate && !history_.empty()) {
            result.gap = NativeImageLoadGap::ConflictingEvent;
            EndAll(NativeImageLoadRecordState::StreamUncertain, result.gap, value.source.event); // 同owner再次CREATE不为旧DLL目录保留资格。
        }
        history_.push_back(value);
        if (value.kind == NativeImageLoadKind::ProcessExit) {
            EndAll(NativeImageLoadRecordState::ProcessExited, NativeImageLoadGap::None, value.source.event);
            closed_ = true; result.applied = true; return result;
        }
        const auto base = *value.imageBase;
        const auto old = active_.find(base);
        if (old != active_.end()) {
            auto& record = loads_[old->second];
            record.state = value.kind == NativeImageLoadKind::ModuleUnload ? NativeImageLoadRecordState::Unloaded :
                NativeImageLoadRecordState::Superseded;
            record.endedBy = value.source.event;
            active_.erase(old);
        }
        if (value.kind != NativeImageLoadKind::ModuleUnload) {
            // 同base新LOAD总有新的原event身份，不用同文件/同PE/本地随机代次复活旧记录。
            loads_.push_back({value, NativeImageLoadRecordState::EligibleInObservedStream, {}, NativeImageLoadGap::None});
            const auto index = loads_.size() - 1;
            active_.insert_or_assign(base, index);
            result.newLoadRecord = index;
        }
        result.applied = true;
    } catch (...) {
        EndAll(NativeImageLoadRecordState::StreamUncertain, NativeImageLoadGap::ResourceFailure, {});
        // 最后一次push已成功但map插入失败的记录也不得留下Eligible标志。
        for (auto& record : loads_) if (record.state == NativeImageLoadRecordState::EligibleInObservedStream) {
            record.state = NativeImageLoadRecordState::StreamUncertain; record.endGap = NativeImageLoadGap::ResourceFailure;
        }
        closed_ = true; journalComplete_ = false; result = {}; result.gap = NativeImageLoadGap::ResourceFailure;
    }
    return result;
}

NativeImageLoadApply NativeImageLoadEvidence::ObserveOtherRun(const NativeImageLoadObservation& value, std::uint64_t first) noexcept
{
    if (value.kind != NativeImageLoadKind::Other || !first || first > value.source.event.serial) {
        Invalidate(NativeImageLoadGap::InvalidEvent); return {NativeImageLoadGap::InvalidEvent};
    }
    try {
        if (value.kind != NativeImageLoadKind::Other || Valid(value) != NativeImageLoadGap::None ||
            value.source.identity != identity_) {
            Invalidate(NativeImageLoadGap::InvalidEvent); return {NativeImageLoadGap::InvalidEvent};
        }
        auto start = value; start.source.event.serial = first;
        auto applied = Observe(start);
        if (!applied.applied || applied.duplicate || !last_) return applied;
        last_ = value;
        journal_.back().observation = value;
        return applied;
    } catch (...) {
        EndAll(NativeImageLoadRecordState::StreamUncertain, NativeImageLoadGap::ResourceFailure, {});
        journalComplete_ = false; closed_ = true;
        return {NativeImageLoadGap::ResourceFailure};
    }
}

std::optional<NativeImageLoadRecord> NativeImageLoadEvidence::ObservedLoadAt(std::uint64_t base) const
{
    const auto found = active_.find(base);
    return found == active_.end() || closed_ ? std::nullopt : std::optional<NativeImageLoadRecord>(loads_[found->second]);
}
std::optional<NativeEventKey> NativeImageLoadEvidence::ObservedThrough() const
{
    return last_ ? std::optional<NativeEventKey>(last_->source.event) : std::nullopt;
}

NativeImageLoadWriteRelation RelateNativeImageLoadToWrite(const NativeImageLoadEvidence& loads,
    const OwnerIdentity& owner, const NativeImageWriteEvidence& write)
{
    NativeImageLoadWriteRelation out;
    out.writeEvent = write.event;
    const auto& identity = loads.Identity();
    if (owner != identity.owner || write.pid != identity.pid || write.processCreationFileTime != identity.creationFileTime ||
        write.event.backendInstanceId != identity.owner.backendInstanceId || !write.event.serial ||
        write.thread.identity.processInstanceId.empty() || !write.thread.tid || !write.thread.creationTime ||
        write.thread.creationTime < identity.creationFileTime ||
        write.write.tid != write.thread.tid || write.write.threadCreation != write.thread.creationTime) {
        out.gap = NativeImageLoadGap::IdentityMismatch; return out;
    }
    const auto through = loads.ObservedThrough();
    if (loads.Closed() || !through || *through != write.event) { out.gap = NativeImageLoadGap::ObserverClosed; return out; }
    const auto& observed = write.write;
    if (!write.binding.imageWritePages || write.binding.memoryType != MEM_IMAGE || !Base(write.binding.allocationBase) ||
        !observed.sequence || !observed.instructionAddress || !observed.advanceSupported ||
        !observed.completed || observed.decodeError || !NativeImageWriteWidth(observed.before.size()) ||
        observed.after.size() != observed.before.size() || observed.writeAddress >= 0x0000800000000000ULL ||
        !observed.writeAddress || observed.before.size() > 0x0000800000000000ULL - observed.writeAddress ||
        !write.binding.address || observed.writeAddress < write.binding.address ||
        observed.writeAddress - write.binding.address >= write.binding.rangeBytes ||
        observed.before.size() > write.binding.rangeBytes - (observed.writeAddress - write.binding.address) ||
        observed.faultAddress < observed.writeAddress || observed.faultAddress - observed.writeAddress >= observed.before.size()) {
        out.gap = NativeImageLoadGap::InvalidEvent; return out;
    }
    out.completedWriteRange = NativeMappingSpan{observed.writeAddress, observed.before.size()};
    out.loadObservationAtAllocation = loads.ObservedLoadAt(write.binding.allocationBase);
    if (out.loadObservationAtAllocation && out.loadObservationAtAllocation->load.source.event.serial <= write.event.serial)
        out.loadSource = NativeImageLoadKnowledge::Observed;
    // 没有独立LOAD->映射生命周期桥。相同allocation地址和原窗口保护恢复不补证。
    return out;
}
} // namespace ks::cli::behavior_analysis::control
