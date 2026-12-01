// Whole production backend, deterministic volume I/O. This does not mount NTFS.
#include "NtfsFastIndex.h"
#include "NtfsIndexRecord.h"
#include <QCoreApplication>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <iostream>
#include <map>
#include <stdexcept>
#include <vector>
using Bytes = std::vector<std::byte>;
using DWORD = std::uint32_t;
using WORD = std::uint16_t;
using LONGLONG = std::int64_t;
using HANDLE = void*;
struct LARGE_INTEGER { LONGLONG QuadPart; };
struct NTFS_VOLUME_DATA_BUFFER {
    LARGE_INTEGER VolumeSerialNumber, TotalClusters, MftValidDataLength;
    DWORD BytesPerSector = 512, BytesPerCluster = 4096, BytesPerFileRecordSegment = 1024;
};
struct NTFS_FILE_RECORD_INPUT_BUFFER { LARGE_INTEGER FileReferenceNumber; };
struct NTFS_FILE_RECORD_OUTPUT_BUFFER {
    LARGE_INTEGER FileReferenceNumber;
    DWORD FileRecordLength;
    unsigned char FileRecordBuffer[1];
};
struct BY_HANDLE_FILE_INFORMATION { DWORD dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow; };
struct USN_JOURNAL_DATA_V0 {
    std::uint64_t UsnJournalID = 7;
    LONGLONG FirstUsn = 0, NextUsn = 100, LowestValidUsn = 0;
};
struct READ_USN_JOURNAL_DATA_V0 {
    LONGLONG StartUsn = 0;
    DWORD ReasonMask = 0, ReturnOnlyOnClose = 0;
    std::uint64_t UsnJournalID = 0;
};
static const HANDLE INVALID_HANDLE_VALUE = reinterpret_cast<HANDLE>(std::intptr_t{-1});
constexpr DWORD ERROR_SUCCESS = 0, ERROR_ACCESS_DENIED = 5, ERROR_INVALID_DATA = 13;
constexpr DWORD ERROR_FILE_NOT_FOUND = 2, ERROR_HANDLE_EOF = 38;
[[maybe_unused]] constexpr DWORD ERROR_INSUFFICIENT_BUFFER = 122;
constexpr DWORD ERROR_JOURNAL_NOT_ACTIVE = 1179, ERROR_JOURNAL_DELETE_IN_PROGRESS = 1178;
constexpr DWORD FSCTL_GET_NTFS_VOLUME_DATA = 1, FSCTL_GET_NTFS_FILE_RECORD = 2;
constexpr DWORD FSCTL_QUERY_USN_JOURNAL = 3, FSCTL_READ_USN_JOURNAL = 4;
constexpr DWORD GENERIC_READ = 1, FILE_SHARE_READ = 1, FILE_SHARE_WRITE = 2, FILE_SHARE_DELETE = 4;
constexpr DWORD OPEN_EXISTING = 3, FILE_BEGIN = 0, FILE_ATTRIBUTE_DIRECTORY = 16;
constexpr DWORD FILE_READ_ATTRIBUTES = 0x80, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
constexpr DWORD FILE_FLAG_BACKUP_SEMANTICS = 0x02000000, FILE_NAME_OPENED = 8, VOLUME_NAME_GUID = 1;
constexpr int FALSE = 0;
static void put(Bytes& bytes, std::size_t at, std::uint64_t value, std::size_t width) {
    for (std::size_t i = 0; i < width; ++i) bytes.at(at + i) = std::byte((value >> (i * 8)) & 255);
}
static Bytes resident(DWORD type, const Bytes& data) {
    Bytes result((24 + data.size() + 7) & ~std::size_t{7});
    put(result, 0, type, 4); put(result, 4, result.size(), 4);
    put(result, 16, data.size(), 4); put(result, 20, 24, 2);
    std::copy(data.begin(), data.end(), result.begin() + 24); return result;
}
static Bytes stream(DWORD type, std::uint64_t low, std::uint64_t count,
    std::uint64_t lcn, std::uint64_t logical) {
    Bytes result(72);
    put(result, 0, type, 4); put(result, 4, result.size(), 4); put(result, 8, 1, 1);
    put(result, 16, low, 8); put(result, 24, low + count - 1, 8); put(result, 32, 64, 2);
    put(result, 40, count * 4096, 8); put(result, 48, logical, 8); put(result, 56, logical, 8);
    put(result, 64, 0x11, 1); put(result, 65, count, 1); put(result, 66, lcn, 1);
    return result;
}
static Bytes record(std::initializer_list<Bytes> attributes, unsigned flags = 1,
    unsigned sequence = 1, std::uint64_t base = 0) {
    Bytes result(1024);
    put(result, 0, 0x454c4946, 4); put(result, 4, 48, 2); put(result, 6, 3, 2);
    put(result, 16, sequence, 2); put(result, 20, 56, 2); put(result, 22, flags, 2);
    put(result, 28, 1024, 4); put(result, 32, base, 8);
    std::size_t at = 56;
    for (const auto& attribute : attributes) {
        std::copy(attribute.begin(), attribute.end(), result.begin() + at); at += attribute.size();
    }
    put(result, at, 0xffffffffU, 4); put(result, 24, at + 4, 4);
    put(result, 48, 0xa55a, 2);
    for (unsigned sector = 0; sector < 2; ++sector) {
        const std::size_t tail = (sector + 1) * 512 - 2;
        result[50 + sector * 2] = result[tail]; result[51 + sector * 2] = result[tail + 1];
        put(result, tail, 0xa55a, 2);
    }
    return result;
}
static Bytes fsctlRecord(Bytes bytes) {
    const auto usa = static_cast<std::size_t>(static_cast<unsigned>(bytes.at(4))
        | (static_cast<unsigned>(bytes.at(5)) << 8));
    for (std::size_t sector = 0; sector < bytes.size() / 512; ++sector) {
        bytes[(sector + 1) * 512 - 2] = bytes.at(usa + (sector + 1) * 2);
        bytes[(sector + 1) * 512 - 1] = bytes.at(usa + (sector + 1) * 2 + 1);
    }
    return bytes;
}

static Bytes file(const std::u16string& name, unsigned size = 17) {
    Bytes filename(66 + name.size() * 2);
    put(filename, 0, (std::uint64_t{1} << 48) | 5, 8);
    put(filename, 64, name.size(), 1); put(filename, 65, 1, 1);
    for (std::size_t i = 0; i < name.size(); ++i) put(filename, 66 + i * 2, name[i], 2);
    return record({resident(0x30, filename), resident(0x80, Bytes(size))}, 1, 2);
}
struct Simulation {
    NTFS_VOLUME_DATA_BUFFER info;
    std::map<std::uint64_t, Bytes> records;
    Bytes storage = Bytes(128 * 4096);
    std::uint64_t offset = 0;
    DWORD error = 0, journalError = 0;
    bool journal = false, metadataChanges = false, mappingChanges = false, shortRead = false;
    bool enforceAlignment = true, cachedTailChanges = false;
    bool nearestLowerRecord = false, malformedRecoveryRecord = false, shortRecoveryRecord = false;
    DWORD recoveryError = 0;
    unsigned recoveryReads = 0;
    std::shared_ptr<std::atomic_bool> cancelDuringRecovery;
    unsigned opens = 0, closes = 0, mappingReads = 0, listReads = 0;
    unsigned targetOpens = 0;
    bool replacedTarget = false;
    bool changedForensicBase = false;
    bool changedDirectoryParent = false;
    unsigned directoryRecordReads = 0;
    std::vector<std::uint64_t> indexReadOffsets;
    bool changeJournalAfterRead = false;
    std::int64_t firstUsn = 0, lowestValidUsn = 0;
    std::int64_t nextUsn = 100;
    unsigned journalReads = 0;
    std::optional<Bytes> journalPacket;
    std::vector<std::uint64_t> dirty;
    void seed(bool external = false) {
        info.VolumeSerialNumber.QuadPart = 11; info.TotalClusters.QuadPart = 128;
        info.MftValidDataLength.QuadPart = 8 * 1024;
        if (external) {
            Bytes list(64);
            put(list, 0, 0x80, 4); put(list, 4, 32, 2); put(list, 16, std::uint64_t{1} << 48, 8);
            put(list, 32, 0x80, 4); put(list, 36, 32, 2); put(list, 40, 1, 8);
            put(list, 48, (std::uint64_t{1} << 48) | 7, 8);
            records[0] = record({stream(0x20, 0, 1, 40, list.size()), stream(0x80, 0, 1, 20, 8192)});
            records[7] = record({stream(0x80, 1, 1, 21, 0)}, 1, 1, std::uint64_t{1} << 48);
            std::copy(list.begin(), list.end(), storage.begin() + 40 * 4096);
        } else records[0] = record({stream(0x80, 0, 2, 20, 8192)});
        records[5] = record({}, 3);
        records[6] = file(u"alpha.txt");
        for (const auto& item : records)
            std::copy(item.second.begin(), item.second.end(), storage.begin() + 20 * 4096 + item.first * 1024);
    }
};
static Simulation* simulation = nullptr;
static DWORD GetLastError() { return simulation->error; }
static HANDLE CreateFileW(const wchar_t*, DWORD access, DWORD sharing, void*, DWORD mode, DWORD flags, void*) {
    if (sharing != (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE) || mode != OPEN_EXISTING)
        throw std::runtime_error("backend did not use a shared read-only volume handle");
    if (access == FILE_READ_ATTRIBUTES && flags == (FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)) {
        ++simulation->targetOpens;
        ++simulation->opens;
        return &simulation->targetOpens;
    }
    if (access != GENERIC_READ || flags != 0)
        throw std::runtime_error("backend opened an unexpected access mode");
    ++simulation->opens; return simulation;
}
static int CloseHandle(HANDLE handle) {
    if (handle != simulation && handle != &simulation->targetOpens)
        throw std::runtime_error("wrong handle closed");
    ++simulation->closes; return 1;
}
[[maybe_unused]] static int GetFileInformationByHandle(HANDLE handle, BY_HANDLE_FILE_INFORMATION* output) {
    if (handle != &simulation->targetOpens) throw std::runtime_error("not a target handle");
    output->dwVolumeSerialNumber = static_cast<DWORD>(simulation->info.VolumeSerialNumber.QuadPart);
    output->nFileIndexHigh = 2U << 16;
    output->nFileIndexLow = simulation->replacedTarget && simulation->targetOpens > 1 ? 7U : 6U;
    return 1;
}
[[maybe_unused]] static DWORD GetFinalPathNameByHandleW(HANDLE handle, wchar_t* output, DWORD capacity, DWORD flags) {
    if (handle != &simulation->targetOpens || flags != (FILE_NAME_OPENED | VOLUME_NAME_GUID))
        throw std::runtime_error("expected the volume identity of the held file object");
    constexpr wchar_t targetPath[] = L"\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\alpha.txt";
    if (capacity < sizeof(targetPath) / sizeof(wchar_t)) return static_cast<DWORD>(sizeof(targetPath) / sizeof(wchar_t));
    std::wmemcpy(output, targetPath, sizeof(targetPath) / sizeof(wchar_t));
    return static_cast<DWORD>(sizeof(targetPath) / sizeof(wchar_t) - 1);
}
static int SetFilePointerEx(HANDLE, LARGE_INTEGER offset, void*, DWORD mode) {
    if (offset.QuadPart < 0 || mode != FILE_BEGIN) return FALSE;
    simulation->offset = std::uint64_t(offset.QuadPart); return 1;
}
static int ReadFile(HANDLE, void* output, DWORD size, DWORD* returned, void*) {
    auto& state = *simulation;
    if ((state.enforceAlignment && reinterpret_cast<std::uintptr_t>(output) % std::max<DWORD>(state.info.BytesPerSector, 4096))
        || state.offset % state.info.BytesPerSector || size % state.info.BytesPerSector
        || state.offset > state.storage.size() || size > state.storage.size() - state.offset) {
        state.error = ERROR_INVALID_DATA; return FALSE;
    }
    if (state.offset == 40 * 4096) ++state.listReads;
    if (state.offset >= 50 * 4096) state.indexReadOffsets.push_back(state.offset);
    *returned = state.shortRead ? size - 1 : size;
    std::memcpy(output, state.storage.data() + state.offset, *returned); return 1;
}
static int DeviceIoControl(HANDLE, DWORD code, void* input, DWORD, void* output, DWORD size, DWORD* returned, void*) {
    auto& state = *simulation;
    if (code == FSCTL_GET_NTFS_VOLUME_DATA) {
        std::memcpy(output, &state.info, sizeof(state.info)); *returned = sizeof(state.info); return 1;
    }
    if (code == FSCTL_GET_NTFS_FILE_RECORD) {
        const auto index = std::uint64_t(static_cast<NTFS_FILE_RECORD_INPUT_BUFFER*>(input)->FileReferenceNumber.QuadPart);
        if (index == 6 || index == 7) {
            ++state.recoveryReads;
            if (state.cancelDuringRecovery) state.cancelDuringRecovery->store(true);
            if (state.recoveryError) { state.error = state.recoveryError; return FALSE; }
        }
        auto found = state.records.find(index);
        if (found == state.records.end() && state.nearestLowerRecord) {
            found = state.records.upper_bound(index);
            if (found != state.records.begin()) --found;
            else found = state.records.end();
        }
        if (found == state.records.end()) { state.error = ERROR_FILE_NOT_FOUND; return FALSE; }
        Bytes bytes = fsctlRecord(found->second);
        if (index == 6 && state.changedForensicBase && state.recoveryReads > 2) put(bytes, 8, 654, 8);
        if (index == 5) {
            ++state.directoryRecordReads;
            if (state.changedDirectoryParent && state.directoryRecordReads > 1) put(bytes, 8, 756, 8);
        }
        if (index == 6 && state.malformedRecoveryRecord) put(bytes, 56 + 4, 0xfffffff8U, 4);
        if (index == 6 && state.cachedTailChanges) put(bytes, 510, u'新', 2);
        if (index == 0) {
            ++state.mappingReads;
            if (state.mappingReads > 1 && state.metadataChanges) put(bytes, 8, 991, 8); // FILE LSN only.
            if (state.mappingReads > 1 && state.mappingChanges) put(bytes, 56 + 66, 22, 1); // A real LCN move.
        }
        const std::size_t header = offsetof(NTFS_FILE_RECORD_OUTPUT_BUFFER, FileRecordBuffer);
        if (size < header + bytes.size()) throw std::runtime_error("output buffer too small");
        auto* result = static_cast<NTFS_FILE_RECORD_OUTPUT_BUFFER*>(output);
        result->FileReferenceNumber.QuadPart = LONGLONG(found->first); result->FileRecordLength = DWORD(bytes.size());
        std::memcpy(static_cast<std::byte*>(output) + header, bytes.data(), bytes.size());
        *returned = DWORD(header + bytes.size() - ((index == 6 && state.shortRecoveryRecord) ? 1 : 0)); return 1;
    }
    if (code == FSCTL_QUERY_USN_JOURNAL) {
        if (!state.journal || state.journalError) {
            state.error = state.journalError ? state.journalError : ERROR_JOURNAL_NOT_ACTIVE; return FALSE;
        }
        USN_JOURNAL_DATA_V0 journal; journal.NextUsn = state.nextUsn;
        journal.FirstUsn = state.firstUsn;
        journal.LowestValidUsn = state.lowestValidUsn;
        if (state.changeJournalAfterRead && state.journalReads > 0) ++journal.UsnJournalID;
        std::memcpy(output, &journal, sizeof(journal)); *returned = sizeof(journal); return 1;
    }
    if (code == FSCTL_READ_USN_JOURNAL) {
        ++state.journalReads;
        if (state.journalPacket) {
            const auto& request = *static_cast<READ_USN_JOURNAL_DATA_V0*>(input);
            if (request.StartUsn != 64 || request.UsnJournalID != 7 || request.ReasonMask != 0xffffffffU
                || request.ReturnOnlyOnClose || size > 64 * 1024 || state.journalPacket->size() > size)
                throw std::runtime_error("expected one bounded USN read at the exact SI anchor");
            std::memcpy(output, state.journalPacket->data(), state.journalPacket->size());
            *returned = static_cast<DWORD>(state.journalPacket->size());
            return 1;
        }
        Bytes data(8 + state.dirty.size() * 64);
        put(data, 0, std::uint64_t(state.nextUsn), 8);
        std::size_t at = 8;
        for (auto reference : state.dirty) {
            put(data, at, 64, 4); put(data, at + 4, 2, 2); put(data, at + 8, reference, 8);
            put(data, at + 24, std::uint64_t(state.nextUsn - 1), 8); put(data, at + 56, 2, 2);
            put(data, at + 58, 60, 2); put(data, at + 60, u'x', 2); at += 64;
        }
        if (data.size() > size) throw std::runtime_error("journal output buffer too small");
        std::memcpy(output, data.data(), data.size()); *returned = DWORD(data.size()); return 1;
    }
    throw std::runtime_error("unexpected DeviceIoControl");
}
// KSWORD_WHOLE_PRODUCTION_BACKEND
static int checks = 0;
static void check(bool value, const char* message) {
    ++checks;
    if (!value) throw std::runtime_error(message);
}
static ks::files::NtfsFastIndex::Snapshot build(Simulation& state, const ks::files::NtfsFastIndex::Cancel& cancel = {}) {
    simulation = &state;
    const auto result = ks::files::NtfsFastIndex::build(QStringLiteral("C:\\"), cancel);
    check(state.opens == state.closes, "volume handle leaked"); return result;
}
#ifdef KSWORD_TEST_I30_EVIDENCE
static void checkDirectoryEvidence()
{
    using Index = ks::files::NtfsFastIndex;
    using Status = ks::files::NtfsDirectoryEvidenceStatus;
    using Kind = ks::files::NtfsForensicFindingKind;
    constexpr quint64 parent = (quint64{1} << 48) | 5;
    constexpr quint64 target = (quint64{2} << 48) | 6;
    constexpr quint64 time = 132000000000000015ULL;
    constexpr char16_t name[] = u"alpha.txt";
    constexpr std::size_t nameLength = std::size(name) - 1;
    Bytes key(66 + nameLength * 2);
    put(key, 0, parent, 8); put(key, 8, time, 8); put(key, 56, 0x21, 4);
    put(key, 64, nameLength, 1); put(key, 65, 1, 1);
    for (std::size_t i = 0; i < nameLength; ++i) put(key, 66 + i * 2, name[i], 2);
    const auto entryBytes = (16 + key.size() + 7) & ~std::size_t{7};
    const auto putEntry = [&](Bytes& data, std::size_t at, quint64 reference) {
        put(data, at, reference, 8);
        put(data, at + 8, entryBytes, 2); put(data, at + 10, key.size(), 2);
        std::copy(key.cbegin(), key.cend(), data.begin() + at + 16);
        const auto sentinel = at + entryBytes;
        put(data, sentinel + 8, 16, 2); put(data, sentinel + 12, 2, 2);
    };
    const auto asRoot = [](const Bytes& value) {
        Bytes result((32 + value.size() + 7) & ~std::size_t{7});
        put(result, 0, 0x90, 4); put(result, 4, result.size(), 4);
        put(result, 9, 4, 1); put(result, 10, 24, 2);
        put(result, 16, value.size(), 4); put(result, 20, 32, 2);
        for (std::size_t i = 0; i < 4; ++i) put(result, 24 + i * 2, u"$I30"[i], 2);
        std::copy(value.cbegin(), value.cend(), result.begin() + 32);
        return result;
    };
    Bytes root(32 + entryBytes + 16);
    put(root, 0, 0x30, 4); put(root, 4, 1, 4); put(root, 8, 4096, 4); put(root, 12, 1, 1);
    put(root, 16, 16, 4); put(root, 20, root.size() - 16, 4); put(root, 24, root.size() - 16, 4);
    putEntry(root, 32, target);
    Simulation capture; capture.seed();
    const auto inspect = [&capture](bool correlate = true) {
        simulation = &capture;
        capture.targetOpens = capture.directoryRecordReads = 0;
        capture.indexReadOffsets.clear();
        auto result = Index::inspectFile(QStringLiteral("C:\\alpha.txt"), correlate);
        check(result.ok && capture.opens == capture.closes, "$I30 correlation lost the target or leaked handles");
        return result;
    };
    capture.records[5] = record({asRoot(root)}, 3);
    check(inspect(false).directoryIndex.empty() && capture.directoryRecordReads == 0,
        "ordinary inspection acquired directory evidence without correlation");
    const auto residentResult = inspect();
    check(residentResult.directoryIndex.size() == 1, "$I30 result did not correspond to the file name");
    const auto& residentName = residentResult.directoryIndex.first();
    check(residentName.status == Status::Captured && residentName.entry && !residentName.indexBlockVcn
        && residentName.entry->times[0] == time && residentName.entry->attributes == 0x21
        && residentName.entry->recordReference == target && residentName.entry->parentReference == parent
        && capture.indexReadOffsets.empty(), "resident $I30 evidence was not captured exactly");
    const auto findings = summarizeNtfsForensicFindings(residentResult);
    check(std::any_of(findings.cbegin(), findings.cend(), [](const auto& finding) {
        return finding.kind == Kind::DirectoryIndexTimeDifferences && finding.count == 1;
    }) && std::any_of(findings.cbegin(), findings.cend(), [](const auto& finding) {
        return finding.kind == Kind::DirectoryIndexFlagDifferences && finding.count == 1;
    }), "resident evidence did not produce its own time and flag comparisons");
    putEntry(root, 32, target + (quint64{1} << 48));
    capture.records[5] = record({asRoot(root)}, 3);
    check(inspect().directoryIndex.first().status == Status::NotFound,
        "same child record number with a different sequence was accepted");
    putEntry(root, 32, target);
    capture.records[5] = record({asRoot(root)}, 3, 2);
    check(inspect().directoryIndex.first().status == Status::Unavailable,
        "same parent record number with a different sequence was accepted");

    root.resize(56);
    std::fill(root.begin() + 16, root.end(), std::byte{});
    put(root, 8, 8192, 4); put(root, 12, 2, 1);
    put(root, 16, 16, 4); put(root, 20, 40, 4); put(root, 24, 40, 4); put(root, 28, 1, 1);
    put(root, 40, 24, 2); put(root, 44, 3, 2); put(root, 48, 2, 8);
    Bytes allocation(88);
    put(allocation, 0, 0xa0, 4); put(allocation, 4, allocation.size(), 4);
    put(allocation, 8, 1, 1); put(allocation, 9, 4, 1); put(allocation, 10, 64, 2);
    put(allocation, 24, 3, 8); put(allocation, 32, 72, 2);
    for (std::size_t off : {40U, 48U, 56U}) put(allocation, off, 16384, 8);
    for (std::size_t i = 0; i < 4; ++i) put(allocation, 64 + i * 2, u"$I30"[i], 2);
    // Allocation VCN 2 is LCN 52, while VCN 3 is in the separate run at LCN 70.
    put(allocation, 72, 0x11, 1); put(allocation, 73, 3, 1); put(allocation, 74, 50, 1);
    put(allocation, 75, 0x11, 1); put(allocation, 76, 1, 1); put(allocation, 77, 20, 1);
    capture.records[5] = record({asRoot(root), allocation}, 3);
    Bytes block(8192);
    put(block, 0, 0x58444e49, 4);
    put(block, 4, 40, 2); put(block, 6, 17, 2); put(block, 16, 2, 8);
    put(block, 24, 56, 4); put(block, 28, 56 + entryBytes + 16, 4); put(block, 32, block.size() - 24, 4);
    putEntry(block, 80, target);
    put(block, 40, 0x91b6, 2);
    for (std::size_t sector = 1; sector <= 16; ++sector) {
        const auto tail = sector * 512 - 2;
        block[40 + sector * 2] = block[tail]; block[41 + sector * 2] = block[tail + 1];
        put(block, tail, 0x91b6, 2);
    }
    std::copy_n(block.cbegin(), 4096, capture.storage.begin() + 52 * 4096);
    std::copy_n(block.cbegin() + 4096, 4096, capture.storage.begin() + 70 * 4096);
    const auto allocatedResult = inspect();
    const auto& allocatedName = allocatedResult.directoryIndex.first();
    check(allocatedName.status == Status::Captured && allocatedName.entry && allocatedName.indexBlockVcn == 2
        && allocatedName.entry->times[0] == time && capture.directoryRecordReads == 2
        && capture.indexReadOffsets == std::vector<std::uint64_t>{52 * 4096, 70 * 4096},
        "fragmented index block was not acquired and the parent was not revalidated");
    capture.changedDirectoryParent = true;
    const auto changed = inspect().directoryIndex.first();
    check(changed.status == Status::Incomplete && !changed.entry,
        "a changed parent FILE record did not invalidate the allocated evidence");
    capture.changedDirectoryParent = false;
    put(capture.storage, 70 * 4096 + 510, 0, 2);
    const auto torn = inspect().directoryIndex.first();
    check(torn.status == Status::Incomplete && !torn.entry,
        "a torn INDX block was published or a partial read was treated as absence");
}
#endif
int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    using Index = ks::files::NtfsFastIndex;
    constexpr std::uint64_t fileReference = (std::uint64_t{2} << 48) | 6;
    try {
        const QString scenario = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QStringLiteral("all");
#ifdef KSWORD_TEST_I30_EVIDENCE
        if (scenario == QStringLiteral("all")) checkDirectoryEvidence();
#endif
#ifdef KSWORD_TEST_MFT_INSPECTION
        if (scenario == QStringLiteral("all")) {
            const auto extensionReference = (std::uint64_t{4} << 48) | 7;
            Bytes list(32);
            put(list, 0, 0x30, 4); put(list, 4, 32, 2);
            put(list, 16, extensionReference, 8); put(list, 24, 3, 2);
            Bytes standard(72);
            put(standard, 0, 132000000000000000ULL, 8);
            put(standard, 8, 132000000000000010ULL, 8);
            put(standard, 16, 132000000000000020ULL, 8);
            put(standard, 24, 132000000000000030ULL, 8);
            put(standard, 32, 0x20, 4);
            Bytes filename(68);
            put(filename, 8, 132000000000000000ULL, 8);
            put(filename, 16, 132000000000000050ULL, 8);
            put(filename, 24, UINT64_MAX, 8);
            put(filename, 56, 0x21, 4);
            put(filename, 64, 1, 1); put(filename, 65, 1, 1); put(filename, 66, u'x', 2);
            auto name = resident(0x30, filename);
            put(name, 14, 3, 2);
            Simulation capture; capture.seed();
            capture.records[6] = record({resident(0x10, standard), resident(0x20, list)}, 1, 2);
            capture.records[7] = record({name}, 1, 4, fileReference);
            const auto inspect = [&capture]() {
                simulation = &capture;
                capture.recoveryReads = capture.targetOpens = 0;
                auto observation = Index::inspectFile(QStringLiteral("C:\\alpha.txt"));
                check(capture.opens == capture.closes, "forensic handles leaked");
                return observation;
            };
            const auto snapshot = inspect();
            check(snapshot.ok && snapshot.extensionsComplete && snapshot.path == QStringLiteral("C:\\alpha.txt")
                && snapshot.capturedUtc.isValid() && snapshot.fileReference == fileReference,
                "verified FILE record capture failed");
            check(snapshot.record.fileNames.size() == 1 && snapshot.record.fileNames[0].recordReference == extensionReference
                && snapshot.record.attributeDirectory.size() == 3, "verified extension was not included");
            check(snapshot.recordBytes.size() == 1024 && snapshot.recordBytes.startsWith("FILE"),
                "export bytes are not the captured logical FILE record");

            using Kind = ks::files::NtfsForensicFindingKind;
            const auto findings = summarizeNtfsForensicFindings(snapshot);
            const auto count = [&findings](Kind kind) {
                const auto it = std::find_if(findings.begin(), findings.end(), [kind](const auto& finding) { return finding.kind == kind; });
                return it == findings.end() ? 0 : it->count;
            };
            check(count(Kind::NameTimeDifferences) == 3 && count(Kind::NameOutOfRangeTimes) == 1
                && count(Kind::NameZeroTimes) == 1 && count(Kind::NameFlagDifferences) == 1
                && count(Kind::NameParentIdentityMissing) == 1 && count(Kind::AttributeListIncomplete) == 0,
                "forensic finding groups/counts did not reflect the file name item");

            capture.changedForensicBase = true;
            const auto changed = inspect();
            check(changed.ok && !changed.extensionsComplete && !changed.extensionWarning.isEmpty()
                && changed.record.fileNames.empty(), "changed base record did not exclude extension capture");
            capture.changedForensicBase = false;
            capture.records[7] = record({name}, 1, 5, fileReference);
            const auto reused = inspect();
            check(reused.ok && !reused.extensionsComplete && reused.record.fileNames.empty(),
                "reused extension record was not rejected");
            capture.replacedTarget = true;
            check(!inspect().ok, "replacement of original path was not detected");
        }
#endif
#ifdef KSWORD_TEST_USN_EVIDENCE
        if (scenario == QStringLiteral("all")) {
            using Status = ks::files::NtfsJournalStatus;
            constexpr quint64 parentReference = (std::uint64_t{1} << 48) | 5;
            constexpr quint64 eventTime = 132000000000000055ULL;
            Simulation capture; capture.seed();
            Bytes standard(72);
            put(standard, 64, 64, 8);
            capture.records[6] = record({resident(0x10, standard)}, 1, 2);
            capture.journal = true;
            capture.firstUsn = 16;
            capture.lowestValidUsn = 32;
            Bytes packet(72);
            put(packet, 0, 128, 8); put(packet, 8, 64, 4); put(packet, 12, 2, 2);
            put(packet, 16, fileReference, 8); put(packet, 24, parentReference, 8);
            put(packet, 32, 64, 8); put(packet, 40, eventTime, 8);
            put(packet, 48, 0x80008000U, 4); put(packet, 52, 1, 4);
            put(packet, 56, 785, 4); put(packet, 60, 0x20, 4);
            put(packet, 64, 2, 2); put(packet, 66, 60, 2); put(packet, 68, u'源', 2);
            capture.nextUsn = 128;
            capture.journalPacket = packet;
            const auto inspect = [&capture](bool correlate = true) {
                simulation = &capture;
                capture.targetOpens = capture.journalReads = 0;
                const auto observation = Index::inspectFile(QStringLiteral("C:\\alpha.txt"), correlate);
                check(observation.ok && capture.opens == capture.closes, "journal correlation changed MFT availability or leaked a handle");
                return observation.journal;
            };
            check(inspect(false).status == Status::NotRequested && capture.journalReads == 0,
                "ordinary outer-list inspection read the USN journal");
            const auto evidence = inspect();
            check(evidence.status == Status::Captured && evidence.event && evidence.anchorUsn == 64
                && evidence.journalId == 7 && evidence.firstRetainedUsn == 32 && evidence.nextUsn == 128
                && capture.journalReads == 1, "retained journal event was not acquired");
            const auto& event = *evidence.event;
            check(event.usn == 64 && event.timestamp == eventTime && event.fileReference == fileReference
                && event.parentReference == parentReference && event.reason == 0x80008000U
                && event.sourceInfo == 1 && event.securityId == 785 && event.attributes == 0x20
                && event.name == QStringLiteral("源"), "journal event payload was not retained exactly");
            capture.firstUsn = 65;
            check(inspect().status == Status::AnchorOutsideRetention && capture.journalReads == 0,
                "retention gap was read as evidence");
            capture.firstUsn = 16;
            put(*capture.journalPacket, 16, fileReference + (std::uint64_t{1} << 48), 8);
            check(inspect().status == Status::IdentityMismatch, "stale sequence was acquired as a journal event");
            capture.journalPacket = packet;
            put(*capture.journalPacket, 32, 72, 8);
            check(inspect().status == Status::AnchorNotFound, "a later event was mistaken for the exact anchor");
            capture.journalPacket = packet;
            put(*capture.journalPacket, 64, 6, 2);
            check(inspect().status == Status::MalformedRecord, "out-of-range journal name was accepted");
            capture.journalPacket = packet;
            put(*capture.journalPacket, 12, 4, 2);
            check(inspect().status == Status::UnsupportedRecord, "unknown journal layout was parsed as V2");
            capture.journalPacket = packet;
            capture.changeJournalAfterRead = true;
            const auto resetJournal = inspect();
            check(resetJournal.status == Status::JournalChanged && !resetJournal.event,
                "a journal identity change did not discard collected evidence");
        }
#endif
        if (scenario == QStringLiteral("all") || scenario == QStringLiteral("continuation")) {
            // A continuation's 64-byte nonresident header does not contain the
            // compressed/sparse TotalAllocated field. Its size fields are also
            // undefined; only LowestVcn == 0 owns authoritative stream sizes.
            for (unsigned flags : {0x8000U, 1U, 0x8001U, 0U}) {
                Simulation continuation; continuation.seed();
                auto data = stream(0x80, 4, 1, 21, 0); put(data, 12, flags, 2);
                if (flags == 0x8000U) {
                    // Match the failing live volume's structural metadata,
                    // without copying any names, user payload or disk bytes.
                    data.resize(784); put(data, 4, data.size(), 4);
                    put(data, 16, 30464, 8); put(data, 24, 55183, 8);
                    put(data, 64, 0x12, 1); put(data, 65, 24720, 2);
                    put(data, 67, 21, 1); put(data, 68, 0, 1);
                }
                auto extension = record({data}, 1, 2, fileReference);
                continuation.records[7] = extension;
                std::copy(extension.begin(), extension.end(), continuation.storage.begin() + 20 * 4096 + 7 * 1024);
                const auto result = build(continuation);
                if (!result->complete) std::cerr << "BACKEND_ERROR=" << result->error.toStdString() << '\n';
                check(result->complete && result->error.isEmpty(), "legal compact nonresident continuation rejected by complete backend");
                check(result->entries.value(fileReference).sizeKnown && result->entries.value(fileReference).logicalBytes == 17,
                    "continuation sizes replaced the base file's authoritative size");
                check(result->extensions.contains((std::uint64_t{2} << 48) | 7), "continuation extension identity was lost");
                check(continuation.recoveryReads == 0, "valid compact continuation unnecessarily required FSCTL recovery");

                // Exercise genuinely undefined words independently of the
                // compact sparse-header regression, including non-sparse DATA.
                put(data, 40, UINT64_MAX, 8); put(data, 48, UINT64_MAX, 8); put(data, 56, UINT64_MAX, 8);
                extension = record({data}, 1, 2, fileReference);
                continuation.records[7] = extension;
                std::copy(extension.begin(), extension.end(), continuation.storage.begin() + 20 * 4096 + 7 * 1024);
                const auto undefinedSizes = build(continuation);
                check(undefinedSizes->complete && undefinedSizes->entries.value(fileReference).logicalBytes == 17,
                    "undefined continuation size fields prevented a complete snapshot");
            }
            if (scenario == QStringLiteral("continuation")) {
                std::cout << "NTFS_BACKEND_IO=PASS CHECKS=" << checks << " SCENARIO=continuation\n"; return 0;
            }
        }
        if (scenario == QStringLiteral("all") || scenario == QStringLiteral("record-recovery")) {
            // Raw reads of an active volume can see a torn FILE sector while
            // NTFS can still return a coherent, already-fixed-up cache record.
            Simulation recover; recover.seed();
            put(recover.storage, 20 * 4096 + 6 * 1024 + 510, 0, 2);
            const auto recovered = build(recover);
            if (!recovered->complete) std::cerr << "BACKEND_ERROR=" << recovered->error.toStdString() << '\n';
            check(recovered->complete && recovered->error.isEmpty(), "coherent FSCTL record did not recover a torn raw FILE slot");
            check(Index::fullPath(*recovered, fileReference) == QStringLiteral("C:\\alpha.txt")
                && recovered->entries.value(fileReference).logicalBytes == 17, "record recovery lost the file name or data size");
            check(recover.recoveryReads == 1, "a torn record must use one bounded FSCTL read");

            // A deleted FILE remnant cannot be trusted as a live record. The
            // real FSCTL returns the nearest lower live record for this hole.
            Simulation hole; hole.seed(); hole.nearestLowerRecord = true;
            auto remnant = file(u"deleted.txt"); put(remnant, 510, 0, 2);
            std::copy(remnant.begin(), remnant.end(), hole.storage.begin() + 20 * 4096 + 7 * 1024);
            const auto holes = build(hole);
            check(holes->complete && Index::fullPath(*holes, fileReference) == QStringLiteral("C:\\alpha.txt"),
                "nearest-lower FSCTL response did not identify a deleted slot");
            check(holes->entries.size() == 3 && hole.recoveryReads == 1,
                "nearest-lower record was inserted as the requested deleted identity");

            Simulation unused; unused.seed(); unused.records[6] = record({}, 0, 2);
            put(unused.storage, 20 * 4096 + 6 * 1024 + 510, 0, 2);
            const auto deleted = build(unused);
            check(deleted->complete && !deleted->entries.contains(fileReference) && unused.recoveryReads == 1,
                "a recovered unused logical record retained stale raw file metadata");

            Simulation extension; extension.seed();
            auto coherentExtension = file(u"alias.txt"); put(coherentExtension, 32, fileReference, 8);
            extension.records[7] = coherentExtension;
            auto tornExtension = coherentExtension;
            put(tornExtension, 32, (std::uint64_t{1} << 48) | 5, 8); put(tornExtension, 510, 0, 2);
            std::copy(tornExtension.begin(), tornExtension.end(), extension.storage.begin() + 20 * 4096 + 7 * 1024);
            const auto extended = build(extension);
            constexpr std::uint64_t extensionReference = (std::uint64_t{2} << 48) | 7;
            check(extended->complete && extended->extensions.contains(extensionReference)
                && extended->extensions.value(extensionReference).baseReference == fileReference,
                "recovered extension metadata was read from the stale raw FILE bytes");

            Simulation denied; denied.seed(); denied.recoveryError = ERROR_ACCESS_DENIED;
            put(denied.storage, 20 * 4096 + 6 * 1024 + 510, 0, 2);
            const auto inaccessible = build(denied);
            check(!inaccessible->complete && inaccessible->error.contains(QString::number(ERROR_ACCESS_DENIED))
                && denied.recoveryReads == 1, "recovery permission failure was hidden or retried");

            Simulation invalid; invalid.seed(); invalid.malformedRecoveryRecord = true;
            put(invalid.storage, 20 * 4096 + 6 * 1024 + 510, 0, 2);
            const auto malformed = build(invalid);
            check(!malformed->complete && !malformed->error.isEmpty() && invalid.recoveryReads == 1,
                "malformed logical FSCTL record was accepted as a complete snapshot");

            Simulation shortRecord; shortRecord.seed(); shortRecord.shortRecoveryRecord = true;
            put(shortRecord.storage, 20 * 4096 + 6 * 1024 + 510, 0, 2);
            const auto truncated = build(shortRecord);
            check(!truncated->complete && !truncated->error.isEmpty() && shortRecord.recoveryReads == 1,
                "truncated FSCTL recovery output was accepted as complete");

            Simulation cancelled; cancelled.seed();
            cancelled.cancelDuringRecovery = std::make_shared<std::atomic_bool>(false);
            put(cancelled.storage, 20 * 4096 + 6 * 1024 + 510, 0, 2);
            const auto interrupted = build(cancelled, cancelled.cancelDuringRecovery);
            check(interrupted->cancelled && !interrupted->complete && cancelled.recoveryReads == 1,
                "cancellation during FSCTL recovery published a successful snapshot");
            if (scenario == QStringLiteral("record-recovery")) {
                std::cout << "NTFS_BACKEND_IO=PASS CHECKS=" << checks << " SCENARIO=record-recovery\n"; return 0;
            }
        }
        for (bool external : {false, true}) {
            if ((scenario == QStringLiteral("metadata") && external)
                || (scenario == QStringLiteral("attribute-list") && !external)) continue;
            Simulation state; state.seed(external); state.metadataChanges = !external;
            // Isolate mapping/list negative controls from the old buffer-address
            // defect. The full current matrix enforces physical-sector alignment.
            state.enforceAlignment = scenario == QStringLiteral("all");
            const auto result = build(state);
            if (!result->complete) std::cerr << "BACKEND_ERROR=" << result->error.toStdString() << '\n';
            check(result->complete && result->error.isEmpty(), external
                ? "a valid nonresident MFT attribute list was rejected"
                : "unchanged MFT mapping was rejected after a normal FILE LSN update");
            check(Index::fullPath(*result, fileReference) == QStringLiteral("C:\\alpha.txt"), "full backend lost the searchable file path");
            check(result->entries.value(fileReference).logicalBytes == 17, "full backend lost the file's space accounting");
            check(!external || state.listReads == 2, "nonresident MFT attribute list was not read and revalidated");
            check(external || state.recoveryReads == 0, "healthy raw FILE records unnecessarily used per-record FSCTL reads");
        }
        if (scenario != QStringLiteral("all")) {
            std::cout << "NTFS_BACKEND_IO=PASS CHECKS=" << checks << " SCENARIO=" << scenario.toStdString() << '\n'; return 0;
        }
        {
            // A fragmented MFT can split a record across 512-byte clusters.
            // Physical-sector I/O addresses must stay aligned after filled=512.
            Simulation state; state.seed(); state.info.BytesPerCluster = 512;
            auto data = stream(0x80, 0, 16, 20, 8192);
            data.resize(80); put(data, 4, data.size(), 4); put(data, 40, 8192, 8);
            put(data, 65, 1, 1); put(data, 67, 0x11, 1); put(data, 68, 15, 1); put(data, 69, 40, 1);
            state.records[0] = record({data});
            Bytes logical(8192);
            for (const auto& item : state.records)
                std::copy(item.second.begin(), item.second.end(), logical.begin() + item.first * 1024);
            std::copy(logical.begin(), logical.begin() + 512, state.storage.begin() + 20 * 512);
            std::copy(logical.begin() + 512, logical.end(), state.storage.begin() + 60 * 512);
            const auto result = build(state);
            check(result->complete && Index::fullPath(*result, fileReference) == QStringLiteral("C:\\alpha.txt"),
                "fragmented 512e MFT reads used an unaligned interior buffer");
        }
        {
            Simulation state; state.seed(); state.journal = true;
            const std::u16string name(230, u'文');
            state.records[6] = file(name);
            std::copy(state.records[6].begin(), state.records[6].end(), state.storage.begin() + 20 * 4096 + 6 * 1024);
            const auto previous = build(state);
            check(previous->complete, "cached-tail test baseline failed");
            state.cachedTailChanges = true; state.nextUsn = 200; state.dirty = {fileReference};
            const auto updated = Index::refresh(previous);
            auto changedName = name; changedName[182] = u'新';
            check(updated->complete && updated->entries.value(fileReference).name == QString::fromStdU16String(changedName),
                "FSCTL cache tail content was rejected or replaced by an old USA word");
            check(previous->entries.value(fileReference).name == QString::fromStdU16String(name),
                "cached-tail refresh mutated its previous snapshot");
        }
        {
            Simulation state; state.seed(); state.mappingChanges = true;
            const auto result = build(state);
            check(!result->complete && !result->error.isEmpty(), "a changed MFT physical mapping was published as complete");
        }
        {
            Simulation state; state.seed(true); state.records[7] = record({stream(0x80, 1, 1, 21, 0)}, 1, 2, std::uint64_t{1} << 48);
            const auto result = build(state);
            check(!result->complete && !result->error.isEmpty(), "stale attribute-list extension sequence was accepted");
        }
        {
            Simulation state; state.seed(); state.shortRead = true;
            const auto result = build(state);
            check(!result->complete && result->error.contains(QString::number(ERROR_HANDLE_EOF)), "successful short read did not report EOF");
        }
        {
            Simulation state; state.seed(); auto cancel = std::make_shared<std::atomic_bool>(true);
            const auto result = build(state, cancel);
            check(result->cancelled && !result->complete && state.opens == 0, "pre-cancelled build still opened the volume");
        }
        {
            Simulation state; state.seed(); state.journal = true;
            const auto previous = build(state);
            check(previous->complete && previous->journalAvailable, "journal build did not produce a usable baseline");
            state.nextUsn = 200; state.dirty = {fileReference}; state.records[6] = file(u"beta.txt", 31);
            const auto updated = Index::refresh(previous);
            check(updated->complete && updated->nextUsn == 200, "USN refresh did not publish the new cursor");
            check(Index::fullPath(*updated, fileReference) == QStringLiteral("C:\\beta.txt"), "USN refresh did not update the searchable name");
            check(updated->entries.value(fileReference).logicalBytes == 31, "USN refresh did not update space accounting");
            check(Index::fullPath(*previous, fileReference) == QStringLiteral("C:\\alpha.txt")
                && previous->entries.value(fileReference).logicalBytes == 17, "refresh mutated the old immutable snapshot");
            state.journalError = ERROR_ACCESS_DENIED;
            const auto failed = Index::refresh(updated);
            check(!failed->complete && failed->error.contains(QString::number(ERROR_ACCESS_DENIED))
                && !failed->rebuildRequired, "USN permission failure was disguised as a changed journal");
            check(Index::fullPath(*failed, fileReference) == QStringLiteral("C:\\beta.txt"), "refresh failure discarded the prior snapshot");
            auto cancel = std::make_shared<std::atomic_bool>(true);
            const auto opens = state.opens;
            const auto cancelled = Index::refresh(updated, cancel);
            check(!cancelled->complete && cancelled->cancelled && state.opens == opens, "pre-cancelled refresh performed I/O or reported success");
        }
        std::cout << "NTFS_BACKEND_IO=PASS CHECKS=" << checks << " WHOLE_BACKEND=1 NATIVE_NTFS=0\n";
    } catch (const std::exception& error) {
        std::cerr << "NTFS_BACKEND_IO=FAIL " << error.what() << '\n'; return 1;
    }
}
