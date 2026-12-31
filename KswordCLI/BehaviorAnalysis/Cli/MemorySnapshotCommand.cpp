#include "MemorySnapshotCommand.h"
#include "NativeStopMemoryJournal.h"

#include "../Memory/SelectedMemorySnapshot.h"
#include "../Project/ProjectMemorySnapshot.h"
#include "../Project/MemorySnapshotReader.h"
#include "../Project/ArchivedSourceRuleAnalysis.h"
#include "../Project/ProjectStorage.h"
#include "../Rules/BehaviorPresets.h"
#include "../../CommandRegistry.h"
#include "../../../Ksword5.1/Ksword5.1/ArkDriverClient/ArkDriverClient.h"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <cstring>
#include <filesystem>
#include <new>
#include <optional>
#include <stdexcept>
#include <vector>

namespace ks::cli::behavior_analysis {
namespace {
namespace project = Ksword::BehaviorAnalysis;
namespace storage = project::ProjectStorage;
using V = Ksword::Evidence::JsonValue;

std::string Utf8(const std::wstring& text)
{
    if (text.empty()) return {};
    const int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (!count) throw std::invalid_argument("Invalid Unicode argument");
    std::string result(count, '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), result.data(), count, nullptr, nullptr))
        throw std::invalid_argument("Invalid Unicode argument");
    return result;
}

std::wstring Wide(std::string_view text)
{
    if (text.empty()) return {};
    const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (!count) throw std::runtime_error("Invalid archived UTF-8");
    std::wstring result(count, L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), result.data(), count))
        throw std::runtime_error("Invalid archived UTF-8");
    return result;
}

Json DocumentJson(const V& value)
{
    const auto text = Wide(Ksword::Evidence::WriteJson(value));
    return {text, text};
}

Json Issue(const project::ProjectResult& issue)
{
    if (issue) return {};
    return Json::object({{L"error", Json::string(storage::WideAscii(project::ProjectErrorName(issue.error)))},
        {L"detail", Json::string(storage::WideAscii(issue.detail))}, {L"win32Error", Json::number(issue.nativeError)}});
}

Result Failed(const project::ProjectResult& issue)
{
    return {3, Json::object({{L"error", Issue(issue)}}), {}};
}

Result NativeFailure(const wchar_t* stage, DWORD error)
{
    return {3, Json::object({{L"stage", Json::string(stage)}, {L"win32Error", Json::number(error)}}), {}};
}

std::string SampleId(const Args& args)
{
    auto id = Utf8(args.require(L"--sample"));
    if (!storage::IsUuid(id)) throw std::invalid_argument("--sample must be a canonical sample UUID");
    return id;
}

// Only a successful strict read advances either coordinate. A batch keeps this
// cursor within one open document and sample, never across CLI invocations.
struct MemoryCursor {
    std::uint64_t ordinal = 0;
    std::uint64_t sequence = 0;
};

project::ProjectResult ReadThrough(const project::ProjectDocument& document, std::string_view sample,
    std::uint64_t ordinal, project::ArchivedMemorySnapshot& out, MemoryCursor& cursor,
    const std::atomic_bool* cancel = nullptr)
try {
    out = {};
    if (ordinal <= cursor.ordinal)
        return storage::Failure(project::ProjectError::InvalidArgument, "memorySnapshotOrdinal");
    while (cursor.ordinal < ordinal) {
        if (cancel && cancel->load()) return storage::Failure(project::ProjectError::IoError, "memoryExportCancelled", ERROR_CANCELLED);
        const auto index = cursor.ordinal + 1;
        const auto status = project::ReadMemorySnapshot(document, sample, index, cursor.sequence, out);
        if (!status) { out = {}; return status; }
        cursor = {index, out.boundary.lastSequence};
    }
    return {};
}
catch (const std::bad_alloc&) {
    out = {};
    return storage::Failure(project::ProjectError::LimitExceeded, "memorySnapshotReadResource", ERROR_NOT_ENOUGH_MEMORY);
}
catch (const std::length_error&) {
    out = {};
    return storage::Failure(project::ProjectError::LimitExceeded, "memorySnapshotReadCapacity", ERROR_NOT_ENOUGH_MEMORY);
}

project::ProjectResult NextOrdinal(const project::ProjectDocument& document, const std::wstring& path, std::string_view sample,
    std::uint64_t& ordinal, std::optional<std::uint64_t>& previous)
try {
    ordinal = 0;
    previous = 0;
    std::uint64_t count = 0;
    if (const auto status = InspectNativeJournalLane(path, sample, L"raw-memory", count); !status) return status;
    if (count == UINT64_MAX)
        return storage::Failure(project::ProjectError::LimitExceeded, "memorySnapshotOrdinalOverflow");
    for (std::uint64_t index = 0; index < count; ++index) {
        project::ArchivedMemorySnapshot snapshot;
        const auto status = project::ReadMemorySnapshot(document, sample, index + 1, previous, snapshot);
        if (!status) return status;
        previous = snapshot.boundary.lastSequence;
    }
    ordinal = count + 1; // 目录连续性和全部SHA/前链核验成功后才发布唯一追加位置。
    return {};
}
catch (const std::bad_alloc&) {
    return storage::Failure(project::ProjectError::LimitExceeded, "memorySnapshotAppendResource", ERROR_NOT_ENOUGH_MEMORY);
}
catch (const std::length_error&) {
    return storage::Failure(project::ProjectError::LimitExceeded, "memorySnapshotAppendCapacity", ERROR_NOT_ENOUGH_MEMORY);
}

// 保留原快照文档，只有离线read显式传入时才追加共享来源规则分析。
Json SnapshotJson(const project::ProjectDocument& document, std::string_view sample, std::uint64_t ordinal,
    const project::ArchivedMemorySnapshot& snapshot, const V* sourceRuleAnalysis = nullptr)
{
    std::vector<Json> pages;
    for (const auto& page : snapshot.pages) {
        pages.push_back(Json::object({{L"recordSequence", Json::count(page.sequence)}, {L"recordOffset", Json::count(page.offset)},
            {L"validLength", Json::count(page.bytes.size())}, {L"observation", DocumentJson(page.metadata)},
            {L"readObservation", page.readObservation ? DocumentJson(page.readObservation->metadata) : Json{}},
            {L"observedReadBytes", Json::count(page.readObservation ? page.readObservation->bytes.size() : 0)},
            {L"readObservationSequence", page.readObservation ? Json::count(page.readObservation->sequence) : Json{}},
            {L"readObservationRecordOffset", page.readObservation ? Json::count(page.readObservation->offset) : Json{}}}));
    }
    // 原字段和可选新增分析保持同层，不改变capture或export的既有输出。
    std::vector<std::pair<std::wstring, Json>> fields{{L"projectId", Json::string(storage::WideAscii(document.Info()->projectId))},
        {L"sampleId", Json::string(storage::WideAscii(sample))}, {L"stream", Json::string(L"raw-memory")},
        {L"ordinal", Json::count(ordinal)}, {L"segmentVerified", Json::boolean(true)},
        {L"sha256", Json::string(storage::WideAscii(snapshot.sha256))}, {L"endOffset", Json::count(snapshot.boundary.byteOffset)},
        {L"lastSequence", Json::count(snapshot.boundary.lastSequence)}, {L"capturedBytes", Json::count(snapshot.capturedBytes)},
        {L"observedReadBytes", Json::count(snapshot.observedReadBytes)},
        {L"unavailablePages", Json::count(snapshot.unavailablePages)}, {L"completeRange", Json::boolean(snapshot.completeRange)},
        // 后端取自已核验的原计划；旧档缺字段用null，不借当前命令默认值补历史。
        {L"readBackend", snapshot.readBackend ? Json::string(storage::WideAscii(*snapshot.readBackend)) : Json{}},
        {L"atomicProcessSnapshot", Json::boolean(false)}, {L"plan", DocumentJson(snapshot.plan)},
        {L"end", DocumentJson(snapshot.end)}, {L"pages", Json::array(pages)}};
    if (sourceRuleAnalysis) {
        fields.emplace_back(L"sourceRuleAnalysis", DocumentJson(*sourceRuleAnalysis));
    }
    return Json::object(fields);
}

Result Capture(const Args& args)
{
    if (!args.has(L"--confirm")) throw std::invalid_argument("--confirm is required for an authorized owned process");
    // 显式选择原R0/R3字节读取入口，设备不可用时保留失败，不回退到其它采集来源。
    const auto backend = args.get(L"--backend", L"r3");
    if (backend != L"r0" && backend != L"r3") throw std::invalid_argument("--backend must be r0 or r3");
    memory::Plan plan;
    plan.target.pid = args.u32(L"--pid");
    plan.target.creationFileTime100ns = args.integer(L"--creation-filetime");
    plan.range = {args.integer(L"--base"), args.integer(L"--bytes")};
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    if (!plan.target.pid || plan.target.pid == UINT32_MAX || !plan.target.creationFileTime100ns || !plan.range.base ||
        !plan.range.length || plan.range.base > UINT64_MAX - plan.range.length || !system.dwPageSize)
        throw std::invalid_argument("Expected PID, creation FILETIME and a nonempty address range without overflow");

    const DWORD access = PROCESS_QUERY_INFORMATION | SYNCHRONIZE | (backend == L"r3" ? PROCESS_VM_READ : 0);
    const HANDLE opened = OpenProcess(access, FALSE, plan.target.pid);
    if (!opened) return NativeFailure(L"OpenProcess", GetLastError());
    const storage::Handle target(opened);
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(opened, &created, &exited, &kernel, &user)) return NativeFailure(L"GetProcessTimes", GetLastError());
    const auto creation = (static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
    if (creation != plan.target.creationFileTime100ns || WaitForSingleObject(opened, 0) != WAIT_TIMEOUT)
        return NativeFailure(L"target-instance-mismatch", ERROR_INVALID_PARAMETER);

    const ksword::ark::DriverClient driver; // 复用正式客户端及shared/driver的强身份读取协议。
    ksword::ark::DriverHandle device; // 整轮保留设备，先于项目写入确认来源可用。
    memory::MemoryReadFunction reader; // R3留空，沿原ReadProcessMemory路径。
    if (backend == L"r0") {
        device = driver.openSilently(GENERIC_READ | GENERIC_WRITE);
        if (!device.isValid()) return NativeFailure(L"memory-snapshot-driver-open", GetLastError());
        reader = [&driver, &device](const memory::ProcessInstance& target,
            std::uint64_t address, std::span<std::uint8_t> destination) -> memory::MemoryReadReceipt {
            const auto requested = static_cast<std::uint32_t>(destination.size()); // 原采样器每次只交一个页内子范围。
            const auto read = driver.readVirtualMemoryVerified(target.pid, target.creationFileTime100ns,
                address, requested, 0, &device);
            if (!read.io.ok || read.readStatus != KSWORD_ARK_MEMORY_READ_STATUS_OK ||
                read.lookupStatus < 0 || read.copyStatus < 0 || read.bytesRead != requested || read.data.size() != requested) {
                const auto native = read.lookupStatus < 0 ? read.lookupStatus : read.copyStatus;
                return {read.bytesRead, {memory::Stage::ReadMemory,
                    read.io.win32Error ? read.io.win32Error : ERROR_PARTIAL_COPY,
                    static_cast<std::int32_t>(native)}};
            }
            // 不接收填零或部分字节；成功页继续由原采样器核验映射、计算散列并归档。
            std::copy(read.data.begin(), read.data.end(), destination.begin());
            return {read.bytesRead, {}};
        };
    }

    project::ProjectDocument document;
    if (const auto status = document.Open(args.require(L"--project"), project::ProjectAccess::ReadWrite); !status) return Failed(status);
    const auto revision = document.Info()->revisionId;
    project::SampleInfo sample;
    if (args.has(L"--sample")) {
        project::SampleRecord stored;
        if (const auto status = document.ReadSample(SampleId(args), stored); !status) return Failed(status);
        sample = stored.info;
    }
    if (const auto status = storage::NewId(plan.trackingEpoch); !status) return Failed(status);
    // Invocation-local machine/boot labels are scoped to this capture UUID, not asserted as cross-capture OS identities.
    plan.target.machineId = plan.trackingEpoch;
    plan.target.bootId = plan.trackingEpoch;
    plan.target.processInstanceId = std::to_string(plan.target.pid) + ":" + std::to_string(creation);
    plan.authorizedOwnedProcess = true;
    plan.rounds.reset();
    std::uint64_t ordinal = 1;
    std::optional<std::uint64_t> previous = 0;
    if (!sample.sampleId.empty()) {
        if (const auto status = NextOrdinal(document, args.require(L"--project"), sample.sampleId, ordinal, previous); !status) return Failed(status);
    } else {
        const auto title = Utf8(args.get(L"--title", L"Selected live memory snapshot"));
        if (const auto status = document.CreateSample(title, sample, revision); !status) return Failed(status);
    }
    plan.sampleId = sample.sampleId;
    const Cancellation cancel;
    auto snapshot = memory::CaptureSelectedMemory(opened, plan, cancel.token.get(), std::move(reader));
    snapshot.readBackend = backend == L"r0" ? "r0-verified" : "r3";
    // 准入或读前取消尚无页事实，直接返回真实阶段，不用空归档错误覆盖原原因。
    if (!snapshot.round || snapshot.round->pages.empty()) {
        return {snapshot.status.state == memory::State::Canceled ? 6 : 3,
            Json::object({{L"sampleId", Json::string(storage::WideAscii(sample.sampleId))},
                {L"readBackend", Json::string(storage::WideAscii(snapshot.readBackend))},
                {L"state", Json::number(static_cast<std::uint32_t>(snapshot.status.state))},
                {L"stage", Json::number(static_cast<std::uint32_t>(snapshot.status.issue.stage))},
                {L"win32Error", Json::number(snapshot.status.issue.win32Error)},
                {L"ntStatus", snapshot.status.issue.ntStatus ? Json::hex(static_cast<std::uint32_t>(*snapshot.status.issue.ntStatus)) : Json{}}}), {}};
    }
    project::ProjectMemorySnapshotReceipt receipt;
    const auto written = project::WriteSelectedMemorySnapshot(document, sample.sampleId, ordinal, previous, snapshot, receipt);
    if (!written) {
        return {3, Json::object({{L"projectId", Json::string(storage::WideAscii(document.Info()->projectId))},
            {L"sampleId", Json::string(storage::WideAscii(sample.sampleId))}, {L"stream", Json::string(L"raw-memory")},
            {L"ordinal", Json::count(ordinal)}, {L"segmentVerified", Json::boolean(false)}, {L"error", Issue(written)},
            {L"capturedBytes", Json::count(receipt.capturedBytes)}, {L"observedReadBytes", Json::count(receipt.observedReadBytes)},
            {L"endOffset", receipt.raw.flushed ? Json::count(receipt.raw.flushed->byteOffset) : Json{}}}), {}};
    }
    project::ArchivedMemorySnapshot archived;
    if (const auto status = project::ReadMemorySnapshot(document, sample.sampleId, ordinal, previous, archived); !status) return Failed(status);
    return {archived.completeRange ? 0 : 6, SnapshotJson(document, sample.sampleId, ordinal, archived), {}};
}

project::ProjectResult Export(const std::wstring& path, std::string_view bytes, std::string& sha)
{
    const std::filesystem::path destination(path);
    if (destination.filename().empty() || destination.parent_path().empty())
        return storage::Failure(project::ProjectError::InvalidArgument, "memoryExportPath");
    storage::Directory parent;
    if (const auto status = storage::OpenRoot(destination.parent_path().wstring(), false, true, parent); !status) return status;
    storage::Handle file;
    if (const auto status = storage::OpenFile(parent, destination.filename().wstring(), GENERIC_READ | GENERIC_WRITE,
            0, CREATE_NEW, file); !status) return status;
    DWORD written = 0;
    if (!WriteFile(file.get(), bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) || written != bytes.size())
        return storage::WinFailure("memoryExportWrite", GetLastError() ? GetLastError() : ERROR_WRITE_FAULT);
    if (!FlushFileBuffers(file.get())) return storage::WinFailure("memoryExportFlush", GetLastError());
    return storage::HashArchivePrefix(file.get(), bytes.size(), sha);
}

Json ExportReceipt(const project::ProjectDocument& document, std::string_view sample,
    std::uint64_t ordinal, const project::ArchivedMemorySnapshot& snapshot, std::uint64_t base, std::size_t length,
    const std::wstring& path, std::string_view sha)
{
    return Json::object({{L"projectId", Json::string(storage::WideAscii(document.Info()->projectId))},
        {L"sampleId", Json::string(storage::WideAscii(sample))}, {L"stream", Json::string(L"raw-memory")},
        {L"ordinal", Json::count(ordinal)}, {L"base", Json::hex(base)}, {L"validLength", Json::count(length)},
        {L"out", Json::string(path)}, {L"sha256", Json::string(storage::WideAscii(sha))},
        {L"sourceSha256", Json::string(storage::WideAscii(snapshot.sha256))}, {L"rangeComplete", Json::boolean(true)},
        // Only the archived read backend is reported. No live backend is consulted.
        {L"readBackend", snapshot.readBackend ? Json::string(storage::WideAscii(*snapshot.readBackend)) : Json{}},
        {L"snapshotCompleteRange", Json::boolean(snapshot.completeRange)}, {L"atomicProcessSnapshot", Json::boolean(false)}});
}

Result Read(const Args& args, bool exportBytes)
{
    const auto sample = SampleId(args);
    const auto ordinal = args.integer(L"--ordinal");
    if (!ordinal) throw std::invalid_argument("--ordinal must be a positive uint64");
    project::ProjectDocument document;
    if (const auto status = document.Open(args.require(L"--project")); !status) return Failed(status);
    project::ArchivedMemorySnapshot snapshot;
    MemoryCursor cursor;
    if (const auto status = ReadThrough(document, sample, ordinal, snapshot, cursor); !status) return Failed(status);
    if (!snapshot.imageFollowIndex.isNull()) return Failed(storage::Failure(project::ProjectError::Unsupported,
        "imageFollowIndexUseImageFollowCommand"));
    if (args.has(L"--base") != args.has(L"--bytes"))
    {
        throw std::invalid_argument("Supply both --base and --bytes for a subrange");
    }
    const memory::Range range = args.has(L"--base")
        ? memory::Range{args.integer(L"--base"), args.integer(L"--bytes")}
        : snapshot.range; // 读取与导出共用调用方明确选择的实际范围。
    if (!exportBytes)
    {
        const Cancellation cancel; // 沿CLI既有Ctrl+C取消位，不创建另一套控制或采集路径。
        const auto path = args.get(L"--source-rules");
        if (args.has(L"--source-rules") && path.empty()) throw std::invalid_argument("--source-rules requires a file");
        project::Rules::ApiPresetLoadCache cache;
        const auto database = project::Rules::LoadApiPresetDatabase(cache, path);
        project::Rules::SourceRuleDatabase unavailable; // 主profile失败或没有旁包对象时明确给出错误，不静默当空规则。
        unavailable.error = database->error.empty() ? "source-rules-not-loaded" : database->error;
        const auto& source = database->error.empty() && database->sourceRules ? *database->sourceRules : unavailable; // 只用同次冻结来源。
        std::string selectedBytes; // 共享模块通过权威选择器写入本次实际选区，只生成一次连续字节缓冲。
        const auto analysis = project::AnalyzeArchivedSourceMemory(snapshot, ordinal, source, range, selectedBytes,
            [&cancel]
            {
                return cancel.token->load(std::memory_order_relaxed); // 只读本次CLI已有取消位，求值器不保存回调。
            });
        const auto analysisDocument = project::ArchivedSourceRuleAnalysisDocument(analysis); // 两端共享拥有型结果的唯一文档投影。
        int code = 0; // 保留来源失败、分析失败及原快照不完整的独立退出语义，选区内容结论在报告中单列。
        if (!source.error.empty())
        {
            code = 4;
        }
        else if (!analysis.error.empty() ||
            (!analysis.selection && analysis.selection.error != project::ProjectError::RecoveryRequired))
        {
            code = 3;
        }
        else if (analysis.canceled || !analysis.selection || !snapshot.completeRange)
        {
            code = 6;
        }
        return {code, SnapshotJson(document, sample, ordinal, snapshot, &analysisDocument), {}};
    }
    std::string bytes, sha;
    if (const auto status = project::SelectMemorySnapshotBytes(snapshot, range, bytes); !status) return Failed(status);
    const auto path = args.require(L"--out");
    if (const auto status = Export(path, bytes, sha); !status) return Failed(status);
    return {0, ExportReceipt(document, sample, ordinal, snapshot, range.base, bytes.size(), path, sha), {}};
}

std::vector<std::uint64_t> ExportOrdinals(const std::wstring& argument)
{
    const auto list = Utf8(argument);
    std::vector<std::uint64_t> ordinals;
    const auto end = list.data() + list.size();
    for (auto next = list.data();;) {
        std::uint64_t value = 0;
        const auto parsed = std::from_chars(next, end, value);
        if (parsed.ec != std::errc{} || *next == '0' || (!ordinals.empty() && value <= ordinals.back()) ||
            (parsed.ptr != end && *parsed.ptr != ','))
            throw std::invalid_argument("--ordinals requires strictly increasing positive decimal integers separated by commas");
        ordinals.push_back(value);
        if (parsed.ptr == end) return ordinals;
        next = parsed.ptr + 1;
    }
}

struct ExportProgress {
    MemoryCursor verified;
    std::uint64_t failedOrdinal = 0;
    std::wstring pending;
    std::vector<Json> completed;
};

project::ProjectResult StageExport(const storage::Handle& file, std::string_view bytes,
    std::string& sha, const std::atomic_bool& cancel)
{
    std::string expected;
    if (const auto status = storage::HashArchiveBytes(bytes, expected); !status) return status;
    for (std::size_t at = 0; at < bytes.size();) {
        if (cancel.load()) return storage::Failure(project::ProjectError::IoError, "memoryExportCancelled", ERROR_CANCELLED);
        const auto count = static_cast<DWORD>((std::min)(bytes.size() - at, std::size_t{65536}));
        DWORD written = 0;
        if (!WriteFile(file.get(), bytes.data() + at, count, &written, nullptr))
            return storage::WinFailure("memoryExportWrite", GetLastError());
        if (written != count) return storage::Failure(project::ProjectError::IoError, "memoryExportWrite", ERROR_WRITE_FAULT);
        at += written;
    }
    if (!FlushFileBuffers(file.get())) return storage::WinFailure("memoryExportFlush", GetLastError());
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file.get(), &size)) return storage::WinFailure("memoryExportSize", GetLastError());
    if (static_cast<std::uint64_t>(size.QuadPart) != bytes.size())
        return storage::Failure(project::ProjectError::Corrupt, "memoryExportSize");
    if (const auto status = storage::HashArchivePrefix(file.get(), bytes.size(), sha); !status) return status;
    if (expected != sha) return storage::Failure(project::ProjectError::Corrupt, "memoryExportHash");
    return {};
}

project::ProjectResult ExportBatch(const std::wstring& projectPath, std::string_view sample,
    const std::filesystem::path& output, const std::vector<std::uint64_t>& ordinals,
    const std::optional<memory::Range>& selection, ExportProgress& progress)
try {
    const Cancellation cancel;
    project::ProjectDocument document;
    if (const auto status = document.Open(projectPath); !status) return status;
    project::SampleRecord record;
    if (const auto status = document.ReadSample(sample, record); !status) return status;
    progress.completed.reserve(ordinals.size());
    // Keep the destination parent and newly created directory fixed. A fresh
    // leaf under the source project would itself mutate the archived tree.
    storage::Directory root, parent, directory;
    if (const auto status = storage::OpenRoot(projectPath, false, false, root); !status) return status;
    if (const auto status = storage::OpenRoot(output.parent_path().wstring(), false, true, parent); !status) return status;
    FILE_ID_INFO source{};
    if (!GetFileInformationByHandleEx(root.pins.back().get(), FileIdInfo, &source, sizeof(source)))
        return storage::WinFailure("memoryExportProjectIdentity", GetLastError());
    for (const auto& pin : parent.pins) {
        FILE_ID_INFO ancestor{};
        if (!GetFileInformationByHandleEx(pin.get(), FileIdInfo, &ancestor, sizeof(ancestor)))
            return storage::WinFailure("memoryExportDirectoryIdentity", GetLastError());
        if (ancestor.VolumeSerialNumber == source.VolumeSerialNumber &&
            !std::memcmp(&ancestor.FileId, &source.FileId, sizeof(source.FileId)))
            return storage::Failure(project::ProjectError::UnsafePath, "memoryExportInsideProject");
    }
    if (cancel.token->load()) return storage::Failure(project::ProjectError::IoError, "memoryExportCancelled", ERROR_CANCELLED);
    if (const auto status = storage::OpenDirectory(parent, {output.filename().wstring()}, directory, true); !status) return status;
    for (const auto ordinal : ordinals) {
        project::ArchivedMemorySnapshot snapshot;
        if (const auto status = ReadThrough(document, sample, ordinal, snapshot, progress.verified, cancel.token.get()); !status) {
            progress.failedOrdinal = progress.verified.ordinal + 1;
            return status;
        }
        progress.failedOrdinal = ordinal;
        if (!snapshot.imageFollowIndex.isNull())
            return storage::Failure(project::ProjectError::Unsupported, "imageFollowIndexUseImageFollowCommand");
        const auto range = selection.value_or(snapshot.range);
        std::string bytes, sha;
        if (const auto status = project::SelectMemorySnapshotBytes(snapshot, range, bytes); !status) return status;
        const auto name = L"memory-" + std::to_wstring(ordinal) + L".bin";
        const auto path = (output / name).wstring();
        auto pending = path + L".partial";
        storage::Handle file;
        if (cancel.token->load()) return storage::Failure(project::ProjectError::IoError, "memoryExportCancelled", ERROR_CANCELLED);
        if (const auto status = storage::OpenFile(directory, name + L".partial", GENERIC_READ | GENERIC_WRITE | DELETE,
                0, CREATE_NEW, file); !status) return status;
        progress.pending = std::move(pending);
        if (const auto status = StageExport(file, bytes, sha, *cancel.token); !status) return status;
        // Allocate the receipt before the no-replace rename. Its reserved
        // slot and the published file advance together, including on failure.
        auto receipt = ExportReceipt(document, sample, ordinal, snapshot, range.base, bytes.size(), path, sha);
        if (cancel.token->load()) return storage::Failure(project::ProjectError::IoError, "memoryExportCancelled", ERROR_CANCELLED);
        if (const auto status = storage::RenamePinnedFile(file, directory.path + L"\\" + name, false); !status) return status;
        progress.completed.push_back(std::move(receipt));
        progress.pending.clear();
        progress.failedOrdinal = 0;
    }
    return {};
} catch (const std::bad_alloc&) {
    return storage::Failure(project::ProjectError::LimitExceeded, "memoryExportResources", ERROR_NOT_ENOUGH_MEMORY);
} catch (const std::length_error&) {
    return storage::Failure(project::ProjectError::LimitExceeded, "memoryExportCapacity", ERROR_NOT_ENOUGH_MEMORY);
}

Result Batch(const Args& args)
{
    if (args.has(L"--ordinal") || args.has(L"--out"))
        throw std::invalid_argument("Do not combine --ordinal or --out with --ordinals or --out-dir");
    const auto sample = SampleId(args);
    const auto ordinals = ExportOrdinals(args.require(L"--ordinals"));
    const std::filesystem::path output(args.require(L"--out-dir"));
    if (!output.is_absolute() || output.filename().empty() || output.filename() == L"." || output.filename() == L"..")
        throw std::invalid_argument("--out-dir must name a new absolute directory");
    if (args.has(L"--base") != args.has(L"--bytes"))
        throw std::invalid_argument("Supply both --base and --bytes for a subrange");
    std::optional<memory::Range> selection;
    if (args.has(L"--base")) selection = memory::Range{args.integer(L"--base"), args.integer(L"--bytes")};
    ExportProgress progress;
    const auto status = ExportBatch(args.require(L"--project"), sample, output, ordinals, selection, progress);
    return {status ? 0 : status.nativeError == ERROR_CANCELLED ? 6 : 3, Json::object({
        {L"outputDirectory", Json::string(output.wstring())}, {L"requestedCount", Json::count(ordinals.size())},
        {L"completedCount", Json::count(progress.completed.size())}, {L"verifiedThrough", Json::count(progress.verified.ordinal)},
        {L"failedOrdinal", progress.failedOrdinal ? Json::count(progress.failedOrdinal) : Json{}},
        {L"pendingOutput", progress.pending.empty() ? Json{} : Json::string(progress.pending)},
        {L"error", Issue(status)}, {L"exports", Json::array(progress.completed)}}), {}};
}
} // namespace

void RegisterMemorySnapshotCommands()
{
    Command capture;
    capture.path = L"analyze memory snapshot";
    capture.syntax = L"KswordCLI.exe analyze memory snapshot --project PATH [--sample UUID] --pid PID --creation-filetime N --base ADDR --bytes N --confirm [--backend r0|r3] [--title TEXT] [--json]";
    capture.summary = L"Archive actual bytes from one authorized live memory range into raw-memory in a project sample.";
    capture.options = L"Requires --project, --pid, --creation-filetime, --base, --bytes and --confirm. Optional --backend r0|r3 defaults to r3. Optional --sample appends a new memory segment; otherwise freezes the current project revision into a new sample.";
    capture.notes = L"One read-only, non-atomic round without a fixed page quota; address/type overflow and resource failures are reported. R0 uses the existing driver verified-identity reader; both backends retain an owned same-user query handle and verify mappings. No driver loading or backend fallback. Failed/cancelled pages retain metadata and partial bytes are never padded. Existing API raw streams are preserved. Exit 6 means incomplete range.";
    capture.notes += L" No fixed snapshot-count quota. Before appending, verifies the actual raw-memory directory is continuous and every existing segment hash and sequence chain. Missing or corrupt segments fail without skipping a gap. uint64 next-ordinal overflow and actual read allocation/capacity failures are explicit errors.";
    capture.notes += L" Original failed or mapping-unstable read prefixes are archived separately when available, without another read or stable-sample qualification.";
    capture.supportsR0 = true;
    capture.run = Capture;
    addCommand(std::move(capture));
    Command read;
    read.path = L"analyze memory read";
    read.syntax = L"KswordCLI.exe analyze memory read --project PATH --sample UUID --ordinal N [--base ADDR --bytes N] [--source-rules PATH] [--json]";
    read.summary = L"Read a verified raw-memory snapshot, its page coordinates, hashes, timing and gaps.";
    read.options = L"Requires --project, --sample and --ordinal (positive uint64, no fixed segment-count cutoff). Optional --base and --bytes select the content-analysis subrange; the complete snapshot directory is preserved. --source-rules selects a local converted Sigma/YARA package for this read only. Default uses the published package.";
    read.notes = L"Verifies the memory segment chain and actual page hashes. Appends sourceRuleAnalysis using the same frozen source package as behavior analysis; only a complete selected range is evaluated, with its ends as input boundaries. Gaps inside the selection remain Unknown; gaps outside it do not affect content evaluation. False is scoped to that range. Source load errors are explicit (exit 4); analysis failures use exit 3, cancellation or incomplete snapshots use exit 6. Does not read a live process.";
    read.notes += L" Reads from segment 1 through the requested ordinal while retaining only the current snapshot. Stops at the requested segment without wrapping UINT64_MAX; chain read allocation/capacity failures return an error without a partial snapshot.";
    read.notes += L" observedReadBytes and readObservation coordinates describe separate unqualified original prefixes; source rules and continuous export still use only stable validLength bytes. Old archives do not acquire missing bytes.";
    read.run = [](const Args& args) { return Read(args, false); };
    addCommand(std::move(read));
    Command exportCommand;
    exportCommand.path = L"analyze memory export";
    exportCommand.syntax = L"KswordCLI.exe analyze memory export --project PATH --sample UUID (--ordinal N --out PATH | --ordinals N,N,... --out-dir PATH) [--base ADDR --bytes N] [--json]";
    exportCommand.summary = L"Export a fully covered range of verified archived memory bytes without filling gaps.";
    exportCommand.options = L"Use --ordinal N with a new --out file or --ordinals 1,7,13 with a new absolute --out-dir outside the project. The parent must exist. Batch ordinals are strictly increasing positive decimal uint64 values without leading zeroes. Optional --base and --bytes select the same subrange in each snapshot. Otherwise each export covers its own full snapshot.";
    exportCommand.notes = L"Offline only. Verifies every raw-memory segment from 1 through the last selection once. Rejects gaps, corrupt data and selected index records. Batch creates the directory before reading, then publishes memory-N.bin after flush and SHA256 readback. Stops at first failure (3) or cancellation (6). No overwrite or rollback. exports lists published files. verifiedThrough includes fully verified unselected segments. failedOrdinal may identify a preceding segment. pendingOutput names a retained .partial file if staging was interrupted.";
    exportCommand.run = [](const Args& args) { return args.has(L"--ordinals") || args.has(L"--out-dir") ? Batch(args) : Read(args, true); };
    addCommand(std::move(exportCommand));
}
} // namespace ks::cli::behavior_analysis
