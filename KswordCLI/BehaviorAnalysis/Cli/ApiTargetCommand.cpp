#include "ApiTargetCommand.h"
#include "ApiTargetRequestCodec.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/string/string.h"
#include <array>
#include <filesystem>
#include <fstream>
#include <stdexcept>

namespace ks::cli::behavior_analysis {
namespace {
namespace project = Ksword::BehaviorAnalysis;
namespace evidence = Ksword::Evidence;
constexpr std::size_t kShellcodeBytes = 1u << 20;
constexpr std::size_t kControlBytes = 3u << 20;

std::string ReadBytes(const std::wstring& path, std::size_t maximum)
{
    std::ifstream input(std::filesystem::path(path), std::ios::binary);
    if (!input) throw std::invalid_argument("cannot open target input file");
    std::string bytes;
    std::array<char, 8192> buffer{};
    while (input)
    {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const auto count = input.gcount();
        if (input.bad() || count < 0 || static_cast<std::size_t>(count) > maximum - bytes.size())
            throw std::invalid_argument("target input file is unreadable or too large");
        bytes.append(buffer.data(), static_cast<std::size_t>(count));
    }
    return bytes;
}

project::ApiTargetRequest TargetFromArgs(const Args& args, bool initial)
{
    project::ApiTargetRequest request;
    request.requestId = initial ? 1 : args.integer(L"--request-id");
    if (!request.requestId) throw std::invalid_argument("target request id must be nonzero");
    const auto kind = args.get(L"--target-kind", args.has(L"--shellcode-file") ? L"shellcode" :
        args.has(L"--tid") ? L"thread" : L"process");
    if (kind == L"process") request.kind = project::ApiTargetKind::Process;
    else if (kind == L"thread") request.kind = project::ApiTargetKind::Thread;
    else if (kind == L"shellcode") request.kind = project::ApiTargetKind::Shellcode;
    else if (!initial && kind == L"image") request.kind = project::ApiTargetKind::LaunchImage;
    else if (!initial && kind == L"powershell") request.kind = project::ApiTargetKind::PowerShell;
    else throw std::invalid_argument("invalid --target-kind for this command");
    const bool launching = request.kind == project::ApiTargetKind::LaunchImage || request.kind == project::ApiTargetKind::PowerShell;
    ApplyApiTargetImageSelector(args, request); // 参数互斥先于任何真实线程查询或控制发布。
    if (launching)
    {
        if (args.has(L"--pid") || args.has(L"--creation-filetime") || args.has(L"--tid") ||
            args.has(L"--thread-creation-filetime") || args.has(L"--shellcode-file") ||
            args.has(L"--whole-process") || args.has(L"--address"))
            throw std::invalid_argument("image target cannot also specify an existing target");
        if (request.kind == project::ApiTargetKind::LaunchImage)
        {
            if (args.has(L"--powershell-command")) throw std::invalid_argument("image and PowerShell are mutually exclusive");
            request.executable = args.require(L"--exe");
            if (request.executable.empty()) throw std::invalid_argument("image path is empty");
        }
        else
        {
            if (args.has(L"--exe") || args.has(L"--arguments") || args.has(L"--rva"))
                throw std::invalid_argument("PowerShell target cannot specify an EXE, arguments or RVA");
            request.powerShellCommand = args.require(L"--powershell-command");
            if (request.powerShellCommand.empty()) throw std::invalid_argument("PowerShell command is empty");
        }
        request.launchOptions.arguments = args.get(L"--arguments");
        request.launchOptions.administrator = args.has(L"--administrator");
        request.launchOptions.explorerParent = args.has(L"--explorer-parent");
        request.launchOptions.explicitIdentity = true;
        request.hold = args.has(L"--hold-at-start");
        if (args.has(L"--rva"))
        {
            request.executionRva = args.u32(L"--rva");
            if (!*request.executionRva) throw std::invalid_argument("target RVA must be nonzero");
        }
        return request;
    }
    if (args.has(L"--exe") || args.has(L"--powershell-command") || args.has(L"--arguments") ||
        args.has(L"--administrator") || args.has(L"--explorer-parent") ||
        (args.has(L"--rva") && request.modulePath.empty()))
        throw std::invalid_argument("launch options require image or PowerShell target");
    if ((request.kind != project::ApiTargetKind::Shellcode &&
            (args.has(L"--shellcode-file") || args.has(L"--whole-process") || args.has(L"--hold-at-start"))) ||
        (request.kind != project::ApiTargetKind::Thread &&
            (args.has(L"--tid") || args.has(L"--thread-creation-filetime"))) ||
        (request.kind == project::ApiTargetKind::Shellcode && args.has(L"--address")))
        throw std::invalid_argument("target options do not match --target-kind");

    if (request.kind == project::ApiTargetKind::Thread)
    {
        std::uint32_t error = 0;
        if (!project::ResolveApiTargetThread(args.u32(L"--tid"), request.target, error))
            throw std::invalid_argument("cannot resolve live target thread identity");
        if ((args.has(L"--pid") && args.u32(L"--pid") != request.target.pid) ||
            (args.has(L"--creation-filetime") && args.integer(L"--creation-filetime") != request.target.processCreation) ||
            (args.has(L"--thread-creation-filetime") && args.integer(L"--thread-creation-filetime") != request.target.threadCreation))
            throw std::invalid_argument("target thread identity does not match the supplied instance");
    }
    else
    {
        request.target.pid = args.u32(L"--pid");
        request.target.processCreation = args.integer(L"--creation-filetime");
    }
    if (request.target.pid <= 4 || request.target.pid == GetCurrentProcessId() || !request.target.processCreation)
        throw std::invalid_argument("target requires an exact live process instance");
    request.address = args.integer(L"--address", 0);
    if (args.has(L"--address") && !request.address) throw std::invalid_argument("target address must be nonzero");
    if (request.kind == project::ApiTargetKind::Shellcode)
    {
        const auto bytes = ReadBytes(args.require(L"--shellcode-file"), kShellcodeBytes);
        if (bytes.empty()) throw std::invalid_argument("shellcode file is empty");
        request.shellcode.assign(bytes.begin(), bytes.end());
        request.wholeProcess = args.has(L"--whole-process");
        request.hold = args.has(L"--hold-at-start");
    }
    return request;
}

std::uint64_t Number(const evidence::JsonValue& object, const char* name)
{
    const auto* field = object.find(name);
    std::uint64_t value = 0;
    if (field && field->tryGetU64(value)) return value;
    std::string text;
    if (field && field->tryGetString(text) && !text.empty() && text.find_first_not_of("0123456789") == text.npos)
    {
        Args args;
        args.values[L"--number"] = ks::str::Utf8ToUtf16(text);
        return args.integer(L"--number");
    }
    throw std::invalid_argument("target document integer missing or invalid");
}

Result PublishTarget(const Args& args, bool release)
{
    if (!args.has(L"--confirm")) throw std::invalid_argument("target command requires --confirm");
    const auto sample = args.require(L"--sample");
    if (sample.empty()) throw std::invalid_argument("target command requires the running sample id");
    const auto id = args.integer(L"--request-id");
    if (!id) throw std::invalid_argument("target request id must be nonzero");
    const auto request = release ? Json::count(id) : ApiTargetRequestJson(TargetFromArgs(args, false));
    const auto document = Json::object({{L"sampleId", Json::string(sample)},
        {release ? L"releaseTarget" : L"request", request}});
    const auto bytes = ks::str::Utf16ToUtf8(document.text);
    if (bytes.size() > kControlBytes) throw std::invalid_argument("target control document exceeds 3 MiB");
    if (args.has(L"--target-control") == args.has(L"--transfer-control"))
        throw std::invalid_argument("specify exactly one target-control or transfer-control file");
    const auto path = args.has(L"--target-control") ? args.require(L"--target-control") : args.require(L"--transfer-control");
    if (path.empty()) throw std::invalid_argument("control file path is empty");
    const auto pending = path + L".pending." + std::to_wstring(GetCurrentProcessId());
    HANDLE file = CreateFileW(pending.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) throw std::invalid_argument("cannot create target control pending file");
    DWORD written = 0;
    const bool saved = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) &&
        written == bytes.size() && FlushFileBuffers(file);
    CloseHandle(file);
    if (!saved || !MoveFileExW(pending.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
    {
        DeleteFileW(pending.c_str());
        throw std::invalid_argument("cannot publish target control file");
    }
    return {0, Json::object({{L"status", Json::string(L"target-command-published")},
        {L"sampleId", Json::string(sample)}, {L"requestId", Json::count(id)},
        {L"targetControl", Json::string(path)}, {L"ready", Json::boolean(false)}}), {}};
}
}

std::optional<project::ApiTargetRequest> LoadInitialApiTarget(const Args& args)
{
    // 唯一caller已限定CLI显式attach；普通PID/创建代次沿原Process请求建立只观察根owner。
    // 显式线程、shellcode或地址仍由同一解析器决定，不能叠加第二个Process请求扩大范围。
    return TargetFromArgs(args, true);
}

evidence::JsonParseResult ParseApiTargetControlDocument(std::string_view text)
{
    evidence::JsonLimits limits;
    limits.maxStringBytes = kShellcodeBytes * 2; // 十六进制原始字节，不受通用1MiB字符串默认值截断。
    limits.maxTotalBytes = kControlBytes;
    return evidence::ParseJson(text, limits);
}

ApiTargetControlInput::ApiTargetControlInput(std::wstring path, std::shared_ptr<project::ApiTransferControl> control)
    : path_(std::move(path)), control_(std::move(control)) {}

void ApiTargetControlInput::Poll(const project::CooperativeApiControlProgress& progress)
{
    if (path_.empty() || !control_ || progress.closing || progress.sample.sampleId.empty()) return;
    if (sample_.empty()) sample_ = progress.sample.sampleId;
    if (sample_ != progress.sample.sampleId) return;
    const auto now = GetTickCount64();
    if (now < nextPoll_) return;
    nextPoll_ = now + 100;
    try
    {
        const auto attributes = GetFileAttributesW(path_.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES)
        {
            const auto error = GetLastError();
            if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return;
            throw std::invalid_argument("cannot access target control file");
        }
        const auto input = ReadBytes(path_, kControlBytes);
        if (input == lastInput_) return;
        lastInput_ = input;
        std::string_view text(input);
        if (text.substr(0, 3) == "\xef\xbb\xbf") text.remove_prefix(3);
        const auto parsed = ParseApiTargetControlDocument(text);
        if (!parsed.ok() || !parsed.value.asObject()) throw std::invalid_argument("invalid target control JSON");
        const auto* request = parsed.value.find("request");
        const auto* release = parsed.value.find("releaseTarget");
        if (!request && !release) return; // 原成员/全局控制文档继续由原reader拥有。
        std::string sample;
        const auto* identity = parsed.ok() ? parsed.value.find("sampleId") : nullptr;
        if (!identity || !identity->tryGetString(sample) || sample != sample_)
            throw std::invalid_argument("target control sample does not match the active writer");
        if (static_cast<bool>(request) == static_cast<bool>(release))
            throw std::invalid_argument("target control requires one request or releaseTarget");
        if (release)
        {
            if (!control_->ReleaseTarget(Number(parsed.value, "releaseTarget")))
                throw std::invalid_argument("target is not active and held for user release");
        }
        else
        {
            auto target = ParseApiTargetRequest(*request);
            const auto canonical = evidence::WriteJson(*request);
            const auto previous = submitted_.find(target.requestId);
            if (previous != submitted_.end())
            {
                if (previous->second == canonical) return;
                throw std::invalid_argument("target request id already has different input");
            }
            const auto id = target.requestId;
            if (!control_->SubmitTarget(std::move(target)))
                throw std::invalid_argument("target request was rejected by the active control");
            submitted_.emplace(id, canonical);
        }
        ++accepted_;
        lastError_.clear();
    }
    catch (const std::exception& error)
    {
        const auto message = ks::str::Utf8ToUtf16(error.what());
        if (lastError_ != message) ++errors_;
        lastError_ = message;
    }
}

Json ApiTargetControlInput::Report() const
{
    return Json::object({{L"path", Json::string(path_)}, {L"sampleId", Json::string(ks::str::Utf8ToUtf16(sample_))},
        {L"acceptedCommands", Json::count(accepted_)}, {L"invalidChanges", Json::count(errors_)},
        {L"lastError", lastError_.empty() ? Json{} : Json::string(lastError_)}});
}

void RegisterApiTargetCommands()
{
    Command add;
    add.path = L"analyze api-evidence add-target";
    add.syntax = L"KswordCLI.exe analyze api-evidence add-target [--target-control FILE | --transfer-control FILE] --sample UUID --request-id N --target-kind process|thread|shellcode|image|powershell --confirm [--pid PID --creation-filetime N] [--tid TID --thread-creation-filetime N] [--address ADDR] [--shellcode-file FILE] [--whole-process] [--exe PATH] [--powershell-command TEXT] [--arguments TEXT] [--administrator] [--explorer-parent] [--rva RVA] [--hold-at-start] [--json]";
    add.summary = L"Publish an explicit target request to a running API capture's existing sample owner.";
    add.syntax += L" [--module PATH]";
    add.options = L"Start capture, attach or launch with --target-control FILE or the existing --transfer-control FILE (the latter still requires --auto-transfer). Supply its actual --sample UUID and a unique nonzero --request-id (every attach, including ordinary PID/creation attachment, and initial PE/PowerShell launch reserve 1; their additions start at 2). Process and shellcode require PID plus process creation FILETIME; thread resolves the real owner and both creation identities, checking supplied values. --address is an optional process/thread execution point. Shellcode reads 1..1048576 raw bytes; default scope is its new thread, --whole-process opts into process scope. image uses --exe and optional arguments/admin/Explorer/RVA; powershell uses --powershell-command and optional admin/Explorer. Both launch through the same active owner. --hold-at-start retains the created thread until release-target.";
    add.notes = L"Writes one sample-bound command atomically. Publication is not acceptance or Ready; wait for transferHandoff.explicitTargets in --capture-progress 1 or the final result before publishing another command. The active worker rechecks exact identities and owns Agent setup, execution protection, cleanup and archival. No second writer, direct injection or automatic resume is performed by this command.";
    add.options += L" Existing process/thread image execution instead uses the pair --module ABSOLUTE_DOS_PATH --rva NONZERO_UINT32, mutually exclusive with --address and all launch/shellcode options. The module must already be loaded. The worker verifies the actual target PE, executable section and MEM_IMAGE mapping, then uses the existing single-address image DR owner; thread retains its exact TID/creation scope. No module or no valid RVA is an error, with no PE-entry, private-address or process-scope fallback. Relative/UNC paths are unsupported; forward slashes are normalized to backslashes. Ready reports the requested modulePath/executionRva and resolved moduleBase/address separately.";
    add.notes += L" A compatible image owner requires the same actual module base, absolute entry, mapping attributes and thread scope, not merely the same RVA or path text. An observation-only owner may retire normally before the selected image owner is attached; an incompatible active execution binding is rejected. Normal Resume keeps the original binding. StopTracking/ResumeTracking alone does not replay this explicit request or renew a retired image identity; explicit target admission keeps its existing clean-owner/recovery checks. Selection covers later observed entries only; it does not establish first execution, mapping-lifetime continuity or a cross-process migration association.";
    add.notes += L" Requests for the same process instance advance in submission order; queue wait does not consume a later request's installation timeout. Ending the sample cancels unfinished requests and drains their owned resources with the existing group close budget. Read active, stage and cleanupComplete separately: cancellation revokes activity immediately; an unfinished cleanup remains CleanupPending, with the original failure retained. An unresumed created image is not clean until its original process handle confirms exit. Existing attached processes and threads are not terminated by request cleanup.";
    add.notes += L" In analyze session --backend r3, session.target.add (REPL target-add) submits the same target document to the existing worker without a control file; session.query/status returns actual per-request Ready, Held and cleanup facts. Submission alone is never Ready.";
    add.run = [](const Args& args) { return PublishTarget(args, false); };
    addCommand(std::move(add));
    Command release;
    release.path = L"analyze api-evidence release-target";
    release.syntax = L"KswordCLI.exe analyze api-evidence release-target [--target-control FILE | --transfer-control FILE] --sample UUID --request-id N --confirm [--json]";
    release.summary = L"Publish release of a same-sample target held after owner and Agent readiness.";
    release.options = L"Use the original target requestId and exact active sample. Wait for active=true and heldForUser=true before requesting release.";
    release.notes = L"The active worker calls the existing ReleaseTarget path; this does not consume global/member pause ownership. Initial PE/PowerShell launch --hold-at-start uses requestId 1; --target-control works without --auto-transfer. After root owner and Agent Ready, its original bootstrap returns only its own one main-thread suspension once global and root-member pauses are clear. A higher --transfer-control revision with paused=false remains a root Continue option, and requires --auto-transfer for that input.";
    release.notes += L" A structured API session uses session.target.release with its original requestId (REPL target-release), current session identity and expected.stateRevision; query the original target state after publication to confirm actual release.";
    release.run = [](const Args& args) { return PublishTarget(args, true); };
    addCommand(std::move(release));
}

} // namespace ks::cli::behavior_analysis
