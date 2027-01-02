#include "FileArtifactCommand.h"
#include "../Project/DroppedFiles.h"
#include "../Project/FileArtifact.h"
#include "../Project/ArchivedSourceRuleAnalysis.h"
#include "../Project/ProjectStorage.h"
#include "../Rules/BehaviorPresets.h"
#include "../../CommandRegistry.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/string/string.h"
#include <filesystem>
#include <fstream>
#include <stdexcept>

namespace ks::cli::behavior_analysis {
namespace {
namespace P = Ksword::BehaviorAnalysis;
namespace S = P::ProjectStorage;

// 参数与归档文档共用严格UTF8转换，不把宽字符路径用ASCII截断。
std::string Utf8(std::wstring_view text)
{
    if (text.empty()) return {};
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr); // 实际编码字节数。
    if (!size) throw std::invalid_argument("Invalid Unicode argument");
    std::string result(static_cast<std::size_t>(size), '\0'); // 拥有本次命令参数。
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), result.data(), size, nullptr, nullptr))
        throw std::invalid_argument("Invalid Unicode argument");
    return result;
}

// JSON文档经原CLI输出器原样发布，64位数字仍为十进制字符串。
Json JsonDocument(const Ksword::Evidence::JsonValue& document)
{
    const auto text = Ksword::Evidence::WriteJson(document); // 共用后端投影，不复制字段规则。
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0); // 已归档UTF8实际宽字符数。
    if (!size) throw std::runtime_error("Invalid file artifact JSON");
    std::wstring wide(static_cast<std::size_t>(size), L'\0'); // 拥有到CLI序列化完成。
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), wide.data(), size))
        throw std::runtime_error("Invalid file artifact JSON");
    return {wide, wide};
}

// 错误包含实际归档阶段，不因原文件当前可访问而重读恢复历史。
Json Issue(const P::ProjectResult& status)
{
    return status ? Json{} : Json::object({{L"error", Json::string(S::WideAscii(P::ProjectErrorName(status.error)))},
        {L"detail", Json::string(S::WideAscii(status.detail))}, {L"win32Error", Json::number(status.nativeError)}});
}

Result FileRules(const Args& args, const P::ProjectDocument& project, const std::string& sample, std::uint64_t ordinal)
{
    const auto path = args.get(L"--source-rules");
    if (args.has(L"--source-rules") && path.empty()) throw std::invalid_argument("--source-rules requires a file");
    const Cancellation cancel;
    const auto canceled = [&] { return cancel.token->load(std::memory_order_relaxed); };
    P::FileArtifact artifact;
    if (const auto status = P::ReadArchivedSourceFile(project, sample, ordinal, artifact, canceled); !status)
        return {canceled() ? 6 : 3, Json::object({{L"error", Issue(status)}}), {}};
    P::Rules::ApiPresetLoadCache cache;
    const auto database = P::Rules::LoadApiPresetDatabase(cache, path);
    P::Rules::SourceRuleDatabase unavailable;
    unavailable.error = database->error.empty() ? "source-rules-not-loaded" : database->error;
    const auto& source = database->error.empty() && database->sourceRules ? *database->sourceRules : unavailable;
    const auto analysis = P::AnalyzeArchivedSourceFile(artifact, source, canceled, P::ArchivedSourceRuleWorkLimit,
        args.has(L"--file-index"));
    auto fields = P::ArchivedSourceFileFields(artifact, project.Info()->projectId, sample, analysis);
    const int code = !source.error.empty() ? 4 : !analysis.error.empty() ? 3 : !analysis.complete ? 6 : 0;
    return {code, JsonDocument(Ksword::Evidence::JsonValue::makeObject(std::move(fields))), {}};
}

// Dropped：analyze file summary，每个落地文件一项，附静态信息。
Result Dropped(const Args& args)
{
    const auto sample = Utf8(args.require(L"--sample")); // 采样 UUID。
    if (!S::IsUuid(sample)) throw std::invalid_argument("--sample must be a canonical UUID");
    P::ProjectDocument project; // 只读项目。
    if (const auto status = project.Open(args.require(L"--project")); !status)
        return {3, Json::object({{L"error", Issue(status)}}), {}};
    const Cancellation cancel; // Ctrl+C 时停止。
    const auto list = P::CollectDroppedFiles(project, sample, nullptr, [&] { return cancel.token->load(std::memory_order_relaxed); });
    std::vector<Json> rows; // 每个文件一项。
    for (const auto& file : list.files) {
        rows.push_back(Json::object({{L"path", file.path.empty() ? Json{} : Json::string(ks::str::Utf8ToUtf16(file.path))},
            {L"operation", Json::string(S::WideAscii(file.artifact.observation.operation))}, {L"pid", Json::number(file.artifact.observation.source.pid)},
            {L"ordinal", Json::count(file.artifact.ordinal)}, {L"state", Json::string(S::WideAscii(file.artifact.state))},
            {L"sha256", file.artifact.contentSha256.empty() ? Json{} : Json::string(S::WideAscii(file.artifact.contentSha256))}, {L"versions", Json::number(file.versions)},
            {L"first", Json::count(file.first)}, {L"skipped", file.skipped.empty() ? Json{} : Json::string(S::WideAscii(file.skipped))},
            {L"facts", file.facts ? JsonDocument(P::StaticFileFactsDocument(*file.facts)) : Json{}}}));
    }
    return {!list.status || list.canceled ? 6 : 0, Json::object({{L"sampleId", Json::string(S::WideAscii(sample))},
        {L"files", Json::array(rows)}, {L"canceled", Json::boolean(list.canceled)}, {L"error", Issue(list.status)}}), {}};
}

// Static：analyze file static，对磁盘上的一个文件做静态分析。
Result Static(const Args& args)
{
    const auto path = std::filesystem::absolute(args.require(L"--path")); // 目标文件。
    std::error_code error; // 查询大小的错误。
    const auto size = std::filesystem::file_size(path, error); // 文件大小。
    if (error) return {3, Json::object({{L"error", Json::string(L"file-unavailable")}, {L"win32Error", Json::number(static_cast<unsigned>(error.value()))}}), {}};
    if (size > P::kStaticFileLimit) return {6, Json::object({{L"error", Json::string(L"too-large")}, {L"size", Json::count(size)}}), {}};
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size)); // 全部内容。
    std::ifstream input(path, std::ios::binary);
    // 先确认打开成功：大小为 0 的文件没有内容可读，打不开时不能当成空文件给出哈希。
    if (!input || (!bytes.empty() && !input.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()))))
        return {3, Json::object({{L"error", Json::string(L"read-failed")}}), {}};
    // 查询大小之后文件变长时，读到的只是前一部分，算出的哈希不属于这个文件。
    if (input.peek() != std::ifstream::traits_type::eof())
        return {6, Json::object({{L"error", Json::string(L"file-changed")}}), {}};
    return {0, Json::object({{L"path", Json::string(path.wstring())}, {L"facts", JsonDocument(P::StaticFileFactsDocument(P::AnalyzeStaticFile(bytes)))}}), {}};
}

// 命令只读原项目，只有export显式写用户选定的输出路径。
Result Run(const Args& args, unsigned mode)
{
    const auto sample = Utf8(args.require(L"--sample")); // 只接受已登记sampleUUID。
    if (!S::IsUuid(sample)) throw std::invalid_argument("--sample must be a canonical UUID");
    if (args.has(L"--file-index") && (mode != 3 || args.require(L"--file-index") != L"pairs"))
        throw std::invalid_argument("--file-index requires the value pairs for file rules");
    P::ProjectDocument project; // CLI只读租约，不是采集worker的第二写者。
    if (const auto status = project.Open(args.require(L"--project")); !status)
        return {3, Json::object({{L"error", Issue(status)}}), {}};
    if (!mode) {
        std::vector<P::FileArtifact> artifacts; // list只有元数据，不累积blob。
        const auto status = P::ListFileArtifacts(project, sample, artifacts); // 坏尾仍返回已核验前缀行。
        std::vector<Json> rows; // CLI渲染的统一typed对象。
        for (const auto& artifact : artifacts) rows.push_back(JsonDocument(P::FileArtifactJson(artifact)));
        return {status ? 0 : 6, Json::object({{L"sampleId", Json::string(S::WideAscii(sample))},
            {L"stream", Json::string(L"raw-file")}, {L"artifacts", Json::array(rows)}, {L"error", Issue(status)}}), {}};
    }
    const auto ordinal = args.integer(L"--ordinal"); // raw-file独立段号，不接受API行号。
    if (!ordinal) throw std::invalid_argument("--ordinal must be a positive uint64");
    if (mode == 3) return FileRules(args, project, sample, ordinal);
    P::FileArtifact artifact; // detail只读历史blob，不查询源路径。
    if (const auto status = P::VisitFileArtifact(project, sample, ordinal, artifact); !status)
        return {3, Json::object({{L"error", Issue(status)}}), {}};
    if (mode == 1) return {artifact.complete ? 0 : 6, JsonDocument(P::FileArtifactJson(artifact)), {}};
    const auto password = Utf8(args.get(L"--xor-password", L"")); // 仅支持用户要求的ASCII ksword循环字节key。
    const auto path = args.require(L"--out"); // 绝对输出路径，由共用导出器原子发布。
    std::string hash; // 最终实际写入并回读的输出摘要。
    const auto exported = P::ExportFileArtifact(project, sample, ordinal, path, password, hash);
    if (!exported) return {artifact.complete ? 3 : 6, Json::object({{L"error", Issue(exported)}}), {}};
    return {0, Json::object({{L"sampleId", Json::string(S::WideAscii(sample))}, {L"ordinal", Json::count(ordinal)},
        {L"out", Json::string(path)}, {L"bytes", Json::count(artifact.sampledBytes)},
        {L"sha256", Json::string(S::WideAscii(hash))}, {L"sourceSha256", Json::string(S::WideAscii(artifact.contentSha256))},
        {L"xor", Json::boolean(!password.empty())}}), {}};
}
} // namespace

// 内置help元数据与实际命令同处登记。
void RegisterFileArtifactCommands()
{
    Command rules;
    rules.path = L"analyze file rules";
    rules.syntax = L"KswordCLI.exe analyze file rules --project PATH --sample UUID --ordinal N [--source-rules PATH] [--file-index pairs] [--json]";
    rules.summary = L"Evaluate content rules against one complete checkpoint-verified raw-file artifact.";
    rules.options = L"Use a positive file evidence ordinal. The default is the published source package. --source-rules selects a local converted package for this read only.";
    rules.options += L" --file-index pairs indexes adjacent bytes of this complete verified file up to 64 MiB. Each lookup costs one unit of the existing rule budget. Larger files use normal scanning. See sourceRuleIndex for costs.";
    rules.notes = L"Reads only archived bytes. File offsets start at zero. File size requires a verified complete file. A match does not prove execution. Exit 3 denotes a read or analysis error, 4 a rule load failure, and 6 incomplete evidence or cancellation.";
    rules.run = [](const Args& args) { return Run(args, 3); };
    addCommand(std::move(rules));
    Command summary; // 落地文件汇总。
    summary.path = L"analyze file summary";
    summary.syntax = L"KswordCLI.exe analyze file summary --project PATH --sample UUID [--json]";
    summary.summary = L"List each dropped file once, with hashes, type and PE static facts.";
    summary.options = L"Required: --project and --sample.";
    summary.notes = L"Writes to the same path by one process are merged into the last complete copy; versions counts the saved copies. "
        L"Content comes only from the archive, never from the current file on disk. Files over 128 MiB keep the archived SHA-256 and report skipped=too-large. "
        L"capabilities are derived from imported functions and show what the file can do, not what it did. Exit 6 means part of the evidence could not be verified.";
    summary.defaultBackend = L"offline";
    summary.supportsR3 = false;
    summary.run = Dropped;
    addCommand(std::move(summary));
    Command inspect; // 单个文件静态分析。
    inspect.path = L"analyze file static";
    inspect.syntax = L"KswordCLI.exe analyze file static --path PATH [--json]";
    inspect.summary = L"Compute hashes, type and PE static facts of one file on disk.";
    inspect.options = L"--path accepts any readable file up to 128 MiB.";
    inspect.notes = L"Reads the file without running it and makes no network request. imphash follows the common public definition, so it can be looked up in threat feeds. "
        L"The COFF timestamp is taken from the file and can be forged.";
    inspect.defaultBackend = L"offline";
    inspect.supportsR3 = false;
    inspect.run = Static;
    addCommand(std::move(inspect));
    for (unsigned mode = 0; mode != 3; ++mode) {
        Command command; // 每项独立的命令及帮助元数据。
        const auto operation = mode == 0 ? L"list" : mode == 1 ? L"detail" : L"export"; // 稳定CLI子命令。
        command.path = std::wstring(L"analyze file ") + operation;
        command.syntax = L"KswordCLI.exe " + command.path + L" --project PATH --sample UUID" +
            (mode ? L" --ordinal N" : L"") + (mode == 2 ? L" --out PATH [--xor-password ksword]" : L"") + L" [--json]";
        command.summary = mode == 0 ? L"List checkpoint-verified file landing evidence in the selected sample." :
            mode == 1 ? L"Read archived file identity, source coordinates, sampling times and completeness." :
                L"Atomically export a complete verified archived file, optionally XOR with ASCII ksword.";
        command.options = L"Requires --project and --sample. detail/export require a positive uint64 --ordinal; export requires an absolute --out path with an existing parent.";
        command.notes = L"Read-only offline evidence; never rereads the current source path. Complete files use streaming raw-file chunks and segments without a fixed file/sample byte or artifact-count budget; files need not be PE. Explicit file-reference-v2 records identify user-selected reference snapshots with source:null, not successful writes or authenticated historical load files. Legacy event/inline semantics remain readable. Missing path/identity and changes remain incomplete; allocation, disk, cancellation and framing failures are explicit. Export streams verified bytes, rejects incomplete/corrupt content and existing output, and XOR repeats ASCII ksword without changing the archive. Exit 6 denotes incomplete evidence.";
        command.run = [mode](const Args& args) { return Run(args, mode); };
        addCommand(std::move(command));
    }
}
} // namespace ks::cli::behavior_analysis
