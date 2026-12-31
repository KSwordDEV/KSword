#include "KernelObjectHandleCommand.h"
#include "../../CommandRegistry.h"
#include "../Project/KernelObjectObservation.h"
#include "../Project/ProjectStorage.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/string/string.h"
#include <stdexcept>

namespace ks::cli::behavior_analysis {
namespace {
namespace P = Ksword::BehaviorAnalysis;
namespace S = P::ProjectStorage;

// 无损转换规范UUID/SHA参数；不允许窄化丢字生成替代身份。
std::string Ascii(const std::wstring& input)
{
    std::string result; // 原ASCII参数。
    for (const auto value : input)
    {
        if (value > 127) throw std::invalid_argument("object-handle identity must be ASCII");
        result.push_back(static_cast<char>(value));
    }
    return result;
}

// 原责任层错误按正式CLI返回，不将错误转换为成功空事实。
Result Failed(const P::ProjectResult& status)
{
    return {3, Json::object({{L"error", Json::string(S::WideAscii(P::ProjectErrorName(status.error)))},
        {L"detail", Json::string(S::WideAscii(status.detail))}, {L"win32Error", Json::number(status.nativeError)}}), {}};
}

// 严格读回文档转换为CLI JSON容器，保留所有原字段。
Json Document(const P::KernelObjectObservationBatch& batch)
{
    return {ks::str::Utf8ToUtf16(Ksword::Evidence::WriteJson(P::KernelObjectObservationDocument(batch))), L"object-handle-document"};
}

// 本次只观察已运行来源；不接受B/C身份、句柄或地址，也不自动附加任何目标。
Result Capture(const Args& args)
{
    const auto sample = Ascii(args.require(L"--sample")); // 已存在sample。
    args.require(L"--duration-ms");
    const auto duration = args.u32(L"--duration-ms"); // 用户有限请求时长。
    if (!S::IsUuid(sample) || !duration) throw std::invalid_argument("canonical --sample and positive --duration-ms required");
    P::ProjectDocument project; // 本次独占writer。
    if (const auto status = project.Open(args.require(L"--project"), P::ProjectAccess::ReadWrite); !status) return Failed(status);
    Cancellation cancellation; // 原CLI Ctrl+C取消入口。
    auto receipt = P::CaptureKernelObjectObservation(project, sample, duration, *cancellation.token);
    const auto& reference = receipt.lastArchive; // 最后真实strict端点，可能为空。
    P::KernelObjectObservationBatch terminal; // 独立读整条链，不相信live计数。
    if (receipt.terminalArchived)
    {
        if (const auto status = P::ReadKernelObjectObservation(project, sample, reference.segmentOrdinal,
            reference.sha256, terminal); !status)
        {
            receipt.terminalArchived = false;
            receipt.reason = "terminal-strict-failed";
            if (receipt.status) receipt.status = status;
        }
    }
    const bool partial = !receipt.status || !receipt.terminalArchived || receipt.reason != "duration-elapsed" ||
        receipt.loss.value_or(true) || receipt.sourcePending.value_or(true); // 未检查完原上界不延长窗口。
    const int code = !receipt.status || !receipt.terminalArchived ? 3 : receipt.reason == "cancelled" ? 130 : partial ? 6 : 0;
    return {code, Json::object({{L"schema", Json::string(L"ksword-object-handle-capture-v1")},
        {L"projectId", Json::string(S::WideAscii(project.Info()->projectId))}, {L"sampleId", Json::string(S::WideAscii(sample))},
        {L"reason", Json::string(S::WideAscii(receipt.reason))}, {L"partial", Json::boolean(partial)},
        {L"loss", receipt.loss ? Json::boolean(*receipt.loss) : Json{}},
        {L"sourcePending", receipt.sourcePending ? Json::boolean(*receipt.sourcePending) : Json{}},
        {L"segments", Json::count(receipt.segments)}, {L"events", Json::count(receipt.events)},
        {L"terminalArchived", Json::boolean(receipt.terminalArchived)}, {L"migrationEvidence", Json::boolean(false)},
        {L"callbackConfigurationOwned", Json::boolean(false)}, {L"serviceConfigurationOwned", Json::boolean(false)},
        {L"error", Json::string(S::WideAscii(P::ProjectErrorName(receipt.status.error)))},
        {L"detail", Json::string(S::WideAscii(receipt.status.detail))}, {L"win32Error", Json::number(receipt.status.nativeError)},
        {L"lastArchive", Json::object({{L"stream", Json::string(L"raw-object-handle")},
            {L"segmentOrdinal", Json::count(reference.segmentOrdinal)}, {L"rawSequence", Json::count(reference.rawSequence)},
            {L"inlineOffset", Json::count(reference.inlineOffset)}, {L"sha256", Json::string(S::WideAscii(reference.sha256))}})},
        {L"terminal", receipt.terminalArchived ? Document(terminal) : Json{}}}), {}};
}

// 独立只读按明确SHA核完整段链，选取一段展示时仍核验完整终点。
Result Read(const Args& args)
{
    const auto sample = Ascii(args.require(L"--sample")); // 原sample身份。
    const auto hash = Ascii(args.require(L"--sha256")); // 显式绑定的完整端点。
    const auto ordinal = args.integer(L"--ordinal"); // 待读终点段。
    const auto selected = args.integer(L"--at-ordinal"); // 可选投影段。
    if (!S::IsUuid(sample) || !S::IsHash(hash) || !ordinal || selected > ordinal ||
        (args.has(L"--at-ordinal") && !selected)) throw std::invalid_argument("canonical sample, lowercase SHA and positive ordinals required");
    P::ProjectDocument project; // 只读不访问driver。
    if (const auto status = project.Open(args.require(L"--project")); !status) return Failed(status);
    P::KernelObjectObservationBatch batch; // 完整原字段及坐标。
    if (const auto status = P::ReadKernelObjectObservation(project, sample, ordinal, hash, batch, selected); !status) return Failed(status);
    return {0, Json::object({{L"projectId", Json::string(S::WideAscii(project.Info()->projectId))},
        {L"sampleId", Json::string(S::WideAscii(sample))}, {L"archive", Document(batch)},
        {L"verifiedThrough", Json::object({{L"segmentOrdinal", Json::count(ordinal)}, {L"sha256", Json::string(S::WideAscii(hash))}})}}), {}};
}
}

// 命令、语法、选项及边界由真实注册定义供内置help直接使用。
void RegisterKernelObjectHandleCommands()
{
    Command capture; // 只观察有限采集命令。
    capture.path = L"analyze object-handle capture";
    capture.syntax = L"KswordCLI.exe analyze object-handle capture --project PATH --sample UUID --duration-ms N [--json]";
    capture.summary = L"Archive original v4 process/thread handle completion facts for a finite observation window.";
    capture.options = L"Required: existing writable --project, existing --sample with empty raw-object-handle lane, positive uint32 --duration-ms. Baseline skips earlier events; all returned completion facts are retained.";
    capture.notes = L"Requires an already loaded v4 KSwordARK driver and an enabled/registered object callback category. Does not install/load a driver, own a service, change callback configuration or attach a destination. Records actor, object, recipient and duplicate-source identities, status and actual granted access. Handle access does not prove write/APC/Context, migration, execution or a pre-execution barrier. Loss stays partial; Ctrl+C saves a terminal checkpoint.";
    capture.run = Capture;
    addCommand(std::move(capture));
    Command read; // 独立离线strict读取命令。
    read.path = L"analyze object-handle read";
    read.syntax = L"KswordCLI.exe analyze object-handle read --project PATH --sample UUID --ordinal N --sha256 HEX [--at-ordinal M] [--json]";
    read.summary = L"Strictly verify a raw-object-handle chain and display complete original completion fields.";
    read.options = L"Required: --project, --sample, positive --ordinal and exact lowercase 64-hex --sha256 of the endpoint. Optional --at-ordinal 1..ordinal selects an earlier segment after full endpoint verification.";
    read.notes = L"Offline only. Verifies project/sample/description, CRC/framing/sequence, SHA, original v4 wire, cursor/epoch and derived loss. No row truncation or live control rights. Terminal header stays null; migrationEvidence remains false.";
    read.run = Read;
    addCommand(std::move(read));
}
} // namespace ks::cli::behavior_analysis
