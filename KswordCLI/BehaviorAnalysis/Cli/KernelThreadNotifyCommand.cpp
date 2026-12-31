#include "KernelThreadNotifyCommand.h"
#include "../../CommandRegistry.h"
#include "../Project/KernelThreadObservation.h"
#include "../Project/ProjectStorage.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/string/string.h"

#include <stdexcept>

namespace ks::cli::behavior_analysis {
namespace {
namespace P = Ksword::BehaviorAnalysis;
namespace S = P::ProjectStorage;
using V = Ksword::Evidence::JsonValue;

// 将纯JSON文档转换为CLI容器；不把原始字符串拼成JSON。
Json Document(const V& value)
{
    return {ks::str::Utf8ToUtf16(Ksword::Evidence::WriteJson(value)), L"thread-notify-document"};
}

// 输出原责任层错误，未成功打开/核验时不发布伪造来源字段。
Result Failed(const P::ProjectResult& status)
{
    return {3, Json::object({{L"error", Json::string(S::WideAscii(P::ProjectErrorName(status.error)))},
        {L"detail", Json::string(S::WideAscii(status.detail))}, {L"win32Error", Json::number(status.nativeError)}}), {}};
}

// 参数只允许ASCII规范身份/摘要；拒绝宽窄转换丢字，不创建替代sample。
std::string Ascii(const std::wstring& value)
{
    std::string result; // 参数原字节文本。
    for (const auto character : value)
    {
        if (character > 127) throw std::invalid_argument("thread-notify identity must be ASCII");
        result.push_back(static_cast<char>(character));
    }
    return result;
}

// 从公开参数冻结已存在sample身份，错误由正常CLI参数机制报告。
std::string Sample(const Args& args)
{
    auto sample = Ascii(args.require(L"--sample")); // 本次原sample。
    if (!S::IsUuid(sample)) throw std::invalid_argument("--sample requires a canonical UUID");
    return sample;
}

// 有限同步只观察请求；Ctrl+C走原取消位并返回正式终态/最后strict坐标。
Result Capture(const Args& args)
{
    P::KernelThreadObservationPlan plan; // 请求期间不随参数变化。
    plan.sampleId = Sample(args);
    args.require(L"--duration-ms");
    plan.durationMs = args.u32(L"--duration-ms");
    plan.untilPid = args.u32(L"--until-pid");
    plan.untilCreation = args.integer(L"--until-creation");
    if (!plan.durationMs || (!!plan.untilPid != !!plan.untilCreation))
        throw std::invalid_argument("positive --duration-ms and paired --until-pid/--until-creation required");
    P::ProjectDocument project; // 独占既有正式项目writer。
    if (const auto opened = project.Open(args.require(L"--project"), P::ProjectAccess::ReadWrite); !opened) return Failed(opened);
    Cancellation cancellation; // 已有控制台取消入口，析构归还handler。
    auto receipt = P::CaptureKernelThreadObservation(project, plan, *cancellation.token); // 末端独立strict失败也保留原部分坐标。
    const auto& reference = receipt.lastArchive; // 最后实际完整strict段，失败可能为空。
    P::KernelThreadObservationBatch terminal; // 返回独立读回的正式终态，而非live控制票据。
    if (receipt.terminalArchived)
    {
        if (const auto status = P::ReadKernelThreadObservation(project, plan.sampleId,
            reference.segmentOrdinal, reference.prefixSha256, terminal); !status)
        {
            receipt.terminalArchived = false;
            receipt.reason = "terminal-strict-failed";
            if (receipt.status) receipt.status = status;
        }
    }
    const bool partial = !receipt.status || !receipt.terminalArchived || receipt.reason != "duration-elapsed" ||
        receipt.loss.value_or(true) || receipt.sourcePending.value_or(true); // 未读完原上界明确partial，不延长用户窗口。
    const int code = !receipt.status || !receipt.terminalArchived ? 3 : receipt.reason == "cancelled" ? 130 : partial ? 6 : 0;
    return {code, Json::object({{L"schema", Json::string(L"ksword-thread-notify-capture-v1")},
        {L"projectId", Json::string(S::WideAscii(project.Info()->projectId))},
        {L"sampleId", Json::string(S::WideAscii(plan.sampleId))}, {L"reason", Json::string(S::WideAscii(receipt.reason))},
        {L"partial", Json::boolean(partial)}, {L"loss", receipt.loss ? Json::boolean(*receipt.loss) : Json{}},
        {L"sourcePending", receipt.sourcePending ? Json::boolean(*receipt.sourcePending) : Json{}},
        {L"terminalArchived", Json::boolean(receipt.terminalArchived)}, {L"segments", Json::count(receipt.segments)},
        {L"events", Json::count(receipt.events)}, {L"callbackConfigurationOwned", Json::boolean(false)},
        {L"serviceConfigurationOwned", Json::boolean(false)}, {L"destinationExecutionQualified", Json::boolean(false)},
        {L"error", Json::string(S::WideAscii(P::ProjectErrorName(receipt.status.error)))},
        {L"detail", Json::string(S::WideAscii(receipt.status.detail))}, {L"win32Error", Json::number(receipt.status.nativeError)},
        {L"lastArchive", Json::object({{L"stream", Json::string(L"raw-thread-notify")},
            {L"segmentOrdinal", Json::count(reference.segmentOrdinal)}, {L"rawSequence", Json::count(reference.rawSequence)},
            {L"inlineOffset", Json::count(reference.inlineOffset)}, {L"sha256", Json::string(S::WideAscii(reference.prefixSha256))}})},
        {L"terminal", receipt.terminalArchived ? Document(P::KernelThreadObservationDocument(terminal)) : Json{}}}), {}};
}

// 独立只读命令必须显式SHA，核完整段链及全部wire后才返回原字段。
Result Read(const Args& args)
{
    const auto sample = Sample(args); // 冻结请求sample，不从档案推导其它sample。
    const auto ordinal = args.integer(L"--ordinal"); // 原raw-thread-notify段号。
    const auto selected = args.integer(L"--at-ordinal"); // 可选前缀段，SHA仍绑定本次完整终点。
    const auto hash = Ascii(args.require(L"--sha256")); // 显式绑定原capture最后坐标或已保存段摘要。
    if (!ordinal || selected > ordinal || (args.has(L"--at-ordinal") && !selected) || !S::IsHash(hash))
        throw std::invalid_argument("positive --ordinal, lowercase --sha256 and optional --at-ordinal 1..ordinal required");
    P::ProjectDocument project; // 默认只读，不开driver或历史live权限。
    if (const auto opened = project.Open(args.require(L"--project")); !opened) return Failed(opened);
    P::KernelThreadObservationBatch batch; // 原完整正文及实际位置。
    if (const auto status = P::ReadKernelThreadObservation(project, sample, ordinal, hash, batch, selected); !status) return Failed(status);
    return {0, Json::object({{L"projectId", Json::string(S::WideAscii(project.Info()->projectId))},
        {L"sampleId", Json::string(S::WideAscii(sample))},
        {L"verifiedThrough", Json::object({{L"segmentOrdinal", Json::count(ordinal)}, {L"sha256", Json::string(S::WideAscii(hash))}})},
        {L"archive", Document(P::KernelThreadObservationDocument(batch))}}), {}};
}
}

// 注册参数、语法和边界说明，供正式help与消费者共享真实命令定义。
void RegisterKernelThreadNotifyCommands()
{
    Command capture; // 有限窗口只观察命令。
    capture.path = L"analyze thread-notify capture";
    capture.syntax = L"KswordCLI.exe analyze thread-notify capture --project PATH --sample UUID --duration-ms N [--until-pid PID --until-creation FILETIME] [--json]";
    capture.summary = L"Archive all returned v3 kernel CREATE/EXIT thread notifications in a finite observation window.";
    capture.options = L"Required: existing writable --project, existing --sample with empty raw-thread-notify lane, --duration-ms 1..4294967295. Optional paired --until-pid and --until-creation stop on that held process exit; they do not filter events. --json returns one final receipt.";
    capture.notes = L"Requires access to an already loaded KSwordARK v3 driver and an already running callback monitor with registered/enabled thread category. Never installs/loads a driver, starts/stops a service or changes callback categories. Baseline skips earlier events. Ctrl+C archives cancellation. Loss/version/read/archive failures preserve partial results. Notifications can be delayed/lost; no pre-execution or system-wide completeness guarantee, destination execution admission or Handoff.";
    capture.run = Capture;
    addCommand(std::move(capture));
    Command read; // 完整原档独立strict命令。
    read.path = L"analyze thread-notify read";
    read.syntax = L"KswordCLI.exe analyze thread-notify read --project PATH --sample UUID --ordinal N --sha256 HEX [--at-ordinal M] [--json]";
    read.summary = L"Strictly verify a raw-thread-notify segment chain and display complete original v3 fields.";
    read.options = L"Required: --project, --sample, positive --ordinal and exact lowercase 64-hex --sha256 of that endpoint. Optional --at-ordinal 1..ordinal projects an earlier segment after verifying the entire endpoint; default projects ordinal. No row truncation. --json returns archive.header/facts/context, original coordinates and verifiedThrough.";
    read.notes = L"Offline only; no device access or live control rights. Verifies project/sample, description identity, full framing/CRC/sequence, SHA and v3 wire. Old discovery-subset archives are marked legacySubset=true and retain subset semantics. Missing header checkpoints remain null.";
    read.run = Read;
    addCommand(std::move(read));
}
} // namespace ks::cli::behavior_analysis
