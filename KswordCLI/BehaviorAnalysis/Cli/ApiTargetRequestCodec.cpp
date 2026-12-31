#include "ApiTargetRequestCodec.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/string/string.h"
#include <algorithm>
#include <stdexcept>

namespace ks::cli::behavior_analysis {
namespace {
namespace p = Ksword::BehaviorAnalysis;
namespace e = Ksword::Evidence;
constexpr std::size_t kShellcodeBytes = 1u << 20;
std::uint64_t Number(const e::JsonValue& object, const char* name)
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
}

void ApplyApiTargetImageSelector(const Args& args, p::ApiTargetRequest& request)
{
    const bool existing = request.kind == p::ApiTargetKind::Process || request.kind == p::ApiTargetKind::Thread;
    if (!existing)
    {
        if (args.has(L"--module")) throw std::invalid_argument("--module requires an existing process or thread target");
        return; // 原LaunchImage的--rva仍由启动参数拥有，不混入新选择器。
    }
    if (args.has(L"--module") != args.has(L"--rva"))
        throw std::invalid_argument("existing image execution requires both --module and --rva");
    if (!args.has(L"--module")) return;
    if (args.has(L"--address")) throw std::invalid_argument("--module/--rva and --address are mutually exclusive");
    request.modulePath = args.require(L"--module");
    std::replace(request.modulePath.begin(), request.modulePath.end(), L'/', L'\\');
    request.executionRva = args.u32(L"--rva");
    if (!p::ValidApiTargetImageSelection(request))
        throw std::invalid_argument("existing image execution requires an absolute DOS module path and nonzero uint32 RVA");
}

Json ApiTargetRequestJson(const p::ApiTargetRequest& request)
{
    const auto kind = request.kind == p::ApiTargetKind::Thread ? L"thread" :
        request.kind == p::ApiTargetKind::Shellcode ? L"shellcode" :
        request.kind == p::ApiTargetKind::LaunchImage ? L"image" :
        request.kind == p::ApiTargetKind::PowerShell ? L"powershell" : L"process";
    return Json::object({{L"requestId", Json::count(request.requestId)}, {L"kind", Json::string(kind)},
        {L"pid", Json::number(request.target.pid)}, {L"creationFileTime", Json::count(request.target.processCreation)},
        {L"tid", Json::number(request.target.tid)}, {L"threadCreationFileTime", Json::count(request.target.threadCreation)},
        {L"address", Json::count(request.address)}, {L"wholeProcess", Json::boolean(request.wholeProcess)},
        {L"hold", Json::boolean(request.hold)}, {L"shellcodeHex", Json::bytes(request.shellcode, request.shellcode.size())},
        {L"executable", Json::string(request.executable)}, {L"powerShellCommand", Json::string(request.powerShellCommand)},
        {L"arguments", Json::string(request.launchOptions.arguments)},
        {L"administrator", Json::boolean(request.launchOptions.administrator)},
        {L"explorerParent", Json::boolean(request.launchOptions.explorerParent)},
        {L"executionRva", Json::number(request.executionRva.value_or(0))},
        {L"modulePath", Json::string(request.modulePath)}});
}

p::ApiTargetRequest ParseApiTargetRequest(const e::JsonValue& value)
{
    p::ApiTargetRequest request;
    if (!value.asObject()) throw std::invalid_argument("target request must be an object");
    request.requestId = Number(value, "requestId");
    const auto pid = Number(value, "pid");
    const auto tid = Number(value, "tid");
    if (!request.requestId || pid > MAXDWORD || tid > MAXDWORD)
        throw std::invalid_argument("invalid target identity");
    request.target = {static_cast<std::uint32_t>(pid), Number(value, "creationFileTime"),
        static_cast<std::uint32_t>(tid), Number(value, "threadCreationFileTime")};
    request.address = Number(value, "address");
    std::string kind, hex;
    const auto* type = value.find("kind");
    const auto* payload = value.find("shellcodeHex");
    const auto* whole = value.find("wholeProcess");
    const auto* hold = value.find("hold");
    if (!type || !type->tryGetString(kind) || !payload || !payload->tryGetString(hex) ||
        !whole || !whole->tryGetBool(request.wholeProcess) || !hold || !hold->tryGetBool(request.hold))
        throw std::invalid_argument("invalid target request fields");
    if (kind == "process") request.kind = p::ApiTargetKind::Process;
    else if (kind == "thread") request.kind = p::ApiTargetKind::Thread;
    else if (kind == "shellcode") request.kind = p::ApiTargetKind::Shellcode;
    else if (kind == "image") request.kind = p::ApiTargetKind::LaunchImage;
    else if (kind == "powershell") request.kind = p::ApiTargetKind::PowerShell;
    else throw std::invalid_argument("unknown target kind");
    const auto stringField = [&](const char* name) {
        std::string text;
        const auto* field = value.find(name);
        if (!field || !field->tryGetString(text)) throw std::invalid_argument("missing target string field");
        return ks::str::Utf8ToUtf16(text);
    };
    request.executable = stringField("executable");
    request.powerShellCommand = stringField("powerShellCommand");
    request.launchOptions.arguments = stringField("arguments");
    // 旧控制文档没有modulePath，仍保原语义；存在但类型错误不能当旧空字段。
    if (value.find("modulePath")) request.modulePath = stringField("modulePath");
    const auto* administrator = value.find("administrator");
    const auto* explorer = value.find("explorerParent");
    if (!administrator || !administrator->tryGetBool(request.launchOptions.administrator) ||
        !explorer || !explorer->tryGetBool(request.launchOptions.explorerParent))
        throw std::invalid_argument("invalid launch identity options");
    const auto rva = Number(value, "executionRva");
    if (rva > MAXDWORD) throw std::invalid_argument("target RVA exceeds uint32");
    if (rva) request.executionRva = static_cast<std::uint32_t>(rva);
    if (!p::ValidApiTargetImageSelection(request)) throw std::invalid_argument("invalid target module/RVA selection");
    const bool launching = request.kind == p::ApiTargetKind::LaunchImage || request.kind == p::ApiTargetKind::PowerShell;
    request.launchOptions.explicitIdentity = launching;
    if (launching)
    {
        if (pid || tid || request.target.processCreation || request.target.threadCreation || request.address ||
            request.wholeProcess || !hex.empty() ||
            (request.kind == p::ApiTargetKind::LaunchImage && (request.executable.empty() || !request.powerShellCommand.empty())) ||
            (request.kind == p::ApiTargetKind::PowerShell && (request.powerShellCommand.empty() ||
                !request.executable.empty() || !request.launchOptions.arguments.empty() || request.executionRva)))
            throw std::invalid_argument("invalid image or PowerShell target fields");
        return request;
    }
    if (pid <= 4 || !request.executable.empty() || !request.powerShellCommand.empty() ||
        !request.launchOptions.arguments.empty() || request.launchOptions.administrator || request.launchOptions.explorerParent)
        throw std::invalid_argument("launch fields supplied for an existing target");
    if (hex.size() % 2 || hex.size() > kShellcodeBytes * 2) throw std::invalid_argument("invalid shellcode hex size");
    const auto digit = [](char ch) -> unsigned {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
        if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
        throw std::invalid_argument("invalid shellcode hex");
    };
    for (std::size_t at = 0; at < hex.size(); at += 2)
        request.shellcode.push_back(static_cast<std::uint8_t>((digit(hex[at]) << 4) | digit(hex[at + 1])));
    if (!request.target.processCreation ||
        (request.kind == p::ApiTargetKind::Thread && (!request.target.tid || !request.target.threadCreation)) ||
        (request.kind != p::ApiTargetKind::Thread && (request.target.tid || request.target.threadCreation)) ||
        (request.kind != p::ApiTargetKind::Shellcode && (!request.shellcode.empty() || request.wholeProcess || request.hold)) ||
        (request.kind == p::ApiTargetKind::Shellcode && (request.shellcode.empty() || request.address)))
        throw std::invalid_argument("target document fields do not match its kind");
    return request;
}
} // namespace ks::cli::behavior_analysis
