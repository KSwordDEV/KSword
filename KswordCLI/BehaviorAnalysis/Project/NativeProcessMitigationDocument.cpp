#include "NativeProcessMitigationDocument.h"
#include "ProjectStorage.h"

#include <algorithm>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace n = ks::cli::behavior_analysis::control;
using namespace ProjectStorage;
using V = Evidence::JsonValue;

// 固定顺序与原API查询一致；策略名称是机器字段，不是新CLI参数。
constexpr const char* Names[] = {"dep", "aslr", "cfg", "userShadowStack"};

// 输入原状态，输出明确诊断；failed/unsupported均不表示保护关闭。
const char* State(n::NativeMitigationQueryState state)
{
    switch (state)
    {
    case n::NativeMitigationQueryState::NotCollected: return "not-collected";
    case n::NativeMitigationQueryState::Succeeded: return "succeeded";
    case n::NativeMitigationQueryState::Failed: return "failed";
    case n::NativeMitigationQueryState::Unsupported: return "unsupported";
    case n::NativeMitigationQueryState::ApiUnavailable: return "api-unavailable";
    }
    return "invalid";
}

// 输入实际时钟，输出无损十进制值；不把快照时刻转换成事件时刻。
V Time(const n::NativeMitigationTime& time)
{
    return Object({{"fileTime", Number(time.fileTime)},
        {"qpc", time.qpc ? Number(*time.qpc) : V::makeNull()}});
}

// 输入句柄身份读回，输出API实际状态；不以预期身份填补失败字段。
V Identity(const n::NativeMitigationIdentityRead& read)
{
    return Object({{"attempted", V::makeBool(read.attempted)}, {"succeeded", V::makeBool(read.succeeded)}, {"pid", V::makeUInt(read.pid)},
        {"creationFileTime", Number(read.creationFileTime)}, {"win32Error", V::makeUInt(read.win32Error)}});
}

// 输入原Flags，输出公开配置位；审计、严格和兼容相关位独立，不推断硬件能力。
V Values(std::size_t kind, const n::NativeMitigationQuery& query, bool identityVerified)
{
    if (!identityVerified || query.state != n::NativeMitigationQueryState::Succeeded || !query.flags)
    {
        return V::makeNull();
    }
    const auto bit = [&](unsigned shift) { return V::makeBool((*query.flags & (std::uint32_t{1} << shift)) != 0); };
    if (kind == 0)
    {
        return Object({{"enabled", bit(0)}, {"disableAtlThunkEmulation", bit(1)},
            {"permanent", query.permanent ? V::makeBool(*query.permanent) : V::makeNull()}});
    }
    if (kind == 1)
    {
        return Object({{"enableBottomUpRandomization", bit(0)}, {"enableForceRelocateImages", bit(1)},
            {"enableHighEntropy", bit(2)}, {"disallowStrippedImages", bit(3)}});
    }
    if (kind == 2)
    {
        return Object({{"enabled", bit(0)}, {"enableExportSuppression", bit(1)}, {"strictMode", bit(2)}});
    }
    return Object({{"enabled", bit(0)}, {"auditUserShadowStack", bit(1)},
        {"setContextIpValidation", bit(2)}, {"auditSetContextIpValidation", bit(3)},
        {"strictMode", bit(4)}, {"blockNonCetBinaries", bit(5)}, {"blockNonCetBinariesNonEhcont", bit(6)},
        {"auditBlockNonCetBinaries", bit(7)}, {"cetDynamicApisOutOfProcOnly", bit(8)},
        {"setContextIpValidationRelaxedMode", bit(9)}});
}

// 输入单项原返回，输出原结果、错误、时间窗和受限配置投影；flags含未解释位也原样保留。
V Policy(std::size_t kind, const n::NativeMitigationQuery& query, bool identityVerified)
{
    return Object({{"state", Text(State(query.state))},
        {"apiReturn", query.apiReturn ? V::makeInt(*query.apiReturn) : V::makeNull()},
        {"apiResult", query.apiResult ? V::makeBool(*query.apiResult) : V::makeNull()},
        {"win32Error", query.win32Error ? V::makeUInt(*query.win32Error) : V::makeNull()},
        {"flags", query.flags ? V::makeUInt(*query.flags) : V::makeNull()},
        {"permanent", query.permanent ? V::makeBool(*query.permanent) : V::makeNull()},
        {"started", query.started ? Time(*query.started) : V::makeNull()},
        {"finished", query.finished ? Time(*query.finished) : V::makeNull()},
        {"values", Values(kind, query, identityVerified)}});
}

// 只接受JSON真正的bool/u32类型，不用字符串真假或窄化溢出通过strict。
bool Boolean(const V& value, std::string_view key, bool& out)
{
    const auto* field = value.find(key); // 原对象字段，调用者先核对完整键集合。
    return field && field->tryGetBool(out);
}

bool Dword(const V& value, std::string_view key, std::uint32_t& out)
{
    const auto* field = value.find(key); // 使用宽整数核范围，再转换实际DWORD。
    std::uint64_t number = 0;
    if (!field || field->type() != Evidence::JsonType::UInt || !field->tryGetU64(number) || number > MAXDWORD)
    {
        return false;
    }
    out = static_cast<std::uint32_t>(number);
    return true;
}

// 输入规范时钟对象，输出只读纯值；UTC无先后断言，QPC已知时必须有实际频率。
bool ReadTime(const V& value, n::NativeMitigationTime& out, bool frequencyKnown)
{
    if (!Fields(value, {"fileTime", "qpc"}) || !GetNumber(value, "fileTime", out.fileTime) || !out.fileTime)
    {
        return false;
    }
    if (!IsNull(value, "qpc"))
    {
        std::uint64_t qpc = 0; // 仅本条已采时钟，不用外层event补值。
        if (!frequencyKnown || !GetNumber(value, "qpc", qpc) || !qpc) return false;
        out.qpc = qpc;
    }
    return true;
}

// 输入实际前后身份，检查状态内部一致；匹配原目标由完整文档校验负责。
bool ReadIdentity(const V& value, n::NativeMitigationIdentityRead& out)
{
    return Fields(value, {"attempted", "succeeded", "pid", "creationFileTime", "win32Error"}) &&
        Boolean(value, "attempted", out.attempted) && Boolean(value, "succeeded", out.succeeded) && Dword(value, "pid", out.pid) &&
        GetNumber(value, "creationFileTime", out.creationFileTime) && Dword(value, "win32Error", out.win32Error) &&
        (out.attempted || (!out.succeeded && !out.pid && !out.creationFileTime && !out.win32Error)) &&
        (out.succeeded ? out.pid && out.creationFileTime && !out.win32Error : !out.creationFileTime);
}

// 输入单项正文，输出原返回值；可空字段必须与调用/成功状态相符。
bool ReadPolicy(const V& value, std::size_t kind, bool frequencyKnown, n::NativeMitigationQuery& out)
{
    if (!Fields(value, {"state", "apiReturn", "apiResult", "win32Error", "flags", "permanent", "started", "finished", "values"}))
    {
        return false;
    }
    bool recognized = false; // 枚举必须精确命中，不能将任意未知文本当作未采。
    for (const auto state : {n::NativeMitigationQueryState::NotCollected, n::NativeMitigationQueryState::Succeeded,
        n::NativeMitigationQueryState::Failed, n::NativeMitigationQueryState::Unsupported, n::NativeMitigationQueryState::ApiUnavailable})
    {
        if (IsString(value, "state", State(state)))
        {
            out.state = state;
            recognized = true;
        }
    }
    if (!recognized) return false;
    if (!IsNull(value, "apiReturn"))
    {
        const auto& field = *value.find("apiReturn"); // 实际有符号32位BOOL，不接收字符串或溢出整数。
        std::int64_t raw = 0;
        if ((field.type() != Evidence::JsonType::Int && field.type() != Evidence::JsonType::UInt) ||
            !field.tryGetI64(raw) || raw < INT32_MIN || raw > INT32_MAX) return false;
        out.apiReturn = static_cast<std::int32_t>(raw);
    }
    if (!IsNull(value, "apiResult"))
    {
        bool result = false; // 原API返回false与未调用有不同含义。
        if (!Boolean(value, "apiResult", result)) return false;
        out.apiResult = result;
    }
    for (const auto key : {"win32Error", "flags"})
    {
        if (!IsNull(value, key))
        {
            std::uint32_t number = 0; // 仅接受原DWORD值。
            if (!Dword(value, key, number)) return false;
            (std::string_view(key) == "flags" ? out.flags : out.win32Error) = number;
        }
    }
    if (!IsNull(value, "permanent"))
    {
        bool permanent = false; // 只允许DEP成功时出现。
        if (!Boolean(value, "permanent", permanent)) return false;
        out.permanent = permanent;
    }
    for (const auto key : {"started", "finished"})
    {
        if (!IsNull(value, key))
        {
            n::NativeMitigationTime time; // 与该项实际调用绑定的时间窗。
            if (!ReadTime(*value.find(key), time, frequencyKnown)) return false;
            (std::string_view(key) == "started" ? out.started : out.finished) = time;
        }
    }
    const bool called = out.state == n::NativeMitigationQueryState::Succeeded ||
        out.state == n::NativeMitigationQueryState::Failed || out.state == n::NativeMitigationQueryState::Unsupported;
    if (called != out.apiReturn.has_value() || called != out.apiResult.has_value() ||
        called != out.started.has_value() || called != out.finished.has_value()) return false;
    if (called && *out.apiResult != (*out.apiReturn != 0)) return false;
    if (out.state == n::NativeMitigationQueryState::NotCollected)
    {
        return !out.win32Error && !out.flags && !out.permanent;
    }
    if (!out.win32Error) return false;
    if (out.state == n::NativeMitigationQueryState::Succeeded)
    {
        return *out.apiResult && !*out.win32Error && out.flags.has_value() && (out.permanent.has_value() == (kind == 0));
    }
    if (out.flags || out.permanent || (out.apiResult && *out.apiResult)) return false;
    const bool unsupported = *out.win32Error == ERROR_NOT_SUPPORTED || *out.win32Error == ERROR_CALL_NOT_IMPLEMENTED;
    return out.state == n::NativeMitigationQueryState::ApiUnavailable ||
        (out.state == n::NativeMitigationQueryState::Unsupported ? unsupported : !unsupported);
}

// 输入两个实际QPC点，只有双方都采到才约束顺序；缺值保持未知。
bool Ordered(const n::NativeMitigationTime& first, const n::NativeMitigationTime& last)
{
    return !first.qpc || !last.qpc || *first.qpc <= *last.qpc;
}

} // namespace

Evidence::JsonValue NativeProcessMitigationDocument(const n::NativeProcessMitigationSnapshot& snapshot)
{
    const bool verified = n::NativeMitigationIdentityVerified(snapshot); // 本次原句柄身份资格，不是来源认证。
    Evidence::JsonObject policies; // 固定四项，即使全部失败也保留每项原诊断。
    for (std::size_t kind = 0; kind < snapshot.policies.size(); ++kind)
    {
        policies.emplace_back(Names[kind], Policy(kind, snapshot.policies[kind], verified));
    }
    return Object({{"revision", Number(1)}, {"samplePhase", Text("initial-binding")},
        {"owner", Object({{"sampleId", Text(snapshot.owner.sampleId)}, {"sessionId", Text(snapshot.owner.sessionId)},
            {"epoch", Text(snapshot.owner.epoch)}, {"backendInstanceId", Text(snapshot.owner.backendInstanceId)}})},
        {"processInstanceId", Text(snapshot.processInstanceId)}, {"pid", V::makeUInt(snapshot.pid)},
        {"creationFileTime", Number(snapshot.creationFileTime)}, {"started", Time(snapshot.started)}, {"finished", Time(snapshot.finished)},
        {"qpcFrequency", snapshot.qpcFrequency ? Number(*snapshot.qpcFrequency) : V::makeNull()},
        {"identityBefore", Identity(snapshot.before)}, {"identityAfter", Identity(snapshot.after)},
        {"identityVerified", V::makeBool(verified)}, {"policies", Object(std::move(policies))}});
}

Evidence::JsonValue WithNativeProcessMitigations(const V& document,
    const std::shared_ptr<const n::NativeProcessMitigationSnapshot>& snapshot)
{
    if (!snapshot || !document.asObject()) return document;
    auto fields = *document.asObject(); // 只追加原快照，不重采或重写既有字段。
    fields.emplace_back("processMitigations", NativeProcessMitigationDocument(*snapshot));
    return Object(std::move(fields));
}

Evidence::JsonValue WithoutNativeProcessMitigations(const V& document)
{
    auto fields = *document.asObject(); // 调用方已核验完整外层及可选扩展，原文仍由reader保留。
    std::erase_if(fields, [](const auto& field) { return field.first == "processMitigations"; });
    return Object(std::move(fields));
}

bool ValidateNativeProcessMitigationExtension(const V& document)
{
    const auto* extension = document.find("processMitigations"); // 旧档缺字段不访问当前机器。
    if (!extension) return true;
    const auto* root = document.asObject(); // 不能让去扩展分流掩盖typed对象里的重复可选键。
    if (!root || std::count_if(root->begin(), root->end(),
        [](const auto& field) { return field.first == "processMitigations"; }) != 1) return false;
    bool supported = false; // 扩展只适用本轮生产者实际输出类型，不给loader或其它记录扩大格式。
    for (const auto kind : {"native-execution-v5", "native-image-write-v1", "native-exception-v1",
        "native-exception-continuation-v1", "native-stack-instruction-record-v1", "native-stack-instruction-record-v2"})
    {
        supported = supported || IsString(document, "kind", kind);
    }
    if (!supported) return false;
    if (!Fields(*extension, {"revision", "samplePhase", "owner", "processInstanceId", "pid", "creationFileTime",
        "started", "finished", "qpcFrequency", "identityBefore", "identityAfter", "identityVerified", "policies"}) ||
        !IsString(*extension, "revision", "1") || !IsString(*extension, "samplePhase", "initial-binding")) return false;
    n::NativeProcessMitigationSnapshot snapshot; // strict临时纯值，绝不反序列化成可调用owner。
    const auto* owner = extension->find("owner");
    const auto* target = document.find("target");
    const auto* event = document.find("event");
    if (!owner || !target || !event || !Fields(*owner, {"sampleId", "sessionId", "epoch", "backendInstanceId"}) ||
        !GetUuid(*owner, "sampleId", snapshot.owner.sampleId) || !IsString(document, "sampleId", snapshot.owner.sampleId) ||
        !GetUuid(*owner, "sessionId", snapshot.owner.sessionId) || !IsString(document, "sessionId", snapshot.owner.sessionId) ||
        !GetUuid(*owner, "epoch", snapshot.owner.epoch) || !IsString(document, "epoch", snapshot.owner.epoch) ||
        !GetUuid(*owner, "backendInstanceId", snapshot.owner.backendInstanceId) || !IsString(*event, "backendInstanceId", snapshot.owner.backendInstanceId) ||
        !GetString(*extension, "processInstanceId", snapshot.processInstanceId) || snapshot.processInstanceId.empty() ||
        !IsString(*target, "processInstanceId", snapshot.processInstanceId) || !Dword(*extension, "pid", snapshot.pid) || !snapshot.pid ||
        !GetNumber(*extension, "creationFileTime", snapshot.creationFileTime) || !snapshot.creationFileTime) return false;
    std::uint32_t targetPid = 0; // 外层实际目标，强身份必须逐字段相等。
    std::uint64_t targetCreation = 0;
    if (!Dword(*target, "pid", targetPid) || targetPid != snapshot.pid ||
        !GetNumber(*target, "creationFileTime", targetCreation) || targetCreation != snapshot.creationFileTime) return false;
    if (!IsNull(*extension, "qpcFrequency"))
    {
        std::uint64_t frequency = 0; // 可空频率与所有可空QPC分别检查。
        if (!GetNumber(*extension, "qpcFrequency", frequency) || !frequency) return false;
        snapshot.qpcFrequency = frequency;
    }
    if (!ReadTime(*extension->find("started"), snapshot.started, snapshot.qpcFrequency.has_value()) ||
        !ReadTime(*extension->find("finished"), snapshot.finished, snapshot.qpcFrequency.has_value()) ||
        !Ordered(snapshot.started, snapshot.finished) ||
        !ReadIdentity(*extension->find("identityBefore"), snapshot.before) ||
        !ReadIdentity(*extension->find("identityAfter"), snapshot.after) || !snapshot.before.attempted) return false;
    const auto& policies = *extension->find("policies"); // 全部策略固定存在，失败不会使普通异常丢档。
    if (!Fields(policies, {"dep", "aslr", "cfg", "userShadowStack"})) return false;
    const bool admitted = snapshot.before.succeeded && snapshot.before.pid == snapshot.pid &&
        snapshot.before.creationFileTime == snapshot.creationFileTime;
    auto previous = snapshot.started; // 各项实际查询串行，不能交换窗口后仍称原批次。
    for (std::size_t kind = 0; kind < snapshot.policies.size(); ++kind)
    {
        auto& query = snapshot.policies[kind]; // 仅恢复本项格式，后续canonical比较全部派生位。
        if (!ReadPolicy(*policies.find(Names[kind]), kind, snapshot.qpcFrequency.has_value(), query) ||
            (query.state == n::NativeMitigationQueryState::NotCollected) == admitted) return false;
        if ((query.state == n::NativeMitigationQueryState::ApiUnavailable) !=
            (snapshot.policies[0].state == n::NativeMitigationQueryState::ApiUnavailable)) return false;
        if (query.state == n::NativeMitigationQueryState::ApiUnavailable &&
            query.win32Error != snapshot.policies[0].win32Error) return false;
        if (query.started && (!Ordered(previous, *query.started) || !Ordered(*query.started, *query.finished) ||
            !Ordered(*query.finished, snapshot.finished))) return false;
        if (query.finished) previous = *query.finished;
    }
    if (admitted != snapshot.after.attempted) return false;
    // 再生成唯一规范正文，拒绝额外键、错误类型、伪造enabled/identityVerified及非规范u64。
    return Evidence::WriteJson(*extension) == Evidence::WriteJson(NativeProcessMitigationDocument(snapshot));
}

} // namespace Ksword::BehaviorAnalysis
