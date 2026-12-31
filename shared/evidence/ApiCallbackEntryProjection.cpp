#include "ApiCallbackEntryProjection.h"

#include <string>

namespace Ksword::Evidence {
namespace {

// 输入原无符号值，输出无损十进制JSON字符串；不经过double或宿主指针宽度。
JsonValue Number(std::uint64_t value)
{
    return JsonValue::makeString(std::to_string(value));
}

// 输入原mechanism，输出稳定机器名称；人类标签由公开双语函数提供。
// 不依据callback地址或当前系统状态推断机制，未知枚举保留unknown。
std::string_view MechanismName(ApiCallbackEntryMechanism mechanism) noexcept
{
    switch (mechanism)
    {
    case ApiCallbackEntryMechanism::ThreadpoolWork: return "threadpool-work";
    case ApiCallbackEntryMechanism::ThreadpoolSimple: return "threadpool-simple";
    case ApiCallbackEntryMechanism::ThreadpoolTimer: return "threadpool-timer";
    case ApiCallbackEntryMechanism::ThreadpoolWait: return "threadpool-wait";
    case ApiCallbackEntryMechanism::ThreadpoolIo: return "threadpool-io";
    case ApiCallbackEntryMechanism::VectoredException: return "vectored-exception";
    case ApiCallbackEntryMechanism::VectoredContinue: return "vectored-continue";
    case ApiCallbackEntryMechanism::FiberFirstEntry: return "fiber-first-entry";
    case ApiCallbackEntryMechanism::LegacyWork: return "legacy-work";
    case ApiCallbackEntryMechanism::LegacyWait: return "legacy-wait";
    case ApiCallbackEntryMechanism::LegacyTimer: return "legacy-timer";
    }
    return "unknown";
}

// 单一字段目录只提供标签和顺序，不维护第二份业务值或另一套协议解析。
struct FieldLabel {
    std::string_view key; // 唯一正文键。
    std::wstring_view chinese; // 下一批中文字段展示文本。
    std::wstring_view english; // 下一批英文字段展示文本。
};

// 注册源与本次entry源分段排列；两UTC、两个op和两会话字段各自独立展示。
constexpr FieldLabel Labels[] = {
    {"schema", L"正文格式", L"Document schema"},
    {"phase", L"观察阶段", L"Observation phase"},
    {"mechanism", L"回调机制", L"Callback mechanism"},
    {"mechanismId", L"原机制编号", L"Original mechanism ID"},
    {"architecture", L"原 Agent ABI（位）", L"Original Agent ABI (bits)"},
    {"callbackAddress", L"原用户回调地址", L"Original user callback address"},
    {"instanceId", L"注册实例编号", L"Registration instance ID"},
    {"registrationSessionIdentity", L"原注册会话标识", L"Original registration session identity"},
    {"registrationOperationId", L"原注册操作编号", L"Original registration operation ID"},
    {"registrationUtc", L"原注册 UTC（FILETIME）", L"Original registration UTC (FILETIME)"},
    {"registeringPid", L"注册进程 PID", L"Registering process PID"},
    {"registeringProcessCreationFileTime", L"注册进程创建 FILETIME", L"Registering process creation FILETIME"},
    {"registeringTid", L"注册线程 TID", L"Registering thread TID"},
    {"registeringThreadCreationFileTime", L"注册线程创建 FILETIME", L"Registering thread creation FILETIME"},
    {"sessionIdentity", L"原 entry 包会话标识", L"Original entry packet session identity"},
    {"operationId", L"本次 pre-entry 操作编号", L"Current pre-entry operation ID"},
    {"requestedUtc", L"本次 pre-entry UTC（FILETIME）", L"Current pre-entry UTC (FILETIME)"},
    {"enterQpc", L"原 pre-entry QPC", L"Original pre-entry QPC"},
    {"currentPid", L"本次 entry 进程 PID", L"Current entry process PID"},
    {"currentProcessCreationFileTime", L"本次 entry 进程创建 FILETIME", L"Current entry process creation FILETIME"},
    {"currentTid", L"本次 entry 线程 TID", L"Current entry thread TID"},
    {"currentThreadCreationFileTime", L"本次 entry 线程创建 FILETIME", L"Current entry thread creation FILETIME"},
    {"packetTimestamp100ns", L"原包时间（FILETIME）", L"Original packet timestamp (FILETIME)"},
    // 结论独立于强身份：注册/进入身份自洽不能替代原生执行或原callback返回。
    {"entryOnly", L"仅调用前观察", L"Entry-only observation"},
    {"addressMeaning", L"地址含义", L"Address meaning"},
    {"actualExecution", L"回调实际执行", L"Actual callback execution"},
    {"callbackOutcome", L"回调结果", L"Callback outcome"},
    {"returnValue", L"回调返回值", L"Callback return value"},
    {"returnQpc", L"回调返回 QPC", L"Callback return QPC"},
    {"duration100ns", L"回调耗时（100ns）", L"Callback duration (100ns)"},
    {"noDuration", L"未记录回调耗时", L"Callback duration not recorded"},
    {"execution", L"独立原生执行关联", L"Independent native execution association"},
    {"causalityConfirmed", L"因果关系已确认", L"Causality confirmed"},
};

} // namespace

// 只调用唯一严格Read；保留原包会话/时间，使后续正文构造不需要再接触packet。
std::optional<ApiCallbackEntryHistory> ReadApiCallbackEntryHistory(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept
{
    const auto fields = ReadApiCallbackEntryFields(packet); // 唯一协议解析结果，失败不产出部分历史。
    if (!fields)
    {
        return std::nullopt;
    }
    return ApiCallbackEntryHistory{*fields, packet.sessionIdentity, packet.timestamp100ns};
}

// 正文严格保留两个来源的原字段；只有后续原循环的独立同owner原生事件才可另作关联。
JsonValue ApiCallbackEntrySourceDocument(const ApiCallbackEntryHistory& history)
{
    const auto& fields = history.fields; // 上面唯一Read成功返回的拥有型原值。
    return JsonValue::makeObject({
        {"schema", JsonValue::makeString("api-callback-entry-fields-v1")},
        {"mechanism", JsonValue::makeString(std::string(MechanismName(fields.mechanism)))},
        {"mechanismId", Number(static_cast<std::uint64_t>(fields.mechanism))},
        {"architecture", Number(fields.architecture)},
        {"currentPid", Number(fields.currentPid)},
        {"currentProcessCreationFileTime", Number(fields.currentProcessCreationFileTime)},
        {"currentTid", Number(fields.currentTid)},
        {"currentThreadCreationFileTime", Number(fields.currentThreadCreationFileTime)},
        // 原用户callback地址与Agent wrapper地址、注册API地址不能互相替代。
        {"callbackAddress", Number(fields.callbackAddress)},
        {"requestedUtc", Number(fields.requestedUtc)},
        {"enterQpc", Number(fields.enterQpc)},
        {"operationId", Number(fields.operationId)},
        {"registrationOperationId", Number(fields.registrationOperationId)},
        {"registrationUtc", Number(fields.registrationUtc)},
        {"instanceId", Number(fields.instanceId)},
        {"registrationSessionIdentity", Number(fields.registrationSessionIdentity)},
        {"registeringPid", Number(fields.registeringPid)},
        {"registeringProcessCreationFileTime", Number(fields.registeringProcessCreationFileTime)},
        {"registeringTid", Number(fields.registeringTid)},
        {"registeringThreadCreationFileTime", Number(fields.registeringThreadCreationFileTime)},
        // 包会话与发送时刻原样保留，既不回填注册身份，也不合并两个原UTC。
        {"sessionIdentity", Number(history.sessionIdentity)},
        {"packetTimestamp100ns", Number(history.packetTimestamp100ns)},
        {"phase", JsonValue::makeString("pre-entry-observation")},
        {"entryOnly", JsonValue::makeBool(true)},
        {"addressMeaning", JsonValue::makeString("original-user-callback-address")},
        {"actualExecution", JsonValue::makeString("unknown")},
        {"callbackOutcome", JsonValue::makeString("unknown")},
        {"returnValue", JsonValue::makeNull()},
        {"returnQpc", JsonValue::makeNull()},
        {"duration100ns", JsonValue::makeNull()},
        {"noDuration", JsonValue::makeBool(true)},
        {"execution", JsonValue::makeNull()},
        {"causalityConfirmed", JsonValue::makeBool(false)}
    });
}

// 机制标签仅用于人类展示；所有类别都保持pre-entry和Unknown结论。
std::wstring_view ApiCallbackEntryMechanismText(ApiCallbackEntryMechanism mechanism,
    bool chinese) noexcept
{
    switch (mechanism)
    {
    case ApiCallbackEntryMechanism::ThreadpoolWork:
        return chinese ? L"线程池工作项" : L"Thread pool work";
    case ApiCallbackEntryMechanism::ThreadpoolSimple:
        return chinese ? L"线程池简单回调" : L"Thread pool simple callback";
    case ApiCallbackEntryMechanism::ThreadpoolTimer:
        return chinese ? L"线程池计时器" : L"Thread pool timer";
    case ApiCallbackEntryMechanism::ThreadpoolWait:
        return chinese ? L"线程池等待" : L"Thread pool wait";
    case ApiCallbackEntryMechanism::ThreadpoolIo:
        return chinese ? L"线程池 I/O" : L"Thread pool I/O";
    case ApiCallbackEntryMechanism::VectoredException:
        return chinese ? L"向量异常处理回调" : L"Vectored exception callback";
    case ApiCallbackEntryMechanism::VectoredContinue:
        return chinese ? L"向量继续处理回调" : L"Vectored continue callback";
    case ApiCallbackEntryMechanism::FiberFirstEntry:
        return chinese ? L"纤程首次进入" : L"Fiber first entry";
    case ApiCallbackEntryMechanism::LegacyWork:
        return chinese ? L"旧式工作项" : L"Legacy work item";
    case ApiCallbackEntryMechanism::LegacyWait:
        return chinese ? L"旧式等待回调" : L"Legacy wait callback";
    case ApiCallbackEntryMechanism::LegacyTimer:
        return chinese ? L"旧式计时器" : L"Legacy timer";
    }
    return chinese ? L"未知机制" : L"Unknown mechanism";
}

// 独立说明调用前边界，避免把强身份或同地址当成callback已经执行的证明。
std::wstring_view ApiCallbackEntryObservationText(bool chinese) noexcept
{
    return chinese
        ? L"仅观察到原 wrapper 即将调用用户回调；回调实际执行及结果未知。后续关联须来自独立、同 owner 的原生事件。"
        : L"Pre-entry observation: the original wrapper is about to call the user callback. Actual callback execution and outcome are unknown. A later association requires an independent native event from the same owner.";
}

// 值直接取规范正文，标签按语言选择；复制/导出与UI字段不维护两套业务内容。
std::vector<ApiCallbackEntryDisplayField> ApiCallbackEntryDisplayFields(
    const ApiCallbackEntryHistory& history, bool chinese)
{
    const auto document = ApiCallbackEntrySourceDocument(history); // 从已解析值构造，不重读或解析原包。
    std::vector<ApiCallbackEntryDisplayField> rows; // 当前单条历史的展示行，没有跨记录缓存或队列。
    for (const auto& field : Labels)
    {
        const auto* value = document.find(field.key); // 原键和值保持一致，null仍是原JSON null。
        rows.push_back({field.key, chinese ? field.chinese : field.english,
            value ? *value : JsonValue::makeNull()});
    }
    return rows;
}

} // namespace Ksword::Evidence
