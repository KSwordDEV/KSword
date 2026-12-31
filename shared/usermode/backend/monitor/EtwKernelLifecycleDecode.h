#pragma once

#include "EtwKernelEventFacts.h"

#include <string>
#include <vector>

namespace ks::r3::monitor {

// WBEM SID封装：空值为四个零字节；非空为来源位宽TOKEN_USER及自包含SID。
// tokenUserBytes保留指针、attributes和对齐填充；指针只是原数值，永不解引用。
struct EtwKernelWbemSid {
    bool nullSid = true;
    std::vector<std::uint8_t> tokenUserBytes, sidBytes;
    std::optional<std::uint64_t> reportedSidPointer;
    std::optional<std::uint32_t> attributes;
    std::uint8_t revision = 0;
    std::uint64_t identifierAuthority = 0; // SID六字节authority为大端，与SubAuthority小端不同。
    std::vector<std::uint32_t> subAuthorities;
};

struct EtwKernelProcessLifecyclePayload {
    EtwKernelProcessLifecycleFact core; // process v4精确公共前缀；创建FILETIME始终nullopt。
    EtwKernelWbemSid userSid;
    std::vector<std::uint8_t> imageFileNameBytes; // MOF ANSI字节，不能按宿主ACP或UTF-8猜编码。
    std::u16string commandLine, packageFullName, applicationId; // 原UTF-16码元，不含终止符。
};

// v3 MOF第五码宽槽是Affinity。冻结的旧ThreadLifecycleFact.startAddress无法表达它，
// 因此使用精确自有类型，整合者不得把affinity写到startAddress或任何执行地址字段。
struct EtwKernelThreadLifecyclePayload {
    EtwKernelLifecyclePhase phase = EtwKernelLifecyclePhase::Start;
    std::uint32_t processId = 0, threadId = 0;
    std::uint64_t stackBase = 0, stackLimit = 0, userStackBase = 0, userStackLimit = 0;
    std::uint64_t affinity = 0, win32StartAddress = 0, tebBase = 0;
    std::uint32_t subProcessTag = 0;
    std::uint8_t basePriority = 0, pagePriority = 0, ioPriority = 0, threadFlags = 0;
    // v3 MOF固定布局可无名称；微软ThreadTraceData还支持v3的单个终止UTF-16名称尾。
    // nullopt表示未携带，空字符串表示携带空名称，两者不混同。未知尾扩字段拒绝。
    std::optional<std::u16string> threadName;
};

using EtwKernelLifecyclePayload = std::variant<std::monostate,
    EtwKernelProcessLifecyclePayload, EtwKernelThreadLifecyclePayload>;

struct EtwKernelLifecycleDecodeResult {
    PassiveEtwRecord raw; // 包含原CPU/QPC/epoch/sequence/drop；解码不判断来源连续性或actor。
    bool headerMetadataComplete = false;
    EtwKernelEventKind kind = EtwKernelEventKind::Unrelated;
    EtwKernelFactsStatus status = EtwKernelFactsStatus::Unknown;
    EtwKernelUnknownReason unknownReason = EtwKernelUnknownReason::UnrelatedEvent;
    std::optional<std::uint8_t> pointerBytes;
    std::size_t decodedPayloadBytes = 0; // 只有完整Decoded才非零；失败payload必为monostate。
    std::string diagnosticField;
    std::size_t diagnosticOffset = 0; // 首个无法解释的字段/尾边界，相对原payload。
    EtwKernelLifecyclePayload payload;
};

// 仅process v4与thread v3、opcode1..4。按原32/64位标志、精确长度解码；不调用现facts decoder，
// 未来facts分支可调用本入口而不递归。DCStart/DCEnd保留快照phase，不推导Create/Exit。
[[nodiscard]] EtwKernelLifecycleDecodeResult DecodeEtwKernelLifecyclePayload(const PassiveEtwRecord& record);
[[nodiscard]] EtwKernelLifecycleDecodeResult DecodeEtwKernelLifecyclePayload(const EtwRecordReplay& replay);
// kind=etw-kernel-lifecycle-payload-v1。u64为十进制字符串；原raw复用facts投影。
// UTF-16保码元hex，只有合法代理对才提供UTF-8 text；ANSI只为ASCII提供text，其余仍完整保bytes。
[[nodiscard]] Ksword::Evidence::JsonValue EtwKernelLifecyclePayloadDocument(const EtwKernelLifecycleDecodeResult& result);
// 供已有facts详情复用完整字段；不重复原raw外壳或触发facts解码。
[[nodiscard]] Ksword::Evidence::JsonValue EtwKernelLifecycleFieldsDocument(const EtwKernelLifecycleDecodeResult& result);

} // namespace ks::r3::monitor
