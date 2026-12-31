#pragma once

#include "ApiMemoryLifecycleFields.h"
#include "EvidenceJson.h"

#include <string>
#include <utility>

namespace Ksword::Evidence {

// 把已经严格解码的生命周期字段和原会话投影为JSON；未知输出保持null。
// CLI详情、正式分页和图谱共用此实现，不从摘要补造范围、代次或执行关系。
inline JsonValue ApiMemoryLifecycleDocument(const ApiMemoryLifecycleFieldsV1& f, std::uint64_t session)
{
    using V = JsonValue;
    const auto number = [](std::uint64_t value) { // 十进制字符串保留原64位数值。
        return V::makeString(std::to_string(value));
    };
    const auto optional = [&](std::uint64_t flag, std::uint64_t value) { // 仅有效位成立才发布数值。
        return f.flags & flag ? number(value) : V::makeNull();
    };
    const auto type = ApiMemoryLifecycleEventType(f); // 共享解码器确定的事件类型。
    const bool win32Allocate = f.operation == ApiMemoryOperation::AllocateWin32; // AAIM4原返回指针。
    const bool win32Free = f.operation == ApiMemoryOperation::FreeWin32; // AAIM4原BOOL释放请求。
    const bool allocation = f.operation == ApiMemoryOperation::Allocate || win32Allocate;
    const bool freeing = f.operation == ApiMemoryOperation::Free || win32Free;
    const auto operation = allocation ? "allocate" :
        (f.operation == ApiMemoryOperation::Protect || f.operation == ApiMemoryOperation::ProtectWin32) ? "protect" :
        freeing ? "free-request" : "unmap-request"; // 保留现有kind名称，不扩展实际范围含义。
    const auto freed = ApiMemoryFreeReturnedRange(f); // 只接受原协议允许的成功实际输出。
    const auto freeRange = [&](std::uint64_t freeType) { // 指定释放类型的已知实际区间，否则null。
        return freed && f.freeType == freeType ? V::makeObject({{"base", number(freed->base)},
            {"bytes", number(freed->bytes)}}) : V::makeNull();
    };
    auto result = V::makeObject({{"schema", V::makeString(f.encodingVersion == 4 ? "api-memory-lifecycle-v4" :
            f.encodingVersion == 3 ? "api-memory-lifecycle-v3" :
            f.encodingVersion == 2 ? "api-memory-lifecycle-v2" : "api-memory-lifecycle-v1")},
        {"kind", V::makeString(operation)}, {"eventType", V::makeString(std::string(type))},
        {"flags", number(f.flags)}, {"pointerBits", V::makeUInt(f.pointerBits)},
        // 来源会话与强进程实例各自保留，不因文档投影提升身份认证或图角色。
        {"sourceSessionIdentity", number(session)},
        {"actorCreationFileTime", optional(ApiMemoryActorIdentity, f.actorCreationFileTime)},
        {"targetPid", optional(ApiMemoryTargetIdentity, f.targetPid)},
        {"targetCreationFileTime", optional(ApiMemoryTargetIdentity, f.targetCreationFileTime)},
        {"targetStable", f.flags & ApiMemoryTargetIdentity ? V::makeBool((f.flags & ApiMemoryTargetStable) != 0) : V::makeNull()},
        // 请求、原成功输出和操作专属参数分列，保留有效零值，不以请求替代输出。
        {"requestedBase", optional(ApiMemoryRequestedBase, f.requestedBase)},
        {"requestedBytes", optional(ApiMemoryRequestedBytes, f.requestedBytes)},
        {"outputBase", optional(ApiMemoryOutputBase, f.outputBase)},
        {"outputBytes", optional(ApiMemoryOutputBytes, f.outputBytes)},
        {"allocationType", allocation ? number(f.allocationType) : V::makeNull()},
        {"newProtection", allocation || f.operation == ApiMemoryOperation::Protect ||
            f.operation == ApiMemoryOperation::ProtectWin32 ? number(f.newProtection) : V::makeNull()},
        {"freeType", freeing ? number(f.freeType) : V::makeNull()},
        // 旧保护与原调用结果均依独立有效性发布，不能从错误码的符号猜BOOL成功。
        {"oldProtectionValid", V::makeBool((f.flags & ApiMemoryOldProtection) != 0)},
        {"oldProtection", optional(ApiMemoryOldProtection, f.oldProtection)},
        {"status", f.returnValid ? V::makeInt(f.status) : V::makeNull()},
        {"returnValid", V::makeBool(f.returnValid)}, {"inputProcessHandle", number(f.inputProcessHandle)},
        {"enterQpc", f.enterQpc ? number(f.enterQpc) : V::makeNull()},
        {"returnQpc", f.returnQpc ? number(f.returnQpc) : V::makeNull()},
        {"actualReleasedRange", freeRange(MEM_RELEASE)}, {"allocationGeneration", V::makeNull()},
        {"execution", V::makeNull()}, {"causality", V::makeNull()}});
    if (f.encodingVersion == 2 || f.encodingVersion == 3 || f.encodingVersion == 4) {
        auto fields = *result.asObject(); // 保留既有版本的字段顺序和条件字段。
        fields.emplace_back("actualDecommittedRange", freeRange(MEM_DECOMMIT));
        if (f.encodingVersion == 4) {
            fields.emplace_back("succeeded", V::makeBool(ApiMemoryLifecycleSucceeded(f)));
        }
        if (f.operation == ApiMemoryOperation::UnmapEx) {
            fields.emplace_back("unmapFlags", number(f.unmapFlags));
            fields.emplace_back("ordinaryUnmapSemantics", V::makeBool(HasOrdinaryApiMemoryUnmapSemantics(f)));
        }
        result = V::makeObject(std::move(fields));
    }
    return result;
}

// 完整原包入口：先严格解码AAIM1/2/3/4；无声明旧摘要或坏声明均不补结构。
inline JsonValue ApiMemoryLifecycleDocument(const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    const auto fields = ReadApiMemoryLifecycleFields(packet); // 与Commit、CLI详情共用原包校验。
    return fields ? ApiMemoryLifecycleDocument(*fields, packet.sessionIdentity) : JsonValue::makeNull();
}

} // namespace Ksword::Evidence
