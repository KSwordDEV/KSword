#pragma once

#include "NativeImageEntryByteComparison.h"
#include "../Project/ProjectStorage.h"
#include <algorithm>

namespace Ksword::BehaviorAnalysis::Detection {

// 输入新扩展的JSON原生无符号字段，输出无损数值；字符串不能冒充revision/Win32枚举。
inline bool NativeEntryUnsigned(const Evidence::JsonValue& document, std::string_view key, std::uint64_t& output)
{
    const auto* field = document.find(key); // 保留原始JSON类型，避免GetNumber只接收十进制字符串。
    return field && field->type() == Evidence::JsonType::UInt && field->tryGetU64(output);
}

// Inline共享格式入口复用已有RPM格式；各现有reader无需另一个链接/扫描模块。
inline Evidence::JsonValue NativeExecutionEntryReadDocument(
    const ks::cli::behavior_analysis::control::NativeExecutionEntryRead& read)
{
    using namespace ProjectStorage;
    return Object({{"revision", Evidence::JsonValue::makeUInt(1)}, {"status", Text("observed")},
        {"memory", NativeImageEntryReadDocument(read.memory)}, {"groupId", Text(read.groupId)},
        {"stopId", Text(read.stopId)}, {"stateRevision", Number(read.stateRevision)},
        {"bindingRequestId", Text(read.bindingRequestId)},
        {"reusedImageRead", Evidence::JsonValue::makeBool(read.reusedImageRead)},
        {"regionBase", Number(read.regionBase)}, {"regionBytes", Number(read.regionBytes)},
        {"allocationBase", Number(read.allocationBase)}, {"memoryState", Evidence::JsonValue::makeUInt(read.memoryState)},
        {"memoryType", Evidence::JsonValue::makeUInt(read.memoryType)},
        {"protection", Evidence::JsonValue::makeUInt(read.protection)},
        {"queryError", Evidence::JsonValue::makeUInt(read.queryError)}});
}

// 输入原owner即时分配错误，输出显式失败回执；不补造读取字节或伪装为旧档缺失。
inline Evidence::JsonValue NativeExecutionEntryReadFailureDocument(std::uint32_t error)
{
    return ProjectStorage::Object({{"revision", Evidence::JsonValue::makeUInt(1)},
        {"status", ProjectStorage::Text("resource-failure")}, {"nativeError", Evidence::JsonValue::makeUInt(error)}});
}

// 输入一份严格扩展正文；全部格式/窗口成功后才替换output，失败不发布部分字段。
inline bool ReadNativeExecutionEntryReadDocument(const Evidence::JsonValue& document,
    ks::cli::behavior_analysis::control::NativeExecutionEntryRead& output)
{
    using namespace ProjectStorage;
    using namespace ks::cli::behavior_analysis::control;
    NativeExecutionEntryRead read; // 仅暂存当前输入的格式值，不保留前次调用状态。
    std::uint64_t revision = 0, state = 0, type = 0, protection = 0, error = 0; // 原生整数先宽读再核边界。
    const auto* memory = document.find("memory"); // 原RPM正文复用既有strict。
    const auto* reused = document.find("reusedImageRead"); // 表示是否借用本事件已有映像读取。
    if (!Fields(document, {"revision", "status", "memory", "groupId", "stopId", "stateRevision", "bindingRequestId",
        "reusedImageRead", "regionBase", "regionBytes", "allocationBase", "memoryState", "memoryType", "protection", "queryError"}) ||
        !NativeEntryUnsigned(document, "revision", revision) || revision != 1 || !IsString(document, "status", "observed") ||
        !memory || !ReadNativeImageEntryReadDocument(*memory, read.memory) ||
        !GetString(document, "groupId", read.groupId) || read.groupId.empty() ||
        !GetString(document, "stopId", read.stopId) || read.stopId.empty() ||
        !GetString(document, "bindingRequestId", read.bindingRequestId) || read.bindingRequestId.empty() ||
        !GetNumber(document, "stateRevision", read.stateRevision) || !read.stateRevision ||
        !reused || !reused->tryGetBool(read.reusedImageRead) ||
        !GetNumber(document, "regionBase", read.regionBase) || !GetNumber(document, "regionBytes", read.regionBytes) ||
        !GetNumber(document, "allocationBase", read.allocationBase) || !NativeEntryUnsigned(document, "memoryState", state) ||
        !NativeEntryUnsigned(document, "memoryType", type) || !NativeEntryUnsigned(document, "protection", protection) ||
        !NativeEntryUnsigned(document, "queryError", error) || state > MAXDWORD || type > MAXDWORD || protection > MAXDWORD || error > MAXDWORD)
        return false;
    // 查询失败不准附带成功属性；复用映像读取也不冒充做过一次新区域查询。
    read.memoryState = static_cast<std::uint32_t>(state);
    read.memoryType = static_cast<std::uint32_t>(type);
    read.protection = static_cast<std::uint32_t>(protection);
    read.queryError = static_cast<std::uint32_t>(error);
    if (read.reusedImageRead || read.queryError) {
        if (read.regionBase || read.regionBytes || read.allocationBase || state || type || protection ||
            (read.reusedImageRead ? read.queryError != 0 : read.memory.attempted || read.memory.initialImageWindow.has_value() ||
                read.memory.requestedBytes != 15)) return false;
    } else {
        const auto& memoryRead = read.memory; // 成功查询分支只准读取该区域剩余的单指令窗口。
        if (memoryRead.initialImageWindow || !memoryRead.attempted || !read.regionBytes ||
            read.regionBytes > UINT64_MAX - read.regionBase || memoryRead.address < read.regionBase ||
            memoryRead.address - read.regionBase >= read.regionBytes || memoryRead.requestedBytes !=
                (std::min)(std::uint64_t{15}, read.regionBytes - (memoryRead.address - read.regionBase)) ||
            (state != MEM_COMMIT && state != MEM_RESERVE && state != MEM_FREE) ||
            (type && type != MEM_PRIVATE && type != MEM_MAPPED && type != MEM_IMAGE)) return false;
    }
    output = std::move(read);
    return true;
}

// 输入完整原生文档，输出扩展是否精确属于同owner/强身份/event/停止修订；不查询现场。
inline bool ValidateNativeExecutionEntryReadExtension(const Evidence::JsonValue& execution)
{
    using namespace ProjectStorage;
    const auto* field = execution.find("executionEntryRead");
    if (!field) return true; // 旧档缺字段保持未知，不补当前内存或其它停止组读取。
    if (!IsString(execution, "kind", "native-execution-v5") ||
        !IsString(execution, "observation", "execution-enter-attempt")) return false;
    if (IsString(*field, "status", "resource-failure")) {
        std::uint64_t revision = 0, error = 0; // 失败回执只准报告实际支持的资源错误。
        return Fields(*field, {"revision", "status", "nativeError"}) &&
            NativeEntryUnsigned(*field, "revision", revision) && revision == 1 && NativeEntryUnsigned(*field, "nativeError", error) &&
            error == ERROR_NOT_ENOUGH_MEMORY;
    }
    ks::cli::behavior_analysis::control::NativeExecutionEntryRead read; // 下列所有绑定均取自本回执。
    if (!ReadNativeExecutionEntryReadDocument(*field, read)) return false;
    const auto* target = execution.find("target"); // 原强进程。
    const auto* thread = execution.find("thread"); // 实际执行线程。
    const auto* event = execution.find("event"); // 原生事件。
    const auto* binding = execution.find("binding"); // 本次绑定请求。
    const auto& memory = read.memory; // 原RPM来源与返回值。
    std::uint64_t number = 0; // 仅供同一次字段比较，不构造缺失默认值。
    const auto sameNumber = [&](const Evidence::JsonValue& value, std::string_view key, std::uint64_t expected) {
        return GetNumber(value, key, number) && number == expected;
    };
    const auto sameUnsigned = [&](const Evidence::JsonValue& value, std::string_view key, std::uint64_t expected) {
        return NativeEntryUnsigned(value, key, number) && number == expected;
    };
    if (!target || !thread || !event || !binding ||
        !IsString(execution, "sampleId", memory.owner.sampleId) ||
        !IsString(execution, "sessionId", memory.owner.sessionId) || !IsString(execution, "epoch", memory.owner.epoch) ||
        !IsString(execution, "groupId", read.groupId) || !IsString(execution, "stopId", read.stopId) ||
        !sameNumber(execution, "stateRevision", read.stateRevision) ||
        !sameNumber(execution, "instructionAddress", memory.address) ||
        !IsString(*binding, "requestId", read.bindingRequestId) ||
        !sameUnsigned(*target, "pid", memory.pid) || !sameNumber(*target, "creationFileTime", memory.processCreationTime) ||
        !IsString(*target, "processInstanceId", memory.thread.identity.processInstanceId) ||
        !IsString(*thread, "processInstanceId", memory.thread.identity.processInstanceId) ||
        !IsString(*thread, "threadId", memory.thread.identity.threadId) || !sameUnsigned(*thread, "tid", memory.thread.tid) ||
        !sameNumber(*thread, "creationFileTime", memory.thread.creationTime) ||
        !IsString(*event, "backendInstanceId", memory.event.backendInstanceId) || !sameNumber(*event, "serial", memory.event.serial))
        return false;
    if (read.reusedImageRead) {
        const auto* imageRead = execution.find("imageEntryRead"); // 复用的两份规范正文必须逐字一致。
        if (!imageRead || !ValidateNativeImageEntryReadExtension(execution) ||
            Evidence::WriteJson(*imageRead) != Evidence::WriteJson(*field->find("memory"))) return false;
    } else if (execution.find("imageEntryRead")) {
        return false; // 同事件已有映像读取时只复用，不接受第二份读取伪装为同一回执。
    }
    return true;
}

// 仅装饰已通过共享匹配器的现有候选。入口事实、完成事实和内容版本资格始终分开。
inline Evidence::JsonValue NativeDestinationEntryWitness(const Evidence::JsonValue& execution,
    std::optional<std::pair<std::uint64_t, std::uint64_t>> writtenRange = {})
{
    using namespace ProjectStorage;
    using V = Evidence::JsonValue;
    const bool entered = IsString(execution, "observation", "execution-enter-attempt"); // 本条为入口事件。
    const bool completed = IsString(execution, "observation", "instruction-completed"); // 本条为完成事件。
    const auto* field = execution.find("executionEntryRead"); // 旧档没有本字段，不借相邻记录。
    const char* readState = "missing"; // 缺失、失败和成功必须分别呈现。
    ks::cli::behavior_analysis::control::NativeExecutionEntryRead read; // 仅恢复当前完整回执。
    std::uint64_t overlapAddress = 0, overlapBytes = 0; // 与API实际完成范围的交集，不表示字节比较。
    if (field && ValidateNativeExecutionEntryReadExtension(execution)) {
        if (IsString(*field, "status", "resource-failure")) readState = "resource-failure";
        else if (ReadNativeExecutionEntryReadDocument(*field, read)) {
            readState = read.queryError ? "query-failed" : !read.memory.succeeded ? "read-failed" :
                read.memory.transferredBytes == read.memory.requestedBytes ? "complete" : "partial";
            if (writtenRange && writtenRange->first && writtenRange->second &&
                writtenRange->second <= UINT64_MAX - writtenRange->first) {
                const auto begin = (std::max)(writtenRange->first, read.memory.address); // 两个半开范围的起点。
                const auto end = (std::min)(writtenRange->first + writtenRange->second, // 仅实际返回前缀参与覆盖。
                    read.memory.address + read.memory.transferredBytes);
                if (end > begin) {
                    overlapAddress = begin;
                    overlapBytes = end - begin;
                }
            }
        }
    } else if (field) readState = "invalid";
    return Object({{"revision", V::makeUInt(1)}, {"entryReached", V::makeBool(entered)},
        {"instructionCompleted", V::makeBool(completed)}, {"readState", Text(readState)},
        {"read", field ? *field : V{}}, {"overlapAddress", overlapBytes ? Number(overlapAddress) : V{}},
        {"overlapBytes", Number(overlapBytes)},
        {"writtenAddress", writtenRange ? Number(writtenRange->first) : V{}},
        {"writtenBytes", writtenRange ? Number(writtenRange->second) : V{}},
        {"byteComparison", Text(writtenRange ? "api-write-content-unavailable" : "write-source-unavailable")},
        {"sameContentVersionVerified", V::makeBool(false)}, {"mappingContinuityVerified", V::makeBool(false)},
        {"bytesAtCpuFetchVerified", V::makeBool(false)}, {"sourceAuthenticated", V::makeBool(false)}});
}

} // namespace Ksword::BehaviorAnalysis::Detection
