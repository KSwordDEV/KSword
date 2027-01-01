#pragma once

#include "../../../shared/evidence/EvidenceJson.h"

#include <cstdint>
#include <string_view>
#include <vector>

// 报告专用的分类规则。输入为归档已核验的身份和小写操作键，不访问当前进程或文件系统。
namespace ks::behavior_analysis::report::policy
{
    // 输入采集终段的原始对象。仅记录实际出现的限制，旧档缺少状态时不声称采集完整。
    inline std::vector<const char*> CaptureLimitations(const Ksword::Evidence::JsonValue& receipt)
    {
        using Value = Ksword::Evidence::JsonValue;
        std::vector<const char*> limits; // 稳定键用于 JSON 输出和 HTML 查表。
        const auto* status = receipt.find("captureStatus"); // API 采集回执与归档核验状态彼此独立。
        if (!status || !status->asObject()) return {"unknown"};
        const auto flag = [](const Value& object, std::string_view name, bool expected = true) {
            const auto* field = object.find(name); // 未记录的布尔值不等同于 false。
            bool value = false;
            return field && field->tryGetBool(value) && value == expected;
        };
        const auto positive = [](const Value& object, std::string_view name) {
            const auto* field = object.find(name); // 计数同时支持整数和十进制字符串。
            std::uint64_t count = 0;
            return field && field->tryGetU64(count) && count != 0;
        };

        // 正常手动结束也保留提前停止标记；覆盖未知、错误和丢失分别汇总。
        std::string coverage; // 采集端声明的覆盖状态。
        if (const auto* value = receipt.find("sourceCoverage");
            value && value->tryGetString(coverage) && coverage == "unknown") limits.push_back("unknown");
        if (flag(*status, "cancelled") || flag(*status, "completedInterval", false)) limits.push_back("stopped");
        if (flag(*status, "handoffIncomplete")) limits.push_back("handoff");
        bool errors = positive(*status, "captureErrorCount") || positive(*status, "invalidPackets");
        bool drops = positive(*status, "bufferDropped"); // 采集端和进程端各有独立丢弃计数。
        bool partial = false; // 一个进程的挂钩不完整即保留提醒。
        const auto* processes = status->find("processes"); // 所有目标进程的独立状态。
        if (const auto* rows = processes ? processes->asArray() : nullptr)
        {
            for (const auto& process : *rows)
            {
                partial |= flag(process, "partialHooks") || flag(process, "coverageComplete", false) ||
                    flag(process, "coverageStale") || flag(process, "installFailed");
                drops |= positive(process, "agentReportedDrops");
                errors |= positive(process, "pipeError");
            }
        }
        if (partial) limits.push_back("partial-hooks");
        if (errors) limits.push_back("errors");
        if (drops) limits.push_back("drops");
        return limits;
    }

    enum class RelationScope { Unknown, Local, Cross };

    // 只比较进程实例。线程节点不是独立进程，同一 PID 的冲突代次不构成可信跨进程关系。
    constexpr RelationScope Scope(std::uint64_t actor, std::uint64_t actorBorn,
        std::uint64_t target, std::uint64_t targetBorn)
    {
        if (!actor || actor >= UINT32_MAX || !target || target >= UINT32_MAX || !actorBorn || !targetBorn)
        {
            return RelationScope::Unknown;
        }
        if (actor != target)
        {
            return RelationScope::Cross;
        }
        return actorBorn == targetBorn ? RelationScope::Local : RelationScope::Unknown;
    }

    // API 使用完整分类键。ETW 的前缀是规范事件类型，斜杠后才是提供程序事件名。
    constexpr const char* Operation(std::string_view key)
    {
        const auto slash = key.find('/'); // 未带事件名的 API 分类保留原键。
        const auto type = key.substr(0, slash); // 规范类型。
        const auto name = slash == key.npos ? std::string_view{} : key.substr(slash + 1); // 原事件名。
        if (type == "process.start" || type == "thread.start" || type == "process-start" ||
            type == "callback-process-create") return "start";
        if (type == "process.exit" || type == "thread.exit") return "exit";
        if (type == "image.load" || type == "module-load") return "load";
        if (type == "image.unload") return "unload";
        if (type == "thread-create" || type == "callback-thread-notify") return "create";
        if (type == "thread-suspend" || type == "thread-resume") return "suspend-resume";
        if (type == "context-restore-request") return "restore";
        if (type == "thread-context" || type == "context-read") return "context";
        if (type == "apc-queue") return "apc";
        if (type == "window-hook" || type == "window-hook-remove") return "hook";

        // 释放、解除映射和网络请求均可能含 request，名称有重叠时禁止用子串分类。
        if (type == "memory-allocation") return "allocate";
        if (type == "memory-free-request") return "free";
        if (type == "memory-protection") return "protect";
        if (type == "section-map") return "map";
        if (type == "memory-unmap-request") return "unmap";
        if (type == "memory-read" || type == "file-read") return "read";
        if (type == "memory-write" || type == "file-write" || type == "registry-write") return "write";
        if (type == "file-copy") return "copy";
        if (type == "file-open") return "open";
        if (type == "process-enumeration" || type == "process-query" || type == "module-query" ||
            type == "registry-query" || type == "system-query") return "query";

        // 将创建请求对象、发送请求和独立流记录分开计数，避免把准备次数当成实际发送次数。
        if (type == "network-name-query") return "dns";
        if (type == "network-session") return "session";
        if (type == "network-request")
        {
            if (name == "winhttpopenrequest" || name == "httpopenrequesta" || name == "httpopenrequestw") return "prepare";
            if (name == "winhttpsendrequest" || name == "httpsendrequesta" || name == "httpsendrequestw") return "send";
            return "request";
        }
        if (type == "tcp-outbound" || type == "tcp-inbound" || type == "udp-outbound" ||
            type == "udp-inbound") return "flow";
        if (type == "service-control")
        {
            if (name == "openservicea" || name == "openservicew") return "open";
            if (name == "createservicea" || name == "createservicew") return "create";
            if (name == "deleteservice") return "delete";
            if (name == "startservicea" || name == "startservicew") return "start";
            return "control";
        }

        // 只在对应的 ETW 类别中解释这些事件；普通 Create 也会打开现有对象。
        if (type == "file.etw" || type == "registry.etw")
        {
            if (name == "create" || name == "createkey") return "open-or-create";
            if (name == "createnewfile") return "create";
            if (name == "open" || name == "openkey") return "open";
            if (name == "read") return "read";
            if (name == "write" || name == "setvaluekey" || name == "setvalue") return "write";
            if (name == "delete" || name == "deletekey" || name == "deletevaluekey" || name == "deletevalue") return "delete";
            if (name == "rename" || name == "renamekey" || name == "renamepath") return "rename";
            if (name.starts_with("query") || name.starts_with("enumerate")) return "query";
        }
        if (type == "network.etw")
        {
            if (name.starts_with("dns")) return "dns";
            if (name == "connect" || name == "reconnect" || name == "accept") return "connect";
        }
        return "other";
    }

    // 仅标记与记录 PID 精确对应的监控配置、停止标志路径。标记只用于分组，原始事件仍保留。
    constexpr bool MonitorFile(std::u16string_view path, std::uint32_t pid)
    {
        constexpr std::u16string_view folder = u"\\temp\\kswordapimon\\"; // 已规范成小写和反斜杠的路径。
        const auto pos = path.rfind(folder); // 限制文件必须是该目录的直接子项。
        if (pos == path.npos || !pid || pid == UINT32_MAX) return false;
        auto leaf = path.substr(pos + folder.size()); // 只接受精确文件名，不按前缀猜测。
        if (leaf.starts_with(u"config_") && leaf.ends_with(u".ini")) leaf = leaf.substr(7, leaf.size() - 11);
        else if (leaf.starts_with(u"stop_") && leaf.ends_with(u".flag")) leaf = leaf.substr(5, leaf.size() - 10);
        else return false;

        // 只接受十进制 PID，限制长度后在 64 位累积，拒绝相同前缀、后缀与前导零。
        if (leaf.empty() || leaf.size() > 10 || leaf.front() == u'0') return false;
        std::uint64_t number = 0; // 文件名内的 PID。
        for (const auto ch : leaf)
        {
            if (ch < u'0' || ch > u'9') return false;
            number = number * 10 + (ch - u'0');
        }
        return number == pid;
    }
}
