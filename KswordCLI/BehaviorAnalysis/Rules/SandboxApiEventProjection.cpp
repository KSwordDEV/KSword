#include "SandboxEventProjection.h"

// ============================================================
// SandboxApiEventProjection.cpp
// 作用：规则事件投影里不依赖 ETW 与网络归档的部分：
// - SandboxEventProjection::View：把拥有型投影转成一次求值期间有效的借用视图；
// - ProjectSandboxApiEvent：把一次 API 调用的已采字段换成 api.call 事件。
// 单独成文件是为了让离线测试只链接规则引擎本身，不带上项目存储与 ETW 解码。
// ============================================================

namespace Ksword::BehaviorAnalysis::Rules {
namespace {

// 取原同包字段，保持原quality；数值只做无损十进制显示，不换成成功或执行结论。
SandboxEventProjection::Text FromField(const FieldSample& field)
{
    SandboxEventProjection::Text result{{}, field.quality}; // 类型及完整性已由生产投影定义。
    if (const auto* textValue = std::get_if<std::string_view>(&field.value))
    {
        result.value = *textValue;
    }
    else if (const auto* integerValue = std::get_if<std::uint64_t>(&field.value))
    {
        result.value = std::to_string(*integerValue);
    }
    else if (const auto* booleanValue = std::get_if<bool>(&field.value))
    {
        result.value = *booleanValue ? "true" : "false";
    }
    else if (field.quality == Quality::Known)
    {
        result.quality = Quality::NotCollected; // 集合/地址快照不串成可伪匹配字符串。
    }
    // 无标量载荷时仍保留显式Null、拒绝访问及读取失败，不能一律降为“未采”。
    return result;
}

}

// 所有顶部文本和Data值由本对象拥有，索引只在求值期间借用。
SandboxRuleEvent SandboxEventProjection::View() const
{
    fields_.clear();
    fields_.reserve(data.size());
    for (const auto& [name, value] : data)
    {
        fields_.push_back({name, value.value, value.quality}); // 索引与拥有型map的稳定元素对应。
    }
    SandboxRuleEvent event; // 不将进程名集合缺失伪装成完整空集合。
    event.eventType = eventType.value;
    event.eventTypeQuality = eventType.quality;
    event.path = path.value;
    event.pathQuality = path.quality;
    event.commandLine = commandLine.value;
    event.commandLineQuality = commandLine.quality;
    event.processName = processName.value;
    event.processNameQuality = processName.quality;
    event.processNamesComplete = processNamesComplete; // 只有语义事件能确认进程名集合完整。
    event.source = source.value;
    event.sourceQuality = source.quality;
    event.eligible = eligible;
    event.eligibleQuality = eligibleQuality;
    event.fields = fields_;
    event.sourceEvidence = sourceEvidence.isNull() ? nullptr : &sourceEvidence;
    event.imageLoaded = imageLoaded.value;
    event.imageLoadedQuality = imageLoaded.quality;
    event.fileCreated = fileCreated;
    event.fileCreationDescriptorMissing = fileCreationDescriptorMissing;
    event.targetFilename = targetFilename.value;
    event.targetFilenameQuality = targetFilename.quality;
    event.registrySet = registrySet;
    event.targetObject = targetObject.value;
    event.targetObjectQuality = targetObject.quality;
    event.registryDetails = registryDetails.value;
    event.registryDetailsQuality = registryDetails.quality;
    return event;
}

// API字段别名在来源层一次定义，所有原规则使用同一组键，禁止按单条ruleId特例转译。
SandboxEventProjection ProjectSandboxApiEvent(std::span<const FieldSample> fields)
{
    SandboxEventProjection result; // 当前行独立拥有规范文本，不引用下一行字段缓冲。
    result.eventType = {"api.call", Quality::Known};
    result.source = {"ksword-api-call-v1", Quality::Known};
    for (const auto& field : fields)
    {
        result.data.emplace(std::string(field.id), FromField(field)); // 真实canonical字段同时可被原data条件引用。
        if (field.id == "sandbox.eligible" && field.quality == Quality::Known)
        {
            if (const auto* value = std::get_if<bool>(&field.value))
            {
                result.eligible = *value;
                result.eligibleQuality = Quality::Known;
            }
        }
    }
    const auto alias = [&](std::string_view from, std::string_view to)
    {
        const auto found = result.data.find(from); // 只映射已经存在的同包值。
        if (found != result.data.end()) result.data.emplace(std::string(to), found->second);
    };
    for (const auto& [from, to] : {std::pair{"sandbox.api", "api"},
        {"sandbox.operation", "operation"}, {"sandbox.operationName", "operationName"},
        {"sandbox.details", "details"}, {"actor.pid", "processId"},
        {"sandbox.tid", "threadId"}, {"module.name", "moduleName"},
        {"registry.path", "keyPath"}, {"registry.valueName", "valueName"},
        {"file.path", "fileName"}, {"file.path", "filePath"},
        {"file.sourcePath", "sourcePath"}, {"service.name", "serviceName"},
        {"process.commandLine", "commandLine"},
        {"network.host", "host"}, {"network.port", "port"}})
    {
        alias(from, to); // 此表按来源字段定义，不依赖当前规则库内容。
    }
    const auto top = [&](std::initializer_list<std::string_view> names, SandboxEventProjection::Text& text)
    {
        for (const auto name : names)
        {
            if (const auto found = result.data.find(name); found != result.data.end())
            {
                text = found->second;
                return;
            }
        }
    };
    top({"file.path", "registry.path"}, result.path); // 只发布调用对象路径；导出模块名不冒充被操作路径。
    top({"process.commandLine"}, result.commandLine); // 创建请求命令行，不冒充调用方进程的命令行。
    return result;
}

}
