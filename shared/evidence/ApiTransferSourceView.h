#pragma once

#include "ApiHandoffReceiptView.h"
#include "ApiWriteMappingFields.h"

namespace Ksword::Evidence
{
    // 输入同包严格核验的AMW1，输出两端共享字段；缺少尾记不生成已知映射或零字节结论。
    inline std::optional<HandoffReceiptSection> BuildApiWriteMappingView(
        const std::optional<ApiWriteMappingFieldsV1>& mapping)
    {
        if (!mapping)
        {
            return std::nullopt;
        }
        const auto& observed = *mapping; // 值来自原句柄查询，不访问当前同PID或同址映像。
        HandoffReceiptSection section{L"API 写入映射观察"}; // 搜索、复制和导出复用同一份规范字段。
        const char* status = "未知"; // 映射查询结果独立于写入调用结果。
        switch (observed.status)
        {
        case ApiWriteMappingStatus::CallFailed:
            status = "原写入调用失败";
            break;
        case ApiWriteMappingStatus::LengthUnknown:
            status = "实际完成长度未知";
            break;
        case ApiWriteMappingStatus::IdentityUnknown:
            status = "目标强身份未知";
            break;
        // 范围和查询失败各自保持原状态，不将未读区间归入已完成覆盖。
        case ApiWriteMappingStatus::InvalidRange:
            status = "实际写入范围无效";
            break;
        case ApiWriteMappingStatus::QueryFailed:
            status = "映射查询失败";
            break;
        case ApiWriteMappingStatus::Prefix:
            status = "已观察至映射边界";
            break;
        // 完整表示实际完成范围被查询，不说明原请求全部成功或页面内容没有并发变化。
        case ApiWriteMappingStatus::Complete:
            status = "实际完成范围已观察";
            break;
        case ApiWriteMappingStatus::PrefixQueryFailed:
            status = "部分映射已观察，后续查询失败";
            break;
        }
        section.fields.push_back({L"映射观察状态", status, true});
        const bool hasPrefix = observed.observedBytes != 0; // 零完成量可已知，但没有任何页的映射身份。
        const bool knownLength = hasPrefix || observed.status == ApiWriteMappingStatus::Complete;
        const bool queryFailed = observed.status == ApiWriteMappingStatus::QueryFailed
            || observed.status == ApiWriteMappingStatus::PrefixQueryFailed;
        section.fields.push_back({L"已观察映射前缀字节数",
            knownLength ? std::to_string(observed.observedBytes) : "未知", !knownLength});
        const char* type = "未知"; // 映像COW后仍保留查询返回的MEM_IMAGE，不改称私有分配。
        if (hasPrefix)
        {
            type = observed.type == 0x1000000ULL ? "MEM_IMAGE"
                : observed.type == 0x20000ULL ? "MEM_PRIVATE" : "MEM_MAPPED";
        }
        section.fields.push_back({L"映射类型", type, !hasPrefix});
        section.fields.push_back({L"映射状态", hasPrefix ? std::to_string(observed.state) : "未知", !hasPrefix});
        section.fields.push_back({L"映射分配基址", hasPrefix ? std::to_string(observed.allocationBase) : "未知", !hasPrefix});
        section.fields.push_back({L"映射查询错误码", queryFailed ? std::to_string(observed.queryError) : "不适用", !queryFailed});
        section.fields.push_back({L"观察边界", "仅覆盖实际完成范围的已观察前缀；映像写入不代表内容变化或执行。", true});
        section.failed = queryFailed;
        return section;
    }

    // 输入已冻结的网络或ETW回执，输出只读字段分组；不查询现场、不补造来源状态。
    inline std::vector<HandoffReceiptSection> BuildApiTransferSourceView(
        const JsonValue& networkTraffic, const JsonValue& agentEtw)
    {
        using namespace HandoffReceiptView;
        std::vector<HandoffReceiptSection> sections; // 保存两类来源各自的可读摘要。

        // 网络字段只来自网络回执根对象；requestedBackend不替代实际发布来源。
        if (networkTraffic.asObject())
        {
            HandoffReceiptSection network{L"同采样网络摘要"};
            Field(network, networkTraffic, L"请求来源", "requestedBackend");
            Field(network, networkTraffic, L"来源已就绪", "sourceReady");
            Field(network, networkTraffic, L"采集状态", "status");
            Field(network, networkTraffic, L"来源诊断", "detail");
            Field(network, networkTraffic, L"来源错误码", "win32Error");
            Field(network, networkTraffic, L"终态原因", "reason");
            Field(network, networkTraffic, L"流量覆盖", "coverage");
            Field(network, networkTraffic, L"清退已确认", "cleanupConfirmed");
            Field(network, networkTraffic, L"已提交段号", "segmentOrdinal");
            Field(network, networkTraffic, L"已提交包数", "packets");
            Field(network, networkTraffic, L"已提交字节数", "capturedBytes");
            Field(network, networkTraffic, L"来源缺口数", "sourceGap");
            Field(network, networkTraffic, L"不支持包数", "unsupportedPackets");
            Field(network, networkTraffic, L"队列淘汰数", "queueDropped");
            // 授权范围筛选独立于原来源损失；旧回执缺字段时沿共享字段视图显示未知。
            Field(network, networkTraffic, L"范围过滤数", "scopeFiltered");
            Field(network, networkTraffic, L"范围归属未知数", "scopeUnknown");
            Field(network, networkTraffic, L"范围身份核验失败数", "scopeIdentityFailures");

            // published为空时仍保留未知字段，不从请求来源或就绪位推导实际网络身份。
            const auto* published = networkTraffic.find("published");
            if (published && published->asObject())
            {
                Field(network, *published, L"发布流", "stream");
                Field(network, *published, L"发布段号", "segmentOrdinal");
                Field(network, *published, L"网络来源 ID", "sourceId");
                Field(network, *published, L"网络时钟 ID", "clockId");
                Field(network, *published, L"最后原始序号", "lastRawSequence");
                Field(network, *published, L"归档结束偏移", "endOffset");
                Field(network, *published, L"归档 SHA-256", "sha256");
            }
            else
            {
                network.fields.push_back({L"发布流", "未知", true});
                network.fields.push_back({L"发布段号", "未知", true});
                network.fields.push_back({L"网络来源 ID", "未知", true});
                network.fields.push_back({L"网络时钟 ID", "未知", true});
                network.fields.push_back({L"最后原始序号", "未知", true});
                network.fields.push_back({L"归档结束偏移", "未知", true});
                network.fields.push_back({L"归档 SHA-256", "未知", true});
            }
            // 与network-read保持同一段损失口径；旧回执缺字段时显示未知，不以零缺口推断无丢失。
            const auto* loss = published ? published->find("loss") : nullptr; // 仅借用最后成功发布段的损失对象。
            const auto unknownLoss = JsonValue::makeNull(); // 兼容历史回执，不为缺失损失补造零或false。
            const auto& segmentLoss = loss && loss->asObject() ? *loss : unknownLoss; // 段增量不同于根级累计。
            Field(network, segmentLoss, L"本段来源损失数", "sourceLost");
            Field(network, segmentLoss, L"本段队列丢弃数", "queueDropped");
            Field(network, segmentLoss, L"来源损失无法量化", "sourceLossUnquantified");
            Field(network, segmentLoss, L"本段来源计数饱和", "sourceCounterSaturated");
            Field(network, segmentLoss, L"本段队列计数饱和", "queueCounterSaturated");
            network.failed = Failed(networkTraffic, "win32Error");
            sections.push_back(std::move(network));

            // 每个目标窗口来自同一来源回执；根退出后的追加目标也能在两端详情中查到原身份。
            const auto* targets = networkTraffic.find("targets"); // 已登记的过滤范围，不是逐包事件时强归属。
            if (targets && targets->asArray())
            {
                for (const auto& target : *targets->asArray())
                {
                    if (!target.asObject())
                    {
                        continue;
                    }
                    HandoffReceiptSection window{L"网络目标采集窗口"}; // 每个实例保留自身起止及结束原因。
                    Field(window, target, L"目标 PID", "pid");
                    Field(window, target, L"进程创建 FILETIME", "creationFileTime");
                    Field(window, target, L"采集开始 FILETIME", "startUtc");
                    Field(window, target, L"采集结束 FILETIME", "endUtc");
                    Field(window, target, L"根目标", "root");
                    Field(window, target, L"结束原因", "endReason");
                    sections.push_back(std::move(window));
                }
            }
        }

        // ETW字段只读取ETW回执及其自己的published坐标，不借用网络来源坐标。
        if (agentEtw.asObject())
        {
            HandoffReceiptSection etw{L"同采样 ETW 摘要"};
            Field(etw, agentEtw, L"已提交段号", "segmentOrdinal");
            Field(etw, agentEtw, L"已归档观察数", "archivedObservations");
            // 与网络使用同一统计含义，不把线程/寿命不足并入ETW队列或系统丢失。
            Field(etw, agentEtw, L"范围过滤数", "scopeFiltered");
            Field(etw, agentEtw, L"范围归属未知数", "scopeUnknown");
            Field(etw, agentEtw, L"范围身份核验失败数", "scopeIdentityFailures");
            Field(etw, agentEtw, L"最终段", "finalSegment");
            Field(etw, agentEtw, L"回执不完整", "incomplete");
            etw.failed = Failed(agentEtw, "incomplete");

            // 原生ETW状态位于source子对象；不从网络回执或根级缺失字段补造损失计数。
            const auto* source = agentEtw.find("source");
            if (source && source->asObject())
            {
                Field(etw, *source, L"来源状态", "state");
                Field(etw, *source, L"事件丢失数", "eventsLost");
                Field(etw, *source, L"日志缓冲丢失数", "logBuffersLost");
                Field(etw, *source, L"实时缓冲丢失数", "realTimeBuffersLost");
                Field(etw, *source, L"队列淘汰数", "queueDropped");
                Field(etw, *source, L"负载截断数", "payloadTruncated");
                Field(etw, *source, L"畸形负载数", "malformedPayload");
            }
            else
            {
                etw.fields.push_back({L"来源状态", "未知", true});
                etw.fields.push_back({L"事件丢失数", "未知", true});
                etw.fields.push_back({L"日志缓冲丢失数", "未知", true});
                etw.fields.push_back({L"实时缓冲丢失数", "未知", true});
                etw.fields.push_back({L"队列淘汰数", "未知", true});
                etw.fields.push_back({L"负载截断数", "未知", true});
                etw.fields.push_back({L"畸形负载数", "未知", true});
            }

            // ETW发布对象没有网络sourceId/clockId；保留它自有的原始段坐标。
            const auto* published = agentEtw.find("published");
            if (published && published->asObject())
            {
                Field(etw, *published, L"发布流", "stream");
                Field(etw, *published, L"发布段号", "segmentOrdinal");
                Field(etw, *published, L"首个原始序号", "firstRawSequence");
                Field(etw, *published, L"最后原始序号", "lastRawSequence");
                Field(etw, *published, L"归档结束偏移", "endOffset");
                Field(etw, *published, L"归档 SHA-256", "sha256");
                Field(etw, *published, L"发布对象最终段", "finalSegment");
            }
            else
            {
                etw.fields.push_back({L"发布流", "未知", true});
                etw.fields.push_back({L"发布段号", "未知", true});
                etw.fields.push_back({L"首个原始序号", "未知", true});
                etw.fields.push_back({L"最后原始序号", "未知", true});
                etw.fields.push_back({L"归档结束偏移", "未知", true});
                etw.fields.push_back({L"归档 SHA-256", "未知", true});
                etw.fields.push_back({L"发布对象最终段", "未知", true});
            }
            sections.push_back(std::move(etw));
        }

        return sections;
    }
}
