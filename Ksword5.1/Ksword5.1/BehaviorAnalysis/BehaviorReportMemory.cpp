#include "../Framework.h"
#include "BehaviorReportMemory.h"

#include <algorithm>
#include <utility>

// ============================================================
// BehaviorReportMemory.cpp
// 作用：内存加载链的报告侧实现。字段来源只有原包里已核验的协议字段：
//   AAIM（NtAllocate/NtProtect/NtFree/NtUnmap 与 VirtualAlloc/VirtualProtect/VirtualFree）、
//   AASM（NtMapViewOfSection）、AAIP（带线程入口的建线程）、AACR（NtContinue 恢复上下文）。
// 缺少有效位的字段一律按未知处理，不从摘要文字或当前进程补猜。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    namespace MC = Ksword::Evidence::MemoryChain;
    namespace EV = Ksword::Evidence;

    // MemoryKindOf：内存生命周期操作换成分析输入种类。
    MC::MemoryEventKind MemoryKindOf(const EV::ApiMemoryOperation operation)
    {
        switch (operation)
        {
        case EV::ApiMemoryOperation::Allocate:
        case EV::ApiMemoryOperation::AllocateWin32:
            return MC::MemoryEventKind::Allocate;
        case EV::ApiMemoryOperation::Protect:
        case EV::ApiMemoryOperation::ProtectWin32:
            return MC::MemoryEventKind::Protect;
        case EV::ApiMemoryOperation::Free:
        case EV::ApiMemoryOperation::FreeWin32:
            return MC::MemoryEventKind::Free;
        case EV::ApiMemoryOperation::Unmap:
        case EV::ApiMemoryOperation::UnmapEx:
            return MC::MemoryEventKind::Unmap;
        }
        return MC::MemoryEventKind::Free;
    }

    // FromMemoryLifecycle：AAIM 字段 → 分析输入。基址与长度优先用成功后的输出，其次用请求值。
    MC::MemoryEvent FromMemoryLifecycle(const EV::ApiMemoryLifecycleFieldsV1& memory, const quint32 actorPid)
    {
        MC::MemoryEvent event; // 结果。
        event.kind = MemoryKindOf(memory.operation);
        event.succeeded = EV::ApiMemoryLifecycleSucceeded(memory);
        if ((memory.flags & EV::ApiMemoryOutputBase) != 0)
        {
            event.baseKnown = true;
            event.base = memory.outputBase;
        }
        else if ((memory.flags & EV::ApiMemoryRequestedBase) != 0 && memory.requestedBase != 0)
        {
            event.baseKnown = true;
            event.base = memory.requestedBase;
        }
        if ((memory.flags & EV::ApiMemoryOutputBytes) != 0 && memory.outputBytes != 0)
        {
            event.bytesKnown = true;
            event.bytes = memory.outputBytes;
        }
        else if ((memory.flags & EV::ApiMemoryRequestedBytes) != 0 && memory.requestedBytes != 0)
        {
            event.bytesKnown = true;
            event.bytes = memory.requestedBytes;
        }
        // 新保护是分配与改保护调用自带的参数；释放与取消映射没有保护属性。
        if (event.kind == MC::MemoryEventKind::Allocate || event.kind == MC::MemoryEventKind::Protect)
        {
            event.newProtectionKnown = true;
            event.newProtection = static_cast<std::uint32_t>(memory.newProtection);
        }
        if ((memory.flags & EV::ApiMemoryOldProtection) != 0)
        {
            event.oldProtectionKnown = true;
            event.oldProtection = static_cast<std::uint32_t>(memory.oldProtection);
        }
        // 目标进程身份有效且不是调用者本身时算跨进程。
        event.remoteTarget = (memory.flags & EV::ApiMemoryTargetIdentity) != 0 && memory.targetPid != 0 &&
            actorPid != 0 && memory.targetPid != actorPid;
        return event;
    }

    // FromSectionMap：AASM 字段 → 分析输入。成功读回实际基址才算映射成功。
    MC::MemoryEvent FromSectionMap(const EV::ApiSectionMapFieldsV1& map, const quint32 actorPid)
    {
        MC::MemoryEvent event; // 结果。
        event.kind = MC::MemoryEventKind::MapView;
        event.succeeded = (map.flags & EV::ApiSectionMapMappedBase) != 0;
        if ((map.flags & EV::ApiSectionMapMappedBase) != 0)
        {
            event.baseKnown = true;
            event.base = map.mappedBase;
        }
        if ((map.flags & EV::ApiSectionMapMappedBytes) != 0 && map.mappedBytes != 0)
        {
            event.bytesKnown = true;
            event.bytes = map.mappedBytes;
        }
        event.newProtectionKnown = true;
        event.newProtection = static_cast<std::uint32_t>(map.requestedProtection);
        event.remoteTarget = (map.flags & EV::ApiSectionMapTargetIdentity) != 0 && map.targetPid != 0 &&
            actorPid != 0 && map.targetPid != actorPid;
        return event;
    }
}

std::optional<Ksword::Evidence::MemoryChain::MemoryEvent> ReportMemoryEventFromRow(const SegmentRow& row)
{
    if (!row.archivedApi)
    {
        return std::nullopt;
    }
    const auto& api = *row.archivedApi; // 已核验的 API 线索。
    const quint32 actorPid = row.pid.value_or(0); // 调用者 PID。
    std::optional<MC::MemoryEvent> event; // 结果。

    if (api.apiMemoryLifecycle && api.apiMemoryLifecycle->returnValid)
    {
        event = FromMemoryLifecycle(*api.apiMemoryLifecycle, actorPid);
    }
    else if (api.apiSectionMap)
    {
        event = FromSectionMap(*api.apiSectionMap, actorPid);
    }
    else if (api.apiTransfer && (api.apiTransfer->flags & EV::ApiInjectionStartAddress) != 0)
    {
        // 建线程：只用请求的线程入口，不代表线程已经执行。
        const auto& transfer = *api.apiTransfer; // AAIP 字段。
        event.emplace();
        event->kind = MC::MemoryEventKind::ThreadStart;
        event->baseKnown = true;
        event->base = transfer.startAddress;
        event->remoteTarget = (transfer.flags & EV::ApiInjectionTargetIdentity) != 0 && transfer.targetPid != 0 &&
            actorPid != 0 && transfer.targetPid != actorPid;
    }
    else if (api.apiContextRestore)
    {
        // 恢复上下文：CONTROL 组有效时才有请求的指令地址；没有地址也记下，睡眠混淆要统计次数。
        const auto& restore = *api.apiContextRestore; // AACR 字段。
        event.emplace();
        event->kind = MC::MemoryEventKind::ContextRestore;
        if ((restore.flags & EV::ApiContextRestoreControlRegisters) != 0)
        {
            event->baseKnown = true;
            event->base = restore.requestedIp;
        }
    }
    if (!event)
    {
        return std::nullopt;
    }
    event->pid = actorPid;
    event->processCreation = row.processCreationFileTime.value_or(api.callerCreation.value_or(0));
    event->api = api.api.toStdString();
    return event;
}

void ReportMemoryTracker::observe(const ReportRowFacts& facts, const quint64 wall)
{
    if (!facts.memory)
    {
        return;
    }
    ++m_total;
    if (m_events.size() >= kReportMemoryEventLimit)
    {
        m_truncated = true;
        return;
    }
    // 分析输入：时间用 FILETIME（未知为 0 时仍按收到顺序排列），顺序号用收到的先后。
    auto event = *facts.memory; // 拷贝一份，补上时间与顺序。
    event.time = wall;
    event.order = static_cast<std::uint64_t>(m_events.size());
    if (event.pid == 0)
    {
        event.pid = facts.event.pid;
    }
    if (event.processCreation == 0)
    {
        event.processCreation = facts.event.creation;
    }

    // 展示摘要：与分析输入同一组字段，另带事件时间、进程名、API。
    ReportMemoryCall call; // 调用摘要。
    call.event = facts.event;
    call.kind = static_cast<int>(event.kind);
    call.baseKnown = event.baseKnown;
    call.base = event.base;
    call.bytesKnown = event.bytesKnown;
    call.bytes = event.bytes;
    call.newProtectionKnown = event.newProtectionKnown;
    call.newProtection = event.newProtection;
    call.oldProtectionKnown = event.oldProtectionKnown;
    call.oldProtection = event.oldProtection;
    call.succeeded = event.succeeded;
    call.remote = event.remoteTarget;

    m_events.push_back(std::move(event));
    m_calls.push_back(std::move(call));
}

void ReportMemoryTracker::finish(ReportData& data)
{
    data.memoryFindings.clear();
    data.memoryEventTotal = m_total;
    data.memoryEventsTruncated = m_truncated;
    data.memoryEventsInChains = 0;
    data.memoryLevel = 0;
    const auto result = MC::Analyze(m_events); // 加载链分析。

    for (const auto& finding : result.findings)
    {
        ReportMemoryFinding output; // 报告结论。
        output.key = QString::fromLatin1(MC::FindingKindKey(finding.kind).data(),
            static_cast<qsizetype>(MC::FindingKindKey(finding.kind).size()));
        output.severity = finding.severity;
        output.pid = finding.pid;
        output.creation = finding.processCreation;
        output.remote = finding.remoteTarget;
        output.regionBase = finding.regionBase;
        output.regionBytes = finding.regionBytes;
        output.targetAddress = finding.targetAddress;
        output.count = finding.count;
        output.attack = QString::fromLatin1(MC::FindingAttackTechnique(finding.kind).data(),
            static_cast<qsizetype>(MC::FindingAttackTechnique(finding.kind).size()));
        output.callsTotal = static_cast<quint32>(finding.evidence.size());
        output.firstUtc = finding.firstTime;
        output.lastUtc = finding.lastTime;

        // 依据调用：按时间排序，超过上限时只保留前面的部分；进程名取第一条非空的。
        for (const std::size_t index : finding.evidence)
        {
            if (index >= m_calls.size())
            {
                continue;
            }
            if (output.processName.isEmpty())
            {
                output.processName = m_calls[index].event.processName;
            }
            if (output.calls.size() < kReportMemoryCallsPerFinding)
            {
                output.calls.push_back(m_calls[index]);
            }
        }
        data.memoryLevel = (std::max)(data.memoryLevel, output.severity);
        data.memoryFindings.push_back(std::move(output));
    }
    for (const bool inChain : result.eventInChain)
    {
        data.memoryEventsInChains += inChain ? 1 : 0;
    }
    m_events.clear();
    m_calls.clear();
}
}
