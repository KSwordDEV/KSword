#include "ApiTransferChain.h"
#include "../../../shared/evidence/ApiMonitorClue.h"
#include "../../../shared/evidence/ApiMemoryLifecycleFields.h"

#include <limits>
#include <stdexcept>
#include <utility>

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
constexpr auto kIdentityFlags = Evidence::ApiInjectionActorIdentity | Evidence::ApiInjectionTargetIdentity |
    Evidence::ApiInjectionTargetStable;

// 真实容器容量或分配失败交调用方中止本次分析/段草稿，不能淘汰旧输入后继续报成功。
template<class Container>
void RequireAppendCapacity(const Container& values)
{
    if (values.size() == values.max_size()) throw std::length_error("api-transfer-chain-capacity");
}

// 只接受调用窗口内已解析且前后相同的目标，任何缺身份或明显矛盾都不串链。
bool HasIdentities(const Evidence::ApiInjectionFieldsV1& fields, std::uint32_t actorPid)
{
    return (fields.flags & kIdentityFlags) == kIdentityFlags && actorPid && fields.actorCreationFileTime &&
        fields.targetPid && fields.targetCreationFileTime &&
        (fields.targetPid != actorPid || fields.targetCreationFileTime == fields.actorCreationFileTime);
}
} // namespace

ApiTransferChain::ApiTransferChain(SampleScope scope) : scope_(std::move(scope)) {}

void ApiTransferChain::BindCapturedEnvironment(std::string_view machine, std::string_view boot)
{
    capturedMachine_ = machine;
    capturedBoot_ = boot;
    for (auto& write : writes_) {
        write.content.machineId = capturedMachine_;
        write.content.bootId = capturedBoot_;
    }
}

std::optional<ApiWriteContentLineage> ApiTransferChain::ContentFor(const EvidenceRef& evidence) const
{
    if (!evidence.raw) return {};
    const auto found = writeIndex_.find({evidence.sourceId, evidence.sourceEpoch, evidence.raw->segmentOrdinal, evidence.raw->sequence});
    if (found == writeIndex_.end() || writes_.at(found->second).evidence != evidence) return {};
    return writes_.at(found->second).content;
}

void ApiTransferChain::ObserveBoundary(const EvidenceRef& evidence, const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    const auto injection = Evidence::ReadApiInjectionFields(packet);
    const auto memory = Evidence::ReadApiMemoryLifecycleFields(packet);
    if ((!injection || injection->operation != Evidence::ApiInjectionOperation::MemoryWrite) &&
        (!memory || (!Evidence::IsApiMemoryFree(*memory) && !Evidence::IsApiMemoryUnmap(*memory)))) return;
    const WriteKey key{evidence.sourceId, evidence.sourceEpoch, evidence.raw->segmentOrdinal, evidence.raw->sequence};
    if (boundaryIndex_.contains(key)) return;
    BoundaryObservation observation{evidence, injection, injection ? Evidence::ApiInjectionCallOutcome(packet, *injection) :
        Evidence::ApiInjectionOutcome::Unknown, memory};
    RequireAppendCapacity(boundaryHistory_);
    boundaryIndex_.emplace(key, boundaryHistory_.size());
    try { boundaryHistory_.push_back(std::move(observation)); }
    catch (...) { boundaryIndex_.erase(key); throw; }
    for (auto& write : writes_) ApplyBoundary(write, boundaryHistory_.back());
}

void ApiTransferChain::ApplyBoundary(Write& write, const BoundaryObservation& observation)
{
        const auto& evidence = observation.evidence;
        const auto& injection = observation.injection;
        const auto& memory = observation.memory;
        if (write.evidence == evidence) return; // Other captured actors can invalidate the same strong target too.
        auto& content = write.content;
        const auto append = [&](const char* reason, std::uint64_t enter, std::uint64_t returned) {
            // A write completed before this API returned precedes the post-write RPM,
            // including nested NtWriteVirtualMemory inside WriteProcessMemory.
            if (returned && content.returnQpc && returned <= content.returnQpc) return;
            // Each original boundary is retained once, including unknown scope/time diagnostics.
            for (const auto& prior : content.boundaries) if (prior.source == evidence && prior.reason == reason) return;
            content.boundaries.push_back({evidence, reason, enter, returned});
        };
        if (injection && injection->operation == Evidence::ApiInjectionOperation::MemoryWrite &&
            injection->targetPid == content.targetPid && injection->targetCreationFileTime == content.targetCreation &&
            (injection->flags & kIdentityFlags) == kIdentityFlags) {
            const auto outcome = observation.outcome;
            if (outcome == Evidence::ApiInjectionOutcome::Succeeded || outcome == Evidence::ApiInjectionOutcome::Partial) {
                if (!(injection->flags & Evidence::ApiInjectionCompletedLength)) append("overlapping-write-length-unknown", injection->enterQpc, injection->returnQpc);
                else if (injection->completedBytes && injection->completedBytes <= UINT64_MAX - injection->address &&
                    injection->address < content.address + content.completedBytes && content.address < injection->address + injection->completedBytes)
                    append("overlapping-write", injection->enterQpc, injection->returnQpc);
            }
        }
        constexpr auto memoryIdentity = Evidence::ApiMemoryTargetIdentity | Evidence::ApiMemoryTargetStable;
        if (memory && Evidence::ApiMemoryLifecycleSucceeded(*memory) &&
            (memory->flags & memoryIdentity) == memoryIdentity && memory->targetPid == content.targetPid &&
            memory->targetCreationFileTime == content.targetCreation) {
            if (Evidence::IsApiMemoryFree(*memory)) {
                const auto range = Evidence::ApiMemoryFreeReturnedRange(*memory);
                if (!range) append("free-range-unknown", memory->enterQpc, memory->returnQpc);
                else if (range->base < content.address + content.completedBytes && content.address < range->base + range->bytes)
                    append("free", memory->enterQpc, memory->returnQpc);
            } else if (Evidence::IsApiMemoryUnmap(*memory)) {
                if (!Evidence::HasOrdinaryApiMemoryUnmapSemantics(*memory)) {
                    append("unmap-flags-unknown", memory->enterQpc, memory->returnQpc);
                    return; // 只保不确定边界，不冒完整释放范围或来源连续性。
                }
                // 只用本次写包已严格核验的完整MW1排除不相交清退；部分前缀不代表未知尾部。
                // 普通Unmap不释放MEM_PRIVATE；请求地址低于原AllocationBase也不属于该分配。
                // 其它Free/覆盖写/丢失/退出边界照常保留，不能借此恢复已撤销的内容资格。
                if ((memory->flags & Evidence::ApiMemoryRequestedBase) && memory->requestedBase &&
                    write.fields.writeMapping && write.fields.writeMapping->status == Evidence::ApiWriteMappingStatus::Complete &&
                    write.fields.writeMapping->observedBytes == content.completedBytes &&
                    write.fields.writeMapping->allocationBase &&
                    (write.fields.writeMapping->type == MEM_PRIVATE ||
                        memory->requestedBase < write.fields.writeMapping->allocationBase))
                    return;
                // Unmap has no length. Allocation identity is usable only from this write's actual MW1.
                if (!write.fields.writeMapping || !write.fields.writeMapping->observedBytes ||
                    !write.fields.writeMapping->allocationBase ||
                    !(memory->flags & Evidence::ApiMemoryRequestedBase)) append("unmap-range-unknown", memory->enterQpc, memory->returnQpc);
                else if (memory->requestedBase == write.fields.writeMapping->allocationBase)
                    append("unmap", memory->enterQpc, memory->returnQpc);
                else append("unmap-view-end-unknown", memory->enterQpc, memory->returnQpc);
            }
        }
}

void ApiTransferChain::ObserveTerminal(const Evidence::JsonValue& integrity)
{
    // Only recorded loss/error counters withdraw eligibility. Missing reports remain unknown, not fabricated loss.
    const auto losses = [&](const auto& self, const Evidence::JsonValue& value) -> bool {
        if (const auto* object = value.asObject()) for (const auto& [key, item] : *object) {
            if (key == "agentReportedDrops" || key == "bufferDropped" || key == "invalidPackets" || key == "captureErrorCount") {
                std::uint64_t count = 0;
                if (item.tryGetU64(count) && count) return true;
            }
            if (self(self, item)) return true;
        }
        if (const auto* array = value.asArray()) for (const auto& item : *array) if (self(self, item)) return true;
        return false;
    };
    if (!losses(losses, integrity)) return;
    for (auto& write : writes_) {
        if (std::none_of(write.content.boundaries.begin(), write.content.boundaries.end(), [](const auto& b) { return b.reason == "capture-loss"; }))
            write.content.boundaries.push_back({{}, "capture-loss", 0, 0, Evidence::WriteJson(integrity)}); // No temporal attribution from terminal collection time.
    }
}

void ApiTransferChain::ObserveProcessExit(const Evidence::JsonValue& exit)
{
    const auto* exited = exit.find("exited");
    const auto* process = exit.find("pid");
    const auto* created = exit.find("creationFileTime");
    bool observed = false;
    std::uint64_t pid = 0, creation = 0;
    if (!exited || !exited->tryGetBool(observed) || !observed || !process || !process->tryGetU64(pid) ||
        !created || !created->tryGetU64(creation) || !pid || !creation) return;
    for (auto& write : writes_) if (write.content.targetPid == pid && write.content.targetCreation == creation &&
        std::none_of(write.content.boundaries.begin(), write.content.boundaries.end(), [](const auto& b) { return b.reason == "target-exit"; }))
        write.content.boundaries.push_back({{}, "target-exit", 0, 0, Evidence::WriteJson(exit)}); // Original terminal has no event QPC; don't invent ordering.
}

// 仅按同来源、实例代次、实际半开区间和 QPC 顺序建立候选；没有实际执行观测时止于创建请求。
std::vector<ApiTransferLink> ApiTransferChain::Accept(const EvidenceRef& evidence,
    const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    std::vector<ApiTransferLink> result; // 当前创建操作可能对应多次重叠写入，保留全部候选。
    if (scope_.projectId.empty() || scope_.sampleId.empty() || evidence.projectId != scope_.projectId ||
        evidence.sampleId != scope_.sampleId || evidence.sourceId.empty() || evidence.sourceEpoch.empty() ||
        !evidence.raw || !evidence.raw->segmentOrdinal || !evidence.raw->sequence || !packet.sessionIdentity) {
        return result;
    }
    if (!Evidence::ValidateApiWriteContentPacket(packet)) throw std::invalid_argument("api-write-content-corrupt");
    ObserveBoundary(evidence, packet); // Includes lifecycle packets before the injection-only early return.
    const auto fields = Evidence::ReadApiInjectionFields(packet); // 显式格式验证失败时不尝试解析旧摘要。
    if (!fields || !HasIdentities(*fields, packet.pid) || fields->targetPid == packet.pid) return result;
    const auto outcome = Evidence::ApiInjectionCallOutcome(packet, *fields);
    if (fields->operation == Evidence::ApiInjectionOperation::MemoryWrite) {
        constexpr auto required = Evidence::ApiInjectionAddress | Evidence::ApiInjectionCompletedLength;
        if ((fields->flags & required) != required || !fields->address || !fields->completedBytes ||
            fields->completedBytes > std::numeric_limits<std::uint64_t>::max() - fields->address ||
            (outcome != Evidence::ApiInjectionOutcome::Succeeded && outcome != Evidence::ApiInjectionOutcome::Partial)) {
            return result;
        }
        const WriteKey key{evidence.sourceId, evidence.sourceEpoch,
            evidence.raw->segmentOrdinal, evidence.raw->sequence}; // 原来源和原段坐标，不含可变展示字段。
        if (writeIndex_.find(key) != writeIndex_.end()) {
            return result; // 重复消费同一原包仍保留首次完整引用及正文。
        }
        RequireAppendCapacity(writes_);
        RequireAppendCapacity(writeIndex_);
        const auto inserted = writeIndex_.emplace(key, writes_.size()); // 先登记下标，追加失败只撤销本次索引。
        try {
            ApiWriteContentLineage content;
            content.read = fields->writeContent;
            content.session = packet.sessionIdentity;
            content.actorPid = packet.pid;
            content.writerTid = packet.tid;
            content.actorCreation = fields->actorCreationFileTime;
            content.targetPid = static_cast<std::uint32_t>(fields->targetPid);
            content.targetCreation = fields->targetCreationFileTime;
            content.address = fields->address;
            content.completedBytes = fields->completedBytes;
            content.returnQpc = fields->returnQpc;
            content.machineId = capturedMachine_;
            content.bootId = capturedBoot_;
            auto writeFields = *fields;
            writeFields.writeMapping = Evidence::ReadApiWriteMappingFields(packet); // Only cross-validated MW1 can identify an Unmap allocation.
            writes_.push_back({evidence, std::move(writeFields), packet.pid, packet.sessionIdentity, std::move(content)});
            // A later-completing call can arrive first on a different writer thread.
            for (const auto& boundary : boundaryHistory_) ApplyBoundary(writes_.back(), boundary);
        }
        catch (...) {
            writeIndex_.erase(inserted.first);
            throw; // 分配失败显式交调用方，不留下缺正文的索引或部分成功。
        }
        return result;
    }
    if (outcome != Evidence::ApiInjectionOutcome::Succeeded ||
        !(fields->flags & Evidence::ApiInjectionStartAddress) || !fields->startAddress) return result;
    for (const auto& write : writes_) {
        const auto& prior = write.fields; // 线程创建只能关联同一个采集会话中已完成的先前写入。
        if (write.session != packet.sessionIdentity || write.actorPid != packet.pid ||
            write.evidence.sourceId != evidence.sourceId || write.evidence.sourceEpoch != evidence.sourceEpoch ||
            prior.actorCreationFileTime != fields->actorCreationFileTime || prior.targetPid != fields->targetPid ||
            prior.targetCreationFileTime != fields->targetCreationFileTime || prior.returnQpc >= fields->enterQpc ||
            fields->startAddress < prior.address || fields->startAddress - prior.address >= prior.completedBytes) continue;
        RequireAppendCapacity(result);
        result.push_back({write.evidence, evidence, packet.pid, fields->actorCreationFileTime,
            static_cast<std::uint32_t>(fields->targetPid), fields->targetCreationFileTime,
            prior.address, prior.completedBytes, fields->startAddress, write.content});
    }
    return result;
}

std::vector<ApiApcTransferLink> ApiTransferChain::AcceptApc(const EvidenceRef& evidence,
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) const
{
    std::vector<ApiApcTransferLink> result; // 同一个队列请求可对应多个重叠写入，保留全部候选。
    if (scope_.projectId.empty() || scope_.sampleId.empty() || evidence.projectId != scope_.projectId ||
        evidence.sampleId != scope_.sampleId || evidence.sourceId.empty() || evidence.sourceEpoch.empty() ||
        !evidence.raw || !evidence.raw->segmentOrdinal || !evidence.raw->sequence || !packet.sessionIdentity) {
        return result;
    }
    const auto* clue = Evidence::ClassifyApiMonitorClue(packet); // 模块、导出和类别必须精确匹配。
    const auto fields = Evidence::ReadApiApcFields(packet); // AAAP1独立于AAIP1，不猜测摘要中的地址。
    constexpr auto required = Evidence::ApiApcActorIdentity | Evidence::ApiApcTargetIdentity |
        Evidence::ApiApcThreadIdentity | Evidence::ApiApcRoutineAddress | Evidence::ApiApcTargetStable;
    if (!clue || clue->family != "apc-queue" || !fields || (fields->flags & required) != required ||
        !packet.pid || !fields->actorCreationFileTime || fields->targetPid == packet.pid ||
        !fields->targetPid || !fields->targetCreationFileTime || !fields->targetTid ||
        fields->targetThreadCreationFileTime < fields->targetCreationFileTime || !fields->routineAddress ||
        Evidence::ApiApcCallOutcome(packet) != Evidence::ApiApcQueueOutcome::Accepted) {
        return result;
    }
    for (const auto& write : writes_) {
        const auto& prior = write.fields; // 比较同来源的已完成写入，严格先于本次入队请求。
        if (write.session != packet.sessionIdentity || write.actorPid != packet.pid ||
            write.evidence.sourceId != evidence.sourceId || write.evidence.sourceEpoch != evidence.sourceEpoch ||
            prior.actorCreationFileTime != fields->actorCreationFileTime || prior.targetPid != fields->targetPid ||
            prior.targetCreationFileTime != fields->targetCreationFileTime || prior.returnQpc >= fields->enterQpc ||
            fields->routineAddress < prior.address || fields->routineAddress - prior.address >= prior.completedBytes) {
            continue;
        }
        RequireAppendCapacity(result);
        result.push_back({write.evidence, evidence, packet.pid, fields->actorCreationFileTime,
            static_cast<std::uint32_t>(fields->targetPid), fields->targetCreationFileTime,
            static_cast<std::uint32_t>(fields->targetTid), fields->targetThreadCreationFileTime,
            prior.address, prior.completedBytes, fields->routineAddress, write.content});
    }
    return result; // 不创建执行边，不依据队列接受状态推断APC已经投递。
}

// 输入同一已核验原包及来源坐标；返回全部重叠写入候选，不修改共享写入窗口。
std::vector<ApiContextTransferLink> ApiTransferChain::AcceptContext(const EvidenceRef& evidence,
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) const
{
    std::vector<ApiContextTransferLink> result; // 请求IP可能覆盖多个先前实际写入，分别保留原坐标。
    if (scope_.projectId.empty() || scope_.sampleId.empty() || evidence.projectId != scope_.projectId ||
        evidence.sampleId != scope_.sampleId || evidence.sourceId.empty() || evidence.sourceEpoch.empty() ||
        !evidence.raw || !evidence.raw->segmentOrdinal || !evidence.raw->sequence || !packet.sessionIdentity) {
        return result;
    }
    const auto* clue = Evidence::ClassifyApiMonitorClue(packet); // 核对模块、导出及业务分类。
    const auto fields = Evidence::ReadApiContextFields(packet); // 只读显式AACT1，不猜测摘要。
    constexpr auto required = Evidence::ApiContextActorIdentity | Evidence::ApiContextTargetIdentity |
        Evidence::ApiContextThreadIdentity | Evidence::ApiContextFlags | Evidence::ApiContextControlRegisters |
        Evidence::ApiContextTargetStable; // 只允许完整线程身份和已读取CONTROL寄存器的请求。
    if (!clue || clue->family != "thread-context" || !fields || (fields->flags & required) != required ||
        !packet.pid || !fields->actorCreationFileTime || fields->targetPid == packet.pid ||
        !fields->targetPid || !fields->targetCreationFileTime || !fields->targetTid ||
        fields->targetThreadCreationFileTime < fields->targetCreationFileTime || !fields->requestedIp ||
        (fields->contextFlags & (fields->contextArchitecture == 64 ? 0x100001ull : 0x10001ull)) !=
            (fields->contextArchitecture == 64 ? 0x100001ull : 0x10001ull) ||
        (fields->contextArchitecture == 32 && (fields->requestedIp > UINT32_MAX || fields->requestedSp > UINT32_MAX)) ||
        Evidence::ApiContextCallOutcome(packet) != Evidence::ApiContextOutcome::Accepted) {
        return result;
    }
    for (const auto& write : writes_) {
        const auto& prior = write.fields; // 只关联同来源、同实例代次且严格先于请求的实际写入。
        if (write.session != packet.sessionIdentity || write.actorPid != packet.pid ||
            write.evidence.sourceId != evidence.sourceId || write.evidence.sourceEpoch != evidence.sourceEpoch ||
            prior.actorCreationFileTime != fields->actorCreationFileTime || prior.targetPid != fields->targetPid ||
            prior.targetCreationFileTime != fields->targetCreationFileTime || prior.returnQpc >= fields->enterQpc ||
            fields->requestedIp < prior.address || fields->requestedIp - prior.address >= prior.completedBytes) {
            continue;
        }
        RequireAppendCapacity(result);
        result.push_back({write.evidence, evidence, packet.pid, fields->actorCreationFileTime,
            static_cast<std::uint32_t>(fields->targetPid), fields->targetCreationFileTime,
            static_cast<std::uint32_t>(fields->targetTid), fields->targetThreadCreationFileTime,
            prior.address, prior.completedBytes, fields->requestedIp, fields->requestedSp, fields->contextArchitecture, write.content});
    }
    return result;
}

} // namespace Ksword::BehaviorAnalysis::Detection
