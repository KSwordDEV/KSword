#include "RecordedProcessNames.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"

namespace Ksword::Features::BehaviorAnalysis
{
    // 输入原行，输出API有效位或ETW报头已采代次；冲突与缺失返回零。
    std::uint64_t RecordedSourceCreation(const EvidenceRecord& record)
    {
        if (record.etw)
        {
            return record.etw->headerProcessName ? record.etw->headerProcessName->creationFileTime : 0;
        }
        using namespace Ksword::Evidence;
        // 输入已解码协议与来源有效位，输出同包来源代次；不从目标或名称反推身份。
        const auto actor = [](const auto& fields, std::uint64_t mask)
        {
            return fields && (fields->flags & mask) ? fields->actorCreationFileTime : std::uint64_t{0};
        };
        std::uint64_t creation = 0; // 同包显式来源代次，可覆盖reader未携带代次的旧请求。
        if (record.apiNativeProcessCreate)
        {
            const auto& fields = *record.apiNativeProcessCreate; // creator与请求parent分别保存，名称只消费creator。
            creation = (fields.flags & NativeCreateCreatorProcess) ? fields.creatorCreationFileTime : 0;
        }
        else if (record.apiProcessCreate)
        {
            creation = actor(record.apiProcessCreate, ApiProcessCreateActorIdentity);
        }
        else if (record.apiTransfer)
        {
            creation = actor(record.apiTransfer, ApiInjectionActorIdentity);
        }
        else if (record.apiApc)
        {
            creation = actor(record.apiApc, ApiApcActorIdentity);
        }
        else if (record.apiContext)
        {
            creation = actor(record.apiContext, ApiContextActorIdentity);
        }
        else if (record.apiContextRestore)
        {
            creation = record.apiContextRestore->currentProcessCreationFileTime; // 当前进程就是AACR1 actor，不借目标代次。
        }
        else if (record.apiCallbackEntry)
        {
            const auto& fields = record.apiCallbackEntry->fields; // 只认entry报头来源，不用注册线程替代。
            if (fields.currentPid != record.headerPid.value_or(0))
            {
                return 0; // 报头冲突不能借reader代次回退取得名称。
            }
            creation = fields.currentProcessCreationFileTime;
        }
        // 各协议沿自身来源有效位读取，目标代次不参与来源名选择。
        else if (record.apiThreadResume)
        {
            creation = actor(record.apiThreadResume, ApiThreadResumeActorIdentity);
        }
        else if (record.apiSectionMap)
        {
            creation = actor(record.apiSectionMap, ApiSectionMapActorIdentity);
        }
        else if (record.apiMemoryLifecycle)
        {
            creation = actor(record.apiMemoryLifecycle, ApiMemoryActorIdentity);
        }
        if (creation && record.apiReaderCreation100ns && creation != record.apiReaderCreation100ns)
        {
            return 0; // 两份已采来源互相冲突时不共享任何名称，不猜测哪份属于当前PID。
        }
        return creation ? creation : record.apiReaderCreation100ns;
    }

    // 输入原行，返回其自持有的强来源映像指针；不返回其它角色的资料。
    const Ksword::Evidence::CapturedProcessImage* RecordedSourceImage(const EvidenceRecord& record)
    {
        if (record.callback)
        {
            return nullptr; // 回调表列为目标PID，报头来源资料不能冒充目标映像。
        }
        if (record.network)
        {
            return record.network->processImage ? &*record.network->processImage : nullptr;
        }
        const auto creation = RecordedSourceCreation(record); // 只认该行独立保存的来源代次。
        if (creation && record.processImage && record.processImage->pid == record.headerPid.value_or(0) &&
            record.processImage->creationFileTime == creation)
        {
            return &*record.processImage;
        }
        return nullptr;
    }

    // 输入原行，输出来源列名称；同条弱payload仅展示，不参与强实例索引。
    std::wstring RecordedSourceName(const EvidenceRecord& record)
    {
        if (const auto* image = RecordedSourceImage(record))
        {
            return ks::r3::process::Utf8ToWide(image->name);
        }
        if (!record.etw)
        {
            return {};
        }
        if (record.etw->headerProcessName)
        {
            return ks::r3::process::Utf8ToWide(record.etw->headerProcessName->name);
        }
        if (!record.etwFilterEvent)
        {
            return {};
        }
        const auto& fields = record.etwFilterEvent->filterFields; // 复用共享decoder的同条payload字段。
        const auto target = fields.find("target_pid"); // 明确其它PID时，process_name属于payload对象。
        if (target != fields.end() && target->second != std::to_wstring(record.etw->headerPid))
        {
            return {};
        }
        const auto name = fields.find("process_name"); // 该名称只作本条展示，不写入强实例索引。
        return name == fields.end() ? std::wstring{} : name->second;
    }

    // 输入已解码原行，按对应目标有效位返回PID与创建代次；未知保持零。
    RecordedProcessInstance RecordedTargetInstance(const EvidenceRecord& record)
    {
        using namespace Ksword::Evidence;
        // 输入共享reader已解码字段及对应有效位，只有完整目标身份才能消费名称。
        const auto target = [](const auto& fields, std::uint64_t mask) -> RecordedProcessInstance
        {
            if (fields && (fields->flags & mask) && fields->targetPid && fields->targetPid <= UINT32_MAX &&
                fields->targetCreationFileTime)
            {
                return {static_cast<std::uint32_t>(fields->targetPid), fields->targetCreationFileTime};
            }
            return {};
        };
        if (record.apiNativeProcessCreate)
        {
            return target(record.apiNativeProcessCreate, NativeCreateTargetProcess); // 不按当前PID或parent补目标名。
        }
        if (record.apiProcessCreate)
        {
            return target(record.apiProcessCreate, ApiProcessCreateTargetIdentity);
        }
        if (record.apiTransfer)
        {
            return target(record.apiTransfer, ApiInjectionTargetIdentity);
        }
        if (record.apiApc)
        {
            return target(record.apiApc, ApiApcTargetIdentity);
        }
        // 不同请求互斥解码；只消费自身协议，不尝试摘要或名称推断。
        if (record.apiContext)
        {
            return target(record.apiContext, ApiContextTargetIdentity);
        }
        if (record.apiContextRestore)
        {
            const auto& fields = *record.apiContextRestore; // 共享解析器已核包头PID/TID及当前强代次。
            return {static_cast<std::uint32_t>(fields.currentPid), fields.currentProcessCreationFileTime};
        }
        if (record.apiCallbackEntry)
        {
            const auto& fields = record.apiCallbackEntry->fields; // entry当前进程为观察对象，保留真实代次。
            return {static_cast<std::uint32_t>(fields.currentPid), fields.currentProcessCreationFileTime};
        }
        if (record.apiThreadResume)
        {
            return target(record.apiThreadResume, ApiThreadResumeTargetIdentity);
        }
        if (record.apiSectionMap)
        {
            return target(record.apiSectionMap, ApiSectionMapTargetIdentity);
        }
        return target(record.apiMemoryLifecycle, ApiMemoryTargetIdentity);
    }

    // 输入规范来源文档，输出native.target自身强实例；未找到返回零，不借用请求对象。
    RecordedProcessInstance RecordedNativeTarget(const Ksword::Evidence::JsonValue& source)
    {
        const auto* native = source.find("native"); // 已核验原生文档，不是来源API请求。
        const auto* target = native ? native->find("target") : nullptr; // 原执行目标对象。
        const auto* pidField = target ? target->find("pid") : nullptr; // 无损PID字段。
        const auto* creationField = target ? target->find("creationFileTime") : nullptr; // 原创建代次。
        std::uint64_t pid = 0; // JSON数值校验缓冲，拒绝截断为32位。
        std::uint64_t creation = 0; // 零创建时间不授予名称共享资格。
        if (pidField && creationField && pidField->tryGetU64(pid) && pid && pid <= UINT32_MAX &&
            creationField->tryGetU64(creation) && creation)
        {
            return {static_cast<std::uint32_t>(pid), creation};
        }
        return {};
    }

    // 输入已核验资料指针，按同采样强实例收录；无返回值，不保留借用指针。
    void RecordedProcessNames::remember(const Ksword::Evidence::CapturedProcessImage* image)
    {
        if (!image || !image->pid || !image->creationFileTime || image->name.empty())
        {
            return;
        }
        const RecordedProcessInstance identity{image->pid, image->creationFileTime}; // 精确强实例键。
        auto [found, inserted] = images_.try_emplace(identity, *image); // 原资料优先，不合并不同进程代次。
        if (!inserted && found->second.imagePath.empty() && !image->imagePath.empty())
        {
            found->second = *image; // ETW只有报头名称时，可消费同强实例的真实已采路径。
        }
    }

    // 输入原生规范文档，经共享reader读取target资料；不解析第二套映像格式。
    void RecordedProcessNames::rememberNative(const Ksword::Evidence::JsonValue& source)
    {
        const auto identity = RecordedNativeTarget(source); // 原生target必须自行给出完整强身份。
        const auto* native = source.find("native"); // 唯一规范原文。
        const auto* target = native ? native->find("target") : nullptr; // 可选目标快照。
        if (!target || !identity.first || !identity.second)
        {
            return;
        }
        const auto image = Ksword::Evidence::ReadRecordedProcessImage(*target, identity.first, identity.second); // 同实例原资料。
        remember(image ? &*image : nullptr); // 共享reader统一处理processImage/null/executable规则。
    }

    // 输入同包原行，仅保存共享reader核验的强实例资料；不保存整条事件或弱payload名称。
    void RecordedProcessNames::rememberRecord(const EvidenceRecord& record)
    {
        remember(RecordedSourceImage(record));
        const auto target = RecordedTargetInstance(record); // 不以源PID或API名称替代目标实例。
        if (record.targetProcessImage && record.targetProcessImage->pid == target.first &&
            record.targetProcessImage->creationFileTime == target.second)
        {
            remember(&*record.targetProcessImage);
        }
        if (record.etw && record.etw->headerProcessName)
        {
            const Ksword::Evidence::CapturedProcessImage header{record.etw->headerPid,
                record.etw->headerProcessName->creationFileTime, {}, record.etw->headerProcessName->name}; // 无路径不补造。
            remember(&header);
        }
    }

    // 输入已核验同采样资料，按原有路径补全策略合并；键与资料身份不一致时拒绝收录。
    void RecordedProcessNames::merge(const RecordedProcessImageMap& images)
    {
        for (const auto& [identity, image] : images) // identity为发布映射中的强实例键，image为自持资料。
        {
            if (identity == RecordedProcessInstance{image.pid, image.creationFileTime})
            {
                remember(&image);
            }
        }
    }

    // 输入同采样快照，先恢复窗外资料，再补当前候选和独立原生历史。
    RecordedProcessNames::RecordedProcessNames(const SegmentEvidence& evidence)
    {
        merge(evidence.processImages);
        for (const auto& record : evidence.rows)
        {
            rememberRecord(record); // 主表原行，尚未展开语义双行。
        }
        for (const auto& pair : evidence.transferCandidates)
        {
            rememberRecord(pair.write);
            rememberRecord(pair.threadCreate);
        }
        for (const auto& pair : evidence.apcTransferCandidates)
        {
            rememberRecord(pair.write);
            rememberRecord(pair.queue);
        }
        for (const auto& pair : evidence.contextTransferCandidates)
        {
            rememberRecord(pair.write);
            rememberRecord(pair.context);
        }
        for (const auto& request : evidence.sectionMapRequests)
        {
            rememberRecord(request.row); // 独立范围请求也可能位于主表窗口之外。
        }
        for (const auto& candidate : evidence.nativeExecution.candidates)
        {
            if (candidate.write)
            {
                rememberRecord(*candidate.write); // 可选前置写入不补造空对象。
            }
            rememberRecord(candidate.request);
            rememberNative(candidate.sourceDocument);
        }
        for (const auto& observation : evidence.nativeExecution.observations)
        {
            rememberNative(observation.sourceDocument);
        }
    }

    // 输入PID与创建代次，返回已采名称或空串；不改变索引也不查询现场。
    std::wstring RecordedProcessNames::name(RecordedProcessInstance instance) const
    {
        const auto found = images_.find(instance); // 无创建代次的PID不会命中索引。
        return found == images_.end() ? std::wstring{} : ks::r3::process::Utf8ToWide(found->second.name);
    }

    // 输入输出同一采样快照，补充可匹配原行的展示资料；证据身份保持不变。
    void RecordedProcessNames::apply(SegmentEvidence& evidence) const
    {
        // 输入输出同一个冻结快照的自持行，只补展示资料，身份字段及证据坐标均保留。
        const auto applyRow = [this](EvidenceRecord& record)
        {
            if (record.network || record.callback)
            {
                return; // 网络由正式reader自身核验窗口，回调目标不借用来源身份。
            }
            const auto found = images_.find({record.headerPid.value_or(0), RecordedSourceCreation(record)}); // 精确来源实例。
            if (found != images_.end() && (!RecordedSourceImage(record) || record.processImage->imagePath.empty()))
            {
                record.processImage = found->second;
            }
            const auto target = images_.find(RecordedTargetInstance(record)); // 目标仍须由本包有效位给出完整强身份。
            if (target != images_.end() && (!record.targetProcessImage || record.targetProcessImage->imagePath.empty()))
            {
                record.targetProcessImage = target->second;
            }
        };
        for (auto& record : evidence.rows)
        {
            applyRow(record); // 主表原行直接保存可供详情及图标使用的冻结资料。
        }
        for (auto& pair : evidence.transferCandidates)
        {
            applyRow(pair.write);
            applyRow(pair.threadCreate);
        }
        for (auto& pair : evidence.apcTransferCandidates)
        {
            applyRow(pair.write);
            applyRow(pair.queue);
        }
        for (auto& pair : evidence.contextTransferCandidates)
        {
            applyRow(pair.write);
            applyRow(pair.context);
        }
        for (auto& request : evidence.sectionMapRequests)
        {
            applyRow(request.row); // 范围请求与主表共用强身份口径。
        }
        for (auto& candidate : evidence.nativeExecution.candidates)
        {
            if (candidate.write)
            {
                applyRow(*candidate.write); // 窗口外双方同样消费完整索引。
            }
            applyRow(candidate.request);
        }
    }
}
