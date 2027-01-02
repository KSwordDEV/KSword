#include "../Framework.h"
#include "BehaviorAnalysisPropagationProjection.h"
#include "OfflineSegmentProcessNames.h"

#include <QMap>
#include <QSet>
#include <algorithm>
#include <utility>

namespace ks::behavior_analysis
{
namespace
{
    namespace evidence = Ksword::Evidence;
    namespace detection = Ksword::BehaviorAnalysis::Detection;

    // 输入原包选择坐标，返回可比较的完整键；相同序号的不同通道不能合并。
    QString PacketKey(const SegmentRowAnchor& anchor)
    {
        return QStringLiteral("%1/%2/%3")
            .arg(static_cast<int>(anchor.lane)).arg(anchor.segment).arg(anchor.sequence);
    }

    // 输入独立历史的四项物理身份，输出选择键，摘要参与防止坐标复用。
    QString HistoryKey(const evidence::NativeExecutionHistoryEntry& entry)
    {
        return QStringLiteral("%1/%2/%3/%4").arg(entry.nativeOrdinal)
            .arg(entry.nativeSequence).arg(entry.nativeRecordOffset)
            .arg(QString::fromStdString(entry.nativeSha256));
    }

    // 从已保存JSON读取无损整数；缺失和无效均保留未知，不用当前状态填充。
    quint64 Number(const evidence::JsonValue* object, const char* field)
    {
        std::uint64_t value = 0; // 解析后的原始整数；零表示没有可用实例字段。
        const auto* member = object ? object->find(field) : nullptr; // 借用同一不可变文档。
        return member && member->tryGetU64(value) ? value : 0;
    }

    // 输入已验JSON字段，返回其原字符串；缺失不使用相似字段猜测类型或观察阶段。
    std::string Text(const evidence::JsonValue* object, const char* field)
    {
        std::string value; // 拥有型UTF-8文本，仅用于本次投影判别。
        const auto* member = object ? object->find(field) : nullptr; // 同一冻结文档的原字段。
        return member && member->tryGetString(value) ? value : std::string{};
    }

    // 名称仅来自目标对象自身的明确名称字段，不把API参数路径当作调用方名称。
    QString SavedName(const evidence::JsonValue* object)
    {
        for (const auto* field : {"processName", "imageName", "name"}) // 原对象已采名称的兼容字段。
        {
            std::string value; // 已保存的UTF-8名称，不解析指针或调用现场查询。
            const auto* member = object ? object->find(field) : nullptr; // 当前名称字段。
            if (member && member->tryGetString(value) && !value.empty())
            {
                return QString::fromStdString(value);
            }
        }
        return {};
    }

    // 请求行中的名称只描述其包头来源进程；仅同PID及创建代次可复制到传播节点。
    void ApplyRowImageName(PropagationNode& node, const SegmentRow& row)
    {
        if (row.pid && *row.pid == node.pid && row.processCreationFileTime &&
            *row.processCreationFileTime == node.processCreation && !row.processName.isEmpty())
        {
            node.name = row.processName;
        }
        // 父创建事件还可携带子目标的独立资料；不能把父行名称直接复制给子对象。
        if (row.archivedApi && row.archivedApi->targetProcessImage)
        {
            const auto& image = *row.archivedApi->targetProcessImage; // 共享读侧已按同包目标核对。
            if (image.pid == node.pid && image.creationFileTime == node.processCreation)
            {
                node.name = QString::fromStdString(image.name);
            }
        }
    }

    // 根据完整进程/线程实例形成唯一节点，弱字段以来源坐标隔离。
    PropagationNode Node(quint64 pid, quint64 processCreation, quint64 tid,
        quint64 threadCreation, const QString& origin)
    {
        PropagationNode result; // 结果只拥有归档值，不持有现场句柄。
        result.pid = pid;
        result.processCreation = processCreation;
        result.tid = tid;
        result.threadCreation = threadCreation;
        result.key = PropagationStrongInstanceKey(pid, processCreation, tid, threadCreation);
        if (result.key.isEmpty())
        {
            result.key = QStringLiteral("%1/%2/%3/%4/%5")
                .arg(pid).arg(processCreation).arg(tid).arg(threadCreation).arg(origin);
        }
        return result;
    }

    // 读取独立历史的实际目标线程；没有完整实例时不产生跨记录合并键。
    std::optional<PropagationNode> HistoryNode(const evidence::NativeExecutionHistoryEntry& entry)
    {
        const auto* native = entry.sourceDocument.find("native"); // 唯一原生现场文档。
        const auto* target = native ? native->find("target") : nullptr; // 真实目标进程实例。
        const auto* thread = native ? native->find("thread") : nullptr; // 实际观察线程实例。
        const auto pid = Number(target, "pid"); // 原生PID，而非API报头调用方。
        const auto tid = Number(thread, "tid"); // 原生TID，而非请求入口推定值。
        if (!pid)
        {
            return {};
        }
        auto result = Node(pid, Number(target, "creationFileTime"), tid,
            Number(thread, "creationFileTime"), HistoryKey(entry)); // 同一原生来源内冻结实例。
        // 新资料自带PID及创建时间，必须与原生target强身份相同才用于节点名称。
        const auto* image = target ? target->find("processImage") : nullptr;
        const auto creation = Number(target, "creationFileTime");
        if (image && pid <= UINT32_MAX && creation)
        {
            const auto captured = evidence::ReadCapturedProcessImage(*image,
                static_cast<std::uint32_t>(pid), creation);
            if (captured)
            {
                result.name = QString::fromStdString(captured->name);
            }
        }
        if (result.name.isEmpty())
        {
            result.name = SavedName(target); // 兼容原生target自身既有名称，不借用其它实例资料。
        }
        return result;
    }

    // 将现有Qt原行适配到共享请求归一器，避免在图内重写五类成功请求规则。
    detection::ArchivedGraphRecord RequestRecord(const SegmentRow& row)
    {
        detection::ArchivedGraphRecord record; // 只复制归一函数需要的原始字段。
        record.headerPid = row.pid;
        record.headerTid = row.tid;
        if (!row.archivedApi)
        {
            return record;
        }
        const auto& api = *row.archivedApi; // 当前行实际解码的独立协议。
        record.operation = api.api.toStdString();
        // 视图字段只能指向静态文本，不能借用QString转换产生的临时std::string。
        for (const auto family : {"thread-create", "apc-queue", "thread-context", "thread-resume", "context-restore-request", "callback-entry"})
        {
            if (api.family == QLatin1StringView(family))
            {
                record.apiFamily = family;
                record.apiCategory = "thread";
                break;
            }
        }
        record.apiInjection = api.apiTransfer;
        record.apiOutcome = api.apiTransferOutcome;
        record.apiApc = api.apiApc;
        record.apcOutcome = api.apcOutcome;
        record.apiContext = api.apiContext;
        record.contextOutcome = api.contextOutcome;
        record.apiContextRestore = api.apiContextRestore; // 独立AACR1字段，不能归入AACT1已接受请求。
        record.apiCallbackEntry = api.apiCallbackEntry; // 正式历史值直接传递，图中不重读packet。
        record.apiThreadResume = api.apiThreadResume;
        record.threadResumeOutcome = api.resumeOutcome;
        return record;
    }

    // 原请求自身的目标字段是事实，不要求执行成功；有效位和稳定实例必须齐全。
    // 不满足共享成功请求归一时，仍可显示失败/未知请求，但永远只用虚线。
    template<typename Fields>
    bool TypedRequest(const SegmentRow& row, const Fields& fields, quint64 stableMask,
        bool hasThread, int kind, PropagationRelation& result)
    {
        if (!row.pid || !*row.pid || (fields.flags & stableMask) != stableMask ||
            !fields.actorCreationFileTime || !fields.targetPid || !fields.targetCreationFileTime)
        {
            return false;
        }
        result.kind = kind;
        result.actor = Node(*row.pid, fields.actorCreationFileTime, 0, 0, result.key);
        result.target = Node(fields.targetPid, fields.targetCreationFileTime, 0, 0, result.key);
        ApplyRowImageName(*result.actor, row);
        ApplyRowImageName(*result.target, row);
        // 所有线程请求协议均使用独立的线程身份有效位，不从非零TID反推有效。
        if constexpr (requires { fields.targetTid; fields.targetThreadCreationFileTime; })
        {
            if (hasThread && fields.targetTid && fields.targetThreadCreationFileTime)
            {
                result.target = Node(fields.targetPid, fields.targetCreationFileTime,
                    fields.targetTid, fields.targetThreadCreationFileTime, result.key);
                ApplyRowImageName(*result.target, row);
            }
        }
        return true;
    }

    // 输入真实原行，输出一条有明确实例的请求；API导出名只作为原文标签。
    std::optional<PropagationRelation> Request(const SegmentRow& row)
    {
        if (!row.archivedApi)
        {
            return {};
        }
        PropagationRelation result; // 待发布的请求，不提前添加执行观察。
        result.packet = RowAnchor(row);
        result.key = PacketKey(*result.packet);
        result.api = row.archivedApi->api;
        if (row.archivedApi->apiNativeProcessCreate)
        {
            // kind5只表示creator创建出的子进程；请求parent和继承parent不冒充creator。
            const auto& fields = *row.archivedApi->apiNativeProcessCreate; // 正式ANPC1原字段。
            const auto required = evidence::NativeCreateCreatorProcess | evidence::NativeCreateTargetProcess; // 两端强身份。
            if (evidence::ApiNativeProcessCreateCallOutcome(fields) != evidence::ApiNativeProcessCreateOutcome::Succeeded ||
                (fields.flags & required) != required || !row.pid || *row.pid != fields.creatorPid)
            {
                return {}; // 缺身份或失败仍可打开原包详情，不从名称反推关系。
            }
            result.kind = 5;
            result.actor = Node(fields.creatorPid, fields.creatorCreationFileTime, 0, 0, result.key);
            result.target = Node(fields.targetPid, fields.targetCreationFileTime, 0, 0, result.key);
            ApplyRowImageName(*result.actor, row);
            ApplyRowImageName(*result.target, row);
            return result; // 创建关系不等于执行或Ready，初始线程不转成执行候选。
        }
        if (row.archivedApi->apiProcessCreate)
        {
            // kind5独立表达成功创建的父子进程关系；初始线程不成为远程线程或执行请求。
            const auto creation = ExtractOfflineProcessCreation(row); // 与段内拓扑收集共用成功及强身份判据。
            if (creation)
            {
                result.kind = 5;
                result.actor = Node(creation->second.actor.first, creation->second.actor.second, 0, 0, result.key);
                result.target = Node(creation->first.first, creation->first.second, 0, 0, result.key);
                ApplyRowImageName(*result.actor, row);
                ApplyRowImageName(*result.target, row);
                return result;
            }
            return {}; // 缺完整创建身份时仍可查看原包详情，但不画父子关系。
        }
        if (row.archivedApi->apiCallbackEntry)
        {
            const auto& fields = row.archivedApi->apiCallbackEntry->fields; // 注册者可为另一线程或相同TID旧代。
            result.kind = 7; // 图内kind6已属于AACR1；历史候选kind6不能直接复用。
            result.actor = Node(fields.registeringPid, fields.registeringProcessCreationFileTime,
                fields.registeringTid, fields.registeringThreadCreationFileTime, result.key);
            result.target = Node(fields.currentPid, fields.currentProcessCreationFileTime,
                fields.currentTid, fields.currentThreadCreationFileTime, result.key);
            ApplyRowImageName(*result.actor, row);
            ApplyRowImageName(*result.target, row);
            return result; // 未匹配native时仍仅表示进入前观察，不表示线程迁移因果。
        }
        if (row.archivedApi->apiContextRestore)
        {
            const auto& fields = *row.archivedApi->apiContextRestore; // 严格reader已核对当前强进程/线程身份。
            result.kind = 6; // 本图kind5已由进程创建占用；AACR1追加kind6，不改原键或布局。
            result.actor = Node(fields.currentPid, fields.currentProcessCreationFileTime, 0, 0, result.key);
            result.target = Node(fields.currentPid, fields.currentProcessCreationFileTime,
                fields.currentTid, fields.currentThreadCreationFileTime, result.key);
            ApplyRowImageName(*result.actor, row);
            ApplyRowImageName(*result.target, row);
            return result; // 只画原请求；独立原生观察仍由共享精确关联追加。
        }
        const auto normalized = detection::ReadNativeExecutionRequest(RequestRecord(row)); // 正式强实例归一。
        if (normalized)
        {
            result.kind = normalized->kind;
            result.actor = Node(normalized->actorPid, normalized->actorCreationFileTime, 0, 0, result.key);
            result.target = Node(normalized->targetPid, normalized->targetCreationFileTime,
                normalized->tid, normalized->threadCreationFileTime, result.key);
            ApplyRowImageName(*result.actor, row);
            ApplyRowImageName(*result.target, row);
            return result;
        }
        const auto& api = *row.archivedApi; // 失败/非入口类请求仍保留原有效位边界。
        if (api.apiTransfer)
        {
            const auto& fields = *api.apiTransfer; // 原写入或创建请求，不通过API名称分类。
            const int kind = fields.operation == evidence::ApiInjectionOperation::ThreadCreate ? 0 : 3;
            const auto required = evidence::ApiInjectionActorIdentity | evidence::ApiInjectionTargetIdentity |
                evidence::ApiInjectionTargetStable; // 原目标关系需要完整稳定进程实例。
            if (TypedRequest(row, fields, required, (fields.flags & evidence::ApiInjectionThreadIdentity) != 0, kind, result))
            {
                return result;
            }
        }
        if (api.apiApc && TypedRequest(row, *api.apiApc,
            evidence::ApiApcActorIdentity | evidence::ApiApcTargetIdentity | evidence::ApiApcTargetStable,
            (api.apiApc->flags & evidence::ApiApcThreadIdentity) != 0, 1, result))
        {
            return result;
        }
        if (api.apiContext && TypedRequest(row, *api.apiContext,
            evidence::ApiContextActorIdentity | evidence::ApiContextTargetIdentity | evidence::ApiContextTargetStable,
            (api.apiContext->flags & evidence::ApiContextThreadIdentity) != 0, 2, result))
        {
            return result;
        }
        if (api.apiThreadResume && TypedRequest(row, *api.apiThreadResume,
            evidence::ApiThreadResumeActorIdentity | evidence::ApiThreadResumeTargetIdentity | evidence::ApiThreadResumeTargetStable,
            (api.apiThreadResume->flags & evidence::ApiThreadResumeThreadIdentity) != 0, 4, result))
        {
            return result;
        }
        if (api.apiSectionMap && TypedRequest(row, *api.apiSectionMap,
            evidence::ApiSectionMapActorIdentity | evidence::ApiSectionMapTargetIdentity | evidence::ApiSectionMapTargetStable,
            false, 3, result))
        {
            return result;
        }
        if (api.apiMemoryLifecycle && TypedRequest(row, *api.apiMemoryLifecycle,
            evidence::ApiMemoryActorIdentity | evidence::ApiMemoryTargetIdentity | evidence::ApiMemoryTargetStable,
            false, 3, result))
        {
            return result;
        }
        return {};
    }
}

    // 单行投影直接复用图内的请求归一，保证报告与传播图对“目标是谁”的判断一致。
    std::optional<PropagationRelation> ProjectPropagationRequest(const SegmentRow& row)
    {
        return Request(row);
    }

    // 原owner与图共用实例键格式；纯值函数不查询现场、不将实例键当成会话授权。
    QString PropagationStrongInstanceKey(quint64 pid, quint64 processCreation,
        quint64 tid, quint64 threadCreation)
    {
        if (!pid || pid > UINT32_MAX || !processCreation || tid > UINT32_MAX ||
            (tid ? !threadCreation : threadCreation != 0))
        {
            return {};
        }
        return QStringLiteral("%1/%2/%3/%4")
            .arg(pid).arg(processCreation).arg(tid).arg(threadCreation);
    }

    // 输入完整快照与可选取消检查，输出原序关系草稿；坐标索引避免逐候选重扫同请求的全部观察。
    std::vector<PropagationRelation> ProjectPropagationGraph(const SegmentSnapshot& snapshot,
        const CancelCheck& isCanceled)
    {
        std::vector<PropagationRelation> result; // 当前完整窗口的请求及独立历史。
        QMap<QString, std::size_t> requests; // 精确原包坐标到结果索引，不按PID或API名匹配。
        QSet<QString> matchedHistory; // 已有请求边的历史，避免额外绘制相同独立观察。
        QSet<std::pair<std::size_t, QString>> matchedObservations; // 每个请求与原生物理身份独立去重，保留首次观察顺序。
        QMap<QString, QSet<quint64>> localEntries; // 完整请求前缀中的成功本地创建：强线程→真实请求入口。
        QMap<QString, const evidence::NativeExecutionHistoryEntry*> historyIndex; // 原生物理身份索引。
        std::map<std::tuple<quint64, quint64, quint64, quint64, QString>, std::size_t> creations; // 按强父子及API合并重复包。
        const auto creationKey = [](const PropagationRelation& relation) {
            return std::make_tuple(relation.actor->pid, relation.actor->processCreation,
                relation.target->pid, relation.target->processCreation, relation.api);
        }; // 只由kind5完整实例调用，不影响原生请求匹配。
        for (const auto& [instance, entry] : snapshot.processImages)
        {
            for (const auto& [identity, fact] : entry.creations)
            {
                PropagationRelation relation; // 已验证创建事实不授予执行或控制资格。
                relation.kind = 5;
                relation.packet = fact.source.anchor;
                relation.key = PacketKey(fact.source.anchor);
                relation.api = fact.api;
                relation.actor = Node(fact.actor.first, fact.actor.second, 0, 0, relation.key);
                relation.target = Node(instance.first, instance.second, 0, 0, relation.key);
                const auto index = result.size(); // 代表真包固定为首次成功提交的坐标。
                creations.emplace(creationKey(relation), index);
                requests.insert(relation.key, index);
                result.push_back(std::move(relation));
            }
        }
        for (const auto& entry : snapshot.nativeExecution.observations)
        {
            if (isCanceled && isCanceled())
            {
                return {}; // 原读取已取消，不继续构建全历史索引或发布半份关系。
            }
            historyIndex.insert(HistoryKey(entry), &entry);
        }
        const auto appendRequest = [&](const SegmentRow& row) -> std::optional<std::size_t> {
            const auto key = PacketKey(RowAnchor(row)); // 当前原包完整坐标。
            const auto existing = requests.constFind(key); // 同请求可能出现在多个既有投影窗口。
            if (existing != requests.cend())
            {
                return existing.value();
            }
            auto relation = Request(row); // 无明确目标的普通API不生成传播边。
            if (!relation)
            {
                return {};
            }
            if (relation->kind == 5)
            {
                const auto identity = creationKey(*relation); // 窗口原包与历史紧凑事实按相同关系去重。
                const auto found = creations.find(identity);
                if (found != creations.end())
                {
                    requests.insert(key, found->second);
                    return found->second;
                }
                creations.emplace(identity, result.size());
            }
            // 同一强进程内创建线程属于本地活动；原API和原生历史保留，传播图不展开此边。
            if (relation->kind == 0 && relation->actor && relation->target &&
                relation->actor->pid == relation->target->pid &&
                relation->actor->processCreation == relation->target->processCreation)
            {
                const auto local = detection::ReadNativeExecutionRequest(RequestRecord(row)); // 失败请求不授予历史过滤资格。
                if (local && local->kind == 0 && local->sameProcess)
                {
                    const auto thread = PropagationStrongInstanceKey(local->targetPid,
                        local->targetCreationFileTime, local->tid, local->threadCreationFileTime); // 完整四字段实例。
                    if (!thread.isEmpty())
                    {
                        localEntries[thread].insert(local->requestedAddress);
                    }
                }
                return {};
            }
            const auto index = result.size(); // 添加后保持稳定的值索引。
            requests.insert(key, index);
            result.push_back(std::move(*relation));
            return index;
        };
        for (const auto& row : snapshot.rows) // 包含尚未匹配执行的真实请求。
        {
            if (isCanceled && isCanceled())
            {
                return {};
            }
            appendRequest(row);
        }
        for (const auto& pair : snapshot.transferCandidates) // 主表外的创建请求仍属于保留窗口。
        {
            if (isCanceled && isCanceled())
            {
                return {};
            }
            appendRequest(pair.threadCreate);
        }
        for (const auto& pair : snapshot.apcTransferCandidates) // 保留窗口外的APC原请求。
        {
            if (isCanceled && isCanceled())
            {
                return {};
            }
            appendRequest(pair.queue);
        }
        for (const auto& pair : snapshot.contextTransferCandidates) // 保留窗口外的上下文原请求。
        {
            if (isCanceled && isCanceled())
            {
                return {};
            }
            appendRequest(pair.context);
        }
        for (const auto& request : snapshot.sectionMapRequests) // 范围和独立入口共用已有原请求窗口。
        {
            if (isCanceled && isCanceled())
            {
                return {};
            }
            appendRequest(request.row);
        }
        // 写入链/独立入口可能已超出主事件表窗口，复用投影保留的原行。
        for (const auto& candidate : snapshot.nativeExecution.candidates)
        {
            if (isCanceled && isCanceled())
            {
                return {};
            }
            const auto index = appendRequest(candidate.request); // 不丢失窗口外可选择的请求。
            evidence::NativeExecutionHistoryEntry entry; // 来源文档完整保留供主协调详情接线。
            entry.nativeOrdinal = candidate.nativeOrdinal;
            entry.nativeSequence = candidate.nativeSequence;
            entry.nativeRecordOffset = candidate.nativeRecordOffset;
            entry.nativeSha256 = candidate.nativeSha256;
            entry.sourceDocument = candidate.sourceDocument;
            if (!index)
            {
                // 被隐藏的本地线程创建及其匹配观察一并不入图，避免从独立历史再次长出线程节点。
                const auto local = Request(candidate.request); // 只核对原调用强身份，不影响历史源文档。
                if (local && local->kind == 0 && local->actor && local->target &&
                    local->actor->pid == local->target->pid &&
                    local->actor->processCreation == local->target->processCreation)
                {
                    matchedHistory.insert(HistoryKey(entry));
                }
                continue;
            }
            // 有独立历史原项时优先原文档，回调与既有历史详情保持完全相同来源形状。
            const auto historyKey = HistoryKey(entry); // 与SameNativeExecutionHistory相同的四项完整物理身份。
            const auto original = historyIndex.constFind(historyKey); // 借用同快照已核验原文档。
            if (original != historyIndex.cend())
            {
                entry = *original.value();
            }
            auto& relation = result[*index]; // 已经由共享核心精确匹配的请求。
            const auto observationKey = std::make_pair(*index, historyKey); // 同观察可分别属于不同原请求，不能全局合并。
            if (!matchedObservations.contains(observationKey))
            {
                relation.observations.push_back(entry);
                matchedObservations.insert(observationKey);
            }
            matchedHistory.insert(historyKey);
            const auto target = HistoryNode(entry); // 只补充同一强实例已采名称，不替换请求身份。
            if (target && relation.target && target->key == relation.target->key && !target->name.isEmpty())
            {
                relation.target->name = target->name;
            }
        }
        for (const auto& entry : snapshot.nativeExecution.observations) // 未匹配API的历史也能独立查看。
        {
            if (isCanceled && isCanceled())
            {
                return {};
            }
            if (matchedHistory.contains(HistoryKey(entry)))
            {
                continue;
            }
            const auto target = HistoryNode(entry); // 仍使用原生真实目标，不按当前PID或登记顺序判断创建者。
            const auto local = target && target->tid ? localEntries.constFind(target->key) : localEntries.cend();
            if (local != localEntries.cend())
            {
                const auto* native = entry.sourceDocument.find("native"); // 已由读侧核验的原文，不改归档。
                const auto kind = Text(native, "kind"); // 仅本地创建相关类型；栈、单步、写页等不随线程一并隐藏。
                const auto observation = Text(native, "observation"); // 保持执行入口与CREATE停止的不同含义。
                const bool execution = kind.starts_with("native-execution-v") &&
                    (observation == "execution-enter-attempt" || observation == "instruction-completed") &&
                    local->contains(Number(native, "instructionAddress")); // 地址继续沿用原精确关联边界。
                // 成功本地创建已返回这一强线程出生身份；CREATE描述其出生，不借调试器报告的入口代替请求入口。
                const bool created = (kind == "native-debug-thread-entry-v1" || kind == "native-debug-thread-entry-v2") &&
                    observation == "thread-create-stop";
                // Continue读侧已沿createEvidence段号/序号/摘要核验原CREATE及同强线程；不依赖512候选窗口。
                const auto* source = native ? native->find("createEvidence") : nullptr; // 原CREATE的精确归档引用。
                const bool continued = kind == "native-debug-thread-continue-v1" &&
                    observation == "thread-create-continue-result" && Number(source, "segmentOrdinal") &&
                    Number(source, "recordSequence") && !Text(source, "sha256").empty();
                if (execution || created || continued)
                {
                    continue; // 只过滤图上的本地创建观察，事件表和原生历史详情仍保留原记录。
                }
            }
            PropagationRelation relation; // 只有观察标记，没有伪造的请求或调用方边。
            relation.key = QStringLiteral("native/") + HistoryKey(entry);
            relation.target = target;
            relation.observations.push_back(entry);
            result.push_back(std::move(relation));
        }
        // 没有传播请求的普通根进程仍须可选；先收集已有进程节点，避免为同一强实例重复创建来源项。
        QSet<QString> representedProcesses; // 仅以PID及创建代次去重，线程节点的所属进程由现有画布绘制。
        const auto rememberProcess = [&](const std::optional<PropagationNode>& node)
        {
            if (node)
            {
                const auto key = PropagationStrongInstanceKey(node->pid, node->processCreation); // 不借弱PID补造身份。
                if (!key.isEmpty())
                {
                    representedProcesses.insert(key);
                }
            }
        };
        for (const auto& relation : result)
        {
            if (isCanceled && isCanceled())
            {
                return {};
            }
            rememberProcess(relation.actor);
            rememberProcess(relation.target);
        }
        for (const auto& [instance, entry] : snapshot.processImages)
        {
            const auto key = PropagationStrongInstanceKey(instance.first, instance.second); // 无名强来源同样保留。
            if (!entry.source || key.isEmpty() || representedProcesses.contains(key))
            {
                continue; // image-only不是来源证据，不能虚构可定位根节点。
            }
            PropagationRelation source; // 独立来源只提供原包锚点，不补父子边。
            source.key = QStringLiteral("source/") + key;
            source.kind = -2;
            source.actor = Node(instance.first, instance.second, 0, 0, source.key);
            source.packet = entry.source->anchor;
            result.push_back(std::move(source));
            representedProcesses.insert(key);
        }
        for (const auto& row : snapshot.rows)
        {
            if (isCanceled && isCanceled())
            {
                return {};
            }
            if (!row.pid || !row.processCreationFileTime)
            {
                continue; // ETW头PID等弱提示不能成为跨记录合并的进程节点。
            }
            const auto key = PropagationStrongInstanceKey(*row.pid, *row.processCreationFileTime); // 原行已核验的强实例。
            if (key.isEmpty() || representedProcesses.contains(key))
            {
                continue;
            }
            PropagationRelation source; // 纯来源记录只提供原包定位；没有目标、执行观察或传播成功声明。
            source.key = QStringLiteral("source/") + key;
            source.kind = -2;
            source.actor = Node(*row.pid, *row.processCreationFileTime, 0, 0, source.key);
            ApplyRowImageName(*source.actor, row);
            source.packet = RowAnchor(row);
            result.push_back(std::move(source));
            representedProcesses.insert(key);
        }
        // 同一采样内汇总强进程实例的真实名称，统一补到各链路及其线程节点。
        QMap<QString, QString> processNames; // PID与创建代次索引，不按当前PID查询或弱头归并。
        const auto rememberName = [&](quint64 pid, quint64 creation, const QString& name)
        {
            const auto key = PropagationStrongInstanceKey(pid, creation); // 线程共用所属进程名称。
            if (!key.isEmpty() && !name.isEmpty() && !processNames.contains(key))
            {
                processNames.insert(key, name);
            }
        };
        const auto rememberRow = [&](const SegmentRow& row)
        {
            if (row.pid && row.processCreationFileTime)
            {
                rememberName(*row.pid, *row.processCreationFileTime, row.processName);
            }
            if (row.archivedApi && row.archivedApi->targetProcessImage)
            {
                const auto& image = *row.archivedApi->targetProcessImage; // 共享读侧已按同包创建目标核对。
                rememberName(image.pid, image.creationFileTime, QString::fromStdString(image.name));
            }
        };
        // 输入索引已在后台逐段核验后冻结，覆盖表窗外来源和创建目标；不复制窗口外事件。
        for (const auto& [instance, image] : snapshot.processImages)
        {
            if (isCanceled && isCanceled())
            {
                return {};
            }
            if (image.image)
            {
                rememberName(instance.first, instance.second, QString::fromStdString(image.image->name));
            }
        }
        for (const auto& row : snapshot.rows)
        {
            if (isCanceled && isCanceled())
            {
                return {};
            }
            rememberRow(row);
        }
        for (const auto& relation : result)
        {
            if (isCanceled && isCanceled())
            {
                return {};
            }
            for (const auto* node : {&relation.actor, &relation.target}) // 包括表窗外请求及独立原生历史。
            {
                if (*node)
                {
                    rememberName((*node)->pid, (*node)->processCreation, (*node)->name);
                }
            }
        }
        for (auto& relation : result)
        {
            if (isCanceled && isCanceled())
            {
                return {};
            }
            for (auto* node : {&relation.actor, &relation.target}) // 只填空名称，不改节点、边或控制资格。
            {
                if (*node && (*node)->name.isEmpty())
                {
                    (*node)->name = processNames.value(PropagationStrongInstanceKey((*node)->pid, (*node)->processCreation));
                }
            }
        }
        return result;
    }
}
