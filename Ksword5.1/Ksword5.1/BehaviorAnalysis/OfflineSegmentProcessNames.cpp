#include "OfflineSegmentProcessNames.h"

#include <map>

namespace ks::behavior_analysis
{
    // 输入已由正式读侧验证的映像；强身份和名称俱全才登记，返回值为空。
    static void RememberImage(SegmentProcessImages& images,
        const Ksword::Evidence::CapturedProcessImage& image)
    {
        if (image.pid && image.creationFileTime && !image.name.empty())
        {
            auto& entry = images[{image.pid, image.creationFileTime}]; // 名称补齐不创建来源或父子事实。
            // 报头名允许没有路径；晚到的同实例真实路径只补空值，保留先前真名。
            if (!entry.image)
            {
                entry.image = image;
            }
            else if (entry.image->imagePath.empty() && !image.imagePath.empty())
            {
                entry.image->imagePath = image.imagePath;
            }
            // 详情只随每个进程的首条记录保存，后到的同实例资料只补空缺。
            if (!entry.image->details)
            {
                entry.image->details = image.details;
            }
        }
    }

    // 输入同段已解码原行，向调用方草稿登记来源和创建目标；不改变原行或发布快照。
    static void RememberRowImages(SegmentProcessImages& images, const SegmentRow& row)
    {
        // ETW创建代次只由同条有效headerProcessName设置；弱payload名称没有该强身份。
        if ((row.archivedApi || row.liveEtw) && row.pid && row.processCreationFileTime && !row.processName.isEmpty())
        {
            RememberImage(images, Ksword::Evidence::CapturedProcessImage{*row.pid, *row.processCreationFileTime,
                row.processImagePath.toStdString(), row.processName.toStdString(),
                row.archivedApi ? row.archivedApi->processDetails : Ksword::Evidence::CapturedProcessDetailsPtr()});
        }
        if (row.archivedApi && row.archivedApi->targetProcessImage)
        {
            RememberImage(images, *row.archivedApi->targetProcessImage); // 创建目标沿用同包独立强身份。
        }
    }

    // 同包成功判据供段草稿和图的窗口兼容路径共用；缺有效位或任一强代次时无结果。
    std::optional<std::pair<SegmentProcessInstance, SegmentProcessCreation>>
        ExtractOfflineProcessCreation(const SegmentRow& row)
    {
        namespace evidence = Ksword::Evidence;
        if (!row.archivedApi || !row.archivedApi->apiProcessCreate || !row.archivedApi->apiProcessCreateSucceeded)
        {
            return {};
        }
        const auto& fields = *row.archivedApi->apiProcessCreate; // typed创建者身份独立于行的名称资料。
        const auto required = evidence::ApiProcessCreateActorIdentity | evidence::ApiProcessCreateTargetIdentity;
        if (!row.pid || !*row.pid || (fields.flags & required) != required || !fields.actorCreationFileTime ||
            !fields.targetPid || !fields.targetCreationFileTime)
        {
            return {};
        }
        return std::make_pair(SegmentProcessInstance{fields.targetPid, fields.targetCreationFileTime},
            SegmentProcessCreation{{*row.pid, fields.actorCreationFileTime}, row.archivedApi->api,
                {RowAnchor(row), row.offset}});
    }

    // 仅正式读侧段草稿调用；普通强来源保首锚，创建关系按父实例及API去重，不保留整行。
    void RememberOfflineProcessNames(SegmentProcessImages& images, const SegmentRow& row)
    {
        RememberRowImages(images, row);
        if ((row.archivedApi || row.liveEtw) && row.pid && *row.pid && row.processCreationFileTime &&
            *row.processCreationFileTime)
        {
            auto& source = images[{*row.pid, *row.processCreationFileTime}].source; // 每个强实例最多一个来源。
            if (!source)
            {
                source = SegmentProcessSource{RowAnchor(row), row.offset};
            }
        }
        if (const auto creation = ExtractOfflineProcessCreation(row))
        {
            const auto& fact = creation->second; // 创建目标由外层map键保存，不复制目标正文。
            images[creation->first].creations.try_emplace(
                std::make_tuple(fact.actor.first, fact.actor.second, fact.api), fact);
        }
    }

    // 完整核验后调用：移动单段资料到采样索引；保留同实例真名，晚到真实路径只补空值，无返回值。
    void MergeOfflineProcessNames(SegmentProcessImages& images, SegmentProcessImages&& page)
    {
        images.merge(page); // 按强实例移交新节点，剩余节点均为同一强实例的重复资料。
        for (const auto& entry : page) // 剩余同实例资料仍可能提供先前报头名缺少的真实路径。
        {
            auto& target = images.at(entry.first); // 重复实例沿用先提交来源及关系代表包。
            if (entry.second.image)
            {
                RememberImage(images, *entry.second.image);
            }
            if (!target.source)
            {
                target.source = entry.second.source;
            }
            target.creations.insert(entry.second.creations.begin(), entry.second.creations.end());
        }
    }

    void ResolveOfflineProcessNames(SegmentSnapshot& snapshot)
    {
        namespace evidence = Ksword::Evidence;
        auto& images = snapshot.processImages; // 包括表窗外、整段核验后才提交的API及ETW强报头资料。
        const auto remember = [&](const std::optional<evidence::CapturedProcessImage>& image)
        {
            if (image)
            {
                RememberImage(images, *image);
            }
        };
        // ETW名称只从段内草稿提交；失败段的诊断行不得在最终回填阶段重新进入采样索引。
        for (const auto& row : snapshot.rows)
        {
            if (row.archivedApi)
            {
                RememberRowImages(images, row);
            }
        }
        // 候选自持原行，可能早已离开表窗；只聚合现有有限候选，不复制其它事件。
        for (const auto& candidate : snapshot.transferCandidates)
        {
            RememberRowImages(images, candidate.write);
            RememberRowImages(images, candidate.threadCreate);
        }
        for (const auto& candidate : snapshot.apcTransferCandidates)
        {
            RememberRowImages(images, candidate.write);
            RememberRowImages(images, candidate.queue);
        }
        // 上下文/独立入口及原生候选沿用各自已有的原包保留窗口。
        for (const auto& candidate : snapshot.contextTransferCandidates)
        {
            RememberRowImages(images, candidate.write);
            RememberRowImages(images, candidate.context);
        }
        for (const auto& request : snapshot.sectionMapRequests)
        {
            RememberRowImages(images, request.row);
        }
        for (const auto& candidate : snapshot.nativeExecution.candidates)
        {
            RememberRowImages(images, candidate.request);
            if (candidate.write)
            {
                RememberRowImages(images, *candidate.write);
            }
        }
        // 原生历史可覆盖API表窗外的子目标；仍只使用target自身已保存的映像对象。
        for (const auto& entry : snapshot.nativeExecution.observations)
        {
            const auto* native = entry.sourceDocument.find("native"); // 已核验原生文档。
            const auto* target = native ? native->find("target") : nullptr; // 当前历史实际进程。
            const auto* pid = target ? target->find("pid") : nullptr; // 无损读取目标编号。
            const auto* creation = target ? target->find("creationFileTime") : nullptr; // 原创建代次。
            std::uint64_t number = 0; // JSON中目标PID的验证缓冲。
            std::uint64_t time = 0; // JSON中创建时间的验证缓冲。
            if (pid && creation && pid->tryGetU64(number) && number <= UINT32_MAX &&
                creation->tryGetU64(time))
            {
                remember(evidence::ReadRecordedProcessImage(*target, static_cast<quint32>(number), time));
            }
        }
        // 输入同采样原行，原位补空名称；弱ETW报头不补创建代次，无返回值。
        const auto fill = [&images](SegmentRow& row)
        {
            if (!row.pid || !row.processCreationFileTime)
            {
                return;
            }
            const auto image = images.find({*row.pid, *row.processCreationFileTime}); // 精确强实例命中。
            if (image != images.end() && image->second.image)
            {
                if (row.processName.isEmpty())
                {
                    row.processName = QString::fromStdString(image->second.image->name);
                }
                // 已有报头名的行也能补路径，原行已记录的名称和路径均不覆盖。
                if (row.processImagePath.isEmpty())
                {
                    row.processImagePath = QString::fromStdString(image->second.image->imagePath);
                }
            }
        };
        for (auto& row : snapshot.rows)
        {
            fill(row);
        }
        // 详情也直接消费候选持有的原行；全部回填使用相同索引，不重新查进程。
        for (auto& candidate : snapshot.transferCandidates)
        {
            fill(candidate.write);
            fill(candidate.threadCreate);
        }
        for (auto& candidate : snapshot.apcTransferCandidates)
        {
            fill(candidate.write);
            fill(candidate.queue);
        }
        for (auto& candidate : snapshot.contextTransferCandidates)
        {
            fill(candidate.write);
            fill(candidate.context);
        }
        for (auto& request : snapshot.sectionMapRequests)
        {
            fill(request.row);
        }
        for (auto& candidate : snapshot.nativeExecution.candidates)
        {
            fill(candidate.request);
            if (candidate.write)
            {
                fill(*candidate.write);
            }
        }
    }
}
