#include "OfflineSegmentObjects.h"

#include <utility>

namespace ks::behavior_analysis
{
    namespace
    {
        // AddProcessObject：
        // - 作用：向字典登记一个编号；已登记为冲突的编号保持冲突，同编号不同实例转为冲突；
        // - 入参 objects：目标字典；objectId：非零编号；identity：同条记录给出的实例；无返回值。
        void AddProcessObject(SegmentObjectDictionary& objects, quint64 objectId, const SegmentObjectIdentity& identity)
        {
            if (objects.conflicts.contains(objectId))
            {
                return;
            }
            const auto existing = objects.processes.find(objectId); // 同编号已有的实例。
            if (existing == objects.processes.end())
            {
                objects.processes.emplace(objectId, identity);
                return;
            }
            // 同一编号对应两个实例说明来源不一致，两边都不采用。
            if (existing->second.pid != identity.pid || existing->second.createTime100ns != identity.createTime100ns)
            {
                objects.processes.erase(existing);
                objects.conflicts.insert(objectId);
                return;
            }
            // 同一实例重复出现时只补空名称和空路径，已有值不覆盖。
            if (existing->second.processName.isEmpty())
            {
                existing->second.processName = identity.processName;
            }
            if (existing->second.imagePath.isEmpty())
            {
                existing->second.imagePath = identity.imagePath;
            }
        }
    }

    void RememberOfflineObject(SegmentObjectDictionary& objects, const SegmentRow& row)
    {
        if (!row.network)
        {
            return;
        }
        using Attribution = ks::cli::behavior_analysis::archive::NetworkFlowMetadata::ProcessAttribution;
        const auto& flow = row.network->flow.observation; // 同一条网络流记录里的进程归属字段。
        if (flow.processAttribution != Attribution::VerifiedInstance || !flow.processObjectId ||
            *flow.processObjectId == 0 || flow.processId == 0 || flow.processCreatedUtc100ns == 0)
        {
            return; // 端口表或系统 PID 线索没有对象编号，也不具备强实例身份。
        }
        SegmentObjectIdentity identity; // 编号、PID、创建时间来自同一条记录。
        identity.pid = flow.processId;
        identity.createTime100ns = flow.processCreatedUtc100ns;
        // 网络读侧附带的映像资料只在 PID 与创建时间完全一致时采用。
        const auto& image = row.network->processImage; // 读侧按时间窗口匹配的映像资料，可为空。
        if (image && image->pid == identity.pid && image->creationFileTime == identity.createTime100ns)
        {
            identity.processName = QString::fromStdString(image->name);
            identity.imagePath = QString::fromStdString(image->imagePath);
        }
        AddProcessObject(objects, *flow.processObjectId, identity);
    }

    void MergeOfflineObjects(SegmentObjectDictionary& objects, SegmentObjectDictionary&& page)
    {
        // 草稿里的冲突编号同样作废采样字典里的同编号。
        for (const auto objectId : page.conflicts)
        {
            objects.processes.erase(objectId);
            objects.conflicts.insert(objectId);
        }
        for (auto& entry : page.processes)
        {
            AddProcessObject(objects, entry.first, entry.second);
        }
        page = {};
    }

    void ResolveOfflineObjectNames(SegmentSnapshot& snapshot)
    {
        for (auto& entry : snapshot.objects.processes)
        {
            auto& identity = entry.second; // 待补名称的字典条目。
            const auto image = snapshot.processImages.find({identity.pid, identity.createTime100ns}); // 精确强实例命中。
            if (image == snapshot.processImages.end() || !image->second.image)
            {
                continue;
            }
            if (identity.processName.isEmpty())
            {
                identity.processName = QString::fromStdString(image->second.image->name);
            }
            if (identity.imagePath.isEmpty())
            {
                identity.imagePath = QString::fromStdString(image->second.image->imagePath);
            }
        }
    }

    const SegmentObjectIdentity* FindOfflineProcessObject(const SegmentObjectDictionary& objects, quint64 objectId)
    {
        if (objectId == 0)
        {
            return nullptr;
        }
        const auto entry = objects.processes.find(objectId); // 冲突编号已从 processes 移出。
        return entry == objects.processes.end() ? nullptr : &entry->second;
    }

    std::optional<quint64> FindOfflineProcessObjectId(const SegmentObjectDictionary& objects,
        quint32 pid, quint64 createTime100ns)
    {
        if (pid == 0 || createTime100ns == 0)
        {
            return std::nullopt;
        }
        std::optional<quint64> found; // 第一个匹配的编号。
        for (const auto& entry : objects.processes)
        {
            if (entry.second.pid != pid || entry.second.createTime100ns != createTime100ns)
            {
                continue;
            }
            if (found)
            {
                return std::nullopt; // 同一实例对应多个编号时无法确定是哪一个。
            }
            found = entry.first;
        }
        return found;
    }
}
