#pragma once

#include "OfflineSegmentReader.h"

#include <optional>

namespace ks::behavior_analysis
{
    // RememberOfflineObject：
    // - 作用：从一行已核验记录登记“进程对象编号 → 进程实例”到本段草稿；
    // - 来源：只接受网络流记录，且归属为已确认实例、对象编号/PID/创建时间三者俱全；其它记录直接忽略；
    // - 调用：读侧逐条处理记录时调用（窗口淘汰前），整段核验通过后再用 MergeOfflineObjects 提交；
    // - 入参 objects：本段草稿；row：刚投影出的记录行；无返回值。
    void RememberOfflineObject(SegmentObjectDictionary& objects, const SegmentRow& row);

    // MergeOfflineObjects：
    // - 作用：把整段核验通过的草稿并入采样字典；同一编号对应到不同实例时记为冲突并从字典移出；
    // - 调用：与 MergeOfflineProcessNames 在同一位置调用，坏段不调用；
    // - 入参 objects：采样字典；page：本段草稿，调用后不再使用；无返回值。
    void MergeOfflineObjects(SegmentObjectDictionary& objects, SegmentObjectDictionary&& page);

    // ResolveOfflineObjectNames：
    // - 作用：用同采样已核验的进程名索引（processImages），按 PID + 创建时间精确匹配，给字典补名称和路径；
    // - 调用：读档工作线程在 ResolveOfflineProcessNames 之后调用；不查询现场；无返回值。
    void ResolveOfflineObjectNames(SegmentSnapshot& snapshot);

    // FindOfflineProcessObject：
    // - 作用：按采样内进程对象编号查进程实例；
    // - 返回：查不到、编号为 0 或编号有冲突时返回空指针；指针借用字典，字典存活期间有效。
    const SegmentObjectIdentity* FindOfflineProcessObject(const SegmentObjectDictionary& objects, quint64 objectId);

    // FindOfflineProcessObjectId：
    // - 作用：按进程实例（PID + 创建时间）反查唯一的对象编号，供关系图节点挂接对象菜单；
    // - 返回：恰好一个编号时返回该编号；没有或有多个编号时返回空。
    std::optional<quint64> FindOfflineProcessObjectId(const SegmentObjectDictionary& objects,
        quint32 pid, quint64 createTime100ns);
}
