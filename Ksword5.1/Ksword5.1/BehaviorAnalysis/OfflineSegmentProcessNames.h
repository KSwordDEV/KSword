#pragma once

#include "OfflineSegmentReader.h"

namespace ks::behavior_analysis
{
    // 纯值读取同包typed成功创建与强身份；返回目标实例和紧凑关系，不查询现场或授予执行资格。
    std::optional<std::pair<SegmentProcessInstance, SegmentProcessCreation>>
        ExtractOfflineProcessCreation(const SegmentRow& row);
    // 扫描单段时调用；输入已解码API或ETW强报头原行及段内草稿，无返回值，不发布未核验资料。
    void RememberOfflineProcessNames(SegmentProcessImages& images, const SegmentRow& row);
    // 整段验证后调用；将段内索引并入同采样索引，同实例保留真名并补空路径，移交后草稿可销毁。
    void MergeOfflineProcessNames(SegmentProcessImages& images, SegmentProcessImages&& page);
    // 在读档工作线程调用；输入同一已核验采样快照，原位补齐同强实例行的已采名称。
    // 不查询现场、不补造创建代次，保留原坐标、时间和来源资格。
    void ResolveOfflineProcessNames(SegmentSnapshot& snapshot);
}
