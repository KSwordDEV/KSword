#pragma once

#include "OfflineSegmentReader.h"

namespace ks::behavior_analysis
{
    // 后台读档任务追加同采样文件元数据；失败保留已核验前缀，不改变主流状态。
    void AppendOfflineFileArtifacts(SegmentSnapshot& snapshot, const SampleRequest& expected,
        const CancelCheck& isCanceled);
}
