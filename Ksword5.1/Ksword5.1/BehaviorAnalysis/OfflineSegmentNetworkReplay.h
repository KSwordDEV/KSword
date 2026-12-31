#pragma once

#include "OfflineSegmentReader.h"

namespace ks::behavior_analysis
{
// 后台输入冻结采样及主流结果，把同采样已发布网络包接入原事件模型；取消时清空本轮结果。
void AppendOfflineNetworkReplay(SegmentSnapshot& snapshot, const SampleRequest& expected,
    const CancelCheck& isCanceled, quint64 maxSegments, const SegmentRowWindow& window);
}
