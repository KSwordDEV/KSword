#pragma once

#include "OfflineSegmentReader.h"

namespace ks::behavior_analysis
{
// 后台输入冻结采样及主流结果，把同采样已发布网络包接入原事件模型；取消时清空本轮结果。
// 同时把网络流里的对象编号并入 snapshot.objects，并写入采样登记时冻结的机器与启动标识。
// progress 可选：每个已核验的网络包计 1 条读取进度，不影响取消与发布判定。
void AppendOfflineNetworkReplay(SegmentSnapshot& snapshot, const SampleRequest& expected,
    const CancelCheck& isCanceled, quint64 maxSegments, const SegmentRowWindow& window,
    OfflineReadProgressCounter* progress = nullptr);
}
