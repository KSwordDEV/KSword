#pragma once

#include "OfflineSegmentReader.h"

namespace ks::behavior_analysis
{
// 后台输入冻结采样及主流结果，把同采样已发布网络包接入原事件模型；取消时清空本轮结果。
// 同时把网络流里的对象编号并入 snapshot.objects，并写入采样登记时冻结的机器与启动标识。
// progress 可选：每个已核验的网络包计 1 条读取进度，不影响取消与发布判定。
// visitor 可选：每个网络段是一段，逐包 stage，整段及来源链核验通过才 commit；坏段、取消时 discard（见 OfflineRowVisitor）。
// fullStream 可选：“完整信息流”时网络记录不限 1024 条，也不再把主流与网络合计裁到 4096 行；默认与原行为一致。
void AppendOfflineNetworkReplay(SegmentSnapshot& snapshot, const SampleRequest& expected,
    const CancelCheck& isCanceled, quint64 maxSegments, const SegmentRowWindow& window,
    OfflineReadProgressCounter* progress = nullptr, const OfflineRowVisitor* visitor = nullptr,
    bool fullStream = false);
}
