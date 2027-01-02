#pragma once

#include "OfflineSegmentReader.h"

#include <QString>
#include <optional>
#include <vector>

namespace ks::behavior_analysis
{
    // 输入原owner已核验的PID/进程创建FILETIME，以及可选TID/线程创建FILETIME。
    // 返回与图节点完全相同的十进制实例键；缺身份或编号越界返回空，不能作为授权。
    // 进程传tid=0、threadCreation=0；线程必须同时提供非零TID和创建时间。
    QString PropagationStrongInstanceKey(quint64 pid, quint64 processCreation,
        quint64 tid = 0, quint64 threadCreation = 0);

    // 节点键同时包含进程和线程创建代次；弱来源使用原包坐标隔离，不能按PID合并。
    struct PropagationNode
    {
        QString key; // 本快照内稳定实例键，不向下一采样转移身份。
        quint64 pid = 0; // 原始字段声明的进程编号。
        quint64 processCreation = 0; // 对应进程创建FILETIME，缺失保持零。
        quint64 tid = 0; // 零为进程节点，非零为线程节点。
        quint64 threadCreation = 0; // 对应线程创建FILETIME，缺失保持零。
        QString name; // 原文档已采名称，绝不按PID查询现场。
    };

    // 一条原请求及其独立观察；实线只表达共享核心已经匹配，不表达因果。
    struct PropagationRelation
    {
        QString key; // 原包完整通道/段/序号，或独立原生来源身份。
        std::optional<PropagationNode> actor; // 原调用方进程；缺字段不补造。
        std::optional<PropagationNode> target; // 原目标线程或进程的实例。
        QString api; // 原包精确导出名，只用于标签，不参与关系判定。
        int kind = -1; // 0..4原执行、5进程创建、6 AACR1、7 AACB1；-1独立历史，-2来源。
        std::optional<SegmentRowAnchor> packet; // 原请求的物理选择坐标。
        std::vector<Ksword::Evidence::NativeExecutionHistoryEntry> observations; // 精确匹配的原生来源。
    };

    // 单行投影：输入一条已核验的原行，输出这条请求自身声明的发起方、目标与种类（与图内同一判据）；
    // 没有明确目标的普通 API、缺强身份或失败的创建请求返回空。报告按行判断“同一进程还是跨进程”时使用。
    std::optional<PropagationRelation> ProjectPropagationRequest(const SegmentRow& row);

    // 纯值投影：输入已核验快照，输出所有保留请求与独立历史，不发起I/O。
    // 执行请求归一复用ReadNativeExecutionRequest；图内kind5保持进程创建，AACR1独立映射为kind6。
    // isCanceled沿用原读档令牌；取消返回空草稿，调用方不得发布为成功空关系。
    std::vector<PropagationRelation> ProjectPropagationGraph(const SegmentSnapshot& snapshot,
        const CancelCheck& isCanceled = {});
}
