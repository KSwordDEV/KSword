#pragma once

#include "OfflineSegmentReader.h"
#include "BehaviorAnalysisPropagationProjection.h"

#include <QString>
#include <cstddef>

namespace ks::behavior_analysis
{
    // PropagationNodeLabel：
    // - 作用：生成节点上显示的两行文字：“PID 1234 · TID 5678”与进程名；
    // - 调用：关系图节点文字、节点菜单标题（把换行换成“ · ”）；
    // - 入参 node：关系图节点；
    // - 返回：两行文字；没有记录进程名时第二行写“名称未记录”。
    QString PropagationNodeLabel(const PropagationNode& node);

    // PropagationNodeTimeText：
    // - 作用：生成节点的启动时间说明，进程一行、线程再加一行；
    // - 调用：节点悬停提示；
    // - 入参 node：关系图节点；
    // - 返回：“进程启动于 …”等多行文字；时间缺失时写“未记录”。
    QString PropagationNodeTimeText(const PropagationNode& node);

    // PropagationRelationKindText：
    // - 作用：把关系图内部的关系类型编号翻译成界面短词（如“远程创建线程”）；
    // - 调用：关系图画边标签、悬停提示时调用；
    // - 入参 kind：PropagationRelation::kind（0..7，-1 只有执行记录，-2 只有来源）；
    // - 返回：当前语言的短词；未知编号返回“其他调用”。
    QString PropagationRelationKindText(int kind);

    // PropagationEdgeEntryText：
    // - 作用：生成一条线上某一类调用的标签，例如“远程创建线程 ×3（CreateRemoteThread）”；
    // - 调用：关系图分组画线时，对每个“类型 + API”组合调用一次；
    // - 入参 kind：关系类型编号；api：原调用的导出名，可为空；count：该组合出现次数；
    // - 返回：当前语言的标签文字；api 为空时省略括号部分。
    QString PropagationEdgeEntryText(int kind, const QString& api, std::size_t count);

    // PropagationLocalTimeText：
    // - 作用：把 FILETIME（1601 起的 100ns 计数）转成本地时间 yyyy-MM-dd HH:mm:ss；
    // - 调用：节点悬停提示、复制全部标识时调用，原始数值只放复制内容；
    // - 入参 fileTime：FILETIME 原值；
    // - 返回：本地时间文字；0、早于 1970 年或越界时返回空串。
    QString PropagationLocalTimeText(quint64 fileTime);

    // PropagationFileStateText：
    // - 作用：把落地文件的保存状态翻译成“已保存 / 读取中 / 失败：原因（Win32 N）”；
    // - 调用：文件节点的文字、悬停提示和导出项禁用原因；
    // - 入参 artifact：采样中保存的落地文件记录；
    // - 返回：当前语言的状态文字，原始错误码放在末尾括号里。
    QString PropagationFileStateText(const Ksword::BehaviorAnalysis::FileArtifact& artifact);

    // PropagationFileOperationText：
    // - 作用：把落地文件的来源动作翻译成线上的短标签（写入文件 / 复制文件）；
    // - 调用：关系图画“进程 → 文件”线时调用；
    // - 入参 artifact：采样中保存的落地文件记录；
    // - 返回：当前语言的短标签。
    QString PropagationFileOperationText(const Ksword::BehaviorAnalysis::FileArtifact& artifact);
}
