#pragma once

#include "OfflineSegmentReader.h"

namespace ks::behavior_analysis
{
    // 后台读档任务追加同采样文件元数据；失败保留已核验前缀，不改变主流状态。
    // 失败时 snapshot.fileArtifactError 写入不依赖界面语言的编码串，显示时用 FileArtifactErrorText 翻译。
    void AppendOfflineFileArtifacts(SegmentSnapshot& snapshot, const SampleRequest& expected,
        const CancelCheck& isCanceled);

    // FileArtifactErrorText：
    // - 作用：把 snapshot.fileArtifactError 翻译成“无法读取落地文件记录：原因（Win32 N · 阶段码）”；
    // - 调用：GUI 线程显示状态时调用（关系图状态行、监控与事件页状态区）；
    // - 入参 stored：SegmentSnapshot::fileArtifactError 原值；
    // - 返回：当前语言的提示；stored 为空时返回空串。原始错误码放在末尾括号里。
    QString FileArtifactErrorText(const QString& stored);
}
