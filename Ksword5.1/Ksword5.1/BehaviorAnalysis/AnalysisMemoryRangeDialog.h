#pragma once

#include <QtGlobal>
#include <optional>

class QWidget;

namespace ks::behavior_analysis
{
    struct AnalysisMemoryRange
    {
        quint64 address = 0; // 用户确认的起始地址，不按当前列表选择自动替换。
        quint64 bytes = 0; // 需要导出的原始字节数。
    };

    // 输入冻结进程身份及可选已采范围，返回用户确认的范围；取消返回空，不执行现场读取。
    std::optional<AnalysisMemoryRange> RequestAnalysisMemoryRange(QWidget* parent, quint32 pid,
        quint64 creationTime, bool kernel, std::optional<AnalysisMemoryRange> initial = std::nullopt);
}
