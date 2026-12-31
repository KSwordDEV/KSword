#pragma once

// ============================================================
// BehaviorAnalysisProjectProblem.h
// 作用：把项目/采样读取失败（ReadProblem）翻成项目页显示的一句话：
//       “发生了什么 + 怎么办”，原生错误码放在末尾括号里。
// 调用方式：项目页状态行、按钮悬停提示和采样详情共用同一份说明，避免各处措辞不一致。
// ============================================================

#include "OfflineProjectReader.h"

#include <QString>

namespace ks::behavior_analysis
{
    // ProjectProblemScope：失败发生在哪一步，决定“怎么办”的写法。
    enum class ProjectProblemScope
    {
        OpenProject,   // 打开已有项目。
        CreateProject, // 新建项目。
        Sample         // 读取项目里的一项采样。
    };

    // DescribeProjectProblem 作用：返回当前语言的完整失败说明。
    // 入参 problem：读取回执；scope：失败所在的操作。
    // 返回：成功（Ready）时为空字符串；取消时为“已取消读取。”；其它为“发生了什么。怎么办。（错误码）”。
    QString DescribeProjectProblem(const ReadProblem& problem, ProjectProblemScope scope);
}
