#include "BehaviorAnalysisProjectProblem.h"

#include "../Internationalization/LanguageManager.h"

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;

    // WhatHappened 作用：返回“发生了什么”的半句，%1 已替换为出问题的文件或文件夹。
    // 入参 problem：读取回执；返回：当前语言的说明。
    QString WhatHappened(const ReadProblem& problem)
    {
        const QString& file = problem.relativeFile; // 显示用文件名或文件夹路径。
        switch (problem.reason)
        {
        case ReadReason::NotFound:
            return sourceText(QStringLiteral("找不到 %1。")).arg(file);
        case ReadReason::FolderExists:
            return sourceText(QStringLiteral("文件夹 %1 已存在。")).arg(file);
        case ReadReason::AccessDenied:
            return sourceText(QStringLiteral("没有权限访问 %1。")).arg(file);
        case ReadReason::InUse:
            return sourceText(QStringLiteral("%1 正被其它程序占用。")).arg(file);
        case ReadReason::NotLocal:
            return sourceText(QStringLiteral("项目必须放在本机磁盘上。"));
        case ReadReason::Link:
            return sourceText(QStringLiteral("项目路径中有符号链接、联接目录或别名盘符。"));
        case ReadReason::WrongFile:
            return sourceText(QStringLiteral("选中的文件不是行为分析项目。"));
        case ReadReason::LineEnding:
            return sourceText(QStringLiteral("%1 的换行符或编码被改动过。")).arg(file);
        case ReadReason::TooLarge:
            return sourceText(QStringLiteral("%1 超过读取上限。")).arg(file);
        case ReadReason::VersionTooNew:
            return sourceText(QStringLiteral("%1 来自更新版本的 KSword。")).arg(file);
        case ReadReason::HashMismatch:
            return sourceText(QStringLiteral("%1 的内容与记录的校验值不一致。")).arg(file);
        case ReadReason::Corrupt:
            return sourceText(QStringLiteral("%1 的内容格式不正确。")).arg(file);
        case ReadReason::Changed:
            return sourceText(QStringLiteral("读取期间项目被修改。"));
        case ReadReason::Interrupted:
            return sourceText(QStringLiteral("项目上次的写入没有完成。"));
        case ReadReason::None:
            break;
        }
        // 没有细分原因时按状态给出通用说明。
        switch (problem.status)
        {
        case ReadStatus::Invalid:
            return sourceText(QStringLiteral("%1 的内容无效。")).arg(file);
        case ReadStatus::Unsupported:
            return sourceText(QStringLiteral("不支持 %1 的版本或类型。")).arg(file);
        default:
            return sourceText(QStringLiteral("无法读取 %1。")).arg(file);
        }
    }

    // WhatToDo 作用：返回“怎么办”的半句。
    // 入参 problem：读取回执；scope：失败所在操作；返回：当前语言的建议。
    QString WhatToDo(const ReadProblem& problem, ProjectProblemScope scope)
    {
        switch (problem.reason)
        {
        case ReadReason::NotFound:
            return scope == ProjectProblemScope::Sample
                ? sourceText(QStringLiteral("采样文件可能已被删除，请重新读取项目。"))
                : sourceText(QStringLiteral("确认项目文件夹没有被移动或删除后重试。"));
        case ReadReason::FolderExists:
            return sourceText(QStringLiteral("换一个项目名称，或用“打开项目”打开它。"));
        case ReadReason::AccessDenied:
            return scope == ProjectProblemScope::CreateProject
                ? sourceText(QStringLiteral("换一个有写入权限的父文件夹，或以管理员身份运行 KSword。"))
                : sourceText(QStringLiteral("以管理员身份运行 KSword，或检查文件夹权限后重试。"));
        case ReadReason::InUse:
            return sourceText(QStringLiteral("等待监控结束或关闭占用它的程序后重试。"));
        case ReadReason::NotLocal:
            return sourceText(QStringLiteral("把项目复制到本机磁盘后再打开。"));
        case ReadReason::Link:
            return sourceText(QStringLiteral("改用项目文件夹的实际路径。"));
        case ReadReason::WrongFile:
            return sourceText(QStringLiteral("请选择项目文件夹里的 project.ksaproj。"));
        case ReadReason::LineEnding:
        case ReadReason::TooLarge:
        case ReadReason::HashMismatch:
        case ReadReason::Corrupt:
            return sourceText(QStringLiteral("文件可能被编辑器或同步工具改动，请用原始备份替换后重试。"));
        case ReadReason::VersionTooNew:
            return sourceText(QStringLiteral("升级 KSword 后再打开。"));
        case ReadReason::Changed:
            return sourceText(QStringLiteral("稍后重新读取。"));
        case ReadReason::Interrupted:
            return sourceText(QStringLiteral("等待正在写入的监控结束后重试；仍失败时用备份替换。"));
        case ReadReason::None:
            break;
        }
        return scope == ProjectProblemScope::Sample
            ? sourceText(QStringLiteral("请重新读取采样。"))
            : sourceText(QStringLiteral("确认文件存在且没有被占用后重试。"));
    }
}

// 组合“发生了什么 + 怎么办（错误码）”；Ready 返回空串，取消返回固定短句。
QString DescribeProjectProblem(const ReadProblem& problem, ProjectProblemScope scope)
{
    if (problem.status == ReadStatus::Ready)
    {
        return {};
    }
    if (problem.status == ReadStatus::Canceled)
    {
        return sourceText(QStringLiteral("已取消读取。"));
    }
    QString text = WhatHappened(problem) + WhatToDo(problem, scope); // 两个半句都以句号结尾，直接相连。
    if (problem.nativeError != 0)
    {
        text += sourceText(QStringLiteral("（Win32 %1）")).arg(problem.nativeError); // 原始码放在末尾。
    }
    return text;
}
}
