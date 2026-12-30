#include "TaskbarRestartCoordinator.h"
#include "TaskbarLayoutSettings.h"

#include <QCoreApplication>
#include <QFileInfo>
#include <QProcess>
#include <QString>
#include <QStringList>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

namespace
{
    constexpr auto RestartAfterPidArgument = "--restart-after-pid";

    // successorArguments：输入接替实例应使用的形态；返回去掉旧接替参数与旧 --layout、再带上新参数的列表。
    QStringList successorArguments(const TaskbarLayoutMode successorLayout)
    {
        const QString restartArgument = QString::fromLatin1(RestartAfterPidArgument);
        const QStringList currentArguments = QCoreApplication::arguments();
        QStringList arguments;
        for (qsizetype argumentIndex = 1; argumentIndex < currentArguments.size(); ++argumentIndex)
        {
            if (currentArguments.at(argumentIndex) == restartArgument)
            {
                // 不把旧接替参数继续传给下一代；其后的 PID（若存在）一并丢弃。
                if (argumentIndex + 1 < currentArguments.size())
                {
                    ++argumentIndex;
                }
                continue;
            }
            arguments.append(currentArguments.at(argumentIndex));
        }

        // 接替实例明确带上形态：普通重启沿用本进程实际形态（Taskbar.ini 写不进去时也不会退回旧形态），
        // 切换形态时用新形态。先去掉最初命令行里的 --layout，避免旧值覆盖。
        arguments = TaskbarLayoutSettings::stripLayoutArguments(arguments);
        arguments.append(QString::fromLatin1(ks::taskbar_layout::kLayoutArgument));
        arguments.append(QString::fromLatin1(ks::taskbar_layout::ModeName(successorLayout)));
        arguments.append(restartArgument);
        arguments.append(QString::number(::GetCurrentProcessId()));
        return arguments;
    }

    bool requestedPredecessorPid(DWORD* predecessorPid)
    {
        if (predecessorPid == nullptr)
        {
            return false;
        }

        const QString restartArgument = QString::fromLatin1(RestartAfterPidArgument);
        const QStringList arguments = QCoreApplication::arguments();
        const qsizetype markerIndex = arguments.indexOf(restartArgument);
        if (markerIndex < 0)
        {
            *predecessorPid = 0;
            return true;
        }
        if (markerIndex + 1 >= arguments.size())
        {
            return false;
        }

        bool parsed = false;
        const qulonglong parsedPid = arguments.at(markerIndex + 1).toULongLong(&parsed, 10);
        if (!parsed || parsedPid == 0 || parsedPid > MAXDWORD ||
            parsedPid == ::GetCurrentProcessId())
        {
            return false;
        }

        *predecessorPid = static_cast<DWORD>(parsedPid);
        return true;
    }
}

bool TaskbarRestartCoordinator::scheduleAfterCurrentProcessExit()
{
    // 不改变形态的重启：沿用本进程实际运行的形态。
    return scheduleAfterCurrentProcessExit(TaskbarLayoutSettings::runningMode());
}

bool TaskbarRestartCoordinator::scheduleAfterCurrentProcessExit(const TaskbarLayoutMode successorLayout)
{
    const QString programPath = QCoreApplication::applicationFilePath();
    const QFileInfo programFileInfo(programPath);
    if (programPath.isEmpty() || !programFileInfo.isFile())
    {
        return false;
    }

    return QProcess::startDetached(
        programPath,
        successorArguments(successorLayout),
        programFileInfo.absolutePath());
}

bool TaskbarRestartCoordinator::waitForPredecessorIfRequested()
{
    DWORD predecessorPid = 0;
    if (!requestedPredecessorPid(&predecessorPid))
    {
        return false;
    }
    if (predecessorPid == 0)
    {
        return true;
    }

    HANDLE predecessorProcess = ::OpenProcess(SYNCHRONIZE, FALSE, predecessorPid);
    if (predecessorProcess == nullptr)
    {
        // startDetached 与 OpenProcess 之间旧进程可能已经完全退出；此时可以安全继续。
        return ::GetLastError() == ERROR_INVALID_PARAMETER;
    }

    const DWORD waitResult = ::WaitForSingleObject(predecessorProcess, INFINITE);
    ::CloseHandle(predecessorProcess);
    return waitResult == WAIT_OBJECT_0;
}
