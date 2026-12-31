// ============================================================
// NetworkQosProgramTarget.cpp
// 作用：
// 1) 实现“为此程序限速”的目标解析：PID → 程序完整路径，并核对 PID 是否已被复用；
// 2) 实现两处右键菜单共用的“为此程序限速”菜单项。
// ============================================================

#include "NetworkQosProgramTarget.h"

#include "../Internationalization/LanguageManager.h"

#include <QAction>
#include <QDir>
#include <QFileInfo>
#include <QIcon>
#include <QMenu>

#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

namespace
{
    // kSystemProcessId：System 进程的固定 PID，它没有对应的程序文件。
    constexpr std::uint32_t kSystemProcessId = 4U;

    // kImagePathBufferLength：读取程序路径的缓冲区字符数，覆盖 Windows 长路径上限。
    constexpr std::size_t kImagePathBufferLength = 32768U;

    // openFailureReason：
    // - 作用：把打开进程失败的 Win32 错误码翻译成用户能看懂的原因；
    // - 入参 errorCode：OpenProcess 失败后的 GetLastError；
    // - 返回：已翻译的原因文字，错误码放在末尾括号里。
    QString openFailureReason(const DWORD errorCode)
    {
        // ERROR_INVALID_PARAMETER：这个 PID 已经没有对应的进程。
        if (errorCode == ERROR_INVALID_PARAMETER)
        {
            return ks::i18n::sourceText(QStringLiteral("这个进程已经退出，读不到程序路径（错误 %1）"))
                .arg(errorCode);
        }
        // ERROR_ACCESS_DENIED：受保护进程或权限不足。
        if (errorCode == ERROR_ACCESS_DENIED)
        {
            return ks::i18n::sourceText(QStringLiteral("没有权限读取这个进程的程序路径，以管理员身份运行后重试（错误 %1）"))
                .arg(errorCode);
        }
        // 其它错误：只说明读不到，并附上错误码。
        return ks::i18n::sourceText(QStringLiteral("读不到这个进程的程序路径（错误 %1）"))
            .arg(errorCode);
    }
}

namespace ks::network_ui
{
    NetworkQosProgramTarget ResolveNetworkQosProgramTarget(
        const std::uint32_t processId,
        const QString& recordedProcessName)
    {
        // target：本次解析结果，失败分支只填原因并提前返回。
        NetworkQosProgramTarget target;
        target.processId = processId;

        // 1) PID 0 表示这一行没有归属进程；System 进程没有程序文件，Windows QoS 无法按程序匹配。
        if (processId == 0U)
        {
            target.unavailableReason = ks::i18n::sourceText(QStringLiteral("这一行没有记录所属进程，无法按程序限速"));
            return target;
        }
        if (processId == kSystemProcessId)
        {
            target.unavailableReason = ks::i18n::sourceText(QStringLiteral("系统进程没有程序文件，无法按程序限速"));
            return target;
        }

        // 2) 以最小权限打开进程；失败时按错误码说明原因。
        const HANDLE processHandle = ::OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION,
            FALSE,
            static_cast<DWORD>(processId));
        if (processHandle == nullptr)
        {
            target.unavailableReason = openFailureReason(::GetLastError());
            return target;
        }

        // 3) 读取 Windows 路径格式的程序完整路径（与“选择程序…”按钮填入的格式一致）。
        // pathBuffer：接收路径的缓冲区；pathLength：输入缓冲区字符数，输出实际字符数。
        std::vector<wchar_t> pathBuffer(kImagePathBufferLength, L'\0');
        DWORD pathLength = static_cast<DWORD>(pathBuffer.size());
        const BOOL queried = ::QueryFullProcessImageNameW(processHandle, 0, pathBuffer.data(), &pathLength);
        // queryError：读取失败时立刻保存错误码，避免关闭句柄后被覆盖。
        const DWORD queryError = queried != FALSE ? static_cast<DWORD>(ERROR_SUCCESS) : ::GetLastError();
        ::CloseHandle(processHandle);
        if (queried == FALSE || pathLength == 0U)
        {
            target.unavailableReason = ks::i18n::sourceText(QStringLiteral("读不到这个进程的程序路径（错误 %1）"))
                .arg(queryError);
            return target;
        }
        // imagePath：读到的完整路径；currentFileName：当前占用这个 PID 的程序文件名。
        const QString imagePath = QString::fromWCharArray(pathBuffer.data(), static_cast<qsizetype>(pathLength));
        const QString currentFileName = QFileInfo(imagePath).fileName();

        // 4) 发现 PID 复用：这一行记录的是完整的 exe 文件名、且与当前程序不同，说明原进程已退出。
        // recordedName：去掉首尾空白的记录名；R0 截断的名字不以 .exe 结尾，不参与核对。
        const QString recordedName = recordedProcessName.trimmed();
        if (recordedName.endsWith(QStringLiteral(".exe"), Qt::CaseInsensitive)
            && currentFileName.compare(recordedName, Qt::CaseInsensitive) != 0)
        {
            target.unavailableReason = ks::i18n::sourceText(
                QStringLiteral("PID %1 现在属于 %2，和这一行记录的 %3 对不上，原进程可能已经退出"))
                .arg(processId)
                .arg(currentFileName, recordedName);
            return target;
        }

        // 5) 解析成功：统一成反斜杠路径交给 QoS 页。
        target.imagePath = QDir::toNativeSeparators(imagePath);
        return target;
    }

    QAction* AddNetworkQosProgramAction(QMenu* menu, const NetworkQosProgramTarget& target)
    {
        if (menu == nullptr)
        {
            return nullptr;
        }

        // 1) 菜单项本身：图标沿用性能类图标，文字说明动作对象是“这个程序”。
        QAction* const action = menu->addAction(
            QIcon(QStringLiteral(":/Icon/process_performance.svg")),
            ks::i18n::sourceText(QStringLiteral("为此程序限速")));
        action->setEnabled(target.available());

        // 2) 悬停说明：可用时说明只预填、不写入系统；不可用时写明原因。
        if (target.available())
        {
            // programName：只显示文件名，完整路径会在 QoS 页的“应用路径”里看到。
            const QString programName = QFileInfo(target.imagePath).fileName();
            action->setToolTip(ks::i18n::sourceText(
                QStringLiteral("切到 QoS 管理页，为 %1 新建限速草稿；填好上行带宽上限并点击“保存策略”后才会写入系统"))
                .arg(programName));
        }
        else
        {
            action->setToolTip(target.unavailableReason);
        }

        // 3) 打开菜单悬停说明：灰显项的原因只能通过悬停看到。
        menu->setToolTipsVisible(true);
        return action;
    }
}
