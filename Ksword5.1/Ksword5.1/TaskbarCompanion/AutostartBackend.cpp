#include "AutostartBackend.h"

#include "AutostartLocationCheck.h"
#include "../../../shared/usermode/KswordAutostart.h"
#include "../../../shared/usermode/KswordAutostartLaunchGuard.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>

#include <Windows.h>
#include <sddl.h>
#include <objbase.h>
#include <oleauto.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <taskschd.h>
#include <wrl/client.h>
// GetUserNameExW 所在的 secext.h 要求先选定安全接口族；已定义时不重复定义，避免宏重定义警告。
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <security.h>

#include <iterator>
#include <string>
#include <vector>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "taskschd.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "advapi32.lib")

namespace ks::autostart
{
    namespace
    {
        using Microsoft::WRL::ComPtr;
        namespace names = ks::autostart_names;

        // 等待提权命令（PowerShell / schtasks）结束的最长时间，包含用户阅读管理员确认框的时间。
        constexpr DWORD kElevatedCommandTimeoutMs = 180000;

        // ScopedComApartment：在当前工作线程初始化 COM，离开作用域时按需反初始化。
        // 线程已是其它套间模式时（RPC_E_CHANGED_MODE）继续使用现有套间，不做反初始化。
        class ScopedComApartment final
        {
        public:
            ScopedComApartment()
            {
                const HRESULT result = ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
                m_shouldUninitialize = SUCCEEDED(result);
            }
            ~ScopedComApartment()
            {
                if (m_shouldUninitialize)
                {
                    ::CoUninitialize();
                }
            }
            ScopedComApartment(const ScopedComApartment&) = delete;
            ScopedComApartment& operator=(const ScopedComApartment&) = delete;

        private:
            bool m_shouldUninitialize = false; // 本对象是否负责调用 CoUninitialize。
        };

        // ScopedBstr：持有一个 BSTR，离开作用域时释放。
        class ScopedBstr final
        {
        public:
            explicit ScopedBstr(const wchar_t* text)
                : m_value(::SysAllocString(text))
            {
            }
            ~ScopedBstr()
            {
                if (m_value != nullptr)
                {
                    ::SysFreeString(m_value);
                }
            }
            ScopedBstr(const ScopedBstr&) = delete;
            ScopedBstr& operator=(const ScopedBstr&) = delete;
            BSTR get() const
            {
                return m_value;
            }

        private:
            BSTR m_value = nullptr; // 分配的 BSTR，可能因内存不足为空。
        };

        // executableName：输入程序，返回其文件名。
        const wchar_t* executableName(const Target target)
        {
            switch (target)
            {
            case Target::MainProgram:
                return names::kMainExecutable;
            case Target::Hud:
                return names::kHudExecutable;
            case Target::Taskbar:
            default:
                return names::kTaskbarExecutable;
            }
        }

        // entryName：输入程序，返回 Run 值名与快捷方式名（不含扩展名）。
        const wchar_t* entryName(const Target target)
        {
            switch (target)
            {
            case Target::MainProgram:
                return names::kMainEntryName;
            case Target::Hud:
                return names::kHudEntryName;
            case Target::Taskbar:
            default:
                return names::kTaskbarEntryName;
            }
        }

        // taskName：输入程序，返回 \KSword 文件夹下的计划任务名。
        const wchar_t* taskName(const Target target)
        {
            switch (target)
            {
            case Target::MainProgram:
                return names::kMainTaskName;
            case Target::Hud:
                return names::kHudTaskName;
            case Target::Taskbar:
            default:
                return names::kTaskbarTaskName;
            }
        }

        // wideText：把 QString 转为以 0 结尾的宽字符串。
        std::wstring wideText(const QString& text)
        {
            return text.toStdWString();
        }

        // qtText：把宽字符常量转为 QString。
        QString qtText(const wchar_t* text)
        {
            return text != nullptr ? QString::fromWCharArray(text) : QString();
        }

        // samePath：比较两个路径是否指向同一位置（不区分大小写、忽略分隔符差异）。
        bool samePath(const QString& left, const QString& right)
        {
            if (left.isEmpty() || right.isEmpty())
            {
                return false;
            }
            const QString leftPath = QDir::cleanPath(QDir::fromNativeSeparators(left));
            const QString rightPath = QDir::cleanPath(QDir::fromNativeSeparators(right));
            return leftPath.compare(rightPath, Qt::CaseInsensitive) == 0;
        }

        // expandEnvironment：展开 %VAR% 形式的环境变量；展开失败时原样返回。
        QString expandEnvironment(const QString& text)
        {
            const std::wstring source = wideText(text);
            const DWORD needed = ::ExpandEnvironmentStringsW(source.c_str(), nullptr, 0);
            if (needed == 0)
            {
                return text;
            }
            std::wstring expanded(needed, L'\0');
            const DWORD written = ::ExpandEnvironmentStringsW(source.c_str(), expanded.data(), needed);
            if (written == 0 || written > needed)
            {
                return text;
            }
            // written 包含结尾的 0，去掉后再转换。
            expanded.resize(written - 1);
            return QString::fromStdWString(expanded);
        }

        // executableFromCommand：从命令行文本中取出程序路径。
        // 带引号时取引号内内容；不带引号时截到第一个 .exe；都不符合时返回整段文本。
        QString executableFromCommand(const QString& command)
        {
            const QString trimmed = expandEnvironment(command.trimmed());
            if (trimmed.startsWith(QLatin1Char('"')))
            {
                const qsizetype closingQuote = trimmed.indexOf(QLatin1Char('"'), 1);
                return closingQuote > 1 ? trimmed.mid(1, closingQuote - 1) : trimmed.mid(1);
            }
            const qsizetype executableEnd = trimmed.indexOf(QStringLiteral(".exe"), 0, Qt::CaseInsensitive);
            if (executableEnd >= 0)
            {
                return trimmed.left(executableEnd + 4);
            }
            return trimmed;
        }

        // readUserRegistryString：读取 HKCU 下的字符串值；返回 Win32 状态码，成功时写入 value。
        LSTATUS readUserRegistryString(const wchar_t* keyPath, const wchar_t* valueName, QString* value)
        {
            DWORD valueType = 0;
            DWORD byteSize = 0;
            const DWORD flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
            LSTATUS status = ::RegGetValueW(HKEY_CURRENT_USER, keyPath, valueName, flags, &valueType, nullptr, &byteSize);
            if (status != ERROR_SUCCESS)
            {
                return status;
            }
            // 缓冲区多留一个字符，保证即使值没有结尾 0 也能安全转换。
            std::vector<wchar_t> buffer(byteSize / sizeof(wchar_t) + 2, L'\0');
            DWORD bufferSize = static_cast<DWORD>(buffer.size() * sizeof(wchar_t));
            status = ::RegGetValueW(HKEY_CURRENT_USER, keyPath, valueName, flags, &valueType, buffer.data(), &bufferSize);
            if (status != ERROR_SUCCESS)
            {
                return status;
            }
            if (value != nullptr)
            {
                *value = QString::fromWCharArray(buffer.data());
            }
            return ERROR_SUCCESS;
        }

        // approvedAsDisabled：读取“启动应用”开关记录；首字节最低位为 1 表示用户关掉了该项。
        bool approvedAsDisabled(const wchar_t* keyPath, const std::wstring& valueName)
        {
            BYTE data[64] = {};
            DWORD byteSize = sizeof(data);
            const LSTATUS status = ::RegGetValueW(HKEY_CURRENT_USER, keyPath, valueName.c_str(),
                RRF_RT_REG_BINARY, nullptr, data, &byteSize);
            if (status != ERROR_SUCCESS || byteSize == 0)
            {
                return false;
            }
            return (data[0] & 0x01) != 0;
        }

        // clearApprovedRecord：删除“启动应用”里的开关记录，让新写入的项按默认启用；记录不存在时忽略。
        void clearApprovedRecord(const wchar_t* keyPath, const std::wstring& valueName)
        {
            ::RegDeleteKeyValueW(HKEY_CURRENT_USER, keyPath, valueName.c_str());
        }

        // shortcutFileName：快捷方式文件名，例如 KSword Taskbar.lnk。
        std::wstring shortcutFileName(const Target target)
        {
            return std::wstring(entryName(target)) + names::kShortcutSuffix;
        }

        // startupShortcutPath：当前用户启动文件夹中快捷方式的完整路径；取不到启动文件夹时返回空。
        QString startupShortcutPath(const Target target)
        {
            PWSTR folderPath = nullptr;
            const HRESULT result = ::SHGetKnownFolderPath(FOLDERID_Startup, KF_FLAG_DEFAULT, nullptr, &folderPath);
            QString folder;
            if (SUCCEEDED(result) && folderPath != nullptr)
            {
                folder = QString::fromWCharArray(folderPath);
            }
            ::CoTaskMemFree(folderPath);
            if (folder.isEmpty())
            {
                return QString();
            }
            return QDir::toNativeSeparators(QDir(folder).filePath(QString::fromStdWString(shortcutFileName(target))));
        }

        // currentUserSid：读取当前进程令牌的用户 SID 写入 sidBytes；失败返回 false。
        bool currentUserSid(std::vector<BYTE>* sidBytes)
        {
            HANDLE processToken = nullptr;
            if (sidBytes == nullptr || ::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &processToken) == FALSE)
            {
                return false;
            }
            DWORD requiredLength = 0;
            ::GetTokenInformation(processToken, TokenUser, nullptr, 0, &requiredLength);
            std::vector<BYTE> tokenUserBuffer(requiredLength);
            bool succeeded = false;
            if (requiredLength > 0
                && ::GetTokenInformation(processToken, TokenUser, tokenUserBuffer.data(), requiredLength, &requiredLength) != FALSE)
            {
                const TOKEN_USER* tokenUser = reinterpret_cast<const TOKEN_USER*>(tokenUserBuffer.data());
                const DWORD sidLength = ::GetLengthSid(tokenUser->User.Sid);
                sidBytes->assign(sidLength, 0);
                succeeded = ::CopySid(sidLength, sidBytes->data(), tokenUser->User.Sid) != FALSE;
            }
            ::CloseHandle(processToken);
            return succeeded;
        }

        // currentUserSidText：当前账户 SID 的字符串形式（S-1-5-21-…），取不到时返回空。
        QString currentUserSidText()
        {
            std::vector<BYTE> sidBytes;
            if (!currentUserSid(&sidBytes))
            {
                return QString();
            }
            LPWSTR sidText = nullptr;
            if (::ConvertSidToStringSidW(sidBytes.data(), &sidText) == FALSE || sidText == nullptr)
            {
                return QString();
            }
            const QString result = QString::fromWCharArray(sidText);
            ::LocalFree(sidText);
            return result;
        }

        // scopedTaskName：按账户区分的任务名，例如 Taskbar-S-1-5-21-…-1001。
        // 同一台机器上多个账户使用同一份 KSword 时，各自的登录任务互不覆盖；取不到 SID 时返回空。
        QString scopedTaskName(const Target target)
        {
            const QString sidText = currentUserSidText();
            if (sidText.isEmpty())
            {
                return QString();
            }
            return qtText(taskName(target)) + QLatin1Char('-') + sidText;
        }

        // taskFullPath：计划任务完整路径，例如 \KSword\Taskbar-S-1-5-21-…；取不到 SID 时返回空。
        QString taskFullPath(const Target target)
        {
            const QString scopedName = scopedTaskName(target);
            if (scopedName.isEmpty())
            {
                return QString();
            }
            return qtText(names::kTaskFolderPath) + QLatin1Char('\\') + scopedName;
        }

        // accountMatchesCurrentUser：输入任务里记录的账户（SID 字符串或“域\用户名”），判断是否就是当前账户。
        bool accountMatchesCurrentUser(const QString& account)
        {
            std::vector<BYTE> currentSid;
            if (account.isEmpty() || !currentUserSid(&currentSid))
            {
                return false;
            }
            const std::wstring accountText = wideText(account);
            // 任务计划程序可能以 SID 字符串记录账户。
            if (account.startsWith(QStringLiteral("S-"), Qt::CaseInsensitive))
            {
                PSID convertedSid = nullptr;
                if (::ConvertStringSidToSidW(accountText.c_str(), &convertedSid) != FALSE && convertedSid != nullptr)
                {
                    const bool equal = ::EqualSid(convertedSid, currentSid.data()) != FALSE;
                    ::LocalFree(convertedSid);
                    return equal;
                }
            }
            // 否则按账户名解析出 SID 再比较。
            BYTE sidBuffer[SECURITY_MAX_SID_SIZE] = {};
            DWORD sidSize = static_cast<DWORD>(sizeof(sidBuffer));
            wchar_t domainBuffer[256] = {};
            DWORD domainSize = static_cast<DWORD>(std::size(domainBuffer));
            SID_NAME_USE sidUse = SidTypeUnknown;
            if (::LookupAccountNameW(nullptr, accountText.c_str(), sidBuffer, &sidSize, domainBuffer, &domainSize, &sidUse) == FALSE)
            {
                return false;
            }
            return ::EqualSid(sidBuffer, currentSid.data()) != FALSE;
        }

        // taskBelongsToCurrentUser：任务的运行账户与所有登录触发器的账户都必须是当前账户。
        // 登录触发器没写账户（任何人登录都触发）时不影响判断。
        bool taskBelongsToCurrentUser(ITaskDefinition* definition)
        {
            if (definition == nullptr)
            {
                return false;
            }
            bool principalMatches = false;
            ComPtr<IPrincipal> principal;
            if (SUCCEEDED(definition->get_Principal(&principal)) && principal)
            {
                BSTR principalUser = nullptr;
                if (SUCCEEDED(principal->get_UserId(&principalUser)) && principalUser != nullptr)
                {
                    principalMatches = accountMatchesCurrentUser(QString::fromWCharArray(principalUser));
                }
                ::SysFreeString(principalUser);
            }
            if (!principalMatches)
            {
                return false;
            }
            ComPtr<ITriggerCollection> triggers;
            if (FAILED(definition->get_Triggers(&triggers)) || !triggers)
            {
                return true;
            }
            LONG triggerCount = 0;
            triggers->get_Count(&triggerCount);
            for (LONG triggerIndex = 1; triggerIndex <= triggerCount; ++triggerIndex)
            {
                ComPtr<ITrigger> trigger;
                ComPtr<ILogonTrigger> logonTrigger;
                if (FAILED(triggers->get_Item(triggerIndex, &trigger)) || !trigger || FAILED(trigger.As(&logonTrigger)))
                {
                    continue;
                }
                BSTR triggerUser = nullptr;
                bool triggerMatches = true;
                if (SUCCEEDED(logonTrigger->get_UserId(&triggerUser)) && triggerUser != nullptr && ::SysStringLen(triggerUser) > 0)
                {
                    triggerMatches = accountMatchesCurrentUser(QString::fromWCharArray(triggerUser));
                }
                ::SysFreeString(triggerUser);
                if (!triggerMatches)
                {
                    return false;
                }
            }
            return true;
        }

        // isNotFoundResult：任务计划程序返回“文件夹或任务不存在”。
        bool isNotFoundResult(const HRESULT result)
        {
            return result == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)
                || result == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND);
        }

        // markUnreadable：把状态设为读取失败并记录错误码。
        void markUnreadable(MethodStatus* status, const quint32 errorCode)
        {
            status->state = EntryState::Unreadable;
            status->errorCode = errorCode;
        }

        // queryRunKey：读取当前用户 Run 键中的 KSword 项。
        MethodStatus queryRunKey(const Target target, const QString& expectedPath)
        {
            MethodStatus status;
            status.method = Method::RunKey;
            status.location = QStringLiteral("HKCU\\") + qtText(names::kRunKeyPath) + QLatin1Char('\\') + qtText(entryName(target));
            QString command;
            const LSTATUS readStatus = readUserRegistryString(names::kRunKeyPath, entryName(target), &command);
            if (readStatus == ERROR_FILE_NOT_FOUND)
            {
                status.state = EntryState::Missing;
                return status;
            }
            if (readStatus != ERROR_SUCCESS)
            {
                markUnreadable(&status, static_cast<quint32>(readStatus));
                return status;
            }
            status.targetPath = QDir::toNativeSeparators(executableFromCommand(command));
            status.state = samePath(status.targetPath, expectedPath) ? EntryState::PointsHere : EntryState::PointsElsewhere;
            if (approvedAsDisabled(names::kApprovedRunKeyPath, entryName(target)))
            {
                status.state = EntryState::Disabled;
            }
            return status;
        }

        // queryStartupFolder：读取启动文件夹中的 KSword 快捷方式及其目标。
        MethodStatus queryStartupFolder(const Target target, const QString& expectedPath)
        {
            MethodStatus status;
            status.method = Method::StartupFolder;
            status.location = startupShortcutPath(target);
            if (status.location.isEmpty())
            {
                markUnreadable(&status, static_cast<quint32>(E_FAIL));
                return status;
            }
            if (!QFileInfo::exists(status.location))
            {
                status.state = EntryState::Missing;
                return status;
            }

            // 打开快捷方式读取目标路径；文件存在但读不出来时报读取失败。
            ComPtr<IShellLinkW> shellLink;
            HRESULT result = ::CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&shellLink));
            ComPtr<IPersistFile> persistFile;
            if (SUCCEEDED(result))
            {
                result = shellLink.As(&persistFile);
            }
            const std::wstring shortcutPath = wideText(status.location);
            if (SUCCEEDED(result))
            {
                result = persistFile->Load(shortcutPath.c_str(), STGM_READ);
            }
            wchar_t targetBuffer[MAX_PATH * 4] = {};
            if (SUCCEEDED(result))
            {
                result = shellLink->GetPath(targetBuffer, static_cast<int>(std::size(targetBuffer)), nullptr, SLGP_RAWPATH);
            }
            if (FAILED(result))
            {
                markUnreadable(&status, static_cast<quint32>(result));
                return status;
            }
            status.targetPath = QDir::toNativeSeparators(expandEnvironment(QString::fromWCharArray(targetBuffer)));
            status.state = samePath(status.targetPath, expectedPath) ? EntryState::PointsHere : EntryState::PointsElsewhere;
            if (approvedAsDisabled(names::kApprovedFolderKeyPath, shortcutFileName(target)))
            {
                status.state = EntryState::Disabled;
            }
            return status;
        }

        // queryScheduledTask：通过任务计划程序读取 \KSword 下的登录任务。
        MethodStatus queryScheduledTask(const Target target, const QString& expectedPath)
        {
            MethodStatus status;
            status.method = Method::ScheduledTask;
            status.location = taskFullPath(target);
            if (status.location.isEmpty())
            {
                markUnreadable(&status, static_cast<quint32>(E_FAIL));
                return status;
            }

            // 连接本机任务计划程序服务。
            ComPtr<ITaskService> service;
            HRESULT result = ::CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&service));
            if (SUCCEEDED(result))
            {
                VARIANT emptyValue;
                ::VariantInit(&emptyValue);
                result = service->Connect(emptyValue, emptyValue, emptyValue, emptyValue);
            }
            if (FAILED(result))
            {
                markUnreadable(&status, static_cast<quint32>(result));
                return status;
            }

            // 文件夹或任务不存在都表示没有写入。
            const ScopedBstr folderPath(names::kTaskFolderPath);
            ComPtr<ITaskFolder> folder;
            result = service->GetFolder(folderPath.get(), &folder);
            if (isNotFoundResult(result))
            {
                status.state = EntryState::Missing;
                return status;
            }
            if (FAILED(result))
            {
                markUnreadable(&status, static_cast<quint32>(result));
                return status;
            }
            const std::wstring scopedName = wideText(scopedTaskName(target));
            const ScopedBstr name(scopedName.c_str());
            ComPtr<IRegisteredTask> task;
            result = folder->GetTask(name.get(), &task);
            if (isNotFoundResult(result))
            {
                status.state = EntryState::Missing;
                return status;
            }
            if (FAILED(result))
            {
                markUnreadable(&status, static_cast<quint32>(result));
                return status;
            }

            // 读取第一个“启动程序”动作的程序路径与任务启用状态。
            VARIANT_BOOL enabled = VARIANT_FALSE;
            task->get_Enabled(&enabled);
            ComPtr<ITaskDefinition> definition;
            ComPtr<IActionCollection> actions;
            if (SUCCEEDED(task->get_Definition(&definition)) && definition)
            {
                definition->get_Actions(&actions);
            }
            LONG actionCount = 0;
            if (actions)
            {
                actions->get_Count(&actionCount);
            }
            if (actionCount >= 1)
            {
                ComPtr<IAction> action;
                ComPtr<IExecAction> execAction;
                if (SUCCEEDED(actions->get_Item(1, &action)) && action && SUCCEEDED(action.As(&execAction)))
                {
                    BSTR actionPath = nullptr;
                    if (SUCCEEDED(execAction->get_Path(&actionPath)) && actionPath != nullptr)
                    {
                        status.targetPath = QDir::toNativeSeparators(executableFromCommand(QString::fromWCharArray(actionPath)));
                    }
                    ::SysFreeString(actionPath);
                }
            }
            if (enabled == VARIANT_FALSE)
            {
                status.state = EntryState::Disabled;
                return status;
            }
            // 读不到任务定义时无法核对账户，按读取失败处理。
            if (!definition)
            {
                markUnreadable(&status, static_cast<quint32>(E_FAIL));
                return status;
            }
            // 任务名已按账户区分；仍核对运行账户与登录触发账户，防止被改成别的账户后误报“已开启”。
            if (!taskBelongsToCurrentUser(definition.Get()))
            {
                status.state = EntryState::OtherAccount;
                return status;
            }
            status.state = samePath(status.targetPath, expectedPath) ? EntryState::PointsHere : EntryState::PointsElsewhere;
            return status;
        }

        // succeeded / failed / cancelled：构造操作结果。
        ActionResult succeededResult()
        {
            ActionResult result;
            result.outcome = ActionOutcome::Succeeded;
            return result;
        }
        ActionResult failedResult(const quint32 errorCode)
        {
            ActionResult result;
            result.outcome = ActionOutcome::Failed;
            result.errorCode = errorCode;
            return result;
        }
        ActionResult cancelledResult()
        {
            ActionResult result;
            result.outcome = ActionOutcome::Cancelled;
            result.errorCode = ERROR_CANCELLED;
            return result;
        }

        // systemToolPath：输入 System32 下的相对路径，返回完整路径；不依赖 PATH，避免被同名程序劫持。
        QString systemToolPath(const QString& relativePath)
        {
            wchar_t systemDirectory[MAX_PATH] = {};
            const UINT length = ::GetSystemDirectoryW(systemDirectory, MAX_PATH);
            if (length == 0 || length >= MAX_PATH)
            {
                return QString();
            }
            return QString::fromWCharArray(systemDirectory, static_cast<int>(length)) + relativePath;
        }

        // runElevated：以管理员身份运行系统工具并等待结束；已是管理员时不再弹确认框。
        // 返回成功（退出码 0）、用户取消或失败（错误码/退出码）。
        ActionResult runElevated(const QString& program, const QString& parameters, const quintptr ownerWindow)
        {
            if (program.isEmpty())
            {
                return failedResult(ERROR_FILE_NOT_FOUND);
            }
            const ScopedComApartment comApartment;
            const std::wstring programText = wideText(program);
            const std::wstring parameterText = wideText(parameters);
            SHELLEXECUTEINFOW executeInfo = {};
            executeInfo.cbSize = sizeof(executeInfo);
            executeInfo.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
            executeInfo.hwnd = reinterpret_cast<HWND>(ownerWindow);
            executeInfo.lpVerb = L"runas";
            executeInfo.lpFile = programText.c_str();
            executeInfo.lpParameters = parameterText.c_str();
            executeInfo.nShow = SW_HIDE;
            if (::ShellExecuteExW(&executeInfo) == FALSE)
            {
                const DWORD errorCode = ::GetLastError();
                return errorCode == ERROR_CANCELLED ? cancelledResult() : failedResult(errorCode);
            }
            if (executeInfo.hProcess == nullptr)
            {
                return failedResult(ERROR_INVALID_HANDLE);
            }

            // 等待命令结束并取退出码；超时按失败处理，不强行结束系统工具。
            const DWORD waitResult = ::WaitForSingleObject(executeInfo.hProcess, kElevatedCommandTimeoutMs);
            DWORD exitCode = WAIT_TIMEOUT;
            if (waitResult == WAIT_OBJECT_0)
            {
                ::GetExitCodeProcess(executeInfo.hProcess, &exitCode);
            }
            ::CloseHandle(executeInfo.hProcess);
            return exitCode == 0 ? succeededResult() : failedResult(exitCode);
        }

        // powerShellQuote：把文本包成 PowerShell 单引号字符串，内部单引号写成两个。
        QString powerShellQuote(QString text)
        {
            text.replace(QLatin1Char('\''), QStringLiteral("''"));
            return QLatin1Char('\'') + text + QLatin1Char('\'');
        }

        // currentUserAccountName：返回“域\用户名”形式的当前账户名，取不到时返回空。
        QString currentUserAccountName()
        {
            ULONG length = 0;
            ::GetUserNameExW(NameSamCompatible, nullptr, &length);
            if (length == 0)
            {
                return QString();
            }
            std::wstring buffer(length, L'\0');
            if (::GetUserNameExW(NameSamCompatible, buffer.data(), &length) == FALSE)
            {
                return QString();
            }
            buffer.resize(length);
            return QString::fromStdWString(buffer);
        }

        // enableRunKey：在当前用户 Run 键写入带引号的程序路径，并清除“启动应用”中的禁用记录。
        ActionResult enableRunKey(const Target target, const QString& programPath)
        {
            HKEY runKey = nullptr;
            LSTATUS status = ::RegCreateKeyExW(HKEY_CURRENT_USER, names::kRunKeyPath, 0, nullptr,
                REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nullptr, &runKey, nullptr);
            if (status != ERROR_SUCCESS)
            {
                return failedResult(static_cast<quint32>(status));
            }
            const std::wstring command = L"\"" + wideText(programPath) + L"\"";
            status = ::RegSetValueExW(runKey, entryName(target), 0, REG_SZ,
                reinterpret_cast<const BYTE*>(command.c_str()),
                static_cast<DWORD>((command.size() + 1) * sizeof(wchar_t)));
            ::RegCloseKey(runKey);
            if (status != ERROR_SUCCESS)
            {
                return failedResult(static_cast<quint32>(status));
            }
            clearApprovedRecord(names::kApprovedRunKeyPath, entryName(target));
            return succeededResult();
        }

        // disableRunKey：删除 Run 键中的 KSword 值；值本来就不存在也算成功。
        ActionResult disableRunKey(const Target target)
        {
            const LSTATUS status = ::RegDeleteKeyValueW(HKEY_CURRENT_USER, names::kRunKeyPath, entryName(target));
            clearApprovedRecord(names::kApprovedRunKeyPath, entryName(target));
            if (status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND)
            {
                return succeededResult();
            }
            return failedResult(static_cast<quint32>(status));
        }

        // enableStartupFolder：在启动文件夹创建指向程序的快捷方式，工作目录为程序所在目录。
        ActionResult enableStartupFolder(const Target target, const QString& programPath)
        {
            const QString shortcutPathText = startupShortcutPath(target);
            if (shortcutPathText.isEmpty())
            {
                return failedResult(static_cast<quint32>(E_FAIL));
            }
            const ScopedComApartment comApartment;
            ComPtr<IShellLinkW> shellLink;
            HRESULT result = ::CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&shellLink));
            const std::wstring programText = wideText(programPath);
            const std::wstring workingDirectory = wideText(QDir::toNativeSeparators(QFileInfo(programPath).absolutePath()));
            if (SUCCEEDED(result))
            {
                result = shellLink->SetPath(programText.c_str());
            }
            if (SUCCEEDED(result))
            {
                result = shellLink->SetWorkingDirectory(workingDirectory.c_str());
            }
            if (SUCCEEDED(result))
            {
                result = shellLink->SetDescription(entryName(target));
            }
            ComPtr<IPersistFile> persistFile;
            if (SUCCEEDED(result))
            {
                result = shellLink.As(&persistFile);
            }
            const std::wstring shortcutPath = wideText(shortcutPathText);
            if (SUCCEEDED(result))
            {
                result = persistFile->Save(shortcutPath.c_str(), TRUE);
            }
            if (FAILED(result))
            {
                return failedResult(static_cast<quint32>(result));
            }
            clearApprovedRecord(names::kApprovedFolderKeyPath, shortcutFileName(target));
            return succeededResult();
        }

        // disableStartupFolder：删除启动文件夹中的 KSword 快捷方式；文件不存在也算成功。
        ActionResult disableStartupFolder(const Target target)
        {
            const QString shortcutPathText = startupShortcutPath(target);
            if (shortcutPathText.isEmpty())
            {
                return failedResult(static_cast<quint32>(E_FAIL));
            }
            const std::wstring shortcutPath = wideText(shortcutPathText);
            clearApprovedRecord(names::kApprovedFolderKeyPath, shortcutFileName(target));
            if (::DeleteFileW(shortcutPath.c_str()) != FALSE)
            {
                return succeededResult();
            }
            const DWORD errorCode = ::GetLastError();
            if (errorCode == ERROR_FILE_NOT_FOUND || errorCode == ERROR_PATH_NOT_FOUND)
            {
                return succeededResult();
            }
            return failedResult(errorCode);
        }

        // unsafeLocationResult：计划任务方式因位置不安全被拒绝。
        ActionResult unsafeLocationResult()
        {
            ActionResult result;
            result.outcome = ActionOutcome::UnsafeLocation;
            result.errorCode = 0;
            return result;
        }

        // enableScheduledTask：以管理员身份运行 PowerShell 注册登录任务。
        // 任务只在当前账户登录时触发，以“最高权限”运行，允许电池供电启动且不限制运行时长。
        ActionResult enableScheduledTask(const Target target, const QString& programPath, const quintptr ownerWindow)
        {
            // 写入前重新检查位置：普通权限能改写的目录不允许“登录后以管理员运行”。
            if (!elevatedLaunchAllowed(checkElevatedLaunchLocation(programPath)))
            {
                return unsafeLocationResult();
            }
            const QString accountName = currentUserAccountName();
            if (accountName.isEmpty())
            {
                return failedResult(::GetLastError());
            }
            // scopedName：按当前账户区分的任务名，别的账户的同类任务不会被覆盖。
            const QString scopedName = scopedTaskName(target);
            if (scopedName.isEmpty())
            {
                return failedResult(static_cast<quint32>(E_FAIL));
            }
            const QString programText = QDir::toNativeSeparators(programPath);
            const QString workingDirectory = QDir::toNativeSeparators(QFileInfo(programPath).absolutePath());
            const QString taskFolder = qtText(names::kTaskFolderPath) + QLatin1Char('\\');

            // 提权 PowerShell 会按 PSModulePath 自动加载模块，而该路径包含用户自己能改的“文档”目录，
            // 并可被用户环境变量改写；先从 System32 的绝对路径导入 ScheduledTasks，避免加载到被放置的同名模块。
            const QString moduleManifestPath =
                systemToolPath(QStringLiteral("\\WindowsPowerShell\\v1.0\\Modules\\ScheduledTasks\\ScheduledTasks.psd1"));
            if (moduleManifestPath.isEmpty())
            {
                return failedResult(ERROR_PATH_NOT_FOUND);
            }

            // 先导入模块，再建动作、触发器、账户与设置，最后注册；任一步出错退出码为 1。
            QString script;
            script += QStringLiteral("$ErrorActionPreference='Stop';try{");
            script += QStringLiteral("Import-Module -Name %1 -ErrorAction Stop;").arg(powerShellQuote(moduleManifestPath));
            // 启动参数带上计划任务标记：目标程序据此在 main 第一行清理用户可控的 Qt/PATH 等环境变量。
            const QString launchMarker = QString::fromWCharArray(ks::autostart_launch::kAutostartTaskArgument);
            script += QStringLiteral("$a=New-ScheduledTaskAction -Execute %1 -Argument %2 -WorkingDirectory %3;")
                .arg(powerShellQuote(programText), powerShellQuote(launchMarker), powerShellQuote(workingDirectory));
            script += QStringLiteral("$t=New-ScheduledTaskTrigger -AtLogOn -User %1;")
                .arg(powerShellQuote(accountName));
            script += QStringLiteral("$p=New-ScheduledTaskPrincipal -UserId %1 -LogonType Interactive -RunLevel Highest;")
                .arg(powerShellQuote(accountName));
            script += QStringLiteral("$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew;");
            script += QStringLiteral("$null=Register-ScheduledTask -TaskPath %1 -TaskName %2 -Action $a -Trigger $t -Principal $p -Settings $s -Force;")
                .arg(powerShellQuote(taskFolder), powerShellQuote(scopedName));
            script += QStringLiteral(";exit 0}catch{exit 1}");

            // 脚本只含单引号，整体放进一对双引号作为 -Command 的参数。
            const QString parameters = QStringLiteral("-NoProfile -NonInteractive -WindowStyle Hidden -Command \"%1\"").arg(script);
            const QString powerShellPath = systemToolPath(QStringLiteral("\\WindowsPowerShell\\v1.0\\powershell.exe"));
            return runElevated(powerShellPath, parameters, ownerWindow);
        }

        // disableScheduledTask：以管理员身份运行 schtasks 删除 \KSword 下的登录任务。
        ActionResult disableScheduledTask(const Target target, const quintptr ownerWindow)
        {
            // 只删除当前账户自己的任务；取不到账户 SID 时不执行。
            const QString taskPath = taskFullPath(target);
            if (taskPath.isEmpty())
            {
                return failedResult(static_cast<quint32>(E_FAIL));
            }
            const QString parameters = QStringLiteral("/Delete /TN \"%1\" /F").arg(taskPath);
            const QString schtasksPath = systemToolPath(QStringLiteral("\\schtasks.exe"));
            return runElevated(schtasksPath, parameters, ownerWindow);
        }
    }

    QString executablePath(const Target target)
    {
        // 三个程序都随主程序发布在同一目录。
        return QDir::toNativeSeparators(QDir(QCoreApplication::applicationDirPath())
            .filePath(QString::fromWCharArray(executableName(target))));
    }

    TargetStatus queryTargetStatus(const Target target)
    {
        // 快捷方式与任务计划程序都需要 COM，整次查询共用一个套间。
        const ScopedComApartment comApartment;
        TargetStatus status;
        status.target = target;
        status.executablePath = executablePath(target);
        status.executableExists = QFileInfo(status.executablePath).isFile();
        // 计划任务方式的位置检查：只读安全描述符，不改动任何文件。
        status.elevatedLaunchSafety = status.executableExists
            ? checkElevatedLaunchLocation(status.executablePath)
            : LocationSafety::Unknown;
        status.methods.append(queryRunKey(target, status.executablePath));
        status.methods.append(queryStartupFolder(target, status.executablePath));
        status.methods.append(queryScheduledTask(target, status.executablePath));
        return status;
    }

    ActionResult enableMethod(const Target target, const Method method, const quintptr ownerWindow)
    {
        // 程序文件不存在时不写入，避免留下指向空文件的自启项。
        const QString programPath = executablePath(target);
        if (!QFileInfo(programPath).isFile())
        {
            return failedResult(ERROR_FILE_NOT_FOUND);
        }
        switch (method)
        {
        case Method::StartupFolder:
            return enableStartupFolder(target, programPath);
        case Method::ScheduledTask:
            return enableScheduledTask(target, programPath, ownerWindow);
        case Method::RunKey:
        default:
            return enableRunKey(target, programPath);
        }
    }

    ActionResult disableMethod(const Target target, const Method method, const quintptr ownerWindow)
    {
        // 撤销只删除 KSword 自己写入的固定名称项，不触碰其它程序的自启项。
        switch (method)
        {
        case Method::StartupFolder:
            return disableStartupFolder(target);
        case Method::ScheduledTask:
            return disableScheduledTask(target, ownerWindow);
        case Method::RunKey:
        default:
            return disableRunKey(target);
        }
    }
}
