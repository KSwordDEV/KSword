#include "AutostartTaskRegistration.h"

#include "AutostartComSupport.h"
#include "AutostartLocationCheck.h"
#include "../../../shared/usermode/KswordAutostart.h"
#include "../../../shared/usermode/KswordAutostartLaunchGuard.h"

#include <QDir>
#include <QFileInfo>

#include <Windows.h>
#include <sddl.h>
#include <shellapi.h>
#include <taskschd.h>
#include <wrl/client.h>

#include <cwchar>
#include <iterator>
#include <string>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "taskschd.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")

namespace ks::autostart
{
    namespace
    {
        using Microsoft::WRL::ComPtr;
        using com_support::ScopedBstr;
        using com_support::ScopedComApartment;
        namespace names = ks::autostart_names;

        // 注册助手命令行里的程序标识。
        constexpr wchar_t kTaskbarToken[] = L"taskbar";
        constexpr wchar_t kMainToken[] = L"main";
        constexpr wchar_t kHudToken[] = L"hud";
        // 计划任务“不限制运行时长”的 ISO 8601 写法。
        constexpr wchar_t kNoExecutionTimeLimit[] = L"PT0S";

        // makeResult：构造操作结果。
        ActionResult makeResult(const ActionOutcome outcome, const quint32 errorCode)
        {
            ActionResult result;
            result.outcome = outcome;
            result.errorCode = errorCode;
            return result;
        }

        // failedResult：输入 HRESULT 或 Win32 错误码，构造失败结果。
        ActionResult failedResult(const quint32 errorCode)
        {
            return makeResult(ActionOutcome::Failed, errorCode != 0 ? errorCode : static_cast<quint32>(E_FAIL));
        }

        // parseTargetToken：把命令行里的程序标识还原为 Target；未知标识返回 false。
        bool parseTargetToken(const wchar_t* token, Target* target)
        {
            if (token == nullptr || target == nullptr)
            {
                return false;
            }
            if (std::wcscmp(token, kTaskbarToken) == 0)
            {
                *target = Target::Taskbar;
                return true;
            }
            if (std::wcscmp(token, kMainToken) == 0)
            {
                *target = Target::MainProgram;
                return true;
            }
            if (std::wcscmp(token, kHudToken) == 0)
            {
                *target = Target::Hud;
                return true;
            }
            return false;
        }

        // isValidSidText：输入 SID 字符串，能被系统解析为有效 SID 时返回 true。
        bool isValidSidText(const wchar_t* sidText)
        {
            PSID sid = nullptr;
            if (sidText == nullptr || ::ConvertStringSidToSidW(sidText, &sid) == FALSE || sid == nullptr)
            {
                return false;
            }
            const bool valid = ::IsValidSid(sid) != FALSE;
            ::LocalFree(sid);
            return valid;
        }

        // accountNameFromSid：输入账户 SID，返回“域\用户名”；查不到名称时直接返回 SID（任务计划程序也接受）。
        // SID 字符串无效时返回空。
        QString accountNameFromSid(const QString& accountSid)
        {
            const std::wstring sidText = accountSid.toStdWString();
            PSID sid = nullptr;
            if (::ConvertStringSidToSidW(sidText.c_str(), &sid) == FALSE || sid == nullptr)
            {
                return QString();
            }
            wchar_t accountName[256] = {};
            DWORD accountNameLength = static_cast<DWORD>(std::size(accountName));
            wchar_t domainName[256] = {};
            DWORD domainNameLength = static_cast<DWORD>(std::size(domainName));
            SID_NAME_USE sidUse = SidTypeUnknown;
            QString result = accountSid;
            if (::LookupAccountSidW(nullptr, sid, accountName, &accountNameLength, domainName, &domainNameLength, &sidUse) != FALSE)
            {
                result = domainNameLength > 0
                    ? QString::fromWCharArray(domainName) + QLatin1Char('\\') + QString::fromWCharArray(accountName)
                    : QString::fromWCharArray(accountName);
            }
            ::LocalFree(sid);
            return result;
        }

        // openOrCreateTaskFolder：打开 \KSword 任务文件夹，不存在时在根下创建；失败返回 HRESULT。
        HRESULT openOrCreateTaskFolder(ITaskService* service, ComPtr<ITaskFolder>* folder)
        {
            const ScopedBstr folderPath(names::kTaskFolderPath);
            HRESULT result = service->GetFolder(folderPath.get(), folder->ReleaseAndGetAddressOf());
            if (SUCCEEDED(result))
            {
                return result;
            }
            ComPtr<ITaskFolder> rootFolder;
            const ScopedBstr rootPath(L"\\");
            result = service->GetFolder(rootPath.get(), &rootFolder);
            if (FAILED(result))
            {
                return result;
            }
            // 新文件夹沿用根文件夹的默认安全描述符；kTaskFolderPath 去掉开头的反斜杠就是文件夹名。
            VARIANT emptySecurity;
            ::VariantInit(&emptySecurity);
            const ScopedBstr folderName(names::kTaskFolderPath + 1);
            result = rootFolder->CreateFolder(folderName.get(), emptySecurity, folder->ReleaseAndGetAddressOf());
            if (result == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS))
            {
                result = service->GetFolder(folderPath.get(), folder->ReleaseAndGetAddressOf());
            }
            return result;
        }
    }

    QString registrationTargetToken(const Target target)
    {
        switch (target)
        {
        case Target::MainProgram:
            return QString::fromWCharArray(kMainToken);
        case Target::Hud:
            return QString::fromWCharArray(kHudToken);
        case Target::Taskbar:
        default:
            return QString::fromWCharArray(kTaskbarToken);
        }
    }

    ActionResult registerSignInTask(const Target target, const QString& accountSid)
    {
        // 程序必须存在，且位置只有管理员能改；这里在已提权的进程中重新检查，不信任调用方的结论。
        const QString programPath = executablePath(target);
        if (programPath.isEmpty() || !QFileInfo(programPath).isFile())
        {
            return failedResult(ERROR_FILE_NOT_FOUND);
        }
        if (!elevatedLaunchAllowed(checkElevatedLaunchLocation(programPath)))
        {
            return makeResult(ActionOutcome::UnsafeLocation, 0);
        }
        const QString accountName = accountNameFromSid(accountSid);
        if (accountName.isEmpty())
        {
            return failedResult(ERROR_INVALID_SID);
        }

        // 连接任务计划程序并准备 \KSword 文件夹。
        const ScopedComApartment comApartment;
        ComPtr<ITaskService> service;
        // 从 System32 的 taskschd.dll 直接创建，不经注册表查找（原因见 AutostartComSupport.h）。
        HRESULT result = com_support::CreateSystemTaskService(service.ReleaseAndGetAddressOf());
        if (FAILED(result))
        {
            return failedResult(static_cast<quint32>(result));
        }
        VARIANT emptyValue;
        ::VariantInit(&emptyValue);
        result = service->Connect(emptyValue, emptyValue, emptyValue, emptyValue);
        if (FAILED(result))
        {
            return failedResult(static_cast<quint32>(result));
        }
        ComPtr<ITaskFolder> folder;
        result = openOrCreateTaskFolder(service.Get(), &folder);
        if (FAILED(result))
        {
            return failedResult(static_cast<quint32>(result));
        }

        // 新建任务定义：运行账户 = 该账户本人，交互式令牌，最高权限。
        ComPtr<ITaskDefinition> definition;
        result = service->NewTask(0, &definition);
        if (FAILED(result))
        {
            return failedResult(static_cast<quint32>(result));
        }
        const std::wstring accountText = accountName.toStdWString();
        const ScopedBstr accountBstr(accountText.c_str());
        ComPtr<IPrincipal> principal;
        result = definition->get_Principal(&principal);
        if (SUCCEEDED(result))
        {
            result = principal->put_UserId(accountBstr.get());
        }
        if (SUCCEEDED(result))
        {
            result = principal->put_LogonType(TASK_LOGON_INTERACTIVE_TOKEN);
        }
        if (SUCCEEDED(result))
        {
            result = principal->put_RunLevel(TASK_RUNLEVEL_HIGHEST);
        }
        if (FAILED(result))
        {
            return failedResult(static_cast<quint32>(result));
        }

        // 设置：用电池也启动、切到电池不停止、不限制运行时长、已在运行时不再启动第二个。
        ComPtr<ITaskSettings> settings;
        const ScopedBstr noTimeLimit(kNoExecutionTimeLimit);
        result = definition->get_Settings(&settings);
        if (SUCCEEDED(result))
        {
            result = settings->put_DisallowStartIfOnBatteries(VARIANT_FALSE);
        }
        if (SUCCEEDED(result))
        {
            result = settings->put_StopIfGoingOnBatteries(VARIANT_FALSE);
        }
        if (SUCCEEDED(result))
        {
            result = settings->put_ExecutionTimeLimit(noTimeLimit.get());
        }
        if (SUCCEEDED(result))
        {
            result = settings->put_MultipleInstances(TASK_INSTANCES_IGNORE_NEW);
        }
        if (SUCCEEDED(result))
        {
            result = settings->put_Enabled(VARIANT_TRUE);
        }
        if (FAILED(result))
        {
            return failedResult(static_cast<quint32>(result));
        }

        // 触发器：只在该账户登录时触发。
        ComPtr<ITriggerCollection> triggers;
        ComPtr<ITrigger> trigger;
        ComPtr<ILogonTrigger> logonTrigger;
        result = definition->get_Triggers(&triggers);
        if (SUCCEEDED(result))
        {
            result = triggers->Create(TASK_TRIGGER_LOGON, &trigger);
        }
        if (SUCCEEDED(result))
        {
            result = trigger.As(&logonTrigger);
        }
        if (SUCCEEDED(result))
        {
            result = logonTrigger->put_UserId(accountBstr.get());
        }
        if (FAILED(result))
        {
            return failedResult(static_cast<quint32>(result));
        }

        // 动作：启动程序并带上计划任务标记，程序据此在 main 第一行清理环境。
        const std::wstring programText = QDir::toNativeSeparators(programPath).toStdWString();
        const std::wstring workingDirectory = QDir::toNativeSeparators(QFileInfo(programPath).absolutePath()).toStdWString();
        const ScopedBstr programBstr(programText.c_str());
        const ScopedBstr argumentsBstr(ks::autostart_launch::kAutostartTaskArgument);
        const ScopedBstr workingDirectoryBstr(workingDirectory.c_str());
        ComPtr<IActionCollection> actions;
        ComPtr<IAction> action;
        ComPtr<IExecAction> execAction;
        result = definition->get_Actions(&actions);
        if (SUCCEEDED(result))
        {
            result = actions->Create(TASK_ACTION_EXEC, &action);
        }
        if (SUCCEEDED(result))
        {
            result = action.As(&execAction);
        }
        if (SUCCEEDED(result))
        {
            result = execAction->put_Path(programBstr.get());
        }
        if (SUCCEEDED(result))
        {
            result = execAction->put_Arguments(argumentsBstr.get());
        }
        if (SUCCEEDED(result))
        {
            result = execAction->put_WorkingDirectory(workingDirectoryBstr.get());
        }
        if (FAILED(result))
        {
            return failedResult(static_cast<quint32>(result));
        }

        // 注册（已存在则更新）；任务名按账户 SID 区分，不会覆盖其他账户的任务。
        const std::wstring taskNameText = signInTaskName(target, accountSid).toStdWString();
        const ScopedBstr taskNameBstr(taskNameText.c_str());
        VARIANT userValue;
        ::VariantInit(&userValue);
        userValue.vt = VT_BSTR;
        userValue.bstrVal = accountBstr.get();
        ComPtr<IRegisteredTask> registeredTask;
        result = folder->RegisterTaskDefinition(taskNameBstr.get(), definition.Get(), TASK_CREATE_OR_UPDATE,
            userValue, emptyValue, TASK_LOGON_INTERACTIVE_TOKEN, emptyValue, &registeredTask);
        if (FAILED(result))
        {
            return failedResult(static_cast<quint32>(result));
        }
        return makeResult(ActionOutcome::Succeeded, 0);
    }

    std::optional<int> RunTaskRegistrationIfRequested()
    {
        // 解析命令行：--ksword-autostart-register <taskbar|main|hud> <账户SID>。
        int argumentCount = 0;
        LPWSTR* arguments = ::CommandLineToArgvW(::GetCommandLineW(), &argumentCount);
        if (arguments == nullptr)
        {
            return std::nullopt;
        }
        std::optional<int> exitCode;
        for (int index = 1; index < argumentCount; ++index)
        {
            if (std::wcscmp(arguments[index], ks::autostart_launch::kAutostartRegisterArgument) != 0)
            {
                continue;
            }
            Target target = Target::Taskbar;
            if (index + 2 >= argumentCount
                || !parseTargetToken(arguments[index + 1], &target)
                || !isValidSidText(arguments[index + 2]))
            {
                exitCode = kRegistrationExitBadArguments;
                break;
            }
            const ActionResult result = registerSignInTask(target, QString::fromWCharArray(arguments[index + 2]));
            switch (result.outcome)
            {
            case ActionOutcome::Succeeded:
                exitCode = 0;
                break;
            case ActionOutcome::UnsafeLocation:
                exitCode = kRegistrationExitUnsafeLocation;
                break;
            default:
                exitCode = result.errorCode != 0 ? static_cast<int>(result.errorCode) : 1;
                break;
            }
            break;
        }
        ::LocalFree(arguments);
        return exitCode;
    }
}
