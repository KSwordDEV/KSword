// ============================================================
// shared/usermode/backend/startup/StartupHiddenTaskApi.cpp
// 命名空间：ks::r3::startup::detail::task_probe
// 作用：
// - 任务计划程序 COM 接口这一侧的视图：连接服务，遍历全部文件夹，收集接口返回的任务路径；
// - 逐文件夹记录枚举失败（列任务、读任务、列子文件夹），失败位置之下的任务只算“无法比对”，
//   不再当作“接口不可见”，避免一次枚举出错就把整棵子树的正常任务误报为隐藏。
// 来源：主程序 ksword/startup/startup_hidden_task_api.cpp 的语义移植，命名空间改为 ks::r3::startup。
// 调用方式：StartupHiddenTasks.cpp 在后台枚举线程调用 QueryApiTaskView / ResolveApiTaskStatus。
// ============================================================

#include "StartupHiddenTaskProbe.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <taskschd.h> // ITaskService：用于比对的任务计划程序接口视图。

#include <iomanip>  // std::setw/std::setfill：错误码定宽十六进制。
#include <sstream>  // std::ostringstream：错误码格式化。
#include <string>   // std::string/std::wstring：路径与说明文字。
#include <utility>  // std::move：失败说明转移。

#pragma comment(lib, "Ole32.lib")
#pragma comment(lib, "OleAut32.lib")
#pragma comment(lib, "taskschd.lib")

namespace
{
    // 共用文本工具（FromWide、LowerWideCopy 等）与本模块声明都在这两个命名空间里。
    using namespace ks::r3::startup::detail;
    using namespace ks::r3::startup::detail::task_probe;

    // kFailureNoteLimit：扫描状态行里最多列出的出错位置条数，避免说明过长。
    constexpr std::size_t kFailureNoteLimit = 6;

    // RecordApiFailure：
    // - 作用：记录一次接口枚举失败，供扫描状态行说明出错位置；
    // - 传入：view 为接口视图；folderPathText 为出错的文件夹；actionText 为已转成 UTF-8 的动作说明；
    //        resultCode 为失败的 HRESULT，成功值表示没有错误码可写；
    // - 传出：无返回值，更新 view.failureCount 与 view.failureNotes。
    void RecordApiFailure(
        ApiTaskView& view,
        const std::wstring& folderPathText,
        const std::string& actionText,
        const HRESULT resultCode)
    {
        ++view.failureCount;
        if (view.failureNotes.size() >= kFailureNoteLimit)
        {
            return;
        }
        // 说明格式：文件夹路径 (动作 错误码)。
        std::string noteText = FromWide(folderPathText) + " (" + actionText;
        if (FAILED(resultCode))
        {
            noteText += " " + FormatHresultText(resultCode);
        }
        noteText += ")";
        view.failureNotes.push_back(std::move(noteText));
    }

    // CollectFolderTasks：
    // - 作用：列出一个文件夹的直属任务路径；任何一步失败都把该文件夹标为“直属任务没有列全”；
    // - 调用方式：WalkApiTaskFolder 内部调用；
    // - 传入：folderPointer 为已打开的文件夹；folderPathText/folderKey 为原始与小写路径；view 为接口视图；
    // - 传出：无返回值，结果写入 view。
    void CollectFolderTasks(
        ITaskFolder* folderPointer,
        const std::wstring& folderPathText,
        const std::wstring& folderKey,
        ApiTaskView& view)
    {
        // TASK_ENUM_HIDDEN 让接口连同“隐藏”属性的任务一起返回，否则正常任务也会被当成不可见。
        IRegisteredTaskCollection* taskCollection = nullptr;
        const HRESULT tasksResult = folderPointer->GetTasks(TASK_ENUM_HIDDEN, &taskCollection);
        if (FAILED(tasksResult) || taskCollection == nullptr)
        {
            view.taskListFailedFolders.insert(folderKey);
            RecordApiFailure(view, folderPathText, FromWide(L"列出任务失败"), FAILED(tasksResult) ? tasksResult : E_POINTER);
            return;
        }

        // 读不到数量时按 0 处理，并把本文件夹标为没有列全。
        LONG taskCount = 0;
        const HRESULT countResult = taskCollection->get_Count(&taskCount);
        if (FAILED(countResult))
        {
            taskCount = 0;
            view.taskListFailedFolders.insert(folderKey);
            RecordApiFailure(view, folderPathText, FromWide(L"列出任务失败"), countResult);
        }

        // 逐项取路径；单项失败只影响本文件夹的直属任务，其余项继续。
        for (LONG taskIndex = 1; taskIndex <= taskCount; ++taskIndex)
        {
            IRegisteredTask* registeredTask = nullptr;
            VARIANT indexVariant{};
            indexVariant.vt = VT_I4;
            indexVariant.lVal = taskIndex;
            const HRESULT itemResult = taskCollection->get_Item(indexVariant, &registeredTask);
            if (FAILED(itemResult) || registeredTask == nullptr)
            {
                view.taskListFailedFolders.insert(folderKey);
                RecordApiFailure(view, folderPathText, FromWide(L"读取任务失败"), FAILED(itemResult) ? itemResult : E_POINTER);
                continue;
            }
            // pathText：接口返回的任务路径，用完立即释放。
            BSTR pathText = nullptr;
            const HRESULT pathResult = registeredTask->get_Path(&pathText);
            if (SUCCEEDED(pathResult) && pathText != nullptr)
            {
                view.taskPaths.insert(LowerWideCopy(std::wstring(pathText)));
            }
            else
            {
                view.taskListFailedFolders.insert(folderKey);
                RecordApiFailure(view, folderPathText, FromWide(L"读取任务失败"), FAILED(pathResult) ? pathResult : E_POINTER);
            }
            if (pathText != nullptr)
            {
                ::SysFreeString(pathText);
            }
            registeredTask->Release();
        }
        taskCollection->Release();
    }

    // WalkApiTaskFolder：
    // - 作用：记录一个文件夹已打开，列出它的直属任务，再递归列出子文件夹；
    // - 调用方式：QueryApiTaskView 以根文件夹调用，函数内部递归；
    // - 传入：folderPointer 为已打开的文件夹；folderPathText 为该文件夹路径；depthRemaining 为剩余层数；
    // - 传出：无返回值，结果写入 view；子文件夹没有列全时把本文件夹记入 folderListFailedFolders。
    void WalkApiTaskFolder(
        ITaskFolder* folderPointer,
        const std::wstring& folderPathText,
        const int depthRemaining,
        ApiTaskView& view)
    {
        // 先记录本文件夹已打开，再列直属任务。
        const std::wstring folderKey = LowerWideCopy(folderPathText);
        view.visitedFolders.insert(folderKey);
        CollectFolderTasks(folderPointer, folderPathText, folderKey, view);

        // 层级用尽时不再深入，其下的任务按无法比对处理。
        if (depthRemaining <= 0)
        {
            view.folderListFailedFolders.insert(folderKey);
            RecordApiFailure(view, folderPathText, FromWide(L"目录层级超出上限"), S_OK);
            return;
        }

        // 列子文件夹失败：其下任务全部无法比对。
        ITaskFolderCollection* folderCollection = nullptr;
        const HRESULT foldersResult = folderPointer->GetFolders(0, &folderCollection);
        if (FAILED(foldersResult) || folderCollection == nullptr)
        {
            view.folderListFailedFolders.insert(folderKey);
            RecordApiFailure(view, folderPathText, FromWide(L"列出子文件夹失败"), FAILED(foldersResult) ? foldersResult : E_POINTER);
            return;
        }
        LONG folderCount = 0;
        const HRESULT countResult = folderCollection->get_Count(&folderCount);
        if (FAILED(countResult))
        {
            folderCount = 0;
            view.folderListFailedFolders.insert(folderKey);
            RecordApiFailure(view, folderPathText, FromWide(L"列出子文件夹失败"), countResult);
        }

        // 逐个打开子文件夹；单个失败只让本文件夹的子树记为没有列全。
        for (LONG folderIndex = 1; folderIndex <= folderCount; ++folderIndex)
        {
            ITaskFolder* childFolder = nullptr;
            VARIANT indexVariant{};
            indexVariant.vt = VT_I4;
            indexVariant.lVal = folderIndex;
            const HRESULT itemResult = folderCollection->get_Item(indexVariant, &childFolder);
            if (FAILED(itemResult) || childFolder == nullptr)
            {
                view.folderListFailedFolders.insert(folderKey);
                RecordApiFailure(view, folderPathText, FromWide(L"列出子文件夹失败"), FAILED(itemResult) ? itemResult : E_POINTER);
                continue;
            }
            // childPath：子文件夹的完整路径；取不到就无法定位其下任务，按没有列全处理。
            BSTR childPath = nullptr;
            const HRESULT pathResult = childFolder->get_Path(&childPath);
            if (SUCCEEDED(pathResult) && childPath != nullptr)
            {
                const std::wstring childPathText(childPath);
                ::SysFreeString(childPath);
                WalkApiTaskFolder(childFolder, childPathText, depthRemaining - 1, view);
            }
            else
            {
                if (childPath != nullptr)
                {
                    ::SysFreeString(childPath);
                }
                view.folderListFailedFolders.insert(folderKey);
                RecordApiFailure(view, folderPathText, FromWide(L"列出子文件夹失败"), FAILED(pathResult) ? pathResult : E_POINTER);
            }
            childFolder->Release();
        }
        folderCollection->Release();
    }
}

namespace ks::r3::startup::detail::task_probe
{
    std::wstring ParentFolderPath(const std::wstring& pathText)
    {
        if (pathText.empty() || pathText == L"\\")
        {
            return std::wstring();
        }
        // 最后一个反斜杠之前就是上级；位置 0 表示上级是根。
        const std::size_t separatorIndex = pathText.find_last_of(L'\\');
        if (separatorIndex == std::wstring::npos || separatorIndex == 0)
        {
            return std::wstring(L"\\");
        }
        return pathText.substr(0, separatorIndex);
    }

    std::string FormatHresultText(const HRESULT resultCode)
    {
        // 写成 0x 加八位大写十六进制，与系统文档里的错误码写法一致。
        std::ostringstream stream;
        stream << "0x" << std::hex << std::uppercase << std::setw(8) << std::setfill('0')
               << static_cast<unsigned long>(resultCode);
        return stream.str();
    }

    ApiTaskView QueryApiTaskView(const int folderDepthLimit)
    {
        ApiTaskView view;
        // 枚举线程可能已经初始化过 COM；只有自己成功初始化的才在结尾释放。
        const HRESULT initResult = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        const bool ownsComInitialization = SUCCEEDED(initResult);
        if (FAILED(initResult) && initResult != RPC_E_CHANGED_MODE)
        {
            view.unavailableResult = initResult;
            return view;
        }

        // 依次创建服务对象、连接本机服务、打开根文件夹；任何一步失败都记下原因。
        ITaskService* taskService = nullptr;
        HRESULT stepResult = ::CoCreateInstance(
            CLSID_TaskScheduler,
            nullptr,
            CLSCTX_INPROC_SERVER,
            IID_ITaskService,
            reinterpret_cast<void**>(&taskService));
        if (SUCCEEDED(stepResult) && taskService != nullptr)
        {
            VARIANT emptyVariant{};
            emptyVariant.vt = VT_EMPTY;
            stepResult = taskService->Connect(emptyVariant, emptyVariant, emptyVariant, emptyVariant);
            if (SUCCEEDED(stepResult))
            {
                // rootPath：根文件夹路径 "\"，用完释放。
                BSTR rootPath = ::SysAllocString(L"\\");
                if (rootPath == nullptr)
                {
                    stepResult = E_OUTOFMEMORY;
                }
                else
                {
                    ITaskFolder* rootFolder = nullptr;
                    stepResult = taskService->GetFolder(rootPath, &rootFolder);
                    if (SUCCEEDED(stepResult) && rootFolder != nullptr)
                    {
                        view.connected = true;
                        WalkApiTaskFolder(rootFolder, std::wstring(L"\\"), folderDepthLimit, view);
                        rootFolder->Release();
                    }
                    else if (SUCCEEDED(stepResult))
                    {
                        stepResult = E_POINTER;
                    }
                    ::SysFreeString(rootPath);
                }
            }
            taskService->Release();
        }
        else if (SUCCEEDED(stepResult))
        {
            stepResult = E_POINTER;
        }

        // 没连上时保留最后一步的失败原因，供扫描状态行显示。
        if (!view.connected)
        {
            view.unavailableResult = FAILED(stepResult) ? stepResult : E_FAIL;
        }
        if (ownsComInitialization)
        {
            ::CoUninitialize();
        }
        return view;
    }

    ApiTaskStatus ResolveApiTaskStatus(const ApiTaskView& view, const std::wstring& taskPathText)
    {
        if (!view.connected)
        {
            return ApiTaskStatus::Unavailable;
        }
        const std::wstring taskKey = LowerWideCopy(taskPathText);
        if (view.taskPaths.contains(taskKey))
        {
            return ApiTaskStatus::Visible;
        }

        // 所在文件夹已打开：直属任务列全才能说“被漏掉”。
        const std::wstring parentKey = ParentFolderPath(taskKey);
        if (view.visitedFolders.contains(parentKey))
        {
            return view.taskListFailedFolders.contains(parentKey)
                ? ApiTaskStatus::Unverifiable
                : ApiTaskStatus::Invisible;
        }

        // 所在文件夹没被接口返回：找最近一个打开过的上级，看它的子文件夹是否列全。
        for (std::wstring ancestorKey = ParentFolderPath(parentKey);
            !ancestorKey.empty();
            ancestorKey = ParentFolderPath(ancestorKey))
        {
            if (view.visitedFolders.contains(ancestorKey))
            {
                return view.folderListFailedFolders.contains(ancestorKey)
                    ? ApiTaskStatus::Unverifiable
                    : ApiTaskStatus::Invisible;
            }
        }
        return ApiTaskStatus::Unverifiable;
    }
}
