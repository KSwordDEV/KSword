#include "EntityNavigation.h"

namespace Ksword::Ui {

bool RequestEntityNavigation(HWND source, const Ksword::Core::NavigationRequest& request) {
    if (!source) {
        return false;
    }
    HWND root = ::GetAncestor(source, GA_ROOT);
    if (!root) {
        root = source;
    }
    return ::SendMessageW(
        root,
        kEntityNavigationMessage,
        0,
        reinterpret_cast<LPARAM>(&request)) != 0;
}

bool RequestOpenProcessDetails(HWND source, const DWORD processId, const std::uint64_t creationTime100ns)
{
    if (processId == 0U) {
        return false;
    }
    Ksword::Core::NavigationRequest request; // 进程详情跳转请求。
    request.target = Ksword::Core::NavigationTarget::ProcessDetails;
    request.entity.kind = Ksword::Core::EntityKind::Process;
    request.entity.id = processId;
    request.entity.creationTime100ns = creationTime100ns;
    return RequestEntityNavigation(source, request);
}

bool RequestOpenProcessMemory(HWND source, const DWORD processId, const std::uint64_t address)
{
    if (processId == 0U) {
        return false;
    }
    Ksword::Core::NavigationRequest request; // 内存页跳转请求；address 非 0 时目标页预填地址。
    request.target = Ksword::Core::NavigationTarget::MemoryOperations;
    request.entity.kind = Ksword::Core::EntityKind::Process;
    request.entity.id = processId;
    request.entity.address = address;
    return RequestEntityNavigation(source, request);
}

bool RequestOpenThreadOwnerProcess(HWND source, const DWORD threadId, const DWORD processId,
    const std::uint64_t processCreationTime100ns)
{
    // 已知所属进程时按进程跳转，能核对创建时间；只知道 TID 时交给主窗口按 TID 找进程。
    if (processId != 0U) {
        return RequestOpenProcessDetails(source, processId, processCreationTime100ns);
    }
    if (threadId == 0U) {
        return false;
    }
    Ksword::Core::NavigationRequest request; // 以线程实体发起的进程详情跳转。
    request.target = Ksword::Core::NavigationTarget::ProcessDetails;
    request.entity.kind = Ksword::Core::EntityKind::Thread;
    request.entity.id = threadId;
    // 只知道 TID 时不传创建时间：线程创建时间与进程创建时间不是同一个值，传了会被目标页拒绝。
    request.entity.creationTime100ns = 0U;
    return RequestEntityNavigation(source, request);
}

bool RequestLocateFile(HWND source, const std::wstring& path)
{
    if (path.empty()) {
        return false;
    }
    Ksword::Core::NavigationRequest request; // 文件页定位请求。
    request.target = Ksword::Core::NavigationTarget::FileBrowser;
    request.entity.kind = Ksword::Core::EntityKind::File;
    request.entity.text = path;
    return RequestEntityNavigation(source, request);
}

bool RequestOpenRegistryKey(HWND source, const std::wstring& keyPath)
{
    if (keyPath.empty()) {
        return false;
    }
    Ksword::Core::NavigationRequest request; // 注册表页定位请求。
    request.target = Ksword::Core::NavigationTarget::RegistryBrowser;
    request.entity.kind = Ksword::Core::EntityKind::RegistryKey;
    request.entity.text = keyPath;
    return RequestEntityNavigation(source, request);
}

bool RequestOpenNetworkConnections(HWND source, const DWORD processId)
{
    if (processId == 0U) {
        return false;
    }
    Ksword::Core::NavigationRequest request; // 网络页按进程筛选请求。
    request.target = Ksword::Core::NavigationTarget::NetworkConnections;
    request.entity.kind = Ksword::Core::EntityKind::Process;
    request.entity.id = processId;
    return RequestEntityNavigation(source, request);
}

bool RequestOpenService(HWND source, const std::wstring& serviceName)
{
    if (serviceName.empty()) {
        return false;
    }
    Ksword::Core::NavigationRequest request; // 服务页定位请求。
    request.target = Ksword::Core::NavigationTarget::ServiceManager;
    request.entity.kind = Ksword::Core::EntityKind::Service;
    request.entity.text = serviceName;
    return RequestEntityNavigation(source, request);
}

} // namespace Ksword::Ui
