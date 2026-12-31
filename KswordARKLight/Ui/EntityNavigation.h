#pragma once

#include "../Core/EntityRef.h"
#include "../Core/Win32Lean.h"

#include <cstdint>
#include <string>

namespace Ksword::Ui {

constexpr UINT kEntityNavigationMessage = WM_APP + 104;

// RequestEntityNavigation synchronously sends an immutable request to the root
// Lite shell. Synchronous delivery keeps the stack-owned request valid and
// returns whether a route accepted it.
bool RequestEntityNavigation(HWND source, const Ksword::Core::NavigationRequest& request);

// 以下为常用跳转的便捷封装，内部都只是组装 NavigationRequest 后调用 RequestEntityNavigation。
// 返回值：目标页接受了跳转为 true；目标页不存在、参数无效或目标页拒绝时为 false
// （例如进程已退出、PID 已被复用），调用方应在页面上提示原因。

// RequestOpenProcessDetails 打开进程详情窗口。
// 入参：processId 为 PID；creationTime100ns 为进程创建时间（FILETIME 100ns），非 0 时目标页会核对，
//       PID 已被复用则拒绝；为 0 时目标页按当前同 PID 进程打开（调用方应提示“未核对启动时间”）。
bool RequestOpenProcessDetails(HWND source, DWORD processId, std::uint64_t creationTime100ns = 0);

// RequestOpenProcessMemory 打开“内存”页并选中该进程；address 非 0 时同时预填地址。
// 目标页只填参数，不会自动读取或写入，用户需要在内存页显式点读取。
bool RequestOpenProcessMemory(HWND source, DWORD processId, std::uint64_t address = 0);

// RequestOpenThreadOwnerProcess 打开线程所属进程的详情窗口。
// 入参：threadId 为 TID；processId 已知时直接使用（更可靠），为 0 时由主窗口按 TID 查找所属进程；
//       processCreationTime100ns 为所属进程创建时间（不是线程创建时间），未知时传 0。
// 说明：Light 的进程详情暂不支持直接定位到某个线程，打开后需在“线程”页签中查找该 TID。
bool RequestOpenThreadOwnerProcess(HWND source, DWORD threadId, DWORD processId = 0,
    std::uint64_t processCreationTime100ns = 0);

// RequestLocateFile 打开“文件”页并定位到 path（文件或目录）。
bool RequestLocateFile(HWND source, const std::wstring& path);

// RequestOpenRegistryKey 打开“注册表”页并定位到 keyPath（如 HKLM\SOFTWARE\...）。
bool RequestOpenRegistryKey(HWND source, const std::wstring& keyPath);

// RequestOpenNetworkConnections 打开“网络”页并按 PID 筛选连接。
bool RequestOpenNetworkConnections(HWND source, DWORD processId);

// RequestOpenService 打开“服务”页并选中 serviceName（服务名，不是显示名）。
bool RequestOpenService(HWND source, const std::wstring& serviceName);

} // namespace Ksword::Ui
