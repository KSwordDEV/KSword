#pragma once

#include "NativeDebugOwner.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
// 启动选项经公开目标头传入CLI；与原采集链保持Winsock2先于Windows，避免带入旧winsock.h。
#include <WinSock2.h>
#include <Windows.h>
#include <memory>
#include <string_view>

namespace ks::cli::behavior_analysis::control {

// 仅创建调用期间借用的三个可继承目标端；拥有者须在创建后关闭自己的目标端副本。
struct SuspendedImageStandardHandles {
    HANDLE input = nullptr;
    HANDLE output = nullptr;
    HANDLE error = nullptr;
};

// 起点页的显式启动选项；初始挂起始终用于先设防，是否继续由上层用户选项控制。
struct SuspendedImageLaunchOptions {
    std::wstring arguments; // 原用户参数，不经过cmd解释或重排。
    bool administrator = false; // 用户勾选后要求实际提升令牌；不足时明确报错。
    bool explorerParent = false; // 创建时用原生父进程属性，不修改PEB。
    bool explicitIdentity = true; // 保留调用兼容字段；所有启动均主动核验权限，false也不允许继承管理员身份。
    std::wstring powerShellInput; // 仅本次PowerShell子进程环境持有原UTF-16脚本，不修改宿主环境。
    bool inheritCooperativeSession = true; // 显式API启动关闭合作传输继承，避免Agent等待另一套启用握手。
    std::optional<SuspendedImageStandardHandles> standardHandles; // CLI直接启动专用；空值保留原独立控制台。
};

// 普通EXE启动的真实里程碑；不把入口DR0武装当作TLS或API Agent就绪。
struct SuspendedImageLaunchReceipt {
    std::wstring executable; // 本次固定文件身份后的绝对路径。
    std::uint32_t pid = 0; // CreateProcess返回的精确进程对象对应PID。
    std::uint64_t creationFileTime = 0; // 由创建句柄取得的实例身份。
    std::uint32_t initialThreadId = 0; // 原始主线程，供owner核对CREATE_PROCESS事件。
    std::uint32_t entryRva = 0; // 实际选择的PE入口或显式RVA；非PDB地址。
    bool createdSuspended = false; // 创建成功时原始挂起尚未归还。
    bool ownerAttachedBeforeResume = false; // 原owner回读确认先于首次Resume。
    bool breakpointArmedBeforeResume = false; // DR0及线程登记均由原owner确认。
    bool initialSuspendReleased = false; // 仅归还本次创建带来的一次挂起。
    bool earliestTlsCovered = false; // 本路径只设模块入口，不覆盖此前TLS/loader。
    std::optional<bool> apiAgentReady; // 本模块不部署Agent，保持未知。
    std::uint32_t requestedParentPid = 0; // 原生创建属性指定的Explorer PID，零表示未指定。
    std::uint64_t parentCreationFileTime = 0; // 创建期间持有真实父进程句柄及其创建代次。
    bool administrator = false; // 新建目标实际令牌的提升状态。
    const char* creationStep = "not-attempted"; // 实际走到的身份选择或创建API；创建前失败也保留定位。
    std::optional<std::uint32_t> createAsUserError; // 空为未调用，零为成功，不被备用创建覆盖。
    std::optional<std::uint32_t> createWithTokenError; // 同令牌备用创建原错误，空为未调用。
    const char* stage = "image-launch-idle"; // 稳定诊断，由三端原状态通道展示。
    std::uint32_t win32Error = 0; // 启动或归还初始挂起的原始错误。
    const char* tokenSource = "not-selected"; // 当前普通身份、可模拟Linked主令牌或同会话真实Explorer普通主令牌。
    std::optional<std::uint32_t> linkedTokenError; // Linked能力核验原错误；不可用时在创建前选择Shell来源。
    std::optional<std::uint32_t> threadContextRestoreError; // 临时创建权限上下文的恢复错误，与创建API原码分开。
};

// 首次和追加共用系统PowerShell起点准备：短编码启动器从子进程环境读取原脚本。
// 不执行、不落盘、不改变身份选项；脚本校验/编码失败不改输出。
DWORD PreparePowerShellLaunch(std::wstring_view script, std::wstring& executable,
    SuspendedImageLaunchOptions& options);

// 原worker共享创建步骤：固定并核验AMD64映像，按原选项CREATE_SUSPENDED。
// 环境由Windows使用选定用户令牌生成；显式API启动移除合作模式选择，其余继承不改变创建身份。
// 成功转交PROCESS_INFORMATION句柄及未归还挂起责任；不创建采样、不附加owner、不Resume。
DWORD CreateAnalysisImageSuspended(const std::wstring& executable, const SuspendedImageLaunchOptions& options,
    PROCESS_INFORMATION& created, SuspendedImageLaunchReceipt& receipt);

// 在调用方原串行worker使用；原NativeDebugOwner始终拥有调试事件及DR0恢复账。
// 失败启动只撤销本模块创建的子进程；初始挂起从不脱离这个对象的恢复责任。
class SuspendedImageLaunch final {
public:
    SuspendedImageLaunch();
    ~SuspendedImageLaunch();
    SuspendedImageLaunch(const SuspendedImageLaunch&) = delete;
    SuspendedImageLaunch& operator=(const SuspendedImageLaunch&) = delete;

    // 输入普通EXE及可选位置；两者省略时读取PE AddressOfEntryPoint。
    // request须已有owner身份、授权及requestId。成功才释放初始挂起，随后停点沿原owner控制。
    [[nodiscard]] NativeControlResult Start(NativeDebugOwner& owner, NativeBreakpointRequest request,
        const std::wstring& executable, const SuspendedImageLaunchOptions& options = {});
    // 原owner查询结果附带启动失败恢复状态；不重复Resume或重新附加。
    [[nodiscard]] NativeControlResult Observe(NativeControlResult state);
    // 关闭前先撤销尚未完成启动的自有子进程；已释放初始挂起时由原owner正常脱离。
    void CancelUnreleased() noexcept;
    [[nodiscard]] const SuspendedImageLaunchReceipt& Receipt() const noexcept;
    // 仅原worker在本对象存活期借用创建句柄；用于入口到Agent交接，调用方不得关闭或跨线程传递。
    [[nodiscard]] HANDLE ProcessHandle() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_; // 原始创建句柄及初始挂起责任均留在本对象。
};

} // namespace ks::cli::behavior_analysis::control
