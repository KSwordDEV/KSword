#pragma once
#include <WinSock2.h> // 启动选项带入Windows.h前先固定Winsock2，避免后续采集头与winsock.h冲突。
#include "../Control/SuspendedImageLaunch.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace Ksword::BehaviorAnalysis {

// 启动页/浮动条提交同采样显式目标；这里仅定义拥有型输入，不操作现场或另开writer。
enum class ApiTargetKind { Process, Thread, ExecutionRange, Shellcode, LaunchImage, PowerShell };
enum class ApiTargetStage { Queued, Resolving, Attaching, WaitingOwner, WaitingAgent, Ready, Failed, Cancelled, CleanupPending };

struct ApiTargetIdentity {
    std::uint32_t pid = 0; // 实际进程句柄核验的编号。
    std::uint64_t processCreation = 0; // 原进程创建FILETIME。
    std::uint32_t tid = 0; // 线程起点必须提供实际线程编号和创建代次。
    std::uint64_t threadCreation = 0;
};

struct ApiTargetRequest {
    std::uint64_t requestId = 0; // 本轮对象内唯一非零流水；重复不重放注入副作用。
    ApiTargetKind kind = ApiTargetKind::Process;
    ApiTargetIdentity target; // 原worker会再次用真实句柄核验，不能按PID补代次。
    std::uint64_t address = 0; // 可选精确执行点；bytes非零才是完整私有执行范围。
    std::uint64_t bytes = 0; // 不选断点时保持0，不造占位地址。
    bool wholeProcess = false; // shellcode默认仅新线程；用户明确勾选才为进程范围。
    std::vector<std::uint8_t> shellcode; // 仅用户明确提供的原始字节，不生成或替换载荷。
    std::wstring executable; // LaunchImage选定的完整EXE；不从PATH解释用户文本。
    std::wstring powerShellCommand; // PowerShell原用户脚本，经系统UTF16LE Base64编码传递。
    ks::cli::behavior_analysis::control::SuspendedImageLaunchOptions launchOptions; // 复用参数/admin/Explorer父进程语义。
    bool hold = false; // Agent及原owner Ready后保留用户代码，须ReleaseTarget显式归还。
    std::optional<std::uint32_t> executionRva; // LaunchImage最终执行点，或已有Process/Thread明确模块内的执行RVA。
    std::wstring modulePath; // 仅已有Process/Thread的绝对DOS模块路径；必须与executionRva成对且与address互斥。
    bool controlOnly = false; // 活采根的内部控制请求仅建立只观察owner，暂停按钮不隐式开启主映像写页监测。
};

// 只检查显式选择语义，不查询现场或授予映像寿命/代次；三端提交与控制文档共用。
inline bool ValidApiTargetImageSelection(const ApiTargetRequest& request)
{
    if (request.modulePath.empty())
        return !request.executionRva || (request.kind == ApiTargetKind::LaunchImage && *request.executionRva);
    const auto& path = request.modulePath;
    return (request.kind == ApiTargetKind::Process || request.kind == ApiTargetKind::Thread) &&
        !request.address && !request.bytes && request.executionRva && *request.executionRva &&
        !request.wholeProcess && request.shellcode.empty() && !request.hold && request.executable.empty() &&
        request.powerShellCommand.empty() && request.launchOptions.arguments.empty() &&
        !request.launchOptions.administrator && !request.launchOptions.explorerParent &&
        (request.kind == ApiTargetKind::Thread || (!request.target.tid && !request.target.threadCreation)) &&
        path.size() > 3 && path.size() <= 32767 &&
        ((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) &&
        path[1] == L':' && path[2] == L'\\' && path.find_first_of(L"\"\r\n") == std::wstring::npos &&
        path.find(L'\0') == std::wstring::npos;
}

struct ApiTargetState {
    std::uint64_t requestId = 0;
    ApiTargetIdentity target; // shellcode创建新线程后回传真实TID/创建代次。
    ApiTargetStage stage = ApiTargetStage::Queued;
    std::string sampleId; // 同一原writer的真实sample。
    std::string sessionId;
    std::string epoch;
    std::string backendInstanceId;
    bool active = false; // 只有原worker当前仍拥有本轮时为true；停止立即撤销。
    bool ownerReady = false; // 原调试附加已经完成；不表示存在执行断点。
    bool executionArmed = false; // 已选择的执行点/范围实际设防。
    bool agentReady = false; // 同采样实际Agent Ready。
    bool initialSuspendReleased = false; // 自有线程最终可运行：shellcode归还创建挂起，映像归还入口保留。
    bool allocationRetained = false; // 已放行后不擅自释放可能仍被用户代码引用的内存。
    bool cleanupComplete = true;
    bool heldForUser = false; // 原worker实际仍承担主线程/自有线程挂起，非仅草稿选项。
    bool bootstrapSuspendReleased = false; // 映像loader阶段已归还创建挂起；不冒充Agent Ready。
    bool entryHoldReleased = false; // 映像入口保留在Ready且明确放行后才归还一次。
    std::uint64_t address = 0;
    std::uint64_t bytes = 0;
    std::uint32_t error = 0; // 实际失败，不将Queued/发布成功当Ready。
    bool bootstrapOwnsSuspend = false; // 初始PE/PowerShell的一次入口挂起由原bootstrap归还，目标worker只发布同一状态。
    std::wstring modulePath; // 原用户模块选择，排队/失败/清退不丢草稿身份。
    std::optional<std::uint32_t> executionRva;
    std::uint64_t moduleBase = 0; // 仅成功解析实际目标后填写；address仍是实际绝对地址，不由端侧猜算。
};

// 仅解析指定真实线程句柄的所属进程和双创建代次；不挂起线程、不读取猜测的IP。
// UI可在其既有异步任务调用；成功返回完整强身份，原worker纳入时仍再次核验。
bool ResolveApiTargetThread(std::uint32_t tid, ApiTargetIdentity& identity, std::uint32_t& error);

} // namespace Ksword::BehaviorAnalysis
