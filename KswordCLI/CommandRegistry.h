#pragma once
#include <cstdint>
#include <atomic>
#include <memory>
#include <functional>
#include <iosfwd>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace ks::cli {
// JSON values are stored as serialized Unicode text; callers construct values
// through typed factories so remote strings never become executable JSON.
struct Json {
    std::wstring text = L"null";
    std::wstring display = L"unavailable";
    static Json string(const std::wstring& value);
    static Json number(std::uint32_t value);
    static Json real(double value);
    static Json signedNumber(std::int32_t value);
    static Json boolean(bool value);
    static Json object(const std::vector<std::pair<std::wstring, Json>>& values);
    static Json array(const std::vector<Json>& values);
    static Json strings(const std::vector<std::wstring>& values);
    static Json count(std::uint64_t value);
    static Json hex(std::uint64_t value);
    static Json bytes(const std::vector<std::uint8_t>& value, std::size_t limit);
};
struct Result {
    int code = 0;
    Json data = Json::object({});
    std::vector<std::wstring> diagnostics;
};
class Args {
public:
    std::map<std::wstring, std::wstring> values;
    std::vector<std::wstring> tail;
    bool has(const std::wstring& key) const;
    std::wstring get(const std::wstring& key, const std::wstring& fallback = L"") const;
    std::wstring require(const std::wstring& key) const;
    std::uint64_t integer(const std::wstring& key, std::uint64_t fallback = 0) const;
    std::uint32_t u32(const std::wstring& key, std::uint32_t fallback = 0) const;
};
class Cancellation {
public:
    Cancellation();
    ~Cancellation();
    std::shared_ptr<std::atomic_bool> token;
private:
    bool registered = false;
};
struct Payload {
    std::vector<std::uint8_t> bytes;
    std::uint32_t win32Error = 0;
};
Payload readPayloadFile(const std::wstring& path);
std::vector<std::uint8_t> parseHexPayload(const std::wstring& text);
using JsonDataWriter = std::function<void(std::wostream&)>;
struct Command {
    std::wstring path, syntax, summary, options, notes;
    std::function<Result(const Args&)> run;
    bool legacyDefault = false;
    std::wstring legacySyntax, legacyOptions;
    bool acceptsTail = false;
    // New commands can explicitly support either or both backends. Legacy
    // aliases retain their existing default and dispatch behavior.
    bool supportsR0 = false;
    bool supportsR3 = true;
    std::wstring defaultBackend = L"r3";
    // 流式命令独占输出，退出后不得追加单文档 Result。
    std::function<int(const Args&)> runStreaming = {};
    // For commands whose text body is also JSON. Prepare the entire value
    // before either envelope is written. An empty writer uses the normal Result.
    std::function<Result(const Args&, JsonDataWriter&)> prepareJson = {};
};
void addCommand(Command command);
void addFamily(const std::wstring& name, const std::wstring& summary);
const std::vector<Command>& commands();
bool printHelp(const std::wstring& path);
std::wstring commandPath(int argc, wchar_t* argv[], int first);
std::optional<int> dispatchR3(int& argc, wchar_t* argv[]);
void registerNetworkConnections();
void registerNetworkPing();
void registerNetworkTraceRoute();
void registerNetworkDns();
void registerNetworkFirewall();
void registerNetworkEndpointAudit();
void registerService();
void registerRegistryBrowse();
void registerRegistrySearch();
void registerRegistryMutations();
void registerStartupEnumeration();
void registerStartupActions();
void registerPrivilege(std::function<int(std::vector<std::wstring>)> dispatch);
void registerFileDirectory();
void registerFileOperations();
void registerFileOwnership();
void registerFileAnalysis();
void registerFilePe();
void registerProcessEnumeration();
void registerProcessFields();
void registerProcessTelemetry();
void registerProcessControls();
void registerProcessBasic();
void registerProcessThreads();
void registerProcessModules();
void registerR0ThreadControl();
void registerProcessMemoryDump();
// 注册用户栈采集；可同时注入独立的只读内核线索查询。
void registerThreadStack(std::function<Result(const Args&)> kernelStack = {});
Result queryR0ThreadStackClues(const Args& args);
void registerKernelDumpStack(); // 独立的内核转储离线展开入口。
void registerProcessLayouts();
void registerR0StructureSamples(); // 注册身份限定的进程/线程现场结构采样，不修改离线布局查询。
void registerR0LiveThreadStack(); // 在线目标 APC 时态诊断；不把部分帧当成完整回溯。
void registerFileMetadata();
void registerNetworkPolicy();
void registerHandleClose();
void registerWindowAdvanced();
void registerR0Modules();
void registerFirewallActions();
void registerFileIrp();
void registerApplicationControl();
void registerSystemTimeControl();
void registerVirtualLocation();
void registerLowlevelCommands();
void registerPfnCommands();
void registerShadowSsdtRestore();
void registerDebuggerSession();
void registerProcessToken();
void registerProcessTokenCopy();
void registerTokenSwitches();
void registerProcessPeb();
void registerProcessHotkeys();
void registerDriverModules();
void registerHardwareDevices();
void registerHardwarePerformance();
void registerHardwareDisk();
void registerHardwareUsb();
void registerHardwareBus();
void registerWindow();
void registerClipboardRead();
void registerWindowCapture();
void registerWindowHierarchy();
void registerWindowHotkeys();
void registerMonitorEtw();
void registerMonitorApi();
void registerSystemFileHolders();
void registerSystemEventLog();
void registerSystemContextMenu();
void registerSystemTime();
void registerSystemIoctl();
void registerHealth();
void registerRawIoctl();
void registerRxpfAtomicCommit();
void registerRxpfExecProof();
void registerKernelNamespace();
void registerKernelDirectory();
void registerKernelSymlink();
void registerKernelObjects();
void registerKernelBaseNamed();
void registerKernelEndpoints();
void registerKernelObjectTypes();
void registerKernelPipes();
void registerKernelAtoms();
void registerKernelNtQuery();
void registerKernelHookBaseline();
void registerSecurityCi();
void registerSecurityVbs();
void registerSecurityHyperV();
void registerSecurityAppLocker();
void registerSecurityBamAhcache();
void registerSecurityBugcheck();
void registerClipboardControl();
void registerProcessIdentity();
}
