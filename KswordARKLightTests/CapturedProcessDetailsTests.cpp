// 采集时保存的进程详情（shared/evidence/CapturedProcessDetails.h、CapturedProcessDetailsQuery）的离线测试。
//
// 报告里的命令行、父进程、用户都来自这份详情，错了会让读者认错“谁启动了它”：
//   * 归档往返：写出再读回，每个字段不变；没采到的字段读回仍是“没采到”，不能变成空值或 0；
//   * 现场查询：拿测试进程自己核对命令行、父进程、位数，这些值能用另一条系统接口独立得到；
//   * 坏数据：类型不符的字段当作没有采集，不影响其它字段。

#include "TestSupport.h"

#include "../KswordCLI/BehaviorAnalysis/Project/CapturedProcessDetailsQuery.h"

#include <Windows.h>
#include <TlHelp32.h>

#include <string>

namespace
{
using namespace Ksword::Evidence;

// TestRoundTrip：归档写出再读回。
void TestRoundTrip(KswordTests::Suite& suite)
{
    CapturedProcessDetails details; // 全部字段都有值。
    details.commandLine = "a.exe \"中文 参数\"";
    details.commandLineTruncated = true;
    details.parentPid = 4321;
    details.parentCreation = 134433186020697223ull; // 超过 2^53，检查不丢精度。
    details.parentImagePath = "C:\\Windows\\explorer.exe";
    details.user = "PC\\user";
    details.userSid = "S-1-5-21-1";
    details.integrity = "high";
    details.elevated = true;
    details.sessionId = 1;
    details.architecture = "x64";
    const auto parsed = ParseJson(WriteJson(CapturedProcessDetailsDocument(details))); // 经过真实 JSON 文本。
    const auto read = ReadCapturedProcessDetails(&parsed.value); // 读回结果。
    suite.expect(read && read->commandLine == details.commandLine && read->commandLineTruncated, L"命令行与截断标记");
    suite.expect(read && read->parentPid == 4321 && read->parentCreation == details.parentCreation, L"父进程身份不丢精度");
    suite.expect(read && read->parentImagePath == details.parentImagePath && read->user == details.user
        && read->userSid == details.userSid, L"父进程路径与账户");
    suite.expect(read && read->integrity == "high" && read->elevated == true && read->sessionId == 1u && read->architecture == "x64", L"权限与环境");

    const auto blankDocument = CapturedProcessDetailsDocument(CapturedProcessDetails{}); // 什么都没采到。
    const auto blank = ReadCapturedProcessDetails(&blankDocument);
    suite.expect(blank && !blank->commandLine && !blank->elevated && !blank->sessionId && blank->parentPid == 0, L"没采到的字段读回仍是没采到");
    suite.expect(!ReadCapturedProcessDetails(nullptr), L"旧采样没有详情时返回空");
    const auto broken = ParseJson(R"({"commandLine":5,"elevated":"yes","parentPid":7,"parentCreationFileTime":"12x"})"); // 类型不符。
    const auto partial = ReadCapturedProcessDetails(&broken.value);
    suite.expect(partial && !partial->commandLine && !partial->elevated && partial->parentPid == 7 && partial->parentCreation == 0, L"坏字段不影响其它字段");
}

// TestIntegrity：完整性级别分界。
void TestIntegrity(KswordTests::Suite& suite)
{
    suite.expect(IntegrityKey(0x1000) == "low" && IntegrityKey(0x2000) == "medium" && IntegrityKey(0x2100) == "medium-plus", L"低、中、中高");
    suite.expect(IntegrityKey(0x3000) == "high" && IntegrityKey(0x4000) == "system" && IntegrityKey(0) == "untrusted", L"高、系统、不受信任");
}

// ToolhelpParent：用进程快照独立查出测试进程的父进程 PID。
DWORD ToolhelpParent()
{
    const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); // 进程快照。
    PROCESSENTRY32W entry{sizeof(entry)}; // 当前条目。
    DWORD parent = 0; // 父进程 PID。
    for (BOOL more = Process32FirstW(snapshot, &entry); more; more = Process32NextW(snapshot, &entry))
    {
        parent = entry.th32ProcessID == GetCurrentProcessId() ? entry.th32ParentProcessID : parent;
    }
    CloseHandle(snapshot);
    return parent;
}

// TestLiveQuery：查询测试进程自己。
void TestLiveQuery(KswordTests::Suite& suite)
{
    FILETIME created{}, exited{}, kernel{}, user{}; // 自身时间。
    GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user);
    const auto creation = (static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime; // 自身创建时间。
    // 采集端拿到的是只有受限查询权限的真实句柄；GetCurrentProcess() 是伪句柄（-1），不能代表它。
    const HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    const auto details = Ksword::BehaviorAnalysis::QueryCapturedProcessDetails(process, creation); // 查询结果。
    std::string expected(8192, '\0'); // 用 GetCommandLineW 独立得到的命令行。
    expected.resize(static_cast<std::size_t>(WideCharToMultiByte(CP_UTF8, 0, GetCommandLineW(), -1, expected.data(),
        static_cast<int>(expected.size()), nullptr, nullptr)) - 1);
    suite.expect(details && details->commandLine == expected, L"命令行与 GetCommandLineW 一致");
    suite.expect(details && details->parentPid == ToolhelpParent(), L"父进程 PID 与进程快照一致");
    suite.expect(details && details->parentCreation <= creation, L"父进程不会比自己晚创建");
    suite.expect(details && details->architecture == "x64", L"测试程序是 x64");
    suite.expect(details && !details->userSid.empty() && !details->integrity.empty() && details->elevated, L"账户、完整性级别与提权状态都能查到");
    suite.expect(!Ksword::BehaviorAnalysis::QueryCapturedProcessDetails(nullptr, 1), L"没有句柄时不返回详情");
    const auto reused = Ksword::BehaviorAnalysis::QueryCapturedProcessDetails(process, 1); // 假装自己创建得极早。
    suite.expect(reused && reused->parentCreation == 0 && reused->parentImagePath.empty(), L"晚于子进程创建的进程不当作父进程");
    CloseHandle(process);
}
}

int RunCapturedProcessDetailsTests()
{
    KswordTests::Suite suite(L"BA process details"); // 套件名与 scripts/ksword-expected-suites.json 一致。
    TestRoundTrip(suite);
    TestIntegrity(suite);
    TestLiveQuery(suite);
    suite.report();
    return suite.failures();
}
