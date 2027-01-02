// 行为分析报告分类规则（shared/evidence/BehaviorReportClassify.h）的离线测试。
//
// 这组规则属于“分错了不报错”的一类：分错的操作照样进报告，只是读取被写成创建、
// 同进程的内存操作被写成跨进程操作、系统 DLL 把真正的落地文件挤到折叠区里。
// 真实导出的报告里出现过的几种错分，这里逐条钉死：
//   * thread.start/ThreadStart 含 “read”，曾被归成“读取”；
//   * image.unload/ImageUnload 与 HeteroWpsActiveWorkloadClass 含 “load”，曾被归成“加载”；
//   * memory-free-request 含 “request”，曾被归成“网络请求”；
//   * 92 条 “跨进程操作” 全是进程对自己做的 NtProtectVirtualMemory / NtContinue。
// 断言原则：期望值独立写死，不从被测函数反算；相似名称成对测试，两边都要测到。

#include "TestSupport.h"

#include "../shared/evidence/BehaviorReportClassify.h"

#include <string>
#include <string_view>

namespace
{
using namespace ksword::evidence::report;

// OpKey：分类结果的稳定键，断言里直接和写死的字符串比较。
std::string OpKey(std::string_view operation, std::string_view api = {})
{
    return std::string(OperationClassKey(ClassifyOperation(operation, api)));
}

// ------------------------------------------------------------
// 一、操作名相似时必须按完整词区分。
// ------------------------------------------------------------
void TestSimilarOperationNames(KswordTests::Suite& suite)
{
    // 含 “read” 的线程启动不是读取。
    suite.expect(OpKey("thread.start/ThreadStart") == "create", L"report classify: ThreadStart is thread creation, not read");
    suite.expect(OpKey("file.etw/Read") == "read", L"report classify: file Read stays read");
    // 含 “load” 的卸载与工作负载事件不是加载。
    suite.expect(OpKey("image.unload/ImageUnload") == "unload", L"report classify: ImageUnload is unload, not load");
    suite.expect(OpKey("image.load/ImageLoad") == "load", L"report classify: ImageLoad stays load");
    suite.expect(OpKey("etw.event/HeteroWpsActiveWorkloadClass") == "other",
        L"report classify: an ETW event named ...Workload... is not a module load");
    // 含 “request” 的内存请求不是网络请求。
    suite.expect(OpKey("memory-free-request") == "free", L"report classify: memory-free-request is free, not request");
    suite.expect(OpKey("memory-unmap-request") == "unmap", L"report classify: memory-unmap-request is unmap");
    suite.expect(OpKey("context-restore-request") == "context", L"report classify: context-restore-request is context");
    suite.expect(OpKey("network-request") == "request", L"report classify: network-request stays request");
    // 映射与取消映射是两个操作。
    suite.expect(OpKey("section-map") == "map", L"report classify: section-map is map");
    suite.expect(OpKey("memory-unmap-request") != OpKey("section-map"), L"report classify: unmap and map differ");
    // 线程退出与进程退出。
    suite.expect(OpKey("thread.exit/ThreadStop") == "exit", L"report classify: ThreadStop is exit");
    suite.expect(OpKey("process.start/ProcessStart") == "start", L"report classify: process.start is start");
    // 不认识的 ETW 事件不靠子串猜测。
    suite.expect(OpKey("process.event/CpuBasePriorityChange") == "other", L"report classify: priority change is other");
    suite.expect(OpKey("etw.event/CompatCdbQuery") == "other", L"report classify: unknown ETW event containing Query stays other");
    suite.expect(OpKey("") == "other", L"report classify: empty key is other");
    suite.expect(OpKey("foo-bar") == "other", L"report classify: unknown family is other");
}

// ------------------------------------------------------------
// 二、ETW 文件与注册表事件：打开和新建必须分开。
// ------------------------------------------------------------
void TestEtwEvents(KswordTests::Suite& suite)
{
    suite.expect(OpKey("file.etw/Create") == "open", L"report classify: ETW file Create is an open");
    suite.expect(OpKey("file.etw/CreateNewFile") == "create", L"report classify: CreateNewFile is a creation");
    suite.expect(OpKey("file.etw/Write") == "write", L"report classify: file Write");
    suite.expect(OpKey("file.etw/Cleanup") == "close", L"report classify: file Cleanup is close");
    suite.expect(OpKey("file.etw/OperationEnd") == "other", L"report classify: OperationEnd is other");
    suite.expect(OpKey("file.etw/QueryInformation") == "query", L"report classify: QueryInformation is query");
    suite.expect(OpKey("file.etw/Delete") == "delete", L"report classify: file Delete");
    suite.expect(OpKey("file.etw/Rename") == "rename", L"report classify: file Rename");
    suite.expect(OpKey("FILE.ETW/WRITE") == "write", L"report classify: event names are case-insensitive");
    suite.expect(OpKey("registry.etw/SetValueKey") == "write", L"report classify: SetValueKey is write");
    suite.expect(OpKey("registry.etw/SetInformationKey") == "write", L"report classify: SetInformationKey is write");
    suite.expect(OpKey("registry.etw/DeleteValueKey") == "delete", L"report classify: DeleteValueKey is delete");
    suite.expect(OpKey("registry.etw/QueryValueKey") == "query", L"report classify: QueryValueKey is query");
    suite.expect(OpKey("registry.etw/EnumerateKey") == "enumerate", L"report classify: EnumerateKey is enumerate");
    suite.expect(OpKey("registry.etw/OpenKey") == "open", L"report classify: OpenKey is open");
    suite.expect(OpKey("registry.etw/CreateKey") == "create", L"report classify: CreateKey is create");
    suite.expect(OpKey("network.etw/Send") == "send", L"report classify: network Send");
    suite.expect(OpKey("network.etw/Recv") == "receive", L"report classify: network Recv");
    suite.expect(OpKey("network.etw/Disconnect") == "close", L"report classify: Disconnect is close, not connect");
}

// ------------------------------------------------------------
// 三、API 分类：同一分类里的增删改按导出名细分。
// ------------------------------------------------------------
void TestApiFamilies(KswordTests::Suite& suite)
{
    suite.expect(OpKey("network-name-query") == "dns", L"report classify: name query is dns");
    suite.expect(OpKey("network-session") == "connect", L"report classify: network-session is connect");
    suite.expect(OpKey("tcp-outbound") == "connect", L"report classify: tcp flow is connect");
    suite.expect(OpKey("udp-inbound-loopback") == "connect", L"report classify: loopback udp flow is connect");
    suite.expect(OpKey("service-control", "OpenServiceW") == "open", L"report classify: OpenServiceW is open");
    suite.expect(OpKey("service-control", "CreateServiceW") == "create", L"report classify: CreateServiceW is create");
    suite.expect(OpKey("service-control", "DeleteService") == "delete", L"report classify: DeleteService is delete");
    suite.expect(OpKey("service-control", "StartServiceW") == "start", L"report classify: StartServiceW is start");
    suite.expect(OpKey("service-control") == "control", L"report classify: service-control without API is control");
    suite.expect(OpKey("registry-write", "RegDeleteValueW") == "delete", L"report classify: RegDeleteValueW is delete");
    suite.expect(OpKey("registry-write", "RegSetValueExW") == "write", L"report classify: RegSetValueExW is write");
    suite.expect(OpKey("registry-write", "RegCreateKeyExW") == "create", L"report classify: RegCreateKeyExW is create");
    suite.expect(OpKey("registry-query", "RegOpenKeyExW") == "open", L"report classify: RegOpenKeyExW is open");
    suite.expect(OpKey("registry-query", "RegEnumKeyExW") == "enumerate", L"report classify: RegEnumKeyExW is enumerate");
    suite.expect(OpKey("file-write", "DeleteFileW") == "delete", L"report classify: DeleteFileW is delete");
    suite.expect(OpKey("file-write", "MoveFileExW") == "rename", L"report classify: MoveFileExW is rename");
    suite.expect(OpKey("file-write", "WriteFile") == "write", L"report classify: WriteFile is write");
    suite.expect(OpKey("file-open", "CreateFileW") == "open", L"report classify: CreateFileW is open");
    suite.expect(OpKey("file-copy-source") == "read", L"report classify: copy source side is read");
    suite.expect(OpKey("thread-resume") == "suspend-resume", L"report classify: thread-resume");
    suite.expect(OpKey("window-hook-remove") == "hook", L"report classify: window-hook-remove");
    suite.expect(OpKey("callback-thread-notify") == "create", L"report classify: thread notify callback is create");
    suite.expect(OpKey("callback-process-create") == "start", L"report classify: process create callback is start");
    suite.expect(OpKey("process-image") == "other", L"report classify: process-image is other");
    suite.expect(IsModifyingOperation(ClassifyOperation("file-write", "DeleteFileW")), L"report classify: delete is modifying");
    suite.expect(!IsModifyingOperation(ClassifyOperation("file.etw/Create")), L"report classify: open is not modifying");
}

// ------------------------------------------------------------
// 四、跨进程：同一实例内的操作不算跨进程，PID 复用按创建时间区分。
// ------------------------------------------------------------
void TestProcessRelation(KswordTests::Suite& suite)
{
    constexpr std::uint64_t kCreation = 134433186020697223ULL; // 真实报告里的目标创建时间。
    suite.expect(ClassifyProcessRelation(95680, kCreation, 95680, kCreation) == ProcessRelation::SameProcess,
        L"report classify: same pid and creation is the same process");
    suite.expect(ClassifyProcessRelation(95680, kCreation, 95680, 0) == ProcessRelation::SameProcess,
        L"report classify: same pid with unknown target creation is the same process");
    suite.expect(ClassifyProcessRelation(95680, 0, 95680, kCreation) == ProcessRelation::SameProcess,
        L"report classify: same pid with unknown actor creation is the same process");
    suite.expect(ClassifyProcessRelation(95680, kCreation, 95680, kCreation + 1) == ProcessRelation::OtherProcess,
        L"report classify: reused pid with another creation is another process");
    suite.expect(ClassifyProcessRelation(95680, kCreation, 4, 0) == ProcessRelation::OtherProcess,
        L"report classify: different pid is another process");
    suite.expect(ClassifyProcessRelation(0, kCreation, 95680, kCreation) == ProcessRelation::Unknown,
        L"report classify: missing actor pid is unknown");
    suite.expect(ClassifyProcessRelation(95680, kCreation, 0, 0) == ProcessRelation::Unknown,
        L"report classify: missing target pid is unknown");
}

// ------------------------------------------------------------
// 五、文件与模块：系统活动折叠、监控自身排除、真正的落地与读取保留。
// ------------------------------------------------------------
void TestFileAndModuleRelevance(KswordTests::Suite& suite)
{
    const auto open = OperationClass::Open; // 只读打开。
    const auto write = OperationClass::Write; // 写入。
    // 1) 真实报告里的噪声。
    suite.expect(ClassifyFileActivity("\\Device\\HarddiskVolume5\\WINDOWS\\SYSTEM32\\d2d1.dll", open).reason == "module-probe",
        L"report classify: opening a system DLL is a module probe");
    suite.expect(ClassifyFileActivity("\\Device\\HarddiskVolume5\\Users\\Felix\\Downloads\\CRYPTBASE.DLL", open).relevance == Relevance::Routine,
        L"report classify: DLL search-order probe in the sample folder is routine");
    suite.expect(ClassifyFileActivity("C:\\WINDOWS\\Globalization\\Sorting\\sortdefault.nls", open).relevance == Relevance::Routine,
        L"report classify: NLS table read is routine");
    suite.expect(ClassifyFileActivity("\\Device\\HarddiskVolume5\\WINDOWS\\Temp\\KswordApiMon\\config_95680.ini", open).relevance
        == Relevance::Instrumentation, L"report classify: monitor config file is instrumentation");
    suite.expect(ClassifyFileActivity("\\Device\\HarddiskVolume5\\Users\\Felix\\AppData\\Local\\Temp\\BNZ.1\\Release\\APIMonitor_x64.dll", open)
        .relevance == Relevance::Instrumentation, L"report classify: monitor DLL is instrumentation wherever it is");
    suite.expect(ClassifyFileActivity("\\\\.\\Nsi", open).reason == "device", L"report classify: \\\\.\\Nsi is a device");
    suite.expect(ClassifyFileActivity("\\Device\\HarddiskVolume5\\Program Files\\MacType\\MacType.ini", open).reason == "installed-software",
        L"report classify: reading installed software config is routine");
    suite.expect(ClassifyFileActivity("\\Device\\HarddiskVolume5\\Program Files\\MacType\\", open).relevance == Relevance::Routine,
        L"report classify: a directory path is routine");
    // 2) 必须保留的活动。
    suite.expect(ClassifyFileActivity("\\Device\\HarddiskVolume5\\Users\\Felix\\Downloads\\rtlc2-agent.conf", open).relevance
        == Relevance::Notable, L"report classify: reading the sample's config file is notable");
    suite.expect(ClassifyFileActivity("C:\\Windows\\System32\\evil.dll", write).relevance == Relevance::Notable,
        L"report classify: writing a DLL into System32 is notable");
    suite.expect(ClassifyFileActivity("C:\\Windows\\Temp\\payload.bin", open).relevance == Relevance::Notable,
        L"report classify: reading from Windows\\Temp is notable");
    suite.expect(ClassifyFileActivity("\\\\.\\pipe\\msagent_42", open).relevance == Relevance::Notable,
        L"report classify: named pipes are notable");
    suite.expect(ClassifyFileActivity("", open).relevance == Relevance::Routine, L"report classify: empty path is routine");
    // 3) 模块。
    suite.expect(ClassifyModuleActivity("\\Device\\HarddiskVolume5\\Windows\\System32\\mswsock.dll", OperationClass::Load).reason
        == "system-module", L"report classify: System32 module is routine");
    suite.expect(ClassifyModuleActivity("\\Device\\HarddiskVolume5\\Program Files\\MacType\\MacType64.dll", OperationClass::Load).reason
        == "installed-software", L"report classify: injected installed-software module is routine");
    suite.expect(ClassifyModuleActivity("C:\\Users\\Felix\\AppData\\Local\\Temp\\x\\loader.dll", OperationClass::Load).relevance
        == Relevance::Notable, L"report classify: module from the user temp folder is notable");
    suite.expect(ClassifyModuleActivity("ntdll.dll", OperationClass::Query).reason == "module-query",
        L"report classify: GetModuleHandle-style name query is routine");
    suite.expect(ClassifyModuleActivity("evil.dll", OperationClass::Load).relevance == Relevance::Notable,
        L"report classify: name-only load stays notable");
    suite.expect(ClassifyModuleActivity("\\Device\\HarddiskVolume5\\Temp\\APIMonitor_x64.dll", OperationClass::Load).relevance
        == Relevance::Instrumentation, L"report classify: monitor DLL load is instrumentation");
}

// ------------------------------------------------------------
// 六、注册表与服务。
// ------------------------------------------------------------
void TestRegistryAndService(KswordTests::Suite& suite)
{
    suite.expect(ClassifyRegistryActivity("0x324\\000000000001", OperationClass::Query).reason == "unresolved-key",
        L"report classify: handle-relative key is unresolved");
    suite.expect(ClassifyRegistryActivity("0x2F4\\AppId_Catalog", OperationClass::Write).reason == "unresolved-key",
        L"report classify: handle-relative key stays unresolved even for writes");
    suite.expect(ClassifyRegistryActivity("", OperationClass::Create).reason == "unresolved-key",
        L"report classify: empty key is unresolved");
    suite.expect(ClassifyRegistryActivity("hklm\\Software\\Microsoft\\Rpc", OperationClass::Query).reason == "registry-read",
        L"report classify: registry query is routine");
    suite.expect(ClassifyRegistryActivity("hkcu\\Software\\App\\Settings", OperationClass::Write).relevance == Relevance::Notable,
        L"report classify: registry write is notable");
    suite.expect(ClassifyRegistryActivity("0xABCZ\\x", OperationClass::Query).reason == "registry-read",
        L"report classify: a key that only looks like a handle is not unresolved");
    suite.expect(IsPersistenceRegistryKey("hkcu\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"),
        L"report classify: Run key is persistence");
    suite.expect(IsPersistenceRegistryKey("HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\evil\\ImagePath"),
        L"report classify: service key is persistence");
    suite.expect(!IsPersistenceRegistryKey("hkcu\\Software\\App\\Settings"), L"report classify: app settings are not persistence");
    suite.expect(ClassifyServiceActivity(OperationClass::Open).reason == "service-query", L"report classify: opening a service is routine");
    // 互斥体：样本自己起的名字要列出来，系统组件给每个进程建的折叠掉。
    suite.expect(ClassifyMutexActivity("Global\\XGfEPir1NREV").relevance == Relevance::Notable, L"report classify: a custom mutex is notable");
    suite.expect(ClassifyMutexActivity("Local\\SM0:1234:304:WilStaging_02").reason == "system-mutex", L"report classify: WIL staging mutex is routine");
    suite.expect(ClassifyMutexActivity("").reason == "empty", L"report classify: an unnamed mutex is routine");
    // 新接入的 API 分类按动作归类。
    suite.expect(ClassifyOperation("file-delete", "DeleteFileW") == OperationClass::Delete
        && ClassifyOperation("registry-create", "RegCreateKeyExW") == OperationClass::Create
        && ClassifyOperation("registry-delete", "RegDeleteValueW") == OperationClass::Delete, L"report classify: delete and create families");
    suite.expect(ClassifyOperation("network-connect", "connect") == OperationClass::Connect
        && ClassifyOperation("process-shell-execute", "ShellExecuteExW") == OperationClass::Start, L"report classify: connect and shell execute families");
    suite.expect(ClassifyServiceActivity(OperationClass::Create).relevance == Relevance::Notable,
        L"report classify: creating a service is notable");
}

// ------------------------------------------------------------
// 七、地址范围、主机名与协议记录。
// ------------------------------------------------------------
void TestNetworkAndText(KswordTests::Suite& suite)
{
    suite.expect(ClassifyIpAddress("127.0.0.1") == AddressScope::Loopback, L"report classify: 127.0.0.1 is loopback");
    suite.expect(ClassifyIpAddress("10.1.2.3") == AddressScope::Private, L"report classify: 10/8 is private");
    suite.expect(ClassifyIpAddress("172.16.0.1") == AddressScope::Private, L"report classify: 172.16/12 is private");
    suite.expect(ClassifyIpAddress("172.32.0.1") == AddressScope::Public, L"report classify: 172.32 is public");
    suite.expect(ClassifyIpAddress("192.168.1.1") == AddressScope::Private, L"report classify: 192.168/16 is private");
    suite.expect(ClassifyIpAddress("169.254.1.1") == AddressScope::LinkLocal, L"report classify: 169.254/16 is link-local");
    suite.expect(ClassifyIpAddress("8.8.8.8") == AddressScope::Public, L"report classify: 8.8.8.8 is public");
    suite.expect(ClassifyIpAddress("0.0.0.0") == AddressScope::Unspecified, L"report classify: 0.0.0.0 is unspecified");
    suite.expect(ClassifyIpAddress("224.0.0.251") == AddressScope::Multicast, L"report classify: 224/4 is multicast");
    suite.expect(ClassifyIpAddress("::1") == AddressScope::Loopback, L"report classify: ::1 is loopback");
    suite.expect(ClassifyIpAddress("::") == AddressScope::Unspecified, L"report classify: :: is unspecified");
    suite.expect(ClassifyIpAddress("fe80::1") == AddressScope::LinkLocal, L"report classify: fe80::/10 is link-local");
    suite.expect(ClassifyIpAddress("fd00::1") == AddressScope::Private, L"report classify: fc00::/7 is private");
    suite.expect(ClassifyIpAddress("2001:4860:4860::8888") == AddressScope::Public, L"report classify: global IPv6 is public");
    suite.expect(ClassifyIpAddress("::ffff:127.0.0.1") == AddressScope::Loopback, L"report classify: mapped loopback is loopback");
    suite.expect(ClassifyIpAddress("1:2:3:4:5:6:7:8") == AddressScope::Public, L"report classify: full IPv6 parses");
    suite.expect(ClassifyIpAddress("256.1.1.1") == AddressScope::Invalid, L"report classify: octet over 255 is invalid");
    suite.expect(ClassifyIpAddress("1.2.3") == AddressScope::Invalid, L"report classify: three octets is invalid");
    suite.expect(ClassifyIpAddress("1::2::3") == AddressScope::Invalid, L"report classify: two :: is invalid");
    suite.expect(ClassifyIpAddress("abc") == AddressScope::Invalid, L"report classify: text is not an address");
    suite.expect(!LooksLikeHostName("26300"), L"report classify: a number is not a host name");
    suite.expect(LooksLikeHostName("example.com"), L"report classify: example.com is a host name");
    suite.expect(LooksLikeHostName("localhost"), L"report classify: localhost is a host name");
    suite.expect(LooksLikeHostName("xn--fiqs8s.cn."), L"report classify: punycode with trailing dot is a host name");
    suite.expect(!LooksLikeHostName("-bad.com"), L"report classify: label starting with a hyphen is rejected");
    suite.expect(!LooksLikeHostName("127.0.0.1"), L"report classify: an IP literal is not a host name");
    suite.expect(!LooksLikeHostName(""), L"report classify: empty is not a host name");
    suite.expect(!LooksLikeHostName("a b.com"), L"report classify: spaces are rejected");
    suite.expect(UrlHost("http://u:p@a.test:8080/x?y=http://b.test") == "a.test" && UrlHost("https://[fd00::1]:443/") == "fd00::1" &&
        UrlHost("http://a.test?q@c.test") == "a.test" && UrlHost("a.test/x").empty(), L"report classify: the host is cut from a URL");
    suite.expect(IsShareableHost("203.0.113.9") && IsShareableHost("dl.example.com") && IsShareableHost("XN--FIQS8S.CN."), L"report classify: public hosts can be shared");
    suite.expect(!IsShareableHost("127.0.0.1") && !IsShareableHost("192.168.1.1") && !IsShareableHost("fd00::1") && !IsShareableHost("localhost") &&
        !IsShareableHost("fileserver") && !IsShareableHost("printer.LOCAL.") && !IsShareableHost("1.1.168.192.in-addr.arpa") && !IsShareableHost(""),
        L"report classify: local and private hosts are not shared");
    suite.expect(IsEncodedProtocolText("AACR1|0000000000000001|000000000000000f"), L"report classify: AACR1 record is encoded");
    suite.expect(IsEncodedProtocolText("AASM2|0000000000000001"), L"report classify: AASM2 record is encoded");
    suite.expect(IsEncodedProtocolText("APC1|01"), L"report classify: APC1 record is encoded");
    suite.expect(!IsEncodedProtocolText("connect=0x2CD4DB2D2C0 verb=POST"), L"report classify: readable detail is not encoded");
    suite.expect(!IsEncodedProtocolText("C:\\Windows"), L"report classify: a path is not encoded");
    suite.expect(PathUnderVolume("\\Device\\HarddiskVolume5\\Windows\\System32\\a.dll") == "windows\\system32\\a.dll",
        L"report classify: device volume prefix is stripped");
    suite.expect(PathUnderVolume("\\??\\C:\\Users\\X") == "users\\x", L"report classify: NT drive prefix is stripped");
    suite.expect(PathUnderVolume("\\SystemRoot\\System32\\ntdll.dll") == "windows\\system32\\ntdll.dll",
        L"report classify: SystemRoot maps to windows");
    suite.expect(PathUnderVolume("relative\\path").empty(), L"report classify: relative path has no volume");
}
}

int RunBehaviorReportClassifyTests()
{
    KswordTests::Suite suite(L"BA report classify");
    TestSimilarOperationNames(suite);
    TestEtwEvents(suite);
    TestApiFamilies(suite);
    TestProcessRelation(suite);
    TestFileAndModuleRelevance(suite);
    TestRegistryAndService(suite);
    TestNetworkAndText(suite);
    suite.report();
    return suite.failures();
}
