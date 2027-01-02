// API 调用摘要解码（KswordCLI/BehaviorAnalysis/Rules/ApiBehaviorObservation.h）的离线测试。
//
// 采集端把参数写成“名=值”的短文本，读侧必须按固定格式拆开。拆错或整条放弃都不会报错，
// 只会让报告少一条命令行、少一个键路径，因此这里逐个格式钉死：
//   * 新接入的 API：注册表写入带键路径与数据、删除、连接、互斥体、特权、COM、外壳启动；
//   * 命令行与网址里的 “=” “<” “>” 是正常内容，不能因此放弃整条；
//   * 边界不唯一、参数不可读、被截断时必须放弃，不能拆出错误的值；
//   * 旧版采集端没有键路径的记录仍按旧格式读取。

#include "TestSupport.h"

#include "../KswordCLI/BehaviorAnalysis/Rules/ApiBehaviorObservation.h"

#include <optional>
#include <string>
#include <string_view>

namespace
{
using namespace ks::winapi_monitor;
using Ksword::BehaviorAnalysis::Rules::ReadApiBehaviorObservation;

// Packet：构造一条与采集端相同的调用记录。
// module/api/detail：模块、导出名、参数摘要；category：业务分类；bits：返回值；status：错误码。
ApiMonitorEventPacket Packet(const wchar_t* module, const wchar_t* api, EventCategory category, const std::wstring& detail,
    std::uint64_t bits, std::int32_t status = 0)
{
    ApiMonitorEventPacket packet{}; // 全部字段清零后逐项填写。
    packet.size = sizeof(packet);
    packet.version = kProtocolVersion;
    packet.eventKind = static_cast<std::uint32_t>(EventKind::ApiCall);
    packet.category = static_cast<std::uint32_t>(category);
    packet.hookKind = static_cast<std::uint32_t>(HookKind::Strong);
    packet.snapshotIndex = kApiCallReturnValueMarker;
    packet.resultKind = static_cast<std::uint32_t>(EventResultKind::StatusCode);
    packet.resultCode = status;
    packet.hookAddress = bits;
    packet.pid = 100;
    packet.tid = 200;
    packet.sessionIdentity = 1;
    wcscpy_s(packet.moduleName, module);
    wcscpy_s(packet.apiName, api);
    wcscpy_s(packet.detailText, detail.c_str());
    return packet;
}

// Field：解码后的一个参数，统一转成文本；没有解码出来时返回空。
std::optional<std::string> Field(const ApiMonitorEventPacket& packet, std::string_view id)
{
    const auto observation = ReadApiBehaviorObservation(packet); // 解码结果。
    for (const auto& parameter : observation ? observation->parameters : decltype(observation->parameters){})
    {
        if (parameter.id == id)
        {
            const auto* text = std::get_if<std::string>(&parameter.value); // 文本参数。
            return text ? *text : std::to_string(std::get<std::uint64_t>(parameter.value));
        }
    }
    return std::nullopt;
}

// Succeeded：返回约定是否判为成功；无法解释返回值时为空。
std::optional<bool> Succeeded(const ApiMonitorEventPacket& packet)
{
    const auto observation = ReadApiBehaviorObservation(packet);
    return observation ? std::optional(observation->succeeded) : std::nullopt;
}

// TestRegistry：键路径与写入数据。
void TestRegistry(KswordTests::Suite& suite)
{
    const auto registry = [](const wchar_t* api, const std::wstring& detail) { return Packet(L"Advapi32", api, EventCategory::Registry, detail, 0); };
    const auto run = registry(L"RegSetValueExW", L"hkey=0x2F4 value=Updater type=1 size=40 path=HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        L" cut=0 data=\"C:\\a b\\u.exe\" --id=7 end=1"); // 新版采集端的写值记录。
    suite.expect(Field(run, "registry.path") == "hkcu\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", L"写值记录还原键路径");
    suite.expect(Field(run, "registry.valueName") == "Updater", L"值名");
    suite.expect(Field(run, "registry.valueData") == "\"C:\\a b\\u.exe\" --id=7" && Field(run, "registry.valueDataCut") == "0", L"数据里可以有等号");
    const auto old = registry(L"RegSetValueExW", L"hkey=0x2F4 value=Updater type=1 size=40"); // 旧记录。
    suite.expect(Field(old, "registry.valueName") == "Updater" && !Field(old, "registry.path"), L"旧记录只有值名");
    const auto failed = Packet(L"Advapi32", L"RegSetValueExW", EventCategory::Registry, L"hkey=0x2F4 value=U type=1 size=4 path=HKLM\\SOFTWARE\\A end=1", 5, 5); // 拒绝访问。
    suite.expect(Succeeded(failed) == false && Field(failed, "registry.path") == "hklm\\SOFTWARE\\A", L"写入失败也有键路径");

    const auto keyed = registry(L"RegSetKeyValueW", L"hkey=0x2F4 subkey=Sub value=V flags=0x0 type=4 size=4 path=HKLM\\SOFTWARE\\A cut=0 data=0x1 end=1"); // 相对子键。
    suite.expect(Field(keyed, "registry.path") == "hklm\\SOFTWARE\\A\\Sub" && Field(keyed, "registry.valueData") == "0x1", L"相对子键接在父键后面");
    const auto predefined = registry(L"RegSetKeyValueW", L"hkey=0xFFFFFFFF80000001 subkey=Software\\A value=V flags=0x0 type=4 size=4 path=HKCU cut=0 data=0x1 end=1"); // 预定义根键。
    suite.expect(Field(predefined, "registry.path") == "hkcu\\Software\\A", L"预定义根键加子键");
    const auto created = registry(L"RegCreateKeyExW", L"key=HKLM\\SOFTWARE\\A options=0x0 disposition=1"); // 新建键。
    suite.expect(Field(created, "registry.path") == "hklm\\SOFTWARE\\A" && Field(created, "registry.disposition") == "1", L"新建键");
    const auto removed = registry(L"RegDeleteValueW", L"hkey=0x2F4 value=Updater type=0 size=0 path=HKCU\\Software\\A end=1"); // 删除值。
    suite.expect(Field(removed, "registry.path") == "hkcu\\Software\\A" && Field(removed, "registry.valueName") == "Updater", L"删除值");
    const auto unresolved = registry(L"RegCreateKeyExW", L"key=0x2F4\\A options=0x0 disposition=1"); // 句柄没有还原。
    suite.expect(!Field(unresolved, "registry.path"), L"句柄没有还原时不给绝对路径");
}

// TestText：文本边界。
void TestText(KswordTests::Suite& suite)
{
    const auto process = [](const std::wstring& detail) { return Packet(L"KernelBase", L"CreateProcessW", EventCategory::Process, detail, 1); };
    const auto redirect = process(L"app= cmd=cmd.exe /c set A=1 > C:\\t\\o.txt cwd= flags=0x0 inherit=0 childPid=5"); // 重定向与等号。
    suite.expect(Field(redirect, "process.commandLine") == "cmd.exe /c set A=1 > C:\\t\\o.txt", L"命令行里的等号与重定向是正常内容");
    const auto forged = process(L"app= cmd=a.exe cwd=x cwd= flags=0x0 inherit=0 childPid=5"); // 命令行里夹带后继字段名。
    suite.expect(!Field(forged, "process.commandLine"), L"边界不唯一时放弃");
    const auto unreadable = process(L"app= cmd=<unreadable> cwd= flags=0x0 inherit=0 childPid=5"); // 参数不可读。
    suite.expect(!Field(unreadable, "process.commandLine"), L"不可读参数不当作文本");
    const auto request = Packet(L"Winhttp", L"WinHttpOpenRequest", EventCategory::Network,
        L"connect=0x1 verb=POST object=/gate.php?id=1&u=2 flags=0x0 handle=0x2 arg1=0x1 arg2=0x1 arg3=0x1 arg4=0x0 arg5=0x0 arg6=0x0 arg7=0x0", 2); // 带查询串的请求。
    suite.expect(Field(request, "network.object") == "/gate.php?id=1&u=2", L"网址查询串");
}

// TestNetwork：套接字连接。
void TestNetwork(KswordTests::Suite& suite)
{
    const auto connect = [](const std::wstring& remote, std::uint64_t bits, std::int32_t status)
    {
        return Packet(L"Ws2_32", L"connect", EventCategory::Network, L"socket=0x1 connect request=0 transferred=0 flags=0x0 remote=" + remote + L" type=1 end=1", bits, status);
    };
    const auto v4 = connect(L"203.0.113.5:4444", 0, 0); // IPv4。
    suite.expect(Field(v4, "network.socketType") == "1", L"套接字类型");
    suite.expect(Field(v4, "network.remoteAddress") == "203.0.113.5" && Field(v4, "network.remotePort") == "4444" && Succeeded(v4) == true, L"IPv4 对端");
    const auto v6 = connect(L"2001:db8::1:443", 0, 0); // IPv6 地址本身含冒号。
    suite.expect(Field(v6, "network.remoteAddress") == "2001:db8::1" && Field(v6, "network.remotePort") == "443", L"IPv6 对端按最后一个冒号拆端口");
    const auto pending = connect(L"203.0.113.5:80", 0xffffffffu, 10035); // 非阻塞套接字。
    suite.expect(Succeeded(pending) == false && Field(pending, "network.remotePort") == "80", L"非阻塞连接保留对端");
    suite.expect(!Field(connect(L"<unknown>", 0, 0), "network.remoteAddress"), L"对端未知时不给地址");
    const auto send = Packet(L"Winhttp", L"WinHttpSendRequest", EventCategory::Network,
        L"request=0x2 optionalLen=5 method=POST cut=0 url=http://a.test/gate.php?id=1&u=2 end=1 arg1=0x2 arg2=0x0 arg3=0x0 arg4=0x0 arg5=0x5 arg6=0x5 arg7=0x0", 1); // 带网址的发送记录。
    suite.expect(Field(send, "network.url") == "http://a.test/gate.php?id=1&u=2" && Field(send, "network.method") == "POST" && Field(send, "network.urlCut") == "0", L"发送记录的方法与网址");
    const auto oldSend = Packet(L"Winhttp", L"WinHttpSendRequest", EventCategory::Network,
        L"request=0x2 headersLen=0 optionalLen=5 total=5 arg1=0x2 arg2=0x0 arg3=0x0 arg4=0x0 arg5=0x5 arg6=0x5 arg7=0x0", 1); // 旧记录没有网址。
    suite.expect(Succeeded(oldSend) == true && !Field(oldSend, "network.url"), L"旧的发送记录照常读取");
}

// TestSystem：互斥体、特权、COM、外壳启动、删除与改名。
void TestSystem(KswordTests::Suite& suite)
{
    const auto mutex = Packet(L"KernelBase", L"CreateMutexW", EventCategory::Thread, L"name=Global\\abc initialOwner=1 handle=0x50 arg1=0x0 arg2=0x1 arg3=0x7", 0x50); // 互斥体。
    suite.expect(Field(mutex, "mutex.name") == "Global\\abc" && Succeeded(mutex) == true, L"互斥体名称");
    const auto privilege = Packet(L"Advapi32", L"AdjustTokenPrivileges", EventCategory::Security,
        L"token=0x1 disableAll=0 privilegeCount=1 returnLen=0 enable=20 assigned=1 end=1 arg1=0x1 arg2=0x0", 1); // 启用特权。
    suite.expect(Field(privilege, "token.enabledPrivileges") == "20", L"启用的特权编号");
    const auto refused = Packet(L"Advapi32", L"AdjustTokenPrivileges", EventCategory::Security,
        L"token=0x1 disableAll=0 privilegeCount=1 returnLen=0 enable=20 assigned=0 end=1 arg1=0x1 arg2=0x0", 1); // 返回 TRUE，但令牌里没有这个特权。
    suite.expect(Succeeded(refused) == true && !Field(refused, "token.enabledPrivileges"), L"没有生效的特权不列出");
    const auto com = Packet(L"Ole32", L"CoCreateInstance", EventCategory::Com,
        L"clsctx=0x1 object=0x9 clsid={0F87369F-A4E5-4CFC-BD3E-73E6154572DD} end=1 arg2=0x0", 0); // 计划任务组件。
    suite.expect(Field(com, "com.classId") == "{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}" && Succeeded(com) == true, L"COM 类标识");
    const auto comFailed = Packet(L"Ole32", L"CoCreateInstance", EventCategory::Com, L"clsctx=0x1 object=0x0", 0x80040154u, static_cast<std::int32_t>(0x80040154u)); // 类未注册。
    suite.expect(Succeeded(comFailed) == false, L"HRESULT 最高位为 1 是失败");
    const auto shell = Packet(L"Shell32", L"ShellExecuteExW", EventCategory::Process, L"file=cmd.exe verb=runas params=/c echo 1>a process=0x0", 1); // 提权启动。
    suite.expect(Field(shell, "process.shellVerb") == "runas" && Field(shell, "process.shellParameters") == "/c echo 1>a", L"外壳启动的动作与参数");
    const auto shellFailed = Packet(L"Shell32", L"ShellExecuteW", EventCategory::Process, L"op=open file=a.exe params= cwd= end=1", 31, 2); // 返回值不大于 32。
    suite.expect(Succeeded(shellFailed) == false && Field(shellFailed, "process.shellFile") == "a.exe", L"ShellExecute 返回值不大于 32 是失败");
    const auto removed = Packet(L"KernelBase", L"DeleteFileW", EventCategory::File, L"path=C:\\t\\a=b.txt flags=0x0 arg1=0x7FF", 1); // 删除文件。
    suite.expect(Field(removed, "file.path") == "C:\\t\\a=b.txt", L"删除的文件");
    const auto actual = Packet(L"KernelBase", L"DeleteFileW", EventCategory::File, L"path=C:\\t\\a.txt flags=0x0 input_before.path=C:\\t\\a.txt arg1=0x7FF", 1); // 采集端实际写出的格式。
    suite.expect(Field(actual, "file.path") == "C:\\t\\a.txt", L"带调用前路径快照的删除记录");
    const auto lookup = [](const wchar_t* tail) // GetAddrInfoW，后面是生成包装器的四个入口参数。
    {
        return Packet(L"Ws2_32", L"GetAddrInfoW", EventCategory::Network, std::wstring(L"node=a.test service=443 result=0x10") + tail + L" arg1=0x1 arg2=0x0 arg3=0x2 arg4=0x3", 0);
    };
    suite.expect(Field(lookup(L" addresses=198.51.100.7,2001:db8::1 end=1"), "network.addresses") == "198.51.100.7,2001:db8::1" &&
        Field(lookup(L" addresses=198.51.100.7 end=1"), "network.domainLower") == "a.test", L"解析得到的地址与域名");
    suite.expect(Field(lookup(L""), "network.domainLower") == "a.test" && !Field(lookup(L""), "network.addresses"), L"没有地址的旧记录照常读取域名");
    const auto dns = Packet(L"Dnsapi", L"DnsQuery_W", EventCategory::Network, L"name=b.test type=16 options=0x0", 0); // 文本记录查询。
    suite.expect(Field(dns, "network.domainLower") == "b.test" && Field(dns, "network.recordType") == "16", L"DnsQuery 的域名与记录类型");
    const auto load = [](const wchar_t* module, const wchar_t* api, const std::wstring& detail, std::uint64_t bits) { return Packet(module, api, EventCategory::Loader, detail, bits); }; // 加载模块。
    suite.expect(Field(load(L"Kernel32", L"LoadLibraryExW", L"path=C:\\t\\a b.dll flags=0x800", 0x10), "module.name") == "C:\\t\\a b.dll" &&
        Field(load(L"ntdll", L"LdrLoadDll", L"path=y.dll search=tagged:0x801 flags=0x0 handle=0x7FF", 0), "module.name") == "y.dll", L"加载接口的模块名");
    suite.expect(!Field(load(L"Kernel32", L"LoadLibraryW", L"path=C:\\t\\a.dll", 0x10), "module.name"), L"无法确认完整的路径不采用");
    suite.expect(!Field(load(L"Kernel32", L"LoadLibraryW", L"path=C:\\t\\a.dll flags=0x0", 0x10), "module.name"), L"文件名里的文字不当成标志");
    const auto renamed = Packet(L"KernelBase", L"MoveFileExW", EventCategory::File, L"src=C:\\a.tmp dst=C:\\a.exe flags=0x1", 1); // 改名。
    suite.expect(Field(renamed, "file.sourcePath") == "C:\\a.tmp" && Field(renamed, "file.path") == "C:\\a.exe", L"改名前后的路径");
    suite.expect(Field(renamed, "file.moveFlags") == "1", L"改名标志");
}
}

int RunApiBehaviorDecodeTests()
{
    KswordTests::Suite suite(L"BA api decode"); // 套件名与 scripts/ksword-expected-suites.json 一致。
    TestRegistry(suite);
    TestText(suite);
    TestNetwork(suite);
    TestSystem(suite);
    suite.report();
    return suite.failures();
}
