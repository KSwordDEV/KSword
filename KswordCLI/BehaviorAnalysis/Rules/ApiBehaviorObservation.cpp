#include "ApiBehaviorObservation.h"
#include "../../../shared/evidence/ApiThreadResumeFields.h"
#include "../../../shared/evidence/ApiSectionMapReturnFields.h"

#include <initializer_list>
#include <algorithm>
#include <iterator>
#include <utility>

namespace Ksword::BehaviorAnalysis::Rules {
namespace {

// 固定布局中的一个字段：空 id 只校验而不发布；末尾文本没有结束证据，不允许发布。
enum class Encoding { Text, Decimal, Hex };
struct Part {
    std::wstring_view prefix; // 原生产 formatter 的固定字段前缀。
    Encoding encoding; // 原参数的实际编码。
    std::string_view id{}; // 对外字段 ID；选定文本由比较投影器另发 ASCII 小写字段。
};

// 有界转换 UTF-16，不使用本机代码页解释归档。ANSI 只接受无损的 ASCII 子集。
std::optional<std::string> Utf8(std::wstring_view text, bool ansi)
{
    // 采集端读不到参数时写的标记；出现在文本里说明值不完整，整段不采用。
    for (const std::wstring_view marker : {std::wstring_view(L"<unreadable>"), std::wstring_view(L"<null>"),
             std::wstring_view(L"<unknown>"), std::wstring_view(L"<possibly-truncated>")}) {
        if (text.find(marker) != text.npos) {
            return std::nullopt;
        }
    }
    std::string result; // 本次字符串的拥有型 UTF-8 数据。
    for (std::size_t index = 0; index < text.size(); ++index) {
        std::uint32_t code = static_cast<std::uint16_t>(text[index]); // 当前 Unicode 码点。
        if (code < 0x20 || code == 0x7f) {
            return std::nullopt; // 不接受控制字符。带“=”“<”“>”的命令行与网址是正常内容，字段边界由 Layout 核对唯一性。
        }
        if (ansi && code >= 0x80) {
            return std::nullopt; // 旧 ANSI formatter 逐字节扩展，未归档 ACP，不能恢复中文。
        }
        if (code >= 0xd800 && code <= 0xdbff) {
            if (++index == text.size()) {
                return std::nullopt;
            }
            const auto low = static_cast<std::uint16_t>(text[index]); // 代理对的低半部分。
            if (low < 0xdc00 || low > 0xdfff) {
                return std::nullopt;
            }
            code = 0x10000 + ((code - 0xd800) << 10) + low - 0xdc00;
        } else if (code >= 0xdc00 && code <= 0xdfff) {
            return std::nullopt;
        }
        // 显式编码，避免平台字符串转换引入替换字符后被当作精确匹配。
        if (code < 0x80) {
            result.push_back(static_cast<char>(code));
        } else if (code < 0x800) {
            result.push_back(static_cast<char>(0xc0 | (code >> 6)));
            result.push_back(static_cast<char>(0x80 | (code & 63)));
        } else if (code < 0x10000) {
            result.push_back(static_cast<char>(0xe0 | (code >> 12)));
            result.push_back(static_cast<char>(0x80 | ((code >> 6) & 63)));
            result.push_back(static_cast<char>(0x80 | (code & 63)));
        } else {
            result.push_back(static_cast<char>(0xf0 | (code >> 18)));
            result.push_back(static_cast<char>(0x80 | ((code >> 12) & 63)));
            result.push_back(static_cast<char>(0x80 | ((code >> 6) & 63)));
            result.push_back(static_cast<char>(0x80 | (code & 63)));
        }
    }
    return result;
}

// 只折叠 ASCII 大写，不依赖系统区域或静默改写非 ASCII 码点。
std::string Lower(std::string value)
{
    for (auto& character : value) {
        if (character >= 'A' && character <= 'Z') {
            character += 'a' - 'A';
        }
    }
    return value;
}

// 消费整个数字片段。溢出、负号、空白及非法尾字符均拒绝，不使用宽松的 strtoull。
std::optional<std::uint64_t> Number(std::wstring_view value, Encoding encoding)
{
    const auto base = encoding == Encoding::Hex ? 16u : 10u; // 此 formatter 的基数。
    if (base == 16) {
        if (!value.starts_with(L"0x")) {
            return std::nullopt;
        }
        value.remove_prefix(2);
    }
    if (value.empty()) {
        return std::nullopt;
    }
    std::uint64_t result = 0; // 已验证数字前缀的值。
    for (const auto character : value) {
        const unsigned digit = character >= L'0' && character <= L'9' ? character - L'0' :
            character >= L'A' && character <= L'F' ? character - L'A' + 10 :
            character >= L'a' && character <= L'f' ? character - L'a' + 10 : 16u;
        if (digit >= base || result > (UINT64_MAX - digit) / base) {
            return std::nullopt;
        }
        result = result * base + digit;
    }
    return result;
}

// 生成包装器在 formatter 后追加最多八个入口槽值；逐项验证而不把地址解释成字符串。
std::optional<std::wstring_view> WithoutArguments(std::wstring_view detail, unsigned count)
{
    constexpr std::wstring_view prefixes[] = {L" arg1=", L" arg2=", L" arg3=", L" arg4=",
        L" arg5=", L" arg6=", L" arg7=", L" arg8="}; // 生成器的固定尾字段顺序。
    if (!count || count > std::size(prefixes)) {
        return std::nullopt;
    }
    const auto first = detail.find(prefixes[0]); // 原 formatter 与生成尾部的边界。
    if (first == detail.npos) {
        return std::nullopt;
    }
    auto tail = detail.substr(first); // 必须全部消费且不接受重排、缺项或额外字段。
    for (unsigned index = 0; index < count; ++index) {
        if (!tail.starts_with(prefixes[index])) {
            return std::nullopt;
        }
        tail.remove_prefix(prefixes[index].size());
        const auto end = index + 1 == count ? tail.size() : tail.find(prefixes[index + 1]); // 此槽的完整值。
        if (end == tail.npos || !Number(tail.substr(0, end), Encoding::Hex)) {
            return std::nullopt;
        }
        tail.remove_prefix(end);
    }
    return tail.empty() ? std::optional{detail.substr(0, first)} : std::nullopt;
}

// 严格消费该 API 的完整格式。失败不发布任何参数，返回观察仍可独立保留。
bool Layout(ApiBehaviorObservation& result, std::wstring_view detail, bool ansi,
    std::initializer_list<Part> parts)
{
    std::vector<ApiBehaviorParameter> fields; // 仅在完整格式通过后提交。
    const auto* part = parts.begin(); // 当前 formatter 字段。
    for (; part != parts.end(); ++part) {
        if (!detail.starts_with(part->prefix)) {
            return false;
        }
        detail.remove_prefix(part->prefix.size());
        const bool last = part + 1 == parts.end(); // 最后一个字段必须是数值，文本需要后继分隔。
        const auto end = last ? detail.size() : detail.find((part + 1)->prefix); // 该字段的唯一合法后继边界。
        if (end == detail.npos || (last && part->encoding == Encoding::Text)) {
            return false;
        }
        // 文本里可能恰好含有后继字段的前缀：同一前缀出现两次就无法确定边界，整条不采用。
        if (!last && part->encoding == Encoding::Text &&
            detail.find((part + 1)->prefix, end + (part + 1)->prefix.size()) != detail.npos) {
            return false;
        }
        const auto value = detail.substr(0, end); // 本字段的完整有界片段。
        if (part->encoding == Encoding::Text) {
            const auto text = Utf8(value, ansi); // 拒绝歧义分隔、非法代理和不可读标记。
            if (!text) {
                return false;
            }
            // 完整布局中的空字符串也是已采值，例如注册表默认值名。
            // 不可读/未知指针仍由Utf8拒绝；不能把已采空串删成NotCollected，
            // 否则string.IsNullOrEmpty在真实原包上永远得不到应有的true。
            if (!part->id.empty()) {
                fields.push_back({part->id, *text});
            }
        } else {
            const auto number = Number(value, part->encoding); // 必须消费全字段。
            if (!number) {
                return false;
            }
            if (!part->id.empty()) {
                fields.push_back({part->id, *number});
            }
        }
        detail.remove_prefix(end);
    }
    if (!detail.empty()) {
        return false;
    }
    result.parameters = std::move(fields);
    return true;
}

// 从显式根键与子键组成规范比较值；不查询当前注册表，也不解析历史普通句柄。
void RegistryPath(ApiBehaviorObservation& result)
{
    std::string root; // 只有预定义根键才可恢复绝对键路径。
    std::string subkey; // 原包采集的精确子键文本。
    std::string base; // 采集端还原出的父键路径（不含根键），与独立子键拼接使用。
    for (const auto& field : result.parameters) {
        if (field.id == "registry.key") {
            const auto& key = std::get<std::string>(field.value); // RegOpenKey 的 HKxx\path。
            const auto slash = key.find('\\'); // 显式根键与原子键的分界。
            if (slash != key.npos) {
                root = Lower(key.substr(0, slash));
                base = key.substr(slash + 1);
            } else if (root.empty()) {
                root = Lower(key); // 句柄就是根键本身，例如 HKCU。
            }
        } else if (field.id == "registry.rootHandle") {
            const auto handle = std::get<std::uint64_t>(field.value); // x86 或符号扩展的 x64 预定义 HKEY。
            if (handle == 0x80000002ull || handle == 0xffffffff80000002ull) {
                root = "hklm";
            } else if (handle == 0x80000001ull || handle == 0xffffffff80000001ull) {
                root = "hkcu";
            }
        } else if (field.id == "registry.subkey") {
            subkey = std::get<std::string>(field.value);
        }
    }
    // SetKeyValue 的子键相对于句柄对应的父键；父键已还原时拼成完整路径，没有子键表示直接操作父键。
    if (!base.empty()) {
        subkey = subkey.empty() ? base : base + "\\" + subkey;
    }
    if ((root != "hklm" && root != "hkcu" && root != "hku" && root != "hkcr") || subkey.empty()) {
        return;
    }
    // 不折叠 ..、斜杠、重复分隔或尾空白；只对实际明确的 Windows 键名做 ASCII 大小写折叠。
    const auto path = root + "\\" + subkey; // 保留原子键大小写的显示值。
    result.parameters.push_back({"registry.path", path});
    result.parameters.push_back({"registry.pathLower", Lower(path)});
}

// SplitEndpoint：把“地址:端口”拆成 network.remoteAddress 与 network.remotePort；地址不可读或没有端口时返回 false。
bool SplitEndpoint(ApiBehaviorObservation& result)
{
    for (const auto& field : result.parameters) {
        if (field.id != "network.remote") {
            continue;
        }
        const auto& text = std::get<std::string>(field.value); // 采集端用 GetNameInfo 得到的数字地址与端口。
        const auto colon = text.rfind(':'); // 最后一个冒号之后是端口。
        if (colon == text.npos || colon == 0 || text.front() == '<') {
            return false;
        }
        const auto port = Number(std::wstring(text.begin() + static_cast<std::ptrdiff_t>(colon) + 1, text.end()), Encoding::Decimal); // 端口。
        if (!port || *port > 65535) {
            return false;
        }
        const auto address = text.substr(0, colon); // 先复制，追加参数会使 text 失效。
        result.parameters.push_back({"network.remoteAddress", address});
        result.parameters.push_back({"network.remotePort", *port});
        return true;
    }
    return false;
}

// ConfirmPrivileges：请求的特权没有全部启用时去掉特权清单，规则只对确实启用的特权下结论。
// AdjustTokenPrivileges 在令牌缺少某个特权时仍返回 TRUE，无法得知启用了哪几个。
void ConfirmPrivileges(ApiBehaviorObservation& result)
{
    const auto assigned = std::find_if(result.parameters.begin(), result.parameters.end(),
        [](const ApiBehaviorParameter& field) { return field.id == "token.privilegesAssigned"; }); // 采集端核对的结果。
    if (assigned != result.parameters.end() && std::get<std::uint64_t>(assigned->value) == 1) {
        return;
    }
    std::erase_if(result.parameters, [](const ApiBehaviorParameter& field) { return field.id == "token.enabledPrivileges"; });
}

// 文本投影额外发布有明确定义的比较字段，规则作者无需使用正则。
void ComparisonFields(ApiBehaviorObservation& result)
{
    std::vector<ApiBehaviorParameter> extra; // 迭代期间不使原参数容器失效。
    for (const auto& field : result.parameters) {
        const auto* text = std::get_if<std::string>(&field.value); // 只处理目录中登记的文本字段。
        if (!text) {
            continue;
        }
        if (field.id == "module.name") {
            extra.push_back({"module.nameLower", Lower(*text)});
        } else if (field.id == "registry.valueName") {
            extra.push_back({"registry.valueNameLower", Lower(*text)});
        } else if (field.id == "service.name") {
            extra.push_back({"service.nameLower", Lower(*text)});
        } else if (field.id == "process.application") {
            const auto slash = text->find_last_of("\\/"); // 应用参数的文件名，不从命令行猜执行目标。
            extra.push_back({"process.applicationBaseLower", Lower(text->substr(slash == text->npos ? 0 : slash + 1))});
        } else if (field.id == "network.host") {
            extra.push_back({"network.hostLower", Lower(*text)});
            // 域名投影只接受 ASCII DNS 标签，IP、URL、空标签和未知 IDN 不伪装成域名。
            auto domain = Lower(*text); // 单个 DNS 绝对名尾点可规范化移除。
            if (domain.ends_with('.')) {
                domain.pop_back();
            }
            bool valid = !domain.empty() && domain.size() <= 253; // DNS 展示名的总长度限制。
            bool alphabetic = false; // 排除纯数字 IPv4 字面量。
            bool numericHost = true; // Windows 也接受 0x7f000001 等十六进制 IPv4 表示。
            std::size_t begin = 0; // 当前标签起点。
            while (valid && begin < domain.size()) {
                const auto dot = domain.find('.', begin); // 当前标签的结束位置。
                const auto label = std::string_view(domain).substr(begin,
                    dot == domain.npos ? domain.size() - begin : dot - begin);
                valid = !label.empty() && label.size() <= 63 && label.front() != '-' && label.back() != '-';
                for (const auto ch : label) {
                    alphabetic = alphabetic || (ch >= 'a' && ch <= 'z');
                    valid = valid && ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-');
                }
                // 各段均为十进制/八进制数字或带 0x 的十六进制时，保守作为 IP 候选排除。
                const bool hexadecimal = label.starts_with("0x"); // 此段是否使用显式十六进制前缀。
                const auto digits = label.substr(hexadecimal ? 2 : 0); // 去掉前缀后的数字片段。
                bool numericLabel = !digits.empty(); // 不接受只有 0x 的空数值。
                for (const auto digit : digits) {
                    numericLabel = numericLabel && ((digit >= '0' && digit <= '9') ||
                        (hexadecimal && digit >= 'a' && digit <= 'f'));
                }
                numericHost = numericHost && numericLabel;
                begin = dot == domain.npos ? domain.size() : dot + 1;
            }
            if (valid && alphabetic && !numericHost && !domain.ends_with('.')) {
                extra.push_back({"network.domainLower", std::move(domain)});
            }
        }
    }
    result.parameters.insert(result.parameters.end(), extra.begin(), extra.end());
    RegistryPath(result);
}

} // namespace

// 返回约定来自已登记的精确导出，状态与参数各自缺失，不互相补造。
std::optional<ApiBehaviorObservation> ReadApiBehaviorObservation(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    using namespace ks::winapi_monitor;
    // AASM2先核对完整原包与独立读取状态；损坏新声明不能降级通用返回或Win32 BOOL。
    if (Evidence::DeclaresApiSectionMapReturn(packet)) {
        const auto mapping = Evidence::ReadApiSectionMapReturnFields(packet); // 同一原包的精确NT/Ex返回。
        if (!mapping) {
            return std::nullopt;
        }
        ApiBehaviorObservation returned; // 保留NTSTATUS错误域，不将成功LastError解释为失败。
        returned.succeeded = mapping->ntStatus >= 0;
        returned.returnBits = packet.hookAddress;
        returned.status = static_cast<std::uint32_t>(mapping->ntStatus);
        returned.statusDomain = "ntstatus";
        return returned;
    }
    // ANPC1先核对同包精确NT返回；成功零值不能落入process-start的Win32 BOOL分支。
    if (const auto created = Evidence::ReadApiNativeProcessCreateFields(packet))
    {
        ApiBehaviorObservation returned; // 仅返回观察；原NT参数由独立ANPC1规则投影提供。
        returned.succeeded = Evidence::ApiNativeProcessCreateCallOutcome(*created) ==
            Evidence::ApiNativeProcessCreateOutcome::Succeeded;
        returned.returnBits = packet.hookAddress;
        returned.status = static_cast<std::uint32_t>(created->ntStatus);
        returned.statusDomain = "ntstatus";
        return returned;
    }
    // AATR1先走专用协议及outcome核验，再只发布原返回元数据；绝不把其detail按普通formatter解释。
    if (packet.coverageState == Evidence::kApiThreadResumeFieldsMarker ||
        std::equal(Evidence::kApiThreadResumeFieldsPrefix.begin(), Evidence::kApiThreadResumeFieldsPrefix.end(),
            std::begin(packet.detailText))) {
        const auto outcome = Evidence::ApiThreadResumeCallOutcome(packet); // 精确接口、模块、有效位和原返回相互核对。
        if (outcome == Evidence::ApiThreadResumeOutcome::Unknown)
        {
            return std::nullopt; // 非法声明仍拒绝，不降级为legacy DWORD或通用NTSTATUS。
        }
        ApiBehaviorObservation returned; // 同一原包的返回槽和状态，用于细分失败原因而非补造恢复计数。
        returned.succeeded = outcome == Evidence::ApiThreadResumeOutcome::Succeeded;
        returned.returnBits = packet.hookAddress;
        returned.status = static_cast<std::uint32_t>(packet.resultCode);
        returned.statusDomain = Evidence::ApiMonitorPacketText(packet.apiName) == L"NtResumeThread"
            ? "ntstatus" : "win32";
        return returned;
    }
    const auto* clue = Evidence::ClassifyApiMonitorCall(packet); // 复用精确业务目录，不改变原归档线索计数。
    if (!clue || !packet.sessionIdentity || !packet.pid ||
        packet.hookKind != static_cast<std::uint32_t>(HookKind::Strong) ||
        packet.snapshotIndex != kApiCallReturnValueMarker ||
        (packet.resultKind != static_cast<std::uint32_t>(EventResultKind::StatusCode) &&
         packet.resultKind != static_cast<std::uint32_t>(EventResultKind::StatusUnknown))) {
        return std::nullopt;
    }
    const auto api = clue->api; // 生命周期专用协议继续由其独立读侧解释。
    const auto family = clue->family; // 当前正式目录中的单事件类别。
    ApiBehaviorObservation result; // 当前调用的独立返回事实。
    result.returnBits = packet.hookAddress;
    result.statusDomain = "win32";
    if (family == "registry-query" || family == "registry-write" || family == "network-name-query") {
        if (packet.hookAddress > UINT32_MAX) {
            return std::nullopt;
        }
        result.succeeded = packet.hookAddress == 0;
        result.statusDomain = family == "network-name-query" ? "addrinfo-return" : "lstatus";
    } else if (family == "registry-create" || family == "registry-delete") {
        // LSTATUS 返回，与既有注册表调用一致。
        if (packet.hookAddress > UINT32_MAX) {
            return std::nullopt;
        }
        result.succeeded = packet.hookAddress == 0;
        result.statusDomain = "lstatus";
    } else if (family == "network-download" || family == "com-create") {
        // HRESULT 返回：低 32 位的最高位为 0 表示成功。
        if (packet.hookAddress > UINT32_MAX) {
            return std::nullopt;
        }
        result.succeeded = (static_cast<std::uint32_t>(packet.hookAddress) & 0x80000000u) == 0;
        result.statusDomain = "hresult";
    } else if (family == "network-connect") {
        // connect 返回 0 表示已连接；非阻塞套接字返回 -1，状态为“正在连接”，由规则按状态区分。
        if (packet.hookAddress > UINT32_MAX) {
            return std::nullopt;
        }
        result.succeeded = packet.hookAddress == 0;
    } else if (family == "process-shell-execute") {
        // ShellExecuteEx 是 BOOL；ShellExecute 与 WinExec 大于 32（31）才表示成功。
        const bool extended = api == L"ShellExecuteExW" || api == L"ShellExecuteExA"; // BOOL 返回的两个导出。
        if (extended && packet.hookAddress > UINT32_MAX) {
            return std::nullopt;
        }
        result.succeeded = extended ? packet.hookAddress != 0 : packet.hookAddress > (api == L"WinExec" ? 31u : 32u);
    } else if (family == "file-delete" || family == "file-rename" || family == "credential-decrypt" || family == "token-privilege" ||
        family == "mutex-create") {
        // BOOL 返回；互斥体返回句柄，保留完整指针宽度。
        if (family != "mutex-create" && packet.hookAddress > UINT32_MAX) {
            return std::nullopt;
        }
        result.succeeded = packet.hookAddress != 0;
    } else if (family == "system-query" || family == "driver-load" || api == L"NtQueryInformationProcess" || api == L"NtResumeThread" || api == L"LdrLoadDll") {
        if (packet.hookAddress > UINT32_MAX) {
            return std::nullopt; // 此生产包装器将 32 位 NTSTATUS 零扩展存入返回槽。
        }
        const auto low = static_cast<std::uint32_t>(packet.hookAddress); // NTSTATUS 只解释低 32 位。
        result.succeeded = (low & 0x80000000u) == 0;
        result.statusDomain = "ntstatus";
    } else if (api == L"IsDebuggerPresent") {
        // 此查询返回的是是否存在调试器；FALSE不是调用失败，Strong Hook保存规范0/1。
        if (packet.hookAddress > 1) {
            return std::nullopt;
        }
        result.succeeded = true;
    } else if (api == L"CheckRemoteDebuggerPresent") {
        // 此接口的BOOL才表示调用成功；实际查询输出由独立有效位控制。
        if (packet.hookAddress > UINT32_MAX) {
            return std::nullopt;
        }
        result.succeeded = packet.hookAddress != 0;
    } else if (api == L"ResumeThread") {
        // DWORD为旧挂起计数，0表示调用成功；只有0xffffffff是失败返回，不按BOOL解释。
        if (packet.hookAddress > UINT32_MAX) {
            return std::nullopt;
        }
        result.succeeded = packet.hookAddress != UINT32_MAX;
    } else if (family == "file-open") {
        result.succeeded = packet.hookAddress != 0 && packet.hookAddress != UINT64_MAX &&
            packet.hookAddress != UINT32_MAX; // x64 与 x86 INVALID_HANDLE_VALUE 均拒绝。
    } else if (family == "process-enumeration" || family == "module-query" || family == "module-load" || family == "process-start" ||
        family == "file-copy" || family == "file-write" || family == "service-control" ||
        family == "network-session" || family == "network-request") {
        // 句柄返回保留完整指针宽度；BOOL 返回只允许生产包装器保存的低 32 位。
        const bool handleReturn = family == "module-load" || api == L"GetModuleHandleW" || api == L"GetModuleHandleA" ||
            api == L"CreateServiceW" || api == L"CreateServiceA" || api == L"OpenServiceW" ||
            api == L"OpenServiceA" || family == "network-session" || api == L"WinHttpOpenRequest" ||
            api == L"HttpOpenRequestW" || api == L"HttpOpenRequestA";
        if (!handleReturn && packet.hookAddress > UINT32_MAX) {
            return std::nullopt;
        }
        result.succeeded = packet.hookAddress != 0;
    } else {
        return std::nullopt;
    }
    // 已登记的无错误源包装器只在失败时声明 StatusUnknown；状态型 API 始终有返回状态。
    if (packet.resultKind == static_cast<std::uint32_t>(EventResultKind::StatusUnknown) &&
        (result.succeeded || result.statusDomain != "win32")) {
        return std::nullopt;
    }
    // 仅原包声明有效时发布状态。零成功的 API 还要求状态与返回低位相符。
    if (packet.resultKind == static_cast<std::uint32_t>(EventResultKind::StatusCode)) {
        result.status = family == "network-name-query" ? static_cast<std::uint32_t>(result.returnBits) :
            static_cast<std::uint32_t>(packet.resultCode); // GetAddrInfo 错误由返回值给出，包装器的 WSA 状态不保证对应。
        if ((result.statusDomain != "win32" && *result.status != static_cast<std::uint32_t>(result.returnBits)) ||
            (result.statusDomain == "win32" && result.succeeded && *result.status != 0)) {
            return std::nullopt;
        }
    }
    if (api == L"ResumeThread" && result.succeeded) {
        // 该值来自显式返回槽而非detail；直接NT入口的可选输出没有独立有效位，不猜计数。
        result.parameters.push_back({"thread.previousSuspendCount", result.returnBits});
    }
    if (api == L"IsDebuggerPresent") {
        // 返回槽本身就是该查询的输出，直接发布可信零/一，不依赖摘要或读端系统状态。
        result.parameters.push_back({"process.debuggerPresent", result.returnBits});
        return result;
    }
    // 文本布局独立校验：无尾界、满缓冲及可识别的截断/不可读标记不作为参数来源。
    auto detail = Evidence::ApiMonitorPacketText(packet.detailText); // 完整包内的 NUL 终止视图。
    if (family == "module-load") {
        // 既有加载器格式经detailLimitChars截断且未归档独立完整性位；保留摘要而不猜完整路径。
        if (detail.starts_with(L"path=")) result.moduleLoadSummary = std::wstring(detail);
        // 路径后面还有字段并且能完整解析时，路径一定没有被截断，可以作为模块名；
        // LoadLibraryW/A 的摘要只有路径，仍不采用，它们内部的 LdrLoadDll 会给出完整记录。
        using E = Encoding;
        // 每个接口只按自己写出的格式解析，文件名里恰好含 " flags=" 时不会认错。
        const bool ansiName = api == L"LoadLibraryExA"; // 名称是否来自 ANSI 接口。
        const bool whole = detail.size() + 1 < std::size(packet.detailText); // 摘要没有写满，末尾字段完整。
        const bool native = whole && api == L"LdrLoadDll" && Layout(result, detail, false,
            {{L"path=", E::Text, "module.name"}, {L" search=", E::Text}, {L" flags=", E::Hex}, {L" handle=", E::Hex}}); // 系统底层加载接口。
        const bool extended = whole && (ansiName || api == L"LoadLibraryExW") && Layout(result, detail, ansiName,
            {{L"path=", E::Text, "module.name"}, {L" flags=", E::Hex}}); // 带标志的加载接口。
        if (native || extended) {
            ComparisonFields(result);
        }
        return result;
    }
    if (detail.empty() || detail.size() + 1 >= std::size(packet.detailText)) {
        return result;
    }
    const bool ansi = api.ends_with(L"A") || api == L"getaddrinfo" ||
        api == L"Module32First" || api == L"Module32Next"; // 未归档 ACP 的接口只解 ASCII。
    // 专用处理器没有 arg 尾；生成包装器按实际签名核验完整尾部后才解码具名参数。
    unsigned arguments = 0; // 当前精确 API 的生成入口槽数量。
    if (api.starts_with(L"Module32")) {
        arguments = 2;
    } else if (api == L"GetModuleHandleW" || api == L"GetModuleHandleA" || api == L"DeleteService") {
        arguments = 1;
    } else if (api.starts_with(L"DnsQuery_")) {
        arguments = 0; // 专用处理器，没有入口参数尾。
    } else if (family == "system-query" || family == "network-name-query" || api == L"WinHttpConnect") {
        arguments = 4;
    } else if (api == L"CreateServiceW" || api == L"CreateServiceA" ||
        api == L"InternetConnectW" || api == L"InternetConnectA" ||
        api == L"HttpOpenRequestW" || api == L"HttpOpenRequestA") {
        arguments = 8;
    } else if (api == L"OpenServiceW" || api == L"OpenServiceA" || api == L"StartServiceW" || api == L"StartServiceA") {
        arguments = 3;
    } else if (api == L"WinHttpOpenRequest" || api == L"WinHttpSendRequest") {
        arguments = 7;
    } else if (api == L"HttpSendRequestW" || api == L"HttpSendRequestA") {
        arguments = 5;
    } else if (family == "file-delete") {
        arguments = 1;
    } else if (family == "mutex-create") {
        arguments = 3;
    } else if (family == "credential-decrypt") {
        arguments = 7;
    } else if (family == "token-privilege" || family == "com-create") {
        // 两者的摘要以 end=1 结束，后面是生成包装器追加的入口槽；没有完整标记的旧记录不解码参数。
        constexpr std::wstring_view complete = L" end=1"; // 完整标记。
        const auto end = detail.find(complete);
        if (end == detail.npos) {
            return result;
        }
        detail = detail.substr(0, end + complete.size());
    }
    if (arguments) {
        constexpr std::wstring_view failed = L" call_failed=1 error=unavailable"; // 无错误源接口的生成尾注。
        if (!result.succeeded && packet.resultKind == static_cast<std::uint32_t>(EventResultKind::StatusUnknown) &&
            detail.ends_with(failed)) {
            detail.remove_suffix(failed.size());
        }
        const auto formatter = WithoutArguments(detail, arguments); // 只有具名部分与签名尾均合法才发布字段。
        if (!formatter) {
            return result;
        }
        detail = *formatter;
    }
    using E = Encoding;
    bool decoded = false; // 仅完整布局成功后发布参数。
    if (api == L"RegOpenKeyW" || api == L"RegOpenKeyA" || api == L"RegOpenKeyExW" || api == L"RegOpenKeyExA") {
        decoded = Layout(result, detail, ansi, {{L"key=", E::Text, "registry.key"}, {L" sam=", E::Hex}});
    } else if (api == L"RegGetValueW" || api == L"RegGetValueA" || api == L"RegSetKeyValueW" || api == L"RegSetKeyValueA") {
        // GetValue/SetKeyValue 共享的真实格式包含子键；普通句柄仍不足以生成绝对路径。
        decoded = Layout(result, detail, ansi, {{L"hkey=", E::Hex, "registry.rootHandle"},
                {L" subkey=", E::Text, "registry.subkey"}, {L" value=", E::Text, "registry.valueName"},
                {L" flags=", E::Hex}, {L" type=", E::Decimal, "registry.valueType"}, {L" size=", E::Decimal},
                {L" path=", E::Text, "registry.key"}, {L" cut=", E::Decimal, "registry.valueDataCut"},
                {L" data=", E::Text, "registry.valueData"}, {L" end=", E::Decimal}}) ||
            Layout(result, detail, ansi, {{L"hkey=", E::Hex, "registry.rootHandle"},
                {L" subkey=", E::Text, "registry.subkey"}, {L" value=", E::Text, "registry.valueName"},
                {L" flags=", E::Hex}, {L" type=", E::Decimal}, {L" size=", E::Decimal},
                {L" path=", E::Text, "registry.key"}, {L" end=", E::Decimal}}) ||
            Layout(result, detail, ansi, {{L"hkey=", E::Hex, "registry.rootHandle"},
                {L" subkey=", E::Text, "registry.subkey"}, {L" value=", E::Text, "registry.valueName"},
                {L" flags=", E::Hex}, {L" type=", E::Decimal}, {L" size=", E::Decimal}});
    } else if (api == L"RegQueryValueExW" || api == L"RegQueryValueExA" || api == L"RegSetValueExW" || api == L"RegSetValueExA" ||
        api == L"RegDeleteValueW" || api == L"RegDeleteValueA") {
        // 新版采集端附上键路径与写入数据；旧记录只有句柄、值名、类型与长度。
        decoded = Layout(result, detail, ansi, {{L"hkey=", E::Hex, "registry.rootHandle"},
                {L" value=", E::Text, "registry.valueName"}, {L" type=", E::Decimal, "registry.valueType"}, {L" size=", E::Decimal},
                {L" path=", E::Text, "registry.key"}, {L" cut=", E::Decimal, "registry.valueDataCut"},
                {L" data=", E::Text, "registry.valueData"}, {L" end=", E::Decimal}}) ||
            Layout(result, detail, ansi, {{L"hkey=", E::Hex, "registry.rootHandle"},
                {L" value=", E::Text, "registry.valueName"}, {L" type=", E::Decimal}, {L" size=", E::Decimal},
                {L" path=", E::Text, "registry.key"}, {L" end=", E::Decimal}}) ||
            Layout(result, detail, ansi, {{L"hkey=", E::Hex, "registry.rootHandle"},
                {L" value=", E::Text, "registry.valueName"}, {L" type=", E::Decimal}, {L" size=", E::Decimal}});
    } else if (family == "registry-create") {
        decoded = Layout(result, detail, ansi, {{L"key=", E::Text, "registry.key"}, {L" options=", E::Hex},
            {L" disposition=", E::Decimal, "registry.disposition"}});
    } else if (family == "registry-delete") {
        decoded = Layout(result, detail, ansi, {{L"key=", E::Text, "registry.key"}, {L" view=", E::Hex}});
    } else if (family == "file-delete") {
        // 采集端在参数前追加调用前读到的路径（最多 72 字），与前面的 path 是同一个参数，只用前面的完整值。
        if (const auto before = detail.rfind(L" input_before.path="); before != detail.npos) {
            detail = detail.substr(0, before);
        }
        decoded = Layout(result, detail, ansi, {{L"path=", E::Text, "file.path"}, {L" flags=", E::Hex}});
    } else if (family == "file-rename") {
        decoded = Layout(result, detail, ansi, {{L"src=", E::Text, "file.sourcePath"}, {L" dst=", E::Text, "file.path"}, {L" flags=", E::Hex, "file.moveFlags"}});
    } else if (family == "mutex-create") {
        decoded = Layout(result, detail, ansi, {{L"name=", E::Text, "mutex.name"}, {L" initialOwner=", E::Decimal}, {L" handle=", E::Hex}});
    } else if (family == "token-privilege") {
        decoded = Layout(result, detail, ansi, {{L"token=", E::Hex}, {L" disableAll=", E::Decimal}, {L" privilegeCount=", E::Decimal},
            {L" returnLen=", E::Decimal}, {L" enable=", E::Text, "token.enabledPrivileges"}, {L" assigned=", E::Decimal, "token.privilegesAssigned"}, {L" end=", E::Decimal}});
        ConfirmPrivileges(result);
    } else if (family == "com-create") {
        decoded = Layout(result, detail, ansi, {{L"clsctx=", E::Hex}, {L" object=", E::Hex}, {L" clsid=", E::Text, "com.classId"}, {L" end=", E::Decimal}});
    } else if (family == "network-connect") {
        // 动作词固定为 connect；地址与端口在读侧拆开，IPv6 地址里的冒号不影响端口。
        decoded = Layout(result, detail, ansi, {{L"socket=", E::Hex}, {L" connect request=", E::Decimal}, {L" transferred=", E::Decimal},
            {L" flags=", E::Hex}, {L" remote=", E::Text, "network.remote"}, {L" type=", E::Decimal, "network.socketType"}, {L" end=", E::Decimal}}) && SplitEndpoint(result);
    } else if (family == "network-download") {
        decoded = Layout(result, detail, ansi, {{L"url=", E::Text, "network.url"}, {L" file=", E::Text, "file.path"}, {L" end=", E::Decimal}});
    } else if (api == L"ShellExecuteExW" || api == L"ShellExecuteExA") {
        decoded = Layout(result, detail, ansi, {{L"file=", E::Text, "process.shellFile"}, {L" verb=", E::Text, "process.shellVerb"},
            {L" params=", E::Text, "process.shellParameters"}, {L" process=", E::Hex}});
    } else if (api == L"ShellExecuteW" || api == L"ShellExecuteA") {
        decoded = Layout(result, detail, ansi, {{L"op=", E::Text, "process.shellVerb"}, {L" file=", E::Text, "process.shellFile"},
            {L" params=", E::Text, "process.shellParameters"}, {L" cwd=", E::Text}, {L" end=", E::Decimal}});
    } else if (api == L"WinExec") {
        decoded = Layout(result, detail, true, {{L"cmd=", E::Text, "process.commandLine"}, {L" show=", E::Decimal}});
    } else if (api == L"GetModuleHandleW" || api == L"GetModuleHandleA") {
        // 查询参数与枚举输出分开，枚举失败时不读取残留结构内的名字。
        decoded = Layout(result, detail, ansi, {{L"name=", E::Text, "module.name"}, {L" module=", E::Hex}});
    } else if (api.starts_with(L"Module32")) {
        decoded = result.succeeded && Layout(result, detail, ansi, {{L"snapshot=", E::Hex},
            {L" module=", E::Text, "module.name"}, {L" base=", E::Hex}});
    } else if (api == L"NtQuerySystemInformation") {
        decoded = Layout(result, detail, ansi, {{L"class=", E::Decimal, "system.informationClass"},
            {L" length=", E::Decimal}, {L" return=", E::Decimal}});
    } else if (api == L"CheckRemoteDebuggerPresent") {
        // 最长合法数值摘要小于生产64字符下限，避免截尾数字变成另一合法结果。
        ApiBehaviorObservation output = result; // 仅完整格式和有效位通过后提交查询输出。
        const bool captured = detail.size() < 64 && Layout(output, detail, ansi, {
            {L"process=", E::Hex},
            {L" outputValid=", E::Decimal, "process.debuggerOutputValid"},
            {L" debuggerPresent=", E::Decimal, "process.debuggerPresent"}});
        if (captured && output.succeeded &&
            std::get<std::uint64_t>(output.parameters[0].value) == 1 &&
            std::get<std::uint64_t>(output.parameters[1].value) <= 1) {
            result.parameters = std::move(output.parameters);
            decoded = true;
        } else {
            // 调用失败或成功后未安全读到输出只保留显式0；缺失不补成无调试器。
            output = result;
            if (detail.size() < 64 && Layout(output, detail, ansi, {
                    {L"process=", E::Hex},
                    {L" outputValid=", E::Decimal, "process.debuggerOutputValid"}}) &&
                std::get<std::uint64_t>(output.parameters[0].value) == 0) {
                result.parameters = std::move(output.parameters);
                decoded = true;
            }
        }
    } else if (api == L"NtQueryInformationProcess") {
        // 旧摘要仍按原三字段读取；追加字段只接受三种已知调试查询的精确可选格式。
        const auto base = std::initializer_list<Part>{{L"process=", E::Hex},
            {L" class=", E::Decimal, "process.informationClass"}, {L" size=", E::Decimal}};
        ApiBehaviorObservation legacyOutput = result; // 旧三字段摘要的候选结果。
        decoded = Layout(legacyOutput, detail, ansi, base);
        std::uint64_t informationClass = UINT64_MAX; // 完整摘要解码出的请求信息类。
        if (decoded) {
            result.parameters = std::move(legacyOutput.parameters);
            for (const auto& parameter : result.parameters) {
                if (parameter.id == "process.informationClass") {
                    informationClass = std::get<std::uint64_t>(parameter.value);
                    break;
                }
            }
        }
        ApiBehaviorObservation missingOutput = result; // 追加格式的无值候选，不污染旧摘要结果。
        const bool missingLayout = Layout(missingOutput, detail, ansi, {{L"process=", E::Hex},
                {L" class=", E::Decimal, "process.informationClass"}, {L" size=", E::Decimal},
                {L" outputValid=", E::Decimal, "process.debugQueryOutputValid"},
                {L" outputBits=", E::Decimal, "process.debugQueryOutputBits"}}); // 只带有效位与类型宽度的追加摘要。
        ApiBehaviorObservation observedOutput = result; // 追加完整输出值的候选结果。
        const bool observedLayout = Layout(observedOutput, detail, ansi, {{L"process=", E::Hex},
            {L" class=", E::Decimal, "process.informationClass"}, {L" size=", E::Decimal},
            {L" outputValid=", E::Decimal, "process.debugQueryOutputValid"},
            {L" outputBits=", E::Decimal, "process.debugQueryOutputBits"},
            {L" output=", E::Decimal, "process.debugQueryOutput"}}); // 带实际标量的追加摘要。
        if (missingLayout || observedLayout) {
            const auto& candidate = observedLayout ? observedOutput : missingOutput; // 选择已完整解码的追加布局。
            for (const auto& parameter : candidate.parameters) {
                if (parameter.id == "process.informationClass") {
                    informationClass = std::get<std::uint64_t>(parameter.value);
                    break;
                }
            }
        }
        if (informationClass == 7 || informationClass == 30 || informationClass == 31) {
            const unsigned expectedBits = informationClass == 31 ? 32u : 0u; // 指针类宽度由摘要明确给出。
            if (missingLayout) {
                std::uint64_t valid = UINT64_MAX; // 输出标量是否实际安全读取的显式标记。
                std::uint64_t bits = 0; // 本次输出的原生标量类型宽度。
                for (const auto& parameter : missingOutput.parameters) {
                    if (parameter.id == "process.debugQueryOutputValid") {
                        valid = std::get<std::uint64_t>(parameter.value);
                    } else if (parameter.id == "process.debugQueryOutputBits") {
                        bits = std::get<std::uint64_t>(parameter.value);
                    }
                }
                const bool widthValid = expectedBits ? bits == expectedBits : bits == 32 || bits == 64; // flags固定32位，其余仅接受指针宽度。
                if (valid == 0 && widthValid) {
                    result.parameters = std::move(missingOutput.parameters);
                    decoded = true;
                }
            }
            if (!decoded && observedLayout) {
                std::uint64_t valid = UINT64_MAX; // 仅字面量 1 表示后续输出是已捕获值。
                std::uint64_t bits = 0; // 用于拒绝与信息类不符的标量宽度。
                std::uint64_t output = 0; // 已核验的完整输出数字，允许真实零值。
                for (const auto& parameter : observedOutput.parameters) {
                    if (parameter.id == "process.debugQueryOutputValid") {
                        valid = std::get<std::uint64_t>(parameter.value);
                    } else if (parameter.id == "process.debugQueryOutputBits") {
                        bits = std::get<std::uint64_t>(parameter.value);
                    } else if (parameter.id == "process.debugQueryOutput") {
                        output = std::get<std::uint64_t>(parameter.value);
                    }
                }
                const bool widthValid = expectedBits ? bits == expectedBits : bits == 32 || bits == 64; // 拒绝信息类与类型宽度不匹配。
                const bool valueFits = bits == 32 ? output <= UINT32_MAX : bits == 64; // 32位输出不可携带越界高位。
                if (observedOutput.succeeded && valid == 1 && widthValid && valueFits) {
                    result.parameters = std::move(observedOutput.parameters);
                    decoded = true;
                }
            }
        }
        if (!decoded) {
            decoded = Layout(result, detail, ansi, base); // 非调试类或旧摘要仍沿原三字段兼容路径。
        }
    } else if (api == L"CreateProcessW" || api == L"CreateProcessA") {
        // 应用参数和命令行是两份独立数据；不根据命令行头词猜实际映像。
        decoded = Layout(result, detail, ansi, {{L"app=", E::Text, "process.application"},
            {L" cmd=", E::Text, "process.commandLine"}, {L" cwd=", E::Text}, {L" flags=", E::Hex},
            {L" inherit=", E::Decimal}, {L" childPid=", E::Decimal}});
    } else if (family == "file-open") {
        decoded = Layout(result, detail, ansi, {{L"path=", E::Text, "file.path"},
            {L" access=", E::Hex, "file.desiredAccess"}, {L" share=", E::Hex},
            {L" disposition=", E::Decimal, "file.creationDisposition"}, {L" flags=", E::Hex}, {L" handle=", E::Hex}});
    } else if (family == "file-copy") {
        decoded = Layout(result, detail, ansi, {{L"src=", E::Text, "file.sourcePath"},
            {L" dst=", E::Text, "file.path"}, {L" flags=", E::Hex}});
    } else if (family == "file-write") {
        const auto pathMarker = detail.find(L" pathChars=");
        if (api == L"WriteFile" && result.succeeded && pathMarker != detail.npos) {
            const auto pathStart = detail.find(L" path=", pathMarker);
            if (pathStart == detail.npos || !detail.ends_with(L" end=1")) return result;
            const auto count = Number(detail.substr(pathMarker + 11, pathStart - pathMarker - 11), E::Decimal);
            if (!count || !*count || detail.size() < pathStart + 12 || detail.size() - pathStart - 12 != *count) return result;
            const bool identity = detail.substr(0, pathMarker).find(L" volume=") != detail.npos;
            decoded = identity ? Layout(result, detail, false, {{L"handle=", E::Hex},
                {L" request=", E::Decimal, "file.requestedBytes"}, {L" transferred=", E::Decimal, "file.transferredBytes"},
                {L" volume=", E::Hex, "file.volumeSerial"}, {L" fileId=", E::Text, "file.fileId"},
                {L" pathChars=", E::Decimal}, {L" path=", E::Text, "file.path"}, {L" end=", E::Decimal}}) :
                Layout(result, detail, false, {{L"handle=", E::Hex},
                {L" request=", E::Decimal, "file.requestedBytes"}, {L" transferred=", E::Decimal, "file.transferredBytes"},
                {L" pathChars=", E::Decimal}, {L" path=", E::Text, "file.path"}, {L" end=", E::Decimal}});
            if (decoded && identity) {
                for (const auto& field : result.parameters) {
                    if (field.id != "file.fileId") continue;
                    const auto* id = std::get_if<std::string>(&field.value);
                    if (!id || id->size() != 32 || !std::all_of(id->begin(), id->end(), [](char ch) {
                        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
                    })) {
                        result.parameters.clear();
                        return result;
                    }
                }
            }
        } else {
            // 旧包仅有完成字节数；异步未知和配置截断仍不补造路径/完成事实。
            decoded = result.succeeded && detail.size() < 64 && Layout(result, detail, ansi, {{L"handle=", E::Hex},
                {L" request=", E::Decimal, "file.requestedBytes"},
                {L" transferred=", E::Decimal, "file.transferredBytes"}});
        }
    } else if (api == L"CreateServiceW" || api == L"CreateServiceA") {
        // 只采服务创建请求中的名称、启动类型与路径；不查询运行状态或密码。
        decoded = Layout(result, detail, ansi, {{L"service=", E::Text, "service.name"},
            {L" type=", E::Hex, "service.type"}, {L" start=", E::Hex, "service.startType"},
            {L" path=", E::Text, "service.binaryPath"}, {L" handle=", E::Hex}});
    } else if (api == L"OpenServiceW" || api == L"OpenServiceA") {
        decoded = Layout(result, detail, ansi, {{L"scm=", E::Hex}, {L" service=", E::Text, "service.name"},
            {L" access=", E::Hex}, {L" handle=", E::Hex}});
    } else if (api == L"StartServiceW" || api == L"StartServiceA") {
        decoded = Layout(result, detail, ansi, {{L"service=", E::Hex}, {L" argc=", E::Decimal}});
    } else if (api == L"DeleteService") {
        decoded = Layout(result, detail, ansi, {{L"service=", E::Hex}});
    } else if (api == L"WinHttpConnect") {
        // 会话请求的主机与端口仅属于当前调用，不能串接成另一个请求的目标。
        decoded = Layout(result, detail, ansi, {{L"session=", E::Hex}, {L" host=", E::Text, "network.host"},
            {L" port=", E::Decimal, "network.port"}, {L" handle=", E::Hex}});
    } else if (api == L"InternetConnectW" || api == L"InternetConnectA") {
        decoded = Layout(result, detail, ansi, {{L"root=", E::Hex}, {L" host=", E::Text, "network.host"},
            {L" port=", E::Decimal, "network.port"}, {L" service=", E::Decimal}, {L" handle=", E::Hex}});
    } else if (api.starts_with(L"DnsQuery_")) {
        // 解析成功且放得下时摘要带地址；两种写法都完整，按有没有地址分别读取。
        decoded = Layout(result, detail, ansi, {{L"name=", E::Text, "network.host"}, {L" type=", E::Decimal, "network.recordType"},
                {L" options=", E::Hex}, {L" addresses=", E::Text, "network.addresses"}, {L" end=", E::Decimal}}) ||
            Layout(result, detail, ansi, {{L"name=", E::Text, "network.host"}, {L" type=", E::Decimal, "network.recordType"}, {L" options=", E::Hex}});
    } else if (family == "network-name-query") {
        decoded = Layout(result, detail, ansi, {{L"node=", E::Text, "network.host"}, {L" service=", E::Text}, {L" result=", E::Hex},
                {L" addresses=", E::Text, "network.addresses"}, {L" end=", E::Decimal}}) ||
            Layout(result, detail, ansi, {{L"node=", E::Text, "network.host"}, {L" service=", E::Text}, {L" result=", E::Hex}});
    } else if (api == L"WinHttpOpenRequest" || api == L"HttpOpenRequestW" || api == L"HttpOpenRequestA") {
        // 只发布完整方法及对象；响应状态、正文和上下游连接均没有当前包证据。
        decoded = Layout(result, detail, ansi, {{L"connect=", E::Hex}, {L" verb=", E::Text, "network.method"},
            {L" object=", E::Text, "network.object"}, {L" flags=", E::Hex}, {L" handle=", E::Hex}});
    } else if ((api == L"WinHttpSendRequest" || api == L"HttpSendRequestW" || api == L"HttpSendRequestA") && detail.find(L" url=") != detail.npos) {
        // 采集端在发送后读回的方法与完整网址；cut 为 1 表示网址只有前一部分。
        decoded = Layout(result, detail, ansi, {{L"request=", E::Hex}, {L" optionalLen=", E::Decimal}, {L" method=", E::Text, "network.method"},
            {L" cut=", E::Decimal, "network.urlCut"}, {L" url=", E::Text, "network.url"}, {L" end=", E::Decimal}});
    } else if (api == L"WinHttpSendRequest") {
        decoded = Layout(result, detail, ansi, {{L"request=", E::Hex}, {L" headersLen=", E::Decimal},
            {L" optionalLen=", E::Decimal}, {L" total=", E::Decimal}});
    } else if (api == L"HttpSendRequestW" || api == L"HttpSendRequestA") {
        decoded = Layout(result, detail, ansi, {{L"request=", E::Hex},
            {L" headersLen=", E::Decimal}, {L" optionalLen=", E::Decimal}});
    }
    // 只有完整布局通过才建立比较投影，参数失败不影响已独立核对的返回位。
    if (decoded) {
        ComparisonFields(result);
    }
    return result;
}

// 只把有确切返回的业务 Strong 包纳入 api.call；控制、Raw、Fake、无会话和无线程包保留在原档。
std::optional<SandboxApiObservation> ReadSandboxApiObservation(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet, bool verifiedReturn)
{
    using namespace ks::winapi_monitor;
    const auto* clue = Evidence::ClassifyApiMonitorCall(packet); // 同一原包的业务模块、API 和类别身份。
    if (!verifiedReturn || !clue || !packet.sessionIdentity || !packet.pid || !packet.tid ||
        packet.hookKind != static_cast<std::uint32_t>(HookKind::Strong))
    {
        return std::nullopt;
    }
    SandboxApiObservation output; // 规范化字段拥有自身文本，复制回放结果不会产生悬空引用。
    output.sessionIdentity = packet.sessionIdentity;
    output.tid = packet.tid;
    for (const auto character : clue->api) // 分类目录只登记 ASCII 导出；其它字符不做有损转换。
    {
        if (character > 0x7f)
        {
            return std::nullopt;
        }
        output.apiLower.push_back(static_cast<char>(character));
    }
    output.apiLower = Lower(std::move(output.apiLower));
    const auto detail = Evidence::ApiMonitorPacketText(packet.detailText); // 摘要没有独立原始长度位。
    for (const auto character : detail)
    {
        if (character < 0x20 || character > 0x7e)
        {
            output.detailsLower.clear(); // 不把损坏或非 ASCII 字节替换后当作匹配输入。
            break;
        }
        output.detailsLower.push_back(static_cast<char>(character));
    }
    output.detailsLower = Lower(std::move(output.detailsLower));
    return output;
}

} // namespace Ksword::BehaviorAnalysis::Rules
