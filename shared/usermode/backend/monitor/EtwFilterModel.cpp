#include "EtwFilterModel.h"
#include "EtwEventModel.h"
#include "../../../evidence/EvidenceJson.h"

#include <algorithm>
#include <cwctype>
#include <limits>
#include <sstream>

namespace ks::r3::monitor {
namespace {

GUID MakeGuid(
    const unsigned long data1,
    const unsigned short data2,
    const unsigned short data3,
    const unsigned char b0,
    const unsigned char b1,
    const unsigned char b2,
    const unsigned char b3,
    const unsigned char b4,
    const unsigned char b5,
    const unsigned char b6,
    const unsigned char b7) {
    GUID guid{};
    guid.Data1 = data1;
    guid.Data2 = data2;
    guid.Data3 = data3;
    guid.Data4[0] = b0;
    guid.Data4[1] = b1;
    guid.Data4[2] = b2;
    guid.Data4[3] = b3;
    guid.Data4[4] = b4;
    guid.Data4[5] = b5;
    guid.Data4[6] = b6;
    guid.Data4[7] = b7;
    return guid;
}

// Provider creates one default ETW provider preset. Inputs are the provider
// name, GUID parts, whether it is enabled by default, ETW level and keyword
// mask. Processing keeps the large built-in provider list readable and avoids
// repeating the field order at every call site; output is one preset row for
// the filter dialog and session controller.
EtwProviderPreset Provider(
    const wchar_t* name,
    const unsigned long data1,
    const unsigned short data2,
    const unsigned short data3,
    const unsigned char b0,
    const unsigned char b1,
    const unsigned char b2,
    const unsigned char b3,
    const unsigned char b4,
    const unsigned char b5,
    const unsigned char b6,
    const unsigned char b7,
    const bool enabledByDefault = true,
    const UCHAR level = TRACE_LEVEL_INFORMATION,
    const std::uint64_t keywords = 0) {
    EtwProviderPreset preset;
    preset.name = name;
    preset.providerGuid = MakeGuid(data1, data2, data3, b0, b1, b2, b3, b4, b5, b6, b7);
    preset.enabled = enabledByDefault;
    preset.level = level;
    preset.matchAnyKeyword = keywords;
    return preset;
}

std::vector<EtwProviderPreset> DefaultProviders() {
    // 使用既有 Provider 目录；全部订阅入口通过下方统一设置 enabled/level，
    // 不增加任何新的事件采集来源。
    return {
        Provider(L"Microsoft-Windows-Kernel-Acpi", 0xC514638F, 0x7723, 0x485B, 0xBC, 0xFC, 0x96, 0x56, 0x5D, 0x73, 0x5D, 0x4A, false),
        Provider(L"Microsoft-Windows-Kernel-AppCompat", 0x16A1ADC1, 0x9B7F, 0x4CD9, 0x94, 0xB3, 0xD8, 0x29, 0x6A, 0xB1, 0xB1, 0x30, false),
        Provider(L"Microsoft-Windows-Kernel-Audit-API-Calls", 0xE02A841C, 0x75A3, 0x4FA7, 0xAF, 0xC8, 0xAE, 0x09, 0xCF, 0x9B, 0x7F, 0x23, false),
        Provider(L"Microsoft-Windows-Kernel-Boot", 0x15CA44FF, 0x4D7A, 0x4BAA, 0xBB, 0xA5, 0x09, 0x98, 0x95, 0x5E, 0x53, 0x1E, false),
        Provider(L"Microsoft-Windows-Kernel-BootDiagnostics", 0x96AC7637, 0x5950, 0x4A30, 0xB8, 0xF7, 0xE0, 0x7E, 0x8E, 0x57, 0x34, 0xC1, false),
        Provider(L"Microsoft-Windows-Kernel-Disk", 0xC7BDE69A, 0xE1E0, 0x4177, 0xB6, 0xEF, 0x28, 0x3A, 0xD1, 0x52, 0x52, 0x71),
        Provider(L"Microsoft-Windows-Kernel-EventTracing", 0xB675EC37, 0xBDB6, 0x4648, 0xBC, 0x92, 0xF3, 0xFD, 0xC7, 0x4D, 0x3C, 0xA2, false),
        Provider(L"Microsoft-Windows-Kernel-File", 0xEDD08927, 0x9CC4, 0x4E65, 0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89),
        Provider(L"Microsoft-Windows-Kernel-General", 0xA68CA8B7, 0x004F, 0xD7B6, 0xA6, 0x98, 0x07, 0xE2, 0xDE, 0x0F, 0x1F, 0x5D),
        Provider(L"Microsoft-Windows-Kernel-Interrupt-Steering", 0x951B41EA, 0xC830, 0x44DC, 0xA6, 0x71, 0xE2, 0xC9, 0x95, 0x88, 0x09, 0xB8, false),
        Provider(L"Microsoft-Windows-Kernel-IO", 0xABF1F586, 0x2E50, 0x4BA8, 0x92, 0x8D, 0x49, 0x04, 0x4E, 0x6F, 0x0D, 0xB7),
        Provider(L"Microsoft-Windows-Kernel-IoTrace", 0xA103CABD, 0x8242, 0x4A93, 0x8D, 0xF5, 0x1C, 0xDF, 0x3B, 0x3F, 0x26, 0xA6, false),
        Provider(L"Microsoft-Windows-Kernel-Licensing-StartServiceTrigger", 0xF5528ADA, 0xBE5F, 0x4F14, 0x8A, 0xEF, 0xA9, 0x5D, 0xE7, 0x28, 0x11, 0x61, false),
        Provider(L"Microsoft-Windows-Kernel-LicensingSqm", 0xA0AF438F, 0x4431, 0x41CB, 0xA6, 0x75, 0xA2, 0x65, 0x05, 0x0E, 0xE9, 0x47, false),
        Provider(L"Microsoft-Windows-Kernel-LiveDump", 0xBEF2AA8E, 0x81CD, 0x11E2, 0xA7, 0xBB, 0x5E, 0xAC, 0x61, 0x88, 0x70, 0x9B, false),
        Provider(L"Microsoft-Windows-Kernel-Memory", 0xD1D93EF7, 0xE1F2, 0x4F45, 0x99, 0x43, 0x03, 0xD2, 0x45, 0xFE, 0x6C, 0x00),
        Provider(L"Microsoft-Windows-Kernel-Pep", 0x5412704E, 0xB2E1, 0x4624, 0x8F, 0xFD, 0x55, 0x77, 0x7B, 0x8F, 0x73, 0x73, false),
        Provider(L"Microsoft-Windows-Kernel-PnP", 0x9C205A39, 0x1250, 0x487D, 0xAB, 0xD7, 0xE8, 0x31, 0xC6, 0x29, 0x05, 0x39),
        Provider(L"Microsoft-Windows-Kernel-PnP-Rundown", 0xB3A0C2C8, 0x83BB, 0x4DDF, 0x9F, 0x8D, 0x4B, 0x22, 0xD3, 0xC3, 0x8A, 0xD7, false),
        Provider(L"Microsoft-Windows-Kernel-Power", 0x331C3B3A, 0x2005, 0x44C2, 0xAC, 0x5E, 0x77, 0x22, 0x0C, 0x37, 0xD6, 0xB4),
        Provider(L"Microsoft-Windows-Kernel-PowerTrigger", 0xAA1F73E8, 0x15FD, 0x45D2, 0xAB, 0xFD, 0xE7, 0xF6, 0x4F, 0x78, 0xEB, 0x11, false),
        Provider(L"Microsoft-Windows-Kernel-Prefetch", 0x5322D61A, 0x9EFA, 0x4BC3, 0xA3, 0xF9, 0x14, 0xBE, 0x95, 0xC1, 0x44, 0xF8, false),
        Provider(L"Microsoft-Windows-Kernel-Process", 0x22FB2CD6, 0x0E7B, 0x422B, 0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16),
        Provider(L"Microsoft-Windows-Kernel-Processor-Power", 0x0F67E49F, 0xFE51, 0x4E9F, 0xB4, 0x90, 0x6F, 0x29, 0x48, 0xCC, 0x60, 0x27, false),
        Provider(L"Microsoft-Windows-Kernel-Registry", 0x70EB4F03, 0xC1DE, 0x4F73, 0xA0, 0x51, 0x33, 0xD1, 0x3D, 0x54, 0x13, 0xBD),
        Provider(L"Microsoft-Windows-Kernel-ShimEngine", 0x0BF2FB94, 0x7B60, 0x4B4D, 0x97, 0x66, 0xE8, 0x2F, 0x65, 0x8D, 0xF5, 0x40, false),
        Provider(L"Microsoft-Windows-Kernel-StoreMgr", 0xA6AD76E3, 0x867A, 0x4635, 0x91, 0xB3, 0x49, 0x04, 0xBA, 0x63, 0x74, 0xD7, false),
        Provider(L"Microsoft-Windows-Kernel-Tm", 0x4CEC9C95, 0xA65F, 0x4591, 0xB5, 0xC4, 0x30, 0x10, 0x0E, 0x51, 0xD8, 0x70, false),
        Provider(L"Microsoft-Windows-Kernel-Tm-Trigger", 0xCE20D1C3, 0xA247, 0x4C41, 0xBC, 0xB8, 0x3C, 0x7F, 0x52, 0xC8, 0xB8, 0x05, false),
        Provider(L"Microsoft-Windows-Kernel-WDI", 0x2FF3E6B7, 0xCB90, 0x4700, 0x96, 0x21, 0x44, 0x3F, 0x38, 0x97, 0x34, 0xED, false),
        Provider(L"Microsoft-Windows-Kernel-WHEA", 0x7B563579, 0x53C8, 0x44E7, 0x82, 0x36, 0x0F, 0x87, 0xB9, 0xFE, 0x65, 0x94, false),
        Provider(L"Microsoft-Windows-Kernel-WSService-StartServiceTrigger", 0x3635D4B6, 0x77E3, 0x4375, 0x81, 0x24, 0xD5, 0x45, 0xB7, 0x14, 0x93, 0x37, false),
        Provider(L"Microsoft-Windows-Kernel-XDV", 0xF029AC39, 0x38F0, 0x4A40, 0xB7, 0xDE, 0x40, 0x4D, 0x24, 0x40, 0x04, 0xCB, false),
        Provider(L"Microsoft-Windows-KernelStreaming", 0x548C4417, 0xCE45, 0x41FF, 0x99, 0xDD, 0x52, 0x8F, 0x01, 0xCE, 0x0F, 0xE1, false)
    };
}

} // namespace

EtwFilterModel::EtwFilterModel() {
    resetDefaults();
}

EtwFilterState EtwFilterModel::state() const {
    return state_;
}

void EtwFilterModel::setState(const EtwFilterState& state) {
    state_ = state;
}

void EtwFilterModel::resetDefaults() {
    state_ = EtwFilterState{};
    state_.providers = DefaultProviders();
    state_.processId = 0;
    state_.minimumLevel = TRACE_LEVEL_VERBOSE;
    state_.onlyCurrentProcess = false;
    // 默认不做事件级筛选，订阅既有目录支持的全部 Provider/级别/关键词。
    for (auto& provider : state_.providers) {
        provider.enabled = true;
        provider.level = TRACE_LEVEL_VERBOSE;
        provider.matchAnyKeyword = 0;
    }
}

bool EventMatchesFilter(
    const std::uint32_t processId,
    const std::uint8_t level,
    const EtwFilterState& state) {
    if (state.onlyCurrentProcess && processId != ::GetCurrentProcessId()) {
        return false;
    }
    if (state.processId != 0 && processId != state.processId) {
        return false;
    }
    if (state.minimumLevel != 0 && level > state.minimumLevel) {
        return false;
    }
    return true;
}

namespace {

namespace json = Ksword::Evidence;

// UTF-8 是既有 Qt 配置的磁盘编码；Win32 编辑器内部使用 UTF-16。
std::wstring Wide(const std::string& text) {
    if (text.empty()) {
        return {};
    }
    const int size = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    if (size > 0) {
        ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), result.data(), size);
    }
    return result;
}

std::string Utf8(const std::wstring& text) {
    if (text.empty()) {
        return {};
    }
    const int size = ::WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    std::string result(static_cast<std::size_t>(size), '\0');
    if (size > 0) {
        ::WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), result.data(), size, nullptr, nullptr);
    }
    return result;
}

// 原简易规则按逗号/分号拆分；详细规则与Qt一样还按空白拆分。
std::vector<std::wstring> Tokens(const std::wstring& text, bool detailed = false) {
    std::vector<std::wstring> result; // 保留每个非空条件。
    std::size_t begin = 0;
    while (begin < text.size()) {
        const auto end = text.find_first_of(detailed ? L",; \t\r\n" : L",;", begin);
        const auto part = text.substr(begin, end == std::wstring::npos ? end : end - begin);
        const auto first = part.find_first_not_of(L" \t\r\n");
        if (first != std::wstring::npos) {
            result.push_back(part.substr(first, part.find_last_not_of(L" \t\r\n") - first + 1));
        }
        if (end == std::wstring::npos) {
            break;
        }
        begin = end + 1;
    }
    return result;
}

std::wstring Lower(std::wstring text) {
    std::transform(text.begin(), text.end(), text.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    return text;
}

// 单值与闭区间沿用 Qt 的十进制/0x 十六进制输入语义。
bool Number(const std::wstring& input, std::uint64_t& value) {
    const auto begin = input.find_first_not_of(L" \t\r\n");
    const std::wstring text = begin == std::wstring::npos ? L"" : input.substr(begin, input.find_last_not_of(L" \t\r\n") - begin + 1);
    if (text.empty() || text.front() == L'-') {
        return false;
    }
    try {
        std::size_t used = 0; // 拒绝尾随的无效字符。
        value = std::stoull(text, &used, text.starts_with(L"0x") || text.starts_with(L"0X") ? 16 : 10);
        if (used == text.size()) {
            return true;
        }
    } catch (...) {
        // 原Qt解析器在十进制失败时还接受不带0x的十六进制。
    }
    try {
        std::size_t used = 0;
        value = std::stoull(text, &used, 16);
        return used == text.size();
    } catch (...) {
        return false;
    }
}

bool Range(const std::wstring& text, std::uint64_t& minimum, std::uint64_t& maximum) {
    const auto dash = text.find(L'-');
    if (dash == std::wstring::npos) {
        const bool valid = Number(text, minimum);
        maximum = minimum;
        return valid;
    }
    return Number(text.substr(0, dash), minimum) && Number(text.substr(dash + 1), maximum) && minimum <= maximum;
}

// IPv4 不借助网络查询；CIDR/范围均转换为本地数值闭区间。
bool Ipv4(const std::wstring& text, std::uint64_t& value) {
    std::wistringstream input(text);
    unsigned int octet = 0;
    wchar_t separator = 0;
    value = 0;
    for (int index = 0; index < 4; ++index) {
        if (!(input >> octet) || octet > 255) {
            return false;
        }
        value = (value << 8) | octet;
        if (index != 3 && (!(input >> separator) || separator != L'.')) {
            return false;
        }
    }
    return input.peek() == std::char_traits<wchar_t>::eof();
}

bool IpRange(const std::wstring& text, std::uint64_t& minimum, std::uint64_t& maximum) {
    const auto slash = text.find(L'/');
    const auto dash = text.find(L'-');
    if (slash != std::wstring::npos) {
        std::uint64_t bits = 0; // CIDR 前缀位数。
        if (!Ipv4(text.substr(0, slash), minimum) || !Number(text.substr(slash + 1), bits) || bits > 32) {
            return false;
        }
        const std::uint64_t mask = bits == 0 ? 0 : (0xffffffffULL << (32 - bits)) & 0xffffffffULL;
        minimum &= mask;
        maximum = minimum | (0xffffffffULL ^ mask);
        return true;
    }
    if (dash != std::wstring::npos) {
        return Ipv4(text.substr(0, dash), minimum) && Ipv4(text.substr(dash + 1), maximum) && minimum <= maximum;
    }
    const bool valid = Ipv4(text, minimum);
    maximum = minimum;
    return valid;
}

const EtwFilterFieldDescriptor* Descriptor(const std::string& key, bool simple) {
    const auto& fields = simple ? EtwSimpleFilterFields() : EtwFilterFields();
    const auto found = std::find_if(fields.begin(), fields.end(), [&](const auto& field) { return key == field.key; });
    return found == fields.end() ? nullptr : &*found;
}

// 字符串包含、精确、前缀、后缀与正则沿用 Qt string_mode。
bool TextMatch(const std::wstring& value, const std::wstring& token, const EtwFilterRuleGroup& group) {
    if (group.stringMode == "regex") {
        const auto flags = std::regex_constants::ECMAScript |
            (group.caseSensitive ? std::regex_constants::syntax_option_type{} : std::regex_constants::icase);
        // ETW回调不能逐条重编译同一正则。缓存仅属于当前消费线程，
        // 原生会话退出时释放，后台显示线程最多保留256个已验证表达式。
        using Key = std::pair<bool, std::wstring>;
        thread_local std::map<Key, std::wregex> expressions;
        const Key key{group.caseSensitive, token};
        auto expression = expressions.find(key);
        if (expression == expressions.end()) {
            if (expressions.size() >= 256) {
                expressions.clear();
            }
            expression = expressions.emplace(key, std::wregex(token, flags)).first;
        }
        return std::regex_search(value, expression->second);
    }
    const auto haystack = group.caseSensitive ? value : Lower(value);
    const auto needle = group.caseSensitive ? token : Lower(token);
    if (group.stringMode == "exact") {
        return haystack == needle;
    }
    if (group.stringMode == "prefix") {
        return haystack.starts_with(needle);
    }
    if (group.stringMode == "suffix") {
        return haystack.ends_with(needle);
    }
    return haystack.find(needle) != std::wstring::npos;
}

bool FieldMatch(const EtwEvent& event, const std::string& key, const std::wstring& input, const EtwFilterRuleGroup& group, bool simple = false) {
    const std::string lookup = key == "detail_keyword" ?
        (group.detailVisibleOnly ? "detail_visible" : group.detailAllFields ? "detail_keyword" : "detail_summary") : key;
    const auto found = event.filterFields.find(lookup);
    if (found == event.filterFields.end()) {
        return false;
    }
    const auto* descriptor = Descriptor(key, false);
    for (const auto& token : Tokens(input, !simple)) {
        std::uint64_t minimum = 0;
        std::uint64_t maximum = 0;
        std::uint64_t value = 0;
        const bool ip = key == "source_ip" || key == "destination_ip";
        const bool numericOrText = key == "task" || key == "opcode" || key == "level";
        if (ip) {
            if (IpRange(token, minimum, maximum) && Ipv4(found->second, value) && value >= minimum && value <= maximum) {
                return true;
            }
        } else if ((descriptor && descriptor->numeric) || (numericOrText && Range(token, minimum, maximum))) {
            if (Range(token, minimum, maximum) && Number(found->second, value) && value >= minimum && value <= maximum) {
                return true;
            }
        } else if (TextMatch(found->second, token, group)) {
            return true;
        }
        // NumberOrText 保留原数值，同时允许TDH枚举名称和等级名称匹配。
        if (numericOrText && !Range(token, minimum, maximum)) {
            const auto display = event.filterFields.find(key + "_text");
            if (display != event.filterFields.end() && TextMatch(display->second, token, group)) {
                return true;
            }
        }
    }
    return false;
}

// 简易筛选的 OR 分支与 Qt 一致：多选预设和自定义值合并，字段之间 AND。
bool AnyField(const EtwEvent& event, const std::vector<std::string>& keys, const std::wstring& input) {
    if (Tokens(input).empty()) {
        return true;
    }
    EtwFilterRuleGroup contains; // 简易文本始终不区分大小写包含。
    contains.stringMode = "contains";
    return std::any_of(keys.begin(), keys.end(), [&](const auto& key) { return FieldMatch(event, key, input, contains, true); });
}

bool SimpleMatch(const EtwEvent& event, const EtwSimpleFilter& simple) {
    if (!simple.enabled) {
        return true;
    }
    for (const auto& [key, input] : simple.fields) {
        if (key == "custom_provider" || key == "custom_action" || input.empty()) {
            continue;
        }
        std::vector<std::string> keys{key}; // 简易字段映射到原详细字段身份。
        if (key == "pid") {
            // 与原etwRelatedProcessId一致：明确目标优先，不用logger报头覆盖目标。
            const auto target = event.filterFields.find("target_pid");
            keys = {target != event.filterFields.end() ? "target_pid" : "header_pid"};
            const auto provider = event.filterFields.find("provider_name");
            if (target == event.filterFields.end() && provider != event.filterFields.end()) {
                const auto name = Lower(provider->second);
                if (name == L"kernel-fileio" || name == L"kernel-process" || name == L"microsoft-windows-kernel-thread" ||
                    name == L"microsoft-windows-kernel-image" || name == L"kernel-tcpip" || name == L"kernel-udpip") {
                    return false;
                }
            }
        }
        if (key == "file_path") {
            keys = {"file_path", "file_old_path", "file_new_path"};
        }
        if (key == "registry_path") {
            keys = {"registry_key_path", "registry_value_name"};
        }
        if (key == "status") {
            keys = {"status", "file_status_code", "registry_status", "audit_result"};
        }
        if (key == "network_address") {
            keys = {"source_ip", "destination_ip"};
        }
        if (key == "network_port") {
            keys = {"source_port", "destination_port"};
        }
        if (!AnyField(event, keys, input)) {
            return false;
        }
    }
    const auto selectionMatches = [&](const char* key, const std::vector<std::wstring>& presets, const std::vector<std::string>& keys) {
        EtwFilterRuleGroup exact; // 原预设按名称精确匹配，自定义输入才用包含。
        exact.stringMode = "exact";
        for (const auto& preset : presets) {
            for (const auto& field : keys) {
                const auto found = event.filterFields.find(field);
                if (found != event.filterFields.end() && TextMatch(found->second, preset, exact)) {
                    return true;
                }
            }
        }
        const auto found = simple.fields.find(key);
        const std::wstring custom = found == simple.fields.end() ? L"" : found->second;
        if (presets.empty() && Tokens(custom).empty()) {
            return true;
        }
        return !Tokens(custom).empty() && AnyField(event, keys, custom);
    };
    return selectionMatches("custom_provider", simple.providers, {"provider_name", "provider_guid"}) &&
        selectionMatches("custom_action", simple.actions, {"action"});
}

bool GroupsMatch(const EtwEvent& event, const std::vector<EtwFilterRuleGroup>& groups) {
    bool active = false;
    for (const auto& group : groups) {
        const bool nonempty = std::any_of(group.fields.begin(), group.fields.end(), [](const auto& field) { return !Tokens(field.second, true).empty(); });
        if (!group.enabled || (!nonempty && group.providerCategories.empty())) {
            continue;
        }
        active = true;
        bool matched = true;
        for (const auto& [key, value] : group.fields) {
            if (key == "provider_category" && !group.providerCategories.empty()) {
                continue; // 原Qt把分类勾选与同名字段合并为同字段OR，不重复AND。
            }
            if (!value.empty() && !FieldMatch(event, key, value, group)) {
                matched = false;
                break;
            }
        }
        if (matched && !group.providerCategories.empty()) {
            std::wstring categories;
            const auto custom = group.fields.find("provider_category");
            if (custom != group.fields.end()) {
                categories = custom->second + L",";
            }
            for (const auto& category : group.providerCategories) {
                categories += category + L",";
            }
            matched = FieldMatch(event, "provider_category", categories, group);
        }
        if (group.invert ? !matched : matched) {
            return true;
        }
    }
    return !active;
}

// 缺省项保持 Qt 默认值；类型错误拒绝整份导入，不对当前配置做部分修改。
bool ReadBool(const json::JsonValue& object, const char* key, bool& out) {
    const auto* value = object.find(key);
    return !value || value->tryGetBool(out);
}

bool ReadText(const json::JsonValue& value, std::wstring& out) {
    std::string text;
    if (!value.tryGetString(text)) {
        return false;
    }
    out = Wide(text);
    return text.empty() || !out.empty();
}

bool ReadList(const json::JsonValue& object, const char* key, std::vector<std::wstring>& out) {
    const auto* value = object.find(key);
    if (!value) {
        return true;
    }
    const auto* array = value->asArray();
    if (!array) {
        return false;
    }
    for (const auto& item : *array) {
        std::wstring text;
        if (!ReadText(item, text)) {
            return false;
        }
        if (!text.empty()) {
            out.push_back(std::move(text));
        }
    }
    return true;
}

json::JsonValue TextList(const std::vector<std::wstring>& list) {
    json::JsonArray result;
    for (const auto& text : list) {
        result.push_back(json::JsonValue::makeString(Utf8(text)));
    }
    return json::JsonValue::makeArray(std::move(result));
}

} // namespace

const std::vector<EtwFilterFieldDescriptor>& EtwFilterFields() {
    // 稳定键逐项沿用 MonitorDock 原目录，禁止另造 Light 专用字段。
    static const std::vector<EtwFilterFieldDescriptor> fields{
        {"provider_name", L"Provider 名称", false}, {"provider_guid", L"Provider GUID", false},
        {"provider_category", L"Provider 分类", false}, {"event_id", L"事件 ID", true},
        {"event_name", L"事件名称", false}, {"task", L"Task", false}, {"opcode", L"Opcode", false},
        {"level", L"Level", false}, {"keyword_mask", L"KeywordMask", true},
        {"header_pid", L"发起 PID", true}, {"header_tid", L"发起 TID", true},
        {"activity_id", L"ActivityId", false}, {"timestamp", L"时间戳(100ns)", true},
        {"resource_type", L"资源类型", false}, {"action", L"动作", false},
        {"target", L"目标", false}, {"status", L"状态", false}, {"detail_keyword", L"详情关键字", false},
        {"target_pid", L"目标 PID", true}, {"parent_pid", L"父 PID", true}, {"target_tid", L"目标 TID", true},
        {"process_name", L"进程名称", false}, {"image_path", L"映像路径", false},
        {"command_line", L"命令行", false}, {"file_path", L"文件路径", false},
        {"file_old_path", L"旧路径", false}, {"file_new_path", L"新路径", false},
        {"file_operation", L"文件操作", false}, {"file_status_code", L"文件状态码", false},
        {"file_access_mask", L"文件访问掩码", false}, {"registry_key_path", L"注册表路径", false},
        {"registry_value_name", L"注册表值名", false}, {"registry_hive", L"注册表 Hive", false},
        {"registry_operation", L"注册表操作", false}, {"registry_status", L"注册表状态", false},
        {"source_ip", L"源 IPv4", false}, {"source_port", L"源端口", true},
        {"destination_ip", L"目的 IPv4", false}, {"destination_port", L"目的端口", true},
        {"protocol", L"协议", false}, {"direction", L"方向", false}, {"domain", L"域名", false},
        {"host", L"主机名", false}, {"audit_result", L"审计结果", false},
        {"user", L"用户", false}, {"sid", L"SID", false}, {"security_pid", L"安全 PID", true},
        {"security_tid", L"安全 TID", true}, {"security_level", L"安全事件等级", false},
        {"script_host", L"脚本宿主", false}, {"script_keyword", L"脚本关键字", false},
        {"script_task", L"脚本任务", false}, {"wmi_class", L"WMI 类", false}, {"wmi_namespace", L"WMI 命名空间", false}
    };
    return fields;
}

const std::vector<EtwFilterFieldDescriptor>& EtwSimpleFilterFields() {
    static const std::vector<EtwFilterFieldDescriptor> fields{
        {"pid", L"PID（单值/范围）", true}, {"process_name", L"进程名", false},
        {"file_path", L"文件路径", false}, {"event_id", L"事件 ID（单值/范围）", true},
        {"event_name", L"事件名", false}, {"registry_path", L"注册表路径", false},
        {"network_address", L"IPv4 / CIDR / 范围", false}, {"network_port", L"网络端口", true},
        {"status", L"状态", false}, {"custom_provider", L"Provider 名称 / GUID", false},
        {"custom_action", L"动作", false}
    };
    return fields;
}

bool ParseEtwFilterConfig(const std::string& text, EtwFilterConfig& out, std::wstring& error) {
    const std::string_view input = text.starts_with("\xef\xbb\xbf") ? std::string_view(text).substr(3) : std::string_view(text);
    const auto parsed = json::ParseJson(input);
    if (!parsed.ok() || !parsed.value.asObject()) {
        error = L"ETW 配置不是有效的 JSON 对象。";
        return false;
    }
    return ParseEtwFilterConfig(parsed.value, out, error);
}
bool ParseEtwFilterConfig(const json::JsonValue& root, EtwFilterConfig& out, std::wstring& error) {
    if (!root.asObject()) { error = L"ETW 配置不是有效的 JSON 对象。"; return false; }
    std::uint64_t version = 1;
    const auto* versionValue = root.find("version");
    if (versionValue && (versionValue->type() != json::JsonType::UInt || !versionValue->tryGetU64(version) || (version != 1 && version != 2))) {
        error = L"ETW 配置仅支持原 v1/v2 格式。";
        return false;
    }
    EtwFilterConfig candidate; // 全部解析和验证成功后才替换输出。
    const auto readSimple = [&](const char* key, EtwSimpleFilter& simple) {
        const auto* value = root.find(key);
        if (!value) {
            return true;
        }
        if (!value->asObject() || !ReadBool(*value, "enabled", simple.enabled)) {
            return false;
        }
        for (const auto& field : EtwSimpleFilterFields()) {
            const auto* input = value->find(field.key);
            if (input && !ReadText(*input, simple.fields[field.key])) {
                return false;
            }
        }
        return ReadList(*value, "providers", simple.providers) && ReadList(*value, "actions", simple.actions);
    };
    const auto readGroups = [&](const char* key, std::vector<EtwFilterRuleGroup>& groups) {
        const auto* value = root.find(key);
        if (!value) {
            return true;
        }
        const auto* array = value->asArray();
        if (!array) {
            return false;
        }
        for (const auto& object : *array) {
            EtwFilterRuleGroup group; // 每组独立保存原开关和字段值。
            if (!object.asObject() || !ReadBool(object, "enabled", group.enabled) ||
                !ReadBool(object, "case_sensitive", group.caseSensitive) || !ReadBool(object, "invert", group.invert) ||
                !ReadBool(object, "detail_visible_only", group.detailVisibleOnly) || !ReadBool(object, "detail_all_fields", group.detailAllFields) ||
                !ReadList(object, "provider_categories", group.providerCategories)) {
                return false;
            }
            const auto* mode = object.find("string_mode");
            if (mode && !mode->tryGetString(group.stringMode)) {
                return false;
            }
            const auto* fields = object.find("fields");
            if (fields) {
                if (!fields->asArray()) {
                    return false;
                }
                for (const auto& field : *fields->asArray()) {
                    const auto* fieldKey = field.find("key");
                    const auto* fieldValue = field.find("value");
                    std::string name;
                    std::wstring input;
                    if (!fieldKey || !fieldValue || !fieldKey->tryGetString(name) || !Descriptor(name, false) ||
                        group.fields.contains(name) || !ReadText(*fieldValue, input)) {
                        return false;
                    }
                    group.fields.emplace(name, std::move(input));
                }
            }
            groups.push_back(std::move(group));
        }
        return true;
    };
    if (!readSimple("simple_pre", candidate.preSimple) || !readSimple("simple_post", candidate.postSimple) ||
        !readGroups("pre_groups", candidate.preGroups) || !readGroups("post_groups", candidate.postGroups)) {
        error = L"ETW 配置字段类型或规则键无效。";
        return false;
    }
    if (!ValidateEtwFilterConfig(candidate, error)) {
        return false;
    }
    out = std::move(candidate);
    return true;
}

std::string SerializeEtwFilterConfig(const EtwFilterConfig& config) {
    using Value = json::JsonValue;
    const auto simpleJson = [](const EtwSimpleFilter& simple) {
        json::JsonObject object{{"enabled", Value::makeBool(simple.enabled)}};
        for (const auto& field : EtwSimpleFilterFields()) {
            const auto found = simple.fields.find(field.key);
            object.emplace_back(field.key, Value::makeString(found == simple.fields.end() ? "" : Utf8(found->second)));
        }
        object.emplace_back("providers", TextList(simple.providers));
        object.emplace_back("actions", TextList(simple.actions));
        return Value::makeObject(std::move(object));
    };
    const auto groupsJson = [](const std::vector<EtwFilterRuleGroup>& groups) {
        json::JsonArray array; // 使用原 Qt 字段顺序，保持导出的可读性。
        for (const auto& group : groups) {
            json::JsonArray fields;
            for (const auto& [key, input] : group.fields) {
                if (!input.empty()) {
                    fields.push_back(Value::makeObject({{"key", Value::makeString(key)}, {"value", Value::makeString(Utf8(input))}}));
                }
            }
            array.push_back(Value::makeObject({
                {"enabled", Value::makeBool(group.enabled)}, {"string_mode", Value::makeString(group.stringMode)},
                {"case_sensitive", Value::makeBool(group.caseSensitive)}, {"invert", Value::makeBool(group.invert)},
                {"detail_visible_only", Value::makeBool(group.detailVisibleOnly)}, {"detail_all_fields", Value::makeBool(group.detailAllFields)},
                {"provider_categories", TextList(group.providerCategories)}, {"fields", Value::makeArray(std::move(fields))}}));
        }
        return Value::makeArray(std::move(array));
    };
    return json::WriteJson(Value::makeObject({{"version", Value::makeUInt(2)},
        {"simple_pre", simpleJson(config.preSimple)}, {"simple_post", simpleJson(config.postSimple)},
        {"pre_groups", groupsJson(config.preGroups)}, {"post_groups", groupsJson(config.postGroups)}}), 2);
}

bool ValidateEtwFilterConfig(const EtwFilterConfig& config, std::wstring& error) {
    error.clear();
    // 原Qt预设目录的可持久化身份；自定义名称放custom_provider/custom_action。
    static const std::vector<std::wstring> providers{
        L"Microsoft-Windows-Kernel-Process", L"Microsoft-Windows-Kernel-Thread", L"Microsoft-Windows-Kernel-Image",
        L"Kernel-Process", L"Kernel-ProcessCounters", L"Kernel-CSwitch", L"Kernel-Dispatcher", L"Kernel-Job",
        L"Kernel-DebugEvents", L"Kernel-DbgPrint", L"Kernel-DiskIO", L"Kernel-DiskFileIO", L"Kernel-DiskIOInit",
        L"Kernel-FileIO", L"Kernel-FileIOInit", L"Kernel-Registry", L"Kernel-SplitIO", L"Kernel-Driver",
        L"Kernel-TCPIP", L"Kernel-ALPC", L"Kernel-PageFault", L"Kernel-HardFault", L"Kernel-VirtualAlloc", L"Kernel-VAMap",
        L"Kernel-Profile", L"Kernel-DPC", L"Kernel-Interrupt", L"Kernel-SystemCall", L"Microsoft-Windows-Kernel-File",
        L"Microsoft-Windows-Kernel-Registry", L"Microsoft-Windows-TCPIP", L"Microsoft-Windows-DNS-Client",
        L"Microsoft-Windows-Winsock-AFD", L"Microsoft-Windows-Security-Auditing", L"Microsoft-Windows-Windows Defender",
        L"Microsoft-Windows-PowerShell", L"Microsoft-Windows-WMI-Activity", L"Microsoft-Windows-TaskScheduler"
    };
    static const std::vector<std::wstring> actions{
        L"创建/启动", L"打开", L"关闭", L"读取/查询", L"写入/设置", L"删除", L"重命名", L"连接", L"发送", L"接收",
        L"开始", L"结束", L"加载", L"卸载", L"枚举开始", L"枚举结束", L"枚举", L"断开连接", L"刷新", L"重置", L"完成",
        L"创建/打开", L"设置删除标记", L"记录文件名", L"移除文件名记录"
    };
    static const std::vector<std::wstring> categories{
        L"进程线程", L"文件注册表", L"网络通信", L"安全审计", L"脚本管理", L"内存", L"性能分析", L"自定义/其他"
    };
    const auto knownList = [&](const auto& values, const auto& known, const wchar_t* label) {
        for (const auto& value : values) {
            const auto found = std::find_if(known.begin(), known.end(), [&](const auto& name) { return Lower(name) == Lower(value); });
            if (found == known.end()) {
                error = std::wstring(label) + L"：未知预设 " + value + L"；自定义值请填入自定义字段。";
                return false;
            }
        }
        return true;
    };
    const auto validate = [&](const auto& fields, bool simple, const EtwFilterRuleGroup& group) {
        if (group.stringMode != "regex" && group.stringMode != "exact" && group.stringMode != "contains" &&
            group.stringMode != "prefix" && group.stringMode != "suffix") {
            error = L"无效的 string_mode。";
            return false;
        }
        for (const auto& [key, input] : fields) {
            const auto* descriptor = Descriptor(key, simple);
            if (!descriptor) {
                error = L"未知 ETW 筛选字段。";
                return false;
            }
            for (const auto& token : Tokens(input, !simple)) {
                std::uint64_t minimum = 0;
                std::uint64_t maximum = 0;
                bool valid = true;
                if (descriptor->numeric) {
                    valid = Range(token, minimum, maximum);
                } else if (key == "source_ip" || key == "destination_ip" || key == "network_address") {
                    valid = IpRange(token, minimum, maximum);
                } else if (!simple && group.stringMode == "regex") {
                    try {
                        std::wregex expression(token); // 确认时检查，错误不进入运行中的配置。
                        (void)expression;
                    } catch (const std::regex_error&) {
                        valid = false;
                    }
                }
                const auto maximumAllowed = key == "event_id" || key == "source_port" || key == "destination_port" || key == "network_port"
                    ? 65535ULL : key == "pid" || key == "header_pid" || key == "header_tid" || key == "target_pid" || key == "target_tid" || key == "parent_pid"
                    ? 0xffffffffULL : (std::numeric_limits<std::uint64_t>::max)();
                if (!valid || (descriptor->numeric && maximum > maximumAllowed)) {
                    error = std::wstring(descriptor->label) + L"：无效值 " + token;
                    return false;
                }
            }
        }
        return true;
    };
    EtwFilterRuleGroup simpleGroup;
    for (const auto* simple : {&config.preSimple, &config.postSimple}) {
        if (!knownList(simple->providers, providers, L"Provider") || !knownList(simple->actions, actions, L"动作")) {
            return false;
        }
    }
    if (!validate(config.preSimple.fields, true, simpleGroup) || !validate(config.postSimple.fields, true, simpleGroup)) {
        return false;
    }
    for (const auto* groups : {&config.preGroups, &config.postGroups}) {
        for (const auto& group : *groups) {
            if (!knownList(group.providerCategories, categories, L"Provider 分类") || !validate(group.fields, false, group)) {
                return false;
            }
        }
    }
    return true;
}

bool EventMatchesEtwConfig(const EtwEvent& event, const EtwFilterConfig& config, bool post) {
    return SimpleMatch(event, post ? config.postSimple : config.preSimple) &&
        GroupsMatch(event, post ? config.postGroups : config.preGroups);
}

bool MakeEtwEventExclusion(const std::wstring& providerGuid, int eventId, EtwFilterConfig& out) {
    if (providerGuid.size() != 38 || providerGuid.front() != L'{' || providerGuid.back() != L'}' || eventId < -1 || eventId > 65535) {
        return false;
    }
    for (std::size_t index = 1; index < 37; ++index) {
        const bool dash = index == 9 || index == 14 || index == 19 || index == 24;
        if (dash ? providerGuid[index] != L'-' : std::iswxdigit(providerGuid[index]) == 0) {
            return false;
        }
    }
    EtwFilterConfig config;
    EtwFilterRuleGroup group; // 精确原始Provider/ID匹配后整组取反。
    group.stringMode = "exact";
    group.invert = true;
    group.fields["provider_guid"] = providerGuid;
    if (eventId >= 0) {
        group.fields["event_id"] = std::to_wstring(eventId);
    }
    config.postGroups.push_back(std::move(group));
    out = std::move(config);
    return true;
}

} // namespace ks::r3::monitor
