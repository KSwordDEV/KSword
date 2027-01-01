// 持久化内容管理器清单（Ksword5.1/Ksword5.1/ksword/persist/persist_catalog*.cpp）的离线测试。
//
// 清单是这个页面唯一的白名单：页面不做任何按名字猜测的扫描，删除接口也只接受清单里的位置。
// 清单写错不会报错，只会安静地删错东西或漏掉东西，所以这里守住几条不变式：
// - ID 唯一且与设计清单（83 项盘点 + 空父级 + 7 项补充 + 11 项覆盖补齐 = 102 项）一一对应；
// - 每个位置模板以根标记开头，且没有任何位置等于根本身（HKCU\Software\Ksword、主程序目录、%TEMP% 等）；
// - 共享位置只看不改、位置不固定的条目从不删除、退出时回写的条目不能立即删除；
// - 大体积条目不进退出队列（唯一例外在本文件里点名登记）；
// - 同一父位置下不同条目的通配模板互不覆盖（已用附加判定排除的组合在本文件里点名登记）；
// - 删除方法与删除单元一致，服务只允许删除 KswordARK。
// 期望值全部写成字面量，不调用被测实现计算。
//
// 断言条数（scripts/ksword-expected-suites.json 的 minAssertions 依据，全部无条件执行）：
//   身份与查找 12、文字 3、位置 13、处理方式 15、逐项抽查 12，合计 55。
// 每条“逐项”不变式只计一次断言：遍历全部条目，未通过的条目 ID 打到错误输出，再按整体结果断言一次。

#include "TestSupport.h"

#include "../Ksword5.1/Ksword5.1/ksword/persist/persist_catalog.h"

#include <cstddef>
#include <cstdint>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

namespace {

using ks::persist::Catalog;
using ks::persist::Category;
using ks::persist::EntryDef;
using ks::persist::FindEntry;
using ks::persist::Handling;
using ks::persist::HandlingReason;
using ks::persist::Notice;
using ks::persist::Program;
using ks::persist::Removal;
using ks::persist::Root;
using ks::persist::UnitKind;
using ks::persist::ValidatorId;
namespace flag = ks::persist::flag;

// kSuiteName：套件名，与 scripts/ksword-expected-suites.json 的登记名一致。
constexpr const wchar_t* kSuiteName = L"PERSIST catalog";

// kExpectedIds：设计清单的全部 ID（persist-inventory.json 的 83 项、empty_containers、补充的 7 项）。
// 补充项之一 qs_detail_layout：列表页右侧详情面板的收起 / 关闭状态（DetailLayout 设置组）。
// 补充项之一 qs_verdict_guidance：列表下方原因与建议说明条的关闭状态（VerdictGuidance 设置组）。
// 覆盖补齐的 11 项（最后三行）：构建脚本写的环境变量、虚拟定位写的两处系统设置、安装程序的快捷方式与界面图片、
// KSword MCP 的 npm 运行环境与源码安装目录、开启诊断或性能采集的构建才写的两份记录、
// 构建时签名脚本导入的驱动测试证书（当前用户与本机各一条）。
constexpr const char* kExpectedIds[] = {
    "qs_navigator", "qs_detail_layout", "qs_verdict_guidance", "qs_guides", "qs_mouseless_tutorial", "qs_safety_confirm", "qs_safety_kvm",
    "qs_privacy_online_scan", "qs_plugin_marketplace", "qs_process_columns", "qs_process_gpu",
    "qs_registry_favorites", "qs_handle_filter", "qs_hvm_watch_labels", "qs_memwb", "qs_ghidra_dir",
    "qt_qtproject_dialogs", "reg_https_proxy_recovery", "reg_process_affinity", "reg_url_binding_backups",
    "reg_ksecdd_silo_counter", "reg_unlocker_shell_menu", "reg_context_menu_latency_overrides",
    "reg_startup_manager_backups", "reg_qos_templates", "reg_shell_extension_backup_hklm",
    "sys_bcd_testsigning", "sys_https_system_proxy", "sys_firewall_block_rules", "sys_taskmgr_ifeo",
    "svc_kswordark_driver", "svc_cks_ssde", "drv_startup_breadcrumb", "drv_minifilter_instances",
    "drv_bgp_preparation_log", "cert_https_root_personal", "cert_https_root_trusted", "cert_https_leaf_store",
    "https_proxy_workspace", "cfg_runtime_controls_ini", "cfg_x64dbg_navigation_ini", "layout_ads",
    "cfg_appearance_json", "cfg_etw_filter", "cfg_wireshark", "cfg_winapi_filter", "cfg_winapi_param",
    "cfg_multidownload", "cfg_memwb_address_book", "cfg_api_monitor_view_ini", "log_startup_trace",
    "log_rxpf_diag", "log_sos_rescue", "log_etw_archive", "log_api_monitor_archive", "cache_theme_glyphs",
    "cache_volatility_symbols", "cache_legacy_runtime_pdb", "dump_crash_dir", "temp_theme_check_png",
    "temp_metadata_backups", "temp_offline_hive_retained", "temp_crash_residue", "temp_apimon_session_dir",
    "log_clipboard_stacks", "other_ddma_scratch", "other_plugin_dir", "other_context_menu_backups",
    "other_registry_backups", "other_dwm_agent_copy", "other_scanner_patch_backups",
    "other_etw_session_residue", "other_legacy_ksword5_dir", "other_legacy_debug_symbols",
    "cfg_ce_backend_options", "temp_debugger_payload_sessions", "temp_x96dbg_sessions", "cfg_x96dbg_options",
    "cfg_taskbar_page_overview", "cfg_taskbar_notifications", "cfg_hud_config", "cfg_launcher_marker",
    "temp_launcher_bundle", "reg_light_workspace", "other_light_extracted_driver", "empty_containers",
    "sys_autostart_run_values", "sys_autostart_startup_shortcuts", "sys_autostart_signin_tasks",
    "sys_autostart_task_folder", "cfg_taskbar_layout_ini",
    "sys_build_env_vars", "sys_location_default", "sys_location_provider_policy", "other_setup_shortcuts",
    "temp_setup_character_png", "cache_mcp_npm_runtime", "other_mcp_source_install", "log_perf_trace", "log_api_monitor_profile",
    "cert_driver_test_signing_user", "cert_driver_test_signing_machine",
};
static_assert(std::size(kExpectedIds) == 102, "the design catalog has 102 entries");

// RootMarker：位置模板的根标记与对应的 Root 值。
struct RootMarker {
    std::wstring_view text;  // text：模板开头的标记文字。
    Root root;               // root：该标记对应的根。
};

// kRootMarkers：除任务计划程序（以 \ 开头）以外的全部根标记。
constexpr RootMarker kRootMarkers[] = {
    {L"<exe>", Root::ExeDir},
    {L"%LOCALAPPDATA%", Root::LocalAppData},
    {L"%APPDATA%", Root::RoamingAppData},
    {L"%TEMP%", Root::Temp},
    {L"%SystemRoot%", Root::SystemRoot},
    {L"%ProgramData%", Root::ProgramData},
    {L"%Startup%", Root::StartupFolder},
    {L"<volumes>", Root::FixedVolumes},
    {L"<light>", Root::LightDir},
    {L"%Desktop%", Root::Desktop},
    {L"<usercache>", Root::UserCache},
    {L"HKCU", Root::Hkcu},
    {L"HKLM", Root::Hklm},
};

// kForbiddenRoots：任何模板都不允许等于的根位置（不区分大小写，忽略末尾反斜杠）。
constexpr std::wstring_view kForbiddenRoots[] = {
    L"<exe>", L"%LOCALAPPDATA%", L"%APPDATA%", L"%TEMP%", L"%SystemRoot%", L"%SystemRoot%\\Temp",
    L"%SystemRoot%\\System32", L"%ProgramData%", L"%Startup%", L"<volumes>", L"<light>",
    L"%Desktop%", L"<usercache>", L"%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs",
    L"HKCU", L"HKLM", L"HKCU\\Software", L"HKLM\\SOFTWARE", L"HKCU\\Software\\Ksword",
    L"HKCU\\Software\\Classes", L"HKCU\\Software\\Microsoft", L"HKLM\\SOFTWARE\\Microsoft",
    L"HKLM\\SYSTEM", L"HKLM\\SYSTEM\\CurrentControlSet\\Services", L"\\",
};

// kLargeVolumeExitExceptions：默认“退出时删除”又标了大体积的条目（流水线按处理方式仍允许进退出队列）。
// 新增这种组合必须在这里点名登记，否则测试失败。
constexpr const char* kLargeVolumeExitExceptions[] = {"temp_crash_residue"};

// SiblingOverlap：同一父位置下允许通配重叠的一对条目。
struct SiblingOverlap {
    const char* broadId;    // broadId：通配范围更宽的条目。
    const char* narrowId;   // narrowId：被宽条目覆盖的条目。
    ValidatorId exclusion;  // exclusion：宽条目用来排除窄条目名称的附加判定。
};

// kAllowedSiblingOverlaps：已用附加判定消除的重叠；宽条目必须确实使用登记的判定，否则同一项会出现两行。
// 插件根目录的 * 覆盖了异常退出留下的 .ksword-plugin-* 临时项，由 PluginDirectory 判定排除。
constexpr SiblingOverlap kAllowedSiblingOverlaps[] = {
    {"other_plugin_dir", "temp_crash_residue", ValidatorId::PluginDirectory},
};

// Widen：把 ASCII 文本（条目 ID）逐字扩展成宽字符，供错误输出使用。
// 传入：text 可为 nullptr。传出：宽字符串；nullptr 返回 "(null)"。
std::wstring Widen(const char* text) {
    if (text == nullptr) {
        return L"(null)";
    }
    std::wstring wide;
    for (const char* cursor = text; *cursor != '\0'; ++cursor) {
        wide.push_back(static_cast<wchar_t>(static_cast<unsigned char>(*cursor)));
    }
    return wide;
}

// ReportOffender：把未通过某条不变式的条目 ID 打到错误输出。
// 传入：rule 为不变式标签；id 为条目 ID。传出：无。
void ReportOffender(const wchar_t* rule, const char* id) {
    std::wcerr << L"  " << kSuiteName << L" offender [" << rule << L"] " << Widen(id) << L'\n';
    KswordTests::Suite::clearIfBroken(std::wcerr);
}

// ExpectEveryEntry：遍历全部清单条目检查一条不变式，整体只计一次断言。
// 传入：suite 为套件；label 为不变式标签；predicate(entry) 返回 true 表示该条目满足。传出：无。
template <typename Predicate>
void ExpectEveryEntry(KswordTests::Suite& suite, const wchar_t* label, Predicate predicate) {
    // allSatisfied：是否全部条目都满足；不满足的条目逐个报告。
    bool allSatisfied = true;
    for (const EntryDef& entry : Catalog()) {
        if (!predicate(entry)) {
            allSatisfied = false;
            ReportOffender(label, entry.id);
        }
    }
    suite.expect(allSatisfied, label);
}

// HasFlag：判断条目是否带某个标志位。
bool HasFlag(const EntryDef& entry, std::uint32_t mask) {
    return (entry.flags & mask) != 0U;
}

// AsciiLower：把 ASCII 大写字母转成小写，其它字符原样返回。
wchar_t AsciiLower(wchar_t character) {
    if (character >= L'A' && character <= L'Z') {
        return static_cast<wchar_t>(character - L'A' + L'a');
    }
    return character;
}

// EqualsIgnoreCase：按 ASCII 不区分大小写比较两段文字。
bool EqualsIgnoreCase(std::wstring_view left, std::wstring_view right) {
    if (left.size() != right.size()) {
        return false;
    }
    for (std::size_t index = 0; index < left.size(); ++index) {
        if (AsciiLower(left[index]) != AsciiLower(right[index])) {
            return false;
        }
    }
    return true;
}

// LowerCopy：返回 ASCII 小写副本，用于跨条目查重。
std::wstring LowerCopy(std::wstring_view text) {
    std::wstring lowered;
    lowered.reserve(text.size());
    for (const wchar_t character : text) {
        lowered.push_back(AsciiLower(character));
    }
    return lowered;
}

// TrimTrailingBackslashes：去掉末尾反斜杠（只剩一个反斜杠时保留，表示任务计划程序根）。
std::wstring_view TrimTrailingBackslashes(std::wstring_view text) {
    while (text.size() > 1 && text.back() == L'\\') {
        text.remove_suffix(1);
    }
    return text;
}

// SplitTemplates：按分号拆分清单列表字段，去掉首尾空格，跳过空段（与 SplitList 的约定相同）。
// 传入：list 可为 nullptr。传出：指向静态字面量的视图列表。
std::vector<std::wstring_view> SplitTemplates(const wchar_t* list) {
    std::vector<std::wstring_view> segments;
    if (list == nullptr) {
        return segments;
    }
    // rest：尚未拆分的剩余部分。
    std::wstring_view rest(list);
    while (!rest.empty()) {
        const std::size_t separator = rest.find(L';');
        std::wstring_view segment = rest.substr(0, separator);
        // 去掉段首尾空格。
        while (!segment.empty() && segment.front() == L' ') {
            segment.remove_prefix(1);
        }
        while (!segment.empty() && segment.back() == L' ') {
            segment.remove_suffix(1);
        }
        if (!segment.empty()) {
            segments.push_back(segment);
        }
        if (separator == std::wstring_view::npos) {
            break;
        }
        rest.remove_prefix(separator + 1);
    }
    return segments;
}

// MarkerLength：返回模板开头根标记的长度；任务计划程序根为 0（只有开头的反斜杠），无根为 0。
// 传入：templ 为模板；rootOut 写入识别出的根（非空）。传出：标记长度。
std::size_t MarkerLength(std::wstring_view templ, Root* rootOut) {
    for (const RootMarker& marker : kRootMarkers) {
        // 前缀不同直接跳过；前缀相同时模板长度一定不小于标记长度，下面取下标安全。
        if (templ.substr(0, marker.text.size()) != marker.text) {
            continue;
        }
        const bool boundary = templ.size() == marker.text.size() || templ[marker.text.size()] == L'\\';
        if (boundary) {
            *rootOut = marker.root;
            return marker.text.size();
        }
    }
    // 以反斜杠开头的是任务计划程序路径。
    *rootOut = (!templ.empty() && templ.front() == L'\\') ? Root::TaskScheduler : Root::None;
    return 0;
}

// RootOfTemplate：返回模板的根。
Root RootOfTemplate(std::wstring_view templ) {
    Root root = Root::None;
    MarkerLength(templ, &root);
    return root;
}

// LastSegmentStart：返回最后一段（最后一个反斜杠之后）的起始下标；没有反斜杠时为 0。
std::size_t LastSegmentStart(std::wstring_view templ) {
    const std::size_t lastSlash = templ.rfind(L'\\');
    return lastSlash == std::wstring_view::npos ? 0 : lastSlash + 1;
}

// GlobCovers：判断通配模式是否覆盖另一段文字（不区分大小写；* 匹配任意串，{PID} 按 * 处理）。
// 传入：pattern 为一条模板的最后一段；text 为另一条模板的最后一段原文（其中的 * 与 {PID} 按普通字符比较）。
// 传出：pattern 能匹配 text 时返回 true，表示两条模板会列出同一项。
bool GlobCovers(std::wstring_view pattern, std::wstring_view text) {
    // simplified：把 {PID} 换成 * 并转成小写后的模式。
    std::wstring simplified;
    for (std::size_t index = 0; index < pattern.size(); ++index) {
        if (pattern.substr(index, 5) == std::wstring_view(L"{PID}")) {
            simplified.push_back(L'*');
            index += 4;
        } else {
            simplified.push_back(AsciiLower(pattern[index]));
        }
    }
    const std::wstring lowered = LowerCopy(text);

    // 回溯通配匹配：star 记最近一个 * 的位置，mark 记该 * 已吞到的文字位置。
    constexpr std::size_t kNoStar = std::wstring::npos;
    std::size_t patternIndex = 0;
    std::size_t textIndex = 0;
    std::size_t star = kNoStar;
    std::size_t mark = 0;
    while (textIndex < lowered.size()) {
        if (patternIndex < simplified.size() && simplified[patternIndex] == L'*') {
            star = patternIndex;
            ++patternIndex;
            mark = textIndex;
        } else if (patternIndex < simplified.size() && simplified[patternIndex] == lowered[textIndex]) {
            ++patternIndex;
            ++textIndex;
        } else if (star != kNoStar) {
            patternIndex = star + 1;
            ++mark;
            textIndex = mark;
        } else {
            return false;
        }
    }
    // 文字用完后，模式只允许剩下 *。
    while (patternIndex < simplified.size() && simplified[patternIndex] == L'*') {
        ++patternIndex;
    }
    return patternIndex == simplified.size();
}

// IsFileSystemRoot：判断根是否为文件系统根。
bool IsFileSystemRoot(Root root) {
    switch (root) {
    case Root::ExeDir:
    case Root::LocalAppData:
    case Root::RoamingAppData:
    case Root::Temp:
    case Root::SystemRoot:
    case Root::ProgramData:
    case Root::StartupFolder:
    case Root::FixedVolumes:
    case Root::LightDir:
    case Root::Desktop:
    case Root::UserCache:
        return true;
    default:
        return false;
    }
}

// IsNamedUnit：判断单元是否为无根的按名称定位单元（服务、ETW、证书、防火墙、系统值）。
bool IsNamedUnit(UnitKind unit) {
    return unit == UnitKind::Service || unit == UnitKind::EtwSession || unit == UnitKind::Certificate ||
        unit == UnitKind::FirewallRule || unit == UnitKind::SystemValue;
}

// IsFileSystemUnit：判断单元是否为文件、目录或文件集。
bool IsFileSystemUnit(UnitKind unit) {
    return unit == UnitKind::File || unit == UnitKind::Directory || unit == UnitKind::FileSet;
}

// RemovalMatchesUnit：判断清单删除方法与主删除单元是否一致（None 总是允许）。
bool RemovalMatchesUnit(const EntryDef& entry) {
    if (entry.removal == Removal::None) {
        return true;
    }
    switch (entry.unit) {
    case UnitKind::File:
    case UnitKind::Directory:
    case UnitKind::FileSet:
        return entry.removal == Removal::Recycle;
    case UnitKind::RegistryKey:
        return entry.removal == Removal::DeleteKey;
    case UnitKind::RegistryValue:
        return entry.removal == Removal::DeleteValues;
    case UnitKind::Service:
        return entry.removal == Removal::DeleteStoppedService;
    case UnitKind::Certificate:
        return entry.removal == Removal::DeleteCertificate;
    case UnitKind::EtwSession:
        return entry.removal == Removal::StopSession;
    default:
        // 计划任务、防火墙规则、系统值此页从不删除。
        return false;
    }
}

// DefaultAllowsExitQueue：按接口约定的流水线第 9 步，用清单默认处理方式推算能否登记退出时删除。
bool DefaultAllowsExitQueue(const EntryDef& entry) {
    if (entry.defaultHandling == Handling::ExitOnly) {
        return true;
    }
    const bool deletableNow = entry.defaultHandling == Handling::Deletable ||
        entry.defaultHandling == Handling::CloseAppFirst;
    return deletableNow && !HasFlag(entry, flag::LargeVolume);
}

// IsListedException：判断 ID 是否在大体积退出例外表里。
bool IsListedException(const char* id) {
    if (id == nullptr) {
        return false;
    }
    for (const char* listedId : kLargeVolumeExitExceptions) {
        if (std::string_view(listedId) == id) {
            return true;
        }
    }
    return false;
}

// IsAllowedOverlap：判断两条目的重叠是否已登记，且宽条目确实使用登记的排除判定。
// 传入：leftId、rightId 为重叠的两个条目 ID（顺序不限）。传出：已登记且判定一致返回 true。
bool IsAllowedOverlap(const char* leftId, const char* rightId) {
    if (leftId == nullptr || rightId == nullptr) {
        return false;
    }
    for (const SiblingOverlap& allowed : kAllowedSiblingOverlaps) {
        const bool sameOrder = std::string_view(allowed.broadId) == leftId && std::string_view(allowed.narrowId) == rightId;
        const bool swapped = std::string_view(allowed.broadId) == rightId && std::string_view(allowed.narrowId) == leftId;
        if (!sameOrder && !swapped) {
            continue;
        }
        const EntryDef* broad = FindEntry(allowed.broadId);
        return broad != nullptr && broad->validator == allowed.exclusion;
    }
    return false;
}

// IsValidOwnerKey：判断原页面导航键格式（"page:<dock>/<page>" 或四个固定键，全小写 ASCII）。
bool IsValidOwnerKey(const char* key) {
    if (key == nullptr) {
        return false;
    }
    const std::string_view text(key);
    for (const char character : text) {
        const bool allowed = (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') ||
            character == '_' || character == '.' || character == ':' || character == '/' || character == '-';
        if (!allowed) {
            return false;
        }
    }
    if (text.substr(0, 5) == "page:") {
        const std::size_t slash = text.find('/');
        return slash != std::string_view::npos && slash > 5 && slash + 1 < text.size();
    }
    return text == "settings" || text == "plugins" || text == "r0" || text == "autostart";
}

// HasNonAsciiText：判断文字非空且含非 ASCII 字节（中文源文）。
bool HasNonAsciiText(const char* text) {
    if (text == nullptr || *text == '\0') {
        return false;
    }
    for (const char* cursor = text; *cursor != '\0'; ++cursor) {
        if (static_cast<unsigned char>(*cursor) >= 0x80) {
            return true;
        }
    }
    return false;
}

// TestIdentity：ID、数量、查找与排序（12 条）。
void TestIdentity(KswordTests::Suite& suite) {
    const std::vector<EntryDef>& entries = Catalog();
    suite.expect(entries.size() == std::size(kExpectedIds), L"catalog has exactly 102 entries");

    ExpectEveryEntry(suite, L"id is lowercase ascii with digits and underscores", [](const EntryDef& entry) {
        if (entry.id == nullptr || *entry.id == '\0') {
            return false;
        }
        for (const char* cursor = entry.id; *cursor != '\0'; ++cursor) {
            const char character = *cursor;
            const bool allowed = (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') ||
                character == '_';
            if (!allowed) {
                return false;
            }
        }
        return true;
    });

    ExpectEveryEntry(suite, L"id is unique", [&entries](const EntryDef& entry) {
        std::size_t occurrences = 0;
        for (const EntryDef& other : entries) {
            if (entry.id != nullptr && other.id != nullptr && std::string_view(entry.id) == other.id) {
                ++occurrences;
            }
        }
        return occurrences == 1;
    });

    // 每个设计 ID 都出现在清单里。
    bool allPresent = true;
    for (const char* expectedId : kExpectedIds) {
        bool found = false;
        for (const EntryDef& entry : entries) {
            if (entry.id != nullptr && std::string_view(entry.id) == expectedId) {
                found = true;
            }
        }
        if (!found) {
            allPresent = false;
            ReportOffender(L"design id missing from catalog", expectedId);
        }
    }
    suite.expect(allPresent, L"every design id is in the catalog");

    suite.expect(&Catalog() == &entries, L"Catalog returns the same static table every time");

    // FindEntry 对每个设计 ID 返回指向静态表元素的指针。
    bool allFound = true;
    for (const char* expectedId : kExpectedIds) {
        const EntryDef* found = FindEntry(expectedId);
        const bool insideTable = found != nullptr && !entries.empty() && found >= entries.data() &&
            found < entries.data() + entries.size();
        if (!insideTable || found->id == nullptr || std::string_view(found->id) != expectedId) {
            allFound = false;
            ReportOffender(L"FindEntry lookup", expectedId);
        }
    }
    suite.expect(allFound, L"FindEntry returns the table element for every design id");
    suite.expect(FindEntry("") == nullptr, L"FindEntry rejects an empty id");
    suite.expect(FindEntry("no_such_entry") == nullptr, L"FindEntry rejects an unknown id");
    suite.expect(FindEntry("QS_NAVIGATOR") == nullptr, L"FindEntry is case-sensitive");

    // 按类别分组：类别数值不递减。
    bool sorted = true;
    for (std::size_t index = 1; index < entries.size(); ++index) {
        if (static_cast<int>(entries[index - 1].category) > static_cast<int>(entries[index].category)) {
            sorted = false;
            ReportOffender(L"catalog not grouped by category", entries[index].id);
        }
    }
    suite.expect(sorted, L"catalog is grouped by category in enum order");

    ExpectEveryEntry(suite, L"enum fields are in range", [](const EntryDef& entry) {
        return static_cast<int>(entry.category) < static_cast<int>(Category::Count) &&
            static_cast<int>(entry.program) < static_cast<int>(Program::Count) &&
            static_cast<int>(entry.notice) <= static_cast<int>(Notice::OnRequest) &&
            static_cast<int>(entry.unit) <= static_cast<int>(UnitKind::SystemValue) &&
            static_cast<int>(entry.root) <= static_cast<int>(Root::TaskScheduler) &&
            static_cast<int>(entry.removal) <= static_cast<int>(Removal::StopSession) &&
            static_cast<int>(entry.defaultHandling) <= static_cast<int>(Handling::NeedsAdmin) &&
            static_cast<int>(entry.validator) < static_cast<int>(ValidatorId::Count) &&
            static_cast<int>(entry.defaultReason) <= static_cast<int>(HandlingReason::LinkRejected);
    });

    ExpectEveryEntry(suite, L"flags use only defined bits", [](const EntryDef& entry) {
        constexpr std::uint32_t kKnownFlags = flag::NeedsAdmin | flag::UniqueData | flag::SensitiveMask |
            flag::FirstRunMarker | flag::RebuiltOnStartup | flag::RebuiltOnExit | flag::RebuiltOnPageOpen |
            flag::EffectNextRun | flag::MayHaveHardLinks | flag::SharedOwnership | flag::LargeVolume |
            flag::Undetectable;
        return (entry.flags & ~kKnownFlags) == 0U;
    });
}

// TestTexts：三段中文源文（3 条）。
void TestTexts(KswordTests::Suite& suite) {
    ExpectEveryEntry(suite, L"title is non-empty Chinese source text", [](const EntryDef& entry) {
        return HasNonAsciiText(entry.titleSource);
    });
    ExpectEveryEntry(suite, L"write timing is non-empty Chinese source text", [](const EntryDef& entry) {
        return HasNonAsciiText(entry.whenSource);
    });
    ExpectEveryEntry(suite, L"after-removal text is non-empty Chinese source text", [](const EntryDef& entry) {
        return HasNonAsciiText(entry.afterSource);
    });
}

// TestLocations：位置模板（13 条）。
void TestLocations(KswordTests::Suite& suite) {
    ExpectEveryEntry(suite, L"pattern has at least one template", [](const EntryDef& entry) {
        return !SplitTemplates(entry.pattern).empty();
    });

    ExpectEveryEntry(suite, L"pattern literal contains a semicolon or backslash", [](const EntryDef& entry) {
        const std::wstring_view text(entry.pattern == nullptr ? L"" : entry.pattern);
        return text.find(L';') != std::wstring_view::npos || text.find(L'\\') != std::wstring_view::npos;
    });

    ExpectEveryEntry(suite, L"entry root equals the root of the first template", [](const EntryDef& entry) {
        const std::vector<std::wstring_view> templates = SplitTemplates(entry.pattern);
        return !templates.empty() && RootOfTemplate(templates.front()) == entry.root;
    });

    ExpectEveryEntry(suite, L"rooted templates start with a marker and a path", [](const EntryDef& entry) {
        for (const std::wstring_view templ : SplitTemplates(entry.pattern)) {
            Root root = Root::None;
            const std::size_t markerLength = MarkerLength(templ, &root);
            if (entry.root == Root::None) {
                // 无根条目的每段都不能带根标记。
                if (root != Root::None) {
                    return false;
                }
                continue;
            }
            if (root == Root::None) {
                return false;
            }
            // 根标记后面必须是反斜杠和至少一个字符。
            if (templ.size() < markerLength + 2 || templ[markerLength] != L'\\') {
                return false;
            }
        }
        return true;
    });

    ExpectEveryEntry(suite, L"no template equals a root location", [](const EntryDef& entry) {
        for (const std::wstring_view templ : SplitTemplates(entry.pattern)) {
            const std::wstring_view trimmed = TrimTrailingBackslashes(templ);
            for (const std::wstring_view forbidden : kForbiddenRoots) {
                if (EqualsIgnoreCase(trimmed, forbidden)) {
                    return false;
                }
            }
        }
        return true;
    });

    ExpectEveryEntry(suite, L"bare wildcard leaf never sits directly under a root", [](const EntryDef& entry) {
        if (HasFlag(entry, flag::Undetectable)) {
            // 位置不固定的条目从不展开模板，也从不删除。
            return true;
        }
        for (const std::wstring_view templ : SplitTemplates(entry.pattern)) {
            const std::size_t leafStart = LastSegmentStart(templ);
            const std::wstring_view leaf = templ.substr(leafStart);
            if (leaf != L"*" && leaf != L"*.*") {
                continue;
            }
            const std::wstring_view parent = leafStart == 0 ? std::wstring_view() : templ.substr(0, leafStart - 1);
            for (const std::wstring_view forbidden : kForbiddenRoots) {
                if (EqualsIgnoreCase(parent, forbidden)) {
                    return false;
                }
            }
        }
        return true;
    });

    ExpectEveryEntry(suite, L"{PID} appears only in the last segment", [](const EntryDef& entry) {
        for (const std::wstring_view templ : SplitTemplates(entry.pattern)) {
            const std::size_t pidPosition = templ.find(L"{PID}");
            if (pidPosition != std::wstring_view::npos && pidPosition < LastSegmentStart(templ)) {
                return false;
            }
        }
        return true;
    });

    ExpectEveryEntry(suite, L"{SID} appears only in task scheduler templates", [](const EntryDef& entry) {
        for (const std::wstring_view templ : SplitTemplates(entry.pattern)) {
            if (templ.find(L"{SID}") != std::wstring_view::npos && RootOfTemplate(templ) != Root::TaskScheduler) {
                return false;
            }
        }
        return true;
    });

    // 跨条目查重：同一个模板（不区分大小写）只能属于一个条目，且不在同一条目里重复。
    std::vector<std::wstring> seenTemplates;
    std::vector<const char*> seenOwners;
    bool noDuplicates = true;
    for (const EntryDef& entry : Catalog()) {
        for (const std::wstring_view templ : SplitTemplates(entry.pattern)) {
            const std::wstring lowered = LowerCopy(TrimTrailingBackslashes(templ));
            for (std::size_t index = 0; index < seenTemplates.size(); ++index) {
                if (seenTemplates[index] == lowered) {
                    noDuplicates = false;
                    ReportOffender(L"template listed twice", entry.id);
                    ReportOffender(L"template listed twice", seenOwners[index]);
                }
            }
            seenTemplates.push_back(lowered);
            seenOwners.push_back(entry.id);
        }
    }
    suite.expect(noDuplicates, L"no template is listed twice");

    // 同一父位置下不同条目的文件系统模板不能互相覆盖：通配重叠会让同一项出现两行、处理方式互相矛盾；
    // 只有登记在 kAllowedSiblingOverlaps 里、且宽条目用对应附加判定排除的组合除外。
    struct SiblingTemplate {
        const char* id;          // id：条目 ID。
        std::wstring parent;     // parent：小写的父位置（最后一个反斜杠之前）。
        std::wstring_view leaf;  // leaf：最后一段原文（指向静态字面量）。
    };
    std::vector<SiblingTemplate> siblings;
    for (const EntryDef& entry : Catalog()) {
        if (HasFlag(entry, flag::Undetectable)) {
            continue;
        }
        for (const std::wstring_view templ : SplitTemplates(entry.pattern)) {
            const std::size_t leafStart = LastSegmentStart(templ);
            if (leafStart == 0 || !IsFileSystemRoot(RootOfTemplate(templ))) {
                continue;
            }
            siblings.push_back({entry.id, LowerCopy(templ.substr(0, leafStart - 1)), templ.substr(leafStart)});
        }
    }
    bool noUnhandledOverlap = true;
    for (std::size_t left = 0; left < siblings.size(); ++left) {
        for (std::size_t right = left + 1; right < siblings.size(); ++right) {
            const SiblingTemplate& first = siblings[left];
            const SiblingTemplate& second = siblings[right];
            const bool sameEntry = first.id != nullptr && second.id != nullptr && std::string_view(first.id) == second.id;
            if (sameEntry || first.parent != second.parent) {
                continue;
            }
            const bool overlaps = GlobCovers(first.leaf, second.leaf) || GlobCovers(second.leaf, first.leaf);
            if (overlaps && !IsAllowedOverlap(first.id, second.id)) {
                noUnhandledOverlap = false;
                ReportOffender(L"wildcard template overlaps a sibling", first.id);
                ReportOffender(L"wildcard template overlaps a sibling", second.id);
            }
        }
    }
    suite.expect(noUnhandledOverlap, L"no wildcard template overlaps a sibling template of another entry");

    ExpectEveryEntry(suite, L"root agrees with the unit", [](const EntryDef& entry) {
        if (IsNamedUnit(entry.unit)) {
            return entry.root == Root::None;
        }
        if (entry.root == Root::None) {
            // 无根的非命名单元只允许位置不固定的条目。
            return HasFlag(entry, flag::Undetectable);
        }
        switch (entry.unit) {
        case UnitKind::ScheduledTask:
            return entry.root == Root::TaskScheduler;
        case UnitKind::RegistryKey:
        case UnitKind::RegistryValue:
            return entry.root == Root::Hkcu || entry.root == Root::Hklm;
        case UnitKind::Directory:
            // 空父级条目的第一个容器是注册表键，键行由检查流程按根识别。
            return IsFileSystemRoot(entry.root) || entry.validator == ValidatorId::EmptyContainer;
        default:
            return IsFileSystemRoot(entry.root);
        }
    });

    ExpectEveryEntry(suite, L"value names exist exactly for registry value units", [](const EntryDef& entry) {
        if (entry.unit != UnitKind::RegistryValue) {
            return entry.valueNames == nullptr;
        }
        return entry.valueNames != nullptr && !SplitTemplates(entry.valueNames).empty() &&
            std::wstring_view(entry.valueNames).find(L';') != std::wstring_view::npos;
    });

    ExpectEveryEntry(suite, L"owner process list contains a semicolon or backslash", [](const EntryDef& entry) {
        if (entry.ownerProcesses == nullptr) {
            return true;
        }
        const std::wstring_view text(entry.ownerProcesses);
        return !SplitTemplates(entry.ownerProcesses).empty() &&
            (text.find(L';') != std::wstring_view::npos || text.find(L'\\') != std::wstring_view::npos);
    });
}

// TestHandling：处理方式、删除方法与标志的组合（15 条）。
void TestHandling(KswordTests::Suite& suite) {
    ExpectEveryEntry(suite, L"removal method matches the unit", [](const EntryDef& entry) {
        return RemovalMatchesUnit(entry);
    });

    ExpectEveryEntry(suite, L"default handling is one the catalog may set", [](const EntryDef& entry) {
        // 先关闭程序、重启后删除、需管理员都由本次检查算出，清单默认值不使用。
        return entry.defaultHandling == Handling::Deletable || entry.defaultHandling == Handling::ExitOnly ||
            entry.defaultHandling == Handling::OwnerPage || entry.defaultHandling == Handling::ViewOnly;
    });

    ExpectEveryEntry(suite, L"deletable defaults have a removal method", [](const EntryDef& entry) {
        const bool deletableDefault = entry.defaultHandling == Handling::Deletable ||
            entry.defaultHandling == Handling::ExitOnly;
        return !deletableDefault || entry.removal != Removal::None;
    });

    ExpectEveryEntry(suite, L"shared locations are view-only or owner-page and never removed", [](const EntryDef& entry) {
        if (!HasFlag(entry, flag::SharedOwnership)) {
            return true;
        }
        const bool handlingAllowed = entry.defaultHandling == Handling::ViewOnly ||
            entry.defaultHandling == Handling::OwnerPage;
        return handlingAllowed && entry.removal == Removal::None;
    });

    ExpectEveryEntry(suite, L"undetectable entries are never removed", [](const EntryDef& entry) {
        if (!HasFlag(entry, flag::Undetectable)) {
            return true;
        }
        const bool handlingAllowed = entry.defaultHandling == Handling::ViewOnly ||
            entry.defaultHandling == Handling::OwnerPage;
        return handlingAllowed && entry.removal == Removal::None && entry.validator == ValidatorId::None;
    });

    ExpectEveryEntry(suite, L"rebuilt-on-exit entries are exit-only", [](const EntryDef& entry) {
        if (!HasFlag(entry, flag::RebuiltOnExit)) {
            return true;
        }
        // 没有附加判定能把它改成“可删除”，也就不允许立即删除。
        return entry.defaultHandling == Handling::ExitOnly && entry.validator == ValidatorId::None;
    });

    ExpectEveryEntry(suite, L"first-run markers are rebuilt on exit", [](const EntryDef& entry) {
        return !HasFlag(entry, flag::FirstRunMarker) || HasFlag(entry, flag::RebuiltOnExit);
    });

    ExpectEveryEntry(suite, L"large-volume entries are recycle-bin file system entries", [](const EntryDef& entry) {
        if (!HasFlag(entry, flag::LargeVolume)) {
            return true;
        }
        return IsFileSystemUnit(entry.unit) && entry.removal == Removal::Recycle;
    });

    ExpectEveryEntry(suite, L"large-volume entries stay out of the exit queue", [](const EntryDef& entry) {
        if (!HasFlag(entry, flag::LargeVolume)) {
            return true;
        }
        return !DefaultAllowsExitQueue(entry) || IsListedException(entry.id);
    });

    // 例外表里的条目必须确实是“退出时删除 + 大体积”，例外表不能过期。
    const EntryDef* residue = FindEntry("temp_crash_residue");
    suite.expect(residue != nullptr && residue->defaultHandling == Handling::ExitOnly &&
            HasFlag(*residue, flag::LargeVolume),
        L"large-volume exit exception is still exit-only and large-volume");

    ExpectEveryEntry(suite, L"owner-page entries have an owner key", [](const EntryDef& entry) {
        return entry.defaultHandling != Handling::OwnerPage || (entry.ownerKey != nullptr && *entry.ownerKey != '\0');
    });

    ExpectEveryEntry(suite, L"owner keys are well-formed", [](const EntryDef& entry) {
        return entry.ownerKey == nullptr || IsValidOwnerKey(entry.ownerKey);
    });

    ExpectEveryEntry(suite, L"view-only entries carry a reason or a validator", [](const EntryDef& entry) {
        if (entry.defaultHandling != Handling::ViewOnly || HasFlag(entry, flag::SharedOwnership) ||
            HasFlag(entry, flag::Undetectable)) {
            return true;
        }
        return entry.defaultReason != HandlingReason::None || entry.validator != ValidatorId::None;
    });

    ExpectEveryEntry(suite, L"only the KswordARK service can be removed", [](const EntryDef& entry) {
        if (entry.removal != Removal::DeleteStoppedService) {
            return true;
        }
        return entry.pattern != nullptr && std::wstring_view(entry.pattern) == L"KswordARK;";
    });

    // 每个附加判定编号都至少被一个条目使用，防止编号写错后判定永远不运行。
    bool used[static_cast<std::size_t>(ValidatorId::Count)] = {};
    for (const EntryDef& entry : Catalog()) {
        const std::size_t index = static_cast<std::size_t>(entry.validator);
        if (index < std::size(used)) {
            used[index] = true;
        }
    }
    bool allUsed = true;
    for (std::size_t index = 1; index < std::size(used); ++index) {
        if (!used[index]) {
            allUsed = false;
            std::wcerr << L"  " << kSuiteName << L" validator never used: " << index << L'\n';
            KswordTests::Suite::clearIfBroken(std::wcerr);
        }
    }
    suite.expect(allUsed, L"every validator is used by at least one entry");
}

// TestSpotChecks：逐项抽查设计里点名的决定（12 条）。
void TestSpotChecks(KswordTests::Suite& suite) {
    const EntryDef* navigator = FindEntry("qs_navigator");
    suite.expect(navigator != nullptr && navigator->defaultHandling == Handling::ExitOnly &&
            HasFlag(*navigator, flag::FirstRunMarker) && HasFlag(*navigator, flag::RebuiltOnExit) &&
            navigator->unit == UnitKind::RegistryKey && navigator->removal == Removal::DeleteKey,
        L"sidebar state is an exit-only first-run marker key");

    const EntryDef* layout = FindEntry("layout_ads");
    suite.expect(layout != nullptr && layout->defaultHandling == Handling::ExitOnly &&
            HasFlag(*layout, flag::FirstRunMarker) && HasFlag(*layout, flag::RebuiltOnExit) &&
            layout->root == Root::ExeDir,
        L"docking layout is an exit-only first-run marker file");

    const EntryDef* qtDialogs = FindEntry("qt_qtproject_dialogs");
    suite.expect(qtDialogs != nullptr && qtDialogs->defaultHandling == Handling::ViewOnly &&
            HasFlag(*qtDialogs, flag::SharedOwnership) && qtDialogs->removal == Removal::None,
        L"shared Qt file dialog memory is view-only");

    const EntryDef* testSigning = FindEntry("sys_bcd_testsigning");
    suite.expect(testSigning != nullptr && testSigning->defaultHandling == Handling::OwnerPage &&
            testSigning->removal == Removal::None && testSigning->ownerKey != nullptr &&
            std::string_view(testSigning->ownerKey) == "page:misc/misc.boot" &&
            testSigning->validator == ValidatorId::TestSigningState,
        L"test signing is handed to the boot page");

    const EntryDef* ifeo = FindEntry("sys_taskmgr_ifeo");
    suite.expect(ifeo != nullptr && ifeo->defaultHandling == Handling::OwnerPage &&
            ifeo->removal == Removal::DeleteValues && ifeo->valueNames != nullptr &&
            std::wstring_view(ifeo->valueNames) == L"Debugger;" && HasFlag(*ifeo, flag::NeedsAdmin),
        L"IFEO only ever removes the Debugger value");

    const EntryDef* driver = FindEntry("svc_kswordark_driver");
    suite.expect(driver != nullptr && driver->unit == UnitKind::Service &&
            driver->removal == Removal::DeleteStoppedService && HasFlag(*driver, flag::NeedsAdmin) &&
            driver->validator == ValidatorId::DriverServiceState,
        L"driver service is removed only when stopped");

    const EntryDef* startupBackups = FindEntry("reg_startup_manager_backups");
    suite.expect(startupBackups != nullptr && startupBackups->defaultHandling == Handling::OwnerPage &&
            HasFlag(*startupBackups, flag::UniqueData) &&
            startupBackups->validator == ValidatorId::StartupBackupState,
        L"startup backups default to the startup page");

    const EntryDef* taskbarLayout = FindEntry("cfg_taskbar_layout_ini");
    suite.expect(taskbarLayout != nullptr && taskbarLayout->ownerProcesses != nullptr &&
            std::wstring_view(taskbarLayout->ownerProcesses) == L"Taskbar.exe;" &&
            taskbarLayout->program == Program::Taskbar,
        L"Taskbar.ini waits for Taskbar to close");

    // 三个开机自启条目都交“开机自启”窗口处理，此页不删。
    bool autostartHandedOff = true;
    for (const char* id : {"sys_autostart_run_values", "sys_autostart_startup_shortcuts", "sys_autostart_signin_tasks"}) {
        const EntryDef* autostart = FindEntry(id);
        const bool handedOff = autostart != nullptr && autostart->defaultHandling == Handling::OwnerPage &&
            autostart->removal == Removal::None && autostart->ownerKey != nullptr &&
            std::string_view(autostart->ownerKey) == "autostart";
        if (!handedOff) {
            autostartHandedOff = false;
            ReportOffender(L"autostart hand-off", id);
        }
    }
    suite.expect(autostartHandedOff, L"autostart entries are handed to the autostart window");

    const EntryDef* empties = FindEntry("empty_containers");
    suite.expect(empties != nullptr && empties->validator == ValidatorId::EmptyContainer &&
            empties->defaultHandling == Handling::Deletable && empties->removal == Removal::Recycle,
        L"empty containers are listed only through the empty check");

    // 环境变量只删构建脚本写的两个 KSWORD_ 前缀值：键是 HKCU\Environment 本身、从不整键删除，
    // 通用的 QTDIR、QtMsBuild 不在值名里（可能是用户或 Qt 安装程序设置的）。
    const EntryDef* buildEnvironment = FindEntry("sys_build_env_vars");
    suite.expect(buildEnvironment != nullptr && buildEnvironment->unit == UnitKind::RegistryValue &&
            buildEnvironment->removal == Removal::DeleteValues && buildEnvironment->pattern != nullptr &&
            std::wstring_view(buildEnvironment->pattern) == L"HKCU\\Environment" &&
            buildEnvironment->valueNames != nullptr &&
            std::wstring_view(buildEnvironment->valueNames) == L"KSWORD_QT_DIR;KSWORD_QT_MSBUILD" &&
            buildEnvironment->program == Program::BuildScript,
        L"environment entry removes only the two KSWORD_ build variables");

    // 虚拟定位写的两处系统设置都交虚拟定位页处理，此页从不删除。
    bool locationHandedOff = true;
    for (const char* id : {"sys_location_default", "sys_location_provider_policy"}) {
        const EntryDef* location = FindEntry(id);
        const bool handedOff = location != nullptr && location->defaultHandling == Handling::OwnerPage &&
            location->removal == Removal::None && HasFlag(*location, flag::SharedOwnership) &&
            location->ownerKey != nullptr && std::string_view(location->ownerKey) == "page:misc/misc.location";
        if (!handedOff) {
            locationHandedOff = false;
            ReportOffender(L"virtual location hand-off", id);
        }
    }
    suite.expect(locationHandedOff, L"virtual location settings are handed to the location page");
}

}  // namespace

// RunPersistCatalogTests：套件入口，由 KswordARKLightTests.cpp 的 wmain 累加失败计数。
// 调用：无入参；返回失败断言条数，0 表示全部通过。
int RunPersistCatalogTests() {
    KswordTests::Suite suite(kSuiteName);
    TestIdentity(suite);
    TestTexts(suite);
    TestLocations(suite);
    TestHandling(suite);
    TestSpotChecks(suite);
    suite.report();
    return suite.failures();
}
