#include "ApiMonitorLightConfig.h"
#include "../../Core/PathUtils.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"

#include <commdlg.h>
#include <algorithm>
#include <filesystem>
#include <set>
#include <cerrno>
#include <cwchar>

namespace Ksword::Features::Monitor {
namespace {

using Json = Ksword::Evidence::JsonValue;
using Filter = ks::winapi_monitor::CliEventFilter;
using Identity = std::pair<std::wstring, std::wstring>;

// 将界面UTF-16写为原配置的UTF-8字符串；非法输入返回失败而不替换原文件。
std::string Utf8(const std::wstring& text) {
    if (text.empty()) return {};
    const int count = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
        static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (!count) throw std::invalid_argument("invalid UTF-16 configuration");
    std::string result(static_cast<std::size_t>(count), '\0'); // 精确编码后的字符串。
    ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
        result.data(), count, nullptr, nullptr);
    return result;
}

// 原QSaveFile的原生适配：同目录临时文件写全并刷盘后替换，失败不破坏旧配置。
std::wstring WriteConfig(const std::wstring& path, const std::string& data) {
    const auto destination = std::filesystem::absolute(path); // 选择器给出的明确落盘目标。
    std::error_code failure; // 目录创建错误按真实错误返回。
    std::filesystem::create_directories(destination.parent_path(), failure);
    if (failure) return L"无法创建配置目录：" + std::to_wstring(failure.value());
    const auto pending = destination.wstring() + L".light-pending"; // 仅本次原子保存使用的相邻文件。
    HANDLE file = ::CreateFileW(pending.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return L"无法创建配置临时文件：" + std::to_wstring(::GetLastError());
    DWORD written = 0; // 原配置字节数，不经过宽字符INI重编码。
    const bool saved = ::WriteFile(file, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) &&
        written == data.size() && ::FlushFileBuffers(file);
    DWORD error = saved ? ERROR_SUCCESS : ::GetLastError(); // 关闭句柄前保留写入错误。
    if (!saved && !error) error = ERROR_WRITE_FAULT;
    if (!::CloseHandle(file) && !error) error = ::GetLastError();
    if (!error && !::MoveFileExW(pending.c_str(), destination.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        error = ::GetLastError();
    if (error) {
        ::DeleteFileW(pending.c_str());
        return L"配置保存失败：" + std::to_wstring(error);
    }
    return {};
}

// 对照WinAPIFilterRules::writeFile输出原v2六字段；只做序列化，不执行匹配。
std::string FilterDocument(const ks::cli::ImportedApiFilters& filters) {
    std::set<Identity, ks::winapi_monitor::CliApiLess> identities; // 模块行的函数名为空。
    for (const auto* filter : {&filters.pre, &filters.post}) {
        for (const auto& module : filter->modules) identities.emplace(module, L"");
        identities.insert(filter->functions.begin(), filter->functions.end());
        identities.insert(filter->allowedFunctions.begin(), filter->allowedFunctions.end());
    }
    if (identities.size() > 20000) throw std::invalid_argument("too many filter rules");
    std::vector<Json> rows; // 和主程序相同的rules数组，没有Light专用字段。
    for (const auto& identity : identities) {
        const bool function = !identity.second.empty(); // 模块级例外不可序列化为函数规则。
        rows.push_back(Json::makeObject({
            {"module", Json::makeString(Utf8(identity.first))},
            {"function", Json::makeString(Utf8(identity.second))},
            {"pre", Json::makeBool(function ? filters.pre.functions.contains(identity) : filters.pre.modules.contains(identity.first))},
            {"post", Json::makeBool(function ? filters.post.functions.contains(identity) : filters.post.modules.contains(identity.first))},
            {"preAllow", Json::makeBool(function && filters.pre.allowedFunctions.contains(identity))},
            {"postAllow", Json::makeBool(function && filters.post.allowedFunctions.contains(identity))}}));
    }
    auto data = Ksword::Evidence::WriteJson(Json::makeObject({
        {"version", Json::makeUInt(2)}, {"rules", Json::makeArray(std::move(rows))}}), 2);
    if (data.size() > 4u * 1024u * 1024u) throw std::invalid_argument("filter file exceeds 4 MiB");
    return data;
}

// 原monitor业务键清单来自CLI loadOptions；不接受任何会话控制路径或对象身份。
const std::vector<std::wstring>& BooleanKeys() {
    static const std::vector<std::wstring> keys{
        L"enable_file", L"enable_registry", L"enable_network", L"enable_process", L"enable_memory",
        L"enable_thread", L"enable_service", L"enable_security", L"enable_crypto", L"enable_com",
        L"enable_window", L"enable_gui", L"enable_loader", L"enable_clipboard", L"auto_inject_child",
        L"capture_call_stack", L"enable_raw_fallback", L"raw_use_default_denylist",
        L"fake_success_enabled", L"fake_success_raw_fallback"};
    return keys;
}

// 后台校验单个原INI业务值；多行和过长输入不能注入新的INI键。
void CheckOption(const std::wstring& key, const std::wstring& value) {
    if (value.size() > 16000 || value.find_first_of(L"\r\n\0", 0, 3) != std::wstring::npos)
        throw std::invalid_argument("invalid monitor INI value");
    const auto& booleans = BooleanKeys(); // 原布尔键只接受0或1。
    if (std::find(booleans.begin(), booleans.end(), key) != booleans.end() && value != L"0" && value != L"1")
        throw std::invalid_argument("monitor boolean requires 0 or 1");
}

// 原Qt数值字段允许十进制、0x和-1，不将前导零解释为八进制。
bool Integer(const std::wstring& text, std::uint64_t& value) {
    if (text == L"-1") { value = UINT64_MAX; return true; }
    if (text.empty() || text.front() == L'-' || text.front() == L'+') return false;
    const bool hexadecimal = text.size() > 2 && text[0] == L'0' && (text[1] == L'x' || text[1] == L'X');
    const auto digits = text.substr(hexadecimal ? 2 : 0);
    if (digits.empty() || digits.find_first_not_of(hexadecimal ? L"0123456789abcdefABCDEF" : L"0123456789") != std::wstring::npos) return false;
    wchar_t* end = nullptr;
    errno = 0;
    value = std::wcstoull(digits.c_str(), &end, hexadecimal ? 16 : 10);
    return !errno && end && !*end;
}
}

void ValidateLightApiFakeRules(const std::wstring& text) {
    std::set<std::wstring, ks::winapi_monitor::CliModuleLess> identities; // 原Qt以大小写无关的module!api键检查重复。
    std::size_t start = 0;
    while (start < text.size()) {
        const auto end = text.find_first_of(L";,\r\n", start);
        const auto token = ks::winapi_monitor::cliTrim(text.substr(start, end - start));
        start = end == std::wstring::npos ? text.size() : end + 1;
        if (token.empty()) continue;
        std::vector<std::wstring> fields;
        std::size_t position = 0;
        while (true) {
            const auto separator = token.find(L'|', position);
            fields.push_back(ks::winapi_monitor::cliTrim(token.substr(position, separator - position)));
            if (separator == std::wstring::npos) break;
            position = separator + 1;
        }
        if (fields.size() < 6 || fields.size() > 7 || std::any_of(fields.begin(), fields.begin() + 6,
            [](const auto& field) { return field.empty(); }))
            throw std::invalid_argument("Fake Success requires module|api|returnType|returnValue|lastErrorKind|lastErrorValue[|x86StackBytes]");
        std::uint64_t number = 0;
        if (!Integer(fields[3], number) || !Integer(fields[5], number) || number > UINT32_MAX)
            throw std::invalid_argument("Fake Success return value must be uint64 or -1; error value must be uint32");
        if (fields.size() == 7 && !fields[6].empty() && (!Integer(fields[6], number) || number > 65532 || number % 4))
            throw std::invalid_argument("Fake Success x86 stack bytes must be 0..65532 and divisible by four");
        if (!identities.insert(fields[0] + L"!" + fields[1]).second)
            throw std::invalid_argument("Fake Success contains duplicate module!api rules");
    }
}

void ValidateLightApiOptions(const std::map<std::wstring, std::wstring>& options) {
    const auto supported = LightApiDefaultOptions();
    for (const auto& [key, value] : options) {
        if (!supported.contains(key)) throw std::invalid_argument("unsupported monitor business option");
        CheckOption(key, value);
        if (key == L"fake_success_rules") ValidateLightApiFakeRules(value);
        if (key == L"detail_limit") {
            std::uint64_t number = 0;
            if (!Integer(value, number) || number < 1 || number >= ks::winapi_monitor::kMaxDetailChars)
                throw std::invalid_argument("detail_limit exceeds API packet text capacity");
        }
    }
}

std::shared_ptr<LightApiFilterStore> ApiMonitorLightFilters() {
    static const auto store = std::make_shared<LightApiFilterStore>(); // 全部API入口共享。
    return store;
}

std::shared_ptr<const LightApiFilterSnapshot> LightApiFilterStore::Read() const {
    return snapshot_.load();
}

void EditLightApiFilterRule(ks::cli::ImportedApiFilters& rules, std::wstring module,
    std::wstring function, bool pre, bool reject) {
    module = ks::winapi_monitor::cliTrim(std::move(module));
    function = ks::winapi_monitor::cliTrim(std::move(function));
    if (module.empty() || module.size() > 260 || function.size() > 1024 ||
        module.find_first_of(L"\x1f\r\n\0", 0, 4) != std::wstring::npos ||
        function.find_first_of(L"\x1f\r\n\0", 0, 4) != std::wstring::npos)
        throw std::invalid_argument("invalid module or function identity");
    module = ks::winapi_monitor::cliModuleIdentity(std::move(module));
    auto& filter = pre ? rules.pre : rules.post; // 与主程序前置/后置分别编辑。
    const Identity identity{module, function}; // 函数名保持原导出大小写。
    if (!function.empty()) {
        if (reject) filter.functions.insert(identity);
        else filter.functions.erase(identity);
        if (!reject && filter.modules.contains(module)) filter.allowedFunctions.insert(identity);
        else filter.allowedFunctions.erase(identity);
        return;
    }
    if (reject) filter.modules.insert(module);
    else filter.modules.erase(module);
    // 模块动作按主程序原语义清除该模块的函数覆盖，而非留下陈旧例外。
    const auto sameModule = [&](const Identity& item) {
        const ks::winapi_monitor::CliModuleLess less; // Windows模块身份比较，不自行小写函数名。
        return !less(item.first, module) && !less(module, item.first);
    };
    std::erase_if(filter.functions, sameModule);
    std::erase_if(filter.allowedFunctions, sameModule);
}

void LightApiFilterStore::Load(bool reload) {
    std::lock_guard lock(writeMutex_); // 与导入/保存共用串行磁盘入口。
    if (loaded_ && !reload) return;
    auto next = std::make_shared<LightApiFilterSnapshot>(); // 未加载失败不能伪装为空配置。
    try {
        const auto path = Core::JoinPath(Core::ModuleDirectory(), L"config\\winapi-filter.cfg");
        if (std::filesystem::exists(path)) next->rules = ks::cli::loadApiFilters(path);
    } catch (const std::exception& error) {
        next->valid = false;
        next->diagnostic = ks::r3::process::Utf8ToWide(error.what());
    }
    next->revision = Read()->revision + 1;
    snapshot_.store(std::move(next));
    loaded_ = true;
}

std::wstring LightApiFilterStore::Save(ks::cli::ImportedApiFilters rules, std::uint64_t expectedRevision, bool replaceInvalid) {
    std::lock_guard lock(writeMutex_); // 保存只接受最新草稿基线。
    const auto current = Read(); // 锁内同版本检查与原子发布。
    if (current->revision != expectedRevision) return L"筛选配置已由其它窗口修改，请重新载入后再编辑。";
    if (!current->valid && !replaceInvalid) return L"原筛选配置读取失败，请导入有效配置后再编辑。";
    try {
        const auto data = FilterDocument(rules); // 先完整序列化再触碰配置文件。
        auto next = std::make_shared<LightApiFilterSnapshot>(); // 写文件前准备发布值，避免落盘后分配失败留下旧内存版本。
        next->rules = std::move(rules);
        next->revision = current->revision + 1;
        const auto error = WriteConfig(Core::JoinPath(Core::ModuleDirectory(), L"config\\winapi-filter.cfg"), data);
        if (!error.empty()) return error;
        // 磁盘替换成功之后，原子发布已准备好的同一版本。
        snapshot_.store(std::move(next));
        loaded_ = true;
        return {};
    } catch (const std::exception& error) {
        return ks::r3::process::Utf8ToWide(error.what());
    }
}

std::wstring LightApiFilterStore::Import(const std::wstring& path, std::uint64_t expectedRevision) {
    try {
        return Save(ks::cli::loadApiFilters(path), expectedRevision, true); // 显式导入是无效旧配置的恢复入口。
    } catch (const std::exception& error) {
        return ks::r3::process::Utf8ToWide(error.what());
    }
}

std::wstring LightApiFilterStore::Export(const std::wstring& path) const {
    const auto current = Read(); // 导出一份明确版本，不借UI当前表行生成规则。
    if (!current->valid) return L"筛选配置无效，请先导入有效文件。";
    try {
        return WriteConfig(path, FilterDocument(current->rules));
    } catch (const std::exception& error) {
        return ks::r3::process::Utf8ToWide(error.what());
    }
}

std::map<std::wstring, std::wstring> LightApiDefaultOptions() {
    std::map<std::wstring, std::wstring> options; // 对齐主程序默认Hook分类。
    for (const auto& key : BooleanKeys()) options[key] = L"0";
    for (const auto* category : {L"file", L"registry", L"network", L"process", L"memory", L"thread",
        L"service", L"security", L"crypto", L"com", L"window"}) options[L"enable_" + std::wstring(category)] = L"1";
    options[L"enable_raw_fallback"] = L"1";
    options[L"raw_use_default_denylist"] = L"1";
    options[L"raw_modules"] = ks::winapi_monitor::kDefaultRawHookModules;
    options[L"raw_denylist"] = L"";
    options[L"fake_success_rules"] = L"";
    options[L"detail_limit"] = std::to_wstring(ks::winapi_monitor::kMaxDetailChars - 1);
    for (const auto* key : {L"clipboard_read_action", L"clipboard_write_action", L"clipboard_enum_action"}) options[key] = L"allow";
    return options;
}

std::map<std::wstring, std::wstring> ImportLightApiOptions(const std::wstring& path) {
    auto options = LightApiDefaultOptions(); // 与CLI相同：缺失业务键保留默认值。
    for (auto& [key, value] : options) {
        std::vector<wchar_t> buffer(16384); // 原INI单值上限。
        const auto count = ::GetPrivateProfileStringW(L"monitor", key.c_str(), L"__absent__", buffer.data(),
            static_cast<DWORD>(buffer.size()), path.c_str());
        if (count >= buffer.size() - 1) throw std::invalid_argument("INI option too long");
        const std::wstring text(buffer.data()); // 只接受完整读取的值。
        if (text == L"__absent__") continue;
        CheckOption(key, text);
        value = text;
    }
    if (!Core::FileExists(path)) throw std::invalid_argument("monitor INI file unavailable");
    ValidateLightApiOptions(options);
    return options;
}

std::wstring ExportLightApiOptions(const std::wstring& path, const std::map<std::wstring, std::wstring>& options) {
    try {
        ValidateLightApiOptions(options);
        std::wstring text = L"[monitor]\r\n"; // 原Agent业务配置段，不包含控制器身份。
        for (const auto& [key, value] : options) {
            CheckOption(key, value);
            text += key + L"=" + value + L"\r\n";
        }
        // Windows profile API要求UTF-16 BOM；与主程序生成的monitor INI一致。
        std::string bytes("\xff\xfe", 2);
        bytes.append(reinterpret_cast<const char*>(text.data()), text.size() * sizeof(wchar_t));
        return WriteConfig(path, bytes);
    } catch (const std::exception& error) {
        return ks::r3::process::Utf8ToWide(error.what());
    }
}

std::wstring ChooseLightApiConfig(HWND owner, bool save, bool filters) {
    std::vector<wchar_t> path(32768); // 原生选择器的长路径缓冲区。
    OPENFILENAMEW dialog{sizeof(dialog)}; // 选择行为不进行任何采集或导入。
    dialog.hwndOwner = ::GetAncestor(owner, GA_ROOT);
    dialog.lpstrFile = path.data();
    dialog.nMaxFile = static_cast<DWORD>(path.size());
    dialog.lpstrFilter = filters ? L"API筛选配置 (*.cfg;*.json)\0*.cfg;*.json\0" : L"Monitor配置 (*.ini)\0*.ini\0";
    dialog.lpstrDefExt = filters ? L"cfg" : L"ini";
    dialog.Flags = OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | (save ? OFN_OVERWRITEPROMPT : OFN_FILEMUSTEXIST);
    return (save ? ::GetSaveFileNameW(&dialog) : ::GetOpenFileNameW(&dialog)) ? path.data() : std::wstring{};
}

} // namespace Ksword::Features::Monitor
