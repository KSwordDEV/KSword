#include "ProjectStorage.h"

#include <bcrypt.h>
#include <objbase.h>

#include <algorithm>
#include <charconv>
#include <cstring>
#include <limits>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "advapi32.lib")

namespace Ksword::BehaviorAnalysis::ProjectStorage {

// 原Handoff的MachineGuid读取移至共享Project入口，仍只描述Windows安装观测。
std::pair<std::string, DWORD> ReadObservedMachineId()
{
    constexpr auto key = L"SOFTWARE\\Microsoft\\Cryptography";
    constexpr DWORD flags = RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY;
    DWORD bytes = 0; // 注册表本次实际返回的字节容量。
    auto error = RegGetValueW(HKEY_LOCAL_MACHINE, key, L"MachineGuid", flags, nullptr, nullptr, &bytes);
    if (error != ERROR_SUCCESS) return {{}, static_cast<DWORD>(error)};
    if (!bytes || bytes % sizeof(wchar_t)) return {{}, ERROR_INVALID_DATA};
    std::vector<wchar_t> text(bytes / sizeof(wchar_t)); // 不预设采集容量上限。
    error = RegGetValueW(HKEY_LOCAL_MACHINE, key, L"MachineGuid", flags, nullptr, text.data(), &bytes);
    if (error != ERROR_SUCCESS) return {{}, static_cast<DWORD>(error)};
    if (bytes % sizeof(wchar_t) || bytes / sizeof(wchar_t) > text.size()) return {{}, ERROR_INVALID_DATA};
    const auto end = std::find(text.begin(), text.begin() + bytes / sizeof(wchar_t), L'\0');
    if (end == text.begin() + bytes / sizeof(wchar_t)) return {{}, ERROR_INVALID_DATA};
    std::wstring_view guid(text.data(), static_cast<std::size_t>(end - text.begin()));
    if (guid.size() == 38 && guid.front() == L'{' && guid.back() == L'}') guid = guid.substr(1, 36);
    if (guid.size() != 36) return {{}, ERROR_INVALID_DATA};
    std::string id = "windows-installation-machineguid:"; // 保持原Handoff的规范标识。
    for (std::size_t index = 0; index != guid.size(); ++index) {
        auto value = guid[index]; // 原GUID字符，十六进制统一小写。
        if (index == 8 || index == 13 || index == 18 || index == 23) {
            if (value != L'-') return {{}, ERROR_INVALID_DATA};
        } else {
            if (value >= L'A' && value <= L'F') value += L'a' - L'A';
            if (!((value >= L'0' && value <= L'9') || (value >= L'a' && value <= L'f')))
                return {{}, ERROR_INVALID_DATA};
        }
        id.push_back(static_cast<char>(value));
    }
    if (!IsUuid(std::string_view(id).substr(std::string_view("windows-installation-machineguid:").size())))
        return {{}, ERROR_INVALID_DATA}; // 系统全零GUID也只能保Unknown。
    return {std::move(id), ERROR_SUCCESS};
}

// 原网络BootIdentifier实现共享；没有会话、随机退路或读档时回填。
std::string ReadObservedBootId()
{
    using QuerySystem = LONG (NTAPI*)(ULONG, void*, ULONG, ULONG*);
    struct BootEnvironment {
        GUID bootIdentifier; // 系统本次启动UUID。
        ULONG firmwareType; // 原系统结构占位。
        ULONGLONG bootFlags; // 原系统结构占位。
    } value{};
    const auto module = GetModuleHandleW(L"ntdll.dll");
    const auto query = module ? reinterpret_cast<QuerySystem>(GetProcAddress(module, "NtQuerySystemInformation")) : nullptr;
    if (!query || query(90, &value, static_cast<ULONG>(sizeof(value)), nullptr) < 0) return {};
    wchar_t guid[39]{}; // 系统UUID文字及结尾NUL。
    if (StringFromGUID2(value.bootIdentifier, guid, 39) != 39) return {};
    std::string id; // 规范小写、无括号的原UUID位值。
    for (std::size_t index = 1; index <= 36; ++index) {
        const auto ch = guid[index];
        id.push_back(static_cast<char>(ch >= L'A' && ch <= L'F' ? ch + L'a' - L'A' : ch));
    }
    return IsUuid(id) && id != "00000000-0000-0000-0000-000000000000" ? id : std::string{};
}

// 明确环境观测的来源及未知认证；两字段分别为null，不把部分成功升级成完整scope。
JsonValue SamplingEnvironmentDocument(const SamplingEnvironment& environment)
{
    return Object({{"kind", Text("local-sampling-environment-v1")},
        {"machineId", environment.machineId.empty() ? JsonValue::makeNull() : Text(environment.machineId)},
        {"bootId", environment.bootId.empty() ? JsonValue::makeNull() : Text(environment.bootId)},
        {"machineSource", Text("windows-machine-guid")}, {"bootSource", Text("windows-boot-identifier")},
        {"producerAuthenticated", JsonValue::makeNull()}});
}

// 只读持久值，拒绝自称authenticated、非规范UUID及额外身份字段。
bool ReadSamplingEnvironment(const JsonValue& value, SamplingEnvironment& out)
{
    SamplingEnvironment observed; // 全部成功前不替换输出。
    constexpr std::string_view prefix = "windows-installation-machineguid:";
    if (!Fields(value, {"kind", "machineId", "bootId", "machineSource", "bootSource", "producerAuthenticated"}) ||
        !IsString(value, "kind", "local-sampling-environment-v1") ||
        !IsString(value, "machineSource", "windows-machine-guid") ||
        !IsString(value, "bootSource", "windows-boot-identifier") || !IsNull(value, "producerAuthenticated")) return false;
    if (!IsNull(value, "machineId") && (!GetString(value, "machineId", observed.machineId) ||
        !observed.machineId.starts_with(prefix) || !IsUuid(std::string_view(observed.machineId).substr(prefix.size())) ||
        observed.machineId.substr(prefix.size()) == "00000000-0000-0000-0000-000000000000")) return false;
    if (!IsNull(value, "bootId") && (!GetUuid(value, "bootId", observed.bootId) ||
        observed.bootId == "00000000-0000-0000-0000-000000000000")) return false;
    out = std::move(observed);
    return true;
}

namespace {
// 从同条原文提取完整owner与强进程；生命周期记录允许没有用户态processInstanceId。
JsonValue SamplingBinding(const JsonValue& document)
{
    std::string project, sample, session, epoch, backend, instance; // 归档原身份，不查询现场。
    const auto* target = document.find("target");
    const auto* event = document.find("event");
    std::uint64_t pid = 0, creation = 0; // 原进程PID/创建时间组合，PID单独不能绑定scope。
    bool historical = false;
    if (!IsString(document, "source", "native-debug-owner") || !document.find("historical") ||
        !document.find("historical")->tryGetBool(historical) || !historical ||
        !GetUuid(document, "projectId", project) || !GetUuid(document, "sampleId", sample) ||
        !GetUuid(document, "sessionId", session) || !GetUuid(document, "epoch", epoch) || !target ||
        !target->find("pid") || target->find("pid")->type() != JsonType::UInt ||
        !target->find("pid")->tryGetU64(pid) || !pid || pid > MAXDWORD ||
        !GetNumber(*target, "creationFileTime", creation) || !creation) return JsonValue::makeNull();
    if (event && !event->isNull()) {
        if (!GetUuid(*event, "backendInstanceId", backend)) return JsonValue::makeNull();
    } else if (!GetUuid(document, "backendInstanceId", backend)) return JsonValue::makeNull();
    if (const auto* id = target->find("processInstanceId"); id && !id->isNull() &&
        !GetUuid(*target, "processInstanceId", instance)) return JsonValue::makeNull();
    return Object({{"owner", Object({{"projectId", Text(project)}, {"sampleId", Text(sample)},
        {"sessionId", Text(session)}, {"epoch", Text(epoch)}, {"backendInstanceId", Text(backend)}})},
        {"process", Object({{"pid", JsonValue::makeUInt(pid)}, {"creationFileTime", Number(creation)},
            {"processInstanceId", instance.empty() ? JsonValue::makeNull() : Text(instance)}})}});
}
} // namespace

// 写侧仅组合本writer已冻结环境；不读取SampleRecord，跨owner追加不会借原创建环境。
JsonValue WithNativeSamplingScope(const JsonValue& document, const SamplingEnvironment* environment)
{
    if (!environment) return document;
    const auto binding = SamplingBinding(document); // 与当前原生记录同源的身份。
    if (binding.isNull()) return document;
    auto fields = *document.asObject();
    fields.emplace_back("samplingScope", Object({{"kind", Text("native-sampling-scope-v1")},
        {"environment", SamplingEnvironmentDocument(*environment)},
        {"owner", *binding.find("owner")}, {"process", *binding.find("process")}}));
    return Object(std::move(fields));
}

// 旧档缺字段保持Unknown；有字段则逐项核对完整owner和强进程，不仅看JSON自称状态。
bool ReadNativeSamplingScope(const JsonValue& document, std::optional<SamplingEnvironment>& out)
{
    out.reset();
    const auto* scope = document.find("samplingScope");
    if (!scope) return true;
    const auto* fields = document.asObject(); // 重复顶层字段不得被移除scope的兼容分流掩盖。
    if (!fields || std::count_if(fields->begin(), fields->end(),
        [](const auto& field) { return field.first == "samplingScope"; }) != 1) return false;
    SamplingEnvironment environment; // 解析成功的历史原环境。
    const auto binding = SamplingBinding(document);
    if (binding.isNull() || !Fields(*scope, {"kind", "environment", "owner", "process"}) ||
        !IsString(*scope, "kind", "native-sampling-scope-v1") ||
        !ReadSamplingEnvironment(*scope->find("environment"), environment) ||
        Evidence::WriteJson(*scope->find("owner")) != Evidence::WriteJson(*binding.find("owner")) ||
        Evidence::WriteJson(*scope->find("process")) != Evidence::WriteJson(*binding.find("process"))) return false;
    out = std::move(environment);
    return true;
}

// 只扩展顶层可选scope；内部effects/facts字段及旧修订严格语义保持原样。
bool NativeSamplingScopeFields(const JsonValue& document, std::initializer_list<std::string_view> fields)
{
    const auto* object = document.asObject();
    std::optional<SamplingEnvironment> environment;
    if (!object || object->size() != fields.size() + (document.find("samplingScope") ? 1u : 0u) ||
        !ReadNativeSamplingScope(document, environment)) return false;
    for (const auto field : fields) if (!document.find(field)) return false;
    return true;
}

namespace {

constexpr std::wstring_view kLongPathPrefix = L"\\\\?\\";

bool SafeName(std::wstring_view name) {
    if (name.empty() || name == L"." || name == L".." || name.back() == L'.' || name.back() == L' ' ||
        name.find_first_of(L"/\\:<>\"|?*") != name.npos) return false;
    if (std::any_of(name.begin(), name.end(), [](wchar_t c) { return c < 32; })) return false;
    const auto base = name.substr(0, name.find(L'.'));
    const auto same = [](std::wstring_view a, std::wstring_view b) {
        return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(),
                                    static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
    };
    if (!base.empty() && (same(base, L"CON") || same(base, L"PRN") || same(base, L"AUX") ||
                          same(base, L"NUL") || same(base, L"CONIN$") || same(base, L"CONOUT$"))) return false;
    return base.size() != 4 ||
           (!(same(base.substr(0, 3), L"COM") || same(base.substr(0, 3), L"LPT"))) ||
           std::wstring_view(L"123456789¹²³").find(base.back()) == base.npos;
}

std::wstring Join(const std::wstring& path, std::wstring_view name) {
    auto result = path;
    if (result.back() != L'\\') result += L'\\';
    result += name;
    return result;
}

ProjectResult VerifyHandle(const Handle& handle, const std::wstring& path, bool directory,
                           bool allowImageHardLinks = false) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(handle.get(), &info)) return WinFailure("fileIdentity", GetLastError());
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != directory ||
        (!directory && ((!allowImageHardLinks && info.nNumberOfLinks != 1) ||
            GetFileType(handle.get()) != FILE_TYPE_DISK))) {
        return Failure(ProjectError::UnsafePath, "fileIdentity");
    }

    // 校验实际句柄路径。父目录句柄不共享删除，后续操作不穿过可替换的祖先。
    std::wstring finalPath(path.size() + 2, L'\0');
    const auto capacity = static_cast<DWORD>(finalPath.size());
    const DWORD size = GetFinalPathNameByHandleW(handle.get(), finalPath.data(), capacity,
                                               FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (size == 0) return WinFailure("finalPath", GetLastError());
    if (size >= capacity || CompareStringOrdinal(path.data(), static_cast<int>(path.size()),
            finalPath.data(), static_cast<int>(size), TRUE) != CSTR_EQUAL) {
        return Failure(ProjectError::UnsafePath, "finalPath");
    }
    return {};
}

ProjectResult PinDirectory(const std::wstring& path, bool create, Directory& out) {
    if (create && !CreateDirectoryW(path.c_str(), nullptr)) return WinFailure("createDirectory", GetLastError());
    Handle handle(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                              nullptr));
    if (!handle) return WinFailure("openDirectory", GetLastError());
    if (auto result = VerifyHandle(handle, path, true); !result) return result;
    out.path = path;
    out.pins.emplace_back(std::move(handle));
    return {};
}

ProjectResult CheckWriteVolume(const Directory& drive) {
    wchar_t filesystem[32]{};
    if (!GetVolumeInformationByHandleW(drive.pins.back().get(), nullptr, 0, nullptr, nullptr,
                                       nullptr, filesystem, ARRAYSIZE(filesystem))) {
        return WinFailure("volumeInfo", GetLastError());
    }
    return std::wstring_view(filesystem) == L"NTFS" ? ProjectResult{}
        : Failure(ProjectError::Unsupported, "writeRequiresNtfs");
}

bool IsUtf8(std::string_view value) {
    return value.empty() || MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                                                static_cast<int>(value.size()), nullptr, 0) != 0;
}

struct DocumentLexicalState {
    bool inString = false, escaped = false, digits = false, leadingZero = false;
    bool Accept(std::string_view bytes) {
        // 保留原项目文档的无CR/严格数字要求；状态跨真实读取块，不复制整个原文。
        for (char c : bytes) {
            if (c == '\r') return false;
            if (inString) {
                if (escaped) escaped = false;
                else if (c == '\\') escaped = true;
                else if (c == '"') inString = false;
                continue;
            }
            if (c >= '0' && c <= '9') {
                if (digits && leadingZero) return false;
                if (!digits) leadingZero = c == '0';
                digits = true;
            } else {
                digits = false;
                if (c == '"') inString = true;
            }
        }
        return true;
    }
};

constexpr char kHex[] = "0123456789abcdef";

ProjectResult Sha256(std::string_view bytes, std::string& out) {
    struct HashState {
        BCRYPT_ALG_HANDLE algorithm = nullptr;
        BCRYPT_HASH_HANDLE state = nullptr;
        ~HashState() {
            if (state) BCryptDestroyHash(state);
            if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
        }
    } hash;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&hash.algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (status < 0) return Failure(ProjectError::IoError, "sha256Provider", static_cast<DWORD>(status));
    status = BCryptCreateHash(hash.algorithm, &hash.state, nullptr, 0, nullptr, 0, 0);
    if (status < 0) return Failure(ProjectError::IoError, "sha256Create", static_cast<DWORD>(status));
    while (!bytes.empty()) {
        const auto count = static_cast<ULONG>((std::min)(bytes.size(), std::size_t(64 * 1024)));
        status = BCryptHashData(hash.state, reinterpret_cast<PUCHAR>(const_cast<char*>(bytes.data())), count, 0);
        if (status < 0) return Failure(ProjectError::IoError, "sha256", static_cast<DWORD>(status));
        bytes.remove_prefix(count);
    }
    unsigned char digest[32]{};
    status = BCryptFinishHash(hash.state, digest, sizeof(digest), 0);
    if (status < 0) return Failure(ProjectError::IoError, "sha256", static_cast<DWORD>(status));
    out.clear();
    out.reserve(sizeof(digest) * 2);
    for (auto byte : digest) {
        out.push_back(kHex[byte >> 4]);
        out.push_back(kHex[byte & 15]);
    }
    return {};
}

void CanonicalString(std::string_view text, std::string& out) {
    out += '"';
    for (char c : text) {
        if (c == '"' || c == '\\') out += '\\';
        if (const auto byte = static_cast<unsigned char>(c); byte < 32) {
            out += "\\u00";
            out += kHex[byte >> 4];
            out += kHex[byte & 15];
        } else {
            out += c;
        }
    }
    out += '"';
}

ProjectResult ReadDocument(const Handle& file, JsonValue& out) {
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file.get(), &size)) return WinFailure("documentSize", GetLastError());
    if (size.QuadPart <= 0) return Failure(ProjectError::Corrupt, "documentEmpty");
    LARGE_INTEGER begin{};
    if (!SetFilePointerEx(file.get(), begin, nullptr, FILE_BEGIN)) return WinFailure("documentSeek", GetLastError());
    Evidence::JsonStreamParser parser;
    DocumentLexicalState lexical;
    std::array<char, 64 * 1024> buffer{};
    auto remaining = static_cast<std::uint64_t>(size.QuadPart);
    while (remaining) {
        const auto count = static_cast<DWORD>((std::min)(remaining, static_cast<std::uint64_t>(buffer.size())));
        DWORD got = 0;
        if (!ReadFile(file.get(), buffer.data(), count, &got, nullptr)) return WinFailure("documentRead", GetLastError());
        if (got != count) return Failure(ProjectError::Corrupt, "shortDocumentRead");
        const std::string_view bytes(buffer.data(), got);
        if (!lexical.Accept(bytes)) return Failure(ProjectError::Corrupt, "documentEncoding");
        if (!parser.Feed(bytes)) {
            const auto parsed = parser.Finish();
            return Failure(ProjectError::Corrupt, Evidence::JsonParseStatusName(parsed.status));
        }
        remaining -= got;
    }
    DWORD extra = 0;
    if (!ReadFile(file.get(), buffer.data(), 1, &extra, nullptr)) return WinFailure("documentRead", GetLastError());
    if (extra) return Failure(ProjectError::Corrupt, "documentChanged");
    auto parsed = parser.Finish();
    if (!parsed.ok()) return Failure(ProjectError::Corrupt, Evidence::JsonParseStatusName(parsed.status));
    out = std::move(parsed.value);
    return {};
}

} // namespace

ProjectResult RenamePinnedFile(const Handle& source, const std::wstring& target, bool replace) {
    const auto nameBytes = target.size() * sizeof(wchar_t);
    const auto size = offsetof(FILE_RENAME_INFO, FileName) + nameBytes + sizeof(wchar_t);
    std::vector<std::uint64_t> buffer((size + sizeof(std::uint64_t) - 1) / sizeof(std::uint64_t));
    auto* info = reinterpret_cast<FILE_RENAME_INFO*>(buffer.data());
    info->ReplaceIfExists = replace ? TRUE : FALSE;
    info->RootDirectory = nullptr;
    info->FileNameLength = static_cast<DWORD>(nameBytes);
    std::memcpy(info->FileName, target.data(), nameBytes);
    for (unsigned attempt = 0; ; ++attempt) {
        if (SetFileInformationByHandle(source.get(), FileRenameInfo, info, static_cast<DWORD>(size))) return {};
        const DWORD error = GetLastError();
        if (error != ERROR_SHARING_VIOLATION || attempt == 2) return WinFailure("documentRename", error);
        Sleep(10);
    }
}

ProjectResult HashArchiveBytes(std::string_view bytes, std::string& hash) {
    hash.clear();
    if (bytes.empty()) return Failure(ProjectError::LimitExceeded, "archivePrefixSize");
    return Sha256(bytes, hash);
}

// 调用方保留同步读句柄的所有权，并在散列期间禁止修改该文件。
ProjectResult HashArchivePrefix(HANDLE file, std::uint64_t byteCount, std::string& hash) {
    hash.clear();
    if (!byteCount) {
        return Failure(ProjectError::LimitExceeded, "archivePrefixSize");
    }
    LARGE_INTEGER begin{}; // 从固定前缀的起点读取。
    if (!SetFilePointerEx(file, begin, nullptr, FILE_BEGIN)) {
        return WinFailure("archivePrefixSeek", GetLastError());
    }
    // 前缀是原始归档/导出字节，不受JSON文档尺寸约束；只按64位剩余长度
    // 分块读取，避免整段分配及将大于DWORD的完整长度窄化。
    struct HashState {
        BCRYPT_ALG_HANDLE algorithm = nullptr;
        BCRYPT_HASH_HANDLE state = nullptr;
        ~HashState() {
            if (state) BCryptDestroyHash(state);
            if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
        }
    } digestState;
    auto status = BCryptOpenAlgorithmProvider(&digestState.algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (status < 0) return Failure(ProjectError::IoError, "sha256Provider", static_cast<DWORD>(status));
    status = BCryptCreateHash(digestState.algorithm, &digestState.state, nullptr, 0, nullptr, 0, 0);
    if (status < 0) return Failure(ProjectError::IoError, "sha256Create", static_cast<DWORD>(status));
    std::array<unsigned char, 64 * 1024> buffer{};
    std::uint64_t remaining = byteCount;
    while (remaining) {
        const auto count = static_cast<DWORD>((std::min)(remaining, static_cast<std::uint64_t>(buffer.size())));
        DWORD got = 0;
        if (!ReadFile(file, buffer.data(), count, &got, nullptr)) {
            return WinFailure("archivePrefixRead", GetLastError());
        }
        if (got != count) return Failure(ProjectError::Corrupt, "shortArchivePrefix");
        status = BCryptHashData(digestState.state, buffer.data(), got, 0);
        if (status < 0) return Failure(ProjectError::IoError, "sha256Update", static_cast<DWORD>(status));
        remaining -= got;
    }
    std::array<unsigned char, 32> digest{};
    status = BCryptFinishHash(digestState.state, digest.data(), static_cast<ULONG>(digest.size()), 0);
    if (status < 0) return Failure(ProjectError::IoError, "sha256Finish", static_cast<DWORD>(status));
    std::string encoded;
    encoded.reserve(digest.size() * 2);
    for (const auto byte : digest) {
        encoded.push_back(kHex[byte >> 4]);
        encoded.push_back(kHex[byte & 15]);
    }
    hash = std::move(encoded);
    return {};
}

std::array<std::uint8_t, 16> UuidBytes(std::string_view checkedUuid) {
    const auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    std::array<std::uint8_t, 16> bytes{};
    std::size_t offset = 0;
    // 输入已由项目文档校验。按文本顺序取字节，保持与段头的 UUID 一致。
    for (auto& byte : bytes) {
        if (checkedUuid[offset] == '-') ++offset;
        byte = static_cast<std::uint8_t>((digit(checkedUuid[offset]) << 4) | digit(checkedUuid[offset + 1]));
        offset += 2;
    }
    return bytes;
}

Handle::Handle(Handle&& other) noexcept : value_(other.value_) { other.value_ = INVALID_HANDLE_VALUE; }

Handle& Handle::operator=(Handle&& other) noexcept {
    if (&other != this) {
        reset();
        value_ = other.value_;
        other.value_ = INVALID_HANDLE_VALUE;
    }
    return *this;
}

void Handle::reset() noexcept {
    if (*this) {
        CloseHandle(value_);
        value_ = INVALID_HANDLE_VALUE;
    }
}

ProjectResult Failure(ProjectError error, const char* detail, DWORD native) { return {error, native, detail}; }

ProjectResult WinFailure(const char* detail, DWORD native) {
    auto error = ProjectError::IoError;
    if (native == ERROR_FILE_NOT_FOUND || native == ERROR_PATH_NOT_FOUND) error = ProjectError::NotFound;
    if (native == ERROR_FILE_EXISTS || native == ERROR_ALREADY_EXISTS) error = ProjectError::AlreadyExists;
    return Failure(error, detail, native);
}

ProjectResult OpenRoot(std::wstring path, bool create, bool write, Directory& out) {
    if (path.empty() || path.find(L'\0') != path.npos) return Failure(ProjectError::InvalidArgument, "projectPath");
    std::replace(path.begin(), path.end(), L'/', L'\\');
    if (path.starts_with(L"\\\\")) return Failure(ProjectError::Unsupported, "localDriveOnly");

    std::wstring absolute(32768, L'\0');
    const auto capacity = static_cast<DWORD>(absolute.size());
    const DWORD size = GetFullPathNameW(path.c_str(), capacity, absolute.data(), nullptr);
    if (!size) return WinFailure("absolutePath", GetLastError());
    if (size >= capacity - 100) return Failure(ProjectError::LimitExceeded, "projectPath");
    absolute.resize(size);
    if (size < 4 || absolute[1] != L':' || absolute[2] != L'\\') {
        return Failure(ProjectError::InvalidArgument, "projectPath");
    }
    const auto drive = absolute.substr(0, 3);
    const auto driveType = GetDriveTypeW(drive.c_str());
    if (driveType != DRIVE_FIXED && driveType != DRIVE_REMOVABLE) {
        return Failure(ProjectError::Unsupported, "localDriveOnly");
    }
    if (absolute.back() == L'\\') absolute.pop_back();

    Directory pinned;
    if (auto result = PinDirectory(std::wstring(kLongPathPrefix) + drive, false, pinned); !result) return result;
    if (write) {
        if (auto result = CheckWriteVolume(pinned); !result) return result;
    }
    for (std::size_t start = 3; start < absolute.size();) {
        const auto end = absolute.find(L'\\', start);
        const auto part = std::wstring_view(absolute).substr(start, end - start);
        if (!SafeName(part)) return Failure(ProjectError::UnsafePath, "pathComponent");
        if (auto result = PinDirectory(Join(pinned.path, part), create && end == absolute.npos, pinned);
            !result) return result;
        if (end == absolute.npos) break;
        start = end + 1;
    }
    if (pinned.pins.size() == 1) return Failure(ProjectError::InvalidArgument, "projectPath");
    out = std::move(pinned);
    return {};
}

ProjectResult OpenDirectory(const Directory& root, Parts parts, Directory& out, bool createLast) {
    Directory pinned;
    pinned.path = root.path;
    for (auto it = parts.begin(); it != parts.end(); ++it) {
        if (!SafeName(*it)) return Failure(ProjectError::UnsafePath, "pathComponent");
        if (auto result = PinDirectory(Join(pinned.path, *it), createLast && it + 1 == parts.end(), pinned);
            !result) return result;
    }
    out = std::move(pinned);
    return {};
}

ProjectResult OpenFile(const Directory& dir, std::wstring_view name, DWORD access, DWORD share,
                       DWORD disposition, Handle& out) {
    if (!SafeName(name)) return Failure(ProjectError::UnsafePath, "fileName");
    const auto path = Join(dir.path, name);
    Handle file(CreateFileW(path.c_str(), access, share, nullptr, disposition, FILE_FLAG_OPEN_REPARSE_POINT,
                            nullptr));
    if (!file) return WinFailure("openFile", GetLastError());
    if (auto result = VerifyHandle(file, path, false); !result) return result;
    out = std::move(file);
    return {};
}

// 启动映像只读固定允许WinSxS等合法硬链接；共享模式仍阻止从任一链接改写或删除同一文件。
// 目录链、磁盘类型、非重解析及实际路径校验沿原入口，项目文档的单链接限制保持原样。
ProjectResult OpenReadOnlyImage(const Directory& dir, std::wstring_view name, Handle& out) {
    if (!SafeName(name))
    {
        return Failure(ProjectError::UnsafePath, "imageFileName", ERROR_BAD_PATHNAME);
    }
    const auto path = Join(dir.path, name); // 只组合已经固定的目录与单个安全文件名。
    Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr)); // 句柄覆盖解析、创建及实例核验。
    if (!file)
    {
        return WinFailure("openImageFile", GetLastError());
    }
    if (auto result = VerifyHandle(file, path, false, true); !result)
    {
        // 映像启动调用方按Win32码判断创建是否成功，不能把路径拒绝的0原码误报为成功。
        if (!result.nativeError)
        {
            result.nativeError = ERROR_BAD_PATHNAME;
        }
        return result;
    }
    out = std::move(file); // 全部校验成功后才向原启动责任对象移交句柄。
    return {};
}

ProjectResult Read(const Directory& root, Parts dirs, std::wstring_view name,
                   std::string_view expectedHash, JsonValue& out, std::string* checkedHash) {
    Directory directory;
    if (auto result = OpenDirectory(root, dirs, directory); !result) return result;
    Handle file;
    for (unsigned attempt = 0; ; ++attempt) {
        auto result = OpenFile(directory, name, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                               OPEN_EXISTING, file);
        if (result) break;
        if (result.nativeError != ERROR_SHARING_VIOLATION || attempt == 2) return result;
        Sleep(10);
    }
    JsonValue document;
    if (auto result = ReadDocument(file, document); !result) return result;
    if (checkedHash || !expectedHash.empty()) {
        std::string actual;
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(file.get(), &size)) return WinFailure("documentSize", GetLastError());
        if (auto result = HashArchivePrefix(file.get(), static_cast<std::uint64_t>(size.QuadPart), actual); !result) return result;
        if (!expectedHash.empty() && actual != expectedHash) return Failure(ProjectError::Corrupt, "documentHash");
        if (checkedHash) *checkedHash = std::move(actual);
    }
    out = std::move(document);
    return {};
}

ProjectResult ReadPinnedCheckpoint(const Directory& directory, std::wstring_view name,
                                   const Handle& file, JsonValue& out) {
    if (!SafeName(name)) return Failure(ProjectError::UnsafePath, "fileName");
    if (auto result = VerifyHandle(file, Join(directory.path, name), false); !result) return result;
    return ReadDocument(file, out);
}

ProjectResult Publish(const Directory& root, Parts dirs, std::wstring_view name,
                      const JsonValue& doc, bool replace, std::string* hash, bool createMissingLeafDirectory) {
    Directory target;
    auto opened = OpenDirectory(root, dirs, target);
    if (createMissingLeafDirectory && opened.error == ProjectError::NotFound)
        opened = OpenDirectory(root, dirs, target, true);
    if (!opened) return opened;
    if (!SafeName(name)) return Failure(ProjectError::UnsafePath, "fileName");
    if (replace) {
        Handle old;
        const auto result = OpenFile(target, name, FILE_READ_ATTRIBUTES,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, OPEN_EXISTING, old);
        if (!result && result.error != ProjectError::NotFound) return result;
    }

    Directory staging;
    if (auto result = OpenDirectory(root, {L".staging"}, staging); !result) return result;
    std::string id;
    if (auto result = NewId(id); !result) return result;
    Handle staged;
    if (auto result = OpenFile(staging, WideAscii(id) + L".partial", GENERIC_READ | GENERIC_WRITE | DELETE,
                               FILE_SHARE_READ, CREATE_NEW, staged); !result) return result;
    ProjectResult io;
    std::uint64_t byteCount = 0;
    const auto write = [&](std::string_view bytes) {
        while (!bytes.empty()) {
            const auto count = static_cast<DWORD>((std::min)(bytes.size(), std::size_t(64 * 1024)));
            DWORD written = 0;
            if (!WriteFile(staged.get(), bytes.data(), count, &written, nullptr)) { io = WinFailure("documentWrite", GetLastError()); return false; }
            if (written != count) { io = Failure(ProjectError::IoError, "shortDocumentWrite"); return false; }
            if (written > UINT64_MAX - byteCount) { io = Failure(ProjectError::LimitExceeded, "documentOffsetOverflow"); return false; }
            byteCount += written;
            bytes.remove_prefix(written);
        }
        return true;
    };
    if (!Evidence::WriteJsonToSink(doc, write) || !write("\n"))
        return io ? Failure(ProjectError::InvalidArgument, "documentEncode") : io;
    if (!FlushFileBuffers(staged.get())) return WinFailure("documentFlush", GetLastError());
    LARGE_INTEGER start{};
    if (!SetFilePointerEx(staged.get(), start, nullptr, FILE_BEGIN)) return WinFailure("documentSeek", GetLastError());
    std::array<char, 64 * 1024> buffer{};
    const auto verify = [&](std::string_view expected) {
        while (!expected.empty()) {
            const auto count = static_cast<DWORD>((std::min)(expected.size(), buffer.size()));
            DWORD got = 0;
            if (!ReadFile(staged.get(), buffer.data(), count, &got, nullptr)) { io = WinFailure("documentRead", GetLastError()); return false; }
            if (got != count || expected.substr(0, count) != std::string_view(buffer.data(), got)) {
                io = Failure(ProjectError::Corrupt, "documentVerify"); return false;
            }
            expected.remove_prefix(count);
        }
        return true;
    };
    if (!Evidence::WriteJsonToSink(doc, verify) || !verify("\n"))
        return io ? Failure(ProjectError::Corrupt, "documentVerify") : io;
    DWORD extra = 0;
    if (!ReadFile(staged.get(), buffer.data(), 1, &extra, nullptr)) return WinFailure("documentRead", GetLastError());
    if (extra) return Failure(ProjectError::Corrupt, "documentVerifyTail");
    std::string expected;
    if (hash) {
        if (auto result = HashArchivePrefix(staged.get(), byteCount, expected); !result) return result;
    }

    // 用已验过的 staging 句柄发布，同 ID 文件采用不覆盖的重命名。
    if (auto result = RenamePinnedFile(staged, Join(target.path, name), replace); !result) return result;
    if (hash) *hash = std::move(expected);
    return {};
}

bool IsHash(std::string_view value) {
    return value.size() == 64 && value.find_first_not_of("0123456789abcdef") == value.npos;
}

bool IsUuid(std::string_view value) {
    if (value.size() != 36 || value == "00000000-0000-0000-0000-000000000000") return false;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (value[i] != '-') return false;
        } else if (std::string_view(kHex).find(value[i]) == std::string_view::npos) {
            return false;
        }
    }
    return true;
}

bool IsText(std::string_view value, std::size_t maxBytes, bool multiline) {
    if (value.size() > maxBytes || (!multiline && value.empty()) || !IsUtf8(value)) return false;
    for (unsigned char byte : value) {
        if (byte < 32 && !(multiline && (byte == '\n' || byte == '\t'))) return false;
    }
    return true;
}

std::wstring WideAscii(std::string_view text) { return {text.begin(), text.end()}; }

ProjectResult NewId(std::string& out) {
    GUID id{};
    const HRESULT result = CoCreateGuid(&id);
    if (FAILED(result)) return Failure(ProjectError::IoError, "createUuid", static_cast<DWORD>(result));
    wchar_t string[39]{};
    if (StringFromGUID2(id, string, ARRAYSIZE(string)) != ARRAYSIZE(string)) {
        return Failure(ProjectError::IoError, "formatUuid");
    }
    out.clear();
    out.reserve(36);
    for (std::size_t i = 1; i <= 36; ++i) {
        const wchar_t c = string[i];
        out.push_back(static_cast<char>(c >= L'A' && c <= L'F' ? c + (L'a' - L'A') : c));
    }
    return {};
}

std::uint64_t UtcNow() {
    FILETIME time{};
    GetSystemTimePreciseAsFileTime(&time);
    return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
}

std::wstring NumberFile(std::uint64_t number) { return std::to_wstring(number) + L".json"; }

JsonValue Object(JsonObject values) { return JsonValue::makeObject(std::move(values)); }
JsonValue Text(std::string_view value) { return JsonValue::makeString(std::string(value)); }
JsonValue Number(std::uint64_t value) { return JsonValue::makeString(std::to_string(value)); }

bool Fields(const JsonValue& value, std::initializer_list<std::string_view> keys) {
    const auto* object = value.asObject();
    if (!object || object->size() != keys.size()) return false;
    for (auto key : keys) if (!value.find(key)) return false;
    return true;
}

bool GetString(const JsonValue& object, std::string_view key, std::string& out) {
    const auto* field = object.find(key);
    return field && field->tryGetString(out);
}

bool GetUuid(const JsonValue& object, std::string_view key, std::string& out) {
    return GetString(object, key, out) && IsUuid(out);
}

bool GetHash(const JsonValue& object, std::string_view key, std::string& out) {
    return GetString(object, key, out) && IsHash(out);
}

bool GetNumber(const JsonValue& object, std::string_view key, std::uint64_t& out) {
    std::string value;
    if (!GetString(object, key, value) || value.empty() || (value[0] == '0' && value.size() != 1) ||
        value.find_first_not_of("0123456789") != value.npos) return false;
    const auto end = value.data() + value.size();
    const auto parsed = std::from_chars(value.data(), end, out);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

bool IsString(const JsonValue& object, std::string_view key, std::string_view expected) {
    std::string actual;
    return GetString(object, key, actual) && actual == expected;
}

bool IsNull(const JsonValue& object, std::string_view key) {
    const auto* field = object.find(key);
    return field && field->isNull();
}

namespace {

// 定义文本先按 UTF-8 校验，再检查单行展示不应包含的控制和分隔字符。
bool IsDefinitionText(std::string_view text, std::size_t limit) {
    if (!IsText(text, limit) || text.front() == ' ' || text.back() == ' ') return false;
    for (std::size_t index = 0; index < text.size(); ++index) {
        const auto byte = static_cast<unsigned char>(text[index]);
        if (byte == 0x7f) return false;
        if (byte == 0xc2 && index + 1 < text.size()) {
            const auto next = static_cast<unsigned char>(text[index + 1]);
            if (next >= 0x80 && next <= 0x9f) return false;
        }
    }
    return text.find("\xe2\x80\xa8") == text.npos && text.find("\xe2\x80\xa9") == text.npos;
}

// 校验离线位置和模块标识，适用于草稿和存盘值。
bool IsDefinitionBody(const BreakpointDefinition& row) {
    const auto& module = row.module;
    if (row.condition && (row.condition->source.empty() || !IsText(row.condition->source, 8192)))
    {
        return false; // 不在存储层绑定原生字段；正式激活前仍须完成类型化条件准备。
    }
    if (!IsDefinitionText(module.name, 255) || module.name.back() == '.' ||
        module.name.find_first_of("/\\:*?\"<>|") != module.name.npos ||
        (module.imageSha256 && !IsHash(*module.imageSha256))) return false;
    if (std::holds_alternative<BreakpointRva>(row.location)) return true;
    const auto* symbol = std::get_if<BreakpointSymbol>(&row.location);
    return symbol && IsDefinitionText(symbol->symbol, 512) &&
        (!symbol->pdb || (IsUuid(symbol->pdb->guid) && symbol->pdb->age != 0));
}

// 稳定比较模块标签的 ASCII 大小写，避免依赖宿主界面语言或 Unicode 映射。
char FoldModuleAscii(char value) {
    return value >= 'A' && value <= 'Z' ? static_cast<char>(value + ('a' - 'A')) : value;
}

bool SameLocation(const BreakpointDefinition& left, const BreakpointDefinition& right) {
    const auto& a = left.module.name;
    const auto& b = right.module.name;
    return left.location == right.location && left.module.imageSha256 == right.module.imageSha256 &&
        std::equal(a.begin(), a.end(), b.begin(), b.end(), [](char x, char y) {
            return FoldModuleAscii(x) == FoldModuleAscii(y);
        });
}

// 定义集合很小，逐项比较以避免再建一份规范定位键编码。
bool HasLocation(const std::vector<BreakpointDefinition>& rows, const BreakpointDefinition& row) {
    return std::any_of(rows.begin(), rows.end(), [&](const BreakpointDefinition& existing) {
        return SameLocation(existing, row);
    });
}

// 写入定义集合。所有对象键以字节顺序构造，字段校验排除了需特殊规范转义的 C0。
JsonValue DefinitionLocationJson(const BreakpointDefinition& row) {
    if (const auto* rva = std::get_if<BreakpointRva>(&row.location)) {
        return Object({{"kind", Text("module-rva")}, {"rva", Number(rva->rva)}});
    }
    const auto& symbol = std::get<BreakpointSymbol>(row.location);
    auto pdb = symbol.pdb ? Object({{"age", Number(symbol.pdb->age)}, {"guid", Text(symbol.pdb->guid)}})
                          : JsonValue::makeNull();
    return Object({{"kind", Text("module-symbol")}, {"pdb", std::move(pdb)}, {"symbol", Text(symbol.symbol)}});
}

JsonValue DefinitionsJson(const std::vector<BreakpointDefinition>& rows) {
    JsonArray result;
    result.reserve(rows.size());
    for (const auto& row : rows) {
        auto module = Object({{"imageSha256", row.module.imageSha256 ? Text(*row.module.imageSha256) : JsonValue::makeNull()},
                              {"name", Text(row.module.name)}});
        JsonObject fields{{"breakpointDefinitionId", Text(row.breakpointDefinitionId)},
            {"definitionRevision", Number(row.definitionRevision)}, {"enabled", JsonValue::makeBool(row.enabled)},
            {"location", DefinitionLocationJson(row)}, {"module", std::move(module)}}; // 旧无条件形状保持原键顺序。
        if (row.condition)
        {
            fields.insert(fields.begin() + 1, {"condition", Object({{"expressionProfile", Text("predicate-expr-v3")},
                {"source", Text(row.condition->source)}})}); // 原文及版本按键序进入修订散列。
        }
        result.push_back(Object(std::move(fields)));
    }
    return JsonValue::makeArray(std::move(result));
}

// 用现有十进制解析器读取后检查目标字段宽度。
bool ReadU32(const JsonValue& doc, std::string_view key, std::uint32_t& out) {
    std::uint64_t value = 0;
    if (!GetNumber(doc, key, value) || value > std::numeric_limits<std::uint32_t>::max()) return false;
    out = static_cast<std::uint32_t>(value);
    return true;
}

// 读取唯一的定位分支，拒绝其它分支的字段和未知种类。
bool ReadLocation(const JsonValue& doc, BreakpointDefinition& row) {
    if (IsString(doc, "kind", "module-rva")) {
        BreakpointRva rva;
        if (!Fields(doc, {"kind", "rva"}) || !ReadU32(doc, "rva", rva.rva)) return false;
        row.location = rva;
        return true;
    }
    BreakpointSymbol symbol;
    if (!IsString(doc, "kind", "module-symbol") || !Fields(doc, {"kind", "symbol", "pdb"}) ||
        !GetString(doc, "symbol", symbol.symbol)) return false;
    const auto& pdb = *doc.find("pdb");
    if (!pdb.isNull()) {
        BreakpointPdb identity;
        if (!Fields(pdb, {"guid", "age"}) || !GetUuid(pdb, "guid", identity.guid) ||
            !ReadU32(pdb, "age", identity.age) || identity.age == 0) return false;
        symbol.pdb = std::move(identity);
    }
    row.location = std::move(symbol);
    return true;
}

// 读取单条定义。草稿允许显式的新项标记，已存文件要求已分配的身份。
bool ReadDefinition(const JsonValue& doc, BreakpointDefinition& row, bool draft) {
    const auto* condition = doc.find("condition"); // 缺字段是旧无条件定义；null不等于显式清空原规则。
    const bool shape = condition
        ? Fields(doc, {"breakpointDefinitionId", "definitionRevision", "enabled", "module", "location", "condition"})
        : Fields(doc, {"breakpointDefinitionId", "definitionRevision", "enabled", "module", "location"});
    if (!shape ||
        !GetString(doc, "breakpointDefinitionId", row.breakpointDefinitionId) ||
        !GetNumber(doc, "definitionRevision", row.definitionRevision) ||
        !doc.find("enabled")->tryGetBool(row.enabled)) return false;
    const bool newDraft = draft && row.breakpointDefinitionId.empty() && row.definitionRevision == 0; // 新项由写入器分配身份。
    if (!newDraft && (!IsUuid(row.breakpointDefinitionId) || row.definitionRevision == 0)) {
        return false;
    }
    row.condition.reset(); // 复用输出对象时不能把旧条件带入没有该字段的定义。
    if (condition)
    {
        BreakpointCondition predicate; // 只读明确v3来源，未知profile拒绝而不重标版本。
        if (!Fields(*condition, {"expressionProfile", "source"}) ||
            !IsString(*condition, "expressionProfile", "predicate-expr-v3") ||
            !GetString(*condition, "source", predicate.source))
        {
            return false;
        }
        row.condition = std::move(predicate);
    }
    const auto& module = *doc.find("module"); // 模块字段在两种配置形状中一致。
    if (!Fields(module, {"name", "imageSha256"}) || !GetString(module, "name", row.module.name)) return false;
    if (!IsNull(module, "imageSha256")) {
        std::string hash; // 输入提供的可选映像散列。
        if (!GetHash(module, "imageSha256", hash)) return false;
        row.module.imageSha256 = std::move(hash);
    }
    return ReadLocation(*doc.find("location"), row) && IsDefinitionBody(row);
}

// 分配草稿行身份或比较其基准，已删除和来自别的修订的 ID 不可重新提交。
ProjectResult PrepareDefinition(BreakpointDefinition& row, const std::vector<BreakpointDefinition>& base,
                                const std::vector<BreakpointDefinition>& prepared) {
    const auto hasId = [&](const std::vector<BreakpointDefinition>& rows) {
        return std::find_if(rows.begin(), rows.end(), [&](const BreakpointDefinition& existing) {
            return row.breakpointDefinitionId == existing.breakpointDefinitionId;
        });
    };
    if (row.breakpointDefinitionId.empty()) {
        if (row.definitionRevision) return Failure(ProjectError::InvalidArgument, "newBreakpointRevision");
        if (auto result = NewId(row.breakpointDefinitionId); !result) return result;
        if (!IsUuid(row.breakpointDefinitionId) || hasId(base) != base.end() || hasId(prepared) != prepared.end()) {
            return Failure(ProjectError::IoError, "createBreakpointId");
        }
        row.definitionRevision = 1;
        return {};
    }

    // 当前定义版本标记作为逐项基准，变化才递增持久修订。
    const auto previous = hasId(base);
    if (!IsUuid(row.breakpointDefinitionId) || previous == base.end() || hasId(prepared) != prepared.end()) {
        return Failure(ProjectError::InvalidArgument, "breakpointDefinitionId");
    }
    if (row.definitionRevision != previous->definitionRevision) {
        return Failure(ProjectError::StaleRevision, "breakpointDefinitionRevision");
    }
    if (row != *previous) {
        if (row.definitionRevision == std::numeric_limits<std::uint64_t>::max()) {
            return Failure(ProjectError::LimitExceeded, "breakpointDefinitionRevision");
        }
        ++row.definitionRevision;
    }
    return {};
}

} // namespace

JsonValue Settings(const RevisionSettings& settings) {
    JsonObject fields{{"title", Text(settings.title)}, {"notes", Text(settings.notes)}};
    if (settings.breakpointDefinitions) {
        fields.emplace_back(kBreakpointDefinitionsKey, DefinitionsJson(*settings.breakpointDefinitions));
    }
    return Object(std::move(fields));
}

bool ParseSettings(const JsonValue& config, RevisionSettings& out) {
    return Fields(config, {"title", "notes"}) && ReadStoredSettings(config, out);
}

// 两种读取路径共用字段校验。磁盘读取额外要求有序、唯一的已提交集合。
static bool ReadSettings(const JsonValue& config, RevisionSettings& out, bool draft) {
    RevisionSettings settings; // 成功完成全部校验后才发布到 out。
    const auto* field = config.find(kBreakpointDefinitionsKey); // 缺省字段表示旧配置。
    const bool knownFields = field ? Fields(config, {"title", "notes", kBreakpointDefinitionsKey}) :
                                     Fields(config, {"title", "notes"});
    if (!knownFields || !GetString(config, "title", settings.title) || !GetString(config, "notes", settings.notes) ||
        !IsText(settings.title, kMaxTitleBytes) || !IsText(settings.notes, kMaxNotesBytes, true)) return false;

    // 空数组仍保留扩展格式。草稿的排序与基准校验由写入器在持锁期间完成。
    if (field) {
        const auto* array = field->asArray(); // 唯一允许的定义集合形状。
        if (!array || array->size() > kProjectBreakpointLimit) return false;
        auto& rows = settings.breakpointDefinitions.emplace(); // 已解码的定义集合。
        rows.reserve(array->size());
        for (const auto& value : *array) {
            BreakpointDefinition row; // 当前输入项的离线字段。
            if (!ReadDefinition(value, row, draft)) {
                return false;
            }
            if (!draft && ((!rows.empty() && rows.back().breakpointDefinitionId >= row.breakpointDefinitionId) ||
                HasLocation(rows, row))) {
                return false;
            }
            rows.push_back(std::move(row));
        }
    }
    out = std::move(settings);
    return true;
}

bool ParseSettingsDraft(const JsonValue& config, RevisionSettings& out) {
    return ReadSettings(config, out, true);
}

bool ReadStoredSettings(const JsonValue& config, RevisionSettings& out) {
    return ReadSettings(config, out, false);
}

ProjectResult PrepareSettings(const RevisionSettings& draft, const RevisionSettings* base, RevisionSettings& out) {
    if (!IsText(draft.title, kMaxTitleBytes) || !IsText(draft.notes, kMaxNotesBytes, true)) {
        return Failure(ProjectError::InvalidArgument, "revisionSettings");
    }
    if (!draft.breakpointDefinitions) {
        if (base && base->breakpointDefinitions) return Failure(ProjectError::InvalidArgument, "missingBreakpointDefinitions");
        out = draft;
        return {};
    }
    if (draft.breakpointDefinitions->size() > kProjectBreakpointLimit) {
        return Failure(ProjectError::LimitExceeded, "breakpointDefinitionCount");
    }

    // 整批草稿规范化成功后才交给发布方，返回值总是按稳定 ID 排序。
    const std::vector<BreakpointDefinition> empty;
    const auto& previous = base && base->breakpointDefinitions ? *base->breakpointDefinitions : empty;
    RevisionSettings settings{draft.title, draft.notes};
    auto& rows = settings.breakpointDefinitions.emplace();
    rows.reserve(draft.breakpointDefinitions->size());
    for (const auto& proposed : *draft.breakpointDefinitions) {
        if (!IsDefinitionBody(proposed) || HasLocation(rows, proposed)) {
            return Failure(ProjectError::InvalidArgument, "breakpointLocation");
        }
        auto row = proposed;
        if (auto result = PrepareDefinition(row, previous, rows); !result) return result;
        rows.push_back(std::move(row));
    }
    std::sort(rows.begin(), rows.end(), [](const auto& left, const auto& right) {
        return left.breakpointDefinitionId < right.breakpointDefinitionId;
    });
    out = std::move(settings);
    return {};
}

ProjectResult ConfigHash(const RevisionSettings& settings, std::string& out) {
    // aa-cjson-v1。按已知键序写入。旧双字段对象保持原字节与原散列域。
    using namespace std::string_literals;
    auto input = "KSAA\0cli-offline-config-v1\0{"s;
    if (settings.breakpointDefinitions) {
        input = "KSAA\0project-breakpoint-config-v1\0{\"breakpointDefinitions\":"s;
        input += Evidence::WriteJson(DefinitionsJson(*settings.breakpointDefinitions));
        input += ',';
    }
    input += "\"notes\":";
    CanonicalString(settings.notes, input);
    input += ",\"title\":";
    CanonicalString(settings.title, input);
    input += '}';
    return Sha256(input, out);
}

} // namespace Ksword::BehaviorAnalysis::ProjectStorage
