#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "ModuleExportList.h"

#include "../../../Ksword5.1/Ksword5.1/ksword/file/pe_analyzer.h"

#include <Windows.h>

#include <algorithm>
#include <iterator>
#include <utility>

namespace ks::cli::behavior_analysis::control {
namespace {

// kMaxModulePathChars：接受的模块路径最大长度（与 Windows 长路径上限一致）。
constexpr std::size_t kMaxModulePathChars = 32767;
// kPageMask：按 4 KB 页对齐映像大小时使用的掩码。
constexpr std::uint64_t kPageMask = 0xFFFull;

// ScopedHandle：关闭进程或文件句柄的简单 RAII 包装，只在本文件使用。
struct ScopedHandle final {
    HANDLE value = nullptr; // 持有的句柄；nullptr 或 INVALID_HANDLE_VALUE 表示没有句柄。

    explicit ScopedHandle(HANDLE handle) noexcept : value(handle) {}

    ~ScopedHandle()
    {
        // 析构时关闭有效句柄，失败路径也不会泄漏。
        if (value != nullptr && value != INVALID_HANDLE_VALUE) {
            ::CloseHandle(value);
        }
    }

    ScopedHandle(const ScopedHandle&) = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;

    // valid：判断是否真的打开了句柄。
    bool valid() const noexcept
    {
        return value != nullptr && value != INVALID_HANDLE_VALUE;
    }
};

// IsCanceled：调用方没有提供取消回调时视为不取消。
// 入参 canceled：调用方的取消回调（可空）；返回 true 表示应立即停止。
bool IsCanceled(const std::function<bool()>& canceled)
{
    return canceled && canceled();
}

// VerifyProcessIdentity：
// - 作用：按 PID 打开进程，核对创建时间和存活状态，照 ks::process 身份校验的写法只请求查询权限；
// - 入参 pid / creation：期望的进程实例；win32Error：失败时写入原始错误码；
// - 返回：Ok 表示同一实例仍在运行；ProcessGone 表示已退出或 PID 被复用；ProcessAccess 表示打不开或查不到时间。
ModuleExportListStatus VerifyProcessIdentity(std::uint32_t pid, std::uint64_t creation, std::uint32_t& win32Error)
{
    // 先带 SYNCHRONIZE 打开，以便用等待判断是否已退出；被拒绝时退回只查询。
    bool canWait = true; // 句柄是否带 SYNCHRONIZE 权限。
    ScopedHandle process(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid));
    if (!process.valid()) {
        const DWORD firstError = ::GetLastError(); // 第一次打开失败的原因。
        if (firstError == ERROR_INVALID_PARAMETER) {
            return ModuleExportListStatus::ProcessGone; // 没有这个 PID 的进程。
        }
        process.value = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        canWait = false;
        if (!process.valid()) {
            const DWORD secondError = ::GetLastError(); // 只查询权限也打不开的原因。
            if (secondError == ERROR_INVALID_PARAMETER) {
                return ModuleExportListStatus::ProcessGone;
            }
            win32Error = secondError != ERROR_SUCCESS ? secondError : firstError;
            return ModuleExportListStatus::ProcessAccess;
        }
    }

    // 读取创建时间；exitTime/kernelTime/userTime 只是 API 要求的输出位置。
    FILETIME createdTime{};
    FILETIME exitTime{};
    FILETIME kernelTime{};
    FILETIME userTime{};
    if (!::GetProcessTimes(process.value, &createdTime, &exitTime, &kernelTime, &userTime)) {
        win32Error = ::GetLastError();
        return ModuleExportListStatus::ProcessAccess;
    }
    const std::uint64_t actualCreation =
        (static_cast<std::uint64_t>(createdTime.dwHighDateTime) << 32U) | createdTime.dwLowDateTime; // 实际创建时间。

    // 判断进程是否仍在运行：有 SYNCHRONIZE 时用零超时等待，否则读退出码。
    bool alive = false; // 进程是否仍在运行。
    if (canWait) {
        alive = ::WaitForSingleObject(process.value, 0) == WAIT_TIMEOUT;
    } else {
        DWORD exitCode = 0; // 进程退出码；仍在运行时为 STILL_ACTIVE。
        alive = ::GetExitCodeProcess(process.value, &exitCode) != FALSE && exitCode == STILL_ACTIVE;
    }
    if (actualCreation == 0 || actualCreation != creation || !alive) {
        return ModuleExportListStatus::ProcessGone;
    }
    return ModuleExportListStatus::Ok;
}

// TrailingWin32Error：
// - 作用：从解析器的失败说明里取出末尾 “error=数字” 的 Win32 错误码；
// - 入参 text：解析器返回的说明文字；返回：错误码，找不到或不是数字时返回 0。
std::uint32_t TrailingWin32Error(const std::wstring& text)
{
    static constexpr wchar_t kMarker[] = L"error="; // 解析器写错误码时使用的前缀。
    const auto position = text.rfind(kMarker);       // 最后一次出现的位置。
    if (position == std::wstring::npos) {
        return 0;
    }
    std::uint64_t value = 0; // 逐位累加的错误码。
    bool digits = false;     // 是否读到了至少一位数字。
    for (std::size_t index = position + (std::size(kMarker) - 1); index < text.size(); ++index) {
        const wchar_t character = text[index]; // 当前字符。
        if (character < L'0' || character > L'9') {
            break;
        }
        digits = true;
        value = value * 10U + static_cast<std::uint64_t>(character - L'0');
        if (value > 0xFFFFFFFFull) {
            return 0; // 超出 32 位时视为无效，不截断成别的错误码。
        }
    }
    return digits ? static_cast<std::uint32_t>(value) : 0U;
}

// InExecutableSection：
// - 作用：判断 RVA 落在哪个节，并返回该节是否带执行属性；与断点后端的节判断一致（只看 VirtualSize）；
// - 入参 sections：解析器输出的节表；rva：导出地址；返回：落在可执行节内时为 true。
bool InExecutableSection(const std::vector<ks::file::PeSectionSummary>& sections, std::uint32_t rva)
{
    for (const auto& section : sections) {
        // 先确认 RVA 在本节范围内，再看执行属性；与后端一样取第一个命中的节。
        if (rva >= section.virtualAddress && rva - section.virtualAddress < section.virtualSize) {
            return (section.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0U;
        }
    }
    return false;
}

// RoundToPage：把映像大小向上取整到 4 KB，用于比较文件头与已加载映像的大小。
std::uint64_t RoundToPage(std::uint64_t value)
{
    return (value + kPageMask) & ~kPageMask;
}

// EntryLess：导出项排序规则：有名称的按名称（先不区分大小写，再区分）排前，无名称的按序号排后。
bool EntryLess(const ModuleExportEntry& left, const ModuleExportEntry& right)
{
    if (left.name.empty() != right.name.empty()) {
        return !left.name.empty(); // 有名称的排在前面。
    }
    if (!left.name.empty()) {
        // CompareStringOrdinal 返回 CSTR_LESS_THAN / CSTR_EQUAL / CSTR_GREATER_THAN。
        const int folded = ::CompareStringOrdinal(left.name.c_str(), static_cast<int>(left.name.size()),
            right.name.c_str(), static_cast<int>(right.name.size()), TRUE);
        if (folded != CSTR_EQUAL) {
            return folded == CSTR_LESS_THAN;
        }
        if (left.name != right.name) {
            return left.name < right.name;
        }
    }
    return left.ordinal < right.ordinal;
}

} // namespace

ModuleExportListResult ListModuleExports(const ModuleExportListRequest& request,
    const std::function<bool()>& canceled)
{
    ModuleExportListResult result; // 返回给调用方的值结果。

    // 1) 校验请求：路径必须非空、不过长、不含空字符；给了 PID 就必须给创建时间。
    if (request.modulePath.empty() || request.modulePath.size() > kMaxModulePathChars ||
        request.modulePath.find(L'\0') != std::wstring::npos || (request.pid != 0U && request.creation == 0U)) {
        result.status = ModuleExportListStatus::InvalidRequest;
        return result;
    }
    if (IsCanceled(canceled)) {
        result.status = ModuleExportListStatus::Canceled;
        return result;
    }

    // 2) 解析前核对进程身份（pid 为 0 时只解析文件）。
    if (request.pid != 0U) {
        const auto identity = VerifyProcessIdentity(request.pid, request.creation, result.win32Error); // 核对结果。
        if (identity != ModuleExportListStatus::Ok) {
            result.status = identity;
            return result;
        }
    }

    // 3) 先单独打开一次文件，拿到准确的打开失败原因（路径不存在、无权限等）。
    {
        const ScopedHandle file(::CreateFileW(request.modulePath.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!file.valid()) {
            result.status = ModuleExportListStatus::FileOpenFailed;
            result.win32Error = ::GetLastError();
            return result;
        }
    }

    // 4) 复用 Qt-free PE 解析器读取整个文件；取消回调传给解析器，换模块时可尽快停止。
    ks::file::PeAnalysisOptions options; // 解析选项：完整解析（含导出表与节表）。
    options.cancelled = canceled;
    const ks::file::PeAnalysisResult analysis = ks::file::AnalyzePeFile(request.modulePath, options); // 解析结果。
    if (analysis.error == ks::file::PeAnalysisError::Cancelled || IsCanceled(canceled)) {
        result.status = ModuleExportListStatus::Canceled;
        return result;
    }
    if (!analysis.success) {
        if (analysis.error == ks::file::PeAnalysisError::ReadFailure) {
            result.status = ModuleExportListStatus::ReadFailed;
            result.win32Error = TrailingWin32Error(analysis.errorText);
        } else {
            result.status = ModuleExportListStatus::NotPe; // NotPe 与 InvalidLayout 都说明不是可用的 PE。
        }
        return result;
    }

    // 5) 比对映像大小：文件头的 SizeOfImage 与已加载模块大小按页取整后应一致。
    result.fileImageSize = analysis.sizeOfImage;
    if (request.moduleSize != 0U && RoundToPage(analysis.sizeOfImage) != RoundToPage(request.moduleSize)) {
        result.imageSizeMismatch = true;
    }

    // 6) 展开导出表：每个名称一项，没有名称的槽位按序号单列一项。
    const auto& exports = analysis.exports; // 解析器的导出摘要。
    result.hasExportDirectory = exports.present;
    result.truncated = exports.truncated;
    result.malformed = exports.malformed;
    result.exports.reserve(exports.symbols.size());
    for (const auto& symbol : exports.symbols) {
        // 序号超过 32 位属于损坏数据，跳过并标记。
        if (symbol.ordinal > 0xFFFFFFFFull) {
            result.malformed = true;
            continue;
        }
        ModuleExportEntry base; // 本槽位共用的字段。
        base.ordinal = static_cast<std::uint32_t>(symbol.ordinal);
        base.rva = symbol.rva;
        base.forwarded = symbol.isForwarder;
        base.forwarder = symbol.forwarderKnown ? symbol.forwarder : std::wstring();
        base.executable = !symbol.isForwarder && InExecutableSection(analysis.sections, symbol.rva);
        if (symbol.names.empty()) {
            result.exports.push_back(std::move(base));
            continue;
        }
        for (const auto& name : symbol.names) {
            ModuleExportEntry named = base; // 同一槽位的一个名称。
            named.name = name;
            result.exports.push_back(std::move(named));
        }
    }
    std::sort(result.exports.begin(), result.exports.end(), EntryLess);

    // 7) 解析后再核对一次进程身份，避免把已退出实例的结果交给界面。
    if (request.pid != 0U) {
        std::uint32_t lateError = 0; // 第二次核对的错误码。
        const auto identity = VerifyProcessIdentity(request.pid, request.creation, lateError); // 第二次核对结果。
        if (identity != ModuleExportListStatus::Ok) {
            ModuleExportListResult failed; // 丢弃已解析的列表，只返回原因。
            failed.status = identity;
            failed.win32Error = lateError;
            return failed;
        }
    }
    result.status = ModuleExportListStatus::Ok;
    return result;
}

} // namespace ks::cli::behavior_analysis::control
