#include "ImageMappedReference.h"

#include <psapi.h>
#include <climits>
#include <limits>
#include <vector>

namespace ks::cli::behavior_analysis {
namespace {
// 输入零错误时的替代码，返回刚发生的Win32错误；不掩盖API已返回的具体错误。
DWORD LastErrorOr(DWORD fallback) {
    const auto error = GetLastError(); // 保存本线程的原始API错误。
    return error ? error : fallback;
}

// 输入两次原点查，逐字段比较布局和保护；返回值只认证点查一致，不认证持续映射实例。
bool SameMapping(const MEMORY_BASIC_INFORMATION& left, const MEMORY_BASIC_INFORMATION& right) {
    return left.BaseAddress == right.BaseAddress && left.AllocationBase == right.AllocationBase &&
        left.AllocationProtect == right.AllocationProtect && left.RegionSize == right.RegionSize &&
        left.State == right.State && left.Protect == right.Protect && left.Type == right.Type;
}

// 输入原句柄和分配基址，输出完整点查及实际是否查询成功；只接受该基址的已提交映像。
DWORD QueryImage(HANDLE process, std::uint64_t base, MEMORY_BASIC_INFORMATION& result, bool& queried) {
    SetLastError(ERROR_SUCCESS);
    queried = VirtualQueryEx(process, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(base)),
        &result, sizeof(result)) == sizeof(result);
    if (!queried) return LastErrorOr(ERROR_BAD_LENGTH);
    if (reinterpret_cast<std::uintptr_t>(result.AllocationBase) != base ||
        result.State != MEM_COMMIT || result.Type != MEM_IMAGE || !result.RegionSize)
        return ERROR_INVALID_ADDRESS;
    return ERROR_SUCCESS;
}

// 按API实际需要扩容原缓冲；超过DWORD接口容量返回失败，不改采集范围或业务额度。
bool Grow(std::vector<wchar_t>& buffer) {
    if (buffer.size() > (std::numeric_limits<DWORD>::max)() / 2) return false;
    buffer.resize(buffer.size() * 2);
    return true;
}

// 输入原映像基址，输出同一进程句柄查询的完整NT文件名；截断时扩容，取消时明确退出。
DWORD MappedName(HANDLE process, std::uint64_t base, std::wstring& result, const std::atomic_bool& cancel) {
    std::vector<wchar_t> buffer(512); // 复用当前查询缓冲，不截断返回路径。
    for (;;) {
        if (cancel.load(std::memory_order_relaxed)) return ERROR_CANCELLED;
        SetLastError(ERROR_SUCCESS);
        const auto length = GetMappedFileNameW(process, reinterpret_cast<void*>(static_cast<std::uintptr_t>(base)), // 本次实际字符数。
            buffer.data(), static_cast<DWORD>(buffer.size()));
        if (!length) return LastErrorOr(ERROR_NOT_FOUND);
        if (length < buffer.size() - 1) {
            result.assign(buffer.data(), length);
            return result.find(L'\0') == std::wstring::npos ? ERROR_SUCCESS : ERROR_INVALID_DATA;
        }
        if (!Grow(buffer)) return ERROR_ARITHMETIC_OVERFLOW;
    }
}

// 输入原NT路径，输出原文件采集器支持的固定盘符路径；仅使用当前设备首目标，不借历史别名。
// 匹配完整目录边界并选择最长别名，不猜卷号、不增加GLOBALROOT、网络或设备捕获。
DWORD LocalName(const std::wstring& native, std::wstring& result, const std::atomic_bool& cancel) {
    SetLastError(ERROR_SUCCESS);
    const auto drives = GetLogicalDrives(); // 当前实际存在的盘符位图。
    if (!drives) return LastErrorOr(ERROR_NOT_FOUND);
    std::size_t longest = 0; // 已匹配的最长当前设备路径，避免较短别名抢占。
    DWORD firstQueryError = ERROR_SUCCESS; // 无任何匹配时保留实际别名查询错误。
    for (unsigned index = 0; index != 26; ++index) {
        if (cancel.load(std::memory_order_relaxed)) return ERROR_CANCELLED;
        if (!(drives & (DWORD{1} << index))) continue;
        const wchar_t root[]{static_cast<wchar_t>(L'A' + index), L':', L'\\', L'\0'}; // 此盘根，用于原固定磁盘资格。
        if (GetDriveTypeW(root) != DRIVE_FIXED) continue;
        const wchar_t drive[]{root[0], L':', L'\0'}; // QueryDosDevice的原盘符名称。
        std::vector<wchar_t> target(512); // 当前设备MULTI_SZ原缓冲，按实际不足扩容。
        DWORD length = 0; // API实际返回字符数；为零时不使用缓冲旧内容。
        for (;;) {
            if (cancel.load(std::memory_order_relaxed)) return ERROR_CANCELLED;
            SetLastError(ERROR_SUCCESS);
            length = QueryDosDeviceW(drive, target.data(), static_cast<DWORD>(target.size()));
            if (length) break;
            const auto error = LastErrorOr(ERROR_NOT_FOUND); // 本次别名查询原错误。
            if (error != ERROR_INSUFFICIENT_BUFFER) {
                if (!firstQueryError) firstQueryError = error;
                break;
            }
            if (!Grow(target)) return ERROR_ARITHMETIC_OVERFLOW;
        }
        if (!length) continue;
        std::size_t prefix = 0; // 仅第一个当前目标的长度，其后历史目标不参与。
        while (prefix < length && target[prefix]) ++prefix;
        if (!prefix || prefix == length || prefix > INT_MAX || prefix <= longest ||
            native.size() <= prefix || native[prefix] != L'\\' ||
            CompareStringOrdinal(target.data(), static_cast<int>(prefix), native.data(),
                static_cast<int>(prefix), TRUE) != CSTR_EQUAL) continue;
        const auto suffix = native.substr(prefix); // 原映射的完整目录后缀，不解释流名称。
        if (suffix.find(L':') != std::wstring::npos) continue;
        result = std::wstring(drive) + suffix;
        longest = prefix;
    }
    return result.empty() ? firstQueryError ? firstQueryError : ERROR_PATH_NOT_FOUND : ERROR_SUCCESS;
}
} // namespace

// 执行原前查、文件名、后查和路径转换；每次先清输出，失败不发布旧路径或伪稳定结果。
DWORD ResolveImageMappedReference(HANDLE process, std::uint64_t allocationBase,
    ImageMappedReference& result, const std::atomic_bool& cancel) {
    result = {};
    if (!allocationBase || allocationBase > (std::numeric_limits<std::uintptr_t>::max)())
        return result.queryError = ERROR_INVALID_PARAMETER;
    if (cancel.load(std::memory_order_relaxed)) return result.queryError = ERROR_CANCELLED;
    result.beforeError = QueryImage(process, allocationBase, result.before, result.queriedBefore);
    if (result.beforeError) return result.queryError = result.beforeError;
    result.nameError = MappedName(process, allocationBase, result.nativePath, cancel);
    result.afterError = QueryImage(process, allocationBase, result.after, result.queriedAfter);
    result.mappingStableAtChecks = !result.afterError && SameMapping(result.before, result.after);
    if (result.afterError || !result.mappingStableAtChecks)
        return result.queryError = result.afterError ? result.afterError : ERROR_RETRY;
    if (result.nameError) return result.queryError = result.nameError;
    if (cancel.load(std::memory_order_relaxed)) return result.localPathError = ERROR_CANCELLED;
    result.localPathError = LocalName(result.nativePath, result.localPath, cancel);
    if (result.localPathError) result.localPath.clear();
    return result.localPathError;
}

} // namespace ks::cli::behavior_analysis
