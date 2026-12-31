#pragma once
#include "ApiMonitorPlatform.h"
#include <algorithm>
#include <cwchar>
#include <limits>
#include <vector>
#include <string_view>
#include <cstring>
#include <cstddef>

namespace ks::winapi_monitor
{
    // 同一Agent会话的线程发送范围；创建代次和TID共同匹配，不把PID当线程。
    struct MonitorThreadScope {
        std::uint64_t revision = 0, processCreation = 0;
        bool wholeProcess = false;
        std::vector<std::pair<DWORD, std::uint64_t>> included, excluded;
        bool operator==(const MonitorThreadScope&) const = default;
        std::wstring Encode() const {
            auto text = std::to_wstring(revision) + L"|" + std::to_wstring(processCreation) +
                L"|" + (wholeProcess ? L"1" : L"0");
            for (const auto* list : {&included, &excluded}) {
                text += L"|";
                for (const auto& [tid, creation] : *list)
                    text += std::to_wstring(tid) + L":" + std::to_wstring(creation) + L",";
            }
            return text;
        }
        static bool Decode(std::wstring_view text, MonitorThreadScope& out) {
            MonitorThreadScope value;
            const auto number = [&](std::uint64_t& result, wchar_t separator) {
                result = 0;
                std::size_t count = 0;
                while (count < text.size() && text[count] >= L'0' && text[count] <= L'9') {
                    const auto digit = static_cast<unsigned>(text[count++] - L'0');
                    if (result > ((std::numeric_limits<std::uint64_t>::max)() - digit) / 10) return false;
                    result = result * 10 + digit;
                }
                if (!count || count >= text.size() || text[count] != separator) return false;
                text.remove_prefix(count + 1);
                return true;
            };
            std::uint64_t all = 0;
            if (!number(value.revision, L'|') || !value.revision ||
                !number(value.processCreation, L'|') || !value.processCreation || !number(all, L'|') || all > 1) return false;
            value.wholeProcess = all != 0;
            for (auto* list : {&value.included, &value.excluded}) {
                while (!text.empty() && text.front() != L'|') {
                    std::uint64_t tid = 0, creation = 0;
                    if (!number(tid, L':') || !tid || tid > MAXDWORD || !number(creation, L',') || !creation ||
                        list->size() >= 1024) return false;
                    list->emplace_back(static_cast<DWORD>(tid), creation);
                }
                if (list == &value.included) {
                    if (text.empty() || text.front() != L'|') return false;
                    text.remove_prefix(1);
                }
            }
            if (!text.empty()) return false;
            out = std::move(value);
            return true;
        }
    };

    // 固定跨进程布局；仅控制端写，Agent以FILE_MAP_READ映射，不能在只读页上做Interlocked RMW。
    // Windows对齐32位volatile读写 + MemoryBarrier配对seqlock；不使用跨进程std::mutex/atomic实现细节。
    inline constexpr DWORD kThreadScopeMappingVersion = 1;
    inline constexpr std::size_t kThreadScopeLimit = 1024;
    #pragma pack(push, 8)
    struct alignas(8) MonitorThreadScopeEntry {
        DWORD tid = 0, reserved = 0;
        std::uint64_t creation = 0;
    };
    struct alignas(8) MonitorThreadScopeSnapshot {
        DWORD size = sizeof(MonitorThreadScopeSnapshot), version = kThreadScopeMappingVersion;
        DWORD pid = 0, valid = 0;
        std::uint64_t processCreation = 0, revision = 0;
        DWORD wholeProcess = 0, includedCount = 0, excludedCount = 0, reserved = 0;
        wchar_t session[128]{};
        MonitorThreadScopeEntry included[kThreadScopeLimit]{}, excluded[kThreadScopeLimit]{};
    };
    static_assert(sizeof(MonitorThreadScopeEntry) == 16 && sizeof(MonitorThreadScopeSnapshot) == 33072);
    struct alignas(8) MonitorThreadScopeMapping {
        volatile LONG sequence = 0;
        LONG reserved = 0;
        volatile LONG words[sizeof(MonitorThreadScopeSnapshot) / sizeof(LONG)]{};
    };
    static_assert(sizeof(MonitorThreadScopeMapping) == 33080);
    #pragma pack(pop)
    static_assert(alignof(MonitorThreadScopeEntry) == 8 && alignof(MonitorThreadScopeSnapshot) == 8 &&
        alignof(MonitorThreadScopeMapping) == 8);
    static_assert(offsetof(MonitorThreadScopeEntry, creation) == 8 &&
        offsetof(MonitorThreadScopeSnapshot, processCreation) == 16 &&
        offsetof(MonitorThreadScopeSnapshot, revision) == 24 &&
        offsetof(MonitorThreadScopeSnapshot, valid) == 12 &&
        offsetof(MonitorThreadScopeSnapshot, session) == 48 &&
        offsetof(MonitorThreadScopeSnapshot, included) == 304 &&
        offsetof(MonitorThreadScopeSnapshot, excluded) == 16688 &&
        offsetof(MonitorThreadScopeMapping, sequence) == 0 && offsetof(MonitorThreadScopeMapping, words) == 8);

    inline void WriteMonitorThreadScope(MonitorThreadScopeMapping* mapping, const MonitorThreadScopeSnapshot& value)
    {
        ::InterlockedIncrement(&mapping->sequence); // 奇数期间读者拒绝；控制端mutex保证单写者。
        for (std::size_t i = 0; i < std::size(mapping->words); ++i) {
            LONG word = 0;
            std::memcpy(&word, reinterpret_cast<const unsigned char*>(&value) + i * sizeof(word), sizeof(word));
            mapping->words[i] = word;
        }
        MemoryBarrier();
        ::InterlockedIncrement(&mapping->sequence);
    }
    inline bool ReadMonitorThreadScope(const MonitorThreadScopeMapping* mapping, MonitorThreadScopeSnapshot& value)
    {
        for (unsigned attempt = 0; attempt != 3; ++attempt) {
            const LONG before = mapping->sequence;
            MemoryBarrier();
            if (before & 1) continue;
            for (std::size_t i = 0; i < std::size(mapping->words); ++i) {
                const LONG word = mapping->words[i];
                std::memcpy(reinterpret_cast<unsigned char*>(&value) + i * sizeof(word), &word, sizeof(word));
            }
            MemoryBarrier();
            if (before == mapping->sequence) return true;
        }
        return false; // 不等待冻结的写者，不复用旧范围放行。
    }
    inline bool ValidMonitorThreadScope(const MonitorThreadScopeSnapshot& value, DWORD pid,
        std::uint64_t creation, std::wstring_view session)
    {
        return value.size == sizeof(value) && value.version == kThreadScopeMappingVersion && value.valid == 1 &&
            value.pid == pid && value.processCreation == creation && value.revision && value.wholeProcess <= 1 &&
            !value.reserved && value.includedCount <= kThreadScopeLimit && value.excludedCount <= kThreadScopeLimit &&
            std::wmemchr(value.session, 0, std::size(value.session)) && std::wstring_view(value.session) == session;
    }

    inline constexpr DWORD kInjectionProtocolVersion = 1;
    struct InjectionEndpoint {
        std::wstring pipeName, token;
        DWORD hostPid = 0;
        std::uint64_t hostCreation = 0;
    };
    struct InjectionRequest {
        DWORD size = sizeof(InjectionRequest), version = kInjectionProtocolVersion, childPid = 0, reserved = 0;
        std::uint64_t clientCreation = 0, childCreation = 0;
        wchar_t token[128]{};
    };
    struct InjectionResponse {
        DWORD size = sizeof(InjectionResponse), version = kInjectionProtocolVersion, error = ERROR_INVALID_DATA, reserved = 0;
        wchar_t detail[256]{};
    };
    static_assert(sizeof(InjectionRequest) == 288 && sizeof(InjectionResponse) == 528);

    // Both pipe peers use overlapped I/O: no unbounded read on a stopped/missing host.
    inline bool injectionPipeTransfer(HANDLE pipe, void* buffer, DWORD size, bool writing,
        HANDLE stop = nullptr, DWORD timeout = 20000)
    {
        OVERLAPPED operation{}; operation.hEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!operation.hEvent) return false;
        DWORD transferred = 0;
        BOOL result = writing ? ::WriteFile(pipe, buffer, size, &transferred, &operation)
            : ::ReadFile(pipe, buffer, size, &transferred, &operation);
        DWORD error = result ? ERROR_SUCCESS : ::GetLastError();
        if (!result && error == ERROR_IO_PENDING) {
            HANDLE waits[] = {operation.hEvent, stop};
            const DWORD wait = stop ? ::WaitForMultipleObjects(2, waits, FALSE, timeout)
                : ::WaitForSingleObject(operation.hEvent, timeout);
            if (wait == WAIT_OBJECT_0) {
                result = ::GetOverlappedResult(pipe, &operation, &transferred, FALSE);
                error = result ? ERROR_SUCCESS : ::GetLastError();
            } else {
                error = wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : wait == WAIT_OBJECT_0 + 1
                    ? ERROR_OPERATION_ABORTED : ::GetLastError();
                ::CancelIoEx(pipe, &operation);
                DWORD ignored = 0; ::GetOverlappedResult(pipe, &operation, &ignored, TRUE);
            }
        }
        if (!error && transferred != size) error = ERROR_INVALID_DATA;
        ::CloseHandle(operation.hEvent); ::SetLastError(error); return !error;
    }
    inline bool requestChildInjection(const InjectionEndpoint& endpoint, DWORD childPid,
        std::uint64_t childCreation, std::wstring* error)
    {
        if (endpoint.pipeName.empty() || endpoint.token.empty() || endpoint.token.size() >= 128
            || !endpoint.hostPid || !endpoint.hostCreation || !childPid || !childCreation)
            return platformFailure(error, L"main-program injection session unavailable", ERROR_INVALID_PARAMETER);
        HANDLE host = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, endpoint.hostPid);
        FILETIME created{}, exited{}, kernel{}, user{};
        const bool live = host && ::GetProcessTimes(host, &created, &exited, &kernel, &user)
            && (((static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime) == endpoint.hostCreation);
        if (host) ::CloseHandle(host);
        if (!live) return platformFailure(error, L"main-program injection host exited or changed", ERROR_INVALID_HANDLE);
        HANDLE pipe = INVALID_HANDLE_VALUE;
        const auto deadline = ::GetTickCount64() + 20000;
        do {
            pipe = ::CreateFileW(endpoint.pipeName.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED, nullptr);
            if (pipe != INVALID_HANDLE_VALUE) break;
            const DWORD code = ::GetLastError();
            if (code != ERROR_PIPE_BUSY || ::GetTickCount64() >= deadline)
                return platformFailure(error, L"connect main-program injection session", code);
            ::WaitNamedPipeW(endpoint.pipeName.c_str(), 250);
        } while (true);
        ULONG serverPid = 0; DWORD mode = PIPE_READMODE_MESSAGE;
        if (!::GetNamedPipeServerProcessId(pipe, &serverPid) || serverPid != endpoint.hostPid
            || !::SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr)) {
            ::CloseHandle(pipe); return platformFailure(error, L"injection pipe host identity mismatch", ERROR_ACCESS_DENIED);
        }
        InjectionRequest request{}; request.childPid = childPid; request.childCreation = childCreation;
        ::GetProcessTimes(::GetCurrentProcess(), &created, &exited, &kernel, &user);
        request.clientCreation = (static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
        wcscpy_s(request.token, endpoint.token.c_str());
        InjectionResponse response{};
        const bool received = injectionPipeTransfer(pipe, &request, sizeof(request), true)
            && injectionPipeTransfer(pipe, &response, sizeof(response), false);
        const DWORD code = ::GetLastError(); ::CloseHandle(pipe);
        if (!received) return platformFailure(error, L"main-program injection request failed", code);
        if (response.size != sizeof(response) || response.version != kInjectionProtocolVersion
            || response.reserved || !std::wmemchr(response.detail, 0, std::size(response.detail)))
            return platformFailure(error, L"invalid main-program injection reply", ERROR_INVALID_DATA);
        if (response.error) {
            if (error) *error = response.detail;
            ::SetLastError(response.error); return false;
        }
        return true;
    }
}
