#include "Common.h"

namespace ks::r3::common {

UniqueHandle::UniqueHandle() noexcept : handle_(nullptr) {}

UniqueHandle::UniqueHandle(HANDLE handle) noexcept : handle_(handle) {}

UniqueHandle::~UniqueHandle() {
    reset();
}

UniqueHandle::UniqueHandle(UniqueHandle&& other) noexcept : handle_(other.release()) {}

UniqueHandle& UniqueHandle::operator=(UniqueHandle&& other) noexcept {
    if (this != &other) {
        reset(other.release());
    }
    return *this;
}

void UniqueHandle::reset(HANDLE handle) noexcept {
    if (handle_ && handle_ != INVALID_HANDLE_VALUE) {
        ::CloseHandle(handle_);
    }
    handle_ = handle;
}

HANDLE UniqueHandle::release() noexcept {
    HANDLE out = handle_;
    handle_ = nullptr;
    return out;
}

HANDLE UniqueHandle::get() const noexcept {
    return handle_;
}

bool UniqueHandle::valid() const noexcept {
    return handle_ && handle_ != INVALID_HANDLE_VALUE;
}

std::wstring LastErrorMessage(DWORD errorCode) {
    wchar_t* buffer = nullptr;
    const DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
    const DWORD count = ::FormatMessageW(flags, nullptr, errorCode, 0, reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    std::wstring text;
    if (count > 0 && buffer) {
        text.assign(buffer, count);
        while (!text.empty() && (text.back() == L'\r' || text.back() == L'\n' || text.back() == L' ')) {
            text.pop_back();
        }
    }
    if (buffer) {
        ::LocalFree(buffer);
    }
    if (text.empty()) {
        text = L"Win32 error " + std::to_wstring(errorCode);
    }
    return text;
}

std::wstring LastErrorMessage() {
    return LastErrorMessage(::GetLastError());
}

} // namespace ks::r3::common

// 保留既有process文本API和无效UTF-8逐字节回退；纯转换不依赖现场进程控制单元。
namespace ks::r3::process {

std::wstring Utf8ToWide(const std::string& text) {
    if (text.empty()) {
        return {};
    }

    const int required = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.c_str(), static_cast<int>(text.size()), nullptr, 0);
    if (required > 0) {
        std::wstring wide(static_cast<std::size_t>(required), L'\0');
        ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.c_str(), static_cast<int>(text.size()), wide.data(), required);
        return wide;
    }

    std::wstring fallback;
    fallback.reserve(text.size());
    for (const unsigned char ch : text) {
        fallback.push_back(static_cast<wchar_t>(ch));
    }
    return fallback;
}

} // namespace ks::r3::process
