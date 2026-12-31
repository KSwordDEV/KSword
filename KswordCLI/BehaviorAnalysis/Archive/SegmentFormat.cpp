#include "SegmentWire.h"
#include <cstring>
#if defined(_WIN32)
#include <windows.h>
#include <compressapi.h>
#endif
#if defined(_M_X64)
#include <intrin.h>
#include <nmmintrin.h>
#endif

namespace ks::cli::behavior_analysis::archive {
namespace {

constexpr std::array<std::uint32_t, 256> MakeCrcTable() noexcept
{
    std::array<std::uint32_t, 256> table{};
    for (std::uint32_t i = 0; i < table.size(); ++i) {
        auto value = i;
        for (unsigned int bit = 0; bit < 8; ++bit) {
            value = (value >> 1) ^ ((value & 1u) != 0 ? 0x82f63b78u : 0u);
        }
        table[i] = value;
    }
    return table;
}

constexpr auto kCrcTable = MakeCrcTable();

#if defined(_WIN32) && NTDDI_VERSION >= NTDDI_WIN8
// Bind lazily from the OS directory. Stored-only applications need neither
// the DLL at startup nor a new import library. No input or handle is shared.
struct CompressionApi {
    HMODULE module = LoadLibraryExW(L"cabinet.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    template<class Function>
    Function Find(const char* name) const noexcept {
        const auto proc = module ? GetProcAddress(module, name) : nullptr;
        Function result{};
        static_assert(sizeof(result) == sizeof(proc));
        std::memcpy(&result, &proc, sizeof(result));
        return result;
    }
    decltype(&::CreateCompressor) compressor = Find<decltype(compressor)>("CreateCompressor");
    decltype(&::Compress) compress = Find<decltype(compress)>("Compress");
    decltype(&::ResetCompressor) resetCompressor = Find<decltype(resetCompressor)>("ResetCompressor");
    decltype(&::CloseCompressor) closeCompressor = Find<decltype(closeCompressor)>("CloseCompressor");
    decltype(&::CreateDecompressor) decompressor = Find<decltype(decompressor)>("CreateDecompressor");
    decltype(&::Decompress) decompress = Find<decltype(decompress)>("Decompress");
    decltype(&::ResetDecompressor) resetDecompressor = Find<decltype(resetDecompressor)>("ResetDecompressor");
    decltype(&::CloseDecompressor) closeDecompressor = Find<decltype(closeDecompressor)>("CloseDecompressor");
    ~CompressionApi() { if (module) FreeLibrary(module); }
};

const CompressionApi& Compression() noexcept
{
    static const CompressionApi api;
    return api;
}

DWORD CompressionError() noexcept
{
    const auto status = GetLastError();
    return status ? status : static_cast<DWORD>(ERROR_FUNCTION_FAILED);
}
#endif

} // namespace

#if defined(_WIN32)
std::uint32_t wire::XpressContext::Close() noexcept
{
#if NTDDI_VERSION >= NTDDI_WIN8
    if (handle_) {
        const auto close = encode_ ? Compression().closeCompressor : Compression().closeDecompressor;
        const auto handle = static_cast<COMPRESSOR_HANDLE>(handle_);
        handle_ = nullptr;
        if (!close(handle)) return CompressionError();
    }
#endif
    return ERROR_SUCCESS;
}

std::uint32_t wire::XpressContext::Transform(const std::uint8_t* input, std::size_t size,
                                           std::uint8_t* output, std::size_t capacity, std::size_t& written) noexcept
{
    written = 0;
#if NTDDI_VERSION >= NTDDI_WIN8
    const auto& api = Compression();
    if (!api.compressor || !api.compress || !api.closeCompressor ||
        !api.decompressor || !api.decompress || !api.closeDecompressor)
        return ERROR_NOT_SUPPORTED;
    auto handle = static_cast<COMPRESSOR_HANDLE>(handle_);
    if (handle) {
        const auto reset = encode_ ? api.resetCompressor : api.resetDecompressor;
        if (reset && reset(handle)) {
            ++resets_;
        } else {
            const auto status = reset ? CompressionError() : static_cast<DWORD>(ERROR_NOT_SUPPORTED);
            const auto closed = Close();
            // Older installations without reset support can still use the
            // previous one-handle-per-block path. Never reuse a failed reset.
            if (status != ERROR_NOT_SUPPORTED) return status;
            if (closed != ERROR_SUCCESS) return closed;
            handle = nullptr;
        }
    }
    if (!handle) {
        const auto create = encode_ ? api.compressor : api.decompressor;
        if (!create(COMPRESS_ALGORITHM_XPRESS, nullptr, &handle)) return CompressionError();
        handle_ = handle;
    }
    const auto transform = encode_ ? api.compress : api.decompress;
    if (transform(handle, input, size, output, capacity, &written)) return ERROR_SUCCESS;
    const auto status = CompressionError();
    const auto closed = Close();
    // An incompressible block can legitimately go to Stored. Do not let
    // that fallback conceal a failed handle close.
    if (encode_ && status == ERROR_INSUFFICIENT_BUFFER && written > capacity && closed != ERROR_SUCCESS) {
        written = 0;
        return closed;
    }
    return status;
#else
    (void)input; (void)size; (void)output; (void)capacity;
    return ERROR_NOT_SUPPORTED;
#endif
}

std::uint32_t wire::XpressBlock(bool encode, const std::uint8_t* input, std::size_t size,
                              std::uint8_t* output, std::size_t capacity, std::size_t& written) noexcept
{
    XpressContext context(encode);
    const auto status = context.Transform(input, size, output, capacity, written);
    return status == ERROR_SUCCESS ? context.Close() : status;
}
#endif

std::uint32_t Crc32c(const std::uint8_t* data, std::size_t bytes) noexcept
{
    std::uint32_t crc = 0xffffffffu;
#if defined(_M_X64)
    // Stored封装写/读均扫描每条及整块CRC；用CPU现有指令减少唯一writer同步字节循环。
    // 运行时检测SSE4.2，旧CPU仍走原Castagnoli表，不改格式、校验范围或工程/arch要求。
    static const bool hardware = [] {
        int registers[4]{};
        __cpuid(registers, 1);
        return (registers[2] & (1 << 20)) != 0;
    }();
    if (hardware)
    {
        std::uint64_t wide = crc;
        while (bytes >= sizeof(std::uint64_t))
        {
            std::uint64_t value = 0;
            std::memcpy(&value, data, sizeof(value)); // 支持原始记录的非对齐首址，不越过载荷端点。
            wide = _mm_crc32_u64(wide, value);
            data += sizeof(value);
            bytes -= sizeof(value);
        }
        crc = static_cast<std::uint32_t>(wide);
        while (bytes != 0)
        {
            crc = _mm_crc32_u8(crc, *data++);
            --bytes;
        }
        return crc ^ 0xffffffffu;
    }
#endif
    for (std::size_t i = 0; i < bytes; ++i) {
        crc = (crc >> 8) ^ kCrcTable[(crc ^ data[i]) & 0xffu];
    }
    return crc ^ 0xffffffffu;
}

} // namespace ks::cli::behavior_analysis::archive
