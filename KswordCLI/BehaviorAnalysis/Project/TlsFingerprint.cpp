#include "TlsFingerprint.h"

#include <Windows.h>
#include <bcrypt.h>

#include <array>
#include <span>
#include <string>
#include <string_view>

#pragma comment(lib, "bcrypt.lib")

namespace Ksword::BehaviorAnalysis {
namespace {

// Digest：用系统哈希接口计算摘要，返回小写十六进制；失败时返回空串。
// 传入 algorithm：BCRYPT_MD5_ALG_HANDLE 等伪句柄；bytes：摘要长度；text：原文。
std::string Digest(BCRYPT_ALG_HANDLE algorithm, std::size_t bytes, std::string_view text)
{
    std::array<UCHAR, 32> digest{}; // 足够放下 SHA-256。
    const auto status = BCryptHash(algorithm, nullptr, 0, reinterpret_cast<PUCHAR>(const_cast<char*>(text.data())),
        static_cast<ULONG>(text.size()), digest.data(), static_cast<ULONG>(bytes));
    std::string hex; // 输出。
    for (std::size_t index = 0; BCRYPT_SUCCESS(status) && index < bytes; ++index)
    {
        hex.push_back("0123456789abcdef"[digest[index] >> 4]);
        hex.push_back("0123456789abcdef"[digest[index] & 15]);
    }
    return hex;
}

// ShortDigest：JA4 的一段：SHA-256 的前 12 位；原文为空时按规定写 12 个 0。
std::string ShortDigest(std::string_view text)
{
    return text.empty() ? std::string(12, '0') : Digest(BCRYPT_SHA256_ALG_HANDLE, 32, text).substr(0, 12);
}

} // namespace

bool FillTlsFingerprints(Evidence::Net::TlsClientHello& hello)
{
    const auto ja3 = Digest(BCRYPT_MD5_ALG_HANDLE, 16, hello.ja3Text); // JA3 是全文的 MD5。
    const auto ciphers = ShortDigest(hello.ja4Ciphers);                // JA4 第二段。
    const auto extensions = ShortDigest(hello.ja4Extensions);          // JA4 第三段。
    if (ja3.empty() || ciphers.empty() || extensions.empty())
    {
        return false;
    }
    hello.ja3 = ja3;
    hello.ja4 = hello.ja4Prefix + '_' + ciphers + '_' + extensions;
    return true;
}

} // namespace Ksword::BehaviorAnalysis
