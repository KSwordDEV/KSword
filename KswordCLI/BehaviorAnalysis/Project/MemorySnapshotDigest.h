#pragma once

#include "../Memory/PassiveDirtyMemory.h"
#include <bcrypt.h>
#include <limits>
#include <string_view>

namespace Ksword::BehaviorAnalysis {

// One writer batch or one decoder lane owns this verifier. Parallel halves
// have independent objects. FinishHash resets a reusable SHA-256 hash for
// the next page, including after a mismatch with the archived digest.
class PageDigestVerifier final {
public:
    using DigestBytes = ks::cli::behavior_analysis::memory::Sha256;
#ifdef KSWORD_OFFLINE_PAGE_ABLATION
    bool UsesReusableHash() const noexcept { return reusable_ != nullptr; }
    explicit PageDigestVerifier(bool reuseDigest = true)
    {
        if (!reuseDigest) {
            open_ = BCryptOpenAlgorithmProvider(&provider_, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0;
            return;
        }
#else
    PageDigestVerifier()
    {
#endif
        if (BCryptOpenAlgorithmProvider(&provider_, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_HASH_REUSABLE_FLAG) >= 0) {
            BCRYPT_HASH_HANDLE hash = nullptr;
            if (BCryptCreateHash(provider_, &hash, nullptr, 0, nullptr, 0, BCRYPT_HASH_REUSABLE_FLAG) >= 0) {
                reusable_ = hash;
                open_ = true;
                return;
            }
            BCryptCloseAlgorithmProvider(provider_, 0);
        }
        // Fall back only before processing any bytes. Keep the original
        // one-shot provider for systems without reusable hash support.
        provider_ = nullptr;
        open_ = BCryptOpenAlgorithmProvider(&provider_, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0;
    }
    ~PageDigestVerifier()
    {
        if (reusable_) BCryptDestroyHash(reusable_);
        if (provider_) BCryptCloseAlgorithmProvider(provider_, 0);
    }
    PageDigestVerifier(const PageDigestVerifier&) = delete;
    PageDigestVerifier& operator=(const PageDigestVerifier&) = delete;

    bool Matches(std::string_view bytes, const DigestBytes& expected) const
    {
        DigestBytes digest{};
        return Calculate(bytes, digest) && digest == expected;
    }

    bool Calculate(std::string_view bytes, DigestBytes& digest) const
    {
        if (!open_ || bytes.size() > static_cast<std::size_t>((std::numeric_limits<ULONG>::max)())) return false;
        const auto input = const_cast<PUCHAR>(reinterpret_cast<const UCHAR*>(bytes.data()));
        const auto size = static_cast<ULONG>(bytes.size());
        const auto length = static_cast<ULONG>(digest.size());
        if (!reusable_) return BCryptHash(provider_, nullptr, 0, input, size, digest.data(), length) >= 0;
        if ((!size || BCryptHashData(reusable_, input, size, 0) >= 0) &&
            BCryptFinishHash(reusable_, digest.data(), length, 0) >= 0) return true;
        open_ = false; // Never reuse a partially processed digest or retry that page.
        return false;
    }

    bool MatchesHex(std::string_view bytes, std::string_view expected) const
    {
        DigestBytes digest{};
        if (expected.size() != digest.size() * 2 || !Calculate(bytes, digest)) return false;
        constexpr char digits[] = "0123456789abcdef";
        for (std::size_t i = 0; i < digest.size(); ++i) {
            const auto byte = digest[i];
            if (expected[2 * i] != digits[byte >> 4] || expected[2 * i + 1] != digits[byte & 15]) return false;
        }
        return true;
    }

private:
    BCRYPT_ALG_HANDLE provider_ = nullptr;
    BCRYPT_HASH_HANDLE reusable_ = nullptr;
    mutable bool open_ = false;
};

} // namespace Ksword::BehaviorAnalysis
