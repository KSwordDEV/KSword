#pragma once

// ============================================================
// TlsFingerprint.h
// 作用：由 ClientHello 的指纹原文计算 JA3（MD5）与 JA4（两段 SHA-256 的前 12 位）。
// 指纹由客户端的 TLS 实现决定，同一家族的样本常常相同，可以拿去和公开情报库比对。
// 线程：无共享状态，任意线程可用。
// ============================================================

#include "../../../shared/evidence/PacketDecode.h"

namespace Ksword::BehaviorAnalysis {

// FillTlsFingerprints：计算并填写 hello.ja3 与 hello.ja4。
// 传入 hello：ReadTlsClientHello 的结果。传出：两个指纹都算出时返回 true；系统哈希接口失败时两项留空并返回 false。
bool FillTlsFingerprints(Evidence::Net::TlsClientHello& hello);

} // namespace Ksword::BehaviorAnalysis
