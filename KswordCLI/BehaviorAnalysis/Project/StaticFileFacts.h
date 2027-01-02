#pragma once

// ============================================================
// StaticFileFacts.h
// 作用：对一份文件内容做静态分析，供监控目标与落地文件共用：
// - MD5、SHA-1、SHA-256、整体熵、按内容识别的类型；
// - PE：架构、子系统、编译时间、节表与熵、导入表哈希（imphash）、导入函数体现的能力、结构异常。
// 结论都来自文件本身，不运行、不联网。结果里的键是稳定标识，由界面翻译。
// 线程：无共享状态，任意线程可用；内容较大时耗时，应在后台线程调用。
// ============================================================

#include "../../../shared/evidence/EvidenceJson.h"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace Ksword::BehaviorAnalysis {

// kStaticFileLimit：参与分析的最大文件字节数；更大的文件只报告大小，由调用方说明。
inline constexpr std::uint64_t kStaticFileLimit = 128ull << 20;

// StaticPeSection：一个节。
struct StaticPeSection {
    std::string name;               // 节名。
    std::uint32_t virtualSize = 0;  // 映射后的大小。
    std::uint32_t rawSize = 0;      // 文件里的大小。
    double entropy = 0;             // 熵，0 到 8；接近 8 说明内容被压缩或加密。
    bool executable = false;        // 可执行。
    bool writable = false;          // 可写。
};

// StaticPeFacts：PE 文件的静态信息。
struct StaticPeFacts {
    std::string architecture;              // x86、x64、arm64，其它为 machine-XXXX。
    std::string kind;                      // exe、dll、driver。
    std::string subsystem;                 // gui、console、native、其它为 subsystem-N。
    bool dotnet = false;                   // 是否为 .NET 程序。
    std::uint32_t timeDateStamp = 0;       // 文件头里的编译时间戳，可以伪造。
    bool reproducible = false;             // 可重现构建：时间戳位置放的是内容摘要，不是时间。
    std::uint32_t entryPoint = 0;          // 入口点 RVA。
    std::vector<StaticPeSection> sections; // 节表。
    std::uint32_t importModules = 0;       // 导入的 DLL 数。
    std::uint32_t importFunctions = 0;     // 导入的函数数。
    std::uint32_t exportFunctions = 0;     // 导出的函数数。
    std::string importHash;                // 导入表哈希，没有导入表时为空。
    std::uint64_t overlayBytes = 0;        // 最后一个节之后、不属于签名的附加数据。
    bool hasCertificateTable = false;      // 文件带有签名数据；是否有效由签名校验决定。
    // 能力键（由导入函数推断，只说明“可以做”）：process-injection、code-in-memory、input-capture、screen-capture、network、
    // download、crypto、service、privilege、anti-debug、registry-write、process-enum、credential。
    std::vector<std::string> capabilities;
    // 异常键：packed-section、writable-code、unusual-entry、empty-code-section、few-imports、future-timestamp、overlay。
    std::vector<std::string> anomalies;
};

// StaticFileFacts：一份文件的静态信息。
struct StaticFileFacts {
    std::uint64_t size = 0;           // 字节数。
    std::string md5;                  // 小写十六进制；系统哈希接口失败时为空。
    std::string sha1;                 // 同上。
    std::string sha256;               // 同上。
    double entropy = 0;               // 整个文件的熵。
    std::string type;                 // 类型键，见 IdentifyFileType。
    std::optional<StaticPeFacts> pe;  // 类型为 pe 且结构完整时才有。
};

// AnalyzeStaticFile：分析一份完整的文件内容。
StaticFileFacts AnalyzeStaticFile(const std::vector<std::uint8_t>& bytes);

// StaticFileFactsDocument：转成 JSON 对象，CLI 与报告的数据文件使用同一份字段。
Evidence::JsonValue StaticFileFactsDocument(const StaticFileFacts& facts);

} // namespace Ksword::BehaviorAnalysis
