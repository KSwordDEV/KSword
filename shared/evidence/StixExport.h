#pragma once

// ============================================================
// StixExport.h
// 作用：把行为分析得到的 IOC 写成可以导入其它平台的格式：
// - STIX 2.1 JSON：MISP、OpenCTI、Sentinel 等平台都能导入；
// - CSV：带表头，逗号分隔，用于表格软件和脚本。
// 约束：纯计算，不依赖 Qt 与 Win32；随机编号由调用方提供，方便测试。
// ============================================================

#include "EvidenceJson.h"

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace Ksword::Evidence::Stix
{
    // IndicatorKind：IOC 种类。
    enum class IndicatorKind
    {
        Ipv4,     // IPv4 地址。
        Ipv6,     // IPv6 地址。
        Domain,   // 域名。
        Url,      // 网址。
        File,     // 文件：value 为路径，hashes 为哈希。
        Registry, // 注册表：value 为键路径，valueName 为值名。
        Mutex     // 互斥体名称。
    };

    // Indicator：一条 IOC。
    struct Indicator
    {
        IndicatorKind kind = IndicatorKind::Domain; // 种类。
        std::string value;                          // 内容，含义见 IndicatorKind。
        std::string valueName;                      // 注册表值名，可空。
        std::string md5;                            // 文件哈希，小写十六进制，可空。
        std::string sha1;                           // 同上。
        std::string sha256;                         // 同上。
        std::string note;                           // 说明，例如涉及的进程，可空。
        std::uint64_t first = 0;                    // 第一次出现的时间，FILETIME；0 表示未知。
    };

    // Technique：一项 ATT&CK 技术。
    struct Technique
    {
        std::string id;   // 编号，例如 T1547.001。
        std::string name; // 英文名。
    };

    // BundleInput：生成 STIX 包所需的内容。
    struct BundleInput
    {
        std::string title;                     // 报告标题。
        std::uint64_t created = 0;             // 生成时间，FILETIME。
        bool malicious = false;                // 判定为高危时为 true，指标类型写 malicious-activity，否则写 anomalous-activity。
        std::vector<Indicator> indicators;     // IOC。
        std::vector<Technique> techniques;     // ATT&CK 技术。
        std::function<std::string()> newUuid;  // 生成一个小写 UUID。
    };

    // BuildStixBundle：生成 STIX 2.1 的 bundle 对象：来源身份、每条 IOC 一个 indicator、每项技术一个 attack-pattern、
    // 一个把它们列在一起的 report。没有可用内容的 IOC（例如没有哈希的文件）会跳过。
    JsonValue BuildStixBundle(const BundleInput& input);

    // StixPattern：一条 IOC 的匹配式；无法表达时返回空串。
    std::string StixPattern(const Indicator& indicator);

    // BuildIndicatorCsv：生成 CSV 文本（UTF-8 带 BOM，CRLF 换行）。
    // 列：type、value、value_name、md5、sha1、sha256、first_seen_utc、note。
    // 以 = + - @ 开头的内容前面加单引号，避免在表格软件里被当成公式执行。
    std::string BuildIndicatorCsv(const std::vector<Indicator>& indicators);
}
