#pragma once

#include "SandboxBehaviorRules.h"
#include "../../../shared/evidence/EvidenceJson.h"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Ksword::BehaviorAnalysis::Rules {

namespace source_rule_detail { struct Plan; struct VerifiedReleaseFiles; }

// 离线转换的来源数据与旧API配置分开冻结，不加载上游解析器或运行时。
struct SourceRule {
    std::string ruleId, kind; // 产品规则ID和sigma/yara-bytes种类，均区分大小写。
    std::string title, titleZh, summary, summaryZh; // 来源显示文案，不参与求值。
    Evidence::JsonValue source, ast; // 原来源元数据和原IR，供详情追溯。
    std::vector<std::string> fields; // Sigma声明的字段集合，不代表事件已采到值。
    struct ByteString {
        std::string id, hex; // YARA字符串ID和原十六进制模式。
        bool ascii = true; // 是否扫描原字节形式。
        bool wide = false; // 是否扫描逐字节插入零的wide形式。
        bool nocase = false; // 是否使用YARA的ASCII大小写折叠。
        bool fullword = false; // 是否要求两侧不存在ASCII字母或数字。
    };
    std::vector<ByteString> strings; // 原字符串声明，保持原顺序和修饰符。
    std::shared_ptr<const source_rule_detail::Plan> prepared; // 装载期校验的只读求值计划。
};

struct SourceRuleDatabase {
    std::string profile, sourceSha256, error; // 实际profile、完整原字节SHA和明确装载失败原因。
    std::vector<SourceRule> rules; // 只有整库校验成功才发布，不静默丢弃无效行。
    std::uint64_t unsupported = 0; // 上游inventory声明的不支持数量，不是本事件求值结果。
    std::shared_ptr<const std::string> bytes; // 实际读取并解析的原字节，准备及缓存共享，避免再复制整包。
    std::string releaseManifestSha256; // 正式manifest完整原字节SHA；显式研究IR为空。
    Evidence::JsonValue releaseManifest; // 无隔离正文的正式库存、原文引用与发布统计。
    // 仅整包通过后保存必需文件身份。续页仍从本次描述符目录实读所有文件。
    std::shared_ptr<const source_rule_detail::VerifiedReleaseFiles> releaseFiles;
    // 仅完整加载的冻结库带有实计值。手工构造的规则子集保持空值并按实际内容计数。
    std::optional<std::size_t> preparedSigmaCount;
    bool hasImageLoadRules = false; // 仅在 preparedSigmaCount 已设置时有效，旧进程规则包可跳过映像事件。
    bool hasFileEventRules = false; // 旧规则包保持对文件事件的原有不适用判定。
    bool hasRegistrySetRules = false; // 完整规则包中实际准备的 registry_set 类别。
};

struct SourceRuleMatch {
    std::string ruleId, kind, title, titleZh, sourceId, sourceRuleId; // 同一冻结规则的显示及来源身份。
    Truth truth = Truth::Unknown; // 只有完整求值确认后才能成为True/False。
    std::string reason; // unknown-field、budget、unsupported-*或装载错误，不把失败冒充未命中。
    Evidence::JsonValue source, basis; // 拥有型来源元数据及本次实际读取的条件依据。
    std::size_t workUsed = 0; // 本规则实际消耗的节点、查找、模式及字节比较工作量。
    // 按原 basis 的真字符串顺序分组。逻辑或整数条件不产生跨度。
    struct ByteHit {
        std::string stringId;
        std::size_t offset = 0, bytes = 0;
        bool wide = false;
        std::size_t patternIndex = 0; // 绑定同一冻结规则内的原声明，不按显示名重找。
    };
    std::vector<ByteHit> byteHits;
    struct OccurrenceCheck {
        std::size_t reported = 1; // 包含原求值已确认的首处。
        std::size_t workUsed = 0; // 仅续查消耗，原 AST 预算记录保持原值。
        std::string_view reason; // 空表示该已访问字符串的可选编码均已查完。
    };
    std::vector<OccurrenceCheck> occurrenceChecks;
};

// 限制一次快照分析额外产生的记录和工作量。首处始终来自既有求值，不占附加条数。
struct SourceOccurrenceBudget {
    static constexpr std::size_t MaxPerString = 256;
    static constexpr std::size_t MaxAdditionalHits = 4096;
    static constexpr std::size_t MaxAdditionalWork = 16 * 1024 * 1024;
    std::size_t perString = 0;
    std::size_t remainingHits = MaxAdditionalHits;
    std::size_t remainingWork = MaxAdditionalWork;
};

// 从指定文件读取并严格准备完整包；返回对象的error非空时禁止使用其规则。
std::shared_ptr<const SourceRuleDatabase> LoadSourceRuleDatabase(const std::filesystem::path& path);
// 每次实际读文件；requirePublished用于正式默认入口，拒研究IR替代发布描述符。
// 显式开发文件默认false；缺失/变化/失效不借旧成功库。
std::shared_ptr<const SourceRuleDatabase> LoadSourceRuleDatabase(const std::filesystem::path& path,
    const std::shared_ptr<const SourceRuleDatabase>& previous, bool requirePublished = false);
// 从当前EXE同目录profiles读取；不查询目标进程、不更新运行中的冻结库。
std::shared_ptr<const SourceRuleDatabase> LoadSourceRuleDatabase();

// RecountSourceRuleCategories：
// - 作用：规则选择器去掉停用规则后，按剩下的规则重算 preparedSigmaCount 与三个事件类别标志，
//   使“某类事件没有规则可用”的快速判断跟着停用走；preparedSigmaCount 原本为空时保持为空；
// - 传入/传出 database：已去掉停用规则的副本。
void RecountSourceRuleCategories(SourceRuleDatabase& database);

// 返回紧凑正式发布统计与manifest身份；研究IR返回null，不给每事件复制完整库存。
Evidence::JsonValue DescribeSourceRuleRelease(const SourceRuleDatabase& database);

// 输入单条规则视图；统一核对原ETW或带双引用的显式关联来源，不访问现场。
bool IsSourceProcessStartEvent(const SandboxRuleEvent& event);
// 映像加载只认原 ETW image.load，不接受进程启动的关联来源。
bool IsSourceImageLoadEvent(const SandboxRuleEvent& event);
// 仅原 Kernel-File 专用新建事件可进入 file_event。旧档缺描述符时不求值任何条件。
Truth SourceFileCreationEligibility(const SandboxRuleEvent& event);
// 仅同条已确认成功的 SetValueKey 进入条件树。不确定的操作或结果不参与否定。
Truth SourceRegistrySetEligibility(const SandboxRuleEvent& event);

// 逐规则核对 logsource、三个 Known 身份及 eligible。各事件类型互不代用。
// 映像加载、文件创建与注册表值设置分别只支持 ImageLoaded、TargetFilename、TargetObject。
// 缺字段保持Unknown，显式Null、已知空文本和未采字段互不替代。
std::vector<SourceRuleMatch> AnalyzeSourceEvent(const SourceRuleDatabase& database,
    const SandboxRuleEvent& event, std::size_t workLimit = MaxPredicateWork);

// 历史读侧只保留确定命中的完整依据。原因按未知规则计，字段按这些规则实际读到的未知比较计。
struct SourceEventSummary {
    std::vector<SourceRuleMatch> hits;
    std::size_t falseRules = 0, unknownRules = 0, budgetRules = 0, unsupportedRules = 0;
    std::map<std::string, std::size_t> unknownReasons;
    std::map<std::pair<std::string, Quality>, std::size_t> unknownComparisons;
    std::size_t unknownComparisonsOmitted = 0; // 超过32组或字段名超过MaxKeyBytes的比较次数。
};

SourceEventSummary SummarizeSourceEvent(const SourceRuleDatabase& database,
    const SandboxRuleEvent& event, std::size_t workLimit = MaxPredicateWork);

// 只判断调用方提供的已核验内容字节；预算按每条规则实际工作计费，不生成API或执行事实。
// span本身不含缺页/完整范围身份，调用方负责保留归档坐标及完整性，不据局部False推断全范围。
// 整数读取以本次 span 首字节为偏移零，越界返回未知，不访问原文件或进程。
// 任意分支含file-size的规则整条Unknown/file-size-requires-complete-file，不以选区长度冒充文件长度。
std::vector<SourceRuleMatch> AnalyzeSourceMemory(const SourceRuleDatabase& database,
    std::span<const std::uint8_t> bytes, std::size_t workLimit = 4 * 1024 * 1024);

struct SourcePairIndexStats {
    std::string_view status = "disabled";
    std::size_t indexedBytes = 0, buildWorkUsed = 0;
    std::uint64_t lookupWorkUsed = 0, excludedEncodings = 0;
};

// 借用本次分析期间不变的完整选区。位表仅能证明某相邻对不存在，不能证明命中。
class SourcePairIndex {
public:
    static constexpr std::size_t InputLimit = 64 * 1024 * 1024;
    static constexpr std::size_t BuildWorkLimit = 2 * (InputLimit - 1);
    static constexpr std::size_t TableBytes = 2 * 65536 / 8; // 原文和 ASCII Fold 各一张位表。
    explicit SourcePairIndex(std::span<const std::uint8_t> bytes, const std::function<bool()>& shouldCancel = {});
    const SourcePairIndexStats& stats() const { return stats_; }
    bool covers(std::span<const std::uint8_t> bytes) const;
    bool excludes(std::uint8_t first, std::uint8_t second, bool nocase);
private:
    std::span<const std::uint8_t> input_;
    std::vector<std::uint64_t> bits_;
    SourcePairIndexStats stats_;
};

// 借用同一冻结库的单条规则，直接返回拥有型结果；归档调用方可在规则之间取消，无需复制规则库。
SourceRuleMatch AnalyzeSourceMemoryRule(const SourceRuleDatabase& database, const SourceRule& rule,
    std::span<const std::uint8_t> bytes, std::size_t workLimit = 4 * 1024 * 1024, bool retainByteHits = false,
    SourceOccurrenceBudget* occurrences = nullptr, SourcePairIndex* index = nullptr);

// 调用方必须提供同次完整且已校验的raw-file原字节，span偏移零为文件开头。
// file-size以bytes.size()求值，字符串、整数读取、三值和预算沿用相同执行体；不读取文件或采集现场。
SourceRuleMatch AnalyzeSourceFileRule(const SourceRuleDatabase& database, const SourceRule& rule,
    std::span<const std::uint8_t> bytes, std::size_t workLimit = 4 * 1024 * 1024, SourcePairIndex* index = nullptr);

// 由已核验的条件树决定；包括嵌套在否定、量词和其它分支中的文件长度条件。
bool SourceRuleRequiresCompleteFile(const SourceRule& rule);

} // namespace Ksword::BehaviorAnalysis::Rules
