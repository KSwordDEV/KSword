#pragma once

#include "RuleExpression.h"
#include "BehaviorPresetFields.h"
#include "SandboxBehaviorRules.h"
#include "SourceRules.h"

#include <array>
#include <filesystem>
#include <map>
#include <optional>
#include <set>

#include "../../../shared/evidence/ApiMonitorClue.h"

namespace Ksword::BehaviorAnalysis::Rules {

inline constexpr wchar_t ApiPresetProfilePath[] = L"profiles/behavior_analysis_api_rules.json";

struct ArchivedApiMemoryWriteReturn {
    bool returned;
    std::uint32_t statusCode;
};

// 调用方须先验证 Stored 封装、原包分类和导入尾记。此投影不读文件或调用目标。
struct ArchivedApiObservation {
    std::uint64_t rawSequence; // Stored 行标识，与样本 UUID 一起引用。
    std::uint64_t sourceSequence; // API Monitor 原始归档行号。
    std::string_view api; // 经校验的精确导出名。
    std::string_view family; // 经校验的 API 线索类别。
    // 仅授权输入且有明确返回标记时，从同一原包投影。缺失时保留分类，不补造返回结论。
    std::optional<ArchivedApiMemoryWriteReturn> memoryWriteReturn = std::nullopt;
    ApiPresetEvidence evidence{}; // 同一原包的独立协议及有效位，旧调用方缺省为未知。
};

struct ApiPresetBehavior {
    std::string ruleId; // 行为规则版本；独立于原分类规则。
    std::string evidence; // 证据强度，而非目标身份、效果、意图或覆盖结论。
    std::string summary; // 规则文件中的默认释义。
    std::string summaryZh; // 可选的中文释义。
    std::string sourceId; // 空值为原自有规则；导入规则保留原来源身份。
    std::string sourceVersion; // 来源规则文件内嵌版本，不冒充发行日期。
    std::string sourceRuleId; // 原始规则 ID，不能用翻译标题代替。
    std::string sourceFileSha256; // 固定来源原字节摘要。
    std::string sourceScope; // 实际支持的事件分支及规范化契约。
    Evidence::JsonValue sourceMetadata; // 保留已加载 source 全对象，含原文、事件范围及后续来源字段。
    std::string title, titleZh; // 产品显示名称；来源原名称仍保留在sourceMetadata.originalRule。
    Evidence::JsonValue basis; // 本行实际读取的原条件依据，拥有文本；旧行为默认null，不借用投影生命周期。
};

struct ApiPresetMatch {
    std::string ruleId; // 本轮冻结的规则 ID，结果拥有该文本。
    std::uint64_t rawSequence;
    std::uint64_t sourceSequence;
    std::string api; // 结果拥有数据，不引用下一次扫描的输入。
    std::optional<ApiPresetBehavior> behavior = std::nullopt; // 释义引用同一原包坐标。
    std::vector<ApiPresetBehavior> behaviors; // 同一原包全部确定命中；不按分类首条丢弃独立沙箱规则。
    Evidence::JsonValue diagnostics; // 原引擎三值计数及有界原因示例；null表示未配置原引擎。
};

enum class ApiPresetError { None, InvalidInput, InvalidPreset, EvaluationFailed };
enum class ApiPresetProfile { Grouped, ByCategory }; // 汇总或按实际配置目录细分单事件线索。

struct ApiPresetDefinition {
    ApiPresetBehavior description; // 目录和命中共用的规则说明。
    std::string predicate; // 规则文件中的 UTF-8 谓词。
    PreparedPredicate prepared; // 装载时校验，分段时复用。
    bool enabled = true; // 规则选择器：false 表示被 disabledRules/disabledSources 停用，留在目录里但不求值。
};

struct SandboxRuleDisplayText {
    std::string title, titleZh; // 产品双语名称；不参与原规则身份和求值。
    std::string summary, summaryZh; // 产品双语说明；来源原文保留在原规则中。
};

struct ApiPresetDatabase {
    std::string presetSet; // 本次加载的规则版本。
    std::string sourceSha256; // 实际解析文件字节的 SHA-256（小写十六进制）；加载失败为空，本轮冻结。
    std::string error; // 加载失败的诊断；成功时为空。
    // warnings：加载通过但需要提醒的诊断码，例如 rules-profile-ambiguous-family/<分组>/<分类>
    //（同一分类被多条分类规则同时匹配，求值时按文件里先出现的一条处理）。不影响规则运行。
    std::vector<std::string> warnings;
    std::array<std::vector<ApiPresetDefinition>, 2> profiles; // 汇总、细分两个回放配置。
    std::vector<ApiPresetDefinition> behaviorRules; // 同一观测按文件顺序保留全部命中，首条另供兼容摘要。
    std::string expressionProfile = "predicate-expr-v2"; // 旧规则文件未声明时保持原准入。
    std::vector<ApiPresetDefinition> sandboxRules; // 外置来源规则独立加载，逐条全求值并保留源身份。
    std::shared_ptr<const std::vector<SandboxBehaviorRulePtr>> sandboxOriginalRules; // 准备一次，数据库副本共享不可变列表。
    Evidence::JsonValue sandboxOriginalSource; // 原文组来源，不含逐行重复的完整规则列表。
    std::set<std::string> sandboxOriginalRuleIds; // 同来源原ID优先，兼容转换不能重复发布或回退未知结果。
    std::shared_ptr<const SourceRuleDatabase> sourceRules; // Sigma/YARA source IR, frozen beside the legacy profile.
    std::map<std::string, SandboxRuleDisplayText, std::less<>> sandboxDisplayText; // 以原ID索引的显示文案，随数据库冻结。
    // 以原ID索引的产品级别：来源规则为专用沙箱编写，把普通联网、查询系统信息也标成中高级别；
    // 桌面机器上这些只是观察，由规则文件下调，条件与来源身份不变。
    std::map<std::string, std::string, std::less<>> sandboxSeverity;
    // 规则选择器（RuleSelection.h）：规则文件根对象上的 disabledRules / disabledSources。
    // sandboxOriginalRules 与 sourceRules 只含启用的规则（求值用）；完整列表另存，供目录显示与缓存比对。
    std::shared_ptr<const std::vector<SandboxBehaviorRulePtr>> sandboxOriginalCatalog; // 全部原规则（含停用）。
    std::shared_ptr<const SourceRuleDatabase> sourceRulesLoaded; // 实际读到的完整来源包（含停用）。
    std::vector<std::string> disabledRules; // 文件里写的停用规则 ID（去重、保持文件顺序、已去掉分类规则）。
    std::vector<std::string> disabledSources; // 文件里写的停用来源 ID（去重、保持文件顺序）。
    std::size_t disabledRuleCount = 0; // 因停用而不运行的规则条数（含来源规则包）。
};

// 输入冻结数据库及原身份，返回产品显示文本；未配置覆盖时逐字段沿用来源原文，不改身份或条件。
SandboxRuleDisplayText SandboxOriginalDisplayText(const ApiPresetDatabase& database, const SandboxRuleIdentity& identity);

// 调用方拥有的一份内容缓存；每次仍读实际文件原字节，字节改变才重新准备规则。
// 不以mtime代替内容身份，不注册全局缓存，也不在加载失败时借旧规则充当成功。
class ApiPresetLoadCache {
public:
    ApiPresetLoadCache() = default; // 由同一调用方串行使用；可复制事务快照。
private:
    std::shared_ptr<const std::string> bytes;
    std::shared_ptr<const ApiPresetDatabase> database;
    friend std::shared_ptr<const ApiPresetDatabase> LoadApiPresetDatabase(const std::filesystem::path&, ApiPresetLoadCache&, bool, const std::filesystem::path&);
};

std::shared_ptr<const ApiPresetDatabase> LoadApiPresetDatabase(ApiPresetLoadCache& cache,
    const std::filesystem::path& offlineSource = {}); // 仅显式离线分析指定本地来源，空路径仍要求正式发布。
// 正式默认入口传requirePublishedSource=true；显式开发规则仍可读研究IR。
std::shared_ptr<const ApiPresetDatabase> LoadApiPresetDatabase(const std::filesystem::path& path,
    ApiPresetLoadCache& cache, bool requirePublishedSource = false, const std::filesystem::path& sourcePath = {});

// API/ETW/网络共用的单事件只读结果；没有原文组时为空，Unknown/不支持/预算计数可重叠。
struct SandboxOriginalAnalysis {
    std::vector<ApiPresetBehavior> behaviors; // 只有True；名称、原条件及依据拥有文本，全部命中按来源顺序保留。
    std::size_t unknownRules = 0;
    std::size_t unsupportedRules = 0;
    std::size_t budgetRules = 0;
    Evidence::JsonValue diagnostics; // 计数和有界原因/原ID示例，不逐Unknown复制原JSON。
};

// 事件只在调用期间借用；逐条消费共享原规则结果，仅保留True行为及有限诊断聚合，不保存全规则结果数组。
// 不补采、不跨事件合并、不执行来源代码；Unknown/unsupported/budget可重叠，仍按每条原规则计数。
SandboxOriginalAnalysis AnalyzeSandboxOriginalEvent(const ApiPresetDatabase& database, const SandboxRuleEvent& event);

// 同一全命中数据供 CLI 进度、归档和其它读侧投影，保留每条来源和双语说明。
Evidence::JsonValue ApiPresetBehaviorDocument(const ApiPresetBehavior& behavior);
Evidence::JsonValue ApiPresetBehaviorsDocument(std::span<const ApiPresetBehavior> behaviors);

// 读取应用目录下的规则文件，输出可在一次采样或回放期间冻结的已准备数据库。
ApiPresetDatabase LoadApiPresetDatabase();
ApiPresetDatabase LoadApiPresetDatabase(const std::filesystem::path& path, bool requirePublishedSource = false);
// 解析已读取/编辑的完整UTF-8原字节；沿用文件入口全部大小、模式和表达式校验，不读文件或启动采样。
// 返回库拥有规则与AST；摘要对应入参原字节，失败返回error且不发布部分规则。
ApiPresetDatabase ParseApiPresetDatabase(std::string_view bytes);
// 用运行时实际字段或已准备规则枚举目录，无须复制规则定义。
std::span<const FieldBinding> ApiPresetFields(bool behavior);
std::span<const ApiPresetDefinition> ApiClassificationPresets(const ApiPresetDatabase& database, ApiPresetProfile profile);

struct ApiPresetReport {
    ApiPresetError error = ApiPresetError::None;
    std::uint64_t importedRows = 0; // 归档读端核对的线索总数，不代表采集覆盖。
    std::size_t analyzedRows = 0; // 此次实际分析的窗口。
    std::vector<ApiPresetMatch> matches;
};

// 按单条已归档观测分类，有经验证返回证据时可附加行为释义。
// 默认按内存操作和线程控制汇总，也可按线索类别细分。
// 每条线索保留原始输入顺序及两套序号，坏输入不会发布部分命中。
ApiPresetReport AnalyzeArchivedApiPresets(const ApiPresetDatabase& database, std::span<const ArchivedApiObservation> rows,
    std::uint64_t importedRows, ApiPresetProfile profile = ApiPresetProfile::Grouped);

// 已获严格读回的一页。采样内两套序号均须递增，但计划、非线索原包或分页可能造成跳号。
// 页为空时仍可返回成功。verifiedClueRows 仅表示此次归档扫描确认的线索总数。
ApiPresetReport AnalyzeVerifiedApiPresetPage(const ApiPresetDatabase& database, std::span<const ArchivedApiObservation> rows,
    std::uint64_t verifiedClueRows, ApiPresetProfile profile = ApiPresetProfile::Grouped);

// 仅在检查点发布成功后传入原样回读的一批连续原包，含非线索包，不含计划和尾记。
// 两套序号从检查点的 planRawSequence 和 previousSourceSequence 各加 1 开始；段号由调用方保留。
// 使用实时跟随的已加载分类；无命中是成功，失败不发布部分匹配，也不改变已提交原包。
ApiPresetReport AnalyzeCommittedApiPresetBatch(const ApiPresetDatabase& database,
    std::span<const ks::winapi_monitor::ApiMonitorEventPacket> packets,
    std::uint64_t planRawSequence, std::uint64_t previousSourceSequence,
    std::span<const Evidence::ApiStackNamesPtr> stackNames = {}) noexcept;
ApiPresetReport AnalyzeCommittedApiPresetBatch(const ApiPresetDatabase& database,
    std::span<const Evidence::ArchivedApiMonitorClue> rows,
    std::uint64_t planRawSequence, std::uint64_t previousSourceSequence) noexcept;

} // namespace Ksword::BehaviorAnalysis::Rules
