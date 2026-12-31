#pragma once

#include "MemorySnapshotReader.h"
#include "../Rules/SourceRules.h"

#include <functional>
#include <map>

namespace Ksword::BehaviorAnalysis {

struct FileArtifact;

// 调用方沿既有后台任务提供取消位；本模块不创建线程、读取活进程或修改归档。
using ArchivedSourceRuleCancellation = std::function<bool()>;
inline constexpr std::size_t ArchivedSourceRuleWorkLimit = 4 * 1024 * 1024;

// CLI和Qt共享的拥有型内容分析结果；只有matches内的规则是确定内容命中。
struct ArchivedSourceRuleAnalysis {
    Evidence::JsonValue archive; // 原快照身份、范围、页坐标和来源计划，不含另行读取的字节。
    Evidence::JsonValue input; // 本次实际选区、完整性和所交字节的原页切片坐标，独立于原快照目录。
    ProjectResult selection{ProjectError::RecoveryRequired, 0, "source-memory-selection-not-started"}; // 权威选择器原回执，不受规则包错误改写。
    std::string profile; // 本轮冻结的自有来源IR版本。
    std::string sourceSha256; // 实际来源规则包完整原字节SHA，不替代快照SHA。
    Evidence::JsonValue sourceRelease; // 已核发布清单身份及导入/默认/隔离/不支持独立计数。
    std::string error; // 来源装载、内容求值或真实资源失败；非空时不得宣称分析完成。
    std::uint64_t inventoryUnsupportedRules = 0; // 来源包声明的未转换数量，不算作本轮已判断规则。
    std::size_t candidateRules = 0; // 冻结库中全部yara-bytes规则，无人为条数上限。
    std::size_t evaluatedRules = 0; // 实际调用自有内容求值器的规则数。
    std::size_t notMatchedRules = 0; // 仅本次完整选中范围内的False，不是进程或文件无害结论。
    std::size_t unknownRules = 0; // 包括缺页、预算、取消及尚未执行的规则。
    std::size_t budgetRules = 0; // 求值器明确报告预算耗尽的规则数。
    std::size_t workLimit = 0; // 实际逐规则工作预算，耗尽保持Unknown。
    bool canceled = false; // 任一取消检查命中后不再启动下一条规则。
    bool complete = false; // 全部候选规则已求值；预算Unknown仍独立保留。
    bool fileInput = false; // 只有严格归档的完整文件允许使用文件长度条件。
    std::map<std::string, std::size_t, std::less<>> unknownReasons; // 不截断原因计数，也不复制每条未命中规则原文。
    std::vector<Rules::SourceRuleMatch> matches; // 所有True的原source/basis和工作量，顺序与冻结库一致。
    Rules::SourcePairIndexStats pairIndex; // 显式请求时才建表。只返回统计，不跨文件或选区保留索引。
    struct FileRequiredCounts {
        std::size_t candidate = 0, evaluated = 0, matched = 0, notMatched = 0, budget = 0;
    } requiresCompleteFile; // 文件实算中需要完整文件的子集，未知含未求值项。
};

// 只消费ReadMemorySnapshot成功返回的同一快照和调用方已冻结的来源库。
// 默认使用原快照计划范围；需要子范围的调用方使用下方重载。
// span两端明确视作选中输入边界；选区内缺页或未访问部分一律Unknown，不能据局部否定发布True。
// 取消检查覆盖目录投影、权威选取前后及每条规则前后，单条规则内由既有workLimit约束。
// 每串保留数量 0 为原默认分析，1 只保留原首处；更大值仅供显式映像差异核对。
ArchivedSourceRuleAnalysis AnalyzeArchivedSourceMemory(const ArchivedMemorySnapshot& snapshot,
    std::uint64_t ordinal, const Rules::SourceRuleDatabase& database,
    const ArchivedSourceRuleCancellation& shouldCancel = {}, std::size_t workLimit = ArchivedSourceRuleWorkLimit,
    std::size_t occurrencesPerString = 0, bool usePairIndex = false);

// 输入真实选区，调用SelectMemorySnapshotBytes一次并将完整原字节交还selectedBytes供预览或导出复用。
// 失败不发布局部字节；选区外缺页仍在archive中保留，但不使完整选区的内容判断降为Unknown。
// 即使来源库装载失败，selection和selectedBytes仍独立保留权威选择结果，不再复制或重新选取字节。
ArchivedSourceRuleAnalysis AnalyzeArchivedSourceMemory(const ArchivedMemorySnapshot& snapshot,
    std::uint64_t ordinal, const Rules::SourceRuleDatabase& database,
    ks::cli::behavior_analysis::memory::Range range, std::string& selectedBytes,
    const ArchivedSourceRuleCancellation& shouldCancel = {}, std::size_t workLimit = ArchivedSourceRuleWorkLimit,
    std::size_t occurrencesPerString = 0, bool usePairIndex = false);

// 与独立 file rules 完全相同的归档选取和结果投影。只在终端、摘要及检查点全部核验后交付内容。
ProjectResult ReadArchivedSourceFile(const ProjectDocument& project, std::string_view sample, std::uint64_t ordinal,
    FileArtifact& artifact, const ArchivedSourceRuleCancellation& shouldCancel);
Evidence::JsonObject ArchivedSourceFileFields(const FileArtifact& artifact, std::string_view projectId,
    std::string_view sample, const ArchivedSourceRuleAnalysis& analysis);

// 只接受正式读取器返回的文件证据。未完整读取的文件保留原归档身份，不向规则引擎传入前缀。
ArchivedSourceRuleAnalysis AnalyzeArchivedSourceFile(const FileArtifact& artifact,
    const Rules::SourceRuleDatabase& database, const ArchivedSourceRuleCancellation& shouldCancel = {},
    std::size_t workLimit = ArchivedSourceRuleWorkLimit, bool usePairIndex = false);

Evidence::JsonValue ArchivedSourceRuleIndexDocument(const Rules::SourcePairIndexStats& stats);

// 两端复用同一文档，不由UI重建来源身份或将内容命中升级为执行或全进程结论。
Evidence::JsonValue ArchivedSourceRuleAnalysisDocument(const ArchivedSourceRuleAnalysis& analysis);

} // namespace Ksword::BehaviorAnalysis
