#pragma once

// 行为规则页的后台数据层：读取规则文件并整理成规则表条目，验证并应用草稿，
// 恢复出厂默认规则，导出规则文件，以及在草稿原文里定位某条规则的条件字符串。
// 这里的函数都不访问窗口，可以在后台线程执行；规则求值与规则文件格式保持不变，
// 校验一律交给正式规则加载器（ParseApiPresetDatabase）。

#include "../../Core/Win32Lean.h"
#include "../../Ui/FieldListView.h"

#include <cstddef>
#include <string>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis::behavior_rules {

// 规则文件的大小上限，与正式加载器一致（4 MiB）。
inline constexpr std::size_t kProfileBytes = 4 * 1024 * 1024;

// RuleListKind 标记规则在 JSON 中所属的列表，用于在草稿原文里定位它的条件。
enum class RuleListKind {
    None,              // 不可在此编辑条件（沙箱原版规则、来源规则、未支持条目）。
    ProfileGrouped,    // profiles.grouped
    ProfileByCategory, // profiles.by-category
    BehaviorRules,     // behaviorRules
    SandboxRules       // sandboxRules
};

// RuleEntry 是规则表的一行及其详情字段。
struct RuleEntry {
    std::wstring key;               // 行稳定键（类别/来源/规则 ID），刷新后按它恢复选择。
    std::vector<std::string> ids;   // 可用于定位的规则 ID（规则 ID、原规则 ID），UTF-8。
    std::string ruleId;             // JSON 里的 ruleId（编辑条件时用来定位）。
    RuleListKind list = RuleListKind::None; // 所属 JSON 列表。
    bool editable = false;          // 条件能否在此编辑。
    std::wstring lockedReason;      // 不能编辑时的原因。
    std::wstring name;              // 名称列。
    std::wstring category;          // 类别列。
    std::wstring source;            // 来源列。
    std::wstring state;             // 状态列（不含未应用修改；页面另行标注）。
    std::vector<Ui::FieldGroup> fields; // 右侧详情字段。
};

// RuleCatalog 是一次后台文件事务（读取、导入、应用、恢复、导出）的结果。
struct RuleCatalog {
    enum class Operation { Read, Import, Apply, Restore, Export };
    Operation operation = Operation::Read;  // 事务类型；完成时页面按它决定如何发布。
    std::vector<RuleEntry> entries;         // 规则文件里的规则（读取成功时）。
    std::vector<RuleEntry> sourceEntries;   // Sigma/YARA 等来源规则包里的规则（只读）。
    bool sourceLoaded = false;              // 本次是否读取了来源规则包（未读取时页面沿用上一次结果）。
    std::wstring sourceNote;                // 来源规则包的条数或读取失败原因。
    std::wstring summary;                   // 规则文件摘要：版本与条数。
    std::wstring message;                   // 本次操作的结果文案（成功或失败）。
    bool failed = false;                    // message 描述的是失败。
    std::wstring loadProblem;               // 规则文件读取失败的结论（空表示读取成功）。
    std::wstring loadAdvice;                // 读取失败时用户能做什么。
    bool parseError = false;                // 失败原因是内容有误（文件能读到）。
    std::wstring path;                      // 本次读取或写入的规则文件路径。
    std::string bytes;                      // 读到的原字节；导出与覆盖前比对使用。
    std::wstring draft;                     // 读到或导入的原文（UTF-16），用于替换草稿。
    bool fileExists = false;                // 规则文件是否存在。
    bool valid = false;                     // 规则文件是否被正式加载器完整接受。
    bool captured = false;                  // 是否读到了完整原字节（空文件也算）。
    bool replaceDraft = false;              // 导入成功读到文件时为 true，页面用 draft 替换草稿。
    bool applied = false;                   // 应用或恢复已经替换了规则文件。
    bool defaultExists = false;             // 出厂默认副本是否存在。
    bool usesSupportCatalog = false;        // 旧格式规则文件：需要“支持清单”说明未支持条目。
};

// ApplyRequest 是一次应用（或恢复默认）的冻结请求。
struct ApplyRequest {
    std::wstring path;          // 要覆盖的规则文件。
    std::wstring supportPath;   // 用户选择的支持清单（可空）。
    std::wstring defaultPath;   // 出厂默认副本路径。
    std::string baseline;       // 最近读到的规则文件原字节，用来发现其它程序的修改。
    bool baselineExists = false;// 最近一次读取时规则文件是否存在。
    std::string bytes;          // 要写入的新内容（UTF-8）。
    bool restoring = false;     // true：恢复默认（不再另存默认副本）。
};

// PredicateLocation 是条件字符串在草稿原文中的位置。
struct PredicateLocation {
    std::size_t begin = 0;  // 起始引号的位置（UTF-16 下标）。
    std::size_t end = 0;    // 结束引号之后的位置。
    std::wstring decoded;   // 解码后的条件文字。
};

// DefaultRulesPath 返回出厂默认副本路径（与规则文件同目录的 behavior_analysis_api_rules.default.json）。
std::wstring DefaultRulesPath(const std::wstring& profilePath);

// ReadRuleBytes 读取文件完整原字节；超过 limit 或读取不完整返回 false。
bool ReadRuleBytes(const std::wstring& path, std::size_t limit, std::string& bytes);

// DraftUtf8 把草稿严格编码为 UTF-8；空文字、无效字符或超过上限返回 false。
bool DraftUtf8(const std::wstring& text, std::string& bytes);

// LoadRuleCatalog 读取规则文件并整理成规则表条目。
// 入参：path 规则文件；supportPath 旧格式规则的支持清单（可空，空时自动查找）；
//       includeSourceRules 是否同时读取同目录的来源规则包（较慢，只在读取/重新读取时）。
RuleCatalog LoadRuleCatalog(const std::wstring& path, const std::wstring& supportPath, bool includeSourceRules);

// ApplyRuleDraft 校验草稿后原子替换规则文件；其它程序改过文件时拒绝覆盖。
// 第一次覆盖前，若出厂默认副本不存在，先把原文件另存为默认副本（与主程序一致）。
RuleCatalog ApplyRuleDraft(const ApplyRequest& request);

// RestoreDefaultRules 读取出厂默认副本并按应用流程覆盖规则文件。
RuleCatalog RestoreDefaultRules(ApplyRequest request);

// ExportRuleBytes 把规则原字节写到用户选择的位置（不加 BOM、不格式化）。
// 入参：sourcePath 非空时读取该文件作为内容，否则使用 bytes；draft 表示导出的是未应用草稿。
RuleCatalog ExportRuleBytes(const std::wstring& sourcePath, std::string bytes, const std::wstring& destination, bool draft);

// FindRulePredicate 在草稿原文里定位某条规则的条件字符串。
// 成功返回 true；失败返回 false，error 写原因（规则不存在、ID 重复、原文不是有效 JSON）。
bool FindRulePredicate(const std::wstring& draft, RuleListKind list, const std::string& ruleId,
    PredicateLocation& location, std::wstring* error);

} // namespace Ksword::Features::BehaviorAnalysis::behavior_rules
