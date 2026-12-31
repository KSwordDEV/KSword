#pragma once

// 行为分析“行为规则”页的共享状态与模块间函数声明。
// 只在以下两个源文件之间使用：
//   BehaviorRulesPage.cpp（窗口过程、布局、规则表与详情、右键/更多菜单、ShowBehaviorAnalysisRule）
//   BehaviorRulesPageCommands.cpp（读取、应用、恢复默认、放弃、导入导出、编辑条件、接收后台结果）
// 后台数据处理在 BehaviorRulesCatalog.cpp。

#include "BehaviorRulesCatalog.h"
#include "../../Ui/AsyncTask.h"
#include "../../Ui/MessageBar.h"
#include "../../Ui/ParameterWorkspace.h"
#include "../../Ui/VirtualListView.h"

#include <cstddef>
#include <exception>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis::behavior_rules {

// 控件 ID 与命令 ID（按钮、遮罩按钮、消息条动作、右键与“更多”菜单共用）。
enum : int {
    kReload = 58901,   // 重新读取
    kEditCondition,    // 编辑条件…
    kApply,            // 应用修改
    kDiscard,          // 放弃修改
    kRestore,          // 恢复默认
    kMore,             // 更多…
    kFilter,           // 筛选框
    kList,             // 规则表
    kFields,           // 规则详情字段视图
    kRawEditor,        // 原文编辑框（高级）
    kStatusLine,       // 动作旁的状态行
    kMessageBar,       // 操作结果消息条
    kOverlay,          // 规则表遮罩（读取中 / 读取失败 / 空）
    kSummary,          // 规则文件摘要
    kChooseRulesFile,  // 选择规则文件…
    kExportRules,      // 导出当前规则…
    kExportDraft,      // 导出草稿…
    kToggleRaw,        // 查看原文 / 返回规则表
    kChooseSupport,    // 选择支持清单…
    kCopyRuleId        // 复制规则 ID
};

// 后台文件事务完成的回投消息。
inline constexpr UINT kRulesLoaded = WM_APP + 1012;
// 行为规则页窗口类名；ShowBehaviorAnalysisRule 用它核对窗口身份。
inline constexpr wchar_t kRulesPageClass[] = L"KswordLight.BehaviorRulesPage";

// RulesOverlayState 是规则表遮罩当前显示的内容。
enum class RulesOverlayState { Hidden, Loading, Failed, Empty };

// RulesPage 是行为规则页的全部界面状态；WM_NCCREATE 创建，WM_NCDESTROY 释放。
struct RulesPage {
    HWND hwnd = nullptr;            // 页面窗口。
    HWND summary = nullptr;         // 规则文件路径、版本与条数。
    HWND reload = nullptr;          // 重新读取。
    HWND editCondition = nullptr;   // 编辑条件…
    HWND apply = nullptr;           // 应用修改（主动作）。
    HWND discard = nullptr;         // 放弃修改。
    HWND restore = nullptr;         // 恢复默认。
    HWND more = nullptr;            // 更多…（原文、选择/导出文件、支持清单）。
    HWND statusLine = nullptr;      // 动作旁的状态行：灰显原因或未应用提示。
    HWND messageBar = nullptr;      // 操作结果消息条。
    HWND filter = nullptr;          // 筛选框。
    HWND overlay = nullptr;         // 规则表遮罩。
    HWND fields = nullptr;          // 右侧规则详情字段视图。
    HWND editor = nullptr;          // 草稿原文编辑框；规则表视图下隐藏，仍是唯一草稿。
    HWND tooltip = nullptr;         // 悬停释义。
    Ui::VirtualListView list;       // 规则表：名称 / 类别 / 来源 / 状态。
    std::unique_ptr<Ui::AsyncSnapshotTask<RuleCatalog>> task; // 唯一的规则文件后台槽。
    std::vector<RuleEntry> entries;       // 规则表当前条目（规则文件 + 来源规则包），与表格行一一对应。
    std::vector<RuleEntry> sourceEntries; // 来源规则包条目缓存；应用后重读规则文件时沿用。
    std::wstring sourceNote;              // 来源规则包说明（条数或失败原因）。
    std::wstring fileSummary;             // 最近一次成功读取的规则文件摘要。
    std::wstring summaryText;             // 摘要标签当前全文（同时作为悬停提示）。
    std::wstring profilePath;             // 实际使用的规则文件（exe 同目录 profiles）。
    std::wstring supportPath;             // 用户选择的支持清单（旧格式规则文件用）。
    std::wstring defaultPath;             // 出厂默认副本路径。
    std::string baseline;                 // 最近读到的规则文件原字节，应用时检查外部修改。
    bool baselineKnown = false;           // 是否确知规则文件当前内容（读到了或确知不存在）。
    bool baselineExists = false;          // 最近一次读取时规则文件是否存在。
    bool defaultExists = false;           // 出厂默认副本是否存在。
    bool usesSupportCatalog = false;      // 当前规则文件是否为需要支持清单的旧格式。
    bool rulesValid = false;              // 规则表里的规则文件条目来自一次成功读取。
    std::wstring loadProblem;             // 最近一次读取失败的结论。
    std::wstring loadAdvice;              // 读取失败时的建议。
    bool parseError = false;              // 失败原因是内容有误。
    bool loading = false;                 // 正在读取（显示读取中遮罩）。
    bool draftDirty = false;              // 草稿与规则文件不同（有未应用的修改）。
    bool settingDraft = false;            // 程序写入草稿时为 true，忽略这次 EN_CHANGE。
    bool rawView = false;                 // 正在查看原文（高级）。
    bool rawEdited = false;               // 原文被直接修改过，规则表无法逐条标注。
    bool retiring = false;                // 页面正在被宿主回收。
    std::map<std::wstring, std::wstring> pendingEdits; // 行键 → 未应用的新条件。
    std::size_t editRevision = 0;         // 草稿修改代次；变化后详情需要重画。
    std::wstring shownKey;                // 详情当前显示的行键。
    std::size_t shownRevision = 0;        // 详情显示时的修改代次。
    std::string pendingShowRule;          // 读取完成后要定位的规则 ID（来自 ShowBehaviorAnalysisRule）。
    RulesOverlayState overlayState = RulesOverlayState::Hidden; // 遮罩当前内容。
    std::wstring overlayDetail;           // 遮罩当前的说明文字（失败原因变化时重设）。
    std::wstring restoreTip;              // “恢复默认”当前的悬停提示（灰显时写原因），不变时不重设。
};

// ---- BehaviorRulesPage.cpp ----

// SelectedRuleIndex 返回选中行对应的条目下标；没有选中返回空。
std::optional<std::size_t> SelectedRuleIndex(const RulesPage& page);
// SelectedRule 返回选中的条目；没有选中返回空指针。
const RuleEntry* SelectedRule(const RulesPage& page);
// ReinstallRuleRows 按条目与未应用修改重建表格行，重新筛选并恢复选择。
void ReinstallRuleRows(RulesPage& page, const std::wstring& selectKey);
// SelectRuleById 按规则 ID 选中并滚动到该行（必要时清除筛选、退出原文视图）；找不到返回 false。
bool SelectRuleById(RulesPage& page, const std::string& ruleId);
// UpdateRuleDetails 刷新右侧详情；force=false 时选择与修改都没变就不重画。
void UpdateRuleDetails(RulesPage& page, bool force);
// UpdateRuleControls 刷新按钮可用性与状态行。
void UpdateRuleControls(RulesPage& page);
// UpdateRulesSummary 刷新规则文件摘要。
void UpdateRulesSummary(RulesPage& page);
// UpdateRulesOverlay 按读取状态显示读取中、读取失败或空态遮罩。
void UpdateRulesOverlay(RulesPage& page);
// LayoutRulesPage 按客户区排布控件。
void LayoutRulesPage(RulesPage& page);
// SetRawView 切换原文视图与规则表视图。
void SetRawView(RulesPage& page, bool raw);
// ShowRulesMessage 在消息条显示一次操作结果；actionId 非 0 时带动作按钮。
void ShowRulesMessage(RulesPage& page, Ui::MessageLevel level, const std::wstring& text,
    int actionId = 0, const std::wstring& actionText = {});

// ---- BehaviorRulesPageCommands.cpp ----

// RuleEditorText 读取草稿编辑框完整文字。
std::wstring RuleEditorText(HWND editor);
// ReloadRules 重新读取规则文件；includeSourceRules 为 true 时同时读取来源规则包。
void ReloadRules(RulesPage& page, bool includeSourceRules);
// ApplyRules 确认后校验草稿并写入规则文件。
void ApplyRules(RulesPage& page);
// RequestRestoreDefault 确认后用出厂默认副本覆盖规则文件。
void RequestRestoreDefault(RulesPage& page);
// DiscardRuleDraft 确认后放弃未应用的修改。
void DiscardRuleDraft(RulesPage& page);
// ChooseRulesFile 选择一份规则文件载入草稿（应用后写回规则文件位置）。
void ChooseRulesFile(RulesPage& page);
// ExportRules 导出当前规则文件（draft=false）或未应用草稿（draft=true）。
void ExportRules(RulesPage& page, bool draft);
// ChooseSupportCatalog 为旧格式规则文件选择支持清单并重新读取。
void ChooseSupportCatalog(RulesPage& page);
// EditSelectedRuleCondition 用条件编辑器修改选中规则的条件（写入草稿，不写文件）。
void EditSelectedRuleCondition(RulesPage& page);
// HandleRuleEditorChange 处理草稿编辑框 EN_CHANGE。
void HandleRuleEditorChange(RulesPage& page);
// ReceiveRules 接收后台事务结果并发布到页面。
void ReceiveRules(RulesPage& page, std::optional<RuleCatalog>&& result, std::exception_ptr error);

} // namespace Ksword::Features::BehaviorAnalysis::behavior_rules
