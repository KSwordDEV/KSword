#pragma once

#include "../Win32.h"
#include "../../../evidence/EvidenceJson.h"

#include <evntrace.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <memory>
#include <regex>

namespace ks::r3::monitor {

struct EtwEvent;

// 原 Qt MonitorDock v2 配置的无 Qt 投影。字段键、组内 AND、组间 OR 和
// invert 语义保持原约定；此处不定义另一种文件格式。
struct EtwSimpleFilter {
    bool enabled = true; // 本阶段是否应用简易条件。
    std::map<std::string, std::wstring> fields; // 原 simple_pre/simple_post 字段。
    std::vector<std::wstring> providers; // 原 providers 预设名单。
    std::vector<std::wstring> actions; // 原 actions 预设名单。
};

struct EtwFilterRuleGroup {
    bool enabled = true; // 当前组是否参与匹配。
    std::string stringMode = "regex"; // 原 string_mode 枚举文本。
    bool caseSensitive = false; // 字符串大小写策略。
    bool invert = false; // 反转整组匹配结果。
    bool detailVisibleOnly = false; // 详情仅匹配可见列。
    bool detailAllFields = true; // 详情匹配全部字段。
    std::vector<std::wstring> providerCategories; // 原 provider_categories。
    std::map<std::string, std::wstring> fields; // 原 fields 中的 key/value。
};

struct EtwFilterConfig {
    EtwSimpleFilter preSimple; // 采集保留前的简易条件。
    EtwSimpleFilter postSimple; // 仅影响显示的简易条件。
    std::vector<EtwFilterRuleGroup> preGroups; // 原 pre_groups。
    std::vector<EtwFilterRuleGroup> postGroups; // 原 post_groups。
};

// 字段描述来自 MonitorDock::etwFilterFieldDescriptorList；编辑器与导入共用。
struct EtwFilterFieldDescriptor {
    const char* key; // 配置中的稳定键。
    const wchar_t* label; // 原生编辑器的字段名称。
    bool numeric; // 是否只接受数值/区间。
};

// 返回原 Qt 详细规则字段目录；调用者不得用本地化显示名替代稳定键。
const std::vector<EtwFilterFieldDescriptor>& EtwFilterFields();
// 返回原 Qt 简易规则字段目录，供 Win32 参数列表复用。
const std::vector<EtwFilterFieldDescriptor>& EtwSimpleFilterFields();
// 原 v1/v2 JSON 双向编解码；失败不改变 out，error 接收具体错误。
bool ParseEtwFilterConfig(const std::string& json, EtwFilterConfig& out, std::wstring& error);
bool ParseEtwFilterConfig(const Ksword::Evidence::JsonValue& document, EtwFilterConfig& out, std::wstring& error);
std::string SerializeEtwFilterConfig(const EtwFilterConfig& config);
// 一次性验证全部规则，供确认/导入及非 UI 消费端复用。
bool ValidateEtwFilterConfig(const EtwFilterConfig& config, std::wstring& error);
// 匹配同一规则模型；post=true 仅供显示投影，不应用到原始归档回调。
bool EventMatchesEtwConfig(const EtwEvent& event, const EtwFilterConfig& config, bool post);
// 原 compileEtwEventExclusion 的同格式模型投影；id=-1屏蔽整Provider。
// 调用方将独立屏蔽谓词AND叠加，不改写用户正在编辑的规则组。
bool MakeEtwEventExclusion(const std::wstring& providerGuid, int eventId, EtwFilterConfig& out);

// EtwProviderPreset describes one ETW provider option shown in the filter
// dialog. Inputs are static GUID/name pairs; EtwSessionController consumes the
// enabled presets when starting a trace session.
struct EtwProviderPreset {
    std::wstring name;
    GUID providerGuid{};
    bool enabled = true;
    UCHAR level = TRACE_LEVEL_INFORMATION;
    std::uint64_t matchAnyKeyword = 0;
    bool payloadTargetRouting = false; // 仅显式调用者选择；header PID为报告上下文，由严格载荷adapter另核目标。
};

// EtwFilterState stores the whole configurable ETW filter state. The main page
// does not keep these controls visible; EtwFilterDialog edits this model in a
// modal Win32 dialog, then EtwSessionController reads the accepted state.
struct EtwFilterState {
    std::vector<EtwProviderPreset> providers;
    std::uint32_t processId = 0;
    std::uint8_t minimumLevel = TRACE_LEVEL_VERBOSE;
    bool onlyCurrentProcess = false;
    EtwFilterConfig config; // 与 Qt 双向兼容的前后置规则。
};

// EtwFilterModel owns default and current filter state. Inputs are user edits
// from EtwFilterDialog; output is a copy consumed by EtwSessionController.
class EtwFilterModel final {
public:
    EtwFilterModel();

    // state returns the current filter settings by value. There are no inputs.
    EtwFilterState state() const;

    // setState replaces the model. Input is a complete state; no value returns.
    void setState(const EtwFilterState& state);

    // resetDefaults restores built-in providers and broad filtering.
    // There are no inputs and no return value.
    void resetDefaults();

private:
    EtwFilterState state_;
};

// EventMatchesFilter evaluates a captured event against user filters. Inputs
// are event metadata and filter state; output is true when the row should be
// retained by the model.
bool EventMatchesFilter(
    std::uint32_t processId,
    std::uint8_t level,
    const EtwFilterState& state);

} // namespace ks::r3::monitor
