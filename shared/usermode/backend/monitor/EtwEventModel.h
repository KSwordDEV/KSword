#pragma once

#include "../Win32.h"

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <map>

namespace ks::r3::monitor {

// 身份只取Kernel-Process启动事件原载荷，不使用报头PID或显示到秒的日期文本。
struct EtwProcessStartIdentity {
    std::uint32_t processId = 0; // 原payload目标PID，不是事件报头的创建者上下文。
    std::uint64_t creationFileTime100ns = 0; // 原CreateTime完整100ns精度，不能经日期显示往返。
    std::uint64_t eventFileTime100ns = 0; // 原事件时间，与callback原观察时间分别保留。
    std::string sourceEpoch; // 原ETW会话代次，不与独立driver代次合并。
};

// EtwEvent describes one compact ETW event row for the monitor page.
// Inputs come from EVENT_RECORD metadata; processing is performed by
// EtwSessionController; rows are later consumed by EtwMonitorView.
struct EtwEvent {
    std::uint64_t timestamp = 0;
    std::wstring timeText;
    std::wstring providerText;
    std::uint16_t eventId = 0;
    std::uint8_t version = 0;
    std::uint8_t level = 0;
    std::uint8_t opcode = 0;
    std::uint16_t task = 0;
    std::uint32_t processId = 0;
    std::uint32_t threadId = 0;
    std::uint64_t keyword = 0;
    std::wstring summary;
    // 已知元数据与 TDH 已解析字段的稳定投影。缺失字段不伪装成空串或零。
    std::map<std::string, std::wstring> filterFields;
    // 同次TDH已解析的顶层标量；保留原属性名供原规则Data查询，不从摘要反解。
    std::map<std::wstring, std::wstring> dataFields;
};

// 只识别已有Kernel-Process映像事件或解码器明确的映像资源，不从路径扩展名猜类型。
bool IsEtwImageEvent(const EtwEvent& event);
// 返回借用于同条原属性／已采报头的进程名；DLL的ImageName不能冒充进程名称。
std::optional<std::wstring_view> EtwImageProcessName(const EtwEvent& event);
// 解码完成后校正映像字段别名；不修改原dataFields、报头或任何归档字节。
void NormalizeEtwImageAliases(EtwEvent& event);

// EtwEventModel owns the in-memory event list displayed by the ETW page.
// Inputs are appended EtwEvent rows; processing trims the list to a bounded
// capacity; callers receive snapshots so worker/UI threads do not share iterators.
class EtwEventModel final {
public:
    explicit EtwEventModel(std::size_t maxRows = 5000);

    // append adds one row and trims the oldest rows when the limit is exceeded.
    // Input is an event row; processing is protected by a mutex; no value returns.
    void append(const EtwEvent& eventRow);

    // clear removes all rows. There are no inputs and no return value.
    void clear();

    // snapshot returns a stable copy for UI rebuilds. There are no inputs.
    std::vector<EtwEvent> snapshot() const;

    // rowCount returns the current number of buffered rows. There are no inputs.
    std::size_t rowCount() const;

private:
    mutable std::mutex mutex_;
    std::vector<EtwEvent> rows_;
    std::size_t maxRows_;
};

// GuidToString converts a GUID to canonical text. Input is a GUID; output is a
// brace-wrapped uppercase GUID string suitable for list display and filtering.
std::wstring GuidToString(const GUID& value);

// FileTimeToLocalText converts an ETW timestamp into local display text. Input
// is a FILETIME-compatible value; output is a short local timestamp string.
std::wstring FileTimeToLocalText(const LARGE_INTEGER& timestamp);

// BuildVisibleEtwEventsTsv serializes a stable ETW view snapshot in its
// displayed order. Inputs are the immutable UI-owned event rows and filtered
// source indexes; output is an empty string when no valid visible row exists.
// The helper never touches a live ETW session or any UI handle.
std::wstring BuildVisibleEtwEventsTsv(
    const std::vector<EtwEvent>& rows,
    const std::vector<std::size_t>& visibleIndexes);

} // namespace ks::r3::monitor
