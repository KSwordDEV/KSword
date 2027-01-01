// 纯值回归测试，只使用合成记录与项目现有 JSON 读侧，不需要 Qt、驱动或采集会话。
#include "../../Ksword5.1/Ksword5.1/BehaviorAnalysis/BehaviorReportPolicy.h"

#include <algorithm>
#include <iostream>

using namespace ks::behavior_analysis::report::policy;
using namespace std::string_view_literals;

// 相同 PID 与冲突代次、未知或越界身份不应构成跨进程关系。
static_assert(Scope(20, 1, 20, 1) == RelationScope::Local);
static_assert(Scope(20, 1, 21, 2) == RelationScope::Cross);
static_assert(Scope(20, 1, 20, 2) == RelationScope::Unknown);
static_assert(Scope(20, 0, 21, 2) == RelationScope::Unknown);
static_assert(Scope(0, 1, 21, 2) == RelationScope::Unknown);
static_assert(Scope(20, 1, UINT32_MAX, 2) == RelationScope::Unknown);
static_assert(Scope(20, 1, UINT64_MAX, 2) == RelationScope::Unknown);

// 分类只按正式类型和允许的事件名。任意子串命中会破坏这些断言。
static_assert(Operation("memory-free-request") == "free"sv);
static_assert(Operation("memory-unmap-request") == "unmap"sv);
static_assert(Operation("context-restore-request") == "restore"sv);
static_assert(Operation("thread.start/threadstart") == "start"sv);
static_assert(Operation("thread.exit/threadstop") == "exit"sv);
static_assert(Operation("image.unload/imageunload") == "unload"sv);
static_assert(Operation("file.etw/create") == "open-or-create"sv);
static_assert(Operation("file.etw/createnewfile") == "create"sv);
static_assert(Operation("file.etw/read") == "read"sv);
static_assert(Operation("registry.etw/setvaluekey") == "write"sv);
static_assert(Operation("service-control/openservicew") == "open"sv);
static_assert(Operation("etw.event/workloadchanged") == "other"sv);
static_assert(Operation("network-request/winhttpopenrequest") == "prepare"sv);
static_assert(Operation("network-request/winhttpsendrequest") == "send"sv);
static_assert(Operation("tcp-outbound") == "flow"sv);

// 排除同名、相似后缀、前导零和 PID 不匹配的文件。
static_assert(MonitorFile(uR"(\device\harddiskvolume1\windows\temp\kswordapimon\config_42.ini)", 42));
static_assert(MonitorFile(uR"(c:\windows\temp\kswordapimon\stop_42.flag)", 42));
static_assert(!MonitorFile(uR"(c:\windows\temp\kswordapimon\stop_42.flag)", 4));
static_assert(!MonitorFile(uR"(c:\temp\kswordapimon\config_042.ini)", 42));
static_assert(!MonitorFile(uR"(c:\temp\kswordapimon\config_42.ini.bak)", 42));
static_assert(!MonitorFile(uR"(c:\temp\other\config_42.ini)", 42));

// 使用真实 JSON 解码器，覆盖手动停止、多个进程以及计数的两种表示。
int main()
{
    const auto clean = Ksword::Evidence::ParseJson(R"({"captureStatus":{"completedInterval":true,"bufferDropped":"0"}})");
    if (!clean.ok() || !CaptureLimitations(clean.value).empty()) return 1;
    const auto partial = Ksword::Evidence::ParseJson(R"({
        "sourceCoverage":"unknown","captureStatus":{"cancelled":true,"handoffIncomplete":true,
        "captureErrorCount":"1","processes":[{"coverageComplete":true},{"partialHooks":true,"agentReportedDrops":2}]}})");
    if (!partial.ok()) return 2;
    const auto limits = CaptureLimitations(partial.value);
    const std::vector<std::string_view> expected{"unknown", "stopped", "handoff", "partial-hooks", "errors", "drops"};
    if (!std::equal(limits.begin(), limits.end(), expected.begin(), expected.end())) return 3;
    std::cout << "Behavior report policy checks passed\n";
}
