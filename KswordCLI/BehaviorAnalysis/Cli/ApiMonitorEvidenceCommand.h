#pragma once
#include "../../CommandRegistry.h"
#include "Protocol.h"

namespace Ksword::BehaviorAnalysis { class ProjectDocument; class ApiTransferControl; }

namespace ks::cli::behavior_analysis {
class LaunchedTargetStdio;
struct ApiEvidenceSessionHooks {
    std::function<void(const JsonValue&)> publish; // 原worker完成的值；调用者不得访问writer。
    std::function<bool(const JsonValue&)> output; // 有界目标输出，false记真实丢交付并继续排空。
    std::function<void(std::shared_ptr<LaunchedTargetStdio>)> stdio; // 仅显式目标输入队列，不读取协议stdin。
};
Result RunSessionApiEvidence(Ksword::BehaviorAnalysis::ProjectDocument& document, const Args& args,
    std::string_view mode, std::atomic_bool& stop,
    std::shared_ptr<Ksword::BehaviorAnalysis::ApiTransferControl> control, const ApiEvidenceSessionHooks& hooks);

// 登记既有 API Monitor 归档的导入和只读回放命令，无参数或返回值。
void RegisterApiMonitorEvidenceCommands();
// Shared receipt/readback projection; attachment admission stays in its own product wrapper.
Result RunAttachedApiEvidence(const Args& args);
// 三个实时入口复用相同的线程控制文件说明；无输入，返回help元数据文本，不执行控制。
std::wstring ApiThreadControlNotes();

} // namespace ks::cli::behavior_analysis
