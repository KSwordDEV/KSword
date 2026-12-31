#include "ApiTransferPresentation.h"
#include "StoredEvidence.h"
#include "RecordedProcessNames.h"
#include "NativeLiveSession.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/SandboxEventProjection.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/CooperativeApiCapture.h"
#include "../../../shared/evidence/ApiHandoffReceiptView.h"
#include "../../../shared/evidence/ApiTransferSourceView.h"
#include "../../../shared/evidence/ApiSectionMapProjection.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include <algorithm>
#include <cctype>
#include <cwchar>

namespace Ksword::Features::BehaviorAnalysis
{
    const Ksword::Evidence::CapturedProcessImage* MonitorRecordedImage(const EvidenceRecord& record)
    {
        return RecordedSourceImage(record); // 主表文字与图标复用同一强身份资料，ETW报头与API分别校验。
    }

    bool IsMonitorSemanticRow(const Ui::VirtualListRow& row)
    {
        return row.stableKey.ends_with(L"/behavior");
    }

namespace
{
    // 输入原命中元数据，输出实际严重度的显示档位；缺失保持未知，不按API名猜等级。
    int BehaviorSeverity(const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior& behavior)
    {
        // 原规则优先，兼容只有顶层严重度的旧来源；属性名与值均按引擎契约忽略大小写。
        const auto findSeverity = [](const Ksword::Evidence::JsonValue& metadata) -> const Ksword::Evidence::JsonValue* {
            const auto* members = metadata.asObject(); // 元数据只读，不新增规则默认值。
            if (!members) return nullptr;
            for (const auto& [name, item] : *members)
            {
                auto key = name; // 原规则属性按引擎契约大小写不敏感。
                std::transform(key.begin(), key.end(), key.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                if (key == "severity") return &item;
            }
            return nullptr;
        };
        const auto* original = behavior.sourceMetadata.find("originalRule"); // 同条命中的原规则对象。
        const auto* value = original ? findSeverity(*original) : nullptr;
        if (!value) value = findSeverity(behavior.sourceMetadata);
        std::string severity; // 原规则实际字符串，不把缺失解释为low。
        if (value)
        {
            (void)value->tryGetString(severity);
        }
        std::transform(severity.begin(), severity.end(), severity.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (severity == "critical" || severity == "high") return 3;
        if (severity == "medium") return 2;
        if (severity == "low") return 1;
        if (severity == "info" || severity == "informational") return 0;
        return -1;
    }

    // 规范对象优先；仅加载调用的同包摘要以明确标签展示，不反解为路径。
    std::wstring MonitorEventTarget(const EvidenceRecord& record, bool chinese)
    {
        if (record.etwFilterEvent)
        {
            return ks::r3::process::Utf8ToWide(Ksword::BehaviorAnalysis::Rules::ProjectSandboxEtwEvent(*record.etwFilterEvent).path.value);
        }
        if (record.behaviorObservation)
        {
            for (const auto& parameter : record.behaviorObservation->parameters)
            {
                if (parameter.id == "file.path" || parameter.id == "registry.path" || parameter.id == "module.name" ||
                    parameter.id == "process.application" || parameter.id == "service.name" || parameter.id == "network.host")
                {
                    if (const auto* value = std::get_if<std::string>(&parameter.value)) return ks::r3::process::Utf8ToWide(*value);
                }
            }
            if (record.behaviorObservation->moduleLoadSummary)
                return (chinese ? L"加载参数摘要：" : L"Load parameter summary: ") + *record.behaviorObservation->moduleLoadSummary;
        }
        // 原有效位控制地址展示；零地址若实际采到仍显示0x0。
        const auto addressText = [](std::uint64_t address) {
            wchar_t text[24]{};
            swprintf_s(text, L"0x%llx", static_cast<unsigned long long>(address));
            return std::wstring(text);
        };
        if (record.apiCallbackEntry)
        {
            return addressText(record.apiCallbackEntry->fields.callbackAddress); // 原用户入口独立于注册线程和wrapper地址。
        }
        if (record.apiMemoryLifecycle && (record.apiMemoryLifecycle->flags & Ksword::Evidence::ApiMemoryRequestedBase))
            return addressText(record.apiMemoryLifecycle->requestedBase);
        if (record.apiTransfer)
        {
            if (record.apiTransfer->flags & Ksword::Evidence::ApiInjectionAddress) return addressText(record.apiTransfer->address);
            if (record.apiTransfer->flags & Ksword::Evidence::ApiInjectionStartAddress) return addressText(record.apiTransfer->startAddress);
        }
        if (record.network)
        {
            const auto projection = Ksword::BehaviorAnalysis::Rules::ProjectSandboxNetworkEvent(
                record.network->flow.observation, record.network->flow.capture); // 共用已核验端点格式。
            const auto endpoint = [&projection](const char* address, const char* port) {
                const auto host = projection.data.find(address);
                const auto service = projection.data.find(port);
                return host == projection.data.end() ? std::wstring{} : L"[" + ks::r3::process::Utf8ToWide(host->second.value) + L"]" +
                    (service == projection.data.end() ? std::wstring{} : L":" + ks::r3::process::Utf8ToWide(service->second.value));
            };
            return endpoint("sourceAddress", "sourcePort") + L" → " + endpoint("destinationAddress", "destinationPort");
        }
        return {};
    }
}

    std::shared_ptr<const std::vector<Ui::VirtualListRow>> ProjectMonitorEventRows(
        const SegmentEvidence& evidence, const NativeLiveRuleProjection& rules,
        const std::vector<Ui::VirtualListRow>& original, bool chinese)
    {
        auto rows = std::make_shared<std::vector<Ui::VirtualListRow>>(); // 本次冻结显示值，不修改采集原行。
        rows->reserve(evidence.rows.size() * 2);
        for (std::size_t index = 0; index < evidence.rows.size() && index < original.size(); ++index)
        {
            const auto& record = evidence.rows[index]; // 唯一原记录；两种显示行的itemData均指向此处。
            const auto& old = original[index];
            if (old.cells.size() < 5)
            {
                continue;
            }
            const auto name = RecordedSourceName(record); // 弱payload名称只属于同条来源，不参与跨记录归并。
            auto operation = old.cells[4]; // 默认保留原操作身份；已解码ETW复用正式事件名。
            if (record.etwFilterEvent)
            {
                const auto found = record.etwFilterEvent->filterFields.find("event_name");
                if (found != record.etwFilterEvent->filterFields.end() && !found->second.empty()) operation = found->second;
            }
            if (record.network)
            {
                operation = record.network->flow.observation.transport == ks::cli::behavior_analysis::archive::NetworkTransport::Tcp ? L"TCP" : L"UDP";
            }
            if (record.apiCallbackEntry)
            {
                operation = chinese ? L"回调进入前观察（AACB1）" : L"Callback pre-entry observation (AACB1)"; // 内部事件不冒充系统导出。
            }
            const auto target = MonitorEventTarget(record, chinese); // 缺少结构对象时显式缺失，不用进程映像冒充被操作路径。
            Ui::VirtualListRow raw; // 明确八列，不再把来源和参数作为不可见的伪列复制出去。
            raw.stableKey = old.stableKey;
            raw.itemData = static_cast<LPARAM>(index);
            raw.cells = {std::to_wstring(record.sequence), old.cells[0],
                name.empty() ? L"—" : name,
                old.cells[1], old.cells[2], std::move(operation), target.empty() ? L"—" : target,
                 record.apiCallbackEntry ? (chinese ? L"进入前观察，执行与返回结果未知" : L"Pre-entry observation; execution and return outcome unknown")
                     : record.apiResultText.empty() ? L"—" : record.apiResultText};
            rows->push_back(raw);
            // 只接受同源同坐标的确定命中；Unknown/规则失败没有语义行。
            if (!rules.apiRules || index >= rules.apiRules->size())
            {
                continue;
            }
            const auto& detail = (*rules.apiRules)[index];
            if (detail.lane != record.lane || detail.segment != record.segmentOrdinal ||
                detail.sequence != record.sequence || detail.behaviors.empty())
            {
                continue;
            }
            raw.stableKey += L"/behavior";
            raw.cells[5] = ApiBehaviorEventName({}, detail.behaviors, chinese);
            raw.cells[6].clear(); // 语义正文由页面跨操作／对象／结果三个单元格绘制。
            raw.cells[7].clear();
            int severity = -1; // 多命中沿用现有合并释义，背景取其中实际最高档位。
            for (const auto& behavior : detail.behaviors)
            {
                severity = (std::max)(severity, BehaviorSeverity(behavior));
            }
            constexpr COLORREF colors[]{RGB(50, 155, 90), RGB(220, 185, 35), RGB(230, 125, 35), RGB(210, 60, 60)};
            // 未声明严重度的旧特判也必须有填充；绿色为最低强调底，不补造low等级文本。
            raw.backgroundColor = colors[(std::max)(0, severity)];
            rows->push_back(std::move(raw));
        }
        return rows;
    }

    std::wstring ApiBehaviorEventName(std::wstring_view api,
        std::span<const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior> behaviors, bool chinese)
    {
        std::wstring text;
        for (const auto& behavior : behaviors)
        {
            const auto& preferred = chinese ? behavior.titleZh : behavior.title;
            const auto& fallback = chinese ? behavior.title : behavior.titleZh;
            const auto& summary = preferred.empty() ? fallback : preferred;
            const auto& description = chinese && !behavior.summaryZh.empty() ? behavior.summaryZh : behavior.summary;
            if (!text.empty()) text += L"；";
            text += ks::r3::process::Utf8ToWide(summary.empty() ? (description.empty() ? behavior.ruleId : description) : summary);
        }
        if (!api.empty())
        {
            if (!text.empty()) text += L" · ";
            text += api;
            text += L"()";
        }
        return text;
    }

    std::span<const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior> ApiMatchBehaviors(
        const Ksword::BehaviorAnalysis::Rules::ApiPresetMatch& match)
    {
        if (!match.behaviors.empty()) return match.behaviors;
        return match.behavior ? std::span<const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior>(&*match.behavior, 1) :
            std::span<const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior>{};
    }

namespace
{
    // 只格式化原标准文档，不用Light的摘要重新拼造或删减sourceMetadata。
    std::wstring BehaviorDocumentDetails(const Ksword::Evidence::JsonValue& document, bool chinese)
    {
        const auto* behaviors = document.asArray();
        if (!behaviors || behaviors->empty()) return {};
        std::wstring text;
        for (const auto& behavior : *behaviors)
        {
            const auto field = [&](std::string_view name) {
                std::string value;
                if (const auto* item = behavior.find(name)) (void)item->tryGetString(value);
                return value;
            };
            auto summary = field(chinese ? "summaryZh" : "summary");
            if (summary.empty()) summary = field(chinese ? "summary" : "summaryZh");
            auto title = field(chinese ? "titleZh" : "title"); // 原名称与原释义分别保留，不将规则信号当作API效果。
            if (title.empty()) title = field(chinese ? "title" : "titleZh");
            text += std::wstring(chinese ? L"\r\n行为规则 ID：" : L"\r\nBehavior rule ID: ") + ks::r3::process::Utf8ToWide(field("ruleId")) +
                (chinese ? L"\r\n原规则名称：" : L"\r\nOriginal rule name: ") + ks::r3::process::Utf8ToWide(title) +
                (chinese ? L"\r\n行为释义：" : L"\r\nBehavior summary: ") + ks::r3::process::Utf8ToWide(summary) +
                (chinese ? L"\r\n规则证据：" : L"\r\nRule evidence: ") + ks::r3::process::Utf8ToWide(field("evidence"));
        }
        // 完整原文同时供详情搜索、复制和导出，摘要语言不会丢掉另一语言或原来源字段。
        text += L"\r\n" + ks::r3::process::Utf8ToWide(Ksword::Evidence::WriteJson(document, 2));
        return text;
    }
}

    std::wstring ApiBehaviorDetails(std::span<const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior> behaviors,
        bool chinese)
    {
        return BehaviorDocumentDetails(Ksword::BehaviorAnalysis::Rules::ApiPresetBehaviorsDocument(behaviors), chinese);
    }

    std::wstring ApiMatchBehaviorDetails(const Ksword::Evidence::JsonValue& match, bool chinese)
    {
        if (const auto* document = match.find("behaviors"); document && document->asArray() && !document->asArray()->empty())
        {
            return BehaviorDocumentDetails(*document, chinese);
        }
        const auto* legacy = match.find("behavior");
        if (!legacy || legacy->isNull()) return {};
        return BehaviorDocumentDetails(Ksword::Evidence::JsonValue::makeArray({*legacy}), chinese);
    }

    // 输入本轮接管回执，输出同一详情正文的字段分组；原JSON仍保留，不以摘要替代取证原文。
    std::wstring ApiHandoffDetails(const Ksword::Evidence::JsonValue& receipt)
    {
        std::wstring text; // 由原生详情宿主统一提供搜索、复制及导出。
        if (receipt.type() == Ksword::Evidence::JsonType::Null)
        {
            return {};
        }
        const auto groups = Ksword::Evidence::BuildHandoffReceiptView(receipt); // 与Qt使用同一字段定义和缺值规则。
        if (groups.empty())
        {
            return L"\r\n\r\n自动接管\r\n接管回执状态：接管回执格式不可用";
        }
        for (const auto& group : groups)
        {
            text += L"\r\n\r\n";
            text += group.name;
            for (const auto& field : group.fields)
            {
                text += L"\r\n";
                text += field.name;
                text += L"：";
                text += ks::r3::process::Utf8ToWide(field.value);
            }
        }
        return text;
    }

namespace
{
    // 调用时传入 text 输出正文、label 字段名、value 原数值和 known 有效性；原位追加，无返回值。
    void AppendApiNumber(std::wstring& text, const wchar_t* label, std::uint64_t value, bool known = true)
    {
        // 缺位不显示协议保留零；有效的零地址、长度、偏移和寄存器值仍然保留。
        text += L"\r\n";
        text += label;
        text += L"：";
        text += known ? std::to_wstring(value) : L"未知";
    }

    // 输入text为原详情正文、label为命中类型、segment和match为原求值位置；仅追加已有值。
    void AppendRuleMatch(std::wstring& text, const wchar_t* label, std::uint64_t segment,
        const Ksword::BehaviorAnalysis::Rules::ApiPresetMatch& match)
    {
        text += L"\r\n" + std::wstring(label) + L"：raw/" + std::to_wstring(segment) +
            L" #" + std::to_wstring(match.rawSequence) + L" · " + ks::r3::process::Utf8ToWide(match.api) +
            L" · " + ks::r3::process::Utf8ToWide(match.ruleId);
        text += L"\r\n合作流水号（非 JSONL 行号）：" + std::to_wstring(match.sourceSequence);
        text += ApiBehaviorDetails(ApiMatchBehaviors(match)); // 一份原包坐标承载全部行为，不按命中扩增原包计数。
    }
}

    // 输入为已提交前缀的不可变规则值，输出原详情宿主正文；不把当前段号套到旧命中。
    std::wstring ApiRuleProgress(const Ksword::BehaviorAnalysis::CooperativeApiRuleReceipt& receipt)
    {
        std::wstring text = L"\r\n规则命中 " + std::to_wstring(receipt.matchedRows); // 与来源和归档独立的规则回执。
        if (!receipt.configError.empty())
        {
            text += L" · 规则库加载失败：" + ks::r3::process::Utf8ToWide(receipt.configError);
        }
        else if (receipt.failed)
        {
            text += L" · 求值中断，保留已有命中";
        }

        // 累计数取原writer；窗口截断不等于归档丢失，普通分类不会挤掉较早行为。
        AppendApiNumber(text, L"行为命中数", receipt.behaviorMatches);
        text += L"\r\n行为窗口截断：";
        text += receipt.behaviorMatches > receipt.recentBehaviors.size() ? L"是" : L"否";
        for (const auto& behavior : receipt.recentBehaviors) // 有界窗口逐条使用自身原段与原序号。
        {
            AppendRuleMatch(text, L"API 归档段", behavior.segmentOrdinal, behavior.match);
        }

        // latest继续保留最近普通分类；只有同坐标、同来源序号且同规则才消除重复项。
        bool latestInWindow = false; // 不用API名称或当前显示行推断命中身份。
        if (receipt.latest && !receipt.recentBehaviors.empty())
        {
            const auto& last = receipt.recentBehaviors.back(); // writer顺序中的最近行为，不创建本端历史。
            latestInWindow = last.segmentOrdinal == receipt.latestSegment &&
                last.match.rawSequence == receipt.latest->rawSequence &&
                last.match.sourceSequence == receipt.latest->sourceSequence &&
                last.match.ruleId == receipt.latest->ruleId;
        }
        if (receipt.latest && !latestInWindow)
        {
            AppendRuleMatch(text, L"API 最近命中坐标", receipt.latestSegment, *receipt.latest);
        }

        // 版本与摘要同属这一份冻结回执；缺命中仍可展示配置，但不生成命中坐标。
        if (!receipt.presetSet.empty())
        {
            text += L"\r\n规则集：" + ks::r3::process::Utf8ToWide(receipt.presetSet);
            text += L"\r\nSHA-256：" + ks::r3::process::Utf8ToWide(receipt.sourceSha256);
        }
        return text;
    }

    // 输入为已核验原包的行快照，输出供现有详情文本外壳读取，不查询现场或创建对象句柄。
    std::wstring ApiTransferDetails(const EvidenceRecord& record)
    {
        if (record.apiCallbackEntry)
        {
            const auto source = Ksword::Evidence::ApiCallbackEntrySourceDocument(*record.apiCallbackEntry); // 完整原文供搜索/复制/导出。
            const bool chinese = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE; // 沿当前原生界面语言。
            return std::wstring(chinese ? L"回调进入前观察（AACB1）\r\n" : L"Callback pre-entry observation (AACB1)\r\n") +
                std::wstring(Ksword::Evidence::ApiCallbackEntryObservationText(chinese)) + L"\r\n\r\n" +
                ks::r3::process::Utf8ToWide(Ksword::Evidence::WriteJson(source, 2)) + L"\r\n";
        }
        if (record.apiContextRestore)
        {
            const auto source = Ksword::Evidence::ApiContextRestoreSourceDocument(*record.apiContextRestore); // 同一规范文档供搜索/复制/导出。
            const bool chinese = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE; // 跟随当前界面语言。
            return std::wstring(chinese ? L"上下文恢复请求（AACR1）\r\n仅记录调用前请求；调用结果、耗时和最终恢复 IP 未知。\r\n\r\n"
                : L"Context restore request (AACR1)\r\nEntry-only request; call outcome, duration and final restored IP are unknown.\r\n\r\n") +
                ks::r3::process::Utf8ToWide(Ksword::Evidence::WriteJson(source, 2)) + L"\r\n";
        }
        if (record.apiNativeProcessCreate)
        {
            // 原API详情复用既有文本外壳；搜索、复制、导出消费同一正式ANPC1文档。
            const auto source = Ksword::Evidence::ApiNativeProcessCreateSourceDocument(*record.apiNativeProcessCreate); // 唯一来源。
            return ks::r3::process::Utf8ToWide(Ksword::Evidence::WriteJson(source, 2)) + L"\r\n";
        }
        if (record.apiProcessCreate)
        {
            const auto source = Ksword::Evidence::ApiProcessCreateSourceDocument(
                *record.apiProcessCreate, record.apiProcessCreateSucceeded); // 同一规范源供详情搜索、复制、导出。
            const bool chinese = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE; // 创建详情跟随当前界面语言。
            std::wstring text = chinese ? L"进程创建参数\r\n调用结果：" : L"Process creation parameters\r\nCall result: "; // 唯一可搜索、复制及导出的详情正文。
            text += record.apiProcessCreateSucceeded ? (chinese ? L"成功" : L"Succeeded") : (chinese ? L"失败" : L"Failed");
            // 本包没有监控就绪或执行观察字段；将事实来源分开，不据创建成功推导另外两项。
            text += chinese ? L"\r\n监控接入：本条创建记录未提供，查看对应采样的监控状态。"
                L"\r\n执行证据：本条创建记录未提供，查看独立执行观察。"
                L"\r\n初始线程身份仅表示所属子进程。\r\n\r\n" :
                L"\r\nMonitoring: not supplied by this creation record; see the matching sample's monitoring status."
                L"\r\nExecution evidence: not supplied by this creation record; see independent execution observations."
                L"\r\nThe initial thread identity identifies its child process.\r\n\r\n";
            return text +
                ks::r3::process::Utf8ToWide(Ksword::Evidence::WriteJson(source, 2)) + L"\r\n";
        }
        if (record.apiThreadResume)
        {
            // 原包详情不以 kind4 候选准入过滤；0、>1、缺计数、失败及未知返回均保留共享规范字段。
            const auto source = Ksword::Evidence::ApiThreadResumeSourceDocument(
                *record.apiThreadResume, record.threadResumeOutcome); // 与匹配候选使用同一规范文档及缺值规则。
            return L"线程恢复原包字段（AATR1）\r\n"
                L"恢复前 IP 是调用前读取值，不是执行或上下文设置；原挂起计数不证明调度或执行。\r\n\r\n" +
                ks::r3::process::Utf8ToWide(Ksword::Evidence::WriteJson(source, 2)) + L"\r\n";
        }
        if (record.apiMemoryLifecycle)
        {
            // 不新建详情宿主；本分支使用同一行源值供搜索、复制和导出。
            const auto& f = *record.apiMemoryLifecycle; // AAIM1核验通过的不可变字段。
            using namespace Ksword::Evidence;
            const auto eventType = ApiMemoryLifecycleEventType(f); // 稳定事件类型，不作跨事件归因。
            const bool unmap = f.operation == ApiMemoryOperation::Unmap; // 解除映射只有原输入基址和返回状态，不含长度或保护。
            std::wstring text = L"API 内存生命周期\r\n内存操作类型："; // 复用现有详情正文。
            text += f.operation == ApiMemoryOperation::Allocate ? L"分配" :
                f.operation == ApiMemoryOperation::Protect ? L"保护变更" :
                f.operation == ApiMemoryOperation::Free ? L"释放请求" : unmap ? L"解除映射请求" : L"未知";
            text += L"\r\n生命周期事件类型：" + std::wstring(eventType.begin(), eventType.end());
            AppendApiNumber(text, L"内存字段有效位", f.flags);
            AppendApiNumber(text, L"源调用 ABI（位）", f.pointerBits);
            AppendApiNumber(text, L"来源会话 ID", record.memorySourceSession);
            AppendApiNumber(text, L"API 输入进程句柄", f.inputProcessHandle);

            // 身份缺位保留未知；远程和当前进程不从包头PID互相回填。
            AppendApiNumber(text, L"源进程创建 FILETIME", f.actorCreationFileTime, (f.flags & ApiMemoryActorIdentity) != 0);
            AppendApiNumber(text, L"API 目标 PID", f.targetPid, (f.flags & ApiMemoryTargetIdentity) != 0);
            AppendApiNumber(text, L"目标进程创建 FILETIME", f.targetCreationFileTime, (f.flags & ApiMemoryTargetIdentity) != 0);
            text += L"\r\n目标身份前后稳定：";
            text += !(f.flags & ApiMemoryTargetIdentity) ? L"未知" : f.flags & ApiMemoryTargetStable ? L"是" : L"否";
            AppendApiNumber(text, unmap ? L"解除映射输入基址" : L"请求内存基址", f.requestedBase, (f.flags & ApiMemoryRequestedBase) != 0);
            if (!unmap)
            {
                // Unmap没有长度参数或输出范围，保留零不构成已解除映射的字节范围。
                AppendApiNumber(text, L"请求内存字节数", f.requestedBytes, (f.flags & ApiMemoryRequestedBytes) != 0);
                AppendApiNumber(text, L"实际输出内存基址", f.outputBase, (f.flags & ApiMemoryOutputBase) != 0);
                AppendApiNumber(text, L"实际输出内存字节数", f.outputBytes, (f.flags & ApiMemoryOutputBytes) != 0);
            }

            // 各操作只显示自身参数；Unmap既不是Free，也没有新保护或旧保护输出。
            if (f.operation == ApiMemoryOperation::Allocate)
            {
                AppendApiNumber(text, L"分配类型 AllocationType", f.allocationType);
            }
            if (f.operation == ApiMemoryOperation::Allocate || f.operation == ApiMemoryOperation::Protect)
            {
                AppendApiNumber(text, L"请求内存保护", f.newProtection);
            }
            else if (f.operation == ApiMemoryOperation::Free)
            {
                AppendApiNumber(text, L"释放类型 FreeType", f.freeType);
            }
            if (!unmap)
            {
                text += f.flags & ApiMemoryOldProtection ? L"\r\n旧保护有效：是" : L"\r\n旧保护有效：否";
                AppendApiNumber(text, L"原内存保护", f.oldProtection, (f.flags & ApiMemoryOldProtection) != 0);
            }
            text += f.returnValid ? L"\r\n原返回有效：是" : L"\r\n原返回有效：否";
            text += L"\r\n原 NTSTATUS：" + std::to_wstring(f.status);
            AppendApiNumber(text, L"调用进入 QPC", f.enterQpc, f.enterQpc != 0);
            AppendApiNumber(text, L"调用返回 QPC", f.returnQpc, f.returnQpc != 0);
            if (unmap)
            {
                return text + L"\r\n分配代次：未知\r\n实际解除映射范围：未知\r\n"
                    L"解除映射仅记录原输入基址及返回；实际解除映射范围、分配代次、后续执行与因果未知，不提供私有 NX 范围草稿。\r\n";
            }
            return text + L"\r\n分配代次：未知\r\n实际释放范围：未知\r\n"
                L"内存生命周期仅记录原请求及返回；释放全区、分配代次、后续执行与因果未知。\r\n";
        }
        // 保留原详情唯一调用点，新增协议不创建第二份文本或控件。
        if (record.apiContext)
        {
            return ApiContextDetails(record);
        }
        if (record.apiSectionMap)
        {
            return ApiSectionMapDetails(record);
        }
        if (record.apiApc)
        {
            return ApiApcDetails(record); // 沿用全部既有归档详情调用点，不另建文本宿主。
        }
        if (!record.apiTransfer)
        {
            return {};
        }
        const auto& fields = *record.apiTransfer; // 同一行已核验的参数及有效位。
        using namespace Ksword::Evidence;
        const auto outcome = record.apiTransferOutcome; // 按 Win32/NT 返回约定解释的结果。
        std::wstring text = L"API 转移参数\r\n调用结果："; // 写入现有详情，不新建第二个文档模型。
        text += outcome == ApiInjectionOutcome::Succeeded ? L"成功" :
            outcome == ApiInjectionOutcome::Failed ? L"失败" :
            outcome == ApiInjectionOutcome::Partial ? L"部分成功" : L"未知";

        // 按有效位添加数值；有效的零值仍显示，未知字段不伪造为零。
        const auto append = [&](const wchar_t* label, std::uint64_t value)
        {
            text += L"\r\n";
            text += label;
            text += L"：" + std::to_wstring(value);
        };
        append(L"API 输入句柄", fields.inputHandle);
        append(L"调用进入 QPC", fields.enterQpc);
        append(L"调用返回 QPC", fields.returnQpc);
        if (fields.flags & ApiInjectionActorIdentity)
        {
            append(L"源进程创建 FILETIME", fields.actorCreationFileTime);
        }
        if (fields.flags & ApiInjectionTargetIdentity)
        {
            append(L"API 目标 PID", fields.targetPid);
            append(L"目标进程创建 FILETIME", fields.targetCreationFileTime);
            text += fields.flags & ApiInjectionTargetStable ? L"\r\n目标身份前后稳定：是" : L"\r\n目标身份前后稳定：否";
        }
        if (fields.flags & ApiInjectionThreadIdentity)
        {
            append(L"API 返回线程 TID", fields.targetTid);
            append(L"返回线程创建 FILETIME", fields.targetThreadCreationFileTime);
        }

        // 请求范围、实际字节与线程请求入口分列，避免把成功创建请求显示成执行证明。
        if (fields.operation == ApiInjectionOperation::MemoryWrite)
        {
            append(L"请求写入字节数", fields.requestedBytes);
        }
        if (fields.flags & ApiInjectionAddress)
        {
            append(L"API 写入起始地址", fields.address);
        }
        if (fields.flags & ApiInjectionCompletedLength)
        {
            append(L"实际完成写入字节数", fields.completedBytes);
        }
        if (fields.flags & ApiInjectionStartAddress)
        {
            append(L"请求线程入口地址", fields.startAddress);
        }
        text += L"\r\n字段来自本次 API 调用；请求线程入口不代表实际执行。\r\n";
        const auto mapping = BuildApiWriteMappingView(record.apiWriteMapping); // 原生详情与Qt消费同一规范字段。
        if (mapping)
        {
            text += std::wstring(mapping->name) + L"\r\n";
            for (const auto& field : mapping->fields)
            {
                text += std::wstring(field.name) + L"：" + ks::r3::process::Utf8ToWide(field.value) + L"\r\n";
            }
        }
        return text;
    }

    // 输入已解码 AAAP1 行，输出原生只读文本；旧档案的 Reserve 字段保持零值。
    std::wstring ApiApcDetails(const EvidenceRecord& record)
    {
        if (!record.apiApc)
        {
            return {};
        }
        const auto& fields = *record.apiApc; // 同一原包参数及有效位。
        using namespace Ksword::Evidence;
        std::wstring text = L"APC 入队参数\r\nAPC 入队结果："; // 与原列表详情合并的唯一文本。
        text += record.apcOutcome == ApiApcQueueOutcome::Accepted ? L"接受入队" :
            record.apcOutcome == ApiApcQueueOutcome::Failed ? L"失败" : L"未知";
        const auto append = [&](const wchar_t* label, std::uint64_t value) {
            text += L"\r\n" + std::wstring(label) + L"：" + std::to_wstring(value);
        }; // 输入字段名及原数值，追加到同一文本，无返回值。
        append(L"APC 操作类型", static_cast<std::uint64_t>(fields.operation));
        append(L"APC 字段有效位", fields.flags);
        append(L"API 输入线程句柄", fields.inputThreadHandle);
        if (record.apiClue == L"NtQueueApcThreadEx" || record.apiClue == L"NtQueueApcThreadEx2")
        {
            append(L"APC Reserve 句柄", fields.reserveHandle);
        }
        append(L"调用进入 QPC", fields.enterQpc);
        append(L"调用返回 QPC", fields.returnQpc);

        // 缺有效位时保留未知，原输入句柄不独立作为目标身份。
        const auto identity = [&](const wchar_t* label, std::uint64_t flag, std::uint64_t value) {
            text += L"\r\n" + std::wstring(label) + L"：";
            text += fields.flags & flag ? std::to_wstring(value) : L"未知";
        }; // 输入有效位与原值，追加身份或请求值，不授予对象角色。
        identity(L"源进程创建 FILETIME", ApiApcActorIdentity, fields.actorCreationFileTime);
        identity(L"API 目标 PID", ApiApcTargetIdentity, fields.targetPid);
        identity(L"目标进程创建 FILETIME", ApiApcTargetIdentity, fields.targetCreationFileTime);
        identity(L"APC 目标线程 TID", ApiApcThreadIdentity, fields.targetTid);
        identity(L"目标线程创建 FILETIME", ApiApcThreadIdentity, fields.targetThreadCreationFileTime);
        identity(L"请求 APC 例程地址", ApiApcRoutineAddress, fields.routineAddress);
        if (record.apiClue == L"QueueUserAPC2" || record.apiClue == L"NtQueueApcThreadEx2")
        {
            identity(L"APC 调度标志", ApiApcQueueFlags, fields.queueFlags); // 旧包缺有效位显示未知，零仍可知。
        }
        text += fields.flags & ApiApcTargetStable ? L"\r\n目标身份前后稳定：是" : L"\r\n目标身份前后稳定：否";

        // Win32 没有第二、第三参数，不能把保留零显示成真实 API 输入。
        append(L"APC 参数 1", fields.argument1);
        if (record.apiClue == L"NtQueueApcThread" || record.apiClue == L"NtQueueApcThreadEx" ||
            record.apiClue == L"NtQueueApcThreadEx2")
        {
            append(L"APC 参数 2", fields.argument2);
            append(L"APC 参数 3", fields.argument3);
        }
        else
        {
            text += L"\r\nAPC 参数 2：不适用\r\nAPC 参数 3：不适用";
        }
        return text + L"\r\n接受入队不证明 APC 已投递或执行；请求例程地址不是实际执行地址。\r\n";
    }

    // 输入 record 为已核验行，返回 AACT1 十五字段与原返回文本，供 ApiTransferDetails 调用，无现场查询。
    std::wstring ApiContextDetails(const EvidenceRecord& record)
    {
        if (!record.apiContext)
        {
            return {};
        }
        const auto& fields = *record.apiContext; // 当前调用的请求参数，不是当前线程上下文。
        using namespace Ksword::Evidence;
        std::wstring text = L"线程上下文请求参数\r\n上下文请求结果："; // 追加到现有原包详情的唯一正文。
        text += record.contextOutcome == ApiContextOutcome::Accepted ? L"接受请求"
            : record.contextOutcome == ApiContextOutcome::Failed ? L"失败" : L"未知";

        // 原线程句柄与输入指针仅用于显示，不解引用或构造对象引用。
        AppendApiNumber(text, L"上下文操作类型", static_cast<std::uint64_t>(fields.operation));
        AppendApiNumber(text, L"上下文字段有效位", fields.flags);
        AppendApiNumber(text, L"API 输入线程句柄", fields.inputThreadHandle);
        AppendApiNumber(text, L"输入 CONTEXT 地址", fields.inputContextAddress);
        AppendApiNumber(text, L"调用进入 QPC", fields.enterQpc);
        AppendApiNumber(text, L"调用返回 QPC", fields.returnQpc);

        // 各身份只由自己的有效位决定，缺位不显示零或从报头反推目标。
        AppendApiNumber(text, L"源进程创建 FILETIME", fields.actorCreationFileTime, (fields.flags & ApiContextActorIdentity) != 0);
        AppendApiNumber(text, L"API 目标 PID", fields.targetPid, (fields.flags & ApiContextTargetIdentity) != 0);
        AppendApiNumber(text, L"目标进程创建 FILETIME", fields.targetCreationFileTime, (fields.flags & ApiContextTargetIdentity) != 0);
        AppendApiNumber(text, L"上下文目标线程 TID", fields.targetTid, (fields.flags & ApiContextThreadIdentity) != 0);
        AppendApiNumber(text, L"目标线程创建 FILETIME", fields.targetThreadCreationFileTime, (fields.flags & ApiContextThreadIdentity) != 0);
        const bool identitiesKnown = (fields.flags & (ApiContextTargetIdentity | ApiContextThreadIdentity)) ==
            (ApiContextTargetIdentity | ApiContextThreadIdentity); // 稳定性复核是否具备完整目标身份。
        text += L"\r\n目标身份前后稳定：";
        text += !identitiesKnown ? L"未知" : fields.flags & ApiContextTargetStable ? L"是" : L"否";

        // ABI 总是来自固定协议；Flags 与 IP/SP 有各自有效位，不能互相填补。
        AppendApiNumber(text, L"请求 CONTEXT ABI（位）", fields.contextArchitecture);
        AppendApiNumber(text, L"请求 ContextFlags", fields.contextFlags, (fields.flags & ApiContextFlags) != 0);
        AppendApiNumber(text, L"请求指令指针 IP", fields.requestedIp, (fields.flags & ApiContextControlRegisters) != 0);
        AppendApiNumber(text, L"请求栈指针 SP", fields.requestedSp, (fields.flags & ApiContextControlRegisters) != 0);
        // 原请求结果不是 contextApplied 或执行证据，这两个结论始终保持未知。
        text += L"\r\n上下文已生效：未知\r\n上下文请求后的执行：未知";
        return text + L"\r\nIP、SP、ContextFlags 和 ABI 仅描述请求；接受请求不证明上下文已生效或发生执行。输入句柄和 CONTEXT 地址不授予对象身份。\r\n";
    }

    // 输入已核验行，返回与Qt同源的节映射字段；详情仍由原宿主搜索、复制和导出。
    std::wstring ApiSectionMapDetails(const EvidenceRecord& record)
    {
        if (!record.apiSectionMap)
        {
            return {};
        }
        const auto source = Ksword::Evidence::ApiSectionMapSourceDocument(
            *record.apiSectionMap, record.apiSectionMapReturn, record.sectionMapOutcome, record.apiSectionMapPacket); // 唯一原值文档。
        const auto group = Ksword::Evidence::BuildApiSectionMapSourceView(source); // 不保留另一套字段列表。
        std::wstring text = std::wstring(group.name) + L"\r\n"; // 返回既有原生详情宿主的完整文本。
        for (const auto& field : group.fields)
        {
            text += std::wstring(field.name) + L"：" + ks::r3::process::Utf8ToWide(field.value) + L"\r\n";
        }
        return text;
    }

    // 复用现有原生详情文本，不在 UI 线程查询目标或重新扫描归档。
    std::wstring ApiTransferProgress(const Ksword::BehaviorAnalysis::CooperativeApiTransferReceipt& receipt)
    {
        std::wstring text = L"\r\nAPI 转移候选 · 累计候选数：" + std::to_wstring(receipt.candidateCount) +
            L" · 已淘汰写入数：" + std::to_wstring(receipt.evictedWrites);
        if (!receipt.recent.empty())
        {
            const auto& latest = receipt.recent.back(); // 同一已提交前缀最近形成的一对原始包。
            const auto coordinate = [](const Ksword::BehaviorAnalysis::Detection::EvidenceRef& evidence)
            {
                return L"raw/" + std::to_wstring(evidence.raw->segmentOrdinal) + L" #" +
                    std::to_wstring(evidence.raw->sequence);
            };
            text += L"\r\n写入原包：" + coordinate(latest.write) + L" · 线程创建原包：" + coordinate(latest.threadCreate);
            text += L"\r\n来源 PID：" + std::to_wstring(latest.actorPid) + L" / " +
                std::to_wstring(latest.actorCreationFileTime) + L" · API 目标 PID：" +
                std::to_wstring(latest.targetPid) + L" / " + std::to_wstring(latest.targetCreationFileTime);
            text += L"\r\nAPI 写入起始地址：" + std::to_wstring(latest.writtenAddress) +
                L" · 实际完成写入字节数：" + std::to_wstring(latest.writtenBytes) +
                L" · 请求线程入口地址：" + std::to_wstring(latest.requestedStartAddress);
        }
        text += L"\r\n候选仅关联实际写入与后续创建请求，不证明实际执行。";

        // 同一现有回执正文追加 APC 分组；数量和坐标不依赖当前列表选择或活动段。
        text += L"\r\nAPC 转移候选 · 累计候选数：" + std::to_wstring(receipt.apcCandidateCount);
        if (!receipt.recentApc.empty())
        {
            const auto& latest = receipt.recentApc.back(); // 同采样已提交前缀最近的 APC 来源候选。
            // 输入 evidence 为候选原坐标，返回原生定位文本，缺少坐标时保持未知。
            const auto coordinate = [](const Ksword::BehaviorAnalysis::Detection::EvidenceRef& evidence) -> std::wstring
            {
                if (!evidence.raw)
                {
                    return L"未知";
                }
                return L"raw/" + std::to_wstring(evidence.raw->segmentOrdinal) + L" #" +
                    std::to_wstring(evidence.raw->sequence);
            };
            text += L"\r\n写入原包：" + coordinate(latest.write);
            text += L" · APC 入队原包：" + coordinate(latest.queue);
            AppendApiNumber(text, L"来源 PID", latest.actorPid);
            AppendApiNumber(text, L"源进程创建 FILETIME", latest.actorCreationFileTime);
            AppendApiNumber(text, L"API 目标 PID", latest.targetPid);
            AppendApiNumber(text, L"目标进程创建 FILETIME", latest.targetCreationFileTime);

            // 完整显示原候选线程代次及范围，但不把请求例程视作实际执行地址。
            AppendApiNumber(text, L"APC 目标线程 TID", latest.targetTid);
            AppendApiNumber(text, L"目标线程创建 FILETIME", latest.targetThreadCreationFileTime);
            AppendApiNumber(text, L"API 写入起始地址", latest.writtenAddress);
            AppendApiNumber(text, L"实际完成写入字节数", latest.writtenBytes);
            AppendApiNumber(text, L"请求 APC 例程地址", latest.requestedRoutineAddress);
        }
        text += L"\r\n接受入队不证明 APC 已投递或执行；请求例程地址不是实际执行地址。";

        // 原 receipt 的独立上下文累计数和最近双方复用本次正文，不增加采集或轮询。
        text += L"\r\n上下文转移候选 · 累计候选数：" + std::to_wstring(receipt.contextCandidateCount);
        if (!receipt.recentContext.empty())
        {
            const auto& latest = receipt.recentContext.back(); // 同一已提交前缀最近的 write/context 原回执。
            // 输入 evidence 为原包坐标，返回原生定位文本，缺失时保持未知。
            const auto coordinate = [](const Ksword::BehaviorAnalysis::Detection::EvidenceRef& evidence) -> std::wstring
            {
                if (!evidence.raw)
                {
                    return L"未知";
                }
                return L"raw/" + std::to_wstring(evidence.raw->segmentOrdinal) + L" #" +
                    std::to_wstring(evidence.raw->sequence);
            };
            text += L"\r\n写入原包：" + coordinate(latest.write);
            text += L" · 上下文请求原包：" + coordinate(latest.context);
            AppendApiNumber(text, L"来源 PID", latest.actorPid);
            AppendApiNumber(text, L"源进程创建 FILETIME", latest.actorCreationFileTime);
            AppendApiNumber(text, L"API 目标 PID", latest.targetPid);
            AppendApiNumber(text, L"目标进程创建 FILETIME", latest.targetCreationFileTime);

            // 只投影请求寄存器和 ABI，既不查询线程也不表示已采用请求 IP。
            AppendApiNumber(text, L"上下文目标线程 TID", latest.targetTid);
            AppendApiNumber(text, L"目标线程创建 FILETIME", latest.targetThreadCreationFileTime);
            AppendApiNumber(text, L"API 写入起始地址", latest.writtenAddress);
            AppendApiNumber(text, L"实际完成写入字节数", latest.writtenBytes);
            AppendApiNumber(text, L"请求指令指针 IP", latest.requestedIp);
            AppendApiNumber(text, L"请求栈指针 SP", latest.requestedSp);
            AppendApiNumber(text, L"请求 CONTEXT ABI（位）", latest.contextArchitecture);
        }
        text += L"\r\n上下文已生效：未知\r\n上下文请求后的执行：未知";
        text += L"\r\nIP、SP、ContextFlags 和 ABI 仅描述请求；接受请求不证明上下文已生效或发生执行。输入句柄和 CONTEXT 地址不授予对象身份。";

        // 与Qt使用同一纯值投影；摘要和原JSON均保留同一回执的字段身份。
        const auto sourceGroups = Ksword::Evidence::BuildApiTransferSourceView(
            receipt.networkTraffic, receipt.agentEtw);
        for (const auto& group : sourceGroups)
        {
            text += L"\r\n\r\n";
            text += group.name;
            for (const auto& field : group.fields)
            {
                text += L"\r\n";
                text += field.name;
                text += L"：";
                text += ks::r3::process::Utf8ToWide(field.value);
            }
        }

        // 同一不可变回执分别保留网络与ETW原文；各自为空时不显示，不借用UI选择推断采样来源。
        if (receipt.networkTraffic.type() != Ksword::Evidence::JsonType::Null)
        {
            text += L"\r\n\r\n同采样网络回执：\r\n" + ks::r3::process::Utf8ToWide(
                Ksword::Evidence::WriteJson(receipt.networkTraffic));
        }
        if (receipt.agentEtw.type() != Ksword::Evidence::JsonType::Null)
        {
            text += L"\r\n\r\n同采样 ETW 回执：\r\n" + ks::r3::process::Utf8ToWide(
                Ksword::Evidence::WriteJson(receipt.agentEtw));
        }
        return text;
    }
}
