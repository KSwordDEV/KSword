#include "ApiTransferPresentation.h"
#include "ApiRecordDetailText.h"
#include "StoredEvidence.h"
#include "RecordedProcessNames.h"
#include "NativeLiveSession.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/TimeFormat.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/SandboxEventProjection.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/CooperativeApiCapture.h"
#include "../../../shared/evidence/ApiHandoffReceiptView.h"
#include "../../../shared/evidence/ApiTransferSourceView.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include <algorithm>
#include <cctype>
#include <cwchar>

// 行为分析事件表、规则命中与 API 记录详情的界面文字。
// 行为分析页面统一只用中文：带 chinese 参数的旧接口保留签名，但一律输出中文（规则缺中文名时退回英文原名）。
// 记录详情的结论/技术信息拆分在 ApiRecordDetailText.cpp。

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

    // 事件表“对象”列：规范对象优先；仅加载调用的同包摘要以明确标签展示，地址一律 0x 十六进制。
    std::wstring MonitorEventTarget(const EvidenceRecord& record)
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
                return L"加载参数摘要：" + *record.behaviorObservation->moduleLoadSummary;
        }
        // 原有效位控制地址展示；零地址若实际采到仍显示 0x0。
        if (record.apiCallbackEntry)
        {
            return Ui::FormatAddress(record.apiCallbackEntry->fields.callbackAddress); // 原用户入口独立于注册线程和wrapper地址。
        }
        if (record.apiMemoryLifecycle && (record.apiMemoryLifecycle->flags & Ksword::Evidence::ApiMemoryRequestedBase))
            return Ui::FormatAddress(record.apiMemoryLifecycle->requestedBase);
        if (record.apiTransfer)
        {
            if (record.apiTransfer->flags & Ksword::Evidence::ApiInjectionAddress) return Ui::FormatAddress(record.apiTransfer->address);
            if (record.apiTransfer->flags & Ksword::Evidence::ApiInjectionStartAddress) return Ui::FormatAddress(record.apiTransfer->startAddress);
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

    // 事件表行：八列原行，命中规则时紧跟一行行为说明；language 参数保留签名，界面只用中文。
    std::shared_ptr<const std::vector<Ui::VirtualListRow>> ProjectMonitorEventRows(
        const SegmentEvidence& evidence, const NativeLiveRuleProjection& rules,
        const std::vector<Ui::VirtualListRow>& original, bool /*chinese*/)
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
                operation = L"回调进入前观察"; // 内部事件不冒充系统导出。
            }
            const auto target = MonitorEventTarget(record); // 缺少结构对象时显示“—”，不用进程映像冒充被操作路径。
            Ui::VirtualListRow raw; // 明确八列，不再把来源和参数作为不可见的伪列复制出去。
            raw.stableKey = old.stableKey;
            raw.itemData = static_cast<LPARAM>(index);
            raw.cells = {std::to_wstring(record.sequence), old.cells[0],
                name.empty() ? L"—" : name,
                old.cells[1], old.cells[2], std::move(operation), target.empty() ? L"—" : target,
                record.apiCallbackEntry ? L"执行与返回结果未知" : record.apiResultText.empty() ? L"—" : record.apiResultText};
            rows->push_back(raw);
            // 只接受同源同坐标的确定命中；未知或规则失败没有行为行。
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
            raw.cells[5] = ApiBehaviorEventName({}, detail.behaviors);
            raw.cells[6].clear(); // 行为正文由页面跨操作／对象／结果三个单元格绘制。
            raw.cells[7].clear();
            int severity = -1; // 多命中沿用现有合并释义，背景取其中实际最高档位。
            for (const auto& behavior : detail.behaviors)
            {
                severity = (std::max)(severity, BehaviorSeverity(behavior));
            }
            constexpr COLORREF colors[]{RGB(50, 155, 90), RGB(220, 185, 35), RGB(230, 125, 35), RGB(210, 60, 60)};
            // 未声明严重度的旧规则也必须有填充；绿色为最低强调底，不补造low等级文本。
            raw.backgroundColor = colors[(std::max)(0, severity)];
            rows->push_back(std::move(raw));
        }
        return rows;
    }

    // 行为事件名称：每条命中优先中文名，缺中文时用英文原名，再缺用说明或规则 ID；可附 API 名。
    std::wstring ApiBehaviorEventName(std::wstring_view api,
        std::span<const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior> behaviors, bool /*chinese*/)
    {
        std::wstring text; // 多条命中用“；”连接。
        for (const auto& behavior : behaviors)
        {
            const auto& summary = behavior.titleZh.empty() ? behavior.title : behavior.titleZh;
            const auto& description = !behavior.summaryZh.empty() ? behavior.summaryZh : behavior.summary;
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

    std::vector<std::string> ApiBehaviorRuleIds(
        std::span<const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior> behaviors)
    {
        std::vector<std::string> ids; // 去重后保持命中顺序的规则 ID。
        for (const auto& behavior : behaviors)
        {
            if (!behavior.ruleId.empty() && std::find(ids.begin(), ids.end(), behavior.ruleId) == ids.end())
            {
                ids.push_back(behavior.ruleId);
            }
        }
        return ids;
    }

namespace
{
    // 规则命中详情：每条命中写“命中规则：名称（规则 ID：…）”、说明与依据，最后附规则原文。
    // 只格式化原标准文档，不删减 sourceMetadata；规则 ID 单独成段便于查找与跳转。
    std::wstring BehaviorDocumentDetails(const Ksword::Evidence::JsonValue& document)
    {
        const auto* behaviors = document.asArray();
        if (!behaviors || behaviors->empty()) return {};
        std::wstring text; // 详情正文。
        for (const auto& behavior : *behaviors)
        {
            const auto field = [&behavior](std::string_view name) {
                std::string value;
                if (const auto* item = behavior.find(name)) (void)item->tryGetString(value);
                return value;
            }; // 读取命中对象的字符串字段，缺失返回空串。
            auto title = field("titleZh"); // 优先中文名称，缺失时用英文原名。
            if (title.empty()) title = field("title");
            auto summary = field("summaryZh"); // 优先中文说明。
            if (summary.empty()) summary = field("summary");
            const auto ruleId = ks::r3::process::Utf8ToWide(field("ruleId")); // 规则 ID，供用户在规则页查找。
            text += L"\r\n命中规则：" + (title.empty() ? ruleId : ks::r3::process::Utf8ToWide(title) + L"（规则 ID：" + ruleId + L"）");
            if (!summary.empty()) text += L"\r\n说明：" + ks::r3::process::Utf8ToWide(summary);
            const auto evidence = field("evidence"); // 规则给出的判断依据。
            if (!evidence.empty()) text += L"\r\n依据：" + ks::r3::process::Utf8ToWide(evidence);
        }
        // 完整原文同时供详情搜索、复制和导出，保留另一语言和原来源字段。
        text += L"\r\n规则原文：\r\n" + ks::r3::process::Utf8ToWide(Ksword::Evidence::WriteJson(document, 2));
        return text;
    }
}

    std::wstring ApiBehaviorDetails(std::span<const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior> behaviors,
        bool /*chinese*/)
    {
        return BehaviorDocumentDetails(Ksword::BehaviorAnalysis::Rules::ApiPresetBehaviorsDocument(behaviors));
    }

    std::wstring ApiMatchBehaviorDetails(const Ksword::Evidence::JsonValue& match, bool /*chinese*/)
    {
        if (const auto* document = match.find("behaviors"); document && document->asArray() && !document->asArray()->empty())
        {
            return BehaviorDocumentDetails(*document);
        }
        const auto* legacy = match.find("behavior");
        if (!legacy || legacy->isNull()) return {};
        return BehaviorDocumentDetails(Ksword::Evidence::JsonValue::makeArray({*legacy}));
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
            return L"\r\n\r\n自动接管\r\n接管记录：格式无法识别";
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
    // 一条规则命中的位置与规则，后接全部命中行为；位置写成“采样数据第 N 段第 M 条”放在括号里。
    // 调用：AppendRuleMatch(text, L"命中", segment, match)。入参：目标文本、行标签、段号与命中。无返回值。
    void AppendRuleMatch(std::wstring& text, const wchar_t* label, std::uint64_t segment,
        const Ksword::BehaviorAnalysis::Rules::ApiPresetMatch& match)
    {
        // 行首：标签、API 名与规则 ID。
        text += L"\r\n" + std::wstring(label) + L"：" + ks::r3::process::Utf8ToWide(match.api) + L" · 规则 " +
            ks::r3::process::Utf8ToWide(match.ruleId);
        // 括号里：采样数据中的段号与条目序号，再接来源序号（与 NativeSessionApiFields 的命中写法一致）。
        text += L"（采样数据第 " + std::to_wstring(segment) + L" 段第 " + std::to_wstring(match.rawSequence) +
            L" 条，来源序号 " + std::to_wstring(match.sourceSequence) + L"）";
        text += ApiBehaviorDetails(ApiMatchBehaviors(match)); // 一份原包坐标承载全部行为，不按命中扩增原包计数。
    }

    // 进程的界面写法：只有 PID 与启动时间时写“PID n · 启动于 …”。
    std::wstring ReceiptProcess(std::uint64_t processId, std::uint64_t creation100ns)
    {
        return processId ? Ui::FormatProcessIdentity(L"", static_cast<std::uint32_t>(processId), creation100ns)
            : std::wstring(L"未知");
    }

    // 候选一侧在采样数据里的位置，写成“第 N 段第 M 条”；缺失时写“位置未知”。
    // 调用：L"（采样数据位置：写入 " + ReceiptLocation(latest.write) + L"）"。入参：候选一侧的记录引用。返回位置文字。
    std::wstring ReceiptLocation(const Ksword::BehaviorAnalysis::Detection::EvidenceRef& evidence)
    {
        if (!evidence.raw)
        {
            return L"位置未知";
        }
        return L"第 " + std::to_wstring(evidence.raw->segmentOrdinal) + L" 段第 " +
            std::to_wstring(evidence.raw->sequence) + L" 条";
    }
}

    // 规则命中进度：命中数与状态在前，最近命中逐条列出，规则集与摘要在最后。
    std::wstring ApiRuleProgress(const Ksword::BehaviorAnalysis::CooperativeApiRuleReceipt& receipt)
    {
        std::wstring text = L"\r\n规则命中：" + std::to_wstring(receipt.matchedRows) + L" 条"; // 与来源和归档独立的规则回执。
        if (!receipt.configError.empty())
        {
            text += L" · 规则库加载失败：" + ks::r3::process::Utf8ToWide(receipt.configError);
        }
        else if (receipt.failed)
        {
            text += L" · 规则检查中断，已有命中保留";
        }

        // 行为命中累计数取原 writer；只显示最近一部分时写明。
        text += L"\r\n行为命中：" + std::to_wstring(receipt.behaviorMatches) + L" 条";
        if (receipt.behaviorMatches > receipt.recentBehaviors.size())
        {
            text += L"（只显示最近 " + std::to_wstring(receipt.recentBehaviors.size()) + L" 条）";
        }
        for (const auto& behavior : receipt.recentBehaviors) // 有界窗口逐条使用自身原段与原序号。
        {
            AppendRuleMatch(text, L"命中", behavior.segmentOrdinal, behavior.match);
        }

        // latest 保留最近普通分类；只有同坐标、同来源序号且同规则才视为与窗口末条重复。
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
            AppendRuleMatch(text, L"最近命中", receipt.latestSegment, *receipt.latest);
        }

        // 规则集版本与摘要属于同一份冻结回执。
        if (!receipt.presetSet.empty())
        {
            text += L"\r\n规则集：" + ks::r3::process::Utf8ToWide(receipt.presetSet) +
                L"（SHA-256：" + ks::r3::process::Utf8ToWide(receipt.sourceSha256) + L"）";
        }
        return text;
    }

    // 输入为已核验原包的行快照，输出结论 + 技术信息；不查询现场或创建对象句柄。
    std::wstring ApiTransferDetails(const EvidenceRecord& record)
    {
        return CombineApiRecordDetail(BuildApiRecordDetail(record));
    }

    std::wstring ApiTransferSummary(const EvidenceRecord& record)
    {
        return BuildApiRecordDetail(record).summary;
    }

    std::wstring ApiTransferTechnical(const EvidenceRecord& record)
    {
        return BuildApiRecordDetail(record).technical;
    }

    std::vector<ApiDetailAddress> ApiTransferAddresses(const EvidenceRecord& record)
    {
        return CollectApiRecordAddresses(record);
    }

    // 输入已解码 AAAP1 行，输出 APC 入队详情；旧档案的 Reserve 字段保持零值。
    std::wstring ApiApcDetails(const EvidenceRecord& record)
    {
        return CombineApiRecordDetail(BuildApiApcDetail(record));
    }

    // 输入已核验行，返回设置线程上下文详情；无现场查询。
    std::wstring ApiContextDetails(const EvidenceRecord& record)
    {
        return CombineApiRecordDetail(BuildApiContextDetail(record));
    }

    // 输入已核验行，返回与 Qt 同源的节映射详情；详情仍由原宿主搜索、复制和导出。
    std::wstring ApiSectionMapDetails(const EvidenceRecord& record)
    {
        return CombineApiRecordDetail(BuildApiSectionMapDetail(record));
    }

    // 监控概览里的跨进程写入关联：三类关联各写累计数与最近一条，范围说明正面写出，JSON 回执放在技术信息。
    std::wstring ApiTransferProgress(const Ksword::BehaviorAnalysis::CooperativeApiTransferReceipt& receipt)
    {
        // 写入后创建线程。
        std::wstring text = L"\r\n写入后创建线程：共 " + std::to_wstring(receipt.candidateCount) + L" 条"; // 概览正文。
        if (receipt.evictedWrites)
        {
            text += L"（较早的 " + std::to_wstring(receipt.evictedWrites) + L" 次写入已不再参与关联）";
        }
        if (!receipt.recent.empty())
        {
            const auto& latest = receipt.recent.back(); // 同一已提交前缀最近形成的一对原始包。
            text += L"\r\n  最近一条：" + ReceiptProcess(latest.actorPid, latest.actorCreationFileTime) + L" → " +
                ReceiptProcess(latest.targetPid, latest.targetCreationFileTime);
            text += L"\r\n  写入起始地址 " + Ui::FormatAddress(latest.writtenAddress) + L"，实际写入 " +
                std::to_wstring(latest.writtenBytes) + L" 字节，请求线程入口 " + Ui::FormatAddress(latest.requestedStartAddress) +
                L"（采样数据位置：写入 " + ReceiptLocation(latest.write) + L"，创建线程 " + ReceiptLocation(latest.threadCreate) + L"）";
        }
        text += L"\r\n  范围：只关联实际写入与之后的线程创建请求；线程是否执行需看执行记录。";

        // 写入后 APC 入队。
        text += L"\r\n写入后 APC 入队：共 " + std::to_wstring(receipt.apcCandidateCount) + L" 条";
        if (!receipt.recentApc.empty())
        {
            const auto& latest = receipt.recentApc.back(); // 同采样已提交前缀最近的 APC 关联。
            text += L"\r\n  最近一条：" + ReceiptProcess(latest.actorPid, latest.actorCreationFileTime) + L" → " +
                ReceiptProcess(latest.targetPid, latest.targetCreationFileTime) + L" · TID " +
                std::to_wstring(latest.targetTid) + L" · " + Ui::FormatStartedAt(latest.targetThreadCreationFileTime);
            text += L"\r\n  写入起始地址 " + Ui::FormatAddress(latest.writtenAddress) + L"，实际写入 " +
                std::to_wstring(latest.writtenBytes) + L" 字节，APC 例程 " + Ui::FormatAddress(latest.requestedRoutineAddress) +
                L"（采样数据位置：写入 " + ReceiptLocation(latest.write) + L"，APC 入队 " + ReceiptLocation(latest.queue) + L"）";
        }
        text += L"\r\n  范围：入队成功后 APC 是否投递或执行需看执行记录；例程地址为请求值。";

        // 写入后设置线程上下文。
        text += L"\r\n写入后设置线程上下文：共 " + std::to_wstring(receipt.contextCandidateCount) + L" 条";
        if (!receipt.recentContext.empty())
        {
            const auto& latest = receipt.recentContext.back(); // 同一已提交前缀最近的写入/上下文关联。
            text += L"\r\n  最近一条：" + ReceiptProcess(latest.actorPid, latest.actorCreationFileTime) + L" → " +
                ReceiptProcess(latest.targetPid, latest.targetCreationFileTime) + L" · TID " +
                std::to_wstring(latest.targetTid) + L" · " + Ui::FormatStartedAt(latest.targetThreadCreationFileTime);
            text += L"\r\n  写入起始地址 " + Ui::FormatAddress(latest.writtenAddress) + L"，实际写入 " +
                std::to_wstring(latest.writtenBytes) + L" 字节，请求 IP " + Ui::FormatAddress(latest.requestedIp) +
                L"，请求 SP " + Ui::FormatAddress(latest.requestedSp) + L"，" + std::to_wstring(latest.contextArchitecture) +
                L" 位上下文（采样数据位置：写入 " + ReceiptLocation(latest.write) + L"，上下文请求 " + ReceiptLocation(latest.context) + L"）";
        }
        text += L"\r\n  范围：IP、SP 与寄存器组都是请求值；上下文是否生效、之后是否执行需看执行记录。";

        // 与 Qt 使用同一纯值投影的来源分组。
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

        // 技术信息：同一不可变回执分别保留网络与 ETW 原文；各自为空时不显示。
        const bool hasNetwork = receipt.networkTraffic.type() != Ksword::Evidence::JsonType::Null; // 是否有网络回执。
        const bool hasEtw = receipt.agentEtw.type() != Ksword::Evidence::JsonType::Null; // 是否有 ETW 回执。
        if (hasNetwork || hasEtw)
        {
            text += L"\r\n\r\n技术信息";
        }
        if (hasNetwork)
        {
            text += L"\r\n同一采样的网络回执：\r\n" + ks::r3::process::Utf8ToWide(
                Ksword::Evidence::WriteJson(receipt.networkTraffic));
        }
        if (hasEtw)
        {
            text += L"\r\n同一采样的 ETW 回执：\r\n" + ks::r3::process::Utf8ToWide(
                Ksword::Evidence::WriteJson(receipt.agentEtw));
        }
        return text;
    }
}
