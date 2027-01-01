// “监控与事件”页的详情区实现（lg1-27、lg1-19）。
// 详情正文是 Light 共享的字段视图 Ui::DetailFieldPane（上方搜索框，下方“名称 / 值”两列字段），
// 内容按“事件 → 规则命中 → 原始内容 → 采样概况 → 技术信息（默认折叠）”分组；各段文字仍由原来的说明函数生成，
// 再由 Ui::ParseDetailFieldText 整理成字段。承载仍是共享的 Ui::DetailLayoutHost：位置跟随全局“详细信息位置”，
// 宿主的“查找”跳到字段搜索框，“复制全部”“导出”输出全部字段（不受搜索影响）。
// 页面把一个不可见的占位窗口交给宿主当“主视图”；宿主移动占位窗口后，页面按它的范围摆放事件表、时间线与关系图。

#include "BehaviorAnalysisEventDetails.h"
#include "ApiTransferPresentation.h"
#include "NativeExecutionPresentation.h"
#include "NetworkReplayPresentation.h"
#include "RecordedProcessNames.h"
#include "../../Ui/Controls.h"
#include "../../Ui/DetailFieldPane.h"
#include "../../Ui/DetailFieldText.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/TimeFormat.h"

#include <commctrl.h>

#include <cwchar>
#include <iterator>
#include <utility>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis::AnalysisPage {
namespace {

constexpr UINT_PTR kDetailFrameSubclassId = 1; // 占位窗口子类编号。
// 关系图覆盖范围的固定说明（详情采样概况与空关系图共用）。
constexpr wchar_t kRelationshipCoverage[] = L"关系图只包含已记录的创建、写入和执行关系；没有记录的进程或线程关系不会显示。";

// DetailFrameProc 是占位窗口的子类：详情宿主自己移动它（展开/收起详情、切换详情位置）时，
// 投递一次 kDetailAreaChanged 让页面重新摆放结果区；页面自己布局期间的移动不再重复投递。
// 入参 data：Page 指针（占位窗口是页面子窗口，生命周期不长于 Page）。
LRESULT CALLBACK DetailFrameProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR data)
{
    auto* page = reinterpret_cast<Page*>(data); // 所属页面状态。
    if ((message == WM_SIZE || message == WM_MOVE) && page && !page->layingOut && !page->detailRelayoutQueued)
    {
        page->detailRelayoutQueued = ::PostMessageW(page->hwnd, kDetailAreaChanged, 0, 0) != FALSE;
    }
    if (message == WM_NCDESTROY)
    {
        ::RemoveWindowSubclass(hwnd, DetailFrameProc, id);
    }
    return ::DefSubclassProc(hwnd, message, wp, lp);
}

// EventDetailExtras 是事件详情里“结论”之外的补充：目标进程、API 模块、线程、原始参数/返回摘要、ETW 已解码字段。
// 调用：EventDetailExtras(record, conclusion, technical)；入参 record：事件记录；
//      conclusion：追加到详情首屏的结论字段（目标进程等）；technical：追加到“技术信息”段。
void EventDetailExtras(const EvidenceRecord& record, std::wstring& conclusion, std::wstring& technical)
{
    // 同一条记录里的目标进程（如创建、注入的对象），与上方来源进程分开显示。
    const auto targetInstance = RecordedTargetInstance(record); // 同包目标身份。
    if (record.targetProcessImage && record.targetProcessImage->pid == targetInstance.first &&
        record.targetProcessImage->creationFileTime == targetInstance.second)
    {
        conclusion += L"目标进程：" + Ui::FormatProcessIdentity(Utf8ToWide(record.targetProcessImage->name),
            record.targetProcessImage->pid, record.targetProcessImage->creationFileTime) + L"\r\n";
        if (!record.targetProcessImage->imagePath.empty())
        {
            conclusion += L"目标映像路径：" + Utf8ToWide(record.targetProcessImage->imagePath) + L"\r\n";
        }
    }
    if (!record.apiName.empty() && !record.apiModule.empty()) conclusion += L"API 模块：" + record.apiModule + L"\r\n";
    if (record.headerTid) conclusion += L"线程：TID " + std::to_wstring(*record.headerTid) + L"\r\n";

    // 原始参数/返回摘要与 ETW 已解码字段只放技术信息。
    if (!record.apiDetailText.empty()) technical += L"原始参数：" + record.apiDetailText + L"\r\n";
    if (!record.apiResultText.empty()) technical += L"原始返回：" + record.apiResultText + L"\r\n";
    if (record.etwFilterEvent)
    {
        const auto& event = *record.etwFilterEvent; // 同条已解码事件。
        technical += L"ETW 提供程序：" + event.providerText + L"\r\n事件 ID：" + std::to_wstring(event.eventId) +
            L"    版本：" + std::to_wstring(event.version) + L"    级别：" + std::to_wstring(event.level) +
            L"    操作码：" + std::to_wstring(event.opcode) + L"    任务：" + std::to_wstring(event.task) +
            L"    关键字：0x" + [&event] {
                wchar_t buffer[24]{}; // 关键字的十六进制文字。
                ::swprintf_s(buffer, L"%llX", static_cast<unsigned long long>(event.keyword));
                return std::wstring(buffer);
            }() + L"\r\n";
        if (!event.summary.empty()) technical += event.summary + L"\r\n";
        // 已解码字段逐个成为“ETW 字段 · 名称”，在字段视图里可单独搜索和复制。
        for (const auto& [name, value] : event.dataFields)
        {
            technical += L"ETW 字段 · " + name + L"：" + value + L"\r\n";
        }
    }
}

// RecordLocation 返回记录在采样里的位置文字：“采样数据第 N 段第 M 条”；网络与 ETW 记录写各自的类别。
// 调用：RecordLocation(record)。入参：一条已核验记录。返回：一行位置文字。
std::wstring RecordLocation(const EvidenceRecord& record)
{
    const wchar_t* stream = record.lane == RawEvidenceLane::NetworkTraffic ? L"网络记录" :
        record.lane == RawEvidenceLane::MixedEtw ? L"ETW 记录" : L"采样数据"; // 记录所属的数据类别。
    return std::wstring(stream) + L"第 " + std::to_wstring(record.segmentOrdinal) + L" 段第 " +
        std::to_wstring(record.sequence) + L" 条";
}

// ArchivedRelationText 从当前归档行生成关系标签（窄窗隐藏关系图时详情里仍能读到关系）；没有受支持的来源分类时返回空串。
std::wstring ArchivedRelationText(const EvidenceRecord& record)
{
    if (!record.segmentOrdinal) {
        return {};
    }
    const wchar_t* kind = nullptr; // 标签只表达回放器识别出的来源或候选。
    if (!record.apiFamily.empty()) {
        kind = L"未解析候选";
    } else if (record.callback) {
        kind = L"来源上下文 · KSword 回调";
    } else if (record.etw || record.network) {
        kind = L"来源上下文";
    }
    if (!kind) {
        return {};
    }
    // 使用当前选择实际所属的段号及记录序号，适用于跨段回放。
    return std::wstring(kind) + L" · " + RecordLocation(record);
}

// DetailSection 是事件详情里的一段：分组标题、“名称：值”逐行文字，以及没有名称的说明行使用的字段名。
struct DetailSection {
    std::wstring title;        // 分组标题，例如“事件”“规则命中”。
    std::wstring text;         // 段落文字，由各说明函数生成。
    std::wstring freeTextName; // 说明行的字段名，例如“说明”“内容”“提示”。
};

// AddSection 在文字不是空白时追加一段。
// 调用：AddSection(sections, L"事件", eventText)。入参：段列表、标题、文字、说明行字段名。无返回值。
void AddSection(std::vector<DetailSection>& sections, std::wstring title, std::wstring text,
    std::wstring freeTextName = L"说明")
{
    if (text.find_first_not_of(L" \t\r\n") == std::wstring::npos)
    {
        return;
    }
    DetailSection section; // 新的一段。
    section.title = std::move(title);
    section.text = std::move(text);
    section.freeTextName = std::move(freeTextName);
    sections.push_back(std::move(section));
}

// WriteDetailFields 把各段文字和技术信息整理成字段分组写进详情字段视图。
// 内容没变时不重写，避免定时刷新重置字段列表的滚动位置与选中行。
// 调用：WriteDetailFields(page, sections, technical)。入参：页面、按显示顺序排列的段、技术信息文字。无返回值。
void WriteDetailFields(Page& page, const std::vector<DetailSection>& sections, const std::wstring& technical)
{
    std::wstring signature; // 本次详情的完整文字（含分组标题），用来判断内容是否变化。
    for (const auto& section : sections)
    {
        signature += section.title;
        signature += L'\x1F';
        signature += section.text;
        signature += L'\x1E';
    }
    signature += technical;
    if (signature == page.displayedDetails)
    {
        return;
    }
    page.displayedDetails = std::move(signature);

    // 每段单独整理，段内的小标题（例如网络通信、通信字节预览）各自成组；技术信息默认折叠并放到最后。
    std::vector<Ui::FieldGroup> groups; // 写进字段视图的全部分组。
    for (const auto& section : sections)
    {
        auto parsed = Ui::ParseDetailFieldText(section.text,
            Ui::DetailFieldTextOptions{section.title, section.freeTextName, false}); // 本段整理出的分组。
        groups.insert(groups.end(), std::make_move_iterator(parsed.begin()), std::make_move_iterator(parsed.end()));
    }
    auto technicalGroups = Ui::ParseDetailFieldText(technical,
        Ui::DetailFieldTextOptions{L"技术信息", L"说明", true}); // 技术信息整理出的分组。
    groups.insert(groups.end(), std::make_move_iterator(technicalGroups.begin()),
        std::make_move_iterator(technicalGroups.end()));
    Ui::MergeFieldGroupsByTitle(groups);
    Ui::SetDetailFieldPaneGroups(page.details, std::move(groups));
}

} // namespace

bool CreateEventDetails(Page& page)
{
    // 详情正文：共享字段视图（搜索框 + “名称 / 值”字段列表）；随后交给共享详情宿主托管位置。
    page.details = Ui::CreateDetailFieldPane(page.hwnd, kDetails, L"搜索字段名或值");
    // 主区域占位窗口：不可见，只用来让宿主告诉页面“事件表与关系图可以用多大的地方”。
    page.detailFrame = ::CreateWindowExW(0, L"STATIC", L"", WS_CHILD, 0, 0, 0, 0, page.hwnd,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kDetailFrame)), ::GetModuleHandleW(nullptr), nullptr);
    // 选中网络记录的导出动作：作用于当前详情对应的事件，放在采样工具行里。
    page.networkExportPcap = Ui::CreateButton(page.hwnd, kNetworkExportPcap, L"导出 PCAP…", 0, 0, 0, 0);
    page.networkExportJson = Ui::CreateButton(page.hwnd, kNetworkExportJson, L"导出 JSONL…", 0, 0, 0, 0);
    if (!page.details || !page.detailFrame || !page.networkExportPcap || !page.networkExportJson)
    {
        return false;
    }
    ::EnableWindow(page.networkExportPcap, FALSE);
    ::EnableWindow(page.networkExportJson, FALSE);
    if (!::SetWindowSubclass(page.detailFrame, DetailFrameProc, kDetailFrameSubclassId, reinterpret_cast<DWORD_PTR>(&page)))
    {
        return false;
    }
    // 共享详情宿主接管正文的位置（右侧 / 下方折叠 / 独立窗口按全局设置），并提供查找、复制全部、导出。
    page.detailHost = std::make_unique<Ui::DetailLayoutHost>();
    page.layingOut = true; // 创建期间的占位移动不触发重新布局。
    const bool hosted = page.detailHost->create(page.hwnd, page.detailFrame, page.details, L"事件详情");
    if (hosted)
    {
        page.detailHost->setSelectionAvailable(true); // 详情始终有内容（选中事件、采样概况或下一步提示）。
        // 宿主按钮接上字段视图：“复制全部”“导出”输出全部字段，“查找”跳到字段搜索框。
        const HWND fields = page.details; // 字段视图句柄，随页面销毁；宿主先于它撤下。
        Ui::DetailContentActions actions; // 交给宿主的文本来源与查找动作。
        actions.document = [fields] { return Ui::DetailFieldPaneDocument(fields); };
        actions.find = [fields] { Ui::FocusDetailFieldPaneSearch(fields); };
        page.detailHost->setContentActions(std::move(actions));
        Ui::SetDetailFieldPaneEmptyText(page.details, L"选择一条事件查看详情");
    }
    page.layingOut = false;
    if (!hosted)
    {
        return false;
    }
    AddButtonTip(page.tooltip, page.hwnd, page.networkExportPcap, L"把选中的网络记录导出为 PCAP，可用 Wireshark 打开；需要记录里有完整 IP 报文。");
    AddButtonTip(page.tooltip, page.hwnd, page.networkExportJson, L"把选中的网络记录连同来源和全部已保存字节导出为 JSONL。");
    return true;
}

RECT LayoutEventDetails(Page& page, const RECT& area)
{
    if (!page.detailHost || !page.detailFrame)
    {
        return area;
    }
    page.layingOut = true; // 宿主同步移动占位窗口，这次移动不再投递重新布局。
    page.detailHost->layout(area);
    page.layingOut = false;
    RECT main{}; // 宿主留给结果的主区域（占位窗口的位置）。
    ::GetWindowRect(page.detailFrame, &main);
    ::MapWindowPoints(nullptr, page.hwnd, reinterpret_cast<POINT*>(&main), 2);
    return main;
}

// 由选择、回放发布和语言刷新路径调用；读取 Page 当前快照与选择，按段整理后写进详情字段视图，不返回值。
void UpdateDetails(Page& page)
{
    UpdateNetworkExportActions(page); // 全部详情分支共用资格更新，失败的新读取不改写来源。
    std::vector<DetailSection> sections; // 详情正文的各段，按显示顺序排列。
    std::wstring technical;              // “技术信息”段：采样 ID、坐标、原始值和 JSON 原文，默认折叠放在最后。
    if (!page.liveView && page.selectedFile)
    {
        // 共享元数据文档保留路径、原身份、字节数、摘要及缺口状态；整份 JSON 作为一个字段，悬停或复制可看全文。
        const auto document = Ksword::Evidence::WriteJson(Ksword::BehaviorAnalysis::FileArtifactJson(*page.selectedFile), 2);
        AddSection(sections, L"落地文件", L"文件元数据：\r\n" + Utf8ToWide(document));
        WriteDetailFields(page, sections, technical);
        return;
    }
    if (!page.liveView && (page.selectedExecution || page.selectedNativeHistory))
    {
        const auto& source = page.selectedNativeHistory ? page.selectedNativeHistory->sourceDocument
            : page.selectedExecution->sourceDocument; // 两端同一份规范源，独立历史不补API请求。
        AddSection(sections, L"执行记录", NativeExecutionDetails(source));
        if (page.workspace && !page.diagnosticStatus.empty()) technical += page.diagnosticStatus + L"\r\n";
        WriteDetailFields(page, sections, technical);
        return;
    }
    const auto* record = SelectedRecord(page);
    if (page.liveView) {
        std::wstring eventText;   // “事件”段：事件名、时间、进程与线程。
        std::wstring rulesText;   // “规则命中”段：命中的规则、说明、依据与规则原文。
        std::wstring contentText; // “原始内容”段：记录预览。
        std::wstring stateText;   // 没有选中事件时的监控状态或下一步提示。
        std::wstring ruleSetText; // 本次使用的规则集，以及规则库读取失败的说明。
        // 实时视图：选中记录时先写事件本身，再写命中的规则；会话身份与序号进技术信息。
        if (const auto* evidence = DisplayedEvidence(page); evidence && evidence->identity) {
            const auto& identity = *evidence->identity;
            technical += identity.projectId.empty() ? L"实时会话：" + WideAscii(identity.sampleId) + L"\r\n" :
                L"项目 ID：" + WideAscii(identity.projectId) + L"\r\n采样 ID：" + WideAscii(identity.sampleId) + L"\r\n";
        }
        if (record) {
            // 事件名与事件时间在前；时间的原值、时钟与排序资格放进技术信息。
            eventText += L"事件：" + RecordName(*record) + L"\r\n事件时间：" + EvidenceTimeText(*record) + L"\r\n";
            technical += EvidenceTimeTechnical(*record);
            EventDetailExtras(*record, eventText, technical); // 目标进程、线程、原始参数与 ETW 字段。
            if (page.liveProjection)
            {
                const auto& projection = *page.liveProjection; // 只消费后台已冻结的规则身份、命中及诊断。
                if (const auto* rules = RuleDetailsForRecord(projection, *record))
                {
                    rulesText += ApiBehaviorDetails(rules->behaviors);
                    if (!rules->diagnostics.isNull())
                    {
                        technical += L"规则求值诊断：\r\n" + Utf8ToWide(Ksword::Evidence::WriteJson(rules->diagnostics, 2)) + L"\r\n";
                    }
                }
            }
            contentText = record->preview;
            technical += L"实时序号：" + std::to_wstring(record->sequence) + L"\r\n接收计时器刻度：" + Number(record->receiveQpc) + L"\r\n";
            if (record->rawSequence) {
                technical += L"保存位置：采样数据第 " + std::to_wstring(record->segmentOrdinal) + L" 段，序号 " +
                    Number(record->rawSequence) + L"\r\n";
            }
        } else if (ApiMode(page)) {
            if (const auto& api = page.liveStatus.api; api) {
                stateText = L"项目：" + api->manifestPath;
                // JSONL 来源仍显示所跟随的文件；其它来源直接显示监控状态。
                if (!api->explicitAttachment && !api->cooperative && !api->launched)
                {
                    stateText += L"\r\n跟随的文件：" + api->sourcePath;
                }
                stateText += L"\r\n\r\n" + FormatLiveStatus(page.liveStatus);
            }
        } else {
            stateText = L"选择一条事件查看详情。";
        }
        if (page.liveProjection)
        {
            const auto& rules = *page.liveProjection; // 零记录及零命中也保留本次规则身份/加载失败。
            if (!rules.rulePresetSet.empty())
            {
                ruleSetText += L"规则集：" + rules.rulePresetSet + L"\r\n";
                technical += L"规则文件 SHA-256：" + rules.ruleSourceSha256 + L"\r\n";
            }
            if (!rules.ruleConfigError.empty())
            {
                ruleSetText += L"规则库读取失败，本次不显示规则命中：" + rules.ruleConfigError + L"\r\n";
            }
        }
        if (page.workspace && !page.diagnosticStatus.empty()) technical += page.diagnosticStatus + L"\r\n";
        // 段顺序：事件 → 规则命中 → 原始内容 → 监控状态 → 规则；技术信息由 WriteDetailFields 放到最后。
        AddSection(sections, L"事件", std::move(eventText));
        AddSection(sections, L"规则命中", std::move(rulesText));
        AddSection(sections, L"原始内容", std::move(contentText), L"内容");
        const bool apiMonitoring = ApiMode(page); // 没有选中事件时，API 采样显示监控状态，其它情况显示下一步提示。
        AddSection(sections, apiMonitoring ? L"监控状态" : L"提示", std::move(stateText), apiMonitoring ? L"说明" : L"提示");
        AddSection(sections, L"规则", std::move(ruleSetText));
        WriteDetailFields(page, sections, technical);
        return;
    }
    const auto* archive = DisplayedArchive(page); // 同时拥有当前选择的原始记录和规则回执。
    std::wstring sampleText;   // 采样概况（分类、规则版本、覆盖说明）。
    std::wstring callbackText; // 回调批次的读取情况；自带技术信息，单独成段，避免后面的概况字段落进技术信息。
    const std::wstring sampleTitle = page.samplePreview ? L"采样预览" : L"当前采样"; // 采样概况分组的标题。
    if (archive && archive->evidence.identity) {
        const auto& snapshot = *archive;
        const auto& evidence = snapshot.evidence;
        const auto& identity = *evidence.identity;
        // 采样概况：选中记录时放在记录之后；没有选中记录时作为首屏。标题由分组承担，正文只写字段。
        if (snapshot.callback) callbackText = CallbackReplayDetails(*snapshot.callback);
        else sampleText += snapshot.classification + L"\r\n" + kRelationshipCoverage + L"\r\n";
        if (snapshot.sample && (evidence.apiClues || snapshot.checkpoint.kind == ReplayCheckpointKind::PassiveApi)) {
            sampleText += L"监控覆盖：未知。规则只使用已确认保存的 API 记录。\r\n";
        }
        const bool hasRuleReplay = snapshot.apiRules.has_value() || !snapshot.rulePresetSet.empty() ||
            !snapshot.ruleConfigError.empty(); // 已加载、失败或配置诊断均需要在详情中留下状态。
        if (hasRuleReplay) {
            if (!snapshot.rulePresetSet.empty()) {
                sampleText += L"规则集：" + snapshot.rulePresetSet + L"\r\n";
                technical += L"当前规则文件 SHA-256：" + snapshot.ruleSourceSha256 + L"\r\n";
            }
            // 与监控时使用的规则比较：只比较两份都存在的摘要。
            const auto& recordedSha = snapshot.checkpoint.recordedRuleSourceSha256; // 监控时实际记录的规则摘要。
            std::wstring comparison = L"未知（监控时没有记录规则版本）"; // 当前规则与监控时规则的三态比较结果。
            if (!recordedSha.empty()) {
                technical += L"监控时规则文件 SHA-256：" + Utf8ToWide(recordedSha) + L"\r\n";
                const bool currentShaKnown = !snapshot.ruleSourceSha256.empty(); // 规则读取失败时不比较。
                const bool sameRuleContent = currentShaKnown && Utf8ToWide(recordedSha) == snapshot.ruleSourceSha256;
                comparison = !currentShaKnown ? L"未知" : sameRuleContent ? L"一致" : L"已变化，命中结果按当前规则计算";
            }
            sampleText += L"与监控时的规则：" + comparison + L"\r\n";
            if (!snapshot.ruleConfigError.empty()) {
                sampleText += L"规则库读取失败，本次不显示规则命中：" + snapshot.ruleConfigError + L"\r\n";
            } else if (!snapshot.apiRules) {
                sampleText += L"规则计算失败，已保存的记录仍可查看。\r\n";
            }
        }

        // 监控记录的原始 JSON 只放技术信息，复制/导出详情时仍完整保留。
        if (!snapshot.checkpoint.apiStartupJson.empty())
        {
            technical += L"监控启动记录：\r\n" + Utf8ToWide(snapshot.checkpoint.apiStartupJson) + L"\r\n";
        }
        if (!snapshot.checkpoint.apiProcessExitJson.empty())
        {
            technical += L"目标进程退出记录：\r\n" + Utf8ToWide(snapshot.checkpoint.apiProcessExitJson) + L"\r\n";
        }
        if (!snapshot.checkpoint.apiTerminationJson.empty())
        {
            technical += L"API 监控结束记录：\r\n" + Utf8ToWide(snapshot.checkpoint.apiTerminationJson) + L"\r\n";
        }
        if (!snapshot.checkpoint.apiCaptureIntegrityJson.empty())
        {
            technical += L"监控完整性：\r\n" + Utf8ToWide(snapshot.checkpoint.apiCaptureIntegrityJson) + L"\r\n";
        }

        // 采样身份、文件位置与段信息。
        technical += L"采样 ID：" + WideAscii(identity.sampleId) + L"\r\n项目 ID：" + WideAscii(identity.projectId) + L"\r\n" +
            (snapshot.sample ? L"项目文件：" : L"采样数据文件：") + snapshot.path + L"\r\n数据流类型：" +
            std::to_wstring(identity.streamKind) + L"\r\n";
        // 多段采样的文件标识属于最新段，不用它描述选中的历史行。
        if (!snapshot.mixedStatus.empty()) technical += snapshot.mixedStatus + L"\r\n";
        else if (snapshot.checkpoint.lastVerifiedOrdinal <= 1) {
            technical += L"段号：" + std::to_wstring(identity.ordinal) + L"\r\n";
            if (!snapshot.callback && snapshot.checkpoint.kind != ReplayCheckpointKind::PassiveApi) {
                technical += L"段创建时间：" + Ui::FormatFileTimeLocal(evidence.createdUtc100ns) + L"（原值 " +
                    Ui::FormatFileTimeRaw(evidence.createdUtc100ns) + L"）\r\n文件标识：" +
                    (evidence.fileIdentity.empty() ? L"不可用" : evidence.fileIdentity) + L"\r\n";
            }
        }
        if (!snapshot.networkStatus.empty()) sampleText += snapshot.networkStatus + L"\r\n";
    }
    if (record) {
        std::wstring eventText;   // “事件”段：事件名、时间、进程、API 类别、参数摘要与关系。
        std::wstring rulesText;   // “规则命中”段：命中的规则、说明、依据与规则原文。
        // 结论字段：事件名、时间、进程、API 类别、参数摘要；时间的原值与时钟放进技术信息。
        eventText += L"事件：" + RecordName(*record) + L"\r\n";
        eventText += L"事件时间：" + EvidenceTimeText(*record) + L"\r\n"; // 详情与事件列、时间线使用同一时间。
        technical += EvidenceTimeTechnical(*record);
        if (!record->apiName.empty() || record->etw)
        {
            const auto creation = RecordedSourceCreation(*record); // 事件里记录的进程启动时间；0 表示没有记录。
            std::wstring processName; // 事件里记录的进程名；没有时显示“未知进程”。
            const auto* image = MonitorRecordedImage(*record); // 事件里记录的进程映像信息。
            if (image) processName = Utf8ToWide(image->name);
            eventText += L"进程：" + Ui::FormatProcessIdentity(processName.empty() ? L"未知进程" : processName,
                record->headerPid.value_or(0), creation) + L"\r\n";
            if (image && !image->imagePath.empty())
            {
                eventText += L"映像路径：" + Utf8ToWide(image->imagePath) + L"\r\n";
            }
        }
        if (page.selectedCandidate) eventText += L"该记录已不在当前显示范围内，详情仍来自同一份已保存的数据。\r\n";
        if (!record->apiFamily.empty()) {
            eventText += L"API 类别：" + ApiFamilyLabel(record->apiFamily) + L"\r\n";
            technical += L"API 类别 ID：" + record->apiFamily + L"\r\n";
        }
        if (const auto summary = ApiTransferSummary(*record); !summary.empty()) eventText += summary + L"\r\n";
        EventDetailExtras(*record, eventText, technical); // 目标进程、线程、原始参数与 ETW 字段。
        // 窄窗隐藏关系图时，详情里仍能读到关系。
        if (const auto relation = ArchivedRelationText(*record); !relation.empty()) {
            eventText += L"关系：" + relation + L"\r\n";
        }
        if (archive) {
            const auto* rules = RuleDetailsForRecord(*archive, *record); // 表内和表外详情统一按原始坐标取结果。
            if (rules) {
                rulesText += ApiBehaviorDetails(rules->behaviors);
                if (!rules->grouped.empty()) {
                    technical += L"规则 ID（汇总）：" + Utf8ToWide(rules->grouped) + L"\r\n" +
                        L"规则 ID（细分）：" + Utf8ToWide(rules->byCategory) + L"\r\n";
                }
                if (!rules->diagnostics.isNull())
                {
                    technical += L"规则求值诊断：\r\n" + Utf8ToWide(Ksword::Evidence::WriteJson(rules->diagnostics, 2)) + L"\r\n";
                }
            }
            if (record->apiName.empty())
            {
                const auto input = OriginalRuleInput(*record); // 不因零命中或“未知”丢掉真实输入。
                if (input)
                {
                    technical += L"规则使用的字段：\r\n" + OriginalRuleInputText(*input) + L"\r\n";
                }
            }
            if (!record->apiName.empty())
            {
                technical += L"API 记录流水号：" + std::to_wstring(record->apiSourceSequence) + L"\r\n";
            }
        }
        if (archive && !record->apiClue.empty())
        {
            const auto ruleEvidence = RuleEvidenceOf(*record); // 与后台规则计算使用同一份字段。
            const auto api = NarrowApiText(record->apiClue); // 规则输入中的原始 API 名称。
            const auto family = NarrowApiText(record->apiFamily); // 分类器产生的稳定类别 ID。
            const auto fields = Rules::ProjectApiPresetFields(api, family,
                record->memoryWriteReturn, ruleEvidence); // 规则条件匹配时使用的本行字段。
            const auto inputText = Rules::FormatApiPresetFields(fields); // 与规则计算完全相同的已知字段。
            technical += L"规则比对输入：\r\n" + Utf8ToWide(inputText) + L"\r\n";
        }
        // 原始内容：网络记录用网络通信详情（含字节预览），其它记录用记录预览。
        std::wstring contentText = record->network ? NetworkReplayDetails(*record->network) : record->preview; // “原始内容”段。

        // 记录在采样数据中的位置与格式字段，只放技术信息。
        if (const auto apiTechnical = ApiTransferTechnical(*record); !apiTechnical.empty()) technical += apiTechnical + L"\r\n";
        if (archive && !archive->mixedStatus.empty()) technical += L"位置：" + RecordLocation(*record) + L"\r\n";
        technical += L"记录序号：" + std::to_wstring(record->sequence) + L"    段号：" + std::to_wstring(record->segmentOrdinal);
        if (record->lane != RawEvidenceLane::NetworkTraffic)
        {
            technical += L"    块号：" + std::to_wstring(record->blockOrdinal);
        }
        technical += L"    文件偏移：" + std::to_wstring(record->offset) + L" 字节\r\n";
        // 网络记录没有块号或负载大小，不把默认零显示成实际值。
        if (record->lane != RawEvidenceLane::NetworkTraffic)
        {
            technical += L"类型：" + std::to_wstring(record->type) + L"    格式版本：" + std::to_wstring(record->schemaVersion) +
                L"    标志：" + std::to_wstring(record->flags) + L"    负载：" + std::to_wstring(record->payloadBytes) + L" 字节\r\n";
        }
        if (record->eventOrdinal) {
            technical += L"事件序号：" + Number(record->eventOrdinal) + L"    来源字典 ID：" + Number(record->sourceDictionaryId) +
                L"    来源代次 ID：" + Number(record->epochDictionaryId) + L"\r\n记录的 PID：" + Number(record->headerPid) +
                L"    记录的 TID：" + Number(record->headerTid) + L"\r\n";
        }
        // 段顺序：事件 → 规则命中 → 原始内容 → 采样概况；技术信息由 WriteDetailFields 放到最后。
        const bool network = record->network.has_value(); // 网络记录的原始内容分组叫“网络通信”。
        AddSection(sections, L"事件", std::move(eventText));
        AddSection(sections, L"规则命中", std::move(rulesText));
        AddSection(sections, network ? L"网络通信" : L"原始内容", std::move(contentText), L"内容");
        AddSection(sections, sampleTitle, sampleText);
        AddSection(sections, L"回调记录", callbackText);
    } else {
        // 没有选中记录：先给采样概况，再给下一步提示。
        AddSection(sections, sampleTitle, sampleText);
        AddSection(sections, L"回调记录", callbackText);
        std::wstring hint; // 下一步提示。
        if (archive && archive->callback && archive->evidence.rows.empty()) hint = L"该批次没有保存线程创建记录。";
        else if (archive) hint = L"选择一条事件查看详情。";
        else if (page.project) hint = L"项目：" + page.project->manifestPath + L"\r\n选择一个采样查看事件，或开始监控。";
        else hint = L"新建或打开项目后，可以查看采样里的事件。";
        AddSection(sections, L"提示", std::move(hint), L"提示");
    }
    if (page.workspace && !page.diagnosticStatus.empty()) technical += page.diagnosticStatus + L"\r\n";
    WriteDetailFields(page, sections, technical);
    if (!TreeView_GetCount(page.transferTree.hwnd()))
    {
        // 关系树为空时，关系图显示当前记录的引用。
        std::vector<std::wstring> references;
        if (record && record->eventOrdinal)
        {
            references.push_back(L"事件 #" + Number(record->eventOrdinal) + L" · 归档字段 / 未解析");
            if (record->sourceDictionaryId) references.push_back(L"来源字典 #" + Number(record->sourceDictionaryId));
            if (record->rawSequence) references.push_back(L"主原始记录 #" + Number(record->rawSequence));
            else if (record->epochDictionaryId) references.push_back(L"来源代次 #" + Number(record->epochDictionaryId));
        }
        else if (record)
        {
            const auto relation = ArchivedRelationText(*record);
            if (!relation.empty()) references.push_back(relation);
        }
        else if (archive)
        {
            references.push_back(kRelationshipCoverage);
        }
        page.relationshipCanvas.PublishReferences(references); // 原有引用回退也进入同一专业画布。
    }
    ::InvalidateRect(page.hwnd, &page.graph, FALSE);
}

void ShowEventDetails(Page& page)
{
    // 共享宿主负责展开（下方折叠时）或显示独立窗口，并把焦点交给正文。
    if (page.detailHost && page.detailHost->showDetails())
    {
        return;
    }
    if (::IsWindowVisible(page.details))
    {
        ::SetFocus(page.details);
    }
}

void SetEventDetailsPageVisible(Page& page, bool visible)
{
    if (page.detailHost)
    {
        page.detailHost->setPageVisible(visible);
    }
}

void DestroyEventDetails(Page& page)
{
    page.detailHost.reset(); // 先退共享详情宿主（归还正文、关闭独立窗口），再让页面销毁唯一的详情正文。
}

std::vector<HWND> EventDetailTabStops(const Page& page)
{
    std::vector<HWND> stops; // 宿主的按钮在前，字段视图内部的搜索框与字段列表在后。
    const HWND pane = page.details ? ::GetParent(page.details) : nullptr; // 宿主托管正文的面板。
    if (pane && pane != page.hwnd)
    {
        for (HWND child = ::GetWindow(pane, GW_CHILD); child; child = ::GetWindow(child, GW_HWNDNEXT))
        {
            if (child != page.details && (::GetWindowLongPtrW(child, GWL_STYLE) & WS_TABSTOP))
            {
                stops.push_back(child);
            }
        }
    }
    // 字段视图本身只是容器，键盘停在它内部真正可输入、可选择的控件上。
    const auto fieldStops = Ui::DetailFieldPaneTabStops(page.details); // 搜索框、正则开关、清除按钮与字段列表。
    stops.insert(stops.end(), fieldStops.begin(), fieldStops.end());
    return stops;
}

// 输入当前页面，返回已发布结果的原采样或空值；目录草稿和现场行不能提供归档导出身份。
std::optional<ProjectReplayRequest> NetworkExportSample(const Page& page)
{
    const auto* archive = page.liveView ? nullptr : DisplayedArchive(page); // 与详情共用发布快照。
    if (!archive || !archive->sample || !archive->evidence.identity ||
        archive->sample->projectId != archive->evidence.identity->projectId ||
        archive->sample->sampleId != archive->evidence.identity->sampleId)
    {
        return std::nullopt;
    }
    return archive->sample;
}

// 无I/O；按当前详情与单个在途事务更新按钮，零坐标不能降级成最新段或预览。
void UpdateNetworkExportActions(Page& page)
{
    const bool otherSelection = page.selectedFile || page.selectedExecution || page.selectedNativeHistory; // 详情显示的是文件或执行记录。
    const auto* record = !otherSelection ? SelectedRecord(page) : nullptr; // 对象/原生历史详情不得沿用旧网络选择。
    const bool hasSample = NetworkExportSample(page).has_value(); // 详情对应项目里已发布的采样。
    const bool busy = !page.filterEdits || page.filterEdits->running(); // 单个后台槽正在导出或保存。
    const bool exportable = record && record->network && record->lane == RawEvidenceLane::NetworkTraffic &&
        record->segmentOrdinal != 0 && record->sequence != 0; // 记录有完整坐标。
    const bool available = hasSample && exportable && !page.retiring && !busy; // 忙时保留可读的释义。
    ::EnableWindow(page.networkExportPcap, available);
    ::EnableWindow(page.networkExportJson, available);

    // 灰显原因（lg1-25），与上面的条件一一对应。
    std::wstring reason; // 灰显时显示的短句；可用时为空。
    if (!available)
    {
        if (page.retiring) reason = L"页面正在关闭";
        else if (busy) reason = L"另一项导出或保存还在进行，请稍候";
        else if (otherSelection) reason = L"先在事件表里选择一条网络流量事件";
        else if (!hasSample) reason = L"需要显示项目里的采样";
        else if (!record) reason = L"先选择一条网络流量事件";
        else if (!record->network) reason = L"选中的事件不是网络流量";
        else reason = L"这条记录没有完整保存，不能导出";
    }
    page.buttonTips.SetReason(page.networkExportPcap, reason);
    page.buttonTips.SetReason(page.networkExportJson, reason);
}

// 输入冻结采样、原记录及格式；UI只选择目的地，后台沿既有保存槽核验并写完整字节。
void ExportNetworkRecord(Page& page, ProjectReplayRequest sample, EvidenceRecord record, bool pcap)
{
    if (page.retiring || page.filterEdits->running() || !record.network ||
        record.lane != RawEvidenceLane::NetworkTraffic || !record.segmentOrdinal || !record.sequence)
    {
        return;
    }
    const HWND hwnd = page.hwnd; // 原生保存框运行嵌套循环，返回后核对页面寿命。
    const auto expected = reinterpret_cast<LONG_PTR>(&page); // 防止复用HWND被误认为原页面。
    const auto name = L"network-" + std::to_wstring(record.segmentOrdinal) + L"-" + std::to_wstring(record.sequence) +
        (pcap ? L".pcap" : L".jsonl"); // 文件名保留本次段号与序号。
    Ui::TextExportDestination destination; // 共享选择器返回纯路径，不交后台任何控件句柄。
    std::wstring error; // 取消不改旧状态，失败显示原原因。
    const auto chosen = Ui::ChooseTextExportDestination(hwnd, name.c_str(), // 区分用户取消、选择失败与有效目的地。
        pcap ? L"导出网络记录为 PCAP" : L"导出网络记录为 JSONL",
        pcap ? L"PCAP (*.pcap)\0*.pcap\0所有文件\0*.*\0" : L"JSONL (*.jsonl)\0*.jsonl\0所有文件\0*.*\0",
        pcap ? L"pcap" : L"jsonl", destination, &error); // 不隐式改格式。
    if (!::IsWindow(hwnd) || ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) != expected)
    {
        return;
    }
    if (chosen != Ui::SaveTextFileResult::Saved)
    {
        if (chosen == Ui::SaveTextFileResult::Failed)
        {
            page.networkExportStatus = error;
            UpdateStatus(page);
        }
        return;
    }
    if (page.retiring || page.filterEdits->running())
    {
        return; // 保存框期间另一事务已受理，不能替换原在途写入。
    }
    // 后台仅携带原采样、非零坐标、格式和目的地；关闭页面只撤回回投，不借用详情内存。
    page.filterEdits->request([sample = std::move(sample), ordinal = record.segmentOrdinal,
        sequence = record.sequence, pcap, destination]
    {
        return ExportNetworkReplayRecord(sample, ordinal, sequence, pcap, destination); // 只读重开并导出原记录全部字节。
    }, [&page](std::uint64_t, std::optional<std::wstring>&& result, std::exception_ptr exception)
    {
        page.networkExportStatus = exception || !result ? L"导出网络记录失败，请重试。" : *result;
        UpdateStatus(page); // 结果进消息条，不改写详情、选区及草稿。
    });
    page.networkExportStatus = page.filterEdits->running() ? L"正在导出网络记录…" : L"上一次导出还在进行，请稍后重试。";
    UpdateStatus(page);
}

bool HandleEventDetailCommand(Page& page, WPARAM wp)
{
    const int id = LOWORD(wp); // 控件编号。
    if ((id != kNetworkExportPcap && id != kNetworkExportJson) || HIWORD(wp) != BN_CLICKED)
    {
        return false;
    }
    if (page.retiring)
    {
        return true;
    }
    const auto sample = NetworkExportSample(page); // 点击时冻结实际详情对应的原采样。
    const auto* record = !page.selectedFile && !page.selectedExecution && !page.selectedNativeHistory ?
        SelectedRecord(page) : nullptr; // 保留窗口外原行的精确坐标。
    if (sample && record)
    {
        ExportNetworkRecord(page, *sample, *record, id == kNetworkExportPcap);
    }
    return true;
}

std::optional<ArchivedMemoryPayloadPrefill> SelectedEventPayloadPrefill(const Page& page)
{
    // 只在查看采样时、详情对应的是一条事件记录时预填；文件与执行记录没有事件地址。
    if (page.liveView || page.selectedFile || page.selectedExecution || page.selectedNativeHistory)
    {
        return std::nullopt;
    }
    const auto* record = SelectedRecord(page); // 详情当前对应的事件。
    if (!record)
    {
        return std::nullopt;
    }
    ArchivedMemoryPayloadPrefill prefill; // 预填结果。
    // 1) 分配、保护等内存操作：实际返回的基址与长度都已确认时一起预填。
    if (record->apiMemoryLifecycle)
    {
        const auto& fields = *record->apiMemoryLifecycle;
        if ((fields.flags & Ksword::Evidence::ApiMemoryOutputBase) != 0 &&
            (fields.flags & Ksword::Evidence::ApiMemoryOutputBytes) != 0 && fields.outputBytes != 0)
        {
            prefill.base = fields.outputBase;
            prefill.length = fields.outputBytes;
            return prefill;
        }
    }
    // 2) 跨进程写入：写入起始地址与实际写入的字节数都已确认时一起预填。
    if (record->apiTransfer)
    {
        const auto& fields = *record->apiTransfer;
        if (fields.operation == Ksword::Evidence::ApiInjectionOperation::MemoryWrite &&
            (fields.flags & Ksword::Evidence::ApiInjectionAddress) != 0 &&
            (fields.flags & Ksword::Evidence::ApiInjectionCompletedLength) != 0 && fields.completedBytes != 0)
        {
            prefill.base = fields.address;
            prefill.length = fields.completedBytes;
            return prefill;
        }
    }
    // 3) 其它：详情里第一个已知地址，长度留给用户填写。
    const auto addresses = ApiTransferAddresses(*record); // 详情里出现的全部已知地址。
    if (addresses.empty())
    {
        return std::nullopt;
    }
    prefill.base = addresses.front().address;
    return prefill;
}

std::optional<EventAddress> EventAddressForProcess(const Page& page, const EvidenceRecord* preferred,
    std::uint32_t pid, std::uint64_t creation)
{
    if (!pid || !creation)
    {
        return std::nullopt; // 没有启动时间时无法确认地址属于同一个进程实例。
    }
    // 在一条记录里找属于目标进程的第一个已知地址。
    const auto search = [pid, creation](const EvidenceRecord* record) -> std::optional<EventAddress> {
        if (!record)
        {
            return std::nullopt;
        }
        for (const auto& item : ApiTransferAddresses(*record))
        {
            if (item.processId == pid && item.processCreation100ns == creation)
            {
                return EventAddress{item.address, item.label};
            }
        }
        return std::nullopt;
    };
    if (auto found = search(preferred))
    {
        return found;
    }
    const bool otherSelection = page.selectedFile || page.selectedExecution || page.selectedNativeHistory; // 详情不是事件记录。
    const auto* selected = otherSelection ? nullptr : SelectedRecord(page); // 当前选中的事件。
    return selected != preferred ? search(selected) : std::nullopt;
}

} // namespace Ksword::Features::BehaviorAnalysis::AnalysisPage
