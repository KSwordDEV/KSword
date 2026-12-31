// 网络流量页的结果模块：项目与采样下拉、结论行、记录表与所选记录详情。
// 只读取工作区目录与最近一次完成的结果，不执行采集或项目读写。

#include "NetworkTrafficPageState.h"
#include "BehaviorAnalysisPage.h"
#include "NetworkReplayPresentation.h"
#include "ProjectReplay.h"
#include "../../Ui/ListViewUtil.h"

#include <commctrl.h>

namespace Ksword::Features::BehaviorAnalysis::network_traffic_page {
namespace archive = ks::cli::behavior_analysis::archive;
namespace {

// UTF-8 文本转宽字符。调用：Wide(text)；返回宽字符串。
std::wstring Wide(std::string_view text)
{
    if (text.empty()) return {};
    const int count = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    std::wstring out(count > 0 ? static_cast<std::size_t>(count) : 0, L'\0'); // 转换结果。
    if (count > 0) MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), count);
    return out;
}

// 进程归属的中文写法。调用：AttributionText(value)；返回短词。
const wchar_t* AttributionText(archive::NetworkFlowMetadata::ProcessAttribution value)
{
    using Attribution = archive::NetworkFlowMetadata::ProcessAttribution;
    if (value == Attribution::VerifiedInstance) return L"已确认进程";
    if (value == Attribution::NativePidHint) return L"PID 线索";
    return L"端点表线索";
}

// 当前项目目录；没有打开项目或读取失败时返回空指针。
const ProjectReplayCatalog* CurrentCatalog(const Page& page)
{
    if (!page.workspace || !page.workspace->catalog || !page.workspace->catalog->diagnostic.empty()) return nullptr;
    return page.workspace->catalog.get();
}

} // namespace

void RefreshCatalog(Page& page)
{
    // 只在项目目录换了时重填；按指针判断，避免每次计时器都重写下拉框。
    const auto* catalog = page.workspace ? page.workspace->catalog.get() : nullptr;
    if (page.catalogShown && catalog == page.shownCatalog) return;
    page.catalogShown = true;
    page.shownCatalog = catalog;
    const auto* current = CurrentCatalog(page);

    // 项目路径与“打开 / 更换项目”按钮。
    std::wstring projectText = L"未打开项目"; // 项目显示文字。
    if (!page.workspace) projectText = L"本页未接入项目";
    else if (current) projectText = current->manifestPath;
    else if (catalog) projectText = L"项目读取失败，请在“项目”页重新打开";
    SetWindowTextW(page.project, projectText.c_str());
    SetWindowTextW(page.browse, current ? L"更换项目…" : L"打开项目…");

    // 采样下拉：保留原选择（按采样 ID）；默认选最后一个（最新）采样。
    std::string keep; // 原选择的采样 ID。
    const auto previous = SendMessageW(page.sample, CB_GETCURSEL, 0, 0);
    if (previous >= 0) {
        const auto data = SendMessageW(page.sample, CB_GETITEMDATA, static_cast<WPARAM>(previous), 0);
        if (current && data >= 0 && static_cast<std::size_t>(data) < current->choices.size()) {
            keep = current->choices[static_cast<std::size_t>(data)].request.sampleId;
        }
    }
    SendMessageW(page.sample, CB_RESETCONTENT, 0, 0);
    if (!current || current->choices.empty()) {
        SendMessageW(page.sample, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(current ? L"该项目还没有采样" : L"打开项目后可选"));
        SendMessageW(page.sample, CB_SETITEMDATA, 0, static_cast<LPARAM>(-1));
        SendMessageW(page.sample, CB_SETCURSEL, 0, 0);
        UpdateActions(page);
        Layout(page);
        return;
    }
    int select = -1; // 要选中的下拉项。
    for (std::size_t index = 0; index < current->choices.size(); ++index) {
        const auto& choice = current->choices[index];
        const std::wstring title = choice.title.empty() ? L"未命名采样" : Wide(choice.title);
        const auto item = SendMessageW(page.sample, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(title.c_str()));
        if (item < 0) continue;
        SendMessageW(page.sample, CB_SETITEMDATA, static_cast<WPARAM>(item), static_cast<LPARAM>(index));
        if (choice.request.sampleId == keep) select = static_cast<int>(item);
    }
    if (select < 0) select = static_cast<int>(SendMessageW(page.sample, CB_GETCOUNT, 0, 0)) - 1;
    SendMessageW(page.sample, CB_SETCURSEL, static_cast<WPARAM>(select), 0);
    UpdateActions(page);
    Layout(page);
}

void ShowResult(Page& page)
{
    // 记录表：每条网络记录一行；结论行先写结果。
    ListView_DeleteAllItems(page.records);
    if (!page.shown) {
        SetWindowTextW(page.summary, L"尚未采集或读取");
        return;
    }
    const auto& result = page.shown->result;
    const auto& read = result.read;
    std::vector<std::vector<std::wstring>> rows; // 记录表行。
    for (const auto& record : read.records) {
        rows.push_back({std::to_wstring(record.flow.recordSequence), NetworkReplaySummary(record),
            AttributionText(record.flow.observation.processAttribution)});
    }
    Ui::ReplaceListViewRowsCapped(page.records, rows);

    // 结论：项目打开失败、采集结果、读取结果分别描述。
    std::wstring summary; // 结论文字。
    if (!result.opened) {
        summary = L"项目打开失败，详见下方正文";
    } else if (result.request.capture && !result.receipt.checkpoint.ordinal) {
        summary = result.receipt.status ? L"采集已结束，没有新的网络包写入" : L"采集失败，详见下方正文";
    } else if (!read.status) {
        summary = L"读取失败，详见下方正文";
    } else if (read.records.empty()) {
        summary = L"第 " + std::to_wstring(read.checkpoint.ordinal) + L" 段没有网络记录";
    } else {
        summary = (result.request.capture ? L"已采集并保存为第 " : L"第 ") + std::to_wstring(read.checkpoint.ordinal) +
            L" 段 · 共 " + std::to_wstring(read.totalRecords) + L" 条，显示 " + std::to_wstring(read.records.size()) + L" 条";
        if (read.checkpoint.loss.queueDropped || read.checkpoint.loss.sourceLost || read.checkpoint.loss.sourceLossUnquantified) {
            summary += L" · 有丢包";
        }
    }
    SetWindowTextW(page.summary, summary.c_str());
    page.shownText = page.shown->text;
    SetWindowTextW(page.receipt, page.shownText.c_str());
    Layout(page);
}

void ShowSelectedRecord(Page& page)
{
    // 选中一条记录：正文显示该记录的详情与字节；未选中时显示完整结果。
    if (!page.shown) return;
    const int row = ListView_GetNextItem(page.records, -1, LVNI_SELECTED); // 所选行。
    const auto& records = page.shown->result.read.records;
    if (row < 0 || static_cast<std::size_t>(row) >= records.size()) {
        page.shownText = page.shown->text;
    } else {
        const auto& record = records[static_cast<std::size_t>(row)];
        page.shownText = L"记录序号：" + std::to_wstring(record.flow.recordSequence) +
            L"\r\n进程归属：" + AttributionText(record.flow.observation.processAttribution) +
            L"\r\n记录偏移：" + std::to_wstring(record.flow.recordOffset) + L"\r\n" + NetworkReplayDetails(record);
    }
    SetWindowTextW(page.receipt, page.shownText.c_str());
    UpdateActions(page);
}

} // namespace Ksword::Features::BehaviorAnalysis::network_traffic_page
