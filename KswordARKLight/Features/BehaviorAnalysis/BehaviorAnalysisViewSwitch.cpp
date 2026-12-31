// “监控设置 / 查看采样”两个固定文字视图入口的实现（lg1-16）。
// 两个按钮是按下式单选按钮（BS_PUSHLIKE | BS_RADIOBUTTON，非自动）：点击不改变按下状态，
// 页面切换视图后由 SyncViewSwitch 统一设置，切换被拒绝（例如没有项目）时按下状态保持原样。

#include "BehaviorAnalysisViewSwitch.h"

namespace Ksword::Features::BehaviorAnalysis::AnalysisPage {
namespace {

// CreateViewButton 创建一个按下式视图入口按钮。入参 id：控件编号；text：固定文字；first：是否为一组的第一个。
HWND CreateViewButton(Page& page, int id, const wchar_t* text, bool first)
{
    const DWORD style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHLIKE | BS_RADIOBUTTON | (first ? WS_GROUP : 0);
    return ::CreateWindowExW(0, L"BUTTON", text, style, 0, 0, 0, 0, page.hwnd,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
}

} // namespace

bool CreateViewSwitch(Page& page)
{
    page.viewSettings = CreateViewButton(page, kViewSettings, L"监控设置", true);
    page.viewSamples = CreateViewButton(page, kViewSamples, L"查看采样", false);
    if (!page.viewSettings || !page.viewSamples)
    {
        return false;
    }
    AddButtonTip(page.tooltip, page.hwnd, page.viewSettings, L"切换到监控设置：选择起点、填写参数并开始监控。");
    AddButtonTip(page.tooltip, page.hwnd, page.viewSamples, L"切换到采样的事件列表；有正在进行的监控时回到当前采样。");
    SyncViewSwitch(page);
    return true;
}

void SyncViewSwitch(Page& page)
{
    ::SendMessageW(page.viewSettings, BM_SETCHECK, page.liveView ? BST_CHECKED : BST_UNCHECKED, 0);
    ::SendMessageW(page.viewSamples, BM_SETCHECK, page.liveView ? BST_UNCHECKED : BST_CHECKED, 0);
}

void EnableViewSwitch(Page& page, bool enabled)
{
    for (const HWND button : {page.viewSettings, page.viewSamples})
    {
        ::EnableWindow(button, enabled);
        // 灰显原因（lg1-25）：读取项目期间不能切换视图。
        page.buttonTips.SetReason(button, enabled ? std::wstring() : std::wstring(L"正在读取项目，稍后再切换"));
    }
}

HWND CurrentViewButton(const Page& page)
{
    return page.liveView ? page.viewSettings : page.viewSamples;
}

bool HandleViewSwitchCommand(Page& page, WPARAM wp)
{
    const int id = LOWORD(wp); // 控件编号。
    if ((id != kViewSettings && id != kViewSamples) || HIWORD(wp) != BN_CLICKED)
    {
        return false;
    }
    if (!page.retiring && !page.catalogBusy)
    {
        if (id == kViewSettings && !page.liveView)
        {
            ToggleView(page); // 没有项目时 ToggleView 会在消息条给出“新建项目”入口，视图不变。
        }
        else if (id == kViewSamples && page.liveView)
        {
            // 有正在进行或最近一次的 API 监控时回到它的采样，否则回到上次查看的采样。
            if (ApiMode(page) && HasCurrentApiSession(page)) ReplayLiveApi(page);
            else ToggleView(page);
        }
    }
    SyncViewSwitch(page); // 切换被拒绝或点击了当前视图时，按下状态保持与实际视图一致。
    return true;
}

} // namespace Ksword::Features::BehaviorAnalysis::AnalysisPage
