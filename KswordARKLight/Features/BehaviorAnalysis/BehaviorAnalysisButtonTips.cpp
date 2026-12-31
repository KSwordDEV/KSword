// 行为分析页“灰显原因”悬停提示的实现（lg1-25）：提示按控件矩形登记在父窗口上，
// 只在控件灰显时生效；控件启用时撤下，挂在控件自身上的普通释义照常显示。

#include "BehaviorAnalysisButtonTips.h"
#include "../../Ui/IconButton.h"

#include <commctrl.h>

#include <algorithm>

namespace Ksword::Features::BehaviorAnalysis {

DisabledButtonTips::~DisabledButtonTips()
{
    Destroy();
}

// 创建专用提示窗口；重复调用时保留已有窗口。
bool DisabledButtonTips::Create(HWND owner)
{
    if (tooltip_ && ::IsWindow(tooltip_)) {
        return true;
    }
    // 共享入口：TTS_ALWAYSTIP（非活动窗口也显示）、TTS_NOPREFIX、限宽自动换行。
    tooltip_ = Ui::CreateToolTipHost(owner);
    return tooltip_ != nullptr;
}

// 撤下全部提示、销毁提示窗口并清空登记表。
void DisabledButtonTips::Destroy()
{
    if (tooltip_ && ::IsWindow(tooltip_)) {
        // 先逐个删除工具，避免提示窗口销毁前仍在已销毁的父窗口上转发鼠标消息。
        for (const auto& entry : entries_) {
            RemoveTool(*entry);
        }
        ::DestroyWindow(tooltip_);
    }
    tooltip_ = nullptr;
    entries_.clear();
}

// 按控件句柄查找登记项。
DisabledButtonTips::Entry* DisabledButtonTips::FindEntry(HWND control)
{
    const auto found = std::find_if(entries_.begin(), entries_.end(), [control](const std::unique_ptr<Entry>& entry) {
        return entry->control == control;
    });
    return found == entries_.end() ? nullptr : found->get();
}

// 登记或更新原因，并立即刷新该控件的提示。
void DisabledButtonTips::SetReason(HWND control, const std::wstring& reason)
{
    if (!control || !tooltip_) {
        return;
    }
    Entry* entry = FindEntry(control); // 已有登记项；没有时新建。
    if (!entry) {
        auto created = std::make_unique<Entry>();
        created->control = control;
        created->id = nextId_++;
        entry = created.get();
        entries_.push_back(std::move(created));
    }
    entry->reason = reason;
    RefreshEntry(*entry);
}

// 撤下并删除某个控件的登记项。
void DisabledButtonTips::Forget(HWND control)
{
    const auto found = std::find_if(entries_.begin(), entries_.end(), [control](const std::unique_ptr<Entry>& entry) {
        return entry->control == control;
    });
    if (found == entries_.end()) {
        return;
    }
    RemoveTool(**found);
    entries_.erase(found);
}

// 逐个刷新已登记控件；已销毁的控件顺手移除。
void DisabledButtonTips::Refresh()
{
    if (!tooltip_) {
        return;
    }
    for (auto it = entries_.begin(); it != entries_.end();) {
        Entry& entry = **it;
        if (!::IsWindow(entry.control)) {
            // 控件已被销毁（例如关闭了弹窗）：撤下工具并忘记它。
            RemoveTool(entry);
            it = entries_.erase(it);
            continue;
        }
        RefreshEntry(entry);
        ++it;
    }
}

// 从提示窗口中删除该控件的工具（如已登记）。
void DisabledButtonTips::RemoveTool(Entry& entry)
{
    if (!entry.registered) {
        return;
    }
    TOOLINFOW tool{}; // 只需宿主窗口与编号即可定位工具。
    tool.cbSize = sizeof(tool);
    tool.hwnd = entry.host;
    tool.uId = entry.id;
    if (tooltip_ && ::IsWindow(tooltip_)) {
        ::SendMessageW(tooltip_, TTM_DELTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
    }
    entry.registered = false;
    entry.host = nullptr;
    entry.shownReason.clear();
    entry.shownRect = RECT{};
}

// 让单个控件的提示与当前状态一致：灰显、可见且有原因时显示，否则撤下。
void DisabledButtonTips::RefreshEntry(Entry& entry)
{
    const HWND parent = ::GetParent(entry.control); // 灰显控件的鼠标消息会落到父窗口上。
    const bool show = parent && !entry.reason.empty() && !::IsWindowEnabled(entry.control) &&
        ::IsWindowVisible(entry.control);
    if (!show) {
        RemoveTool(entry);
        return;
    }
    // 控件被移到别的父窗口（例如参数区被弹窗借走）时，先在旧宿主上撤下。
    if (entry.registered && entry.host != parent) {
        RemoveTool(entry);
    }
    RECT bounds{}; // 控件在父窗口客户区中的矩形。
    ::GetWindowRect(entry.control, &bounds);
    ::MapWindowPoints(nullptr, parent, reinterpret_cast<POINT*>(&bounds), 2);
    TOOLINFOW tool{}; // 以父窗口 + 自增编号标识的矩形工具。
    tool.cbSize = sizeof(tool);
    tool.uFlags = TTF_SUBCLASS;
    tool.hwnd = parent;
    tool.uId = entry.id;
    tool.rect = bounds;
    std::wstring text = entry.reason; // TOOLINFOW 需要可写指针；提示窗口会复制文字。
    tool.lpszText = text.data();
    if (!entry.registered) {
        if (::SendMessageW(tooltip_, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool))) {
            entry.registered = true;
            entry.host = parent;
            entry.shownReason = entry.reason;
            entry.shownRect = bounds;
        }
        return;
    }
    // 已登记：位置或文字变化时才更新，避免频繁刷新时反复重排提示。
    if (!::EqualRect(&entry.shownRect, &bounds)) {
        ::SendMessageW(tooltip_, TTM_NEWTOOLRECTW, 0, reinterpret_cast<LPARAM>(&tool));
        entry.shownRect = bounds;
    }
    if (entry.shownReason != entry.reason) {
        ::SendMessageW(tooltip_, TTM_UPDATETIPTEXTW, 0, reinterpret_cast<LPARAM>(&tool));
        entry.shownReason = entry.reason;
    }
}

} // namespace Ksword::Features::BehaviorAnalysis
