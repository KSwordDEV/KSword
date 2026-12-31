#pragma once

// 行为分析页的“灰显原因”悬停提示（lg1-25）。
// 灰显（禁用）的子窗口收不到鼠标消息，挂在按钮自身上的 TTF_SUBCLASS 提示不会出现；
// 本工具把提示登记在按钮的父窗口上（按按钮矩形），只在按钮灰显时生效，按钮启用时撤下，
// 原来挂在按钮上的普通释义照常显示。所有按钮共用同一个专用提示窗口，不与页面原有提示混用编号。

#include "../../Core/Win32Lean.h"

#include <memory>
#include <string>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis {

// DisabledButtonTips 管理一组控件的灰显原因提示。
// 调用方式：
//   page.buttonTips.Create(page.hwnd);                       // 页面 WM_CREATE 中创建一次
//   page.buttonTips.SetReason(page.liveStart, L"需要先打开项目"); // 每次更新可用性时登记原因（启用时传空串也可以）
//   page.buttonTips.Refresh();                               // 布局或可用性变化后刷新提示矩形
//   page.buttonTips.Forget(popupButton);                     // 控件即将销毁时撤下
//   page.buttonTips.Destroy();                               // 页面 WM_DESTROY 中销毁提示窗口
// 提示只在“控件存在、可见、已灰显且原因非空”时出现。
class DisabledButtonTips final {
public:
    DisabledButtonTips() = default;
    // 析构时销毁仍存在的提示窗口（页面一般已在 WM_DESTROY 调用 Destroy）。
    ~DisabledButtonTips();
    DisabledButtonTips(const DisabledButtonTips&) = delete;
    DisabledButtonTips& operator=(const DisabledButtonTips&) = delete;

    // Create 为 owner 创建专用提示窗口。入参 owner：页面窗口；返回：创建成功为 true。
    bool Create(HWND owner);

    // Destroy 撤下全部提示并销毁提示窗口；可重复调用。
    void Destroy();

    // SetReason 登记或更新控件灰显时显示的原因（一句短话，如“需要先打开项目”）。
    // 入参 control：任意子控件（按钮、单选框等）；reason：灰显原因，空串表示没有原因（不显示提示）。
    // 只更新本控件的提示，立即按当前可用性与位置生效；无返回值。
    void SetReason(HWND control, const std::wstring& reason);

    // Forget 撤下并忘记某个控件的提示（控件或其父窗口即将销毁时调用）；无返回值。
    void Forget(HWND control);

    // Refresh 按全部已登记控件的当前可用性、可见性与位置刷新提示；布局后调用；无返回值。
    void Refresh();

private:
    // Entry 是一个已登记的控件及其提示状态。
    struct Entry {
        HWND control = nullptr;     // 被说明的控件。
        HWND host = nullptr;        // 提示登记在哪个窗口上（控件的父窗口）。
        UINT_PTR id = 0;            // 提示窗口内的工具编号（本工具自增分配）。
        std::wstring reason;        // 灰显原因。
        std::wstring shownReason;   // 已写进提示窗口的原因，用于判断是否需要更新文字。
        RECT shownRect{};           // 已写进提示窗口的矩形，用于判断是否需要更新位置。
        bool registered = false;    // 当前是否已在提示窗口中登记。
    };

    // RefreshEntry 让单个控件的提示与其当前状态一致；无返回值。
    void RefreshEntry(Entry& entry);
    // RemoveTool 从提示窗口中删除该控件的工具；无返回值。
    void RemoveTool(Entry& entry);
    // FindEntry 返回控件对应的登记项，没有时返回 nullptr。
    Entry* FindEntry(HWND control);

    HWND tooltip_ = nullptr;                      // 专用提示窗口。
    UINT_PTR nextId_ = 1;                         // 下一个工具编号。
    std::vector<std::unique_ptr<Entry>> entries_; // 已登记的控件（指针稳定，原因字符串不会随扩容移动）。
};

} // namespace Ksword::Features::BehaviorAnalysis
