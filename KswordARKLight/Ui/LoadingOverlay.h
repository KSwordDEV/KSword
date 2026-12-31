#pragma once

#include "../Core/Win32Lean.h"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace Ksword::Ui {

// CreateLoadingOverlay creates a hidden child overlay. Call SetLoadingOverlay
// when a page starts or finishes background work, and keep it positioned over
// the page's result area from the parent WM_SIZE handler.
HWND CreateLoadingOverlay(HWND parent, int id, const RECT& bounds);

// SetLoadingOverlay toggles the overlay and updates its message. Showing the
// overlay starts a lightweight spinner timer; hiding it stops the timer.
//
// Pass spinner=false for states that are not pending work, such as an empty
// result. A rotating indicator over "no rows" tells the user to wait for
// something that is never coming, which is the opposite of an honest empty state.
//
// 扩展说明：调用本函数会把遮罩切回“普通模式”（隐藏空态按钮与进度条），旧调用方行为不变。
void SetLoadingOverlay(HWND overlay, bool visible, const std::wstring& message = L"", bool spinner = true);

// OverlayAction 是空态/错误态里的一个按钮。点击后遮罩向父窗口发送
// WM_COMMAND(MAKEWPARAM(commandId, BN_CLICKED), 遮罩句柄)，页面在原有命令分支里处理即可。
struct OverlayAction {
    int commandId = 0;       // 点击后发给父窗口的命令 ID。
    std::wstring text;       // 按钮文字，动词短语，如“重试”“打开项目”。
    std::wstring tip;        // 悬停释义（可空）。
};

// OverlayEmptyState 描述“没有结果 / 读取失败 / 尚未开始”这类非加载状态。
struct OverlayEmptyState {
    std::wstring message;                // 主句，结论在前，如“该采样没有事件”“读取失败”。
    std::wstring detail;                 // 次句（可空），写用户能做什么；最多显示两行。
    bool error = false;                  // true 时主句用危险色，表示失败而不是空结果。
    std::vector<OverlayAction> actions;  // 最多两个按钮，第一个视为主要动作。
};

// ShowLoadingOverlayEmptyState 显示空态/错误态（无转圈），可带一到两个按钮。
// 调用方式：
//   OverlayEmptyState empty;
//   empty.message = L"还没有打开项目";
//   empty.detail = L"打开或新建项目后即可开始监控";
//   empty.actions = {{kCmdOpenProject, L"打开项目"}, {kCmdNewProject, L"新建项目"}};
//   ShowLoadingOverlayEmptyState(page.overlay, empty);
void ShowLoadingOverlayEmptyState(HWND overlay, const OverlayEmptyState& state);

// OverlayProgress 描述分阶段进度。
struct OverlayProgress {
    std::wstring stageName;            // 当前阶段名，如“读取索引”。
    int stepIndex = 0;                 // 当前第几步（从 1 开始）；0 表示不按步骤显示。
    int stepCount = 0;                 // 总步数；0 表示不按步骤显示。
    std::uint64_t itemsRead = 0;       // 已读条数。
    bool itemsKnown = false;           // true 时显示“已读 N 条”。
    std::wstring itemUnit = L"条";     // 条数单位，如“条”“个文件”。
    double fraction = -1.0;            // 0~1 的进度；负数时按步骤推算，都没有时只转圈。
    int cancelCommandId = 0;           // 非 0 时显示取消按钮，点击后发 WM_COMMAND(cancelCommandId) 给父窗口。
    std::wstring cancelText = L"取消"; // 取消按钮文字。
    std::function<void()> onCancel;    // 可选回调；设置后点击取消调用它，不再发 WM_COMMAND。
};

// ShowLoadingOverlayProgress 显示或更新分阶段进度（带转圈、细进度条和可选取消按钮）。
// 调用方式：每进入一个阶段或读到一批数据时调用一次，例如
//   OverlayProgress progress;
//   progress.stepIndex = 2; progress.stepCount = 9; progress.stageName = L"读取索引";
//   progress.cancelCommandId = kCmdCancelLoad;
//   ShowLoadingOverlayProgress(page.overlay, progress);
// 点击取消后按钮变为“正在取消…”并保持禁用，直到页面切换到其它模式（隐藏、空态或普通模式）。
void ShowLoadingOverlayProgress(HWND overlay, const OverlayProgress& progress);

// FormatOverlayProgressText 生成进度文字：“第 2/9 步 · 读取索引 · 已读 1,234 条”。
std::wstring FormatOverlayProgressText(const OverlayProgress& progress);

} // namespace Ksword::Ui
