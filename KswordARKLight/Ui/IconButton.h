#pragma once

#include "../Core/Win32Lean.h"

#include <string>

namespace Ksword::Ui {

// 常用图标字形（Segoe MDL2 Assets，Windows 10 起系统自带）。
// 只用于含义简单的按钮；含义复杂或容易混淆的动作仍写文字。
inline constexpr wchar_t kGlyphRefresh[] = L"\xE72C";      // 刷新
inline constexpr wchar_t kGlyphClose[] = L"\xE711";        // 关闭 / 取消
inline constexpr wchar_t kGlyphCopy[] = L"\xE8C8";         // 复制
inline constexpr wchar_t kGlyphInfo[] = L"\xE946";         // 信息
inline constexpr wchar_t kGlyphSuccess[] = L"\xE73E";      // 成功（对勾）
inline constexpr wchar_t kGlyphWarning[] = L"\xE7BA";      // 警告
inline constexpr wchar_t kGlyphError[] = L"\xEA39";        // 错误
inline constexpr wchar_t kGlyphBlocked[] = L"\xE72E";      // 不可用（锁）
inline constexpr wchar_t kGlyphRunning[] = L"\xE895";      // 进行中（同步）
inline constexpr wchar_t kGlyphChevronRight[] = L"\xE76C"; // 折叠状态箭头
inline constexpr wchar_t kGlyphChevronDown[] = L"\xE70D";  // 展开状态箭头

// IconGlyphFont 返回与当前 DPI 匹配的图标字体（进程内缓存，调用方不得删除）。
// 调用方式：SelectObject(dc, IconGlyphFont()) 后 DrawText 字形常量。
HFONT IconGlyphFont();

// CreateIconButton 创建一个只显示图标字形的原生按钮，并登记悬停释义。
// 调用方式：
//   HWND refresh = CreateIconButton(page, kRefreshId, kGlyphRefresh, L"重新读取进程列表", tooltip, 0, 0, 24, 24);
// 入参：parent 父窗口；id 控件 ID（点击时父窗口收到 WM_COMMAND/BN_CLICKED）；glyph 字形；
//       tip 悬停释义（必填，“做什么 + 后果”）；tooltipHost 由 CreateToolTipHost 创建的提示窗口（可空）；
//       x/y/width/height 位置尺寸。
// 返回：按钮句柄，失败返回 nullptr。
// 说明：按钮已拦截 WM_SETFONT，页面调用 SetWindowFontRecursive 也不会把字形换成普通字体。
HWND CreateIconButton(HWND parent, int id, const wchar_t* glyph, const std::wstring& tip, HWND tooltipHost,
    int x, int y, int width, int height);

// CreateToolTipHost 为某个容器创建一个悬停提示窗口。
// 调用方式：在容器 WM_CREATE 中 state.tooltip = CreateToolTipHost(hwnd)；
//           在容器 WM_DESTROY 中 DestroyWindow(state.tooltip)（提示窗口按顶层窗口归属，不会随子窗口自动销毁）。
// 返回：提示窗口句柄，失败返回 nullptr。
HWND CreateToolTipHost(HWND owner);

// SetToolTipText 给某个子控件登记或更新悬停释义。
// 调用方式：SetToolTipText(tooltip, button, L"复制全部字段到剪贴板")；
// 入参：tooltipHost 提示窗口；control 目标控件（其父窗口作为提示宿主）；text 为空时移除该提示。
void SetToolTipText(HWND tooltipHost, HWND control, const std::wstring& text);

} // namespace Ksword::Ui
