#pragma once
#include "../../Ui/Controls.h"
#include "../../Ui/Theme.h"
#include <commctrl.h>
#include <string>

namespace Ksword::Features::Network::traffic_ui {

// UTF-8 后端文字转换为 Win32 UTF-16，保留中文进程名与原诊断。
inline std::wstring Wide(const std::string& value)
{
    const int count = MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0);
    std::wstring output(count > 0 ? static_cast<std::size_t>(count) : 0, L'\0'); // 转换结果拥有者。
    if (count > 0) MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), output.data(), count);
    return output;
}

// 控件草稿转换为原配置使用的 UTF-8；仅用于 UI 请求冻结。
inline std::string Utf8(const std::wstring& value)
{
    const int count = WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    std::string output(count > 0 ? static_cast<std::size_t>(count) : 0, '\0'); // 转换结果拥有者。
    if (count > 0) WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), output.data(), count, nullptr, nullptr);
    return output;
}

// 获取完整控件正文；输入长度与尾 NUL 分离，复制/导出不依赖可见区域。
inline std::wstring Text(HWND control)
{
    std::wstring value(static_cast<std::size_t>(GetWindowTextLengthW(control)) + 1, L'\0'); // 原生缓冲区。
    value.resize(static_cast<std::size_t>(GetWindowTextW(control, value.data(), static_cast<int>(value.size()))));
    return value;
}

// 原生独立输入/文本正文；Light 不依赖 Qt CodeEditorWidget，搜索外壳由调用方附加。
inline HWND Edit(HWND parent, int id, bool multiline = false)
{
    return CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP |
        (multiline ? ES_MULTILINE | ES_AUTOVSCROLL | WS_VSCROLL : ES_AUTOHSCROLL),
        0, 0, 1, 1, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), GetModuleHandleW(nullptr), nullptr);
}

// 悬停释义只登记文字，不引入图标系统；文本常量生命周期覆盖窗口。
inline void Tip(HWND tooltip, HWND parent, HWND control, const wchar_t* text)
{
    TOOLINFOW tool{sizeof(tool)}; // HWND 是稳定工具 ID。
    tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    tool.hwnd = parent;
    tool.uId = reinterpret_cast<UINT_PTR>(control);
    tool.lpszText = const_cast<wchar_t*>(text);
    SendMessageW(tooltip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
}

// 所有自有文本面不透明，深浅主题前景由共享 AppTheme 提供。
inline LRESULT PaintText(WPARAM wp)
{
    auto& theme = Ui::AppTheme(); // 不缓存固定颜色。
    const auto dc = reinterpret_cast<HDC>(wp); // 当前控件绘制上下文。
    SetTextColor(dc, theme.textColor);
    SetBkColor(dc, theme.panelColor);
    return reinterpret_cast<LRESULT>(theme.panelBrush());
}

} // namespace Ksword::Features::Network::traffic_ui
