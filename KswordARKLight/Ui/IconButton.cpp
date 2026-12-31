#include "IconButton.h"

#include "Controls.h"
#include "Dpi.h"

#include <commctrl.h>

#include <utility>
#include <vector>

namespace Ksword::Ui {
namespace {

// kGlyphButtonSubclassId 是图标按钮子类化的固定编号，用于 RemoveWindowSubclass 配对。
constexpr UINT_PTR kGlyphButtonSubclassId = 0x4B47; // "KG"

// GlyphFontCache 记录某个 DPI 下创建过的图标字体。
// 旧 DPI 的字体不立即删除：其它按钮可能还没收到新的 WM_SETFONT，删除会让它们退回系统字体。
struct GlyphFontCacheEntry {
    UINT dpi = 0;          // 创建字体时的 DPI。
    HFONT font = nullptr;  // 对应的图标字体句柄。
};

// GlyphFontCache 返回进程内唯一的字体缓存列表（只在 UI 线程访问）。
std::vector<GlyphFontCacheEntry>& GlyphFontCache()
{
    static std::vector<GlyphFontCacheEntry> cache; // 按 DPI 缓存的图标字体。
    return cache;
}

// CreateGlyphFontForCurrentDpi 按当前界面字体高度创建图标字体。
// 返回新字体；创建失败时返回界面字体，按钮至少还能显示（虽然字形可能是方框）。
HFONT CreateGlyphFontForCurrentDpi()
{
    LOGFONTW uiFont{}; // 当前界面字体参数，用来对齐图标高度。
    if (::GetObjectW(SystemUIFont(), sizeof(uiFont), &uiFont) == 0) {
        uiFont.lfHeight = -Scale(12);
    }
    LOGFONTW glyphFont{}; // 图标字体参数。
    // 图标比文字略大一点更易辨认；lfHeight 为负表示按字符高度取值。
    glyphFont.lfHeight = uiFont.lfHeight < 0 ? uiFont.lfHeight - Scale(1) : -Scale(13);
    glyphFont.lfWeight = FW_NORMAL;
    glyphFont.lfCharSet = DEFAULT_CHARSET;
    glyphFont.lfQuality = CLEARTYPE_QUALITY;
    ::lstrcpynW(glyphFont.lfFaceName, L"Segoe MDL2 Assets", LF_FACESIZE);
    HFONT font = ::CreateFontIndirectW(&glyphFont);
    return font ? font : SystemUIFont();
}

// GlyphButtonSubclass 拦截图标按钮的 WM_SETFONT，始终换成图标字体。
// 页面常用 SetWindowFontRecursive 统一设置字体，不拦截的话字形会变成普通文字方框。
LRESULT CALLBACK GlyphButtonSubclass(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam,
    UINT_PTR subclassId, DWORD_PTR)
{
    if (message == WM_SETFONT) {
        wParam = reinterpret_cast<WPARAM>(IconGlyphFont());
    } else if (message == WM_NCDESTROY) {
        // 窗口销毁时撤掉子类化，避免回调悬挂。
        ::RemoveWindowSubclass(hwnd, GlyphButtonSubclass, subclassId);
    }
    return ::DefSubclassProc(hwnd, message, wParam, lParam);
}

} // namespace

HFONT IconGlyphFont()
{
    const UINT dpi = CurrentDpi(); // 当前布局 DPI。
    auto& cache = GlyphFontCache();
    // 命中缓存直接返回；DPI 变化后按新 DPI 创建一份并保留旧字体。
    for (const GlyphFontCacheEntry& entry : cache) {
        if (entry.dpi == dpi && entry.font) {
            return entry.font;
        }
    }
    GlyphFontCacheEntry entry;
    entry.dpi = dpi;
    entry.font = CreateGlyphFontForCurrentDpi();
    cache.push_back(entry);
    return entry.font;
}

HWND CreateIconButton(HWND parent, const int id, const wchar_t* glyph, const std::wstring& tip, HWND tooltipHost,
    const int x, const int y, const int width, const int height)
{
    if (!parent) {
        return nullptr;
    }
    // 原生按钮保留系统主题、键盘焦点和无障碍按钮角色；只替换字体为图标字体。
    HWND button = ::CreateWindowExW(0, L"BUTTON", glyph ? glyph : L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        x, y, width, height, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
        ::GetModuleHandleW(nullptr), nullptr);
    if (!button) {
        return nullptr;
    }
    ::SetWindowSubclass(button, GlyphButtonSubclass, kGlyphButtonSubclassId, 0);
    ::SendMessageW(button, WM_SETFONT, reinterpret_cast<WPARAM>(IconGlyphFont()), TRUE);
    SetToolTipText(tooltipHost, button, tip);
    return button;
}

HWND CreateToolTipHost(HWND owner)
{
    if (!owner) {
        return nullptr;
    }
    // TTS_NOPREFIX 让释义里的 & 原样显示；TTS_ALWAYSTIP 让非活动窗口也能显示提示。
    HWND tooltip = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr,
        WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
        owner, nullptr, ::GetModuleHandleW(nullptr), nullptr);
    if (tooltip) {
        // 限宽后长释义自动换行，不会拉成一整条横线。
        ::SendMessageW(tooltip, TTM_SETMAXTIPWIDTH, 0, Scale(420));
    }
    return tooltip;
}

void SetToolTipText(HWND tooltipHost, HWND control, const std::wstring& text)
{
    if (!tooltipHost || !control) {
        return;
    }
    TOOLINFOW tool{};          // 以控件句柄作为提示 ID 的工具描述。
    tool.cbSize = sizeof(tool);
    tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    tool.hwnd = ::GetParent(control);
    tool.uId = reinterpret_cast<UINT_PTR>(control);
    // 先删后加：同一控件重复设置时不会叠出多条提示，也能处理文字变空的情况。
    ::SendMessageW(tooltipHost, TTM_DELTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
    if (text.empty()) {
        return;
    }
    std::wstring copy = text; // TOOLINFOW 需要可写指针；控件会复制文本。
    tool.lpszText = copy.data();
    ::SendMessageW(tooltipHost, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
}

} // namespace Ksword::Ui
