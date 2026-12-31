#pragma once

#include "../Core/Win32Lean.h"

namespace Ksword::Ui {

// Theme centralizes only the lightweight Win32 color palette. Inputs are none;
// processing creates brush resources through ensure(); consumers read handles
// and colors directly; shutdown releases resources and returns no value. Fonts
// intentionally stay outside this class so controls can follow the Windows
// system UI message font instead of a project-specific font wrapper.
class Theme final {
public:
    Theme();
    ~Theme();

    Theme(const Theme&) = delete;
    Theme& operator=(const Theme&) = delete;

    void ensure();
    void shutdown();

    HBRUSH windowBrush() const;
    HBRUSH panelBrush() const;
    HBRUSH accentBrush() const;
    // 根据当前强调底色选择对比度更高的黑/白文字，兼容深浅及自定义强调色。
    COLORREF accentTextColor() const;
    HBRUSH dangerBrush() const;
    // One-pixel border pen shared by every panel frame; creating it per paint
    // cost a GDI object per panel per frame.
    HPEN borderPen() const;

    COLORREF windowColor = RGB(246, 247, 249);
    COLORREF panelColor = RGB(255, 255, 255);
    COLORREF borderColor = RGB(210, 214, 220);
    COLORREF accentColor = RGB(0, 100, 251);
    COLORREF accentDarkColor = RGB(0, 76, 190);
    COLORREF textColor = RGB(31, 35, 40);
    COLORREF mutedTextColor = RGB(96, 103, 112);
    // Danger marks destructive actions (end connection, wipe clipboard, unload a
    // driver). It is deliberately a muted brick red rather than a saturated one:
    // these buttons sit next to ordinary ones and must read as a warning, not as
    // the primary action on the page.
    COLORREF dangerColor = RGB(176, 58, 58);
    COLORREF dangerPressedColor = RGB(138, 40, 40);
    COLORREF dangerTextColor = RGB(255, 255, 255);

private:
    HBRUSH windowBrush_;
    HBRUSH panelBrush_;
    HBRUSH accentBrush_;
    HBRUSH dangerBrush_;
    HPEN borderPen_;
};

// AppTheme returns the singleton palette. There is no input; output is the theme
// object used by every Win32 control in this project.
Theme& AppTheme();

} // namespace Ksword::Ui
