#include "Theme.h"

#include <cmath>

namespace Ksword::Ui {

Theme::Theme() : windowBrush_(nullptr), panelBrush_(nullptr), accentBrush_(nullptr), dangerBrush_(nullptr), borderPen_(nullptr) {}

Theme::~Theme() {
    shutdown();
}

void Theme::ensure() {
    if (!windowBrush_) {
        windowBrush_ = ::CreateSolidBrush(windowColor);
    }
    if (!panelBrush_) {
        panelBrush_ = ::CreateSolidBrush(panelColor);
    }
    if (!accentBrush_) {
        accentBrush_ = ::CreateSolidBrush(accentColor);
    }
    if (!dangerBrush_) {
        dangerBrush_ = ::CreateSolidBrush(dangerColor);
    }
    if (!borderPen_) {
        borderPen_ = ::CreatePen(PS_SOLID, 1, borderColor);
    }
}

void Theme::shutdown() {
    if (windowBrush_) {
        ::DeleteObject(windowBrush_);
        windowBrush_ = nullptr;
    }
    if (panelBrush_) {
        ::DeleteObject(panelBrush_);
        panelBrush_ = nullptr;
    }
    if (accentBrush_) {
        ::DeleteObject(accentBrush_);
        accentBrush_ = nullptr;
    }
    if (dangerBrush_) {
        ::DeleteObject(dangerBrush_);
        dangerBrush_ = nullptr;
    }
    if (borderPen_) {
        ::DeleteObject(borderPen_);
        borderPen_ = nullptr;
    }
}

HBRUSH Theme::windowBrush() const { return windowBrush_; }
HBRUSH Theme::panelBrush() const { return panelBrush_; }
HBRUSH Theme::accentBrush() const { return accentBrush_; }

COLORREF Theme::accentTextColor() const
{
    // sRGB先线性化，再比较黑/白文字与实际强调底色的WCAG对比度。
    const auto linear = [](BYTE component)
    {
        const double value = component / 255.0;
        return value <= 0.04045 ? value / 12.92 : std::pow((value + 0.055) / 1.055, 2.4);
    };
    const double luminance = 0.2126 * linear(GetRValue(accentColor)) +
        0.7152 * linear(GetGValue(accentColor)) + 0.0722 * linear(GetBValue(accentColor));
    const double blackContrast = (luminance + 0.05) / 0.05;
    const double whiteContrast = 1.05 / (luminance + 0.05);
    return blackContrast >= whiteContrast ? RGB(0, 0, 0) : RGB(255, 255, 255);
}

HBRUSH Theme::dangerBrush() const { return dangerBrush_; }

HPEN Theme::borderPen() const { return borderPen_; }

Theme& AppTheme() {
    static Theme theme;
    theme.ensure();
    return theme;
}

} // namespace Ksword::Ui
