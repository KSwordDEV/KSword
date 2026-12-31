#pragma once

#include "../Core/Win32Lean.h"

#include <cstddef>
#include <string>
#include <vector>

namespace Ksword::Ui {

// PickerListState 是选进程/选线程控件的候选列表状态，页面可据此决定是否允许提交。
enum class PickerListState {
    NotLoaded,  // 还没有读取过（控件尚未显示，或选线程控件还没有指定进程）。
    Loading,    // 正在后台读取。
    Ready,      // 已读取，至少有一个候选。
    Empty,      // 已读取成功，但没有可选项（与“读取失败”不同）。
    Failed      // 读取失败，详情文字里有原因。
};

// 以下为两个选择控件共用的内部实现，页面一般不需要直接调用。
namespace PickerDetail {

// PickerChoice 是下拉框中的一项：显示文字、用于搜索的小写文本、对应快照中的下标。
struct PickerChoice {
    std::wstring label;        // 下拉框显示文字。
    std::wstring searchKey;    // 小写化的搜索文本（显示文字 + 路径等）。
    std::size_t sourceIndex = 0; // 在控件快照中的下标，写入 CB_SETITEMDATA。
};

// PickerStatusTone 决定状态行文字颜色。
enum class PickerStatusTone {
    Muted,   // 次要说明（灰色）。
    Normal,  // 正常文字。
    Error    // 错误（危险色）。
};

// LowerPickerText 返回小写副本，用于不区分大小写的搜索。
std::wstring LowerPickerText(std::wstring text);

// TrimPickerText 去掉首尾空白。
std::wstring TrimPickerText(const std::wstring& text);

// IsDecimalText 判断文本是否全为十进制数字（非空）。
bool IsDecimalText(const std::wstring& text);

// LeafNameFromPath 取路径最后一段文件名；没有分隔符时原样返回。
std::wstring LeafNameFromPath(const std::wstring& path);

// CreatePickerCombo 创建可输入的下拉框（CBS_DROPDOWN），设置字体、提示文字和下拉可见行数。
// 入参：parent 选择控件本身；id 子控件 ID；cue 灰色提示文字；返回下拉框句柄。
HWND CreatePickerCombo(HWND parent, int id, const std::wstring& cue);

// FillPickerCombo 按搜索词重建下拉项，并恢复编辑框原文字与光标位置。
// 入参：combo 下拉框；choices 全部候选；query 搜索词（空表示全部）；keepText 重建后要恢复的编辑框文字。
// 返回：实际加入的项数。调用方需自行设置“正在更新”标志以忽略重建期间的通知。
std::size_t FillPickerCombo(HWND combo, const std::vector<PickerChoice>& choices, const std::wstring& query,
    const std::wstring& keepText);

// SelectedPickerSource 读取下拉框当前选中项对应的快照下标。
// 入参：combo；sourceIndex 接收下标；返回是否有选中项。
bool SelectedPickerSource(HWND combo, std::size_t& sourceIndex);

// SetPickerComboText 替换下拉框编辑区文字（不触发搜索），光标放到末尾。
void SetPickerComboText(HWND combo, const std::wstring& text);

// PickerComboText 读取下拉框编辑区文字。
std::wstring PickerComboText(HWND combo);

// PickerFieldHeight 返回下拉框收起时的输入区高度（随字体与 DPI 变化）。
int PickerFieldHeight(HWND combo);

// PickerStatusHeight 返回状态行高度（按当前 DPI）。
int PickerStatusHeight();

// LayoutPicker 摆放选择控件的子窗口：一行“下拉框 + 刷新按钮”，可选第二行状态文字。
// 入参：picker 控件本身；combo 下拉框；refresh 刷新按钮；showStatus 是否留状态行；
//       statusRect 接收状态行区域（不显示时为空矩形）。
void LayoutPicker(HWND picker, HWND combo, HWND refresh, bool showStatus, RECT& statusRect);

// PreferredPickerHeight 返回选择控件建议高度：输入区高度（+ 间距 + 状态行）。
int PreferredPickerHeight(HWND combo, bool showStatus);

// PaintPicker 用主题底色填充选择控件客户区并在 statusRect 中绘制状态文字。
// 入参：hdc；client 客户区；panelBackground 是否用面板底色（否则用窗口底色）；
//       statusRect/text/tone 为状态行内容。
void PaintPicker(HDC dc, const RECT& client, bool panelBackground, const RECT& statusRect,
    const std::wstring& text, PickerStatusTone tone);

} // namespace PickerDetail

} // namespace Ksword::Ui
