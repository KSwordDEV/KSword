#pragma once

// 详情字段视图：上方是共享筛选框（带清除与正则开关），下方是“名称 / 值”两列字段列表（FieldListView）。
// 用于替代只读文本详情：字段可搜索（只显示匹配的字段），右键可复制值、名称和值或全部字段。
// 配合 DetailLayoutHost 使用时，把本控件当作详情正文交给宿主，并用 DetailFieldPaneDocument /
// FocusDetailFieldPaneSearch 接上宿主的“复制全部”“导出”“查找”按钮。

#include "FieldListView.h"

#include <string>
#include <vector>

namespace Ksword::Ui {

// CreateDetailFieldPane 创建详情字段视图。
// 调用方式：page.details = CreateDetailFieldPane(page.hwnd, kDetailsId, L"搜索字段名或值");
// 入参：parent 父窗口；id 控件 ID；searchCue 搜索框里的提示文字。返回：控件句柄，失败返回 nullptr。
// 键盘：列表或搜索框里按 Ctrl+F 跳到搜索框；搜索框里按 Esc 清空搜索。
HWND CreateDetailFieldPane(HWND parent, int id, const std::wstring& searchCue);

// SetDetailFieldPaneGroups 替换全部字段；当前搜索文字继续生效，用户折叠过的同名分组保持折叠。
void SetDetailFieldPaneGroups(HWND pane, std::vector<FieldGroup> groups);

// SetDetailFieldPaneEmptyText 设置没有字段时列表中央显示的文字。
void SetDetailFieldPaneEmptyText(HWND pane, const std::wstring& text);

// DetailFieldPaneDocument 返回全部字段整理成的文本（每组“【标题】”开头，每行“名称\t值”），
// 不受搜索影响，用于“复制全部”和“导出”。
std::wstring DetailFieldPaneDocument(HWND pane);

// FocusDetailFieldPaneSearch 把键盘焦点交给搜索框并全选已有文字（宿主“查找”按钮调用）。
void FocusDetailFieldPaneSearch(HWND pane);

// DetailFieldPaneTabStops 按 Tab 顺序返回控件内部可获得焦点的子控件：搜索框、正则开关、清除按钮、字段列表。
// 页面做自定义 Tab 遍历时把这些控件接进自己的顺序表。
std::vector<HWND> DetailFieldPaneTabStops(HWND pane);

} // namespace Ksword::Ui
