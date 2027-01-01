#pragma once

#include "../Core/EntityRef.h"
#include "../Core/Win32Lean.h"

#include <optional>
#include <string>
#include <vector>

namespace Ksword::Ui {

// FieldEntry 是字段视图中的一行“名称 / 值”。
struct FieldEntry {
    std::wstring name;        // 字段名，如“进程”“启动时间”。
    std::wstring value;       // 显示值；含换行时列表里以“ ↵ ”连接显示，复制时保留原换行。
    std::wstring copyValue;   // 可选：复制时使用的值（如显示本地时间、复制 FILETIME 原值）；空时复制 value。
    // navigation 可选：该行可以跳转时填写（如进程、文件、注册表），右键菜单出现 navigationText 指定的动作。
    std::optional<Ksword::Core::NavigationRequest> navigation;
    std::wstring navigationText; // 跳转动作文字，如“打开进程详情”“在文件页中定位”。
};

// FieldGroup 是一组字段，可带标题；可设为可折叠（如“技术信息”）。
struct FieldGroup {
    std::wstring title;                // 分组标题；所有分组标题都为空时不显示分组。
    std::vector<FieldEntry> fields;    // 本组字段。
    bool collapsible = false;          // 是否可折叠。
    bool collapsedByDefault = false;   // 首次显示是否折叠（用户折叠/展开过后按用户的选择保留）。
};

// MakeTechnicalFieldGroup 生成默认折叠的“技术信息”分组，用于 UUID、块号、FILETIME 原值等内部字段。
FieldGroup MakeTechnicalFieldGroup(std::vector<FieldEntry> fields);

// CreateFieldListView 创建“名称/值”两列字段视图（自带右键菜单与复制）。
// 调用方式：
//   page.fields = CreateFieldListView(page.hwnd, kFieldsId, x, y, w, h);
//   SetFieldListGroups(page.fields, {
//       FieldGroup{ L"进程", { {L"名称", name}, {L"PID", std::to_wstring(pid)}, {L"启动时间", FormatFileTimeLocal(ct), FormatFileTimeRaw(ct)} } },
//       MakeTechnicalFieldGroup({ {L"事件 ID", uuid}, {L"块号", std::to_wstring(block)} }) });
// 右键菜单：复制值 / 复制名称和值 / 复制全部（以及行上的跳转动作）；Ctrl+C 复制选中行的值。
// 入参：parent 父窗口；id 控件 ID；x/y/width/height 位置尺寸。返回控件句柄，失败返回 nullptr。
HWND CreateFieldListView(HWND parent, int id, int x, int y, int width, int height);

// SetFieldListGroups 替换全部字段。用户折叠过的同名分组保持其折叠状态。
void SetFieldListGroups(HWND view, std::vector<FieldGroup> groups);

// SetFieldListEmptyText 设置没有字段时列表中央显示的文字（默认“暂无字段”）。
void SetFieldListEmptyText(HWND view, const std::wstring& text);

// SetFieldListFilter 只显示名称或值与 query 匹配的字段（不区分大小写；useRegex 为 true 时按正则表达式匹配，
// 写错的正则按普通文字匹配，与列表筛选框的规则相同）。query 为空时恢复显示全部字段。
// 调用方式：SetFieldListFilter(view, GetFilterBarText(bar), GetFilterBarRegexEnabled(bar))。
// 搜索期间分组全部展开，不改写用户记住的折叠状态；复制全部与 BuildFieldListText 仍输出全部字段。
void SetFieldListFilter(HWND view, const std::wstring& query, bool useRegex = false);

// BuildFieldListText 把全部字段整理成文本（每组“【标题】”开头，每行“名称\t值”），用于复制与导出。
std::wstring BuildFieldListText(HWND view);

// CopyFieldListAll 把全部字段复制到剪贴板；返回是否成功。
bool CopyFieldListAll(HWND view);

// FieldListListView 返回内部列表控件句柄（例如需要 SetFocus 时）。
HWND FieldListListView(HWND view);

} // namespace Ksword::Ui
