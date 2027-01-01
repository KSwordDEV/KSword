#pragma once

#include "../Core/Win32Lean.h"

#include <functional>
#include <memory>
#include <string>

namespace Ksword::Ui {

// Stable values match the four Qt choices; native fixed-height lists explicitly
// use the right pane for Embedded, retaining the requested global preference.
enum class DetailDisplayScheme : DWORD { BottomCollapsed, Right, Embedded, Floating };
DetailDisplayScheme GlobalDetailDisplayScheme();
bool SetGlobalDetailDisplayScheme(DetailDisplayScheme scheme);
HMENU CreateDetailDisplayMenu(UINT firstCommand);
void UpdateDetailDisplayMenu(HMENU menu, UINT firstCommand);

// DetailContentActions 让不是只读 EDIT 的详情正文（例如 DetailFieldPane 字段视图）接上宿主的三个按钮。
// 两项都可为空：document 为空时“复制全部”“导出”读取正文控件的窗口文字；find 为空时“查找”打开文本查找条。
struct DetailContentActions {
    std::function<std::wstring()> document; // 返回复制全部与导出使用的完整文本。
    std::function<void()> find;             // “查找”按钮的动作，例如把焦点交给字段视图的搜索框。
};

// A page supplies its real view and original read-only EDIT. Rehosting preserves
// that one document, selection, search and scroll state; no business model copy.
class DetailLayoutHost final {
public:
    DetailLayoutHost();
    ~DetailLayoutHost();
    DetailLayoutHost(const DetailLayoutHost&) = delete;
    DetailLayoutHost& operator=(const DetailLayoutHost&) = delete;
    // create 接管正文控件的位置；正文是 EDIT 时自动接上文本查找条，其它控件请再调用 setContentActions。
    bool create(HWND page, HWND view, HWND editor, std::wstring title);
    // setContentActions 为非 EDIT 正文提供“复制全部 / 导出”的文本来源与“查找”动作；可在 create 之后任意时刻调用。
    void setContentActions(DetailContentActions actions);
    void layout(const RECT& area);
    void setSelectionAvailable(bool available);
    void setPageVisible(bool visible);
    bool showDetails();
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace Ksword::Ui
