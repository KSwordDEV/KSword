#pragma once

#include "../Core/Win32Lean.h"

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

// A page supplies its real view and original read-only EDIT. Rehosting preserves
// that one document, selection, search and scroll state; no business model copy.
class DetailLayoutHost final {
public:
    DetailLayoutHost();
    ~DetailLayoutHost();
    DetailLayoutHost(const DetailLayoutHost&) = delete;
    DetailLayoutHost& operator=(const DetailLayoutHost&) = delete;
    bool create(HWND page, HWND view, HWND editor, std::wstring title);
    void layout(const RECT& area);
    void setSelectionAvailable(bool available);
    void setPageVisible(bool visible);
    bool showDetails();
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace Ksword::Ui
