#include "EtwFilterDialog.h"
#include "EtwEventModel.h"
#include "../../Ui/Controls.h"
#include "../../Ui/Theme.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/ExportUtil.h"

#include <commctrl.h>
#include <commdlg.h>
#include <windowsx.h>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <stdexcept>

namespace Ksword::Features::Monitor {
namespace {
namespace backend = ks::r3::monitor;
using Ui::Scale;
constexpr wchar_t kClass[] = L"KswordARKLight.EtwFilterDialog"; // 原筛选器窗口身份。
enum : int { kProviders = 51001, kPid, kLevel, kCurrent, kPage, kGroups, kFields,
    kValue, kEnabled, kCase, kInvert, kVisible, kAllFields, kMode, kAddGroup,
    kRemoveGroup, kImport, kExport, kLoadDefault, kSaveDefault, kReset, kAllProviders };

// 获取输入全文，只在UI线程调用；空串作为有效草稿保留。
std::wstring Text(HWND control) {
    std::wstring text(static_cast<std::size_t>(::GetWindowTextLengthW(control)) + 1, L'\0');
    text.resize(static_cast<std::size_t>(::GetWindowTextW(control, text.data(), static_cast<int>(text.size()))));
    return text;
}

// 普通输入/下拉沿原生共享字体，不增加另一套基础皮肤。
HWND Control(HWND parent, int id, const wchar_t* type, const wchar_t* text, DWORD style) {
    HWND control = ::CreateWindowExW(type == std::wstring(L"EDIT") ? WS_EX_CLIENTEDGE : 0,
        type, text, WS_CHILD | WS_VISIBLE | WS_TABSTOP | style, 0, 0, 0, 0,
        parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), ::GetModuleHandleW(nullptr), nullptr);
    ::SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(Ui::SystemUIFont()), TRUE);
    return control;
}

// 原默认配置相对可执行文件定位，两端都使用 config/etw_filter.cfg。
std::filesystem::path DefaultPath() {
    wchar_t module[32768]{};
    const DWORD length = ::GetModuleFileNameW(nullptr, module, static_cast<DWORD>(std::size(module)));
    return std::filesystem::path(std::wstring(module, length)).parent_path() / L"config" / L"etw_filter.cfg";
}

// 显式文件选择，取消不改变草稿；导出仍写原v2 JSON而非自有格式。
std::filesystem::path ChoosePath(HWND owner, bool importing) {
    wchar_t path[32768] = L"etw_filter.cfg";
    OPENFILENAMEW dialog{sizeof(dialog)};
    dialog.hwndOwner = owner;
    dialog.lpstrFile = path;
    dialog.nMaxFile = static_cast<DWORD>(std::size(path));
    dialog.lpstrFilter = L"ETW 配置 (*.cfg;*.json)\0*.cfg;*.json\0所有文件\0*.*\0";
    dialog.lpstrDefExt = L"cfg";
    dialog.Flags = OFN_EXPLORER | OFN_NOCHANGEDIR | (importing ? OFN_FILEMUSTEXIST : OFN_OVERWRITEPROMPT);
    const BOOL chosen = importing ? ::GetOpenFileNameW(&dialog) : ::GetSaveFileNameW(&dialog);
    return chosen ? std::filesystem::path(path) : std::filesystem::path{};
}
} // namespace

EtwFilterDialog::EtwFilterDialog(HWND parent, const EtwFilterState& initialState)
    : parent_(parent), state_(initialState) {}

HWND EtwFilterDialog::createEmbedded(const RECT& bounds,
    std::function<bool(const EtwFilterState&, std::wstring&)> apply) {
    embedded_ = true;
    appliedState_ = state_;
    apply_ = std::move(apply);
    WNDCLASSW type{}; // 原窗口类及原控件，不复制第二套规则编辑器。
    type.lpfnWndProc = &WndProc;
    type.hInstance = ::GetModuleHandleW(nullptr);
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    type.hbrBackground = Ui::AppTheme().windowBrush();
    type.lpszClassName = kClass;
    ::RegisterClassW(&type);
    const HWND window = ::CreateWindowExW(WS_EX_CONTROLPARENT, kClass, L"ETW 筛选器",
        WS_CHILD | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top,
        parent_, nullptr, type.hInstance, this);
    deleteOnDestroy_ = window != nullptr;
    return window;
}

bool EtwFilterDialog::showModal(EtwFilterState& stateOut) {
    WNDCLASSW type{}; // 类注册幂等，已有类无需替换。
    type.lpfnWndProc = &WndProc;
    type.hInstance = ::GetModuleHandleW(nullptr);
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    type.hbrBackground = Ui::AppTheme().windowBrush();
    type.lpszClassName = kClass;
    ::RegisterClassW(&type);
    RECT work{};
    ::SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    const int width = (std::min)(Scale(850), static_cast<int>(work.right - work.left));
    const int height = (std::min)(Scale(720), static_cast<int>(work.bottom - work.top));
    hwnd_ = ::CreateWindowExW(WS_EX_DLGMODALFRAME, kClass, L"ETW 筛选器",
        WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME, work.left + (work.right - work.left - width) / 2,
        work.top + (work.bottom - work.top - height) / 2, width, height,
        parent_, nullptr, type.hInstance, this);
    if (!hwnd_) {
        return false;
    }
    const bool parentEnabled = parent_ && ::IsWindowEnabled(parent_);
    if (parentEnabled) {
        ::EnableWindow(parent_, FALSE);
    }
    ::ShowWindow(hwnd_, SW_SHOW);
    MSG message{};
    int messageResult = 0;
    while (!finished_ && (messageResult = static_cast<int>(::GetMessageW(&message, nullptr, 0, 0))) > 0) {
        if (!::IsDialogMessageW(hwnd_, &message)) {
            ::TranslateMessage(&message);
            ::DispatchMessageW(&message);
        }
    }
    if (!finished_) {
        closeWithResult(false);
    }
    if (messageResult == 0 && message.message == WM_QUIT) {
        ::PostQuitMessage(static_cast<int>(message.wParam));
    }
    if (parentEnabled) {
        ::EnableWindow(parent_, TRUE);
        ::SetActiveWindow(parent_);
    }
    if (accepted_) {
        stateOut = state_;
    }
    return accepted_;
}

LRESULT CALLBACK EtwFilterDialog::WndProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* dialog = reinterpret_cast<EtwFilterDialog*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        dialog = static_cast<EtwFilterDialog*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(dialog));
        dialog->hwnd_ = hwnd;
    }
    if (!dialog) {
        return ::DefWindowProcW(hwnd, message, wp, lp);
    }
    const auto result = dialog->handleMessage(hwnd, message, wp, lp); // 销毁返回后不再访问窗口控件。
    if (message == WM_NCDESTROY) {
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        dialog->hwnd_ = nullptr;
        if (dialog->deleteOnDestroy_) {
            delete dialog;
        }
    }
    return result;
}

LRESULT EtwFilterDialog::handleMessage(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    switch (message) {
    case WM_CREATE:
        createControls();
        loadStateToControls();
        layout();
        return 0;
    case WM_SIZE:
        layout();
        return 0;
    case WM_GETMINMAXINFO: {
        auto* sizes = reinterpret_cast<MINMAXINFO*>(lp);
        sizes->ptMinTrackSize = {Scale(480), Scale(440)};
        return 0;
    }
    case WM_COMMAND: {
        const int id = LOWORD(wp);
        if (loading_) {
            return 0;
        }
        if (id == IDOK) {
            if (saveControlsToState()) {
                closeWithResult(true);
            }
        } else if (id == IDCANCEL) {
            closeWithResult(false);
        } else if (id == kPage && HIWORD(wp) == CBN_SELCHANGE) {
            changePage();
        } else if (id == kGroups && HIWORD(wp) == CBN_SELCHANGE) {
            changeGroup();
        } else if (id == kValue && HIWORD(wp) == EN_CHANGE) {
            saveField();
        } else if (id == kAddGroup || id == kRemoveGroup) {
            saveField();
            saveGroupOptions();
            auto& groups = page_ == 3 ? state_.config.preGroups : state_.config.postGroups;
            if (id == kAddGroup) {
                groups.emplace_back();
                group_ = static_cast<int>(groups.size()) - 1;
            } else if (group_ >= 0 && static_cast<std::size_t>(group_) < groups.size()) {
                groups.erase(groups.begin() + group_);
                group_ = groups.empty() ? -1 : 0;
            }
            refreshFields();
        } else if (id == kImport || id == kExport || id == kLoadDefault || id == kSaveDefault) {
            transferConfig(id == kImport || id == kLoadDefault, id == kLoadDefault || id == kSaveDefault);
        } else if (id == kReset) {
            state_.config = {};
            field_ = -1;
            refreshFields();
            setStatus(L"已清空前后置规则草稿；点击确定后生效。");
        } else if (id == kAllProviders) {
            for (int index = 0; index < ListView_GetItemCount(providerList_); ++index) {
                ListView_SetCheckState(providerList_, index, TRUE);
            }
        }
        return 0;
    }
    case WM_NOTIFY: {
        const auto* notification = reinterpret_cast<NMHDR*>(lp);
        if (notification->hwndFrom == fieldsList_ && notification->code == LVN_ITEMCHANGED && !loading_) {
            const auto* changed = reinterpret_cast<NMLISTVIEW*>(lp);
            if ((changed->uNewState & LVIS_SELECTED) && !(changed->uOldState & LVIS_SELECTED)) {
                saveField();
                field_ = changed->iItem;
                selectField();
            }
        }
        return 0;
    }
    case WM_ERASEBKGND: {
        RECT area{};
        ::GetClientRect(hwnd, &area);
        ::FillRect(reinterpret_cast<HDC>(wp), &area, Ui::AppTheme().windowBrush());
        return 1;
    }
    case WM_CTLCOLORSTATIC:
        return Ui::PaintLabelBackground(reinterpret_cast<HDC>(wp), reinterpret_cast<HWND>(lp),
            Ui::AppTheme().windowBrush(), Ui::AppTheme().textColor);
    case WM_DRAWITEM:
        Ui::DrawThemedButton(*reinterpret_cast<DRAWITEMSTRUCT*>(lp));
        return TRUE;
    case WM_CLOSE:
        closeWithResult(false);
        return 0;
    case WM_DESTROY:
        if (tooltip_) {
            ::DestroyWindow(tooltip_);
        }
        finished_ = true;
        return 0;
    default:
        break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

void EtwFilterDialog::addTip(HWND control, const wchar_t* text) {
    TOOLINFOW tip{sizeof(tip)}; // 静态释义字符串随进程存活。
    tip.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    tip.hwnd = hwnd_;
    tip.uId = reinterpret_cast<UINT_PTR>(control);
    tip.lpszText = const_cast<wchar_t*>(text);
    ::SendMessageW(tooltip_, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tip));
}

void EtwFilterDialog::createControls() {
    workspace_.Create(hwnd_);
    const HWND body = workspace_.Body(); // 所有参数仅由共享正文滚动。
    tooltip_ = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
        0, 0, 0, 0, hwnd_, nullptr, ::GetModuleHandleW(nullptr), nullptr);
    pageCombo_ = Control(hwnd_, kPage, L"COMBOBOX", L"", CBS_DROPDOWNLIST);
    for (const auto* page : {L"订阅范围", L"简易前置（不保留）", L"简易后置（仅隐藏）", L"详细前置规则", L"详细后置规则"}) {
        ComboBox_AddString(pageCombo_, page);
    }
    addTip(pageCombo_,
        L"选择订阅范围、简易前置/后置或详细前置/后置规则；切换时保留原阶段草稿，确定后才应用。");
    const std::pair<int, const wchar_t*> actions[]{{kImport, L"导入配置"}, {kExport, L"导出配置"},
        {kLoadDefault, L"载入默认"}, {kSaveDefault, L"保存默认"}, {kReset, L"清空规则"}};
    for (const auto& [id, text] : actions) {
        HWND button = Ui::CreateButton(hwnd_, id, text, 0, 0, 0, 0);
        configActions_.push_back(button);
        addTip(button, id == kReset ? L"清空全部前后置规则草稿；不修改订阅范围。" :
            id == kLoadDefault || id == kSaveDefault ? L"读取或写入程序目录 config/etw_filter.cfg，使用原 Qt v2 配置。" :
            L"与 Qt ETW 筛选器双向交换同一份 v1/v2 配置。导入失败保留当前草稿。");
    }
    providerList_ = Control(body, kProviders, WC_LISTVIEWW, L"", LVS_REPORT | LVS_SHOWSELALWAYS);
    ListView_SetExtendedListViewStyle(providerList_, LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    LVCOLUMNW column{};
    column.mask = LVCF_TEXT | LVCF_WIDTH;
    column.cx = Scale(350);
    column.pszText = const_cast<wchar_t*>(L"Provider（全部勾选为既有目录全部事件）");
    ListView_InsertColumn(providerList_, 0, &column);
    column.cx = Scale(330);
    column.pszText = const_cast<wchar_t*>(L"GUID");
    ListView_InsertColumn(providerList_, 1, &column);
    subscriptionControls_.push_back(providerList_);
    subscriptionControls_.push_back(Ui::CreateText(body, 0, L"PID（0=全部）", 0, 0, 0, 0));
    pidEdit_ = Control(body, kPid, L"EDIT", L"0", ES_AUTOHSCROLL | ES_NUMBER);
    subscriptionControls_.push_back(pidEdit_);
    subscriptionControls_.push_back(Ui::CreateText(body, 0, L"采集级别", 0, 0, 0, 0));
    levelCombo_ = Control(body, kLevel, L"COMBOBOX", L"", CBS_DROPDOWNLIST);
    for (const auto* level : {L"Verbose（全部级别）", L"Information", L"Warning", L"Error", L"Critical"}) {
        ComboBox_AddString(levelCombo_, level);
    }
    subscriptionControls_.push_back(levelCombo_);
    currentProcessCheck_ = Control(body, kCurrent, L"BUTTON", L"仅当前 KswordARKLight 进程", BS_AUTOCHECKBOX);
    subscriptionControls_.push_back(currentProcessCheck_);
    HWND all = Ui::CreateButton(body, kAllProviders, L"订阅全部", 0, 0, 0, 0);
    subscriptionControls_.push_back(all);
    addTip(all, L"勾选既有目录中的全部 Provider。更改订阅范围需重新开始当前会话。");
    groupCombo_ = Control(body, kGroups, L"COMBOBOX", L"", CBS_DROPDOWNLIST);
    addGroup_ = Ui::CreateButton(body, kAddGroup, L"新增规则组", 0, 0, 0, 0);
    removeGroup_ = Ui::CreateButton(body, kRemoveGroup, L"删除规则组", 0, 0, 0, 0);
    addTip(addGroup_, L"组内字段为 AND，启用的非空规则组之间为 OR，与 Qt 原筛选器一致。");
    addTip(removeGroup_, L"删除当前规则组草稿；确定后应用。");
    enabledCheck_ = Control(body, kEnabled, L"BUTTON", L"启用", BS_AUTOCHECKBOX);
    caseCheck_ = Control(body, kCase, L"BUTTON", L"区分大小写", BS_AUTOCHECKBOX);
    invertCheck_ = Control(body, kInvert, L"BUTTON", L"反向匹配", BS_AUTOCHECKBOX);
    visibleCheck_ = Control(body, kVisible, L"BUTTON", L"详情仅可见列", BS_AUTOCHECKBOX);
    allFieldsCheck_ = Control(body, kAllFields, L"BUTTON", L"详情全部字段", BS_AUTOCHECKBOX);
    modeCombo_ = Control(body, kMode, L"COMBOBOX", L"", CBS_DROPDOWNLIST);
    for (const auto* mode : {L"正则", L"精确", L"包含", L"前缀", L"后缀"}) {
        ComboBox_AddString(modeCombo_, mode);
    }
    fieldsList_ = Control(body, kFields, WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS);
    ListView_SetExtendedListViewStyle(fieldsList_, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    column.cx = Scale(200);
    column.pszText = const_cast<wchar_t*>(L"字段");
    ListView_InsertColumn(fieldsList_, 0, &column);
    column.cx = Scale(450);
    column.pszText = const_cast<wchar_t*>(L"条件（多值用逗号或分号分隔）");
    ListView_InsertColumn(fieldsList_, 1, &column);
    fieldLabel_ = Ui::CreateText(body, 0, L"字段条件", 0, 0, 0, 0);
    valueEdit_ = Control(body, kValue, L"EDIT", L"", ES_AUTOHSCROLL);
    status_ = Ui::CreateText(hwnd_, 0, L"前置影响新事件保留；后置只隐藏显示，不删除已有事件。", 0, 0, 0, 0);
    okButton_ = Ui::CreateButton(hwnd_, IDOK, L"确定", 0, 0, 0, 0, Ui::ButtonRole::Primary);
    cancelButton_ = Ui::CreateButton(hwnd_, IDCANCEL, L"取消", 0, 0, 0, 0);
    addTip(okButton_, L"验证全部规则后一次应用；无效条件保留草稿并显示原因。");
    addTip(cancelButton_, L"放弃本次草稿，保留调用页面的已应用配置。");
    addTip(valueEdit_, L"清空表示不限制该字段。数值支持十进制、0x十六进制及闭区间。");
}

// 输入当前窗口及原控件，以共享工具行合并分类和配置动作；正文独立滚动，只调整几何，无返回值。
void EtwFilterDialog::layout() {
    RECT area{}; // 当前独立窗口或嵌入页的真实客户区。
    ::GetClientRect(hwnd_, &area);
    const int edge = Scale(8); // 页根独占的等宽外边距。
    const int gap = Scale(8); // 同类动作与正文分区之间的共享间距。
    const int row = Scale(28); // 固定操作和字段编辑的自然高度。
    const int width = (std::max)(1, static_cast<int>(area.right) - edge * 2); // 不以虚构最小宽度挤出嵌入宿主。
    auto toolbar = configActions_; // 原分类选择和五个文件/组配置动作按实际宽度共用同一行。
    toolbar.insert(toolbar.begin(), pageCombo_);
    const int bodyTop = edge + Ui::LayoutParameterActions(
        toolbar, edge, edge, width, Scale(128), row, gap) + gap; // 正文起点。
    RECT pageBounds{}; // 下拉弹出高度不计入工具行，完整阶段名称仍可展开查看。
    ::GetWindowRect(pageCombo_, &pageBounds);
    ::MapWindowPoints(nullptr, hwnd_, reinterpret_cast<POINT*>(&pageBounds), 2);
    ::MoveWindow(pageCombo_, pageBounds.left, pageBounds.top,
        pageBounds.right - pageBounds.left, Scale(250), TRUE);
    ::SendMessageW(pageCombo_, CB_SETDROPPEDWIDTH, Scale(250), 0);
    const int bottom = (std::max)(bodyTop + row,
        static_cast<int>(area.bottom) - row - edge); // 保留原确认/取消动作位置。
    ::MoveWindow(okButton_, area.right - edge - Scale(176), bottom, Scale(84), row, TRUE);
    ::MoveWindow(cancelButton_, area.right - edge - Scale(84), bottom, Scale(84), row, TRUE);
    ::MoveWindow(status_, edge, bottom - Scale(44), width, Scale(40), TRUE);
    const int bodyHeight = (std::max)(1, bottom - Scale(52) - bodyTop); // 状态及确认区之外的实际正文高度。
    const int bodyWidth = (std::max)(1, width - ::GetSystemMetrics(SM_CXVSCROLL)); // 只预留唯一滚动条，不额外内缩规则表。
    const int providersHeight = (std::max)(Scale(320),
        bodyHeight - Scale(160)); // 订阅目录吸收余量，原PID/级别编辑保持自然高度。
    ::MoveWindow(providerList_, 0, 0, bodyWidth, providersHeight, TRUE);
    ::MoveWindow(subscriptionControls_[1], 0, providersHeight + Scale(12), Scale(120), row, TRUE);
    ::MoveWindow(pidEdit_, Scale(128), providersHeight + Scale(12),
        (std::max)(1, (std::min)(Scale(160), bodyWidth - Scale(128))), row, TRUE);
    ::MoveWindow(subscriptionControls_[3], 0, providersHeight + Scale(48), Scale(120), row, TRUE);
    ::MoveWindow(levelCombo_, Scale(128), providersHeight + Scale(48),
        (std::max)(1, (std::min)(Scale(220), bodyWidth - Scale(128))), Scale(180), TRUE);
    ::MoveWindow(currentProcessCheck_, 0, providersHeight + Scale(84), bodyWidth, row, TRUE);
    ::MoveWindow(subscriptionControls_.back(), 0, providersHeight + Scale(124),
        (std::min)(Scale(120), bodyWidth), row, TRUE);
    const HWND groupControls[]{groupCombo_, addGroup_, removeGroup_}; // 规则组选择与编辑动作一起换行。
    const int groupHeight = Ui::LayoutParameterActions(
        groupControls, 0, 0, bodyWidth, Scale(136), row, gap); // 当前组导航的自然高度。
    RECT groupRect{}; // 组合框保留原生弹出高度，不占据正文的额外布局行。
    ::GetWindowRect(groupCombo_, &groupRect);
    ::MapWindowPoints(nullptr, workspace_.Body(), reinterpret_cast<POINT*>(&groupRect), 2);
    ::MoveWindow(groupCombo_, groupRect.left, groupRect.top, groupRect.right - groupRect.left, Scale(200), TRUE);
    std::vector<HWND> options{enabledCheck_}; // 简易页不为隐藏的详细选项保留空行。
    if (page_ >= 3) {
        options.insert(options.end(), {modeCombo_, caseCheck_, invertCheck_, visibleCheck_, allFieldsCheck_});
    }
    const int optionTop = page_ >= 3 ? groupHeight + gap : 0; // 详细规则保留独立组导航，简易规则不借用隐藏组的高度。
    const int optionHeight = Ui::LayoutParameterActions(
        options, 0, optionTop, bodyWidth, Scale(136), row, gap); // 原组参数的实际换行高度。
    // 下拉弹出高度独立于工具行度量，保留实际项目可选择。
    RECT modeRect{}; // 原匹配模式下拉框的工具行几何。
    ::GetWindowRect(modeCombo_, &modeRect);
    ::MapWindowPoints(nullptr, workspace_.Body(), reinterpret_cast<POINT*>(&modeRect), 2);
    ::MoveWindow(modeCombo_, modeRect.left, modeRect.top, modeRect.right - modeRect.left, Scale(180), TRUE);
    const int fieldsTop = optionTop + optionHeight + gap; // 字段清单不与组参数混排，保持原规则编辑顺序。
    const int fieldsHeight = (std::max)(Scale(240), bodyHeight - fieldsTop - 2 * (row + gap)); // 原字段清单吸收正文余量。
    const int valueLabelTop = fieldsTop + fieldsHeight + gap; // 原字段名称和条件输入始终成组保留。
    ::MoveWindow(fieldsList_, 0, fieldsTop, bodyWidth, fieldsHeight, TRUE);
    ::MoveWindow(fieldLabel_, 0, valueLabelTop, bodyWidth, row, TRUE);
    ::MoveWindow(valueEdit_, 0, valueLabelTop + row + gap, bodyWidth, row, TRUE);
    // 窄窗只增加共享正文的自然高度；原组参数、字段选择和条件输入全部可滚动到达。
    const int contentHeight = page_ == 0 ? providersHeight + Scale(160) :
        valueLabelTop + 2 * row + gap; // 当前阶段实际内容端点。
    workspace_.Layout(edge, bodyTop, width, bodyHeight, contentHeight);
    const int keyWidth = (std::max)(1, (std::min)(Scale(200), bodyWidth / 2)); // 字段名宽度不产生负值自动适配语义。
    ListView_SetColumnWidth(fieldsList_, 0, keyWidth);
    ListView_SetColumnWidth(fieldsList_, 1, (std::max)(1, bodyWidth - keyWidth - Scale(8)));
}

void EtwFilterDialog::loadStateToControls() {
    loading_ = true;
    ListView_DeleteAllItems(providerList_);
    for (std::size_t index = 0; index < state_.providers.size(); ++index) {
        auto& provider = state_.providers[index];
        LVITEMW item{};
        item.mask = LVIF_TEXT;
        item.iItem = static_cast<int>(index);
        item.pszText = provider.name.data();
        ListView_InsertItem(providerList_, &item);
        auto guid = GuidToString(provider.providerGuid);
        ListView_SetItemText(providerList_, item.iItem, 1, guid.data());
        ListView_SetCheckState(providerList_, item.iItem, provider.enabled);
    }
    ::SetWindowTextW(pidEdit_, std::to_wstring(state_.processId).c_str());
    ComboBox_SetCurSel(levelCombo_, state_.minimumLevel >= TRACE_LEVEL_VERBOSE || state_.minimumLevel == 0 ? 0 : 5 - state_.minimumLevel);
    Button_SetCheck(currentProcessCheck_, state_.onlyCurrentProcess ? BST_CHECKED : BST_UNCHECKED);
    ComboBox_SetCurSel(pageCombo_, page_);
    loading_ = false;
    refreshFields();
}

// 当前页字段值只更新草稿；不启动采集、不自动持久化。
void EtwFilterDialog::saveField() {
    if (loading_ || page_ == 0 || field_ < 0 || static_cast<std::size_t>(field_) >= fieldKeys_.size()) {
        return;
    }
    const auto& key = fieldKeys_[static_cast<std::size_t>(field_)];
    const auto value = Text(valueEdit_);
    if (page_ <= 2) {
        auto& simple = page_ == 1 ? state_.config.preSimple : state_.config.postSimple;
        if (key == "providers" || key == "actions") {
            std::vector<std::wstring> list;
            std::size_t begin = 0;
            while (begin < value.size()) {
                const auto end = value.find_first_of(L",;", begin);
                const auto item = value.substr(begin, end == std::wstring::npos ? end : end - begin);
                if (!item.empty()) {
                    list.push_back(item);
                }
                if (end == std::wstring::npos) {
                    break;
                }
                begin = end + 1;
            }
            (key == "providers" ? simple.providers : simple.actions) = std::move(list);
        } else {
            simple.fields[key] = value;
        }
    } else {
        auto& groups = page_ == 3 ? state_.config.preGroups : state_.config.postGroups;
        if (group_ < 0 || static_cast<std::size_t>(group_) >= groups.size()) {
            return;
        }
        if (key == "provider_categories") {
            auto& categories = groups[static_cast<std::size_t>(group_)].providerCategories;
            categories.clear();
            std::size_t begin = 0;
            while (begin < value.size()) {
                const auto end = value.find_first_of(L",;", begin);
                const auto item = value.substr(begin, end == std::wstring::npos ? end : end - begin);
                if (!item.empty()) {
                    categories.push_back(item);
                }
                if (end == std::wstring::npos) {
                    break;
                }
                begin = end + 1;
            }
        } else {
            groups[static_cast<std::size_t>(group_)].fields[key] = value;
        }
    }
    ListView_SetItemText(fieldsList_, field_, 1, const_cast<wchar_t*>(value.c_str()));
}

void EtwFilterDialog::saveGroupOptions() {
    if (page_ == 0) {
        return;
    }
    const bool enabled = Button_GetCheck(enabledCheck_) == BST_CHECKED;
    if (page_ <= 2) {
        (page_ == 1 ? state_.config.preSimple : state_.config.postSimple).enabled = enabled;
        return;
    }
    auto& groups = page_ == 3 ? state_.config.preGroups : state_.config.postGroups;
    if (group_ < 0 || static_cast<std::size_t>(group_) >= groups.size()) {
        return;
    }
    auto& group = groups[static_cast<std::size_t>(group_)];
    constexpr const char* modes[]{"regex", "exact", "contains", "prefix", "suffix"};
    const int selected = ComboBox_GetCurSel(modeCombo_);
    group.enabled = enabled;
    group.stringMode = modes[selected >= 0 && selected < 5 ? selected : 0];
    group.caseSensitive = Button_GetCheck(caseCheck_) == BST_CHECKED;
    group.invert = Button_GetCheck(invertCheck_) == BST_CHECKED;
    group.detailVisibleOnly = Button_GetCheck(visibleCheck_) == BST_CHECKED;
    group.detailAllFields = Button_GetCheck(allFieldsCheck_) == BST_CHECKED;
}

void EtwFilterDialog::selectField() {
    loading_ = true;
    std::wstring input; // 从唯一模型读全文，不通过列表显示缓冲区截断条件。
    if (field_ >= 0 && static_cast<std::size_t>(field_) < fieldKeys_.size()) {
        const auto& key = fieldKeys_[static_cast<std::size_t>(field_)];
        const auto join = [](const auto& values) {
            std::wstring result;
            for (const auto& value : values) {
                if (!result.empty()) {
                    result += L",";
                }
                result += value;
            }
            return result;
        };
        if (page_ <= 2) {
            const auto& simple = page_ == 1 ? state_.config.preSimple : state_.config.postSimple;
            const auto value = simple.fields.find(key);
            if (key == "providers") {
                input = join(simple.providers);
            } else if (key == "actions") {
                input = join(simple.actions);
            } else if (value != simple.fields.end()) {
                input = value->second;
            }
        } else {
            const auto& groups = page_ == 3 ? state_.config.preGroups : state_.config.postGroups;
            if (group_ >= 0 && static_cast<std::size_t>(group_) < groups.size()) {
                const auto& group = groups[static_cast<std::size_t>(group_)];
                const auto value = group.fields.find(key);
                if (key == "provider_categories") {
                    input = join(group.providerCategories);
                } else if (value != group.fields.end()) {
                    input = value->second;
                }
            }
        }
    }
    ::SendMessageW(valueEdit_, EM_SETLIMITTEXT, 1024 * 1024, 0);
    ::SetWindowTextW(valueEdit_, input.c_str());
    ::EnableWindow(valueEdit_, field_ >= 0);
    if (field_ >= 0 && static_cast<std::size_t>(field_) < fieldKeys_.size()) {
        const auto& key = fieldKeys_[static_cast<std::size_t>(field_)];
        const std::wstring label(key.begin(), key.end());
        ::SetWindowTextW(fieldLabel_, (L"编辑字段：" + label).c_str());
    } else {
        ::SetWindowTextW(fieldLabel_, L"选择字段后编辑条件；空条件表示不限制。");
    }
    loading_ = false;
}

void EtwFilterDialog::refreshFields() {
    loading_ = true;
    field_ = -1;
    fieldKeys_.clear();
    ListView_DeleteAllItems(fieldsList_);
    const bool subscription = page_ == 0;
    const bool detailed = page_ >= 3;
    for (const HWND control : subscriptionControls_) {
        ::ShowWindow(control, subscription ? SW_SHOW : SW_HIDE);
    }
    for (const HWND control : {fieldsList_, valueEdit_, fieldLabel_, enabledCheck_}) {
        ::ShowWindow(control, subscription ? SW_HIDE : SW_SHOW);
    }
    for (const HWND control : {groupCombo_, addGroup_, removeGroup_, caseCheck_, invertCheck_, visibleCheck_, allFieldsCheck_, modeCombo_}) {
        ::ShowWindow(control, detailed ? SW_SHOW : SW_HIDE);
    }
    auto& groups = page_ == 3 ? state_.config.preGroups : state_.config.postGroups;
    ComboBox_ResetContent(groupCombo_);
    for (std::size_t index = 0; index < groups.size(); ++index) {
        const auto title = L"规则组 " + std::to_wstring(index + 1);
        ComboBox_AddString(groupCombo_, title.c_str());
    }
    if (detailed) {
        if (group_ < 0 || static_cast<std::size_t>(group_) >= groups.size()) {
            group_ = groups.empty() ? -1 : 0;
        }
        ComboBox_SetCurSel(groupCombo_, group_);
    }
    const auto append = [&](const std::string& key, const wchar_t* label, const std::wstring& value) {
        LVITEMW item{};
        item.mask = LVIF_TEXT;
        item.iItem = static_cast<int>(fieldKeys_.size());
        item.pszText = const_cast<wchar_t*>(label);
        ListView_InsertItem(fieldsList_, &item);
        ListView_SetItemText(fieldsList_, item.iItem, 1, const_cast<wchar_t*>(value.c_str()));
        fieldKeys_.push_back(key);
    };
    const auto join = [](const std::vector<std::wstring>& list) {
        std::wstring result;
        for (const auto& value : list) {
            if (!result.empty()) {
                result += L",";
            }
            result += value;
        }
        return result;
    };
    if (!subscription && !detailed) {
        auto& simple = page_ == 1 ? state_.config.preSimple : state_.config.postSimple;
        Button_SetCheck(enabledCheck_, simple.enabled ? BST_CHECKED : BST_UNCHECKED);
        for (const auto& field : backend::EtwSimpleFilterFields()) {
            const auto found = simple.fields.find(field.key);
            append(field.key, field.label, found == simple.fields.end() ? L"" : found->second);
        }
        append("providers", L"Provider 预设（原名称）", join(simple.providers));
        append("actions", L"动作预设（原名称）", join(simple.actions));
    } else if (detailed && group_ >= 0) {
        auto& group = groups[static_cast<std::size_t>(group_)];
        Button_SetCheck(enabledCheck_, group.enabled ? BST_CHECKED : BST_UNCHECKED);
        Button_SetCheck(caseCheck_, group.caseSensitive ? BST_CHECKED : BST_UNCHECKED);
        Button_SetCheck(invertCheck_, group.invert ? BST_CHECKED : BST_UNCHECKED);
        Button_SetCheck(visibleCheck_, group.detailVisibleOnly ? BST_CHECKED : BST_UNCHECKED);
        Button_SetCheck(allFieldsCheck_, group.detailAllFields ? BST_CHECKED : BST_UNCHECKED);
        const std::string modes[]{"regex", "exact", "contains", "prefix", "suffix"};
        const auto mode = std::find(std::begin(modes), std::end(modes), group.stringMode);
        ComboBox_SetCurSel(modeCombo_, mode == std::end(modes) ? 0 : static_cast<int>(mode - std::begin(modes)));
        for (const auto& field : backend::EtwFilterFields()) {
            const auto found = group.fields.find(field.key);
            append(field.key, field.label, found == group.fields.end() ? L"" : found->second);
        }
        append("provider_categories", L"Provider 分类多选", join(group.providerCategories));
    }
    ::EnableWindow(removeGroup_, detailed && group_ >= 0);
    for (const HWND control : {enabledCheck_, modeCombo_, caseCheck_, invertCheck_, visibleCheck_, allFieldsCheck_}) {
        ::EnableWindow(control, !detailed || group_ >= 0);
    }
    loading_ = false;
    selectField();
    layout();
}

void EtwFilterDialog::changePage() {
    saveField();
    saveGroupOptions();
    page_ = ComboBox_GetCurSel(pageCombo_);
    group_ = -1;
    refreshFields();
}

void EtwFilterDialog::changeGroup() {
    saveField();
    saveGroupOptions();
    group_ = ComboBox_GetCurSel(groupCombo_);
    refreshFields();
}

void EtwFilterDialog::setStatus(const std::wstring& text) {
    ::SetWindowTextW(status_, text.c_str());
}

bool EtwFilterDialog::saveControlsToState() {
    saveField();
    saveGroupOptions();
    std::wstring error;
    if (!backend::ValidateEtwFilterConfig(state_.config, error)) {
        setStatus(error);
        return false;
    }
    const auto pid = Text(pidEdit_);
    try {
        std::size_t used = 0;
        const auto value = std::stoull(pid, &used, 10);
        if (used != pid.size() || value > 0xffffffffULL) {
            throw std::out_of_range("PID");
        }
        state_.processId = static_cast<std::uint32_t>(value);
    } catch (...) {
        setStatus(L"PID 必须为 0 到 4294967295 的整数。");
        return false;
    }
    const int level = ComboBox_GetCurSel(levelCombo_);
    state_.minimumLevel = static_cast<std::uint8_t>(level >= 0 && level <= 4 ? 5 - level : 5);
    state_.onlyCurrentProcess = Button_GetCheck(currentProcessCheck_) == BST_CHECKED;
    for (std::size_t index = 0; index < state_.providers.size(); ++index) {
        state_.providers[index].enabled = ListView_GetCheckState(providerList_, static_cast<int>(index)) != FALSE;
        state_.providers[index].level = state_.minimumLevel;
    }
    return true;
}

// 配置导入先完成解析/规则验证，只有全部成功才替换参数草稿。
void EtwFilterDialog::transferConfig(bool importing, bool defaultPath) {
    saveField();
    saveGroupOptions();
    const auto path = defaultPath ? DefaultPath() : ChoosePath(hwnd_, importing);
    if (path.empty()) {
        return;
    }
    try {
        if (importing) {
            std::ifstream file(path, std::ios::binary | std::ios::ate);
            if (!file || file.tellg() < 0 || file.tellg() > 4 * 1024 * 1024) {
                setStatus(L"配置读取失败或超过 4 MiB；原草稿已保留。");
                return;
            }
            const auto length = static_cast<std::size_t>(file.tellg());
            std::string text(length, '\0');
            file.seekg(0);
            if (!file.read(text.data(), static_cast<std::streamsize>(length))) {
                setStatus(L"配置读取不完整；原草稿已保留。");
                return;
            }
            // 兼容原Qt导出及文本编辑器追加的UTF-8 BOM。
            if (text.starts_with("\xef\xbb\xbf")) {
                text.erase(0, 3);
            }
            backend::EtwFilterConfig imported;
            std::wstring error;
            if (!backend::ParseEtwFilterConfig(text, imported, error)) {
                setStatus(error + L" 原草稿已保留。");
                return;
            }
            state_.config = std::move(imported);
            refreshFields();
            setStatus(L"原 v1/v2 配置已载入草稿；点击确定后应用。");
        } else {
            std::wstring error;
            if (!backend::ValidateEtwFilterConfig(state_.config, error)) {
                setStatus(error);
                return;
            }
            if (defaultPath) {
                std::filesystem::create_directories(path.parent_path());
            }
            const auto bytes = backend::SerializeEtwFilterConfig(state_.config);
            const int count = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(), static_cast<int>(bytes.size()), nullptr, 0);
            std::wstring text(static_cast<std::size_t>(count), L'\0');
            ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(), static_cast<int>(bytes.size()), text.data(), count);
            // 复用原生配置导出入口；空来源表示配置，不创建调查证据副本。
            if (Ui::WriteUtf8TextFile(path.wstring(), text, L"", L"", &error) != Ui::SaveTextFileResult::Saved) {
                setStatus(error.empty() ? L"配置写入失败，请检查路径和权限。" : error);
                return;
            }
            setStatus(L"已保存原 Qt v2 配置，可由 Qt ETW 筛选器直接导入。");
        }
    } catch (const std::exception&) {
        setStatus(L"配置文件操作失败；请检查路径和权限后重试。");
    }
}

void EtwFilterDialog::closeWithResult(bool accepted) {
    if (embedded_) {
        if (accepted) {
            std::wstring error; // 应用失败保留当前草稿与旧活动值。
            if (!apply_ || !apply_(state_, error)) {
                setStatus(error);
                return;
            }
            appliedState_ = state_;
            setStatus(L"筛选器已更新；后置规则只隐藏显示，已有事件仍保留。");
        } else {
            state_ = appliedState_;
            loadStateToControls();
            setStatus(L"前置影响新事件保留；后置只隐藏显示，不删除已有事件。");
        }
        return;
    }
    accepted_ = accepted;
    finished_ = true;
    if (hwnd_) {
        ::DestroyWindow(hwnd_);
        hwnd_ = nullptr;
    }
}

bool ShowEtwFilterDialog(HWND parent, EtwFilterState& state) {
    EtwFilterDialog dialog(parent, state);
    return dialog.showModal(state);
}

HWND CreateEtwFilterPage(HWND parent, const RECT& bounds, const EtwFilterState& state,
    std::function<bool(const EtwFilterState&, std::wstring&)> apply) {
    auto dialog = std::make_unique<EtwFilterDialog>(parent, state); // 创建失败由局部owner释放。
    const HWND window = dialog->createEmbedded(bounds, std::move(apply));
    if (window) {
        dialog.release(); // 成功后绑定原生窗口销毁。
    }
    return window;
}

} // namespace Ksword::Features::Monitor
