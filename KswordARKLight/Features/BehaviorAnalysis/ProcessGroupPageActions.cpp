// 进程集合页的动作模块：成员表右键菜单与新项目文件夹选择。
// 只组织菜单与跳转请求，不直接提交原生动作。

#include "ProcessGroupPageState.h"

#include "../../Ui/AddressInput.h"
#include "../../Ui/EntityNavigation.h"
#include "../../Ui/ExportUtil.h"
#include "../../Ui/MenuUtil.h"
#include "../../Ui/TimeFormat.h"

#include <cwchar>
#include <objbase.h>
#include <shobjidl.h>

namespace Ksword::Features::BehaviorAnalysis::process_group_page {
namespace {

// 右键所在行对应的身份；没有选中行时返回 false。
// 调用：MenuTarget(page, target)；入参 target 接收身份。
bool MenuTarget(const Page& page, group_native::ProcessGroupTarget& target)
{
    const auto rows = SelectedRows(page.members); // 右键前列表已按点击位置选中。
    if (rows.empty() || rows.front() < 0 || static_cast<std::size_t>(rows.front()) >= page.rowTargets.size()) {
        return false;
    }
    target = page.rowTargets[static_cast<std::size_t>(rows.front())];
    return true;
}

// 选择文件夹的系统对话框。调用：PickFolder(owner, title)；返回所选路径，取消时为空。
std::wstring PickFolder(HWND owner, const wchar_t* title)
{
    const HRESULT init = ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    const bool uninitialize = init == S_OK || init == S_FALSE; // 只配对本次成功的初始化。
    IFileDialog* dialog = nullptr; // 系统文件夹选择器。
    std::wstring selected; // 输出路径。
    if (SUCCEEDED(::CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog))) && dialog) {
        DWORD options = 0; // 原选项上追加“选文件夹”。
        dialog->GetOptions(&options);
        dialog->SetOptions(options | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
        dialog->SetTitle(title);
        if (SUCCEEDED(dialog->Show(owner))) {
            IShellItem* item = nullptr; // 所选文件夹。
            if (SUCCEEDED(dialog->GetResult(&item)) && item) {
                PWSTR path = nullptr; // 文件系统路径。
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                    selected = path;
                    ::CoTaskMemFree(path);
                }
                item->Release();
            }
        }
        dialog->Release();
    }
    if (uninitialize) {
        ::CoUninitialize();
    }
    return selected;
}

} // namespace

void ShowMemberMenu(Page& page, POINT screenPoint)
{
    // 菜单项按“查看 → 定位 → 复制”排列；不可用项写出原因。
    group_native::ProcessGroupTarget target; // 右键所在成员。
    if (!MenuTarget(page, target)) {
        return;
    }
    const auto* label = FindLabel(page, target);
    const bool hasPath = label && !label->path.empty(); // 是否读到映像路径。
    std::uint64_t address = 0; // 读取起点（若已填写且有效）作为内存页预填地址。
    Ui::AddressParseOptions addressOptions;
    const bool hasAddress = Ui::ParseAddressText(Ui::ReadControlText(page.memoryBase), address, nullptr, addressOptions);
    std::vector<Ui::PopupMenuItem> items; // 菜单项。
    items.push_back(Ui::MakeMenuItem(kMenuOpenProcess, L"打开进程详情", true));
    items.push_back(Ui::MakeMenuItem(kMenuNetwork, L"查看网络连接", true));
    items.push_back(Ui::MakeMenuItem(kMenuLocateImage, L"在文件页定位映像", hasPath, L"未读到映像路径"));
    items.push_back(Ui::MakeMenuItem(kMenuOpenMemory, hasAddress ? L"在内存页打开读取起点" : L"在内存页打开进程", true));
    Ui::PopupMenuItem separator; // 分隔线。
    separator.separator = true;
    items.push_back(separator);
    items.push_back(Ui::MakeMenuItem(kMenuCopyPid, L"复制 PID", true));
    items.push_back(Ui::MakeMenuItem(kMenuCopyIdentity, L"复制进程信息", true));

    // 执行所选命令；跳转被拒绝时在状态行说明。
    const UINT command = Ui::ShowPopupMenuForCommand(page.hwnd, screenPoint, items);
    bool navigated = true; // 跳转是否被目标页接受。
    switch (command) {
    case kMenuOpenProcess:
        navigated = Ui::RequestOpenProcessDetails(page.hwnd, target.pid, target.creationFileTime);
        break;
    case kMenuNetwork:
        navigated = Ui::RequestOpenNetworkConnections(page.hwnd, target.pid);
        break;
    case kMenuLocateImage:
        navigated = hasPath && Ui::RequestLocateFile(page.hwnd, label->path);
        break;
    case kMenuOpenMemory:
        navigated = Ui::RequestOpenProcessMemory(page.hwnd, target.pid, hasAddress ? address : 0);
        break;
    case kMenuCopyPid:
        Ui::CopyTextToClipboard(page.hwnd, std::to_wstring(target.pid), L"进程集合 PID");
        break;
    case kMenuCopyIdentity: {
        std::wstring text = MemberIdentityText(page, target); // 进程统一写法 + 路径。
        if (hasPath) text += L"\r\n" + label->path;
        Ui::CopyTextToClipboard(page.hwnd, text, L"进程集合进程信息");
        break;
    }
    default:
        break;
    }
    if (!navigated) {
        page.inputError = L"无法打开：该进程可能已退出（PID " + std::to_wstring(target.pid) + L"）";
        UpdateControls(page);
    }
}

void BrowseProjectFolder(Page& page)
{
    // 选上级文件夹，自动生成新的子文件夹名；新项目必须是尚不存在的文件夹。
    const std::wstring parent = PickFolder(page.hwnd, L"选择保存位置（会在其中新建项目文件夹）");
    if (parent.empty()) {
        return;
    }
    SYSTEMTIME now{}; // 本地时间，用于生成不重复的文件夹名。
    ::GetLocalTime(&now);
    wchar_t name[64]{}; // 子文件夹名。
    swprintf_s(name, L"内存快照-%04u%02u%02u-%02u%02u%02u", now.wYear, now.wMonth, now.wDay,
        now.wHour, now.wMinute, now.wSecond);
    std::wstring path = parent; // 完整路径。
    if (!path.empty() && path.back() != L'\\') path += L'\\';
    path += name;
    ::SetWindowTextW(page.projectDirectory, path.c_str());
}

} // namespace Ksword::Features::BehaviorAnalysis::process_group_page
