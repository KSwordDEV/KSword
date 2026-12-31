#include "TrafficFilterPageState.h"
#include <commdlg.h>
#include <filesystem>
#include <fstream>

namespace Ksword::Features::Network::traffic_filter_page {
using namespace traffic_ui;
namespace {

// 与 Qt monitorFilterConfigPath 一致，以实际 EXE 目录定位原配置。
std::wstring DefaultPath()
{
    std::wstring module(32768, L'\0'); // 系统模块绝对路径缓冲。
    const auto length = GetModuleFileNameW(nullptr, module.data(), static_cast<DWORD>(module.size()));
    if (!length || length >= module.size()) return {};
    module.resize(length);
    return (std::filesystem::path(module).parent_path() / L"config" / L"wireshark.cfg").wstring();
}

// 文件操作只在后台调用；导入全量验证，导出使用同目录临时文件原子替换。
IoResult RunFile(const std::wstring& path, bool importing,
    std::vector<ks::r3::monitor::TrafficFilterDraft> drafts)
{
    IoResult result; // 独立事务回执，不借用 HWND 或设置对象。
    result.importing = importing;
    try {
        if (importing) {
            std::ifstream file(std::filesystem::path(path), std::ios::binary); // 原 cfg UTF-8 文件。
            if (!file) {
                result.error = L"读取配置失败：" + path;
                return result;
            }
            std::string text((std::istreambuf_iterator<char>(file)), {}); // JSON 原文。
            const auto parsed = Evidence::ParseJson(text); // 既有无损 JSON 解析器。
            std::string error; // 原规则字段诊断。
            result.success = parsed.ok() && ks::r3::monitor::ReadTrafficFilterJson(parsed.value, result.drafts, error);
            if (!result.success) result.error = L"配置格式或规则无效：" + Wide(error);
        } else {
            const auto target = std::filesystem::path(path); // 用户选择的精确文件。
            std::filesystem::create_directories(target.parent_path());
            const auto temporary = path + L".light-" + std::to_wstring(GetCurrentProcessId()) + L".tmp"; // 同目录唯一写入文件。
            const auto text = Evidence::WriteJson(ks::r3::monitor::TrafficFilterJson(drafts), 2); // Qt 原配置格式。
            std::ofstream file(std::filesystem::path(temporary), std::ios::binary | std::ios::trunc);
            file.write(text.data(), static_cast<std::streamsize>(text.size()));
            file.close();
            result.success = bool(file) && MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
            if (!result.success) {
                DeleteFileW(temporary.c_str()); // 仅清理本次明确创建的文件。
                result.error = L"保存配置失败：" + path;
            }
        }
    } catch (...) {
        result.error = L"配置读写失败，请核对文件路径和访问权限。";
    }
    return result;
}

// 发布单个后台事务；导入期间冻结编辑控件以免回投覆盖用户新草稿。
void Dispatch(Page& page, const std::wstring& path, bool importing)
{
    if (page.retiring || page.io->running() || path.empty()) return;
    const auto drafts = page.settings->drafts; // 导出冻结全部组，随后编辑不影响写入内容。
    if (importing) EnableWindow(page.workspace.Body(), FALSE);
    for (const auto button : {page.importFile, page.exportFile, page.save, page.apply}) EnableWindow(button, FALSE);
    page.io->request([path, importing, drafts]() { return RunFile(path, importing, drafts); },
        [&page](std::uint64_t, std::optional<IoResult>&& result, std::exception_ptr failure) {
            EnableWindow(page.workspace.Body(), TRUE);
            for (const auto button : {page.importFile, page.exportFile, page.save, page.apply}) EnableWindow(button, !page.retiring);
            if (failure || !result || !result->success) {
                SetWindowTextW(page.status, result ? result->error.c_str() : L"配置事务失败，原草稿与活动规则已保留。");
                return;
            }
            if (result->importing) {
                page.settings->drafts = std::move(result->drafts);
                if (page.settings->drafts.empty()) page.settings->drafts.emplace_back();
                page.selected = 0;
                Load(page);
            }
            SetWindowTextW(page.status, result->importing ? L"配置已导入为草稿；点击应用规则后生效。" : L"配置已保存；活动规则未改变。");
        });
    if (!page.io->running()) {
        EnableWindow(page.workspace.Body(), TRUE);
        for (const auto button : {page.importFile, page.exportFile, page.save, page.apply}) EnableWindow(button, !page.retiring);
        SetWindowTextW(page.status, L"后台暂不接受配置事务；草稿与活动规则已保留，可稍后重试。");
    }
}
} // namespace

// 系统文件选择器只收集路径，不接管原生结构；磁盘读写交给单个后台任务。
void FileOperation(Page& page, bool importing, bool defaultPath)
{
    if (page.retiring || page.io->running() || !Store(page)) return;
    if (defaultPath) {
        Dispatch(page, DefaultPath(), importing);
        return;
    }
    wchar_t path[32768]{}; // 文件选择器保留完整路径。
    OPENFILENAMEW dialog{sizeof(dialog)}; // 复用系统文件对话框。
    dialog.hwndOwner = page.hwnd;
    dialog.lpstrFilter = L"Wireshark Config (*.cfg;*.json)\0*.cfg;*.json\0All Files\0*.*\0\0";
    dialog.lpstrFile = path;
    dialog.nMaxFile = static_cast<DWORD>(std::size(path));
    dialog.lpstrDefExt = L"cfg";
    dialog.Flags = OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | (importing ? OFN_FILEMUSTEXIST : OFN_OVERWRITEPROMPT);
    if (importing ? GetOpenFileNameW(&dialog) : GetSaveFileNameW(&dialog)) Dispatch(page, path, importing);
}

// 默认配置不存在是首次使用；其它读取错误由原位状态说明。
void LoadDefault(Page& page)
{
    const auto path = DefaultPath(); // 正式程序旁原路径。
    if (!path.empty() && GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) Dispatch(page, path, true);
}
} // namespace Ksword::Features::Network::traffic_filter_page
