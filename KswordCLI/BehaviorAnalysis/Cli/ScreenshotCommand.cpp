#include "ScreenshotCommand.h"

#include <Windows.h>

#include "../../CommandRegistry.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/string/string.h"
#include "../Project/ProjectStorage.h"
#include "../Project/WindowScreenshots.h"

#include <filesystem>
#include <stdexcept>

namespace ks::cli::behavior_analysis {
namespace {
namespace project = Ksword::BehaviorAnalysis;
namespace storage = project::ProjectStorage;

// Uuid：采样 UUID，只接受 ASCII。
std::string Uuid(const std::wstring& value)
{
    std::string text; // 窄文本。
    for (const auto c : value)
    {
        text.push_back(c < 128 ? static_cast<char>(c) : '?');
    }
    if (!storage::IsUuid(text))
    {
        throw std::invalid_argument("Expected a UUID");
    }
    return text;
}

// Issue：项目错误；成功时为 null。
Json Issue(const project::ProjectResult& status)
{
    return status ? Json{} : Json::object({{L"error", Json::string(storage::WideAscii(project::ProjectErrorName(status.error)))},
        {L"detail", Json::string(storage::WideAscii(status.detail))}, {L"win32Error", Json::number(status.nativeError)}});
}

// Describe：一张截图的说明。
Json Describe(const project::Screenshot& shot)
{
    return Json::object({{L"ordinal", Json::count(shot.ordinal)}, {L"time", Json::count(shot.time)}, {L"pid", Json::number(shot.pid)},
        {L"creationFileTime", Json::count(shot.creation)}, {L"title", Json::string(ks::str::Utf8ToUtf16(shot.title))}, {L"width", Json::number(shot.width)},
        {L"height", Json::number(shot.height)}, {L"bytes", Json::count(shot.bytes)}, {L"sha256", Json::string(storage::WideAscii(shot.sha256))}});
}

// List：analyze screenshot list。
Result List(const Args& args)
{
    const auto sample = Uuid(args.require(L"--sample")); // 采样。
    project::ProjectDocument document; // 只读项目。
    if (const auto opened = document.Open(args.require(L"--project")); !opened)
    {
        return {3, Json::object({{L"error", Issue(opened)}}), {}};
    }
    std::vector<project::Screenshot> shots; // 全部截图。
    const auto status = project::ListScreenshots(document, sample, shots);
    std::vector<Json> rows; // 输出行。
    for (const auto& shot : shots)
    {
        rows.push_back(Describe(shot));
    }
    return {status ? 0 : 6, Json::object({{L"sampleId", Json::string(storage::WideAscii(sample))}, {L"screenshots", Json::array(rows)}, {L"error", Issue(status)}}), {}};
}

// Export：analyze screenshot export。
Result Export(const Args& args)
{
    const auto sample = Uuid(args.require(L"--sample"));  // 采样。
    const auto ordinal = args.integer(L"--ordinal");      // 序号。
    const auto output = std::filesystem::absolute(args.require(L"--output")); // 输出文件。
    project::ProjectDocument document; // 只读项目。
    if (const auto opened = document.Open(args.require(L"--project")); !opened)
    {
        return {3, Json::object({{L"error", Issue(opened)}}), {}};
    }
    project::Screenshot shot; // 说明。
    std::string png;          // 核对过摘要的图像内容。
    if (const auto status = project::ReadScreenshot(document, sample, ordinal, shot, png); !status)
    {
        return {3, Json::object({{L"error", Issue(status)}}), {}};
    }
    // 只新建文件，不覆盖已有文件；写入失败时删除本次创建的文件。
    const HANDLE file = ::CreateFileW(output.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD written = 0; // 实际写入长度。
    const bool saved = file != INVALID_HANDLE_VALUE && ::WriteFile(file, png.data(), static_cast<DWORD>(png.size()), &written, nullptr) && written == png.size();
    const DWORD error = saved ? 0 : ::GetLastError(); // 创建或写入错误。
    if (file != INVALID_HANDLE_VALUE)
    {
        ::CloseHandle(file);
        if (!saved)
        {
            ::DeleteFileW(output.c_str());
        }
    }
    return {saved ? 0 : 3, Json::object({{L"screenshot", Describe(shot)}, {L"output", saved ? Json::string(output.wstring()) : Json{}},
        {L"fileError", saved ? Json{} : Json::number(error)}}), {}};
}
} // namespace

void RegisterScreenshotCommands()
{
    Command list; // 列出截图。
    list.path = L"analyze screenshot list";
    list.syntax = L"KswordCLI.exe analyze screenshot list --project PATH --sample UUID [--json]";
    list.summary = L"List window pictures saved while capturing a sample.";
    list.options = L"Required: --project and --sample.";
    list.notes = L"Pictures exist only when the capture ran with --screenshots 1. Each row gives the time, process, window title, size and SHA-256. Exit 6 means a damaged record stopped the list.";
    list.defaultBackend = L"offline";
    list.supportsR3 = false;
    list.run = List;
    addCommand(std::move(list));
    Command picture; // 导出一张。
    picture.path = L"analyze screenshot export";
    picture.syntax = L"KswordCLI.exe analyze screenshot export --project PATH --sample UUID --ordinal N --output PATH [--json]";
    picture.summary = L"Save one window picture as a PNG file.";
    picture.options = L"--ordinal comes from analyze screenshot list. --output must not exist.";
    picture.notes = L"The content is checked against its recorded SHA-256 before it is written.";
    picture.defaultBackend = L"offline";
    picture.supportsR3 = false;
    picture.run = Export;
    addCommand(std::move(picture));
}

} // namespace ks::cli::behavior_analysis
