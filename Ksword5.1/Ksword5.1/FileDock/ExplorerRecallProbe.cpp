#include "ExplorerRecallProbe.h"

#include <QDateTime>
#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <algorithm>
#include <map>
#include <vector>
#include <Windows.h>
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shldisp.h>
#include <exdisp.h>
#include <UIAutomationClient.h>
#include <wrl/client.h>

namespace ks::recall
{
using Microsoft::WRL::ComPtr;

void Report::warn(const QString& message)
{
    if (!warnings.contains(message)) warnings.append(message);
}

QString localFileTime(quint64 ticks)
{
    if (!ticks || ticks > INT64_MAX) return {};
    return QDateTime::fromMSecsSinceEpoch(qint64(ticks / 10000) - 11644473600000LL)
        .toLocalTime().toString(Qt::ISODate);
}

namespace
{
bool fileSystemPath(const QString& path)
{
    return path.size() >= 3 && ((path[0].isLetter() && path[1] == ':' && path[2] == '\\')
        || path.startsWith(QStringLiteral("\\\\")));
}

struct BString
{
    BSTR value = nullptr;
    ~BString() { SysFreeString(value); }
    QString text() const { return QString::fromWCharArray(value, SysStringLen(value)); }
};

bool hasClass(HWND handle, const wchar_t* name)
{
    wchar_t buffer[80]{};
    return GetClassNameW(handle, buffer, ARRAYSIZE(buffer)) && wcscmp(buffer, name) == 0;
}

struct Frame { unsigned shellViews = 0; unsigned hosts = 0; };
using Frames = std::map<HWND, Frame>;
BOOL CALLBACK findFrame(HWND handle, LPARAM context)
{
    if (hasClass(handle, L"CabinetWClass") || hasClass(handle, L"ExploreWClass"))
        reinterpret_cast<Frames*>(context)->try_emplace(handle);
    return TRUE;
}

BOOL CALLBACK countTabHost(HWND handle, LPARAM context)
{
    if (hasClass(handle, L"ShellTabWindowClass")) ++reinterpret_cast<Frame*>(context)->hosts;
    return TRUE;
}

using Paths = QMap<QString, QString>;
bool addPath(Paths& paths, const QString& path)
{
    if (!fileSystemPath(path)) return false;
    paths.insert(path.toCaseFolded(), path);
    return true;
}

bool readTabPaths(HWND frame, unsigned expected, Paths& paths)
{
    ComPtr<IUIAutomation> automation;
    ComPtr<IUIAutomationElement> root, strip;
    ComPtr<IUIAutomationCondition> byId, byType;
    if (FAILED(CoCreateInstance(CLSID_CUIAutomation, nullptr, CLSCTX_INPROC_SERVER,
            IID_PPV_ARGS(&automation)))) return false;
    BString stripId{SysAllocString(L"TabListView")};
    VARIANT id{};
    id.vt = VT_BSTR;
    id.bstrVal = stripId.value;
    VARIANT type{};
    type.vt = VT_I4;
    type.lVal = UIA_TabItemControlTypeId;
    ComPtr<IUIAutomationElementArray> tabs;
    if (FAILED(automation->ElementFromHandle(frame, &root)) || !root
        || FAILED(automation->CreatePropertyCondition(UIA_AutomationIdPropertyId, id, &byId))
        || FAILED(root->FindFirst(TreeScope_Descendants, byId.Get(), &strip)) || !strip
        || FAILED(automation->CreatePropertyCondition(UIA_ControlTypePropertyId, type, &byType))
        || FAILED(strip->FindAll(TreeScope_Children, byType.Get(), &tabs)) || !tabs) return false;
    int count = 0;
    if (FAILED(tabs->get_Length(&count))) return false;
    unsigned resolved = 0;
    for (int index = 0; index < count; ++index) {
        ComPtr<IUIAutomationElement> tab;
        BString name, help;
        if (FAILED(tabs->GetElement(index, &tab)) || !tab) continue;
        if ((SUCCEEDED(tab->get_CurrentName(&name.value)) && addPath(paths, name.text())) ||
            (SUCCEEDED(tab->get_CurrentHelpText(&help.value)) && addPath(paths, help.text()))) ++resolved;
    }
    return count > 0 && resolved == unsigned(count) && resolved >= expected;
}

void collectOpen(Report& report)
{
    report.source = QStringLiteral("IShellWindows / UI Automation");
    Frames frames;
    if (!EnumWindows(findFrame, reinterpret_cast<LPARAM>(&frames))) {
        report.error = QStringLiteral("EnumWindows (%1)").arg(GetLastError());
        return;
    }
    ComPtr<IShellWindows> windows;
    long count = 0;
    HRESULT hr = CoCreateInstance(CLSID_ShellWindows, nullptr, CLSCTX_ALL, IID_PPV_ARGS(&windows));
    if (SUCCEEDED(hr)) hr = windows->get_Count(&count);
    if (FAILED(hr)) {
        report.error = QStringLiteral("IShellWindows (0x%1)").arg(quint32(hr), 8, 16, QChar('0'));
        return;
    }
    Paths paths;
    for (long index = 0; index < count; ++index) {
        VARIANT key{};
        key.vt = VT_I4;
        key.lVal = index;
        ComPtr<IDispatch> dispatch, document;
        ComPtr<IWebBrowser2> browser;
        SHANDLE_PTR handle = 0;
        if (FAILED(windows->Item(key, &dispatch)) || !dispatch || FAILED(dispatch.As(&browser))
            || FAILED(browser->get_HWND(&handle))) continue;
        auto it = frames.find(reinterpret_cast<HWND>(handle));
        if (it == frames.end()) continue;
        ComPtr<IShellFolderViewDual> view;
        ComPtr<Folder> folder;
        ComPtr<Folder2> folder2;
        ComPtr<FolderItem> item;
        BString path;
        if (FAILED(browser->get_Document(&document)) || !document || FAILED(document.As(&view))
            || FAILED(view->get_Folder(&folder)) || !folder || FAILED(folder.As(&folder2))
            || FAILED(folder2->get_Self(&item)) || !item || FAILED(item->get_Path(&path.value))) continue;
        ++it->second.shellViews; // A virtual folder is a resolved view with no filesystem path.
        addPath(paths, path.text());
    }
    for (auto& [handle, frame] : frames) {
        EnumChildWindows(handle, countTabHost, reinterpret_cast<LPARAM>(&frame));
        if ((!frame.shellViews || frame.shellViews < frame.hosts) && !readTabPaths(handle, frame.hosts, paths))
            report.warn(QStringLiteral("IShellWindows / TabListView"));
    }
    for (const auto& path : paths) report.rows.append(QJsonArray{path});
}

struct RegKey { HKEY handle = nullptr; ~RegKey() { if (handle) RegCloseKey(handle); } };
struct Bag { QString path; quint64 ticks; };

void readBag(HKEY parent, const QByteArray& prefix, QMap<QString, Bag>& found, Report& report, int depth)
{
    if (depth > 100) { report.warn(QStringLiteral("BagMRU (depth > 100)")); return; }
    for (DWORD index = 0; ; ++index) {
        wchar_t name[256];
        DWORD chars = ARRAYSIZE(name);
        FILETIME time{};
        LSTATUS rc = RegEnumKeyExW(parent, index, name, &chars, nullptr, nullptr, nullptr, &time);
        if (rc == ERROR_NO_MORE_ITEMS) return;
        if (rc != ERROR_SUCCESS) { report.warn(QStringLiteral("RegEnumKeyExW (%1)").arg(rc)); return; }
        DWORD size = 0;
        rc = RegGetValueW(parent, nullptr, name, RRF_RT_REG_BINARY, nullptr, nullptr, &size);
        if (rc != ERROR_SUCCESS || size < 2 || size > 65536) {
            report.warn(QStringLiteral("BagMRU / ITEMIDLIST (%1)").arg(rc)); continue;
        }
        QByteArray item(size, Qt::Uninitialized);
        rc = RegGetValueW(parent, nullptr, name, RRF_RT_REG_BINARY, nullptr, item.data(), &size);
        USHORT length = 0;
        if (rc == ERROR_SUCCESS && size >= sizeof(length)) memcpy(&length, item.constData(), sizeof(length));
        if (length < sizeof(length) || length > size) { report.warn(QStringLiteral("BagMRU / SHITEMID")); continue; }
        QByteArray pidl = prefix + item.left(length);
        const QByteArray terminated = pidl + QByteArray(2, '\0');
        std::vector<wchar_t> path(32768);
        if (SHGetPathFromIDListEx(reinterpret_cast<PCIDLIST_ABSOLUTE>(terminated.constData()),
                path.data(), DWORD(path.size()), GPFIDL_DEFAULT)) {
            const QString text = QString::fromWCharArray(path.data());
            const quint64 ticks = (quint64(time.dwHighDateTime) << 32) | time.dwLowDateTime;
            auto& bag = found[text.toCaseFolded()];
            if (bag.path.isEmpty() || ticks > bag.ticks) bag = {text, ticks};
        }
        RegKey child;
        rc = RegOpenKeyExW(parent, name, 0, KEY_READ, &child.handle);
        if (rc == ERROR_SUCCESS) readBag(child.handle, pidl, found, report, depth + 1);
        else report.warn(QStringLiteral("RegOpenKeyExW (%1)").arg(rc));
    }
}

void collectHistory(Report& report)
{
    report.source = QStringLiteral("HKCU / ShellBags / BagMRU");
    QMap<QString, Bag> found;
    bool opened = false;
    for (auto path : {LR"(Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU)",
                      LR"(Software\Microsoft\Windows\Shell\BagMRU)"}) {
        RegKey root;
        const auto rc = RegOpenKeyExW(HKEY_CURRENT_USER, path, 0, KEY_READ, &root.handle);
        if (rc == ERROR_SUCCESS) { opened = true; readBag(root.handle, {}, found, report, 0); }
        else if (rc != ERROR_FILE_NOT_FOUND && rc != ERROR_PATH_NOT_FOUND)
            report.warn(QStringLiteral("RegOpenKeyExW (%1)").arg(rc));
    }
    if (!opened) report.error = report.warnings.isEmpty() ? QStringLiteral("BagMRU (Win32 2)") : report.warnings.first();
    auto bags = found.values();
    std::stable_sort(bags.begin(), bags.end(), [](const Bag& a, const Bag& b) { return a.ticks > b.ticks; });
    for (const auto& bag : bags) report.rows.append(QJsonArray{bag.path, localFileTime(bag.ticks)});
}
}

std::optional<int> runProbeIfRequested(int argc, char** argv)
{
    if (argc < 2 || strcmp(argv[1], "--explorer-recall-query") != 0) return std::nullopt;
    const HANDLE sink = GetStdHandle(STD_OUTPUT_HANDLE);
    if (GetFileType(sink) != FILE_TYPE_PIPE || argc < 3) return 2;
    int count = 0;
    auto args = CommandLineToArgvW(GetCommandLineW(), &count);
    if (!args) return 2;
    const QString mode = count >= 3 ? QString::fromWCharArray(args[2]) : QString();
    const QString app = count == 4 ? QString::fromWCharArray(args[3]) : QString();
    LocalFree(args);
    Report report;
    const HRESULT init = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (FAILED(init)) report.error = QStringLiteral("CoInitializeEx (0x%1)").arg(quint32(init), 0, 16);
    else {
        if (mode == "open") collectOpen(report);
        else if (mode == "history") collectHistory(report);
        else if (mode == "sessions") collectSessions(report);
        else if (mode == "apps") collectApps(report);
        else if (mode == "recent" && !app.isEmpty()) collectRecent(report, app);
        else report.error = QStringLiteral("ERROR_INVALID_PARAMETER");
        CoUninitialize();
    }
    const QByteArray output = QJsonDocument(QJsonObject{
        {"rows", report.rows}, {"source", report.source}, {"error", report.error},
        {"warnings", QJsonArray::fromStringList(report.warnings)}
    }).toJson(QJsonDocument::Compact);
    DWORD written = 0;
    if (output.size() > 64 * 1024 * 1024 || !WriteFile(sink, output.constData(), DWORD(output.size()), &written, nullptr)
        || written != output.size()) return 3;
    return 0;
}
}
