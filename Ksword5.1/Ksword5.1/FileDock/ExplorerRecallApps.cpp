#include "ExplorerRecallProbe.h"

#include <QDateTime>
#include <QDir>
#include <QMap>
#include <array>
#include <vector>
#include <Windows.h>
#include <appmodel.h>
#include <dwmapi.h>
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <propkey.h>
#include <wrl/client.h>

#pragma comment(lib, "dwmapi.lib")

namespace ks::recall
{
namespace
{
using Microsoft::WRL::ComPtr;
const QString explorer = QStringLiteral("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\");

QString appProperty(IPropertyStore* store)
{
    PROPVARIANT value{};
    QString result;
    if (store && SUCCEEDED(store->GetValue(PKEY_AppUserModel_ID, &value)) && value.vt == VT_LPWSTR)
        result = QString::fromWCharArray(value.pwszVal);
    PropVariantClear(&value);
    return result;
}

QString resolveKnownFolder(QString value)
{
    if (!value.startsWith('{') || value.size() < 38) return value;
    GUID guid{};
    if (FAILED(CLSIDFromString(value.left(38).toStdWString().c_str(), &guid))) return value;
    PWSTR raw = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(guid, KF_FLAG_DONT_VERIFY, nullptr, &raw)))
        value.replace(0, 38, QString::fromWCharArray(raw));
    CoTaskMemFree(raw);
    return value;
}

QString rot13(QString value)
{
    for (auto& ch : value) {
        const auto n = ch.unicode();
        if (n >= 'A' && n <= 'Z') ch = QChar('A' + (n - 'A' + 13) % 26);
        if (n >= 'a' && n <= 'z') ch = QChar('a' + (n - 'a' + 13) % 26);
    }
    return value;
}

struct Window { QString path, title, id; DWORD pid; };
BOOL CALLBACK visitWindow(HWND hwnd, LPARAM context)
{
    if (!IsWindowVisible(hwnd) || hwnd == GetShellWindow()) return TRUE;
    const auto style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    if ((style & WS_EX_TOOLWINDOW) || (GetWindow(hwnd, GW_OWNER) && !(style & WS_EX_APPWINDOW))) return TRUE;
    DWORD cloaked = 0;
    if (SUCCEEDED(DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, &cloaked, sizeof(cloaked))) && cloaked) return TRUE;
    wchar_t title[1024]{};
    if (!GetWindowTextW(hwnd, title, ARRAYSIZE(title))) return TRUE;
    Window w{};
    w.title = QString::fromWCharArray(title);
    GetWindowThreadProcessId(hwnd, &w.pid);
    if (HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, w.pid)) {
        std::vector<wchar_t> path(32768);
        DWORD n = DWORD(path.size());
        if (QueryFullProcessImageNameW(process, 0, path.data(), &n)) w.path = QString::fromWCharArray(path.data(), n);
        wchar_t app[APPLICATION_USER_MODEL_ID_MAX_LENGTH + 1]{};
        UINT32 len = ARRAYSIZE(app);
        if (GetApplicationUserModelId(process, &len, app) == ERROR_SUCCESS) w.id = QString::fromWCharArray(app);
        CloseHandle(process);
    }
    ComPtr<IPropertyStore> props;
    if (SUCCEEDED(SHGetPropertyStoreForWindow(hwnd, IID_PPV_ARGS(&props)))) {
        const QString id = appProperty(props.Get());
        if (!id.isEmpty()) w.id = id;
    }
    if (w.id.isEmpty() && w.path.endsWith(QStringLiteral("\\explorer.exe"), Qt::CaseInsensitive)) {
        wchar_t cls[64]{};
        GetClassNameW(hwnd, cls, ARRAYSIZE(cls));
        if (!wcscmp(cls, L"CabinetWClass") || !wcscmp(cls, L"ExploreWClass")) w.id = QStringLiteral("Microsoft.Windows.Explorer");
    }
    reinterpret_cast<QList<Window>*>(context)->append(w);
    return TRUE;
}

struct App
{
    QString source, identifier, path, evidence, time, appId;
};

App fromIdentifier(const QString& source, const QString& id)
{
    App app{source, id};
    const QString resolved = resolveKnownFolder(id);
    if (QDir::isAbsolutePath(QDir::fromNativeSeparators(resolved))) app.path = resolved;
    else if (!id.startsWith('{')) app.appId = id;
    return app;
}

template<typename Visitor>
bool registryValues(const QString& relative, Report& report, Visitor visitor)
{
    HKEY raw = nullptr;
    const QString path = explorer + relative;
    auto rc = RegOpenKeyExW(HKEY_CURRENT_USER, reinterpret_cast<LPCWSTR>(path.utf16()), 0, KEY_QUERY_VALUE, &raw);
    if (rc != ERROR_SUCCESS) {
        report.warn(QStringLiteral("%1 (Win32 %2)").arg(relative).arg(rc));
        return false;
    }
    struct Close { HKEY key; ~Close() { RegCloseKey(key); } } close{raw};
    // Only DWORD counters and 72-byte UserAssist records are consumed.
    std::vector<wchar_t> name(16384);
    for (DWORD i = 0; ; ++i) {
        std::array<BYTE, 72> bytes{};
        DWORD length = DWORD(name.size()), size = DWORD(bytes.size()), type = 0;
        rc = RegEnumValueW(raw, i, name.data(), &length, nullptr, &type, bytes.data(), &size);
        if (rc == ERROR_NO_MORE_ITEMS) return true;
        if (rc == ERROR_MORE_DATA) continue;
        if (rc != ERROR_SUCCESS) {
            report.warn(QStringLiteral("%1 (Win32 %2)").arg(relative).arg(rc));
            return false;
        }
        if (length) visitor(QString::fromWCharArray(name.data(), length), type, bytes.data(), size);
    }
}

QList<App> pinnedApps(Report& report)
{
    QList<App> pins;
    PWSTR roaming = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_RoamingAppData, KF_FLAG_DONT_VERIFY, nullptr, &roaming))) {
        report.warn(QStringLiteral("FOLDERID_RoamingAppData")); return pins;
    }
    const QString dir = QString::fromWCharArray(roaming) +
        QStringLiteral("\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned\\TaskBar\\");
    CoTaskMemFree(roaming);
    WIN32_FIND_DATAW data{};
    HANDLE search = FindFirstFileW((dir + "*.lnk").toStdWString().c_str(), &data);
    if (search == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();
        if (err != ERROR_PATH_NOT_FOUND && err != ERROR_FILE_NOT_FOUND)
            report.warn(QStringLiteral("User Pinned\\TaskBar (%1)").arg(err));
        return pins;
    }
    do {
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        const QString file = QString::fromWCharArray(data.cFileName);
        App app{QStringLiteral("TaskBar/*.lnk"), file.chopped(4)};
        app.evidence = dir + file;
        app.time = localFileTime((quint64(data.ftLastWriteTime.dwHighDateTime) << 32) | data.ftLastWriteTime.dwLowDateTime);
        ComPtr<IShellLinkW> link;
        ComPtr<IPersistFile> persist;
        ComPtr<IPropertyStore> props;
        if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link)))
            && SUCCEEDED(link.As(&persist)) && SUCCEEDED(persist->Load(app.evidence.toStdWString().c_str(), STGM_READ))) {
            std::vector<wchar_t> target(32768), expanded(32768);
            if (link->GetPath(target.data(), int(target.size()), nullptr, SLGP_RAWPATH) == S_OK) {
                DWORD n = ExpandEnvironmentStringsW(target.data(), expanded.data(), DWORD(expanded.size()));
                app.path = QString::fromWCharArray(n && n <= expanded.size() ? expanded.data() : target.data());
            }
            if (SUCCEEDED(link.As(&props))) app.appId = appProperty(props.Get());
        } else report.warn(QStringLiteral("IShellLink / IPersistFile"));
        pins.append(app);
    } while (FindNextFileW(search, &data));
    const auto err = GetLastError();
    FindClose(search);
    if (err != ERROR_NO_MORE_FILES) report.warn(QStringLiteral("FindNextFileW (%1)").arg(err));
    return pins;
}
}

void collectApps(Report& report)
{
    report.source = QStringLiteral("HKCU / FeatureUsage / UserAssist / TaskBar / EnumWindows");
    const auto pins = pinnedApps(report);
    QList<Window> windows;
    const bool windowsAvailable = EnumWindows(visitWindow, reinterpret_cast<LPARAM>(&windows)) != FALSE;
    if (!windowsAvailable) report.warn(QStringLiteral("EnumWindows"));
    QMap<QString, QString> pinPaths;
    for (const auto& pin : pins)
        if (!pin.appId.isEmpty() && !pin.path.isEmpty()) pinPaths.insert(pin.appId.toCaseFolded(), pin.path);

    auto append = [&](App app, const QString& observed = {}) {
        if (!app.appId.isEmpty() && app.path.isEmpty()) app.path = pinPaths.value(app.appId.toCaseFolded());
        QStringList matches;
        if (!observed.isEmpty()) matches << observed;
        else for (const Window& w : windows) {
            const bool bothIds = !app.appId.isEmpty() && !w.id.isEmpty();
            bool match = bothIds ? app.appId.compare(w.id, Qt::CaseInsensitive) == 0 :
                app.path.endsWith(QStringLiteral(".exe"), Qt::CaseInsensitive) && app.path.compare(w.path, Qt::CaseInsensitive) == 0;
            if (match) matches << QStringLiteral("%1 · %2").arg(w.pid).arg(w.title);
        }
        QJsonValue windowEvidence;
        if (!matches.isEmpty()) windowEvidence = matches.join(QStringLiteral("\n"));
        else if (windowsAvailable && (!app.appId.isEmpty() || app.path.endsWith(QStringLiteral(".exe"), Qt::CaseInsensitive)))
            windowEvidence = false;
        report.rows.append(QJsonArray{app.source, app.identifier, app.path, app.evidence, app.time, windowEvidence, app.appId});
    };
    QMap<QString, QStringList> counts;
    for (const QString key : {"AppSwitched", "AppLaunch", "ShowJumpView", "AppBadgeUpdated"}) {
        registryValues(QStringLiteral("FeatureUsage\\") + key, report,
            [&](const QString& id, DWORD type, const BYTE* bytes, DWORD size) {
                if (type != REG_DWORD || size != 4) return;
                DWORD value;
                memcpy(&value, bytes, sizeof(value));
                counts[id].append(QStringLiteral("%1=%2").arg(key).arg(value));
            });
    }
    for (auto it = counts.cbegin(); it != counts.cend(); ++it) {
        App app = fromIdentifier(QStringLiteral("FeatureUsage"), it.key());
        app.evidence = it.value().join(QStringLiteral("  /  "));
        append(app);
    }
    for (const auto& pin : pins) append(pin);
    for (const QString guid : {"{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}", "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}"}) {
        registryValues(QStringLiteral("UserAssist\\") + guid + QStringLiteral("\\Count"), report,
            [&](const QString& encoded, DWORD type, const BYTE* data, DWORD size) {
                if (type != REG_BINARY || size != 72) return;
                const QString id = rot13(encoded);
                if (id.startsWith(QStringLiteral("UEME_"))) return;
                DWORD runs, focus;
                quint64 ticks;
                memcpy(&runs, data + 4, 4);
                memcpy(&focus, data + 8, 4);
                memcpy(&ticks, data + 60, 8);
                App app = fromIdentifier(QStringLiteral("UserAssist"), id);
                const quint64 tomorrow = (QDateTime::currentMSecsSinceEpoch() + 11644560000000ULL) * 10000;
                if (ticks <= tomorrow) app.time = localFileTime(ticks);
                app.evidence = QStringLiteral("RunCount=%1 / FocusCount=%2").arg(runs).arg(focus);
                append(app);
            });
    }
    const QString observed = QDateTime::currentDateTime().toString(Qt::ISODate);
    for (const auto& w : windows) {
        App app{QStringLiteral("EnumWindows"), w.title, w.path, QStringLiteral("PID %1").arg(w.pid), observed, w.id};
        append(app, QStringLiteral("%1 · %2").arg(w.pid).arg(w.title));
    }
}

void collectRecent(Report& report, const QString& appId)
{
    report.source = appId;
    ComPtr<IApplicationDocumentLists> lists;
    ComPtr<IObjectArray> items;
    HRESULT hr = CoCreateInstance(CLSID_ApplicationDocumentLists, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&lists));
    if (SUCCEEDED(hr)) hr = lists->SetAppID(appId.toStdWString().c_str());
    if (SUCCEEDED(hr)) hr = lists->GetList(ADLT_RECENT, 20, IID_PPV_ARGS(&items));
    UINT count = 0;
    if (SUCCEEDED(hr) && items) hr = items->GetCount(&count);
    if (FAILED(hr)) { report.error = QStringLiteral("IApplicationDocumentLists (0x%1)").arg(quint32(hr), 8, 16, QChar('0')); return; }
    for (UINT i = 0; i < count; ++i) {
        QString target;
        ComPtr<IShellItem> item;
        ComPtr<IShellLinkW> link;
        if (SUCCEEDED(items->GetAt(i, IID_PPV_ARGS(&item)))) {
            PWSTR raw = nullptr;
            if (FAILED(item->GetDisplayName(SIGDN_DESKTOPABSOLUTEPARSING, &raw)))
                item->GetDisplayName(SIGDN_NORMALDISPLAY, &raw);
            target = QString::fromWCharArray(raw);
            CoTaskMemFree(raw);
        } else if (SUCCEEDED(items->GetAt(i, IID_PPV_ARGS(&link)))) {
            std::vector<wchar_t> buf(32768);
            if (link->GetPath(buf.data(), int(buf.size()), nullptr, SLGP_RAWPATH) == S_OK)
                target = QString::fromWCharArray(buf.data());
        }
        if (target.isEmpty()) report.warn(QStringLiteral("IObjectArray / IShellItem"));
        else report.rows.append(QJsonArray{target});
    }
}
}
