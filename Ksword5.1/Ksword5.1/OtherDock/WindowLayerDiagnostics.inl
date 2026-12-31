#pragma once

// This module is compiled once through OtherDock.WindowProtection.cpp and injects
// a diagnostics tab with guarded, reversible layer operations. WindowDetailDialog
// publishes its target HWND as metadata so this companion never has to infer it
// from user-visible text.

#include <QApplication>
#include <QByteArray>
#include <QClipboard>
#include <QCoreApplication>
#include <QCursor>
#include <QDateTime>
#include <QDialog>
#include <QEvent>
#include <QFile>
#include "../UI/CompleteExport.h"
#include <QFileDialog>
#include <QFontDatabase>
#include <QGridLayout>
#include <QGroupBox>
#include <QHash>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QMetaObject>
#include <QMutex>
#include <QMutexLocker>
#include <QObject>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSet>
#include <QStringList>
#include <QTabWidget>
#include <QTextCursor>
#include <QTextDocument>
#include <QTimer>
#include <QVariant>
#include <QVBoxLayout>

#include "../Internationalization/LanguageManager.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/NumericValueEdit.h"
#include "../UI/AsyncOperation.h"
#include "../UI/ThemeBinding.h"

#include <algorithm>
#include <array>
#include <optional>
#include <memory>
#include <thread>
#include <exception>
#include <atomic>
#include <deque>
#include <chrono>
#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#ifndef SECURITY_MANDATORY_PROTECTED_PROCESS_RID
#define SECURITY_MANDATORY_PROTECTED_PROCESS_RID 0x00005000L
#endif

namespace ks::window::layerdiag
{
    constexpr char kAttachedProperty[] = "ksword.windowLayerDiagnostics.attached";
    constexpr char kTargetHwndProperty[] = "ksword.windowDetail.targetHwnd";
    constexpr DWORD kDwmwaExtendedFrameBounds = 9;
    constexpr DWORD kDwmwaCloaked = 14;
    constexpr int kWalkLimit = 100000;
    constexpr int kEventBlockLimit = 1000;
    constexpr int kRollbackSeconds = 10;
    constexpr DWORD kWindowBandDefault = 0;
    constexpr DWORD kWindowBandUiAccess = 2;

    using FrozenUiTexts = QHash<QString, QString>;
    thread_local const FrozenUiTexts* workerTexts = nullptr;
    thread_local const ks::ui::AsyncOperationToken* workerToken = nullptr;
    bool readCanceled() { return workerToken != nullptr && workerToken->isCanceled(); }

    QString uiText(const char* key, const char* fallback)
    {
        if (workerTexts != nullptr)
            return workerTexts->value(QString::fromLatin1(key), QString::fromUtf8(fallback));
        return ks::i18n::text(QString::fromLatin1(key), QString::fromUtf8(fallback));
    }

    void bindUiText(QObject* object, const char* key, const char* fallback)
    {
        ks::i18n::LanguageManager::instance().bindText(
            object, QString::fromLatin1(key), QString::fromUtf8(fallback));
    }

    QString hwndText(HWND hwnd)
    {
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(reinterpret_cast<quintptr>(hwnd)), 0, 16)
            .toUpper();
    }

    QString hexText(quint64 value)
    {
        return QStringLiteral("0x%1").arg(value, 0, 16).toUpper();
    }

    QString yesNo(bool value)
    {
        return value ? QStringLiteral("是") : QStringLiteral("否");
    }

    QString errorText(DWORD error)
    {
        return QStringLiteral("%1 (%2)").arg(error).arg(hexText(error));
    }

    QString className(HWND hwnd)
    {
        std::array<wchar_t, 512> buffer{};
        const int length = ::GetClassNameW(hwnd, buffer.data(), static_cast<int>(buffer.size()));
        return length > 0 ? QString::fromWCharArray(buffer.data(), length) : QString();
    }

    QString windowTitle(HWND hwnd)
    {
        const int length = ::GetWindowTextLengthW(hwnd);
        if (length <= 0)
        {
            return QString();
        }
        std::vector<wchar_t> buffer(static_cast<std::size_t>(length) + 1U, L'\0');
        const int copied = ::GetWindowTextW(hwnd, buffer.data(), static_cast<int>(buffer.size()));
        return copied > 0 ? QString::fromWCharArray(buffer.data(), copied) : QString();
    }

    QString objectName(HANDLE handle)
    {
        if (handle == nullptr)
        {
            return QString();
        }
        DWORD bytes = 0;
        ::GetUserObjectInformationW(handle, UOI_NAME, nullptr, 0, &bytes);
        if (bytes == 0)
        {
            return QString();
        }
        std::vector<wchar_t> buffer(bytes / sizeof(wchar_t) + 1U, L'\0');
        if (::GetUserObjectInformationW(handle, UOI_NAME, buffer.data(), bytes, &bytes) == FALSE)
        {
            return QString();
        }
        return QString::fromWCharArray(buffer.data());
    }

    struct LongPtrResult
    {
        bool ok = false;
        LONG_PTR value = 0;
        DWORD error = ERROR_SUCCESS;
    };

    LongPtrResult readLongPtr(HWND hwnd, int index)
    {
        LongPtrResult result;
        ::SetLastError(ERROR_SUCCESS);
        result.value = ::GetWindowLongPtrW(hwnd, index);
        result.error = ::GetLastError();
        result.ok = result.value != 0 || result.error == ERROR_SUCCESS;
        return result;
    }

    QString longPtrText(const LongPtrResult& result)
    {
        return result.ok
            ? hexText(static_cast<quint64>(result.value))
            : QStringLiteral("<失败: %1>").arg(errorText(result.error));
    }

    struct BandResult
    {
        bool available = false;
        bool ok = false;
        DWORD value = 0;
        DWORD error = ERROR_SUCCESS;
    };

    using SetWindowBandFunction = BOOL(WINAPI*)(HWND, HWND, DWORD);

    SetWindowBandFunction resolveSetWindowBandFunction()
    {
        static const SetWindowBandFunction function = []() -> SetWindowBandFunction {
            const HMODULE user32 = ::GetModuleHandleW(L"user32.dll");
            return user32 != nullptr
                ? reinterpret_cast<SetWindowBandFunction>(::GetProcAddress(user32, "SetWindowBand"))
                : nullptr;
        }();
        return function;
    }

    struct BandWriteResult
    {
        bool available = false;
        bool ok = false;
        DWORD error = ERROR_SUCCESS;
    };

    BandWriteResult writeBand(HWND hwnd, HWND insertAfter, DWORD band)
    {
        BandWriteResult result;
        const SetWindowBandFunction function = resolveSetWindowBandFunction();
        result.available = function != nullptr;
        if (function == nullptr)
        {
            result.error = ERROR_PROC_NOT_FOUND;
            return result;
        }

        ::SetLastError(ERROR_SUCCESS);
        result.ok = function(hwnd, insertAfter, band) != FALSE;
        result.error = result.ok ? ERROR_SUCCESS : ::GetLastError();
        return result;
    }

    BandResult readBand(HWND hwnd)
    {
        using Fn = BOOL(WINAPI*)(HWND, PDWORD);
        static const Fn fn = []() -> Fn {
            const HMODULE user32 = ::GetModuleHandleW(L"user32.dll");
            return user32 != nullptr
                ? reinterpret_cast<Fn>(::GetProcAddress(user32, "GetWindowBand"))
                : nullptr;
        }();

        BandResult result;
        result.available = fn != nullptr;
        if (fn == nullptr)
        {
            result.error = ERROR_PROC_NOT_FOUND;
            return result;
        }

        DWORD value = 0xFFFFFFFFUL;
        ::SetLastError(ERROR_SUCCESS);
        result.ok = fn(hwnd, &value) != FALSE;
        result.error = result.ok ? ERROR_SUCCESS : ::GetLastError();
        if (result.ok)
        {
            result.value = value;
        }
        return result;
    }

    QString bandName(DWORD value)
    {
        switch (value)
        {
        case 0: return QStringLiteral("ZBID_DEFAULT");
        case 1: return QStringLiteral("ZBID_DESKTOP");
        case 2: return QStringLiteral("ZBID_UIACCESS");
        case 3: return QStringLiteral("ZBID_IMMERSIVE_IHM");
        case 4: return QStringLiteral("ZBID_IMMERSIVE_NOTIFICATION");
        case 5: return QStringLiteral("ZBID_IMMERSIVE_APPCHROME");
        case 6: return QStringLiteral("ZBID_IMMERSIVE_MOGO");
        case 7: return QStringLiteral("ZBID_IMMERSIVE_EDGY");
        case 8: return QStringLiteral("ZBID_IMMERSIVE_INACTIVEMOBODY");
        case 9: return QStringLiteral("ZBID_IMMERSIVE_INACTIVEDOCK");
        case 10: return QStringLiteral("ZBID_IMMERSIVE_ACTIVEMOBODY");
        case 11: return QStringLiteral("ZBID_IMMERSIVE_ACTIVEDOCK");
        case 12: return QStringLiteral("ZBID_IMMERSIVE_BACKGROUND");
        case 13: return QStringLiteral("ZBID_IMMERSIVE_SEARCH");
        case 14: return QStringLiteral("ZBID_GENUINE_WINDOWS");
        case 15: return QStringLiteral("ZBID_IMMERSIVE_RESTRICTED");
        case 16: return QStringLiteral("ZBID_SYSTEM_TOOLS");
        case 17: return QStringLiteral("ZBID_LOCK");
        case 18: return QStringLiteral("ZBID_ABOVELOCK_UX");
        default: return QStringLiteral("ZBID_UNKNOWN");
        }
    }

    struct ZOrderResult
    {
        int globalIndex = -1;
        int bandIndex = -1;
        int bandWindowCount = 0;
        int topMostGroupIndex = -1;
        int topMostGroupWindowCount = 0;
    };

    ZOrderResult zOrder(HWND target, const BandResult& targetBand, bool targetTopMost)
    {
        ZOrderResult result;
        QSet<quintptr> visited;
        HWND current = ::GetTopWindow(nullptr);
        for (int index = 0; current != nullptr && index < kWalkLimit; ++index)
        {
            if (readCanceled()) break;
            const quintptr raw = reinterpret_cast<quintptr>(current);
            if (visited.contains(raw))
            {
                break;
            }
            visited.insert(raw);
            if (current == target)
            {
                result.globalIndex = index;
            }

            // Global Z order crosses bands.  Counting only peers with the
            // same observed band makes the diagnostic answer the question
            // users actually have: where is this window among its own layer?
            if (targetBand.ok)
            {
                const BandResult currentBand = readBand(current);
                if (currentBand.ok && currentBand.value == targetBand.value)
                {
                    if (current == target)
                    {
                        result.bandIndex = result.bandWindowCount;
                    }
                    ++result.bandWindowCount;

                    const LongPtrResult currentExStyle = readLongPtr(current, GWL_EXSTYLE);
                    const bool currentTopMost = currentExStyle.ok && (currentExStyle.value & WS_EX_TOPMOST) != 0;
                    if (currentTopMost == targetTopMost)
                    {
                        if (current == target)
                        {
                            result.topMostGroupIndex = result.topMostGroupWindowCount;
                        }
                        ++result.topMostGroupWindowCount;
                    }
                }
            }
            current = ::GetWindow(current, GW_HWNDNEXT);
        }
        return result;
    }

    struct TokenInfo
    {
        bool opened = false;
        DWORD error = ERROR_SUCCESS;
        QString integrity;
        bool integrityKnown = false;
        DWORD integrityRid = 0;
        bool uiAccessKnown = false;
        bool uiAccess = false;
        bool appContainerKnown = false;
        bool appContainer = false;
        bool sessionKnown = false;
        DWORD sessionId = 0;
    };

    QString integrityName(DWORD rid)
    {
        if (rid < SECURITY_MANDATORY_LOW_RID) return QStringLiteral("Untrusted");
        if (rid < SECURITY_MANDATORY_MEDIUM_RID) return QStringLiteral("Low");
        if (rid < SECURITY_MANDATORY_HIGH_RID) return QStringLiteral("Medium");
        if (rid < SECURITY_MANDATORY_SYSTEM_RID) return QStringLiteral("High");
        if (rid < SECURITY_MANDATORY_PROTECTED_PROCESS_RID) return QStringLiteral("System");
        return QStringLiteral("Protected");
    }

    TokenInfo tokenInfo(DWORD pid)
    {
        TokenInfo result;
        HANDLE process = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (process == nullptr)
        {
            result.error = ::GetLastError();
            return result;
        }

        HANDLE token = nullptr;
        if (::OpenProcessToken(process, TOKEN_QUERY, &token) == FALSE)
        {
            result.error = ::GetLastError();
            ::CloseHandle(process);
            return result;
        }
        result.opened = true;

        DWORD bytes = 0;
        ::GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &bytes);
        if (bytes > 0)
        {
            QByteArray buffer(static_cast<int>(bytes), '\0');
            if (::GetTokenInformation(token, TokenIntegrityLevel, buffer.data(), bytes, &bytes) != FALSE)
            {
                const auto* label = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(buffer.constData());
                if (label->Label.Sid != nullptr && ::IsValidSid(label->Label.Sid) != FALSE)
                {
                    const UCHAR count = *::GetSidSubAuthorityCount(label->Label.Sid);
                    if (count > 0)
                    {
                        const DWORD rid = *::GetSidSubAuthority(label->Label.Sid, count - 1U);
                        result.integrityKnown = true;
                        result.integrityRid = rid;
                        result.integrity = QStringLiteral("%1 RID=%2")
                            .arg(integrityName(rid))
                            .arg(hexText(rid));
                    }
                }
            }
        }

        DWORD value = 0;
        DWORD returned = 0;
        if (::GetTokenInformation(token, TokenUIAccess, &value, sizeof(value), &returned) != FALSE)
        {
            result.uiAccessKnown = true;
            result.uiAccess = value != 0;
        }
        value = 0;
        if (::GetTokenInformation(token, TokenIsAppContainer, &value, sizeof(value), &returned) != FALSE)
        {
            result.appContainerKnown = true;
            result.appContainer = value != 0;
        }
        value = 0;
        if (::GetTokenInformation(token, TokenSessionId, &value, sizeof(value), &returned) != FALSE)
        {
            result.sessionKnown = true;
            result.sessionId = value;
        }

        ::CloseHandle(token);
        ::CloseHandle(process);
        return result;
    }

    struct Snapshot
    {
        QDateTime time;
        HWND hwnd = nullptr;
        bool valid = false;
        bool visible = false;
        bool enabled = false;
        DWORD pid = 0;
        DWORD tid = 0;
        QString title;
        QString cls;
        RECT rect{};
        bool rectKnown = false;
        LongPtrResult style;
        LongPtrResult exStyle;
        LongPtrResult wndProc;
        LongPtrResult userData;
        LongPtrResult hInstance;
        BandResult band;
        HWND parent = nullptr;
        HWND owner = nullptr;
        HWND root = nullptr;
        HWND rootOwner = nullptr;
        HWND previous = nullptr;
        HWND next = nullptr;
        HWND top = nullptr;
        int z = -1;
        int bandZ = -1;
        int bandWindowCount = 0;
        int topMostGroupZ = -1;
        int topMostGroupWindowCount = 0;
        bool dwmAvailable = false;
        bool cloakedKnown = false;
        DWORD cloaked = 0;
        HRESULT cloakedHr = E_NOTIMPL;
        bool frameKnown = false;
        RECT frame{};
        HRESULT frameHr = E_NOTIMPL;
        bool guiKnown = false;
        DWORD guiError = ERROR_SUCCESS;
        GUITHREADINFO gui{};
        HWND foreground = nullptr;
        bool affinityKnown = false;
        DWORD affinity = 0;
        DWORD affinityError = ERROR_SUCCESS;
        bool layeredKnown = false;
        COLORREF colorKey = 0;
        BYTE alpha = 255;
        DWORD layeredFlags = 0;
        DWORD layeredError = ERROR_SUCCESS;
        POINT probe{};
        HWND hit = nullptr;
        HWND hitRoot = nullptr;
        HWND childHit = nullptr;
        HWND realChildHit = nullptr;
        TokenInfo token;
        QString desktop;
        QString inspectorWindowStation;
    };

    Snapshot capture(HWND hwnd)
    {
        Snapshot s;
        s.time = QDateTime::currentDateTime();
        s.hwnd = hwnd;
        s.valid = ::IsWindow(hwnd) != FALSE;
        if (!s.valid)
        {
            return s;
        }

        s.visible = ::IsWindowVisible(hwnd) != FALSE;
        s.enabled = ::IsWindowEnabled(hwnd) != FALSE;
        s.tid = ::GetWindowThreadProcessId(hwnd, &s.pid);
        s.title = windowTitle(hwnd);
        s.cls = className(hwnd);
        s.rectKnown = ::GetWindowRect(hwnd, &s.rect) != FALSE;
        s.style = readLongPtr(hwnd, GWL_STYLE);
        s.exStyle = readLongPtr(hwnd, GWL_EXSTYLE);
        s.wndProc = readLongPtr(hwnd, GWLP_WNDPROC);
        s.userData = readLongPtr(hwnd, GWLP_USERDATA);
        s.hInstance = readLongPtr(hwnd, GWLP_HINSTANCE);
        s.band = readBand(hwnd);
        s.parent = ::GetParent(hwnd);
        s.owner = ::GetWindow(hwnd, GW_OWNER);
        s.root = ::GetAncestor(hwnd, GA_ROOT);
        s.rootOwner = ::GetAncestor(hwnd, GA_ROOTOWNER);
        s.previous = ::GetWindow(hwnd, GW_HWNDPREV);
        s.next = ::GetWindow(hwnd, GW_HWNDNEXT);
        s.top = ::GetTopWindow(nullptr);
        const bool targetTopMost = s.exStyle.ok && (s.exStyle.value & WS_EX_TOPMOST) != 0;
        const ZOrderResult order = zOrder(hwnd, s.band, targetTopMost);
        s.z = order.globalIndex;
        s.bandZ = order.bandIndex;
        s.bandWindowCount = order.bandWindowCount;
        s.topMostGroupZ = order.topMostGroupIndex;
        s.topMostGroupWindowCount = order.topMostGroupWindowCount;

        using DwmFn = HRESULT(WINAPI*)(HWND, DWORD, PVOID, DWORD);
        static const DwmFn dwm = []() -> DwmFn {
            const HMODULE module = ::LoadLibraryW(L"dwmapi.dll");
            return module != nullptr
                ? reinterpret_cast<DwmFn>(::GetProcAddress(module, "DwmGetWindowAttribute"))
                : nullptr;
        }();
        s.dwmAvailable = dwm != nullptr;
        if (dwm != nullptr)
        {
            s.cloakedHr = dwm(hwnd, kDwmwaCloaked, &s.cloaked, sizeof(s.cloaked));
            s.cloakedKnown = SUCCEEDED(s.cloakedHr);
            s.frameHr = dwm(hwnd, kDwmwaExtendedFrameBounds, &s.frame, sizeof(s.frame));
            s.frameKnown = SUCCEEDED(s.frameHr);
        }

        s.gui.cbSize = sizeof(s.gui);
        ::SetLastError(ERROR_SUCCESS);
        s.guiKnown = ::GetGUIThreadInfo(s.tid, &s.gui) != FALSE;
        s.guiError = s.guiKnown ? ERROR_SUCCESS : ::GetLastError();
        s.foreground = ::GetForegroundWindow();

        ::SetLastError(ERROR_SUCCESS);
        s.affinityKnown = ::GetWindowDisplayAffinity(hwnd, &s.affinity) != FALSE;
        s.affinityError = s.affinityKnown ? ERROR_SUCCESS : ::GetLastError();

        ::SetLastError(ERROR_SUCCESS);
        s.layeredKnown = ::GetLayeredWindowAttributes(
            hwnd, &s.colorKey, &s.alpha, &s.layeredFlags) != FALSE;
        s.layeredError = s.layeredKnown ? ERROR_SUCCESS : ::GetLastError();

        if (s.rectKnown)
        {
            s.probe.x = s.rect.left + (s.rect.right - s.rect.left) / 2;
            s.probe.y = s.rect.top + (s.rect.bottom - s.rect.top) / 2;
            s.hit = ::WindowFromPoint(s.probe);
            s.hitRoot = s.hit != nullptr ? ::GetAncestor(s.hit, GA_ROOT) : nullptr;
            POINT client = s.probe;
            if (::ScreenToClient(hwnd, &client) != FALSE)
            {
                s.childHit = ::ChildWindowFromPointEx(hwnd, client, CWP_ALL);
                s.realChildHit = ::RealChildWindowFromPoint(hwnd, client);
            }
        }

        s.token = tokenInfo(s.pid);
        s.desktop = objectName(::GetThreadDesktop(s.tid));
        s.inspectorWindowStation = objectName(::GetProcessWindowStation());
        return s;
    }

    bool hasStyleFlag(const Snapshot& snapshot, LONG_PTR flag)
    {
        return snapshot.style.ok && (snapshot.style.value & flag) != 0;
    }

    bool hasExStyleFlag(const Snapshot& snapshot, LONG_PTR flag)
    {
        return snapshot.exStyle.ok && (snapshot.exStyle.value & flag) != 0;
    }

    bool sameWindowIdentity(const Snapshot& baseline, HWND hwnd)
    {
        if (hwnd == nullptr || ::IsWindow(hwnd) == FALSE)
        {
            return false;
        }
        DWORD pid = 0;
        const DWORD tid = ::GetWindowThreadProcessId(hwnd, &pid);
        return pid == baseline.pid && tid == baseline.tid && className(hwnd) == baseline.cls;
    }

    ks::ui::FieldNode windowNode(HWND hwnd, const QString& relation = QString())
    {
        ks::ui::FieldDocument fields;
        fields.section(relation.isEmpty() ? hwndText(hwnd) : relation);
        fields.field(QStringLiteral("HWND"), hwndText(hwnd));
        if (hwnd == nullptr)
        {
            fields.note(QStringLiteral("<none>"));
            return fields.nodes.first();
        }

        DWORD pid = 0;
        const DWORD tid = ::GetWindowThreadProcessId(hwnd, &pid);
        const BandResult band = readBand(hwnd);
        fields.field(QStringLiteral("PID"), QString::number(pid));
        fields.field(QStringLiteral("TID"), QString::number(tid));
        fields.field(QStringLiteral("Band"), band.ok
            ? QStringLiteral("%1 (%2)").arg(band.value).arg(bandName(band.value))
            : QStringLiteral("<unavailable>"));
        fields.field(QStringLiteral("Class"), className(hwnd));
        const QString title = windowTitle(hwnd);
        fields.field(QStringLiteral("Title"), title.isEmpty() ? QStringLiteral("<empty>") : title);
        return fields.nodes.first();
    }

    // One value adjacency snapshot per relationship document. Enumeration order
    // is retained within each owner, including owner 0; no per-node desktop scan.
    struct OwnedWindowIndex
    {
        QHash<quintptr, std::vector<HWND>> children;
    };

    OwnedWindowIndex captureOwnedWindows()
    {
        OwnedWindowIndex index;
        ::EnumWindows([](HWND hwnd, LPARAM parameter) -> BOOL {
            if (readCanceled()) return FALSE;
            auto* current = reinterpret_cast<OwnedWindowIndex*>(parameter);
            if (current != nullptr)
            {
                const quintptr owner = reinterpret_cast<quintptr>(::GetWindow(hwnd, GW_OWNER));
                current->children[owner].push_back(hwnd);
            }
            return TRUE;
        }, reinterpret_cast<LPARAM>(&index));
        return index;
    }

    void appendOwnedTree(const OwnedWindowIndex& index, HWND owner, int depth, QSet<quintptr>& visited,
        QVector<ks::ui::FieldNode>& nodes)
    {
        const auto found = index.children.constFind(reinterpret_cast<quintptr>(owner));
        if (found == index.children.cend()) return;
        const std::vector<HWND>& children = found.value();
        if (depth > 12)
        {
            if (!children.empty())
            {
                ks::ui::FieldNode limit;
                limit.kind = ks::ui::FieldNode::Kind::Note;
                limit.value = QStringLiteral("Owned 窗口树已达到最大展开深度。");
                nodes.push_back(limit);
            }
            return;
        }

        for (HWND child : children)
        {
            if (readCanceled()) return;
            ks::ui::FieldNode node = windowNode(child);
            const quintptr raw = reinterpret_cast<quintptr>(child);
            if (visited.contains(raw))
            {
                ks::ui::FieldNode cycle;
                cycle.kind = ks::ui::FieldNode::Kind::Note;
                cycle.value = QStringLiteral("<cycle>");
                node.children.push_back(cycle);
            }
            else
            {
                visited.insert(raw);
                appendOwnedTree(index, child, depth + 1, visited, node.children);
            }
            nodes.push_back(node);
        }
    }

    ks::ui::FieldDocument relationshipDocument(HWND target)
    {
        const OwnedWindowIndex index = captureOwnedWindows();
        ks::ui::FieldDocument document;
        document.nodes.push_back(windowNode(target, uiText("window.layer.relations.target", "[目标]")));
        auto appendChain = [&document](const QString& title, HWND first, auto next) {
            ks::ui::FieldDocument chain;
            chain.section(title);
            QVector<ks::ui::FieldNode>* children = &chain.nodes.last().children;
            QSet<quintptr> visited;
            HWND current = first;
            if (current == nullptr) chain.note(QStringLiteral("<none>"));
            for (int depth = 0; current != nullptr && depth < 32; ++depth)
            {
                children->push_back(windowNode(current));
                auto& node = children->last();
                children = &node.children;
                if (readCanceled()) break;
            const quintptr raw = reinterpret_cast<quintptr>(current);
                if (visited.contains(raw))
                {
                    ks::ui::FieldNode cycle;
                    cycle.kind = ks::ui::FieldNode::Kind::Note;
                    cycle.value = QStringLiteral("<cycle>");
                    children->push_back(cycle);
                    break;
                }
                visited.insert(raw);
                current = next(current);
                if (depth == 31 && current != nullptr)
                {
                    ks::ui::FieldNode limit;
                    limit.kind = ks::ui::FieldNode::Kind::Note;
                    limit.value = QStringLiteral("关系链已达到最大展开深度。");
                    children->push_back(limit);
                }
            }
            document.nodes += chain.nodes;
        };
        appendChain(uiText("window.layer.relations.parent_chain", "[Parent 链]"),
            ::GetParent(target), [](HWND hwnd) { return ::GetParent(hwnd); });
        appendChain(uiText("window.layer.relations.owner_chain", "[Owner 链]"),
            ::GetWindow(target, GW_OWNER), [](HWND hwnd) { return ::GetWindow(hwnd, GW_OWNER); });
        document.section(uiText("window.layer.relations.roots", "[Root / RootOwner / LastActivePopup]"));
        document.nodes.last().children.push_back(windowNode(::GetAncestor(target, GA_ROOT), QStringLiteral("GA_ROOT")));
        document.nodes.last().children.push_back(windowNode(::GetAncestor(target, GA_ROOTOWNER), QStringLiteral("GA_ROOTOWNER")));
        document.nodes.last().children.push_back(windowNode(::GetLastActivePopup(target), QStringLiteral("GetLastActivePopup")));
        document.section(uiText("window.layer.relations.owned_tree", "[直接/间接 Owned 窗口树]"));
        QSet<quintptr> visited{ reinterpret_cast<quintptr>(target) };
        appendOwnedTree(index, target, 0, visited, document.nodes.last().children);
        if (document.nodes.last().children.isEmpty()) document.note(QStringLiteral("<none>"));
        return document;
    }

    ks::ui::FieldDocument diagnosisDocument(const Snapshot& snapshot, const TokenInfo& inspector,
        const QString& inspectorDesktop, bool setBandAvailable)
    {
        QStringList blockers;
        QStringList cautions;

        if (!snapshot.valid)
        {
            blockers << uiText("window.layer.diagnosis.invalid", "目标 HWND 已失效，不能执行层级操作。");
        }
        if (hasStyleFlag(snapshot, WS_CHILD))
        {
            cautions << uiText("window.layer.diagnosis.child", "目标是子窗口；Z 序只在同一父窗口的兄弟窗口之间有意义，不能设置 Window Band。");
        }
        if (snapshot.token.sessionKnown && inspector.sessionKnown && snapshot.token.sessionId != inspector.sessionId)
        {
            blockers << uiText("window.layer.diagnosis.session", "目标与 KSword 位于不同 Session，User32 层级操作不会跨 Session 生效。");
        }
        if (!snapshot.desktop.isEmpty() && !inspectorDesktop.isEmpty() && snapshot.desktop != inspectorDesktop)
        {
            blockers << uiText("window.layer.diagnosis.desktop", "目标与 KSword 位于不同 Desktop；当前线程不能直接调整其 Z 序。");
        }
        if (snapshot.token.integrityKnown && inspector.integrityKnown &&
            snapshot.token.integrityRid > inspector.integrityRid && !(inspector.uiAccessKnown && inspector.uiAccess))
        {
            blockers << uiText("window.layer.diagnosis.uipi", "目标完整性级别高于 KSword，且当前令牌没有 UIAccess；操作可能被 UIPI 拒绝。");
        }
        if (snapshot.token.appContainerKnown && snapshot.token.appContainer)
        {
            cautions << uiText("window.layer.diagnosis.app_container", "目标属于 AppContainer；部分窗口属性和跨进程操作会被限制。");
        }
        if (snapshot.band.ok && snapshot.band.value != kWindowBandDefault && snapshot.band.value != kWindowBandUiAccess)
        {
            cautions << uiText("window.layer.diagnosis.special_band", "目标位于系统或沉浸式 Window Band；Band ID 不能按数字比较，系统可能拒绝移动。");
        }
        if (snapshot.cloakedKnown && snapshot.cloaked != 0)
        {
            cautions << uiText("window.layer.diagnosis.cloaked", "目标被 DWM Cloak；改变 Z 序不一定会让它出现在屏幕上。");
        }
        if (snapshot.owner != nullptr || snapshot.rootOwner != snapshot.root)
        {
            cautions << uiText("window.layer.diagnosis.owner", "目标存在 Owner/Owned 关系；TopMost 变化可能连带影响整个所有者窗口组。");
        }
        if (hasExStyleFlag(snapshot, WS_EX_NOACTIVATE))
        {
            cautions << uiText("window.layer.diagnosis.no_activate", "目标带 WS_EX_NOACTIVATE；置顶不代表能够获得前台焦点。");
        }
        if (!snapshot.band.available)
        {
            blockers << uiText("window.layer.diagnosis.band_api_missing", "当前系统未导出 GetWindowBand，无法验证 Band 操作结果。");
        }
        if (!setBandAvailable)
        {
            blockers << uiText("window.layer.diagnosis.set_band_missing", "当前系统未导出 SetWindowBand，UIAccess Band 操作不可用。");
        }

        ks::ui::FieldDocument document;
        document.section(uiText("window.layer.diagnosis.capabilities", "[能力状态]"));
        auto tokenFields = [](const QString& title, const TokenInfo& token, const QString& desktop) {
            ks::ui::FieldDocument fields;
            fields.section(title);
            fields.field(QStringLiteral("Integrity"), token.integrity.isEmpty() ? QStringLiteral("<unknown>") : token.integrity);
            fields.field(QStringLiteral("TokenUIAccess"), token.uiAccessKnown ? yesNo(token.uiAccess) : QStringLiteral("<unknown>"));
            fields.field(QStringLiteral("Session"), token.sessionKnown ? QString::number(token.sessionId) : QStringLiteral("<unknown>"));
            fields.field(QStringLiteral("Desktop"), desktop.isEmpty() ? QStringLiteral("<unknown>") : desktop);
            return fields.nodes.first();
        };
        document.nodes.last().children.push_back(tokenFields(QStringLiteral("KSword"), inspector, inspectorDesktop));
        document.nodes.last().children.push_back(tokenFields(QStringLiteral("目标"), snapshot.token, snapshot.desktop));
        document.note(inspector.uiAccessKnown && inspector.uiAccess
            ? uiText("window.layer.diagnosis.uiaccess_ready", "当前 KSword 令牌已带 UIAccess，可尝试实验性 UIAccess Band 操作。")
            : uiText("window.layer.diagnosis.uiaccess_missing", "当前 KSword 令牌没有 UIAccess；请使用主窗口 UIAccess 按钮重启后再试 UIAccess Band。"));
        document.section(uiText("window.layer.diagnosis.blockers", "[可能阻断项]"));
        if (blockers.isEmpty())
            document.note(uiText("window.layer.diagnosis.none", "未发现明确阻断项；最终以 API 返回值和回读结果为准。"));
        else for (const QString& blocker : blockers) document.note(blocker);
        document.section(uiText("window.layer.diagnosis.cautions", "[风险提示]"));
        if (cautions.isEmpty())
            document.note(uiText("window.layer.diagnosis.no_cautions", "未发现额外结构风险。"));
        else for (const QString& caution : cautions) document.note(caution);
        document.note(uiText("window.layer.diagnosis.foreground_note", "说明：置顶、前台激活和实际像素命中是不同状态；本页分别验证，不将其合并为一个“层级”。"));
        return document;
    }

    QString rectText(const RECT& r)
    {
        return QStringLiteral("[%1,%2,%3,%4]")
            .arg(r.left).arg(r.top).arg(r.right).arg(r.bottom);
    }

    QString keyFlags(const Snapshot& s)
    {
        if (!s.style.ok || !s.exStyle.ok)
        {
            return QStringLiteral("<样式读取失败>");
        }
        const quint64 style = static_cast<quint64>(s.style.value);
        const quint64 ex = static_cast<quint64>(s.exStyle.value);
        QStringList flags;
        if ((style & WS_VISIBLE) != 0) flags << QStringLiteral("WS_VISIBLE");
        if ((style & WS_CHILD) != 0) flags << QStringLiteral("WS_CHILD");
        if ((style & WS_POPUP) != 0) flags << QStringLiteral("WS_POPUP");
        if ((ex & WS_EX_TOPMOST) != 0) flags << QStringLiteral("WS_EX_TOPMOST");
        if ((ex & WS_EX_TOOLWINDOW) != 0) flags << QStringLiteral("WS_EX_TOOLWINDOW");
        if ((ex & WS_EX_LAYERED) != 0) flags << QStringLiteral("WS_EX_LAYERED");
        if ((ex & WS_EX_TRANSPARENT) != 0) flags << QStringLiteral("WS_EX_TRANSPARENT");
        if ((ex & WS_EX_NOACTIVATE) != 0) flags << QStringLiteral("WS_EX_NOACTIVATE");
#ifdef WS_EX_NOREDIRECTIONBITMAP
        if ((ex & WS_EX_NOREDIRECTIONBITMAP) != 0) flags << QStringLiteral("WS_EX_NOREDIRECTIONBITMAP");
#endif
        return flags.isEmpty() ? QStringLiteral("<无关键标志>") : flags.join(QStringLiteral(" | "));
    }

    ks::ui::FieldDocument snapshotDocument(const Snapshot& s, DWORD initialPid, DWORD initialTid, const QString& initialClass)
    {
        ks::ui::FieldDocument document;
        document.section(QStringLiteral("窗口快照"));
        document.field(QStringLiteral("CapturedAt"), s.time.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz")));
        document.field(QStringLiteral("HWND"), hwndText(s.hwnd));
        document.field(QStringLiteral("Valid"), yesNo(s.valid));
        if (!s.valid)
        {
            document.note(QStringLiteral("警告: 目标 HWND 已失效。"));
            return document;
        }

        const bool reused = s.pid != initialPid || s.tid != initialTid || s.cls != initialClass;
        document.field(QStringLiteral("Title"), s.title.isEmpty() ? QStringLiteral("<空>") : s.title);
        document.field(QStringLiteral("Class"), s.cls);
        document.field(QStringLiteral("PID"), QString::number(s.pid));
        document.field(QStringLiteral("TID"), QString::number(s.tid));
        document.field(QStringLiteral("Visible"), yesNo(s.visible));
        document.field(QStringLiteral("Enabled"), yesNo(s.enabled));
        document.field(QStringLiteral("WindowRect"), s.rectKnown ? rectText(s.rect) : QStringLiteral("<失败>"));
        document.field(QStringLiteral("HWND identity changed"), yesNo(reused));
        if (reused) document.note(QStringLiteral("警告: HWND 可能已销毁并被复用。"));

        document.section(QStringLiteral("Window Band / Z-order"));
        document.field(QStringLiteral("GetWindowBand"), !s.band.available ? QStringLiteral("<API 不可用>")
            : !s.band.ok ? QStringLiteral("<失败: %1>").arg(errorText(s.band.error))
            : QStringLiteral("%1 / %2 (%3)").arg(s.band.value).arg(hexText(s.band.value), bandName(s.band.value)));
        document.note(QStringLiteral("注意: ZBID 数字是标识符，不是可按大小排序的置顶高度。"));
        document.field(QStringLiteral("Top-level Z index"), QString::number(s.z));
        document.field(QStringLiteral("Same-band Z index"), QString::number(s.bandZ));
        document.field(QStringLiteral("Same-band window count"), s.band.ok ? QString::number(s.bandWindowCount) : QStringLiteral("<不可用>"));
        document.field(QStringLiteral("Same-band TopMost-group Z index"), QString::number(s.topMostGroupZ));
        document.field(QStringLiteral("Same-band TopMost-group window count"), s.band.ok ? QString::number(s.topMostGroupWindowCount) : QStringLiteral("<不可用>"));
        document.field(QStringLiteral("GetTopWindow(NULL)"), hwndText(s.top));
        document.field(QStringLiteral("GW_HWNDPREV"), hwndText(s.previous));
        document.field(QStringLiteral("GW_HWNDNEXT"), hwndText(s.next));

        document.section(QStringLiteral("Styles / error-aware reads"));
        document.field(QStringLiteral("GWL_STYLE"), longPtrText(s.style));
        document.field(QStringLiteral("GWL_EXSTYLE"), longPtrText(s.exStyle));
        document.field(QStringLiteral("GWLP_WNDPROC"), longPtrText(s.wndProc));
        document.field(QStringLiteral("GWLP_USERDATA"), longPtrText(s.userData));
        document.field(QStringLiteral("GWLP_HINSTANCE"), longPtrText(s.hInstance));
        document.field(QStringLiteral("关键标志"), keyFlags(s));

        document.section(QStringLiteral("Relationships"));
        document.field(QStringLiteral("GetParent"), hwndText(s.parent));
        document.field(QStringLiteral("GW_OWNER"), hwndText(s.owner));
        document.field(QStringLiteral("GA_ROOT"), hwndText(s.root));
        document.field(QStringLiteral("GA_ROOTOWNER"), hwndText(s.rootOwner));

        document.section(QStringLiteral("DWM"));
        if (!s.dwmAvailable) document.field(QStringLiteral("DwmGetWindowAttribute"), QStringLiteral("<API 不可用>"));
        else
        {
            document.field(QStringLiteral("DWMWA_CLOAKED"), s.cloakedKnown ? hexText(s.cloaked)
                : QStringLiteral("<失败 HRESULT=%1>").arg(hexText(static_cast<quint64>(s.cloakedHr))));
            document.field(QStringLiteral("DWMWA_EXTENDED_FRAME_BOUNDS"), s.frameKnown ? rectText(s.frame)
                : QStringLiteral("<失败 HRESULT=%1>").arg(hexText(static_cast<quint64>(s.frameHr))));
        }

        document.section(QStringLiteral("GUI thread"));
        document.field(QStringLiteral("ForegroundWindow"), hwndText(s.foreground));
        if (s.guiKnown)
        {
            document.field(QStringLiteral("Active"), hwndText(s.gui.hwndActive));
            document.field(QStringLiteral("Focus"), hwndText(s.gui.hwndFocus));
            document.field(QStringLiteral("Capture"), hwndText(s.gui.hwndCapture));
            document.field(QStringLiteral("Caret"), hwndText(s.gui.hwndCaret));
            document.field(QStringLiteral("MenuOwner"), hwndText(s.gui.hwndMenuOwner));
        }
        else document.field(QStringLiteral("GetGUIThreadInfo"), QStringLiteral("<失败: %1>").arg(errorText(s.guiError)));

        document.section(QStringLiteral("Security / desktop"));
        if (!s.token.opened) document.field(QStringLiteral("Process token"), QStringLiteral("<失败: %1>").arg(errorText(s.token.error)));
        else
        {
            document.field(QStringLiteral("Integrity"), s.token.integrity.isEmpty() ? QStringLiteral("<未知>") : s.token.integrity);
            document.field(QStringLiteral("TokenUIAccess"), s.token.uiAccessKnown ? yesNo(s.token.uiAccess) : QStringLiteral("<未知>"));
            document.field(QStringLiteral("AppContainer"), s.token.appContainerKnown ? yesNo(s.token.appContainer) : QStringLiteral("<未知>"));
            document.field(QStringLiteral("SessionId"), s.token.sessionKnown ? QString::number(s.token.sessionId) : QStringLiteral("<未知>"));
        }
        document.field(QStringLiteral("Target desktop"), s.desktop.isEmpty() ? QStringLiteral("<未知/无权限>") : s.desktop);
        document.field(QStringLiteral("Inspector window station"), s.inspectorWindowStation.isEmpty() ? QStringLiteral("<未知>") : s.inspectorWindowStation);
        document.field(QStringLiteral("Target window station"), QStringLiteral("<Win32 无稳定通用跨进程查询接口>"));

        document.section(QStringLiteral("Composition / hit test"));
        document.field(QStringLiteral("DisplayAffinity"), s.affinityKnown ? hexText(s.affinity) : QStringLiteral("<失败: %1>").arg(errorText(s.affinityError)));
        if (s.layeredKnown)
        {
            document.field(QStringLiteral("Layered Alpha"), QString::number(s.alpha));
            document.field(QStringLiteral("Layered ColorKey"), hexText(s.colorKey));
            document.field(QStringLiteral("Layered Flags"), hexText(s.layeredFlags));
        }
        else document.field(QStringLiteral("LayeredAttributes"), QStringLiteral("<不可用/非 Layered: %1>").arg(errorText(s.layeredError)));
        document.field(QStringLiteral("ProbePoint"), QStringLiteral("[%1,%2]").arg(s.probe.x).arg(s.probe.y));
        document.field(QStringLiteral("WindowFromPoint"), hwndText(s.hit));
        document.field(QStringLiteral("WindowFromPoint root"), hwndText(s.hitRoot));
        document.field(QStringLiteral("ChildWindowFromPointEx"), hwndText(s.childHit));
        document.field(QStringLiteral("RealChildWindowFromPoint"), hwndText(s.realChildHit));
        return document;
    }

    QStringList diff(const Snapshot& before, const Snapshot& after)
    {
        QStringList out;
        auto add = [&out](const QString& name, const QString& a, const QString& b) {
            if (a != b) out << QStringLiteral("%1: %2 -> %3").arg(name, a, b);
        };
        add(QStringLiteral("Valid"), yesNo(before.valid), yesNo(after.valid));
        add(QStringLiteral("Visible"), yesNo(before.visible), yesNo(after.visible));
        add(QStringLiteral("Band"), before.band.ok ? QString::number(before.band.value) : QStringLiteral("<失败>"),
            after.band.ok ? QString::number(after.band.value) : QStringLiteral("<失败>"));
        add(QStringLiteral("Style"), longPtrText(before.style), longPtrText(after.style));
        add(QStringLiteral("ExStyle"), longPtrText(before.exStyle), longPtrText(after.exStyle));
        add(QStringLiteral("ZIndex"), QString::number(before.z), QString::number(after.z));
        add(QStringLiteral("SameBandZIndex"), QString::number(before.bandZ), QString::number(after.bandZ));
        add(QStringLiteral("TopMostGroupZIndex"), QString::number(before.topMostGroupZ), QString::number(after.topMostGroupZ));
        add(QStringLiteral("Title"), before.title, after.title);
        add(QStringLiteral("WindowRect"), before.rectKnown ? rectText(before.rect) : QStringLiteral("<失败>"),
            after.rectKnown ? rectText(after.rect) : QStringLiteral("<失败>"));
        add(QStringLiteral("Enabled"), yesNo(before.enabled), yesNo(after.enabled));
        add(QStringLiteral("Owner"), hwndText(before.owner), hwndText(after.owner));
        add(QStringLiteral("Foreground"), hwndText(before.foreground), hwndText(after.foreground));
        add(QStringLiteral("Cloaked"), before.cloakedKnown ? hexText(before.cloaked) : QStringLiteral("<未知>"),
            after.cloakedKnown ? hexText(after.cloaked) : QStringLiteral("<未知>"));
        return out;
    }

    // hwndFromEdit：
    // - 作用：读取句柄输入框的值（十进制，0x 开头按十六进制，规则由共享数值输入框统一）；
    // - 调用方式：对比、参照快照前调用，传入对比句柄输入框；
    // - 传入 edit：句柄输入框，可为空；
    // - 传出：合法且非 0 的句柄；为空、无法识别或为 0 时返回 std::nullopt。
    std::optional<HWND> hwndFromEdit(const ks::ui::NumericValueEdit* edit)
    {
        if (edit == nullptr)
        {
            return std::nullopt;
        }
        // ok / value：输入是否合法及其数值。
        bool ok = false;
        const quint64 value = edit->value(&ok);
        if (!ok || value == 0)
        {
            return std::nullopt;
        }
        return reinterpret_cast<HWND>(static_cast<quintptr>(value));
    }

    ks::ui::FieldDocument compareDocument(const Snapshot& a, const Snapshot& b)
    {
        ks::ui::FieldDocument document;
        document.section(QStringLiteral("A/B 对比"));
        document.field(QStringLiteral("A HWND"), hwndText(a.hwnd));
        document.field(QStringLiteral("A Class"), a.cls);
        document.field(QStringLiteral("A PID/TID"), QStringLiteral("%1 / %2").arg(a.pid).arg(a.tid));
        document.field(QStringLiteral("B HWND"), hwndText(b.hwnd));
        document.field(QStringLiteral("B Class"), b.cls);
        document.field(QStringLiteral("B PID/TID"), QStringLiteral("%1 / %2").arg(b.pid).arg(b.tid));
        document.field(QStringLiteral("A Band"), a.band.ok ? QStringLiteral("%1 (%2)").arg(a.band.value).arg(bandName(a.band.value)) : QStringLiteral("<失败>"));
        document.field(QStringLiteral("B Band"), b.band.ok ? QStringLiteral("%1 (%2)").arg(b.band.value).arg(bandName(b.band.value)) : QStringLiteral("<失败>"));
        document.note(QStringLiteral("Band ID 不按数值大小比较。"));
        document.field(QStringLiteral("A/B global Z index"), QStringLiteral("%1 / %2").arg(a.z).arg(b.z));
        const bool sameBand = a.band.ok && b.band.ok && a.band.value == b.band.value;
        document.field(QStringLiteral("Same band"), yesNo(sameBand));
        document.field(QStringLiteral("A/B same-band Z index"), QStringLiteral("%1 / %2")
            .arg(sameBand ? QString::number(a.bandZ) : QStringLiteral("<不适用>"))
            .arg(sameBand ? QString::number(b.bandZ) : QStringLiteral("<不适用>")));
        document.field(QStringLiteral("Same desktop"), yesNo(!a.desktop.isEmpty() && a.desktop == b.desktop));
        document.field(QStringLiteral("Same session"), a.token.sessionKnown && b.token.sessionKnown
            ? yesNo(a.token.sessionId == b.token.sessionId) : QStringLiteral("<未知>"));

        if (!a.rectKnown || !b.rectKnown)
        {
            document.field(QStringLiteral("Overlap test"), QStringLiteral("<矩形不可用>"));
            return document;
        }
        RECT rect{ std::max(a.rect.left, b.rect.left), std::max(a.rect.top, b.rect.top),
            std::min(a.rect.right, b.rect.right), std::min(a.rect.bottom, b.rect.bottom) };
        if (rect.left >= rect.right || rect.top >= rect.bottom)
        {
            document.field(QStringLiteral("Overlap test"), QStringLiteral("当前无重叠区域。"));
            return document;
        }
        const POINT probe{ rect.left + (rect.right - rect.left) / 2, rect.top + (rect.bottom - rect.top) / 2 };
        const HWND hit = ::WindowFromPoint(probe);
        const HWND root = hit != nullptr ? ::GetAncestor(hit, GA_ROOT) : nullptr;
        document.field(QStringLiteral("Overlap rect"), rectText(rect));
        document.field(QStringLiteral("Probe"), QStringLiteral("[%1,%2]").arg(probe.x).arg(probe.y));
        document.field(QStringLiteral("Hit"), hwndText(hit));
        document.field(QStringLiteral("Hit root"), hwndText(root));
        document.field(QStringLiteral("实际命中"), root != nullptr && (root == a.root || root == a.hwnd) ? QStringLiteral("A 覆盖采样点。")
            : root != nullptr && (root == b.root || root == b.hwnd) ? QStringLiteral("B 覆盖采样点。")
            : QStringLiteral("被第三个窗口覆盖，无法判定 A/B。"));
        return document;
    }

    QJsonArray zOrderJson(bool* complete = nullptr)
    {
        if (complete != nullptr) *complete = true;
        QJsonArray array;
        QSet<quintptr> visited;
        QHash<DWORD, int> bandPositions;
        QHash<quint64, int> topMostGroupPositions;
        HWND hwnd = ::GetTopWindow(nullptr);
        for (int index = 0; hwnd != nullptr && index < kWalkLimit; ++index)
        {
            const quintptr raw = reinterpret_cast<quintptr>(hwnd);
            if (visited.contains(raw)) { if (complete != nullptr) *complete = false; break; }
            visited.insert(raw);

            DWORD pid = 0;
            const DWORD tid = ::GetWindowThreadProcessId(hwnd, &pid);
            const BandResult band = readBand(hwnd);
            const LongPtrResult exStyle = readLongPtr(hwnd, GWL_EXSTYLE);
            const bool topMost = exStyle.ok && (exStyle.value & WS_EX_TOPMOST) != 0;
            QJsonObject item;
            item.insert(QStringLiteral("index"), index);
            item.insert(QStringLiteral("hwnd"), hwndText(hwnd));
            item.insert(QStringLiteral("pid"), static_cast<double>(pid));
            item.insert(QStringLiteral("tid"), static_cast<double>(tid));
            item.insert(QStringLiteral("class"), className(hwnd));
            item.insert(QStringLiteral("title"), windowTitle(hwnd));
            item.insert(QStringLiteral("visible"), ::IsWindowVisible(hwnd) != FALSE);
            item.insert(QStringLiteral("style"), longPtrText(readLongPtr(hwnd, GWL_STYLE)));
            item.insert(QStringLiteral("exStyle"), longPtrText(exStyle));
            item.insert(QStringLiteral("topMost"), topMost);
            item.insert(QStringLiteral("owner"), hwndText(::GetWindow(hwnd, GW_OWNER)));
            item.insert(QStringLiteral("bandSuccess"), band.ok);
            item.insert(QStringLiteral("band"), static_cast<double>(band.value));
            item.insert(QStringLiteral("bandName"), bandName(band.value));
            const int bandIndex = band.ok ? bandPositions.value(band.value, 0) : -1;
            item.insert(QStringLiteral("bandZIndex"), bandIndex);
            if (band.ok)
            {
                bandPositions.insert(band.value, bandIndex + 1);
                const quint64 groupKey = (static_cast<quint64>(band.value) << 1U) | (topMost ? 1U : 0U);
                const int groupIndex = topMostGroupPositions.value(groupKey, 0);
                item.insert(QStringLiteral("topMostGroupZIndex"), groupIndex);
                topMostGroupPositions.insert(groupKey, groupIndex + 1);
            }
            else
            {
                item.insert(QStringLiteral("topMostGroupZIndex"), -1);
            }
            item.insert(QStringLiteral("desktop"), objectName(::GetThreadDesktop(tid)));
            array.append(item);
            hwnd = ::GetWindow(hwnd, GW_HWNDNEXT);
        }
        if (hwnd != nullptr && complete != nullptr) *complete = false;
        return array;
    }

    QString winEventName(DWORD event)
    {
        switch (event)
        {
        case EVENT_SYSTEM_FOREGROUND: return QStringLiteral("EVENT_SYSTEM_FOREGROUND");
        case EVENT_SYSTEM_MINIMIZESTART: return QStringLiteral("EVENT_SYSTEM_MINIMIZESTART");
        case EVENT_SYSTEM_MINIMIZEEND: return QStringLiteral("EVENT_SYSTEM_MINIMIZEEND");
        case EVENT_OBJECT_CREATE: return QStringLiteral("EVENT_OBJECT_CREATE");
        case EVENT_OBJECT_DESTROY: return QStringLiteral("EVENT_OBJECT_DESTROY");
        case EVENT_OBJECT_SHOW: return QStringLiteral("EVENT_OBJECT_SHOW");
        case EVENT_OBJECT_HIDE: return QStringLiteral("EVENT_OBJECT_HIDE");
        case EVENT_OBJECT_REORDER: return QStringLiteral("EVENT_OBJECT_REORDER");
        case EVENT_OBJECT_STATECHANGE: return QStringLiteral("EVENT_OBJECT_STATECHANGE");
        case EVENT_OBJECT_LOCATIONCHANGE: return QStringLiteral("EVENT_OBJECT_LOCATIONCHANGE");
        case EVENT_OBJECT_NAMECHANGE: return QStringLiteral("EVENT_OBJECT_NAMECHANGE");
        default: return QStringLiteral("EVENT_%1").arg(hexText(event));
        }
    }


    struct DesktopValue
    {
        HDESK handle = nullptr;
        DWORD error = ERROR_SUCCESS;
        ~DesktopValue() { if (handle != nullptr) ::CloseDesktop(handle); }
    };

    std::shared_ptr<DesktopValue> captureDesktopValue()
    {
        auto desktop = std::make_shared<DesktopValue>();
        HANDLE duplicate = nullptr;
        if (::DuplicateHandle(::GetCurrentProcess(), ::GetThreadDesktop(::GetCurrentThreadId()),
            ::GetCurrentProcess(), &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS))
            desktop->handle = static_cast<HDESK>(duplicate);
        else desktop->error = ::GetLastError();
        return desktop;
    }

    enum class ReadKind { Refresh, Compare, Analysis };
    struct ReadRequest
    {
        HWND target = nullptr;
        HWND other = nullptr;
        DWORD initialPid = 0, initialTid = 0;
        QString initialClass;
        ReadKind kind = ReadKind::Refresh;
        std::optional<Snapshot> seed;
        QString reason;
        FrozenUiTexts texts;
        std::shared_ptr<DesktopValue> desktop;
    };
    struct ReadReply
    {
        DWORD error = ERROR_SUCCESS;
        bool invalidCompare = false;
        Snapshot snapshot;
        ks::ui::FieldDocument output, relationships, diagnosis;
    };

    FrozenUiTexts freezeReadTexts()
    {
        FrozenUiTexts texts;
        texts.insert(QStringLiteral("window.layer.relations.target"), uiText("window.layer.relations.target", "[目标]"));
        texts.insert(QStringLiteral("window.layer.relations.parent_chain"), uiText("window.layer.relations.parent_chain", "[Parent 链]"));
        texts.insert(QStringLiteral("window.layer.relations.owner_chain"), uiText("window.layer.relations.owner_chain", "[Owner 链]"));
        texts.insert(QStringLiteral("window.layer.relations.roots"), uiText("window.layer.relations.roots", "[Root / RootOwner / LastActivePopup]"));
        texts.insert(QStringLiteral("window.layer.relations.owned_tree"), uiText("window.layer.relations.owned_tree", "[直接/间接 Owned 窗口树]"));
        texts.insert(QStringLiteral("window.layer.diagnosis.invalid"), uiText("window.layer.diagnosis.invalid", "目标 HWND 已失效，不能执行层级操作。"));
        texts.insert(QStringLiteral("window.layer.diagnosis.child"), uiText("window.layer.diagnosis.child", "目标是子窗口；Z 序只在同一父窗口的兄弟窗口之间有意义，不能设置 Window Band。"));
        texts.insert(QStringLiteral("window.layer.diagnosis.session"), uiText("window.layer.diagnosis.session", "目标与 KSword 位于不同 Session，User32 层级操作不会跨 Session 生效。"));
        texts.insert(QStringLiteral("window.layer.diagnosis.desktop"), uiText("window.layer.diagnosis.desktop", "目标与 KSword 位于不同 Desktop；当前线程不能直接调整其 Z 序。"));
        texts.insert(QStringLiteral("window.layer.diagnosis.uipi"), uiText("window.layer.diagnosis.uipi", "目标完整性级别高于 KSword，且当前令牌没有 UIAccess；操作可能被 UIPI 拒绝。"));
        texts.insert(QStringLiteral("window.layer.diagnosis.app_container"), uiText("window.layer.diagnosis.app_container", "目标属于 AppContainer；部分窗口属性和跨进程操作会被限制。"));
        texts.insert(QStringLiteral("window.layer.diagnosis.special_band"), uiText("window.layer.diagnosis.special_band", "目标位于系统或沉浸式 Window Band；Band ID 不能按数字比较，系统可能拒绝移动。"));
        texts.insert(QStringLiteral("window.layer.diagnosis.cloaked"), uiText("window.layer.diagnosis.cloaked", "目标被 DWM Cloak；改变 Z 序不一定会让它出现在屏幕上。"));
        texts.insert(QStringLiteral("window.layer.diagnosis.owner"), uiText("window.layer.diagnosis.owner", "目标存在 Owner/Owned 关系；TopMost 变化可能连带影响整个所有者窗口组。"));
        texts.insert(QStringLiteral("window.layer.diagnosis.no_activate"), uiText("window.layer.diagnosis.no_activate", "目标带 WS_EX_NOACTIVATE；置顶不代表能够获得前台焦点。"));
        texts.insert(QStringLiteral("window.layer.diagnosis.band_api_missing"), uiText("window.layer.diagnosis.band_api_missing", "当前系统未导出 GetWindowBand，无法验证 Band 操作结果。"));
        texts.insert(QStringLiteral("window.layer.diagnosis.set_band_missing"), uiText("window.layer.diagnosis.set_band_missing", "当前系统未导出 SetWindowBand，UIAccess Band 操作不可用。"));
        texts.insert(QStringLiteral("window.layer.diagnosis.capabilities"), uiText("window.layer.diagnosis.capabilities", "[能力状态]"));
        texts.insert(QStringLiteral("window.layer.diagnosis.uiaccess_ready"), uiText("window.layer.diagnosis.uiaccess_ready", "当前 KSword 令牌已带 UIAccess，可尝试实验性 UIAccess Band 操作。"));
        texts.insert(QStringLiteral("window.layer.diagnosis.uiaccess_missing"), uiText("window.layer.diagnosis.uiaccess_missing", "当前 KSword 令牌没有 UIAccess；请使用主窗口 UIAccess 按钮重启后再试 UIAccess Band。"));
        texts.insert(QStringLiteral("window.layer.diagnosis.blockers"), uiText("window.layer.diagnosis.blockers", "[可能阻断项]"));
        texts.insert(QStringLiteral("window.layer.diagnosis.none"), uiText("window.layer.diagnosis.none", "未发现明确阻断项；最终以 API 返回值和回读结果为准。"));
        texts.insert(QStringLiteral("window.layer.diagnosis.cautions"), uiText("window.layer.diagnosis.cautions", "[风险提示]"));
        texts.insert(QStringLiteral("window.layer.diagnosis.no_cautions"), uiText("window.layer.diagnosis.no_cautions", "未发现额外结构风险。"));
        texts.insert(QStringLiteral("window.layer.diagnosis.foreground_note"), uiText("window.layer.diagnosis.foreground_note", "说明：置顶、前台激活和实际像素命中是不同状态；本页分别验证，不将其合并为一个“层级”。"));
        return texts;
    }

    ReadReply collectRead(const ReadRequest& request, const ks::ui::AsyncOperationToken& token)
    {
        ReadReply reply;
        std::exception_ptr failure;
        // A fresh native thread binds the caller's duplicated desktop before
        // any User32 query. Only the pool worker waits; a closing page never joins.
        std::thread collector([&] {
            const HDESK previous = ::GetThreadDesktop(::GetCurrentThreadId());
            const bool bound = request.desktop && request.desktop->handle && ::SetThreadDesktop(request.desktop->handle);
            if (!bound) {
                reply.error = request.desktop && request.desktop->error != ERROR_SUCCESS
                    ? request.desktop->error : ::GetLastError();
                if (reply.error == ERROR_SUCCESS) reply.error = ERROR_INVALID_HANDLE;
                return;
            }
            workerTexts = &request.texts;
            workerToken = &token;
            try {
                if (!token.isCanceled()) {
                    reply.snapshot = request.seed.has_value() ? *request.seed : capture(request.target);
                    if (reply.snapshot.valid && !sameWindowIdentity(reply.snapshot, request.target)) reply.snapshot.valid = false;
                    if (!token.isCanceled()) {
                        if (request.kind == ReadKind::Compare) {
                            const Snapshot other = capture(request.other);
                            reply.invalidCompare = !other.valid || !sameWindowIdentity(other, request.other);
                            reply.output = compareDocument(reply.snapshot, other);
                            ks::ui::FieldNode aNode, bNode;
                            aNode.kind = bNode.kind = ks::ui::FieldNode::Kind::Section;
                            aNode.name = QStringLiteral("A"); bNode.name = QStringLiteral("B");
                            aNode.children = snapshotDocument(reply.snapshot, request.initialPid, request.initialTid, request.initialClass).nodes;
                            bNode.children = snapshotDocument(other, other.pid, other.tid, other.cls).nodes;
                            reply.output.nodes.push_back(aNode); reply.output.nodes.push_back(bNode);
                        } else reply.output = snapshotDocument(reply.snapshot, request.initialPid, request.initialTid, request.initialClass);
                    }
                    if (!token.isCanceled()) reply.relationships = relationshipDocument(request.target);
                    if (!token.isCanceled()) reply.diagnosis = diagnosisDocument(reply.snapshot, tokenInfo(::GetCurrentProcessId()),
                        objectName(::GetThreadDesktop(::GetCurrentThreadId())), resolveSetWindowBandFunction() != nullptr);
                }
            } catch (...) { failure = std::current_exception(); }
            workerTexts = nullptr; workerToken = nullptr;
            ::SetThreadDesktop(previous);
        });
        collector.join();
        if (failure) std::rethrow_exception(failure);
        return reply;
    }

    // Append-only immutable chunks keep export capture and later GUI appends
    // constant in total history size. Destruction walks unique tails iteratively.
    template<class T> struct HistoryChunk
    {
        std::shared_ptr<const HistoryChunk<T>> previous;
        QVector<T> values;
        quint64 count = 0;
        ~HistoryChunk()
        {
            auto cursor = std::move(previous);
            while (cursor && cursor.use_count() == 1) {
                auto owned = std::const_pointer_cast<HistoryChunk<T>>(std::move(cursor));
                cursor = std::move(owned->previous);
                owned.reset();
            }
        }
    };
    template<class T> using HistoryRoot = std::shared_ptr<const HistoryChunk<T>>;
    template<class T> void appendHistory(HistoryRoot<T>& root, QVector<T> values)
    {
        if (values.isEmpty()) return;
        auto chunk = std::make_shared<HistoryChunk<T>>();
        chunk->previous = root;
        chunk->count = (root ? root->count : 0) + static_cast<quint64>(values.size());
        chunk->values = std::move(values);
        root = ks::ui::RetainCompleteExportSnapshot<HistoryChunk<T>>(chunk);
    }
    template<class T> QVector<T> historyValues(const HistoryRoot<T>& root)
    {
        QVector<T> values;
        if (!root) return values;
        if (root->count > static_cast<quint64>(std::numeric_limits<qsizetype>::max()))
            throw std::length_error("history size");
        values.reserve(static_cast<qsizetype>(root->count));
        QVector<const HistoryChunk<T>*> chunks;
        for (auto cursor = root.get(); cursor != nullptr; cursor = cursor->previous.get()) chunks.append(cursor);
        for (auto it = chunks.crbegin(); it != chunks.crend(); ++it) values += (*it)->values;
        return values;
    }
    QStringList historyTail(const HistoryRoot<QString>& root, qsizetype maximum)
    {
        QStringList lines;
        for (auto cursor = root.get(); cursor != nullptr && lines.size() < maximum; cursor = cursor->previous.get())
            for (qsizetype index = cursor->values.size(); index > 0 && lines.size() < maximum; --index)
                lines.append(cursor->values[index - 1]);
        std::reverse(lines.begin(), lines.end());
        return lines;
    }

    struct ZOrderTraversal
    {
        std::atomic_bool known{false}, complete{false};
    };
    struct ZOrderExportValue
    {
        std::shared_ptr<DesktopValue> desktop;
        std::shared_ptr<ZOrderTraversal> traversal;
    };
    struct ZOrderExportPayload
    {
        DWORD desktopError = ERROR_SUCCESS;
        QByteArray bytes;
        quint64 rows = 0;
    };
    ZOrderExportPayload collectZOrderExport(const ZOrderExportValue& request)
    {
        ZOrderExportPayload reply;
        std::exception_ptr failure;
        std::thread collector([&] {
            const HDESK previous = ::GetThreadDesktop(::GetCurrentThreadId());
            const bool bound = request.desktop && request.desktop->handle && ::SetThreadDesktop(request.desktop->handle);
            if (!bound) {
                reply.desktopError = request.desktop && request.desktop->error != ERROR_SUCCESS ? request.desktop->error : ::GetLastError();
                if (reply.desktopError == ERROR_SUCCESS) reply.desktopError = ERROR_INVALID_HANDLE;
                return;
            }
            try {
                QJsonObject root;
                root.insert(QStringLiteral("generatedAt"), QDateTime::currentDateTime().toString(Qt::ISODateWithMs));
                root.insert(QStringLiteral("warning"), QStringLiteral("Band IDs are identifiers, not linear z-height."));
                bool complete = true;
                const QJsonArray windows = zOrderJson(&complete);
                request.traversal->complete.store(complete);
                request.traversal->known.store(true);
                root.insert(QStringLiteral("windows"), windows);
                root.insert(QStringLiteral("complete"), complete);
                root.insert(QStringLiteral("walkLimit"), kWalkLimit);
                root.insert(QStringLiteral("enumeratedCount"), windows.size());
                reply.rows = static_cast<quint64>(windows.size());
                reply.bytes = QJsonDocument(root).toJson(QJsonDocument::Indented);
            } catch (...) { failure = std::current_exception(); }
            ::SetThreadDesktop(previous);
        });
        collector.join();
        if (failure) std::rethrow_exception(failure);
        return reply;
    }
    struct ZOrderExportFormatter
    {
        bool operator()(const ZOrderExportValue& value, ks::ui::CompleteExportSink& sink,
            const ks::i18n::SourceTextSnapshot&) const
        {
            const auto payload = collectZOrderExport(value);
            if (payload.desktopError != ERROR_SUCCESS) {
                sink.fail(ks::ui::CompleteExportError::FormatFailed,
                    QStringLiteral("SetThreadDesktop: %1").arg(payload.desktopError)); return false;
            }
            return sink.writeUtf8(QByteArrayView(payload.bytes)) && sink.rowsCompleted(payload.rows);
        }
    };

    class Page;
    constexpr std::size_t kEventIngressLimit = 8192;
    constexpr std::size_t kEventBatchLimit = 256;
    constexpr qint64 kEventSampleIntervalMs = 100;
    struct RawWinEvent
    {
        quint64 sequence = 0, session = 0;
        QDateTime receivedAt;
        DWORD event = 0;
        HWND hwnd = nullptr;
        LONG objectId = 0, childId = 0;
        DWORD tid = 0, nativeTime = 0;
        bool baseline = false;
    };
    struct DroppedWinEvents
    {
        quint64 session = 0, count = 0, first = 0, last = 0;
    };
    struct SnapshotExportValue
    {
        Snapshot snapshot;
        bool rollbackPending = false;
        ks::ui::FieldDocument output, relationships, diagnosis;
        HistoryRoot<RawWinEvent> events;
        HistoryRoot<DroppedWinEvents> drops;
        HistoryRoot<QString> eventLog, operationLog;
        QVector<RawWinEvent> pendingEvents;
        QVector<DroppedWinEvents> pendingDrops;
        DWORD initialPid = 0, initialTid = 0;
        QString initialClass;
        quint64 expectedRows() const
        {
            return 1 + (events ? events->count : 0) + static_cast<quint64>(pendingEvents.size()) +
                (drops ? drops->count : 0) + static_cast<quint64>(pendingDrops.size());
        }
    };
    struct SnapshotExportFormatter
    {
        bool operator()(const SnapshotExportValue& value, ks::ui::CompleteExportSink& sink,
            const ks::i18n::SourceTextSnapshot& frozen) const
        {
            const auto translate = [frozen](const QString& source) { return frozen.sourceText(source); };
            const auto& current = value.snapshot;
            QJsonObject root;
            root.insert(QStringLiteral("schemaVersion"), 2);
            root.insert(QStringLiteral("capturedAt"), current.time.toString(Qt::ISODateWithMs));
            root.insert(QStringLiteral("hwnd"), hwndText(current.hwnd));
            root.insert(QStringLiteral("bandSuccess"), current.band.ok);
            root.insert(QStringLiteral("band"), static_cast<double>(current.band.value));
            root.insert(QStringLiteral("bandName"), bandName(current.band.value));
            root.insert(QStringLiteral("zOrderIndex"), current.z);
            root.insert(QStringLiteral("bandZOrderIndex"), current.bandZ);
            root.insert(QStringLiteral("topMostGroupZOrderIndex"), current.topMostGroupZ);
            root.insert(QStringLiteral("topMostGroupWindowCount"), current.topMostGroupWindowCount);
            root.insert(QStringLiteral("rollbackPending"), value.rollbackPending);
            root.insert(QStringLiteral("relationships"), value.relationships.toPlainText(translate));
            root.insert(QStringLiteral("diagnosis"), value.diagnosis.toPlainText(translate));
            auto raw = historyValues(value.events); raw += value.pendingEvents;
            auto drops = historyValues(value.drops); drops += value.pendingDrops;
            QJsonArray events, lost;
            for (const auto& record : raw) {
                QJsonObject item;
                item.insert(QStringLiteral("sequence"), QString::number(record.sequence));
                item.insert(QStringLiteral("session"), QString::number(record.session));
                item.insert(QStringLiteral("receivedAt"), record.receivedAt.toString(Qt::ISODateWithMs));
                item.insert(QStringLiteral("event"), static_cast<double>(record.event));
                item.insert(QStringLiteral("hwnd"), hwndText(record.hwnd));
                item.insert(QStringLiteral("objectId"), static_cast<int>(record.objectId));
                item.insert(QStringLiteral("childId"), static_cast<int>(record.childId));
                item.insert(QStringLiteral("tid"), static_cast<double>(record.tid));
                item.insert(QStringLiteral("nativeTime"), static_cast<double>(record.nativeTime));
                events.append(item);
            }
            for (const auto& drop : drops) {
                QJsonObject item;
                item.insert(QStringLiteral("session"), QString::number(drop.session));
                item.insert(QStringLiteral("count"), QString::number(drop.count));
                item.insert(QStringLiteral("firstSequence"), QString::number(drop.first));
                item.insert(QStringLiteral("lastSequence"), QString::number(drop.last)); lost.append(item);
            }
            root.insert(QStringLiteral("events"), events); root.insert(QStringLiteral("droppedEvents"), lost);
            root.insert(QStringLiteral("eventLog"), historyValues(value.eventLog).join(QChar::LineFeed));
            root.insert(QStringLiteral("eventTargetPid"), static_cast<double>(value.initialPid));
            root.insert(QStringLiteral("eventTargetTid"), static_cast<double>(value.initialTid));
            root.insert(QStringLiteral("eventTargetClass"), value.initialClass);
            root.insert(QStringLiteral("operationLog"), historyValues(value.operationLog).join(QChar::LineFeed));
            root.insert(QStringLiteral("text"), value.output.toPlainText(translate));
            const QByteArray bytes = QJsonDocument(root).toJson(QJsonDocument::Indented);
            return sink.writeUtf8(QByteArrayView(bytes)) && sink.rowsCompleted(1 + static_cast<quint64>(raw.size()) + static_cast<quint64>(drops.size()));
        }
    };

    struct EventMailbox
    {
        enum class Wake { Idle, Queued, Blocked };
        QMutex mutex;
        std::deque<RawWinEvent> pending;
        QVector<DroppedWinEvents> dropped;
        quint64 nextSequence = 0;
        Wake wake = Wake::Idle;
        bool closed = false;
        const std::shared_ptr<ks::ui::AsyncUiDispatcher> dispatcher;
        Page* const receiver; // Dereferenced only inside dispatcher-gated UI delivery.
        EventMailbox(std::shared_ptr<ks::ui::AsyncUiDispatcher> gate, Page* owner)
            : dispatcher(std::move(gate)), receiver(owner) {}
    };
    struct TrackingRoute
    {
        std::shared_ptr<EventMailbox> mailbox;
        quint64 session = 0;
        std::atomic_bool active{true};
    };
    void postEventDrain(const std::shared_ptr<EventMailbox>& mailbox);
    void queueEvent(const std::shared_ptr<TrackingRoute>& route, RawWinEvent event);

    qint64 eventClockMs()
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
    }
    struct EventReadRequest
    {
        HWND target = nullptr;
        QVector<RawWinEvent> records;
        std::optional<Snapshot> previous;
        FrozenUiTexts texts;
        std::shared_ptr<DesktopValue> desktop;
        qint64 notBefore = 0;
        DWORD initialPid = 0, initialTid = 0;
        QString initialClass;
    };
    struct EventReadReply
    {
        DWORD error = ERROR_SUCCESS;
        bool targetIdentityChanged = false;
        quint64 session = 0;
        std::optional<Snapshot> snapshot;
        QStringList lines;
        qint64 sampledClock = 0;
    };

    EventReadReply collectEventRead(const EventReadRequest& request, const ks::ui::AsyncOperationToken& token)
    {
        EventReadReply reply;
        std::exception_ptr failure;
        std::thread collector([&] {
            const HDESK previous = ::GetThreadDesktop(::GetCurrentThreadId());
            const bool bound = request.desktop && request.desktop->handle && ::SetThreadDesktop(request.desktop->handle);
            if (!bound) {
                reply.error = request.desktop && request.desktop->error != ERROR_SUCCESS ? request.desktop->error : ::GetLastError();
                if (reply.error == ERROR_SUCCESS) reply.error = ERROR_INVALID_HANDLE;
                return;
            }
            workerTexts = &request.texts; workerToken = &token;
            try {
                QVector<RawWinEvent> relevant;
                bool baseline = false;
                for (const auto& record : request.records) {
                    if (token.isCanceled()) break;
                    reply.session = record.session;
                    if (record.baseline) { baseline = true; continue; }
                    const bool related = record.event == EVENT_SYSTEM_FOREGROUND || (record.hwnd != nullptr &&
                        (record.hwnd == request.target || ::GetAncestor(record.hwnd, GA_ROOT) == request.target ||
                         ::GetAncestor(record.hwnd, GA_ROOTOWNER) == request.target));
                    if (!related) continue;
                    relevant.append(record);
                    reply.lines << QStringLiteral("[%1] %2 hwnd=%3 object=%4 child=%5 tid=%6 time=%7")
                        .arg(record.receivedAt.toString(QStringLiteral("HH:mm:ss.zzz")))
                        .arg(winEventName(record.event), hwndText(record.hwnd))
                        .arg(record.objectId).arg(record.childId).arg(record.tid).arg(record.nativeTime);
                }
                if ((baseline || !relevant.isEmpty()) && !token.isCanceled()) {
                    while (!token.isCanceled() && eventClockMs() < request.notBefore)
                        std::this_thread::sleep_for(std::chrono::milliseconds(5));
                    if (!token.isCanceled()) {
                        const Snapshot now = capture(request.target);
                        if (now.valid && (now.pid != request.initialPid || now.tid != request.initialTid ||
                            now.cls != request.initialClass || !sameWindowIdentity(now, request.target))) {
                            reply.targetIdentityChanged = true;
                        } else reply.snapshot = now;
                        reply.sampledClock = eventClockMs();
                        reply.lines << uiText("window.layer.events.sample",
                            "采样 %1；关联事件序号 %2–%3（%4 个相关事件），不是逐事件瞬时状态。")
                            .arg(now.time.toString(QStringLiteral("HH:mm:ss.zzz")))
                            .arg(relevant.isEmpty() ? 0 : relevant.first().sequence)
                            .arg(relevant.isEmpty() ? 0 : relevant.last().sequence).arg(relevant.size());
                        if (request.previous.has_value() && !reply.targetIdentityChanged) {
                            const QStringList changes = diff(*request.previous, now);
                            if (changes.isEmpty()) reply.lines << QStringLiteral("change: <无关键字段变化>");
                            else for (const QString& change : changes) reply.lines << QStringLiteral("change: %1").arg(change);
                        }
                    }
                }
            } catch (...) { failure = std::current_exception(); }
            workerTexts = nullptr; workerToken = nullptr;
            ::SetThreadDesktop(previous);
        });
        collector.join();
        if (failure) std::rethrow_exception(failure);
        return reply;
    }

    QMutex& hookMutex() { static QMutex mutex; return mutex; }
    QHash<quintptr, std::shared_ptr<TrackingRoute>>& hookOwners()
    {
        static QHash<quintptr, std::shared_ptr<TrackingRoute>> owners;
        return owners;
    }

    void CALLBACK winEventProc(HWINEVENTHOOK, DWORD, HWND, LONG, LONG, DWORD, DWORD);

    class Page final : public QWidget
    {
    public:
        explicit Page(HWND target, QWidget* parent = nullptr)
            : QWidget(parent), m_target(target)
        {
            // Keep the original identity boundary while deferring all controls
            // and desktop services until this stable shell is actually visited.
            m_initialTid = ::GetWindowThreadProcessId(m_target, &m_initialPid);
            m_initialClass = className(m_target);
        }

        ~Page() override
        {
            if (!m_initialRequested) return;
            m_exportOperation->close();
            m_eventDispatcher->close();
            m_eventOperation->close();
            { QMutexLocker locker(&m_eventMailbox->mutex); m_eventMailbox->closed = true; }
            m_readOperation->close();
            if (m_rollbackBaseline.has_value())
            {
                restoreOriginalState(false);
            }
            stopTracking();
            // Each immutable history root owns an independent retirement alias.
            // Fields are value documents too; hold their last backing owners in
            // the same retire service before QObject/member destruction.
            replaceReportDocument(m_outputDocument, {});
            replaceReportDocument(m_relationshipDocument, {});
            replaceReportDocument(m_diagnosisDocument, {});
        }

        void drainEventIngress(const std::shared_ptr<EventMailbox>& mailbox)
        {
            if (mailbox != m_eventMailbox) return;
            QVector<RawWinEvent> records;
            QVector<DroppedWinEvents> dropped;
            { QMutexLocker locker(&mailbox->mutex);
              if (mailbox->closed) return;
              if (m_eventOperation->isBusy()) { mailbox->wake = EventMailbox::Wake::Blocked; return; }
              dropped.swap(mailbox->dropped);
              if (!mailbox->pending.empty()) {
                  const quint64 session = mailbox->pending.front().session;
                  while (!mailbox->pending.empty() && records.size() < static_cast<qsizetype>(kEventBatchLimit) &&
                      mailbox->pending.front().session == session) {
                      const bool baseline = mailbox->pending.front().baseline;
                      records.append(std::move(mailbox->pending.front())); mailbox->pending.pop_front();
                      if (baseline) break;
                  }
              }
              mailbox->wake = mailbox->pending.empty() ? EventMailbox::Wake::Idle : EventMailbox::Wake::Blocked;
            }
            // Publish the complete canonical batch before any widget signal can
            // reenter export/STOP/close. Locals must never temporarily hide data.
            QVector<RawWinEvent> accepted;
            for (const auto& record : records) if (!record.baseline) accepted.append(record);
            appendHistory(m_eventArchiveRoot, std::move(accepted));
            appendHistory(m_droppedEventsRoot, dropped);
            QStringList dropLines;
            for (const auto& drop : dropped) {
                dropLines << uiText("window.layer.events.dropped",
                    "事件入口队列溢出：丢弃 %1 条（序号 %2–%3）；原始事件导出保留该计数。")
                    .arg(drop.count).arg(drop.first).arg(drop.last);
            }
            const QPointer<Page> guard(this);
            appendEventLines(dropLines);
            if (!guard) return;
            if (records.isEmpty()) return;
            FrozenUiTexts texts = freezeReadTexts();
            texts.insert(QStringLiteral("window.layer.events.sample"), uiText("window.layer.events.sample",
                "采样 %1；关联事件序号 %2–%3（%4 个相关事件），不是逐事件瞬时状态。"));
            const auto baseline = m_eventBaselines.constFind(records.first().session);
            const EventReadRequest request{ m_target, records,
                baseline != m_eventBaselines.cend() ? std::optional<Snapshot>(baseline.value()) : std::nullopt,
                texts, m_desktop, m_nextEventSampleMs, m_initialPid, m_initialTid, m_initialClass };
            m_eventOperation->submit<EventReadRequest, EventReadReply>(request,
                [](const EventReadRequest& value, const ks::ui::AsyncOperationToken& token) { return collectEventRead(value, token); },
                [this](const EventReadReply& reply, std::uint64_t) {
                    if (reply.sampledClock > 0) m_nextEventSampleMs = reply.sampledClock + kEventSampleIntervalMs;
                    if (reply.targetIdentityChanged) {
                        const QString message = uiText("window.layer.status.identity_changed",
                            "目标 HWND 已失效或已被复用；为避免修改错误窗口，操作已取消。");
                        m_status->setText(message);
                        appendEventLines(reply.lines + QStringList{message});
                        return true;
                    }
                    if (reply.error != ERROR_SUCCESS) {
                        const QString message = uiText("window.layer.status.operation_failed",
                            "%1失败：Win32 错误 %2。请查看“失败原因诊断”页；权限不足时可通过主窗口 UIAccess/Admin 状态按钮恢复。")
                            .arg(QStringLiteral("WinEvent")).arg(reply.error);
                        m_status->setText(message);
                        appendEventLines({message}); return true;
                    }
                    if (reply.snapshot.has_value()) {
                        m_eventBaselines.insert(reply.session, *reply.snapshot);
                        if (m_tracking && m_trackingRoute && reply.session == m_trackingRoute->session) m_eventSnapshot = reply.snapshot;
                    }
                    appendEventLines(reply.lines);
                    return true;
                }, [this](std::exception_ptr) {
                    const QString message = uiText("window.layer.status.operation_failed",
                        "%1失败：Win32 错误 %2。请查看“失败原因诊断”页；权限不足时可通过主窗口 UIAccess/Admin 状态按钮恢复。")
                        .arg(QStringLiteral("WinEvent")).arg(ERROR_GEN_FAILURE);
                    m_status->setText(message); appendEventLines({message});
                });
        }

    protected:
        void showEvent(QShowEvent* event) override
        {
            QWidget::showEvent(event);
            const QPointer<Page> self(this);
            if (!m_initialRequested) {
                m_initialRequested = true;
                const ks::ui::ScopedWidgetThemePreparation themePreparation(this);
                initializePage();
                if (!self) return;
                refresh(uiText("window.layer.status.initial_snapshot", "初始快照"));
                if (!self) return;
            }
            projectVisibleDocuments();
        }

    private:
        enum class LayerAction
        {
            MoveTop,
            MoveBottom,
            MakeTopMost,
            MakeNotTopMost,
            MoveBeforeReference,
            MoveAfterReference,
            MoveUiAccessBand,
            MoveDefaultBand
        };

        void initializePage()
        {
            m_readOperation = std::make_unique<ks::ui::AsyncOperation>(this);
            m_desktop = captureDesktopValue();
            m_exportOperation = std::make_unique<ks::ui::CompleteExportOperation>(this);
            m_exportOperation->setStateChangedCallback([this] {
                const QPointer<Page> guard(this);
                const bool busy = m_exportOperation->isBusy();
                if (m_exportZButton != nullptr) m_exportZButton->setEnabled(!busy);
                if (!guard) return;
                if (m_snapshotExportButton != nullptr) m_snapshotExportButton->setEnabled(!busy);
                if (guard && !busy && m_exportAfterRead && !m_reportBusy) {
                    m_exportAfterRead = false;
                    QTimer::singleShot(0, this, [this] { exportSnapshot(); });
                }
            });
            m_eventOperation = std::make_unique<ks::ui::AsyncOperation>(this);
            m_eventDispatcher = std::make_shared<ks::ui::AsyncUiDispatcher>(this);
            m_eventMailbox = std::make_shared<EventMailbox>(m_eventDispatcher, this);
            m_eventOperation->setStateChangedCallback([this] {
                if (m_eventOperation->isBusy()) return;
                bool post = false;
                { QMutexLocker locker(&m_eventMailbox->mutex);
                  if (!m_eventMailbox->closed && m_eventMailbox->wake == EventMailbox::Wake::Blocked) {
                      m_eventMailbox->wake = EventMailbox::Wake::Queued; post = true;
                  } }
                if (post) postEventDrain(m_eventMailbox);
            });
            buildUi();
            // Hidden WindowDetailDialog tabs perform no desktop-wide query.
        }

        void buildUi()
        {
            auto* root = new QVBoxLayout(this);
            root->setContentsMargins(8, 8, 8, 8);
            auto* warning = new QLabel(
                uiText("window.layer.warning", "Band ID 是标识符，不是线性高度。本页分别展示 Band、Band 内 Z 序和实际命中。"), this);
            warning->setWordWrap(true);
            root->addWidget(warning);

            auto* actions = new QHBoxLayout();
            auto* targetLabel = new QLabel(uiText("window.layer.target", "锁定 HWND: %1").arg(hwndText(m_target)), this);
            actions->addWidget(targetLabel, 1);
            auto* refreshButton = new QPushButton(uiText("window.layer.action.refresh", "刷新"), this);
            auto* delayedButton = new QPushButton(uiText("window.layer.action.delayed_snapshot", "3 秒后快照"), this);
            auto* copyButton = new QPushButton(uiText("window.layer.action.copy", "复制"), this);
            auto* exportButton = new QPushButton(uiText("window.layer.action.export_snapshot", "导出快照"), this);
            auto* exportZButton = new QPushButton(uiText("window.layer.action.export_z_order", "导出完整 Z 序"), this);
            m_trackButton = new QPushButton(uiText("window.layer.action.track_start", "开始事件追踪"), this);
            actions->addWidget(refreshButton);
            actions->addWidget(delayedButton);
            actions->addWidget(copyButton);
            actions->addWidget(exportButton);
            actions->addWidget(exportZButton);
            actions->addWidget(m_trackButton);
            root->addLayout(actions);

            auto* compareRow = new QHBoxLayout();
            auto* compareLabel = new QLabel(uiText("window.layer.compare.hwnd", "对比 HWND:"), this);
            compareRow->addWidget(compareLabel);
            // m_compare：对比句柄输入框，十进制，0x 开头按十六进制（与原解析规则一致），不接受 0。
            m_compare = new ks::ui::NumericValueEdit(this, 10);
            m_compare->setRange(1, ~quint64(0));
            // 逐页引导目标：对比窗口句柄输入框。
            m_compare->setProperty("ks_tour_target", QStringLiteral("ks_window_layer_compare"));
            m_compare->setPlaceholderText(uiText("window.layer.compare.placeholder", "0x104DE 或十进制"));
            auto* pickButton = new QPushButton(uiText("window.layer.action.pick_top_window", "取鼠标下顶层窗口"), this);
            auto* compareButton = new QPushButton(uiText("window.layer.action.compare", "对比"), this);
            auto* delayedCompareButton = new QPushButton(uiText("window.layer.action.delayed_compare", "3 秒后对比"), this);
            compareRow->addWidget(m_compare, 1);
            compareRow->addWidget(pickButton);
            compareRow->addWidget(compareButton);
            compareRow->addWidget(delayedCompareButton);
            root->addLayout(compareRow);

            m_status = new QLabel(this);
            m_status->setWordWrap(true);
            root->addWidget(m_status);

            auto* tabs = new QTabWidget(this);
            m_output = new ks::ui::StructuredFieldView(tabs);
            // 逐页引导目标：层级诊断结果视图。
            m_output->setProperty("ks_tour_target", QStringLiteral("ks_window_layer_output"));
            auto* operationPage = new QWidget(tabs);
            auto* operationLayout = new QVBoxLayout(operationPage);

            auto* zOrderGroup = new QGroupBox(
                uiText("window.layer.operations.z_group", "公开 Z 序操作"), operationPage);
            auto* zOrderGrid = new QGridLayout(zOrderGroup);
            auto* moveTopButton = new QPushButton(uiText("window.layer.action.move_top", "移到当前组最前"), zOrderGroup);
            auto* moveBottomButton = new QPushButton(uiText("window.layer.action.move_bottom", "移到当前组最后"), zOrderGroup);
            auto* topMostButton = new QPushButton(uiText("window.layer.action.make_topmost", "普通置顶"), zOrderGroup);
            auto* notTopMostButton = new QPushButton(uiText("window.layer.action.make_not_topmost", "取消普通置顶"), zOrderGroup);
            auto* beforeReferenceButton = new QPushButton(uiText("window.layer.action.before_reference", "移到对比窗口之前"), zOrderGroup);
            auto* afterReferenceButton = new QPushButton(uiText("window.layer.action.after_reference", "移到对比窗口之后"), zOrderGroup);
            zOrderGrid->addWidget(moveTopButton, 0, 0);
            zOrderGrid->addWidget(moveBottomButton, 0, 1);
            zOrderGrid->addWidget(topMostButton, 1, 0);
            zOrderGrid->addWidget(notTopMostButton, 1, 1);
            zOrderGrid->addWidget(beforeReferenceButton, 2, 0);
            zOrderGrid->addWidget(afterReferenceButton, 2, 1);
            operationLayout->addWidget(zOrderGroup);

            auto* bandGroup = new QGroupBox(
                uiText("window.layer.operations.band_group", "实验性 Window Band 操作"), operationPage);
            auto* bandLayout = new QVBoxLayout(bandGroup);
            auto* bandWarning = new QLabel(
                uiText("window.layer.operations.band_warning", "SetWindowBand 是未公开接口；仅在当前 KSword 令牌带 UIAccess 时尝试，并以 GetWindowBand 回读为准。"),
                bandGroup);
            bandWarning->setWordWrap(true);
            bandLayout->addWidget(bandWarning);
            auto* bandButtons = new QHBoxLayout();
            auto* uiAccessBandButton = new QPushButton(
                uiText("window.layer.action.uiaccess_band", "尝试提升至 UIAccess Band"), bandGroup);
            auto* defaultBandButton = new QPushButton(
                uiText("window.layer.action.default_band", "恢复 DEFAULT Band"), bandGroup);
            bandButtons->addWidget(uiAccessBandButton);
            bandButtons->addWidget(defaultBandButton);
            bandButtons->addStretch(1);
            bandLayout->addLayout(bandButtons);
            operationLayout->addWidget(bandGroup);

            auto* rollbackGroup = new QGroupBox(
                uiText("window.layer.operations.rollback_group", "安全回滚"), operationPage);
            auto* rollbackLayout = new QHBoxLayout(rollbackGroup);
            m_rollbackStatus = new QLabel(
                uiText("window.layer.rollback.idle", "当前没有待确认的层级修改。"), rollbackGroup);
            m_rollbackStatus->setWordWrap(true);
            m_keepButton = new QPushButton(uiText("window.layer.action.keep", "保留修改"), rollbackGroup);
            m_restoreButton = new QPushButton(uiText("window.layer.action.restore", "立即恢复"), rollbackGroup);
            m_keepButton->setEnabled(false);
            m_restoreButton->setEnabled(false);
            rollbackLayout->addWidget(m_rollbackStatus, 1);
            rollbackLayout->addWidget(m_keepButton);
            rollbackLayout->addWidget(m_restoreButton);
            operationLayout->addWidget(rollbackGroup);

            const QFont diagnosticsFixedFont = CodeTextEdit::editorFont();

            m_operationLog = new CodeTextEdit(operationPage);
            static_cast<CodeTextEdit*>(m_operationLog)->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
            m_operationLog->setReadOnly(true);
            m_operationLog->setLineWrapMode(QPlainTextEdit::NoWrap);
            m_operationLog->setFont(diagnosticsFixedFont);
            operationLayout->addWidget(m_operationLog, 1);

            m_relationships = new ks::ui::StructuredFieldView(tabs);
            m_relationships->setPresentation(ks::ui::StructuredFieldView::Presentation::Tree);
            m_diagnostics = new ks::ui::StructuredFieldView(tabs);
            m_events = new CodeTextEdit(tabs);
            m_events->setMaximumBlockCount(kEventBlockLimit);
            for (QPlainTextEdit* edit : { m_events })
            {
                static_cast<CodeTextEdit*>(edit)->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
                edit->setReadOnly(true);
                edit->setLineWrapMode(QPlainTextEdit::NoWrap);
                edit->setFont(diagnosticsFixedFont);
            }
            tabs->addTab(m_output, uiText("window.layer.tab.snapshot", "快照 / 对比"));
            tabs->addTab(operationPage, uiText("window.layer.tab.operations", "层级操作"));
            tabs->addTab(m_relationships, uiText("window.layer.tab.relationships", "Owner / Popup 关系"));
            tabs->addTab(m_diagnostics, uiText("window.layer.tab.diagnostics", "失败原因诊断"));
            tabs->addTab(m_events, uiText("window.layer.tab.events", "事件时间线"));
            root->addWidget(tabs, 1);

            m_rollbackTimer = new QTimer(this);
            m_rollbackTimer->setInterval(1000);
            connect(m_rollbackTimer, &QTimer::timeout, this, [this]() {
                if (!m_rollbackBaseline.has_value())
                {
                    m_rollbackTimer->stop();
                    return;
                }
                --m_rollbackSecondsRemaining;
                if (m_rollbackSecondsRemaining <= 0)
                {
                    restoreOriginalState(true);
                    return;
                }
                updateRollbackUi();
            });

            // These bindings keep an already-open diagnostic page coherent
            // when the application language changes at runtime.
            bindUiText(warning, "window.layer.warning", "Band ID 是标识符，不是线性高度。本页分别展示 Band、Band 内 Z 序和实际命中。");
            bindUiText(refreshButton, "window.layer.action.refresh", "刷新");
            bindUiText(delayedButton, "window.layer.action.delayed_snapshot", "3 秒后快照");
            bindUiText(copyButton, "window.layer.action.copy", "复制");
            m_snapshotExportButton = exportButton;
            bindUiText(exportButton, "window.layer.action.export_snapshot", "导出快照");
            m_exportZButton = exportZButton;
            bindUiText(exportZButton, "window.layer.action.export_z_order", "导出完整 Z 序");
            bindUiText(pickButton, "window.layer.action.pick_top_window", "取鼠标下顶层窗口");
            bindUiText(compareButton, "window.layer.action.compare", "对比");
            bindUiText(delayedCompareButton, "window.layer.action.delayed_compare", "3 秒后对比");
            bindUiText(compareLabel, "window.layer.compare.hwnd", "对比 HWND:");
            bindUiText(zOrderGroup, "window.layer.operations.z_group", "公开 Z 序操作");
            bindUiText(moveTopButton, "window.layer.action.move_top", "移到当前组最前");
            bindUiText(moveBottomButton, "window.layer.action.move_bottom", "移到当前组最后");
            bindUiText(topMostButton, "window.layer.action.make_topmost", "普通置顶");
            bindUiText(notTopMostButton, "window.layer.action.make_not_topmost", "取消普通置顶");
            bindUiText(beforeReferenceButton, "window.layer.action.before_reference", "移到对比窗口之前");
            bindUiText(afterReferenceButton, "window.layer.action.after_reference", "移到对比窗口之后");
            bindUiText(bandGroup, "window.layer.operations.band_group", "实验性 Window Band 操作");
            bindUiText(bandWarning, "window.layer.operations.band_warning", "SetWindowBand 是未公开接口；仅在当前 KSword 令牌带 UIAccess 时尝试，并以 GetWindowBand 回读为准。");
            bindUiText(uiAccessBandButton, "window.layer.action.uiaccess_band", "尝试提升至 UIAccess Band");
            bindUiText(defaultBandButton, "window.layer.action.default_band", "恢复 DEFAULT Band");
            bindUiText(rollbackGroup, "window.layer.operations.rollback_group", "安全回滚");
            bindUiText(m_keepButton, "window.layer.action.keep", "保留修改");
            bindUiText(m_restoreButton, "window.layer.action.restore", "立即恢复");
            ks::i18n::LanguageManager::instance().bindPlaceholder(
                m_compare, QStringLiteral("window.layer.compare.placeholder"), QStringLiteral("0x104DE 或十进制"));
            ks::i18n::LanguageManager::instance().bindTab(
                tabs, m_output, QStringLiteral("window.layer.tab.snapshot"), QStringLiteral("快照 / 对比"));
            ks::i18n::LanguageManager::instance().bindTab(
                tabs, operationPage, QStringLiteral("window.layer.tab.operations"), QStringLiteral("层级操作"));
            ks::i18n::LanguageManager::instance().bindTab(
                tabs, m_relationships, QStringLiteral("window.layer.tab.relationships"), QStringLiteral("Owner / Popup 关系"));
            ks::i18n::LanguageManager::instance().bindTab(
                tabs, m_diagnostics, QStringLiteral("window.layer.tab.diagnostics"), QStringLiteral("失败原因诊断"));
            ks::i18n::LanguageManager::instance().bindTab(
                tabs, m_events, QStringLiteral("window.layer.tab.events"), QStringLiteral("事件时间线"));
            m_tabs = tabs;
            connect(tabs, &QTabWidget::currentChanged, this, [this](int) { projectVisibleDocuments(); });
            updateTrackButtonText();

            connect(refreshButton, &QPushButton::clicked, this, [this]() { refresh(uiText("window.layer.status.manual_refresh", "手动刷新")); });
            connect(delayedButton, &QPushButton::clicked, this, [this, delayedButton]() {
                delayedButton->setEnabled(false);
                m_status->setText(uiText("window.layer.status.delayed_snapshot", "3 秒后抓取；现在回到输入框并让候选框出现。"));
                QTimer::singleShot(3000, this, [this, delayedButton]() {
                    refresh(uiText("window.layer.status.delayed_snapshot_complete", "延迟快照"));
                    delayedButton->setEnabled(true);
                    QApplication::beep();
                });
            });
            connect(copyButton, &QPushButton::clicked, this, [this]() {
                QApplication::clipboard()->setText(m_outputDocument.toPlainText(true));
                m_status->setText(uiText("window.layer.status.copied", "已复制。"));
            });
            connect(exportButton, &QPushButton::clicked, this, [this]() { exportSnapshot(); });
            connect(exportZButton, &QPushButton::clicked, this, [this]() { exportZOrder(); });
            connect(m_trackButton, &QPushButton::clicked, this, [this]() {
                m_tracking ? stopTracking() : startTracking();
            });
            connect(pickButton, &QPushButton::clicked, this, [this]() {
                const QPoint qpoint = QCursor::pos();
                POINT point{ qpoint.x(), qpoint.y() };
                HWND hwnd = ::WindowFromPoint(point);
                const HWND root = hwnd != nullptr ? ::GetAncestor(hwnd, GA_ROOT) : nullptr;
                if (root != nullptr) hwnd = root;
                if (hwnd != nullptr) m_compare->setText(hwndText(hwnd));
            });
            connect(compareButton, &QPushButton::clicked, this, [this]() { compareNow(); });
            connect(delayedCompareButton, &QPushButton::clicked, this, [this, delayedCompareButton]() {
                delayedCompareButton->setEnabled(false);
                m_status->setText(uiText("window.layer.status.delayed_compare", "3 秒后对比；请恢复待测遮挡状态。"));
                QTimer::singleShot(3000, this, [this, delayedCompareButton]() {
                    compareNow();
                    delayedCompareButton->setEnabled(true);
                    QApplication::beep();
                });
            });
            connect(moveTopButton, &QPushButton::clicked, this, [this]() { applyLayerAction(LayerAction::MoveTop); });
            connect(moveBottomButton, &QPushButton::clicked, this, [this]() { applyLayerAction(LayerAction::MoveBottom); });
            connect(topMostButton, &QPushButton::clicked, this, [this]() { applyLayerAction(LayerAction::MakeTopMost); });
            connect(notTopMostButton, &QPushButton::clicked, this, [this]() { applyLayerAction(LayerAction::MakeNotTopMost); });
            connect(beforeReferenceButton, &QPushButton::clicked, this, [this]() { applyLayerAction(LayerAction::MoveBeforeReference); });
            connect(afterReferenceButton, &QPushButton::clicked, this, [this]() { applyLayerAction(LayerAction::MoveAfterReference); });
            connect(uiAccessBandButton, &QPushButton::clicked, this, [this]() { applyLayerAction(LayerAction::MoveUiAccessBand); });
            connect(defaultBandButton, &QPushButton::clicked, this, [this]() { applyLayerAction(LayerAction::MoveDefaultBand); });
            connect(m_keepButton, &QPushButton::clicked, this, [this]() { keepCurrentState(); });
            connect(m_restoreButton, &QPushButton::clicked, this, [this]() { restoreOriginalState(true); });
        }

        QString actionText(const LayerAction action) const
        {
            switch (action)
            {
            case LayerAction::MoveTop:
                return uiText("window.layer.action.move_top", "移到当前组最前");
            case LayerAction::MoveBottom:
                return uiText("window.layer.action.move_bottom", "移到当前组最后");
            case LayerAction::MakeTopMost:
                return uiText("window.layer.action.make_topmost", "普通置顶");
            case LayerAction::MakeNotTopMost:
                return uiText("window.layer.action.make_not_topmost", "取消普通置顶");
            case LayerAction::MoveBeforeReference:
                return uiText("window.layer.action.before_reference", "移到对比窗口之前");
            case LayerAction::MoveAfterReference:
                return uiText("window.layer.action.after_reference", "移到对比窗口之后");
            case LayerAction::MoveUiAccessBand:
                return uiText("window.layer.action.uiaccess_band", "尝试提升至 UIAccess Band");
            case LayerAction::MoveDefaultBand:
                return uiText("window.layer.action.default_band", "恢复 DEFAULT Band");
            }
            return QStringLiteral("<unknown>");
        }

        void appendOperationLog(const QStringList& lines)
        {
            if (m_operationLog == nullptr)
            {
                return;
            }
            const QString block = lines.join(QChar::LineFeed) + QStringLiteral("\n");
            appendHistory(m_operationLogRoot, QVector<QString>{block});
            m_operationLog->appendPlainText(block);
        }

        void invalidateRead()
        {
            ++m_readRevision;
            m_reportBusy = false;
            m_analysisCoherent = false;
            m_readOperation->cancel();
        }

        void projectVisibleDocuments()
        {
            if (!isVisible() || m_tabs == nullptr) return;
            QWidget* current = m_tabs->currentWidget();
            if (current == m_events && m_eventsDirty) {
                m_eventsDirty = false;
                m_events->setPlainText(historyTail(m_eventLogRoot, kEventBlockLimit).join(QChar::LineFeed));
                return;
            }
            if (current == m_output && m_outputDirty) {
                m_outputDirty = false; m_output->setDocument(m_outputDocument);
            } else if (current == m_relationships && m_relationshipsDirty) {
                m_relationshipsDirty = false; m_relationships->setDocument(m_relationshipDocument);
            } else if (current == m_diagnostics && m_diagnosticsDirty) {
                m_diagnosticsDirty = false; m_diagnostics->setDocument(m_diagnosisDocument);
            }
        }

        void appendEventLines(const QStringList& lines)
        {
            if (lines.isEmpty()) return;
            appendHistory(m_eventLogRoot, lines);
            m_eventsDirty = true;
            projectVisibleDocuments();
        }

        static void replaceReportDocument(ks::ui::FieldDocument& destination,
            const ks::ui::FieldDocument& document)
        {
            auto previous = std::make_shared<const ks::ui::FieldDocument>(destination);
            const auto retired = ks::ui::RetainCompleteExportSnapshot(previous);
            previous.reset();
            destination = document;
        }

        void publishOutput(const ks::ui::FieldDocument& document)
        {
            replaceReportDocument(m_outputDocument, document); m_outputDirty = true;
            projectVisibleDocuments();
        }

        void submitRead(ReadKind kind, const QString& reason, HWND other = nullptr,
            std::optional<Snapshot> seed = std::nullopt)
        {
            const auto revision = ++m_readRevision;
            m_reportBusy = true;
            m_analysisCoherent = false;
            const ReadRequest request{ m_target, other, m_initialPid, m_initialTid, m_initialClass,
                kind, seed, reason, freezeReadTexts(), m_desktop };
            if (kind != ReadKind::Analysis) m_status->setText(ks::i18n::sourceText(QStringLiteral("正在读取")));
            m_readOperation->submit<ReadRequest, ReadReply>(request,
                [](const ReadRequest& value, const ks::ui::AsyncOperationToken& token) { return collectRead(value, token); },
                [this, revision, kind, reason](const ReadReply& reply, std::uint64_t) {
                    if (revision != m_readRevision) return true;
                    m_reportBusy = false;
                    if (reply.invalidCompare) {
                        m_exportAfterRead = false; m_pendingSnapshotPath.clear();
                        m_status->setText(uiText("window.layer.status.invalid_compare_target", "对比 HWND 无效或已销毁。"));
                        return true;
                    }
                    if (reply.error != ERROR_SUCCESS) {
                        m_exportAfterRead = false; m_pendingSnapshotPath.clear();
                        m_status->setText(uiText("window.layer.status.operation_failed",
                            "%1失败：Win32 错误 %2。请查看“失败原因诊断”页；权限不足时可通过主窗口 UIAccess/Admin 状态按钮恢复。")
                            .arg(reason).arg(reply.error));
                        return true;
                    }
                    QThreadPool::globalInstance()->start([relationships = std::move(m_relationshipDocument),
                        diagnosis = std::move(m_diagnosisDocument)] {});
                    replaceReportDocument(m_relationshipDocument, reply.relationships); m_relationshipsDirty = true;
                    replaceReportDocument(m_diagnosisDocument, reply.diagnosis); m_diagnosticsDirty = true;
                    m_analysisCoherent = true;
                    if (kind != ReadKind::Analysis) {
                        m_current = reply.snapshot; replaceReportDocument(m_outputDocument, reply.output); m_outputDirty = true;
                    }
                    const QPointer<Page> guard(this);
                    projectVisibleDocuments();
                    if (!guard || revision != m_readRevision) return true;
                    if (kind != ReadKind::Analysis) m_status->setText(kind == ReadKind::Compare
                        ? uiText("window.layer.status.compare_complete", "A/B 对比完成。")
                        : uiText("window.layer.status.completed", "%1完成：%2").arg(reason,
                            reply.snapshot.time.toString(QStringLiteral("HH:mm:ss.zzz"))));
                    if (m_exportAfterRead) {
                        m_exportAfterRead = false;
                        QTimer::singleShot(0, this, [this] { exportSnapshot(); });
                    }
                    return true;
                }, [this, revision, reason](std::exception_ptr) {
                    if (revision == m_readRevision) {
                        m_reportBusy = false; m_exportAfterRead = false; m_pendingSnapshotPath.clear();
                        m_status->setText(uiText("window.layer.status.operation_failed",
                        "%1失败：Win32 错误 %2。请查看“失败原因诊断”页；权限不足时可通过主窗口 UIAccess/Admin 状态按钮恢复。")
                        .arg(reason).arg(ERROR_GEN_FAILURE));
                    }
                });
        }

        void updateAnalysisViews(const Snapshot& snapshot)
        {
            submitRead(ReadKind::Analysis, QStringLiteral("Snapshot"), nullptr, snapshot);
        }

        void refresh(const QString& reason)
        {
            submitRead(ReadKind::Refresh, reason);
        }

        void compareNow()
        {
            const std::optional<HWND> other = hwndFromEdit(m_compare);
            if (!other.has_value()) {
                m_status->setText(uiText("window.layer.status.invalid_compare_target", "对比 HWND 无效或已销毁。")); return;
            }
            submitRead(ReadKind::Compare, uiText("window.layer.status.compare_complete", "A/B 对比完成。"), *other);
        }

        bool validateMutationTarget(const Snapshot& snapshot)
        {
            if (!snapshot.valid || snapshot.pid != m_initialPid || snapshot.tid != m_initialTid || snapshot.cls != m_initialClass)
            {
                const QString message = uiText(
                    "window.layer.status.identity_changed",
                    "目标 HWND 已失效或已被复用；为避免修改错误窗口，操作已取消。");
                m_status->setText(message);
                QMessageBox::warning(
                    this,
                    uiText("window.layer.operation.blocked_title", "层级操作已阻止"),
                    message);
                return false;
            }
            if (hasStyleFlag(snapshot, WS_CHILD))
            {
                const QString message = uiText(
                    "window.layer.status.child_mutation_blocked",
                    "当前目标是子窗口。本页只对顶层窗口开放层级写操作，以免破坏父子窗口消息和布局关系。");
                m_status->setText(message);
                QMessageBox::warning(
                    this,
                    uiText("window.layer.operation.blocked_title", "层级操作已阻止"),
                    message);
                return false;
            }

            const TokenInfo inspector = tokenInfo(::GetCurrentProcessId());
            const QString inspectorDesktop = ks::window::layerdiag::objectName(
                ::GetThreadDesktop(::GetCurrentThreadId()));
            if (snapshot.token.sessionKnown && inspector.sessionKnown && snapshot.token.sessionId != inspector.sessionId)
            {
                const QString message = uiText(
                    "window.layer.status.session_mismatch",
                    "目标与 KSword 不在同一 Session，层级操作已取消。");
                m_status->setText(message);
                QMessageBox::warning(this, uiText("window.layer.operation.blocked_title", "层级操作已阻止"), message);
                return false;
            }
            if (!snapshot.desktop.isEmpty() && !inspectorDesktop.isEmpty() && snapshot.desktop != inspectorDesktop)
            {
                const QString message = uiText(
                    "window.layer.status.desktop_mismatch",
                    "目标与 KSword 不在同一 Desktop，层级操作已取消。");
                m_status->setText(message);
                QMessageBox::warning(this, uiText("window.layer.operation.blocked_title", "层级操作已阻止"), message);
                return false;
            }
            return true;
        }

        std::optional<Snapshot> referenceSnapshot() const
        {
            const std::optional<HWND> reference = hwndFromEdit(m_compare);
            if (!reference.has_value() || *reference == m_target || ::IsWindow(*reference) == FALSE)
            {
                return std::nullopt;
            }
            return capture(*reference);
        }

        bool validateReference(const Snapshot& target, const Snapshot& reference)
        {
            if (!reference.valid || hasStyleFlag(reference, WS_CHILD))
            {
                return false;
            }
            if (target.token.sessionKnown && reference.token.sessionKnown && target.token.sessionId != reference.token.sessionId)
            {
                return false;
            }
            if (!target.desktop.isEmpty() && !reference.desktop.isEmpty() && target.desktop != reference.desktop)
            {
                return false;
            }
            if (target.band.ok && reference.band.ok && target.band.value != reference.band.value)
            {
                return false;
            }
            return true;
        }

        void applyLayerAction(const LayerAction action)
        {
            invalidateRead();
            const Snapshot before = capture(m_target);
            if (!validateMutationTarget(before))
            {
                updateAnalysisViews(before);
                return;
            }

            std::optional<Snapshot> reference;
            if (action == LayerAction::MoveBeforeReference || action == LayerAction::MoveAfterReference)
            {
                reference = referenceSnapshot();
                if (!reference.has_value() || !validateReference(before, *reference))
                {
                    const QString message = uiText(
                        "window.layer.status.invalid_relative_target",
                        "相对排序要求有效的另一个顶层窗口，并且两个窗口必须位于同一 Session、Desktop 和 Window Band。");
                    m_status->setText(message);
                    QMessageBox::warning(this, uiText("window.layer.operation.blocked_title", "层级操作已阻止"), message);
                    return;
                }
            }

            const bool bandAction = action == LayerAction::MoveUiAccessBand || action == LayerAction::MoveDefaultBand;
            if (bandAction)
            {
                const TokenInfo inspector = tokenInfo(::GetCurrentProcessId());
                if (!(inspector.uiAccessKnown && inspector.uiAccess))
                {
                    const QString message = uiText(
                        "window.layer.status.uiaccess_required",
                        "UIAccess Band 操作要求当前 KSword 令牌带 TokenUIAccess。请点击主窗口 UIAccess 状态按钮完成重启后再试。");
                    m_status->setText(message);
                    QMessageBox::warning(
                        this,
                        uiText("window.layer.operation.uiaccess_required_title", "需要 UIAccess"),
                        message);
                    updateAnalysisViews(before);
                    return;
                }
                const QMessageBox::StandardButton confirmation = QMessageBox::warning(
                    this,
                    uiText("window.layer.operation.experimental_title", "实验性 Window Band 操作"),
                    uiText(
                        "window.layer.operation.experimental_message",
                        "SetWindowBand 是未公开接口，系统可能拒绝、忽略或在后续版本改变行为。操作成功后将在 10 秒内自动恢复，除非点击“保留修改”。\n\n继续吗？"),
                    QMessageBox::Yes | QMessageBox::No,
                    QMessageBox::No);
                if (confirmation != QMessageBox::Yes)
                {
                    return;
                }
            }

            bool apiOk = false;
            DWORD apiError = ERROR_SUCCESS;
            if (bandAction)
            {
                const DWORD requestedBand = action == LayerAction::MoveUiAccessBand
                    ? kWindowBandUiAccess
                    : kWindowBandDefault;
                const HWND insertAfter = action == LayerAction::MoveUiAccessBand ? HWND_TOPMOST : HWND_NOTOPMOST;
                const BandWriteResult result = writeBand(m_target, insertAfter, requestedBand);
                apiOk = result.ok;
                apiError = result.error;
            }
            else
            {
                HWND insertAfter = HWND_TOP;
                switch (action)
                {
                case LayerAction::MoveTop:
                    insertAfter = HWND_TOP;
                    break;
                case LayerAction::MoveBottom:
                    insertAfter = HWND_BOTTOM;
                    break;
                case LayerAction::MakeTopMost:
                    insertAfter = HWND_TOPMOST;
                    break;
                case LayerAction::MakeNotTopMost:
                    insertAfter = HWND_NOTOPMOST;
                    break;
                case LayerAction::MoveBeforeReference:
                {
                    const HWND previous = ::GetWindow(reference->hwnd, GW_HWNDPREV);
                    if (previous != nullptr && previous != m_target)
                    {
                        insertAfter = previous;
                    }
                    else
                    {
                        insertAfter = hasExStyleFlag(*reference, WS_EX_TOPMOST) ? HWND_TOPMOST : HWND_TOP;
                    }
                    break;
                }
                case LayerAction::MoveAfterReference:
                    insertAfter = reference->hwnd;
                    break;
                case LayerAction::MoveUiAccessBand:
                case LayerAction::MoveDefaultBand:
                    break;
                }

                ::SetLastError(ERROR_SUCCESS);
                apiOk = ::SetWindowPos(
                    m_target,
                    insertAfter,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS) != FALSE;
                apiError = apiOk ? ERROR_SUCCESS : ::GetLastError();
            }

            if (!apiOk)
            {
                const QString failure = uiText(
                    "window.layer.status.operation_failed",
                    "%1失败：Win32 错误 %2。请查看“失败原因诊断”页；权限不足时可通过主窗口 UIAccess/Admin 状态按钮恢复。")
                    .arg(actionText(action), errorText(apiError));
                appendOperationLog({
                    QStringLiteral("[%1] %2").arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss.zzz")), actionText(action)),
                    failure
                });
                m_status->setText(failure);
                QMessageBox::warning(this, uiText("window.layer.operation.failed_title", "层级操作失败"), failure);
                updateAnalysisViews(before);
                return;
            }

            if (!m_rollbackBaseline.has_value())
            {
                m_rollbackBaseline = before;
            }
            m_rollbackSecondsRemaining = kRollbackSeconds;
            m_rollbackTimer->start();
            updateRollbackUi();
            m_status->setText(uiText(
                "window.layer.status.operation_submitted",
                "%1请求已提交；正在等待系统回读，未确认时将在 %2 秒后自动恢复。")
                .arg(actionText(action))
                .arg(kRollbackSeconds));

            const HWND referenceHwnd = reference.has_value() ? reference->hwnd : nullptr;
            QTimer::singleShot(200, this, [this, action, before, referenceHwnd]() {
                verifyLayerAction(action, before, referenceHwnd);
            });
        }

        void verifyLayerAction(
            const LayerAction action,
            const Snapshot& before,
            HWND referenceHwnd,
            int attempt = 0)
        {
            invalidateRead();
            const Snapshot after = capture(m_target);
            m_current = after;
            publishOutput(snapshotDocument(after, m_initialPid, m_initialTid, m_initialClass));
            updateAnalysisViews(after);

            bool verified = false;
            QString expectation;
            switch (action)
            {
            case LayerAction::MoveTop:
                verified = after.topMostGroupZ == 0;
                expectation = uiText("window.layer.verify.move_top", "当前 Band/TopMost 组内 Z index 为 0");
                break;
            case LayerAction::MoveBottom:
                verified = after.topMostGroupZ >= 0 && after.topMostGroupWindowCount > 0 &&
                    after.topMostGroupZ == after.topMostGroupWindowCount - 1;
                expectation = uiText("window.layer.verify.move_bottom", "位于当前 Band/TopMost 组末端");
                break;
            case LayerAction::MakeTopMost:
                verified = hasExStyleFlag(after, WS_EX_TOPMOST);
                expectation = QStringLiteral("WS_EX_TOPMOST=1");
                break;
            case LayerAction::MakeNotTopMost:
                verified = !hasExStyleFlag(after, WS_EX_TOPMOST);
                expectation = QStringLiteral("WS_EX_TOPMOST=0");
                break;
            case LayerAction::MoveBeforeReference:
            {
                const Snapshot reference = capture(referenceHwnd);
                verified = reference.valid && after.z >= 0 && reference.z >= 0 && after.z < reference.z;
                expectation = uiText("window.layer.verify.before_reference", "目标位于对比窗口之前");
                break;
            }
            case LayerAction::MoveAfterReference:
            {
                const Snapshot reference = capture(referenceHwnd);
                verified = reference.valid && after.z >= 0 && reference.z >= 0 && after.z > reference.z;
                expectation = uiText("window.layer.verify.after_reference", "目标位于对比窗口之后");
                break;
            }
            case LayerAction::MoveUiAccessBand:
                verified = after.band.ok && after.band.value == kWindowBandUiAccess;
                expectation = QStringLiteral("Band=ZBID_UIACCESS(2)");
                break;
            case LayerAction::MoveDefaultBand:
                verified = after.band.ok && after.band.value == kWindowBandDefault;
                expectation = QStringLiteral("Band=ZBID_DEFAULT(0)");
                break;
            }

            if (!verified && attempt < 2 && sameWindowIdentity(before, m_target))
            {
                QTimer::singleShot(350 * (attempt + 1), this, [this, action, before, referenceHwnd, attempt]() {
                    verifyLayerAction(action, before, referenceHwnd, attempt + 1);
                });
                return;
            }

            QStringList lines;
            lines << QStringLiteral("[%1] %2")
                .arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss.zzz")), actionText(action));
            lines << uiText("window.layer.operation.api_accepted", "API 请求：已接受");
            lines << uiText("window.layer.operation.expectation", "验证条件：%1").arg(expectation);
            lines << uiText("window.layer.operation.readback", "回读：Band=%1，Z=%2，BandZ=%3/%4，GroupZ=%5/%6，TopMost=%7")
                .arg(after.band.ok ? QStringLiteral("%1(%2)").arg(bandName(after.band.value)).arg(after.band.value) : QStringLiteral("<failed>"))
                .arg(after.z)
                .arg(after.bandZ)
                .arg(after.bandWindowCount)
                .arg(after.topMostGroupZ)
                .arg(after.topMostGroupWindowCount)
                .arg(yesNo(hasExStyleFlag(after, WS_EX_TOPMOST)));
            lines << (verified
                ? uiText("window.layer.operation.verified", "结果：回读验证通过")
                : uiText("window.layer.operation.not_verified", "结果：API 已接受，但回读未满足预期；目标进程或系统策略可能立即重写了层级。"));
            const QStringList changes = diff(before, after);
            if (changes.isEmpty())
            {
                lines << uiText("window.layer.operation.no_changes", "关键字段变化：无");
            }
            else
            {
                lines << uiText("window.layer.operation.changes", "关键字段变化：");
                for (const QString& change : changes)
                {
                    lines << QStringLiteral("  %1").arg(change);
                }
            }
            appendOperationLog(lines);
            m_status->setText(verified
                ? uiText("window.layer.status.operation_verified", "%1已通过系统回读验证；请保留或等待自动恢复。").arg(actionText(action))
                : uiText("window.layer.status.operation_not_verified", "%1未通过系统回读验证；请查看操作日志和失败原因诊断。").arg(actionText(action)));
        }

        void updateRollbackUi()
        {
            const bool pending = m_rollbackBaseline.has_value();
            if (m_keepButton != nullptr)
            {
                m_keepButton->setEnabled(pending);
            }
            if (m_restoreButton != nullptr)
            {
                m_restoreButton->setEnabled(pending);
            }
            if (m_rollbackStatus == nullptr)
            {
                return;
            }
            if (!pending)
            {
                m_rollbackStatus->setText(uiText("window.layer.rollback.idle", "当前没有待确认的层级修改。"));
                return;
            }
            m_rollbackStatus->setText(uiText(
                "window.layer.rollback.pending",
                "%1 秒后自动恢复到操作前状态；连续操作仍回到第一次修改前的状态。")
                .arg(m_rollbackSecondsRemaining));
        }

        void keepCurrentState()
        {
            if (!m_rollbackBaseline.has_value())
            {
                return;
            }
            m_rollbackBaseline.reset();
            m_rollbackTimer->stop();
            m_rollbackSecondsRemaining = 0;
            updateRollbackUi();
            const QString message = uiText("window.layer.status.changes_kept", "已保留当前层级修改，并取消自动恢复。");
            appendOperationLog({ QStringLiteral("[%1] %2")
                .arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss.zzz")), message) });
            m_status->setText(message);
        }

        void restoreOriginalState(const bool notify)
        {
            invalidateRead();
            if (!m_rollbackBaseline.has_value())
            {
                return;
            }

            const Snapshot baseline = *m_rollbackBaseline;
            m_rollbackBaseline.reset();
            if (m_rollbackTimer != nullptr)
            {
                m_rollbackTimer->stop();
            }
            m_rollbackSecondsRemaining = 0;
            updateRollbackUi();

            if (!sameWindowIdentity(baseline, m_target))
            {
                if (notify)
                {
                    const QString message = uiText(
                        "window.layer.status.rollback_identity_changed",
                        "自动恢复已取消：目标 HWND 已销毁或被复用，继续写入可能影响错误窗口。");
                    appendOperationLog({ message });
                    m_status->setText(message);
                    QMessageBox::warning(this, uiText("window.layer.rollback.failed_title", "层级恢复失败"), message);
                }
                return;
            }

            BandWriteResult bandResult;
            if (baseline.band.ok)
            {
                const HWND bandInsertAfter = hasExStyleFlag(baseline, WS_EX_TOPMOST) ? HWND_TOPMOST : HWND_NOTOPMOST;
                bandResult = writeBand(m_target, bandInsertAfter, baseline.band.value);
            }

            const bool originallyTopMost = hasExStyleFlag(baseline, WS_EX_TOPMOST);
            ::SetLastError(ERROR_SUCCESS);
            const BOOL groupResult = ::SetWindowPos(
                m_target,
                originallyTopMost ? HWND_TOPMOST : HWND_NOTOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            const DWORD groupError = groupResult != FALSE ? ERROR_SUCCESS : ::GetLastError();

            BOOL positionResult = groupResult;
            DWORD positionError = groupError;
            bool previousStillCompatible = false;
            if (baseline.previous != nullptr && baseline.previous != m_target && ::IsWindow(baseline.previous) != FALSE)
            {
                const BandResult previousBand = readBand(baseline.previous);
                const LongPtrResult previousExStyle = readLongPtr(baseline.previous, GWL_EXSTYLE);
                const bool previousTopMost = previousExStyle.ok && (previousExStyle.value & WS_EX_TOPMOST) != 0;
                previousStillCompatible =
                    (!baseline.band.ok || (previousBand.ok && previousBand.value == baseline.band.value)) &&
                    previousTopMost == originallyTopMost;
            }
            if (previousStillCompatible)
            {
                ::SetLastError(ERROR_SUCCESS);
                positionResult = ::SetWindowPos(
                    m_target,
                    baseline.previous,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
                positionError = positionResult != FALSE ? ERROR_SUCCESS : ::GetLastError();
            }

            if (!notify)
            {
                return;
            }

            QTimer::singleShot(150, this, [this, baseline, bandResult, groupError, positionError, previousStillCompatible]() {
                invalidateRead();
                const Snapshot restored = capture(m_target);
                m_current = restored;
                publishOutput(snapshotDocument(restored, m_initialPid, m_initialTid, m_initialClass));
                updateAnalysisViews(restored);
                const bool bandRestored = !baseline.band.ok || (restored.band.ok && restored.band.value == baseline.band.value);
                const bool topMostRestored = hasExStyleFlag(restored, WS_EX_TOPMOST) == hasExStyleFlag(baseline, WS_EX_TOPMOST);
                const bool zRestored = restored.topMostGroupZ == baseline.topMostGroupZ ||
                    (previousStillCompatible && restored.previous == baseline.previous) || restored.z == baseline.z;
                const bool restoredOk = bandRestored && topMostRestored && zRestored;

                QStringList lines;
                lines << QStringLiteral("[%1] %2")
                    .arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss.zzz")),
                         uiText("window.layer.rollback.log_title", "恢复操作前层级"));
                if (baseline.band.ok)
                {
                    lines << uiText("window.layer.rollback.band_result", "Band 恢复请求：%1，错误=%2")
                        .arg(bandResult.ok ? QStringLiteral("accepted") : QStringLiteral("failed"), errorText(bandResult.error));
                }
                lines << uiText("window.layer.rollback.position_result", "TopMost/Z 序恢复错误：group=%1，position=%2")
                    .arg(errorText(groupError), errorText(positionError));
                lines << (restoredOk
                    ? uiText("window.layer.rollback.verified", "恢复结果：回读验证通过")
                    : uiText("window.layer.rollback.not_verified", "恢复结果：未完全回到原始层级，请检查目标进程是否自行重排窗口。"));
                appendOperationLog(lines);
                m_status->setText(restoredOk
                    ? uiText("window.layer.status.rollback_complete", "已恢复到操作前层级。")
                    : uiText("window.layer.status.rollback_incomplete", "恢复请求已执行，但回读未完全匹配原状态。"));
            });
        }

        std::shared_ptr<const SnapshotExportValue> captureSnapshotExport() const
        {
            auto value = std::make_shared<SnapshotExportValue>();
            value->snapshot = *m_current; value->rollbackPending = m_rollbackBaseline.has_value();
            value->output = m_outputDocument; value->relationships = m_relationshipDocument; value->diagnosis = m_diagnosisDocument;
            value->events = m_eventArchiveRoot; value->drops = m_droppedEventsRoot;
            value->eventLog = m_eventLogRoot; value->operationLog = m_operationLogRoot;
            value->initialPid = m_initialPid; value->initialTid = m_initialTid; value->initialClass = m_initialClass;
            { QMutexLocker locker(&m_eventMailbox->mutex);
              for (const auto& record : m_eventMailbox->pending) if (!record.baseline) value->pendingEvents.append(record);
              value->pendingDrops = m_eventMailbox->dropped; }
            return value;
        }

        void exportSnapshot()
        {
            const QPointer<Page> guard(this);
            m_exportOperation->reconcile();
            if (!guard) return;
            if (m_exportOperation->isBusy()) { m_exportAfterRead = true; return; }
            if (!m_current.has_value() || m_reportBusy || !m_analysisCoherent) {
                m_exportAfterRead = true;
                if (!m_reportBusy) {
                    if (m_current.has_value()) updateAnalysisViews(*m_current);
                    else refresh(uiText("window.layer.status.refresh_before_export", "导出前刷新"));
                }
                return;
            }
            QString path = std::exchange(m_pendingSnapshotPath, {});
            if (path.isEmpty()) path = QFileDialog::getSaveFileName(
                this, uiText("window.layer.export.snapshot_title", "导出窗口层级快照"),
                QStringLiteral("window-layer-%1.json").arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"))),
                QStringLiteral("JSON (*.json)"));
            if (!guard || path.isEmpty()) return;
            if (m_exportOperation->isBusy() || m_reportBusy || !m_analysisCoherent) {
                m_pendingSnapshotPath = path; m_exportAfterRead = true;
                if (!m_exportOperation->isBusy() && !m_reportBusy) updateAnalysisViews(*m_current);
                return;
            }
            const auto value = captureSnapshotExport();
            auto input = ks::ui::MakeCompleteExportInput(value, QStringLiteral("WindowLayerDiagnostics/Snapshot"),
                m_readRevision, value->expectedRows(), ks::i18n::LanguageManager::instance().sourceTextSnapshot(), SnapshotExportFormatter{});
            input.fileMode = ks::ui::CompleteExportFileMode::Binary;
            const auto id = m_exportOperation->startFile(path, std::move(input),
                [this](const ks::ui::CompleteExportReceipt& receipt) {
                    const auto journal = m_exportOperation->journal();
                    const bool unknown = receipt.phase == ks::ui::CompleteExportPhase::OutcomeUnavailable ||
                        receipt.error == ks::ui::CompleteExportError::ResultUnavailable;
                    const QString message = unknown
                        ? uiText("window.layer.export.receipt_unknown", "导出结果尚未确认；请检查目标文件并保留回执。")
                        : receipt.succeeded() ? uiText("window.layer.status.snapshot_exported", "快照已导出。")
                        : uiText("window.layer.export.failed_title", "导出失败") + QStringLiteral(": ") + receipt.nativeError;
                    const QPointer<Page> self(this);
                    appendOperationLog({message, receipt.outputPath});
                    if (!self) return;
                    m_status->setText(message);
                    if (!unknown && !receipt.succeeded()) QMessageBox::warning(this,
                        uiText("window.layer.export.failed_title", "导出失败"), message);
                    if (self && !unknown) journal->acknowledge(receipt.id);
                });
            if (guard && id != 0) m_status->setText(ks::i18n::sourceText(QStringLiteral("正在读取")));
        }

        void exportZOrder()
        {
            const QPointer<Page> guard(this);
            m_exportOperation->reconcile();
            if (!guard || m_exportOperation->isBusy()) return;
            const QString path = QFileDialog::getSaveFileName(
                this, uiText("window.layer.export.z_order_title", "导出完整顶层 Z 序"),
                QStringLiteral("window-z-order-%1.json").arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"))),
                QStringLiteral("JSON (*.json)"));
            if (!guard || path.isEmpty() || m_exportOperation->isBusy()) return;
            const auto traversal = std::make_shared<ZOrderTraversal>();
            const auto value = std::make_shared<const ZOrderExportValue>(ZOrderExportValue{m_desktop, traversal});
            auto input = ks::ui::MakeCompleteExportInput(value, QStringLiteral("WindowLayerDiagnostics/ZOrder"),
                ++m_exportVersion, std::nullopt, ks::i18n::LanguageManager::instance().sourceTextSnapshot(), ZOrderExportFormatter{});
            input.fileMode = ks::ui::CompleteExportFileMode::Binary;
            const auto id = m_exportOperation->startFile(path, std::move(input),
                [this, traversal](const ks::ui::CompleteExportReceipt& receipt) {
                    const auto journal = m_exportOperation->journal();
                    const bool unknown = receipt.phase == ks::ui::CompleteExportPhase::OutcomeUnavailable ||
                        receipt.error == ks::ui::CompleteExportError::ResultUnavailable;
                    const QString message = unknown
                        ? uiText("window.layer.export.receipt_unknown", "导出结果尚未确认；请检查目标文件并保留回执。")
                        : receipt.succeeded()
                        ? (traversal->known.load() && !traversal->complete.load()
                            ? uiText("window.layer.status.z_order_exported_incomplete", "Z 序已导出，但遍历不完整；请查看 complete 与 walkLimit 字段。")
                            : uiText("window.layer.status.z_order_exported", "完整 Z 序已导出。"))
                        : uiText("window.layer.export.failed_title", "导出失败") + QStringLiteral(": ") + receipt.nativeError;
                    const QPointer<Page> self(this);
                    appendOperationLog({message, receipt.outputPath});
                    if (!self) return;
                    m_status->setText(message);
                    if (!unknown && !receipt.succeeded()) QMessageBox::warning(this,
                        uiText("window.layer.export.failed_title", "导出失败"), message);
                    if (self && !unknown) journal->acknowledge(receipt.id);
                });
            // Reconciliation/state notifications may synchronously close this page.
            if (guard && id != 0) m_status->setText(ks::i18n::sourceText(QStringLiteral("正在读取")));
        }

        void startTracking()
        {
            if (m_tracking) return;
            m_trackingRoute = std::make_shared<TrackingRoute>();
            m_trackingRoute->mailbox = m_eventMailbox;
            m_trackingRoute->session = ++m_trackingSession;
            auto addHook = [this](DWORD first, DWORD last) {
                const HWINEVENTHOOK hook = ::SetWinEventHook(
                    first, last, nullptr, winEventProc, 0, 0, WINEVENT_OUTOFCONTEXT);
                if (hook == nullptr) return;
                {
                    QMutexLocker locker(&hookMutex());
                    hookOwners().insert(reinterpret_cast<quintptr>(hook), m_trackingRoute);
                }
                m_hooks.push_back(hook);
            };
            addHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND);
            addHook(EVENT_SYSTEM_MINIMIZESTART, EVENT_SYSTEM_MINIMIZEEND);
            addHook(EVENT_OBJECT_CREATE, EVENT_OBJECT_LOCATIONCHANGE);
            addHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE);
            m_tracking = !m_hooks.empty();
            if (m_tracking) {
                RawWinEvent baseline; baseline.session = m_trackingRoute->session;
                baseline.receivedAt = QDateTime::currentDateTime(); baseline.baseline = true;
                queueEvent(m_trackingRoute, std::move(baseline));
            } else m_trackingRoute->active.store(false);
            updateTrackButtonText();
            m_status->setText(m_tracking
                ? uiText("window.layer.status.track_started", "事件追踪已启动。")
                : uiText("window.layer.status.track_failed", "SetWinEventHook 失败。"));
        }

        void stopTracking()
        {
            if (m_trackingRoute) m_trackingRoute->active.store(false);
            for (HWINEVENTHOOK hook : m_hooks)
            {
                {
                    QMutexLocker locker(&hookMutex());
                    hookOwners().remove(reinterpret_cast<quintptr>(hook));
                }
                ::UnhookWinEvent(hook);
            }
            m_hooks.clear();
            m_tracking = false;
            m_eventSnapshot.reset();
            updateTrackButtonText();
        }

        void updateTrackButtonText()
        {
            if (m_trackButton == nullptr) return;
            if (m_tracking)
            {
                bindUiText(m_trackButton, "window.layer.action.track_stop", "停止事件追踪");
            }
            else
            {
                bindUiText(m_trackButton, "window.layer.action.track_start", "开始事件追踪");
            }
        }

        std::unique_ptr<ks::ui::CompleteExportOperation> m_exportOperation;
        quint64 m_exportVersion = 0;
        QPushButton* m_snapshotExportButton = nullptr;
        QPushButton* m_exportZButton = nullptr;
        std::unique_ptr<ks::ui::AsyncOperation> m_eventOperation;
        std::shared_ptr<ks::ui::AsyncUiDispatcher> m_eventDispatcher;
        std::shared_ptr<EventMailbox> m_eventMailbox;
        std::shared_ptr<TrackingRoute> m_trackingRoute;
        quint64 m_trackingSession = 0;
        qint64 m_nextEventSampleMs = 0;
        QHash<quint64, Snapshot> m_eventBaselines;
        HistoryRoot<RawWinEvent> m_eventArchiveRoot;
        HistoryRoot<DroppedWinEvents> m_droppedEventsRoot;
        HistoryRoot<QString> m_eventLogRoot, m_operationLogRoot;
        QString m_pendingSnapshotPath;
        bool m_eventsDirty = false;
        std::unique_ptr<ks::ui::AsyncOperation> m_readOperation;
        std::shared_ptr<DesktopValue> m_desktop;
        QTabWidget* m_tabs = nullptr;
        quint64 m_readRevision = 0;
        bool m_initialRequested = false, m_exportAfterRead = false;
        bool m_reportBusy = false, m_analysisCoherent = false;
        ks::ui::FieldDocument m_outputDocument, m_relationshipDocument, m_diagnosisDocument;
        bool m_outputDirty = false, m_relationshipsDirty = false, m_diagnosticsDirty = false;
        HWND m_target = nullptr;
        DWORD m_initialPid = 0;
        DWORD m_initialTid = 0;
        QString m_initialClass;
        QLabel* m_status = nullptr;
        QLabel* m_rollbackStatus = nullptr;
        ks::ui::NumericValueEdit* m_compare = nullptr; // m_compare：对比句柄输入框（共享数值输入框）。
        ks::ui::StructuredFieldView* m_output = nullptr;
        QPlainTextEdit* m_operationLog = nullptr;
        ks::ui::StructuredFieldView* m_relationships = nullptr;
        ks::ui::StructuredFieldView* m_diagnostics = nullptr;
        QPlainTextEdit* m_events = nullptr;
        QPushButton* m_trackButton = nullptr;
        QPushButton* m_keepButton = nullptr;
        QPushButton* m_restoreButton = nullptr;
        QTimer* m_rollbackTimer = nullptr;
        int m_rollbackSecondsRemaining = 0;
        bool m_tracking = false;
        std::vector<HWINEVENTHOOK> m_hooks;
        std::optional<Snapshot> m_current;
        std::optional<Snapshot> m_eventSnapshot;
        std::optional<Snapshot> m_rollbackBaseline;
    };

    void postEventDrain(const std::shared_ptr<EventMailbox>& mailbox)
    {
        mailbox->dispatcher->post([mailbox] { mailbox->receiver->drainEventIngress(mailbox); });
    }

    void queueEvent(const std::shared_ptr<TrackingRoute>& route, RawWinEvent event)
    {
        if (!route || !route->active.load()) return;
        const auto mailbox = route->mailbox;
        bool post = false;
        { QMutexLocker locker(&mailbox->mutex);
          if (mailbox->closed || !route->active.load()) return;
          event.session = route->session;
          if (!event.baseline) event.sequence = ++mailbox->nextSequence;
          if (mailbox->pending.size() < kEventIngressLimit) mailbox->pending.push_back(std::move(event));
          else if (!event.baseline) {
              if (mailbox->dropped.isEmpty() || mailbox->dropped.last().session != event.session ||
                  mailbox->dropped.last().last + 1 != event.sequence)
                  mailbox->dropped.append({ event.session, 0, event.sequence, event.sequence });
              auto& drop = mailbox->dropped.last(); ++drop.count; drop.last = event.sequence;
          }
          if (mailbox->wake == EventMailbox::Wake::Idle) { mailbox->wake = EventMailbox::Wake::Queued; post = true; }
        }
        if (post) postEventDrain(mailbox);
    }

    void CALLBACK winEventProc(
        HWINEVENTHOOK hook, DWORD event, HWND hwnd, LONG objectId,
        LONG childId, DWORD eventTid, DWORD eventTime)
    {
        std::shared_ptr<TrackingRoute> route;
        { QMutexLocker locker(&hookMutex()); route = hookOwners().value(reinterpret_cast<quintptr>(hook)); }
        if (!route) return;
        RawWinEvent record;
        record.receivedAt = QDateTime::currentDateTime(); record.event = event; record.hwnd = hwnd;
        record.objectId = objectId; record.childId = childId; record.tid = eventTid; record.nativeTime = eventTime;
        queueEvent(route, std::move(record));
    }

    std::optional<HWND> targetFromDialog(const QDialog* dialog)
    {
        bool propertyOk = false;
        const qulonglong propertyValue = dialog->property(kTargetHwndProperty).toULongLong(&propertyOk);
        if (propertyOk && propertyValue != 0)
        {
            return reinterpret_cast<HWND>(static_cast<quintptr>(propertyValue));
        }

        return std::nullopt;
    }

    QTabWidget* hostTabs(QDialog* dialog)
    {
        QTabWidget* best = nullptr;
        int bestScore = -1;
        for (QTabWidget* tabs : dialog->findChildren<QTabWidget*>())
        {
            int score = tabs->count() + (tabs->parentWidget() == dialog ? 1000 : 0);
            if (score > bestScore)
            {
                best = tabs;
                bestScore = score;
            }
        }
        return best;
    }

    void attach(QDialog* dialog)
    {
        if (dialog == nullptr || dialog->property(kAttachedProperty).toBool()) return;
        const std::optional<HWND> target = targetFromDialog(dialog);
        QTabWidget* tabs = hostTabs(dialog);
        if (!target.has_value() || tabs == nullptr) return;
        // layerPage：注入到窗口详情对话框的层级诊断页。
        auto* layerPage = new Page(*target, tabs);
        // 逐页引导页 id：层级诊断（窗口详情对话框的引导宿主按此读取当前页）。
        layerPage->setProperty("ks_page_tour_id", QStringLiteral("layer"));
        tabs->addTab(layerPage, uiText("window.layer.tab.title", "层级诊断"));
        dialog->setProperty(kAttachedProperty, true);
    }

    class Injector final : public QObject
    {
    public:
        explicit Injector(QObject* parent) : QObject(parent) {}

    protected:
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (event != nullptr && event->type() == QEvent::Show)
            {
                auto* dialog = qobject_cast<QDialog*>(watched);
                if (dialog != nullptr && dialog->objectName() == QStringLiteral("WindowDetailDialogRoot"))
                {
                    const QPointer<QDialog> safe(dialog);
                    QTimer::singleShot(0, dialog, [safe]() {
                        if (!safe.isNull()) attach(safe.data());
                    });
                }
            }
            return QObject::eventFilter(watched, event);
        }
    };

    void install()
    {
        QCoreApplication* app = QCoreApplication::instance();
        if (app == nullptr) return;
        auto* injector = new Injector(app);
        app->installEventFilter(injector);
    }
}

static void installKswordWindowLayerDiagnostics()
{
    ks::window::layerdiag::install();
}

Q_COREAPP_STARTUP_FUNCTION(installKswordWindowLayerDiagnostics)
