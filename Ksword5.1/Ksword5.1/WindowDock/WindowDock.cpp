#include "WindowDock.h"
#include "WindowSnapshotSupport.h"
#include "WindowImmutableTableSupport.h"
#include "WindowHotkeyClearUi.h"
#include <QImage>
#include <QItemSelectionModel>
#include <shellapi.h>
#include <objbase.h>
#include "../UI/AsyncOperation.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/InlineProgressStripHost.h"
#include "../UI/TableContextMenu.h"
#include "../UI/FlatButtonTheme.h"
#include "WindowEventHookTab.h"
#include "WindowGlobalHotkeyTab.h"
#include <QLineEdit>
#include "WindowGuiHandleTab.h"
#include "WindowTimerTab.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/ThemeBinding.h"

#include "../ArkDriverClient/ArkDriverClient.h"
#include "../OnlineScan/SandboxUploadActions.h"
#include "../OtherDock/OtherDock.h"
#include "../Internationalization/LanguageManager.h"
#include "../ksword/process/process.h"
#include "../ksword/profile/ProfileJsonLoader.h"
#include "../ksword/log/log.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QApplication>
#include <QAction>
#include <QBrush>
#include <QClipboard>
#include <QColor>
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QEvent>
#include <QFile>
#include <QFileInfo>
#include <QGuiApplication>
#include <QHash>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QIODevice>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QLabel>
#include <QList>
#include <QMenu>
#include <QMessageBox>
#include <QMetaObject>
#include <QMimeData>
#include <QModelIndex>
#include <QMutex>
#include <QMutexLocker>
#include <QPalette>
#include <QPoint>
#include <QPointer>
#include <QSet>
#include <QPushButton>
#include "../UI/SegmentedControl.h"
#include <QSizePolicy>
#include <QRect>
#include <QScreen>
#include <QShowEvent>
#include <QStringList>
#include <QTabBar>
#include <QTabWidget>
#include <QThread>
#include <QVBoxLayout>
#include <QVariant>
#include <QWidget>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iterator>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#pragma comment(lib, "Version.lib")

namespace
{
    struct WindowAuditRequest
    {
        QVector<QStringList> clipboard;
        QString screenName;
        QRect screenGeometry;
        double screenDpi = 0.0;
        ks::window::SnapshotTexts texts;
        bool hotkeysOnly = false;
    };
    struct WindowAuditSnapshot
    {
        ks::ui::FieldDocument sessionSummary, hotkeyHookSummary, displaySummary;
        QVector<QStringList> windowsRows, guiThreadRows, sessionRows, hotkeyRows, hookRows, deviceRows, clipboardRows;
        QVector<ks::process::RegisteredHotkeyClearTarget> hotkeyTargets;
        QString failure;
        bool hotkeysOnly = false;
    };

    constexpr int RegisteredHotkeyTokenRole = Qt::UserRole + 70;
    constexpr int RegisteredHotkeyGenerationRole = Qt::UserRole + 71;
    constexpr int RegisteredHotkeyClearableRole = Qt::UserRole + 72;
    constexpr int RegisteredHotkeyIndexRole = Qt::UserRole + 73;

    // kColumnPresetSelectedProperty 作用：标识 A/B 列预设按钮的当前选中态。
    // 该内部属性名不是用户可见文本，集中定义可避免误入 i18n 语言包。
    constexpr char kColumnPresetSelectedProperty[] = {
        'k', 's', 'w', 'o', 'r', 'd',
        'C', 'o', 'l', 'u', 'm', 'n',
        'P', 'r', 'e', 's', 'e', 't',
        'S', 'e', 'l', 'e', 'c', 't', 'e', 'd',
        '\0'
    };

    enum HotkeyTableColumn : int
    {
        HotkeyColumnName = 0,
        HotkeyColumnProcessThread,
        HotkeyColumnDisplay,
        HotkeyColumnPath,
        HotkeyColumnDescription,
        HotkeyColumnObject,
        HotkeyColumnId,
        HotkeyColumnVirtualKey,
        HotkeyColumnModifiers,
        HotkeyColumnProcessId,
        HotkeyColumnThreadId,
        HotkeyColumnSession,
        HotkeyColumnHwnd,
        HotkeyColumnNext,
        HotkeyColumnThreadInfo,
        HotkeyColumnDepth,
        HotkeyColumnSource,
        HotkeyColumnStatus,
        HotkeyColumnLastStatus,
        HotkeyColumnDiagnostic,
        HotkeyColumnCount
    };

    struct HotkeyProcessDisplayInfo
    {
        QString processName;
        QString imagePath;
        QString description;
        std::uint64_t creationTime100ns = 0;
    };

    struct RegisteredClearRequest
    {
        QVector<ks::process::RegisteredHotkeyClearTarget> targets;
        QStringList labels;
        quint64 snapshotGeneration = 0;
        int skipped = 0;
    };
    struct RegisteredClearResult
    {
        QVector<ks::process::HotkeyClearReceipt> receipts;
        QStringList labels;
        quint64 snapshotGeneration = 0;
        int skipped = 0;
    };

    // boolText 作用：
    // - 把布尔值转换为“是/否”；
    // - 供只读审计页直接展示。
    QString boolText(const bool value)
    {
        return value ? QStringLiteral("是") : QStringLiteral("否");
    }

    // formatHwndText 作用：
    // - 把 HWND 转成可读十六进制文本；
    // - 空句柄统一显示 0x0。
    QString formatHwndText(const HWND windowHandle)
    {
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(reinterpret_cast<quintptr>(windowHandle)), 0, 16)
            .toUpper();
    }

    // formatUInt64Hex 作用：
    // - 把 R0 返回的诊断地址、capability mask 和 flags 转成十六进制；
    // - 输入 value：无符号 64 位数值；
    // - 返回：仅用于文本展示，不作为后续操作凭据。
    QString formatUInt64Hex(const std::uint64_t value)
    {
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(value), 0, 16)
            .toUpper();
    }

    // parseUInt64Text 作用：
    // - 输入 text：表格中的十六进制或十进制文本；
    // - 处理：支持 0x 前缀，遇到 N/A、<empty> 等不可解析文本返回 fallback；
    // - 返回：解析后的 64 位数值，供按需详情查询使用。
    std::uint64_t parseUInt64Text(const QString& text, const std::uint64_t fallback)
    {
        QString trimmedText = text.trimmed();
        if (trimmedText.isEmpty() ||
            trimmedText == QStringLiteral("N/A") ||
            trimmedText.startsWith(QChar('<')))
        {
            return fallback;
        }

        int base = 10;
        if (trimmedText.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
        {
            trimmedText = trimmedText.mid(2);
            base = 16;
        }

        bool ok = false;
        const qulonglong parsedValue = trimmedText.toULongLong(&ok, base);
        return ok ? static_cast<std::uint64_t>(parsedValue) : fallback;
    }

    // parseUInt32Text 作用：
    // - 输入 text：表格中的 PID/TID 文本；
    // - 处理：复用 parseUInt64Text 并裁剪到 32 位；
    // - 返回：解析失败返回 fallback。
    std::uint32_t parseUInt32Text(const QString& text, const std::uint32_t fallback)
    {
        const std::uint64_t parsedValue = parseUInt64Text(text, fallback);
        return parsedValue <= 0xFFFFFFFFULL ? static_cast<std::uint32_t>(parsedValue) : fallback;
    }

    // formatNtStatusText 作用：
    // - 把驱动返回的 NTSTATUS/Win32 状态统一显示为十六进制；
    // - 输入 statusValue：R0/R3 返回的 32 位状态值；
    // - 返回：带常见含义的短文本，避免表格只显示难读的十进制负数。
    QString formatNtStatusText(const long statusValue)
    {
        const std::uint32_t unsignedStatus =
            static_cast<std::uint32_t>(statusValue);
        QString nameText;
        switch (unsignedStatus)
        {
        case 0x00000000UL:
            nameText = QStringLiteral("STATUS_SUCCESS");
            break;
        case 0xC00000BBUL:
            nameText = QStringLiteral("STATUS_NOT_SUPPORTED");
            break;
        case 0xC0000010UL:
            nameText = QStringLiteral("STATUS_INVALID_DEVICE_REQUEST");
            break;
        case 0xC000000DUL:
            nameText = QStringLiteral("STATUS_INVALID_PARAMETER");
            break;
        case 0xC0000023UL:
            nameText = QStringLiteral("STATUS_BUFFER_TOO_SMALL");
            break;
        case 0xC0000001UL:
            nameText = QStringLiteral("STATUS_UNSUCCESSFUL");
            break;
        default:
            nameText = QStringLiteral("NTSTATUS");
            break;
        }

        return QStringLiteral("0x%1 (%2)")
            .arg(static_cast<qulonglong>(unsignedStatus), 8, 16, QChar('0'))
            .arg(nameText)
            .toUpper();
    }

    // hotkeyModifierText 作用：
    // - 把 RegisterHotKey 风格的 modifiers 位转换成 Alt/Ctrl/Shift/Win；
    // - 输入 modifiers：R0 热键行中的修饰键位图；
    // - 返回：人可读修饰键组合，并保留原始十六进制方便复制审计。
    QString hotkeyModifierText(const std::uint32_t modifiers)
    {
        QStringList parts;
        if ((modifiers & MOD_ALT) != 0U)
        {
            parts.push_back(QStringLiteral("Alt"));
        }
        if ((modifiers & MOD_CONTROL) != 0U)
        {
            parts.push_back(QStringLiteral("Ctrl"));
        }
        if ((modifiers & MOD_SHIFT) != 0U)
        {
            parts.push_back(QStringLiteral("Shift"));
        }
        if ((modifiers & MOD_WIN) != 0U)
        {
            parts.push_back(QStringLiteral("Win"));
        }
        constexpr std::uint32_t kModNoRepeat = 0x4000U;
        if ((modifiers & kModNoRepeat) != 0U)
        {
            parts.push_back(QStringLiteral("NoRepeat"));
        }
        if (parts.isEmpty())
        {
            parts.push_back(QStringLiteral("<无修饰键>"));
        }
        return QStringLiteral("%1 (%2)")
            .arg(parts.join('+'))
            .arg(formatUInt64Hex(modifiers));
    }

    // virtualKeyName 作用：
    // - 把 RegisterHotKey 的 VK 数值按 WinUser.h 固定值解析成人可读键名；
    // - 字母、数字和 F1-F24 按区间处理，其余常用 VK 使用显式映射；
    // - 未知值保留 VK_0xNN，避免把无法识别的键误标成别的按键。
    QString virtualKeyName(const std::uint32_t virtualKey)
    {
        if (virtualKey >= '0' && virtualKey <= '9')
        {
            return QString(QChar(static_cast<ushort>(virtualKey)));
        }
        if (virtualKey >= 'A' && virtualKey <= 'Z')
        {
            return QString(QChar(static_cast<ushort>(virtualKey)));
        }
        if (virtualKey >= VK_NUMPAD0 && virtualKey <= VK_NUMPAD9)
        {
            return QStringLiteral("Num%1").arg(virtualKey - VK_NUMPAD0);
        }
        if (virtualKey >= VK_F1 && virtualKey <= VK_F24)
        {
            return QStringLiteral("F%1").arg(virtualKey - VK_F1 + 1U);
        }

        switch (virtualKey)
        {
        case VK_LBUTTON: return QStringLiteral("MouseLeft");
        case VK_RBUTTON: return QStringLiteral("MouseRight");
        case VK_CANCEL: return QStringLiteral("Break");
        case VK_MBUTTON: return QStringLiteral("MouseMiddle");
        case VK_XBUTTON1: return QStringLiteral("MouseX1");
        case VK_XBUTTON2: return QStringLiteral("MouseX2");
        case VK_BACK: return QStringLiteral("Backspace");
        case VK_TAB: return QStringLiteral("Tab");
        case VK_CLEAR: return QStringLiteral("Clear");
        case VK_RETURN: return QStringLiteral("Enter");
        case VK_SHIFT: return QStringLiteral("Shift");
        case VK_CONTROL: return QStringLiteral("Ctrl");
        case VK_MENU: return QStringLiteral("Alt");
        case VK_PAUSE: return QStringLiteral("Pause");
        case VK_CAPITAL: return QStringLiteral("CapsLock");
        case VK_KANA: return QStringLiteral("Kana/Hangul");
        case VK_IME_ON: return QStringLiteral("ImeOn");
        case VK_JUNJA: return QStringLiteral("Junja");
        case VK_FINAL: return QStringLiteral("Final");
        case VK_HANJA: return QStringLiteral("Hanja/Kanji");
        case VK_IME_OFF: return QStringLiteral("ImeOff");
        case VK_ESCAPE: return QStringLiteral("Esc");
        case VK_CONVERT: return QStringLiteral("Convert");
        case VK_NONCONVERT: return QStringLiteral("NonConvert");
        case VK_ACCEPT: return QStringLiteral("Accept");
        case VK_MODECHANGE: return QStringLiteral("ModeChange");
        case VK_SPACE: return QStringLiteral("Space");
        case VK_PRIOR: return QStringLiteral("PageUp");
        case VK_NEXT: return QStringLiteral("PageDown");
        case VK_END: return QStringLiteral("End");
        case VK_HOME: return QStringLiteral("Home");
        case VK_LEFT: return QStringLiteral("Left");
        case VK_UP: return QStringLiteral("Up");
        case VK_RIGHT: return QStringLiteral("Right");
        case VK_DOWN: return QStringLiteral("Down");
        case VK_SELECT: return QStringLiteral("Select");
        case VK_PRINT: return QStringLiteral("Print");
        case VK_EXECUTE: return QStringLiteral("Execute");
        case VK_SNAPSHOT: return QStringLiteral("Snapshot");
        case VK_INSERT: return QStringLiteral("Insert");
        case VK_DELETE: return QStringLiteral("Delete");
        case VK_HELP: return QStringLiteral("Help");
        case VK_LWIN: return QStringLiteral("LeftWin");
        case VK_RWIN: return QStringLiteral("RightWin");
        case VK_APPS: return QStringLiteral("Apps");
        case VK_SLEEP: return QStringLiteral("Sleep");
        case VK_MULTIPLY: return QStringLiteral("NumMultiply");
        case VK_ADD: return QStringLiteral("NumAdd");
        case VK_SEPARATOR: return QStringLiteral("NumSeparator");
        case VK_SUBTRACT: return QStringLiteral("NumSubtract");
        case VK_DECIMAL: return QStringLiteral("NumDecimal");
        case VK_DIVIDE: return QStringLiteral("NumDivide");
        case VK_NUMLOCK: return QStringLiteral("NumLock");
        case VK_SCROLL: return QStringLiteral("ScrollLock");
        case VK_LSHIFT: return QStringLiteral("LeftShift");
        case VK_RSHIFT: return QStringLiteral("RightShift");
        case VK_LCONTROL: return QStringLiteral("LeftCtrl");
        case VK_RCONTROL: return QStringLiteral("RightCtrl");
        case VK_LMENU: return QStringLiteral("LeftAlt");
        case VK_RMENU: return QStringLiteral("RightAlt");
        case VK_BROWSER_BACK: return QStringLiteral("BrowserBack");
        case VK_BROWSER_FORWARD: return QStringLiteral("BrowserForward");
        case VK_BROWSER_REFRESH: return QStringLiteral("BrowserRefresh");
        case VK_BROWSER_STOP: return QStringLiteral("BrowserStop");
        case VK_BROWSER_SEARCH: return QStringLiteral("BrowserSearch");
        case VK_BROWSER_FAVORITES: return QStringLiteral("BrowserFavorites");
        case VK_BROWSER_HOME: return QStringLiteral("BrowserHome");
        case VK_VOLUME_MUTE: return QStringLiteral("VolumeMute");
        case VK_VOLUME_DOWN: return QStringLiteral("VolumeDown");
        case VK_VOLUME_UP: return QStringLiteral("VolumeUp");
        case VK_MEDIA_NEXT_TRACK: return QStringLiteral("MediaNext");
        case VK_MEDIA_PREV_TRACK: return QStringLiteral("MediaPrevious");
        case VK_MEDIA_STOP: return QStringLiteral("MediaStop");
        case VK_MEDIA_PLAY_PAUSE: return QStringLiteral("MediaPlayPause");
        case VK_LAUNCH_MAIL: return QStringLiteral("LaunchMail");
        case VK_LAUNCH_MEDIA_SELECT: return QStringLiteral("LaunchMedia");
        case VK_LAUNCH_APP1: return QStringLiteral("LaunchApp1");
        case VK_LAUNCH_APP2: return QStringLiteral("LaunchApp2");
        case VK_OEM_1: return QStringLiteral(";");
        case VK_OEM_PLUS: return QStringLiteral("+");
        case VK_OEM_COMMA: return QStringLiteral(",");
        case VK_OEM_MINUS: return QStringLiteral("-");
        case VK_OEM_PERIOD: return QStringLiteral(".");
        case VK_OEM_2: return QStringLiteral("/");
        case VK_OEM_3: return QStringLiteral("`");
        case VK_OEM_4: return QStringLiteral("[");
        case VK_OEM_5: return QStringLiteral("\\");
        case VK_OEM_6: return QStringLiteral("]");
        case VK_OEM_7: return QStringLiteral("'");
        case VK_OEM_8: return QStringLiteral("OEM8");
        case VK_OEM_102: return QStringLiteral("OEM102");
        case VK_PROCESSKEY: return QStringLiteral("ProcessKey");
        case VK_PACKET: return QStringLiteral("Packet");
        case VK_ATTN: return QStringLiteral("Attn");
        case VK_CRSEL: return QStringLiteral("CrSel");
        case VK_EXSEL: return QStringLiteral("ExSel");
        case VK_EREOF: return QStringLiteral("EraseEof");
        case VK_PLAY: return QStringLiteral("Play");
        case VK_ZOOM: return QStringLiteral("Zoom");
        case VK_NONAME: return QStringLiteral("NoName");
        case VK_PA1: return QStringLiteral("Pa1");
        case VK_OEM_CLEAR: return QStringLiteral("OemClear");
        default:
            return QStringLiteral("VK_0x%1")
                .arg(virtualKey, 2, 16, QChar('0'))
                .toUpper();
        }
    }

    // hotkeyDisplayText 作用：组合修饰键与硬编码 VK 名称，生成 OpenARK 风格的人读热键。
    QString hotkeyDisplayText(const std::uint32_t modifiers, const std::uint32_t virtualKey)
    {
        QStringList parts;
        if ((modifiers & MOD_WIN) != 0U) parts.push_back(QStringLiteral("Win"));
        if ((modifiers & MOD_CONTROL) != 0U) parts.push_back(QStringLiteral("Ctrl"));
        if ((modifiers & MOD_ALT) != 0U) parts.push_back(QStringLiteral("Alt"));
        if ((modifiers & MOD_SHIFT) != 0U) parts.push_back(QStringLiteral("Shift"));
        parts.push_back(virtualKeyName(virtualKey));
        return parts.join(QChar('+'));
    }

    QString rawVirtualKeyText(const std::uint32_t virtualKey)
    {
        const QString hexText = QStringLiteral("0x%1")
            .arg(virtualKey, 2, 16, QChar('0'))
            .toUpper();
        return QStringLiteral("%1 (%2)").arg(hexText, virtualKeyName(virtualKey));
    }

    // queryFileDescription 作用：从进程映像版本资源读取 FileDescription，失败时返回空文本。
    QString queryFileDescription(const QString& imagePath)
    {
        if (imagePath.trimmed().isEmpty())
        {
            return QString();
        }

        DWORD ignoredHandle = 0;
        const DWORD versionBytes = ::GetFileVersionInfoSizeW(
            reinterpret_cast<LPCWSTR>(imagePath.utf16()),
            &ignoredHandle);
        if (versionBytes == 0U)
        {
            return QString();
        }

        std::vector<std::uint8_t> versionBuffer(versionBytes, 0U);
        if (::GetFileVersionInfoW(
            reinterpret_cast<LPCWSTR>(imagePath.utf16()),
            0,
            versionBytes,
            versionBuffer.data()) == FALSE)
        {
            return QString();
        }

        struct LanguageCodePage
        {
            WORD language;
            WORD codePage;
        };
        LanguageCodePage* translations = nullptr;
        UINT translationBytes = 0;
        if (::VerQueryValueW(
            versionBuffer.data(),
            L"\\VarFileInfo\\Translation",
            reinterpret_cast<LPVOID*>(&translations),
            &translationBytes) != FALSE &&
            translations != nullptr)
        {
            const UINT translationCount = translationBytes / sizeof(LanguageCodePage);
            for (UINT index = 0; index < translationCount; ++index)
            {
                const QString queryPath = QStringLiteral("\\StringFileInfo\\%1%2\\FileDescription")
                    .arg(translations[index].language, 4, 16, QChar('0'))
                    .arg(translations[index].codePage, 4, 16, QChar('0'));
                wchar_t* description = nullptr;
                UINT descriptionChars = 0;
                if (::VerQueryValueW(
                    versionBuffer.data(),
                    reinterpret_cast<LPCWSTR>(queryPath.utf16()),
                    reinterpret_cast<LPVOID*>(&description),
                    &descriptionChars) != FALSE &&
                    description != nullptr &&
                    descriptionChars > 1U)
                {
                    return QString::fromWCharArray(description).trimmed();
                }
            }
        }

        constexpr const wchar_t* fallbackQueries[] = {
            L"\\StringFileInfo\\040904B0\\FileDescription",
            L"\\StringFileInfo\\000004B0\\FileDescription"
        };
        for (const wchar_t* queryPath : fallbackQueries)
        {
            wchar_t* description = nullptr;
            UINT descriptionChars = 0;
            if (::VerQueryValueW(
                versionBuffer.data(),
                queryPath,
                reinterpret_cast<LPVOID*>(&description),
                &descriptionChars) != FALSE &&
                description != nullptr &&
                descriptionChars > 1U)
            {
                return QString::fromWCharArray(description).trimmed();
            }
        }
        return QString();
    }

    HotkeyProcessDisplayInfo queryHotkeyProcessDisplayInfo(const std::uint32_t processId)
    {
        HotkeyProcessDisplayInfo displayInfo;
        if (processId == 0U)
        {
            return displayInfo;
        }

        (void)ks::process::QueryProcessCreationTimeByPid(
            processId, &displayInfo.creationTime100ns, nullptr);

        displayInfo.imagePath = QString::fromStdString(ks::process::QueryProcessPathByPid(processId));
        if (!displayInfo.imagePath.isEmpty())
        {
            displayInfo.processName = QFileInfo(displayInfo.imagePath).fileName();
            displayInfo.description = queryFileDescription(displayInfo.imagePath);
        }
        if (displayInfo.processName.isEmpty())
        {
            displayInfo.processName = QString::fromStdString(ks::process::GetProcessNameByPID(processId));
        }
        return displayInfo;
    }

    QString processThreadDisplayText(const std::uint32_t processId, const std::uint32_t threadId)
    {
        return QStringLiteral("%1.%2")
            .arg(processId)
            .arg(threadId == 0U ? QStringLiteral("-") : QString::number(threadId));
    }

    // keyboardSourceText 作用：
    // - 把旧 keyboard fallback 与 win32k PDB 行中的 source 转成来源名；
    // - 输入 source：KSWORD_ARK_KEYBOARD_SOURCE_* 或兼容值；
    // - 返回：来源说明，未知值保留数字。
    QString keyboardSourceText(const std::uint32_t source)
    {
        switch (source)
        {
        case KSWORD_ARK_KEYBOARD_SOURCE_WIN32K_HOTKEY_TABLE:
            return QStringLiteral("win32k HotkeyTable");
        case KSWORD_ARK_KEYBOARD_SOURCE_WIN32K_THREAD_HOOK_CHAIN:
            return QStringLiteral("win32k ThreadHookChain");
        case KSWORD_ARK_KEYBOARD_SOURCE_WIN32K_GLOBAL_HOOK_CHAIN:
            return QStringLiteral("win32k GlobalHookChain");
        default:
            return QStringLiteral("Source(%1)").arg(source);
        }
    }

    // hookScopeText 作用：
    // - 把 Hook scope 数值转换成线程/全局等可读分类；
    // - 输入 scope：KSWORD_ARK_KEYBOARD_HOOK_SCOPE_*；
    // - 返回：表格“范围”列文本。
    QString hookScopeText(const std::uint32_t scope)
    {
        switch (scope)
        {
        case KSWORD_ARK_KEYBOARD_HOOK_SCOPE_THREAD:
            return QStringLiteral("Thread");
        case KSWORD_ARK_KEYBOARD_HOOK_SCOPE_GLOBAL:
            return QStringLiteral("Global");
        case KSWORD_ARK_KEYBOARD_HOOK_SCOPE_UNKNOWN:
            return QStringLiteral("Unknown");
        default:
            return QStringLiteral("Scope(%1)").arg(scope);
        }
    }

    // hookTypeText 作用：
    // - 把 Win32 Hook 类型值转换成 WH_* 名称；
    // - 输入 hookType：R0 Hook 行中的类型；
    // - 返回：表格“类型”列文本，未知类型保留原始数字。
    QString hookTypeText(const std::uint32_t hookType)
    {
        switch (hookType)
        {
        case 0xFFFFFFFFUL:
            return QStringLiteral("WH_MSGFILTER(-1)");
        case 0UL:
            return QStringLiteral("WH_JOURNALRECORD");
        case 1UL:
            return QStringLiteral("WH_JOURNALPLAYBACK");
        case 2UL:
            return QStringLiteral("WH_KEYBOARD");
        case 3UL:
            return QStringLiteral("WH_GETMESSAGE");
        case 4UL:
            return QStringLiteral("WH_CALLWNDPROC");
        case 5UL:
            return QStringLiteral("WH_CBT");
        case 6UL:
            return QStringLiteral("WH_SYSMSGFILTER");
        case 7UL:
            return QStringLiteral("WH_MOUSE");
        case 8UL:
            return QStringLiteral("WH_HARDWARE");
        case 9UL:
            return QStringLiteral("WH_DEBUG");
        case 10UL:
            return QStringLiteral("WH_SHELL");
        case 11UL:
            return QStringLiteral("WH_FOREGROUNDIDLE");
        case 12UL:
            return QStringLiteral("WH_CALLWNDPROCRET");
        case 13UL:
            return QStringLiteral("WH_KEYBOARD_LL");
        case 14UL:
            return QStringLiteral("WH_MOUSE_LL");
        default:
            return QStringLiteral("WH_TYPE(%1)").arg(hookType);
        }
    }

    QString messageHookFlagsText(const std::uint32_t flags)
    {
        QStringList names;
        if ((flags & KSWORD_ARK_WIN32K_MESSAGE_HOOK_FLAG_GLOBAL) != 0U)
        {
            names << QStringLiteral("GLOBAL");
        }
        if ((flags & KSWORD_ARK_WIN32K_MESSAGE_HOOK_FLAG_ANSI) != 0U)
        {
            names << QStringLiteral("ANSI");
        }
        if ((flags & KSWORD_ARK_WIN32K_MESSAGE_HOOK_FLAG_NEED_SKIP) != 0U)
        {
            names << QStringLiteral("NEED_SKIP");
        }
        if ((flags & KSWORD_ARK_WIN32K_MESSAGE_HOOK_FLAG_HUNG) != 0U)
        {
            names << QStringLiteral("HUNG");
        }
        if ((flags & KSWORD_ARK_WIN32K_MESSAGE_HOOK_FLAG_FAULTED) != 0U)
        {
            names << QStringLiteral("FAULTED");
        }
        if ((flags & KSWORD_ARK_WIN32K_MESSAGE_HOOK_FLAG_NO_DELAY) != 0U)
        {
            names << QStringLiteral("NO_DELAY");
        }
        if ((flags & KSWORD_ARK_WIN32K_MESSAGE_HOOK_FLAG_WOW64_DLL) != 0U)
        {
            names << QStringLiteral("WOW64_DLL");
        }
        if ((flags & KSWORD_ARK_WIN32K_MESSAGE_HOOK_FLAG_DESTROYED) != 0U)
        {
            names << QStringLiteral("DESTROYED");
        }
        const std::uint32_t knownMask =
            KSWORD_ARK_WIN32K_MESSAGE_HOOK_FLAG_GLOBAL |
            KSWORD_ARK_WIN32K_MESSAGE_HOOK_FLAG_ANSI |
            KSWORD_ARK_WIN32K_MESSAGE_HOOK_FLAG_NEED_SKIP |
            KSWORD_ARK_WIN32K_MESSAGE_HOOK_FLAG_HUNG |
            KSWORD_ARK_WIN32K_MESSAGE_HOOK_FLAG_FAULTED |
            KSWORD_ARK_WIN32K_MESSAGE_HOOK_FLAG_NO_DELAY |
            KSWORD_ARK_WIN32K_MESSAGE_HOOK_FLAG_WOW64_DLL |
            KSWORD_ARK_WIN32K_MESSAGE_HOOK_FLAG_DESTROYED;
        if ((flags & ~knownMask) != 0U)
        {
            names << formatUInt64Hex(flags & ~knownMask);
        }
        if (names.isEmpty())
        {
            names << QStringLiteral("0");
        }
        return QStringLiteral("%1 (%2)")
            .arg(names.join(QStringLiteral(" | ")))
            .arg(formatUInt64Hex(flags));
    }

    QString messageHookLayoutSourceText(const std::uint32_t source, const ks::window::SnapshotTexts& texts)
    {
        switch (source)
        {
        case KSWORD_ARK_WIN32K_MESSAGE_HOOK_LAYOUT_SOURCE_VALIDATED_DISASSEMBLY:
            return texts.value(QStringLiteral("window.message_hook.layout.exact"), QStringLiteral("精确 PE 身份"));
        case KSWORD_ARK_WIN32K_MESSAGE_HOOK_LAYOUT_SOURCE_NEAREST_PREVIOUS:
            return texts.value(QStringLiteral("window.message_hook.layout.previous"), QStringLiteral("最近旧版回退"));
        default:
            return texts.value(QStringLiteral("window.message_hook.layout.unknown"), QStringLiteral("未知"));
        }
    }

    QString win32kAtomName(const std::uint32_t atomValue)
    {
        if (atomValue == 0U || atomValue > 0xFFFFU)
        {
            return {};
        }
        wchar_t buffer[512]{};
        const UINT chars = ::GlobalGetAtomNameW(
            static_cast<ATOM>(atomValue),
            buffer,
            static_cast<int>(std::size(buffer)));
        return chars == 0U
            ? QString()
            : QString::fromWCharArray(buffer, static_cast<qsizetype>(chars));
    }

    // deviceAuditStatusText 作用：
    // - 把设备/GPU/Watchdog 审计状态转换成文字；
    // - 输入 status：KSWORD_ARK_DEVICE_AUDIT_STATUS_*；
    // - 返回：表格状态列文本。
    QString deviceAuditStatusText(const std::uint32_t status)
    {
        switch (status)
        {
        case KSWORD_ARK_DEVICE_AUDIT_STATUS_UNAVAILABLE:
            return QStringLiteral("Unavailable");
        case KSWORD_ARK_DEVICE_AUDIT_STATUS_OK:
            return QStringLiteral("OK");
        case KSWORD_ARK_DEVICE_AUDIT_STATUS_PARTIAL:
            return QStringLiteral("Partial");
        case KSWORD_ARK_DEVICE_AUDIT_STATUS_NOT_FOUND:
            return QStringLiteral("NotFound");
        case KSWORD_ARK_DEVICE_AUDIT_STATUS_BUFFER_TRUNCATED:
            return QStringLiteral("Truncated");
        case KSWORD_ARK_DEVICE_AUDIT_STATUS_QUERY_FAILED:
            return QStringLiteral("QueryFailed");
        case KSWORD_ARK_DEVICE_AUDIT_STATUS_UNSUPPORTED:
            return QStringLiteral("Unsupported");
        default:
            return QStringLiteral("Status(%1)").arg(status);
        }
    }

    // deviceAuditRowKindText 作用：
    // - 把设备审计 rowKind 转成 summary/device 文本；
    // - 输入 rowKind：R0 返回的行类型；
    // - 返回：表格“种类”列文本。
    QString deviceAuditRowKindText(const std::uint32_t rowKind)
    {
        switch (rowKind)
        {
        case KSWORD_ARK_DEVICE_AUDIT_ROW_KIND_DRIVER_SUMMARY:
            return QStringLiteral("DriverSummary");
        case KSWORD_ARK_DEVICE_AUDIT_ROW_KIND_DEVICE_ROW:
            return QStringLiteral("DeviceRow");
        default:
            return QStringLiteral("RowKind(%1)").arg(rowKind);
        }
    }

    // deviceAuditRoleText 作用：
    // - 把设备栈角色转换成 PDO/FDO/filter/display/watchdog 等文本；
    // - 输入 role：KSWORD_ARK_DEVICE_AUDIT_ROLE_*；
    // - 返回：表格“角色”列文本。
    QString deviceAuditRoleText(const std::uint32_t role)
    {
        switch (role)
        {
        case KSWORD_ARK_DEVICE_AUDIT_ROLE_PDO:
            return QStringLiteral("PDO");
        case KSWORD_ARK_DEVICE_AUDIT_ROLE_FDO:
            return QStringLiteral("FDO");
        case KSWORD_ARK_DEVICE_AUDIT_ROLE_UPPER_FILTER:
            return QStringLiteral("UpperFilter");
        case KSWORD_ARK_DEVICE_AUDIT_ROLE_LOWER_FILTER:
            return QStringLiteral("LowerFilter");
        case KSWORD_ARK_DEVICE_AUDIT_ROLE_CLASS_DRIVER:
            return QStringLiteral("ClassDriver");
        case KSWORD_ARK_DEVICE_AUDIT_ROLE_BUS_DRIVER:
            return QStringLiteral("BusDriver");
        case KSWORD_ARK_DEVICE_AUDIT_ROLE_COMPOSITE:
            return QStringLiteral("Composite");
        case KSWORD_ARK_DEVICE_AUDIT_ROLE_INTERFACE:
            return QStringLiteral("Interface");
        case KSWORD_ARK_DEVICE_AUDIT_ROLE_CONTROLLER:
            return QStringLiteral("Controller");
        case KSWORD_ARK_DEVICE_AUDIT_ROLE_DISPLAY:
            return QStringLiteral("Display");
        case KSWORD_ARK_DEVICE_AUDIT_ROLE_WATCHDOG:
            return QStringLiteral("Watchdog");
        case KSWORD_ARK_DEVICE_AUDIT_ROLE_UNKNOWN:
            return QStringLiteral("Unknown");
        default:
            return QStringLiteral("Role(%1)").arg(role);
        }
    }

    // stdWideToQString 作用：
    // - 把 ArkDriverClient 的 std::wstring 明细字段转换为 QString；
    // - 输入 value：R3 client 保存的宽字符串；
    // - 返回：空值统一显示 <empty>，避免表格单元格完全空白。
    QString stdWideToQString(const std::wstring& value)
    {
        if (value.empty())
        {
            return QStringLiteral("<empty>");
        }
        return QString::fromStdWString(value);
    }

    // win32kJsonString 作用：
    // - 输入 object/name/fallback；
    // - 处理：从 win32k public deep JSON 对象中读取字符串字段；
    // - 返回：字段存在时返回原值，否则返回 fallback。
    QString win32kJsonString(
        const QJsonObject& object,
        const QString& name,
        const QString& fallback)
    {
        const QJsonValue value = object.value(name);
        return value.isString() ? value.toString() : fallback;
    }

    // win32kJsonInt 作用：
    // - 输入 object/name/fallback；
    // - 处理：读取 JSON number，避免 UI 里只显示空白；
    // - 返回：整数值，失败时返回 fallback。
    int win32kJsonInt(
        const QJsonObject& object,
        const QString& name,
        const int fallback)
    {
        const QJsonValue value = object.value(name);
        return value.isDouble() ? value.toInt(fallback) : fallback;
    }

    // findWin32kPublicDeepJsonPath 作用：
    // - 输入无；
    // - 处理：按 Release 布局和开发工作目录布局查找 win32k public deep JSON；
    // - 返回：文件路径，找不到时返回空字符串。
    QString findWin32kPublicDeepJsonPath()
    {
        QStringList candidateDirectories;
        const QString applicationDirectory = QCoreApplication::applicationDirPath();
        const QString currentDirectory = QDir::currentPath();
        candidateDirectories.push_back(
            QDir(applicationDirectory).filePath(QStringLiteral("profiles/pdb_deep_offsets")));
        candidateDirectories.push_back(
            QDir(applicationDirectory).filePath(QStringLiteral("../profiles/pdb_deep_offsets")));
        candidateDirectories.push_back(
            QDir(currentDirectory).filePath(QStringLiteral("profiles/pdb_deep_offsets")));
        candidateDirectories.push_back(
            QDir(currentDirectory).filePath(QStringLiteral("Ksword5.1/Ksword5.1/profiles/pdb_deep_offsets")));

        for (const QString& directoryText : candidateDirectories)
        {
            QDir directory(directoryText);
            if (!directory.exists())
            {
                continue;
            }

            QStringList fileNames = directory.entryList(
                QStringList{ QStringLiteral("win32k_gui_public_*_deep_offsets.json.qz") },
                QDir::Files,
                QDir::Name);
            if (fileNames.isEmpty())
            {
                fileNames = directory.entryList(
                    QStringList{ QStringLiteral("win32k_gui_public_*_deep_offsets.json") },
                    QDir::Files,
                    QDir::Name);
            }
            if (!fileNames.isEmpty())
            {
                return directory.absoluteFilePath(fileNames.first());
            }
        }
        return QString();
    }

    // appendWin32kPublicSymbolExamples 作用：
    // - 输入输出 lines：详情文本行；moduleObject：一个 win32k-family PDB 模块；
    // - 处理：按符号组提取少量 public symbol 示例，避免详情页只剩统计摘要；
    // - 返回：无，直接追加人读文本。
    void appendWin32kPublicSymbolExamples(
        ks::ui::FieldDocument& lines,
        const QJsonObject& moduleObject,
        const QString& groupName,
        const int maxExamples)
    {
        const QJsonArray symbolArray = moduleObject.value(QStringLiteral("publicSymbols")).toArray();
        QStringList examples;
        for (const QJsonValue& symbolValue : symbolArray)
        {
            const QJsonObject symbolObject = symbolValue.toObject();
            if (win32kJsonString(symbolObject, QStringLiteral("group"), QString()) != groupName)
            {
                continue;
            }

            examples.push_back(QStringLiteral("%1 @ %2")
                .arg(win32kJsonString(symbolObject, QStringLiteral("name"), QStringLiteral("<unnamed>")))
                .arg(win32kJsonString(symbolObject, QStringLiteral("sectionOffset"), QStringLiteral("<no section>"))));
            if (examples.size() >= maxExamples)
            {
                break;
            }
        }

        if (!examples.isEmpty())
        {
            lines.field(QStringLiteral("publicSymbols[%1]").arg(groupName),
                examples.join(QStringLiteral(" | ")));
        }
    }

    // appendWin32kRuntimeDomainExamples 作用：
    // - 输入 lines：输出文本行，domainObject：runtimeDetailCatalog.domains 下的单个域；
    // - 处理：从 publicSymbolExamples 中按 group 取少量代表符号；
    // - 返回：无，直接追加到详情文本，避免窗口详情只停留在 readiness 摘要。
    void appendWin32kRuntimeDomainExamples(
        ks::ui::FieldDocument& lines,
        const QJsonObject& domainObject,
        const QString& groupName,
        const int maxExamples)
    {
        const QJsonObject examplesObject =
            domainObject.value(QStringLiteral("publicSymbolExamples")).toObject();
        const QJsonArray exampleArray = examplesObject.value(groupName).toArray();
        QStringList examples;
        for (const QJsonValue& exampleValue : exampleArray)
        {
            const QJsonObject exampleObject = exampleValue.toObject();
            const QString moduleName =
                win32kJsonString(exampleObject, QStringLiteral("moduleName"), QStringLiteral("<module>"));
            const QString symbolName =
                win32kJsonString(exampleObject, QStringLiteral("name"), QStringLiteral("<symbol>"));
            const QString sectionOffset =
                win32kJsonString(exampleObject, QStringLiteral("sectionOffset"), QStringLiteral("<section>"));
            examples.push_back(QStringLiteral("%1!%2 @ %3")
                .arg(moduleName)
                .arg(symbolName)
                .arg(sectionOffset));
            if (examples.size() >= maxExamples)
            {
                break;
            }
        }

        if (!examples.isEmpty())
        {
            lines.field(QStringLiteral("examples[%1]").arg(groupName),
                examples.join(QStringLiteral(" | ")));
        }
    }

    // appendWin32kRuntimeCatalogPreview 作用：
    // - 输入 lines：输出文本行，rootObject：win32k public deep JSON 根对象；
    // - 处理：展示 window/gui-thread/hotkey/hook/desktop 五个 runtime 域的结构化 readiness；
    // - 返回：无。该函数只读 JSON，不触发驱动调用。
    void appendWin32kRuntimeCatalogPreview(
        ks::ui::FieldDocument& lines,
        const QJsonObject& rootObject)
    {
        const QJsonObject catalogObject =
            rootObject.value(QStringLiteral("runtimeDetailCatalog")).toObject();
        if (catalogObject.isEmpty())
        {
            lines.field(QStringLiteral("RuntimeDetailCatalog"), QStringLiteral("<缺失，旧版 win32k public deep JSON>"));
            return;
        }

        lines.section(QStringLiteral("Win32K Runtime Detail Catalog"));
        lines.field(QStringLiteral("ReadyDomains/BlockedDomains"), QStringLiteral("%1 / %2")
            .arg(win32kJsonInt(catalogObject, QStringLiteral("readyDomainCount"), 0))
            .arg(win32kJsonInt(catalogObject, QStringLiteral("blockedDomainCount"), 0)));
        lines.field(QStringLiteral("CatalogReady"), QStringLiteral("%1")
            .arg(catalogObject.value(QStringLiteral("ready")).toBool(false)
                ? QStringLiteral("是")
                : QStringLiteral("否")));

        const QJsonObject domainsObject =
            catalogObject.value(QStringLiteral("domains")).toObject();
        for (auto iterator = domainsObject.constBegin(); iterator != domainsObject.constEnd(); ++iterator)
        {
            const QString domainId = iterator.key();
            const QJsonObject domainObject = iterator.value().toObject();
            const QString displayName =
                win32kJsonString(domainObject, QStringLiteral("displayName"), domainId);
            QStringList missingTypes;
            for (const QJsonValue& missingValue : domainObject.value(QStringLiteral("missingPrivateTypes")).toArray())
            {
                if (missingValue.isString())
                {
                    missingTypes.push_back(missingValue.toString());
                }
            }

            QStringList groupParts;
            const QJsonObject groupCounts =
                domainObject.value(QStringLiteral("publicSymbolGroups")).toObject();
            for (auto groupIterator = groupCounts.constBegin(); groupIterator != groupCounts.constEnd(); ++groupIterator)
            {
                groupParts.push_back(QStringLiteral("%1=%2")
                    .arg(groupIterator.key())
                    .arg(groupIterator.value().toInt(0)));
            }

            lines.note(QStringLiteral("  Domain[%1] %2").arg(domainId, displayName));
            lines.note(QStringLiteral("    ready=%1; concreteFields=%2; publicEvidence=%3")
                .arg(domainObject.value(QStringLiteral("ready")).toBool(false)
                    ? QStringLiteral("是")
                    : QStringLiteral("否"))
                .arg(win32kJsonInt(domainObject, QStringLiteral("concreteFieldCount"), 0))
                .arg(domainObject.value(QStringLiteral("publicEvidenceAvailable")).toBool(false)
                    ? QStringLiteral("是")
                    : QStringLiteral("否")));
            lines.field(QStringLiteral("missingPrivateTypes"), QStringLiteral("%1")
                .arg(missingTypes.isEmpty()
                    ? QStringLiteral("<none>")
                    : missingTypes.join(QStringLiteral(", "))));
            lines.field(QStringLiteral("publicSymbolGroups"), QStringLiteral("%1")
                .arg(groupParts.isEmpty()
                    ? QStringLiteral("<none>")
                    : groupParts.join(QStringLiteral("; "))));
            lines.field(QStringLiteral("intendedUse"), QStringLiteral("%1")
                .arg(win32kJsonString(domainObject, QStringLiteral("intendedUse"), QStringLiteral("<none>"))));
            const QString blockedBy =
                win32kJsonString(domainObject, QStringLiteral("blockedBy"), QString());
            if (!blockedBy.isEmpty())
            {
                lines.field(QStringLiteral("blockedBy"), QStringLiteral("%1").arg(blockedBy));
            }

            for (auto groupIterator = groupCounts.constBegin(); groupIterator != groupCounts.constEnd(); ++groupIterator)
            {
                appendWin32kRuntimeDomainExamples(lines, domainObject, groupIterator.key(), 2);
            }
        }
    }

    // win32kPublicPdbCatalogPreview 作用：
    // - 读取随程序发布的 win32k public PDB deep JSON；
    // - 展示 public symbol/公开类型统计、私有 GUI layout 缺口和代表符号；
    // - 返回：适合单 HWND 详情区展示的多行文本，不触发 R0 调用。
    ks::ui::FieldDocument win32kPublicPdbCatalogPreview()
    {
        static QMutex cacheMutex;
        static ks::ui::FieldDocument cachedText;
        {
            QMutexLocker locker(&cacheMutex);
            if (!cachedText.isEmpty())
            {
                return cachedText;
            }
        }

        const auto storeAndReturn = [](const ks::ui::FieldDocument& text) -> ks::ui::FieldDocument
        {
            QMutexLocker locker(&cacheMutex);
            cachedText = text;
            return cachedText;
        };

        const QString jsonPath = findWin32kPublicDeepJsonPath();
        if (jsonPath.isEmpty())
        {
            return storeAndReturn(ks::ui::FieldDocument{}.note(QStringLiteral(
                "[Win32K Public PDB Catalog]\n"
                "未找到 profiles/pdb_deep_offsets/win32k_gui_public_*_deep_offsets.json；"
                "窗口详情只能显示 R0 readiness，无法展示 public symbol 事实库。")));
        }

        QJsonParseError parseError{};
        QString readErrorText;
        const QJsonDocument document = ks::profile::readProfileJsonDocument(jsonPath, &parseError, &readErrorText);
        if (parseError.error != QJsonParseError::NoError || !document.isObject())
        {
            return storeAndReturn(ks::ui::FieldDocument{}.note(QStringLiteral(
                "[Win32K Public PDB Catalog]\n"
                "win32k public deep JSON 解析失败：%1；文件=%2")
                .arg(readErrorText.isEmpty() ? parseError.errorString() : readErrorText)
                .arg(jsonPath)));
        }

        const QJsonObject rootObject = document.object();
        const QJsonObject statsObject = rootObject.value(QStringLiteral("stats")).toObject();
        ks::ui::FieldDocument lines;
        lines.section(QStringLiteral("Win32K Public PDB Catalog"));
        lines.field(QStringLiteral("Source"), QStringLiteral("%1").arg(jsonPath));
        lines.field(QStringLiteral("Modules/PublicSymbols/PublicFields"), QStringLiteral("%1 / %2 / %3")
            .arg(win32kJsonInt(statsObject, QStringLiteral("moduleCount"), 0))
            .arg(win32kJsonInt(statsObject, QStringLiteral("publicSymbolCount"), 0))
            .arg(win32kJsonInt(statsObject, QStringLiteral("fieldCount"), 0)));
        lines.field(QStringLiteral("PrivateGuiLayoutReady"), QStringLiteral("%1")
            .arg(statsObject.value(QStringLiteral("privateTypeReady")).toBool(false) ? QStringLiteral("是") : QStringLiteral("否")));

        // runtimeDetailCatalog 是生成器新写入的结构化能力目录：
        // - 它把窗口、GUI 线程、热键、Hook、Desktop/Session 拆成独立域；
        // - UI 详情区据此展示缺失 private type 和可用 public symbol 示例；
        // - 这样用户能看到“为什么不能深读”和“当前已经有哪些具体证据”。
        appendWin32kRuntimeCatalogPreview(lines, rootObject);

        const QJsonObject missingByModule =
            rootObject.value(QStringLiteral("missingPrivateTypesByModule")).toObject();
        for (auto iterator = missingByModule.constBegin(); iterator != missingByModule.constEnd(); ++iterator)
        {
            QStringList missingTypes;
            const QJsonArray missingArray = iterator.value().toArray();
            for (const QJsonValue& missingValue : missingArray)
            {
                if (missingValue.isString())
                {
                    missingTypes.push_back(missingValue.toString());
                }
            }
            lines.field(QStringLiteral("MissingPrivateTypes[%1]").arg(iterator.key()),
                missingTypes.isEmpty() ? QStringLiteral("<none>") : missingTypes.join(QStringLiteral(", ")));
        }

        lines.field(QStringLiteral("说明"), QStringLiteral("publicSymbols 可用于函数/模块归因；tagWND/tagTHREADINFO/tagQ/tagHOOK/tagHOTKEY 字段读取仍需要 private PDB 或经验证 profile。"));

        const QJsonArray moduleArray = rootObject.value(QStringLiteral("modules")).toArray();
        for (const QJsonValue& moduleValue : moduleArray)
        {
            const QJsonObject moduleObject = moduleValue.toObject();
            const QJsonObject sourceObject = moduleObject.value(QStringLiteral("source")).toObject();
            const QJsonObject moduleStatsObject = moduleObject.value(QStringLiteral("stats")).toObject();
            lines.field(QStringLiteral("Module"), QStringLiteral("%1 PDB=%2 Age=%3 PublicSymbols=%4 Fields=%5")
                .arg(win32kJsonString(moduleObject, QStringLiteral("moduleName"), QStringLiteral("<module>")))
                .arg(win32kJsonString(sourceObject, QStringLiteral("pdbGuid"), QStringLiteral("<guid>")))
                .arg(win32kJsonInt(sourceObject, QStringLiteral("pdbAge"), 0))
                .arg(win32kJsonInt(moduleStatsObject, QStringLiteral("publicSymbolCount"), 0))
                .arg(win32kJsonInt(moduleStatsObject, QStringLiteral("fieldCount"), 0)));
            appendWin32kPublicSymbolExamples(lines, moduleObject, QStringLiteral("window_object"), 3);
            appendWin32kPublicSymbolExamples(lines, moduleObject, QStringLiteral("gui_thread_queue"), 3);
            appendWin32kPublicSymbolExamples(lines, moduleObject, QStringLiteral("hotkey_hook"), 3);
            appendWin32kPublicSymbolExamples(lines, moduleObject, QStringLiteral("desktop_session"), 2);
        }

        const QJsonArray notesArray = rootObject.value(QStringLiteral("notes")).toArray();
        for (const QJsonValue& noteValue : notesArray)
        {
            if (noteValue.isString())
            {
                lines.field(QStringLiteral("Note"), QStringLiteral("%1").arg(noteValue.toString()));
            }
        }

        return storeAndReturn(lines);
    }

    // win32kPrivateLayoutLimitationText 作用：
    // - 说明 public win32k PDB 当前缺少 tagWND/tagTHREADINFO/tagQ 等私有结构；
    // - 输入：无；
    // - 返回：适合摘要区和表格明细列展示的人读说明。
    QString win32kPrivateLayoutLimitationText()
    {
        return QStringLiteral(
            "公开 win32k PDB 缺少 tagWND、tagTHREADINFO 等私有 GUI 结构布局，R0 单窗口详情只能报告模块、配置与能力就绪状态，无法安全读取 tagWND 字段。");
    }

    // readableDriverDetailText 作用：
    // - 输入 rawDetail：R0/R3 wrapper 返回的原始 detail 文本，fallbackText：空值替代说明；
    // - 处理：把常见英文 IOCTL/unsupported/profile/capability 日志折叠为中文可读解释；
    // - 返回：适合放入表格“明细”末列的短文本，避免直接暴露 DeviceIoControl 原始日志。
    QString readableDriverDetailText(
        const QString& rawDetail,
        const QString& fallbackText = QStringLiteral("驱动未提供额外明细"))
    {
        QString detailText = rawDetail.trimmed();
        detailText.replace(QChar('\r'), QChar(' '));
        detailText.replace(QChar('\n'), QChar(' '));
        detailText = detailText.simplified();

        if (detailText.isEmpty() ||
            detailText == QStringLiteral("<empty>") ||
            detailText == QStringLiteral("<none>") ||
            detailText == QStringLiteral("无额外说明"))
        {
            return fallbackText;
        }
        if (detailText.contains(QStringLiteral("DeviceIoControl"), Qt::CaseInsensitive))
        {
            return QStringLiteral("驱动调用失败或当前 R3/R0 协议版本不匹配");
        }
        if (detailText.contains(QStringLiteral("tagWND"), Qt::CaseInsensitive) &&
            (detailText.contains(QStringLiteral("not wired"), Qt::CaseInsensitive) ||
             detailText.contains(QStringLiteral("not been wired"), Qt::CaseInsensitive) ||
             detailText.contains(QStringLiteral("waiting for"), Qt::CaseInsensitive) ||
             detailText.contains(QStringLiteral("private"), Qt::CaseInsensitive)))
        {
            return win32kPrivateLayoutLimitationText();
        }
        if (detailText.contains(QStringLiteral("unsupported"), Qt::CaseInsensitive) ||
            detailText.contains(QStringLiteral("not supported"), Qt::CaseInsensitive))
        {
            return QStringLiteral("当前驱动/协议暂不支持此只读查询");
        }
        if (detailText.contains(QStringLiteral("profile"), Qt::CaseInsensitive) &&
            (detailText.contains(QStringLiteral("missing"), Qt::CaseInsensitive) ||
             detailText.contains(QStringLiteral("not found"), Qt::CaseInsensitive)))
        {
            return QStringLiteral("缺少匹配的 PDB/DynData profile，已降级为可用字段展示");
        }
        if (detailText.contains(QStringLiteral("capability"), Qt::CaseInsensitive) &&
            (detailText.contains(QStringLiteral("missing"), Qt::CaseInsensitive) ||
             detailText.contains(QStringLiteral("denied"), Qt::CaseInsensitive)))
        {
            return QStringLiteral("DynData capability 未满足，相关深度字段暂不可用");
        }
        if (detailText.contains(QStringLiteral("buffer"), Qt::CaseInsensitive) &&
            detailText.contains(QStringLiteral("trunc"), Qt::CaseInsensitive))
        {
            return QStringLiteral("结果过多，当前缓冲区内只展示截断后的前部证据");
        }
        return detailText;
    }

    // auditStateText 作用：
    // - 将新 R0 variable audit wrapper 的状态归一成 ok/unsupported/unavailable；
    // - 输入 result：带 io/unsupported 字段的结果结构；
    // - 返回：给表格诊断行展示的短状态。
    template <typename TResult>
    QString auditStateText(const TResult& result)
    {
        if (result.io.ok)
        {
            return QStringLiteral("ok");
        }
        if (result.unsupported)
        {
            return QStringLiteral("unsupported");
        }
        return QStringLiteral("unavailable");
    }

    // auditMessageText 作用：
    // - 汇总 IO 状态、返回行数和错误消息；
    // - 输入 name：wrapper 名，result：ArkDriverClient 结果；
    // - 返回：可放进“明细”列的一行诊断文本。
    template <typename TResult>
    QString auditMessageText(const QString& name, const TResult& result)
    {
        const QString messageText = QString::fromStdString(result.io.message).trimmed().isEmpty()
            ? QStringLiteral("<empty>")
            : QString::fromStdString(result.io.message);
        const bool isWin32kAudit =
            name.contains(QStringLiteral("Win32k"), Qt::CaseInsensitive) ||
            name.contains(QStringLiteral("win32k"), Qt::CaseInsensitive);

        QString readableStateText;
        if (result.io.ok)
        {
            if (isWin32kAudit &&
                result.status == KSWORD_ARK_WIN32K_STATUS_PROFILE_MISSING)
            {
                readableStateText = QStringLiteral("驱动入口可用，但缺少对应 win32k PDB profile/字段映射，当前不会返回结构化行");
            }
            else if (isWin32kAudit &&
                result.status == KSWORD_ARK_WIN32K_STATUS_WIN32K_NOT_FOUND)
            {
                readableStateText = QStringLiteral("驱动入口可用，但未定位 win32k/win32kbase/win32kfull 模块");
            }
            else if (isWin32kAudit &&
                result.status == KSWORD_ARK_WIN32K_STATUS_ENUM_FAILED)
            {
                readableStateText = QStringLiteral("驱动入口可用，但底层枚举模式/Session 不匹配，当前不会返回结构化行");
            }
            else
            {
                readableStateText = result.returnedCount == 0U
                    ? QStringLiteral("驱动接口可用，但本次没有返回结构化行")
                    : QStringLiteral("驱动接口可用，已返回结构化行");
            }
        }
        else if (result.unsupported)
        {
            readableStateText = QStringLiteral("当前驱动未提供此 Win32k 查询接口");
        }
        else
        {
            readableStateText = QStringLiteral("驱动接口暂不可用，页面使用本地只读 fallback");
        }

        const QString readableMessageText =
            messageText.contains(QStringLiteral("DeviceIoControl"), Qt::CaseInsensitive)
            ? QStringLiteral("驱动调用失败或版本不匹配，已保留本地证据行")
            : (messageText == QStringLiteral("<empty>") ? QStringLiteral("无额外驱动消息") : messageText);

        return QStringLiteral("%1：%2；驱动报告 %3/%4 行；最近状态 %5；说明：%6")
            .arg(name)
            .arg(readableStateText)
            .arg(result.returnedCount)
            .arg(result.totalCount)
            .arg(formatNtStatusText(result.lastStatus))
            .arg(readableMessageText);
    }

    // win32kEmptyStateText 作用：
    // - 输入 result：Win32K 结构化枚举结果；
    // - 处理：把“IOCTL 成功但没有行”的根因拆成缺 profile、模块缺失、空结果等；
    // - 返回：表格状态列文本，避免把 profile-gated 空响应误显示为 ok。
    template <typename TResult>
    QString win32kEmptyStateText(const TResult& result)
    {
        if (!result.io.ok)
        {
            return result.unsupported ? QStringLiteral("unsupported") : QStringLiteral("unavailable");
        }
        switch (result.status)
        {
        case KSWORD_ARK_WIN32K_STATUS_PROFILE_MISSING:
            return QStringLiteral("profile-missing");
        case KSWORD_ARK_WIN32K_STATUS_WIN32K_NOT_FOUND:
            return QStringLiteral("win32k-not-found");
        case KSWORD_ARK_WIN32K_STATUS_UNSUPPORTED:
            return QStringLiteral("unsupported");
        case KSWORD_ARK_WIN32K_STATUS_BUFFER_TRUNCATED:
            return QStringLiteral("truncated");
        case KSWORD_ARK_WIN32K_STATUS_ENUM_FAILED:
            return QStringLiteral("enum-failed");
        case KSWORD_ARK_WIN32K_STATUS_OK:
            return result.returnedCount == 0U ? QStringLiteral("empty") : QStringLiteral("ok");
        default:
            return QStringLiteral("status-%1").arg(result.status);
        }
    }

    // keyboardMessageText 作用：
    // - 汇总旧 keyboard hotkey/hook wrapper 的状态；
    // - 输入 name：wrapper 名，result：Keyboard 枚举结果；
    // - 返回：可放进 fallback 诊断行的一行文本。
    template <typename TResult>
    QString keyboardMessageText(const QString& name, const TResult& result)
    {
        const QString messageText = QString::fromStdString(result.io.message).trimmed().isEmpty()
            ? QStringLiteral("<empty>")
            : QString::fromStdString(result.io.message);

        const QString readableStateText = result.io.ok
            ? (result.returnedCount == 0U
                ? QStringLiteral("键盘备用查询可用，但未返回热键或钩子记录")
                : QStringLiteral("键盘备用查询已返回记录"))
            : QStringLiteral("键盘备用查询当前不可用");
        const QString readableMessageText =
            messageText.contains(QStringLiteral("DeviceIoControl"), Qt::CaseInsensitive)
            ? QStringLiteral("旧版键盘查询失败或驱动未提供此接口")
            : (messageText == QStringLiteral("<empty>") ? QStringLiteral("无额外驱动消息") : messageText);

        return QStringLiteral("%1：%2；驱动报告 %3/%4 行；最近状态 %5；说明：%6")
            .arg(name)
            .arg(readableStateText)
            .arg(result.returnedCount)
            .arg(result.totalCount)
            .arg(formatNtStatusText(result.lastStatus))
            .arg(readableMessageText);
    }

    // keyboardEmptyStateText 作用：
    // - 输入 result：旧 keyboard fallback 枚举结果；
    // - 处理：把 pattern/session/unsupported 等状态转为短文本；
    // - 返回：热键/Hook 表 fallback 状态列文本。
    template <typename TResult>
    QString keyboardEmptyStateText(const TResult& result)
    {
        if (!result.io.ok)
        {
            return QStringLiteral("keyboard-unavailable");
        }
        switch (result.status)
        {
        case KSWORD_ARK_KEYBOARD_ENUM_STATUS_OK:
            return result.returnedCount == 0U ? QStringLiteral("keyboard-empty") : QStringLiteral("keyboard-ok");
        case KSWORD_ARK_KEYBOARD_ENUM_STATUS_UNSUPPORTED:
            return QStringLiteral("keyboard-unsupported");
        case KSWORD_ARK_KEYBOARD_ENUM_STATUS_WIN32K_NOT_FOUND:
            return QStringLiteral("keyboard-win32k-not-found");
        case KSWORD_ARK_KEYBOARD_ENUM_STATUS_PATTERN_NOT_FOUND:
            return QStringLiteral("keyboard-pattern-not-found");
        case KSWORD_ARK_KEYBOARD_ENUM_STATUS_SESSION_UNAVAILABLE:
            return QStringLiteral("keyboard-session-unavailable");
        case KSWORD_ARK_KEYBOARD_ENUM_STATUS_BUFFER_TRUNCATED:
            return QStringLiteral("keyboard-truncated");
        case KSWORD_ARK_KEYBOARD_ENUM_STATUS_READ_FAILED:
            return QStringLiteral("keyboard-read-failed");
        default:
            return QStringLiteral("keyboard-status-%1").arg(result.status);
        }
    }

    // clipboardSnapshotRows 作用：
    // - 输入 clipboardObject：当前 UI 线程可访问的剪贴板对象；
    // - 处理：只生成类型化摘要，避免用户刚复制的审计表 TSV 被误显示成“剪贴板审计真实内容”；
    // - 返回：剪贴板页键值行，不抓取消息、不安装 hook、不解析敏感 payload。
    QVector<QStringList> clipboardSnapshotRows(const QClipboard* clipboardObject)
    {
        QVector<QStringList> rows;
        rows.reserve(8);
        if (clipboardObject == nullptr)
        {
            rows.push_back(QStringList{ QStringLiteral("ClipboardAvailable"), QStringLiteral("否") });
            rows.push_back(QStringList{ QStringLiteral("说明"), QStringLiteral("QApplication::clipboard 不可用，无法读取 UI 会话剪贴板摘要。") });
            return rows;
        }

        const QMimeData* mimeData = clipboardObject->mimeData(QClipboard::Clipboard);
        rows.push_back(QStringList{ QStringLiteral("ClipboardAvailable"), QStringLiteral("是") });
        rows.push_back(QStringList{ QStringLiteral("OwnsClipboard"), boolText(clipboardObject->ownsClipboard()) });
        if (mimeData == nullptr)
        {
            rows.push_back(QStringList{ QStringLiteral("MimeData"), QStringLiteral("<无>") });
            rows.push_back(QStringList{ QStringLiteral("说明"), QStringLiteral("剪贴板当前没有可读 MIME 数据。") });
            return rows;
        }

        rows.push_back(QStringList{ QStringLiteral("HasText"), boolText(mimeData->hasText()) });
        rows.push_back(QStringList{ QStringLiteral("HasHtml"), boolText(mimeData->hasHtml()) });
        rows.push_back(QStringList{ QStringLiteral("HasImage"), boolText(mimeData->hasImage()) });
        rows.push_back(QStringList{ QStringLiteral("HasUrls"), boolText(mimeData->hasUrls()) });
        rows.push_back(QStringList{ QStringLiteral("Formats"), mimeData->formats().join(QStringLiteral("; ")) });

        if (mimeData->hasText())
        {
            QString textPreview = mimeData->text();
            const bool looksLikeAuditTableRow =
                textPreview.contains(QChar('\t')) &&
                (textPreview.contains(QStringLiteral("queryWin32k"), Qt::CaseInsensitive) ||
                 textPreview.contains(QStringLiteral("<无Hook行>"), Qt::CaseInsensitive) ||
                 textPreview.contains(QStringLiteral("<无热键行>"), Qt::CaseInsensitive));
            if (looksLikeAuditTableRow)
            {
                rows.push_back(QStringList{
                    QStringLiteral("TextPreview"),
                    QStringLiteral("<已隐藏：当前剪贴板内容疑似 KSword 复制的表格行>") });
            }
            else
            {
                textPreview.replace(QChar('\r'), QChar(' '));
                textPreview.replace(QChar('\n'), QChar(' '));
                textPreview = textPreview.simplified();
                if (textPreview.size() > 160)
                {
                    textPreview = textPreview.left(160) + QStringLiteral("...");
                }
                rows.push_back(QStringList{ QStringLiteral("TextPreview"), textPreview.isEmpty() ? QStringLiteral("<空文本>") : textPreview });
            }
        }
        else
        {
            rows.push_back(QStringList{ QStringLiteral("TextPreview"), QStringLiteral("<非文本剪贴板>") });
        }

        rows.push_back(QStringList{ QStringLiteral("MessageOnly窗口"), QStringLiteral("建议在“窗口管理”窗口列表中 cross-view 标注") });
        rows.push_back(QStringList{ QStringLiteral("说明"), QStringLiteral("只读显示剪贴板 MIME 摘要；不抓取消息，疑似 KSword 复制的表格行已隐藏。") });
        return rows;
    }

    QString wideArrayToQString(const wchar_t* const bufferPointer, const std::size_t maxChars);

    // win32kRuntimeStatusText 作用：
    // - 把单 HWND runtime detail 的状态转换为人可读短文本；
    // - 输入 statusValue：KSWORD_ARK_WIN32K_STATUS_*；
    // - 返回：用于窗口表“明细”列的稳定说明。
    QString win32kRuntimeStatusText(const std::uint32_t statusValue)
    {
        switch (statusValue)
        {
        case KSWORD_ARK_WIN32K_STATUS_OK:
            return QStringLiteral("OK");
        case KSWORD_ARK_WIN32K_STATUS_PARTIAL:
            return QStringLiteral("Partial（部分字段可用）");
        case KSWORD_ARK_WIN32K_STATUS_UNSUPPORTED:
            return QStringLiteral("Unsupported（驱动/协议不支持）");
        case KSWORD_ARK_WIN32K_STATUS_PROFILE_MISSING:
            return QStringLiteral("ProfileMissing（缺少PDB profile）");
        case KSWORD_ARK_WIN32K_STATUS_WIN32K_NOT_FOUND:
            return QStringLiteral("Win32kNotFound（模块未找到）");
        case KSWORD_ARK_WIN32K_STATUS_BUFFER_TRUNCATED:
            return QStringLiteral("BufferTruncated（结果被截断）");
        case KSWORD_ARK_WIN32K_STATUS_READ_FAILED:
            return QStringLiteral("ReadFailed（读取失败）");
        case KSWORD_ARK_WIN32K_STATUS_ENUM_FAILED:
            return QStringLiteral("EnumFailed（枚举失败）");
        case KSWORD_ARK_WIN32K_STATUS_UNKNOWN:
            return QStringLiteral("Unknown（未初始化）");
        default:
            return QStringLiteral("Status(%1)").arg(statusValue);
        }
    }

    // win32kRectText 作用：
    // - 把 R0 返回的 RECT 转成短文本；
    // - 输入 rect：窗口或 client 矩形；
    // - 返回：left,top,width,height 形式，便于读表。
    QString win32kRectText(const KSWORD_ARK_WIN32K_RECT& rect)
    {
        const long width = rect.right - rect.left;
        const long height = rect.bottom - rect.top;
        return QStringLiteral("[%1,%2 %3x%4]")
            .arg(rect.left)
            .arg(rect.top)
            .arg(width)
            .arg(height);
    }

    // win32kReadStatusText 作用：
    // - 把 title/class 等字段级读取状态转换成可读文本；
    // - 输入 statusValue：KSWORD_ARK_WIN32K_READ_STATUS_*；
    // - 返回：字段读取结果说明。
    QString win32kReadStatusText(const std::uint32_t statusValue)
    {
        switch (statusValue)
        {
        case KSWORD_ARK_WIN32K_READ_STATUS_NOT_REQUESTED:
            return QStringLiteral("NotRequested");
        case KSWORD_ARK_WIN32K_READ_STATUS_OK:
            return QStringLiteral("OK");
        case KSWORD_ARK_WIN32K_READ_STATUS_UNSUPPORTED:
            return QStringLiteral("Unsupported");
        case KSWORD_ARK_WIN32K_READ_STATUS_PROFILE_MISSING:
            return QStringLiteral("ProfileMissing");
        case KSWORD_ARK_WIN32K_READ_STATUS_READ_FAILED:
            return QStringLiteral("ReadFailed");
        case KSWORD_ARK_WIN32K_READ_STATUS_TRUNCATED:
            return QStringLiteral("Truncated");
        default:
            return QStringLiteral("ReadStatus(%1)").arg(statusValue);
        }
    }

    // win32kWindowSnapshotDetailText 作用：
    // - 把单行窗口快照转换成面向人的审计摘要；
    // - 输入 entry：R0 win32k window 行，runtimeDetailText：可选单 HWND detail；
    // - 返回：表格末列明细，不再直接塞驱动原始日志。
    QString win32kWindowSnapshotDetailText(
        const KSWORD_ARK_WIN32K_WINDOW_ENTRY& entry,
        const QString& runtimeDetailText)
    {
        const QString snapshotText =
            readableDriverDetailText(
                wideArrayToQString(entry.detail, KSWORD_ARK_WIN32K_DETAIL_CHARS),
                QStringLiteral("窗口快照未提供额外驱动说明"));
        return QStringLiteral(
            "快照：%1；fieldFlags=%2；tagWND=%3；threadInfo=%4；desktop=%5；"
            "windowRect=%6；clientRect=%7；titleRead=%8；classRead=%9；%10；驱动说明=%11")
            .arg(win32kRuntimeStatusText(entry.status))
            .arg(formatUInt64Hex(entry.fieldFlags))
            .arg(formatUInt64Hex(entry.tagWnd))
            .arg(formatUInt64Hex(entry.threadInfo))
            .arg(formatUInt64Hex(entry.desktopObject))
            .arg(win32kRectText(entry.windowRect))
            .arg(win32kRectText(entry.clientRect))
            .arg(win32kReadStatusText(entry.titleStatus))
            .arg(win32kReadStatusText(entry.classStatus))
            .arg(runtimeDetailText)
            .arg(snapshotText);
    }

    // win32kWindowRuntimeDetailText 作用：
    // - 调用 ArkDriverClient 单 HWND detail wrapper 并生成可读摘要；
    // - 输入 hwnd/processId/threadId：窗口快照行中的身份字段；
    // - 返回：只读诊断文本，不安装 hook、不读取消息 payload。
    ks::ui::FieldDocument win32kWindowRuntimeDocument(
        const std::uint64_t hwnd,
        const std::uint32_t processId,
        const std::uint32_t threadId)
    {
        const ksword::ark::Win32kWindowRuntimeDetailResult detailResult =
            ksword::ark::DriverClient().queryWin32kWindowDetail(hwnd, processId, threadId);
        if (!detailResult.io.ok)
        {
            const QString rawMessage =
                QString::fromStdString(detailResult.io.message).trimmed();
            if (detailResult.unsupported)
            {
                return ks::ui::FieldDocument{}.note(QStringLiteral("单窗口详情：当前驱动未提供该 IOCTL。"));
            }
            if (rawMessage.contains(QStringLiteral("DeviceIoControl"), Qt::CaseInsensitive))
            {
                return ks::ui::FieldDocument{}.note(QStringLiteral("单窗口详情：驱动调用失败或版本不匹配。"));
            }
            return ks::ui::FieldDocument{}.note(QStringLiteral("单窗口详情：%1")
                .arg(rawMessage.isEmpty() ? QStringLiteral("暂不可用。") : rawMessage));
        }

        const KSWORD_ARK_WIN32K_WINDOW_DETAIL_RESPONSE& response = detailResult.response;
        ks::ui::FieldDocument detail;
        detail.section(QStringLiteral("Win32K Window Runtime Detail"));
        detail.field(QStringLiteral("状态"), win32kRuntimeStatusText(response.status));
        detail.field(QStringLiteral("HWND"), formatUInt64Hex(response.hwnd));
        detail.field(QStringLiteral("PID"), QString::number(response.processId));
        detail.field(QStringLiteral("TID"), QString::number(response.threadId));
        detail.field(QStringLiteral("tagWND"), formatUInt64Hex(response.tagWnd));
        detail.field(QStringLiteral("threadInfo"), formatUInt64Hex(response.threadInfo));
        detail.field(QStringLiteral("queue"), formatUInt64Hex(response.queueObject));
        detail.field(QStringLiteral("desktop"), formatUInt64Hex(response.desktopObject));
        detail.field(QStringLiteral("capability"), formatUInt64Hex(response.capabilityMask));
        detail.field(QStringLiteral("missing"), formatUInt64Hex(response.missingCapabilityMask));
        detail.field(QStringLiteral("fieldFlags"), formatUInt64Hex(response.fieldFlags));
        detail.note(readableDriverDetailText(wideArrayToQString(response.detail,
            KSWORD_ARK_RUNTIME_DETAIL_TEXT_CHARS), QStringLiteral("单窗口详情未提供额外驱动说明")));
        return detail;
    }

    // tableCopyMenuStyle 作用：
    // - 为新增右键菜单提供不透明背景，避免继承透明/黑底黑字；
    // - 输入：无；
    // - 返回：QMenu 样式表。
    QString tableCopyMenuStyle()
    {
        return KswordTheme::ContextMenuStyle();
    }

    // auditTableStyle 作用：
    // - 为 WindowDock 新增审计表格显式设置不透明背景、文字色和选中态；
    // - 输入：无；
    // - 返回：可直接应用到 QTableWidget 的样式文本，避免继承父级透明/深色样式后“有行但看起来空白”。
    QString auditTableStyle()
    {
        // 这里使用真实 #RRGGBB，而不是 palette(base) 这类动态 role：
        // - 某些父级 Dock 样式会把 palette role 继续继承成透明或异常颜色；
        // - 用户反馈“表格完全不显示”时，行模型已经有兜底数据，最需要先保证绘制层可见；
        // - 返回值只影响审计表外观，不改变表格数据和任何 R0/R3 查询逻辑。
        const QString surfaceColor = KswordTheme::SurfaceColorHex();
        const QString surfaceAltColor = KswordTheme::SurfaceAltColorHex();
        const QString borderColor = KswordTheme::BorderColorHex();
        const QString textColor = KswordTheme::TextPrimaryColorHex();

        return QStringLiteral(
            "QTableView{"
            "  background-color:%1;"
            "  alternate-background-color:%2;"
            "  color:%3;"
            "  gridline-color:%4;"
            "}"
            "QTableView::item{"
            "  color:%3;"
            "  padding:3px 5px;"
            "}"
            "QHeaderView::section{"
            "  background:transparent; /* %2 */"
            "  background-color:transparent;"
            "  color:%3;"
            "  border:1px solid %4;"
            "  padding:4px 6px;"
            "}")
            .arg(surfaceColor)
            .arg(surfaceAltColor)
            .arg(textColor)
            .arg(borderColor)
            .arg(KswordTheme::AccentHex(KswordTheme::AccentRole::Blue));
    }

    // transparentAuditTableStyle 作用：
    // - 为 WindowDock 的透明结构化表格保留父级 Tab 页背景；
    // - 表格本体、viewport 和交替行均不绘制独立底色，避免遮住 Dock 背景；
    // - 返回：可直接应用到 QTableWidget 的透明样式文本。
    QString transparentAuditTableStyle()
    {
        const QString borderColor = KswordTheme::BorderColorHex();
        const QString textColor = KswordTheme::TextPrimaryColorHex();

        return QStringLiteral(
            "QTableView{"
            "  background:transparent;"
            "  background-color:transparent;"
            "  alternate-background-color:transparent;"
            "  color:%1;"
            "  gridline-color:%2;"
            "}"
            "QTableView::viewport{"
            "  background:transparent;"
            "  background-color:transparent;"
            "}"
            "QTableView::item{"
            "  color:%1;"
            "  padding:3px 5px;"
            "}"
            "QHeaderView::section{"
            "  background:transparent;"
            "  background-color:transparent;"
            "  color:%1;"
            "  border:1px solid %2;"
            "  padding:4px 6px;"
            "}")
            .arg(textColor)
            .arg(borderColor);
    }

    // applyAuditTablePalette 作用：
    // - 输入 table：WindowDock 审计页中的只读表格；
    // - 处理：同时写 QPalette 和 viewport 背景，避免父级透明 Dock 或异常 QSS 让表格“有行但看不见”；
    // - 返回：无，只影响控件绘制，不改变任何 R0/R3 数据路径。
    void applyAuditTablePalette(ks::ui::ImmutableValueTable* table)
    {
        if (table == nullptr)
        {
            return;
        }

        const bool usesTransparentBackground =
            table->property("ksword_transparent_audit_table").toBool();
        QPalette tablePalette = table->palette();
        tablePalette.setColor(QPalette::Base, KswordTheme::SurfaceColor());
        tablePalette.setColor(QPalette::AlternateBase, KswordTheme::SurfaceAltColor());
        tablePalette.setColor(QPalette::Text, KswordTheme::TextPrimaryColor());
        tablePalette.setColor(QPalette::WindowText, KswordTheme::TextPrimaryColor());
        tablePalette.setColor(QPalette::HighlightedText, KswordTheme::OnAccentColor());
        tablePalette.setColor(QPalette::Highlight, KswordTheme::AccentColor(KswordTheme::AccentRole::Blue));
        if (table->palette() != tablePalette)
        {
            table->setPalette(tablePalette);
        }
        table->setAlternatingRowColors(!usesTransparentBackground);
        table->setAutoFillBackground(!usesTransparentBackground);
        table->setAttribute(Qt::WA_StyledBackground, usesTransparentBackground);
        if (table->viewport() != nullptr)
        {
            if (table->viewport()->palette() != tablePalette)
            {
                table->viewport()->setPalette(tablePalette);
            }
            table->viewport()->setAutoFillBackground(!usesTransparentBackground);
            table->viewport()->setAttribute(Qt::WA_StyledBackground, usesTransparentBackground);
        }
    }

    void refreshAuditTableTheme(ks::ui::ImmutableValueTable* table)
    {
        if (table == nullptr)
        {
            return;
        }

        // 只替换本页拥有的表格规则，保留共享表格呈现及额外业务样式块。
        const QString oldRules = table->property("ksword_window_audit_style_block").toString();
        const QString rules = table->property("ksword_transparent_audit_table").toBool()
            ? transparentAuditTableStyle() : auditTableStyle();
        QString style = table->styleSheet();
        if (oldRules != rules || !style.contains(rules))
        {
            if (!oldRules.isEmpty())
            {
                style.remove(oldRules);
            }
            if (!style.isEmpty() && !style.endsWith(QChar('\n')))
            {
                style += QChar('\n');
            }
            style += rules;
            table->setProperty("ksword_window_audit_style_block", rules);
            const QPointer<ks::ui::ImmutableValueTable> guardedTable(table);
            if (table->styleSheet() != style)
            {
                table->setStyleSheet(style);
            }
            if (guardedTable == nullptr)
            {
                return;
            }
        }
        applyAuditTablePalette(table);
        if (table->viewport() != nullptr)
        {
            table->viewport()->update();
        }
    }

    class AuditTableThemeOnShow final : public QObject
    {
    public:
        explicit AuditTableThemeOnShow(ks::ui::ImmutableValueTable* table)
            : QObject(table), m_table(table)
        {
            table->installEventFilter(this);
        }

    protected:
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (watched == m_table.data() && event->type() == QEvent::Show)
            {
                // 隐藏 Tab 换肤时无需改树；首次重新展示在绘制前补齐当前主题。
                refreshAuditTableTheme(m_table.data());
            }
            return QObject::eventFilter(watched, event);
        }

    private:
        QPointer<ks::ui::ImmutableValueTable> m_table; // 过滤器与表格同寿命，不跨页面保存裸指针。
    };

    // applyTransparentAuditTableBackground 作用：
    // - 输入 table：需要穿透父级背景的 WindowDock 审计表；
    // - 处理：写入持久化属性、透明 QSS 和绘制属性；
    // - 返回：无。后续刷新调用 applyAuditTablePalette 时会保留透明状态。
    void applyTransparentAuditTableBackground(ks::ui::ImmutableValueTable* table)
    {
        if (table == nullptr)
        {
            return;
        }

        table->setProperty("ksword_transparent_audit_table", true);
        refreshAuditTableTheme(table);
    }

    // copyTableCurrentRow 作用：
    // - 把当前表格行按 TSV 复制到剪贴板；
    // - 输入 table：目标表格；
    // - 返回：无，失败时静默保持 UI 稳定。
    void copyTableCurrentRow(ks::ui::ImmutableValueTable* table)
    {
        if (table == nullptr || QApplication::clipboard() == nullptr)
        {
            return;
        }

        const int rowIndex = table->currentRow();
        if (rowIndex < 0 || rowIndex >= table->rowCount())
        {
            return;
        }

        QStringList fields;
        fields.reserve(table->columnCount());
        for (int columnIndex = 0; columnIndex < table->columnCount(); ++columnIndex)
        {
            fields.push_back(table->cell(rowIndex, columnIndex).toString());
        }
        QApplication::clipboard()->setText(fields.join('\t'));
    }

    // installTableCopyMenu 作用：
    // - 给只读表格安装“复制当前行”右键菜单；
    // - 各业务表显式设置 ksword_process_detail_pid_column 时，按该列 PID 添加“转到进程详细信息”；
    // - 如果表格设置了 kswordSandboxPidColumn 属性，则额外添加“上传到沙箱 -> VT”并按该列 PID 上传进程 EXE；
    // - 输入 table：需要安装菜单的表格；
    // - 返回：无，菜单 action 只读，不触发任何系统修改。
    void installTableCopyMenu(ks::ui::ImmutableValueTable* table)
    {
        if (table == nullptr)
        {
            return;
        }

        table->setContextMenuPolicy(Qt::CustomContextMenu);
        QObject::connect(table, &QTableView::customContextMenuRequested, table, [table](const QPoint& localPosition)
        {
            const QModelIndex clickedIndex = table->indexAt(localPosition);
            if (clickedIndex.isValid())
            {
                table->selectionModel()->setCurrentIndex(clickedIndex, QItemSelectionModel::NoUpdate);
                table->selectionModel()->select(clickedIndex, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
            }

            QMenu menu(table);
            menu.setStyleSheet(tableCopyMenuStyle());
            QAction* copyRowAction = menu.addAction(QIcon(QStringLiteral(":/Icon/process_copy_row.svg")), QStringLiteral("复制当前行"));
            // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
            ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
            copyRowAction->setEnabled(table->currentRow() >= 0);

            QAction* openProcessAction = nullptr;
            quint32 processId = 0U;
            const QVariant processDetailPidColumnValue = table->property("ksword_process_detail_pid_column");
            if (processDetailPidColumnValue.isValid())
            {
                const int processDetailPidColumn = processDetailPidColumnValue.toInt();
                bool processIdOk = false;
                processId = processDetailPidColumn >= 0 && processDetailPidColumn < table->columnCount() && table->currentRow() >= 0
                    ? table->cell(table->currentRow(), processDetailPidColumn).toString().trimmed().toUInt(&processIdOk, 10) : 0U;
                openProcessAction = menu.addAction(
                    QIcon(QStringLiteral(":/Icon/process_details.svg")),
                    QStringLiteral("转到进程详细信息"));
                openProcessAction->setEnabled(processIdOk && processId != 0U);
            }

            QAction* uploadVirusTotalAction = nullptr;
            const int sandboxPidColumn = table->property("kswordSandboxPidColumn").toInt();
            if (sandboxPidColumn >= 0 && sandboxPidColumn < table->columnCount())
            {
                menu.addSeparator();
                uploadVirusTotalAction = ks::online_scan::addVirusTotalSandboxMenu(
                    &menu,
                    table,
                    [table, sandboxPidColumn]() -> ks::online_scan::SandboxUploadTarget
                    {
                        // 输入：WindowDock 表格当前行和配置的 PID 列。
                        // 处理：从 PID 列解析 GUI 线程/窗口所属进程。
                        // 返回：空 filePath 表示让统一层按 PID 查询 EXE。
                        ks::online_scan::SandboxUploadTarget uploadTarget;
                        const int rowIndex = table != nullptr ? table->currentRow() : -1;
                        const QString pidText = table != nullptr && rowIndex >= 0 ? table->cell(rowIndex, sandboxPidColumn).toString() : QString();
                        std::uint32_t pidValue = 0;
                        if (pidText.isEmpty() || !ks::online_scan::tryParsePidFromText(pidText, &pidValue))
                        {
                            uploadTarget.errorText = QStringLiteral("当前窗口/GUI线程行没有可解析的 PID。");
                            return uploadTarget;
                        }

                        uploadTarget.filePath = QString::fromStdString(ks::process::QueryProcessPathByPid(pidValue));
                        uploadTarget.sourceText = QStringLiteral("窗口/GUI线程 PID=%1").arg(pidValue);
                        return uploadTarget;
                    });
                if (uploadVirusTotalAction != nullptr)
                {
                    uploadVirusTotalAction->setEnabled(table->currentRow() >= 0);
                }
            }

            QAction* selectedAction = menu.exec(table->viewport()->mapToGlobal(localPosition));
            if (selectedAction == copyRowAction)
            {
                copyTableCurrentRow(table);
            }
            else if (selectedAction == openProcessAction)
            {
                ks::ui::OpenProcessDetailByPid(processId);
            }
        });
    }

    // containsColumnIndex 作用：
    // - 输入 columnGroup：预设列号集合，columnIndex：候选列号；
    // - 处理：判断该列是否属于当前 A/B 预设；
    // - 返回：true 表示应显示该列。
    bool containsColumnIndex(const QVector<int>& columnGroup, const int columnIndex)
    {
        return std::find(columnGroup.begin(), columnGroup.end(), columnIndex) != columnGroup.end();
    }

    // updateColumnPresetButtons 作用：
    // - 输入 table：目标表格，buttonA/buttonB：列组按钮；
    // - 处理：按表格属性刷新按钮着色，自定义列布局时两者均不着色；
    // - 返回：无。
    void updateColumnPresetButtons(
        ks::ui::ImmutableValueTable* table,
        QPushButton* buttonA,
        QPushButton* buttonB)
    {
        if (table == nullptr || buttonA == nullptr || buttonB == nullptr)
        {
            return;
        }

        const QString presetText = table->property("kswordColumnPreset").toString();
        // 按钮属性用途：保存当前选中态，主题刷新时无需重新捕获局部 lambda 指针。
        const bool buttonASelected = presetText == QStringLiteral("A");
        const bool buttonBSelected = presetText == QStringLiteral("B");
        ks::ui::SetSegmentedButtonSelected(buttonA, buttonASelected);
        ks::ui::SetSegmentedButtonSelected(buttonB, buttonBSelected);
        buttonA->setProperty(kColumnPresetSelectedProperty, buttonASelected);
        buttonB->setProperty(kColumnPresetSelectedProperty, buttonBSelected);
    }

    // applyColumnPresetToTable 作用：
    // - 输入 table：目标表格，columnGroup：要显示的列，presetText：A/B 名称；
    // - 处理：仅切换列显隐，不改动行模型、排序和刷新状态；
    // - 返回：无。
    void applyColumnPresetToTable(
        ks::ui::ImmutableValueTable* table,
        const QVector<int>& columnGroup,
        const QString& presetText,
        QPushButton* buttonA,
        QPushButton* buttonB)
    {
        if (table == nullptr)
        {
            return;
        }

        for (int columnIndex = 0; columnIndex < table->columnCount(); ++columnIndex)
        {
            table->setColumnHidden(columnIndex, !containsColumnIndex(columnGroup, columnIndex));
        }
        table->setProperty("kswordColumnPreset", presetText);
        updateColumnPresetButtons(table, buttonA, buttonB);
    }

    // visibleColumnCount 作用：
    // - 输入 table：目标表格；
    // - 处理：统计未隐藏列，避免右键菜单隐藏最后一列；
    // - 返回：可见列数量。
    int visibleColumnCount(ks::ui::ImmutableValueTable* table)
    {
        if (table == nullptr)
        {
            return 0;
        }

        int count = 0;
        for (int columnIndex = 0; columnIndex < table->columnCount(); ++columnIndex)
        {
            if (!table->isColumnHidden(columnIndex))
            {
                ++count;
            }
        }
        return count;
    }

    // createColumnPresetButton 作用：
    // - 输入 parentWidget：父控件，buttonText：A/B 文本，tooltipText：悬停说明；
    // - 处理：创建左右紧贴的短按钮；
    // - 返回：由 Qt 父子树释放的 QPushButton。
    QPushButton* createColumnPresetButton(
        QWidget* parentWidget,
        const QString& buttonText,
        const QString& tooltipText)
    {
        QPushButton* button = new QPushButton(buttonText, parentWidget);
        button->setToolTip(tooltipText);
        button->setCursor(Qt::PointingHandCursor);
        // 该动态属性标识由 WindowDock 主题刷新统一管理的 A/B 列预设按钮。
        button->setProperty(kColumnPresetSelectedProperty, false);
        // 这里只保留列组按钮的紧凑宽度；选中底面和过渡由随后安装的分段控件绘制。
        button->setFixedWidth(24);
        return button;
    }

    // installHeaderColumnMenu 作用：
    // - 输入 table：目标表格，buttonA/buttonB：列组按钮；
    // - 处理：在表头安装显式主题样式右键菜单，允许逐列勾选显示；
    // - 返回：无，手动改列后设置为 Custom 状态。
    void installHeaderColumnMenu(
        ks::ui::ImmutableValueTable* table,
        QPushButton* buttonA,
        QPushButton* buttonB)
    {
        if (table == nullptr || table->horizontalHeader() == nullptr)
        {
            return;
        }

        QHeaderView* headerView = table->horizontalHeader();
        headerView->setContextMenuPolicy(Qt::CustomContextMenu);
        QObject::connect(headerView, &QHeaderView::customContextMenuRequested, table, [table, headerView, buttonA, buttonB](const QPoint& localPosition)
        {
            QMenu menu(table);
            menu.setStyleSheet(tableCopyMenuStyle());
            for (int columnIndex = 0; columnIndex < table->columnCount(); ++columnIndex)
            {
                const QString headerText = table->model()->headerData(columnIndex, Qt::Horizontal, Qt::DisplayRole).toString();
                QAction* columnAction = menu.addAction(headerText);
                columnAction->setCheckable(true);
                columnAction->setChecked(!table->isColumnHidden(columnIndex));
                columnAction->setData(columnIndex);
            }

            QAction* selectedAction = menu.exec(headerView->viewport()->mapToGlobal(localPosition));
            if (selectedAction == nullptr)
            {
                return;
            }

            const int columnIndex = selectedAction->data().toInt();
            const bool shouldShow = selectedAction->isChecked();
            if (!shouldShow && visibleColumnCount(table) <= 1)
            {
                table->setColumnHidden(columnIndex, false);
                return;
            }

            table->setColumnHidden(columnIndex, !shouldShow);
            table->setProperty("kswordColumnPreset", QStringLiteral("Custom"));
            updateColumnPresetButtons(table, buttonA, buttonB);
        });
    }

    // installColumnPresetControls 作用：
    // - 输入 table：目标表格，buttonA/buttonB：列组按钮，groupA/groupB：两组精简列；
    // - 处理：绑定 A/B 切换和表头列菜单，默认应用 A 组；
    // - 返回：无。
    void installColumnPresetControls(
        ks::ui::ImmutableValueTable* table,
        QPushButton* buttonA,
        QPushButton* buttonB,
        const QVector<int>& groupA,
        const QVector<int>& groupB)
    {
        if (table == nullptr || buttonA == nullptr || buttonB == nullptr)
        {
            return;
        }

        QObject::connect(buttonA, &QPushButton::clicked, table, [table, buttonA, buttonB, groupA]()
        {
            applyColumnPresetToTable(table, groupA, QStringLiteral("A"), buttonA, buttonB);
        });
        QObject::connect(buttonB, &QPushButton::clicked, table, [table, buttonA, buttonB, groupB]()
        {
            applyColumnPresetToTable(table, groupB, QStringLiteral("B"), buttonA, buttonB);
        });
        installHeaderColumnMenu(table, buttonA, buttonB);
        applyColumnPresetToTable(table, groupA, QStringLiteral("A"), buttonA, buttonB);
    }

    // wideArrayToQString 作用：
    // - 把 shared/driver 固定 wchar_t 缓冲区转成 QString；
    // - 输入 bufferPointer：固定字符串首地址，maxChars：最大字符数；
    // - 返回：去除尾部 NUL 后的文本，空值显示 <empty>。
    QString wideArrayToQString(const wchar_t* const bufferPointer, const std::size_t maxChars)
    {
        if (bufferPointer == nullptr || maxChars == 0U)
        {
            return QStringLiteral("<empty>");
        }

        std::size_t textLength = 0U;
        while (textLength < maxChars && bufferPointer[textLength] != L'\0')
        {
            ++textLength;
        }

        if (textLength == 0U)
        {
            return QStringLiteral("<empty>");
        }
        return QString::fromWCharArray(bufferPointer, static_cast<int>(textLength));
    }

    // appendIoSummary 作用：
    // - 为每个 ArkDriverClient wrapper 追加统一 IO/unsupported/可读说明摘要；
    // - 输入 text：输出文本，name：wrapper 名称，result：R0 wrapper 结果；
    // - 返回：无，直接追加到 text。
    template <typename TResult>
    void appendIoSummary(ks::ui::FieldDocument& text, const QString& name, const TResult& result)
    {
        text.section(name);
        text.field(QStringLiteral("io.ok"), QStringLiteral("%1").arg(boolText(result.io.ok)));
        text.field(QStringLiteral("unsupported"), QStringLiteral("%1").arg(boolText(result.unsupported)));
        text.field(QStringLiteral("status"), QStringLiteral("%1").arg(result.status));
        text.field(QStringLiteral("lastStatus"), QStringLiteral("%1").arg(result.lastStatus));
        text.field(QStringLiteral("returnedCount/totalCount"), QStringLiteral("%1 / %2")
            .arg(result.returnedCount)
            .arg(result.totalCount));
        text.field(QStringLiteral("entrySize"), QStringLiteral("%1").arg(result.entrySize));
        text.field(QStringLiteral("说明"), QStringLiteral("%1")
            .arg(auditMessageText(name, result)));
    }

    // appendKeyboardIoSummary 作用：
    // - 为旧 keyboard hotkey/hook wrapper 追加可读诊断摘要；
    // - 输入 text：输出文本，name：wrapper 名称，result：Keyboard 枚举结果；
    // - 返回：无，直接追加到 text。
    template <typename TResult>
    void appendKeyboardIoSummary(ks::ui::FieldDocument& text, const QString& name, const TResult& result)
    {
        text.section(name);
        text.field(QStringLiteral("io.ok"), QStringLiteral("%1").arg(boolText(result.io.ok)));
        text.field(QStringLiteral("status"), QStringLiteral("%1").arg(result.status));
        text.field(QStringLiteral("lastStatus"), QStringLiteral("%1").arg(result.lastStatus));
        text.field(QStringLiteral("returnedCount/totalCount"), QStringLiteral("%1 / %2")
            .arg(result.returnedCount)
            .arg(result.totalCount));
        text.field(QStringLiteral("说明"), QStringLiteral("%1")
            .arg(keyboardMessageText(name, result)));
    }

    // appendWin32kProfileHeader 作用：
    // - 展示 win32k profile / module / capability readiness（不含逐行 session，session 行交给表格）；
    // - 输入 text：输出文本，result：queryWin32kProfileStatus 返回；
    // - 返回：无。
    void appendWin32kProfileHeader(ks::ui::FieldDocument& text, const ksword::ark::Win32kProfileStatusResult& result)
    {
        appendIoSummary(text, QStringLiteral("queryWin32kProfileStatus"), result);
        text.field(QStringLiteral("capabilityMask"), QStringLiteral("%1").arg(formatUInt64Hex(result.capabilityMask)));
        text.field(QStringLiteral("missingCapabilityMask"), QStringLiteral("%1").arg(formatUInt64Hex(result.missingCapabilityMask)));
        text.field(QStringLiteral("userGetSiloGlobals"), QStringLiteral("%1").arg(formatUInt64Hex(result.userGetSiloGlobals)));

        const auto appendModule = [&text](const QString& title, const KSWORD_ARK_WIN32K_MODULE_STATE& moduleState)
        {
            text.section(title);
            text.field(QStringLiteral("loaded"), QString::number(moduleState.loaded));
            text.field(QStringLiteral("profileState"), QString::number(moduleState.profileState));
            text.field(QStringLiteral("imageBase"), formatUInt64Hex(moduleState.imageBase));
            text.field(QStringLiteral("imageSize"), QString::number(moduleState.imageSize));
            text.field(QStringLiteral("moduleName"), wideArrayToQString(moduleState.moduleName, KSWORD_ARK_WIN32K_MODULE_NAME_CHARS));
        };
        appendModule(QStringLiteral("win32k"), result.win32k);
        appendModule(QStringLiteral("win32kbase"), result.win32kbase);
        appendModule(QStringLiteral("win32kfull"), result.win32kfull);
    }

    // 以下 build*Rows：把 R0 结构化条目转成“逐行列文本”，覆盖全部行，不做截断。
    // - 在后台线程构造 QStringList（不触碰任何控件），随后回投 UI 线程填充表格。

    QVector<QStringList> buildWindowsRows(const ksword::ark::Win32kWindowsResult& result)
    {
        QVector<QStringList> rows;
        rows.reserve(static_cast<int>(result.entries.size()));
        for (const KSWORD_ARK_WIN32K_WINDOW_ENTRY& entry : result.entries)
        {
            rows.push_back(QStringList{
                formatUInt64Hex(entry.hwnd),
                QString::number(entry.processId),
                QString::number(entry.threadId),
                QString::number(entry.sessionId),
                wideArrayToQString(entry.title, KSWORD_ARK_WIN32K_TITLE_CHARS),
                wideArrayToQString(entry.className, KSWORD_ARK_WIN32K_CLASS_CHARS),
                formatUInt64Hex(entry.style),
                formatUInt64Hex(entry.exStyle),
                win32kRuntimeStatusText(entry.status),
                formatNtStatusText(entry.lastStatus),
                formatUInt64Hex(entry.parentHwnd),
                formatUInt64Hex(entry.ownerHwnd) });
        }

        if (!rows.isEmpty())
        {
            return rows;
        }

        // R3 fallback：
        // - 输入：当前交互桌面上的顶层 HWND；
        // - 处理：EnumWindows 只读枚举，不读取消息内容、不安装 hook；
        // - 输出：让窗口审计表即使 R0 暂无 tagWND 行也展示具体窗口证据。
        struct EnumContext
        {
            QVector<QStringList>* rows = nullptr;       // rows：输出行集合。
            const ksword::ark::Win32kWindowsResult* r0 = nullptr; // r0：用于补充 R0 状态。
            int limit = 512;                             // limit：避免桌面异常时无限扩张。
        };

        EnumContext context{ &rows, &result, 512 };
        ::EnumWindows(
            [](HWND windowHandle, LPARAM lParam) -> BOOL
            {
                EnumContext* contextPointer = reinterpret_cast<EnumContext*>(lParam);
                if (contextPointer == nullptr || contextPointer->rows == nullptr)
                {
                    return FALSE;
                }
                if (contextPointer->rows->size() >= contextPointer->limit)
                {
                    return FALSE;
                }

                DWORD processId = 0;
                const DWORD threadId = ::GetWindowThreadProcessId(windowHandle, &processId);
                DWORD sessionId = 0;
                ::ProcessIdToSessionId(processId, &sessionId);

                wchar_t titleBuffer[256] = {};
                wchar_t classBuffer[256] = {};
                ::GetWindowTextW(windowHandle, titleBuffer, static_cast<int>(_countof(titleBuffer)));
                ::GetClassNameW(windowHandle, classBuffer, static_cast<int>(_countof(classBuffer)));

                const LONG_PTR styleRaw = ::GetWindowLongPtrW(windowHandle, GWL_STYLE);
                const LONG_PTR exStyleRaw = ::GetWindowLongPtrW(windowHandle, GWL_EXSTYLE);
                const std::uint64_t styleValue = static_cast<std::uint64_t>(static_cast<ULONG_PTR>(styleRaw));
                const std::uint64_t exStyleValue = static_cast<std::uint64_t>(static_cast<ULONG_PTR>(exStyleRaw));
                contextPointer->rows->push_back(QStringList{
                    formatHwndText(windowHandle),
                    QString::number(processId),
                    QString::number(threadId),
                    QString::number(sessionId),
                    QString::fromWCharArray(titleBuffer).trimmed().isEmpty()
                        ? QStringLiteral("<无标题>")
                        : QString::fromWCharArray(titleBuffer).trimmed(),
                    QString::fromWCharArray(classBuffer).trimmed().isEmpty()
                        ? QStringLiteral("<无类名>")
                        : QString::fromWCharArray(classBuffer).trimmed(),
                    formatUInt64Hex(styleValue),
                    formatUInt64Hex(exStyleValue),
                    QStringLiteral("R3"),
                    formatNtStatusText(contextPointer->r0 != nullptr ? contextPointer->r0->lastStatus : 0),
                    formatHwndText(::GetParent(windowHandle)),
                    formatHwndText(::GetWindow(windowHandle, GW_OWNER)) });
                return TRUE;
            },
            reinterpret_cast<LPARAM>(&context));

        if (rows.isEmpty())
        {
            rows.push_back(QStringList{
                QStringLiteral("<无窗口行>"), QStringLiteral("N/A"), QStringLiteral("N/A"),
                QStringLiteral("N/A"), QStringLiteral("<empty>"), QStringLiteral("<empty>"),
                QStringLiteral("N/A"), QStringLiteral("N/A"), auditStateText(result),
                formatNtStatusText(result.lastStatus), QStringLiteral("N/A"), QStringLiteral("N/A") });
        }
        return rows;
    }

    QVector<QStringList> buildGuiThreadRows(const ksword::ark::Win32kGuiThreadsResult& result)
    {
        QVector<QStringList> rows;
        rows.reserve(static_cast<int>(result.entries.size()));
        for (const KSWORD_ARK_WIN32K_GUI_THREAD_ENTRY& entry : result.entries)
        {
            rows.push_back(QStringList{
                QString::number(entry.threadId),
                QString::number(entry.processId),
                QString::number(entry.sessionId),
                QString::number(entry.queueStatus),
                formatUInt64Hex(entry.activeHwnd),
                formatUInt64Hex(entry.focusHwnd),
                formatUInt64Hex(entry.captureHwnd),
                formatUInt64Hex(entry.caretHwnd),
                win32kRuntimeStatusText(entry.status),
                formatNtStatusText(entry.lastStatus) });
        }

        if (!rows.isEmpty())
        {
            return rows;
        }

        // R3 fallback：
        // - 输入：顶层窗口所属线程；
        // - 处理：按唯一 TID 调用 GetGUIThreadInfo，失败时仍写诊断行；
        // - 输出：GUI 线程表展示真实 TID/PID/session，而不是空白。
        struct ThreadContext
        {
            QVector<QStringList>* rows = nullptr;       // rows：输出行集合。
            QVector<DWORD> knownThreads;                // knownThreads：去重用 TID。
            const ksword::ark::Win32kGuiThreadsResult* r0 = nullptr; // r0：R0 状态。
            int limit = 512;                             // limit：最大线程行数。
        };

        ThreadContext context{ &rows, {}, &result, 512 };
        ::EnumWindows(
            [](HWND windowHandle, LPARAM lParam) -> BOOL
            {
                ThreadContext* contextPointer = reinterpret_cast<ThreadContext*>(lParam);
                if (contextPointer == nullptr || contextPointer->rows == nullptr)
                {
                    return FALSE;
                }
                if (contextPointer->rows->size() >= contextPointer->limit)
                {
                    return FALSE;
                }

                DWORD processId = 0;
                const DWORD threadId = ::GetWindowThreadProcessId(windowHandle, &processId);
                if (threadId == 0 ||
                    std::find(contextPointer->knownThreads.begin(), contextPointer->knownThreads.end(), threadId) != contextPointer->knownThreads.end())
                {
                    return TRUE;
                }
                contextPointer->knownThreads.push_back(threadId);

                DWORD sessionId = 0;
                ::ProcessIdToSessionId(processId, &sessionId);
                GUITHREADINFO guiThreadInfo{};
                guiThreadInfo.cbSize = sizeof(guiThreadInfo);
                const bool guiReady = ::GetGUIThreadInfo(threadId, &guiThreadInfo) != FALSE;
                const DWORD lastError = guiReady ? 0UL : ::GetLastError();
                contextPointer->rows->push_back(QStringList{
                    QString::number(threadId),
                    QString::number(processId),
                    QString::number(sessionId),
                    guiReady ? formatUInt64Hex(guiThreadInfo.flags) : QStringLiteral("N/A"),
                    guiReady ? formatHwndText(guiThreadInfo.hwndActive) : QStringLiteral("N/A"),
                    guiReady ? formatHwndText(guiThreadInfo.hwndFocus) : QStringLiteral("N/A"),
                    guiReady ? formatHwndText(guiThreadInfo.hwndCapture) : QStringLiteral("N/A"),
                    guiReady ? formatHwndText(guiThreadInfo.hwndCaret) : QStringLiteral("N/A"),
                    guiReady ? QStringLiteral("R3") : QStringLiteral("R3_FAIL"),
                    QStringLiteral("Win32=%1").arg(lastError) });
                return TRUE;
            },
            reinterpret_cast<LPARAM>(&context));

        if (rows.isEmpty())
        {
            rows.push_back(QStringList{
                QStringLiteral("<无GUI线程行>"), QStringLiteral("N/A"), QStringLiteral("N/A"),
                QStringLiteral("N/A"), QStringLiteral("N/A"), QStringLiteral("N/A"),
                QStringLiteral("N/A"), QStringLiteral("N/A"), auditStateText(result),
                formatNtStatusText(result.lastStatus) });
        }
        return rows;
    }

    QVector<QStringList> buildSessionRows(const ksword::ark::Win32kProfileStatusResult& result)
    {
        QVector<QStringList> rows;
        rows.reserve(static_cast<int>(result.entries.size()));
        for (const KSWORD_ARK_WIN32K_SESSION_ENTRY& entry : result.entries)
        {
            rows.push_back(QStringList{
                QString::number(entry.sessionId),
                win32kRuntimeStatusText(entry.status),
                QString::number(entry.processCount),
                QString::number(entry.guiThreadCount),
                formatUInt64Hex(entry.capabilityMask) });
        }

        if (!rows.isEmpty())
        {
            return rows;
        }

        // R3 fallback：
        // - 输入：当前桌面顶层窗口；
        // - 处理：统计唯一 PID/TID，给 session readiness 表提供本地上下文；
        // - 输出：根因诊断行，避免 R0 session 条目为空时表格空白。
        struct SessionContext
        {
            QVector<DWORD> processIds; // processIds：窗口所属进程去重集合。
            QVector<DWORD> threadIds;  // threadIds：窗口所属线程去重集合。
        };
        SessionContext context;
        ::EnumWindows(
            [](HWND windowHandle, LPARAM lParam) -> BOOL
            {
                SessionContext* contextPointer = reinterpret_cast<SessionContext*>(lParam);
                if (contextPointer == nullptr)
                {
                    return FALSE;
                }

                DWORD processId = 0;
                const DWORD threadId = ::GetWindowThreadProcessId(windowHandle, &processId);
                if (processId != 0 &&
                    std::find(contextPointer->processIds.begin(), contextPointer->processIds.end(), processId) == contextPointer->processIds.end())
                {
                    contextPointer->processIds.push_back(processId);
                }
                if (threadId != 0 &&
                    std::find(contextPointer->threadIds.begin(), contextPointer->threadIds.end(), threadId) == contextPointer->threadIds.end())
                {
                    contextPointer->threadIds.push_back(threadId);
                }
                return TRUE;
            },
            reinterpret_cast<LPARAM>(&context));

        DWORD currentSessionId = 0;
        ::ProcessIdToSessionId(::GetCurrentProcessId(), &currentSessionId);
        rows.push_back(QStringList{
            QString::number(currentSessionId),
            auditStateText(result),
            QString::number(context.processIds.size()),
            QString::number(context.threadIds.size()),
            formatUInt64Hex(result.capabilityMask) });
        return rows;
    }

    QVector<QStringList> buildHotkeyRows(
        const ksword::ark::Win32kHotkeysPdbResult& result,
        const ksword::ark::KeyboardHotkeyEnumResult* const fallbackResult,
        QVector<ks::process::RegisteredHotkeyClearTarget>* const targetsOut)
    {
        QVector<QStringList> rows;
        if (targetsOut) targetsOut->clear();
        QHash<std::uint32_t, HotkeyProcessDisplayInfo> processInfoCache;
        const auto processInfoForPid = [&processInfoCache](const std::uint32_t processId) -> HotkeyProcessDisplayInfo
        {
            const auto cachedInfo = processInfoCache.constFind(processId);
            if (cachedInfo != processInfoCache.cend())
            {
                return cachedInfo.value();
            }
            const HotkeyProcessDisplayInfo displayInfo = queryHotkeyProcessDisplayInfo(processId);
            processInfoCache.insert(processId, displayInfo);
            return displayInfo;
        };

        rows.reserve(static_cast<int>(result.entries.size()));
        for (const KSWORD_ARK_WIN32K_HOTKEY_ENTRY& entry : result.entries)
        {
            const QString driverDetailText = readableDriverDetailText(
                wideArrayToQString(entry.detail, KSWORD_ARK_WIN32K_DETAIL_CHARS),
                QStringLiteral("热键快照未提供额外驱动说明"));
            const HotkeyProcessDisplayInfo processInfo = processInfoForPid(entry.processId);

            rows.push_back(QStringList{
                processInfo.processName,
                processThreadDisplayText(entry.processId, entry.threadId),
                hotkeyDisplayText(entry.modifiers, entry.virtualKey),
                processInfo.imagePath,
                processInfo.description,
                formatUInt64Hex(entry.hotkeyObject),
                formatUInt64Hex(entry.hotkeyId),
                rawVirtualKeyText(entry.virtualKey),
                hotkeyModifierText(entry.modifiers),
                QString::number(entry.processId),
                QString::number(entry.threadId),
                QString::number(entry.sessionId),
                formatUInt64Hex(entry.hwnd),
                formatUInt64Hex(entry.nextHotkeyObject),
                formatUInt64Hex(entry.threadInfo),
                QString::number(entry.depth),
                keyboardSourceText(entry.source),
                win32kRuntimeStatusText(entry.status),
                formatNtStatusText(entry.lastStatus),
                QStringLiteral("flags=%1；tagWND=%2；desktop=%3；%4")
                    .arg(formatUInt64Hex(entry.flags))
                    .arg(formatUInt64Hex(entry.tagWnd))
                    .arg(formatUInt64Hex(entry.desktopObject))
                    .arg(driverDetailText) });
            if (targetsOut)
            {
                ks::process::RegisteredHotkeyClearTarget target{};
                if (entry.source == KSWORD_ARK_KEYBOARD_SOURCE_WIN32K_HOTKEY_TABLE &&
                    entry.status == KSWORD_ARK_WIN32K_STATUS_OK)
                {
                    target.hotkeyObject = entry.hotkeyObject;
                    target.expectedThreadInfo = entry.threadInfo;
                    // PDB桥中的 hwnd 是 windowObject，并非键盘协议的 windowHandle。
                    target.processId = entry.processId;
                    target.processCreationTime100ns = processInfo.creationTime100ns;
                    target.threadId = entry.threadId;
                    target.hotkeyId = entry.hotkeyId;
                    target.modifiers = entry.modifiers;
                    target.virtualKey = entry.virtualKey;
                }
                targetsOut->push_back(target);
            }
        }

        if (!rows.isEmpty())
        {
            return rows;
        }

        if (fallbackResult != nullptr && !fallbackResult->entries.empty())
        {
            rows.reserve(static_cast<int>(fallbackResult->entries.size()));
            for (const ksword::ark::KeyboardHotkeyEntry& entry : fallbackResult->entries)
            {
                const QString driverDetailText = readableDriverDetailText(
                    stdWideToQString(entry.detail),
                    QStringLiteral("键盘热键 fallback 未提供额外驱动说明"));
                const HotkeyProcessDisplayInfo processInfo = processInfoForPid(entry.processId);

                rows.push_back(QStringList{
                    processInfo.processName,
                    processThreadDisplayText(entry.processId, entry.threadId),
                    hotkeyDisplayText(entry.modifiers, entry.virtualKey),
                    processInfo.imagePath,
                    processInfo.description,
                    formatUInt64Hex(entry.hotkeyObject),
                    formatUInt64Hex(entry.hotkeyId),
                    rawVirtualKeyText(entry.virtualKey),
                    hotkeyModifierText(entry.modifiers),
                    QString::number(entry.processId),
                    QString::number(entry.threadId),
                    QStringLiteral("N/A"),
                    formatUInt64Hex(entry.windowObject),
                    formatUInt64Hex(entry.nextHotkeyObject),
                    formatUInt64Hex(entry.threadInfo),
                    QString::number(entry.depth),
                    keyboardSourceText(entry.source),
                    QStringLiteral("KeyboardFallback(%1)").arg(entry.status),
                    formatNtStatusText(entry.lastStatus),
                    QStringLiteral("bucket=%1；threadObject=%2；flags=%3；%4；PDB=%5")
                        .arg(entry.bucketIndex)
                        .arg(formatUInt64Hex(entry.threadObject))
                        .arg(formatUInt64Hex(entry.flags))
                        .arg(driverDetailText)
                        .arg(auditMessageText(QStringLiteral("queryWin32kHotkeysPdb"), result)) });
                if (targetsOut)
                {
                    ks::process::RegisteredHotkeyClearTarget target{};
                    if (entry.source == KSWORD_ARK_KEYBOARD_SOURCE_WIN32K_HOTKEY_TABLE &&
                        entry.status == KSWORD_ARK_KEYBOARD_ENUM_STATUS_OK &&
                        (entry.entryFlags & KSWORD_ARK_KEYBOARD_HOTKEY_ENTRY_FLAG_MUTABLE) != 0U &&
                        (entry.entryFlags & KSWORD_ARK_KEYBOARD_HOTKEY_ENTRY_FLAG_MAIN) != 0U)
                    {
                        target.hotkeyObject = entry.hotkeyObject;
                        target.sessionGlobals = entry.sessionGlobals;
                        target.expectedThreadInfo = entry.threadInfo;
                        target.expectedWindowHandle = entry.windowHandle;
                        target.expectedSnapshotHash = entry.snapshotHash;
                        target.processId = entry.processId;
                        target.processCreationTime100ns = processInfo.creationTime100ns;
                        target.threadId = entry.threadId;
                        target.hotkeyId = entry.hotkeyId;
                        target.modifiers = entry.modifiers;
                        target.virtualKey = entry.virtualKey;
                    }
                    targetsOut->push_back(target);
                }
            }
            return rows;
        }

        // 空结果诊断：
        // - 状态列必须展示 profile/fallback 的真实根因，不能把 IOCTL header 成功误写成 ok；
        // - 明细列保留完整 wrapper 说明，方便判断是缺 win32k profile、pattern 未匹配还是会话不可用。
        const QString pdbStateText = win32kEmptyStateText(result);
        const QString fallbackStateText = fallbackResult != nullptr
            ? keyboardEmptyStateText(*fallbackResult)
            : QStringLiteral("keyboard-not-queried");
        const QString emptyDetailText = fallbackResult != nullptr
            ? QStringLiteral("PDB=%1；fallback=%2；解释：未枚举到结构化热键行不等于系统无热键，当前路径受 profile/字段映射或 keyboard fallback 模式匹配限制。")
                .arg(auditMessageText(QStringLiteral("queryWin32kHotkeysPdb"), result))
                .arg(keyboardMessageText(QStringLiteral("enumerateKeyboardHotkeys"), *fallbackResult))
            : QStringLiteral("PDB=%1；fallback 未执行；解释：未枚举到结构化热键行不等于系统无热键，当前路径受 profile/字段映射限制。")
                .arg(auditMessageText(QStringLiteral("queryWin32kHotkeysPdb"), result));
        QStringList emptyRow;
        emptyRow.reserve(HotkeyColumnCount);
        for (int column = 0; column < HotkeyColumnCount; ++column)
        {
            emptyRow.push_back(QStringLiteral("N/A"));
        }
        emptyRow[HotkeyColumnName] = QStringLiteral("<无热键行>");
        emptyRow[HotkeyColumnStatus] = QStringLiteral("%1 / %2").arg(pdbStateText).arg(fallbackStateText);
        emptyRow[HotkeyColumnLastStatus] = formatNtStatusText(result.lastStatus);
        emptyRow[HotkeyColumnDiagnostic] = emptyDetailText;
        rows.push_back(std::move(emptyRow));
        if (targetsOut) targetsOut->push_back({});
        return rows;
    }

    QVector<QStringList> buildHookRows(
        const ksword::ark::Win32kHooksPdbResult& result,
        const ksword::ark::KeyboardHookEnumResult* const fallbackResult,
        const ks::window::SnapshotTexts& texts)
    {
        QVector<QStringList> rows;
        rows.reserve(static_cast<int>(result.entries.size()));
        for (const KSWORD_ARK_WIN32K_HOOK_ENTRY& entry : result.entries)
        {
            const QString driverDetailText = readableDriverDetailText(
                wideArrayToQString(entry.detail, KSWORD_ARK_WIN32K_DETAIL_CHARS),
                QStringLiteral("Hook快照未提供额外驱动说明"));
            const QString moduleName = win32kAtomName(entry.moduleAtom);
            const QString moduleAtomText = entry.moduleAtom == 0U
                ? QString()
                : QStringLiteral("%1 (%2)")
                    .arg(formatUInt64Hex(entry.moduleAtom), moduleName);
            const QString processPath = entry.processId == 0U
                ? QString()
                : QString::fromStdString(ks::process::QueryProcessPathByPid(entry.processId));

            rows.push_back(QStringList{
                hookTypeText(entry.hookType),
                hookScopeText(entry.hookScope),
                QString::number(entry.processId),
                QString::number(entry.threadId),
                QString::number(entry.sessionId),
                entry.targetProcessId == 0U ? QString() : QString::number(entry.targetProcessId),
                entry.targetThreadId == 0U ? QString() : QString::number(entry.targetThreadId),
                entry.targetSessionId == 0U ? QString() : QString::number(entry.targetSessionId),
                formatUInt64Hex(entry.procedureAddress),
                formatUInt64Hex(entry.procedureOffset),
                QString::number(static_cast<std::int32_t>(entry.moduleId)),
                moduleAtomText,
                moduleName,
                processPath,
                formatUInt64Hex(entry.hookHandle),
                formatUInt64Hex(entry.hookObject),
                formatUInt64Hex(entry.chainHead),
                formatUInt64Hex(entry.nextHookObject),
                formatUInt64Hex(entry.threadInfo),
                formatUInt64Hex(entry.targetThreadInfo),
                formatUInt64Hex(entry.desktopObject),
                messageHookFlagsText(entry.flags),
                keyboardSourceText(entry.source),
                win32kRuntimeStatusText(entry.status),
                formatNtStatusText(entry.lastStatus),
                QStringLiteral("fieldFlags=%1; moduleBase=%2; layout=%3; profileFull=%4/%5; currentFull=%6/%7; %8")
                    .arg(formatUInt64Hex(entry.fieldFlags))
                    .arg(formatUInt64Hex(entry.moduleBase))
                    .arg(messageHookLayoutSourceText(result.layout.source, texts))
                    .arg(formatUInt64Hex(result.layout.timeDateStamp))
                    .arg(formatUInt64Hex(result.layout.imageSize))
                    .arg(formatUInt64Hex(result.win32kfullTimeDateStamp))
                    .arg(formatUInt64Hex(result.win32kfullImageSize))
                    .arg(driverDetailText) });
        }

        if (!rows.isEmpty())
        {
            return rows;
        }

        if (fallbackResult != nullptr && !fallbackResult->entries.empty())
        {
            rows.reserve(static_cast<int>(fallbackResult->entries.size()));
            for (const ksword::ark::KeyboardHookEntry& entry : fallbackResult->entries)
            {
                const QString driverDetailText = readableDriverDetailText(
                    stdWideToQString(entry.detail),
                    QStringLiteral("键盘 Hook fallback 未提供额外驱动说明"));
                const QString processPath = entry.processId == 0U
                    ? QString()
                    : QString::fromStdString(ks::process::QueryProcessPathByPid(entry.processId));

                rows.push_back(QStringList{
                    hookTypeText(entry.hookType),
                    hookScopeText(entry.hookScope),
                    QString::number(entry.processId),
                    QString::number(entry.threadId),
                    QStringLiteral("N/A"),
                    QStringLiteral("N/A"),
                    QStringLiteral("N/A"),
                    QStringLiteral("N/A"),
                    formatUInt64Hex(entry.procedureAddress),
                    formatUInt64Hex(entry.procedureOffset),
                    QString::number(static_cast<std::int32_t>(entry.moduleId)),
                    QStringLiteral("N/A"),
                    QStringLiteral("N/A"),
                    processPath,
                    QStringLiteral("N/A"),
                    formatUInt64Hex(entry.hookObject),
                    formatUInt64Hex(entry.chainHead),
                    formatUInt64Hex(entry.nextHookObject),
                    formatUInt64Hex(entry.threadInfo),
                    formatUInt64Hex(entry.targetThreadInfo),
                    formatUInt64Hex(entry.desktopInfo),
                    messageHookFlagsText(entry.flags),
                    keyboardSourceText(entry.source),
                    QStringLiteral("KeyboardFallback(%1)").arg(entry.status),
                    formatNtStatusText(entry.lastStatus),
                    QStringLiteral("moduleId=%1；procedureOffset=%2；flags=%3；%4；PDB=%5")
                        .arg(entry.moduleId)
                        .arg(formatUInt64Hex(entry.procedureOffset))
                        .arg(formatUInt64Hex(entry.flags))
                        .arg(driverDetailText)
                        .arg(auditMessageText(QStringLiteral("queryWin32kHooksPdb"), result)) });
            }
            return rows;
        }

        // 空结果诊断：
        // - Hook 链枚举依赖 win32k profile 或旧 keyboard fallback，二者任一受限都要在状态列直说；
        // - 这样用户复制表格时不会再看到“ok + 0 行”这种误导性组合。
        const QString pdbStateText = win32kEmptyStateText(result);
        const QString fallbackStateText = fallbackResult != nullptr
            ? keyboardEmptyStateText(*fallbackResult)
            : QStringLiteral("keyboard-not-queried");
        const QString emptyDetailText = fallbackResult != nullptr
            ? QStringLiteral("PDB=%1；fallback=%2；解释：未枚举到结构化 Hook 行不等于系统无 Hook，当前路径受 profile/字段映射、Session 或 fallback 模式匹配限制。")
                .arg(auditMessageText(QStringLiteral("queryWin32kHooksPdb"), result))
                .arg(keyboardMessageText(QStringLiteral("enumerateKeyboardHooks"), *fallbackResult))
            : QStringLiteral("PDB=%1；fallback 未执行；解释：未枚举到结构化 Hook 行不等于系统无 Hook，当前路径受 profile/字段映射限制。")
                .arg(auditMessageText(QStringLiteral("queryWin32kHooksPdb"), result));
        QStringList emptyRow;
        for (int column = 0; column < 26; ++column)
        {
            emptyRow << QStringLiteral("N/A");
        }
        emptyRow[0] = QStringLiteral("<无消息Hook行>");
        emptyRow[23] = QStringLiteral("%1 / %2").arg(pdbStateText).arg(fallbackStateText);
        emptyRow[24] = formatNtStatusText(result.lastStatus);
        emptyRow[25] = emptyDetailText + QStringLiteral(" driver=") + stdWideToQString(result.detail);
        rows.push_back(emptyRow);
        return rows;
    }

    QVector<QStringList> buildDeviceRows(const ksword::ark::DeviceAuditResult& result)
    {
        QVector<QStringList> rows;
        rows.reserve(static_cast<int>(result.entries.size()));
        for (const KSWORD_ARK_DEVICE_AUDIT_ENTRY& entry : result.entries)
        {
            rows.push_back(QStringList{
                deviceAuditRowKindText(entry.rowKind),
                deviceAuditRoleText(entry.roleHint),
                deviceAuditStatusText(entry.status),
                formatUInt64Hex(entry.riskFlags),
                wideArrayToQString(entry.driverName, KSWORD_ARK_DEVICE_AUDIT_DRIVER_NAME_CHARS),
                wideArrayToQString(entry.deviceName, KSWORD_ARK_DEVICE_AUDIT_DEVICE_NAME_CHARS),
                formatUInt64Hex(entry.driverObjectAddress),
                formatUInt64Hex(entry.deviceObjectAddress),
                formatUInt64Hex(entry.attachedDeviceAddress),
                formatUInt64Hex(entry.nextDeviceObjectAddress),
                QString::number(entry.relationDepth),
                QString::number(entry.attachedDepth),
                QString::number(entry.confidence),
                formatUInt64Hex(entry.fieldFlags),
                formatNtStatusText(entry.lastStatus),
                wideArrayToQString(entry.serviceName, KSWORD_ARK_DEVICE_AUDIT_SERVICE_NAME_CHARS),
                wideArrayToQString(entry.imagePath, KSWORD_ARK_DEVICE_AUDIT_IMAGE_PATH_CHARS) });
        }
        if (rows.isEmpty())
        {
            rows.push_back(QStringList{
                QStringLiteral("<无设备行>"),
                QStringLiteral("N/A"),
                auditStateText(result),
                formatUInt64Hex(result.responseFlags),
                QStringLiteral("N/A"),
                QStringLiteral("N/A"),
                QStringLiteral("N/A"),
                QStringLiteral("N/A"),
                QStringLiteral("N/A"),
                QStringLiteral("N/A"),
                QStringLiteral("N/A"),
                QStringLiteral("N/A"),
                QStringLiteral("N/A"),
                QStringLiteral("N/A"),
                formatNtStatusText(result.lastStatus),
                QStringLiteral("N/A"),
                QStringLiteral("N/A") });
        }
        return rows;
    }

    // queryUserObjectName 作用：
    // - 读取窗口站或桌面对象的名字；
    // - 失败时返回 <未知>，保持页面只读稳态。
    QString queryUserObjectName(HANDLE userObjectHandle)
    {
        if (userObjectHandle == nullptr)
        {
            return QStringLiteral("<未知>");
        }

        wchar_t buffer[256] = {};
        DWORD requiredSize = 0;
        if (::GetUserObjectInformationW(userObjectHandle, UOI_NAME, buffer, sizeof(buffer), &requiredSize) == FALSE)
        {
            return QStringLiteral("<未知>");
        }
        return QString::fromWCharArray(buffer).trimmed().isEmpty()
            ? QStringLiteral("<未知>")
            : QString::fromWCharArray(buffer).trimmed();
    }

    // countTopLevelWindows 作用：
    // - 统计桌面上的顶层窗口总数；
    // - 只读审计页用作窗口树粗粒度 cross-view 指标。
    int countTopLevelWindows()
    {
        int windowCount = 0;
        ::EnumWindows(
            [](HWND, LPARAM lParam) -> BOOL
            {
                int* countPointer = reinterpret_cast<int*>(lParam);
                if (countPointer != nullptr)
                {
                    ++(*countPointer);
                }
                return TRUE;
            },
            reinterpret_cast<LPARAM>(&windowCount));
        return windowCount;
    }

    // countCurrentProcessTopLevelWindows 作用：
    // - 统计当前进程拥有的顶层窗口数量；
    // - 用于窗口树/会话 cross-view 的本进程视角摘要。
    int countCurrentProcessTopLevelWindows()
    {
        int windowCount = 0;
        ::EnumWindows(
            [](HWND windowHandle, LPARAM lParam) -> BOOL
            {
                DWORD processId = 0;
                ::GetWindowThreadProcessId(windowHandle, &processId);
                if (processId == ::GetCurrentProcessId())
                {
                    int* countPointer = reinterpret_cast<int*>(lParam);
                    if (countPointer != nullptr)
                    {
                        ++(*countPointer);
                    }
                }
                return TRUE;
            },
            reinterpret_cast<LPARAM>(&windowCount));
        return windowCount;
    }

    // populateTable 作用：
    // - 把行模型写入 QTableWidget，单元格只读、保持排序开关；
    // - 输入 table：目标表格，rows：每行的列文本；
    // - 返回：无。
    // Worker-only native image cache; QFileInfo/Shell/COM never run on the GUI path.
    QImage auditProcessImage(const QString& imagePath)
    {
        const QFileInfo info(imagePath);
        const QString key = QDir::fromNativeSeparators(imagePath).toLower() + QLatin1Char('|')
            + QString::number(info.exists()) + QLatin1Char('|') + QString::number(info.size())
            + QLatin1Char('|') + QString::number(info.lastModified().toMSecsSinceEpoch());
        static QMutex mutex;
        static QHash<QString, QImage> cache;
        const QMutexLocker lock(&mutex);
        const auto cached = cache.constFind(key);
        if (cached != cache.cend()) return *cached;
        QImage image;
        const HRESULT initialized = ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        if (info.exists())
        {
            SHFILEINFOW shell{};
            if (::SHGetFileInfoW(reinterpret_cast<const wchar_t*>(imagePath.utf16()), 0, &shell,
                sizeof(shell), SHGFI_ICON | SHGFI_SMALLICON) != 0 && shell.hIcon)
            {
                image = QImage::fromHICON(shell.hIcon);
                ::DestroyIcon(shell.hIcon);
            }
        }
        if (SUCCEEDED(initialized)) ::CoUninitialize();
        if (image.isNull()) image.load(QStringLiteral(":/Icon/process_main.svg"));
        cache.insert(key, image);
        return image;
    }

    void populateTable(ks::ui::ImmutableValueTable* table, const QVector<QStringList>& rows,
        const QVector<ks::process::RegisteredHotkeyClearTarget>* hotkeyTargets = nullptr,
        const quint64 hotkeyGeneration = 0)
    {
        if (!table) return;
        bool hasIcon = false, hasPath = false;
        const int iconColumn = table->property("kswordProcessIconColumn").toInt(&hasIcon);
        const int pathColumn = table->property("kswordProcessPathColumn").toInt(&hasPath);
        const auto identityColumns = hasIcon ? QVector<int>{ HotkeyColumnObject, HotkeyColumnId,
            HotkeyColumnVirtualKey, HotkeyColumnModifiers, HotkeyColumnProcessId,
            HotkeyColumnThreadId, HotkeyColumnSession, HotkeyColumnHwnd, HotkeyColumnSource } : QVector<int>{0, 1, 2};
        const QVector<ks::process::RegisteredHotkeyClearTarget> targets = hotkeyTargets
            ? *hotkeyTargets : QVector<ks::process::RegisteredHotkeyClearTarget>{};
        table->setSourceFactory([rows, targets, hotkeyGeneration, identityColumns,
            hasIcon, hasPath, iconColumn, pathColumn](const auto& translator) {
            const auto canonical = ks::window::makeWindowTableSource(rows, identityColumns);
            auto values = std::const_pointer_cast<ks::ui::ImmutableTableValues>(ks::window::formatWindowTableSource(canonical, translator));
            if (values && targets.size() == values->rows.size())
                for (qsizetype index = 0; index < targets.size(); ++index)
                {
                    const auto& target = targets[index];
                    auto& row = values->rows[index];
                    row.roles.insert(RegisteredHotkeyTokenRole, QStringLiteral("%1:%2")
                        .arg(static_cast<qulonglong>(hotkeyGeneration)).arg(static_cast<qlonglong>(index)));
                    row.roles.insert(RegisteredHotkeyGenerationRole, static_cast<qulonglong>(hotkeyGeneration));
                    row.roles.insert(RegisteredHotkeyIndexRole, static_cast<int>(index));
                    row.roles.insert(RegisteredHotkeyClearableRole,
                        target.hotkeyObject != 0U && target.processId != 0U &&
                        target.threadId != 0U && target.virtualKey != 0U &&
                        target.expectedThreadInfo != 0U &&
                        target.processCreationTime100ns != 0U);
                }
            if (values && hasIcon && hasPath)
                for (auto& row : values->rows)
                    if (iconColumn >= 0 && pathColumn >= 0 && pathColumn < row.cells.size()
                        && !row.cells.value(iconColumn).startsWith(QChar('<')) && row.cells.value(iconColumn) != QStringLiteral("N/A"))
                        row.columnRoles[iconColumn].insert(Qt::DecorationRole, auditProcessImage(row.cells[pathColumn].trimmed()));
            return ks::ui::ImmutableTableSource(std::move(values));
        });
    }

    // buildPendingRows 作用：
    // - 为刷新中的表格生成一行占位诊断；
    // - 输入 table：目标表格，用于读取列数；primaryText：首列状态；detailText：末列说明；
    // - 返回：一行 QStringList，列数与表格一致，方便 populateTable 立即展示。
    QVector<QStringList> buildPendingRows(
        ks::ui::ImmutableValueTable* table,
        const QString& primaryText,
        const QString& detailText)
    {
        const int columnCount = table != nullptr ? table->columnCount() : 0;
        if (columnCount <= 0)
        {
            return {};
        }

        QStringList row;
        row.reserve(columnCount);
        for (int columnIndex = 0; columnIndex < columnCount; ++columnIndex)
        {
            row.push_back(QStringLiteral("N/A"));
        }

        row[0] = primaryText;
        row[columnCount - 1] = detailText;
        return QVector<QStringList>{ row };
    }

    // ensureNonEmptyAuditRows 作用：
    // - 输入 table：目标表格，rows：即将写入的行模型，primaryText/detailText：兜底诊断；
    // - 处理：当后台/本地枚举路径意外产生空行模型时，补一行可读诊断；
    // - 返回：无，直接更新 rows，保证关键审计表不会以 rowCount=0 的空白形态显示。
    void ensureNonEmptyAuditRows(
        ks::ui::ImmutableValueTable* table,
        QVector<QStringList>& rows,
        const QString& primaryText,
        const QString& detailText)
    {
        if (!rows.isEmpty())
        {
            return;
        }

        QVector<QStringList> fallbackRows = buildPendingRows(table, primaryText, detailText);
        if (!fallbackRows.isEmpty())
        {
            rows = std::move(fallbackRows);
        }
    }
}

namespace
{
    // kWindowAuditStageCount：完整审计的阶段总数（配置、窗口、GUI 线程、热键、钩子、显示设备、整理结果）。
    constexpr int kWindowAuditStageCount = 7;

    // findAuditProgressStrip 作用：查找顶部工具栏里的审计刷新进度行（工具栏只放一条）。
    // 调用方式：findAuditProgressStrip(m_toolBarWidget)；传入工具栏，返回进度行，未创建时返回 nullptr。
    ks::ui::InlineProgressStrip* findAuditProgressStrip(QWidget* toolBarWidget)
    {
        if (toolBarWidget == nullptr)
        {
            return nullptr;
        }
        return toolBarWidget->findChild<ks::ui::InlineProgressStrip*>(QString(), Qt::FindDirectChildrenOnly);
    }

    // finishAuditProgressStrip 作用：结束审计刷新进度行；可以重复调用。
    // 调用方式：结果提交、失败或后台任务异常结束时调用；传入工具栏，无返回值。
    void finishAuditProgressStrip(QWidget* toolBarWidget)
    {
        if (ks::ui::InlineProgressStrip* strip = findAuditProgressStrip(toolBarWidget))
        {
            strip->finish();
        }
    }

    // windowDetailProgressKey 作用：“窗口详情”子页进度行的登记名（小写下划线，不进入翻译审计）。
    // 调用方式：查询单窗口详情时创建或查找进度行；传出：固定登记名。
    QString windowDetailProgressKey()
    {
        return QStringLiteral("window_detail_query_progress");
    }

    // registeredHotkeyClearProgressKey 作用：注册热键分组进度行的登记名（小写下划线，不进入翻译审计）。
    // 调用方式：强制解除注册热键时创建或查找进度行；传出：固定登记名。
    QString registeredHotkeyClearProgressKey()
    {
        return QStringLiteral("window_registered_hotkey_clear_progress");
    }

    // finishWindowDockStrip 作用：按登记名结束 WindowDock 的页内进度行；未创建时直接返回，可重复调用。
    // 调用方式：结果回调、失败回调或投递被丢弃后的收尾处调用；传入：dock 为 WindowDock，key 为登记名；传出：无。
    void finishWindowDockStrip(QWidget* dock, const QString& key)
    {
        if (ks::ui::InlineProgressStrip* strip = ks::ui::FindInlineProgressStrip(dock, key))
        {
            strip->finish();
        }
    }
}

WindowDock::WindowDock(QWidget* parent)
    : QWidget(parent)
{
    m_auditOperation = new ks::ui::AsyncOperation(this);
    m_registeredHotkeyClearOperation = new ks::ui::AsyncOperation(this);
    m_windowDetailOperation = new ks::ui::AsyncOperation(this);
    initializeUi();
    initializeConnections();
    m_auditOperation->setStateChangedCallback([this] { reconcileAuditRefreshState(); });
    // 审计 worker 经令牌报告的阶段在 UI 线程合并投递，直接交给工具栏下方的进度行翻译显示。
    if (ks::ui::InlineProgressStrip* auditProgressStrip = findAuditProgressStrip(m_toolBarWidget))
    {
        m_auditOperation->setProgressCallback([auditProgressStrip](const ks::ui::AsyncProgress& progress)
            {
                auditProgressStrip->setProgress(progress);
            });
    }
    m_windowDetailOperation->setStateChangedCallback([this] { reconcileWindowDetailState(); });

    // 初始状态：
    // - 窗口列表页由内嵌 OtherDock 保持原有行为；
    // - 本文件新增的 R0/R3 审计页默认不自动采集，等待用户点击“刷新审计”；
    // - 这样热键、Hook、GPU 等重型审计不会在切换窗口页时反复触发。
    const QString manualRefreshText =
        QStringLiteral("这些信息默认不自动刷新；窗口列表仍可独立刷新。点击顶部“刷新数据”更新当前信息。");
    m_cachedSessionSummary = ks::ui::FieldDocument{}.note(QStringLiteral("[win32k GUI/session]\n%1\n").arg(manualRefreshText));
    m_cachedHotkeyHookSummary = ks::ui::FieldDocument{}.note(QStringLiteral("[Hotkey / Hook]\n%1\n").arg(manualRefreshText));
    m_cachedDisplaySummary = ks::ui::FieldDocument{}.note(QStringLiteral("[GPU / Display / Watchdog]\n%1\n").arg(manualRefreshText));
    m_cachedWindowsRows = buildPendingRows(m_windowsTable, QStringLiteral("<等待刷新>"), manualRefreshText);
    m_cachedGuiThreadRows = buildPendingRows(m_guiThreadsTable, QStringLiteral("<等待刷新>"), manualRefreshText);
    if (m_windowsTable != nullptr)
    {
        m_windowsTable->setProperty("kswordSandboxPidColumn", 1);
        m_windowsTable->setProperty("ksword_process_detail_pid_column", 1);
    }
    if (m_guiThreadsTable != nullptr)
    {
        m_guiThreadsTable->setProperty("kswordSandboxPidColumn", 1);
        m_guiThreadsTable->setProperty("ksword_process_detail_pid_column", 1);
    }
    m_cachedSessionRows = buildPendingRows(m_sessionTable, QStringLiteral("<等待刷新>"), manualRefreshText);
    m_cachedHotkeyRows = buildPendingRows(m_hotkeysTable, QStringLiteral("<等待刷新>"), manualRefreshText);
    m_cachedHookRows = buildPendingRows(m_hooksTable, QStringLiteral("<等待刷新>"), manualRefreshText);
    m_cachedClipboardRows = buildPendingRows(m_clipboardTable, QStringLiteral("<等待刷新>"), manualRefreshText);
    m_cachedDeviceRows = buildPendingRows(m_deviceTable, QStringLiteral("<等待刷新>"), manualRefreshText);
    applyAuditViews();
    if (m_statusLabel != nullptr)
    {
        m_statusLabel->setText(QStringLiteral("窗口列表独立刷新；注册热键、钩子和设备信息可手动刷新。"));
    }
}

WindowDock::~WindowDock()
{
    if (m_registeredHotkeyClearOperation) m_registeredHotkeyClearOperation->close();
    m_auditOperation->close();
    m_windowDetailOperation->close();
    ks::window::retireSnapshotValues(std::move(m_cachedSessionSummary), std::move(m_cachedHotkeyHookSummary),
        std::move(m_cachedDisplaySummary), std::move(m_cachedWindowsRows), std::move(m_cachedGuiThreadRows),
        std::move(m_cachedSessionRows), std::move(m_cachedHotkeyRows), std::move(m_cachedHookRows),
        std::move(m_cachedDeviceRows), std::move(m_cachedClipboardRows),
        std::move(m_cachedHotkeyTargets));
}

void WindowDock::focusWindowsByPids(const QVector<quint32>& processIds)
{
    if (m_tabWidget != nullptr && m_windowManagementDock != nullptr)
    {
        m_tabWidget->setCurrentWidget(m_windowManagementDock);
        m_windowManagementDock->focusProcessIds(processIds);
    }
}

QWidget* WindowDock::activateHotkeyManagement()
{
    if (m_shortcutManagementPage && openShortcutManager)
    {
        openShortcutManager();
        m_shortcutManagementTabs->setCurrentWidget(m_programShortcutPage);
        return m_programShortcutPage;
    }
    // 复用现有热键/钩子页及其首个程序快捷键视图，绝不创建第二实例。
    if (!m_tabWidget || !m_hotkeyHookPage || !m_hotkeyHookInnerTabs || !m_programShortcutPage)
        return nullptr;
    const QPointer<WindowDock> self(this);
    m_tabWidget->setCurrentWidget(m_hotkeyHookPage);
    if (!self || !m_hotkeyHookInnerTabs || m_tabWidget->currentWidget() != m_hotkeyHookPage)
        return nullptr;
    m_hotkeyHookInnerTabs->setCurrentWidget(m_programShortcutPage);
    if (!self || !m_hotkeyHookInnerTabs ||
        m_hotkeyHookInnerTabs->currentWidget() != m_programShortcutPage)
        return nullptr;
    return m_programShortcutPage;
}

QWidget* WindowDock::createShortcutManagementPage(QWidget* parent)
{
    if (m_shortcutManagementPage) return m_shortcutManagementPage;
    auto* page = new QWidget(parent);
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 0, 0, 0);
    auto* tabs = new QTabWidget(page);
    m_shortcutManagementTabs = tabs;
    ks::ui::StylePageTabs(tabs);
    layout->addWidget(tabs);
    const auto transfer = [this, tabs](QWidget* content) {
        const int index = m_hotkeyHookInnerTabs->indexOf(content);
        const QString title = m_hotkeyHookInnerTabs->tabText(index);
        m_hotkeyHookInnerTabs->removeTab(index);
        auto* proxy = new QWidget(m_hotkeyHookInnerTabs);
        auto* proxyLayout = new QVBoxLayout(proxy);
        auto* open = new QPushButton(ks::i18n::sourceText(QStringLiteral("打开快捷键管理器")), proxy);
        proxyLayout->addStretch();
        proxyLayout->addWidget(open, 0, Qt::AlignCenter);
        proxyLayout->addStretch();
        connect(open, &QPushButton::clicked, this, [this, content]() {
            if (openShortcutManager) openShortcutManager();
            if (m_shortcutManagementTabs) m_shortcutManagementTabs->setCurrentWidget(content);
        });
        m_hotkeyHookInnerTabs->insertTab(index, proxy, title);
        tabs->addTab(content, title);
    };
    static_cast<WindowGlobalHotkeyTab*>(m_programShortcutPage)->setAutomaticFirstScan(false);
    transfer(m_programShortcutPage);
    transfer(m_registeredShortcutPage);
    tabs->setCurrentWidget(m_registeredShortcutPage);
    m_shortcutManagementPage = page;
    return page;
}

void WindowDock::findShortcutOccupancy(const QString& keyText)
{
    if (m_shortcutManagementTabs) m_shortcutManagementTabs->setCurrentWidget(m_registeredShortcutPage);
    if (m_filterRegisteredHotkeysEdit) m_filterRegisteredHotkeysEdit->setText(keyText);
    requestAsyncRefresh(true);
}

void WindowDock::refreshThemeVisuals()
{
    // auditTables 用途：只包含 WindowDock 自己的审计表，避免覆盖内嵌 OtherDock 的表格策略。
    const QVector<ks::ui::ImmutableValueTable*> auditTables = {
        m_windowsTable,
        m_guiThreadsTable,
        m_sessionTable,
        m_hotkeysTable,
        m_hooksTable,
        m_clipboardTable,
        m_deviceTable
    };

    for (ks::ui::ImmutableValueTable* const table : auditTables)
    {
        if (table == nullptr || !table->isVisible())
        {
            continue;
        }
        refreshAuditTableTheme(table);
    }

    // A/B 分段控件在绘制时读取主题，换肤不重新写选中状态或扫描内嵌页面。

    // 独立查询按钮由构造时登记的 Solid 绑定刷新，换肤不重复登记或重新处理几何。
}

void WindowDock::updateRegisteredHotkeyClearAction()
{
    if (m_refreshRegisteredHotkeysButton)
        m_refreshRegisteredHotkeysButton->setEnabled(!m_refreshing.load() && !m_registeredHotkeyClearBusy);
    if (!m_clearRegisteredHotkeysButton || !m_hotkeysTable || !m_registeredHotkeyActionStatus)
        return;
    const bool blocked = m_registeredHotkeyClearBusy || m_refreshing.load() ||
        m_hotkeysTable->isPreparing();
    int selected = 0, eligible = 0;
    if (!blocked && m_hotkeysTable->selectionModel())
        for (const QModelIndex& index : m_hotkeysTable->selectionModel()->selectedRows(0))
        {
            if (index.data(RegisteredHotkeyGenerationRole).toULongLong() != m_hotkeyTargetGeneration ||
                index.data(RegisteredHotkeyTokenRole).toString().isEmpty()) continue;
            ++selected;
            if (index.data(RegisteredHotkeyClearableRole).toBool()) ++eligible;
        }
    const bool canClear = !blocked && eligible > 0;
    if (m_clearRegisteredHotkeysButton->isEnabled() != canClear)
        m_clearRegisteredHotkeysButton->setEnabled(canClear);
    if (m_registeredHotkeyClearBusy) return; // 保留当前事务进度文字。
    const QString status = m_hotkeyTargetGeneration == 0
        ? ks::i18n::contextText(QStringLiteral("window.hotkey_hook.clear.waiting"),
            QStringLiteral("请先刷新注册热键表。"))
        : (m_refreshing.load() || m_hotkeysTable->isPreparing())
        ? ks::i18n::contextText(QStringLiteral("window.hotkey_hook.clear.refreshing"),
            QStringLiteral("正在刷新注册热键，请等待。"))
        : selected == 0
            ? (m_lastRegisteredClearSummary.isEmpty()
                ? ks::i18n::contextText(QStringLiteral("window.hotkey_hook.clear.select"),
                    QStringLiteral("请选择具有完整身份的注册热键；诊断行不能清除。"))
                : m_lastRegisteredClearSummary)
            : eligible == 0
                ? ks::i18n::contextText(QStringLiteral("window.hotkey_hook.clear.unsupported"),
                    QStringLiteral("所选 %1 条均缺少可验证身份或不是可变注册热键。"))
                    .arg(selected)
                : ks::i18n::contextText(QStringLiteral("window.hotkey_hook.clear.eligible"),
                    QStringLiteral("可清除 %1 条；其余 %2 条将跳过。"))
                    .arg(eligible).arg(selected - eligible);
    if (m_registeredHotkeyActionStatus->text() != status)
        m_registeredHotkeyActionStatus->setText(status);
    if (m_registeredHotkeyActionStatus->toolTip() != m_lastRegisteredClearDetails)
        m_registeredHotkeyActionStatus->setToolTip(m_lastRegisteredClearDetails);
}

void WindowDock::clearSelectedRegisteredHotkeys()
{
    if (m_registeredHotkeyClearBusy || m_refreshing.load() || !m_registeredHotkeyClearOperation ||
        !m_hotkeysTable || m_hotkeysTable->isPreparing() || !m_hotkeysTable->selectionModel()) return;
    const QModelIndexList selected = m_hotkeysTable->selectionModel()->selectedRows(0);
    if (selected.isEmpty() || m_cachedHotkeyTargets.size() != m_cachedHotkeyRows.size()) return;
    const quint64 generation = m_hotkeyTargetGeneration;
    QSet<QString> selectedTokens, identities;
    RegisteredClearRequest request;
    request.snapshotGeneration = generation;
    for (const QModelIndex& index : selected)
    {
        bool indexOk = false;
        const int targetIndex = index.data(RegisteredHotkeyIndexRole).toInt(&indexOk);
        const QString token = index.data(RegisteredHotkeyTokenRole).toString();
        const QString expectedToken = QStringLiteral("%1:%2")
            .arg(static_cast<qulonglong>(generation)).arg(targetIndex);
        if (!indexOk || targetIndex < 0 || targetIndex >= m_cachedHotkeyTargets.size() ||
            token != expectedToken ||
            index.data(RegisteredHotkeyGenerationRole).toULongLong() != generation)
        {
            QMessageBox::warning(this,
                ks::i18n::contextText(QStringLiteral("window.hotkey_hook.clear.title"), QStringLiteral("清除注册热键")),
                ks::i18n::contextText(QStringLiteral("window.hotkey_hook.clear.stale"), QStringLiteral("所选记录已变化，请刷新后重试。")));
            return;
        }
        selectedTokens.insert(token);
        const auto& target = m_cachedHotkeyTargets[targetIndex];
        if (!index.data(RegisteredHotkeyClearableRole).toBool() ||
            target.hotkeyObject == 0U || target.processId == 0U || target.threadId == 0U ||
            target.virtualKey == 0U || target.expectedThreadInfo == 0U ||
            target.processCreationTime100ns == 0U)
        {
            ++request.skipped;
            continue;
        }
        const QString identity = QStringLiteral("%1:%2:%3")
            .arg(static_cast<qulonglong>(target.hotkeyObject))
            .arg(target.processId)
            .arg(static_cast<qulonglong>(target.processCreationTime100ns));
        if (identities.contains(identity)) { ++request.skipped; continue; }
        identities.insert(identity);
        request.targets.push_back(target);
        request.labels.push_back(QStringLiteral("%1 · %2")
            .arg(m_hotkeysTable->cell(index.row(), HotkeyColumnName).toString(),
                m_hotkeysTable->cell(index.row(), HotkeyColumnDisplay).toString()));
    }
    if (request.targets.isEmpty())
    {
        m_registeredHotkeyActionStatus->setText(ks::i18n::contextText(
            QStringLiteral("window.hotkey_hook.clear.unsupported"),
            QStringLiteral("所选 %1 条均缺少可验证身份或不是可变注册热键。"))
            .arg(selected.size()));
        return;
    }
    const QString prompt = ks::i18n::contextText(QStringLiteral("window.hotkey_hook.clear.confirm"),
        QStringLiteral("将清除 %1 条注册热键；另有 %2 条身份不完整或重复记录将跳过。驱动会重新验证对象并读回结果。确认继续？"))
        .arg(request.targets.size()).arg(request.skipped);
    const QPointer<WindowDock> owner(this);
    const auto confirmed = QMessageBox::warning(this,
            ks::i18n::contextText(QStringLiteral("window.hotkey_hook.clear.title"), QStringLiteral("清除注册热键")),
            prompt, QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (!owner || confirmed != QMessageBox::Yes)
        return;
    if (m_registeredHotkeyClearBusy || m_refreshing.load() || m_hotkeysTable->isPreparing() ||
        generation != m_hotkeyTargetGeneration || !m_hotkeysTable->selectionModel()) return;
    QSet<QString> currentTokens;
    for (const QModelIndex& index : m_hotkeysTable->selectionModel()->selectedRows(0))
        currentTokens.insert(index.data(RegisteredHotkeyTokenRole).toString());
    if (currentTokens != selectedTokens) return;
    for (auto& target : request.targets) target.confirmedByUser = true;

    m_registeredHotkeyClearBusy = true;
    updateRegisteredHotkeyClearAction();
    if (m_refreshButton) m_refreshButton->setEnabled(false);
    m_registeredHotkeyActionStatus->setText(ks::i18n::contextText(
        QStringLiteral("window.hotkey_hook.clear.running"),
        QStringLiteral("正在清除 %1 条注册热键..."))
        .arg(request.targets.size()));
    const QPointer<WindowDock> self(this);
    const std::uint64_t operationTicket = m_registeredHotkeyClearOperation->submitTransaction<
        RegisteredClearRequest, RegisteredClearResult>(std::move(request),
        [](const RegisteredClearRequest& batch)
        {
            RegisteredClearResult result;
            result.snapshotGeneration = batch.snapshotGeneration;
            result.skipped = batch.skipped;
            result.labels = batch.labels;
            result.receipts.reserve(batch.targets.size());
            for (const auto& target : batch.targets)
            {
                ks::process::HotkeyClearReceipt receipt;
                try { receipt = ks::process::ClearRegisteredHotkey(target); }
                catch (...) { receipt.code = ks::process::HotkeyClearCode::Indeterminate; }
                result.receipts.push_back(std::move(receipt));
            }
            return result;
        },
        [self](const RegisteredClearResult& result, const std::uint64_t ticket)
        {
            // 解除回执已返回：先结束进度行，再弹出结果框。
            if (self)
            {
                finishWindowDockStrip(self.data(), registeredHotkeyClearProgressKey());
            }
            if (!self || !self->m_registeredHotkeyClearBusy ||
                ticket != self->m_registeredHotkeyClearTicket) return true;
            int cleared = 0, skipped = result.skipped, failed = 0;
            QStringList details;
            if (result.skipped > 0)
                details << ks::i18n::contextText(
                    QStringLiteral("window.hotkey_hook.clear.skipped_detail"),
                    QStringLiteral("未提交 %1 条：身份不完整、不可变或重复目标。"))
                    .arg(result.skipped);
            for (qsizetype index = 0; index < result.receipts.size(); ++index)
            {
                const auto& receipt = result.receipts[index];
                QString outcome = ks::window::HotkeyClearCodeText(receipt.code);
                if (receipt.code == ks::process::HotkeyClearCode::Cleared &&
                    receipt.changed && receipt.verified) ++cleared;
                else if (receipt.code == ks::process::HotkeyClearCode::Unsupported ||
                    receipt.code == ks::process::HotkeyClearCode::InvalidTarget ||
                    receipt.code == ks::process::HotkeyClearCode::StaleTarget) ++skipped;
                else
                {
                    ++failed;
                    if (receipt.code == ks::process::HotkeyClearCode::Cleared)
                        outcome = ks::i18n::contextText(QStringLiteral("window.global_hotkey.clear.code.unverified"),
                            QStringLiteral("更改未能确认"));
                }
                details << QStringLiteral("%1：%2").arg(result.labels.value(index), outcome);
            }
            self->m_lastRegisteredClearSummary = ks::i18n::contextText(
                QStringLiteral("window.hotkey_hook.clear.summary"),
                QStringLiteral("注册热键清除结果：成功 %1、跳过 %2、失败或未确认 %3。"))
                .arg(cleared).arg(skipped).arg(failed);
            self->m_lastRegisteredClearDetails = details.join(QLatin1Char('\n'));
            QMessageBox resultBox(failed == 0 ? QMessageBox::Information : QMessageBox::Warning,
                ks::i18n::contextText(QStringLiteral("window.hotkey_hook.clear.title"), QStringLiteral("清除注册热键")),
                self->m_lastRegisteredClearSummary, QMessageBox::Ok, self.data());
            resultBox.setDetailedText(self->m_lastRegisteredClearDetails);
            resultBox.exec();
            if (!self) return true;
            self->m_registeredHotkeyClearBusy = false;
            self->m_registeredHotkeyClearTicket = 0;
            if (self->m_refreshButton) self->m_refreshButton->setEnabled(true);
            self->requestAsyncRefresh(); // 清除后只作一次原有完整快照刷新。
            return true;
        },
        [self](std::exception_ptr)
        {
            if (!self) return;
            finishWindowDockStrip(self.data(), registeredHotkeyClearProgressKey());
            self->m_lastRegisteredClearSummary = ks::i18n::contextText(
                QStringLiteral("window.hotkey_hook.clear.failed"),
                QStringLiteral("清除任务未完成，注册热键状态可能已变化。"));
            QMessageBox::warning(self.data(),
                ks::i18n::contextText(QStringLiteral("window.hotkey_hook.clear.title"), QStringLiteral("清除注册热键")),
                self->m_lastRegisteredClearSummary);
            if (!self) return;
            self->m_registeredHotkeyClearBusy = false;
            self->m_registeredHotkeyClearTicket = 0;
            if (self->m_refreshButton) self->m_refreshButton->setEnabled(true);
            self->requestAsyncRefresh();
        });
    if (operationTicket == 0)
    {
        m_registeredHotkeyClearBusy = false;
        if (m_refreshButton) m_refreshButton->setEnabled(true);
        m_registeredHotkeyActionStatus->setText(ks::i18n::contextText(
            QStringLiteral("window.hotkey_hook.clear.busy"),
            QStringLiteral("清除任务暂不可用，请稍后重试。")));
        updateRegisteredHotkeyClearAction();
        return;
    }
    m_registeredHotkeyClearTicket = operationTicket;
    // 注册热键分组的进度行（首次时插在操作行下方）：已接受的解除事务不可取消，只显示忙碌滑块与用时。
    if (ks::ui::InlineProgressStrip* strip = ks::ui::InsertInlineProgressStripAfter(
        this, registeredHotkeyClearProgressKey(), m_clearRegisteredHotkeysButton))
    {
        strip->start(QStringLiteral("正在解除注册热键"), 0);
    }
}

void WindowDock::showEvent(QShowEvent* showEventPointer)
{
    const QPointer<WindowDock> alive(this);
    QWidget::showEvent(showEventPointer);
    if (!alive) return;
    reconcileAuditRefreshState();
    if (!alive) return;
    reconcileWindowDetailState();
}

void WindowDock::initializeUi()
{
    m_rootLayout = new QVBoxLayout(this);
    m_rootLayout->setContentsMargins(4, 4, 4, 4);
    m_rootLayout->setSpacing(0); // 审计状态头与分类结果Tab共用连续边缘。

    m_toolBarWidget = new QWidget(this);
    m_toolBarLayout = new QVBoxLayout(m_toolBarWidget);
    m_toolBarLayout->setContentsMargins(6, 3, 6, 3);
    m_toolBarLayout->setSpacing(4);

    QHBoxLayout* headerLayout = new QHBoxLayout();
    headerLayout->setContentsMargins(0, 0, 0, 0);
    headerLayout->setSpacing(8);

    QLabel* titleLabel = new QLabel(QStringLiteral("窗口"), m_toolBarWidget);
    // 页面已有主导航标题，内层标题保持紧凑，避免重复的大号标题争夺注意力。
    ks::ui::StylePrimarySectionTitle(titleLabel);
    headerLayout->addWidget(titleLabel, 0);

    m_statusLabel = new QLabel(QStringLiteral("正在准备窗口信息..."), m_toolBarWidget);
    m_statusLabel->setWordWrap(true);
    m_statusLabel->setMinimumWidth(0);
    m_statusLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    m_statusLabel->setStyleSheet(
        QStringLiteral("font-size:13px;color:%1;")
        .arg(KswordTheme::TextSecondaryHex()));
    headerLayout->addWidget(m_statusLabel, 1);

    m_refreshButton = new QPushButton(QStringLiteral("刷新数据"), m_toolBarWidget);
    // 逐页引导目标：审计页共用的刷新数据按钮。
    m_refreshButton->setProperty("ks_tour_target", QStringLiteral("ks_window_audit_refresh"));
    m_refreshButton->setToolTip(QStringLiteral("重新获取 Win32k、热键、消息钩子及 GPU/显示设备信息"));
    headerLayout->addWidget(m_refreshButton, 0);
    ks::ui::NormalizeToolbarControl(m_refreshButton);

    m_toolBarLayout->addLayout(headerLayout);
    // 审计刷新进度行：放在状态行下方，默认隐藏不占位；一轮审计串行发出 5~7 个驱动查询，
    // 刷新时按查询阶段显示“第几步/共几步”与用时，跨多次刷新复用。
    m_toolBarLayout->addWidget(new ks::ui::InlineProgressStrip(m_toolBarWidget), 0);
    ks::ui::StylePrimaryToolbar(m_toolBarWidget);
    m_rootLayout->addWidget(m_toolBarWidget, 0);

    m_tabWidget = new QTabWidget(this);
    // 窗口 Dock 的根子页统一放到顶部横排，保留所有现有页面和 currentIndex 状态源。
    m_tabWidget->setTabPosition(QTabWidget::North);
    ks::ui::StyleJoinedResultTabs(m_tabWidget, m_toolBarWidget);
    m_rootLayout->addWidget(m_tabWidget, 1);

    // 配置只读结构化表格：可排序、行选择、内容自适应列宽、末列拉伸。
    const auto configureTable = [](ks::ui::ImmutableValueTable* table)
    {
        // 表格可视性保护：
        // - WindowDock 被嵌入到 Dock/透明父容器时，默认 palette 可能被父级样式污染；
        // - 这里显式设置背景、文字、选中态和最小高度，保证有行模型时一定可读可见。
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setAlternatingRowColors(true);
        table->setSortingEnabled(true);
        table->setWordWrap(false);
        table->setTextElideMode(Qt::ElideRight);
        table->setMinimumHeight(120);
        refreshAuditTableTheme(table);
        new AuditTableThemeOnShow(table);
        const QPointer<ks::ui::ImmutableValueTable> guardedTable(table);
        ks::ui::BindWidgetTheme(table, [guardedTable]()
            {
                if (guardedTable != nullptr && guardedTable->isVisible())
                {
                    refreshAuditTableTheme(guardedTable.data());
                }
            });
        table->verticalHeader()->setVisible(false);
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
        table->horizontalHeader()->setResizeContentsPrecision(100);
        table->sourceReady = [table] { table->resizeColumnsToContents(); };
        table->horizontalHeader()->setStretchLastSection(true);
        installTableCopyMenu(table);
    };

    // 创建“标题 + 表格”分组，便于在一个页面里堆叠多张表。
    const auto makeTableGroup =
        [this, &configureTable](
            const QString& title,
            const QStringList& headers,
            const QVector<int>& groupA,
            const QVector<int>& groupB,
            ks::ui::ImmutableValueTable** tableOut) -> QWidget*
    {
        QWidget* group = new QWidget(m_tabWidget);
        QVBoxLayout* groupLayout = new QVBoxLayout(group);
        groupLayout->setContentsMargins(0, 0, 0, 0);
        groupLayout->setSpacing(3);

        QLabel* groupTitle = new QLabel(title, group);
        ks::ui::StylePrimarySectionTitle(groupTitle);
        groupLayout->addWidget(groupTitle, 0);

        QHBoxLayout* presetLayout = new QHBoxLayout();
        presetLayout->setContentsMargins(0, 0, 0, 0);
        presetLayout->setSpacing(0);

        QPushButton* groupAButton = createColumnPresetButton(
            group,
            QStringLiteral("A"),
            QStringLiteral("显示 A 组精简列：偏向对象身份、状态和常用定位字段。"));
        QPushButton* groupBButton = createColumnPresetButton(
            group,
            QStringLiteral("B"),
            QStringLiteral("显示 B 组精简列：偏向地址、来源、flags、路径或诊断字段。"));
        presetLayout->addWidget(groupAButton, 0);
        presetLayout->addWidget(groupBButton, 0);
        ks::ui::InstallSegmentedButtons(presetLayout, {groupAButton, groupBButton});
        presetLayout->addStretch(1);
        // A/B 为同一个分段选择器，保留紧贴关系。
        ks::ui::NormalizeToolbarRow(presetLayout, 0);
        groupLayout->addLayout(presetLayout, 0);

        QVector<ks::ui::ImmutableTableHeader> valueHeaders;
        valueHeaders.reserve(headers.size());
        for (const auto& header : headers) valueHeaders.push_back(ks::ui::ImmutableTableHeader(header));
        auto* table = new ks::ui::ImmutableValueTable(group, std::move(valueHeaders));
        configureTable(table);
        installColumnPresetControls(table, groupAButton, groupBButton, groupA, groupB);
        groupLayout->addWidget(table, 1);

        if (tableOut != nullptr)
        {
            *tableOut = table;
        }
        return group;
    };

    // 只读摘要编辑器：仅承载非表格的上下文说明。
    // 现在摘要与表格会被放入内层页签，不再限制最大高度，避免文本框被压扁。
    const auto makeSummaryEditor = [this](QWidget* parentWidget) -> ks::ui::StructuredFieldView*
    {
        ks::ui::StructuredFieldView* editor = new ks::ui::StructuredFieldView(parentWidget);
        editor->setMinimumHeight(180);
        return editor;
    };

    // 页面公共头：标题 + “只读审计页”提示。
    const auto makePageHeader = [this](QWidget* pageWidget, QVBoxLayout* pageLayout,
        const QString& titleText) -> QWidget*
    {
        // 局部标题成为结果导航头部，外层页间距不影响内层结果与Tab的等宽边缘。
        QWidget* pageHeader = new QWidget(pageWidget);
        auto* headerLayout = new QHBoxLayout(pageHeader);
        headerLayout->setContentsMargins(6, 4, 6, 4);
        QLabel* pageTitleLabel = new QLabel(titleText, pageHeader);
        ks::ui::StylePrimarySectionTitle(pageTitleLabel);
        headerLayout->addWidget(pageTitleLabel);
        pageLayout->setSpacing(0);
        pageLayout->addWidget(pageHeader, 0);
        return pageHeader;
    };

    // makeInnerTabWidget 作用：
    // - 输入 parentWidget：当前外层审计页；
    // - 处理：创建一个紧凑的内部页签容器，把每个表格/文本框拆到独立页签；
    // - 返回：可直接 addTab 的 QTabWidget，避免多个大控件纵向堆叠后被压缩到不可见。
    const auto makeInnerTabWidget = [](QWidget* parentWidget, QWidget* pageHeader) -> QTabWidget*
    {
        QTabWidget* innerTabWidget = new QTabWidget(parentWidget);
        innerTabWidget->setTabPosition(QTabWidget::North);
        innerTabWidget->setDocumentMode(true);
        innerTabWidget->setUsesScrollButtons(true);
        ks::ui::StyleJoinedResultTabs(innerTabWidget, pageHeader);
        return innerTabWidget;
    };

    // makeEditorTabPage 作用：
    // - 输入 innerTabWidget：内部页签容器；
    // - 处理：创建只承载一个文本编辑器的页，保证文本详情不与表格争抢高度；
    // - 返回：文本页 QWidget，editorOut 返回创建出的编辑器指针。
    const auto makeEditorTabPage =
        [this, &makeSummaryEditor](QTabWidget* innerTabWidget, ks::ui::StructuredFieldView** editorOut) -> QWidget*
    {
        QWidget* editorPage = new QWidget(innerTabWidget);
        QVBoxLayout* editorLayout = new QVBoxLayout(editorPage);
        editorLayout->setContentsMargins(4, 4, 4, 4);
        editorLayout->setSpacing(4);

        ks::ui::StructuredFieldView* editor = makeSummaryEditor(editorPage);
        editorLayout->addWidget(editor, 1);
        if (editorOut != nullptr)
        {
            *editorOut = editor;
        }
        return editorPage;
    };

    // ===== Tab 1：窗口管理（内嵌 OtherDock，恢复窗口列表 / 桌面详细视图）=====
    m_windowManagementDock = new OtherDock(m_tabWidget);
    const int windowManagementTabIndex =
        m_tabWidget->addTab(m_windowManagementDock, QStringLiteral("窗口列表 / 桌面"));
    m_tabWidget->setTabToolTip(
        windowManagementTabIndex,
        QStringLiteral("原窗口列表与桌面管理入口在这里：包含窗口树、窗口详情、窗口站/桌面枚举和桌面切换。"));

    const int guiHandleTabIndex = m_tabWidget->addTab(
        new WindowGuiHandleTab(m_tabWidget),
        QStringLiteral("GUI句柄"));
    m_tabWidget->setTabToolTip(
        guiHandleTabIndex,
        QStringLiteral("只读枚举当前 Session 的 USER Handle 共享表，显示对象类型、地址与窗口所有者信息。"));

    const int timerTabIndex = m_tabWidget->addTab(
        new WindowTimerTab(m_tabWidget),
        ks::i18n::contextText(QStringLiteral("window.timer.tab"), QStringLiteral("窗口定时器")));
    m_tabWidget->setTabToolTip(
        timerTabIndex,
        ks::i18n::contextText(
            QStringLiteral("window.timer.tab.tooltip"),
            QStringLiteral("只读遍历 win32k gTimerHashTable，显示定时器对象、间隔、Flags、回调和 PID/TID 归属。")));

    const int eventHookTabIndex = m_tabWidget->addTab(
        new WindowEventHookTab(m_tabWidget),
        ks::i18n::contextText(QStringLiteral("window.event_hook.tab"), QStringLiteral("事件 Hook")));
    m_tabWidget->setTabToolTip(
        eventHookTabIndex,
        ks::i18n::contextText(
            QStringLiteral("window.event_hook.tab.tooltip"),
            QStringLiteral("只读遍历 win32kbase!gpWinEventHooks，显示事件范围、Flags、回调和 PID/TID 归属。")));

    // ===== Tab 2：win32k GUI / Session =====
    m_sessionPage = new QWidget(m_tabWidget);
    {
        QVBoxLayout* pageLayout = new QVBoxLayout(m_sessionPage);
        pageLayout->setContentsMargins(4, 4, 4, 4);
        pageLayout->setSpacing(6);
        QWidget* pageHeader = makePageHeader(m_sessionPage, pageLayout, QStringLiteral("win32k GUI / Session"));

        QTabWidget* innerTabWidget = makeInnerTabWidget(m_sessionPage, pageHeader);
        // 逐页引导目标：GUI/Session 页的内层分页标签栏。
        innerTabWidget->tabBar()->setProperty("ks_tour_target", QStringLiteral("ks_window_session_tabs"));
        pageLayout->addWidget(innerTabWidget, 1);

        innerTabWidget->addTab(
            makeEditorTabPage(innerTabWidget, &m_sessionSummaryEditor),
            QStringLiteral("摘要"));

        innerTabWidget->addTab(makeTableGroup(
            QStringLiteral("Win32K 窗口（HWND / tagWND cross-view，全部行）"),
            QStringList{ QStringLiteral("HWND"), QStringLiteral("PID"), QStringLiteral("TID"),
                         QStringLiteral("Session"), QStringLiteral("标题"), QStringLiteral("类名"),
                         QStringLiteral("Style"), QStringLiteral("ExStyle"), QStringLiteral("状态"),
                         QStringLiteral("LastStatus"), QStringLiteral("父HWND"), QStringLiteral("所有者") },
            QVector<int>{ 0, 1, 2, 3, 4, 5, 8 },
            QVector<int>{ 0, 1, 6, 7, 9, 10, 11 },
            &m_windowsTable),
            QStringLiteral("窗口表"));
        applyTransparentAuditTableBackground(m_windowsTable);
        ks::ui::SetTableActionBarMode(m_windowsTable, ks::ui::TableActionBarMode::Full);
        innerTabWidget->addTab(makeTableGroup(
            QStringLiteral("GUI 线程（tagQ / focus / capture / caret）"),
            QStringList{ QStringLiteral("TID"), QStringLiteral("PID"), QStringLiteral("Session"),
                         QStringLiteral("队列状态"), QStringLiteral("ActiveHWND"), QStringLiteral("FocusHWND"),
                         QStringLiteral("CaptureHWND"), QStringLiteral("CaretHWND"), QStringLiteral("状态"),
                         QStringLiteral("LastStatus") },
            QVector<int>{ 0, 1, 2, 3, 4, 5, 8 },
            QVector<int>{ 0, 1, 6, 7, 8, 9 },
            &m_guiThreadsTable),
            QStringLiteral("GUI线程"));
        applyTransparentAuditTableBackground(m_guiThreadsTable);
        ks::ui::SetTableActionBarMode(m_guiThreadsTable, ks::ui::TableActionBarMode::Full);
        innerTabWidget->addTab(makeTableGroup(
            QStringLiteral("Session 就绪状态"),
            QStringList{ QStringLiteral("SessionId"), QStringLiteral("状态"), QStringLiteral("进程数"),
                         QStringLiteral("GUI线程数"), QStringLiteral("Capability") },
            QVector<int>{ 0, 1, 2, 3 },
            QVector<int>{ 0, 1, 4 },
            &m_sessionTable),
            QStringLiteral("Session"));
        applyTransparentAuditTableBackground(m_sessionTable);
        // Session 就绪概要是少量诊断行，紧凑复制/导出足够。
        ks::ui::SetTableActionBarMode(m_sessionTable, ks::ui::TableActionBarMode::Compact);

        // 当前窗口详情：
        // - 默认只展示窗口表可见列快照，帮助用户确认当前选中 HWND；
        // - 点击按钮后才调用单 HWND detail IOCTL，避免批量刷新时逐窗口阻塞。
        QWidget* detailPage = new QWidget(innerTabWidget);
        QVBoxLayout* detailPageLayout = new QVBoxLayout(detailPage);
        detailPageLayout->setContentsMargins(4, 4, 4, 4);
        detailPageLayout->setSpacing(6);
        QHBoxLayout* detailToolLayout = new QHBoxLayout();
        detailToolLayout->setContentsMargins(0, 0, 0, 0);
        detailToolLayout->setSpacing(6);
        m_queryWindowDetailButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_tree.svg")), QStringLiteral("查询选中窗口详情"), detailPage);
        m_queryWindowDetailButton->setToolTip(QStringLiteral("只对当前选中 HWND 按需查询 win32k window detail，不批量扫描全部窗口"));
        ks::ui::ApplyFlatButtonTheme(m_queryWindowDetailButton, ks::ui::FlatButtonTone::Neutral,
            ks::ui::FlatButtonAppearance::Solid); // 一次登记，真实主题变化由共享绑定处理。
        detailToolLayout->addWidget(m_queryWindowDetailButton, 0);
        QLabel* detailHintLabel = new QLabel(QStringLiteral("详情区：先显示快照，按需补充单 HWND runtime readiness/tagWND 诊断。"), detailPage);
        detailHintLabel->setStyleSheet(
            QStringLiteral("font-size:13px;color:%1;")
            .arg(KswordTheme::TextSecondaryHex()));
        detailToolLayout->addWidget(detailHintLabel, 1);
        ks::ui::NormalizeToolbarRow(detailToolLayout);
        detailPageLayout->addLayout(detailToolLayout);

        m_windowDetailEditor = new ks::ui::StructuredFieldView(detailPage);
        m_windowDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("请选择 Win32K 窗口行查看快照；需要更深诊断时点击“查询选中窗口详情”。")));
        detailPageLayout->addWidget(m_windowDetailEditor, 1);
        innerTabWidget->addTab(detailPage, QStringLiteral("窗口详情"));
    }
    m_tabWidget->addTab(m_sessionPage, QStringLiteral("GUI/Session"));

    // ===== Tab 3：热键 / 钩子 =====
    m_hotkeyHookPage = new QWidget(m_tabWidget);
    {
        QVBoxLayout* pageLayout = new QVBoxLayout(m_hotkeyHookPage);
        pageLayout->setContentsMargins(6, 6, 6, 6);
        pageLayout->setSpacing(6);
        QWidget* pageHeader = makePageHeader(m_hotkeyHookPage, pageLayout, QStringLiteral("Hotkey / Hook"));

        QTabWidget* innerTabWidget = makeInnerTabWidget(m_hotkeyHookPage, pageHeader);
        // 逐页引导目标：热键/钩子页的内层分页标签栏。
        innerTabWidget->tabBar()->setProperty("ks_tour_target", QStringLiteral("ks_window_hotkey_tabs"));
        m_hotkeyHookInnerTabs = innerTabWidget;
        pageLayout->addWidget(innerTabWidget, 1);

        // 只保留一份 R3 聚合页：首显时沿原后台分批扫描，PE 资源不冒充 R0 注册热键。
        m_programShortcutPage = new WindowGlobalHotkeyTab(innerTabWidget);
        const int shortcutsIndex = innerTabWidget->addTab(
            m_programShortcutPage,
            ks::i18n::contextText(QStringLiteral("window.hotkey_hook.program_shortcuts"),
                QStringLiteral("程序快捷键")));
        innerTabWidget->setTabToolTip(shortcutsIndex,
            ks::i18n::contextText(QStringLiteral("window.global_hotkey.tab.tooltip"),
                QStringLiteral("只读汇总全部进程的窗口热键、菜单快捷键、PE Accelerator 和快捷方式热键。")));

        QWidget* registeredGroup = makeTableGroup(
            QStringLiteral("热键列表"),
            QStringList{ QStringLiteral("名称"), QStringLiteral("进程ID.线程ID"), QStringLiteral("热键"),
                         QStringLiteral("路径"), QStringLiteral("描述"), QStringLiteral("热键对象地址"),
                         QStringLiteral("热键ID"), QStringLiteral("VK"), QStringLiteral("修饰键"),
                         QStringLiteral("PID"), QStringLiteral("TID"), QStringLiteral("Session"),
                         QStringLiteral("HWND"),
                         QStringLiteral("NextHotkey"), QStringLiteral("ThreadInfo"),
                         QStringLiteral("Depth"), QStringLiteral("Source"),
                         QStringLiteral("状态"), QStringLiteral("LastStatus"),
                         QStringLiteral("诊断") },
            QVector<int>{ HotkeyColumnName, HotkeyColumnProcessThread, HotkeyColumnDisplay,
                          HotkeyColumnPath, HotkeyColumnDescription, HotkeyColumnObject, HotkeyColumnId },
            QVector<int>{ HotkeyColumnName, HotkeyColumnVirtualKey, HotkeyColumnModifiers,
                          HotkeyColumnProcessId, HotkeyColumnThreadId, HotkeyColumnSession,
                          HotkeyColumnHwnd, HotkeyColumnNext, HotkeyColumnThreadInfo,
                          HotkeyColumnDepth, HotkeyColumnSource, HotkeyColumnStatus,
                          HotkeyColumnLastStatus, HotkeyColumnDiagnostic },
            &m_hotkeysTable);
        innerTabWidget->addTab(registeredGroup,
            ks::i18n::contextText(QStringLiteral("window.hotkey_hook.registered_hotkeys"),
                QStringLiteral("注册热键")));
        m_registeredShortcutPage = registeredGroup;
        applyTransparentAuditTableBackground(m_hotkeysTable);
        ks::ui::SetTableActionBarMode(m_hotkeysTable, ks::ui::TableActionBarMode::None);
        if (m_hotkeysTable != nullptr)
        {
            m_hotkeysTable->setProperty("kswordProcessIconColumn", HotkeyColumnName);
            m_hotkeysTable->setProperty("kswordProcessPathColumn", HotkeyColumnPath);
            m_hotkeysTable->setProperty("ksword_process_detail_pid_column", HotkeyColumnProcessId);
            m_hotkeysTable->setIconSize(QSize(16, 16));
            m_hotkeysTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
            const auto originalSourceReady = m_hotkeysTable->sourceReady;
            m_hotkeysTable->sourceReady = [this, originalSourceReady]()
            {
                if (originalSourceReady) originalSourceReady();
                updateRegisteredHotkeyClearAction();
            };
            connect(m_hotkeysTable->selectionModel(), &QItemSelectionModel::selectionChanged,
                this, [this]() { updateRegisteredHotkeyClearAction(); });
        }
        auto* registeredActions = new QHBoxLayout();
        m_filterRegisteredHotkeysEdit = new QLineEdit(registeredGroup);
        ks::ui::StyleSearchField(m_filterRegisteredHotkeysEdit);
        m_filterRegisteredHotkeysEdit->setClearButtonEnabled(true);
        m_filterRegisteredHotkeysEdit->setPlaceholderText(ks::i18n::sourceText(QStringLiteral("按组合键、进程或 PID 筛选注册热键")));
        connect(m_filterRegisteredHotkeysEdit, &QLineEdit::textChanged, m_hotkeysTable,
            [this](const QString& query) { m_hotkeysTable->setQuery(query); });
        static_cast<QVBoxLayout*>(registeredGroup->layout())->insertWidget(2, m_filterRegisteredHotkeysEdit);
        m_registeredHotkeySampleStatus = new QLabel(ks::i18n::sourceText(QStringLiteral("尚未采集注册热键；点击刷新后在后台读取。")), registeredGroup);
        m_registeredHotkeySampleStatus->setWordWrap(true);
        static_cast<QVBoxLayout*>(registeredGroup->layout())->insertWidget(3, m_registeredHotkeySampleStatus);
        m_refreshRegisteredHotkeysButton = new QPushButton(ks::i18n::sourceText(QStringLiteral("刷新注册热键")), registeredGroup);
        registeredActions->addWidget(m_refreshRegisteredHotkeysButton);
        connect(m_refreshRegisteredHotkeysButton, &QPushButton::clicked, this, [this]() { requestAsyncRefresh(true); });
        m_clearRegisteredHotkeysButton = new QPushButton(registeredGroup);
        ks::i18n::LanguageManager::instance().bindText(m_clearRegisteredHotkeysButton,
            QStringLiteral("runtime.shortcuts.release_selected"), QStringLiteral("强制解除占用"));
        m_clearRegisteredHotkeysButton->setEnabled(false);
        ks::ui::ApplyFlatButtonTheme(m_clearRegisteredHotkeysButton,
            ks::ui::FlatButtonTone::Danger, ks::ui::FlatButtonAppearance::Solid);
        m_registeredHotkeyActionStatus = new QLabel(registeredGroup);
        m_registeredHotkeyActionStatus->setWordWrap(true);
        m_registeredHotkeyActionStatus->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        ks::i18n::LanguageManager::instance().bindText(m_registeredHotkeyActionStatus,
            QStringLiteral("window.hotkey_hook.clear.waiting"),
            QStringLiteral("请先刷新注册热键表。"));
        registeredActions->addWidget(m_clearRegisteredHotkeysButton);
        registeredActions->addWidget(m_registeredHotkeyActionStatus, 1);
        ks::ui::NormalizeToolbarRow(registeredActions);
        static_cast<QVBoxLayout*>(registeredGroup->layout())->insertLayout(2, registeredActions);
        connect(m_clearRegisteredHotkeysButton, &QPushButton::clicked, this,
            [this]() { clearSelectedRegisteredHotkeys(); });
        innerTabWidget->addTab(makeTableGroup(
            QStringLiteral("消息钩子列表"),
            QStringList{ QStringLiteral("类型"), QStringLiteral("范围"), QStringLiteral("所有者 PID"),
                         QStringLiteral("所有者 TID"), QStringLiteral("Session"), QStringLiteral("目标 PID"),
                         QStringLiteral("目标 TID"), QStringLiteral("目标 Session"), QStringLiteral("Procedure"),
                         QStringLiteral("ProcedureOffset"), QStringLiteral("ModuleId"), QStringLiteral("ModuleAtom"),
                         QStringLiteral("模块名"), QStringLiteral("进程路径"), QStringLiteral("HookHandle"),
                         QStringLiteral("HookObject"), QStringLiteral("ChainHead"), QStringLiteral("NextHook"),
                         QStringLiteral("OwnerThreadInfo"), QStringLiteral("TargetThreadInfo"),
                         QStringLiteral("Desktop"), QStringLiteral("Flags"), QStringLiteral("Source"),
                         QStringLiteral("状态"), QStringLiteral("LastStatus"), QStringLiteral("诊断") },
            QVector<int>{ 0, 1, 2, 3, 4, 5, 6, 8, 12, 14, 15, 23 },
            QVector<int>{ 0, 8, 9, 11, 13, 15, 16, 17, 18, 19, 21, 25 },
            &m_hooksTable),
            ks::i18n::contextText(QStringLiteral("window.hotkey_hook.message_hooks"),
                QStringLiteral("消息钩子")));
        applyTransparentAuditTableBackground(m_hooksTable);
        ks::ui::SetTableActionBarMode(m_hooksTable, ks::ui::TableActionBarMode::Full);
        if (m_hooksTable != nullptr)
        {
            m_hooksTable->setProperty("ksword_process_detail_pid_column", 2);
        }
        innerTabWidget->addTab(
            makeEditorTabPage(innerTabWidget, &m_hotkeyHookSummaryEditor),
            QStringLiteral("摘要"));
    }
    m_tabWidget->addTab(m_hotkeyHookPage, QStringLiteral("热键/钩子"));

    // ===== Tab 4：剪贴板 / Message-Only =====
    m_clipboardPage = new QWidget(m_tabWidget);
    {
        QVBoxLayout* pageLayout = new QVBoxLayout(m_clipboardPage);
        pageLayout->setContentsMargins(4, 4, 4, 4);
        pageLayout->setSpacing(6);
        QWidget* pageHeader = makePageHeader(m_clipboardPage, pageLayout, QStringLiteral("Clipboard / Message-Only"));

        QTabWidget* innerTabWidget = makeInnerTabWidget(m_clipboardPage, pageHeader);
        pageLayout->addWidget(innerTabWidget, 1);

        QWidget* group = makeTableGroup(
            QStringLiteral("剪贴板信息"),
            QStringList{ QStringLiteral("属性"), QStringLiteral("值") },
            QVector<int>{ 0, 1 },
            QVector<int>{ 0, 1 },
            &m_clipboardTable);
        // 逐页引导目标：剪贴板信息表。
        m_clipboardTable->setProperty("ks_tour_target", QStringLiteral("ks_window_clipboard_table"));
        applyTransparentAuditTableBackground(m_clipboardTable);
        // 剪贴板是键值上下文，无须通用快照栏占用属性区。
        ks::ui::SetTableActionBarMode(m_clipboardTable, ks::ui::TableActionBarMode::None);
        innerTabWidget->addTab(group, QStringLiteral("剪贴板表"));
    }
    m_tabWidget->addTab(m_clipboardPage, QStringLiteral("剪贴板"));

    // ===== Tab 5：GPU / Display / Watchdog =====
    m_displayPage = new QWidget(m_tabWidget);
    {
        QVBoxLayout* pageLayout = new QVBoxLayout(m_displayPage);
        pageLayout->setContentsMargins(4, 4, 4, 4);
        pageLayout->setSpacing(6);
        QWidget* pageHeader = makePageHeader(m_displayPage, pageLayout, QStringLiteral("GPU / Display / Watchdog"));

        QTabWidget* innerTabWidget = makeInnerTabWidget(m_displayPage, pageHeader);
        // 逐页引导目标：显示页的内层分页标签栏。
        innerTabWidget->tabBar()->setProperty("ks_tour_target", QStringLiteral("ks_window_display_tabs"));
        pageLayout->addWidget(innerTabWidget, 1);

        innerTabWidget->addTab(
            makeEditorTabPage(innerTabWidget, &m_displaySummaryEditor),
            QStringLiteral("摘要"));

        QWidget* group = makeTableGroup(
            QStringLiteral("设备与驱动状态"),
            QStringList{ QStringLiteral("种类"), QStringLiteral("角色"), QStringLiteral("状态"),
                         QStringLiteral("风险"), QStringLiteral("驱动名"), QStringLiteral("设备名"),
                         QStringLiteral("DriverObject"), QStringLiteral("DeviceObject"),
                         QStringLiteral("AttachedDevice"), QStringLiteral("NextDevice"),
                         QStringLiteral("RelationDepth"), QStringLiteral("AttachedDepth"),
                         QStringLiteral("Confidence"), QStringLiteral("FieldFlags"),
                         QStringLiteral("LastStatus"), QStringLiteral("Service"),
                         QStringLiteral("ImagePath") },
            QVector<int>{ 0, 1, 2, 3, 4, 5, 10, 11 },
            QVector<int>{ 0, 2, 6, 7, 8, 9, 14, 16 },
            &m_deviceTable);
        applyTransparentAuditTableBackground(m_deviceTable);
        ks::ui::SetTableActionBarMode(m_deviceTable, ks::ui::TableActionBarMode::Full);
        innerTabWidget->addTab(group, QStringLiteral("设备表"));
    }
    m_tabWidget->addTab(m_displayPage, QStringLiteral("显示"));
    // 审计工具带位于Tab之外，只在整个窗口工作区根衔接方框，保留四边4px。
    ks::ui::StyleWorkspaceContentFrame(this, 4);
}

void WindowDock::initializeConnections()
{
    if (m_refreshButton != nullptr)
    {
        connect(m_refreshButton, &QPushButton::clicked, this, [this]()
        {
            requestAsyncRefresh();
        });
    }
    if (m_queryWindowDetailButton != nullptr)
    {
        connect(m_queryWindowDetailButton, &QPushButton::clicked, this, [this]()
        {
            requestSelectedWindowRuntimeDetail();
        });
    }
    if (m_windowsTable != nullptr)
    {
        m_windowsTable->currentRowChanged = [this] { updateSelectedWindowSnapshotDetail(m_windowsTable->currentRow()); };
        m_windowsTable->sourceReady = [this] {
            const QPointer<WindowDock> alive(this);
            m_windowsTable->resizeColumnsToContents();
            if (!alive) return;
            if (m_windowsTable->currentRow() < 0 && m_windowsTable->rowCount() > 0) m_windowsTable->selectRow(0);
            else updateSelectedWindowSnapshotDetail(m_windowsTable->currentRow());
        };
    }
}

void WindowDock::setRefreshingPlaceholderRows()
{
    ++m_auditViewRevision;
    ++m_hotkeyTargetGeneration;
    ks::window::retireSnapshotValues(std::move(m_cachedSessionSummary), std::move(m_cachedHotkeyHookSummary),
        std::move(m_cachedDisplaySummary), std::move(m_cachedWindowsRows), std::move(m_cachedGuiThreadRows),
        std::move(m_cachedSessionRows), std::move(m_cachedHotkeyRows), std::move(m_cachedHookRows),
        std::move(m_cachedDeviceRows), std::move(m_cachedClipboardRows),
        std::move(m_cachedHotkeyTargets));
    // Loading rows describe state only. R0/R3 discovery remains in the worker;
    // invoking the final row builders here also invokes their EnumWindows fallback.
    const QString pendingDetailText = QStringLiteral("正在收集窗口信息，请稍候...");

    m_cachedSessionSummary =
        ks::ui::FieldDocument{}.note(QStringLiteral("[win32k GUI/session]\n正在刷新窗口、GUI线程和Session信息...\n"));
    m_cachedHotkeyHookSummary =
        ks::ui::FieldDocument{}.note(QStringLiteral("[Hotkey / Hook]\n正在刷新热键与消息钩子记录...\n"));
    m_cachedDisplaySummary =
        ks::ui::FieldDocument{}.note(QStringLiteral("[GPU / Display / Watchdog]\n正在刷新显示设备状态...\n"));

    m_cachedWindowsRows = buildPendingRows(
        m_windowsTable,
        QStringLiteral("<采集中>"),
        pendingDetailText);
    m_cachedGuiThreadRows = buildPendingRows(
        m_guiThreadsTable,
        QStringLiteral("<采集中>"),
        pendingDetailText);
    m_cachedSessionRows = buildPendingRows(
        m_sessionTable,
        QStringLiteral("<采集中>"),
        pendingDetailText);
    m_cachedHotkeyRows = buildPendingRows(
        m_hotkeysTable,
        QStringLiteral("<采集中>"),
        pendingDetailText);
    m_cachedHookRows = buildPendingRows(
        m_hooksTable,
        QStringLiteral("<采集中>"),
        pendingDetailText);
    m_cachedClipboardRows = buildPendingRows(
        m_clipboardTable,
        QStringLiteral("<采集中>"),
        QStringLiteral("正在读取 UI 线程剪贴板快照。"));
    m_cachedDeviceRows = buildPendingRows(
        m_deviceTable,
        QStringLiteral("<采集中>"),
        pendingDetailText);

    applyAuditViews();
}

void WindowDock::reconcileAuditRefreshState()
{
    if (!m_refreshing.load() || m_auditOperation->isBusy() || m_auditOperation->isInFlight()) return;
    const QPointer<WindowDock> alive(this);
    m_refreshing.store(false);
    // 后台任务异常结束、未交付结果：收起审计进度行。
    finishAuditProgressStrip(m_toolBarWidget);
    if (m_refreshButton) m_refreshButton->setEnabled(true);
    updateRegisteredHotkeyClearAction();
    if (alive && !m_auditOperation->isBusy() && !m_auditOperation->isInFlight() && m_statusLabel) m_statusLabel->setText(ks::i18n::sourceText(QStringLiteral("后台任务发生异常。")));
}

void WindowDock::requestAsyncRefresh(bool hotkeysOnly)
{
    const QPointer<WindowDock> refreshOwner(this);
    reconcileAuditRefreshState();
    if (!refreshOwner) return;
    if (m_registeredHotkeyClearBusy) return;
    // 一轮窗口审计会同步替换七张关联表；任一表格菜单打开时，启动阶段的
    // 占位缓存和七表提交都必须作为一个整体延后。
    const QPointer<WindowDock> deferredGuard(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
        this,
        QStringLiteral("window-audit-refresh-start"),
        {
            m_windowsTable,
            m_guiThreadsTable,
            m_sessionTable,
            m_hotkeysTable,
            m_hooksTable,
            m_clipboardTable,
            m_deviceTable
        },
        [deferredGuard, hotkeysOnly]()
        {
            if (!deferredGuard.isNull())
            {
                deferredGuard->requestAsyncRefresh(hotkeysOnly);
            }
        }))
    {
        return;
    }

    bool expectedFlag = false;
    if (!m_refreshing.compare_exchange_strong(expectedFlag, true))
    {
        return;
    }

    if (m_statusLabel != nullptr)
    {
        m_statusLabel->setText(QStringLiteral("正在读取窗口信息..."));
    }
    if (!deferredGuard) return;
    if (!hotkeysOnly) setRefreshingPlaceholderRows();
    if (!deferredGuard) return;

    // 开始本轮审计进度：完整审计按驱动查询阶段显示步骤；只刷新注册热键时显示忙碌滑块与用时。
    // 后台查询不可中途取消，因此不提供停止按钮。
    if (ks::ui::InlineProgressStrip* auditProgressStrip = findAuditProgressStrip(m_toolBarWidget))
    {
        auditProgressStrip->start(
            hotkeysOnly ? QStringLiteral("读取注册热键") : QStringLiteral("读取 Win32k 配置"),
            0);
    }

    // UI线程快照：
    // - 输入：当前 Qt GUI 线程可安全访问的剪贴板与屏幕对象；
    // - 处理：在启动后台线程之前复制成普通值；
    // - 返回：后台线程只消费这些快照，避免构造期/刷新期 BlockingQueuedConnection 卡住。
    const QVector<QStringList> clipboardSnapshot =
        clipboardSnapshotRows(QApplication::clipboard());

    QString primaryScreenName = QStringLiteral("<无>");
    QRect primaryScreenGeometry;
    double primaryScreenDpi = 0.0;
    const QScreen* primaryScreen = QGuiApplication::primaryScreen();
    if (primaryScreen != nullptr)
    {
        primaryScreenName = primaryScreen->name();
        primaryScreenGeometry = primaryScreen->geometry();
        primaryScreenDpi = primaryScreen->logicalDotsPerInch();
    }

    WindowAuditRequest request{clipboardSnapshot, primaryScreenName, primaryScreenGeometry, primaryScreenDpi, {
        {QStringLiteral("window.message_hook.layout.exact"), ks::i18n::contextText(QStringLiteral("window.message_hook.layout.exact"), QStringLiteral("精确 PE 身份"))},
        {QStringLiteral("window.message_hook.layout.previous"), ks::i18n::contextText(QStringLiteral("window.message_hook.layout.previous"), QStringLiteral("最近旧版回退"))},
        {QStringLiteral("window.message_hook.layout.unknown"), ks::i18n::contextText(QStringLiteral("window.message_hook.layout.unknown"), QStringLiteral("未知"))}}};
    request.hotkeysOnly = hotkeysOnly;
    if (hotkeysOnly && m_registeredHotkeyActionStatus)
        m_registeredHotkeyActionStatus->setText(ks::i18n::sourceText(QStringLiteral("正在后台读取注册热键，原结果保留至完成。")));
    m_auditOperation->submit<WindowAuditRequest, std::shared_ptr<const WindowAuditSnapshot>>(
        std::move(request),
        [](const WindowAuditRequest& request, const ks::ui::AsyncOperationToken& token) {
            const auto& clipboardSnapshot = request.clipboard;
            const auto& primaryScreenName = request.screenName;
            const auto& primaryScreenGeometry = request.screenGeometry;
            const double primaryScreenDpi = request.screenDpi;
            try
            {
            // ArkDriverClient 只读 wrapper：
            // - 作用：统一通过 R3 client 访问 R0 PDB 审计结果；
            // - 处理：在后台线程顺序采集，避免阻塞 UI；
            // - 返回：各 result 只用于文本/表格展示，不触发任何写入动作。
            const ksword::ark::DriverClient arkDriverClient;
            if (request.hotkeysOnly)
            {
                WindowAuditSnapshot result;
                result.hotkeysOnly = true;
                const auto hotkeys = arkDriverClient.queryWin32kHotkeysPdb();
                ksword::ark::KeyboardHotkeyEnumResult fallback{};
                const bool useFallback = hotkeys.entries.empty();
                if (useFallback) fallback = arkDriverClient.enumerateKeyboardHotkeys();
                if (hotkeys.entries.empty() && fallback.entries.empty() && !hotkeys.io.ok && !fallback.io.ok)
                {
                    result.failure = QString::fromStdString(hotkeys.io.message + " / " + fallback.io.message);
                    if (result.failure.isEmpty()) result.failure = QStringLiteral("读取失败，保留原结果；可重新刷新。");
                    return ks::window::makeSnapshotValue(std::move(result));
                }
                result.hotkeyRows = buildHotkeyRows(hotkeys, useFallback ? &fallback : nullptr, &result.hotkeyTargets);
                return ks::window::makeSnapshotValue(std::move(result));
            }
            // 完整审计按原顺序串行查询；每个查询前报告阶段，阶段文字由 UI 线程翻译。
            token.reportProgress(0, 0, QStringLiteral("读取 Win32k 配置"), 0, kWindowAuditStageCount);
            const ksword::ark::Win32kProfileStatusResult win32kProfileResult =
                arkDriverClient.queryWin32kProfileStatus();
            token.reportProgress(0, 0, QStringLiteral("读取窗口列表"), 1, kWindowAuditStageCount);
            const ksword::ark::Win32kWindowsResult win32kWindowsResult =
                arkDriverClient.queryWin32kWindows();
            token.reportProgress(0, 0, QStringLiteral("读取 GUI 线程"), 2, kWindowAuditStageCount);
            const ksword::ark::Win32kGuiThreadsResult win32kGuiThreadsResult =
                arkDriverClient.queryWin32kGuiThreads();
            token.reportProgress(0, 0, QStringLiteral("读取注册热键"), 3, kWindowAuditStageCount);
            const ksword::ark::Win32kHotkeysPdbResult win32kHotkeysResult =
                arkDriverClient.queryWin32kHotkeysPdb();
            // 消息钩子阶段同时包含热键/钩子为空时的键盘备用查询。
            token.reportProgress(0, 0, QStringLiteral("读取消息钩子"), 4, kWindowAuditStageCount);
            const ksword::ark::Win32kHooksPdbResult win32kHooksResult =
                arkDriverClient.queryWin32kHooksPdb();
            ksword::ark::KeyboardHotkeyEnumResult keyboardHotkeysFallbackResult{};
            ksword::ark::KeyboardHookEnumResult keyboardHooksFallbackResult{};
            bool keyboardHotkeysFallbackQueried = false;
            bool keyboardHooksFallbackQueried = false;
            if (win32kHotkeysResult.entries.empty())
            {
                keyboardHotkeysFallbackQueried = true;
                keyboardHotkeysFallbackResult = arkDriverClient.enumerateKeyboardHotkeys();
            }
            if (win32kHooksResult.entries.empty())
            {
                keyboardHooksFallbackQueried = true;
                keyboardHooksFallbackResult = arkDriverClient.enumerateKeyboardHooks();
            }
            token.reportProgress(0, 0, QStringLiteral("读取显示设备审计"), 5, kWindowAuditStageCount);
            const ksword::ark::DeviceAuditResult gpuAuditResult =
                arkDriverClient.queryGpuDisplayWatchdogAudit();

            // 最后一步：汇总摘要并在后台构造七张表的行模型（纯数据，不触碰控件）。
            token.reportProgress(0, 0, QStringLiteral("整理结果"), 6, kWindowAuditStageCount);

            // 会话页摘要：本地 session/窗口站/桌面 + R0 profile/module 概要（逐行 session 交给表格）。
            ks::ui::FieldDocument sessionSummary;
            {
                GUITHREADINFO guiThreadInfo{};
                guiThreadInfo.cbSize = sizeof(guiThreadInfo);
                const bool guiInfoReady = ::GetGUIThreadInfo(::GetCurrentThreadId(), &guiThreadInfo) != FALSE;

                sessionSummary.section(QStringLiteral("win32k GUI/session"));
                DWORD sessionId = 0;
                ::ProcessIdToSessionId(::GetCurrentProcessId(), &sessionId);
                sessionSummary.field(QStringLiteral("SessionId"), QStringLiteral("%1").arg(sessionId));
                sessionSummary.field(QStringLiteral("LogicalProcessorCount"), QStringLiteral("%1").arg(::GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)));
                sessionSummary.field(QStringLiteral("ForegroundWindow"), QStringLiteral("%1").arg(formatHwndText(::GetForegroundWindow())));
                sessionSummary.field(QStringLiteral("ActiveWindow"), QStringLiteral("%1").arg(formatHwndText(::GetActiveWindow())));
                sessionSummary.field(QStringLiteral("DesktopWindow"), QStringLiteral("%1").arg(formatHwndText(::GetDesktopWindow())));
                sessionSummary.field(QStringLiteral("TopLevelWindowCount"), QStringLiteral("%1").arg(countTopLevelWindows()));
                sessionSummary.field(QStringLiteral("CurrentProcessTopLevelWindowCount"), QStringLiteral("%1").arg(countCurrentProcessTopLevelWindows()));
                sessionSummary.field(QStringLiteral("GUIThreadInfoReady"), QStringLiteral("%1").arg(boolText(guiInfoReady)));
                if (guiInfoReady)
                {
                    sessionSummary.field(QStringLiteral("Focus"), QStringLiteral("%1").arg(formatHwndText(guiThreadInfo.hwndFocus)));
                    sessionSummary.field(QStringLiteral("Capture"), QStringLiteral("%1").arg(formatHwndText(guiThreadInfo.hwndCapture)));
                    sessionSummary.field(QStringLiteral("Caret"), QStringLiteral("%1").arg(formatHwndText(guiThreadInfo.hwndCaret)));
                    sessionSummary.field(QStringLiteral("MenuOwner"), QStringLiteral("%1").arg(formatHwndText(guiThreadInfo.hwndMenuOwner)));
                }

                sessionSummary.note(QStringLiteral("\n[窗口站/桌面]\n"));
                sessionSummary.field(QStringLiteral("当前窗口站"), QStringLiteral("%1").arg(queryUserObjectName(::GetProcessWindowStation())));
                sessionSummary.field(QStringLiteral("当前桌面"), QStringLiteral("%1").arg(queryUserObjectName(::GetThreadDesktop(::GetCurrentThreadId()))));
                sessionSummary.field(QStringLiteral("说明"), QStringLiteral("详细窗口列表与桌面切换见“窗口管理”页；此处只读显示当前会话信息，不截获消息或输入。"));
                sessionSummary.field(QStringLiteral("Win32K private layout"), QStringLiteral("%1")
                    .arg(win32kPrivateLayoutLimitationText()));

                sessionSummary.note(QStringLiteral("\n[R0 Win32K PDB profile 概要]\n"));
                appendWin32kProfileHeader(sessionSummary, win32kProfileResult);

                appendIoSummary(sessionSummary, QStringLiteral("queryWin32kWindows"), win32kWindowsResult);

                appendIoSummary(sessionSummary, QStringLiteral("queryWin32kGuiThreads"), win32kGuiThreadsResult);
            }

            // 热键/钩子页摘要。
            ks::ui::FieldDocument hotkeyHookSummary = ks::ui::FieldDocument{}.note(
                QStringLiteral("[Hotkey / Hook]\n")
                + QStringLiteral("系统级 Hook 链表：无官方通用枚举接口，R0 PDB 路径仅做只读链表快照。\n")
                + QStringLiteral("热键与消息钩子均为只读快照。\n")
                + QStringLiteral("风险标记: 不执行安装/卸载/截获。\n\n"));
            appendIoSummary(hotkeyHookSummary, QStringLiteral("queryWin32kHotkeysPdb"), win32kHotkeysResult);
            if (keyboardHotkeysFallbackQueried)
            {

                appendKeyboardIoSummary(hotkeyHookSummary, QStringLiteral("enumerateKeyboardHotkeys fallback"), keyboardHotkeysFallbackResult);
            }

            appendIoSummary(hotkeyHookSummary, QStringLiteral("queryWin32kHooksPdb"), win32kHooksResult);
            if (keyboardHooksFallbackQueried)
            {

                appendKeyboardIoSummary(hotkeyHookSummary, QStringLiteral("enumerateKeyboardHooks fallback"), keyboardHooksFallbackResult);
            }

            // 剪贴板页：
            // - 输入：UI 线程预先生成的 MIME 摘要行；
            // - 处理：后台线程只转发普通 QStringList，不再读取 QApplication::clipboard；
            // - 输出：避免复制热键/Hook 表格后被误展示为 ClipboardPreview 真实审计内容。
            const QVector<QStringList> clipboardRows = clipboardSnapshot;

            // 显示页摘要。
            ks::ui::FieldDocument displaySummary;
            {
                displaySummary.section(QStringLiteral("GPU / Display / Watchdog"));
                displaySummary.field(QStringLiteral("PrimaryScreen"), QStringLiteral("%1").arg(primaryScreenName));
                displaySummary.field(QStringLiteral("ScreenGeometry"), QStringLiteral("[%1,%2,%3,%4]")
                    .arg(primaryScreenGeometry.left()).arg(primaryScreenGeometry.top())
                    .arg(primaryScreenGeometry.width()).arg(primaryScreenGeometry.height()));
                displaySummary.field(QStringLiteral("DPI"), QStringLiteral("%1").arg(primaryScreenDpi));
                displaySummary.field(QStringLiteral("Watchdog"), QStringLiteral("仅记录显示状态，不做输入抓取。\n"));
                appendIoSummary(displaySummary, QStringLiteral("queryGpuDisplayWatchdogAudit"), gpuAuditResult);
                displaySummary.field(QStringLiteral("profileFlags"), QStringLiteral("%1").arg(formatUInt64Hex(gpuAuditResult.profileFlags)));
                displaySummary.field(QStringLiteral("responseFlags"), QStringLiteral("%1").arg(formatUInt64Hex(gpuAuditResult.responseFlags)));
                displaySummary.field(QStringLiteral("target/driver/device count"), QStringLiteral("%1 / %2 / %3")
                    .arg(gpuAuditResult.targetCount).arg(gpuAuditResult.driverCount).arg(gpuAuditResult.deviceCount));
            }

            // 表格行模型在后台线程构造（纯数据，不触碰控件）。
            const QVector<QStringList> windowsRows = buildWindowsRows(win32kWindowsResult);
            const QVector<QStringList> guiThreadRows = buildGuiThreadRows(win32kGuiThreadsResult);
            const QVector<QStringList> sessionRows = buildSessionRows(win32kProfileResult);
            QVector<ks::process::RegisteredHotkeyClearTarget> hotkeyTargets;
            const QVector<QStringList> hotkeyRows = buildHotkeyRows(
                win32kHotkeysResult,
                keyboardHotkeysFallbackQueried ? &keyboardHotkeysFallbackResult : nullptr,
                &hotkeyTargets);
            const QVector<QStringList> hookRows = buildHookRows(
                win32kHooksResult,
                keyboardHooksFallbackQueried ? &keyboardHooksFallbackResult : nullptr, request.texts);
            const QVector<QStringList> deviceRows = buildDeviceRows(gpuAuditResult);
                return ks::window::makeSnapshotValue(WindowAuditSnapshot{sessionSummary, hotkeyHookSummary,
                    displaySummary, windowsRows, guiThreadRows, sessionRows, hotkeyRows, hookRows,
                    deviceRows, clipboardRows, hotkeyTargets, {}});
            }
            catch (const std::exception& exceptionObject)
            {
                WindowAuditSnapshot failed;
                failed.hotkeysOnly = request.hotkeysOnly;
                failed.failure = QString::fromLocal8Bit(exceptionObject.what());
                return ks::window::makeSnapshotValue(std::move(failed));
            }
            catch (...)
            {
                WindowAuditSnapshot failed;
                failed.hotkeysOnly = request.hotkeysOnly;
                failed.failure = QStringLiteral("未知异常");
                return ks::window::makeSnapshotValue(std::move(failed));
            }
        },
        [this](const std::shared_ptr<const WindowAuditSnapshot>& snapshot, std::uint64_t ticket) {
            const QPointer<WindowDock> alive(this);
            const auto commit = [alive, snapshot, ticket](bool deferred) {
                if (!alive || !alive->m_auditOperation->isCurrent(ticket)) return;
                // 本轮结果在此同步提交：先收起审计进度行（成功与失败诊断都走这里）。
                finishAuditProgressStrip(alive->m_toolBarWidget);
                ks::window::retireSnapshotValues(std::move(alive->m_cachedSessionSummary), std::move(alive->m_cachedHotkeyHookSummary),
                    std::move(alive->m_cachedDisplaySummary), std::move(alive->m_cachedWindowsRows), std::move(alive->m_cachedGuiThreadRows),
                    std::move(alive->m_cachedSessionRows), std::move(alive->m_cachedHotkeyRows), std::move(alive->m_cachedHookRows),
                    std::move(alive->m_cachedDeviceRows), std::move(alive->m_cachedClipboardRows),
                    std::move(alive->m_cachedHotkeyTargets));
                if (snapshot->hotkeysOnly)
                {
                    if (snapshot->failure.isEmpty())
                    {
                        alive->m_cachedHotkeyRows = snapshot->hotkeyRows;
                        alive->m_cachedHotkeyTargets = snapshot->hotkeyTargets;
                    }
                    if (alive->m_registeredHotkeyActionStatus)
                        alive->m_registeredHotkeyActionStatus->setText(snapshot->failure.isEmpty()
                            ? ks::i18n::sourceText(QStringLiteral("注册热键已刷新，可筛选或清除选中项。"))
                            : ks::i18n::sourceText(QStringLiteral("读取失败，保留原结果；可重新刷新。")));
                }
                else if (snapshot->failure.isEmpty())
                {
                    alive->m_cachedSessionSummary = snapshot->sessionSummary;
                    alive->m_cachedHotkeyHookSummary = snapshot->hotkeyHookSummary;
                    alive->m_cachedDisplaySummary = snapshot->displaySummary;
                    alive->m_cachedWindowsRows = snapshot->windowsRows;
                    alive->m_cachedGuiThreadRows = snapshot->guiThreadRows;
                    alive->m_cachedSessionRows = snapshot->sessionRows;
                    alive->m_cachedHotkeyRows = snapshot->hotkeyRows;
                    alive->m_cachedHotkeyTargets = snapshot->hotkeyTargets;
                    alive->m_cachedHookRows = snapshot->hookRows;
                    alive->m_cachedDeviceRows = snapshot->deviceRows;
                    alive->m_cachedClipboardRows = snapshot->clipboardRows;
                }
                else
                {
                    const auto summary = ks::ui::FieldDocument{}.note(QStringLiteral(
                        "[Window audit refresh]\n"
                        "后台刷新异常，已保留/写入诊断行，用户可再次点击刷新。\n"
                        "原因: %1\n").arg(snapshot->failure));
                    alive->m_cachedSessionSummary = summary;
                    alive->m_cachedHotkeyHookSummary = summary;
                    alive->m_cachedDisplaySummary = summary;
                    alive->m_cachedWindowsRows = buildPendingRows(alive->m_windowsTable, QStringLiteral("<刷新异常>"), snapshot->failure);
                    alive->m_cachedGuiThreadRows = buildPendingRows(alive->m_guiThreadsTable, QStringLiteral("<刷新异常>"), snapshot->failure);
                    alive->m_cachedSessionRows = buildPendingRows(alive->m_sessionTable, QStringLiteral("<刷新异常>"), snapshot->failure);
                    alive->m_cachedHotkeyRows = buildPendingRows(alive->m_hotkeysTable, QStringLiteral("<刷新异常>"), snapshot->failure);
                    alive->m_cachedHookRows = buildPendingRows(alive->m_hooksTable, QStringLiteral("<刷新异常>"), snapshot->failure);
                    alive->m_cachedClipboardRows = buildPendingRows(alive->m_clipboardTable, QStringLiteral("<刷新异常>"), snapshot->failure);
                    alive->m_cachedDeviceRows = buildPendingRows(alive->m_deviceTable, QStringLiteral("<刷新异常>"), snapshot->failure);
                    kLogEvent failureEvent;
                    warn << failureEvent << "[WindowDock] audit refresh failed, detail=" << snapshot->failure.toStdString() << eol;
                }
                if (snapshot->hotkeysOnly)
                {
                    if (snapshot->failure.isEmpty())
                    {
                        ++alive->m_hotkeyTargetGeneration;
                        populateTable(alive->m_hotkeysTable, alive->m_cachedHotkeyRows,
                            &alive->m_cachedHotkeyTargets, alive->m_hotkeyTargetGeneration);
                    }
                }
                else
                {
                    ++alive->m_auditViewRevision;
                    ++alive->m_hotkeyTargetGeneration;
                    alive->applyAuditViews();
                }
                if (!alive || !alive->m_auditOperation->isCurrent(ticket)) return;
                if (alive->m_statusLabel)
                    alive->m_statusLabel->setText(snapshot->failure.isEmpty()
                        ? QStringLiteral("最近刷新：%1").arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")))
                        : QStringLiteral("窗口信息刷新失败；详情已写入日志。"));
                if (!alive || !alive->m_auditOperation->isCurrent(ticket)) return;
                alive->m_refreshing.store(false);
                alive->updateRegisteredHotkeyClearAction();
                if (alive->m_registeredHotkeySampleStatus)
                {
                    if (snapshot->failure.isEmpty())
                        alive->m_registeredHotkeyLastSample = ks::i18n::sourceText(QStringLiteral("查询时间：%1；可用性见条目状态。"))
                            .arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")));
                    alive->m_registeredHotkeySampleStatus->setText(alive->m_registeredHotkeyLastSample
                        + (snapshot->failure.isEmpty() ? QString{} : QLatin1Char('\n')
                            + ks::i18n::sourceText(QStringLiteral("读取失败，保留原结果；可重新刷新。"))));
                }
                if (deferred) alive->m_auditOperation->completeDeferred(ticket);
            };
            if (ks::ui::DeferTableUiCommitIfContextMenuOpen(this,
                QStringLiteral("window-audit-seven-table-apply"),
                {m_windowsTable, m_guiThreadsTable, m_sessionTable, m_hotkeysTable, m_hooksTable, m_clipboardTable, m_deviceTable},
                [commit] { commit(true); })) return false;
            commit(false);
            return true;
        },
        [this](std::exception_ptr) {
            // Infrastructure allocation/dispatch failure still releases the refresh latch.
            m_refreshing.store(false);
            // 后台异常：收起审计进度行。
            finishAuditProgressStrip(m_toolBarWidget);
            updateRegisteredHotkeyClearAction();
            if (m_statusLabel) m_statusLabel->setText(QStringLiteral("窗口信息刷新失败；详情已写入日志。"));
        });
}

void WindowDock::applyAuditViews()
{
    const QPointer<WindowDock> alive(this);
    const auto viewRevision = m_auditViewRevision;
    // 表格空白硬保护：
    // - 输入：后台线程或刷新占位阶段生成的缓存行；
    // - 处理：关键审计页即使遇到异常空结果，也补成一行诊断而不是 0 行空表；
    // - 返回：无，后续 populateTable 统一写入表格。
    ensureNonEmptyAuditRows(
        m_windowsTable,
        m_cachedWindowsRows,
        QStringLiteral("<无窗口行模型>"),
        QStringLiteral("未获取到窗口记录；请刷新或检查 R0/R3 备用查询状态。"));
    ensureNonEmptyAuditRows(
        m_guiThreadsTable,
        m_cachedGuiThreadRows,
        QStringLiteral("<无GUI线程行模型>"),
        QStringLiteral("未获取到 GUI 线程记录；请刷新或检查 GetGUIThreadInfo/R0 查询状态。"));
    ensureNonEmptyAuditRows(
        m_sessionTable,
        m_cachedSessionRows,
        QStringLiteral("<无Session行模型>"),
        QStringLiteral("未获取到 Session 记录；请刷新或检查当前交互 Session。"));
    ensureNonEmptyAuditRows(
        m_hotkeysTable,
        m_cachedHotkeyRows,
        QStringLiteral("<无热键行模型>"),
        QStringLiteral("未获取到热键记录；R0/PDB 与键盘备用查询均未返回数据。"));
    ensureNonEmptyAuditRows(
        m_hooksTable,
        m_cachedHookRows,
        QStringLiteral("<无Hook行模型>"),
        QStringLiteral("未获取到消息钩子记录；R0/PDB 与键盘备用查询均未返回数据。"));
    ensureNonEmptyAuditRows(
        m_clipboardTable,
        m_cachedClipboardRows,
        QStringLiteral("<无剪贴板行模型>"),
        QStringLiteral("未获取到剪贴板信息；请刷新或检查当前 UI 会话的剪贴板状态。"));
    ensureNonEmptyAuditRows(
        m_deviceTable,
        m_cachedDeviceRows,
        QStringLiteral("<无显示设备行模型>"),
        QStringLiteral("未获取到 GPU/显示/Watchdog 记录；请刷新或检查 R0 设备查询状态。"));

    if (m_summaryViewRevision != viewRevision)
    {
    if (m_sessionSummaryEditor != nullptr && !m_cachedSessionSummary.isEmpty())
    {
        m_sessionSummaryEditor->setDocument(m_cachedSessionSummary);
        if (!alive || viewRevision != m_auditViewRevision) return;
    }
    if (m_hotkeyHookSummaryEditor != nullptr && !m_cachedHotkeyHookSummary.isEmpty())
    {
        m_hotkeyHookSummaryEditor->setDocument(m_cachedHotkeyHookSummary);
        if (!alive || viewRevision != m_auditViewRevision) return;
    }
    if (m_displaySummaryEditor != nullptr && !m_cachedDisplaySummary.isEmpty())
    {
        m_displaySummaryEditor->setDocument(m_cachedDisplaySummary);
        if (!alive || viewRevision != m_auditViewRevision) return;
    }

    if (viewRevision == m_auditViewRevision) m_summaryViewRevision = viewRevision;
    }
    populateTable(m_windowsTable, m_cachedWindowsRows);
    if (!alive || viewRevision != m_auditViewRevision) return;
    populateTable(m_guiThreadsTable, m_cachedGuiThreadRows);
    if (!alive || viewRevision != m_auditViewRevision) return;
    populateTable(m_sessionTable, m_cachedSessionRows);
    if (!alive || viewRevision != m_auditViewRevision) return;
    populateTable(m_hotkeysTable, m_cachedHotkeyRows,
        &m_cachedHotkeyTargets, m_hotkeyTargetGeneration);
    if (!alive || viewRevision != m_auditViewRevision) return;
    populateTable(m_hooksTable, m_cachedHookRows);
    if (!alive || viewRevision != m_auditViewRevision) return;
    populateTable(m_clipboardTable, m_cachedClipboardRows);
    if (!alive || viewRevision != m_auditViewRevision) return;
    populateTable(m_deviceTable, m_cachedDeviceRows);
    if (!alive || viewRevision != m_auditViewRevision) return;

    if (m_windowsTable != nullptr && m_windowsTable->rowCount() > 0 && m_windowsTable->currentRow() < 0)
    {
        m_windowsTable->selectRow(0);
        if (!alive || viewRevision != m_auditViewRevision) return;
    }
    updateSelectedWindowSnapshotDetail(m_windowsTable != nullptr ? m_windowsTable->currentRow() : -1);
}

void WindowDock::updateSelectedWindowSnapshotDetail(const int currentRow)
{
    const QPointer<WindowDock> alive(this);
    // 选中窗口快照详情：
    // - 输入 currentRow：窗口表当前行；
    // - 处理：从可见列生成多行说明，不访问驱动；
    // - 返回：无，详情区仅作为只读展示。
    if (m_windowDetailEditor == nullptr)
    {
        return;
    }
    if (m_windowsTable == nullptr || ((currentRow < 0 || currentRow >= m_windowsTable->rowCount()) && m_cachedWindowsRows.isEmpty()))
    {
        m_windowDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("请选择 Win32K 窗口行查看快照；需要更深诊断时点击“查询选中窗口详情”。")));
        if (!alive) return;
        if (m_queryWindowDetailButton != nullptr)
        {
            m_queryWindowDetailButton->setEnabled(false);
        }
        return;
    }

    const auto cellText = [this, currentRow](const int columnIndex) -> QString
    {
        return currentRow >= 0 && currentRow < m_windowsTable->rowCount()
            ? m_windowsTable->cell(currentRow, columnIndex).toString() : m_cachedWindowsRows.value(0).value(columnIndex);
    };

    const QString hwndText = cellText(0);
    const QString processIdText = cellText(1);
    const QString threadIdText = cellText(2);
    const std::uint64_t hwndValue = parseUInt64Text(hwndText, 0U);
    ks::ui::FieldDocument snapshot;
    snapshot.section(QStringLiteral("Win32K Window Snapshot"));
    for (int column = 0; column < m_windowsTable->columnCount(); ++column)
    {
        snapshot.field(m_windowsTable->model()->headerData(column, Qt::Horizontal, Qt::DisplayRole).toString(), cellText(column));
    }
    snapshot.note(QStringLiteral("SnapshotDetail: GUI/Session 窗口表仅保留可见字段；tagWND/profile/capability 详情请使用下方按需查询。"));
    snapshot.note(QStringLiteral("提示：批量刷新不会逐 HWND 查询 detail；如需查看 tagWND readiness/能力缺口，请点击“查询选中窗口详情”。"));
    m_windowDetailEditor->setDocument(snapshot);
        if (!alive) return;

    if (m_queryWindowDetailButton != nullptr)
    {
        m_queryWindowDetailButton->setEnabled(hwndValue != 0U && !m_windowDetailRefreshing.load());
    }
}

void WindowDock::reconcileWindowDetailState()
{
    if (!m_windowDetailRefreshing.load() || m_windowDetailOperation->isBusy() || m_windowDetailOperation->isInFlight()) return;
    m_windowDetailRefreshing.store(false);
    // 查询已结束但结果未落地（投递被丢弃）：结束详情页进度行。
    finishWindowDockStrip(this, windowDetailProgressKey());
    updateSelectedWindowSnapshotDetail(m_windowsTable ? m_windowsTable->currentRow() : -1);
}

void WindowDock::requestSelectedWindowRuntimeDetail()
{
    const QPointer<WindowDock> requestOwner(this);
    reconcileWindowDetailState();
    if (!requestOwner) return;
    // 单 HWND runtime detail：
    // - 输入来自当前窗口表选中行；
    // - 处理：后台只读调用 ArkDriverClient wrapper，不在 UI 线程阻塞；
    // - 返回：无，结果通过 queued connection 写入详情编辑器。
    if (m_windowsTable == nullptr || m_windowDetailEditor == nullptr)
    {
        return;
    }

    const int currentRow = m_windowsTable->currentRow();
    if ((currentRow < 0 || currentRow >= m_windowsTable->rowCount()) && m_cachedWindowsRows.isEmpty())
    {
        m_windowDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("请先选择一条 Win32K 窗口行。")));
        return;
    }

    const auto cellText = [this, currentRow](const int columnIndex) -> QString
    {
        return currentRow >= 0 && currentRow < m_windowsTable->rowCount()
            ? m_windowsTable->cell(currentRow, columnIndex).toString() : m_cachedWindowsRows.value(0).value(columnIndex);
    };

    const std::uint64_t hwndValue = parseUInt64Text(cellText(0), 0U);
    const std::uint32_t processId = parseUInt32Text(cellText(1), 0U);
    const std::uint32_t threadId = parseUInt32Text(cellText(2), 0U);
    const quint64 auditRevision = m_auditViewRevision;
    if (hwndValue == 0U)
    {
        m_windowDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("当前行没有有效 HWND，不能执行单窗口 detail 查询。")));
        return;
    }

    bool expectedRefreshing = false;
    if (!m_windowDetailRefreshing.compare_exchange_strong(expectedRefreshing, true))
    {
        m_windowDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("当前已有单窗口 detail 查询正在进行，请稍候。")));
        return;
    }

    updateSelectedWindowSnapshotDetail(currentRow);
    if (!requestOwner) return;
    const ks::ui::FieldDocument snapshot = m_windowDetailEditor->document();
    if (m_queryWindowDetailButton != nullptr)
    {
        m_queryWindowDetailButton->setEnabled(false);
    }
    if (!requestOwner) return;
    auto pending = snapshot;
    pending.section(QStringLiteral("Win32K Window Runtime Detail"));
    pending.note(QStringLiteral("正在后台按需查询 HWND=%1 ...").arg(formatUInt64Hex(hwndValue)));
    m_windowDetailEditor->setDocument(pending);
    if (!requestOwner) return;

    struct Request
    {
        std::uint64_t hwnd = 0;
        std::uint32_t pid = 0, tid = 0;
        quint64 auditRevision = 0;
        ks::ui::FieldDocument snapshot;
    };
    const std::uint64_t detailTicket = m_windowDetailOperation->submit<Request, std::shared_ptr<const ks::ui::FieldDocument>>(
        Request{hwndValue, processId, threadId, auditRevision, snapshot},
        [](const Request& request, const ks::ui::AsyncOperationToken&) {
            auto detail = request.snapshot;
            const auto runtime = win32kWindowRuntimeDocument(request.hwnd, request.pid, request.tid);
            const auto catalog = win32kPublicPdbCatalogPreview();
            detail.nodes += runtime.nodes;
            detail.nodes += catalog.nodes;
            return ks::window::makeSnapshotValue(std::move(detail));
        },
        [this, hwndValue, processId, threadId, auditRevision](
            const std::shared_ptr<const ks::ui::FieldDocument>& detail, std::uint64_t ticket) {
            const QPointer<WindowDock> alive(this);
            m_windowDetailRefreshing.store(false);
            // 单窗口查询已返回：结束详情页进度行。
            finishWindowDockStrip(this, windowDetailProgressKey());
            const int row = m_windowsTable ? m_windowsTable->currentRow() : -1;
            const auto cell = [this, row](int column) {
                return row >= 0 ? m_windowsTable->cell(row, column).toString() : m_cachedWindowsRows.value(0).value(column);
            };
            const bool sameTarget = auditRevision == m_auditViewRevision
                && parseUInt64Text(cell(0), 0U) == hwndValue
                && parseUInt32Text(cell(1), 0U) == processId && parseUInt32Text(cell(2), 0U) == threadId;
            if (sameTarget && m_windowDetailEditor) m_windowDetailEditor->setDocument(*detail);
            else updateSelectedWindowSnapshotDetail(row);
            if (!alive || !m_windowDetailOperation->isCurrent(ticket)) return true;
            const int currentRow = m_windowsTable ? m_windowsTable->currentRow() : -1;
            const QString currentHwnd = currentRow >= 0 ? m_windowsTable->cell(currentRow, 0).toString()
                : m_cachedWindowsRows.value(0).value(0);
            if (m_queryWindowDetailButton) m_queryWindowDetailButton->setEnabled(parseUInt64Text(currentHwnd, 0U) != 0U);
            return true;
        },
        [this, hwndValue, processId, threadId, auditRevision](std::exception_ptr) {
            const QPointer<WindowDock> alive(this);
            const auto failedGeneration = m_windowDetailOperation->generation();
            m_windowDetailRefreshing.store(false);
            finishWindowDockStrip(this, windowDetailProgressKey());
            updateSelectedWindowSnapshotDetail(m_windowsTable ? m_windowsTable->currentRow() : -1);
            if (!alive || !m_windowDetailOperation->isCurrent(failedGeneration) || !m_windowDetailEditor) return;
            const int currentRow = m_windowsTable ? m_windowsTable->currentRow() : -1;
            const auto currentCell = [this, currentRow](int column) {
                return currentRow >= 0 ? m_windowsTable->cell(currentRow, column).toString()
                    : m_cachedWindowsRows.value(0).value(column);
            };
            if (auditRevision != m_auditViewRevision || parseUInt64Text(currentCell(0), 0U) != hwndValue
                || parseUInt32Text(currentCell(1), 0U) != processId || parseUInt32Text(currentCell(2), 0U) != threadId) return;
            auto failure = m_windowDetailEditor->document();
            failure.note(QStringLiteral("后台任务发生异常。"));
            m_windowDetailEditor->setDocument(failure);
        });
    // 控制器接受后，在“窗口详情”工具行下方显示进度行（首次时创建）：单个 HWND 的 R0 查询，
    // 总量未知，显示忙碌滑块与用时，不提供取消。
    if (detailTicket != 0)
    {
        if (ks::ui::InlineProgressStrip* strip = ks::ui::InsertInlineProgressStripAfter(
            this, windowDetailProgressKey(), m_queryWindowDetailButton))
        {
            strip->start(QStringLiteral("正在查询窗口详情"), 0);
        }
    }
}
