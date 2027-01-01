#include "../UI/StructuredFieldView.h"
#include "../UI/TableContextMenu.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ToolbarMetrics.h"
#include "KernelDock.h"
#include "KernelDockVerdictUi.h"
#include "KernelHookVerdict.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/TableRowFilterSupport.h"
#include "../UI/AsyncOperation.h"

#include <memory>
#include "../UI/VisibleTableWidget.h"

#include "KernelCleanImageBaseline.h"
// KernelDockSsdtWorker.h：SSDT 与 ShadowSSDT 两页共用的磁盘比对结论、文字、颜色与恢复条件。
#include "KernelDockSsdtWorker.h"
// Inline Hook 扫描的页内进度：工作线程节流投递，进度行按页面查找，不新增 KernelDock 成员。
#include "KernelScanProgress.h"
#include "../UI/InlineProgressStrip.h"
// I-02 / I-03：Inline Hook 的磁盘基线走 shared/evidence 的唯一 PE 归一化核。
#include "../../../shared/evidence/PeImageMap.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../UI/DriverUnavailableNotice.h" // 驱动设备打不开时的统一用户说明。
// NOP 覆盖的首次确认使用不带“不再弹出”的共享确认框。
#include "../Framework/DestructiveActionConfirmation.h"
#include "../OnlineScan/SandboxUploadActions.h"
#include "../UI/CodeEditorWidget.h"
#include "../UI/DetailLayoutRegistry.h"
// SSSDT 槽位的首次写入监视走与 SSDT 页同一个统一入口，调用页不碰 EPT 细节。
#include "../UI/HvmWatchDialog.h"
// KernelAddressMenuActions.h：右键“反汇编此处”“在驱动页定位模块”与双击反汇编的共享入口。
#include "../UI/KernelAddressMenuActions.h"
// MainWindowNavigation.h：IsKernelAddress，判断 Inline Hook 函数入口能否单独反汇编。
#include "../UI/MainWindowNavigation.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QAction>
#include <QApplication>
#include <QBrush>
#include <QClipboard>
#include <QComboBox>
#include <QColor>
#include <QByteArray>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QIcon>
#include <QInputDialog>
#include <QItemSelectionModel>
#include <QIODevice>
#include <QLabel>
#include <QLineEdit>
#include <QTimer>
#include <QList>
#include <QMenu>
#include <QMessageBox>
#include <QMetaObject>
#include <QModelIndex>
#include <QPoint>
#include <QPointer>
#include <QPushButton>
#include <QVariant>
#include <QStringList>
#include <QSplitter>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <cstdint>
#include <functional>
#include <limits>
#include <thread>
#include <utility>
#include <vector>

using ksword::kernel_dock_internal::kernelText;

namespace
{
    QString kernelHookButtonStyle()
    {
        return KswordTheme::ThemedButtonStyle();
    }

    QString kernelHookInputStyle()
    {
        return QStringLiteral(
            "QLineEdit{border:1px solid %2;border-radius:2px;background:transparent;/* %3 */color:%4;padding:2px 6px;}"
            "QLineEdit:focus{border:1px solid %1;}")
            .arg(KswordTheme::PrimaryBlueHex)
            .arg(KswordTheme::BorderHex())
            .arg(KswordTheme::SurfaceHex())
            .arg(KswordTheme::TextPrimaryHex());
    }

    // friendlyKernelHookIoMessage 作用：
    // - 把 Hook 审计/扫描/补丁 wrapper 的底层 io.message 转成人读说明；
    // - 输入 messageText：ArkDriverClient::IoResult::message；
    // - 返回：适合状态栏、详情编辑器和 QMessageBox 的短文本。
    QString friendlyKernelHookIoMessage(const std::string& messageText)
    {
        const QString rawText = QString::fromUtf8(messageText.data(), static_cast<int>(messageText.size())).trimmed();
        if (rawText.isEmpty())
        {
            return kernelText("kernel.hooks.message.no_driver_message", QStringLiteral("驱动未返回额外说明。"));
        }
        if (rawText.contains(QStringLiteral("DeviceIoControl"), Qt::CaseInsensitive))
        {
            return kernelText("kernel.hooks.message.communication_failure", QStringLiteral("驱动接口调用失败或当前驱动版本不支持该 Hook 审计入口。"));
        }
        if (rawText.contains(QStringLiteral("unsupported"), Qt::CaseInsensitive) ||
            rawText.contains(QStringLiteral("not supported"), Qt::CaseInsensitive))
        {
            return kernelText("kernel.hooks.message.unsupported", QStringLiteral("当前驱动不支持该 Hook 审计/操作入口。"));
        }
        if (rawText.contains(QStringLiteral("capability"), Qt::CaseInsensitive) ||
            rawText.contains(QStringLiteral("DynData"), Qt::CaseInsensitive))
        {
            return kernelText("kernel.hooks.message.capability", QStringLiteral("动态偏移能力不足，Hook 详情暂不可用。"));
        }
        if (rawText.contains(QStringLiteral("access"), Qt::CaseInsensitive) ||
            rawText.contains(QStringLiteral("denied"), Qt::CaseInsensitive))
        {
            return kernelText("kernel.hooks.message.access_denied", QStringLiteral("请求被权限或安全策略拒绝，未修改目标。"));
        }
        return rawText;
    }

    QString kernelHookHeaderStyle()
    {
        return QStringLiteral(
            "QHeaderView::section{color:%1;background:%2;border:0;border-bottom:1px solid %3;font-weight:500;padding:4px 8px;}")
            .arg(KswordTheme::TextPrimaryHex())
            .arg(KswordTheme::SurfaceAltHex())
            .arg(KswordTheme::BorderHex());
    }

    QString kernelHookSelectionStyle()
    {
        return QString();
    }

    QString kernelHookStatusLabelStyle(const QString& colorHex)
    {
        return QStringLiteral("color:%1;font-weight:600;").arg(colorHex);
    }

    QString kernelHookSafeText(const QString& valueText, const QString& fallbackText)
    {
        return valueText.trimmed().isEmpty() ? fallbackText : valueText;
    }

    QString kernelHookSafeText(const QString& valueText)
    {
        return kernelHookSafeText(valueText, kernelText("kernel.hooks.placeholder.empty", QStringLiteral("<空>")));
    }

    QString kernelHookFormatAddress(const std::uint64_t addressValue)
    {
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(addressValue), 16, 16, QChar('0'))
            .toUpper();
    }

    QString kernelHookFormatNtStatus(const long statusValue)
    {
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(static_cast<std::uint32_t>(statusValue)), 8, 16, QChar('0'))
            .toUpper();
    }

    QString kernelHookBytesToText(const std::vector<std::uint8_t>& bytes, const std::uint32_t byteCount)
    {
        // 作用：把 R0 返回的函数头字节转换成可复制、可比对的十六进制文本。
        // 返回：形如 "48 8B ..." 的文本；没有字节时返回占位符。
        QStringList byteTextList;
        const std::size_t count = std::min<std::size_t>(bytes.size(), static_cast<std::size_t>(byteCount));
        byteTextList.reserve(static_cast<int>(count));
        for (std::size_t index = 0U; index < count; ++index)
        {
            byteTextList.push_back(QStringLiteral("%1")
                .arg(static_cast<unsigned int>(bytes[index]), 2, 16, QChar('0'))
                .toUpper());
        }
        return byteTextList.isEmpty()
            ? kernelText("kernel.hooks.placeholder.no_bytes", QStringLiteral("<无字节>"))
            : byteTextList.join(' ');
    }

    struct KernelHookLoadedModuleInfo
    {
        // 输入：来自 NtQuerySystemInformation(SystemModuleInformation) 的单个内核模块条目。
        // 处理：缓存加载基址、映像大小、NT 路径和文件名，供 Inline Hook 结果按基址反查磁盘文件。
        // 返回：结构体只保存数据，不提供成员函数返回值。
        std::uint64_t imageBase = 0;  // imageBase：内核模块加载基址。
        std::uint32_t imageSize = 0;  // imageSize：内核模块映像大小。
        QString ntPathText;           // ntPathText：R0/SystemModuleInformation 返回的 NT 风格路径。
        QString fileNameText;         // fileNameText：模块文件名，作为路径回退匹配依据。
    };

    struct KernelHookDiskBaselineResult
    {
        // 输入：由 Inline Hook 行的 moduleBase/functionAddress/currentByteCount 派生。
        // 处理：记录 R3 从磁盘 PE 同 RVA 读取基线字节的结果以及和内存字节的对比状态。
        // 返回：结构体只保存数据，不提供成员函数返回值。
        bool available = false;              // available：是否成功读取磁盘基线。
        bool differsFromMemory = false;      // differsFromMemory：磁盘基线是否与内存 currentBytes 不同。
        // notComparable：PE 映射成功，但该 RVA 跨度没有可用的磁盘参考（零填充、
        // 区段间隙、畸形区段、未归一化的映像或 PE 动态重定位位点）。
        // 它与 available=false 的其它情况必须分开：那些是"没能去读"，这个是
        // "读到了，但这里本来就没有可比的东西" —— 绝不能退化成"一致"（I-05）。
        bool notComparable = false;
        std::uint32_t byteCount = 0;         // byteCount：实际参与比较的字节数。
        std::uint64_t rva = 0;               // rva：函数入口相对模块基址的 RVA。
        QString filePathText;                // filePathText：R3 实际打开的磁盘文件路径。
        QString statusText;                  // statusText：中文差异状态或失败原因。
        std::vector<std::uint8_t> bytes;     // bytes：磁盘文件同 RVA 读出的归一化字节。
    };

    struct KernelHookMappedModule
    {
        // 输入：磁盘模块路径与该模块的实际加载基址。
        // 处理：保存一次性构建好的归一化映像，供同一模块的多行 Inline Hook 复用。
        //       只留映像不留文件字节：映像已含全部有效内容，两份都留会让常驻内存翻倍。
        // 返回：结构体只保存数据，不提供成员函数返回值。
        Ksword::Evidence::PeImageMap imageMap;  // imageMap：按 loadedBase 归一化后的映像。
        std::uint64_t loadedBase = 0;           // loadedBase：构建时使用的加载基址。
        bool built = false;                     // built：是否已经尝试构建过。
        QString errorText;                      // errorText：构建失败时的中文原因。
    };

    enum class KernelHookDiskReadOutcome
    {
        Ok,             // 归一化后的磁盘字节可用
        NotComparable,  // PE 映射成功，但该 RVA 跨度不在可比较范围内
        Failed,         // 打开文件或解析 PE 失败
    };

    using KernelHookModulePathMap = QHash<qulonglong, KernelHookLoadedModuleInfo>;
    // 缓存的是归一化后的映像而不是原始文件字节：同一模块的多行 Inline Hook 只需
    // 构建一次，而按 RVA 取字节必须从归一化映像上取。
    using KernelHookDiskFileCache = QHash<QString, KernelHookMappedModule>;

    struct KernelHookSystemModuleEntry
    {
        // 输入：布局对齐 Windows SystemModuleInformation 的 RTL_PROCESS_MODULE_INFORMATION。
        // 处理：本结构仅用于 R3 解析内核模块快照，不写入系统状态。
        // 返回：结构体无成员函数返回值。
        void* section;
        void* mappedBase;
        void* imageBase;
        unsigned long imageSize;
        unsigned long flags;
        unsigned short loadOrderIndex;
        unsigned short initOrderIndex;
        unsigned short loadCount;
        unsigned short offsetToFileName;
        unsigned char fullPathName[256];
    };

    struct KernelHookSystemModuleInformation
    {
        // 输入：NtQuerySystemInformation(SystemModuleInformation) 输出缓冲头。
        // 处理：numberOfModules 后跟随变长模块数组，调用方负责边界检查。
        // 返回：结构体无成员函数返回值。
        unsigned long numberOfModules;
        KernelHookSystemModuleEntry modules[1];
    };

    QString kernelHookBoundedAnsiPathToText(const unsigned char* textBuffer, const std::size_t maxBytes)
    {
        // 输入：SystemModuleInformation 中固定长度 ANSI 路径缓冲。
        // 处理：在 maxBytes 内查找 NUL，避免对未终止内核路径执行越界 strlen。
        // 返回：本地 8-bit 解码后的 QString；输入为空或长度为 0 时返回空字符串。
        if (textBuffer == nullptr || maxBytes == 0U)
        {
            return QString();
        }

        std::size_t textBytes = 0U;
        while (textBytes < maxBytes && textBuffer[textBytes] != '\0')
        {
            ++textBytes;
        }
        return QString::fromLocal8Bit(reinterpret_cast<const char*>(textBuffer), static_cast<int>(textBytes));
    }

    QString kernelHookWindowsDirectoryPath()
    {
        // 输入：无，读取当前系统 Windows 目录。
        // 处理：优先调用 GetWindowsDirectoryW，失败时回退 SystemRoot 环境变量。
        // 返回：规范化后的 Windows 目录；仍失败时返回 C:\Windows。
        wchar_t windowsPathBuffer[MAX_PATH] = {};
        const UINT copiedChars = ::GetWindowsDirectoryW(windowsPathBuffer, MAX_PATH);
        if (copiedChars > 0U && copiedChars < MAX_PATH)
        {
            return QDir::toNativeSeparators(QString::fromWCharArray(windowsPathBuffer));
        }

        const QString envPath = qEnvironmentVariable("SystemRoot");
        return envPath.isEmpty()
            ? QStringLiteral("C:\\Windows")
            : QDir::toNativeSeparators(envPath);
    }

    QString kernelHookSystemDrivePrefix()
    {
        // 输入：无，依赖 Windows 目录所在盘符。
        // 处理：从 C:\Windows 这类路径抽取盘符，用于解析 \Windows\... 内核路径。
        // 返回：形如 C: 的盘符；无法判断时保守返回 C:。
        const QString windowsPath = kernelHookWindowsDirectoryPath();
        if (windowsPath.size() >= 2 && windowsPath.at(1) == QLatin1Char(':'))
        {
            return windowsPath.left(2);
        }
        return QStringLiteral("C:");
    }

    QString kernelHookMapNtDevicePathToDosPath(const QString& ntPathText)
    {
        // 输入：\Device\HarddiskVolumeX\... 形式的 NT 路径。
        // 处理：枚举 A: 到 Z: 的 QueryDosDeviceW 映射，找到匹配前缀后替换为盘符路径。
        // 返回：可供 QFile 打开的 Win32 路径；无法映射时返回空字符串。
        const QString normalizedNtPath = QDir::toNativeSeparators(ntPathText.trimmed());
        if (!normalizedNtPath.startsWith(QStringLiteral("\\Device\\"), Qt::CaseInsensitive))
        {
            return QString();
        }

        for (wchar_t driveLetter = L'A'; driveLetter <= L'Z'; ++driveLetter)
        {
            const QString driveName = QStringLiteral("%1:").arg(QChar(driveLetter));
            wchar_t deviceNameBuffer[1024] = {};
            const DWORD copiedChars = ::QueryDosDeviceW(
                reinterpret_cast<LPCWSTR>(driveName.utf16()),
                deviceNameBuffer,
                static_cast<DWORD>(sizeof(deviceNameBuffer) / sizeof(deviceNameBuffer[0])));
            if (copiedChars == 0U)
            {
                continue;
            }

            const QString deviceName = QDir::toNativeSeparators(QString::fromWCharArray(deviceNameBuffer));
            if (deviceName.isEmpty() || !normalizedNtPath.startsWith(deviceName, Qt::CaseInsensitive))
            {
                continue;
            }

            const QString suffixText = normalizedNtPath.mid(deviceName.size());
            return QDir::toNativeSeparators(driveName + suffixText);
        }

        return QString();
    }

    QString kernelHookNormalizeKernelModulePath(const QString& rawPathText)
    {
        // 输入：R0/SystemModuleInformation 可能返回的 NT、SystemRoot 或 Win32 模块路径。
        // 处理：把常见内核路径转换成 R3 可访问的 Win32 文件路径，并保留已有盘符路径。
        // 返回：可尝试打开的本地路径；无法转换时返回空字符串。
        QString pathText = QDir::toNativeSeparators(rawPathText.trimmed());
        if (pathText.isEmpty() || pathText == QStringLiteral("<未解析>"))
        {
            return QString();
        }

        if (pathText.startsWith(QStringLiteral("\\??\\"), Qt::CaseInsensitive))
        {
            pathText = pathText.mid(4);
        }
        if (pathText.startsWith(QStringLiteral("\\SystemRoot\\"), Qt::CaseInsensitive))
        {
            pathText = kernelHookWindowsDirectoryPath() + pathText.mid(QStringLiteral("\\SystemRoot").size());
        }
        else if (pathText.startsWith(QStringLiteral("SystemRoot\\"), Qt::CaseInsensitive))
        {
            pathText = kernelHookWindowsDirectoryPath() + QStringLiteral("\\") + pathText.mid(QStringLiteral("SystemRoot\\").size());
        }
        else if (pathText.startsWith(QStringLiteral("\\Windows\\"), Qt::CaseInsensitive))
        {
            pathText = kernelHookSystemDrivePrefix() + pathText;
        }
        else if (pathText.startsWith(QStringLiteral("\\Device\\"), Qt::CaseInsensitive))
        {
            pathText = kernelHookMapNtDevicePathToDosPath(pathText);
        }

        if (pathText.size() >= 2 && pathText.at(1) == QLatin1Char(':'))
        {
            return QDir::toNativeSeparators(QFileInfo(pathText).absoluteFilePath());
        }
        return QString();
    }

    KernelHookModulePathMap kernelHookQueryLoadedModulePathMap()
    {
        // 输入：无，调用当前系统 ntdll!NtQuerySystemInformation(SystemModuleInformation)。
        // 处理：读取已加载内核模块快照，把模块加载基址映射到 NT 路径、文件名和映像大小。
        // 返回：以 imageBase 为 key 的模块路径表；查询失败时返回空表，调用方继续使用 R0 观察基线。
        using NtQuerySystemInformationFn = long (NTAPI*)(unsigned long, void*, unsigned long, unsigned long*);
        constexpr unsigned long kSystemModuleInformationClass = 11UL;
        constexpr long kStatusInfoLengthMismatch = static_cast<long>(0xC0000004L);

        KernelHookModulePathMap modulePathMap;
        HMODULE ntdllModule = ::GetModuleHandleW(L"ntdll.dll");
        if (ntdllModule == nullptr)
        {
            return modulePathMap;
        }

        const auto querySystemInformation = reinterpret_cast<NtQuerySystemInformationFn>(
            ::GetProcAddress(ntdllModule, "NtQuerySystemInformation"));
        if (querySystemInformation == nullptr)
        {
            return modulePathMap;
        }

        unsigned long requiredBytes = 0UL;
        long status = querySystemInformation(kSystemModuleInformationClass, nullptr, 0UL, &requiredBytes);
        if (requiredBytes == 0UL)
        {
            requiredBytes = 1024UL * 1024UL;
        }

        std::vector<std::uint8_t> snapshotBuffer(static_cast<std::size_t>(requiredBytes) + (64U * 1024U));
        for (int attemptIndex = 0; attemptIndex < 4; ++attemptIndex)
        {
            status = querySystemInformation(
                kSystemModuleInformationClass,
                snapshotBuffer.data(),
                static_cast<unsigned long>(snapshotBuffer.size()),
                &requiredBytes);
            if (status == 0)
            {
                break;
            }

            if (requiredBytes > snapshotBuffer.size())
            {
                snapshotBuffer.resize(static_cast<std::size_t>(requiredBytes) + (64U * 1024U));
                continue;
            }
            if (status == kStatusInfoLengthMismatch)
            {
                snapshotBuffer.resize(snapshotBuffer.size() * 2U);
                continue;
            }
            return modulePathMap;
        }
        if (status != 0 || snapshotBuffer.size() < offsetof(KernelHookSystemModuleInformation, modules))
        {
            return modulePathMap;
        }

        const auto* moduleInfo = reinterpret_cast<const KernelHookSystemModuleInformation*>(snapshotBuffer.data());
        const std::size_t moduleArrayOffset = offsetof(KernelHookSystemModuleInformation, modules);
        const std::size_t availableModuleBytes = snapshotBuffer.size() - moduleArrayOffset;
        const std::size_t maxModuleCount = availableModuleBytes / sizeof(KernelHookSystemModuleEntry);
        const std::size_t moduleCount = std::min<std::size_t>(
            static_cast<std::size_t>(moduleInfo->numberOfModules),
            maxModuleCount);

        modulePathMap.reserve(static_cast<int>(moduleCount));
        for (std::size_t moduleIndex = 0U; moduleIndex < moduleCount; ++moduleIndex)
        {
            const KernelHookSystemModuleEntry& moduleEntry = moduleInfo->modules[moduleIndex];
            const auto imageBase = static_cast<qulonglong>(
                reinterpret_cast<std::uintptr_t>(moduleEntry.imageBase));
            if (imageBase == 0ULL)
            {
                continue;
            }

            const QString ntPathText = QDir::toNativeSeparators(
                kernelHookBoundedAnsiPathToText(moduleEntry.fullPathName, sizeof(moduleEntry.fullPathName)));
            const std::size_t fileNameOffset = moduleEntry.offsetToFileName < sizeof(moduleEntry.fullPathName)
                ? static_cast<std::size_t>(moduleEntry.offsetToFileName)
                : 0U;
            const QString fileNameText = kernelHookBoundedAnsiPathToText(
                moduleEntry.fullPathName + fileNameOffset,
                sizeof(moduleEntry.fullPathName) - fileNameOffset);

            KernelHookLoadedModuleInfo loadedModule{};
            loadedModule.imageBase = static_cast<std::uint64_t>(imageBase);
            loadedModule.imageSize = static_cast<std::uint32_t>(moduleEntry.imageSize);
            loadedModule.ntPathText = ntPathText;
            loadedModule.fileNameText = fileNameText;
            modulePathMap.insert(imageBase, loadedModule);
        }

        return modulePathMap;
    }

    QString kernelHookResolveModuleForAddress(
        const KernelHookModulePathMap& modulePathMap,
        const std::uint64_t address)
    {
        if (address == 0U)
        {
            return QString();
        }
        for (auto iterator = modulePathMap.constBegin(); iterator != modulePathMap.constEnd(); ++iterator)
        {
            const KernelHookLoadedModuleInfo& module = iterator.value();
            const std::uint64_t base = module.imageBase;
            const std::uint64_t size = module.imageSize;
            if (base != 0U && size != 0U && address >= base && address - base < size)
            {
                return module.fileNameText.trimmed().isEmpty()
                    ? module.ntPathText
                    : module.fileNameText;
            }
        }
        return QString();
    }

    // I-02 / I-03：磁盘基线的 PE 映射走 shared/evidence 的唯一归一化核。
    //
    // 这里原本有一套自己的 PE 解析（kernelHookReadPodAtOffset /
    // kernelHookRvaToFileOffset / 旧 kernelHookReadPeBytesAtRva），它按 raw 字节读、
    // **完全不应用重定位**，所以在任何被重定位改写过的位置上都会假报差异；它同时
    // 是本仓第三套 PE 解析器，违反 I 模块"不能再引入第二套 PE 解析器"的硬约束。
    // 整段已删除，改为调用 BuildPeImageMap + ReadNormalizedBytes。

    // 构建某个模块按实际加载基址归一化后的映像。
    // 输入：磁盘 PE 路径与模块实际加载基址。
    // 处理：整读文件后交给唯一 PE 归一化核 —— 它按实际基址应用 .reloc、解析 DVRT，
    //       并把零填充、区段间隙、畸形区段、动态重定位位点排除出可比较范围。
    // 返回：无返回值；失败时只写 errorText，imageMap 保持无效状态。
    void kernelHookBuildNormalizedImage(
        const QString& filePath,
        const std::uint64_t loadedBase,
        KernelHookMappedModule* moduleOut)
    {
        if (moduleOut == nullptr)
        {
            return;
        }
        moduleOut->loadedBase = loadedBase;
        moduleOut->built = true;
        moduleOut->errorText.clear();
        moduleOut->imageMap = Ksword::Evidence::PeImageMap{};

        QFile fileObject(filePath);
        if (!fileObject.open(QIODevice::ReadOnly))
        {
            moduleOut->errorText = kernelText("kernel.hooks.pe.error.open_module", QStringLiteral("打开磁盘模块文件失败：%1。"))
                .arg(fileObject.errorString());
            return;
        }

        const QByteArray fileBytes = fileObject.readAll();
        if (fileBytes.isEmpty())
        {
            moduleOut->errorText = kernelText("kernel.hooks.pe.error.module_empty", QStringLiteral("磁盘模块文件为空或读取失败。"));
            return;
        }

        moduleOut->imageMap = Ksword::Evidence::BuildPeImageMap(
            reinterpret_cast<const std::uint8_t*>(fileBytes.constData()),
            static_cast<std::size_t>(fileBytes.size()),
            loadedBase);
        if (!moduleOut->imageMap.valid())
        {
            // 状态名是稳定的英文枚举名，不是给用户读的句子；它对定位问题足够，
            // 又不会因为翻译缺失而丢掉"到底哪一步失败了"。
            moduleOut->errorText = kernelText("kernel.hooks.pe.error.map_failed", QStringLiteral("PE 映像映射失败：%1。"))
                .arg(QString::fromLatin1(Ksword::Evidence::PeParseStatusName(moduleOut->imageMap.status)));
        }
    }

    // 说明"这一段为什么没有磁盘参考"。
    // 输入：归一化映像、目标 RVA 与读取长度。
    // 处理：从最能解释问题的原因往下找，整份映像级的原因优先于单点原因。
    // 返回：中文原因文本。
    QString kernelHookDescribeNotComparable(
        const Ksword::Evidence::PeImageMap& imageMap,
        const std::uint32_t rva,
        const std::uint32_t bytesToRead)
    {
        if (imageMap.relocation.imageNotNormalized)
        {
            return kernelText("kernel.hooks.pe.not_comparable.relocation",
                QStringLiteral("模块基址已变化但重定位无法归一化（%1），整份映像都没有可用的磁盘参考。"))
                .arg(QString::fromLatin1(
                    Ksword::Evidence::RelocationStatusName(imageMap.relocation.status)));
        }
        if (imageMap.dynamicRelocation.extentUnknown)
        {
            return kernelText("kernel.hooks.pe.not_comparable.dvrt_extent",
                QStringLiteral("PE 动态重定位表无法界定影响范围（%1），整份映像都没有可用的磁盘参考。"))
                .arg(QString::fromLatin1(
                    Ksword::Evidence::DvrtStatusName(imageMap.dynamicRelocation.status)));
        }

        Ksword::Evidence::RvaRange span;
        span.rva = rva;
        span.length = bytesToRead;
        const std::vector<Ksword::Evidence::RvaRange> dynamicRanges =
            imageMap.dynamicRelocation.affectedRanges();
        for (const Ksword::Evidence::RvaRange& range : dynamicRanges)
        {
            if (range.overlaps(span))
            {
                return kernelText("kernel.hooks.pe.not_comparable.dvrt_site",
                    QStringLiteral("该范围含 PE 动态重定位位点（import optimization / retpoline），由加载器在启动期写入，磁盘文件里不存在改写后的字节。"));
            }
        }

        const Ksword::Evidence::RvaTranslation translation =
            Ksword::Evidence::TranslateRva(imageMap, rva);
        switch (translation.kind)
        {
        case Ksword::Evidence::RvaKind::OutsideImage:
            return kernelText("kernel.hooks.pe.not_comparable.outside_image", QStringLiteral("目标 RVA 超出映像范围。"));
        case Ksword::Evidence::RvaKind::SectionZeroFill:
            return kernelText("kernel.hooks.pe.not_comparable.zero_fill", QStringLiteral("目标落在区段零填充区：映像里是 0，磁盘文件里没有对应字节。"));
        case Ksword::Evidence::RvaKind::SectionGap:
            return kernelText("kernel.hooks.pe.not_comparable.section_gap", QStringLiteral("目标落在区段对齐间隙：不属于任何区段，磁盘文件里没有对应字节。"));
        case Ksword::Evidence::RvaKind::NotComparable:
            return kernelText("kernel.hooks.pe.not_comparable.bad_section", QStringLiteral("目标所在区段头畸形，已被标记为不可比较。"));
        case Ksword::Evidence::RvaKind::Header:
        case Ksword::Evidence::RvaKind::SectionRawBacked:
            break;
        }
        return kernelText("kernel.hooks.pe.not_comparable.span", QStringLiteral("读取跨度未完整落在可比较范围内，可能跨越了区段或零填充边界。"));
    }

    KernelHookDiskReadOutcome kernelHookReadPeBytesAtRva(
        const QString& filePath,
        const std::uint64_t loadedBase,
        const std::uint32_t rva,
        const std::uint32_t bytesToRead,
        KernelHookDiskFileCache* fileCache,
        std::vector<std::uint8_t>* bytesOut,
        QString* errorTextOut)
    {
        // 输入：磁盘 PE 路径、模块实际加载基址、目标 RVA 和读取长度。
        // 处理：构建（或复用缓存的）归一化映像，再要求整段落在可比较范围内后取字节。
        // 返回：Ok 并填充 bytesOut；NotComparable 表示该处本来就没有可比的磁盘字节；
        //       Failed 表示打开或解析失败。后两种都会填充中文原因。
        auto fail = [errorTextOut](const QString& messageText) -> KernelHookDiskReadOutcome
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = messageText;
                }
                return KernelHookDiskReadOutcome::Failed;
            };

        if (bytesOut == nullptr)
        {
            return fail(kernelText("kernel.hooks.pe.error.disk_bytes_output", QStringLiteral("内部错误：磁盘字节输出为空。")));
        }
        bytesOut->clear();

        KernelHookMappedModule localModule;
        const KernelHookMappedModule* mappedModule = nullptr;
        if (fileCache != nullptr)
        {
            // operator[] 在缺失时原地默认构造，映像因此不用被拷贝一次。
            KernelHookMappedModule& slot = (*fileCache)[filePath];
            // 一次扫描里同一路径只会有一个加载基址；基址变了必须重建，否则拿上一个
            // 基址归一化出来的字节去比，会在每个重定位点上假报差异。
            if (!slot.built || slot.loadedBase != loadedBase)
            {
                kernelHookBuildNormalizedImage(filePath, loadedBase, &slot);
            }
            mappedModule = &slot;
        }
        else
        {
            kernelHookBuildNormalizedImage(filePath, loadedBase, &localModule);
            mappedModule = &localModule;
        }

        if (!mappedModule->errorText.isEmpty())
        {
            return fail(mappedModule->errorText);
        }
        if (!mappedModule->imageMap.valid())
        {
            return fail(kernelText("kernel.hooks.pe.error.map_unavailable", QStringLiteral("PE 映像映射不可用。")));
        }

        if (!Ksword::Evidence::ReadNormalizedBytes(
                mappedModule->imageMap, rva, bytesToRead, *bytesOut))
        {
            // 这里**不是**"没有差异"。落在零填充区、区段间隙、畸形区段、未归一化
            // 映像或动态重定位位点上时，磁盘根本没有对应字节。旧实现在这些位置上
            // 直接拿未归一化的 raw 字节去比（因而假报差异），或者抛一句和真实读取
            // 失败无法区分的"raw 数据不足"。现在两者分开：这是"不可比较"。
            bytesOut->clear();
            if (errorTextOut != nullptr)
            {
                *errorTextOut = kernelHookDescribeNotComparable(
                    mappedModule->imageMap, rva, bytesToRead);
            }
            return KernelHookDiskReadOutcome::NotComparable;
        }
        return KernelHookDiskReadOutcome::Ok;
    }

    KernelHookDiskBaselineResult kernelHookReadDiskBaselineForInlineHook(
        const KernelInlineHookEntry& row,
        const KernelHookModulePathMap& modulePathMap,
        KernelHookDiskFileCache* fileCache)
    {
        // 输入：Inline Hook UI 行与当前系统模块路径映射。
        // 处理：用 functionAddress-moduleBase 计算 RVA，从磁盘模块文件读取同 RVA 字节并与内存字节比较。
        // 返回：包含可用性、磁盘字节和简短差异状态的磁盘基线结果。
        KernelHookDiskBaselineResult baselineResult{};
        baselineResult.statusText = kernelText("kernel.hooks.baseline.not_comparable", QStringLiteral("不可比较"));
        const std::size_t availableCurrentBytes = std::min<std::size_t>(
            row.currentBytes.size(),
            static_cast<std::size_t>(row.currentByteCount));
        baselineResult.byteCount = static_cast<std::uint32_t>(std::min<std::size_t>(
            availableCurrentBytes,
            static_cast<std::size_t>(KSWORD_ARK_KERNEL_HOOK_BYTES)));

        if (baselineResult.byteCount == 0U)
        {
            return baselineResult;
        }
        if (row.moduleBase == 0U || row.functionAddress < row.moduleBase)
        {
            return baselineResult;
        }

        const std::uint64_t rva64 = row.functionAddress - row.moduleBase;
        baselineResult.rva = rva64;
        if (rva64 > static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()))
        {
            return baselineResult;
        }

        const auto moduleIterator = modulePathMap.constFind(static_cast<qulonglong>(row.moduleBase));
        if (moduleIterator == modulePathMap.constEnd())
        {
            return baselineResult;
        }

        baselineResult.filePathText = kernelHookNormalizeKernelModulePath(moduleIterator->ntPathText);
        if (baselineResult.filePathText.isEmpty())
        {
            return baselineResult;
        }
        if (!QFileInfo::exists(baselineResult.filePathText))
        {
            return baselineResult;
        }

        QString readErrorText;
        // 用**实际加载基址**建映像：重定位因此被正确归一化，磁盘基线与内存字节
        // 在同一个基址口径上，被重定位改写过的位置不再假报差异（I-03）。
        const KernelHookDiskReadOutcome readOutcome = kernelHookReadPeBytesAtRva(
            baselineResult.filePathText,
            row.moduleBase,
            static_cast<std::uint32_t>(rva64),
            baselineResult.byteCount,
            fileCache,
            &baselineResult.bytes,
            &readErrorText);
        if (readOutcome == KernelHookDiskReadOutcome::NotComparable)
        {
            // I-05：读不到就是缺失。这里绝不能退回"用一片 0 去比"或"当作一致"，
            // 那正是旧实现的错误 —— 它会把加载器写入的字节报成 Hook。
            baselineResult.notComparable = true;
            return baselineResult;
        }
        if (readOutcome != KernelHookDiskReadOutcome::Ok)
        {
            return baselineResult;
        }

        baselineResult.available = true;
        baselineResult.differsFromMemory = !std::equal(
            baselineResult.bytes.begin(),
            baselineResult.bytes.end(),
            row.currentBytes.begin());
        baselineResult.statusText = baselineResult.differsFromMemory
            ? kernelText("kernel.hooks.baseline.different", QStringLiteral("不同"))
            : kernelText("kernel.hooks.baseline.same", QStringLiteral("一致"));
        return baselineResult;
    }

    void kernelHookCopyTextToClipboard(const QString& text)
    {
        if (QApplication::clipboard() != nullptr)
        {
            QApplication::clipboard()->setText(text);
        }
    }

    enum class ShadowSsdtColumn : int
    {
        Index = 0,
        ServiceName,
        StubAddress,
        ServiceAddress,
        SlotAddress,
        Module,
        DiskComparison,
        Count
    };

    enum class InlineHookColumn : int
    {
        Module = 0,
        Function,
        FunctionAddress,
        HookType,
        TargetAddress,
        TargetModule,
        Status,
        CurrentBytes,
        DiskBytes,
        DiskDiff,
        Verdict, // 判定：逻辑列追加在最后，显示时移到“函数”右侧。
        Count
    };

    enum class IatEatHookColumn : int
    {
        Class = 0,
        Module,
        ImportModule,
        Function,
        ThunkAddress,
        CurrentTarget,
        ExpectedTarget,
        TargetModule,
        Status,
        Verdict, // 判定：逻辑列追加在最后，显示时移到“模块”右侧。
        Count
    };

    enum class TimerDpcColumn : int
    {
        Cpu = 0,
        Bucket,
        Timer,
        DueTime,
        Period,
        Type,
        Dpc,
        Routine,
        Context,
        Module,
        Status,
        Count
    };

    QString kernelHookStatusText(const std::uint32_t status)
    {
        switch (status)
        {
        case KSWORD_ARK_KERNEL_HOOK_STATUS_CLEAN:
            return kernelText("kernel.hooks.status.clean", QStringLiteral("干净"));
        case KSWORD_ARK_KERNEL_HOOK_STATUS_SUSPICIOUS:
            return kernelText("kernel.hooks.status.suspicious", QStringLiteral("可疑外跳"));
        case KSWORD_ARK_KERNEL_HOOK_STATUS_INTERNAL_BRANCH:
            return kernelText("kernel.hooks.status.internal_branch", QStringLiteral("模块内跳转"));
        case KSWORD_ARK_KERNEL_HOOK_STATUS_READ_FAILED:
            return kernelText("kernel.hooks.status.read_failed", QStringLiteral("读取失败"));
        case KSWORD_ARK_KERNEL_HOOK_STATUS_PARSE_FAILED:
            return kernelText("kernel.hooks.status.parse_failed", QStringLiteral("解析失败"));
        case KSWORD_ARK_KERNEL_HOOK_STATUS_FORCE_REQUIRED:
            return kernelText("kernel.hooks.status.force_required", QStringLiteral("需要强制确认"));
        case KSWORD_ARK_KERNEL_HOOK_STATUS_PATCHED:
            return kernelText("kernel.hooks.status.patched", QStringLiteral("已覆盖"));
        case KSWORD_ARK_KERNEL_HOOK_STATUS_PATCH_FAILED:
            return kernelText("kernel.hooks.status.patch_failed", QStringLiteral("覆盖失败"));
        case KSWORD_ARK_KERNEL_HOOK_STATUS_UNKNOWN:
        default:
            return kernelText("kernel.hooks.status.unknown", QStringLiteral("未知(%1)")).arg(status);
        }
    }

    QString inlineHookTypeText(const std::uint32_t hookType)
    {
        switch (hookType)
        {
        case KSWORD_ARK_INLINE_HOOK_TYPE_NONE:
            return kernelText("kernel.hooks.type.none", QStringLiteral("无明显补丁"));
        case KSWORD_ARK_INLINE_HOOK_TYPE_JMP_REL32:
            return QStringLiteral("JMP rel32");
        case KSWORD_ARK_INLINE_HOOK_TYPE_JMP_REL8:
            return QStringLiteral("JMP rel8");
        case KSWORD_ARK_INLINE_HOOK_TYPE_JMP_RIP_INDIRECT:
            return QStringLiteral("JMP [RIP+rel32]");
        case KSWORD_ARK_INLINE_HOOK_TYPE_MOV_RAX_JMP_RAX:
            return QStringLiteral("MOV RAX; JMP RAX");
        case KSWORD_ARK_INLINE_HOOK_TYPE_MOV_R11_JMP_R11:
            return QStringLiteral("MOV R11; JMP R11");
        case KSWORD_ARK_INLINE_HOOK_TYPE_RET_PATCH:
            return kernelText("kernel.hooks.type.ret_patch", QStringLiteral("RET 补丁"));
        case KSWORD_ARK_INLINE_HOOK_TYPE_INT3_PATCH:
            return kernelText("kernel.hooks.type.int3_patch", QStringLiteral("INT3 补丁"));
        case KSWORD_ARK_INLINE_HOOK_TYPE_UNKNOWN_PATCH:
            return kernelText("kernel.hooks.type.unknown_patch", QStringLiteral("未知补丁"));
        default:
            return kernelText("kernel.hooks.type.unknown", QStringLiteral("未知(%1)")).arg(hookType);
        }
    }

    std::uint32_t inlineHookPatchLength(const std::uint32_t hookType, const std::uint32_t availableBytes)
    {
        // 作用：为 NOP 覆盖计算保守补丁长度，避免覆盖跳转后面的非指令立即数。
        // 返回：要写入 NOP 的字节数；0 表示当前类型不适合自动处理。
        std::uint32_t desiredBytes = 0U;
        switch (hookType)
        {
        case KSWORD_ARK_INLINE_HOOK_TYPE_JMP_REL32:
            desiredBytes = 5U;
            break;
        case KSWORD_ARK_INLINE_HOOK_TYPE_JMP_REL8:
            desiredBytes = 2U;
            break;
        case KSWORD_ARK_INLINE_HOOK_TYPE_JMP_RIP_INDIRECT:
            desiredBytes = 6U;
            break;
        case KSWORD_ARK_INLINE_HOOK_TYPE_MOV_RAX_JMP_RAX:
            desiredBytes = 12U;
            break;
        case KSWORD_ARK_INLINE_HOOK_TYPE_MOV_R11_JMP_R11:
            desiredBytes = 13U;
            break;
        case KSWORD_ARK_INLINE_HOOK_TYPE_RET_PATCH:
        case KSWORD_ARK_INLINE_HOOK_TYPE_INT3_PATCH:
            desiredBytes = 1U;
            break;
        default:
            desiredBytes = 0U;
            break;
        }
        return std::min<std::uint32_t>(desiredBytes, availableBytes);
    }

    QString iatEatClassText(const std::uint32_t hookClass)
    {
        switch (hookClass)
        {
        case KSWORD_ARK_IAT_EAT_HOOK_CLASS_IAT:
            return QStringLiteral("IAT");
        case KSWORD_ARK_IAT_EAT_HOOK_CLASS_EAT:
            return QStringLiteral("EAT");
        default:
            return kernelText("kernel.hooks.iat.class.unknown", QStringLiteral("未知(%1)")).arg(hookClass);
        }
    }

    QColor statusColor(const std::uint32_t status)
    {
        if (status == KSWORD_ARK_KERNEL_HOOK_STATUS_SUSPICIOUS ||
            status == KSWORD_ARK_KERNEL_HOOK_STATUS_PATCH_FAILED ||
            status == KSWORD_ARK_KERNEL_HOOK_STATUS_READ_FAILED ||
            status == KSWORD_ARK_KERNEL_HOOK_STATUS_PARSE_FAILED)
        {
            return ksword::kernel_dock_internal::ResultColors::current().ErrorColor();
        }
        if (status == KSWORD_ARK_KERNEL_HOOK_STATUS_INTERNAL_BRANCH ||
            status == KSWORD_ARK_KERNEL_HOOK_STATUS_FORCE_REQUIRED)
        {
            return ksword::kernel_dock_internal::ResultColors::current().WarningColor();
        }
        if (status == KSWORD_ARK_KERNEL_HOOK_STATUS_PATCHED ||
            status == KSWORD_ARK_KERNEL_HOOK_STATUS_CLEAN)
        {
            return ksword::kernel_dock_internal::ResultColors::current().SuccessColor();
        }
        return ksword::kernel_dock_internal::ResultColors::current().TextSecondaryColor();
    }

    void prepareTable(KernelResultTable* tableWidget)
    {
        // 作用：统一三张 Hook 表格的基础交互行为。
        // 返回：无；Qt 控件由调用方持有。
        if (tableWidget == nullptr)
        {
            return;
        }
        tableWidget->setSelectionBehavior(QAbstractItemView::SelectRows);
        tableWidget->setSelectionMode(QAbstractItemView::ExtendedSelection);
        tableWidget->setEditTriggers(QAbstractItemView::NoEditTriggers);
        tableWidget->setAlternatingRowColors(true);
        tableWidget->setContextMenuPolicy(Qt::CustomContextMenu);
        tableWidget->setStyleSheet(kernelHookSelectionStyle());
        tableWidget->setCornerButtonEnabled(false);
        tableWidget->verticalHeader()->setVisible(false);
        tableWidget->horizontalHeader()->setStyleSheet(kernelHookHeaderStyle());
        // ResizeToContents otherwise scans every populated row on each layout.
        // Kernel hook snapshots can contain hundreds of entries; cap the
        // measurement sample so a tab switch cannot turn into an O(rows)
        // synchronous relayout while retaining content-aware widths.
        tableWidget->horizontalHeader()->setResizeContentsPrecision(100);
        tableWidget->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    }

    QString shadowSsdtColumnHeader(const ShadowSsdtColumn column)
    {
        switch (column)
        {
        case ShadowSsdtColumn::Index:
            return kernelText("kernel.ssdt.header.index", QStringLiteral("索引"));
        case ShadowSsdtColumn::ServiceName:
            return kernelText("kernel.ssdt.header.service_name", QStringLiteral("服务名"));
        case ShadowSsdtColumn::StubAddress:
            return kernelText("kernel.hooks.shadow.header.stub_address", QStringLiteral("Stub地址"));
        case ShadowSsdtColumn::ServiceAddress:
            return kernelText("kernel.hooks.shadow.header.service_routine", QStringLiteral("服务例程"));
        case ShadowSsdtColumn::SlotAddress:
            return kernelText(
                "kernel.hooks.shadow.header.slot_address",
                QStringLiteral("槽位地址"));
        case ShadowSsdtColumn::Module:
            return kernelText("kernel.ssdt.header.module", QStringLiteral("模块"));
        case ShadowSsdtColumn::DiskComparison:
            return kernelText("kernel.ssdt.header.disk_compare", QStringLiteral("与磁盘比对"));
        default:
            return kernelText("kernel.hooks.header.unknown", QStringLiteral("未知列"));
        }
    }

    QString inlineHookColumnHeader(const InlineHookColumn column)
    {
        switch (column)
        {
        case InlineHookColumn::Module:
            return kernelText("kernel.hooks.inline.header.module", QStringLiteral("模块"));
        case InlineHookColumn::Function:
            return kernelText("kernel.hooks.inline.header.function", QStringLiteral("函数"));
        case InlineHookColumn::FunctionAddress:
            return kernelText("kernel.hooks.inline.header.function_address", QStringLiteral("函数地址"));
        case InlineHookColumn::HookType:
            return kernelText("kernel.hooks.inline.header.type", QStringLiteral("类型"));
        case InlineHookColumn::TargetAddress:
            return kernelText("kernel.hooks.inline.header.target_address", QStringLiteral("目标地址"));
        case InlineHookColumn::TargetModule:
            return kernelText("kernel.hooks.inline.header.target_module", QStringLiteral("目标模块"));
        case InlineHookColumn::Status:
            return kernelText("kernel.hooks.inline.header.status", QStringLiteral("状态"));
        case InlineHookColumn::CurrentBytes:
            return kernelText("kernel.hooks.inline.header.memory_bytes", QStringLiteral("内存字节"));
        case InlineHookColumn::DiskBytes:
            return kernelText("kernel.hooks.inline.header.disk_bytes", QStringLiteral("磁盘字节"));
        case InlineHookColumn::DiskDiff:
            return kernelText("kernel.hooks.inline.header.disk_diff", QStringLiteral("差异状态"));
        case InlineHookColumn::Verdict:
            return ksword::kernel_dock_internal::kernelSourceText(QStringLiteral("判定"));
        default:
            return kernelText("kernel.hooks.header.unknown", QStringLiteral("未知列"));
        }
    }

    QString iatEatColumnHeader(const IatEatHookColumn column)
    {
        switch (column)
        {
        case IatEatHookColumn::Class:
            return kernelText("kernel.hooks.iat.header.class", QStringLiteral("类别"));
        case IatEatHookColumn::Module:
            return kernelText("kernel.hooks.iat.header.module", QStringLiteral("模块"));
        case IatEatHookColumn::ImportModule:
            return kernelText("kernel.hooks.iat.header.import_module", QStringLiteral("导入模块"));
        case IatEatHookColumn::Function:
            return kernelText("kernel.hooks.iat.header.function_or_ordinal", QStringLiteral("函数/序号"));
        case IatEatHookColumn::ThunkAddress:
            return kernelText("kernel.hooks.iat.header.thunk_eat_item", QStringLiteral("Thunk/EAT项"));
        case IatEatHookColumn::CurrentTarget:
            return kernelText("kernel.hooks.iat.header.current_target", QStringLiteral("当前目标"));
        case IatEatHookColumn::ExpectedTarget:
            return kernelText("kernel.hooks.iat.header.expected_target", QStringLiteral("期望目标"));
        case IatEatHookColumn::TargetModule:
            return kernelText("kernel.hooks.iat.header.target_module", QStringLiteral("目标模块"));
        case IatEatHookColumn::Status:
            return kernelText("kernel.hooks.iat.header.status", QStringLiteral("状态"));
        case IatEatHookColumn::Verdict:
            return ksword::kernel_dock_internal::kernelSourceText(QStringLiteral("判定"));
        default:
            return kernelText("kernel.hooks.header.unknown", QStringLiteral("未知列"));
        }
    }

    QString timerDpcColumnHeader(const TimerDpcColumn column)
    {
        switch (column)
        {
        case TimerDpcColumn::Cpu: return kernelText("kernel.timer_dpc.header.cpu", QStringLiteral("CPU"));
        case TimerDpcColumn::Bucket: return kernelText("kernel.timer_dpc.header.bucket", QStringLiteral("Bucket"));
        case TimerDpcColumn::Timer: return kernelText("kernel.timer_dpc.header.timer", QStringLiteral("Timer"));
        case TimerDpcColumn::DueTime: return kernelText("kernel.timer_dpc.header.due_time", QStringLiteral("DueTime"));
        case TimerDpcColumn::Period: return kernelText("kernel.timer_dpc.header.period", QStringLiteral("Period"));
        case TimerDpcColumn::Type: return kernelText("kernel.timer_dpc.header.type", QStringLiteral("类型"));
        case TimerDpcColumn::Dpc: return kernelText("kernel.timer_dpc.header.dpc", QStringLiteral("DPC"));
        case TimerDpcColumn::Routine: return kernelText("kernel.timer_dpc.header.routine", QStringLiteral("例程"));
        case TimerDpcColumn::Context: return kernelText("kernel.timer_dpc.header.context", QStringLiteral("上下文"));
        case TimerDpcColumn::Module: return kernelText("kernel.timer_dpc.header.module", QStringLiteral("模块"));
        case TimerDpcColumn::Status: return kernelText("kernel.timer_dpc.header.status", QStringLiteral("状态"));
        default: return kernelText("kernel.hooks.header.unknown", QStringLiteral("未知列"));
        }
    }

    QString timerDpcTypeText(const std::uint32_t timerType)
    {
        if (timerType == 8U)
        {
            return kernelText("kernel.timer_dpc.type.notification", QStringLiteral("通知定时器(8)"));
        }
        if (timerType == 9U)
        {
            return kernelText("kernel.timer_dpc.type.synchronization", QStringLiteral("同步定时器(9)"));
        }
        return kernelText("kernel.timer_dpc.type.unknown", QStringLiteral("未知(%1)")).arg(timerType);
    }

    QString timerDpcEntryStatusText(const std::uint32_t flags, const QString& moduleName)
    {
        QStringList parts;
        if ((flags & KSWORD_ARK_TIMER_DPC_ENTRY_DPC_PRESENT) == 0U)
        {
            parts.push_back(kernelText("kernel.timer_dpc.status.no_dpc", QStringLiteral("无DPC")));
        }
        else if ((flags & KSWORD_ARK_TIMER_DPC_ENTRY_DPC_FIELDS_PRESENT) == 0U)
        {
            parts.push_back(kernelText("kernel.timer_dpc.status.dpc_unreadable", QStringLiteral("DPC字段不可读")));
        }
        else
        {
            parts.push_back(kernelText("kernel.timer_dpc.status.dpc", QStringLiteral("DPC已解析")));
        }
        if ((flags & KSWORD_ARK_TIMER_DPC_ENTRY_PERIODIC) != 0U)
        {
            parts.push_back(kernelText("kernel.timer_dpc.status.periodic", QStringLiteral("周期")));
        }
        if ((flags & KSWORD_ARK_TIMER_DPC_ENTRY_READ_PARTIAL) != 0U)
        {
            parts.push_back(kernelText("kernel.timer_dpc.status.partial", QStringLiteral("字段部分读取")));
        }
        if (moduleName.trimmed().isEmpty() && (flags & KSWORD_ARK_TIMER_DPC_ENTRY_DPC_FIELDS_PRESENT) != 0U)
        {
            parts.push_back(kernelText("kernel.timer_dpc.status.module_unresolved", QStringLiteral("模块未解析")));
        }
        return parts.join(QStringLiteral(" / "));
    }

    QString timerDpcColumnText(const KernelTimerDpcEntry& entry, const TimerDpcColumn column)
    {
        switch (column)
        {
        case TimerDpcColumn::Cpu:
            return QStringLiteral("%1:%2").arg(entry.processorGroup).arg(entry.processorNumber);
        case TimerDpcColumn::Bucket:
            return QString::number(entry.bucketIndex);
        case TimerDpcColumn::Timer:
            return kernelHookFormatAddress(entry.timerAddress);
        case TimerDpcColumn::DueTime:
            return QString::number(entry.dueTime);
        case TimerDpcColumn::Period:
            return QString::number(entry.period);
        case TimerDpcColumn::Type:
            return timerDpcTypeText(entry.timerType);
        case TimerDpcColumn::Dpc:
            return entry.dpcAddress == 0U ? kernelText("kernel.timer_dpc.placeholder.none", QStringLiteral("<无>")) : kernelHookFormatAddress(entry.dpcAddress);
        case TimerDpcColumn::Routine:
            return entry.deferredRoutine == 0U ? kernelText("kernel.timer_dpc.placeholder.none", QStringLiteral("<无>")) : kernelHookFormatAddress(entry.deferredRoutine);
        case TimerDpcColumn::Context:
            return entry.deferredContext == 0U ? kernelText("kernel.timer_dpc.placeholder.none", QStringLiteral("<无>")) : kernelHookFormatAddress(entry.deferredContext);
        case TimerDpcColumn::Module:
            return kernelHookSafeText(entry.moduleNameText, kernelText("kernel.hooks.placeholder.not_resolved", QStringLiteral("<未解析>")));
        case TimerDpcColumn::Status:
            return kernelHookSafeText(entry.statusText);
        default:
            return QString();
        }
    }

    QString timerDpcRowAsTsv(const KernelTimerDpcEntry& entry)
    {
        QStringList fields;
        fields.reserve(static_cast<int>(TimerDpcColumn::Count));
        for (int index = 0; index < static_cast<int>(TimerDpcColumn::Count); ++index)
        {
            fields.push_back(timerDpcColumnText(entry, static_cast<TimerDpcColumn>(index)));
        }
        return fields.join('\t');
    }

    QString shadowSsdtColumnText(const KernelSsdtEntry& entry, const ShadowSsdtColumn column)
    {
        switch (column)
        {
        case ShadowSsdtColumn::Index:
            return entry.indexResolved ? QString::number(entry.serviceIndex) : kernelText("kernel.hooks.placeholder.unknown", QStringLiteral("<未知>"));
        case ShadowSsdtColumn::ServiceName:
            return kernelHookSafeText(entry.serviceNameText);
        case ShadowSsdtColumn::StubAddress:
            return kernelHookFormatAddress(entry.zwRoutineAddress);
        case ShadowSsdtColumn::ServiceAddress:
            return kernelHookFormatAddress(entry.serviceRoutineAddress);
        case ShadowSsdtColumn::SlotAddress:
            return kernelHookFormatAddress(entry.tableEntryAddress);
        case ShadowSsdtColumn::Module:
            return kernelHookSafeText(entry.moduleNameText);
        case ShadowSsdtColumn::DiskComparison:
            return ssdtDiskComparisonText(entry);
        default:
            return QString();
        }
    }

    QString inlineHookColumnText(const KernelInlineHookEntry& entry, const InlineHookColumn column)
    {
        switch (column)
        {
        case InlineHookColumn::Module:
            return kernelHookSafeText(entry.moduleNameText);
        case InlineHookColumn::Function:
            return kernelHookSafeText(entry.functionNameText);
        case InlineHookColumn::FunctionAddress:
            return kernelHookFormatAddress(entry.functionAddress);
        case InlineHookColumn::HookType:
            return entry.hookTypeText;
        case InlineHookColumn::TargetAddress:
            return kernelHookFormatAddress(entry.targetAddress);
        case InlineHookColumn::TargetModule:
            return kernelHookSafeText(entry.targetModuleNameText, kernelText("kernel.hooks.placeholder.not_resolved", QStringLiteral("<未解析>")));
        case InlineHookColumn::Status:
            return entry.statusText;
        case InlineHookColumn::CurrentBytes:
            return entry.currentBytesText;
        case InlineHookColumn::DiskBytes:
            return entry.diskBytesText;
        case InlineHookColumn::DiskDiff:
            return entry.diskBaselineStatusText;
        case InlineHookColumn::Verdict:
            return ksword::kernel_hook_verdict::InlineHookVerdictText(entry);
        default:
            return QString();
        }
    }

    QString iatEatColumnText(const KernelIatEatHookEntry& entry, const IatEatHookColumn column)
    {
        switch (column)
        {
        case IatEatHookColumn::Class:
            return entry.classText;
        case IatEatHookColumn::Module:
            return kernelHookSafeText(entry.moduleNameText);
        case IatEatHookColumn::ImportModule:
            return kernelHookSafeText(entry.importModuleNameText, kernelText("kernel.hooks.placeholder.not_applicable", QStringLiteral("<不适用>")));
        case IatEatHookColumn::Function:
            return kernelHookSafeText(entry.functionNameText, QStringLiteral("#%1").arg(entry.ordinal));
        case IatEatHookColumn::ThunkAddress:
            return kernelHookFormatAddress(entry.thunkAddress);
        case IatEatHookColumn::CurrentTarget:
            return kernelHookFormatAddress(entry.currentTarget);
        case IatEatHookColumn::ExpectedTarget:
            return kernelHookFormatAddress(entry.expectedTarget);
        case IatEatHookColumn::TargetModule:
            return kernelHookSafeText(entry.targetModuleNameText, kernelText("kernel.hooks.placeholder.not_resolved", QStringLiteral("<未解析>")));
        case IatEatHookColumn::Status:
            return entry.statusText;
        case IatEatHookColumn::Verdict:
            return ksword::kernel_hook_verdict::IatEatHookVerdictText(entry);
        default:
            return QString();
        }
    }

    QString shadowSsdtRowAsTsv(const KernelSsdtEntry& entry)
    {
        QStringList fields;
        fields.reserve(static_cast<int>(ShadowSsdtColumn::Count));
        for (int index = 0; index < static_cast<int>(ShadowSsdtColumn::Count); ++index)
        {
            fields.push_back(shadowSsdtColumnText(entry, static_cast<ShadowSsdtColumn>(index)));
        }
        return fields.join('\t');
    }

    QString inlineHookRowAsTsv(const KernelInlineHookEntry& entry)
    {
        QStringList fields;
        fields.reserve(static_cast<int>(InlineHookColumn::Count));
        for (int index = 0; index < static_cast<int>(InlineHookColumn::Count); ++index)
        {
            fields.push_back(inlineHookColumnText(entry, static_cast<InlineHookColumn>(index)));
        }
        return fields.join('\t');
    }

    QString iatEatRowAsTsv(const KernelIatEatHookEntry& entry)
    {
        QStringList fields;
        fields.reserve(static_cast<int>(IatEatHookColumn::Count));
        for (int index = 0; index < static_cast<int>(IatEatHookColumn::Count); ++index)
        {
            fields.push_back(iatEatColumnText(entry, static_cast<IatEatHookColumn>(index)));
        }
        return fields.join('\t');
    }

    QString headerAsTsv(const int columnCount, const std::function<QString(int)>& headerResolver)
    {
        // 作用：构造复制表头 TSV；不同表格通过 headerResolver 提供中文列名。
        // 返回：单行 TSV 表头。
        QStringList headers;
        headers.reserve(columnCount);
        for (int index = 0; index < columnCount; ++index)
        {
            headers.push_back(headerResolver(index));
        }
        return headers.join('\t');
    }

    template <typename RowType>
    std::vector<std::size_t> selectedSourceIndices(
        const KernelResultTable* tableWidget,
        const KernelSnapshotRows<RowType>& rows,
        const int fallbackRow)
    {
        // 作用：读取表格选中行映射的源缓存索引，支持 Ctrl 多选。
        // 返回：去重后的源索引；没有显式选择时使用 fallbackRow。
        std::vector<std::size_t> result;
        if (tableWidget == nullptr)
        {
            return result;
        }

        const QModelIndexList selectedRows = tableWidget->selectionModel() != nullptr
            ? tableWidget->selectionModel()->selectedRows()
            : QModelIndexList();
        for (const QModelIndex& modelIndex : selectedRows)
        {
            const QTableWidgetItem* item = tableWidget->item(modelIndex.row(), 0);
            if (item == nullptr || ks::ui::IsTableRowExcludedByFilter(tableWidget, modelIndex.row()))
            {
                continue;
            }
            const std::size_t sourceIndex = static_cast<std::size_t>(item->data(Qt::UserRole).toULongLong());
            if (sourceIndex < rows.size())
            {
                result.push_back(sourceIndex);
            }
        }

        if (result.empty() && fallbackRow >= 0
            && !ks::ui::IsTableRowExcludedByFilter(tableWidget, fallbackRow))
        {
            const QTableWidgetItem* item = tableWidget->item(fallbackRow, 0);
            if (item != nullptr)
            {
                const std::size_t sourceIndex = static_cast<std::size_t>(item->data(Qt::UserRole).toULongLong());
                if (sourceIndex < rows.size())
                {
                    result.push_back(sourceIndex);
                }
            }
        }

        std::sort(result.begin(), result.end());
        result.erase(std::unique(result.begin(), result.end()), result.end());
        return result;
    }

    ks::ui::FieldDocument buildInlineHookDetailText(const KernelInlineHookEntry& row)
    {
        // 输入：已转换并可能已补充磁盘基线的 Inline Hook 行。
        // 处理：统一生成 CodeEditorWidget 详情文本，明确区分内存字节、R0 观察基线和 R3 磁盘基线。
        // 返回：中文多行详情文本；不执行任何内核写入或自动修复。
        const QString diskBytesText = row.diskBaselineAvailable
            ? row.diskBytesText
            : kernelText("kernel.hooks.placeholder.unavailable", QStringLiteral("<不可用>"));
        const QString diskByteCountText = row.diskBaselineAvailable
            ? QString::number(std::min<std::size_t>(row.diskBytes.size(), static_cast<std::size_t>(row.currentByteCount)))
            : QStringLiteral("0");
        const QString diskPathText = row.diskBaselinePathText.trimmed().isEmpty()
            ? kernelText("kernel.hooks.placeholder.unavailable", QStringLiteral("<不可用>"))
            : QDir::toNativeSeparators(row.diskBaselinePathText);
        const QString rvaText = (row.moduleBase != 0U && row.functionAddress >= row.moduleBase)
            ? kernelHookFormatAddress(row.functionAddress - row.moduleBase)
            : kernelText("kernel.hooks.placeholder.not_resolved", QStringLiteral("<未解析>"));

        // kernel.hooks.inline.detail 的正文里有一句"磁盘基线是文件同 RVA 的 raw
        // 字节，未应用重定位"——那是旧读取路径的描述，现在已经不成立。该词条的
        // 译文由 languages/*.json 承载，本轮不改它，改用一段独立的补充说明纠正，
        // 避免同一个词条在中英两侧说法不一致。
        { ks::ui::FieldDocument document;
        document.note(QStringLiteral("Inline Hook 检测详情"));
        document.field(QStringLiteral("模块"), QStringLiteral("%1").arg(kernelHookSafeText(row.moduleNameText)));
        document.field(QStringLiteral("函数"), QStringLiteral("%1").arg(kernelHookSafeText(row.functionNameText)));
        document.field(QStringLiteral("函数地址"), QStringLiteral("%1").arg(kernelHookFormatAddress(row.functionAddress)));
        document.field(QStringLiteral("Hook类型"), QStringLiteral("%1").arg(row.hookTypeText));
        document.field(QStringLiteral("目标地址"), QStringLiteral("%1").arg(kernelHookFormatAddress(row.targetAddress)));
        document.field(QStringLiteral("目标模块"), QStringLiteral("%1").arg(kernelHookSafeText(row.targetModuleNameText, kernelText("kernel.hooks.placeholder.not_resolved", QStringLiteral("<未解析>")))));
        document.field(QStringLiteral("状态"), QStringLiteral("%1").arg(row.statusText));
        document.field(QStringLiteral("模块基址"), QStringLiteral("%1").arg(kernelHookFormatAddress(row.moduleBase)));
        document.field(QStringLiteral("目标模块基址"), QStringLiteral("%1").arg(kernelHookFormatAddress(row.targetModuleBase)));
        document.field(QStringLiteral("当前内存字节("), QStringLiteral("当前内存字节(%1): %2").arg(QStringLiteral("%1").arg(row.currentByteCount)).arg(QStringLiteral("%1").arg(row.currentBytesText)));
        document.field(QStringLiteral("R0 观察基线("), QStringLiteral("R0 观察基线(%1): %2").arg(QStringLiteral("%1").arg(row.originalByteCount)).arg(QStringLiteral("%1").arg(row.observedBytesText)));
        document.field(QStringLiteral("磁盘基线字节("), QStringLiteral("磁盘基线字节(%1): %2").arg(QStringLiteral("%1").arg(diskByteCountText)).arg(QStringLiteral("%1").arg(diskBytesText)));
        document.field(QStringLiteral("差异状态"), QStringLiteral("%1").arg(row.diskBaselineStatusText));
        document.field(QStringLiteral("磁盘路径"), QStringLiteral("%1").arg(diskPathText));
        document.field(QStringLiteral("RVA"), QStringLiteral("%1").arg(rvaText));
        document.field(QStringLiteral("标志"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(row.flags), 8, 16, QChar('0'))));
        document.field(QStringLiteral("说明"), QStringLiteral("当前协议字段 expectedBytes 在 R0 中来自内存观察，通常是 currentBytes 的同源快照，不代表磁盘原始字节。本页额外由 R3 按模块基址和 RVA 从磁盘模块文件读取基线字节并与当前内存字节比较；如果磁盘基线不可用，请只把 R0 观察基线当作诊断快照，不要把它理解为干净基线。磁盘基线由统一 PE 映射核按模块的实际加载基址归一化，已应用 .reloc 基址重定位；落在零填充区、区段对齐间隙、畸形区段或 PE 动态重定位位点（import optimization / retpoline，由加载器在启动期写入）上的 RVA 会被单独标为\"不可比较\"，而不是拿磁盘原值硬比 —— 那样会把加载器写入的字节报成 Hook。热补丁与厂商运行时改写仍未校正，差异仍需结合 Hook 类型和目标地址判断。摘除操作保持原有 NOP 流程，不新增自动修复能力。"), true);
        return document; }
    }

    void applyDiskBaselineToInlineHookEntry(
        KernelInlineHookEntry* row,
        const KernelHookModulePathMap& modulePathMap,
        KernelHookDiskFileCache* fileCache)
    {
        // 输入：待补充的 Inline Hook 行和 R3 查询到的模块基址/路径映射。
        // 处理：读取磁盘同 RVA 基线，写入磁盘字节、差异状态、路径和详情文本。
        // 返回：无返回值；读取失败时仅记录中文原因，不影响扫描结果展示。
        if (row == nullptr)
        {
            return;
        }

        const KernelHookDiskBaselineResult baselineResult =
            kernelHookReadDiskBaselineForInlineHook(*row, modulePathMap, fileCache);
        row->diskBaselineAvailable = baselineResult.available;
        row->diskBaselineDiffers = baselineResult.differsFromMemory;
        row->diskBaselineRva = baselineResult.rva;
        row->diskBaselineStatusText = baselineResult.statusText.trimmed().isEmpty()
            ? kernelText("kernel.hooks.baseline.not_comparable", QStringLiteral("不可比较"))
            : baselineResult.statusText;
        row->diskBaselinePathText = baselineResult.filePathText.trimmed().isEmpty()
            ? kernelText("kernel.hooks.placeholder.unavailable", QStringLiteral("<不可用>"))
            : QDir::toNativeSeparators(baselineResult.filePathText);
        row->diskBytes = baselineResult.bytes;
        // "不可比较"与"不可用"必须分开显示：前者说明该处磁盘上本来就没有可比字节，
        // 后者说明我们没能去读。混成一个占位符会让用户以为是同一回事（I-05）。
        row->diskBytesText = row->diskBaselineAvailable
            ? kernelHookBytesToText(row->diskBytes, baselineResult.byteCount)
            : (baselineResult.notComparable
                ? kernelText("kernel.hooks.placeholder.not_comparable", QStringLiteral("<不可比较>"))
                : kernelText("kernel.hooks.placeholder.unavailable", QStringLiteral("<不可用>")));
        row->detailDocument = buildInlineHookDetailText(*row);
    }

    std::vector<std::uint8_t> shadowTableValueBytes(
        const std::uint64_t value,
        const std::uint32_t byteCount)
    {
        std::vector<std::uint8_t> bytes;
        const std::uint32_t safeCount = std::min<std::uint32_t>(
            byteCount,
            sizeof(value));
        bytes.reserve(safeCount);
        for (std::uint32_t index = 0; index < safeCount; ++index)
        {
            bytes.push_back(static_cast<std::uint8_t>(
                (value >> (index * 8U)) & 0xFFU));
        }
        return bytes;
    }

    std::uint64_t shadowTableValueFromBytes(
        const std::vector<std::uint8_t>& bytes)
    {
        std::uint64_t value = 0U;
        const std::size_t count = std::min<std::size_t>(
            bytes.size(),
            sizeof(value));
        for (std::size_t index = 0; index < count; ++index)
        {
            value |= static_cast<std::uint64_t>(bytes[index])
                << (index * 8U);
        }
        return value;
    }

    KernelSsdtEntry convertShadowSsdtEntry(
        const ksword::ark::SsdtEntry& source,
        const ksword::ark::SsdtEnumResult& enumResult,
        const ks::kernel::CleanImageBaselineResult& tableBaseline)
    {
        KernelSsdtEntry row{};
        row.serviceIndex = source.serviceIndex;
        row.flags = source.flags;
        row.zwRoutineAddress = source.zwRoutineAddress;
        row.serviceRoutineAddress = source.serviceRoutineAddress;
        row.serviceTableBase = enumResult.serviceTableBase;
        row.tableEntryAddress = source.tableEntryAddress;
        row.currentTableValue = source.currentTableValue;
        row.tableEntrySize = source.tableEntrySize;
        row.currentTableBytes = shadowTableValueBytes(
            row.currentTableValue,
            row.tableEntrySize);
        row.cleanBaselineStatus = tableBaseline.statusText;
        row.cleanBaselinePath = tableBaseline.imagePath;
        if (tableBaseline.available
            && row.tableEntryAddress >= enumResult.serviceTableBase)
        {
            const std::uint64_t byteOffset =
                row.tableEntryAddress - enumResult.serviceTableBase;
            if (byteOffset <= tableBaseline.cleanBytes.size()
                && row.tableEntrySize
                    <= tableBaseline.cleanBytes.size() - byteOffset)
            {
                const auto first =
                    tableBaseline.cleanBytes.cbegin()
                    + static_cast<std::ptrdiff_t>(byteOffset);
                row.cleanTableBytes.assign(
                    first,
                    first + row.tableEntrySize);
                row.cleanTableValue =
                    shadowTableValueFromBytes(row.cleanTableBytes);
                row.cleanBaselineAvailable = true;
                row.cleanBaselineDiffers =
                    row.cleanTableBytes != row.currentTableBytes;
                row.cleanBaselineStatus = row.cleanBaselineDiffers
                    ? kernelText(
                        "kernel.hooks.shadow.baseline.status.differs",
                        QStringLiteral(
                            "当前编码槽值与已验证磁盘映像不同"))
                    : kernelText(
                        "kernel.hooks.shadow.baseline.status.clean",
                        QStringLiteral(
                            "当前编码槽值与已验证磁盘映像一致"));
            }
        }
        row.serviceNameText = QString::fromLocal8Bit(source.serviceName.data(), static_cast<int>(source.serviceName.size()));
        row.moduleNameText = QString::fromLocal8Bit(source.moduleName.data(), static_cast<int>(source.moduleName.size()));
        row.indexResolved = (row.flags & KSWORD_ARK_SSDT_ENTRY_FLAG_INDEX_RESOLVED) != 0U;
        row.querySucceeded = true;

        QStringList statusParts;
        statusParts.push_back(kernelText("kernel.hooks.shadow.status.table", QStringLiteral("Shadow/GUI表")));
        statusParts.push_back(row.indexResolved
            ? kernelText("kernel.hooks.shadow.status.index_resolved", QStringLiteral("索引已解析"))
            : kernelText("kernel.hooks.shadow.status.index_unresolved", QStringLiteral("索引未解析")));
        statusParts.push_back((row.flags & KSWORD_ARK_SSDT_ENTRY_FLAG_STUB_EXPORT) != 0U
            ? kernelText("kernel.hooks.shadow.status.stub_export", QStringLiteral("Stub导出"))
            : kernelText("kernel.hooks.shadow.status.not_stub_export", QStringLiteral("非Stub导出")));
        statusParts.push_back(row.serviceRoutineAddress != 0U
            ? kernelText("kernel.hooks.shadow.status.entry_resolved", QStringLiteral("表项已解析"))
            : kernelText("kernel.hooks.shadow.status.entry_unavailable", QStringLiteral("表项地址暂不可用")));
        statusParts.push_back(row.cleanBaselineAvailable
            ? (row.cleanBaselineDiffers
                ? kernelText(
                    "kernel.hooks.shadow.baseline.differs",
                    QStringLiteral("磁盘基线差异"))
                : kernelText(
                    "kernel.hooks.shadow.baseline.clean",
                    QStringLiteral("磁盘基线一致")))
            : kernelText(
                "kernel.hooks.shadow.baseline.unavailable",
                QStringLiteral("磁盘基线不可用")));
        row.statusText = statusParts.join(QStringLiteral(" | "));
        row.detailDocument = {};
        row.detailDocument.note(QStringLiteral("SSSDT/Shadow SSDT 解析"));
        row.detailDocument.field(QStringLiteral("协议版本"), QStringLiteral("%1").arg(enumResult.version));
        row.detailDocument.field(QStringLiteral("总条目"), QStringLiteral("%1").arg(enumResult.totalCount));
        row.detailDocument.field(QStringLiteral("返回条目"), QStringLiteral("%1").arg(enumResult.returnedCount));
        row.detailDocument.field(QStringLiteral("服务名"), QStringLiteral("%1").arg(kernelHookSafeText(row.serviceNameText)));
        row.detailDocument.field(QStringLiteral("模块"), QStringLiteral("%1").arg(kernelHookSafeText(row.moduleNameText)));
        row.detailDocument.field(QStringLiteral("服务索引"), QStringLiteral("%1").arg(row.indexResolved ? QString::number(row.serviceIndex) : kernelText("kernel.hooks.placeholder.unknown", QStringLiteral("<未知>"))));
        row.detailDocument.field(QStringLiteral("Stub地址"), QStringLiteral("%1").arg(kernelHookFormatAddress(row.zwRoutineAddress)));
        row.detailDocument.field(QStringLiteral("Shadow服务表基址"), QStringLiteral("%1").arg(kernelHookFormatAddress(row.serviceTableBase)));
        row.detailDocument.field(QStringLiteral("服务例程地址"), QStringLiteral("%1").arg(kernelHookFormatAddress(row.serviceRoutineAddress)));
        row.detailDocument.field(QStringLiteral("槽位地址"), QStringLiteral("%1").arg(kernelHookFormatAddress(row.tableEntryAddress)));
        row.detailDocument.field(QStringLiteral("当前编码槽值"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(row.currentTableValue), 0, 16)));
        row.detailDocument.field(QStringLiteral("磁盘基线槽值"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(row.cleanTableValue), 0, 16)));
        row.detailDocument.field(QStringLiteral("当前槽字节"), QStringLiteral("%1").arg(kernelHookBytesToText(
                row.currentTableBytes,
                row.tableEntrySize)));
        row.detailDocument.field(QStringLiteral("基线槽字节"), QStringLiteral("%1").arg(kernelHookBytesToText(
                row.cleanTableBytes,
                row.tableEntrySize)));
        row.detailDocument.field(QStringLiteral("基线状态"), QStringLiteral("%1").arg(row.cleanBaselineStatus));
        row.detailDocument.field(QStringLiteral("基线映像"), QStringLiteral("%1").arg(row.cleanBaselinePath));
        row.detailDocument.field(QStringLiteral("驱动标志"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(row.flags), 8, 16, QChar('0'))));
        row.detailDocument.field(QStringLiteral("说明"), QStringLiteral("服务例程地址为 0 表示当前资料不足或该表项暂不可读。"), true);
        return row;
    }

    KernelInlineHookEntry convertInlineHookEntry(const ksword::ark::KernelInlineHookEntry& source)
    {
        KernelInlineHookEntry row{};
        row.status = source.status;
        row.hookType = source.hookType;
        row.flags = source.flags;
        row.originalByteCount = source.originalByteCount;
        row.currentByteCount = source.currentByteCount;
        row.functionAddress = source.functionAddress;
        row.targetAddress = source.targetAddress;
        row.moduleBase = source.moduleBase;
        row.targetModuleBase = source.targetModuleBase;
        row.moduleNameText = QString::fromStdWString(source.moduleName);
        row.functionNameText = QString::fromLocal8Bit(source.functionName.data(), static_cast<int>(source.functionName.size()));
        row.targetModuleNameText = QString::fromStdWString(source.targetModuleName);
        row.hookTypeText = inlineHookTypeText(row.hookType);
        row.statusText = kernelHookStatusText(row.status);
        row.currentBytes = source.currentBytes;
        row.currentBytesText = kernelHookBytesToText(row.currentBytes, row.currentByteCount);
        row.observedBytes = source.expectedBytes;
        row.observedBytesText = kernelHookBytesToText(row.observedBytes, row.originalByteCount);
        row.diskBaselineAvailable = false;
        row.diskBaselineDiffers = false;
        row.diskBaselineRva = 0U;
        row.diskBaselineStatusText = kernelText("kernel.hooks.baseline.not_comparable", QStringLiteral("不可比较"));
        row.diskBaselinePathText = kernelText("kernel.hooks.placeholder.not_resolved", QStringLiteral("<未解析>"));
        row.diskBytesText = kernelText("kernel.hooks.placeholder.not_fetched", QStringLiteral("<未获取>"));
        row.detailDocument = buildInlineHookDetailText(row);
        return row;
    }

    KernelIatEatHookEntry convertIatEatHookEntry(const ksword::ark::KernelIatEatHookEntry& source)
    {
        KernelIatEatHookEntry row{};
        row.hookClass = source.hookClass;
        row.status = source.status;
        row.flags = source.flags;
        row.ordinal = source.ordinal;
        row.moduleBase = source.moduleBase;
        row.thunkAddress = source.thunkAddress;
        row.currentTarget = source.currentTarget;
        row.expectedTarget = source.expectedTarget;
        row.targetModuleBase = source.targetModuleBase;
        row.classText = iatEatClassText(row.hookClass);
        row.statusText = kernelHookStatusText(row.status);
        row.moduleNameText = QString::fromStdWString(source.moduleName);
        row.importModuleNameText = QString::fromStdWString(source.importModuleName);
        row.functionNameText = QString::fromLocal8Bit(source.functionName.data(), static_cast<int>(source.functionName.size()));
        row.targetModuleNameText = QString::fromStdWString(source.targetModuleName);
        row.detailDocument = {};
        row.detailDocument.note(QStringLiteral("IAT/EAT Hook 检测详情"));
        row.detailDocument.field(QStringLiteral("类别"), QStringLiteral("%1").arg(row.classText));
        row.detailDocument.field(QStringLiteral("模块"), QStringLiteral("%1").arg(kernelHookSafeText(row.moduleNameText)));
        row.detailDocument.field(QStringLiteral("导入模块"), QStringLiteral("%1").arg(kernelHookSafeText(row.importModuleNameText, kernelText("kernel.hooks.placeholder.not_applicable", QStringLiteral("<不适用>")))));
        row.detailDocument.field(QStringLiteral("函数/序号"), QStringLiteral("%1 / #%2").arg(QStringLiteral("%1").arg(kernelHookSafeText(row.functionNameText))).arg(QStringLiteral("%1").arg(row.ordinal)));
        row.detailDocument.field(QStringLiteral("Thunk/EAT项"), QStringLiteral("%1").arg(kernelHookFormatAddress(row.thunkAddress)));
        row.detailDocument.field(QStringLiteral("当前目标"), QStringLiteral("%1").arg(kernelHookFormatAddress(row.currentTarget)));
        row.detailDocument.field(QStringLiteral("期望目标"), QStringLiteral("%1").arg(kernelHookFormatAddress(row.expectedTarget)));
        row.detailDocument.field(QStringLiteral("目标模块"), QStringLiteral("%1").arg(kernelHookSafeText(row.targetModuleNameText, kernelText("kernel.hooks.placeholder.not_resolved", QStringLiteral("<未解析>")))));
        row.detailDocument.field(QStringLiteral("所属模块基址"), QStringLiteral("%1").arg(kernelHookFormatAddress(row.moduleBase)));
        row.detailDocument.field(QStringLiteral("目标模块基址"), QStringLiteral("%1").arg(kernelHookFormatAddress(row.targetModuleBase)));
        row.detailDocument.field(QStringLiteral("状态"), QStringLiteral("%1").arg(row.statusText));
        row.detailDocument.field(QStringLiteral("标志"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(row.flags), 8, 16, QChar('0'))));
        row.detailDocument.field(QStringLiteral("说明"), QStringLiteral("IAT 检测比较 thunk 当前目标是否仍落在声明导入模块内；EAT 检测导出 RVA 是否落在自身映像或转发导出区域内。"), true);
        return row;
    }

    void setTableItem(KernelResultValues* tableWidget, const int row, const int column, QTableWidgetItem* item)
    {
        // 作用：统一设置不可编辑 item，降低表格构建处重复代码。
        // 返回：无；空 table/item 时直接忽略。
        if (tableWidget == nullptr || item == nullptr)
        {
            delete item;
            return;
        }
        item->setFlags(item->flags() & ~Qt::ItemIsEditable);
        tableWidget->setItem(row, column, item);
    }

    // ================================================================
    // 右键“反汇编此处”“在驱动页定位模块”与双击反汇编的目标冻结。
    // 四张表都在弹菜单或响应双击之前，从命中的那一行取好地址、来源说明与模块名，
    // 点击时不再读表格。表格行靠第 0 列保存的下标对应快照；后台重建期间缓存可能
    // 已换成新快照而表格仍是旧的，所以再用地址列的显示文字核对，对不上就给 address=0。
    // ================================================================

    // kernelHookJumpDescription：
    // - 作用：把反汇编窗口来源说明的各段按“ / ”拼接，空段跳过；
    // - 调用方式：kernelHookJumpDescription({ 类别, 模块, 目标名, 列名 })；
    // - 入参 parts：按“类别 / 目标名 / 列名”顺序排列的各段文字；
    // - 返回：拼好的来源说明。
    QString kernelHookJumpDescription(const QStringList& parts)
    {
        // nonEmptyParts：去掉首尾空白后仍非空的各段。
        QStringList nonEmptyParts;
        for (const QString& part : parts)
        {
            const QString trimmedPart = part.trimmed();
            if (!trimmedPart.isEmpty())
            {
                nonEmptyParts.push_back(trimmedPart);
            }
        }
        return nonEmptyParts.join(QStringLiteral(" / "));
    }

    // kernelHookFrozenSourceIndex：
    // - 作用：读取结果表某一可视行第 0 列保存的快照下标；
    // - 调用方式：std::size_t sourceIndex = 0; if (kernelHookFrozenSourceIndex(table, rows.size(), row, sourceIndex)) { ... }
    // - 入参 tableWidget：结果表；rowCount：快照行数；tableRow：可视行号，-1 表示没有命中任何行；
    // - 出参 sourceIndexOut：成功时写入快照下标；
    // - 返回：行存在、没有被筛选隐藏且下标没有越界时为 true。
    bool kernelHookFrozenSourceIndex(
        const KernelResultTable* tableWidget,
        const std::size_t rowCount,
        const int tableRow,
        std::size_t& sourceIndexOut)
    {
        sourceIndexOut = 0U;
        if (tableWidget == nullptr
            || tableRow < 0
            || tableRow >= tableWidget->rowCount()
            || ks::ui::IsTableRowExcludedByFilter(tableWidget, tableRow))
        {
            return false;
        }

        // indexItem：第 0 列单元格，UserRole 保存快照下标。
        const QTableWidgetItem* indexItem = tableWidget->item(tableRow, 0);
        if (indexItem == nullptr)
        {
            return false;
        }
        sourceIndexOut = static_cast<std::size_t>(indexItem->data(Qt::UserRole).toULongLong());
        return sourceIndexOut < rowCount;
    }

    // kernelHookCellTextEquals：
    // - 作用：核对表格某个单元格的显示文字是否等于按快照重新格式化的文字；
    // - 入参 tableWidget：结果表；tableRow / column：单元格位置；expectedText：期望文字；
    // - 返回：单元格存在且文字一致时为 true。
    bool kernelHookCellTextEquals(
        const KernelResultTable* tableWidget,
        const int tableRow,
        const int column,
        const QString& expectedText)
    {
        // cellItem：待核对的单元格。
        const QTableWidgetItem* cellItem = tableWidget != nullptr
            ? tableWidget->item(tableRow, column)
            : nullptr;
        return cellItem != nullptr && cellItem->text() == expectedText;
    }

    // shadowSsdtJumpTargetForRow：
    // - 作用：冻结 SSSDT 表一行的跳转目标；
    // - 调用方式：shadowSsdtJumpTargetForRow(m_shadowSsdtTable, m_shadowSsdtRows, tableRow)；
    // - 入参 tableWidget：SSSDT 表；rows：SSSDT 快照；tableRow：可视行号，-1 表示没有命中行；
    // - 返回：地址取“服务例程”列，模块取“模块”列；行无效或与快照对不上时 address=0。
    ks::ui::KernelAddressJumpTarget shadowSsdtJumpTargetForRow(
        const KernelResultTable* tableWidget,
        const KernelSnapshotRows<KernelSsdtEntry>& rows,
        const int tableRow)
    {
        // target：返回的冻结目标，默认 address=0（菜单项禁用）。
        ks::ui::KernelAddressJumpTarget target;
        // sourceIndex：该行在 SSSDT 快照中的下标。
        std::size_t sourceIndex = 0U;
        if (!kernelHookFrozenSourceIndex(tableWidget, rows.size(), tableRow, sourceIndex))
        {
            return target;
        }

        // 用“服务例程”“槽位地址”两列地址文字核对表格行仍对应这条快照。
        const KernelSsdtEntry& entry = rows[sourceIndex];
        if (!kernelHookCellTextEquals(tableWidget, tableRow, static_cast<int>(ShadowSsdtColumn::ServiceAddress),
                shadowSsdtColumnText(entry, ShadowSsdtColumn::ServiceAddress))
            || !kernelHookCellTextEquals(tableWidget, tableRow, static_cast<int>(ShadowSsdtColumn::SlotAddress),
                shadowSsdtColumnText(entry, ShadowSsdtColumn::SlotAddress)))
        {
            return target;
        }

        // 核对通过：地址取服务例程，模块取该例程所属模块。
        target.address = entry.serviceRoutineAddress;
        target.moduleText = entry.moduleNameText.trimmed();
        target.description = kernelHookJumpDescription({
            QStringLiteral("SSSDT"),
            entry.serviceNameText,
            shadowSsdtColumnHeader(ShadowSsdtColumn::ServiceAddress) });
        return target;
    }

    // InlineHookJumpPlan：Inline Hook 一行在弹菜单前冻结的跳转目标。
    struct InlineHookJumpPlan
    {
        ks::ui::KernelAddressJumpTarget primary;       // primary：跳转目标地址；没有跳转目标时退回函数地址，交给共享两项动作。
        ks::ui::KernelAddressJumpTarget functionEntry; // functionEntry：被检测函数的入口，用于单独的“反汇编函数入口”项。
        bool hasDistinctFunctionEntry = false;         // hasDistinctFunctionEntry：函数入口与 primary 不同，需要单独一项菜单。
    };

    // inlineHookJumpPlanForRow：
    // - 作用：冻结 Inline Hook 表一行的跳转目标；
    // - 调用方式：inlineHookJumpPlanForRow(m_inlineHookTable, m_inlineHookRows, tableRow)；
    // - 入参 tableWidget：Inline Hook 表；rows：Inline Hook 快照；tableRow：可视行号，-1 表示没有命中行；
    // - 返回：primary 优先取“目标地址”列并配“目标模块”，目标地址为 0（如 RET/INT3 补丁）时
    //   退回“函数地址”列并配“模块”；行无效或与快照对不上时 primary.address=0。
    InlineHookJumpPlan inlineHookJumpPlanForRow(
        const KernelResultTable* tableWidget,
        const KernelSnapshotRows<KernelInlineHookEntry>& rows,
        const int tableRow)
    {
        // plan：返回的冻结目标，默认全部 address=0。
        InlineHookJumpPlan plan;
        // sourceIndex：该行在 Inline Hook 快照中的下标。
        std::size_t sourceIndex = 0U;
        if (!kernelHookFrozenSourceIndex(tableWidget, rows.size(), tableRow, sourceIndex))
        {
            return plan;
        }

        // 用“函数地址”“目标地址”两列地址文字核对表格行仍对应这条快照。
        const KernelInlineHookEntry& entry = rows[sourceIndex];
        if (!kernelHookCellTextEquals(tableWidget, tableRow, static_cast<int>(InlineHookColumn::FunctionAddress),
                inlineHookColumnText(entry, InlineHookColumn::FunctionAddress))
            || !kernelHookCellTextEquals(tableWidget, tableRow, static_cast<int>(InlineHookColumn::TargetAddress),
                inlineHookColumnText(entry, InlineHookColumn::TargetAddress)))
        {
            return plan;
        }

        // 函数入口：被检测的导出函数本身，模块取函数所属模块。
        plan.functionEntry.address = entry.functionAddress;
        plan.functionEntry.moduleText = entry.moduleNameText.trimmed();
        plan.functionEntry.description = kernelHookJumpDescription({
            QStringLiteral("Inline Hook"),
            entry.moduleNameText,
            entry.functionNameText,
            inlineHookColumnHeader(InlineHookColumn::FunctionAddress) });

        // 没有解析出跳转目标时，“反汇编此处”就看函数入口，不再单独提供第二项。
        if (entry.targetAddress == 0U)
        {
            plan.primary = plan.functionEntry;
            return plan;
        }

        // 有跳转目标：优先看被跳往的地址，模块取目标模块（通常是装钩子的驱动）。
        plan.primary.address = entry.targetAddress;
        plan.primary.moduleText = entry.targetModuleNameText.trimmed();
        plan.primary.description = kernelHookJumpDescription({
            QStringLiteral("Inline Hook"),
            entry.moduleNameText,
            entry.functionNameText,
            inlineHookColumnHeader(InlineHookColumn::TargetAddress) });
        // 函数入口须是内核地址且与跳转目标不同，才单独提供“反汇编函数入口”，避免出现点了没反应的项。
        plan.hasDistinctFunctionEntry = ks::ui::IsKernelAddress(entry.functionAddress)
            && entry.functionAddress != entry.targetAddress;
        return plan;
    }

    // iatEatHookJumpTargetForRow：
    // - 作用：冻结 IAT/EAT 表一行的跳转目标；
    // - 调用方式：iatEatHookJumpTargetForRow(m_iatEatHookTable, m_iatEatHookRows, tableRow)；
    // - 入参 tableWidget：IAT/EAT 表；rows：IAT/EAT 快照；tableRow：可视行号，-1 表示没有命中行；
    // - 返回：地址取“当前目标”列，模块取“目标模块”列；行无效或与快照对不上时 address=0。
    ks::ui::KernelAddressJumpTarget iatEatHookJumpTargetForRow(
        const KernelResultTable* tableWidget,
        const KernelSnapshotRows<KernelIatEatHookEntry>& rows,
        const int tableRow)
    {
        // target：返回的冻结目标，默认 address=0（菜单项禁用）。
        ks::ui::KernelAddressJumpTarget target;
        // sourceIndex：该行在 IAT/EAT 快照中的下标。
        std::size_t sourceIndex = 0U;
        if (!kernelHookFrozenSourceIndex(tableWidget, rows.size(), tableRow, sourceIndex))
        {
            return target;
        }

        // 用“Thunk/EAT项”“当前目标”两列地址文字核对表格行仍对应这条快照。
        const KernelIatEatHookEntry& entry = rows[sourceIndex];
        if (!kernelHookCellTextEquals(tableWidget, tableRow, static_cast<int>(IatEatHookColumn::ThunkAddress),
                iatEatColumnText(entry, IatEatHookColumn::ThunkAddress))
            || !kernelHookCellTextEquals(tableWidget, tableRow, static_cast<int>(IatEatHookColumn::CurrentTarget),
                iatEatColumnText(entry, IatEatHookColumn::CurrentTarget)))
        {
            return target;
        }

        // 核对通过：地址取指针当前指向的位置，模块取该位置所属模块。
        target.address = entry.currentTarget;
        target.moduleText = entry.targetModuleNameText.trimmed();
        target.description = kernelHookJumpDescription({
            entry.classText,
            entry.moduleNameText,
            iatEatColumnText(entry, IatEatHookColumn::Function),
            iatEatColumnHeader(IatEatHookColumn::CurrentTarget) });
        return target;
    }

    // timerDpcJumpTargetForRow：
    // - 作用：冻结 KTIMER/DPC 表一行的跳转目标；
    // - 调用方式：timerDpcJumpTargetForRow(m_timerDpcTable, m_timerDpcRows, tableRow)；
    // - 入参 tableWidget：KTIMER/DPC 表；rows：KTIMER/DPC 快照；tableRow：可视行号，-1 表示没有命中行；
    // - 返回：地址取“例程”列（DPC 回调），模块取“模块”列；行无效、没有 DPC 例程
    //   或与快照对不上时 address=0。
    ks::ui::KernelAddressJumpTarget timerDpcJumpTargetForRow(
        const KernelResultTable* tableWidget,
        const KernelSnapshotRows<KernelTimerDpcEntry>& rows,
        const int tableRow)
    {
        // target：返回的冻结目标，默认 address=0（菜单项禁用）。
        ks::ui::KernelAddressJumpTarget target;
        // sourceIndex：该行在 KTIMER/DPC 快照中的下标。
        std::size_t sourceIndex = 0U;
        if (!kernelHookFrozenSourceIndex(tableWidget, rows.size(), tableRow, sourceIndex))
        {
            return target;
        }

        // 没有 DPC 例程的行无处可看；“Timer”列总是地址，用它核对表格行仍对应这条快照，
        // 例程非零时再核对“例程”列（例程为 0 时该列显示占位文字，不参与核对）。
        const KernelTimerDpcEntry& entry = rows[sourceIndex];
        if (entry.deferredRoutine == 0U
            || !kernelHookCellTextEquals(tableWidget, tableRow, static_cast<int>(TimerDpcColumn::Timer),
                kernelHookFormatAddress(entry.timerAddress))
            || !kernelHookCellTextEquals(tableWidget, tableRow, static_cast<int>(TimerDpcColumn::Routine),
                kernelHookFormatAddress(entry.deferredRoutine)))
        {
            return target;
        }

        // 核对通过：地址取 DPC 例程，模块取例程所属模块。
        target.address = entry.deferredRoutine;
        target.moduleText = entry.moduleNameText.trimmed();
        target.description = kernelHookJumpDescription({
            QStringLiteral("KTIMER/DPC"),
            kernelHookFormatAddress(entry.timerAddress),
            timerDpcColumnHeader(TimerDpcColumn::Routine) });
        return target;
    }
}

void KernelDock::initializeShadowSsdtTab()
{
    if (m_shadowSsdtPage == nullptr || m_shadowSsdtLayout != nullptr)
    {
        return;
    }

    m_shadowSsdtLayout = new QVBoxLayout(m_shadowSsdtPage);
    m_shadowSsdtLayout->setContentsMargins(4, 4, 4, 4);
    m_shadowSsdtLayout->setSpacing(6);

    m_shadowSsdtToolLayout = new QHBoxLayout();
    m_shadowSsdtToolLayout->setContentsMargins(0, 0, 0, 0);
    m_shadowSsdtToolLayout->setSpacing(6);

    m_refreshShadowSsdtButton = new QPushButton(QIcon(":/Icon/process_refresh.svg"), QString(), m_shadowSsdtPage);
    // 逐页引导目标：ShadowSSDT 刷新按钮。
    m_refreshShadowSsdtButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_shadow_ssdt_refresh"));
    m_refreshShadowSsdtButton->setToolTip(kernelText("kernel.hooks.shadow.toolbar.refresh.tooltip", QStringLiteral("刷新 SSSDT/Shadow SSDT 解析结果")));
    m_refreshShadowSsdtButton->setStyleSheet(kernelHookButtonStyle());
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshShadowSsdtButton);

    m_shadowSsdtFilterEdit = new QLineEdit(m_shadowSsdtPage);
    m_shadowSsdtFilterEdit->setPlaceholderText(kernelText("kernel.hooks.shadow.toolbar.filter.placeholder", QStringLiteral("按索引/服务名/模块/地址/比对结果筛选")));
    m_shadowSsdtFilterEdit->setClearButtonEnabled(true);
    ks::ui::StyleSearchField(m_shadowSsdtFilterEdit);

    m_shadowSsdtStatusLabel = new QLabel(kernelText("kernel.hooks.shadow.status.waiting", QStringLiteral("状态：等待刷新")), m_shadowSsdtPage);
    m_shadowSsdtStatusLabel->setStyleSheet(kernelHookStatusLabelStyle(KswordTheme::TextSecondaryHex()));
    // 状态包含五项计数，窄窗口下允许截短，不撑宽页面；完整内容写在悬停提示里。
    m_shadowSsdtStatusLabel->setMinimumWidth(120);

    m_shadowSsdtToolLayout->addWidget(m_refreshShadowSsdtButton, 0);
    m_shadowSsdtToolLayout->addWidget(m_shadowSsdtFilterEdit, 1);
    m_shadowSsdtToolLayout->addWidget(m_shadowSsdtStatusLabel, 0);
    ks::ui::NormalizeToolbarRow(m_shadowSsdtToolLayout);
    m_shadowSsdtLayout->addLayout(m_shadowSsdtToolLayout);

    // 刷新进度行：紧贴工具栏下方，默认隐藏不占位；按“读取影子服务表 → 比对磁盘基线 → 解析服务项”推进，
    // 最后一段按服务项计数。R0 查询中途无法停止，因此不提供取消。
    // 本页只放这一条进度行，刷新时通过 findPageProgressStrip(m_shadowSsdtPage) 取回。
    auto* shadowSsdtProgressStrip = new ks::ui::InlineProgressStrip(m_shadowSsdtPage);
    m_shadowSsdtLayout->addWidget(shadowSsdtProgressStrip);

    QSplitter* splitter = new QSplitter(Qt::Vertical, m_shadowSsdtPage);
    m_shadowSsdtLayout->addWidget(splitter, 1);

    m_shadowSsdtTable = new KernelResultTable(splitter);
    // 逐页引导目标：ShadowSSDT 服务条目表。
    m_shadowSsdtTable->setProperty("ks_tour_target", QStringLiteral("ks_kernel_shadow_ssdt_table"));
    m_shadowSsdtTable->preparationFailed = [this] {
        const QPointer<KernelDock> owner(this);
        m_shadowSsdtRefreshRunning.store(false);
        m_refreshShadowSsdtButton->setEnabled(true);
        if (owner) m_shadowSsdtStatusLabel->setText(ks::i18n::sourceText(QStringLiteral("后台任务发生异常。")));
    };
    // Shadow SSDT 是地址完整性现场，保留快照对比。
    ks::ui::SetTableActionBarMode(m_shadowSsdtTable, ks::ui::TableActionBarMode::Full);
    m_shadowSsdtTable->setColumnCount(static_cast<int>(ShadowSsdtColumn::Count));
    m_shadowSsdtTable->setHorizontalHeaderLabels(QStringList{
        shadowSsdtColumnHeader(ShadowSsdtColumn::Index),
        shadowSsdtColumnHeader(ShadowSsdtColumn::ServiceName),
        shadowSsdtColumnHeader(ShadowSsdtColumn::StubAddress),
        shadowSsdtColumnHeader(ShadowSsdtColumn::ServiceAddress),
        shadowSsdtColumnHeader(ShadowSsdtColumn::SlotAddress),
        shadowSsdtColumnHeader(ShadowSsdtColumn::Module),
        shadowSsdtColumnHeader(ShadowSsdtColumn::DiskComparison)
        });
    m_shadowSsdtTable->horizontalHeaderItem(static_cast<int>(ShadowSsdtColumn::DiskComparison))->setToolTip(kernelText(
        "kernel.ssdt.header.disk_compare.tooltip",
        QStringLiteral("比较槽位与磁盘映像指向的服务例程，筛选“不同”可只看改动项")));
    prepareTable(m_shadowSsdtTable);
    m_shadowSsdtTable->horizontalHeader()->setSectionResizeMode(static_cast<int>(ShadowSsdtColumn::ServiceName), QHeaderView::Stretch);

    m_shadowSsdtDetailEditor = new ks::ui::StructuredFieldView(splitter);

    m_shadowSsdtDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.hooks.shadow.detail.initial", QStringLiteral("请选择一条 SSSDT 记录查看详情。"))));

    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);

    ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_shadowSsdtTable, m_shadowSsdtDetailEditor, m_shadowSsdtPage);
    // 自适应详情：条件满足时 SSSDT 详情显示在主窗口右侧面板（标题“详情 · ShadowSSDT”），否则仍在下方折叠。
    ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
        m_shadowSsdtDetailEditor,
        QStringLiteral("kernel.io.shadow"),
        QStringLiteral("ShadowSSDT"));

    connect(m_refreshShadowSsdtButton, &QPushButton::clicked, this, [this]() {
        if (m_kernelActionOperations[3] && m_kernelActionOperations[3]->isBusy()) return;
        refreshShadowSsdtAsync();
    });
    auto* shadowSsdtFilterTimer = new QTimer(m_shadowSsdtFilterEdit);
    shadowSsdtFilterTimer->setSingleShot(true);
    shadowSsdtFilterTimer->setInterval(120);
    connect(m_shadowSsdtFilterEdit, &QLineEdit::textChanged, shadowSsdtFilterTimer,
        [shadowSsdtFilterTimer]() { shadowSsdtFilterTimer->start(); });
    connect(shadowSsdtFilterTimer, &QTimer::timeout, this, [this]() { rebuildShadowSsdtTable(); });
    connect(m_shadowSsdtTable->selectionModel(), &QItemSelectionModel::currentChanged, this, [this]() {
        showShadowSsdtDetailByCurrentRow();
    });
    connect(m_shadowSsdtTable, &QTableView::customContextMenuRequested, this, [this](const QPoint& position) {
        showShadowSsdtContextMenu(position);
    });
    // 双击行：只读打开该行服务例程的反汇编。本表原先双击没有任何作用；
    // 地址按双击当时的行冻结，行与快照对不上时什么都不做。
    connect(m_shadowSsdtTable, &QTableView::doubleClicked, this, [this](const QModelIndex& index) {
        if (m_shadowSsdtTable == nullptr || !index.isValid())
        {
            return;
        }
        ks::ui::OpenKernelAddressDisassembly(
            this,
            shadowSsdtJumpTargetForRow(m_shadowSsdtTable, m_shadowSsdtRows, index.row()));
    });
}

void KernelDock::initializeInlineHookTab()
{
    if (m_inlineHookPage == nullptr || m_inlineHookLayout != nullptr)
    {
        return;
    }

    m_inlineHookLayout = new QVBoxLayout(m_inlineHookPage);
    m_inlineHookLayout->setContentsMargins(4, 4, 4, 4);
    m_inlineHookLayout->setSpacing(6);

    m_inlineHookToolLayout = new QHBoxLayout();
    m_inlineHookToolLayout->setContentsMargins(0, 0, 0, 0);
    m_inlineHookToolLayout->setSpacing(6);

    m_refreshInlineHookButton = new QPushButton(QIcon(":/Icon/process_refresh.svg"), QString(), m_inlineHookPage);
    // 逐页引导目标：Inline Hook 开始扫描按钮。
    m_refreshInlineHookButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_inline_hook_scan"));
    m_refreshInlineHookButton->setToolTip(kernelText("kernel.hooks.inline.toolbar.scan.tooltip", QStringLiteral("扫描内核模块导出函数 Inline Hook")));
    m_refreshInlineHookButton->setStyleSheet(kernelHookButtonStyle());
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshInlineHookButton);

    m_patchInlineHookButton = new QPushButton(QIcon(":/Icon/process_terminate.svg"), kernelText("kernel.hooks.inline.toolbar.patch", QStringLiteral("NOP 覆盖选中")), m_inlineHookPage);
    // 逐页引导目标：NOP 覆盖按钮。
    m_patchInlineHookButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_inline_hook_patch"));
    m_patchInlineHookButton->setToolTip(kernelText("kernel.hooks.inline.toolbar.patch.tooltip", QStringLiteral("把选中函数开头的补丁字节写成 NOP，不还原原始指令，可能蓝屏")));
    m_patchInlineHookButton->setStyleSheet(kernelHookButtonStyle());

    m_inlineHookModuleEdit = new QLineEdit(m_inlineHookPage);
    // 逐页引导目标：Inline Hook 扫描范围（模块名）输入框。
    m_inlineHookModuleEdit->setProperty("ks_tour_target", QStringLiteral("ks_kernel_inline_hook_module"));
    m_inlineHookModuleEdit->setPlaceholderText(kernelText("kernel.hooks.inline.toolbar.module.placeholder", QStringLiteral("模块过滤，如 ntoskrnl.exe / win32k.sys（留空扫描全部）")));
    m_inlineHookModuleEdit->setClearButtonEnabled(true);
    ks::ui::StyleSearchField(m_inlineHookModuleEdit);

    m_inlineHookFilterEdit = new QLineEdit(m_inlineHookPage);
    m_inlineHookFilterEdit->setPlaceholderText(kernelText("kernel.hooks.inline.toolbar.filter.placeholder", QStringLiteral("本地筛选：模块/函数/地址/类型/状态/字节")));
    m_inlineHookFilterEdit->setClearButtonEnabled(true);
    ks::ui::StyleSearchField(m_inlineHookFilterEdit);

    m_inlineHookIncludeCombo = new QComboBox(m_inlineHookPage);
    // 返回范围选择与相邻模块筛选保持一致的输入层次。
    ks::ui::StylePrimaryCombo(m_inlineHookIncludeCombo);
    m_inlineHookIncludeCombo->addItem(kernelText("kernel.hooks.inline.combo.suspicious_only", QStringLiteral("仅可疑外跳")), QVariant::fromValue<qulonglong>(0ULL));
    m_inlineHookIncludeCombo->addItem(kernelText("kernel.hooks.inline.combo.suspicious_internal", QStringLiteral("可疑 + 模块内跳转")), QVariant::fromValue<qulonglong>(KSWORD_ARK_KERNEL_SCAN_FLAG_INCLUDE_INTERNAL));
    m_inlineHookIncludeCombo->addItem(kernelText("kernel.hooks.inline.combo.include_clean", QStringLiteral("包含干净项")), QVariant::fromValue<qulonglong>(KSWORD_ARK_KERNEL_SCAN_FLAG_INCLUDE_INTERNAL | KSWORD_ARK_KERNEL_SCAN_FLAG_INCLUDE_CLEAN));
    m_inlineHookIncludeCombo->setToolTip(kernelText("kernel.hooks.inline.combo.tooltip", QStringLiteral("控制 R0 扫描结果返回范围，包含干净项会明显增多")));

    // 采集状态不再放工具栏：由页底摘要行显示（KernelDock.HookVerdict.cpp）。
    m_inlineHookToolLayout->addWidget(m_refreshInlineHookButton, 0);
    m_inlineHookToolLayout->addWidget(m_patchInlineHookButton, 0);
    m_inlineHookToolLayout->addWidget(m_inlineHookModuleEdit, 2);
    m_inlineHookToolLayout->addWidget(m_inlineHookFilterEdit, 2);
    m_inlineHookToolLayout->addWidget(m_inlineHookIncludeCombo, 0);
    // “加载驱动”入口：默认隐藏，驱动没有运行时出现在行尾，驱动启动后自动重新扫描；须在统一度量之前加入。
    KernelDockVerdictAccess::addDriverStartButton(*this, KernelVerdictPage::InlineHook, m_inlineHookToolLayout);
    ks::ui::NormalizeToolbarRow(m_inlineHookToolLayout);
    m_inlineHookLayout->addLayout(m_inlineHookToolLayout);

    // 扫描进度行：紧贴工具栏下方，默认隐藏不占位；R0 扫描阶段为忙碌滑块，磁盘基线比对阶段按条目计数。
    // 本页只放这一条进度行，扫描时通过 findPageProgressStrip(m_inlineHookPage) 取回。
    auto* inlineHookProgressStrip = new ks::ui::InlineProgressStrip(m_inlineHookPage);
    m_inlineHookLayout->addWidget(inlineHookProgressStrip);

    QSplitter* splitter = new QSplitter(Qt::Vertical, m_inlineHookPage);
    m_inlineHookLayout->addWidget(splitter, 1);

    m_inlineHookTable = new KernelResultTable(splitter);
    m_inlineHookTable->preparationFailed = [this] {
        const QPointer<KernelDock> owner(this);
        m_inlineHookRefreshRunning.store(false);
        m_refreshInlineHookButton->setEnabled(true);
        if (owner) KernelDockVerdictAccess::markFailed(*this, KernelVerdictPage::InlineHook, ks::i18n::sourceText(QStringLiteral("后台任务发生异常。")));
    };
    // 代码字节及目标跳转变化需要保留完整扫描快照。
    ks::ui::SetTableActionBarMode(m_inlineHookTable, ks::ui::TableActionBarMode::Full);
    m_inlineHookTable->setColumnCount(static_cast<int>(InlineHookColumn::Count));
    m_inlineHookTable->setHorizontalHeaderLabels(QStringList{
        inlineHookColumnHeader(InlineHookColumn::Module),
        inlineHookColumnHeader(InlineHookColumn::Function),
        inlineHookColumnHeader(InlineHookColumn::FunctionAddress),
        inlineHookColumnHeader(InlineHookColumn::HookType),
        inlineHookColumnHeader(InlineHookColumn::TargetAddress),
        inlineHookColumnHeader(InlineHookColumn::TargetModule),
        inlineHookColumnHeader(InlineHookColumn::Status),
        inlineHookColumnHeader(InlineHookColumn::CurrentBytes),
        inlineHookColumnHeader(InlineHookColumn::DiskBytes),
        inlineHookColumnHeader(InlineHookColumn::DiskDiff),
        inlineHookColumnHeader(InlineHookColumn::Verdict)
        });
    prepareTable(m_inlineHookTable);
    m_inlineHookTable->horizontalHeader()->setSectionResizeMode(static_cast<int>(InlineHookColumn::Function), QHeaderView::Stretch);

    m_inlineHookDetailEditor = new ks::ui::StructuredFieldView(splitter);

    m_inlineHookDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.hooks.inline.detail.initial", QStringLiteral("请选择一条 Inline Hook 记录查看详情。"))));

    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);

    ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_inlineHookTable, m_inlineHookDetailEditor, m_inlineHookPage);
    // 自适应详情：条件满足时 Inline Hook 详情显示在主窗口右侧面板（标题“详情 · Inline Hook”），否则仍在下方折叠。
    ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
        m_inlineHookDetailEditor,
        QStringLiteral("kernel.audit.inline"),
        QStringLiteral("Inline Hook"));

    connect(m_refreshInlineHookButton, &QPushButton::clicked, this, [this]() {
        if (m_kernelActionOperations[4] && (m_kernelActionOperations[4]->isBusy()
            || m_kernelActionOperations[4]->property("kernel_hook_action_confirming").toBool())) return;
        refreshInlineHooksAsync();
    });
    connect(m_patchInlineHookButton, &QPushButton::clicked, this, [this]() {
        patchSelectedInlineHookWithNop();
    });
    auto* inlineHookFilterTimer = new QTimer(m_inlineHookFilterEdit);
    inlineHookFilterTimer->setSingleShot(true);
    inlineHookFilterTimer->setInterval(120);
    connect(m_inlineHookFilterEdit, &QLineEdit::textChanged, inlineHookFilterTimer,
        [inlineHookFilterTimer]() { inlineHookFilterTimer->start(); });
    connect(inlineHookFilterTimer, &QTimer::timeout, this, [this]() { rebuildInlineHookTable(); });
    connect(m_inlineHookTable->selectionModel(), &QItemSelectionModel::currentChanged, this, [this]() {
        showInlineHookDetailByCurrentRow();
    });
    connect(m_inlineHookTable, &QTableView::customContextMenuRequested, this, [this](const QPoint& position) {
        showInlineHookContextMenu(position);
    });
    // 双击行：只读打开跳转目标的反汇编（没有跳转目标时打开函数入口）。本表原先双击没有任何作用；
    // 地址按双击当时的行冻结，行与快照对不上时什么都不做。
    connect(m_inlineHookTable, &QTableView::doubleClicked, this, [this](const QModelIndex& index) {
        if (m_inlineHookTable == nullptr || !index.isValid())
        {
            return;
        }
        ks::ui::OpenKernelAddressDisassembly(
            this,
            inlineHookJumpPlanForRow(m_inlineHookTable, m_inlineHookRows, index.row()).primary);
    });
    // 统一列表骨架：判定列、筛选标签、说明条与摘要行；须在首次扫描（第一次 prepare）之前接入。
    KernelDockVerdictAccess::initializeInlineHookPage(*this, static_cast<int>(InlineHookColumn::Verdict));
}

void KernelDock::initializeIatEatHookTab()
{
    if (m_iatEatHookPage == nullptr || m_iatEatHookLayout != nullptr)
    {
        return;
    }

    m_iatEatHookLayout = new QVBoxLayout(m_iatEatHookPage);
    m_iatEatHookLayout->setContentsMargins(4, 4, 4, 4);
    m_iatEatHookLayout->setSpacing(6);

    m_iatEatHookToolLayout = new QHBoxLayout();
    m_iatEatHookToolLayout->setContentsMargins(0, 0, 0, 0);
    m_iatEatHookToolLayout->setSpacing(6);

    m_refreshIatEatHookButton = new QPushButton(QIcon(":/Icon/process_refresh.svg"), QString(), m_iatEatHookPage);
    // 逐页引导目标：IAT/EAT 开始扫描按钮。
    m_refreshIatEatHookButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_iat_eat_scan"));
    m_refreshIatEatHookButton->setToolTip(kernelText("kernel.hooks.iat.toolbar.scan.tooltip", QStringLiteral("扫描内核模块 IAT/EAT Hook")));
    m_refreshIatEatHookButton->setStyleSheet(kernelHookButtonStyle());
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshIatEatHookButton);

    m_iatEatHookModuleEdit = new QLineEdit(m_iatEatHookPage);
    m_iatEatHookModuleEdit->setPlaceholderText(kernelText("kernel.hooks.iat.toolbar.module.placeholder", QStringLiteral("模块过滤，如 ntoskrnl.exe / fltmgr.sys（留空扫描全部）")));
    m_iatEatHookModuleEdit->setClearButtonEnabled(true);
    ks::ui::StyleSearchField(m_iatEatHookModuleEdit);

    m_iatEatHookFilterEdit = new QLineEdit(m_iatEatHookPage);
    m_iatEatHookFilterEdit->setPlaceholderText(kernelText("kernel.hooks.iat.toolbar.filter.placeholder", QStringLiteral("本地筛选：类别/模块/导入模块/函数/地址/状态")));
    m_iatEatHookFilterEdit->setClearButtonEnabled(true);
    ks::ui::StyleSearchField(m_iatEatHookFilterEdit);

    m_iatEatHookIncludeCombo = new QComboBox(m_iatEatHookPage);
    // 逐页引导目标：IAT/EAT 检查范围下拉框。
    m_iatEatHookIncludeCombo->setProperty("ks_tour_target", QStringLiteral("ks_kernel_iat_eat_scope"));
    ks::ui::StylePrimaryCombo(m_iatEatHookIncludeCombo);
    m_iatEatHookIncludeCombo->addItem(kernelText("kernel.hooks.iat.combo.suspicious_both", QStringLiteral("IAT + EAT 可疑项")), QVariant::fromValue<qulonglong>(KSWORD_ARK_KERNEL_SCAN_FLAG_INCLUDE_IMPORTS | KSWORD_ARK_KERNEL_SCAN_FLAG_INCLUDE_EXPORTS));
    m_iatEatHookIncludeCombo->addItem(kernelText("kernel.hooks.iat.combo.suspicious_iat", QStringLiteral("仅 IAT 可疑项")), QVariant::fromValue<qulonglong>(KSWORD_ARK_KERNEL_SCAN_FLAG_INCLUDE_IMPORTS));
    m_iatEatHookIncludeCombo->addItem(kernelText("kernel.hooks.iat.combo.suspicious_eat", QStringLiteral("仅 EAT 可疑项")), QVariant::fromValue<qulonglong>(KSWORD_ARK_KERNEL_SCAN_FLAG_INCLUDE_EXPORTS));
    m_iatEatHookIncludeCombo->addItem(kernelText("kernel.hooks.iat.combo.include_clean", QStringLiteral("IAT + EAT + 干净项")), QVariant::fromValue<qulonglong>(KSWORD_ARK_KERNEL_SCAN_FLAG_INCLUDE_IMPORTS | KSWORD_ARK_KERNEL_SCAN_FLAG_INCLUDE_EXPORTS | KSWORD_ARK_KERNEL_SCAN_FLAG_INCLUDE_CLEAN));
    m_iatEatHookIncludeCombo->setToolTip(kernelText("kernel.hooks.iat.combo.tooltip", QStringLiteral("控制 R0 扫描 IAT/EAT 范围，包含干净项会明显增多")));

    // 采集状态不再放工具栏：由页底摘要行显示（KernelDock.HookVerdict.cpp）。
    m_iatEatHookToolLayout->addWidget(m_refreshIatEatHookButton, 0);
    m_iatEatHookToolLayout->addWidget(m_iatEatHookModuleEdit, 2);
    m_iatEatHookToolLayout->addWidget(m_iatEatHookFilterEdit, 2);
    m_iatEatHookToolLayout->addWidget(m_iatEatHookIncludeCombo, 0);
    // “加载驱动”入口：默认隐藏，驱动没有运行时出现在行尾，驱动启动后自动重新扫描；须在统一度量之前加入。
    KernelDockVerdictAccess::addDriverStartButton(*this, KernelVerdictPage::IatEatHook, m_iatEatHookToolLayout);
    ks::ui::NormalizeToolbarRow(m_iatEatHookToolLayout);
    m_iatEatHookLayout->addLayout(m_iatEatHookToolLayout);

    // 扫描进度行：紧贴工具栏下方，默认隐藏不占位；R0 扫描阶段为忙碌滑块，整理结果阶段按条目计数。
    // 单次 R0 扫描中途无法停止，因此不提供取消；扫描时通过 findPageProgressStrip(m_iatEatHookPage) 取回。
    auto* iatEatHookProgressStrip = new ks::ui::InlineProgressStrip(m_iatEatHookPage);
    m_iatEatHookLayout->addWidget(iatEatHookProgressStrip);

    QSplitter* splitter = new QSplitter(Qt::Vertical, m_iatEatHookPage);
    m_iatEatHookLayout->addWidget(splitter, 1);

    m_iatEatHookTable = new KernelResultTable(splitter);
    m_iatEatHookTable->preparationFailed = [this] {
        const QPointer<KernelDock> owner(this);
        m_iatEatHookRefreshRunning.store(false);
        m_refreshIatEatHookButton->setEnabled(true);
        if (owner) KernelDockVerdictAccess::markFailed(*this, KernelVerdictPage::IatEatHook, ks::i18n::sourceText(QStringLiteral("后台任务发生异常。")));
    };
    // 导入/导出目标地址需要对比多次扫描，保留完整工具条。
    ks::ui::SetTableActionBarMode(m_iatEatHookTable, ks::ui::TableActionBarMode::Full);
    m_iatEatHookTable->setColumnCount(static_cast<int>(IatEatHookColumn::Count));
    m_iatEatHookTable->setHorizontalHeaderLabels(QStringList{
        iatEatColumnHeader(IatEatHookColumn::Class),
        iatEatColumnHeader(IatEatHookColumn::Module),
        iatEatColumnHeader(IatEatHookColumn::ImportModule),
        iatEatColumnHeader(IatEatHookColumn::Function),
        iatEatColumnHeader(IatEatHookColumn::ThunkAddress),
        iatEatColumnHeader(IatEatHookColumn::CurrentTarget),
        iatEatColumnHeader(IatEatHookColumn::ExpectedTarget),
        iatEatColumnHeader(IatEatHookColumn::TargetModule),
        iatEatColumnHeader(IatEatHookColumn::Status),
        iatEatColumnHeader(IatEatHookColumn::Verdict)
        });
    prepareTable(m_iatEatHookTable);
    m_iatEatHookTable->horizontalHeader()->setSectionResizeMode(static_cast<int>(IatEatHookColumn::Function), QHeaderView::Stretch);

    m_iatEatHookDetailEditor = new ks::ui::StructuredFieldView(splitter);

    m_iatEatHookDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.hooks.iat.detail.initial", QStringLiteral("请选择一条 IAT/EAT 记录查看详情。"))));

    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);

    ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_iatEatHookTable, m_iatEatHookDetailEditor, m_iatEatHookPage);
    // 自适应详情：条件满足时 IAT/EAT 详情显示在主窗口右侧面板（标题“详情 · IAT/EAT”），否则仍在下方折叠。
    ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
        m_iatEatHookDetailEditor,
        QStringLiteral("kernel.audit.iat"),
        QStringLiteral("IAT/EAT"));

    connect(m_refreshIatEatHookButton, &QPushButton::clicked, this, [this]() {
        refreshIatEatHooksAsync();
    });
    auto* iatEatHookFilterTimer = new QTimer(m_iatEatHookFilterEdit);
    iatEatHookFilterTimer->setSingleShot(true);
    iatEatHookFilterTimer->setInterval(120);
    connect(m_iatEatHookFilterEdit, &QLineEdit::textChanged, iatEatHookFilterTimer,
        [iatEatHookFilterTimer]() { iatEatHookFilterTimer->start(); });
    connect(iatEatHookFilterTimer, &QTimer::timeout, this, [this]() { rebuildIatEatHookTable(); });
    connect(m_iatEatHookTable->selectionModel(), &QItemSelectionModel::currentChanged, this, [this]() {
        showIatEatHookDetailByCurrentRow();
    });
    connect(m_iatEatHookTable, &QTableView::customContextMenuRequested, this, [this](const QPoint& position) {
        showIatEatHookContextMenu(position);
    });
    // 双击行：只读打开指针当前目标的反汇编。本表原先双击没有任何作用；
    // 地址按双击当时的行冻结，行与快照对不上时什么都不做。
    connect(m_iatEatHookTable, &QTableView::doubleClicked, this, [this](const QModelIndex& index) {
        if (m_iatEatHookTable == nullptr || !index.isValid())
        {
            return;
        }
        ks::ui::OpenKernelAddressDisassembly(
            this,
            iatEatHookJumpTargetForRow(m_iatEatHookTable, m_iatEatHookRows, index.row()));
    });
    // 统一列表骨架：判定列、筛选标签、说明条与摘要行；须在首次扫描（第一次 prepare）之前接入。
    KernelDockVerdictAccess::initializeIatEatHookPage(*this, static_cast<int>(IatEatHookColumn::Verdict));
}

void KernelDock::initializeTimerDpcTab()
{
    if (m_timerDpcPage == nullptr || m_timerDpcLayout != nullptr)
    {
        return;
    }

    m_timerDpcLayout = new QVBoxLayout(m_timerDpcPage);
    m_timerDpcLayout->setContentsMargins(4, 4, 4, 4);
    m_timerDpcLayout->setSpacing(6);
    m_timerDpcToolLayout = new QHBoxLayout();
    m_timerDpcToolLayout->setContentsMargins(0, 0, 0, 0);
    m_timerDpcToolLayout->setSpacing(6);

    m_refreshTimerDpcButton = new QPushButton(QIcon(":/Icon/process_refresh.svg"), QString(), m_timerDpcPage);
    // 逐页引导目标：定时器/DPC 刷新按钮。
    m_refreshTimerDpcButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_timer_dpc_refresh"));
    m_refreshTimerDpcButton->setToolTip(kernelText("kernel.timer_dpc.refresh.tooltip", QStringLiteral("刷新每 CPU KTIMER/KDPC 快照")));
    m_refreshTimerDpcButton->setStyleSheet(kernelHookButtonStyle());
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshTimerDpcButton);

    m_timerDpcFilterEdit = new QLineEdit(m_timerDpcPage);
    m_timerDpcFilterEdit->setPlaceholderText(kernelText("kernel.timer_dpc.filter.placeholder", QStringLiteral("筛选 CPU/Bucket/Timer/DPC/例程/模块/状态")));
    m_timerDpcFilterEdit->setClearButtonEnabled(true);
    ks::ui::StyleSearchField(m_timerDpcFilterEdit);

    m_timerDpcStatusLabel = new QLabel(kernelText("kernel.timer_dpc.status.waiting", QStringLiteral("状态：等待刷新")), m_timerDpcPage);
    m_timerDpcStatusLabel->setStyleSheet(kernelHookStatusLabelStyle(KswordTheme::TextSecondaryHex()));

    m_timerDpcToolLayout->addWidget(m_refreshTimerDpcButton, 0);
    m_timerDpcToolLayout->addWidget(m_timerDpcFilterEdit, 1);
    m_timerDpcToolLayout->addWidget(m_timerDpcStatusLabel, 0);
    ks::ui::NormalizeToolbarRow(m_timerDpcToolLayout);
    m_timerDpcLayout->addLayout(m_timerDpcToolLayout);

    // 刷新进度行：紧贴工具栏下方，默认隐藏不占位；先加载动态偏移，再遍历定时器并按条目解析所属模块。
    // R0 遍历中途无法停止，因此不提供取消；刷新时通过 findPageProgressStrip(m_timerDpcPage) 取回。
    auto* timerDpcProgressStrip = new ks::ui::InlineProgressStrip(m_timerDpcPage);
    m_timerDpcLayout->addWidget(timerDpcProgressStrip);

    QSplitter* splitter = new QSplitter(Qt::Vertical, m_timerDpcPage);
    m_timerDpcLayout->addWidget(splitter, 1);
    m_timerDpcTable = new KernelResultTable(splitter);
    m_timerDpcTable->preparationFailed = [this] {
        const QPointer<KernelDock> owner(this);
        m_timerDpcRefreshRunning.store(false);
        m_refreshTimerDpcButton->setEnabled(true);
        if (owner) m_timerDpcStatusLabel->setText(ks::i18n::sourceText(QStringLiteral("后台任务发生异常。")));
    };
    // 每 CPU 定时器/DPC 是动态现场，保留完整快照比较。
    ks::ui::SetTableActionBarMode(m_timerDpcTable, ks::ui::TableActionBarMode::Full);
    m_timerDpcTable->setColumnCount(static_cast<int>(TimerDpcColumn::Count));
    QStringList headers;
    for (int column = 0; column < static_cast<int>(TimerDpcColumn::Count); ++column)
    {
        headers.push_back(timerDpcColumnHeader(static_cast<TimerDpcColumn>(column)));
    }
    m_timerDpcTable->setHorizontalHeaderLabels(headers);
    prepareTable(m_timerDpcTable);
    m_timerDpcTable->horizontalHeader()->setSectionResizeMode(static_cast<int>(TimerDpcColumn::Module), QHeaderView::Stretch);

    m_timerDpcDetailEditor = new ks::ui::StructuredFieldView(splitter);

    m_timerDpcDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.timer_dpc.detail.initial", QStringLiteral("请选择一条 KTIMER/DPC 记录查看详情。"))));
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);

    ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_timerDpcTable, m_timerDpcDetailEditor, m_timerDpcPage);
    // 自适应详情：条件满足时定时器详情显示在主窗口右侧面板（标题“详情 · 定时器/DPC”），否则仍在下方折叠。
    ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
        m_timerDpcDetailEditor,
        QStringLiteral("kernel.timers"),
        QStringLiteral("定时器/DPC"));

    connect(m_refreshTimerDpcButton, &QPushButton::clicked, this, [this]() { refreshTimerDpcAfterDynDataAsync(); });
    auto* timerDpcFilterTimer = new QTimer(m_timerDpcFilterEdit);
    timerDpcFilterTimer->setSingleShot(true);
    timerDpcFilterTimer->setInterval(120);
    connect(m_timerDpcFilterEdit, &QLineEdit::textChanged, timerDpcFilterTimer,
        [timerDpcFilterTimer]() { timerDpcFilterTimer->start(); });
    connect(timerDpcFilterTimer, &QTimer::timeout, this, [this]() { rebuildTimerDpcTable(); });
    connect(m_timerDpcTable->selectionModel(), &QItemSelectionModel::currentChanged, this, [this]() { showTimerDpcDetailByCurrentRow(); });
    connect(m_timerDpcTable, &QTableView::customContextMenuRequested, this, [this](const QPoint& position) { showTimerDpcContextMenu(position); });
    // 双击行：只读打开该行 DPC 例程的反汇编。本表原先双击没有任何作用；
    // 地址按双击当时的行冻结，没有例程或行与快照对不上时什么都不做。
    connect(m_timerDpcTable, &QTableView::doubleClicked, this, [this](const QModelIndex& index) {
        if (m_timerDpcTable == nullptr || !index.isValid())
        {
            return;
        }
        ks::ui::OpenKernelAddressDisassembly(
            this,
            timerDpcJumpTargetForRow(m_timerDpcTable, m_timerDpcRows, index.row()));
    });
}

void KernelDock::refreshShadowSsdtAsync()
{
    if (m_shadowSsdtRefreshRunning.exchange(true))
    {
        return;
    }

    if (m_refreshShadowSsdtButton != nullptr)
    {
        m_refreshShadowSsdtButton->setEnabled(false);
    }
    if (m_shadowSsdtStatusLabel != nullptr)
    {
        m_shadowSsdtStatusLabel->setText(kernelText("kernel.hooks.shadow.status.parsing", QStringLiteral("状态：SSSDT 解析中...")));
        m_shadowSsdtStatusLabel->setStyleSheet(kernelHookStatusLabelStyle(KswordTheme::PrimaryBlueHex));
        // 清除上一轮汇总的悬停提示，解析失败时不留下旧计数。
        m_shadowSsdtStatusLabel->setToolTip(QString());
    }

    // 页内进度：第 1 阶段 R0 读取总量未知（忙碌滑块），第 2 阶段比对服务表磁盘基线，第 3 阶段按服务项计数。
    // shadowSsdtProgressStrip：本页唯一的进度行；页面尚未构建时为空，后续调用全部安全忽略。
    ks::ui::InlineProgressStrip* const shadowSsdtProgressStrip =
        ksword::kernel_progress::findPageProgressStrip(m_shadowSsdtPage);
    // shadowSsdtProgressGeneration：本轮代次，结果回到 UI 线程时只结束属于本轮的进度行。
    const std::uint64_t shadowSsdtProgressGeneration = ksword::kernel_progress::beginStripRun(
        shadowSsdtProgressStrip,
        QStringLiteral("正在读取影子服务表"),
        0);
    // shadowSsdtProgressRelay：工作线程侧节流投递器，分 3 个阶段，按值移入工作线程。
    ksword::kernel_progress::ThrottledProgressRelay shadowSsdtProgressRelay(
        shadowSsdtProgressStrip,
        shadowSsdtProgressGeneration,
        3);

    QPointer<KernelDock> guardThis(this);
    std::thread([guardThis, shadowSsdtProgressRelay, shadowSsdtProgressGeneration]() mutable {
        std::vector<KernelSsdtEntry> resultRows;
        QString errorText;
        std::uint32_t totalCount = 0U;
        std::uint32_t returnedCount = 0U;
        bool success = false;

        // 第 1 阶段：一次 R0 查询解析全部 SSSDT stub，期间没有可报告的计数。
        shadowSsdtProgressRelay.report(0, 0, QStringLiteral("正在读取影子服务表"), 0);
        const ksword::ark::DriverClient driverClient;
        const ksword::ark::SsdtEnumResult enumResult = driverClient.enumerateShadowSsdt(
            KSWORD_ARK_ENUM_SSDT_FLAG_INCLUDE_UNRESOLVED);
        success = enumResult.io.ok;
        if (success)
        {
            totalCount = enumResult.totalCount;
            returnedCount = enumResult.returnedCount;
            std::uint32_t tableEntrySize = 0U;
            for (const ksword::ark::SsdtEntry& entry : enumResult.entries)
            {
                if (entry.tableEntrySize != 0U)
                {
                    tableEntrySize = entry.tableEntrySize;
                    break;
                }
            }
            // 第 2 阶段：把服务表区间与磁盘映像基线比对，涉及磁盘读取。
            shadowSsdtProgressRelay.report(0, 0, QStringLiteral("正在比对磁盘基线"), 1);
            ks::kernel::CleanImageBaselineResult tableBaseline;
            if (enumResult.serviceTableBase != 0U
                && enumResult.serviceCountFromTable != 0U
                && tableEntrySize != 0U
                && tableEntrySize <= sizeof(std::uint64_t)
                && static_cast<std::uint64_t>(
                    enumResult.serviceCountFromTable)
                    * tableEntrySize <= 64U * 1024U)
            {
                tableBaseline =
                    ks::kernel::KernelCleanImageBaseline::compareAddress(
                        enumResult.serviceTableBase,
                        enumResult.serviceCountFromTable
                            * tableEntrySize);
            }
            // 第 3 阶段：逐项整理服务名、模块与基线结论，进度按已处理条目数 / 返回条目总数显示。
            // serviceTotal：本阶段总量，即 R0 返回的服务项数。
            const qint64 serviceTotal = static_cast<qint64>(enumResult.entries.size());
            shadowSsdtProgressRelay.report(0, serviceTotal, QStringLiteral("正在解析服务项"), 2);
            resultRows.reserve(enumResult.entries.size());
            for (const ksword::ark::SsdtEntry& sourceEntry : enumResult.entries)
            {
                resultRows.push_back(convertShadowSsdtEntry(
                    sourceEntry,
                    enumResult,
                    tableBaseline));
                shadowSsdtProgressRelay.report(
                    static_cast<qint64>(resultRows.size()),
                    serviceTotal,
                    QStringLiteral("正在解析服务项"),
                    2);
            }
            // 磁盘上的服务表可能保存映像内偏移，全部行就绪后按映像加载基址统一换算比对结论。
            resolveSsdtDiskComparison(resultRows, tableBaseline.moduleBase);
            std::sort(resultRows.begin(), resultRows.end(), [](const KernelSsdtEntry& left, const KernelSsdtEntry& right) {
                if (left.indexResolved != right.indexResolved)
                {
                    return left.indexResolved && !right.indexResolved;
                }
                if (left.serviceIndex != right.serviceIndex)
                {
                    return left.serviceIndex < right.serviceIndex;
                }
                return QString::compare(left.serviceNameText, right.serviceNameText, Qt::CaseInsensitive) < 0;
            });
        }
        else
        {
            errorText = kernelText("kernel.hooks.shadow.error.io", QStringLiteral("SSSDT 解析 IOCTL 调用失败。\nWin32=%1\n详情=%2"))
                .arg(enumResult.io.win32Error)
                .arg(friendlyKernelHookIoMessage(enumResult.io.message));
        }

        QMetaObject::invokeMethod(guardThis, [guardThis, success, errorText, totalCount, returnedCount, shadowSsdtProgressGeneration, resultRows = std::move(resultRows)]() mutable {
            // 结果（成功或失败）已回到 UI 线程：结束本轮进度行，后续只剩表格提交。
            if (guardThis != nullptr)
            {
                ksword::kernel_progress::finishStripRun(
                    ksword::kernel_progress::findPageProgressStrip(guardThis->m_shadowSsdtPage),
                    shadowSsdtProgressGeneration);
            }
            const auto deferredRows =
                std::make_shared<std::vector<KernelSsdtEntry>>(std::move(resultRows));
            auto commitResult = [guardThis, success, errorText, totalCount, returnedCount, deferredRows]() mutable
            {
            std::vector<KernelSsdtEntry>& resultRows = *deferredRows;
            if (guardThis == nullptr)
            {
                return;
            }

            if (!success)
            {
                guardThis->m_shadowSsdtRefreshRunning.store(false);
                if (guardThis->m_refreshShadowSsdtButton != nullptr)
                {
                    guardThis->m_refreshShadowSsdtButton->setEnabled(
                        !guardThis->m_kernelActionOperations[3] || !guardThis->m_kernelActionOperations[3]->isBusy());
                }
                guardThis->m_shadowSsdtStatusLabel->setText(kernelText("kernel.hooks.shadow.status.failed", QStringLiteral("状态：解析失败")));
                guardThis->m_shadowSsdtStatusLabel->setStyleSheet(kernelHookStatusLabelStyle(KswordTheme::ErrorHex()));
                guardThis->m_shadowSsdtDetailEditor->setDocument(ks::ui::FieldDocument{}.note(errorText));
                return;
            }

            guardThis->m_shadowSsdtRows = std::move(resultRows);
            guardThis->rebuildShadowSsdtTable(true, [=]() {
                if (!guardThis) return;
                guardThis->m_shadowSsdtRefreshRunning.store(false);
                if (guardThis->m_refreshShadowSsdtButton != nullptr)
                {
                    guardThis->m_refreshShadowSsdtButton->setEnabled(
                        !guardThis->m_kernelActionOperations[3] || !guardThis->m_kernelActionOperations[3]->isBusy());
                }

                // comparison：与磁盘不同、无法比对的行数；无法比对的行单独计数，不算作一致。
                const SsdtDiskComparisonCounts comparison = countSsdtDiskComparison(guardThis->m_shadowSsdtRows);
                // summaryText：状态栏汇总，同时写入悬停提示，窄窗口截短后仍可查看完整计数。
                const QString summaryText =
                    kernelText("kernel.hooks.shadow.status.summary", QStringLiteral("状态：已解析 %1/%2 项，显示 %3 项，与磁盘不同 %4 项，无法比对 %5 项"))
                    .arg(returnedCount)
                    .arg(totalCount)
                    .arg(guardThis->m_shadowSsdtRows.size())
                    .arg(comparison.differing)
                    .arg(comparison.unavailable);
                guardThis->m_shadowSsdtStatusLabel->setText(summaryText);
                guardThis->m_shadowSsdtStatusLabel->setToolTip(summaryText);
                // allMatched：每一行都与磁盘一致，此时才使用成功色。
                const bool allMatched = comparison.differing == 0U && comparison.unavailable == 0U;
                guardThis->m_shadowSsdtStatusLabel->setStyleSheet(
                    kernelHookStatusLabelStyle(allMatched ? KswordTheme::SuccessHex() : KswordTheme::WarningHex()));

                const int firstVisibleRow = guardThis->firstKernelResultRow(guardThis->m_shadowSsdtTable);
                if (firstVisibleRow >= 0)
                {
                    guardThis->m_shadowSsdtTable->setCurrentCell(firstVisibleRow, 0);
                }
                else
                {
                    guardThis->m_shadowSsdtDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.hooks.shadow.empty", QStringLiteral("当前环境未返回 SSSDT stub 解析结果。"))));
                }
            });
            };

            if (guardThis == nullptr)
            {
                return;
            }
            if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
                guardThis.data(),
                QStringLiteral("kernel-shadow-ssdt-snapshot-apply"),
                { guardThis->m_shadowSsdtTable },
                commitResult))
            {
                return;
            }
            commitResult();
        }, Qt::QueuedConnection);
    }).detach();
}

void KernelDock::refreshInlineHooksAsync()
{
    if (m_inlineHookRefreshRunning.exchange(true))
    {
        return;
    }

    if (m_refreshInlineHookButton != nullptr)
    {
        m_refreshInlineHookButton->setEnabled(false);
    }
    if (m_patchInlineHookButton) m_patchInlineHookButton->setEnabled(false);
    // 摘要行显示“正在采集”并开始计时；阶段细节由页内进度行显示。
    KernelDockVerdictAccess::markCollecting(*this, KernelVerdictPage::InlineHook);

    const unsigned long flags = m_inlineHookIncludeCombo != nullptr
        ? static_cast<unsigned long>(m_inlineHookIncludeCombo->currentData().toULongLong())
        : 0UL;
    const QString moduleFilterText = m_inlineHookModuleEdit != nullptr
        ? m_inlineHookModuleEdit->text().trimmed()
        : QString();

    // 页内进度：第 1 阶段 R0 扫描总量未知（忙碌滑块），第 2 阶段按返回条目逐条比对磁盘基线。
    // inlineHookProgressStrip：本页唯一的进度行；页面尚未构建时为空，后续调用全部安全忽略。
    ks::ui::InlineProgressStrip* const inlineHookProgressStrip =
        ksword::kernel_progress::findPageProgressStrip(m_inlineHookPage);
    // inlineHookProgressGeneration：本轮代次，结果回到 UI 线程时只结束属于本轮的进度行。
    const std::uint64_t inlineHookProgressGeneration = ksword::kernel_progress::beginStripRun(
        inlineHookProgressStrip,
        QStringLiteral("正在扫描内核模块"),
        0);
    // inlineHookProgressRelay：工作线程侧节流投递器，分 2 个阶段。
    ksword::kernel_progress::ThrottledProgressRelay inlineHookProgressRelay(
        inlineHookProgressStrip,
        inlineHookProgressGeneration,
        2);

    QPointer<KernelDock> guardThis(this);
    std::thread([guardThis, flags, moduleFilterText, inlineHookProgressRelay, inlineHookProgressGeneration]() mutable {
        std::vector<KernelInlineHookEntry> resultRows;
        QString errorText;
        std::uint32_t totalCount = 0U;
        std::uint32_t moduleCount = 0U;
        long lastStatus = 0;
        bool success = false;

        // 第 1 阶段：一次 R0 扫描覆盖全部模块，期间没有可报告的计数。
        inlineHookProgressRelay.report(0, 0, QStringLiteral("正在扫描内核模块"), 0);
        const ksword::ark::DriverClient driverClient;
        const ksword::ark::KernelInlineHookScanResult scanResult = driverClient.scanInlineHooks(
            flags,
            KSWORD_ARK_KERNEL_HOOK_DEFAULT_MAX_ENTRIES,
            moduleFilterText.toStdWString());
        success = scanResult.io.ok;
        const std::uint32_t responseStatus = scanResult.status;        // responseStatus：R0 响应整体状态，READ_FAILED 表示扫描没有进行。
        const bool deviceOpenFailed = scanResult.io.deviceOpenFailed;  // deviceOpenFailed：连驱动设备都打不开（驱动未加载）。
        const unsigned long win32Error = scanResult.io.win32Error;     // win32Error：失败时的 Win32 错误码，区分驱动没有运行与没有权限。
        if (success)
        {
            const KernelHookModulePathMap modulePathMap = kernelHookQueryLoadedModulePathMap();
            KernelHookDiskFileCache diskFileCache;
            totalCount = scanResult.totalCount;
            moduleCount = scanResult.moduleCount;
            lastStatus = scanResult.lastStatus;
            resultRows.reserve(scanResult.entries.size());

            // 第 2 阶段：逐条读取磁盘基线，进度按已比对条目数 / 返回条目总数显示。
            const qint64 baselineTotal = static_cast<qint64>(scanResult.entries.size());
            inlineHookProgressRelay.report(0, baselineTotal, QStringLiteral("正在比对磁盘基线"), 1);
            for (const ksword::ark::KernelInlineHookEntry& sourceEntry : scanResult.entries)
            {
                KernelInlineHookEntry row = convertInlineHookEntry(sourceEntry);
                applyDiskBaselineToInlineHookEntry(&row, modulePathMap, &diskFileCache);
                resultRows.push_back(std::move(row));
                inlineHookProgressRelay.report(
                    static_cast<qint64>(resultRows.size()),
                    baselineTotal,
                    QStringLiteral("正在比对磁盘基线"),
                    1);
            }
        }
        else
        {
            // driverIssueText：打不开驱动设备时的统一说明（错误码在末尾），详情区直接显示这一句；
            // 空串表示设备已打开、失败在后续请求里，沿用原有诊断全文。
            const QString driverIssueText = ks::ui::DriverAccessIssueText(scanResult.io);
            errorText = !driverIssueText.isEmpty()
                ? driverIssueText
                : kernelText("kernel.hooks.inline.error.io", QStringLiteral("Inline Hook 扫描 IOCTL 调用失败。\nWin32=%1\n详情=%2"))
                    .arg(scanResult.io.win32Error)
                    .arg(friendlyKernelHookIoMessage(scanResult.io.message));
        }

        QMetaObject::invokeMethod(guardThis, [guardThis, success, errorText, totalCount, moduleCount, lastStatus, responseStatus, deviceOpenFailed, win32Error, inlineHookProgressGeneration, resultRows = std::move(resultRows)]() mutable {
            // 扫描结果（成功或失败）已回到 UI 线程：结束本轮进度行，后续只剩表格提交。
            if (guardThis != nullptr)
            {
                ksword::kernel_progress::finishStripRun(
                    ksword::kernel_progress::findPageProgressStrip(guardThis->m_inlineHookPage),
                    inlineHookProgressGeneration);
            }
            const auto deferredRows =
                std::make_shared<std::vector<KernelInlineHookEntry>>(std::move(resultRows));
            auto commitResult = [guardThis, success, errorText, totalCount, moduleCount, lastStatus, responseStatus, deviceOpenFailed, win32Error, deferredRows]() mutable
            {
            std::vector<KernelInlineHookEntry>& resultRows = *deferredRows;
            if (guardThis == nullptr)
            {
                return;
            }

            if (!success)
            {
                guardThis->m_inlineHookRefreshRunning.store(false);
                if (guardThis->m_patchInlineHookButton)
                    guardThis->m_patchInlineHookButton->setEnabled(
                        !guardThis->m_kernelActionOperations[4] || !guardThis->m_kernelActionOperations[4]->isBusy());
                if (guardThis->m_refreshInlineHookButton != nullptr)
                {
                    guardThis->m_refreshInlineHookButton->setEnabled(
                        !guardThis->m_kernelActionOperations[4] || !guardThis->m_kernelActionOperations[4]->isBusy());
                }
                // 摘要行写失败原因（打不开驱动设备时为统一说明），并按结果显示“加载驱动”入口。
                KernelDockVerdictAccess::markScanFailed(*guardThis, KernelVerdictPage::InlineHook,
                    deviceOpenFailed, win32Error, errorText);
                guardThis->m_inlineHookDetailEditor->setDocument(ks::ui::FieldDocument{}.note(errorText));
                return;
            }

            guardThis->m_inlineHookRows = std::move(resultRows);
            guardThis->rebuildInlineHookTable(true, [=]() {
                if (!guardThis) return;
                guardThis->m_inlineHookRefreshRunning.store(false);
                if (guardThis->m_patchInlineHookButton)
                    guardThis->m_patchInlineHookButton->setEnabled(
                        !guardThis->m_kernelActionOperations[4] || !guardThis->m_kernelActionOperations[4]->isBusy());
                if (guardThis->m_refreshInlineHookButton != nullptr)
                {
                    guardThis->m_refreshInlineHookButton->setEnabled(
                        !guardThis->m_kernelActionOperations[4] || !guardThis->m_kernelActionOperations[4]->isBusy());
                }

                // 采集回执交给摘要行：扫描没有进行按失败显示，返回条数小于命中总数按不完整显示；旧状态全文作悬停说明。
                KernelVerdictCollectReport collectReport;
                collectReport.scanNotExecuted = responseStatus == KSWORD_ARK_KERNEL_HOOK_STATUS_READ_FAILED;
                collectReport.lastStatusText = kernelHookFormatNtStatus(lastStatus);
                collectReport.moduleCount = moduleCount;
                collectReport.totalCount = totalCount;
                collectReport.returnedCount = guardThis->m_inlineHookRows.size();
                KernelDockVerdictAccess::markCollected(*guardThis, KernelVerdictPage::InlineHook, collectReport);

                const int firstVisibleRow = guardThis->firstKernelResultRow(guardThis->m_inlineHookTable);
                if (firstVisibleRow >= 0)
                {
                    guardThis->m_inlineHookTable->setCurrentCell(firstVisibleRow, 0);
                }
                else
                {
                    guardThis->m_inlineHookDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.hooks.inline.empty", QStringLiteral("当前过滤条件下未返回 Inline Hook 记录。"))));
                }
            });
            };

            if (guardThis == nullptr)
            {
                return;
            }
            if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
                guardThis.data(),
                QStringLiteral("kernel-inline-hook-snapshot-apply"),
                { guardThis->m_inlineHookTable },
                commitResult))
            {
                return;
            }
            commitResult();
        }, Qt::QueuedConnection);
    }).detach();
}

void KernelDock::refreshIatEatHooksAsync()
{
    if (m_iatEatHookRefreshRunning.exchange(true))
    {
        return;
    }

    if (m_refreshIatEatHookButton != nullptr)
    {
        m_refreshIatEatHookButton->setEnabled(false);
    }
    // 摘要行显示“正在采集”并开始计时。
    KernelDockVerdictAccess::markCollecting(*this, KernelVerdictPage::IatEatHook);

    const unsigned long flags = m_iatEatHookIncludeCombo != nullptr
        ? static_cast<unsigned long>(m_iatEatHookIncludeCombo->currentData().toULongLong())
        : (KSWORD_ARK_KERNEL_SCAN_FLAG_INCLUDE_IMPORTS | KSWORD_ARK_KERNEL_SCAN_FLAG_INCLUDE_EXPORTS);
    const QString moduleFilterText = m_iatEatHookModuleEdit != nullptr
        ? m_iatEatHookModuleEdit->text().trimmed()
        : QString();

    // 页内进度：第 1 阶段 R0 扫描总量未知（忙碌滑块），第 2 阶段按返回条目逐条整理。
    // iatEatHookProgressStrip：本页唯一的进度行；页面尚未构建时为空，后续调用全部安全忽略。
    ks::ui::InlineProgressStrip* const iatEatHookProgressStrip =
        ksword::kernel_progress::findPageProgressStrip(m_iatEatHookPage);
    // iatEatHookProgressGeneration：本轮代次，结果回到 UI 线程时只结束属于本轮的进度行。
    const std::uint64_t iatEatHookProgressGeneration = ksword::kernel_progress::beginStripRun(
        iatEatHookProgressStrip,
        QStringLiteral("正在扫描导入导出表"),
        0);
    // iatEatHookProgressRelay：工作线程侧节流投递器，分 2 个阶段，按值移入工作线程。
    ksword::kernel_progress::ThrottledProgressRelay iatEatHookProgressRelay(
        iatEatHookProgressStrip,
        iatEatHookProgressGeneration,
        2);

    QPointer<KernelDock> guardThis(this);
    std::thread([guardThis, flags, moduleFilterText, iatEatHookProgressRelay, iatEatHookProgressGeneration]() mutable {
        std::vector<KernelIatEatHookEntry> resultRows;
        QString errorText;
        std::uint32_t totalCount = 0U;
        std::uint32_t moduleCount = 0U;
        long lastStatus = 0;
        bool success = false;

        // 第 1 阶段：一次 R0 扫描覆盖全部模块的导入/导出表，期间没有可报告的计数。
        iatEatHookProgressRelay.report(0, 0, QStringLiteral("正在扫描导入导出表"), 0);
        const ksword::ark::DriverClient driverClient;
        const ksword::ark::KernelIatEatHookScanResult scanResult = driverClient.enumerateIatEatHooks(
            flags,
            KSWORD_ARK_KERNEL_HOOK_DEFAULT_MAX_ENTRIES,
            moduleFilterText.toStdWString());
        success = scanResult.io.ok;
        const std::uint32_t responseStatus = scanResult.status;        // responseStatus：R0 响应整体状态，READ_FAILED 表示扫描没有进行。
        const bool deviceOpenFailed = scanResult.io.deviceOpenFailed;  // deviceOpenFailed：连驱动设备都打不开（驱动未加载）。
        const unsigned long win32Error = scanResult.io.win32Error;     // win32Error：失败时的 Win32 错误码，区分驱动没有运行与没有权限。
        if (success)
        {
            totalCount = scanResult.totalCount;
            moduleCount = scanResult.moduleCount;
            lastStatus = scanResult.lastStatus;
            resultRows.reserve(scanResult.entries.size());

            // 第 2 阶段：逐条整理扫描结果，进度按已处理条目数 / 返回条目总数显示。
            // resultTotal：本阶段总量，即 R0 返回的条目数。
            const qint64 resultTotal = static_cast<qint64>(scanResult.entries.size());
            iatEatHookProgressRelay.report(0, resultTotal, QStringLiteral("正在整理扫描结果"), 1);
            for (const ksword::ark::KernelIatEatHookEntry& sourceEntry : scanResult.entries)
            {
                resultRows.push_back(convertIatEatHookEntry(sourceEntry));
                iatEatHookProgressRelay.report(
                    static_cast<qint64>(resultRows.size()),
                    resultTotal,
                    QStringLiteral("正在整理扫描结果"),
                    1);
            }
        }
        else
        {
            // driverIssueText：打不开驱动设备时的统一说明（错误码在末尾），详情区直接显示这一句；
            // 空串表示设备已打开、失败在后续请求里，沿用原有诊断全文。
            const QString driverIssueText = ks::ui::DriverAccessIssueText(scanResult.io);
            errorText = !driverIssueText.isEmpty()
                ? driverIssueText
                : kernelText("kernel.hooks.iat.error.io", QStringLiteral("IAT/EAT 扫描 IOCTL 调用失败。\nWin32=%1\n详情=%2"))
                    .arg(scanResult.io.win32Error)
                    .arg(friendlyKernelHookIoMessage(scanResult.io.message));
        }

        QMetaObject::invokeMethod(guardThis, [guardThis, success, errorText, totalCount, moduleCount, lastStatus, responseStatus, deviceOpenFailed, win32Error, iatEatHookProgressGeneration, resultRows = std::move(resultRows)]() mutable {
            // 扫描结果（成功或失败）已回到 UI 线程：结束本轮进度行，后续只剩表格提交。
            if (guardThis != nullptr)
            {
                ksword::kernel_progress::finishStripRun(
                    ksword::kernel_progress::findPageProgressStrip(guardThis->m_iatEatHookPage),
                    iatEatHookProgressGeneration);
            }
            const auto deferredRows =
                std::make_shared<std::vector<KernelIatEatHookEntry>>(std::move(resultRows));
            auto commitResult = [guardThis, success, errorText, totalCount, moduleCount, lastStatus, responseStatus, deviceOpenFailed, win32Error, deferredRows]() mutable
            {
            std::vector<KernelIatEatHookEntry>& resultRows = *deferredRows;
            if (guardThis == nullptr)
            {
                return;
            }

            if (!success)
            {
                guardThis->m_iatEatHookRefreshRunning.store(false);
                if (guardThis->m_refreshIatEatHookButton != nullptr)
                {
                    guardThis->m_refreshIatEatHookButton->setEnabled(true);
                }
                // 摘要行写失败原因（打不开驱动设备时为统一说明），并按结果显示“加载驱动”入口。
                KernelDockVerdictAccess::markScanFailed(*guardThis, KernelVerdictPage::IatEatHook,
                    deviceOpenFailed, win32Error, errorText);
                guardThis->m_iatEatHookDetailEditor->setDocument(ks::ui::FieldDocument{}.note(errorText));
                return;
            }

            guardThis->m_iatEatHookRows = std::move(resultRows);
            guardThis->rebuildIatEatHookTable(true, [=]() {
                if (!guardThis) return;
                guardThis->m_iatEatHookRefreshRunning.store(false);
                if (guardThis->m_refreshIatEatHookButton != nullptr)
                {
                    guardThis->m_refreshIatEatHookButton->setEnabled(true);
                }

                // 采集回执交给摘要行：扫描没有进行按失败显示，返回条数小于命中总数按不完整显示；旧状态全文作悬停说明。
                KernelVerdictCollectReport collectReport;
                collectReport.scanNotExecuted = responseStatus == KSWORD_ARK_KERNEL_HOOK_STATUS_READ_FAILED;
                collectReport.lastStatusText = kernelHookFormatNtStatus(lastStatus);
                collectReport.moduleCount = moduleCount;
                collectReport.totalCount = totalCount;
                collectReport.returnedCount = guardThis->m_iatEatHookRows.size();
                KernelDockVerdictAccess::markCollected(*guardThis, KernelVerdictPage::IatEatHook, collectReport);

                const int firstVisibleRow = guardThis->firstKernelResultRow(guardThis->m_iatEatHookTable);
                if (firstVisibleRow >= 0)
                {
                    guardThis->m_iatEatHookTable->setCurrentCell(firstVisibleRow, 0);
                }
                else
                {
                    guardThis->m_iatEatHookDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.hooks.iat.empty", QStringLiteral("当前过滤条件下未返回 IAT/EAT 记录。"))));
                }
            });
            };

            if (guardThis == nullptr)
            {
                return;
            }
            if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
                guardThis.data(),
                QStringLiteral("kernel-iat-eat-hook-snapshot-apply"),
                { guardThis->m_iatEatHookTable },
                commitResult))
            {
                return;
            }
            commitResult();
        }, Qt::QueuedConnection);
    }).detach();
}

void KernelDock::refreshTimerDpcAsync()
{
    if (m_timerDpcRefreshRunning.exchange(true))
    {
        return;
    }
    if (m_refreshTimerDpcButton != nullptr)
    {
        m_refreshTimerDpcButton->setEnabled(false);
    }
    if (m_timerDpcStatusLabel != nullptr)
    {
        m_timerDpcStatusLabel->setText(kernelText("kernel.timer_dpc.status.enumerating", QStringLiteral("状态：正在遍历 KTIMER/DPC...")));
        m_timerDpcStatusLabel->setStyleSheet(kernelHookStatusLabelStyle(KswordTheme::PrimaryBlueHex));
    }

    // 页内进度：第 1 阶段 R0 遍历总量未知（忙碌滑块），第 2 阶段按条目解析所属模块。
    // 若此前已显示“正在加载动态偏移”，这里开始新的一轮并接替它。
    // timerDpcProgressStrip：本页唯一的进度行；页面尚未构建时为空，后续调用全部安全忽略。
    ks::ui::InlineProgressStrip* const timerDpcProgressStrip =
        ksword::kernel_progress::findPageProgressStrip(m_timerDpcPage);
    // timerDpcProgressGeneration：本轮代次，结果回到 UI 线程时只结束属于本轮的进度行。
    const std::uint64_t timerDpcProgressGeneration = ksword::kernel_progress::beginStripRun(
        timerDpcProgressStrip,
        QStringLiteral("正在遍历定时器"),
        0);
    // timerDpcProgressRelay：工作线程侧节流投递器，分 2 个阶段，按值移入工作线程。
    ksword::kernel_progress::ThrottledProgressRelay timerDpcProgressRelay(
        timerDpcProgressStrip,
        timerDpcProgressGeneration,
        2);

    QPointer<KernelDock> guardThis(this);
    std::thread([guardThis, timerDpcProgressRelay, timerDpcProgressGeneration]() mutable {
        // 第 1 阶段：一次 R0 查询遍历全部 CPU 的 TimerTable，期间没有可报告的计数。
        timerDpcProgressRelay.report(0, 0, QStringLiteral("正在遍历定时器"), 0);
        const ksword::ark::DriverClient driverClient;
        const ksword::ark::KernelTimerDpcEnumResult enumResult = driverClient.enumerateKernelTimerDpc();
        std::vector<KernelTimerDpcEntry> resultRows;
        if (enumResult.io.ok)
        {
            const KernelHookModulePathMap modulePathMap = kernelHookQueryLoadedModulePathMap();
            resultRows.reserve(enumResult.entries.size());
            // 第 2 阶段：逐条解析 DeferredRoutine 所属模块，进度按已处理条目数 / 返回条目总数显示。
            // timerTotal：本阶段总量，即 R0 返回的定时器条目数。
            const qint64 timerTotal = static_cast<qint64>(enumResult.entries.size());
            timerDpcProgressRelay.report(0, timerTotal, QStringLiteral("正在解析所属模块"), 1);
            for (const ksword::ark::KernelTimerDpcEntry& source : enumResult.entries)
            {
                KernelTimerDpcEntry row{};
                row.processorGroup = source.processorGroup;
                row.processorNumber = source.processorNumber;
                row.bucketIndex = source.bucketIndex;
                row.flags = source.flags;
                row.timerType = source.timerType;
                row.period = source.period;
                row.dueTime = source.dueTime;
                row.timerAddress = source.timerAddress;
                row.dpcAddress = source.dpcAddress;
                row.deferredRoutine = source.deferredRoutine;
                row.deferredContext = source.deferredContext;
                row.moduleNameText = kernelHookResolveModuleForAddress(modulePathMap, row.deferredRoutine);
                row.statusText = timerDpcEntryStatusText(row.flags, row.moduleNameText);
                row.detailDocument = {};
                row.detailDocument.note(QStringLiteral("KTIMER / KDPC 详情"));
                row.detailDocument.field(QStringLiteral("CPU"), QStringLiteral("%1:%2").arg(QStringLiteral("%1").arg(row.processorGroup)).arg(QStringLiteral("%1").arg(row.processorNumber)));
                row.detailDocument.field(QStringLiteral("Bucket"), QStringLiteral("%1").arg(row.bucketIndex));
                row.detailDocument.field(QStringLiteral("Timer"), QStringLiteral("%1").arg(kernelHookFormatAddress(row.timerAddress)));
                row.detailDocument.field(QStringLiteral("DueTime"), QStringLiteral("%1").arg(row.dueTime));
                row.detailDocument.field(QStringLiteral("Period"), QStringLiteral("%1").arg(row.period));
                row.detailDocument.field(QStringLiteral("类型"), QStringLiteral("%1").arg(timerDpcTypeText(row.timerType)));
                row.detailDocument.field(QStringLiteral("DPC"), QStringLiteral("%1").arg(row.dpcAddress == 0U ? kernelText("kernel.timer_dpc.placeholder.none", QStringLiteral("<无>")) : kernelHookFormatAddress(row.dpcAddress)));
                row.detailDocument.field(QStringLiteral("DeferredRoutine"), QStringLiteral("%1").arg(row.deferredRoutine == 0U ? kernelText("kernel.timer_dpc.placeholder.none", QStringLiteral("<无>")) : kernelHookFormatAddress(row.deferredRoutine)));
                row.detailDocument.field(QStringLiteral("DeferredContext"), QStringLiteral("%1").arg(row.deferredContext == 0U ? kernelText("kernel.timer_dpc.placeholder.none", QStringLiteral("<无>")) : kernelHookFormatAddress(row.deferredContext)));
                row.detailDocument.field(QStringLiteral("模块"), QStringLiteral("%1").arg(kernelHookSafeText(row.moduleNameText, kernelText("kernel.hooks.placeholder.not_resolved", QStringLiteral("<未解析>")))));
                row.detailDocument.field(QStringLiteral("状态"), QStringLiteral("%1").arg(row.statusText));
                row.detailDocument.field(QStringLiteral("标志"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(row.flags), 8, 16, QChar('0'))));
                row.detailDocument.field(QStringLiteral("说明"), QStringLiteral("数据由 R0 使用精确 DynData v4 布局只读遍历当前活动 TimerTable 获得；未获取私有 bucket lock，刷新期间并发增删可能导致 partial/corrupt 诊断。"), true);
                resultRows.push_back(std::move(row));
                // 每处理完一条就报告一次；投递器内部按约 100ms 合并，不会刷屏。
                timerDpcProgressRelay.report(
                    static_cast<qint64>(resultRows.size()),
                    timerTotal,
                    QStringLiteral("正在解析所属模块"),
                    1);
            }
        }

        QMetaObject::invokeMethod(guardThis, [guardThis, enumResult, timerDpcProgressGeneration, resultRows = std::move(resultRows)]() mutable {
            // 遍历结果（成功或失败）已回到 UI 线程：结束本轮进度行，后续只剩表格提交。
            if (guardThis != nullptr)
            {
                ksword::kernel_progress::finishStripRun(
                    ksword::kernel_progress::findPageProgressStrip(guardThis->m_timerDpcPage),
                    timerDpcProgressGeneration);
            }
            const auto deferredRows =
                std::make_shared<std::vector<KernelTimerDpcEntry>>(std::move(resultRows));
            auto commitResult = [guardThis, enumResult, deferredRows]() mutable
            {
            std::vector<KernelTimerDpcEntry>& resultRows = *deferredRows;
            if (guardThis == nullptr)
            {
                return;
            }
            if (!enumResult.io.ok)
            {
                guardThis->m_timerDpcRefreshRunning.store(false);
                if (guardThis->m_refreshTimerDpcButton != nullptr)
                {
                    guardThis->m_refreshTimerDpcButton->setEnabled(true);
                }
                guardThis->m_timerDpcStatusLabel->setText(kernelText("kernel.timer_dpc.status.failed", QStringLiteral("状态：枚举失败")));
                guardThis->m_timerDpcStatusLabel->setStyleSheet(kernelHookStatusLabelStyle(KswordTheme::ErrorHex()));
                guardThis->m_timerDpcDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.timer_dpc.error.io", QStringLiteral("KTIMER/DPC 驱动接口调用失败。\nWin32=%1\n详情=%2"))
                    .arg(enumResult.io.win32Error)
                    .arg(friendlyKernelHookIoMessage(enumResult.io.message))));
                return;
            }

            guardThis->m_timerDpcRows = std::move(resultRows);
            guardThis->rebuildTimerDpcTable(true, [guardThis,
                entryCount = enumResult.entries.size(), queryStatus = enumResult.queryStatus,
                statusFlags = enumResult.statusFlags, processorCount = enumResult.processorCount,
                bucketsVisited = enumResult.bucketsVisited, bucketCount = enumResult.bucketCount,
                totalCount = enumResult.totalCount, corruptBucketCount = enumResult.corruptBucketCount,
                readFailureCount = enumResult.readFailureCount, duplicateCount = enumResult.duplicateCount]() {
                if (!guardThis) return;
                guardThis->m_timerDpcRefreshRunning.store(false);
                if (guardThis->m_refreshTimerDpcButton != nullptr)
                {
                    guardThis->m_refreshTimerDpcButton->setEnabled(true);
                }

                const bool complete = queryStatus == KSWORD_ARK_TIMER_DPC_QUERY_STATUS_OK && statusFlags == 0U;
                guardThis->m_timerDpcStatusLabel->setText(kernelText("kernel.timer_dpc.status.summary", QStringLiteral(
                    "状态：CPU=%1，Bucket=%2/%3，Timer=%4/%5，损坏=%6，读取失败=%7，重复=%8，完整性=%9"))
                    .arg(processorCount)
                    .arg(bucketsVisited)
                    .arg(processorCount * bucketCount)
                    .arg(entryCount)
                    .arg(totalCount)
                    .arg(corruptBucketCount)
                    .arg(readFailureCount)
                    .arg(duplicateCount)
                    .arg(complete
                        ? kernelText("kernel.timer_dpc.integrity.complete", QStringLiteral("完整"))
                        : kernelText("kernel.timer_dpc.integrity.partial", QStringLiteral("部分"))));
                guardThis->m_timerDpcStatusLabel->setStyleSheet(kernelHookStatusLabelStyle(
                    complete ? KswordTheme::SuccessHex() : KswordTheme::WarningHex()));

                const int firstVisibleRow = guardThis->firstKernelResultRow(guardThis->m_timerDpcTable);
                if (queryStatus == KSWORD_ARK_TIMER_DPC_QUERY_STATUS_DYNDATA_MISSING)
                {
                    guardThis->m_timerDpcDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.timer_dpc.error.dyndata", QStringLiteral("当前 ntoskrnl 的 DynData v4 Timer/DPC 布局不可用。请确认偏移包已匹配并下发到驱动。"))));
                }
                else if (queryStatus == KSWORD_ARK_TIMER_DPC_QUERY_STATUS_INVALID_LAYOUT)
                {
                    guardThis->m_timerDpcDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.timer_dpc.error.layout", QStringLiteral("驱动拒绝了当前 Timer/DPC 布局，未读取 TimerTable。"))));
                }
                else if (firstVisibleRow >= 0)
                {
                    guardThis->m_timerDpcTable->setCurrentCell(firstVisibleRow, 0);
                }
                else
                {
                    guardThis->m_timerDpcDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.timer_dpc.empty", QStringLiteral("当前快照未返回活动 KTIMER 记录。"))));
                }
            });
            };

            if (guardThis == nullptr)
            {
                return;
            }
            if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
                guardThis.data(),
                QStringLiteral("kernel-timer-dpc-snapshot-apply"),
                { guardThis->m_timerDpcTable },
                commitResult))
            {
                return;
            }
            commitResult();
        }, Qt::QueuedConnection);
    }).detach();
}

void KernelDock::refreshTimerDpcAfterDynDataAsync()
{
    // TimerTable 的所有私有字段都来自 DynData v4。动态偏移页是惰性 UI，
    // Timer/DPC 不能依赖用户先手动打开该页，因此在业务查询前显式完成
    // profile 匹配和下发。已有 DynData 任务运行时只登记一次后续刷新。
    if (!m_dynDataTabInitialized)
    {
        initializeDynDataTab();
        m_dynDataTabInitialized = true;
    }

    m_timerDpcRefreshAfterDynData.store(true);

    // 页内进度：定时器遍历前先完成动态偏移下发，这段时间同样显示在定时器页上（忙碌滑块）。
    // 只在定时器遍历没有运行时开始：DynData 完成后 refreshTimerDpcAsync 会开始新的一轮接替这一轮；
    // 遍历正在运行时保持它自己的进度行，避免两轮互相覆盖。
    if (!m_timerDpcRefreshRunning.load())
    {
        ksword::kernel_progress::beginStripRun(
            ksword::kernel_progress::findPageProgressStrip(m_timerDpcPage),
            QStringLiteral("正在加载动态偏移"),
            0);
    }
    refreshDynDataAsync();
}

void KernelDock::rebuildShadowSsdtTable(const bool sourceChanged, std::function<void()> onReady)
{
    if (m_shadowSsdtTable == nullptr)
    {
        return;
    }

    const auto searchFields = [](const KernelSsdtEntry& entry) {
        QStringList columns;
        for (int column = 0; column < static_cast<int>(ShadowSsdtColumn::Count); ++column)
            columns.push_back(shadowSsdtColumnText(entry, static_cast<ShadowSsdtColumn>(column)));
        return QStringList{columns.join(' '), entry.detailDocument.toPlainText(std::function<QString(const QString&)>([](const QString& text) { return ksword::kernel_dock_internal::resultTexts->displayText(text); }))};
    };
    const QString language = ks::i18n::LanguageManager::instance().currentLanguageId();
    if (!sourceChanged && m_shadowSsdtTable->property(KernelSearchLanguageProperty).toString() == language)
    {
        applyKernelResultFilterAsync(m_shadowSsdtTable, m_shadowSsdtFilterEdit);
        return;
    }

    ks::ui::DetailLayoutRegistry::prepareDataRebuild(m_shadowSsdtDetailEditor);

    publishKernelResultRows(m_shadowSsdtTable, m_shadowSsdtRows.size(),
        [rows = m_shadowSsdtRows, searchFields](KernelResultValues& values, const std::size_t sourceIndex) {
            const KernelSsdtEntry& entry = rows[sourceIndex];
            QStringList matchFields;
            for (int column = 0; column < static_cast<int>(ShadowSsdtColumn::Count); ++column)
            {
                matchFields.push_back(shadowSsdtColumnText(entry, static_cast<ShadowSsdtColumn>(column)));
            }
            const int rowIndex = static_cast<int>(sourceIndex);
            for (int column = 0; column < static_cast<int>(ShadowSsdtColumn::Count); ++column)
            {
                auto* item = new QTableWidgetItem(matchFields.at(column));
                if (column == 0)
                {
                    item->setData(Qt::UserRole, static_cast<qulonglong>(sourceIndex));
                    item->setData(KernelSearchFieldsRole, QStringList{matchFields.join(' '), entry.detailDocument.toPlainText(std::function<QString(const QString&)>([](const QString& text) { return ksword::kernel_dock_internal::resultTexts->displayText(text); }))});
                }
                if (column == static_cast<int>(ShadowSsdtColumn::DiskComparison))
                {
                    // 比对列用颜色区分结论，悬停显示依据或无法比对的原因。
                    item->setForeground(QBrush(ssdtDiskComparisonColor(entry)));
                    item->setToolTip(
                        ksword::kernel_dock_internal::resultTexts->displayText(entry.cleanBaselineStatus));
                }
                setTableItem(&values, rowIndex, column, item);
            }
        }, []() {}, std::move(onReady), sourceChanged, m_shadowSsdtFilterEdit);
}

void KernelDock::rebuildInlineHookTable(const bool sourceChanged, std::function<void()> onReady)
{
    if (m_inlineHookTable == nullptr)
    {
        return;
    }

    const auto searchFields = [](const KernelInlineHookEntry& entry) {
        QStringList columns;
        for (int column = 0; column < static_cast<int>(InlineHookColumn::Count); ++column)
            columns.push_back(inlineHookColumnText(entry, static_cast<InlineHookColumn>(column)));
        return QStringList{columns.join(' '), entry.detailDocument.toPlainText(std::function<QString(const QString&)>([](const QString& text) { return ksword::kernel_dock_internal::resultTexts->displayText(text); }))};
    };
    const QString language = ks::i18n::LanguageManager::instance().currentLanguageId();
    if (!sourceChanged && m_inlineHookTable->property(KernelSearchLanguageProperty).toString() == language)
    {
        applyKernelResultFilterAsync(m_inlineHookTable, m_inlineHookFilterEdit);
        return;
    }

    ks::ui::DetailLayoutRegistry::prepareDataRebuild(m_inlineHookDetailEditor);

    publishKernelResultRows(m_inlineHookTable, m_inlineHookRows.size(),
        [rows = m_inlineHookRows, searchFields](KernelResultValues& values, const std::size_t sourceIndex) {
            const KernelInlineHookEntry& entry = rows[sourceIndex];
            QStringList matchFields;
            for (int column = 0; column < static_cast<int>(InlineHookColumn::Count); ++column)
            {
                matchFields.push_back(inlineHookColumnText(entry, static_cast<InlineHookColumn>(column)));
            }
            const int rowIndex = static_cast<int>(sourceIndex);
            for (int column = 0; column < static_cast<int>(InlineHookColumn::Count); ++column)
            {
                // 判定列用判定单元格（按严重度排序，带类别角色）；底色由结果表按判定列在绘制时给出。
                QTableWidgetItem* item = column == static_cast<int>(InlineHookColumn::Verdict)
                    ? ksword::kernel_hook_verdict::MakeInlineHookVerdictCell(entry)
                    : new QTableWidgetItem(matchFields.at(column));
                if (column == 0)
                {
                    item->setData(Qt::UserRole, static_cast<qulonglong>(sourceIndex));
                    item->setData(KernelSearchFieldsRole, QStringList{matchFields.join(' '), entry.detailDocument.toPlainText(std::function<QString(const QString&)>([](const QString& text) { return ksword::kernel_dock_internal::resultTexts->displayText(text); }))});
                }
                if (column == static_cast<int>(InlineHookColumn::Status))
                {
                    item->setForeground(QBrush(statusColor(entry.status)));
                }
                if (column == static_cast<int>(InlineHookColumn::DiskDiff))
                {
                    if (!entry.diskBaselineAvailable)
                    {
                        item->setForeground(QBrush(ksword::kernel_dock_internal::ResultColors::current().WarningColor()));
                    }
                    else
                    {
                        item->setForeground(QBrush(entry.diskBaselineDiffers
                            ? ksword::kernel_dock_internal::ResultColors::current().ErrorColor()
                            : ksword::kernel_dock_internal::ResultColors::current().SuccessColor()));
                    }
                }
                setTableItem(&values, rowIndex, column, item);
            }
        }, []() {}, std::move(onReady), sourceChanged, m_inlineHookFilterEdit);
}

void KernelDock::rebuildIatEatHookTable(const bool sourceChanged, std::function<void()> onReady)
{
    if (m_iatEatHookTable == nullptr)
    {
        return;
    }

    const auto searchFields = [](const KernelIatEatHookEntry& entry) {
        QStringList columns;
        for (int column = 0; column < static_cast<int>(IatEatHookColumn::Count); ++column)
            columns.push_back(iatEatColumnText(entry, static_cast<IatEatHookColumn>(column)));
        return QStringList{columns.join(' '), entry.detailDocument.toPlainText(std::function<QString(const QString&)>([](const QString& text) { return ksword::kernel_dock_internal::resultTexts->displayText(text); }))};
    };
    const QString language = ks::i18n::LanguageManager::instance().currentLanguageId();
    if (!sourceChanged && m_iatEatHookTable->property(KernelSearchLanguageProperty).toString() == language)
    {
        applyKernelResultFilterAsync(m_iatEatHookTable, m_iatEatHookFilterEdit);
        return;
    }

    ks::ui::DetailLayoutRegistry::prepareDataRebuild(m_iatEatHookDetailEditor);

    publishKernelResultRows(m_iatEatHookTable, m_iatEatHookRows.size(),
        [rows = m_iatEatHookRows, searchFields](KernelResultValues& values, const std::size_t sourceIndex) {
            const KernelIatEatHookEntry& entry = rows[sourceIndex];
            QStringList matchFields;
            for (int column = 0; column < static_cast<int>(IatEatHookColumn::Count); ++column)
            {
                matchFields.push_back(iatEatColumnText(entry, static_cast<IatEatHookColumn>(column)));
            }
            const int rowIndex = static_cast<int>(sourceIndex);
            for (int column = 0; column < static_cast<int>(IatEatHookColumn::Count); ++column)
            {
                // 判定列用判定单元格（按严重度排序，带类别角色）；底色由结果表按判定列在绘制时给出。
                QTableWidgetItem* item = column == static_cast<int>(IatEatHookColumn::Verdict)
                    ? ksword::kernel_hook_verdict::MakeIatEatHookVerdictCell(entry)
                    : new QTableWidgetItem(matchFields.at(column));
                if (column == 0)
                {
                    item->setData(Qt::UserRole, static_cast<qulonglong>(sourceIndex));
                    item->setData(KernelSearchFieldsRole, QStringList{matchFields.join(' '), entry.detailDocument.toPlainText(std::function<QString(const QString&)>([](const QString& text) { return ksword::kernel_dock_internal::resultTexts->displayText(text); }))});
                }
                if (column == static_cast<int>(IatEatHookColumn::Status))
                {
                    item->setForeground(QBrush(statusColor(entry.status)));
                }
                setTableItem(&values, rowIndex, column, item);
            }
        }, []() {}, std::move(onReady), sourceChanged, m_iatEatHookFilterEdit);
}

void KernelDock::rebuildTimerDpcTable(const bool sourceChanged, std::function<void()> onReady)
{
    if (m_timerDpcTable == nullptr)
    {
        return;
    }
    const auto searchFields = [](const KernelTimerDpcEntry& entry) {
        QStringList columns;
        for (int column = 0; column < static_cast<int>(TimerDpcColumn::Count); ++column)
            columns.push_back(timerDpcColumnText(entry, static_cast<TimerDpcColumn>(column)));
        return QStringList{columns.join(' '), entry.detailDocument.toPlainText(std::function<QString(const QString&)>([](const QString& text) { return ksword::kernel_dock_internal::resultTexts->displayText(text); }))};
    };
    const QString language = ks::i18n::LanguageManager::instance().currentLanguageId();
    if (!sourceChanged && m_timerDpcTable->property(KernelSearchLanguageProperty).toString() == language)
    {
        applyKernelResultFilterAsync(m_timerDpcTable, m_timerDpcFilterEdit);
        return;
    }

    ks::ui::DetailLayoutRegistry::prepareDataRebuild(m_timerDpcDetailEditor);
    publishKernelResultRows(m_timerDpcTable, m_timerDpcRows.size(),
        [rows = m_timerDpcRows, searchFields](KernelResultValues& values, const std::size_t sourceIndex) {
            const KernelTimerDpcEntry& entry = rows[sourceIndex];
            QStringList fields;
            for (int column = 0; column < static_cast<int>(TimerDpcColumn::Count); ++column)
            {
                fields.push_back(timerDpcColumnText(entry, static_cast<TimerDpcColumn>(column)));
            }
            const int rowIndex = static_cast<int>(sourceIndex);
            for (int column = 0; column < static_cast<int>(TimerDpcColumn::Count); ++column)
            {
                auto* item = new QTableWidgetItem(fields.at(column));
                if (column == 0)
                {
                    item->setData(Qt::UserRole, static_cast<qulonglong>(sourceIndex));
                    item->setData(KernelSearchFieldsRole, QStringList{fields.join(' '), entry.detailDocument.toPlainText(std::function<QString(const QString&)>([](const QString& text) { return ksword::kernel_dock_internal::resultTexts->displayText(text); }))});
                }
                if (column == static_cast<int>(TimerDpcColumn::Status))
                {
                    const bool partial = (entry.flags & KSWORD_ARK_TIMER_DPC_ENTRY_READ_PARTIAL) != 0U;
                    item->setForeground(QBrush(partial ? ksword::kernel_dock_internal::ResultColors::current().WarningColor() : ksword::kernel_dock_internal::ResultColors::current().SuccessColor()));
                }
                setTableItem(&values, rowIndex, column, item);
            }
        }, []() {}, std::move(onReady), sourceChanged, m_timerDpcFilterEdit);
}

bool KernelDock::currentShadowSsdtSourceIndex(std::size_t& sourceIndexOut) const
{
    sourceIndexOut = 0U;
    if (m_shadowSsdtTable == nullptr || m_shadowSsdtTable->currentRow() < 0
        || ks::ui::IsTableRowExcludedByFilter(m_shadowSsdtTable, m_shadowSsdtTable->currentRow()))
    {
        return false;
    }
    const QTableWidgetItem* item = m_shadowSsdtTable->item(m_shadowSsdtTable->currentRow(), 0);
    if (item == nullptr)
    {
        return false;
    }
    sourceIndexOut = static_cast<std::size_t>(item->data(Qt::UserRole).toULongLong());
    return sourceIndexOut < m_shadowSsdtRows.size();
}

bool KernelDock::currentInlineHookSourceIndex(std::size_t& sourceIndexOut) const
{
    sourceIndexOut = 0U;
    if (m_inlineHookTable == nullptr || m_inlineHookTable->currentRow() < 0
        || ks::ui::IsTableRowExcludedByFilter(m_inlineHookTable, m_inlineHookTable->currentRow()))
    {
        return false;
    }
    const QTableWidgetItem* item = m_inlineHookTable->item(m_inlineHookTable->currentRow(), 0);
    if (item == nullptr)
    {
        return false;
    }
    sourceIndexOut = static_cast<std::size_t>(item->data(Qt::UserRole).toULongLong());
    return sourceIndexOut < m_inlineHookRows.size();
}

bool KernelDock::currentIatEatHookSourceIndex(std::size_t& sourceIndexOut) const
{
    sourceIndexOut = 0U;
    if (m_iatEatHookTable == nullptr || m_iatEatHookTable->currentRow() < 0
        || ks::ui::IsTableRowExcludedByFilter(m_iatEatHookTable, m_iatEatHookTable->currentRow()))
    {
        return false;
    }
    const QTableWidgetItem* item = m_iatEatHookTable->item(m_iatEatHookTable->currentRow(), 0);
    if (item == nullptr)
    {
        return false;
    }
    sourceIndexOut = static_cast<std::size_t>(item->data(Qt::UserRole).toULongLong());
    return sourceIndexOut < m_iatEatHookRows.size();
}

const KernelSsdtEntry* KernelDock::currentShadowSsdtEntry() const
{
    std::size_t sourceIndex = 0U;
    if (!currentShadowSsdtSourceIndex(sourceIndex))
    {
        return nullptr;
    }
    return &m_shadowSsdtRows[sourceIndex];
}

const KernelInlineHookEntry* KernelDock::currentInlineHookEntry() const
{
    std::size_t sourceIndex = 0U;
    if (!currentInlineHookSourceIndex(sourceIndex))
    {
        return nullptr;
    }
    return &m_inlineHookRows[sourceIndex];
}

const KernelIatEatHookEntry* KernelDock::currentIatEatHookEntry() const
{
    std::size_t sourceIndex = 0U;
    if (!currentIatEatHookSourceIndex(sourceIndex))
    {
        return nullptr;
    }
    return &m_iatEatHookRows[sourceIndex];
}

void KernelDock::showShadowSsdtDetailByCurrentRow()
{
    if (m_shadowSsdtDetailEditor == nullptr)
    {
        return;
    }
    const KernelSsdtEntry* entry = currentShadowSsdtEntry();
    m_shadowSsdtDetailEditor->setDocument(entry != nullptr ? entry->detailDocument : ks::ui::FieldDocument{}.note(kernelText("kernel.hooks.shadow.detail.initial", QStringLiteral("请选择一条 SSSDT 记录查看详情。"))));
}

void KernelDock::restoreSelectedShadowSsdtBaseline()
{
    auto& slot = m_kernelActionOperations[3];
    if (!slot)
    {
        slot = new ks::ui::AsyncOperation(this);
        slot->setStateChangedCallback([this, operation = slot] {
            const bool busy = operation && operation->isBusy();
            const bool scanning = m_shadowSsdtRefreshRunning.load();
            if (m_refreshShadowSsdtButton) m_refreshShadowSsdtButton->setEnabled(!busy && !scanning);
        });
    }
    const QPointer<ks::ui::AsyncOperation> operation(slot);
    if (m_shadowSsdtRefreshRunning.load() || operation->isBusy()) return;
    const QPointer<KernelDock> owner(this);
    const KernelSsdtEntry* selected = currentShadowSsdtEntry();
    if (selected == nullptr
        || !ssdtSlotCanRestore(*selected)
        || selected->tableEntrySize == 0U
        || selected->currentTableBytes.size() != selected->tableEntrySize
        || selected->cleanTableBytes.size() != selected->tableEntrySize)
    {
        QMessageBox::information(
            this,
            kernelText(
                "kernel.hooks.shadow.restore.title",
                QStringLiteral("ShadowSSDT 槽位恢复")),
            kernelText(
                "kernel.hooks.shadow.restore.unavailable",
                QStringLiteral(
                    "当前行没有通过映像身份校验的差异基线，不能恢复。")));
        return;
    }

    const KernelSsdtEntry snapshot = *selected;
    const auto showPreflightFailure = [this](const ksword::ark::KernelInlinePatchResult& preflight) {
        QMessageBox::critical(
            this,
            kernelText(
                "kernel.hooks.shadow.restore.title",
                QStringLiteral("ShadowSSDT 槽位恢复")),
            kernelText(
                "kernel.hooks.shadow.restore.preflight_failed",
                QStringLiteral(
                    "R0 恢复预检失败，未写入任何内容。\nWin32=%1\n状态=%2\nNT=0x%3"))
                .arg(preflight.io.win32Error)
                .arg(preflight.status)
                .arg(static_cast<unsigned long>(preflight.lastStatus),
                    8,
                    16,
                    QChar('0')));
    };
    const auto applyResult = [this, owner, snapshot](const ksword::ark::KernelInlinePatchResult& applied, std::uint64_t) {
        if (!applied.io.ok
            || applied.status != KSWORD_ARK_KERNEL_HOOK_STATUS_PATCHED
            || applied.bytesPatched != snapshot.tableEntrySize)
        {
            QMessageBox::critical(
                this,
                kernelText(
                    "kernel.hooks.shadow.restore.title",
                    QStringLiteral("ShadowSSDT 槽位恢复")),
                kernelText(
                    "kernel.hooks.shadow.restore.failed",
                    QStringLiteral(
                        "恢复失败或当前槽值已变化。\nWin32=%1\n状态=%2\nNT=0x%3\n写入=%4"))
                    .arg(applied.io.win32Error)
                    .arg(applied.status)
                    .arg(static_cast<unsigned long>(applied.lastStatus),
                        8,
                        16,
                        QChar('0'))
                    .arg(applied.bytesPatched));
            if (owner) refreshShadowSsdtAsync();
            return true;
        }

        QMessageBox::information(
            this,
            kernelText(
                "kernel.hooks.shadow.restore.title",
                QStringLiteral("ShadowSSDT 槽位恢复")),
            kernelText(
                "kernel.hooks.shadow.restore.success",
                QStringLiteral(
                    "槽位已按验证基线恢复，并已触发重新扫描。")));
        if (owner) refreshShadowSsdtAsync();
        return true;
    };
    operation->submit<KernelSsdtEntry, ksword::ark::KernelInlinePatchResult>(snapshot,
        [](const KernelSsdtEntry& value, const ks::ui::AsyncOperationToken&) {
            const ksword::ark::DriverClient client;
            return client.patchInlineHook(value.tableEntryAddress,
                KSWORD_ARK_INLINE_PATCH_MODE_RESTORE_BYTES, value.tableEntrySize,
                value.currentTableBytes, value.cleanTableBytes, 0UL);
        },
        [this, owner, operation, snapshot, showPreflightFailure, applyResult](const ksword::ark::KernelInlinePatchResult& preflight, std::uint64_t ticket) {
            if (!preflight.io.ok || preflight.status != KSWORD_ARK_KERNEL_HOOK_STATUS_FORCE_REQUIRED)
            {
                showPreflightFailure(preflight);
                return true;
            }
            const QMessageBox::StandardButton warning =
                QMessageBox::warning(
                    this,
                    kernelText(
                        "kernel.hooks.shadow.restore.warning.title",
                        QStringLiteral("高风险图形系统调用表恢复")),
                    kernelText(
                        "kernel.hooks.shadow.restore.warning.body",
                        QStringLiteral(
                            "即将把 ShadowSSDT[%1] 从当前编码值 0x%2 恢复为磁盘基线 0x%3。\n\n"
                            "R0 写入前会再次逐字节比较当前值；任何并发变化都会拒绝操作。"
                            "错误恢复可能立即导致图形会话或系统崩溃。\n\n映像：%4"))
                        .arg(snapshot.serviceIndex)
                        .arg(static_cast<qulonglong>(snapshot.currentTableValue),
                            0,
                            16)
                        .arg(static_cast<qulonglong>(snapshot.cleanTableValue),
                            0,
                            16)
                        .arg(snapshot.cleanBaselinePath),
                    QMessageBox::Yes | QMessageBox::No,
                    QMessageBox::No);
            if (!owner || !operation || !operation->isCurrent(ticket)) return true;
            if (warning != QMessageBox::Yes)
            {
                return true;
            }

            bool accepted = false;
            const QString confirmation = QInputDialog::getText(
                this,
                kernelText(
                    "kernel.hooks.shadow.restore.confirm.title",
                    QStringLiteral("最终确认")),
                kernelText(
                    "kernel.hooks.shadow.restore.confirm.prompt",
                    QStringLiteral("请输入 RESTORE SHADOW SSDT 继续：")),
                QLineEdit::Normal,
                QString(),
                &accepted);
            if (!owner || !operation || !operation->isCurrent(ticket)) return true;
            if (!accepted
                || confirmation.trimmed()
                    != QStringLiteral("RESTORE SHADOW SSDT"))
            {
                return true;
            }

            // Keep this controller busy through both nested confirmations and the
            // queued handoff; complete only after apply has entered awaitingCommit.
            QTimer::singleShot(0, this, [this, owner, operation, snapshot, ticket, applyResult] {
                if (!owner || !operation || !operation->isCurrent(ticket)) return;
                operation->completeDeferred(ticket);
                if (!owner || !operation || operation->isBusy()) return;
                operation->submitTransaction<KernelSsdtEntry, ksword::ark::KernelInlinePatchResult>(snapshot,
                    [](const KernelSsdtEntry& value) {
                        const ksword::ark::DriverClient client;
                        return client.patchInlineHook(value.tableEntryAddress,
                            KSWORD_ARK_INLINE_PATCH_MODE_RESTORE_BYTES, value.tableEntrySize,
                            value.currentTableBytes, value.cleanTableBytes, KSWORD_ARK_KERNEL_PATCH_FLAG_FORCE);
                    }, applyResult,
                    [applyResult](std::exception_ptr) {
                        ksword::ark::KernelInlinePatchResult failed{};
                        failed.io.win32Error = ERROR_GEN_FAILURE;
                        applyResult(failed, 0);
                    });
            });
            return false;
        },
        [showPreflightFailure](std::exception_ptr) {
            ksword::ark::KernelInlinePatchResult failed{};
            failed.io.win32Error = ERROR_GEN_FAILURE;
            showPreflightFailure(failed);
        });
}

void KernelDock::showInlineHookDetailByCurrentRow()
{
    if (m_inlineHookDetailEditor == nullptr)
    {
        return;
    }
    const KernelInlineHookEntry* entry = currentInlineHookEntry();
    m_inlineHookDetailEditor->setDocument(entry != nullptr ? entry->detailDocument : ks::ui::FieldDocument{}.note(kernelText("kernel.hooks.inline.detail.initial", QStringLiteral("请选择一条 Inline Hook 记录查看详情。"))));
}

void KernelDock::showIatEatHookDetailByCurrentRow()
{
    if (m_iatEatHookDetailEditor == nullptr)
    {
        return;
    }
    const KernelIatEatHookEntry* entry = currentIatEatHookEntry();
    m_iatEatHookDetailEditor->setDocument(entry != nullptr ? entry->detailDocument : ks::ui::FieldDocument{}.note(kernelText("kernel.hooks.iat.detail.initial", QStringLiteral("请选择一条 IAT/EAT 记录查看详情。"))));
}

void KernelDock::showTimerDpcDetailByCurrentRow()
{
    if (m_timerDpcDetailEditor == nullptr || m_timerDpcTable == nullptr) return;
    if (m_timerDpcTable->currentRow() < 0
        || ks::ui::IsTableRowExcludedByFilter(m_timerDpcTable, m_timerDpcTable->currentRow()))
    {
        m_timerDpcDetailEditor->setDocument(ks::ui::FieldDocument{});
        return;
    }
    const QTableWidgetItem* item = m_timerDpcTable->item(m_timerDpcTable->currentRow(), 0);
    if (item == nullptr)
    {
        return;
    }
    const std::size_t sourceIndex = static_cast<std::size_t>(item->data(Qt::UserRole).toULongLong());
    if (sourceIndex < m_timerDpcRows.size())
    {
        m_timerDpcDetailEditor->setDocument(m_timerDpcRows[sourceIndex].detailDocument);
    }
}

void KernelDock::showTimerDpcContextMenu(const QPoint& localPosition)
{
    if (m_timerDpcTable == nullptr)
    {
        return;
    }
    QTableWidgetItem* clickedItem = m_timerDpcTable->itemAt(localPosition);
    const int clickedRow = clickedItem != nullptr ? m_timerDpcTable->indexAt(localPosition).row() : m_timerDpcTable->currentRow();
    if (clickedItem != nullptr && !m_timerDpcTable->selectionModel()->isSelected(m_timerDpcTable->indexAt(localPosition)))
    {
        m_timerDpcTable->clearSelection();
        m_timerDpcTable->setCurrentCell(clickedRow, 0);
        m_timerDpcTable->selectRow(clickedRow);
    }
    const std::vector<std::size_t> selectedIndices = selectedSourceIndices(
        m_timerDpcTable,
        m_timerDpcRows,
        clickedRow);

    QMenu menu(this);
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* refreshAction = menu.addAction(QIcon(":/Icon/process_refresh.svg"), kernelText("kernel.timer_dpc.menu.refresh", QStringLiteral("刷新 KTIMER/DPC")));
    QAction* copyRowsAction = menu.addAction(QIcon(":/Icon/process_copy_row.svg"), kernelText("kernel.context.menu.copy_row", QStringLiteral("复制选中行（TSV）")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowsAction, ks::ui::TableContextActionRole::CopyRows);
    QAction* copyDetailAction = menu.addAction(kernelText("kernel.hooks.menu.copy_detail", QStringLiteral("复制详情（选中行）")));
    copyRowsAction->setEnabled(!selectedIndices.empty());
    copyDetailAction->setEnabled(!selectedIndices.empty());

    // 反汇编与定位模块：弹菜单前从右键命中的那一行冻结 DPC 例程目标；
    // 点在空白处时不回退到旧选中行（rightClickedRow 为 -1），两项保持禁用。
    // rightClickedRow：右键实际命中的可视行号。
    const int rightClickedRow = clickedItem != nullptr
        ? m_timerDpcTable->indexAt(localPosition).row()
        : -1;
    const ks::ui::KernelAddressJumpTarget timerDpcJumpTarget =
        timerDpcJumpTargetForRow(m_timerDpcTable, m_timerDpcRows, rightClickedRow);
    ks::ui::AppendKernelAddressActions(menu, this, timerDpcJumpTarget);

    const QAction* selectedAction = menu.exec(m_timerDpcTable->viewport()->mapToGlobal(localPosition));
    if (selectedAction == refreshAction)
    {
        refreshTimerDpcAfterDynDataAsync();
    }
    else if (selectedAction == copyRowsAction)
    {
        QStringList lines;
        for (const std::size_t sourceIndex : selectedIndices)
        {
            lines.push_back(timerDpcRowAsTsv(m_timerDpcRows[sourceIndex]));
        }
        kernelHookCopyTextToClipboard(lines.join('\n'));
    }
    else if (selectedAction == copyDetailAction)
    {
        QStringList details;
        for (const std::size_t sourceIndex : selectedIndices)
        {
            details.push_back(m_timerDpcRows[sourceIndex].detailDocument.toPlainText(true));
        }
        kernelHookCopyTextToClipboard(details.join(QStringLiteral("\n\n---\n\n")));
    }
}

void KernelDock::showShadowSsdtContextMenu(const QPoint& localPosition)
{
    if (m_shadowSsdtTable == nullptr)
    {
        return;
    }

    QTableWidgetItem* clickedItem = m_shadowSsdtTable->itemAt(localPosition);
    const int clickedRow = clickedItem != nullptr ? m_shadowSsdtTable->indexAt(localPosition).row() : -1;
    const int clickedColumn = m_shadowSsdtTable->columnAt(localPosition.x());
    if (clickedItem != nullptr && !m_shadowSsdtTable->selectionModel()->isSelected(m_shadowSsdtTable->indexAt(localPosition)))
    {
        m_shadowSsdtTable->clearSelection();
        m_shadowSsdtTable->setCurrentCell(clickedRow, 0);
        m_shadowSsdtTable->selectRow(clickedRow);
    }

    const std::vector<std::size_t> selectedIndices = selectedSourceIndices(m_shadowSsdtTable, m_shadowSsdtRows, clickedRow >= 0 ? clickedRow : m_shadowSsdtTable->currentRow());
    const bool hasSelection = !selectedIndices.empty();

    QMenu menu(this);
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    // QMenu 默认不显示 QAction 的 tooltip；本菜单部分动作的说明或不可用原因写在 tooltip 里。
    menu.setToolTipsVisible(true);
    QAction* refreshAction = menu.addAction(QIcon(":/Icon/process_refresh.svg"), kernelText("kernel.hooks.shadow.menu.refresh", QStringLiteral("刷新 SSSDT")));
    QAction* restoreAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_terminate.svg")),
        kernelText(
            "kernel.hooks.shadow.menu.restore",
            QStringLiteral("恢复选中槽位为磁盘基线")));
    const KernelSsdtEntry* currentEntry = currentShadowSsdtEntry();
    refreshAction->setEnabled(!m_shadowSsdtRefreshRunning.load()
        && (!m_kernelActionOperations[3] || !m_kernelActionOperations[3]->isBusy()));
    restoreAction->setEnabled(
        !m_shadowSsdtRefreshRunning.load()
        && (!m_kernelActionOperations[3] || !m_kernelActionOperations[3]->isBusy())
        && currentEntry != nullptr
        && ssdtSlotCanRestore(*currentEntry)
        && selectedIndices.size() == 1U);
    if (currentEntry != nullptr
        && currentEntry->cleanTableValueIsOffset)
    {
        // 磁盘槽值的编码不能直接写回；比对结论是“一致”的行同样在悬停提示里说明不可用的原因。
        restoreAction->setToolTip(ssdtRestoreEncodingToolTip());
    }
    /*
     * SSSDT 槽位的首次写入监视。
     *
     * 与 SSDT 页同一个统一入口，形态也照它抄：SSSDT 行用的就是同一个
     * KernelSsdtEntry，已经带着 tableEntryAddress 与 tableEntrySize，
     * 所以这里不需要任何新的地址推导——推导槽位地址正是最容易算错、
     * 而且算错了也不会报错的一步。
     */
    QAction* watchAction = menu.addAction(
        kernelText(
            "kernel.hooks.shadow.menu.hvm_watch",
            QStringLiteral("HVM 监视：下一次写入这一槽位")));
    watchAction->setEnabled(
        currentEntry != nullptr
        && currentEntry->tableEntryAddress != 0U
        && selectedIndices.size() == 1U);
    watchAction->setToolTip(kernelText(
        "kernel.hooks.shadow.menu.hvm_watch.tip",
        QStringLiteral("装一条首次访问监视，等下一次有人写这一槽位时记下访问者的 RIP、模块与地址空间。命中不阻止写入，也不会让常驻退出；硬件实际监视的是这一项所在的整个 4 KiB 页。")));
    // 反汇编与定位模块：弹菜单前从右键命中的那一行冻结目标，放在复制分组之前；
    // 点在空白处时不回退到旧选中行，两项保持禁用。点击后的跳转由共享动作自己完成。
    const ks::ui::KernelAddressJumpTarget shadowJumpTarget =
        shadowSsdtJumpTargetForRow(m_shadowSsdtTable, m_shadowSsdtRows, clickedRow);
    // shadowJumpActions：共享两项动作的指针，只用于在菜单关闭后识别并跳过它们。
    const ks::ui::KernelAddressMenuActions shadowJumpActions =
        ks::ui::AppendKernelAddressActions(menu, this, shadowJumpTarget);
    menu.addSeparator();
    QMenu* copyMenu = menu.addMenu(QIcon(":/Icon/process_copy_row.svg"), kernelText("kernel.context.menu.copy", QStringLiteral("复制")));
    QAction* copyCurrentColumnAction = copyMenu->addAction(QIcon(":/Icon/process_copy_cell.svg"), kernelText("kernel.hooks.menu.copy_current_column", QStringLiteral("复制当前列（选中行）")));
    QAction* copyRowsAction = copyMenu->addAction(QIcon(":/Icon/process_copy_row.svg"), kernelText("kernel.context.menu.copy_row", QStringLiteral("复制选中行（TSV）")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowsAction, ks::ui::TableContextActionRole::CopyRows);
    QAction* copyRowsWithHeaderAction = copyMenu->addAction(kernelText("kernel.hooks.menu.copy_header_rows", QStringLiteral("复制表头+选中行（TSV）")));
    QAction* copyDetailAction = copyMenu->addAction(kernelText("kernel.hooks.menu.copy_detail", QStringLiteral("复制详情（选中行）")));
    copyMenu->addSeparator();
    QMenu* columnMenu = copyMenu->addMenu(kernelText("kernel.hooks.menu.copy_columns", QStringLiteral("复制指定栏目（选中行）")));
    for (int column = 0; column < static_cast<int>(ShadowSsdtColumn::Count); ++column)
    {
        QAction* action = columnMenu->addAction(shadowSsdtColumnHeader(static_cast<ShadowSsdtColumn>(column)));
        action->setData(column);
    }
    copyCurrentColumnAction->setEnabled(hasSelection);
    copyRowsAction->setEnabled(hasSelection);
    copyRowsWithHeaderAction->setEnabled(hasSelection);
    copyDetailAction->setEnabled(hasSelection);
    columnMenu->setEnabled(hasSelection);

    QAction* selectedAction = menu.exec(m_shadowSsdtTable->viewport()->mapToGlobal(localPosition));
    if (selectedAction == nullptr)
    {
        return;
    }
    if (selectedAction == shadowJumpActions.disassembleAction
        || selectedAction == shadowJumpActions.locateModuleAction)
    {
        // 共享两项动作已在 triggered 里完成跳转，这里不再处理。
        return;
    }
    if (selectedAction == refreshAction)
    {
        if (m_kernelActionOperations[3] && m_kernelActionOperations[3]->isBusy()) return;
        refreshShadowSsdtAsync();
        return;
    }
    if (selectedAction == watchAction && currentEntry != nullptr)
    {
        ks::ui::HvmWatchRequest request;
        request.virtualAddress = true;
        request.address = currentEntry->tableEntryAddress;
        // 槽宽由驱动回报（x64 上是 4 字节的编码偏移），不要写死。
        request.length = currentEntry->tableEntrySize != 0U
            ? currentEntry->tableEntrySize
            : sizeof(std::uint32_t);
        request.access = KSWORD_ARK_HVM_EPT_ACCESS_WRITE;
        request.label = kernelText(
            "kernel.hooks.shadow.menu.hvm_watch.label",
            QStringLiteral("SSSDT 槽位 #%1 %2"))
            .arg(currentEntry->serviceIndex)
            .arg(currentEntry->serviceNameText);
        ks::ui::openHvmWatch(this, request);
        return;
    }
    if (selectedAction == restoreAction)
    {
        restoreSelectedShadowSsdtBaseline();
        return;
    }
    if (!hasSelection)
    {
        return;
    }

    const auto copyColumn = [this, &selectedIndices](const ShadowSsdtColumn column) {
        QStringList values;
        for (const std::size_t sourceIndex : selectedIndices)
        {
            values.push_back(shadowSsdtColumnText(m_shadowSsdtRows[sourceIndex], column));
        }
        kernelHookCopyTextToClipboard(values.join('\n'));
    };

    if (selectedAction == copyCurrentColumnAction)
    {
        int column = clickedColumn >= 0 ? clickedColumn : m_shadowSsdtTable->currentColumn();
        if (column < 0 || column >= static_cast<int>(ShadowSsdtColumn::Count))
        {
            column = 0;
        }
        copyColumn(static_cast<ShadowSsdtColumn>(column));
        return;
    }
    if (selectedAction == copyRowsAction || selectedAction == copyRowsWithHeaderAction)
    {
        QStringList lines;
        if (selectedAction == copyRowsWithHeaderAction)
        {
            lines.push_back(headerAsTsv(static_cast<int>(ShadowSsdtColumn::Count), [](const int column) {
                return shadowSsdtColumnHeader(static_cast<ShadowSsdtColumn>(column));
            }));
        }
        for (const std::size_t sourceIndex : selectedIndices)
        {
            lines.push_back(shadowSsdtRowAsTsv(m_shadowSsdtRows[sourceIndex]));
        }
        kernelHookCopyTextToClipboard(lines.join('\n'));
        return;
    }
    if (selectedAction == copyDetailAction)
    {
        QStringList details;
        for (const std::size_t sourceIndex : selectedIndices)
        {
            details.push_back(m_shadowSsdtRows[sourceIndex].detailDocument.toPlainText(true));
        }
        kernelHookCopyTextToClipboard(details.join(QStringLiteral("\n\n---\n\n")));
        return;
    }

    if (columnMenu->actions().contains(selectedAction))
    {
        const int column = selectedAction->data().toInt();
        if (column >= 0 && column < static_cast<int>(ShadowSsdtColumn::Count))
        {
            copyColumn(static_cast<ShadowSsdtColumn>(column));
        }
    }
}

void KernelDock::showInlineHookContextMenu(const QPoint& localPosition)
{
    if (m_inlineHookTable == nullptr)
    {
        return;
    }

    QTableWidgetItem* clickedItem = m_inlineHookTable->itemAt(localPosition);
    const int clickedRow = clickedItem != nullptr ? m_inlineHookTable->indexAt(localPosition).row() : -1;
    const int clickedColumn = m_inlineHookTable->columnAt(localPosition.x());
    if (clickedItem != nullptr && !m_inlineHookTable->selectionModel()->isSelected(m_inlineHookTable->indexAt(localPosition)))
    {
        m_inlineHookTable->clearSelection();
        m_inlineHookTable->setCurrentCell(clickedRow, 0);
        m_inlineHookTable->selectRow(clickedRow);
    }

    const std::vector<std::size_t> selectedIndices = selectedSourceIndices(m_inlineHookTable, m_inlineHookRows, clickedRow >= 0 ? clickedRow : m_inlineHookTable->currentRow());
    const bool hasSelection = !selectedIndices.empty();

    QMenu menu(this);
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* refreshAction = menu.addAction(QIcon(":/Icon/process_refresh.svg"), kernelText("kernel.hooks.inline.menu.rescan", QStringLiteral("重新扫描 Inline Hook")));
    QAction* patchAction = menu.addAction(QIcon(":/Icon/process_terminate.svg"), kernelText("kernel.hooks.inline.menu.patch_current", QStringLiteral("NOP 覆盖选中")));
    const bool actionReady = !m_inlineHookRefreshRunning.load()
        && (!m_kernelActionOperations[4] || (!m_kernelActionOperations[4]->isBusy()
            && !m_kernelActionOperations[4]->property("kernel_hook_action_confirming").toBool()));
    refreshAction->setEnabled(actionReady);
    patchAction->setEnabled(hasSelection && actionReady);
    const bool hasSingleInlineHook = selectedIndices.size() == 1U && selectedIndices.front() < m_inlineHookRows.size();
    const QString inlineHookDiskPath = hasSingleInlineHook
        ? m_inlineHookRows[selectedIndices.front()].diskBaselinePathText.trimmed()
        : QString();
    QAction* uploadVirusTotalAction = ks::online_scan::addVirusTotalSandboxMenu(
        &menu,
        this,
        [this, hasSingleInlineHook, inlineHookDiskPath, selectedIndices]() -> ks::online_scan::SandboxUploadTarget
        {
            // 输入：Inline Hook 当前单选行。
            // 处理：使用磁盘基线路径作为所属模块文件路径，不从模块名猜测路径。
            // 返回：待上传路径和来源说明。
            ks::online_scan::SandboxUploadTarget uploadTarget;
            if (!hasSingleInlineHook || selectedIndices.front() >= m_inlineHookRows.size())
            {
                uploadTarget.errorText = kernelText("kernel.hooks.inline.upload.single_row", QStringLiteral("请只选择一条 Inline Hook 记录。"));
                return uploadTarget;
            }
            const KernelInlineHookEntry& entry = m_inlineHookRows[selectedIndices.front()];
            uploadTarget.filePath = inlineHookDiskPath;
            uploadTarget.sourceText = kernelText("kernel.hooks.inline.upload.source", QStringLiteral("Inline Hook 模块 %1!%2"))
                .arg(entry.moduleNameText, entry.functionNameText);
            if (uploadTarget.filePath.trimmed().isEmpty())
            {
                uploadTarget.errorText = kernelText("kernel.hooks.inline.upload.no_disk_path", QStringLiteral("当前 Inline Hook 行没有可用磁盘基线路径。"));
            }
            return uploadTarget;
        });
    if (uploadVirusTotalAction != nullptr)
    {
        uploadVirusTotalAction->setEnabled(hasSingleInlineHook && QFileInfo(inlineHookDiskPath).isFile());
    }
    // 反汇编与定位模块：弹菜单前从右键命中的那一行冻结目标，放在复制分组之前；
    // 点在空白处时不回退到旧选中行，两项保持禁用。点击后的跳转由共享动作自己完成。
    const InlineHookJumpPlan inlineJumpPlan =
        inlineHookJumpPlanForRow(m_inlineHookTable, m_inlineHookRows, clickedRow);
    // inlineJumpActions：共享两项动作的指针，只用于在菜单关闭后识别并跳过它们。
    const ks::ui::KernelAddressMenuActions inlineJumpActions =
        ks::ui::AppendKernelAddressActions(menu, this, inlineJumpPlan.primary);
    // functionEntryAction：“反汇编此处”看的是跳转目标时，再给被检测函数的入口单独一项；
    // 没有跳转目标时“反汇编此处”已经指向函数入口，不重复添加，保持为空。
    QAction* functionEntryAction = nullptr;
    if (inlineJumpPlan.hasDistinctFunctionEntry)
    {
        functionEntryAction = menu.addAction(
            QIcon(QStringLiteral(":/Icon/process_details.svg")),
            ks::i18n::sourceText(QStringLiteral("反汇编函数入口")));
        functionEntryAction->setToolTip(ks::i18n::sourceText(
            QStringLiteral("只读打开函数入口的反汇编，查看开头的指令是否被改写")));
    }
    menu.addSeparator();
    QMenu* copyMenu = menu.addMenu(QIcon(":/Icon/process_copy_row.svg"), kernelText("kernel.context.menu.copy", QStringLiteral("复制")));
    QAction* copyCurrentColumnAction = copyMenu->addAction(QIcon(":/Icon/process_copy_cell.svg"), kernelText("kernel.hooks.menu.copy_current_column", QStringLiteral("复制当前列（选中行）")));
    QAction* copyRowsAction = copyMenu->addAction(QIcon(":/Icon/process_copy_row.svg"), kernelText("kernel.context.menu.copy_row", QStringLiteral("复制选中行（TSV）")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowsAction, ks::ui::TableContextActionRole::CopyRows);
    QAction* copyRowsWithHeaderAction = copyMenu->addAction(kernelText("kernel.hooks.menu.copy_header_rows", QStringLiteral("复制表头+选中行（TSV）")));
    QAction* copyDetailAction = copyMenu->addAction(kernelText("kernel.hooks.menu.copy_detail", QStringLiteral("复制详情（选中行）")));
    copyMenu->addSeparator();
    QMenu* columnMenu = copyMenu->addMenu(kernelText("kernel.hooks.menu.copy_columns", QStringLiteral("复制指定栏目（选中行）")));
    for (int column = 0; column < static_cast<int>(InlineHookColumn::Count); ++column)
    {
        QAction* action = columnMenu->addAction(inlineHookColumnHeader(static_cast<InlineHookColumn>(column)));
        action->setData(column);
    }
    copyCurrentColumnAction->setEnabled(hasSelection);
    copyRowsAction->setEnabled(hasSelection);
    copyRowsWithHeaderAction->setEnabled(hasSelection);
    copyDetailAction->setEnabled(hasSelection);
    columnMenu->setEnabled(hasSelection);

    QAction* selectedAction = menu.exec(m_inlineHookTable->viewport()->mapToGlobal(localPosition));
    if (selectedAction == nullptr)
    {
        return;
    }
    if (functionEntryAction != nullptr && selectedAction == functionEntryAction)
    {
        // 使用弹菜单前冻结的函数入口，不再读取当前选中行。
        ks::ui::OpenKernelAddressDisassembly(this, inlineJumpPlan.functionEntry);
        return;
    }
    if (selectedAction == inlineJumpActions.disassembleAction
        || selectedAction == inlineJumpActions.locateModuleAction)
    {
        // 共享两项动作已在 triggered 里完成跳转，这里不再处理。
        return;
    }
    if (selectedAction == refreshAction)
    {
        if (m_kernelActionOperations[4] && (m_kernelActionOperations[4]->isBusy()
            || m_kernelActionOperations[4]->property("kernel_hook_action_confirming").toBool())) return;
        refreshInlineHooksAsync();
        return;
    }
    if (selectedAction == patchAction)
    {
        patchSelectedInlineHookWithNop();
        return;
    }
    if (selectedAction == uploadVirusTotalAction)
    {
        return;
    }
    if (!hasSelection)
    {
        return;
    }

    const auto copyColumn = [this, &selectedIndices](const InlineHookColumn column) {
        QStringList values;
        for (const std::size_t sourceIndex : selectedIndices)
        {
            values.push_back(inlineHookColumnText(m_inlineHookRows[sourceIndex], column));
        }
        kernelHookCopyTextToClipboard(values.join('\n'));
    };

    if (selectedAction == copyCurrentColumnAction)
    {
        int column = clickedColumn >= 0 ? clickedColumn : m_inlineHookTable->currentColumn();
        if (column < 0 || column >= static_cast<int>(InlineHookColumn::Count))
        {
            column = 0;
        }
        copyColumn(static_cast<InlineHookColumn>(column));
        return;
    }
    if (selectedAction == copyRowsAction || selectedAction == copyRowsWithHeaderAction)
    {
        QStringList lines;
        if (selectedAction == copyRowsWithHeaderAction)
        {
            lines.push_back(headerAsTsv(static_cast<int>(InlineHookColumn::Count), [](const int column) {
                return inlineHookColumnHeader(static_cast<InlineHookColumn>(column));
            }));
        }
        for (const std::size_t sourceIndex : selectedIndices)
        {
            lines.push_back(inlineHookRowAsTsv(m_inlineHookRows[sourceIndex]));
        }
        kernelHookCopyTextToClipboard(lines.join('\n'));
        return;
    }
    if (selectedAction == copyDetailAction)
    {
        QStringList details;
        for (const std::size_t sourceIndex : selectedIndices)
        {
            details.push_back(m_inlineHookRows[sourceIndex].detailDocument.toPlainText(true));
        }
        kernelHookCopyTextToClipboard(details.join(QStringLiteral("\n\n---\n\n")));
        return;
    }
    if (columnMenu->actions().contains(selectedAction))
    {
        const int column = selectedAction->data().toInt();
        if (column >= 0 && column < static_cast<int>(InlineHookColumn::Count))
        {
            copyColumn(static_cast<InlineHookColumn>(column));
        }
    }
}

void KernelDock::showIatEatHookContextMenu(const QPoint& localPosition)
{
    if (m_iatEatHookTable == nullptr)
    {
        return;
    }

    QTableWidgetItem* clickedItem = m_iatEatHookTable->itemAt(localPosition);
    const int clickedRow = clickedItem != nullptr ? m_iatEatHookTable->indexAt(localPosition).row() : -1;
    const int clickedColumn = m_iatEatHookTable->columnAt(localPosition.x());
    if (clickedItem != nullptr && !m_iatEatHookTable->selectionModel()->isSelected(m_iatEatHookTable->indexAt(localPosition)))
    {
        m_iatEatHookTable->clearSelection();
        m_iatEatHookTable->setCurrentCell(clickedRow, 0);
        m_iatEatHookTable->selectRow(clickedRow);
    }

    const std::vector<std::size_t> selectedIndices = selectedSourceIndices(m_iatEatHookTable, m_iatEatHookRows, clickedRow >= 0 ? clickedRow : m_iatEatHookTable->currentRow());
    const bool hasSelection = !selectedIndices.empty();

    QMenu menu(this);
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* refreshAction = menu.addAction(QIcon(":/Icon/process_refresh.svg"), kernelText("kernel.hooks.iat.menu.rescan", QStringLiteral("重新扫描 IAT/EAT")));
    // 反汇编与定位模块：弹菜单前从右键命中的那一行冻结目标，放在复制分组之前；
    // 点在空白处时不回退到旧选中行，两项保持禁用。点击后的跳转由共享动作自己完成。
    const ks::ui::KernelAddressJumpTarget iatEatJumpTarget =
        iatEatHookJumpTargetForRow(m_iatEatHookTable, m_iatEatHookRows, clickedRow);
    // iatEatJumpActions：共享两项动作的指针，只用于在菜单关闭后识别并跳过它们。
    const ks::ui::KernelAddressMenuActions iatEatJumpActions =
        ks::ui::AppendKernelAddressActions(menu, this, iatEatJumpTarget);
    menu.addSeparator();
    QMenu* copyMenu = menu.addMenu(QIcon(":/Icon/process_copy_row.svg"), kernelText("kernel.context.menu.copy", QStringLiteral("复制")));
    QAction* copyCurrentColumnAction = copyMenu->addAction(QIcon(":/Icon/process_copy_cell.svg"), kernelText("kernel.hooks.menu.copy_current_column", QStringLiteral("复制当前列（选中行）")));
    QAction* copyRowsAction = copyMenu->addAction(QIcon(":/Icon/process_copy_row.svg"), kernelText("kernel.context.menu.copy_row", QStringLiteral("复制选中行（TSV）")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowsAction, ks::ui::TableContextActionRole::CopyRows);
    QAction* copyRowsWithHeaderAction = copyMenu->addAction(kernelText("kernel.hooks.menu.copy_header_rows", QStringLiteral("复制表头+选中行（TSV）")));
    QAction* copyDetailAction = copyMenu->addAction(kernelText("kernel.hooks.menu.copy_detail", QStringLiteral("复制详情（选中行）")));
    copyMenu->addSeparator();
    QMenu* columnMenu = copyMenu->addMenu(kernelText("kernel.hooks.menu.copy_columns", QStringLiteral("复制指定栏目（选中行）")));
    for (int column = 0; column < static_cast<int>(IatEatHookColumn::Count); ++column)
    {
        QAction* action = columnMenu->addAction(iatEatColumnHeader(static_cast<IatEatHookColumn>(column)));
        action->setData(column);
    }
    copyCurrentColumnAction->setEnabled(hasSelection);
    copyRowsAction->setEnabled(hasSelection);
    copyRowsWithHeaderAction->setEnabled(hasSelection);
    copyDetailAction->setEnabled(hasSelection);
    columnMenu->setEnabled(hasSelection);

    QAction* selectedAction = menu.exec(m_iatEatHookTable->viewport()->mapToGlobal(localPosition));
    if (selectedAction == nullptr)
    {
        return;
    }
    if (selectedAction == iatEatJumpActions.disassembleAction
        || selectedAction == iatEatJumpActions.locateModuleAction)
    {
        // 共享两项动作已在 triggered 里完成跳转，这里不再处理。
        return;
    }
    if (selectedAction == refreshAction)
    {
        refreshIatEatHooksAsync();
        return;
    }
    if (!hasSelection)
    {
        return;
    }

    const auto copyColumn = [this, &selectedIndices](const IatEatHookColumn column) {
        QStringList values;
        for (const std::size_t sourceIndex : selectedIndices)
        {
            values.push_back(iatEatColumnText(m_iatEatHookRows[sourceIndex], column));
        }
        kernelHookCopyTextToClipboard(values.join('\n'));
    };

    if (selectedAction == copyCurrentColumnAction)
    {
        int column = clickedColumn >= 0 ? clickedColumn : m_iatEatHookTable->currentColumn();
        if (column < 0 || column >= static_cast<int>(IatEatHookColumn::Count))
        {
            column = 0;
        }
        copyColumn(static_cast<IatEatHookColumn>(column));
        return;
    }
    if (selectedAction == copyRowsAction || selectedAction == copyRowsWithHeaderAction)
    {
        QStringList lines;
        if (selectedAction == copyRowsWithHeaderAction)
        {
            lines.push_back(headerAsTsv(static_cast<int>(IatEatHookColumn::Count), [](const int column) {
                return iatEatColumnHeader(static_cast<IatEatHookColumn>(column));
            }));
        }
        for (const std::size_t sourceIndex : selectedIndices)
        {
            lines.push_back(iatEatRowAsTsv(m_iatEatHookRows[sourceIndex]));
        }
        kernelHookCopyTextToClipboard(lines.join('\n'));
        return;
    }
    if (selectedAction == copyDetailAction)
    {
        QStringList details;
        for (const std::size_t sourceIndex : selectedIndices)
        {
            details.push_back(m_iatEatHookRows[sourceIndex].detailDocument.toPlainText(true));
        }
        kernelHookCopyTextToClipboard(details.join(QStringLiteral("\n\n---\n\n")));
        return;
    }
    if (columnMenu->actions().contains(selectedAction))
    {
        const int column = selectedAction->data().toInt();
        if (column >= 0 && column < static_cast<int>(IatEatHookColumn::Count))
        {
            copyColumn(static_cast<IatEatHookColumn>(column));
        }
    }
}

void KernelDock::patchSelectedInlineHookWithNop()
{
    auto& slot = m_kernelActionOperations[4];
    if (!slot)
    {
        slot = new ks::ui::AsyncOperation(this);
        slot->setStateChangedCallback([this, operation = slot] {
            const bool busy = operation && operation->isBusy();
            const bool scanning = m_inlineHookRefreshRunning.load();
            if (m_refreshInlineHookButton) m_refreshInlineHookButton->setEnabled(!busy && !scanning);
            if (m_patchInlineHookButton) m_patchInlineHookButton->setEnabled(!busy && !scanning);
        });
    }
    const QPointer<ks::ui::AsyncOperation> operation(slot);
    if (m_inlineHookRefreshRunning.load() || operation->isBusy() || operation->property("kernel_hook_action_confirming").toBool()) return;
    const QPointer<KernelDock> owner(this);
    const KernelInlineHookEntry* entry = currentInlineHookEntry();
    if (entry == nullptr)
    {
        QMessageBox::warning(this, kernelText("kernel.hooks.inline.patch.title", QStringLiteral("NOP 覆盖 Inline Hook")), kernelText("kernel.hooks.inline.patch.no_selection", QStringLiteral("请先选择一条 Inline Hook 记录。")));
        return;
    }

    const KernelInlineHookEntry snapshot = *entry;
    entry = &snapshot;
    const std::uint32_t patchBytes = inlineHookPatchLength(entry->hookType, entry->currentByteCount);
    if (patchBytes == 0U)
    {
        QMessageBox::warning(
            this,
            kernelText("kernel.hooks.inline.patch.title", QStringLiteral("NOP 覆盖 Inline Hook")),
            kernelText("kernel.hooks.inline.patch.unsuitable", QStringLiteral("这种 Hook 类型不支持 NOP 覆盖：%1")).arg(entry->hookTypeText));
        return;
    }

    operation->setProperty("kernel_hook_action_confirming", true);
    if (m_refreshInlineHookButton) m_refreshInlineHookButton->setEnabled(false);
    if (m_patchInlineHookButton) m_patchInlineHookButton->setEnabled(false);
    // confirmRequest：首次确认的目标与后果。确认后只向驱动提交检查请求，写入前还有第二次确认。
    ks::ui::DestructiveConfirmRequest confirmRequest;
    confirmRequest.windowTitle = kernelText("kernel.hooks.inline.patch.confirm.title", QStringLiteral("NOP 覆盖确认"));
    confirmRequest.headline = ks::i18n::sourceText(QStringLiteral("即将把函数开头的 %1 个字节改写成 NOP。")).arg(patchBytes);
    confirmRequest.actionTitle = ks::i18n::sourceText(QStringLiteral("NOP 覆盖"));
    confirmRequest.targetDescription = kernelText("kernel.hooks.inline.patch.confirm.message", QStringLiteral("模块: %1\n函数: %2\n地址: %3\n类型: %4"))
        .arg(kernelHookSafeText(entry->moduleNameText))
        .arg(kernelHookSafeText(entry->functionNameText))
        .arg(kernelHookFormatAddress(entry->functionAddress))
        .arg(entry->hookTypeText);
    confirmRequest.riskDescription = ks::i18n::sourceText(QStringLiteral("不会还原原始指令，可能立即蓝屏，本页无法撤销。\n写入前还会再确认一次。"));
    // firstConfirmed：用户是否点了“NOP 覆盖”；取消、Esc、关窗都为 false。
    const bool firstConfirmed = ks::ui::confirmDestructiveAction(this, confirmRequest);
    if (!owner || !operation) return;
    operation->setProperty("kernel_hook_action_confirming", false);
    if (m_refreshInlineHookButton) m_refreshInlineHookButton->setEnabled(!m_inlineHookRefreshRunning.load());
    if (m_patchInlineHookButton) m_patchInlineHookButton->setEnabled(!m_inlineHookRefreshRunning.load());
    if (!firstConfirmed)
    {
        return;
    }

    struct PatchRequest {
        KernelInlineHookEntry snapshot;
        std::uint32_t patchBytes;
        unsigned long flags;
    };
    const auto worker = [](const PatchRequest& value) {
        const ksword::ark::DriverClient client;
        return client.patchInlineHook(value.snapshot.functionAddress,
            KSWORD_ARK_INLINE_PATCH_MODE_NOP_BRANCH, value.patchBytes,
            value.snapshot.currentBytes, {}, value.flags);
    };
    const auto showRequestFailure = [this](const ksword::ark::KernelInlinePatchResult& patchResult) {
        QMessageBox::warning(
            this,
            kernelText("kernel.hooks.inline.patch.title", QStringLiteral("NOP 覆盖 Inline Hook")),
            kernelText("kernel.hooks.inline.patch.request_failed", QStringLiteral("NOP 覆盖请求失败，未写入任何字节：\n%1")).arg(friendlyKernelHookIoMessage(patchResult.io.message)));
    };
    const auto applyResult = [this, owner, snapshot](const ksword::ark::KernelInlinePatchResult& patchResult, std::uint64_t) {
        const QString resultText = kernelText("kernel.hooks.inline.patch.result", QStringLiteral(
            "NOP 覆盖结果\n"
            "函数: %1!%2\n"
            "地址: %3\n"
            "状态: %4\n"
            "写入字节: %5\n"
            "LastStatus: %6\n"
            "R3信息: %7"))
            .arg(kernelHookSafeText(snapshot.moduleNameText))
            .arg(kernelHookSafeText(snapshot.functionNameText))
            .arg(kernelHookFormatAddress(snapshot.functionAddress))
            .arg(kernelHookStatusText(patchResult.status))
            .arg(patchResult.bytesPatched)
            .arg(kernelHookFormatNtStatus(patchResult.lastStatus))
            .arg(friendlyKernelHookIoMessage(patchResult.io.message));

        // 摘除回执只写详情区（含状态与写入字节数）；成功后重新扫描，摘要行随之显示采集状态。
        if (m_inlineHookDetailEditor != nullptr)
        {
            m_inlineHookDetailEditor->setDocument(ks::ui::FieldDocument{}.note(resultText));
        }
        if (!owner) return true;
        if (patchResult.status == KSWORD_ARK_KERNEL_HOOK_STATUS_PATCHED)
        {
            refreshInlineHooksAsync();
        }
        else
        {
            QMessageBox::warning(this, kernelText("kernel.hooks.inline.patch.title", QStringLiteral("NOP 覆盖 Inline Hook")), resultText);
        }
        return true;
    };
    operation->submitTransaction<PatchRequest, ksword::ark::KernelInlinePatchResult>(PatchRequest{snapshot, patchBytes, 0UL}, worker,
        [this, owner, operation, snapshot, patchBytes, worker, applyResult, showRequestFailure](const ksword::ark::KernelInlinePatchResult& patchResult, std::uint64_t ticket) {
            if (!patchResult.io.ok) { showRequestFailure(patchResult); return true; }
            if (patchResult.status != KSWORD_ARK_KERNEL_HOOK_STATUS_FORCE_REQUIRED)
                return applyResult(patchResult, ticket);
            const QPointer<QMessageBox> warningBox(new QMessageBox(this));
            warningBox->setIcon(QMessageBox::Warning);
            warningBox->setWindowTitle(kernelText("kernel.hooks.inline.patch.force.title", QStringLiteral("强制写入 NOP")));
            warningBox->setText(kernelText("kernel.hooks.inline.patch.force.rejected", QStringLiteral("驱动要求再次确认，目前尚未写入。")));
            warningBox->setInformativeText(
                kernelText("kernel.hooks.inline.patch.force.message", QStringLiteral("目标函数: %1!%2\n地址: %3\n补丁长度: %4 字节\nR0状态: %5\nLastStatus: %6\n\n写入后立即生效，不会还原原始指令，可能立即蓝屏，本页无法撤销。"))
                .arg(kernelHookSafeText(snapshot.moduleNameText))
                .arg(kernelHookSafeText(snapshot.functionNameText))
                .arg(kernelHookFormatAddress(snapshot.functionAddress))
                .arg(patchBytes)
                .arg(kernelHookStatusText(patchResult.status))
                .arg(kernelHookFormatNtStatus(patchResult.lastStatus)));
            warningBox->setStandardButtons(QMessageBox::Cancel);
            warningBox->setDefaultButton(QMessageBox::Cancel);
            QPushButton* forceButton = warningBox->addButton(kernelText("kernel.hooks.inline.patch.force.continue", QStringLiteral("写入 NOP")), QMessageBox::DestructiveRole);
            warningBox->exec();
            if (!owner || !operation || !warningBox) return true;
            const bool forceAccepted = warningBox->clickedButton() == forceButton;
            warningBox->deleteLater();
            if (!operation->isCurrent(ticket)) return true;
            if (!forceAccepted)
            {
                if (m_inlineHookDetailEditor != nullptr)
                {
                    m_inlineHookDetailEditor->setDocument(ks::ui::FieldDocument{}.note(kernelText("kernel.hooks.inline.patch.force.cancelled", QStringLiteral("状态：已取消 NOP 覆盖，未写入"))));
                }
                return true;
            }

            QTimer::singleShot(0, this, [this, owner, operation, snapshot, patchBytes, ticket, worker, applyResult] {
                if (!owner || !operation || !operation->isCurrent(ticket)) return;
                operation->completeDeferred(ticket);
                if (!owner || !operation || operation->isBusy()) return;
                operation->submitTransaction<PatchRequest, ksword::ark::KernelInlinePatchResult>(
                    PatchRequest{snapshot, patchBytes, KSWORD_ARK_KERNEL_PATCH_FLAG_FORCE}, worker, applyResult,
                    [applyResult](std::exception_ptr failure) {
                        ksword::ark::KernelInlinePatchResult failed{};
                        failed.io.win32Error = ERROR_GEN_FAILURE;
                        try { if (failure) std::rethrow_exception(failure); }
                        catch (const std::exception& error) { failed.io.message = error.what(); }
                        catch (...) {}
                        applyResult(failed, 0);
                    });
            });
            return false;
        },
        [showRequestFailure](std::exception_ptr failure) {
            ksword::ark::KernelInlinePatchResult failed{};
            failed.io.win32Error = ERROR_GEN_FAILURE;
            try { if (failure) std::rethrow_exception(failure); }
            catch (const std::exception& error) { failed.io.message = error.what(); }
            catch (...) {}
            showRequestFailure(failed);
        });
}
