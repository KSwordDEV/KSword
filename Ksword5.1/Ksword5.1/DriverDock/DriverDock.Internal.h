#pragma once

// ============================================================
// DriverDock.Internal.h
// 作用：
// - 汇总 DriverDock 多个 .cpp 共享的 Qt/Win32 include 与内部工具声明；
// - 替代旧的文本拼接式实现，保持概览、操作和 R0 调试捕获逻辑独立编译；
// - 仅供 DriverDock 内部实现使用，不改变 DriverDock 对外接口。
// ============================================================

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <winioctl.h>

#include "DriverDock.h"
#include "../theme.h"
#include "../UI/CodeEditorWidget.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../Internationalization/LanguageManager.h"
#include "../ArkDriverClient/ArkDriverEvidence.h"

#include <QAbstractItemView>
#include <QAction>
#include <QBrush>
#include <QButtonGroup>
#include <QChar>
#include <QCheckBox>
#include <QClipboard>
#include <QColor>
#include <QComboBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QGridLayout>
#include <QGuiApplication>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QIcon>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMetaObject>
#include <QMessageBox>
#include <QModelIndex>
#include <QModelIndexList>
#include <QSignalBlocker>
#include <QPlainTextEdit>
#include <QPoint>
#include <QPointer>
#include <QPixmap>
#include <QPushButton>
#include <QRadioButton>
#include <QRegularExpression>
#include <QRunnable>
#include <QShowEvent>
#include <QSplitter>
#include <QSpinBox>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QThreadPool>
#include <QTabWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <limits>
#include <string>
#include <thread>
#include <vector>

#include <Psapi.h>
#include <winsvc.h>

#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Psapi.lib")

namespace ksword::driver_dock_internal
{
    // driverText：
    // - 输入：稳定上下文键与中文源文本；
    // - 处理：中文保持调用点原文，英文按 DriverDock 场景解析上下文翻译；
    // - 返回：当前语言下的界面文本。
    QString driverText(const char* contextKey, const QString& sourceText);

    // swapDriverEvidenceSourceTextMode：
    // - 后台证据线程启用时让 driverText 只返回调用点源文本，不访问 LanguageManager；
    // - 返回调用前模式，供 RAII 在离开工作线程采集范围时恢复。
    bool swapDriverEvidenceSourceTextMode(bool sourceTextOnly);

    // DriverDock 表头工厂：集中维护各只读表格的列语义，便于语言切换时重绘。
    QStringList driverServiceTableHeaders();
    QStringList driverModuleTableHeaders();
    QStringList driverObjectEvidenceTableHeaders();
    QStringList driverDeviceObjectTableHeaders();
    QStringList driverEvidenceTableHeaders();
    QStringList driverIntegrityTableHeaders();
    QStringList driverMajorFunctionTableHeaders();
    QStringList driverModuleCrossViewTableHeaders();
    QStringList driverUnloadedDriverTableHeaders();

    // ModuleRecordIndexRole：
    // - 输入：写入已加载模块表格的第一列单元格；
    // - 处理：保存该行对应 m_loadedModuleCache/m_loadedModuleEvidenceCache 的源索引；
    // - 返回：常量本身无返回值，读取时用于从 UI 行反查缓存。
    constexpr int ModuleRecordIndexRole = Qt::UserRole + 41;
    constexpr int ModuleNameColumn = 0;       // ModuleNameColumn：模块名列。
    constexpr int ModuleBaseColumn = 1;       // ModuleBaseColumn：模块基址列。
    constexpr int ModuleSignatureColumn = 2;  // ModuleSignatureColumn：数字签名信任链列。
    constexpr int ModuleEvidenceFirstColumn = 3; // ModuleEvidenceFirstColumn：DriverObject 起始证据列。
    constexpr int ModuleEvidenceLastColumn = 8; // ModuleEvidenceLastColumn：Callback 末尾证据列。
    constexpr int ModuleImagePathColumn = 9;  // ModuleImagePathColumn：模块磁盘映像路径列。
    constexpr int ModuleVerdictColumn = 10;   // ModuleVerdictColumn：判定徽章列（逻辑列在最后，显示时移到模块名右侧）。
    constexpr int ModuleTableColumnCount = 11; // ModuleTableColumnCount：已加载模块表总列数。
    // ModuleVerdictKindRole：判定列单元格上保存的判定类别（int），筛选标签据此过滤，不重算证据。
    constexpr int ModuleVerdictKindRole = Qt::UserRole + 43;
    // ModuleSignatureOutcomeRole：判定列单元格上保存的签名检查结论（int）。
    // 判定文字优先显示“证据可疑”，签名结论单独保存，“签名无效”“无法检查”筛选与计数据此判断，
    // 同时证据可疑的模块也不会漏计。
    constexpr int ModuleSignatureOutcomeRole = Qt::UserRole + 44;

    // ===== 驱动完整性页与 Module Cross-View 页（列表骨架见 DriverDock.IntegrityVerdict.h）=====
    // 判定列都追加在逻辑列最后（不改动原列号），显示时移到第一列右侧。
    constexpr int IntegrityVerdictColumn = 8;     // IntegrityVerdictColumn：完整性表判定列。
    constexpr int CrossViewVerdictColumn = 7;     // CrossViewVerdictColumn：Cross-View 表判定列。
    constexpr int CrossViewTableColumnCount = 8;  // CrossViewTableColumnCount：Cross-View 表总列数。
    // IntegrityCacheIndexRole：两张表第 0 列单元格保存的 m_driverIntegrityCache 下标（qulonglong），
    // 详情区、说明条与右键菜单据此找回该行证据。
    constexpr int IntegrityCacheIndexRole = Qt::UserRole + 1;

    // 完整性证据文字工具（定义在 DriverDock.CrossViewVerdict.cpp），完整性表与 Cross-View 表共用：
    // - integrityEntryStatusText：单条证据的 entryStatus → 短状态文字，未知值保留数字；
    // - integritySourceText：KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_* 位集合 → 来源摘要；
    // - integritySummaryText：一行证据的摘要（风险、状态、来源与截断后的 R0 说明），供“说明/Detail”列显示。
    QString integrityEntryStatusText(std::uint32_t statusValue);
    QString integritySourceText(std::uint32_t sourceMask);
    QString integritySummaryText(const ksword::ark::DriverIntegrityEvidenceEntry& row);

    // DriverDock 内部工具：输入 UI/Win32 数据，返回格式化文本或操作状态。
    std::wstring toWideString(const QString& textValue);
    QTableWidgetItem* createReadOnlyItem(const QString& textValue);
    QString formatAddress(std::uint64_t addressValue);
    QString formatCompactAddress(std::uint64_t addressValue);
    QString formatHex32(std::uint32_t value);
    QString formatNtStatusText(long statusValue);
    QString friendlyDriverIoMessage(const std::string& rawMessage);
    // describeDriverCollection：F-05 采集状态归一层的 UI 渲染入口。
    // 状态由 ArkDriverEvidence.h 的 toCollectionOutcome 判定，不再靠诊断文本子串猜；
    // 原始 NTSTATUS/Win32 码一律保留在输出里。
    QString describeDriverCollection(const ksword::ark::IoResult& ioResult,
                                     bool unsupported = false,
                                     bool partial = false);
    bool isDriverSignatureLoadError(DWORD errorCode);
    QString formatWin32ErrorTextForAdvice(DWORD errorCode);
    QString buildDriverSignatureLoadAdvice(DWORD errorCode, const QString& serviceNameText, const QString& binaryPathText);
    QString driverObjectQueryStatusText(std::uint32_t statusValue);
    QString driverForceUnloadStatusText(std::uint32_t statusValue);
    QString driverMajorFunctionName(std::uint32_t majorFunction);
    QString driverDeviceTypeText(std::uint32_t deviceType);
    QString driverDispatchLocationText(std::uint32_t flags);
    // driverStartIoStateText：把 DriverStartIo 的三态（空值/读取失败/非空）渲染成一行文本；
    // 非空时复用 dispatch 的位置判定，空值不是异常。
    // queryOk 用来把 NOT_QUERIED 的两个来源分开：协议较旧 vs DriverObject 查询失败。
    QString driverStartIoStateText(const ksword::ark::DriverStartIoEntry& entry, bool queryOk);
}
