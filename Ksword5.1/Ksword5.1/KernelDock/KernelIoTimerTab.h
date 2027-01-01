#pragma once

// ============================================================
// KernelIoTimerTab.h
// 作用说明：
// 1) 枚举对象命名空间中的 DriverObject，并通过 ArkDriverClient 查询其 DeviceObject；
// 2) 展示 WDK 公开 DEVICE_OBJECT.Timer 字段形成的 IoTimer 清单；
// 3) 经双重确认后由 R0 重新核对 DriverObject/DeviceObject/PIO_TIMER，
//    再调用公开 IoStartTimer/IoStopTimer；不解引用私有 IO_TIMER 布局。
// ============================================================

#include <QWidget>

#include <atomic>  // std::atomic_bool：首轮/手动刷新互斥。
#include <cstdint> // std::uintXX_t：固定宽度地址与计数。
#include <limits>
#include <vector>  // std::vector：后台快照与 UI 行缓存。

#include "../UI/StructuredFieldView.h"
namespace ks::ui { class AsyncOperation; }
namespace ks::ui { class InlineProgressStrip; }
namespace ksword::kernel_progress { class ThrottledProgressRelay; }
class QEvent;
class QLabel;
class QLineEdit;
class QPoint;
class QPushButton;
class QTableWidget;
class QTimer;

// KernelIoTimerTab：旧版 SKT64 IoTimer 视图的安全等效实现。
class KernelIoTimerTab final : public QWidget
{
public:
    explicit KernelIoTimerTab(QWidget* parent = nullptr);
    ~KernelIoTimerTab() override;

    // requestInitialRefresh：仅在用户第一次打开子页时触发昂贵的全 DriverObject 查询。
    void requestInitialRefresh();

protected:
    void changeEvent(QEvent* event) override;

private:
    enum class Column
    {
        TimerAddress = 0,
        DeviceObject,
        DriverObject,
        DriverName,
        DeviceName,
        NamespacePath,
        QueryStatus,
        Count
    };

    // IoTimerRow：一个带非空 DEVICE_OBJECT.Timer 的设备对象快照。
    struct IoTimerRow
    {
        std::uint64_t timerAddress = 0;
        std::uint64_t deviceObjectAddress = 0;
        std::uint64_t driverObjectAddress = 0;
        QString driverName;
        QString deviceName;
        QString namespacePath;
        QString imagePath;
        QString queryStatus;
        std::uint32_t queryProtocolVersion = 0;
        std::uint32_t queryFieldFlags = 0;
    };

    // Snapshot：后台全量查询结果和完整性统计。
    struct Snapshot
    {
        std::vector<IoTimerRow> rows;
        QString namespaceError;
        std::uint32_t driverObjectsDiscovered = 0;
        std::uint32_t driverObjectsQueried = 0;
        std::uint32_t queryFailures = 0;
        std::uint32_t partialQueries = 0;
        std::uint32_t duplicateTimersSkipped = 0;
        bool driverOpenFailed = false;         // driverOpenFailed：逐个查询时连驱动设备都打不开（驱动没有运行 / 没有权限等），查询已提前停止。
        unsigned long driverWin32Error = 0UL;  // driverWin32Error：打不开驱动设备时的 Win32 错误码，写在状态说明末尾的括号里。
    };

    void initializeUi();
    void applyTranslatedText();
    void refreshAsync();
    void applySnapshot(const Snapshot& snapshot);
    void rebuildTable();
    void applyFilter(bool allowDeferred = true);
    void updateDetail();
    void updateControlActions();
    void showContextMenu(const QPoint& localPosition);
    void runControlAction(std::uint32_t action);

    const IoTimerRow* selectedRow() const;

    // collectSnapshot 作用：在工作线程枚举命名空间并逐个查询 DriverObject 的设备定时器。
    // 传入：progressRelay 为页内进度节流投递器（可空，空时不报告进度）。
    // 返回：完整快照与统计。
    static Snapshot collectSnapshot(ksword::kernel_progress::ThrottledProgressRelay* progressRelay);
    static QString pointerText(std::uint64_t address);
    static QString normalizedCellText(const QString& text);

    ks::ui::AsyncOperation* m_controlOperation = nullptr;
    bool m_controlInFlight = false;
    struct ControlRequest { std::uint32_t action; IoTimerRow row; };
    QPushButton* m_refreshButton = nullptr;
    QPushButton* m_startButton = nullptr;
    QPushButton* m_stopButton = nullptr;
    QLineEdit* m_filterEdit = nullptr;
    QLabel* m_statusLabel = nullptr;
    QTableWidget* m_table = nullptr;
    QTimer* m_filterTimer = nullptr;
    bool m_filterActive = false;
    std::size_t m_unfilteredSourceIndex = std::numeric_limits<std::size_t>::max();
    int m_unfilteredHorizontalScroll = 0;
    int m_unfilteredVerticalScroll = 0;
    ks::ui::StructuredFieldView* m_detailEditor = nullptr;

    std::vector<IoTimerRow> m_rows;
    Snapshot m_lastSnapshot;
    std::atomic_bool m_refreshRunning{ false };
    bool m_initialRefreshRequested = false;
    std::uint64_t m_refreshTicket = 0;
    ks::ui::InlineProgressStrip* m_progressStrip = nullptr; // m_progressStrip：工具栏下方的查询进度行（命名空间枚举 → 逐个 DriverObject），跨多次刷新复用。
};
