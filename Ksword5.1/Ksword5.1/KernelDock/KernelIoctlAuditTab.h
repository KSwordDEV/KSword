#pragma once

#include "../ArkDriverClient/ArkDriverTypes.h"

#include <QString>
#include <QWidget>

#include <cstdint>
#include <array>
#include <memory>
#include <vector>

class QLabel;
class QLineEdit;
class QPoint;
class QTableView;
class QShowEvent;
class QEvent;
class QTimer;
class QTabWidget;
class QPushButton;
class QModelIndex;

namespace ks::ui
{
    // KernelAddressJumpTarget：右键“反汇编此处 / 在驱动页定位模块”的冻结目标，定义见 UI/KernelAddressMenuActions.h。
    struct KernelAddressJumpTarget;
}

namespace ks::ui
{
    class InlineProgressStrip;
}

// KernelIoctlAuditTab：
// - 按 \\Driver 对象集中投影 DriverObject、DeviceObject 与 MajorFunction；
// - 单独显示 KswordARK 统一 dispatch registry；
// - 全部页面均为只读证据，支持统一文本筛选和行/全表复制。
class KernelIoctlAuditTab final : public QWidget
{
public:
    explicit KernelIoctlAuditTab(QWidget* parent = nullptr);
    ~KernelIoctlAuditTab() override = default;

    // requestInitialRefresh：
    // - 仅在用户首次切入“IOCTL 派遣表”子页时发起 R0 查询；
    // - 禁止构造期间的后台预取触发“未启用 R0”提示；
    // - 重复调用保持幂等，不影响工具栏的手动刷新。
    void requestInitialRefresh();

protected:
    void showEvent(QShowEvent* event) override;
    void changeEvent(QEvent* event) override;

private:
    class AuditModel;
    class AuditFilter;
    struct DriverRow
    {
        QString driverName;
        std::uint64_t driverObjectAddress = 0;
        std::uint64_t driverStart = 0;
        std::uint32_t driverSize = 0;
        std::uint32_t driverFlags = 0;
        std::uint32_t majorFunctionCount = 0;
        std::uint32_t returnedDeviceCount = 0;
        std::uint32_t totalDeviceCount = 0;
        std::uint32_t queryStatus = 0;
        std::int32_t lastStatus = 0;
        QString status;
    };

    struct DeviceRow
    {
        QString driverName;
        QString deviceName;
        std::uint32_t relationDepth = 0;
        std::uint32_t deviceType = 0;
        std::uint32_t flags = 0;
        std::uint32_t characteristics = 0;
        std::uint32_t stackSize = 0;
        std::int32_t nameStatus = 0;
        std::uint64_t rootDeviceObjectAddress = 0;
        std::uint64_t deviceObjectAddress = 0;
        std::uint64_t nextDeviceObjectAddress = 0;
        std::uint64_t attachedDeviceObjectAddress = 0;
        std::uint64_t ownerDriverObjectAddress = 0;
    };

    struct DispatchRow
    {
        QString driverName;
        std::uint64_t driverObjectAddress = 0;
        std::uint32_t majorFunction = 0;
        std::uint64_t dispatchAddress = 0;
        std::uint64_t moduleBase = 0;
        QString moduleName;
        std::uint32_t flags = 0;
        bool isStartIo = false;            // true 表示该行是 DriverObject->DriverStartIo，而非 MajorFunction。
        std::uint32_t startIoState = 0;    // KSWORD_ARK_DRIVER_START_IO_STATE_*，仅 isStartIo 时有效。
    };

    struct Snapshot
    {
        std::vector<DriverRow> driverRows;
        std::vector<DeviceRow> deviceRows;
        std::vector<DispatchRow> dispatchRows;
        std::vector<ksword::ark::IoctlRegistryEntry> registryRows;
        QString errorText;
        std::uint32_t queryFailureCount = 0;
        std::uint32_t partialDriverCount = 0;
        std::uint32_t registryTotal = 0;
        std::uint32_t registryDuplicate = 0;
        bool registryOk = false;
    };

    void initializeUi();
    void refreshAsync();
    void applySnapshot(Snapshot snapshot);
    void populateTables();
    void applyFilter();
    void showCopyMenu(QTableView* table, const QPoint& position);

    // buildJumpTarget：
    // - 作用：弹右键菜单或响应双击前，从派遣表 / KswordARK IOCTL 注册表的一行冻结跳转目标；
    // - 调用方式：showCopyMenu 与 openDisassemblyForIndex 内部调用，其它表传入时返回空目标；
    // - 入参 table：被操作的表格；只认 m_dispatchTable 与 m_registryTable；
    // - 入参 proxyIndex：表格上命中的单元格（筛选模型下标），无效时返回空目标；
    // - 返回：地址、来源说明、模块名；行与当前快照对不上时地址为 0、模块为空。
    ks::ui::KernelAddressJumpTarget buildJumpTarget(QTableView* table, const QModelIndex& proxyIndex) const;

    // openDisassemblyForIndex：
    // - 作用：双击派遣表 / 注册表的行时只读打开该行地址的反汇编；
    // - 调用方式：由两张表的 doubleClicked 信号调用；没有内核地址的行静默忽略；
    // - 入参 table / proxyIndex：被双击的表格与单元格；无返回值。
    void openDisassemblyForIndex(QTableView* table, const QModelIndex& proxyIndex);

    static QString hex64(std::uint64_t value);
    static QString hex32(std::uint32_t value);
    static QString majorFunctionName(std::uint32_t value);
    static QString tableRowText(QTableView* table, int row, bool includeHeader, bool sourceRows = false);

    QTabWidget* m_innerTabs = nullptr;
    QWidget* m_driverPage = nullptr;
    QWidget* m_devicePage = nullptr;
    QWidget* m_dispatchPage = nullptr;
    QWidget* m_registryPage = nullptr;
    QTableView* m_driverTable = nullptr;
    QTableView* m_deviceTable = nullptr;
    QTableView* m_dispatchTable = nullptr;
    QTableView* m_registryTable = nullptr;
    QPushButton* m_refreshButton = nullptr;
    QLineEdit* m_filterEdit = nullptr;
    QPushButton* m_clearFilterButton = nullptr;
    QLabel* m_statusLabel = nullptr;
    std::shared_ptr<const Snapshot> m_snapshot;
    std::array<AuditModel*, 4> m_models{};
    std::array<AuditFilter*, 4> m_filters{};
    std::array<bool, 4> m_columnsSized{};
    QTimer* m_filterTimer = nullptr;
    std::uint32_t m_queryFailureCount = 0;
    std::uint32_t m_partialDriverCount = 0;
    std::uint32_t m_registryTotal = 0;
    std::uint32_t m_registryDuplicate = 0;
    QString m_errorText;
    bool m_registryOk = false;
    bool m_refreshRunning = false;
    bool m_initialRefreshRequested = false;
    ks::ui::InlineProgressStrip* m_progressStrip = nullptr; // m_progressStrip：查询头第二行的刷新进度行（命名空间 → 逐个 DriverObject → IOCTL 注册表），可取消，跨多次刷新复用。
};
