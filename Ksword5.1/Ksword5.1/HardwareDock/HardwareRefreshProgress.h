#pragma once

// ============================================================
// HardwareRefreshProgress.h
// 作用：
// 1) 为硬件 Dock 的后台刷新（硬件概览/显卡/内存静态信息、四个设备审计页、
//    其他设备清单）提供统一的页内进度行创建、查找与运行代次管理；
// 2) 运行代次记录在进度行的动态属性里，HardwareDock 大页面不必为此新增成员；
// 3) 提供设备审计流水线的工作线程阶段钩子：审计构建函数在“系统查询”与
//    “驱动审计”两步之间报告阶段，由发起刷新的工作线程把阶段排队投递回 UI。
//
// 调用方式：
//   页面构建时：hardware_refresh_progress::createPageStrip(page, layout, -1);
//   提交后台任务前（UI 线程）：runId = beginRun(pages, 阶段中文源文);
//   工作线程只排队投递值类型阶段，UI 线程调用 applyStage(pages, runId, ...);
//   结果应用后（UI 线程）：finishRun(pages, runId);
// ============================================================

#include <QList>
#include <QPointer>
#include <QString>

#include <cstdint>
#include <functional>

class QBoxLayout;
class QWidget;

namespace ks::ui
{
    class InlineProgressStrip;
}

namespace hardware_refresh_progress
{
    // kDeviceAuditRunProperty：HardwareDock 上记录“当前设备审计运行代次”的动态属性名。
    // 说明：下划线命名，不进入翻译审计；设备审计同一时刻只有一轮，结果应用时据此结束进度行。
    constexpr const char* kDeviceAuditRunProperty = "hardware_device_audit_progress_run";

    // DeviceAuditStage 作用：设备审计构建函数内部的两类阶段。
    enum class DeviceAuditStage
    {
        SystemQuery, // SystemQuery：PowerShell/CIM 系统设备记录查询。
        DriverAudit  // DriverAudit：经 ArkDriverClient 读取驱动侧设备审计。
    };

    // createPageStrip 作用：在页面布局中插入一条默认隐藏的进度行。
    // 调用方式：页面构建时调用一次，跨多次刷新复用同一条进度行。
    // 传入：page 为进度行父控件；layout 为页面布局；index 为插入位置，< 0 表示追加到末尾。
    // 传出：新建的进度行；page 或 layout 为空时返回 nullptr。
    ks::ui::InlineProgressStrip* createPageStrip(QWidget* page, QBoxLayout* layout, int index);

    // findPageStrip 作用：查找页面直接拥有的进度行（每页只放一条）。
    // 传入：page 为页面控件，可为空。
    // 传出：进度行指针；页面为空或尚未创建进度行时返回 nullptr。
    ks::ui::InlineProgressStrip* findPageStrip(QWidget* page);

    // beginRun 作用：为一组页面开始新一轮刷新进度，旧轮次的迟到阶段从此一律丢弃。
    // 调用方式：只在 UI 线程、提交后台任务之前调用。
    // 传入：pages 为参与本轮的页面（空指针自动跳过）；stageSource 为起始阶段中文源文。
    // 传出：本轮运行代次（从 1 开始递增）。
    std::uint64_t beginRun(const QList<QWidget*>& pages, const QString& stageSource);

    // applyStage 作用：把工作线程报告的阶段写入仍属于本轮的进度行。
    // 调用方式：只在 UI 线程调用；stageSource 由进度行在 UI 线程翻译。
    // 传入：pages 为候选页面；runId 为 beginRun 返回值；stageIndex/stageCount 为阶段序号（从 0 开始）与总数，
    //      stageCount <= 1 时不显示序号，进度条保持忙碌滑块。
    // 传出：无。
    void applyStage(const QList<QWidget*>& pages, std::uint64_t runId,
        const QString& stageSource, int stageIndex, int stageCount);

    // finishRun 作用：结束仍属于本轮的进度行，避免旧结果关掉新一轮刚开始的进度。
    // 调用方式：结果应用、失败或页面不再需要进度时于 UI 线程调用；可以重复调用。
    // 传入：pages 为候选页面；runId 为 beginRun 返回值，0 表示无运行，直接返回。
    // 传出：无。
    void finishRun(const QList<QWidget*>& pages, std::uint64_t runId);

    // toPageList 作用：把工作线程携带的弱指针页面列表转换成 UI 线程可用的裸指针列表。
    // 调用方式：只在 UI 线程调用；已销毁的页面自动跳过。
    // 传入：pages 为弱指针列表。
    // 传出：仍存活的页面列表。
    QList<QWidget*> toPageList(const QList<QPointer<QWidget>>& pages);

    // deviceAuditStageSource 作用：返回设备审计阶段对应的中文源文字面量（工作线程可调用，不做翻译）。
    // 传入：stage 为阶段种类。
    // 传出：阶段中文源文。
    QString deviceAuditStageSource(DeviceAuditStage stage);

    // DeviceAuditStageScope 作用：在当前工作线程登记设备审计阶段接收函数，作用域结束自动恢复。
    // 调用方式：设备审计工作线程在调用 build*AuditViewSnapshot 之前构造一个局部对象；
    //          构建函数内部调用 reportDeviceAuditStage，未登记时为空操作。
    class DeviceAuditStageScope final
    {
    public:
        // 构造函数作用：保存接收函数并挂到当前线程。
        // 传入：sink 为阶段接收函数，在工作线程同步调用，不得访问任何控件。
        explicit DeviceAuditStageScope(std::function<void(DeviceAuditStage)> sink);

        // 析构函数作用：恢复当前线程上一层登记的接收函数。
        ~DeviceAuditStageScope();

        DeviceAuditStageScope(const DeviceAuditStageScope&) = delete;
        DeviceAuditStageScope& operator=(const DeviceAuditStageScope&) = delete;

    private:
        std::function<void(DeviceAuditStage)> m_sink;                 // m_sink：本作用域的阶段接收函数。
        const std::function<void(DeviceAuditStage)>* m_previous = nullptr; // m_previous：外层作用域登记的接收函数，析构时恢复。
    };

    // reportDeviceAuditStage 作用：设备审计构建函数报告“即将进入某阶段”。
    // 调用方式：在工作线程的构建函数内调用；当前线程没有登记接收函数时直接返回。
    // 传入：stage 为即将开始的阶段。
    // 传出：无；接收函数抛出的异常被吞掉，不影响审计数据采集。
    void reportDeviceAuditStage(DeviceAuditStage stage) noexcept;
}
