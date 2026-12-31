#pragma once

// ============================================================
// DriverDock.ProgressStrip.h
// 作用：
// 1) DriverDock 内部共用的“页面进度行”辅助：按需创建共享 InlineProgressStrip，
//    并插入到指定工具栏布局的正下方（不改动页面构造代码，首次使用时才创建）；
// 2) 把“已完成量 / 总量”换算为 kPro 卡片使用的 0~1 进度值；
// 3) 页面“操作进度行”（停止/卸载服务、签名查询、对象查询等单次请求）：
//    按登记名插在工具行下方，每次操作分配轮次号，迟到的收尾不会关掉新一轮。
// 仅供 DriverDock 的 .cpp 使用，只在 UI 线程调用。
// ============================================================

#include <QPointer>
#include <QString>
#include <QtGlobal>

class QLayout;
class QObject;
class QVBoxLayout;
class QWidget;

namespace ks::ui { class InlineProgressStrip; }

namespace ksword::driver_dock_internal
{
    // 页面操作进度行的登记名（小写下划线，不进入翻译审计），每个页面一条，同页多种操作共用并以轮次区分。
    inline constexpr const char* kDriverServiceTaskProgressKey = "driver_service_task_progress";     // 服务页：停止、卸载清理、强制卸载。
    inline constexpr const char* kDriverModuleTaskProgressKey = "driver_module_task_progress";       // 内核模块页：模块枚举、签名查询、强制卸载。
    inline constexpr const char* kDriverOperateTaskProgressKey = "driver_operate_task_progress";     // 操作页：状态、注册、挂载、卸载、删除。
    inline constexpr const char* kDriverObjectTaskProgressKey = "driver_object_task_progress";       // 对象信息页：DriverObject 查询。
    inline constexpr const char* kDriverIntegrityTaskProgressKey = "driver_integrity_task_progress"; // 完整性页：完整性查询。
    inline constexpr const char* kDriverCrossViewTaskProgressKey = "driver_cross_view_task_progress"; // 模块交叉比对页：比对查询。
    inline constexpr const char* kDriverUnloadedTaskProgressKey = "driver_unloaded_task_progress";   // 已卸载驱动页：查询与 PiDDB 删除。

    // DriverPageTask：一次页面操作占用的进度行与轮次号（值类型，可随 lambda 带回 UI 线程）。
    struct DriverPageTask
    {
        QPointer<ks::ui::InlineProgressStrip> strip; // strip：本轮使用的进度行；页面销毁后自动变空。
        quint64 run = 0;                             // run：本轮轮次号；0 表示没有可用的进度行。
    };

    // beginDriverPageTask：
    // - 作用：取回（首次时创建）anchor 所在工具行下方的页面操作进度行，开始新一轮忙碌进度；
    // - 调用方式：派发后台任务前于 UI 线程调用，返回值按值捕获进结果回调，回调开头调用 finishDriverPageTask；
    // - 传入：owner 为 DriverDock（登记对象挂在它下面）；key 为上面的登记名；anchor 为工具行内任一控件；
    //         runOwner 为本轮操作种类标签；stageSource 为阶段中文源文（进度行在 UI 线程翻译）；
    // - 传出：本轮进度行与轮次号；找不到可插入的布局时 run 为 0，后续调用自动成为空操作。
    DriverPageTask beginDriverPageTask(
        QWidget* owner,
        const char* key,
        QWidget* anchor,
        const QString& runOwner,
        const QString& stageSource);

    // finishDriverPageTask：
    // - 作用：本轮仍为当前轮次时结束进度行；旧轮次的收尾直接忽略；
    // - 调用方式：结果回调、失败回调、未提交等全部出口于 UI 线程调用，可重复调用；
    // - 传入：task 为 beginDriverPageTask 的返回值；传出：无。
    void finishDriverPageTask(const DriverPageTask& task);

    // finishDriverPageTaskOwner：
    // - 作用：拿不到轮次号时（例如结果投递被丢弃后的恢复路径），结束属于 runOwner 的那一轮；
    // - 传入：owner 为 DriverDock；key 为登记名；runOwner 为开始时传入的操作种类标签；传出：无。
    void finishDriverPageTaskOwner(const QObject* owner, const char* key, const QString& runOwner);

    // ensureDriverPageProgressStrip：
    // - 作用：返回页面专属的进度行；slot 为空时创建并插入到 anchorLayout 的下一行；
    // - 调用方式：在开始一次长操作前调用，返回值用于 start()/setProgress()/finish()；
    // - 传入：slot 为 DriverDock 成员指针的引用（创建后写回，之后复用）；page 为进度行父控件；
    //         pageLayout 为页面主布局；anchorLayout 为工具栏布局（进度行放在它下方，找不到时放在最上方）；
    // - 传出：进度行指针；page 或 pageLayout 为空（页面尚未构建）时返回 nullptr，调用方需判空。
    ks::ui::InlineProgressStrip* ensureDriverPageProgressStrip(
        ks::ui::InlineProgressStrip*& slot,
        QWidget* page,
        QVBoxLayout* pageLayout,
        QLayout* anchorLayout);

    // driverProgressCardValue：
    // - 作用：把已完成量与总量换算为 kPro.set 的进度值；
    // - 传入：done 已完成量；total 总量（<= 0 表示未知）；
    // - 传出：总量已知时返回 0~0.99（不到 1.0，避免卡片在 finish 前被隐藏）；未知时返回
    //         kProgress::kIndeterminateProgress（忙碌滑块）。
    float driverProgressCardValue(qint64 done, qint64 total);
}
