#pragma once

// AutostartBackend.h
// 作用：为 Taskbar、KSword 主程序与 HUD 提供三种开机自启方式的查询、写入与撤销。
// - 当前用户 Run 键：无需管理员，登录后以普通权限启动；
// - 启动文件夹快捷方式：无需管理员，用户可在资源管理器里直接看到和删除；
// - 登录时计划任务（最高权限）：写入时需要管理员确认一次，登录后以管理员启动且不再弹 UAC。
// 所有函数都会访问注册表、文件系统或任务计划程序，必须在工作线程调用。

#include <QString>
#include <QVector>
#include <QtGlobal>

namespace ks::autostart
{
    // Target：可设置自启的程序，均位于主程序同目录。
    enum class Target
    {
        Taskbar = 0,
        MainProgram = 1,
        Hud = 2
    };

    // Method：三种自启方式。
    enum class Method
    {
        RunKey = 0,
        StartupFolder = 1,
        ScheduledTask = 2
    };

    // EntryState：某种方式下自启项的当前状态。
    enum class EntryState
    {
        Missing,         // 没有写入。
        PointsHere,      // 已写入，指向本目录中的程序。
        PointsElsewhere, // 已写入，但指向别的目录（例如旧版本所在位置）。
        Disabled,        // 已写入，但在“启动应用”或任务计划程序里被关掉了。
        OtherAccount,    // 计划任务存在，但运行账户或登录触发账户不是当前账户。
        Unreadable       // 读取失败，errorCode 给出原因（常见为需要管理员）。
    };

    // MethodStatus：一种方式的读取结果。
    struct MethodStatus
    {
        Method method = Method::RunKey;      // 对应的方式。
        EntryState state = EntryState::Missing; // 当前状态。
        QString location;                    // 写入位置，用于界面展示（注册表值、快捷方式或任务路径）。
        QString targetPath;                  // 已写入项实际指向的程序路径，未写入时为空。
        quint32 errorCode = 0;               // 读取失败时的 Win32 错误码或 HRESULT。
    };

    // LocationSafety：程序所在位置能否安全地以管理员权限运行其中的程序（检查实现见 AutostartLocationCheck）。
    // 计划任务方式涉及两个管理员进程，二者都在程序目录里：
    // - 登录后以最高权限启动的目标程序，启动时不再弹确认；
    // - 未提权时设置任务所需的 KSword 注册助手（标准用户也一样，由管理员账户确认后运行）。
    // 如果任何非管理员账户能改写程序目录里的文件，或能把这个目录（及其上级）改名替换，就能借此拿到管理员权限，这种位置必须拒绝。
    enum class LocationSafety
    {
        Protected,     // 程序目录、其下所有文件和上级目录链都只有 SYSTEM/Administrators/TrustedInstaller 能改。
        UserWritable,  // 有非管理员主体能改写或替换，拒绝计划任务方式。
        Unknown        // 检查本身失败或文件过多，按不安全处理。
    };

    // elevatedLaunchAllowed：输入检查结果；只有 Protected 允许写入需要位置保护的自启方式。
    inline bool elevatedLaunchAllowed(const LocationSafety safety)
    {
        return safety == LocationSafety::Protected;
    }

    // methodRequiresProtectedLocation：输入程序与方式；该方式启动的程序会以管理员身份运行时返回 true，
    // 这时程序所在位置必须只有管理员能改（见 LocationSafety）。
    // - 计划任务：以最高权限运行；
    // - KSword 主程序的 Run 键与启动文件夹：本身以普通权限启动，但 KSword 默认在启动时以 runas 重新运行自身，
    //   用户点过登录时的 UAC 后，提权实例会先加载程序目录里的 Qt 等 DLL，早于任何检查代码。
    // Taskbar 与 HUD 的 Run 键和启动文件夹方式以普通权限运行，不受此限制。
    inline bool methodRequiresProtectedLocation(const Target target, const Method method)
    {
        return method == Method::ScheduledTask || target == Target::MainProgram;
    }

    // TargetStatus：一个程序在三种方式下的完整状态。
    struct TargetStatus
    {
        Target target = Target::Taskbar;     // 查询的程序。
        QString executablePath;              // 本目录中该程序的完整路径。
        bool executableExists = false;       // 程序文件是否存在，不存在时不允许写入。
        LocationSafety elevatedLaunchSafety = LocationSafety::Unknown; // 位置检查结果，用于 methodRequiresProtectedLocation 为真的方式。
        QVector<MethodStatus> methods;       // 按 RunKey、StartupFolder、ScheduledTask 顺序排列。
    };

    // ActionOutcome：写入或撤销的结果。
    enum class ActionOutcome
    {
        Succeeded,
        Cancelled,     // 用户在管理员确认框里点了“否”。
        Failed,
        UnsafeLocation // 计划任务方式被拒绝：程序位置普通权限也能改写。
    };

    // ActionResult：写入或撤销的结果与错误码。
    struct ActionResult
    {
        ActionOutcome outcome = ActionOutcome::Failed; // 结果分类。
        quint32 errorCode = 0;                         // 失败时的 Win32 错误码、HRESULT 或进程退出码。
    };

    // executablePath：输入程序；返回主程序同目录下该程序的完整路径（本地分隔符）。
    // 按模块路径计算，创建 QApplication 之前也能调用。
    QString executablePath(Target target);

    // accountSidText：当前进程账户的 SID 字符串（S-1-5-21-…），取不到时返回空。
    QString accountSidText();

    // signInTaskName：输入程序与账户 SID，返回 \KSword 下该账户的登录任务名。
    QString signInTaskName(Target target, const QString& accountSid);

    // queryTargetStatus：输入程序；读取三种方式的状态。阻塞调用，放在工作线程。
    TargetStatus queryTargetStatus(Target target);

    // enableMethod：输入程序、方式与用于管理员确认框归属的窗口句柄；写入自启项。
    // 计划任务方式会弹出管理员确认并等待其完成。阻塞调用，放在工作线程。
    ActionResult enableMethod(Target target, Method method, quintptr ownerWindow);

    // disableMethod：输入程序、方式与窗口句柄；删除该方式下 KSword 写入的自启项。
    // 计划任务方式会弹出管理员确认。阻塞调用，放在工作线程。
    ActionResult disableMethod(Target target, Method method, quintptr ownerWindow);
}
