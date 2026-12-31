#pragma once

// ============================================================
// DataWriteWatchActions.h
// 作用：断点页实时调试区的辅助函数，避免 DataWriteWatchPage.cpp 继续变长：
// 1) 高危动作确认框（启动并停在入口、附加调试、暂停、结束并恢复、改为监视执行）；
// 2) 监视对象说明、条件写法说明与示例；
// 3) 原生控制状态翻译；
// 4) 调试快捷键登记（F5 继续、F10 步过、F11 步入、Shift+F11 跳出）。
// 调用方式：DataWriteWatchPage 在对应按钮点击处调用；全部函数只做界面工作，不访问调试会话。
// ============================================================

#include <QList>
#include <QPair>
#include <QString>
#include <functional>

class QWidget;

namespace ks::cli::behavior_analysis::control
{
    enum class NativeControlStatus; // 原生控制状态（定义见 KswordCLI/.../Control/NativeDebugOwner.h）。
}

namespace ks::behavior_analysis
{
    // WatchShortcut：断点页调试快捷键对应的动作。
    enum class WatchShortcut
    {
        Continue, // 继续运行（默认 F5）。
        StepOver, // 步过（默认 F10）。
        StepInto, // 步入（默认 F11）。
        StepOut   // 跳出（默认 Shift+F11）。
    };

    // ConfirmWatchStart：
    // - 作用：开始监控前的确认框；按监视方式写明目标与后果；
    // - 入参 parent：父窗口；siteKind：监视方式（0–9）；program：要启动或绑定的程序/模块路径；
    //   process：目标进程身份文本（附加类方式）；processPath：目标进程映像路径（可为空）；
    // - 返回：用户点了动作按钮返回 true；取消或勾选过“不再弹出”后直接返回 true。
    bool ConfirmWatchStart(QWidget* parent, int siteKind, const QString& program,
        const QString& process, const QString& processPath);
    // ConfirmWatchPause：暂停目标前确认；process 为进程身份文本；返回是否继续。
    bool ConfirmWatchPause(QWidget* parent, const QString& process);
    // ConfirmWatchClose：结束监控（脱离调试）前确认，说明目标会继续运行；返回是否继续。
    bool ConfirmWatchClose(QWidget* parent, const QString& process);
    // ConfirmWatchRebind：改为监视执行或切换执行入口前确认；image 为 true 表示切换映像执行入口。
    bool ConfirmWatchRebind(QWidget* parent, const QString& process, bool image);

    // WatchSiteHint：监视方式的一句话说明（已翻译），用于“监视对象”的悬停提示和分区说明。
    QString WatchSiteHint(int siteKind);
    // WatchConditionHelp：条件写法说明（已翻译）；execution 为 true 时不列写入字段。
    QString WatchConditionHelp(bool execution);
    // WatchConditionExamples：基础示例（标题, 条件），按线程、按寄存器、按写入字节；标题已翻译。
    QList<QPair<QString, QString>> WatchConditionExamples(bool execution);

    // NativeStatusText：原生控制状态 → 中文短词（已翻译）。
    QString NativeStatusText(ks::cli::behavior_analysis::control::NativeControlStatus status);

    // InstallWatchDebugShortcuts：
    // - 作用：在 scope 及其子控件有焦点时启用四个调试快捷键，并登记到 ShortcutRegistry（可在快捷键管理里改）；
    // - 入参 scope：快捷键作用域（断点页的参数工作区）；trigger：按键触发时调用，参数为对应动作；
    // - 返回：无。按钮是否可用由 trigger 内部按原按钮资格判断。
    void InstallWatchDebugShortcuts(QWidget* scope, const std::function<void(WatchShortcut)>& trigger);
    // WatchShortcutText：返回动作当前绑定的按键文字（如“F10”），未绑定返回空串；用于悬停提示。
    QString WatchShortcutText(WatchShortcut shortcut);
}
