#pragma once

#include "../shared/usermode/KswordTaskbarLayout.h"

#include <QPoint>
#include <QString>
#include <QStringList>

// TaskbarLayoutMode：Taskbar 进程内使用的形态枚举，直接复用主程序与 Taskbar 共用的定义。
using TaskbarLayoutMode = ks::taskbar_layout::Mode;

// TaskbarLayoutSettings：读写 Taskbar.exe 同目录 Taskbar.ini 中的形态与浮窗位置，
// 解析 --layout 命令行参数，并在 Taskbar 已运行时把新形态转交给旧实例。
namespace TaskbarLayoutSettings
{
    // settingsFilePath：无输入；返回 Taskbar.exe 同目录 Taskbar.ini 的绝对路径。
    QString settingsFilePath();

    // loadMode：无输入；读取保存的形态，缺项或名称无效时返回常驻条（与旧版行为一致）。
    TaskbarLayoutMode loadMode();

    // saveMode：输入形态；写入 Taskbar.ini 并立即落盘。
    // 返回是否真正写入成功；目录不可写等情况返回 false，调用方不应据此重启。
    bool saveMode(TaskbarLayoutMode mode);

    // setRunningMode：main 确定本次形态后调用一次，记录本进程实际运行的形态。
    void setRunningMode(TaskbarLayoutMode mode);

    // runningMode：返回本进程实际运行的形态；PID 接替重启据此让下一代沿用同一形态。
    TaskbarLayoutMode runningMode();

    // loadFloatingPosition：输出参数 position 接收浮窗左上角逻辑坐标；没有保存过返回 false。
    bool loadFloatingPosition(QPoint* position);

    // saveFloatingPosition：输入浮窗左上角逻辑坐标；写入 Taskbar.ini，没有返回值。
    void saveFloatingPosition(const QPoint& position);

    // requestedModeFromArguments：输入完整命令行参数；支持 "--layout 名称" 与 "--layout=名称"，
    // 找到有效名称时写入 mode 并返回 true；没有该参数或名称无效返回 false。
    bool requestedModeFromArguments(const QStringList& arguments, TaskbarLayoutMode* mode);

    // stripLayoutArguments：输入不含程序路径的参数列表；返回删去 --layout 及其取值后的列表，
    // 供 PID 接替重启使用，避免旧命令行把用户后来在设置里选的形态覆盖回去。
    QStringList stripLayoutArguments(const QStringList& arguments);

    // applyLayoutMessageId：无输入；返回登记的“切换形态”窗口消息号，登记失败返回 0。
    unsigned int applyLayoutMessageId();

    // forwardModeToRunningInstance：输入目标形态；向所有顶层窗口投递切换消息，
    // 只有运行中的 Taskbar 窗口会处理它。返回投递是否成功。
    bool forwardModeToRunningInstance(TaskbarLayoutMode mode);
}
