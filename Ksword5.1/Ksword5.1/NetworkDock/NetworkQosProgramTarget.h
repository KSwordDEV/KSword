#pragma once

// ============================================================
// NetworkQosProgramTarget.h
// 作用：
// 1) 按 PID 读出“为此程序限速”要用的程序完整路径，读不到时给出用户能看懂的原因；
// 2) 统一报文表与 TCP/UDP Cross-View 表右键里“为此程序限速”菜单项的
//    图标、文字、悬停说明与灰显，两处菜单不各写一套。
// ============================================================

#include <QString>

#include <cstdint>

class QAction;
class QMenu;

namespace ks::network_ui
{
    // NetworkQosProgramTarget：一次“为此程序限速”请求在弹菜单时冻结的目标。
    struct NetworkQosProgramTarget
    {
        std::uint32_t processId = 0; // processId：弹菜单时这一行记录的 PID，只用于提示与日志。
        QString imagePath;           // imagePath：读到的程序完整路径（Windows 路径格式）；为空表示不可用。
        QString unavailableReason;   // unavailableReason：imagePath 为空时给用户看的原因（已按当前语言翻译）。

        // available：是否已拿到可以预填到 QoS 草稿里的程序路径。
        // 调用方式：target.available()；返回 true 表示 imagePath 非空。
        bool available() const
        {
            return !imagePath.isEmpty();
        }
    };

    // ResolveNetworkQosProgramTarget：
    // - 作用：按 PID 读出进程当前的程序完整路径，并核对它与这一行记录的进程名是否一致；
    // - 调用方式：右键菜单弹出前在 GUI 线程调用一次（只做一次打开进程 + 读路径，耗时很短）；
    // - 入参 processId：这一行记录的 PID，0 表示这一行没有归属进程；
    // - 入参 recordedProcessName：这一行记录的进程名，可为空；以 .exe 结尾时才用来发现 PID 被复用；
    // - 返回：available() 为 true 时 imagePath 可用，否则 unavailableReason 写明原因。
    NetworkQosProgramTarget ResolveNetworkQosProgramTarget(
        std::uint32_t processId,
        const QString& recordedProcessName);

    // AddNetworkQosProgramAction：
    // - 作用：往右键菜单追加“为此程序限速”，按目标是否可用设置灰显与悬停说明；
    // - 调用方式：菜单 exec 之前调用；点击后由调用方把 target.imagePath 交给 QoS 页预填；
    // - 入参 menu：目标右键菜单，为空时不追加；
    // - 入参 target：ResolveNetworkQosProgramTarget 的结果；
    // - 返回：新建的菜单项；menu 为空时返回 nullptr。
    //   本函数同时打开 menu 的悬停说明显示，灰显时的原因才能被看到。
    QAction* AddNetworkQosProgramAction(QMenu* menu, const NetworkQosProgramTarget& target);
}
