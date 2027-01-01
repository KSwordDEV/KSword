#pragma once

// ============================================================
// TaskmgrReplacementStatus.h
// 作用：
// 1) 读取“用 KSword 替代任务管理器”的当前状态：系统打开任务管理器时实际会启动哪个程序；
// 2) 在设置页“启动”分区的两个按钮下方显示一行状态：
//    未替代 / 已由 KSword 替代（显示路径）/ 被其它程序替代（显示路径）/ 读取失败（原因）；
// 3) 页面显示时、替代或恢复脚本结束后（按钮重新可用）、设置窗口重新获得焦点时自动重新读取。
//
// 调用方式（SettingsDock.Pages.cpp 创建两个按钮之后）：
//   QLabel* statusLabel = taskmgr_replacement_status::createStatusLabel(分组, 替代按钮);
//   布局->addWidget(statusLabel);
//
// 说明：只读注册表，不修改任何内容；注册表位置取自持久化清单的 sys_taskmgr_ifeo 条目。
//       本文件不声明 Q_OBJECT，不需要 moc。
// ============================================================

#include <QString>

class QLabel;
class QPushButton;
class QWidget;

namespace taskmgr_replacement_status
{
    // StateKind 作用：当前替代状态的种类。
    enum class StateKind
    {
        NotReplaced,      // 没有替代：打开任务管理器时启动系统自带的任务管理器。
        ReplacedByKsword, // 已由 KSword 替代。
        ReplacedByOther,  // 被其它程序替代。
        ReadFailed        // 读取注册表失败。
    };

    // State 作用：一次读取的结果。
    struct State
    {
        StateKind kind = StateKind::NotReplaced; // kind：状态种类。
        QString programPath;                     // programPath：替代后实际启动的程序路径（未替代或失败时为空）。
        bool programMissing = false;             // programMissing：替代指向的程序文件已不存在。
        unsigned long errorCode = 0;             // errorCode：读取失败时的系统错误码。
    };

    // readState 作用：同步读取当前替代状态（单次注册表读取，耗时可忽略）。
    // 返回：读取结果；不会抛出异常。
    State readState();

    // describeState 作用：把读取结果转换成一句“当前状态：…”说明。
    QString describeState(const State& state);

    // createStatusLabel 作用：创建状态标签并接好自动刷新（页面显示、按钮重新可用、窗口重新获得焦点）。
    // 入参 parent：标签父控件；installButton：“用 Ksword 替代任务管理器”按钮，脚本运行期间被禁用、结束后恢复可用。
    // 返回：已填好首次状态的标签，由调用方加入布局。
    QLabel* createStatusLabel(QWidget* parent, QPushButton* installButton);
}
