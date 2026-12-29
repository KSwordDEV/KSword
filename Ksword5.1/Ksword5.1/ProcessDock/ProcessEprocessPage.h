#pragma once

#include <cstdint>

class QWidget;

// CreateProcessEprocessPage：构造只读 EPROCESS 结构树页，并立即在后台读取一次指定进程。
// 调用：进程详情窗口首次进入左侧“EPROCESS”导航页时由惰性初始化调用一次。
// 输入：parent 为承载页（拥有返回控件），pid/creationTime 为打开详情时冻结的进程身份。
// 返回：已创建的页面控件，调用方负责放进自己的布局。
QWidget* CreateProcessEprocessPage(QWidget* parent, std::uint32_t pid, std::uint64_t creationTime);
