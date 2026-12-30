#pragma once

// AutostartLocationCheck.h
// 作用：判断程序所在位置能否安全地用于“登录后以最高权限运行”的计划任务。
// 计划任务启动时不再弹确认，未提权时设置任务又要以管理员身份运行同目录的 KSword 注册助手（标准用户也一样）；
// 只要非管理员（任何账户）能改写程序目录里的文件，或能把这个目录及其上级改名替换，
// 就能借此拿到管理员权限，因此这种位置必须拒绝。

#include "AutostartBackend.h"

#include <QString>

namespace ks::autostart
{
    // checkElevatedLaunchLocation：输入程序完整路径；只读取各级目录与文件的安全描述符，不改动任何内容。
    // 只有返回 Protected 时允许写入计划任务；标准用户、未提权管理员、已提权管理员都做完整检查。
    // 阻塞调用（会遍历程序目录），放在工作线程。
    LocationSafety checkElevatedLaunchLocation(const QString& programPath);
}
