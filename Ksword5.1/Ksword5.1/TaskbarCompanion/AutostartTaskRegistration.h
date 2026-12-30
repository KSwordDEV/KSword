#pragma once

// AutostartTaskRegistration.h
// 作用：用任务计划程序的 COM 接口（原生代码）注册“登录时以最高权限运行”的计划任务。
// 不再借助提权的 Windows PowerShell：它是 .NET 程序，会按用户可改的 COR_* 等环境变量
// 在执行脚本前加载任意 DLL。注册有两条路径：
// - KSword 已提权：在当前进程直接调用 registerSignInTask；
// - KSword 未提权：以管理员身份运行 KSword 自己，带 --ksword-autostart-register <程序> <账户SID>，
//   main 在创建任何 Qt 对象前清理环境并调用 RunTaskRegistrationIfRequested，完成后立即退出。

#include "AutostartBackend.h"

#include <QString>

#include <optional>

namespace ks::autostart
{
    // 注册助手进程的退出码：0 成功；以下固定值区分特殊结果；其它非零值为 HRESULT。
    constexpr int kRegistrationExitBadArguments = 0x4B530002;
    constexpr int kRegistrationExitUnsafeLocation = 0x4B530003;

    // registrationTargetToken：输入程序，返回注册助手命令行里使用的程序标识（taskbar / main / hud）。
    QString registrationTargetToken(Target target);

    // registerSignInTask：输入程序与账户 SID，在已提权的当前进程里注册该账户的登录任务。
    // 写入前会在本进程（可信）重新检查程序位置；返回成功、位置不安全或失败（HRESULT）。
    ActionResult registerSignInTask(Target target, const QString& accountSid);

    // RunTaskRegistrationIfRequested：命令行带 --ksword-autostart-register 时执行注册并返回进程退出码；
    // 不带时返回空。只能在 main 开头、环境清理之后调用，不依赖 QApplication。
    std::optional<int> RunTaskRegistrationIfRequested();
}
