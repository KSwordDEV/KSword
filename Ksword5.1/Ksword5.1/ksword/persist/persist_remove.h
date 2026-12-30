#pragma once

// ============================================================
// ksword/persist/persist_remove.h
// 命名空间：ks::persist
// 作用：
// - 删除清单目标：文件与目录进回收站（IFileOperation，带彻底删除警告），注册表删键或删指定值，
//   服务只删已停止的 KswordARK，证书按指纹删并删私钥，ETW 会话按名称停止；
// - 删除前按 entryId 重新生成位置集合，目标的每个子项都必须落在其中，否则拒绝；
// - 不跟随重解析点；删除后只在确认已空时清理空父级，从不整根删除。
// 实现：persist_remove.cpp（在 worker 线程或退出守卫里调用，自备 COM STA）。
// ============================================================

#include "persist_types.h"

#include <cstdint>
#include <string>
#include <vector>

namespace ks::persist
{
    // Remove 作用：按顺序删除一组目标，每个目标给一条回执。
    // 调用方式：界面的 submitTransaction worker 里调用：
    //   std::vector<RemoveOutcome> outcomes = Remove(targets, options);
    // 传入：targets 为删除目标（MakeRemoveTarget 生成）；options 为环境。
    // 传出：与 targets 一一对应、顺序相同的回执。从不抛异常。
    std::vector<RemoveOutcome> Remove(const std::vector<RemoveTarget>& targets, const RemoveOptions& options);

    // IsProcessElevatedNative 作用：读当前进程令牌判断是否已提权（不依赖 Qt，退出守卫用）。
    // 传出：已提权返回 true；查询失败返回 false。
    bool IsProcessElevatedNative();

    // OtherMainInstanceRunning 作用：判断是否还有别的进程运行着主程序。
    // 调用方式：退出守卫（经 Remove）在执行前调用；为 true 时跳过对应范围内 Program::Main 与共用的条目。
    // 传入：exeDir 为主程序目录；selfPid 为当前进程 PID（排除自己）；
    //       anyCopy 为 true 时任意目录的主程序副本都算（子项在主程序目录之外的条目由同一账户的所有副本共用），
    //       为 false 时只算同一映像路径（<exeDir>\Ksword5.1.exe）的实例；
    //       命令行带“--ksword-crash-restart-wait-pid <selfPid>”、正在等待本进程退出的重启接替实例不算。
    // 传出：有别的实例返回 true；无法确定时返回 true。
    bool OtherMainInstanceRunning(const std::wstring& exeDir, std::uint32_t selfPid, bool anyCopy);
}
