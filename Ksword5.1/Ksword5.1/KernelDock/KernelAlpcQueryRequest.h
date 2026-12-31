#pragma once

// ============================================================
// KernelAlpcQueryRequest.h
// 作用：
// 1) 其它页面（例如句柄页右键）请求“在 内核 › IPC › ALPC 查询中打开某个句柄”的统一入口；
// 2) 请求先记成一个待处理目标，再排队切到 ALPC 页；ALPC 页建好或已存在时取走目标，
//    预填进程与句柄值后执行查询；
// 3) 提供 ALPC 端口对象类型名判定，句柄页右键与 ALPC 页的句柄下拉共用同一条规则。
// 调用方式：
// - 发起方：RequestOpenAlpcQuery(pid, handleValue)，返回是否已排队跳转；
// - 接收方（ALPC 页）：构造时 RegisterAlpcQueryReceiver 登记自己，
//   建页后或收到通知时调用 TakePendingAlpcQueryTarget 取走目标。
// 线程：全部函数只在界面线程调用，内部不加锁。
// ============================================================

#include <QString>

#include <cstdint>
#include <functional>
#include <optional>

class QObject;

namespace ksword::kernel_ipc
{
    // AlpcQueryTarget：一次“在 ALPC 查询中打开”请求的目标身份。
    struct AlpcQueryTarget
    {
        std::uint32_t processId = 0;   // processId：句柄所属进程 PID。
        std::uint64_t handleValue = 0; // handleValue：该进程句柄表里的 ALPC 端口句柄值。
    };

    // IsAlpcPortTypeName：
    // - 作用：判断对象类型名是否属于应做 ALPC 端口查询的类型（ALPC Port、旧版 Port）；
    // - 调用方式：句柄页决定是否显示“在 ALPC 查询中打开”，ALPC 页句柄下拉筛选句柄；
    // - 入参 typeName：句柄快照或驱动返回的对象类型名；
    // - 返回：属于 ALPC 端口类型时为 true。规则与句柄详情里自动做 ALPC 查询的判定一致。
    bool IsAlpcPortTypeName(const QString& typeName);

    // RequestOpenAlpcQuery：
    // - 作用：记下待处理目标，排队切到“内核 › IPC › ALPC”页，再排队通知已登记的 ALPC 页取走目标；
    // - 调用方式：右键菜单等界面入口直接调用，跳转本身在菜单关闭后异步完成；
    // - 入参 processId：句柄所属进程 PID，0 直接返回 false；
    // - 入参 handleValue：句柄值，0 直接返回 false；
    // - 返回：已找到主窗口并排队跳转为 true；找不到主窗口时清掉目标并返回 false。
    bool RequestOpenAlpcQuery(std::uint32_t processId, std::uint64_t handleValue);

    // TakePendingAlpcQueryTarget：
    // - 作用：取走并清除待处理目标；请求发出超过有效期（30 秒）后不再交出，避免很久以后误填；
    // - 调用方式：ALPC 页建页完成后、或收到登记的通知回调时调用；
    // - 返回：有效目标；没有请求或请求已过期时为空。
    std::optional<AlpcQueryTarget> TakePendingAlpcQueryTarget();

    // RegisterAlpcQueryReceiver：
    // - 作用：登记当前的 ALPC 页接收者；之后每次请求都会在切页请求之后排队调用 deliver；
    // - 调用方式：ALPC 页所在的 IPC 页构造时调用一次；再次登记会替换旧的接收者；
    // - 入参 receiver：接收者对象，销毁后自动失效，不再调用 deliver；
    // - 入参 deliver：通知回调，由接收者自己调用 TakePendingAlpcQueryTarget 取目标；
    // - 返回：无。
    void RegisterAlpcQueryReceiver(QObject* receiver, std::function<void()> deliver);
}
