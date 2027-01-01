#include "KernelDockIpcTab.h"
#include "KernelAlpcHandlePicker.h"
#include "KernelAlpcQueryRequest.h"
#include "../UI/ProcessSelector.h"

// ============================================================
// KernelDockIpcTab.AlpcJump.cpp
// 作用：
// - 承载 ALPC 页接收“在 ALPC 查询中打开”跨页请求的两个成员函数：
//   取走目标并预填进程与句柄值，以及预填时恰逢查询在进行的补查；
// - 与 KernelDockIpcTab.cpp 拆开，避免主文件继续变长。
// 说明：只改输入与跳转，查询仍走 refreshAlpcQuery 原流程。
// ============================================================

#include <QPushButton>
#include <QString>

#include <optional>

void KernelDockIpcTab::applyPendingAlpcQueryTarget(const bool runQuery)
{
    // ALPC 页尚未建好：不取目标，留给建页流程（建页时会以 runQuery=false 再调用一次）。
    if (m_alpcPage == nullptr
        || m_alpcProcessSelector == nullptr
        || m_alpcHandlePicker == nullptr
        || m_alpcRefreshButton == nullptr)
    {
        return;
    }

    // target：其它页面留下的目标；没有请求或请求已过期时为空，什么也不做。
    const std::optional<ksword::kernel_ipc::AlpcQueryTarget> target = ksword::kernel_ipc::TakePendingAlpcQueryTarget();
    if (!target.has_value())
    {
        return;
    }

    // 预填顺序：先进程后句柄。进程变化时句柄下拉会清掉上一进程列表里选中的句柄并重新列出，
    // 句柄值写在之后才不会被清掉；列表列出后有同值的行时会自动选中并显示端口名。
    m_alpcProcessSelector->setPidText(target->processId);
    m_alpcHandlePicker->setHandleValue(target->handleValue);

    kLogEvent prefillEvent;
    info << prefillEvent
        << "[KernelDockIpcTab] 已从其它页面预填 ALPC 查询, pid="
        << target->processId
        << ", handle=0x"
        << QString::number(static_cast<qulonglong>(target->handleValue), 16).toStdString()
        << eol;

    if (!runQuery)
    {
        return;
    }

    // 查询按钮可用表示没有在途查询，立即按新输入查询；
    // 否则等当前结果提交后再查一次，避免新旧两次查询的结果先后错位。
    if (m_alpcRefreshButton->isEnabled())
    {
        refreshAlpcQuery();
    }
    else
    {
        m_alpcRequeryQueued = true;
    }
}

void KernelDockIpcTab::runQueuedAlpcRequery()
{
    // 只有预填时登记过补查才执行；先清标记再查询，查询本身不会再次登记。
    if (!m_alpcRequeryQueued)
    {
        return;
    }
    m_alpcRequeryQueued = false;
    refreshAlpcQuery();
}
