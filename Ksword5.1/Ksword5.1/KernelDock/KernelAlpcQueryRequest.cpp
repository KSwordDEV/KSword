#include "../Framework.h"
#include "KernelAlpcQueryRequest.h"

// ============================================================
// KernelAlpcQueryRequest.cpp
// 作用：
// 1) 实现“在 ALPC 查询中打开”的跨页请求：待处理目标 + 排队切页 + 排队通知 ALPC 页；
// 2) 实现 ALPC 端口对象类型名判定。
// 说明：
// - 切页复用主窗口的“按页面目录 id 跳转”入口（内核页登记的 ipc.alpc），不改内核页本身；
// - ALPC 页还没创建时，目标留在这里，由 ALPC 页建页流程取走；
// - 全部状态只在界面线程读写。
// ============================================================

#include "../UI/MainWindowNavigation.h"

#include <QCoreApplication>
#include <QMetaObject>
#include <QObject>
#include <QPointer>

#include <chrono>
#include <utility>

namespace ksword::kernel_ipc
{
    namespace
    {
        // kPendingTargetLifetime：待处理目标的有效期；超过后建页流程不再采用，避免切页失败后很久才误填。
        constexpr std::chrono::seconds kPendingTargetLifetime{ 30 };

        // PendingRequestState：进程内唯一的请求状态，只在界面线程访问。
        struct PendingRequestState
        {
            std::optional<AlpcQueryTarget> target;              // target：尚未被 ALPC 页取走的目标。
            std::chrono::steady_clock::time_point requestedAt;  // requestedAt：目标写入时刻，用于判断是否过期。
            QPointer<QObject> receiver;                         // receiver：当前登记的 ALPC 页接收者，销毁后自动置空。
            std::function<void()> deliver;                      // deliver：接收者登记的通知回调。
        };

        // pendingState：
        // - 作用：返回进程内唯一的请求状态；
        // - 调用方式：本文件内部函数使用；
        // - 返回：静态状态对象的引用。
        PendingRequestState& pendingState()
        {
            static PendingRequestState state;
            return state;
        }

        // deliverPendingTarget：
        // - 作用：在切页请求之后执行，通知仍然存活的接收者取走目标；
        // - 调用方式：RequestOpenAlpcQuery 排队到应用对象上执行；
        // - 处理：没有接收者（IPC 页尚未创建）时什么也不做，目标留给建页流程；
        // - 返回：无。
        void deliverPendingTarget()
        {
            PendingRequestState& state = pendingState();
            if (state.receiver.isNull() || !state.deliver || !state.target.has_value())
            {
                return;
            }
            // deliverCopy：先复制回调再调用，回调内部重新登记接收者时不会销毁正在执行的函数对象。
            const std::function<void()> deliverCopy = state.deliver;
            deliverCopy();
        }
    }

    bool IsAlpcPortTypeName(const QString& typeName)
    {
        // normalizedType：去空白并转小写后的类型名；与句柄详情里的 ALPC 判定同一规则。
        const QString normalizedType = typeName.trimmed().toLower();
        return normalizedType == QStringLiteral("alpc port")
            || normalizedType == QStringLiteral("port")
            || normalizedType.contains(QStringLiteral("alpc"));
    }

    bool RequestOpenAlpcQuery(const std::uint32_t processId, const std::uint64_t handleValue)
    {
        // PID 或句柄值为 0 时没有可查询的端口，直接拒绝。
        if (processId == 0U || handleValue == 0ULL)
        {
            return false;
        }

        // 先记下目标再切页：切页过程中同步建出的 ALPC 页会在建页时取走它。
        PendingRequestState& state = pendingState();
        state.target = AlpcQueryTarget{ processId, handleValue };
        state.requestedAt = std::chrono::steady_clock::now();

        // 切到“内核 › IPC › ALPC”页；主窗口入口是排队调用，右键菜单关闭后才真正切页。
        const bool navigationQueued = ks::ui::RequestFocusRegisteredPage(
            QStringLiteral("kernel"),
            QStringLiteral("ipc.alpc"));
        kLogEvent requestEvent;
        if (!navigationQueued)
        {
            // 找不到主窗口：目标不再有机会被取走，立即清掉，避免以后误填。
            state.target.reset();
            warn << requestEvent
                << "[KernelAlpcQueryRequest] 切到 ALPC 查询页失败, pid="
                << processId
                << ", handle=0x"
                << QString::number(static_cast<qulonglong>(handleValue), 16).toStdString()
                << eol;
            return false;
        }

        // 通知排在切页请求之后：ALPC 页已存在时由它取走目标并查询；页面尚未创建时目标留给建页流程。
        QCoreApplication* const application = QCoreApplication::instance();
        if (application != nullptr)
        {
            QMetaObject::invokeMethod(application, []() {
                deliverPendingTarget();
            }, Qt::QueuedConnection);
        }
        info << requestEvent
            << "[KernelAlpcQueryRequest] 已请求在 ALPC 查询中打开, pid="
            << processId
            << ", handle=0x"
            << QString::number(static_cast<qulonglong>(handleValue), 16).toStdString()
            << eol;
        return true;
    }

    std::optional<AlpcQueryTarget> TakePendingAlpcQueryTarget()
    {
        PendingRequestState& state = pendingState();
        if (!state.target.has_value())
        {
            return std::nullopt;
        }

        // 取走即清除：同一个请求只预填一次，建页流程和通知回调谁先到谁用。
        const AlpcQueryTarget target = *state.target;
        const auto requestAge = std::chrono::steady_clock::now() - state.requestedAt; // requestAge：请求发出到现在的时长。
        state.target.reset();
        if (requestAge > kPendingTargetLifetime)
        {
            return std::nullopt;
        }
        return target;
    }

    void RegisterAlpcQueryReceiver(QObject* const receiver, std::function<void()> deliver)
    {
        PendingRequestState& state = pendingState();
        state.receiver = receiver;
        state.deliver = std::move(deliver);
    }
}
