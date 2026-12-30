#include "AsyncOperation.h"
#include "AsyncCleanupRegistry.h"

#include <QThread>
#include <QPointer>
#include <QTimer>

#include <atomic>
#include <mutex>
#include <vector>

namespace ks::ui
{
    namespace
    {
        // kProgressCoalesceMs：同一控制器两次进度投递的最小间隔（毫秒），避免逐项刷新界面。
        constexpr qint64 kProgressCoalesceMs = 100;
    }

    // 此状态不含 QObject/页面回调，取消和一次值资源收尾可安全跨线程。
    struct AsyncOperationRequestState
    {
        std::uint64_t generation = 0; // 请求创建后保持不变的代次。
        std::atomic_bool canceled{ false }; // 合作式查询取消门禁。
        std::atomic_bool settled{ false }; // 成功、取消和丢队列共用一次收尾。
        std::atomic_bool workerFinished{ false }; // 事务关闭时不能提前释放worker所借值资源。
        bool transaction = false; // 请求发布前写入，此后只读。
        AsyncOperation::Cleanup cleanup; // 只持值资源的最终回调。
        std::shared_ptr<AsyncCleanupRegistry::Lease> shutdownLease;
#if KSWORD_PERF_TRACE_ENABLED
        PerfTraceContext traceContext;
#endif
        // 进度槽：worker 写、UI 线程取；专用锁只保护以下三项，不与控制器状态锁嵌套。
        std::mutex progressMutex; // 进度槽专用锁。
        AsyncProgress progress; // 最近一次报告的进度（latest-wins，阶段字段沿用上一次）。
        bool progressDirty = false; // 槽内存在尚未投递给页面的新值。
        bool progressPosted = false; // 已向 UI 线程排队一次排空通知，期间新的报告只覆盖槽值。

        // storeProgress 作用：worker 写入最新进度。
        // 传入：与 AsyncOperationToken::reportProgress 相同；空阶段文本或 -1 序号沿用上一次。
        // 传出：true 表示调用方需要向 UI 线程排队一次排空通知。
        bool storeProgress(const qint64 done, const qint64 total, const QString& stageSource,
            const int stageIndex, const int stageCount)
        {
            std::lock_guard<std::mutex> lock(progressMutex);
            // 数量每次覆盖；阶段信息只在调用方提供时更新。
            progress.done = done;
            progress.total = total;
            if (!stageSource.isEmpty())
            {
                progress.stageSource = stageSource;
            }
            if (stageIndex >= 0)
            {
                progress.stageIndex = stageIndex;
            }
            if (stageCount >= 0)
            {
                progress.stageCount = stageCount;
            }
            progressDirty = true;
            // 已有排队通知时不再重复排队，UI 取值时自然拿到最新值。
            if (progressPosted)
            {
                return false;
            }
            progressPosted = true;
            return true;
        }

        // takeProgress 作用：UI 线程取走最新进度并清除脏/排队标记。
        // 传出：out 为槽内当前值；返回 true 表示有尚未投递的新值。
        bool takeProgress(AsyncProgress& out)
        {
            std::lock_guard<std::mutex> lock(progressMutex);
            progressPosted = false;
            if (!progressDirty)
            {
                return false;
            }
            progressDirty = false;
            out = progress;
            return true;
        }

        // resetProgressPosted 作用：排队通知被拒绝或被 Qt 丢弃时清除排队标记，允许下一次报告重新排队。
        void resetProgressPosted() noexcept
        {
            try
            {
                std::lock_guard<std::mutex> lock(progressMutex);
                progressPosted = false;
            }
            catch (...)
            {
                // 加锁失败只会让后续报告不再排队，不得越过 Qt functor 析构边界。
            }
        }

        // 所有终态竞争同一个 CAS；收尾不能把异常带入 Qt functor 析构。
        void settle(const AsyncOperationOutcome outcome)
        {
            if (!settled.exchange(true))
            {
#if KSWORD_PERF_TRACE_ENABLED
                const PerfTraceContextScope context(traceContext);
                PerfScope phase(traceContext.requestId ? "perf_async_cleanup" : nullptr, QString());
#endif
                // 收尾闭包本身也可能拥有最后一个值资源；其析构必须先于lease归还。
                auto valueCleanup = std::move(cleanup);
                try
                {
                    if (valueCleanup) valueCleanup(outcome);
                }
                catch (...)
                {
                    // 用户值资源收尾失败也不得重复执行或越过析构边界。
                }
                valueCleanup = {}; // 不把capture留到request/队列最后一个引用销毁。
                shutdownLease.reset(); // 值收尾结束后才允许进程退出。
#if KSWORD_PERF_TRACE_ENABLED
                // Request settlement can precede a canceled query's actual
                // worker return. Do not label this as presentation or ready.
                RecordPerfAsyncTrace("perf_async_settled", traceContext, static_cast<qint64>(outcome));
#endif
            }
        }
    };

    // active/pending 仅存请求值状态；真实 UI 回调保存在控制器 Job 中。
    struct AsyncOperationSharedState
    {
        mutable std::mutex mutex; // 请求状态与后台队列丢弃共用锁。
        std::uint64_t generation = 0; // 最新被接受或取消的代次。
        bool closed = false; // 页面关闭后不再接受任何请求。
        std::atomic_bool progressListening{ false }; // 页面已登记进度回调；为假时 worker 报告直接返回。
        std::shared_ptr<AsyncOperationRequestState> active; // 已启动或等待 UI 提交的请求。
        std::shared_ptr<AsyncOperationRequestState> pending; // 最新合并待执行请求。

        // 接收器队列丢失时，当前请求与无法启动的 pending 均统一释放。
        bool drop(const std::shared_ptr<AsyncOperationRequestState>& request)
        {
            bool removedActive = false;
            std::shared_ptr<AsyncOperationRequestState> abandonedPending; // 锁外收尾。
            auto outcome = AsyncOperationOutcome::DeliveryDropped;
            {
                std::lock_guard<std::mutex> lock(mutex);
                if (closed && request->transaction)
                {
                    outcome = AsyncOperationOutcome::OwnerClosed;
                }
                if (active == request)
                {
                    active.reset();
                    removedActive = true;
                    abandonedPending = std::move(pending);
                    ++generation;
                }
            }
            request->canceled.store(true);
            request->settle(outcome);
            if (abandonedPending)
            {
                abandonedPending->canceled.store(true);
                abandonedPending->settle(AsyncOperationOutcome::DeliveryDropped);
            }
            return removedActive; // 已有身份转换同时去重丢弃后的状态通知。
        }
    };

    // 令牌只保存线程安全状态和专属投递门禁；receiver 不在 worker 中解引用。
    AsyncOperationToken::AsyncOperationToken(std::shared_ptr<AsyncOperationSharedState> shared,
        std::shared_ptr<AsyncOperationRequestState> request,
        std::shared_ptr<AsyncUiDispatcher> dispatcher, AsyncOperation* receiver)
        : m_shared(std::move(shared)), m_request(std::move(request)),
          m_dispatcher(std::move(dispatcher)), m_receiver(receiver)
    {
    }

    bool AsyncOperationToken::isCanceled() const
    {
        return !m_request || m_request->canceled.load();
    }

    std::uint64_t AsyncOperationToken::generation() const
    {
        return m_request ? m_request->generation : 0;
    }

#if KSWORD_PERF_TRACE_ENABLED
    PerfTraceContext AsyncOperationToken::perfTraceContext() const noexcept
    {
        return m_request ? m_request->traceContext : PerfTraceContext{};
    }
#endif

    // 即使投递成功，Qt 稍后丢弃该 functor 时也会走同一状态收尾。
    void AsyncOperationToken::deliver(std::any result, std::exception_ptr failure) const noexcept
    {
        if (!m_request || !m_dispatcher)
        {
            return;
        }
        const auto shared = m_shared; // 共享的非 UI 请求状态。
        const auto request = m_request; // 本次请求身份。
        request->workerFinished.store(true);
#if KSWORD_PERF_TRACE_ENABLED
        const auto deliveryQueuedAtNs = PerfTraceNowNs();
        RecordPerfAsyncTrace("perf_async_delivery_queued", request->traceContext);
#endif
        const auto dispatcher = m_dispatcher;
        AsyncOperation* const receiver = m_receiver; // 仅在排队回调中使用。
        const auto dropped = [shared, request, dispatcher, receiver]() noexcept
        {
            bool removedActive = false;
            try { removedActive = shared->drop(request); } catch (...) {}
            if (!removedActive) return;
            // 仅经同一生命周期门禁恢复UI；通知自身失败/被丢弃不递归重排。
            try { dispatcher->post([receiver]()
            {
                receiver->reconcileDroppedJobs();
                receiver->notifyStateChanged();
            }); } catch (...) {}
        };
        try
        {
            m_dispatcher->post([receiver, request, result = std::move(result), failure
#if KSWORD_PERF_TRACE_ENABLED
                , deliveryQueuedAtNs
#endif
            ]()
            {
#if KSWORD_PERF_TRACE_ENABLED
                RecordPerfAsyncTrace("perf_async_delivery_latency", request->traceContext, -1, deliveryQueuedAtNs);
#endif
                receiver->complete(request, result, failure);
            }, dropped);
        }
        catch (...)
        {
            // 业务worker已结束；投递分配失败不是业务失败，也不得逃出Qt runnable。
            dropped();
        }
    }

    // worker 线程报告进度：只写请求自己的进度槽，每个排空周期最多排队一次 UI 通知。
    void AsyncOperationToken::reportProgress(const qint64 done, const qint64 total,
        const QString& stageSource, const int stageIndex, const int stageCount) const noexcept
    {
        // 空令牌、页面未登记回调或请求已取消时不做任何事，保证未使用进度的页面零开销。
        if (!m_request || !m_shared || !m_dispatcher)
        {
            return;
        }
        if (!m_shared->progressListening.load(std::memory_order_acquire) || m_request->canceled.load())
        {
            return;
        }

        // 写入最新值；已有排队通知时直接返回，由 UI 线程取最新值。
        const auto request = m_request; // 本次请求身份，排队回调只持值。
        bool needPost = false;
        try
        {
            needPost = request->storeProgress(done, total, stageSource, stageIndex, stageCount);
        }
        catch (...)
        {
            return;
        }
        if (!needPost)
        {
            return;
        }

        // 经同一投递门禁排队；receiver 仅在门禁保护的 UI 回调内解引用。
        AsyncOperation* const receiver = m_receiver;
        bool posted = false;
        try
        {
            posted = m_dispatcher->post([receiver, request]()
            {
                receiver->scheduleProgressDrain(request);
            }, [request]()
            {
                request->resetProgressPosted();
            });
        }
        catch (...)
        {
            posted = false;
        }
        if (!posted)
        {
            // 接收器已关闭或分配失败：清除排队标记，后续报告仍可再试。
            request->resetProgressPosted();
        }
    }

    AsyncOperation::AsyncOperation(QObject* owner)
        : QObject(owner), m_shared(std::make_shared<AsyncOperationSharedState>()),
          m_dispatcher(std::make_shared<AsyncUiDispatcher>(this))
    {
        // 成员拥有时会先显式关闭；作为普通 QObject 子对象时再提供销毁兜底。
        if (owner)
        {
            QObject::connect(owner, &QObject::destroyed, this, [this]() { close(); });
        }
    }

    AsyncOperation::~AsyncOperation()
    {
        close();
    }

    // 保持单个实际 worker；连续替换只更新 pending，不产生线程池风暴。
    std::uint64_t AsyncOperation::enqueue(Job job, Cleanup cleanup)
    {
        Q_ASSERT(QThread::currentThread() == thread());
        reconcileDroppedJobs();
        auto request = std::make_shared<AsyncOperationRequestState>(); // 新请求的值状态。
        request->cleanup = std::move(cleanup);
        request->transaction = job.transaction;
#if KSWORD_PERF_TRACE_ENABLED
        request->traceContext = BeginPerfAsyncTrace();
#endif
        auto rejection = AsyncOperationOutcome::OwnerClosed;
        std::shared_ptr<AsyncOperationRequestState> replaced; // 旧 pending 的收尾对象。
        std::shared_ptr<AsyncOperationRequestState> deferred; // worker 已结束的旧请求。
        bool launch = false; // 本次请求是否立即启动。
        {
            std::lock_guard<std::mutex> lock(m_shared->mutex);
            if (m_shared->closed)
            {
                request->canceled.store(true);
            }
            else if ((job.transaction && (m_shared->active || m_shared->pending))
                || (m_shared->active && m_shared->active->transaction))
            {
                // 事务不排latest pending；普通查询也不能使已接受事务失效。
                request->canceled.store(true);
                rejection = AsyncOperationOutcome::BusyRejected;
            }
            else if (job.transaction &&
                !(request->shutdownLease = AsyncCleanupRegistry::global().acquire()))
            {
                request->canceled.store(true);
                rejection = AsyncOperationOutcome::BusyRejected;
            }
            else
            {
                // Job 分配失败时尚未发布 active/pending；不能留下没有 worker 的已占用请求。
                job.request = request;
                auto admittedJob = std::make_unique<Job>(std::move(job));
                request->generation = ++m_shared->generation;
                replaced = std::move(m_shared->pending);
                m_pending.reset();
                if (m_shared->active)
                {
                    m_shared->active->canceled.store(true);
                }
                // 菜单延期不占用实际 worker；新请求可以直接取代旧提交。
                if (m_active && m_active->awaitingCommit)
                {
                    deferred = std::move(m_shared->active);
                    m_active.reset();
                }
                if (m_shared->active)
                {
                    m_shared->pending = request;
                    m_pending = std::move(admittedJob);
                }
                else
                {
                    m_shared->active = request;
                    m_active = std::move(admittedJob);
                    launch = true;
                }
            }
        }
        // cleanup 可调用其他有锁值资源，必须在请求状态锁外执行。
        if (!request->generation)
        {
            request->settle(rejection);
            return 0;
        }
#if KSWORD_PERF_TRACE_ENABLED
        RecordPerfAsyncTrace(request->transaction ? "perf_async_transaction_admitted" : "perf_async_query_admitted",
            request->traceContext, static_cast<qint64>(request->generation));
#endif
        for (const auto& oldRequest : { replaced, deferred })
        {
            if (oldRequest)
            {
                oldRequest->canceled.store(true);
                oldRequest->settle(AsyncOperationOutcome::Superseded);
            }
        }
        const QPointer<AsyncOperation> guard(this); // 状态回调可同步关闭或销毁所属对象。
        if (launch && request->transaction)
        {
            // 接受返回前先交线程池；状态通知可同步close/删除控制器。
            launchActive();
        }
        if (!guard.isNull())
        {
            notifyStateChanged();
        }
        if (!guard.isNull() && launch && !request->transaction)
        {
            launchActive();
        }
        return request->generation;
    }

    void AsyncOperation::launchActive()
    {
        if (!m_active || m_active->launched)
        {
            return;
        }
        m_active->launched = true;
        const auto request = m_active->request; // 回调/异常返回后重新校验的请求身份。
        const QPointer<AsyncOperation> guard(this); // 回调可能销毁控制器。
        const AsyncOperationToken token(m_shared, m_active->request, m_dispatcher, this);
        try
        {
            m_active->launch(token);
        }
        catch (...)
        {
            request->workerFinished.store(true); // 构造/排队失败时没有worker再负责deliver。
            if (!guard.isNull() && m_active && m_active->request == request)
            {
                complete(request, {}, std::current_exception());
            }
        }
    }

    // 所有页面更新只从此 UI 入口发出，先验证代次，再处理错误或延期提交。
    void AsyncOperation::complete(const std::shared_ptr<AsyncOperationRequestState>& request,
        const std::any& result, std::exception_ptr failure)
    {
#if KSWORD_PERF_TRACE_ENABLED
        const PerfTraceContextScope context(request->traceContext);
        PerfScope phase(request->traceContext.requestId ? "perf_async_ui_commit" : nullptr, QString());
#endif
        Q_ASSERT(QThread::currentThread() == thread());
        reconcileDroppedJobs();
        if (!m_active || m_active->request != request)
        {
            return;
        }
        if (!isCurrent(request->generation))
        {
            finishActive(AsyncOperationOutcome::Superseded);
            return;
        }
        const QPointer<AsyncOperation> guard(this); // UI 回调可能嵌套销毁所属页面。
        // 结果交付前补投最终进度（不受合并窗口限制），页面先看到最后的计数再收到结果。
        if (deliverProgress(request))
        {
            // 进度回调可重入关闭、取消或提交新请求；与 apply 相同重新核对身份与代次。
            if (guard.isNull() || !m_active || m_active->request != request)
            {
                return;
            }
            if (!isCurrent(request->generation))
            {
                finishActive(AsyncOperationOutcome::Superseded);
                return;
            }
        }
        try
        {
            // 应用回调本身可能 close；局部副本避免关闭时销毁正在执行的 callable。
            const auto apply = m_active->apply;
            const bool committed = failure || apply(result, request->generation);
            if (guard.isNull() || !m_active || m_active->request != request)
            {
                return;
            }
            if (!committed && isCurrent(request->generation))
            {
#if KSWORD_PERF_TRACE_ENABLED
                RecordPerfAsyncTrace("perf_async_apply_deferred", request->traceContext);
#endif
                m_active->awaitingCommit = true;
                return;
            }
        }
        catch (...)
        {
            failure = std::current_exception();
        }
        if (guard.isNull() || !m_active || m_active->request != request)
        {
            return;
        }
        if (!isCurrent(request->generation))
        {
            // apply 可重入接受新请求后再抛异常；旧错误不得覆盖新代次的页面状态。
            finishActive(AsyncOperationOutcome::Superseded);
            return;
        }
        if (failure)
        {
            // 错误回调同样不能把异常带出 Qt 事件循环。
            try
            {
                const auto onFailure = m_active->failure; // 保证 close 后 callable 仍活到返回。
                onFailure(failure);
            }
            catch (...)
            {
            }
        }
        if (!guard.isNull() && m_active && m_active->request == request)
        {
            finishActive(failure ? AsyncOperationOutcome::Failed :
                (isCurrent(request->generation) ? AsyncOperationOutcome::Applied
                    : AsyncOperationOutcome::Superseded));
        }
    }

    // 先释放旧请求，再启动最新 pending；结束后状态回调读取的是新一轮状态。
    void AsyncOperation::finishActive(const AsyncOperationOutcome outcome)
    {
        if (!m_active)
        {
            return;
        }
        const auto finished = m_active->request; // 锁外统一收尾的旧请求。
        m_active.reset();
        {
            std::lock_guard<std::mutex> lock(m_shared->mutex);
            if (m_shared->active == finished)
            {
                m_shared->active = std::move(m_shared->pending);
            }
        }
        finished->settle(outcome);
        m_active = std::move(m_pending);
        const QPointer<AsyncOperation> guard(this); // 状态通知可能同步销毁页面。
        notifyStateChanged();
        if (!guard.isNull())
        {
            launchActive();
        }
    }

    void AsyncOperation::completeDeferred(const std::uint64_t ticket)
    {
        Q_ASSERT(QThread::currentThread() == thread());
        reconcileDroppedJobs();
        if (m_active && m_active->awaitingCommit && m_active->request->generation == ticket)
        {
            finishActive(isCurrent(ticket) ? AsyncOperationOutcome::Applied
                : AsyncOperationOutcome::Superseded);
        }
    }

    // 用户取消立即收尾值资源；实际 worker 返回前仍占单个执行槽。
    void AsyncOperation::cancel()
    {
        Q_ASSERT(QThread::currentThread() == thread());
        std::shared_ptr<AsyncOperationRequestState> active; // 正在运行的请求。
        std::shared_ptr<AsyncOperationRequestState> pending; // 尚未启动的请求。
        {
            std::lock_guard<std::mutex> lock(m_shared->mutex);
            if (m_shared->active && m_shared->active->transaction)
            {
                return; // 已接受事务不能被查询取消入口中断或丢弃最终回执。
            }
            ++m_shared->generation;
            active = m_shared->active;
            pending = std::move(m_shared->pending);
        }
        m_pending.reset();
        for (const auto& request : { active, pending })
        {
            if (request)
            {
                request->canceled.store(true);
                request->settle(AsyncOperationOutcome::Canceled);
            }
        }
        if (m_active && m_active->awaitingCommit)
        {
            finishActive(AsyncOperationOutcome::Canceled);
            return; // finishActive 已通知状态，不能在销毁回调后再次访问 this。
        }
        notifyStateChanged();
    }

    // 页面析构先关投递门禁；后台不再借用任何正处于销毁阶段的 QObject。
    void AsyncOperation::close()
    {
        m_dispatcher->close();
        std::shared_ptr<AsyncOperationRequestState> active; // 页面关闭的执行请求。
        std::shared_ptr<AsyncOperationRequestState> pending; // 页面关闭的待运行请求。
        {
            std::lock_guard<std::mutex> lock(m_shared->mutex);
            m_shared->closed = true;
            active = std::move(m_shared->active);
            pending = std::move(m_shared->pending);
        }
        m_stateChanged = {};
        // 关闭后不再投递进度：先让 worker 报告变为空操作，再停掉合并窗口定时器。
        m_shared->progressListening.store(false, std::memory_order_release);
        m_progressCallback = {};
        if (m_progressTimer != nullptr)
        {
            m_progressTimer->stop();
        }
        m_active.reset();
        m_pending.reset();
        for (const auto& request : { active, pending })
        {
            if (request)
            {
                request->canceled.store(true);
                if (!request->transaction || request->workerFinished.load())
                {
                    request->settle(AsyncOperationOutcome::OwnerClosed);
                }
            }
        }
    }

    // Qt 可在控制器仍存在时丢弃完成队列；下次 UI 操作丢弃残留的 UI Job。
    void AsyncOperation::reconcileDroppedJobs()
    {
        std::lock_guard<std::mutex> lock(m_shared->mutex);
        if (m_active && m_shared->active != m_active->request)
        {
            m_active.reset();
        }
        if (m_pending && m_shared->pending != m_pending->request)
        {
            m_pending.reset();
        }
    }

    bool AsyncOperation::isCurrent(const std::uint64_t ticket) const
    {
        std::lock_guard<std::mutex> lock(m_shared->mutex);
        return !m_shared->closed && m_shared->generation == ticket && m_shared->active
            && m_shared->active->generation == ticket && !m_shared->active->canceled.load();
    }

    std::uint64_t AsyncOperation::generation() const
    {
        std::lock_guard<std::mutex> lock(m_shared->mutex);
        return m_shared->generation;
    }

    bool AsyncOperation::isBusy() const
    {
        std::lock_guard<std::mutex> lock(m_shared->mutex);
        return m_shared->pending || (m_shared->active && !m_shared->active->canceled.load());
    }

    bool AsyncOperation::hasPending() const
    {
        std::lock_guard<std::mutex> lock(m_shared->mutex);
        return m_shared->pending != nullptr;
    }

    bool AsyncOperation::isInFlight() const
    {
        std::lock_guard<std::mutex> lock(m_shared->mutex);
        return m_shared->active != nullptr;
    }

    void AsyncOperation::setStateChangedCallback(std::function<void()> callback)
    {
        m_stateChanged = std::move(callback);
    }

    void AsyncOperation::notifyStateChanged()
    {
        const auto callback = m_stateChanged; // close 可以清空成员，但局部副本活到调用结束。
        if (callback)
        {
            callback();
        }
    }

    // 登记或清除页面进度回调；关闭后的控制器不再接受登记。
    void AsyncOperation::setProgressCallback(std::function<void(const AsyncProgress&)> callback)
    {
        Q_ASSERT(QThread::currentThread() == thread());
        bool closed = false; // 控制器是否已关闭。
        {
            std::lock_guard<std::mutex> lock(m_shared->mutex);
            closed = m_shared->closed;
        }
        if (closed)
        {
            return;
        }

        // 先写回调再打开 worker 报告开关，worker 的第一次排队一定能看到回调。
        m_progressCallback = std::move(callback);
        const bool listening = static_cast<bool>(m_progressCallback);
        m_shared->progressListening.store(listening, std::memory_order_release);
        if (listening)
        {
            return;
        }

        // 停止接收：停掉合并窗口，并清除当前请求的排队标记，重新登记后报告能正常排队。
        if (m_progressTimer != nullptr)
        {
            m_progressTimer->stop();
        }
        reconcileDroppedJobs();
        if (m_active)
        {
            AsyncProgress discarded; // 停止接收后不再需要的旧值。
            m_active->request->takeProgress(discarded);
        }
    }

    // UI 线程收到排队通知：距上次投递已满合并间隔就立即投递，否则等定时器到期。
    void AsyncOperation::scheduleProgressDrain(const std::shared_ptr<AsyncOperationRequestState>& request)
    {
        Q_ASSERT(QThread::currentThread() == thread());
        reconcileDroppedJobs();

        // 旧请求、无回调或已关闭：只清除排队标记，丢弃过期进度。
        AsyncProgress discarded; // 被丢弃的过期值，仅用于清除标记。
        if (!request || !m_progressCallback || !m_active || m_active->request != request)
        {
            if (request)
            {
                request->takeProgress(discarded);
            }
            return;
        }

        // 计算距上次投递的间隔；从未投递过视为已满间隔。
        qint64 sinceLast = kProgressCoalesceMs;
        if (m_progressClock.isValid())
        {
            sinceLast = m_progressClock.elapsed();
        }
        if (sinceLast >= kProgressCoalesceMs)
        {
            deliverProgress(request);
            return;
        }

        // 合并窗口内：首次需要时在所属线程创建单次定时器，到期后投递当时的最新值。
        if (m_progressTimer == nullptr)
        {
            m_progressTimer = new QTimer(this);
            m_progressTimer->setSingleShot(true);
            QObject::connect(m_progressTimer, &QTimer::timeout, this, [this]()
            {
                onProgressTimer();
            });
        }
        if (!m_progressTimer->isActive())
        {
            m_progressTimer->start(static_cast<int>(kProgressCoalesceMs - sinceLast));
        }
    }

    // 取走最新进度并按代次门禁调用页面回调；返回是否调用过回调。
    bool AsyncOperation::deliverProgress(const std::shared_ptr<AsyncOperationRequestState>& request)
    {
        Q_ASSERT(QThread::currentThread() == thread());
        if (!request)
        {
            return false;
        }

        // 先取值清标记，即使随后被门禁拒绝，worker 的下一次报告也能重新排队。
        AsyncProgress snapshot; // 本次准备投递的最新值。
        if (!request->takeProgress(snapshot))
        {
            return false;
        }

        // 只投递当前活动、未取消、未关闭的代次。
        if (!m_active || m_active->request != request || !isCurrent(request->generation))
        {
            return false;
        }
        const auto callback = m_progressCallback; // 回调可 close 清空成员，局部副本活到调用结束。
        if (!callback)
        {
            return false;
        }
        snapshot.generation = request->generation;
        m_progressClock.start();
        try
        {
            callback(snapshot);
        }
        catch (...)
        {
            // 页面进度回调失败不影响结果交付，也不得把异常带出 Qt 事件循环。
        }
        return true;
    }

    // 合并窗口到期：投递当前活动请求的最新值；没有新值时什么都不做。
    void AsyncOperation::onProgressTimer()
    {
        Q_ASSERT(QThread::currentThread() == thread());
        reconcileDroppedJobs();
        if (!m_active || !m_progressCallback)
        {
            return;
        }
        const auto request = m_active->request; // 回调可能替换 m_active，先保存身份。
        deliverProgress(request);
    }
}
