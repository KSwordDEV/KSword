#include "MonitorDock.h"

// ============================================================
// MonitorDock.ArkRiskSnapshot.cpp
// 作用：ARK 风险共享快照仓——首页深度体检与风险中心的每次采集都发布到这里，
//      风险中心按发布序号接手最新一份；首页一行点进风险中心看到的就是首页那一轮结果，
//      不再扫描第二次。
// 约定：
// - 快照仓是故意泄漏的进程级单例（与 UI/CompleteExport.cpp 的退役线程同一做法），
//   静态析构阶段不销毁，退出途中仍在运行的采集线程可以安全发布；
// - 两把锁：publishMutex 让发布者串行（合并 + 安装）；stateMutex 只保护读写最新快照、
//   进行中登记与监听者表，界面线程持有它的时间只够复制一个 shared_ptr；
// - 已发布快照不可变，并交给退役线程持有最后一次释放，界面线程丢弃旧快照不会释放整份数据；
// - 监听者在发布线程上、两把锁都释放后调用，只允许投递，不得在回调里做耗时工作；
// - 取消的采集按来源分组合并：本次一个来源都没记录到的分组沿用上一份快照的结果
//   （含状态行与来源状态，标记 retained 并保留原采集时间）；完整采集与驱动不可用快照整份替换。
// ============================================================

#include "../UI/CompleteExport.h"

#include <QDateTime>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <utility>
#include <vector>

// evidence：共享分析层的短别名，这里只用来源分组、合并规则与行顺序。
namespace evidence = Ksword::Evidence;

namespace
{
    // arkRiskGroupIndex：
    // - 作用：把来源分组换成按分组建数组时的下标；
    // - 入参 group：来源分组；
    // - 返回：0..kArkRiskSourceGroupCount-1；超出范围返回 -1。
    int arkRiskGroupIndex(const evidence::ArkRiskSourceGroup group)
    {
        const int index = static_cast<int>(group);
        return index >= 0 && index < evidence::kArkRiskSourceGroupCount ? index : -1;
    }
}

// ArkRiskSnapshotStore：
// - 作用：保存最新快照、票据与发布序号计数、进行中登记与监听者表；
// - 调用方式：只通过 MonitorDock 的静态函数访问（嵌套类型，可读写 MonitorDock 的私有快照类型）。
struct MonitorDock::ArkRiskSnapshotStore final
{
    std::mutex publishMutex; // publishMutex：发布者互斥（合并 + 安装整体串行）。
    std::mutex stateMutex;   // stateMutex：保护 latest、inProgress、listeners 与 nextListenerId。

    std::shared_ptr<const ArkRiskSnapshot> latest;        // latest：最新快照（退役线程持有最后一次释放）。
    std::atomic<std::uint64_t> ticketCounter{ 0U };        // ticketCounter：采集票据计数，票据从 1 开始。
    std::uint64_t publishSequence = 0U;                    // publishSequence：发布序号计数（publishMutex 保护）。
    std::unordered_map<std::uint64_t, ArkRiskSnapshotOrigin> inProgress; // inProgress：票据 → 发起方。
    std::uint64_t nextListenerId = 0U;                     // nextListenerId：最近分配的监听者编号。
    std::map<std::uint64_t, std::function<void()>> listeners; // listeners：监听者编号 → 回调。

    // notifyListeners：
    // - 作用：在 stateMutex 内复制全部监听者，释放锁后逐个调用；
    // - 调用方式：开始、发布、撤销之后调用，调用方此时不得持有任何一把锁；
    // - 不抛出异常（监听者只投递，投递失败也只是丢掉一次通知）。
    void notifyListeners() noexcept;

    // installLocked：
    // - 作用：分配发布序号，把快照交给退役线程持有后设为最新，并撤销对应的进行中登记；
    // - 调用方式：调用方必须已持有 publishMutex；本函数内部短暂持有 stateMutex；
    // - 入参 snapshot：待发布的快照（发布后不再修改）；finishedTicket：要撤销的票据，0 表示没有；
    // - 返回：发布序号。
    std::uint64_t installLocked(std::shared_ptr<ArkRiskSnapshot> snapshot, std::uint64_t finishedTicket);

    // mergeRetainedGroups：
    // - 作用：取消的采集里，一个来源都没记录到的分组从上一份快照沿用条目、来源状态与状态原文；
    // - 入参 incoming：本次待发布快照（就地修改）；previous：上一份可用快照（非驱动不可用）；
    // - 处理：沿用的来源标记 retained 并保留原采集时间；合并后按分数降序稳定排序。
    static void mergeRetainedGroups(ArkRiskSnapshot& incoming, const ArkRiskSnapshot& previous);
};

void MonitorDock::ArkRiskSnapshotStore::notifyListeners() noexcept
{
    try
    {
        // callbacks：锁内复制出的监听者，锁外调用，避免监听者里再取锁时死锁。
        std::vector<std::function<void()>> callbacks;
        {
            const std::lock_guard<std::mutex> stateLock(stateMutex);
            callbacks.reserve(listeners.size());
            for (const auto& listener : listeners)
            {
                callbacks.push_back(listener.second);
            }
        }
        for (const std::function<void()>& callback : callbacks)
        {
            if (callback)
            {
                callback();
            }
        }
    }
    catch (...)
    {
        // 监听者只做投递；复制或投递失败时丢掉这一次通知，界面会在进入页面或下次发布时补上。
    }
}

std::uint64_t MonitorDock::ArkRiskSnapshotStore::installLocked(
    std::shared_ptr<ArkRiskSnapshot> snapshot,
    const std::uint64_t finishedTicket)
{
    // sequence：本次发布序号，按完成顺序递增；界面只接手序号更大的快照。
    const std::uint64_t sequence = ++publishSequence;
    snapshot->publishSequence = sequence;
    snapshot->collection.publishSequence = sequence;

    // retained：交给退役线程持有的不可变快照；之后任何地方丢弃它都只会入队，不会在当前线程释放整份数据。
    const std::shared_ptr<const ArkRiskSnapshot> retained =
        ks::ui::RetainCompleteExportSnapshot<ArkRiskSnapshot>(
            std::shared_ptr<const ArkRiskSnapshot>(std::move(snapshot)));

    // replaced：被替换下来的上一份快照，在 stateMutex 之外释放（同样只是入队）。
    std::shared_ptr<const ArkRiskSnapshot> replaced;
    {
        const std::lock_guard<std::mutex> stateLock(stateMutex);
        replaced = std::exchange(latest, retained);
        if (finishedTicket != 0U)
        {
            inProgress.erase(finishedTicket);
        }
    }
    return sequence;
}

void MonitorDock::ArkRiskSnapshotStore::mergeRetainedGroups(
    ArkRiskSnapshot& incoming,
    const ArkRiskSnapshot& previous)
{
    ArkRiskCollection& merged = incoming.collection;

    // recordedSources：本次每个分组已记录的来源数（成功或失败都算记录过）。
    std::array<int, evidence::kArkRiskSourceGroupCount> recordedSources{};
    for (const ArkRiskSourceStatus& status : merged.sources)
    {
        const int index = arkRiskGroupIndex(status.sourceGroup);
        if (index >= 0)
        {
            ++recordedSources[static_cast<std::size_t>(index)];
        }
    }

    // retainedGroups：按共享合并规则决定哪些分组沿用上一份；调用方已确认本次取消且上一份可用。
    std::array<bool, evidence::kArkRiskSourceGroupCount> retainedGroups{};
    bool anyRetained = false;
    for (std::size_t index = 0; index < retainedGroups.size(); ++index)
    {
        retainedGroups[index] = evidence::ArkRiskGroupRetainedOnMerge(
            merged.canceled,
            recordedSources[index],
            !previous.driverUnavailable);
        anyRetained = anyRetained || retainedGroups[index];
    }
    if (!anyRetained)
    {
        return;
    }

    // 来源状态与状态原文：两者按同一顺序一一对应；上一份对不齐时只沿用来源状态，不补状态原文。
    const bool linesAligned =
        previous.collection.statusLines.size() == static_cast<qsizetype>(previous.collection.sources.size());
    for (std::size_t sourceIndex = 0; sourceIndex < previous.collection.sources.size(); ++sourceIndex)
    {
        const ArkRiskSourceStatus& previousStatus = previous.collection.sources[sourceIndex];
        const int index = arkRiskGroupIndex(previousStatus.sourceGroup);
        if (index < 0 || !retainedGroups[static_cast<std::size_t>(index)])
        {
            continue;
        }
        // retainedStatus：沿用的来源状态，保留原采集时间，标记为沿用。
        ArkRiskSourceStatus retainedStatus = previousStatus;
        retainedStatus.retained = true;
        merged.sources.push_back(retainedStatus);
        if (linesAligned)
        {
            merged.statusLines.push_back(previous.collection.statusLines.at(static_cast<qsizetype>(sourceIndex)));
        }
    }

    // 条目：沿用分组的全部条目（含状态行），证据编号保持原样，仍能指回当时的证据。
    for (const ArkRiskCenterEntry& entry : previous.collection.entries)
    {
        const int index = arkRiskGroupIndex(entry.sourceGroup);
        if (index >= 0 && retainedGroups[static_cast<std::size_t>(index)])
        {
            merged.entries.push_back(entry);
        }
    }

    // 排序：与采集结果同一顺序（先按判定、同一判定再按分数降序，规则在共享层）；
    // 稳定排序让判定与分数都相同的条目保持原有先后。
    std::stable_sort(merged.entries.begin(), merged.entries.end(),
        [](const ArkRiskCenterEntry& left, const ArkRiskCenterEntry& right) {
            return evidence::ArkRiskRowRanksBefore(left.verdict, left.riskScore, right.verdict, right.riskScore);
        });
}

MonitorDock::ArkRiskSnapshotStore& MonitorDock::arkRiskSnapshotStore()
{
    // 故意泄漏的进程级单例：首次调用时创建（局部静态初始化线程安全），进程结束也不析构。
    static ArkRiskSnapshotStore* const store = new ArkRiskSnapshotStore();
    return *store;
}

std::uint64_t MonitorDock::beginArkRiskCollection(const ArkRiskSnapshotOrigin origin)
{
    // 输入：发起方。处理：分配票据并登记进行中，然后通知监听者（风险中心据此进入“等首页结果”）。
    // 返回：进程内唯一的票据，写进本次采集的证据编号。
    ArkRiskSnapshotStore& store = arkRiskSnapshotStore();
    const std::uint64_t ticket = store.ticketCounter.fetch_add(1U) + 1U;
    {
        const std::lock_guard<std::mutex> stateLock(store.stateMutex);
        store.inProgress[ticket] = origin;
    }
    store.notifyListeners();
    return ticket;
}

std::uint64_t MonitorDock::publishArkRiskCollection(
    const ArkRiskCollection& collection,
    const ArkRiskSnapshotOrigin origin,
    const QDateTime& sampledAtUtc)
{
    // 输入：本次原始采集结果、发起方、采集完成时刻。
    // 处理：复制成新快照；本次被取消且上一份可用时按分组沿用上一份结果；安装为最新并撤销进行中登记。
    // 返回：发布序号。
    ArkRiskSnapshotStore& store = arkRiskSnapshotStore();
    std::uint64_t sequence = 0U;
    {
        const std::lock_guard<std::mutex> publishLock(store.publishMutex);

        // previous：上一份快照；publishMutex 保证读取与安装之间不会插进别的发布。
        std::shared_ptr<const ArkRiskSnapshot> previous;
        {
            const std::lock_guard<std::mutex> stateLock(store.stateMutex);
            previous = store.latest;
        }

        // snapshot：本次待发布快照；本次查到的来源统一记快照时间。
        auto snapshot = std::make_shared<ArkRiskSnapshot>();
        snapshot->collection = collection;
        snapshot->collectionTicket = collection.collectionTicket;
        snapshot->origin = origin;
        snapshot->sampledAtUtc = sampledAtUtc;
        snapshot->driverUnavailable = false;
        for (ArkRiskSourceStatus& status : snapshot->collection.sources)
        {
            status.retained = false;
            status.sampledAtUtc = sampledAtUtc;
        }

        // 合并：只有取消、且上一份存在并且不是驱动不可用快照时才沿用；完整采集整份替换。
        const bool previousAvailable = previous != nullptr && !previous->driverUnavailable;
        if (collection.canceled && previousAvailable)
        {
            ArkRiskSnapshotStore::mergeRetainedGroups(*snapshot, *previous);
        }
        sequence = store.installLocked(std::move(snapshot), collection.collectionTicket);
    }
    store.notifyListeners();
    return sequence;
}

void MonitorDock::publishArkRiskDriverUnavailable(const ArkRiskSnapshotOrigin origin)
{
    // 输入：发起方（首页静默探测驱动失败时为 HomeDeepCheck）。
    // 处理：发布一份空的“驱动不可用”快照，不与上一份合并；风险中心随即显示“需要驱动”。
    // 返回：无。任意线程可调用；风险中心还没创建时快照仓先保存，页面创建后接手。
    ArkRiskSnapshotStore& store = arkRiskSnapshotStore();
    {
        const std::lock_guard<std::mutex> publishLock(store.publishMutex);
        auto snapshot = std::make_shared<ArkRiskSnapshot>();
        snapshot->origin = origin;
        snapshot->sampledAtUtc = QDateTime::currentDateTimeUtc();
        snapshot->driverUnavailable = true;
        static_cast<void>(store.installLocked(std::move(snapshot), 0U));
    }
    store.notifyListeners();
}

void MonitorDock::abandonArkRiskCollection(const std::uint64_t ticket)
{
    // 输入：发布前出错的采集票据。处理：撤销进行中登记并通知监听者。
    // 返回：无。由析构函数里的守卫调用，因此任何失败都在这里吞掉，不向外抛出。
    ArkRiskSnapshotStore& store = arkRiskSnapshotStore();
    try
    {
        const std::lock_guard<std::mutex> stateLock(store.stateMutex);
        store.inProgress.erase(ticket);
    }
    catch (...)
    {
        // 取锁失败时登记保留；下一次发布或撤销不会受影响，只是等待标记可能多停留一段时间。
    }
    store.notifyListeners();
}

MonitorDock::ArkRiskStoreState MonitorDock::arkRiskStoreState()
{
    // 输入：无。处理：在 stateMutex 内复制最新快照指针，并统计进行中的采集。
    // 返回：状态副本；界面线程持锁时间只够复制一个 shared_ptr 和遍历几项登记。
    ArkRiskSnapshotStore& store = arkRiskSnapshotStore();
    ArkRiskStoreState state;
    const std::lock_guard<std::mutex> stateLock(store.stateMutex);
    state.latest = store.latest;
    state.inProgressCount = static_cast<int>(store.inProgress.size());
    for (const auto& item : store.inProgress)
    {
        if (item.second == ArkRiskSnapshotOrigin::HomeDeepCheck)
        {
            state.homeInProgress = true;
        }
    }
    return state;
}

std::uint64_t MonitorDock::addArkRiskSnapshotListener(std::function<void()> listener)
{
    // 输入：监听回调（只允许投递）。处理：分配编号并登记。返回：监听者编号，从 1 开始。
    ArkRiskSnapshotStore& store = arkRiskSnapshotStore();
    const std::lock_guard<std::mutex> stateLock(store.stateMutex);
    const std::uint64_t listenerId = ++store.nextListenerId;
    store.listeners.emplace(listenerId, std::move(listener));
    return listenerId;
}

void MonitorDock::removeArkRiskSnapshotListener(const std::uint64_t listenerId)
{
    // 输入：监听者编号。处理：从表中移除；回调对象在锁外析构（它可能持有投递器等共享对象）。
    // 返回：无。编号不存在时什么都不做。
    ArkRiskSnapshotStore& store = arkRiskSnapshotStore();
    std::function<void()> removed;
    {
        const std::lock_guard<std::mutex> stateLock(store.stateMutex);
        const auto found = store.listeners.find(listenerId);
        if (found != store.listeners.end())
        {
            removed = std::move(found->second);
            store.listeners.erase(found);
        }
    }
}
