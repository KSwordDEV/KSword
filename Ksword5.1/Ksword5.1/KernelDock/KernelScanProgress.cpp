#include "KernelScanProgress.h"

// ============================================================
// KernelScanProgress.cpp
// 作用：实现 KernelDock 后台查询的页内进度代次管理与工作线程侧节流投递。
// 说明：代次记录在进度行的动态属性里，KernelDock 大页面不必为此新增成员；
//       工作线程只排队投递值类型快照，控件访问全部留在 UI 线程。
// ============================================================

#include "KernelDeviceDriverObjectsWorker.h"
#include "../UI/InlineProgressStrip.h"

#include <QCoreApplication>
#include <QMetaObject>
#include <QSet>
#include <QVariant>
#include <QWidget>

namespace ksword::kernel_progress
{
    namespace
    {
        // kGenerationProperty：进度行上保存“当前运行代次”的动态属性名（下划线命名，不进入翻译审计）。
        constexpr const char* kGenerationProperty = "kernel_scan_progress_generation";

        // kThrottleInterval：工作线程侧两次普通投递之间的最短间隔。
        constexpr std::chrono::milliseconds kThrottleInterval{ 100 };

        // g_nextGeneration：全局递增的运行代次；只在 UI 线程读写，不需要原子操作。
        std::uint64_t g_nextGeneration = 0;

        // storedGeneration 作用：读取进度行上记录的代次。
        // 传入：strip 为进度行（非空）。
        // 返回：记录的代次；从未开始过时返回 0。
        std::uint64_t storedGeneration(const ks::ui::InlineProgressStrip* strip)
        {
            const QVariant value = strip->property(kGenerationProperty);
            return value.isValid() ? value.toULongLong() : 0ULL;
        }
    }

    std::uint64_t beginStripRun(ks::ui::InlineProgressStrip* strip, const QString& stageSource, const qint64 total)
    {
        // 没有进度行时返回 0：后续 relay 与 finish 调用都会安全忽略。
        if (strip == nullptr)
        {
            return 0ULL;
        }

        // 分配新代次并写入进度行，旧代次的迟到投递从此一律被丢弃。
        const std::uint64_t generation = ++g_nextGeneration;
        strip->setProperty(kGenerationProperty, QVariant::fromValue<qulonglong>(generation));

        // 开始本轮：阶段文字交给进度行在 UI 线程翻译，总量未知时显示忙碌滑块。
        strip->start(stageSource, total);
        return generation;
    }

    bool isStripRunCurrent(const ks::ui::InlineProgressStrip* strip, const std::uint64_t generation)
    {
        // 代次 0 表示没有进度行参与；进度行已 finish 时也视为不属于任何一轮。
        if (strip == nullptr || generation == 0ULL || !strip->isActive())
        {
            return false;
        }
        return storedGeneration(strip) == generation;
    }

    void finishStripRun(ks::ui::InlineProgressStrip* strip, const std::uint64_t generation)
    {
        // 只结束仍属于本轮的进度行，避免旧结果把新一轮刚开始的进度关掉。
        if (!isStripRunCurrent(strip, generation))
        {
            return;
        }
        strip->finish();
    }

    ks::ui::InlineProgressStrip* findPageProgressStrip(QWidget* page)
    {
        // 页面为空时直接返回空；每个页面只放一条进度行，取第一条即可。
        if (page == nullptr)
        {
            return nullptr;
        }
        return page->findChild<ks::ui::InlineProgressStrip*>(QString(), Qt::FindChildrenRecursively);
    }

    QStringList collectUniqueDriverObjectPaths(const std::vector<KernelDeviceDriverObjectEntry>& objectRows)
    {
        // seenDriverNames：已收录的大小写折叠路径，过滤只差大小写的重复项。
        QSet<QString> seenDriverNames;
        // driverPaths：保留原枚举顺序的去重结果。
        QStringList driverPaths;
        for (const KernelDeviceDriverObjectEntry& objectRow : objectRows)
        {
            // 只保留真实的 Driver 类型对象，跳过范围说明行。
            if (objectRow.isScopeEntry ||
                objectRow.objectTypeText.compare(QStringLiteral("Driver"), Qt::CaseInsensitive) != 0)
            {
                continue;
            }

            // 空路径与重复路径不参与查询。
            const QString driverPath = objectRow.fullPathText.trimmed();
            const QString normalizedDriverPath = driverPath.toCaseFolded();
            if (driverPath.isEmpty() || seenDriverNames.contains(normalizedDriverPath))
            {
                continue;
            }
            seenDriverNames.insert(normalizedDriverPath);
            driverPaths.push_back(driverPath);
        }
        return driverPaths;
    }

    bool ThrottleGate::tryPass(const bool force)
    {
        // 未强制且距离上次放行不足节流间隔时拒绝，调用方丢弃这次中间值。
        const auto now = std::chrono::steady_clock::now();
        if (!force && m_hasPassed && (now - m_lastPassTime) < kThrottleInterval)
        {
            return false;
        }

        // 放行：记录时间点，下一次普通更新至少再等一个间隔。
        m_hasPassed = true;
        m_lastPassTime = now;
        return true;
    }

    ThrottledProgressRelay::ThrottledProgressRelay(
        ks::ui::InlineProgressStrip* strip,
        const std::uint64_t generation,
        const int stageCount)
        : m_strip(strip)
        , m_generation(generation)
        , m_stageCount(stageCount > 0 ? stageCount : -1)
    {
    }

    void ThrottledProgressRelay::report(
        const qint64 done,
        const qint64 total,
        const QString& stageSource,
        const int stageIndex)
    {
        // 没有进度行参与（代次为 0）时不做任何投递。
        if (m_generation == 0ULL)
        {
            return;
        }

        // 与上一次投递完全相同的值不再重复排队。
        const bool sameValues = m_hasPosted
            && done == m_lastDone
            && total == m_lastTotal
            && stageIndex == m_lastStageIndex
            && stageSource == m_lastStageSource;
        if (sameValues)
        {
            return;
        }

        // 阶段切换、计数完成或首次投递立即发出；普通计数按节流间隔合并。
        const bool stageChanged = stageIndex != m_lastStageIndex || stageSource != m_lastStageSource;
        const bool completed = total > 0 && done >= total;
        if (!m_gate.tryPass(stageChanged || completed || !m_hasPosted))
        {
            return;
        }

        // 记录本次投递的值，供下一次比较。
        m_hasPosted = true;
        m_lastDone = done;
        m_lastTotal = total;
        m_lastStageIndex = stageIndex;
        m_lastStageSource = stageSource;

        // 组装值类型快照：阶段序号只有在分阶段时才携带。
        ks::ui::AsyncProgress progress;
        progress.done = done;
        progress.total = total;
        progress.stageSource = stageSource;
        progress.stageIndex = (m_stageCount > 0) ? stageIndex : -1;
        progress.stageCount = m_stageCount;
        progress.generation = m_generation;
        post(progress);
    }

    void ThrottledProgressRelay::post(const ks::ui::AsyncProgress& progress)
    {
        // 排队到应用对象所在的 UI 线程执行；页面销毁或代次失效时在那里直接丢弃。
        const QPointer<ks::ui::InlineProgressStrip> strip = m_strip;
        QMetaObject::invokeMethod(
            QCoreApplication::instance(),
            [strip, progress]()
            {
                if (strip.isNull() || !isStripRunCurrent(strip.data(), progress.generation))
                {
                    return;
                }
                strip->setProgress(progress);
            },
            Qt::QueuedConnection);
    }
}
