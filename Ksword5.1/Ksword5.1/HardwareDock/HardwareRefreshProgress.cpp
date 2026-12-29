#include "HardwareRefreshProgress.h"

// ============================================================
// HardwareRefreshProgress.cpp
// 作用：实现硬件 Dock 页内进度行的创建、代次管理与设备审计阶段钩子。
// 说明：代次记录在进度行的动态属性里；工作线程只经阶段钩子同步调用调用方的
//       接收函数，控件访问全部留在 UI 线程。
// ============================================================

#include "../UI/AsyncOperation.h"
#include "../UI/InlineProgressStrip.h"

#include <QBoxLayout>
#include <QVariant>
#include <QWidget>

#include <utility>

namespace hardware_refresh_progress
{
    namespace
    {
        // kStripRunProperty：进度行上保存“当前运行代次”的动态属性名（下划线命名，不进入翻译审计）。
        constexpr const char* kStripRunProperty = "hardware_refresh_progress_run";

        // g_nextRunId：全局递增的运行代次；只在 UI 线程读写，不需要原子操作。
        std::uint64_t g_nextRunId = 0;

        // t_deviceAuditStageSink：当前工作线程登记的设备审计阶段接收函数；为空表示未登记。
        thread_local const std::function<void(DeviceAuditStage)>* t_deviceAuditStageSink = nullptr;

        // storedRunId 作用：读取进度行上记录的运行代次。
        // 传入：strip 为进度行（非空）。
        // 传出：记录的代次；从未开始过时返回 0。
        std::uint64_t storedRunId(const ks::ui::InlineProgressStrip* strip)
        {
            const QVariant value = strip->property(kStripRunProperty);
            return value.isValid() ? value.toULongLong() : 0ULL;
        }

        // isStripInRun 作用：判断进度行是否仍属于指定运行代次且处于运行状态。
        // 传入：strip 为进度行，可为空；runId 为运行代次。
        // 传出：true 表示可以继续更新或结束这条进度行。
        bool isStripInRun(const ks::ui::InlineProgressStrip* strip, const std::uint64_t runId)
        {
            if (strip == nullptr || runId == 0ULL || !strip->isActive())
            {
                return false;
            }
            return storedRunId(strip) == runId;
        }
    }

    ks::ui::InlineProgressStrip* createPageStrip(QWidget* page, QBoxLayout* layout, const int index)
    {
        // 页面或布局缺失时不创建，后续 find 返回空，刷新流程照常运行。
        if (page == nullptr || layout == nullptr)
        {
            return nullptr;
        }

        // 进度行默认隐藏不占位；只在刷新超过约 400ms 时显示，避免短刷新闪烁。
        auto* strip = new ks::ui::InlineProgressStrip(page);
        if (index < 0)
        {
            layout->addWidget(strip, 0);
        }
        else
        {
            layout->insertWidget(index, strip, 0);
        }
        return strip;
    }

    ks::ui::InlineProgressStrip* findPageStrip(QWidget* page)
    {
        // 只查直接子控件：页面内嵌的其它子页（如进程详情）可能有自己的进度行。
        if (page == nullptr)
        {
            return nullptr;
        }
        return page->findChild<ks::ui::InlineProgressStrip*>(QString(), Qt::FindDirectChildrenOnly);
    }

    std::uint64_t beginRun(const QList<QWidget*>& pages, const QString& stageSource)
    {
        // 分配新代次：此后旧代次的迟到阶段与结束请求都会被忽略。
        const std::uint64_t runId = ++g_nextRunId;

        // 逐页写入代次并开始本轮；总量未知时进度行显示忙碌滑块与用时。
        for (QWidget* page : pages)
        {
            ks::ui::InlineProgressStrip* strip = findPageStrip(page);
            if (strip == nullptr)
            {
                continue;
            }
            strip->setProperty(kStripRunProperty, QVariant::fromValue<qulonglong>(runId));
            strip->start(stageSource, 0);
        }
        return runId;
    }

    void applyStage(
        const QList<QWidget*>& pages,
        const std::uint64_t runId,
        const QString& stageSource,
        const int stageIndex,
        const int stageCount)
    {
        // progress：交给进度行的阶段快照；总量保持未知，按已完成阶段比例显示。
        ks::ui::AsyncProgress progress;
        progress.stageSource = stageSource;
        if (stageCount > 1 && stageIndex >= 0)
        {
            progress.stageIndex = stageIndex;
            progress.stageCount = stageCount;
        }

        // 只更新仍属于本轮的进度行；已 finish 或被新一轮接管的行保持不动。
        for (QWidget* page : pages)
        {
            ks::ui::InlineProgressStrip* strip = findPageStrip(page);
            if (!isStripInRun(strip, runId))
            {
                continue;
            }
            strip->setProgress(progress);
        }
    }

    void finishRun(const QList<QWidget*>& pages, const std::uint64_t runId)
    {
        // 只结束本轮的进度行，新一轮已经开始的页面不受影响。
        for (QWidget* page : pages)
        {
            ks::ui::InlineProgressStrip* strip = findPageStrip(page);
            if (!isStripInRun(strip, runId))
            {
                continue;
            }
            strip->finish();
        }
    }

    QList<QWidget*> toPageList(const QList<QPointer<QWidget>>& pages)
    {
        // pageList：仍存活的页面；弱指针只在 UI 线程解引用。
        QList<QWidget*> pageList;
        pageList.reserve(pages.size());
        for (const QPointer<QWidget>& page : pages)
        {
            if (!page.isNull())
            {
                pageList.append(page.data());
            }
        }
        return pageList;
    }

    QString deviceAuditStageSource(const DeviceAuditStage stage)
    {
        // 返回固定中文源文；翻译在 UI 线程由进度行完成，工作线程不访问语言管理器。
        if (stage == DeviceAuditStage::DriverAudit)
        {
            return QStringLiteral("读取驱动设备审计");
        }
        return QStringLiteral("查询系统设备记录");
    }

    DeviceAuditStageScope::DeviceAuditStageScope(std::function<void(DeviceAuditStage)> sink)
        : m_sink(std::move(sink))
        , m_previous(t_deviceAuditStageSink)
    {
        // 接收函数为空时不登记，构建函数里的阶段报告保持空操作。
        if (m_sink)
        {
            t_deviceAuditStageSink = &m_sink;
        }
    }

    DeviceAuditStageScope::~DeviceAuditStageScope()
    {
        // 恢复外层登记，嵌套作用域结束后外层仍能收到阶段。
        t_deviceAuditStageSink = m_previous;
    }

    void reportDeviceAuditStage(const DeviceAuditStage stage) noexcept
    {
        // 未登记接收函数（例如同步调用的 build*Fields 包装）时直接返回。
        const std::function<void(DeviceAuditStage)>* sink = t_deviceAuditStageSink;
        if (sink == nullptr || !(*sink))
        {
            return;
        }

        // 进度只是附加信息：接收函数异常不能中断审计数据采集。
        try
        {
            (*sink)(stage);
        }
        catch (...)
        {
        }
    }
}
