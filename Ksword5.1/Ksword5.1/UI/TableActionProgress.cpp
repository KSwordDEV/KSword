#include "TableActionProgress.h"

// ============================================================
// TableActionProgress.cpp
// 作用：实现表格操作条进度行的所有者协商、快照采集进度节流和导出进度属性同步。
// ============================================================

#include "CompleteExportCapture.h"
#include "InlineProgressStrip.h"
#include "../Internationalization/LanguageManager.h"

#include <QAbstractItemView>
#include <QBoxLayout>
#include <QVariant>
#include <QVariantList>
#include <QWidget>

#include <algorithm>
#include <cstdint>
#include <utility>

namespace ks::ui
{
    namespace
    {
        // kStripMaximumWidth：操作条内进度行的最大宽度，避免挤掉快照按钮区。
        constexpr int kStripMaximumWidth = 320;
        // kCaptureThrottleMs：采集进度刷新间隔；采集回调约每 3ms 一次，界面只需约 10 次/秒。
        constexpr qint64 kCaptureThrottleMs = 100;

        // localStageSource 作用：返回快照类工作的阶段中文源文（固定字面量，进度行在 UI 线程翻译）。
        // 传入：owner 为快照类所有者；传出：阶段源文，非快照类返回空字符串。
        QString localStageSource(const TableActionProgressOwner owner)
        {
            switch (owner)
            {
            case TableActionProgressOwner::Snapshot:
                return QStringLiteral("正在采集快照");
            case TableActionProgressOwner::Freeze:
                return QStringLiteral("正在冻结视图");
            case TableActionProgressOwner::Compare:
                return QStringLiteral("正在比对快照");
            default:
                return QString();
            }
        }

        // ExportProgressValue：从视图属性解析出的一次导出进度。
        struct ExportProgressValue
        {
            bool valid = false;        // valid：属性存在且格式正确。
            QString stageSource;       // stageSource：阶段中文源文。
            qint64 done = 0;           // done：已完成行数。
            qint64 total = 0;          // total：总行数，<= 0 表示未知。
            bool cancellable = false;  // cancellable：当前阶段是否允许取消。
        };

        // readExportProgress 作用：读取并校验视图上的导出进度属性。
        // 传入：view 为表格；传出：解析结果，属性缺失或格式不符时 valid=false。
        ExportProgressValue readExportProgress(const QAbstractItemView* view)
        {
            ExportProgressValue value;
            if (view == nullptr)
            {
                return value;
            }
            const QVariant raw = view->property(CompleteExportProgressProperty);
            if (!raw.isValid())
            {
                return value;
            }

            // 固定四项：阶段、已完成、总量、可取消；数量不对按无进度处理。
            const QVariantList fields = raw.toList();
            if (fields.size() != 4)
            {
                return value;
            }
            value.valid = true;
            value.stageSource = fields.at(0).toString();
            value.done = std::max<qint64>(0, fields.at(1).toLongLong());
            value.total = std::max<qint64>(0, fields.at(2).toLongLong());
            value.cancellable = fields.at(3).toBool();
            return value;
        }
    }

    TableActionProgress::TableActionProgress(QWidget* bar, QBoxLayout* layout, QWidget* insertBefore,
        QObject* showHideFilter)
        : m_bar(bar)
        , m_layout(layout)
        , m_insertBefore(insertBefore)
        , m_showHideFilter(showHideFilter)
    {
        // 只记录宿主信息；进度行在第一次占用时由 ensureStrip 创建。
    }

    InlineProgressStrip* TableActionProgress::ensureStrip()
    {
        // 已创建则复用；宿主已销毁时不再创建。
        if (!m_strip.isNull())
        {
            return m_strip.data();
        }
        if (m_bar.isNull())
        {
            return nullptr;
        }

        // 进度行挂在操作条下，默认隐藏；宽度封顶，避免挤掉快照按钮区。
        auto* strip = new InlineProgressStrip(m_bar.data());
        strip->setMaximumWidth(kStripMaximumWidth);
        m_strip = strip;

        // 插入锚点之前；找不到锚点时追加到布局末尾。
        if (!m_layout.isNull())
        {
            const int anchorIndex = m_insertBefore.isNull() ? -1 : m_layout->indexOf(m_insertBefore.data());
            m_layout->insertWidget(anchorIndex < 0 ? m_layout->count() : anchorIndex, strip);
        }

        // 显隐事件交给操作条，用于重新分配窄表格的可见动作。
        if (!m_showHideFilter.isNull())
        {
            strip->installEventFilter(m_showHideFilter.data());
        }
        return strip;
    }

    TableActionProgress::~TableActionProgress()
    {
        // 先断开发布视图的销毁通知，避免本对象释放后仍被回调。
        QObject::disconnect(m_exportViewWatch);
    }

    InlineProgressStrip* TableActionProgress::strip() const
    {
        return m_strip.data();
    }

    void TableActionProgress::beginLocalWork(const TableActionProgressOwner owner, std::function<void()> cancel)
    {
        // 只接受快照类所有者；导出走属性同步。
        if (owner == TableActionProgressOwner::None || owner == TableActionProgressOwner::Export)
        {
            return;
        }

        // 记录本次快照类工作；若上一次没有正常收尾，先释放其进度行。
        if (m_owner == m_localOwner && m_owner != TableActionProgressOwner::None)
        {
            release(m_owner);
        }
        m_localOwner = owner;
        m_localCancel = std::move(cancel);
        m_captureThrottle.invalidate();

        // 进度行空闲才占用；被导出占用时本次只保留按钮忙碌文字。
        claimLocalIfIdle();
    }

    void TableActionProgress::reportCapture(const CompleteExportCaptureStatus& status)
    {
        // 只有快照与冻结有逐行采集；比对或空闲时忽略迟到回调。
        if (m_localOwner != TableActionProgressOwner::Snapshot && m_localOwner != TableActionProgressOwner::Freeze)
        {
            return;
        }

        // 导出刚结束让出进度行时，快照在下一次回调接管。
        if (m_owner == TableActionProgressOwner::None)
        {
            claimLocalIfIdle();
        }
        if (m_owner != m_localOwner || m_strip.isNull())
        {
            return;
        }

        // 约 100ms 刷新一次；首次回调立即显示。
        if (m_captureThrottle.isValid() && m_captureThrottle.elapsed() < kCaptureThrottleMs)
        {
            return;
        }
        m_captureThrottle.start();

        // 已访问行数可能因末尾的表头复核超过总行数，显示时封顶。
        const qint64 total = std::max(0, status.sourceRows);
        const qint64 visited = static_cast<qint64>(std::min<std::uint64_t>(status.visitedRows,
            static_cast<std::uint64_t>(total)));
        m_strip->setProgress(visited, total);
    }

    void TableActionProgress::finishLocalWork()
    {
        // 释放快照类工作占用的进度行，并清除取消入口。
        const TableActionProgressOwner finished = m_localOwner;
        m_localOwner = TableActionProgressOwner::None;
        m_localCancel = {};
        if (finished != TableActionProgressOwner::None)
        {
            release(finished);
        }

        // 导出仍在进行时立即接管，不等下一次属性刷新。
        if (m_owner == TableActionProgressOwner::None && !m_exportView.isNull())
        {
            syncExport(m_exportView.data());
        }
    }

    void TableActionProgress::syncExport(QAbstractItemView* view)
    {
        const ExportProgressValue value = readExportProgress(view);

        // 导出结束：释放进度行，若快照类工作仍在运行则由它接管。
        if (!value.valid)
        {
            if (view == m_exportView.data() || m_exportView.isNull())
            {
                QObject::disconnect(m_exportViewWatch);
                m_exportView.clear();
                release(TableActionProgressOwner::Export);
                claimLocalIfIdle();
            }
            return;
        }

        // 导出进行中：记住发布视图；进度行空闲时占用，被快照类占用时等它结束。
        watchExportView(view);
        if (m_owner == TableActionProgressOwner::None)
        {
            if (!claim(TableActionProgressOwner::Export, value.stageSource, value.total))
            {
                return;
            }
            m_exportCancellable = false;
        }
        if (m_owner != TableActionProgressOwner::Export || m_strip.isNull())
        {
            return;
        }

        // 同步阶段、计数与取消按钮；阶段相同时进度行内部不会重复翻译。
        m_strip->setStage(value.stageSource);
        m_strip->setProgress(value.done, value.total);
        applyExportCancel(value.cancellable);
    }

    bool TableActionProgress::claim(const TableActionProgressOwner owner, const QString& stageSource, const qint64 total)
    {
        // 已被占用时不能占用；首次占用时才创建进度行。
        if (m_owner != TableActionProgressOwner::None || ensureStrip() == nullptr)
        {
            return false;
        }

        // 开始新一轮：先清掉上一轮的取消动作，再按所有者设置。
        m_owner = owner;
        m_strip->setCancelHandler({});
        m_strip->start(stageSource, total);
        return true;
    }

    void TableActionProgress::release(const TableActionProgressOwner owner)
    {
        // 只有当前所有者能结束进度行，避免旧操作隐藏新操作的进度。
        if (m_owner != owner || owner == TableActionProgressOwner::None)
        {
            return;
        }
        m_owner = TableActionProgressOwner::None;
        m_exportCancellable = false;
        if (!m_strip.isNull())
        {
            m_strip->setCancelHandler({});
            m_strip->finish();
        }
    }

    void TableActionProgress::claimLocalIfIdle()
    {
        // 没有快照类工作或进度行已被占用时不做任何事。
        if (m_localOwner == TableActionProgressOwner::None || m_owner != TableActionProgressOwner::None)
        {
            return;
        }
        if (!claim(m_localOwner, localStageSource(m_localOwner), 0))
        {
            return;
        }

        // 取消按钮转发到操作条既有的取消入口（与 Esc 相同）。
        if (m_localCancel && !m_strip.isNull())
        {
            const std::function<void()> cancel = m_localCancel;
            m_strip->setCancelHandler([cancel]()
            {
                cancel();
            });
        }
    }

    void TableActionProgress::applyExportCancel(const bool cancellable)
    {
        // 只在可取消状态变化时写入，避免每次进度刷新都重建按钮状态。
        if (cancellable == m_exportCancellable || m_strip.isNull())
        {
            return;
        }
        m_exportCancellable = cancellable;
        if (!cancellable)
        {
            m_strip->setCancelHandler({});
            return;
        }

        // 取消请求写回视图属性，由导出控制器调用既有的准备取消入口。
        const QPointer<QAbstractItemView> view = m_exportView;
        m_strip->setCancelHandler([view]()
        {
            if (!view.isNull())
            {
                view->setProperty(CompleteExportCancelRequestProperty, true);
            }
        });
    }

    void TableActionProgress::watchExportView(QAbstractItemView* view)
    {
        // 同一视图只连接一次；换视图时先断开旧连接。
        if (view == m_exportView.data() && m_exportViewWatch)
        {
            return;
        }
        QObject::disconnect(m_exportViewWatch);
        m_exportView = view;
        if (view == nullptr || ensureStrip() == nullptr)
        {
            return;
        }

        // 以进度行为接收上下文：操作条销毁时连接随进度行一起失效。
        m_exportViewWatch = QObject::connect(view, &QObject::destroyed, m_strip.data(), [this]()
        {
            handleExportViewDestroyed();
        });
    }

    void TableActionProgress::handleExportViewDestroyed()
    {
        // 发布视图已销毁，不会再收到“结束”属性：直接释放导出占用。
        m_exportView.clear();
        m_exportViewWatch = {};
        release(TableActionProgressOwner::Export);
        claimLocalIfIdle();
    }
}
