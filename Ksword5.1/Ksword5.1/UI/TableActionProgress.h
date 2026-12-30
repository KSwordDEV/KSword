#pragma once

// ============================================================
// TableActionProgress.h
// 作用：
// 1) 表格操作条内唯一一条进度行的管理者：快照采集、冻结视图、快照比对和完整复制/导出共用它；
// 2) 同一时刻只有一个所有者占用进度行，先开始的操作保留进度行，结束后另一项仍在运行的操作再接管；
// 3) 完整复制/导出由 TableCompleteExport 控制器经视图动态属性发布进度，本文件只读取属性，
//    控制器不依赖操作条，两边没有额外的链接依赖。
//
// 调用方式（操作条，全部在 UI 线程）：
//   m_progress = std::make_unique<ks::ui::TableActionProgress>(this, layout, m_moreButton, this);
//   m_progress->beginLocalWork(ks::ui::TableActionProgressOwner::Snapshot, [this]() { cancelSnapshotWork(); });
//   capture->setProgressCallback([this](const auto& status) { m_progress->reportCapture(status); });
//   m_progress->finishLocalWork();                 // 成功、失败、取消、投递丢失都调用
//   m_progress->syncExport(view);                  // 视图上 CompleteExportProgressProperty 变化时调用
// 控制器（TableCompleteExport.cpp）：
//   view->setProperty(CompleteExportProgressProperty, QVariantList{阶段源文, 已完成, 总量, 可取消});
//   view->setProperty(CompleteExportProgressProperty, QVariant());   // 结束
// ============================================================

#include <QElapsedTimer>
#include <QMetaObject>
#include <QPointer>
#include <QString>
#include <QtGlobal>

#include <functional>

class QAbstractItemView;
class QBoxLayout;
class QWidget;

namespace ks::ui
{
    class InlineProgressStrip;
    struct CompleteExportCaptureStatus;

    // CompleteExportProgressProperty：视图动态属性，完整复制/导出控制器发布的进度。
    // 取值：QVariantList{阶段中文源文(QString), 已完成(qlonglong), 总量(qlonglong，<=0 未知), 可取消(bool)}；
    //      无效 QVariant 表示没有正在进行的复制/导出。
    inline constexpr char CompleteExportProgressProperty[] = "ksword_complete_export_progress";

    // CompleteExportCancelRequestProperty：视图动态属性，操作条请求取消“准备阶段”。
    // 控制器收到 true 后调用既有的准备取消入口（与按 Esc 相同），随后清除该属性；写入阶段不响应。
    inline constexpr char CompleteExportCancelRequestProperty[] = "ksword_complete_export_cancel_request";

    // TableActionProgressOwner：进度行的所有者种类。
    enum class TableActionProgressOwner
    {
        None,     // None：进度行空闲。
        Export,   // Export：完整复制/导出（进度来自视图属性）。
        Snapshot, // Snapshot：增加快照。
        Freeze,   // Freeze：冻结视图。
        Compare   // Compare：快照比对。
    };

    class TableActionProgress final
    {
    public:
        // 构造函数作用：记录进度行的宿主与插入位置；进度行在第一次真正需要显示时才创建，
        //             没有执行过快照或导出的表格不额外创建控件。
        // 传入：bar 为操作条（进度行的父控件）；layout 为操作条的横向布局；
        //      insertBefore 为插入锚点（进度行插在它之前，找不到时追加到末尾）；
        //      showHideFilter 为进度行显隐事件的过滤对象（操作条据此重新分配可见动作），可为空。
        TableActionProgress(QWidget* bar, QBoxLayout* layout, QWidget* insertBefore, QObject* showHideFilter);
        ~TableActionProgress();

        TableActionProgress(const TableActionProgress&) = delete;
        TableActionProgress& operator=(const TableActionProgress&) = delete;

        // strip 作用：返回进度行，供操作条识别显隐事件来源；尚未创建或已销毁时返回 nullptr。
        InlineProgressStrip* strip() const;

        // beginLocalWork 作用：快照、冻结或比对开始；进度行空闲时立即占用并显示阶段。
        // 传入：owner 为 Snapshot/Freeze/Compare；cancel 为取消入口，空函数表示不显示取消按钮。
        void beginLocalWork(TableActionProgressOwner owner, std::function<void()> cancel);

        // reportCapture 作用：消费快照/冻结的逐批采集进度，内部约 100ms 节流。
        // 传入：status 为 CompleteExportCapture 在 UI 线程报告的状态。
        void reportCapture(const CompleteExportCaptureStatus& status);

        // finishLocalWork 作用：快照类工作结束；若导出仍在进行则由导出接管进度行。
        void finishLocalWork();

        // syncExport 作用：读取视图上的导出进度属性，按需占用、更新或释放进度行。
        // 传入：view 为发出属性变化的表格（源表或比对/冻结视图）。
        void syncExport(QAbstractItemView* view);

    private:
        // ensureStrip 作用：首次需要时创建进度行并插入操作条布局；已创建时直接返回。
        // 传出：进度行；宿主已销毁时返回 nullptr。
        InlineProgressStrip* ensureStrip();
        // claim 作用：进度行空闲时由 owner 占用并开始一次运行；已被占用时返回 false。
        bool claim(TableActionProgressOwner owner, const QString& stageSource, qint64 total);
        // release 作用：当前所有者为 owner 时结束进度行并置为空闲。
        void release(TableActionProgressOwner owner);
        // claimLocalIfIdle 作用：进度行空闲且仍有快照类工作时，由该工作重新占用。
        void claimLocalIfIdle();
        // applyExportCancel 作用：按导出是否可取消设置取消按钮（只在可取消状态变化时写入）。
        void applyExportCancel(bool cancellable);
        // watchExportView 作用：记住发布导出进度的视图，并在它销毁时释放进度行。
        // 传入：view 为新的发布视图；与当前视图相同时不重复连接。
        void watchExportView(QAbstractItemView* view);
        // handleExportViewDestroyed 作用：发布视图被销毁（例如比对视图关闭）时结束导出占用。
        void handleExportViewDestroyed();

        QPointer<QWidget> m_bar;                                     // m_bar：操作条，进度行的父控件。
        QPointer<QBoxLayout> m_layout;                               // m_layout：操作条的横向布局。
        QPointer<QWidget> m_insertBefore;                            // m_insertBefore：进度行的插入锚点。
        QPointer<QObject> m_showHideFilter;                          // m_showHideFilter：进度行显隐事件过滤对象。
        QPointer<InlineProgressStrip> m_strip;                       // m_strip：操作条内的唯一进度行（懒创建）。
        TableActionProgressOwner m_owner = TableActionProgressOwner::None;      // m_owner：当前占用进度行的所有者。
        TableActionProgressOwner m_localOwner = TableActionProgressOwner::None; // m_localOwner：正在运行的快照类工作（可能未占到进度行）。
        std::function<void()> m_localCancel;                         // m_localCancel：快照类工作的取消入口。
        QPointer<QAbstractItemView> m_exportView;                    // m_exportView：正在发布导出进度的视图。
        QMetaObject::Connection m_exportViewWatch;                   // m_exportViewWatch：发布视图 destroyed 信号的连接。
        QElapsedTimer m_captureThrottle;                             // m_captureThrottle：采集进度节流计时。
        bool m_exportCancellable = false;                            // m_exportCancellable：当前导出取消按钮是否显示。
    };
}
