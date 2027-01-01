#pragma once

// ============================================================
// BehaviorReportExport.h
// 作用：行为分析“导出报告”的对外接口。项目页、监控页、规则命中页共用同一个导出器：
//   auto* exporter = ks::behavior_analysis::report::BehaviorReportExporter::shared();
//   button->setEnabled(exporter->disabledReason().isEmpty());
//   exporter->exportSample(this, request, strip);   // 弹保存框并在后台生成 HTML + JSON
// 导出器是 UI 线程对象；收集、生成、写文件全部在后台线程完成，同一时间只允许一份导出。
// ============================================================

#include "OfflineProjectReader.h"   // SampleRequest
#include <QObject>
#include <QPointer>
#include <QString>
#include <QWidget>

namespace ks::ui
{
    class InlineProgressStrip;
    class AsyncOperation;
}

namespace ks::behavior_analysis::report
{
    // ReportRequest：点击时冻结的导出请求，只含值。
    struct ReportRequest
    {
        SampleRequest sample;                // 采样身份（项目清单、项目 UUID、目录行）。
        QString projectTitle;                // 项目标题，UI 线程取得。
        bool hashTargetFiles = true;         // 对仍存在的本地目标映像现算 SHA-256 与签名。
        quint32 maxTimelineItems = 2000;     // 时间线条数上限。
        quint32 maxRuleHitRows = 5000;       // 命中明细上限。
        quint32 maxIocPerKind = 20000;       // 每类 IOC 去重后上限。
    };

    // BehaviorReportExporter：项目页、监控页、规则命中页共用的唯一导出器（UI 线程对象）。
    class BehaviorReportExporter final : public QObject
    {
        Q_OBJECT
    public:
        // shared：全局唯一实例，首次调用时创建，由 qApp 拥有。
        static BehaviorReportExporter* shared();
        // exportSample：弹保存框并开始导出；strip 为发起页面的进度行（可为 nullptr）。返回是否受理。
        bool exportSample(QWidget* parent, const ReportRequest& request, ks::ui::InlineProgressStrip* strip);
        // busy：有导出正在进行。
        bool busy() const;
        // disabledReason：入口按钮应禁用时的说明；空串表示可用。
        QString disabledReason() const;
        // 析构：先关闭后台任务的投递门禁。
        ~BehaviorReportExporter() override;
    signals:
        // busyChanged：导出开始或结束时发出，各入口据此刷新按钮可用状态。
        void busyChanged();
    private:
        explicit BehaviorReportExporter(QObject* owner);

        // notifyBusy：忙碌状态变化时发出 busyChanged（没有变化不发）。
        void notifyBusy();
        // finishStrip：结束本次导出占用的进度行（其它操作已接管进度行时不动它）。
        void finishStrip();
        // showMessage：在发起页面（已关闭时用活动窗口）显示共享主题的提示。
        void showMessage(bool success, const QString& text, const QString& htmlPath = {});

        ks::ui::AsyncOperation* m_operation = nullptr; // 唯一的后台导出任务（可取消）。
        QPointer<QWidget> m_parent;                    // 发起页面，用于结果提示。
        QPointer<QWidget> m_strip;                     // 发起页面的进度行（InlineProgressStrip），页面销毁后自动置空。
        quint64 m_stripRun = 0;                        // 进度行轮次号，0 表示没有占用。
        QString m_lastDirectory;                       // 上次保存报告的文件夹。
        bool m_dialogOpen = false;                     // 保存框正在显示（期间入口也要禁用）。
        bool m_lastBusy = false;                       // 上次通知时的忙碌状态。
    };
}
