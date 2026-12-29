#include "ApplicationControlPage.h"

// ============================================================
// ApplicationControlPageProgress.cpp
// 作用：ApplicationControlPage 的进度相关成员函数（从主实现文件拆出，避免继续膨胀）。
// 1) applyRefreshStage：显示后台刷新线程投递的阶段；
// 2) requestRefreshCancel / applyRefreshCanceled：刷新的取消请求与取消回执；
// 3) applyFileDiagnosisStage：显示文件诊断线程投递的步骤。
// 所有函数只在 UI 线程调用；后台线程只通过 QMetaObject::invokeMethod 排队投递值。
// ============================================================

#include "ApplicationControlProgress.h"
#include "../UI/InlineProgressStrip.h"

#include <QLabel>
#include <QPushButton>

#include <algorithm>

namespace ks::misc
{
    void ApplicationControlPage::applyRefreshStage(const std::uint64_t refreshGeneration, const int stageIndex)
    {
        // 只显示当前这一轮、仍在进行的刷新阶段；旧代次或已结束刷新的迟到阶段直接丢弃。
        if (refreshGeneration != m_refreshGeneration || !m_refreshInFlight || !m_toolbarProgress)
        {
            return;
        }
        m_toolbarProgress->setRefreshStage(stageIndex);
    }

    void ApplicationControlPage::requestRefreshCancel()
    {
        // 没有刷新在进行（或已请求过取消）时不做任何事。
        if (!m_refreshInFlight || !m_refreshRunFlag || m_refreshRunFlag->cancelRequested.load())
        {
            return;
        }

        // 置位取消标记：后台在当前 PowerShell 步骤结束后停止，不强行终止进程。
        // 取消前合并的刷新请求一并作废；取消后新的请求仍会在回执到达时接着执行。
        m_refreshRunFlag->cancelRequested.store(true);
        m_refreshPending = false;
        if (m_toolbarProgress)
        {
            m_toolbarProgress->markRefreshCanceling();
        }
        if (m_statusLabel != nullptr)
        {
            m_statusLabel->setText(QStringLiteral("状态: 正在取消刷新…"));
        }
    }

    void ApplicationControlPage::applyRefreshCanceled(const std::uint64_t refreshGeneration)
    {
        // 1) 只处理当前这一轮的取消回执。
        if (refreshGeneration != m_refreshGeneration || !m_refreshInFlight)
        {
            return;
        }
        m_refreshInFlight = false;
        m_refreshRunFlag.reset();

        // 2) 取消后又有新的刷新请求（例如改了事件条数）：直接开始新一轮，进度行不闪烁。
        if (m_refreshPending)
        {
            m_refreshPending = false;
            refreshAsync();
            return;
        }
        if (m_toolbarProgress)
        {
            m_toolbarProgress->endRefresh();
        }

        // 3) 恢复按钮与状态；与完成路径使用同一套可用条件。
        const QPointer<ApplicationControlPage> guard(this);
        if (m_statusLabel != nullptr)
        {
            m_statusLabel->setText(QStringLiteral("状态: 已取消刷新，保留上次结果"));
        }
        if (!guard)
        {
            return;
        }
        if (m_appLockerEditButton != nullptr)
        {
            m_appLockerEditButton->setEnabled(m_appLockerModuleAvailable && m_pendingMutationCount == 0);
        }
        if (m_refreshButton != nullptr)
        {
            m_refreshButton->setEnabled(m_pendingMutationCount == 0);
        }
        if (m_exportButton != nullptr)
        {
            m_exportButton->setEnabled(m_pendingMutationCount == 0);
        }
        if (!guard)
        {
            return;
        }

        // 4) 摘要区在开始刷新时被替换为“正在采集”，这里改回上一次完整结果；
        //    还没有任何完整结果时，提示用户重新刷新。
        if (m_snapshot)
        {
            m_projectionDirty.fill(true);
            presentVisibleSnapshot();
            return;
        }
        const ks::ui::FieldDocument canceledNote =
            ks::ui::FieldDocument{}.note(QStringLiteral("已取消刷新，点击“刷新”重新采集。"));
        for (ks::ui::StructuredFieldView* summary : { m_appLockerSummary, m_wdacSummary, m_defenderSummary, m_platformSummary })
        {
            if (summary != nullptr)
            {
                summary->setDocument(canceledNote);
            }
        }
        m_eventSummaryDocument = canceledNote;
        if (m_eventSummary != nullptr)
        {
            m_eventSummary->setDocument(m_eventSummaryDocument);
        }
    }

    void ApplicationControlPage::applyFileDiagnosisStage(const std::uint64_t diagnosisGeneration, const int stageIndex)
    {
        // 只接受当前这一次诊断、且进度行仍在运行时的步骤更新。
        if (diagnosisGeneration != m_fileDiagnosisGeneration
            || m_fileDiagnosisStrip == nullptr
            || !m_fileDiagnosisStrip->isActive())
        {
            return;
        }

        // 步骤文字为固定中文源文，进度行在 UI 线程按当前语言翻译并追加“第几步 / 共几步”。
        ks::ui::AsyncProgress stage;
        stage.stageIndex = std::clamp(stageIndex, 0, application_control::kFileDiagnosisStageCount - 1);
        stage.stageCount = application_control::kFileDiagnosisStageCount;
        stage.stageSource = application_control::fileDiagnosisStageSource(stage.stageIndex);
        m_fileDiagnosisStrip->setProgress(stage);
    }
}
