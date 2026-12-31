#include "../Framework.h"
#include "OfflineSegmentOverview.h"
#include "BehaviorAnalysisStartPanel.h"
#include "PassiveApiCapturePane.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/UI_All.h"

#include <QDialog>
#include <QDialogButtonBox>
#include <QStackedWidget>
#include <QPushButton>
#include <QVBoxLayout>

namespace ks::behavior_analysis
{
    // 导航：行为分析→监控与事件→会话行“添加目标”；参数执行弹窗借用同一个ParameterWorkspace及模式草稿。
    void OfflineSegmentOverview::showAddTarget()
    {
        if (!m_startPanel || !m_apiCapture || !m_apiCapture->targetSubmissionDisabledReason().isEmpty())
        {
            return; // 点击时重新核对原入口资格，历史结果不能因浮窗已存在而借用活动owner。
        }
        if (m_startPanelWindow)
        {
            m_startPanelWindow->show();
            m_startPanelWindow->raise();
            return;
        }
        auto* dialog = new QDialog(this); // 只承载已有面板，不创建另一个业务owner或参数副本。
        m_startPanelWindow = dialog;
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setWindowTitle(ks::i18n::sourceText(QStringLiteral("添加目标")));
        ks::ui::StyleSecondaryManagerWindow(dialog); // 保留原参数工作区，不由详情框架重排执行面板。
        auto* layout = new QVBoxLayout(dialog); // 外层等边留白由二级窗口入口负责。
        ks::ui::StyleSecondaryContentLayout(layout);
        m_captureContent->removeWidget(m_startPanel);
        layout->addWidget(m_startPanel, 1); // 同一控件身份、异步进程候选、模式草稿与执行回调。
        m_startPanel->setAddingTarget(m_apiCapture->busy());
        m_startPanel->show(); // 原栈在采样后隐藏此页，重归属不会清除显式隐藏，借出时须恢复可见。
        auto* close = new QDialogButtonBox(QDialogButtonBox::Close, dialog); // 关闭只归位，不停止已提交目标。
        ks::ui::StyleSecondaryButtonBox(close);
        layout->addWidget(close);
        connect(close, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
        connect(dialog, &QDialog::finished, this, [this]()
        {
            m_startPanelWindow = nullptr;
            m_captureContent->addWidget(m_startPanel); // 在弹窗延迟删除前交回原宿主，保留唯一草稿。
            m_startPanel->setAddingTarget(false);
            m_captureContent->setCurrentWidget(m_apiCaptureToggle->isChecked()
                ? static_cast<QWidget*>(m_startPanel) : m_captureContent->widget(0)); // 归位遵循当前导航，不让旧参数页成为删除后的回退正文。
            updateApiSessionActions();
        });
        ks::ui::applyResponsiveWindowGeometry(dialog, this, QSize(920, 680), QSize(460, 360));
        updateApiSessionActions();
        dialog->show();
    }
}
