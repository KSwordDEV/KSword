#include "../Framework.h"
#include "PassiveApiCapturePane.h"
#include "ApiHandoffPresentation.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/DetailDialogChrome.h"
#include "../UI/PageControlStyle.h"
#include "../UI/StructuredFieldView.h"

#include <QDialog>
#include <QDialogButtonBox>
#include <QPushButton>
#include <QTabWidget>
#include <QVBoxLayout>

// ============================================================
// PassiveApiCaptureSessionDetails.cpp
// 作用：监控会话的“会话详情”窗口——本次或最近一次监控的状态、目标、来源、规则命中与自动跟踪。
// 调用方式：监控与事件页的工具行按钮调用 PassiveApiCapturePane::showSessionDetails()；
//           窗口打开期间，回执每次变化都由 renderReceipt() 刷新同一份文档。
// ============================================================

namespace ks::behavior_analysis
{
using ks::i18n::sourceText;

// 自动跟踪树文档：优先显示正在进行的状态，结束后显示最终结果；附带所属采样 ID。
ks::ui::FieldDocument PassiveApiCapturePane::handoffDocument() const
{
    const auto& liveHandoff = !m_currentReceipt.transferHandoffStatus.isEmpty()
        ? m_currentReceipt : m_receipt; // 新活动状态优先显示，旧结果对象与其归属不被空启动回执覆盖。
    const auto& handoffJson = !liveHandoff.transferHandoffStatus.isEmpty()
        ? liveHandoff.transferHandoffStatus : liveHandoff.transferHandoff; // 活动态优先、终态回退。
    auto handoff = ApiHandoffDocument(handoffJson); // 同一冻结回执的字段树，不查询现场。
    const auto& resultSample = liveHandoff.sample ? liveHandoff.sample : m_receipt.sample;
    if (resultSample)
    {
        ks::ui::FieldNode sample; // 保留真实结果采样身份，不用当前草稿重写来源。
        sample.kind = ks::ui::FieldNode::Kind::Field;
        sample.name = QStringLiteral("采样 ID");
        sample.value = resultSample->sample.id;
        handoff.nodes.prepend(std::move(sample));
    }
    if (handoff.nodes.isEmpty())
    {
        handoff.note(QStringLiteral("没有自动跟踪记录。勾选“自动跟踪被注入的目标”后开始监控才会产生。"));
    }
    return handoff;
}

// 窗口已打开时刷新两份文档；未打开时不做任何工作，避免隐藏界面持续重建字段树。
void PassiveApiCapturePane::renderReceipt()
{
    if (!m_detailsWindow || m_detailsFields == nullptr || m_detailsHandoff == nullptr)
    {
        return;
    }
    m_detailsFields->setDocument(receiptDocument());
    m_detailsHandoff->setDocument(handoffDocument());
    // “查看采样记录”按钮随首段保存与读取状态变化。
    const bool canOpen = canOpenArchive(); // 是否已有可打开的已保存记录。
    for (auto* button : m_detailsWindow->findChildren<QPushButton*>())
    {
        if (button->property("ksword_session_open_records").toBool())
        {
            button->setEnabled(canOpen);
            button->setToolTip(canOpen
                ? sourceText(QStringLiteral("在监控与事件页打开这次监控保存的记录。"))
                : sourceText(QStringLiteral("这次监控还没有保存记录。")));
        }
    }
}

// 打开或置前“会话详情”窗口：两页（会话详情 / 自动跟踪），底部“查看采样记录”和“关闭”。
void PassiveApiCapturePane::showSessionDetails(QWidget* anchor)
{
    if (m_detailsWindow)
    {
        renderReceipt();
        m_detailsWindow->show();
        m_detailsWindow->raise();
        m_detailsWindow->activateWindow();
        return;
    }
    QWidget* owner = anchor != nullptr ? anchor : window(); // 详情窗跟随调用方窗口。
    auto* dialog = new QDialog(owner, Qt::Window); // 普通独立详情窗，关闭自动销毁。
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setObjectName(QStringLiteral("behavior_analysis_session_details"));
    dialog->setWindowTitle(sourceText(QStringLiteral("会话详情")));
    auto* layout = new QVBoxLayout(dialog); // 共享详情框架拥有卡片投影和留白。
    auto* tabs = new QTabWidget(dialog); // 主文档与自动跟踪树分页。
    m_detailsFields = new ks::ui::StructuredFieldView(tabs);
    m_detailsFields->setObjectName(QStringLiteral("behavior_analysis_api_receipt"));
    m_detailsHandoff = new ks::ui::StructuredFieldView(tabs);
    m_detailsHandoff->setObjectName(QStringLiteral("behavior_analysis_handoff_receipt"));
    m_detailsHandoff->setSearchTargetPrefix(QStringLiteral("behavior_analysis_handoff_search"));
    m_detailsHandoff->setPresentation(ks::ui::StructuredFieldView::Presentation::Tree);
    tabs->addTab(m_detailsFields, sourceText(QStringLiteral("会话详情")));
    tabs->addTab(m_detailsHandoff, sourceText(QStringLiteral("自动跟踪")));
    tabs->setTabToolTip(0, sourceText(QStringLiteral("本次或最近一次监控的状态、目标和规则命中。")));
    tabs->setTabToolTip(1, sourceText(QStringLiteral("自动跟踪到的被注入目标及其执行断点结果。")));
    ks::ui::StylePageTabs(tabs);
    ks::ui::StylePageTabsContentFrame(tabs);
    layout->addWidget(tabs, 1);

    // 底部动作：查看采样记录（在监控与事件页打开本次采样）与关闭。
    auto* buttons = new QDialogButtonBox(dialog);
    QPushButton* openRecords = buttons->addButton(sourceText(QStringLiteral("查看采样记录")), QDialogButtonBox::ActionRole);
    buttons->addButton(QDialogButtonBox::Close);
    openRecords->setProperty("ksword_session_open_records", true); // renderReceipt 按此属性刷新可用性。
    connect(openRecords, &QPushButton::clicked, this, [this]()
    {
        if (canOpenArchive())
        {
            openArchive(*m_receipt.sample);
        }
    });
    connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::close);
    layout->addWidget(buttons);
    ks::ui::ConfigureDetailDialogRoot(dialog);
    ks::ui::ApplyDetailDialogChrome(dialog); // 明确不透明背景及热主题拥有者。
    m_detailsWindow = dialog;
    connect(dialog, &QObject::destroyed, this, [this]()
    {
        m_detailsFields = nullptr; // 字段视图随窗口销毁，不再刷新。
        m_detailsHandoff = nullptr;
    });
    renderReceipt();
    dialog->resize(760, 560);
    dialog->show();
}
}
