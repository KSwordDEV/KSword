#include "../Framework.h"
#include "NativeSessionApiPane.h"
#include "BehaviorInputFormat.h"
#include "../Framework/DestructiveActionConfirmation.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/FlowLayout.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ProcessSelector.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/ThemeStatusRole.h"

#include <QComboBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QLabel>
#include <QPointer>
#include <QDoubleSpinBox>
#include <QVBoxLayout>
#include <limits>

namespace ks::behavior_analysis {
namespace project = Ksword::BehaviorAnalysis;
using ks::i18n::sourceText;

// 输入共享参数正文宿主，构造来源草稿分区；只初始化显示，不读取或附加目标。
NativeSessionApiPane::NativeSessionApiPane(QWidget* parent) : QWidget(parent)
{
    auto* root = new QVBoxLayout(this); // 参数区内不增加第二层页根留白。
    root->setContentsMargins(0, 0, 0, 0);
    auto* section = new QGroupBox(this); // 同一ParameterWorkspace中的共享自然高度分区。
    auto* form = new QFormLayout(section); // 窄栏折行由共享表单拥有。
    ks::ui::StyleSecondaryForm(form, 100);
    section->setTitle(sourceText(QStringLiteral("同时采集另一进程的 API")));

    // 来源进程：共享选择器，PID 与启动时间自动带出。
    m_process = new ks::ui::ProcessSelector(section);
    m_process->setObjectName(QStringLiteral("behavior_analysis_native_api_source_process"));
    if (auto* combo = m_process->comboBox())
    {
        combo->setObjectName(QStringLiteral("behavior_analysis_native_api_source_pid"));
        combo->setToolTip(sourceText(QStringLiteral("选择要同时采集 API 的进程，需要与正在调试的进程不同。")));
        connect(combo, &QComboBox::editTextChanged, this, [this] { refreshIdentity(); });
    }
    m_identity = new QLabel(section);
    m_identity->setObjectName(QStringLiteral("behavior_analysis_native_api_source_creation"));
    m_identity->setTextFormat(Qt::PlainText);
    m_identity->setWordWrap(true);
    m_identity->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    m_duration = new QDoubleSpinBox(section);
    m_duration->setObjectName(QStringLiteral("behavior_analysis_native_api_duration"));
    m_duration->setDecimals(0); // DWORD整数均可由double精确表示，不截断为signed int。
    m_duration->setRange(0, static_cast<double>((std::numeric_limits<DWORD>::max)()));
    m_duration->setValue(3000);
    m_duration->setSuffix(QStringLiteral(" ms"));
    m_duration->setToolTip(sourceText(QStringLiteral("0 表示一直采集，直到手动停止或进程退出。")));

    // 输入控件及已有标题，生成带初始正文的buddy标签并加入表单，不替换草稿控件。
    const auto field = [&](QWidget* input, QWidget* buddy, const QString& title)
    {
        auto* label = new QLabel(section); // 自然高度字段标题。
        label->setBuddy(buddy);
        label->setText(sourceText(title));
        form->addRow(label, input);
    };
    field(m_process, m_process->comboBox(), QStringLiteral("来源进程"));
    form->addRow(m_identity);
    field(m_duration, m_duration, QStringLiteral("采集时长"));
    m_error = new QLabel(section);
    m_error->setWordWrap(true);
    ks::ui::ApplyStatusRole(m_error, ks::ui::StatusRole::Error);
    form->addRow(m_error);

    auto* hint = new QLabel(section); // 说明仅承载业务约束，不另建日志或结果区。
    hint->setWordWrap(true);
    hint->setText(sourceText(QStringLiteral("会向所选进程注入采集组件，结果写入当前采样。停止采集只卸下 API 挂钩，调试会话保持不变；本次采样已有 API 记录时不能再次采集。")));
    ks::ui::StyleParameterSecondaryText(hint);
    form->addRow(hint);
    // 动作行：调用页通过 AddActions 放入“开始/停止采集”，随本分区一起折叠。
    m_actions = new QWidget(section);
    new ks::ui::FlowLayout(m_actions, 0, 8, 8);
    m_actions->hide();
    form->addRow(m_actions);
    ks::ui::StyleParameterSection(section);
    root->addWidget(ks::ui::FoldParameterSection(section, false)); // 低频功能默认折叠。
    refreshIdentity();
}

// 把调用页按钮移入本分区动作行；按钮仍由调用页连接信号和刷新可用状态。
void NativeSessionApiPane::AddActions(const QList<QWidget*>& actions)
{
    for (auto* action : actions)
    {
        if (action)
        {
            action->setParent(m_actions);
            m_actions->layout()->addWidget(action);
        }
    }
    ks::ui::NormalizeToolbarLayout(m_actions->layout());
    m_actions->setVisible(!actions.isEmpty());
}

// 身份行只写结论；FILETIME 原值放进悬停提示，便于技术核对。
void NativeSessionApiPane::refreshIdentity()
{
    const auto pid = m_process->resolvedSinglePid(); // 输入解释出的 PID。
    const auto creation = pid ? m_process->resolvedSingleCreationTime() : 0; // 同实例创建时间。
    if (m_process->inputText().isEmpty())
    {
        m_identity->setText(sourceText(QStringLiteral("从列表选择进程，或输入 PID。")));
    }
    else if (pid == 0)
    {
        m_identity->setText(sourceText(QStringLiteral("无法确定是哪个进程：请从列表选择一项，或输入准确的 PID。")));
    }
    else if (creation == 0)
    {
        m_identity->setText(sourceText(QStringLiteral("读不到 PID %1 的启动时间：进程可能已退出，或需要管理员权限。")).arg(pid));
    }
    else
    {
        const auto name = m_process->chosenCandidateName().isEmpty()
            ? SameInstanceProcessName(pid, creation) : m_process->chosenCandidateName(); // 显示用进程名。
        m_identity->setText(sourceText(QStringLiteral("已锁定：%1")).arg(FormatProcessInstance(pid, creation, name)));
    }
    m_identity->setToolTip(creation ? sourceText(QStringLiteral("创建时间 FILETIME：%1")).arg(creation) : QString());
}

bool NativeSessionApiPane::Prepare(const project::NativeBoundApiTarget& nativeTarget,
    project::NativeBoundApiRequest& out)
{
    const auto pid = m_process->resolvedSinglePid(); // 选择器解释出的来源 PID。
    const auto creation = pid ? m_process->resolvedSingleCreationTime() : 0; // 与 PID 配对的创建时间。
    project::NativeBoundApiRequest draft; // 本次纯值草稿，只有成功时赋给out。
    if (pid == 0 || creation == 0)
    {
        m_error->setText(sourceText(QStringLiteral("请先选择来源进程。")));
        return false;
    }
    draft.sourcePid = static_cast<DWORD>(pid);
    draft.sourceCreationFileTime = creation;
    draft.durationMs = static_cast<DWORD>(m_duration->value());
    draft.confirmed = true; // 仅用于纯值校验；成功输出前撤销，实际确认由Confirm完成。
    const auto rejection = project::ValidateNativeBoundApiRequest(draft, nativeTarget); // 纯值准入结论。
    if (rejection != project::NativeBoundApiRejection::None)
    {
        m_error->setText(rejection == project::NativeBoundApiRejection::SourceIsNativeTarget
            ? sourceText(QStringLiteral("来源进程需要与正在调试的进程不同，请换一个进程。"))
            : sourceText(QStringLiteral("需要先开始监控并保存到项目，调试会话附加后才能采集。")));
        return false;
    }
    draft.confirmed = false;
    out = draft;
    m_error->clear();
    return true;
}

bool NativeSessionApiPane::Confirm(project::NativeBoundApiRequest& request)
{
    request.confirmed = false; // 拒绝或窗口销毁不能沿用旧授权。
    const QPointer<NativeSessionApiPane> alive(this); // 模态消息期间防止父页面销毁。
    const auto name = SameInstanceProcessName(request.sourcePid, request.sourceCreationFileTime); // 确认框显示的进程名。
    const auto path = name.isEmpty() ? QString()
        : QString::fromStdString(ks::process::QueryProcessPathByPid(request.sourcePid)); // 同实例映像路径。
    QString target = FormatProcessInstance(request.sourcePid, request.sourceCreationFileTime, name); // 目标清单。
    if (!path.isEmpty())
    {
        target += QLatin1Char('\n') + path;
    }
    target += QLatin1Char('\n') + (request.durationMs == 0
        ? sourceText(QStringLiteral("采集时长：一直采集，直到手动停止"))
        : sourceText(QStringLiteral("采集时长：%1 毫秒")).arg(request.durationMs));

    ks::ui::DestructiveConfirmRequest confirm; // 统一高危确认框的文字。
    confirm.windowTitle = sourceText(QStringLiteral("注入采集组件"));
    confirm.headline = sourceText(QStringLiteral("即将向下面的进程注入采集组件并记录 API 调用。"));
    confirm.actionTitle = sourceText(QStringLiteral("注入并采集"));
    confirm.targetDescription = target;
    confirm.riskDescription = sourceText(QStringLiteral("注入会在目标进程内加载 KSword 的采集组件并修改其 API 入口；停止采集时卸下挂钩。调试会话不受影响。"));
    const bool accepted = ks::ui::confirmDestructiveAction(this, confirm);
    if (!alive || !accepted)
    {
        return false;
    }
    request.confirmed = true;
    return true;
}

} // namespace ks::behavior_analysis
