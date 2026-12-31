#include "../Framework.h"
#include "BehaviorAnalysisBreakpointWorkspace.h"
#include "BehaviorAnalysisBreakpointPage.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/ParameterWorkspace.h"

#include <QLabel>
#include <QPointer>
#include <QSplitter>
#include <QVBoxLayout>

namespace ks::behavior_analysis
{
    BehaviorAnalysisBreakpointWorkspace::BehaviorAnalysisBreakpointWorkspace(QWidget* parent)
        : QWidget(parent), m_toolbar(std::make_shared<DataWatchToolbarPort>())
    {
        // 顶层页框负责四边留白；本页只有一个共享参数滚动区和一个固定执行栏。
        setObjectName(QStringLiteral("behavior_analysis_breakpoint_workspace"));
        auto* root = new QVBoxLayout(this); // 统一页面的唯一根布局。
        root->setContentsMargins(0, 0, 0, 0);
        auto* workspace = new ks::ui::ParameterWorkspace(this, 420); // 保留共享窄窗自适应与主题准备。
        root->addWidget(workspace);

        // 参数区顶部固定一行步骤说明和一句结构说明，帮助第一次打开时找到起点。
        auto* steps = new QLabel(workspace);
        steps->setObjectName(QStringLiteral("behavior_analysis_breakpoint_steps"));
        steps->setWordWrap(true);
        steps->setTextFormat(Qt::PlainText);
        steps->setText(ks::i18n::sourceText(QStringLiteral("① 选进程或程序 → ② 选位置 → ③ 开始 → ④ 停下后查看或继续")));
        auto* layoutHint = new QLabel(workspace);
        layoutHint->setWordWrap(true);
        layoutHint->setTextFormat(Qt::PlainText);
        layoutHint->setText(ks::i18n::sourceText(QStringLiteral("结果区上方是项目里保存的断点定义，下方是正在进行的调试；选中定义点“在进程中启用”即可带入下方。")));
        ks::ui::StyleParameterSecondaryText(layoutHint);
        workspace->parameterHeader()->addWidget(steps);
        workspace->parameterHeader()->addWidget(layoutHint);

        // 定义表与实时状态按上下职责分区，用户可调整比例；不再嵌套两个参数巨页。
        auto* results = new QSplitter(Qt::Vertical, workspace); // 仅分配结果高度，不产生第二层滚动正文。
        results->setObjectName(QStringLiteral("behavior_analysis_breakpoint_results"));
        results->setChildrenCollapsible(false);
        results->setHandleWidth(6);
        m_definitions = new BehaviorAnalysisBreakpointPage(results, workspace);
        m_definitions->setObjectName(QStringLiteral("behavior_analysis_breakpoint_definitions"));
        m_nativeState = CreateDataWriteWatchPage(results, m_toolbar, workspace); // 唯一原生控制器持有停止及清退责任。
        m_nativeState->setObjectName(QStringLiteral("behavior_analysis_breakpoint_native_state"));
        results->addWidget(m_definitions);
        results->addWidget(m_nativeState);
        results->setStretchFactor(0, 1);
        results->setStretchFactor(1, 2);
        workspace->results()->addWidget(results, 1);

        // 定义准备沿原端口交给同一个控制器：先载入模块位置，再预填目标进程与定义条件；选择窗期间销毁页面时不留下悬空回调。
        m_definitions->setLivePreparation([page = QPointer<BehaviorAnalysisBreakpointWorkspace>(this)](
            const QString& module, std::uint32_t rva, const QString& definitionId, const QString& projectPath,
            std::uint32_t pid, std::uint64_t creation, const QString& condition) {
            if (!page || !page->prepareImageRva(module, rva, definitionId, projectPath))
            {
                return false;
            }
            if (page && page->m_toolbar->setTargetProcess)
            {
                page->m_toolbar->setTargetProcess(pid, creation);
            }
            if (page && page->m_toolbar->setConditionDraft)
            {
                page->m_toolbar->setConditionDraft(condition);
            }
            return true;
        });
        // 当前项目变化时，实时调试区的内存快照默认保存到同一项目。
        m_definitions->projectChanged = [toolbar = m_toolbar](const QString& manifest, const QString& title) {
            if (toolbar->setCurrentProject)
            {
                toolbar->setCurrentProject(manifest, title);
            }
        };
        workspace->finish(); // 所有分区已经就绪，统一进行首帧主题及输入几何准备。
    }

    BehaviorAnalysisBreakpointWorkspace::~BehaviorAnalysisBreakpointWorkspace()
    {
        // 控制器位于右侧，参数位于左侧；显式先关闭控制器，避免默认子树销毁先删除参数。
        delete m_definitions;
        m_definitions = nullptr;
        delete m_nativeState;
        m_nativeState = nullptr;
    }

    bool BehaviorAnalysisBreakpointWorkspace::prepareImageRva(const QString& module, std::uint32_t rva,
        const QString& definitionId, const QString& projectPath)
    {
        const QPointer<BehaviorAnalysisBreakpointWorkspace> alive(this); // 原准备入口可能显示确认框并进入事件循环。
        const auto prepare = m_toolbar->prepareImageRva; // 复制回调，控制器在模态期间销毁并撤销端口时仍可安全返回。
        if (!prepare || !prepare(module, rva, definitionId, projectPath))
        {
            return false; // 原控制器拒绝时保留原位置草稿及原结果，不表示已经安装断点。
        }
        if (!alive)
        {
            return false;
        }
        alive->focusNativeTarget();
        return true;
    }

    void BehaviorAnalysisBreakpointWorkspace::focusNativeTarget()
    {
        if (m_toolbar->focusTarget)
        {
            m_toolbar->focusTarget(); // 由原参数正文负责显露目标，不遍历控件或切换隐藏子Tab。
        }
    }

    // 同项目纯参数转交；定义草稿不参与此次目标载入，也不会被覆盖或隐式保存。
    bool BehaviorAnalysisBreakpointWorkspace::prepareExecutionSite(const Ksword::Evidence::NativeExecutionSiteDraft& draft)
    {
        const auto projectPath = m_definitions->executionDraftProjectPath(QString::fromStdString(draft.projectId)); // 原已验证清单。
        const auto prepare = m_toolbar->prepareExecutionSite; // 回调只访问原控制页，不创建第二会话。
        const QPointer<BehaviorAnalysisBreakpointWorkspace> alive(this); // 原页生命周期覆盖同步草稿操作。
        if (projectPath.isEmpty() || !prepare || !prepare(draft, projectPath) || !alive)
        {
            return false;
        }
        alive->focusNativeTarget();
        return true;
    }
}
