#pragma once

#include "ArchivedSampleAnalysis.h"
#include "BehaviorRulesPage.h"
#include "OfflineProjectReader.h"
#include <QPointer>
#include <QWidget>

class QComboBox;
class QLabel;
class QPoint;
class QPushButton;
class QTabWidget;
class QTableView;
namespace ks::ui
{
    class AsyncOperation;
    class InlineProgressStrip;
    class ResultTableHost;
    class StructuredFieldView;
    class DetailLayoutHost;
    struct FieldDocument;
}

namespace ks::behavior_analysis
{
    class SampleCatalogModel;
    class OfflineSegmentOverview;
    class BehaviorAnalysisBreakpointPage;
    class BehaviorAnalysisBreakpointWorkspace;
    struct ToolbarActionEligibility;

    // 子页共享的项目上下文属性名：工作台在打开或刷新项目后写到进程集合、执行组、网络流量等页面根控件上。
    // 页面可在 QEvent::DynamicPropertyChange 或执行动作时读取，作为默认项目；空字符串表示当前没有打开项目。
    inline constexpr char kBehaviorProjectManifestProperty[] = "ksword_behavior_project_manifest"; // 项目清单绝对路径。
    inline constexpr char kBehaviorProjectIdProperty[] = "ksword_behavior_project_id"; // 项目 UUID。
    inline constexpr char kBehaviorProjectRevisionProperty[] = "ksword_behavior_project_revision"; // 当前配置修订 UUID。
    inline constexpr char kBehaviorProjectTitleProperty[] = "ksword_behavior_project_title"; // 项目标题。

    // Qt 行为分析工作台：项目目录保持值快照，备注仅通过原项目写租约异步提交。
    // 导航：监控 › 行为分析 › 项目 / 监控与事件 / 断点 / 进程集合 / 执行组 / 网络流量 / 行为规则。
    class BehaviorAnalysisWorkspace final : public QWidget
    {
    public:
        // 使用监控 Tab 的宿主作为 parent，创建页面但不开始文件读取。
        explicit BehaviorAnalysisWorkspace(QWidget* parent);
        // 关闭异步回投门禁后由 Qt 释放子控件。
        ~BehaviorAnalysisWorkspace() override;
        // 返回供监控目录导航使用的真实子页签，所有权仍属于工作台。
        QTabWidget* navigationTabs() const
        {
            return m_tabs;
        }

        // 宿主的显式路径导航复用文件选择器后的同一异步读/创建入口；不自动开始采集。
        void openProject(const QString& path, bool create = false);
        // 切到“行为规则”页并在规则管理中选中 ruleId（空表示只打开规则管理）；
        // 返回规则页是否找到该规则（或规则目录仍在读取）。实现见 BehaviorAnalysisWorkspace.Pages.cpp。
        bool showBehaviorRule(const QString& ruleId);

    protected:
        // 语言改变时重新呈现固定标签和状态，保留目录与当前采样身份。
        void changeEvent(QEvent* event) override;

    private:
        // 构造项目目录页，返回页签直接持有的页面。
        QWidget* createProjectBrowser();
        // 创建进程集合、执行组、网络流量三页并接入导航；实现见 BehaviorAnalysisWorkspace.Pages.cpp。
        void createCollectionPages();
        // 把当前项目写到各子页根控件的共享属性上；无输入输出，实现见 BehaviorAnalysisWorkspace.Pages.cpp。
        void publishProjectContext();
        // 采样列表右键菜单：查看记录、用规则分析、内存载荷、备注和详情；position 为视口坐标。
        void showSampleContextMenu(const QPoint& position);
        // 显示新建项目对话框（选择父文件夹 + 输入名称），确认后后台创建。
        void chooseNewProject();
        // 选择现有清单。写入与目录回读共用项目任务。
        void chooseProject();
        void applyProject(const ProjectSnapshot& snapshot);
        void requestProjectRefresh(const QString& manifest, const QString& projectId); // 登记事件请求刷新同一项目，忙时保留一次。
        void refreshProjectWhenIdle(); // 无输入；目录、行内编辑和备注事务空闲后消费登记刷新，不丢弃编辑草稿。
        // 根据当前目录行发起单个后台读；没有目录行时清空详情。
        void readSelectedSample();
        // 取消正在进行的项目读取（新建写入阶段不可取消），保留已显示的项目。
        void cancelProjectRead();
        // 取消正在进行的采样读取，保留上次已确认的采样详情。
        void cancelSampleRead();
        // 按冻结的采样身份生成完整详情，由全局详情布局选择呈现位置；实现见 BehaviorAnalysisWorkspace.Pages.cpp。
        ks::ui::FieldDocument sampleDocument() const;
        void showSampleDetails(); // 显式详情入口；读取在途时等待同代回执，再按全局位置显示。
        class SampleNotesDelegate; // 仅跟踪原备注编辑器生命周期，提交和取消仍由Qt默认delegate处理。
        void installSampleNotesDelegate(); // 无输入输出；目录模型绑定后安装备注列delegate，保护未提交的行内文本。
        void beginSampleNotesEdit(); // 无输入；将当前目录行的备注交给原表格编辑器，不另开保存事务。
        bool editSampleNotes(const SampleSummary& sample, const QString& notes); // 受理备注草稿并启动异步保存。
        void saveSampleNotes(); // 重试仍使用原项目、采样和编辑前文本，不覆盖并发修改。
        void discardSampleNotes(); // 明确放弃失败草稿后重读正式项目。
        // 用当前采样线索更新选择菜单，保留同一条已选原始记录。
        void updateSampleClues();
        // 根据当前加载阶段、已发布项目和采样刷新工具与状态文字。
        void updateStatus();
        // 重算规则入口启用状态；由目录选择和规则页在途状态共同驱动。
        void updateSampleReplayAction();
        // 返回目录当前选中归档的资格，点击和界面刷新使用同一判断。
        ToolbarActionEligibility sampleArchiveEligibility() const;
        // 把一次采样读取的结果写进列表的记录数和状态两列；实现见 BehaviorAnalysisWorkspace.Pages.cpp。
        void publishSampleReadSummary();
        // 创建采样操作行的“导出报告”按钮并返回（同时写入 m_sampleReport）；实现见 BehaviorAnalysisWorkspace.Pages.cpp。
        QPushButton* createSampleReportAction(QWidget* parent);
        // 按所选采样的读取状态刷新“导出报告”按钮；实现见 BehaviorAnalysisWorkspace.Pages.cpp。
        void refreshSampleReportAction();

        QTabWidget* m_tabs = nullptr; // 七个子页的导航。
        QWidget* m_projectStart = nullptr; // 无项目时的打开/创建入口，成功打开后收起。
        QWidget* m_catalogPanel = nullptr; // 已打开项目的项目页头、采样操作行和采样列表。
        QPushButton* m_create = nullptr; // 新建独立项目目录并打开。
        QPushButton* m_open = nullptr; // 显式选择项目清单。
        QPushButton* m_switchProject = nullptr; // 起始区收起后仍可显式打开其它项目。
        QPushButton* m_createAnother = nullptr; // 已有项目时的紧凑创建入口。
        QPushButton* m_newScan = nullptr; // 项目页头的“开始监控”，跳到监控与事件页的开始面板。
        QPushButton* m_retry = nullptr; // 只在读取失败或取消后显示，重做上一次的新建或打开。
        QPushButton* m_sampleRetry = nullptr; // 只在采样读取失败后显示，重读当前目录行。
        QPushButton* m_sampleDetailsAction = nullptr; // 独立详情入口，不与双击查看记录混用。
        QPushButton* m_sampleArchive = nullptr; // 在监控与事件页查看所选采样的记录。
        QPushButton* m_sampleMemory = nullptr; // 冻结同一采样，进入历史内存载荷读取与二进制导出。
        QPushButton* m_sampleReplay = nullptr; // 对选中采样显式运行规则。
        QPushButton* m_sampleReport = nullptr; // 把选中采样导出为 HTML 报告和同名 JSON。
        QPushButton* m_sampleNotes = nullptr; // 显式进入选中采样的原备注编辑器，保留双击和键盘入口。
        QComboBox* m_sampleClue = nullptr; // 此采样内明确选定的原始记录锚点。
        QList<SampleSensitiveClue> m_displayedClues; // 当前选项与归档坐标的对应关系。
        QLabel* m_status = nullptr; // 当前读取进度、空结果或失败。
        QLabel* m_source = nullptr; // 项目页头显示的项目标题，完整路径放在悬停提示。
        ks::ui::InlineProgressStrip* m_progress = nullptr; // 项目读取的页内进度：已读条数与取消。
        ks::ui::InlineProgressStrip* m_sampleProgress = nullptr; // 采样读取的页内进度：当前步骤与取消。
        OfflineSegmentOverview* m_overview = nullptr; // 监控与事件页。
        QWidget* m_rulesPage = nullptr; // 已挂在同一子导航中的规则页。
        QPointer<QWidget> m_processGroupPage; // 进程集合页根控件，接收项目上下文属性。
        QPointer<QWidget> m_executionGroupPage; // 执行组页根控件，接收项目上下文属性。
        QPointer<QWidget> m_networkTrafficPage; // 网络流量页根控件，接收项目上下文属性。
        ReplaySamplePresets m_replaySamplePresets; // 将冻结请求交给规则页的唯一控制器。
        BehaviorAnalysisBreakpointPage* m_breakpoints = nullptr; // 同一工作台内保存项目定义的页面。
        QTableView* m_samples = nullptr; // 项目已提交采样目录。
        SampleCatalogModel* m_catalog = nullptr; // 稳定样本身份的按需表模型。
        ks::ui::ResultTableHost* m_catalogHost = nullptr; // 共享操作条和模型提交屏障。
        ks::ui::StructuredFieldView* m_sampleFields = nullptr; // 选中采样的唯一规范字段文档。
        ks::ui::DetailLayoutHost* m_sampleDetailHost = nullptr; // 沿用全局详情位置与点击语义。
        ks::ui::AsyncOperation* m_projectRead = nullptr; // 单个在途项目读取。
        ks::ui::AsyncOperation* m_sampleRead = nullptr; // 单个在途采样读取。
        ks::ui::AsyncOperation* m_noteSave = nullptr; // 唯一的备注写入事务，页面关闭不取消已提交的落盘。
        QPushButton* m_noteRetry = nullptr; // 失败备注的原位重试，不重新获取列表选区。
        QPushButton* m_noteDiscard = nullptr; // 明确放弃未保存备注并回读正式数据。
        struct NoteEdit
        {
            SampleRequest target; // 编辑请求冻结的项目、采样及原描述散列。
            QString original; // 实际已保存的编辑基准，供写者检查并发修改。
            QString draft; // 失败后仍在表中保留的用户原文。
        };
        std::optional<NoteEdit> m_noteEdit; // 同时只受理一份备注，避免重读或换项目吞掉失败草稿。
        QPointer<QWidget> m_noteEditor; // 实际存活的备注行内编辑器；尚未提交的文本不混入保存草稿。
        QString m_noteProblem; // 备注写入失败原因，只属于当前冻结编辑对象。
        bool m_savingNote = false; // 落盘在途时禁止重复备注请求和项目切换。
        bool m_showDetailsAfterRead = false; // 显式详情动作等待同代读取，按全局位置显示。
        bool m_openArchiveAfterRead = false; // 双击时读取未完成则排队一次，换行立即撤销。
        QString m_requestedPath; // 最后一次读取的路径，失败也可重试。
        bool m_requestedCreate = false; // 最后一次请求是新建还是打开；重试沿用同一动作。
        ProjectSnapshot m_project; // 当前有效目录，失败不会覆盖。
        ReadProblem m_projectProblem; // 最近一次项目读取的独立回执。
        SampleSummary m_selected; // 详情请求冻结的采样目录行。
        SampleDetails m_sampleDetails; // 同一目录行最后一次验证成功的配置。
        std::optional<ArchivedSampleAnalysis> m_sampleAnalysis; // 当前样本最后一次发布的只读分类。
        std::optional<ArchivedSampleAnalysis> m_sampleAnalysisIssue; // 保留原分类时用于显示新读回的异常。
        std::optional<SampleRequest> m_verifiedSample; // 最后一次成功读取使用的冻结目录身份。
        ReadProblem m_sampleProblem; // 当前采样最近一次读取的独立回执。
        bool m_hasVerifiedSample = false; // 目前保留的配置是否已通过读取验证。
        bool m_readingProject = false; // 项目请求尚未结束。
        bool m_creatingProject = false; // 后台可能正在提交清单，此阶段不可取消写入。
        bool m_projectCanceled = false; // 用户取消了最近一次项目读取。
        bool m_readingSample = false; // 详情请求尚未结束。
        bool m_rulesBusy = false; // 规则页有已受理的请求时，目录入口暂停提交。
        bool m_projectRefreshPending = false; // 新采样或定义登记期间合并的目录刷新请求。
    };
}
