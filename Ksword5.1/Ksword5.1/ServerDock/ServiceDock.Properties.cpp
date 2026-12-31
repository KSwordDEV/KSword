#include "../UI/StructuredFieldView.h"
#include "ServiceDock.Internal.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/CodeTextEdit.h"
#include "../UI/DetailPresentation.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/NumericValueEdit.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/AsyncOperation.h"
#include "../UI/AsyncCleanupRegistry.h"
#include "../UI/KeyboardItemActivation.h"
#include "../UI/TablePresentation.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QFileDialog>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QTreeWidget>
#include <QVariant>

namespace {
const ks::ui::PageNavigationTabDefinition kServiceDockNavigation[] = {
    {"service.general", "", "", "常规", true},
    {"service.logon", "", "", "登录", false},
    {"service.recovery", "", "", "恢复", false},
    {"service.dependencies", "", "", "依存关系", false},
    {"service.audit", "", "", "审计", false}
};
}
using namespace service_dock_detail;

namespace
{
    // kDetailRenderDebounceMs 作用：
    // - 主列表连续换选中行时的详情渲染去抖窗口；
    // - 方向键连滚只在停下来之后触发一次重量级页签重建。
    constexpr int kDetailRenderDebounceMs = 150;

    // kDetailRenderTimerProperty 作用：
    // - 存放“详情页延迟渲染”单发定时器指针；
    // - 本次改动不扩展共享头 ServiceDock.h，故用动态属性承载这个状态。
    constexpr const char* kDetailRenderTimerProperty = "service_detail_render_timer";

    // kRenderedServiceNameProperty 作用：
    // - 记录某个重量级页签当前展示的是哪个服务；
    // - 切换页签时据此判断内容是否过期，避免无谓重查与冲掉未保存编辑。
    constexpr const char* kRenderedServiceNameProperty = "service_detail_rendered_service";

    // detailRenderTimerOf 作用：取出挂在 ServiceDock 上的延迟渲染定时器。
    // 入参：ownerWidget 为 ServiceDock 实例。
    // 返回：定时器指针；尚未初始化时返回 nullptr。
    QTimer* detailRenderTimerOf(const QWidget* ownerWidget)
    {
        if (ownerWidget == nullptr)
        {
            return nullptr;
        }
        return qobject_cast<QTimer*>(ownerWidget->property(kDetailRenderTimerProperty).value<QObject*>());
    }

    // markDetailPageRendered 作用：记录某个重量级页签当前渲染的服务短名。
    // 入参：detailPage 为页签根控件；serviceNameText 为已渲染的服务短名，空串表示作废。
    // 返回：无。
    void markDetailPageRendered(QWidget* detailPage, const QString& serviceNameText)
    {
        if (detailPage != nullptr)
        {
            detailPage->setProperty(kRenderedServiceNameProperty, serviceNameText);
        }
    }

    // isDetailPageRenderedFor 作用：判断某个重量级页签的内容是否已对应指定服务。
    // 入参：detailPage 为页签根控件；serviceNameText 为当前选中服务短名。
    // 返回：内容已是该服务的最新渲染结果时返回 true。
    bool isDetailPageRenderedFor(const QWidget* detailPage, const QString& serviceNameText)
    {
        if (detailPage == nullptr || serviceNameText.trimmed().isEmpty())
        {
            return false;
        }

        const QString renderedServiceNameText = detailPage->property(kRenderedServiceNameProperty).toString();
        return !renderedServiceNameText.isEmpty()
            && QString::compare(renderedServiceNameText, serviceNameText, Qt::CaseInsensitive) == 0;
    }

    // isLocalSystemAccountText 作用：
    // - 判断账户文本是否代表 LocalSystem；
    // - 登录页回填单选框时复用。
    bool isLocalSystemAccountText(const QString& accountText)
    {
        const QString normalizedText = accountText.trimmed().toLower();
        return normalizedText == QStringLiteral("localsystem")
            || normalizedText == QStringLiteral("nt authority\\localsystem");
    }

}

// 常规/登录/恢复页的表单构建已拆到 ServiceDock.PropertiesForm.cpp，
// 两个文件共用的动作按钮、滚动正文与值标签配置在这里实现，声明见 ServiceDock.Internal.h。
namespace service_dock_detail
{
    // buildPropertyActionButton 作用：
    // - 构建属性页顶部动作按钮；
    // - 统一图标、尺寸与 tooltip 规则。
    QToolButton* buildPropertyActionButton(
        QWidget* parentWidget,
        const char* iconPath,
        const QString& toolTipText)
    {
        QToolButton* button = new QToolButton(parentWidget);
        button->setIcon(createBlueIcon(iconPath, KswordTheme::CompactIconSize()));
        KswordTheme::ApplyCompactIconButtonMetrics(button);
        button->setToolTip(toolTipText);
        ks::ui::ApplyFlatButtonTheme(button, ks::ui::FlatButtonTone::Neutral,
            ks::ui::FlatButtonAppearance::Solid);
        ks::ui::NormalizeToolbarControl(button);
        return button;
    }

    // 服务编辑页只让卡片正文滚动，顶部重载和保存始终可达；表格页仍自行滚动。
    // page/root：原业务页与顶层布局；返回正文的纵向布局，所有字段对象保持不变。
    QVBoxLayout* createServiceCardBody(QWidget* page, QVBoxLayout* root)
    {
        auto* scroll = new QScrollArea(page);
        scroll->setFrameShape(QFrame::NoFrame);
        scroll->setWidgetResizable(true);
        scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        scroll->setMinimumSize(0, 0);
        scroll->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Ignored);
        auto* content = new QWidget(scroll);
        content->setMinimumWidth(0);
        content->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        auto* body = new QVBoxLayout(content);
        body->setContentsMargins(0, 0, 0, 0);
        body->setSpacing(12);
        body->setAlignment(Qt::AlignTop);
        scroll->setWidget(content);
        root->addWidget(scroll, 1);
        return body;
    }

    // 将字段值约束在当前列内，长账户名或类型说明按窗口宽度换行，不撑宽页面。
    void configureServiceValue(QLabel* value)
    {
        value->setWordWrap(true);
        value->setMinimumWidth(0);
        value->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        value->setTextInteractionFlags(Qt::TextSelectableByMouse);
    }
}

namespace
{
    // splitRecoveryCommandText 作用：
    // - 把 FailureActions 的 command 文本拆成“程序 + 参数”；
    // - 同时识别是否附带 /fail=%1% 结尾参数。
    void splitRecoveryCommandText(
        const QString& commandText,
        QString* programPathOut,
        QString* argumentsOut,
        bool* appendFailureCountOut)
    {
        if (programPathOut != nullptr)
        {
            *programPathOut = QString();
        }
        if (argumentsOut != nullptr)
        {
            *argumentsOut = QString();
        }
        if (appendFailureCountOut != nullptr)
        {
            *appendFailureCountOut = false;
        }

        QString workingText = commandText.trimmed();
        if (workingText.isEmpty())
        {
            return;
        }

        const QString failTokenText = QStringLiteral("/fail=%1%");
        if (workingText.contains(failTokenText, Qt::CaseInsensitive))
        {
            workingText.replace(failTokenText, QString(), Qt::CaseInsensitive);
            workingText = workingText.trimmed();
            if (appendFailureCountOut != nullptr)
            {
                *appendFailureCountOut = true;
            }
        }

        if (workingText.startsWith('\"'))
        {
            const int endQuoteIndex = workingText.indexOf('\"', 1);
            if (endQuoteIndex > 1)
            {
                if (programPathOut != nullptr)
                {
                    *programPathOut = workingText.mid(1, endQuoteIndex - 1).trimmed();
                }
                if (argumentsOut != nullptr)
                {
                    *argumentsOut = workingText.mid(endQuoteIndex + 1).trimmed();
                }
                return;
            }
        }

        const int firstSpaceIndex = workingText.indexOf(' ');
        if (firstSpaceIndex > 0)
        {
            if (programPathOut != nullptr)
            {
                *programPathOut = workingText.left(firstSpaceIndex).trimmed();
            }
            if (argumentsOut != nullptr)
            {
                *argumentsOut = workingText.mid(firstSpaceIndex + 1).trimmed();
            }
            return;
        }

        if (programPathOut != nullptr)
        {
            *programPathOut = workingText;
        }
    }

    // composeRecoveryCommandText 作用：
    // - 按“程序 + 参数 + 可选 fail token”拼装恢复命令；
    // - 保存恢复配置时复用，避免字符串规则分散。
    QString composeRecoveryCommandText(
        const QString& programPathText,
        const QString& argumentsText,
        const bool appendFailureCount)
    {
        QStringList segmentList;
        const QString normalizedProgramPath = programPathText.trimmed();
        if (!normalizedProgramPath.isEmpty())
        {
            segmentList.push_back(normalizedProgramPath.contains(' ')
                ? QStringLiteral("\"%1\"").arg(normalizedProgramPath)
                : normalizedProgramPath);
        }

        const QString normalizedArguments = argumentsText.trimmed();
        if (!normalizedArguments.isEmpty())
        {
            segmentList.push_back(normalizedArguments);
        }
        if (appendFailureCount)
        {
            segmentList.push_back(QStringLiteral("/fail=%1%"));
        }

        return segmentList.join(QStringLiteral(" ")).trimmed();
    }
}

void ServiceDock::initializeDetailTabs()
{
    m_generalTabPage = new QWidget(m_detailTabWidget);
    m_logonTabPage = new QWidget(m_detailTabWidget);
    m_recoveryTabPage = new QWidget(m_detailTabWidget);
    m_dependencyTabPage = new QWidget(m_detailTabWidget);
    m_auditTabPage = new QWidget(m_detailTabWidget);

    initializeGeneralTab();
    initializeLogonTab();
    initializeRecoveryTab();
    initializeDependencyTab();
    initializeAuditTab();

    m_navigationTabs.add(kServiceDockNavigation[0], m_detailTabWidget, m_generalTabPage, createBlueIcon(":/Icon/process_details.svg"));
    m_navigationTabs.add(kServiceDockNavigation[1], m_detailTabWidget, m_logonTabPage, createBlueIcon(":/Icon/process_main.svg"));
    m_navigationTabs.add(kServiceDockNavigation[2], m_detailTabWidget, m_recoveryTabPage, createBlueIcon(":/Icon/process_refresh.svg"));
    m_navigationTabs.add(kServiceDockNavigation[3], m_detailTabWidget, m_dependencyTabPage, createBlueIcon(":/Icon/process_list.svg"));
    m_navigationTabs.add(kServiceDockNavigation[4], m_detailTabWidget, m_auditTabPage, createBlueIcon(":/Icon/process_critical.svg"));

    m_detailTabWidget->setTabToolTip(0, QStringLiteral("常规属性与启动类型配置"));
    m_detailTabWidget->setTabToolTip(1, QStringLiteral("服务登录身份与交互桌面配置"));
    m_detailTabWidget->setTabToolTip(2, QStringLiteral("服务失败恢复动作配置"));
    m_detailTabWidget->setTabToolTip(3, QStringLiteral("服务依赖与反向依赖信息"));
    m_detailTabWidget->setTabToolTip(4, QStringLiteral("触发器、安全、风险与导出信息"));

    // 恢复/依存关系/审计三页每次回填都要重新走 SCM（合计十余次到 services.exe 的 RPC），
    // 早先在 itemSelectionChanged 里同步全渲染，方向键连滚时每行都要付这笔开销。
    // 这里改成单发定时器统一调度：
    // 1) 换选中行只重启定时器，连滚过程中不产生任何 SCM 往返；
    // 2) 定时器只渲染当前可见的那一页，看不见的页留到切过去时再补。
    QTimer* const detailRenderTimer = new QTimer(this);
    detailRenderTimer->setSingleShot(true);
    setProperty(kDetailRenderTimerProperty, QVariant::fromValue<QObject*>(detailRenderTimer));

    connect(detailRenderTimer, &QTimer::timeout, this, [this]() { requestCurrentDetail(); });

    connect(m_detailTabWidget, &QTabWidget::currentChanged, this, [this](const int)
        {
            // 切换页签时立即补渲染：这里不作废任何标记，
            // 因此已经对应当前服务的页会被跳过，用户未保存的编辑不会被冲掉。
            QTimer* const renderTimer = detailRenderTimerOf(this);
            if (renderTimer != nullptr)
            {
                renderTimer->start(0);
            }
        });
}

// initializeGeneralTab / initializeLogonTab / initializeRecoveryTab 及三页的显隐刷新、
// 登录帐户选择与恢复程序浏览实现在 ServiceDock.PropertiesForm.cpp。

void ServiceDock::initializeDependencyTab()
{
    QVBoxLayout* rootLayout = new QVBoxLayout(m_dependencyTabPage);
    rootLayout->setContentsMargins(16, 12, 16, 12);
    rootLayout->setSpacing(12);

    m_dependencyEditor = new ks::ui::StructuredFieldView(m_dependencyTabPage);

    m_dependencyEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("未选择服务")));
    rootLayout->addWidget(ks::ui::CreateDetailFieldProjection(m_dependencyEditor, m_dependencyTabPage), 1);

    // 字段视图只读展示；下方“相关服务”卡片列出依赖项和被依赖项，选中后可转到服务列表中的对应行。
    QWidget* jumpCard = ks::ui::CreateDetailCard(QStringLiteral("相关服务"), m_dependencyTabPage);
    auto* jumpCardLayout = qobject_cast<QVBoxLayout*>(jumpCard->layout());

    // 列表：方向 / 名称 / 状态三列，行高按条目数在 2~6 行之间自适应，不吞掉上方字段区。
    m_dependencyJumpTree = new QTreeWidget(jumpCard);
    // 逐页引导目标：相关服务列表
    m_dependencyJumpTree->setProperty("ks_tour_target", QStringLiteral("ks_service_dependency_tree"));
    m_dependencyJumpTree->setColumnCount(3);
    m_dependencyJumpTree->setHeaderLabels({
        QStringLiteral("方向"),
        QStringLiteral("名称"),
        QStringLiteral("状态")
        });
    m_dependencyJumpTree->setRootIsDecorated(false);
    m_dependencyJumpTree->setUniformRowHeights(true);
    m_dependencyJumpTree->setSelectionMode(QAbstractItemView::SingleSelection);
    m_dependencyJumpTree->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_dependencyJumpTree->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_dependencyJumpTree->setMinimumWidth(0);
    m_dependencyJumpTree->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);
    ks::ui::ApplyTablePresentation(m_dependencyJumpTree);
    // 鼠标无模式下回车等同双击，与服务主表的键盘操作一致。
    ks::ui::InstallKeyboardItemActivation(m_dependencyJumpTree);
    jumpCardLayout->addWidget(m_dependencyJumpTree);

    // 列表下方一行：左侧说明文字（换行显示），右侧“转到”图标按钮。
    QWidget* jumpActionRow = new QWidget(jumpCard);
    auto* jumpActionLayout = new QHBoxLayout(jumpActionRow);
    jumpActionLayout->setContentsMargins(0, 0, 0, 0);
    jumpActionLayout->setSpacing(8);
    m_dependencyJumpStatusLabel = new QLabel(jumpActionRow);
    configureServiceValue(m_dependencyJumpStatusLabel);
    m_dependencyJumpButton = buildPropertyActionButton(
        jumpActionRow,
        ":/Icon/file_nav_forward.svg",
        QStringLiteral("在服务列表中定位到选中的服务"));
    jumpActionLayout->addWidget(m_dependencyJumpStatusLabel, 1);
    jumpActionLayout->addWidget(m_dependencyJumpButton, 0, Qt::AlignTop);
    jumpCardLayout->addWidget(jumpActionRow);
    rootLayout->addWidget(jumpCard, 0);

    // 选中项变化：刷新按钮可用性、灰显原因和下方说明。
    connect(m_dependencyJumpTree, &QTreeWidget::itemSelectionChanged, this, [this]()
        {
            updateDependencyJumpState();
        });

    // 双击（及鼠标无模式下的回车）：取列表项上冻结的名称与类别，下一轮事件循环再定位，
    // 避免定位引起的换行清空列表时，正在处理的列表项被提前释放。
    connect(m_dependencyJumpTree, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item, int)
        {
            if (item == nullptr)
            {
                return;
            }
            const QString nameText = item->data(0, kDependencyNameRole).toString();
            const int kindValue = item->data(0, kDependencyKindRole).toInt();
            QTimer::singleShot(0, this, [this, nameText, kindValue]()
                {
                    jumpToDependencyTarget(nameText, kindValue);
                });
        });

    // “转到”按钮：作用于列表中当前选中的那一项。
    connect(m_dependencyJumpButton, &QToolButton::clicked, this, [this]()
        {
            QTreeWidgetItem* item = m_dependencyJumpTree->currentItem();
            if (item == nullptr || !item->isSelected())
            {
                updateDependencyJumpState();
                return;
            }
            const QString nameText = item->data(0, kDependencyNameRole).toString();
            const int kindValue = item->data(0, kDependencyKindRole).toInt();
            QTimer::singleShot(0, this, [this, nameText, kindValue]()
                {
                    jumpToDependencyTarget(nameText, kindValue);
                });
        });

    clearDependencyJumpList(ks::i18n::sourceText(QStringLiteral("未选择服务")));
}

void ServiceDock::initializeAuditTab()
{
    QVBoxLayout* rootLayout = new QVBoxLayout(m_auditTabPage);
    rootLayout->setContentsMargins(16, 12, 16, 12);
    rootLayout->setSpacing(12);

    m_auditEditor = new ks::ui::StructuredFieldView(m_auditTabPage);

    m_auditEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("未选择服务")));
    // auditProjection：审计信息的字段卡片区，用户实际看到的就是这一块。
    QWidget* auditProjection = ks::ui::CreateDetailFieldProjection(m_auditEditor, m_auditTabPage);
    // 逐页引导目标：审计信息字段区
    auditProjection->setProperty("ks_tour_target", QStringLiteral("ks_service_audit_view"));
    rootLayout->addWidget(auditProjection, 1);
}

void ServiceDock::populateGeneralTab(const ServiceEntry& entry)
{
    // 启动类型下拉框不屏蔽信号：它的说明行与风险标记依赖自身信号刷新；
    // 信号只会触发 refreshGeneralTabUiState，回填结束时还会再调用一次，结果一致。
    const QSignalBlocker delayedBlocker(m_generalDelayedAutoCheck);

    m_generalServiceNameEdit->setText(entry.serviceNameText);
    m_generalDisplayNameEdit->setText(entry.displayNameText);
    m_generalBinaryPathEdit->setText(entry.commandLineText);
    m_generalDescriptionEdit->setPlainText(entry.descriptionText);
    m_generalStateValueLabel->setText(entry.stateText);
    m_generalPidValueLabel->setText(entry.processId == 0 ? QStringLiteral("-") : QString::number(entry.processId));
    m_generalAccountValueLabel->setText(entry.accountText);
    m_generalTypeValueLabel->setText(entry.serviceTypeText);
    m_generalErrorControlValueLabel->setText(entry.errorControlText);

    // 启动类型不在三项可写类型中（如驱动的引导/系统启动）时，与原逻辑一致回到第一项。
    if (!m_generalStartTypeCombo->setValue(static_cast<qint64>(entry.startTypeValue)))
    {
        m_generalStartTypeCombo->setCurrentIndex(0);
    }
    m_generalDelayedAutoCheck->setChecked(entry.delayedAutoStart);
    refreshGeneralTabUiState();
}

void ServiceDock::populateLogonTab(const ServiceEntry& entry)
{
    const QSignalBlocker localSystemBlocker(m_logonLocalSystemRadio);
    const QSignalBlocker accountBlocker(m_logonAccountRadio);
    const QSignalBlocker desktopBlocker(m_logonDesktopInteractCheck);

    const bool useLocalSystem = isLocalSystemAccountText(entry.accountText);
    m_logonLocalSystemRadio->setChecked(useLocalSystem);
    m_logonAccountRadio->setChecked(!useLocalSystem);
    m_logonDesktopInteractCheck->setChecked((entry.serviceTypeValue & SERVICE_INTERACTIVE_PROCESS) != 0);
    m_logonAccountEdit->setText(useLocalSystem ? QString() : entry.accountText);
    m_logonPasswordEdit->clear();
    m_logonConfirmPasswordEdit->clear();
    refreshLogonTabUiState();
}

void ServiceDock::populateRecoveryTab(const ServiceEntry& entry)
{
    const auto& snapshot = m_detailResults[static_cast<int>(DetailKind::Recovery)];
    if (!snapshot || snapshot->revision != m_detailRevision || snapshot->serviceName.compare(entry.serviceNameText, Qt::CaseInsensitive) != 0) return;
    const ServiceRecoverySettings& settings = snapshot->recovery;
    const QString& errorText = snapshot->error;
    const bool queryOk = snapshot->queryOk;

    // 动作下拉框与天数/分钟输入框不屏蔽信号：它们的说明行、风险标记和校验说明依赖自身信号刷新；
    // 这些信号只触发 refreshRecoveryTabUiState，回填末尾还会统一调用一次。
    const QSignalBlocker flagBlocker(m_recoveryFailureActionsFlagCheck);
    const QSignalBlocker appendBlocker(m_recoveryAppendFailCountCheck);

    // setComboByActionType：按动作值选中选项；未知动作与原逻辑一致回到第一项“无操作”。
    const auto setComboByActionType = [](ks::ui::EnumValueCombo* comboBox, SC_ACTION_TYPE actionType)
        {
            if (comboBox == nullptr)
            {
                return;
            }
            if (!comboBox->setValue(static_cast<qint64>(actionType)))
            {
                comboBox->setCurrentIndex(0);
            }
        };

    setComboByActionType(m_recoveryFirstActionCombo, settings.firstActionType);
    setComboByActionType(m_recoverySecondActionCombo, settings.secondActionType);
    setComboByActionType(m_recoverySubsequentActionCombo, settings.subsequentActionType);
    // 天数与分钟数超出输入范围时按原输入框的行为夹到边界值再写入。
    m_recoveryResetDaysEdit->setValue(static_cast<quint64>(std::clamp(settings.resetPeriodDays, 0, 3650)));
    m_recoveryRestartMinutesEdit->setValue(static_cast<quint64>(std::clamp(settings.restartDelayMinutes, 0, 1440)));
    m_recoveryFailureActionsFlagCheck->setChecked(settings.failureActionsFlag);
    m_recoveryRebootMessageEdit->setText(settings.rebootMessageText);
    m_recoveryProgramEdit->setText(settings.programPathText);
    m_recoveryArgumentsEdit->setText(settings.programArgumentsText);
    m_recoveryAppendFailCountCheck->setChecked(settings.appendFailureCount);
    if (!queryOk)
    {
        m_recoveryProgramEdit->setPlaceholderText(errorText);
    }
    else
    {
        m_recoveryProgramEdit->setPlaceholderText(QString());
    }
    refreshRecoveryTabUiState();
    m_recoveryStatusLabel->setText(queryOk ? QString() : errorText);
    m_recoveryFields->setEnabled(true);
    m_recoveryApplyButton->setEnabled(entry.scmRecordPresent && !m_configPendingReceipt);
    markDetailPageRendered(m_recoveryTabPage, entry.serviceNameText);
}

void ServiceDock::populateDependencyTab(const ServiceEntry& entry)
{
    // dependencyResult：本页缓存的依存关系查询结果，字段文档与转到列表同源。
    const auto& dependencyResult = m_detailResults[static_cast<int>(DetailKind::Dependency)];
    if (m_dependencyEditor != nullptr)
    {
        m_dependencyEditor->setDocument(dependencyResult->document);
    }
    populateDependencyJumpList(dependencyResult->dependencyLinks);
    markDetailPageRendered(m_dependencyTabPage, entry.serviceNameText);
}

void ServiceDock::populateAuditTab(const ServiceEntry& entry)
{
    if (m_auditEditor != nullptr)
    {
        m_auditEditor->setDocument(m_detailResults[static_cast<int>(DetailKind::Audit)]->document);
    }
    markDetailPageRendered(m_auditTabPage, entry.serviceNameText);
}

void ServiceDock::updateDetailViewsFromSelection()
{
    const int selectedIndex = findServiceIndexByName(selectedServiceName());
    const bool hasSelection = selectedIndex >= 0 && selectedIndex < static_cast<int>(m_serviceList.size());
    QTimer* const detailRenderTimer = detailRenderTimerOf(this);

    ++m_detailRevision;
    m_detailPendingReceipt = false;
    m_detailOperation->cancel();
    for (auto& snapshot : m_detailResults) snapshot.reset();
    m_recoveryFields->setEnabled(false);
    m_recoveryStatusLabel->setText(hasSelection ? ks::i18n::sourceText(QStringLiteral("服务详情尚未加载，请切换到对应页签。")) : QString());
    m_detailUiSyncInProgress = true;
    if (!hasSelection)
    {
        m_generalServiceNameEdit->clear();
        m_generalDisplayNameEdit->clear();
        m_generalBinaryPathEdit->clear();
        m_generalDescriptionEdit->clear();
        m_generalStateValueLabel->setText(QStringLiteral("-"));
        m_generalPidValueLabel->setText(QStringLiteral("-"));
        m_generalAccountValueLabel->setText(QStringLiteral("-"));
        m_generalTypeValueLabel->setText(QStringLiteral("-"));
        m_generalErrorControlValueLabel->setText(QStringLiteral("-"));

        m_logonLocalSystemRadio->setChecked(true);
        m_logonAccountEdit->clear();
        m_logonPasswordEdit->clear();
        m_logonConfirmPasswordEdit->clear();
        m_logonDesktopInteractCheck->setChecked(false);

        m_recoveryFirstActionCombo->setCurrentIndex(0);
        m_recoverySecondActionCombo->setCurrentIndex(0);
        m_recoverySubsequentActionCombo->setCurrentIndex(0);
        m_recoveryResetDaysEdit->setValue(0);
        m_recoveryRestartMinutesEdit->setValue(1);
        m_recoveryFailureActionsFlagCheck->setChecked(false);
        m_recoveryRebootMessageEdit->clear();
        m_recoveryProgramEdit->clear();
        m_recoveryArgumentsEdit->clear();
        m_recoveryAppendFailCountCheck->setChecked(false);

        if (m_dependencyEditor != nullptr) { m_dependencyEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("未选择服务"))); }
        if (m_auditEditor != nullptr) { m_auditEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("未选择服务"))); }
        clearDependencyJumpList(ks::i18n::sourceText(QStringLiteral("未选择服务")));

        // 没有选中项时清空渲染标记并撤销待执行的延迟渲染。
        markDetailPageRendered(m_recoveryTabPage, QString());
        markDetailPageRendered(m_dependencyTabPage, QString());
        markDetailPageRendered(m_auditTabPage, QString());
        if (detailRenderTimer != nullptr)
        {
            detailRenderTimer->stop();
        }
    }
    else
    {
        const ServiceEntry& entry = m_serviceList[static_cast<std::size_t>(selectedIndex)];
        // 常规页与登录页完全来自内存缓存，没有 SCM 往返，继续同步回填。
        populateGeneralTab(entry);
        populateLogonTab(entry);

        // 恢复/依存关系/审计三页每次都要重新查 SCM：
        // 先整体作废渲染标记（缓存数据可能已被刷新覆盖），
        // 再交给单发定时器去抖后只渲染当前可见的那一页。
        markDetailPageRendered(m_recoveryTabPage, QString());
        markDetailPageRendered(m_dependencyTabPage, QString());
        markDetailPageRendered(m_auditTabPage, QString());
        // 相关服务名单属于上一个服务，换行后立即清空，等新结果回填，避免转到错误的对象。
        clearDependencyJumpList(ks::i18n::sourceText(QStringLiteral("正在读取服务详情...")));
        if (detailRenderTimer != nullptr)
        {
            detailRenderTimer->start(kDetailRenderDebounceMs);
        }
    }
    m_detailUiSyncInProgress = false;

    refreshGeneralTabUiState();
    refreshLogonTabUiState();
    refreshRecoveryTabUiState();

    const bool enableApplyButtons = hasSelection
        && m_serviceList[static_cast<std::size_t>(selectedIndex)].scmRecordPresent && !m_configPendingReceipt;
    if (m_generalApplyButton != nullptr) { m_generalApplyButton->setEnabled(enableApplyButtons); }
    if (m_generalReloadButton != nullptr) { m_generalReloadButton->setEnabled(enableApplyButtons); }
    if (m_logonApplyButton != nullptr) { m_logonApplyButton->setEnabled(enableApplyButtons); }
    if (m_logonReloadButton != nullptr) { m_logonReloadButton->setEnabled(enableApplyButtons); }
    if (m_recoveryApplyButton != nullptr) { m_recoveryApplyButton->setEnabled(false); }
    if (m_recoveryReloadButton != nullptr) { m_recoveryReloadButton->setEnabled(enableApplyButtons); }
}

ks::ui::PageNavigationCatalog ServiceDock::navigationCatalog(const ServiceDock* existing)
{
    ks::ui::PageNavigationCatalog schema;
    for (const auto& definition : kServiceDockNavigation)
        schema.append(ks::ui::PageNavigationTabDescriptor(definition));
    return existing ? existing->m_navigationTabs.describe(std::move(schema)) : schema;
}
QWidget* ServiceDock::activateNavigationDescriptor(const QString& id)
{
    return m_navigationTabs.activate(id, navigationCatalog(this));
}
namespace { const bool kServiceDockNavigationRegistered =
    ks::ui::RegisterTypedPageNavigationCatalog<ServiceDock>(QStringLiteral("service")); }

void ServiceDock::setDetailUnavailable(const DetailKind kind, const QString& text)
{
    if (kind == DetailKind::Recovery)
    {
        m_recoveryStatusLabel->setText(text);
        m_recoveryFields->setEnabled(false);
        m_recoveryApplyButton->setEnabled(false);
    }
    else if (kind == DetailKind::Dependency)
    {
        // 字段区与相关服务列表同时进入“读取中/失败”状态，列表不保留旧服务的名单。
        m_dependencyEditor->setDocument(ks::ui::FieldDocument{}.note(text));
        clearDependencyJumpList(text);
    }
    else m_auditEditor->setDocument(ks::ui::FieldDocument{}.note(text));
}

void ServiceDock::reconcileDetailReceipt()
{
    if (!m_detailPendingReceipt || m_detailOperation->isInFlight()) return;
    m_detailPendingReceipt = false;
    if (isVisible() && m_detailPendingRevision == m_detailRevision)
        setDetailUnavailable(m_detailPendingKind, ks::i18n::sourceText(QStringLiteral("服务详情未返回有效结果，请重载后重试。")));
}

void ServiceDock::requestCurrentDetail()
{
    if (!isVisible()) return;
    const int index = findServiceIndexByName(selectedServiceName());
    if (index < 0 || index >= static_cast<int>(m_serviceList.size())) return;
    const ServiceEntry entry = m_serviceList[static_cast<std::size_t>(index)];
    const QWidget* page = m_detailTabWidget->currentWidget();
    DetailKind kind;
    if (page == m_recoveryTabPage) kind = DetailKind::Recovery;
    else if (page == m_dependencyTabPage) kind = DetailKind::Dependency;
    else if (page == m_auditTabPage) kind = DetailKind::Audit;
    else return;
    const auto& cached = m_detailResults[static_cast<int>(kind)];
    if (cached && cached->revision == m_detailRevision)
    {
        if (!isDetailPageRenderedFor(page, entry.serviceNameText)) applyCurrentDetail(*cached);
        return;
    }
    if (m_detailPendingReceipt && m_detailPendingRevision == m_detailRevision && m_detailPendingKind == kind && m_detailOperation->isInFlight()) return;
    reconcileDetailReceipt();
    struct Request {
        ServiceEntry entry;
        QHash<QString, DWORD> states;
        std::uint64_t revision;
        DetailKind kind;
        int visibleCount;
        std::shared_ptr<std::atomic_bool> stopping;
        std::shared_ptr<ks::ui::AsyncCleanupRegistry::Lease> lease;
    } request{entry, m_detailServiceStates, m_detailRevision, kind, m_visibleServiceCount};
    request.stopping = std::make_shared<std::atomic_bool>(false);
    request.lease = ks::ui::AsyncCleanupRegistry::global().acquire([flag = request.stopping]() { flag->store(true); });
    if (!request.lease)
    {
        setDetailUnavailable(kind, ks::i18n::sourceText(QStringLiteral("宿主正在关闭，服务详情未提交。")));
        return;
    }
    m_detailPendingRevision = m_detailRevision;
    m_detailPendingKind = kind;
    m_detailPendingReceipt = true;
    setDetailUnavailable(kind, ks::i18n::sourceText(QStringLiteral("正在读取服务详情...")));
    const auto ticket = m_detailOperation->submit<Request, ServiceDetailResult>(std::move(request),
        [](const Request& input, const ks::ui::AsyncOperationToken& token) {
            ServiceDetailResult result;
            result.serviceName = input.entry.serviceNameText;
            result.revision = input.revision;
            result.kind = input.kind;
            const auto shouldStop = [&]() { return token.isCanceled() || input.stopping->load(); };
            if (shouldStop()) { result.stopped = true; return result; }
            if (input.kind == DetailKind::Recovery)
                result.queryOk = queryServiceFailureSettings(result.serviceName, &result.recovery, &result.error);
            else if (input.kind == DetailKind::Dependency)
                result.document = buildDependencyDetailText(input.entry, input.states, shouldStop, &result.dependencyLinks);
            else result.document = buildAuditTabText(input.entry, input.visibleCount, shouldStop);
            result.stopped = shouldStop();
            return result;
        },
        [this](const ServiceDetailResult& result, std::uint64_t) {
            m_detailPendingReceipt = false;
            if (result.revision != m_detailRevision || result.serviceName.compare(selectedServiceName(), Qt::CaseInsensitive) != 0) return true;
            if (result.stopped)
            {
                if (isVisible()) setDetailUnavailable(result.kind, ks::i18n::sourceText(QStringLiteral("服务详情读取已停止，请重载后重试。")));
                return true;
            }
            m_detailResults[static_cast<int>(result.kind)] = std::make_shared<ServiceDetailResult>(result);
            if (isVisible()) applyCurrentDetail(result);
            return true;
        },
        [this](std::exception_ptr) {
            m_detailPendingReceipt = false;
            if (isVisible()) setDetailUnavailable(m_detailPendingKind, ks::i18n::sourceText(QStringLiteral("服务详情未返回有效结果，请重载后重试。")));
        });
    if (!ticket) reconcileDetailReceipt();
}

void ServiceDock::applyCurrentDetail(const ServiceDetailResult& result)
{
    if (result.revision != m_detailRevision) return;
    const int index = findServiceIndexByName(selectedServiceName());
    if (index < 0 || index >= static_cast<int>(m_serviceList.size())) return;
    const ServiceEntry& entry = m_serviceList[static_cast<std::size_t>(index)];
    if (result.serviceName.compare(entry.serviceNameText, Qt::CaseInsensitive) != 0) return;
    const bool previous = m_detailUiSyncInProgress;
    m_detailUiSyncInProgress = true;
    if (result.kind == DetailKind::Recovery && m_detailTabWidget->currentWidget() == m_recoveryTabPage) populateRecoveryTab(entry);
    else if (result.kind == DetailKind::Dependency && m_detailTabWidget->currentWidget() == m_dependencyTabPage) populateDependencyTab(entry);
    else if (result.kind == DetailKind::Audit && m_detailTabWidget->currentWidget() == m_auditTabPage) populateAuditTab(entry);
    m_detailUiSyncInProgress = previous;
}
