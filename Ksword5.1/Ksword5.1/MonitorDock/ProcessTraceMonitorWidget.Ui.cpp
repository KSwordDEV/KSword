#include "ProcessTraceMonitorWidget.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/HeaderColumnMenu.h" // ks::ui::InstallHeaderColumnMenu：事件表头右键逐列显隐。
#include "../UI/ToolbarMetrics.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ThemeBinding.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/NumericValueEdit.h"

// ============================================================
// ProcessTraceMonitorWidget.Ui.cpp
// 作用：
// 1) 构建进程定向监控页的全部可视控件；
// 2) 统一按钮图标、提示文本与表格布局；
// 3) 保持单文件体积可控，避免继续放大 MonitorDock.cpp。
// ============================================================

#include "../theme.h"

#include <QAbstractItemView>
#include <QCheckBox>
#include <QComboBox>
#include <QEvent>
#include <QFrame>
#include <QGridLayout>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QPainter>
#include <QPixmap>
#include <QPushButton>
#include <QSizePolicy>
#include <QSplitter>
#include <QSvgRenderer>
#include <QTableWidget>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

namespace
{
    // createBlueIcon：
    // - 作用：生成固定默认蓝源图，当前主题色由动态图标引擎在绘制时应用；
    // - 调用：本页纯图标按钮和带文字按钮共用。
    QIcon createBlueIcon(const char* resourcePath, const QSize& iconSize = QSize(16, 16))
    {
        const QString iconPath = QString::fromUtf8(resourcePath);
        QSvgRenderer renderer(iconPath);
        if (!renderer.isValid())
        {
            return QIcon(iconPath);
        }

        QPixmap pixmap(iconSize);
        pixmap.fill(Qt::transparent);

        QPainter painter(&pixmap);
        painter.setRenderHint(QPainter::Antialiasing, true);
        renderer.render(&painter, QRectF(0, 0, iconSize.width(), iconSize.height()));
        painter.setCompositionMode(QPainter::CompositionMode_SourceIn);
        // 保持原图颜色与懒加载时的主题无关，确保恢复默认时有稳定基线。
        painter.fillRect(pixmap.rect(), KswordTheme::DefaultPrimaryAccentColor());
        painter.end();

        return ks::ui::MakeThemeAccentIcon(QIcon(pixmap));
    }

    // createIconButton：
    // - 作用：统一创建纯图标按钮，并强制写入 tooltip；
    // - 调用：刷新、开始、停止、暂停、导出、清空筛选等含义单一的按钮复用。
    QPushButton* createIconButton(
        QWidget* parentWidget,
        const char* resourcePath,
        const QString& tooltipText)
    {
        QPushButton* buttonPointer = new QPushButton(parentWidget);
        buttonPointer->setIcon(createBlueIcon(resourcePath, QSize(16, 16)));
        buttonPointer->setText(QString());
        buttonPointer->setToolTip(tooltipText);
        buttonPointer->setFixedSize(QSize(28, 28));
        return buttonPointer;
    }

    // createTextButton：
    // - 作用：创建图标加文字的按钮，宽度随文字变化；
    // - 调用：增删监控目标、启动新程序的按钮使用，与控制栏的开始、暂停、停止图标区分；
    // - 传入：父控件、图标资源路径、按钮文字、悬停提示；传出：由父控件持有的按钮。
    QPushButton* createTextButton(
        QWidget* parentWidget,
        const char* resourcePath,
        const QString& buttonText,
        const QString& tooltipText)
    {
        QPushButton* buttonPointer = new QPushButton(parentWidget);
        buttonPointer->setIcon(createBlueIcon(resourcePath, QSize(16, 16)));
        buttonPointer->setText(buttonText);
        buttonPointer->setToolTip(tooltipText);
        return buttonPointer;
    }

    // WrappingToolbarHost：
    // - 作用：承载可换行的工具行，把当前宽度需要的高度写成最小高度；
    // - 原因：QSplitter 不查询高度随宽度的变化，缺少最小高度时换行后的第二行会挤占表格；
    // - 调用：创建后把 FlowLayout 装到本控件上即可。
    class WrappingToolbarHost final : public QWidget
    {
    public:
        // 构造函数：传入父控件，生命周期由父控件管理。
        explicit WrappingToolbarHost(QWidget* parentWidget)
            : QWidget(parentWidget)
        {
        }

    protected:
        // event：宽度变化、首次显示或按钮文字变化后重新计算高度；返回基类的处理结果。
        bool event(QEvent* eventPointer) override
        {
            const bool handled = QWidget::event(eventPointer);
            // eventType：本次事件的类型。
            const QEvent::Type eventType = eventPointer->type();
            // 隐藏期间宽度还没有由父布局确定，此时的布局请求留到显示时处理。
            const bool needsSync = eventType == QEvent::Resize
                || eventType == QEvent::Show
                || (eventType == QEvent::LayoutRequest && isVisible());
            if (needsSync)
            {
                syncWrappedHeight();
            }
            return handled;
        }

    private:
        // syncWrappedHeight：高度没有变化时不写入，避免布局反复触发。
        void syncWrappedHeight()
        {
            // wrappedHeight：当前宽度下全部控件换行后占用的高度。
            const int wrappedHeight = heightForWidth(width());
            if (wrappedHeight > 0 && wrappedHeight != minimumHeight())
            {
                setMinimumHeight(wrappedHeight);
            }
        }
    };

}

QWidget* ProcessTraceMonitorWidget::createConfigurationCollapseSection(
    QWidget* parentWidget,
    const QString& titleText,
    QWidget* contentWidget,
    const bool expanded) const
{
    // 外层折叠段：
    // - 使用和 MonitorDock 现有 Collapse 一致的动态属性；
    // - Maximum 垂直策略确保配置段按内容高度参与布局，不挤占事件表弹性区域。
    QWidget* sectionWidget = new QWidget(parentWidget);
    sectionWidget->setProperty("kswordCollapsePanel", QStringLiteral("true"));
    // 仅此明确折叠控件持有主题绑定，样式未变化时不重复 polish 子树。
    ks::ui::BindWidgetTheme(sectionWidget, [sectionWidget]()
    {
        const QString style = collapsePanelStyle(sectionWidget);
        if (sectionWidget->styleSheet() != style)
        {
            sectionWidget->setStyleSheet(style);
        }
    });
    sectionWidget->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);

    QVBoxLayout* sectionLayout = new QVBoxLayout(sectionWidget);
    sectionLayout->setContentsMargins(0, 0, 0, 0);
    sectionLayout->setSpacing(0);

    // 折叠头：
    // - 默认展开，箭头方向和 checked 状态保持同步；
    // - 用户收起后只隐藏配置内容，不影响时间轴和下方表格。
    QToolButton* headerButton = new QToolButton(sectionWidget);
    headerButton->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    headerButton->setText(titleText);
    headerButton->setCheckable(true);
    headerButton->setChecked(expanded);
    headerButton->setArrowType(expanded ? Qt::DownArrow : Qt::RightArrow);
    // 仅此明确折叠控件持有主题绑定，样式未变化时不重复 polish 子树。
    ks::ui::BindWidgetTheme(headerButton, [headerButton]()
    {
        const QString style = collapseHeaderButtonStyle(headerButton);
        if (headerButton->styleSheet() != style)
        {
            headerButton->setStyleSheet(style);
        }
    });
    headerButton->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);

    // 内容宿主：
    // - 单独包一层是为了复用 kswordCollapseContent 样式；
    // - 内容页本身由 initializeUi 构建并交给宿主布局托管。
    QWidget* contentHostWidget = new QWidget(sectionWidget);
    contentHostWidget->setProperty("kswordCollapseContent", QStringLiteral("true"));
    // 仅此明确折叠控件持有主题绑定，样式未变化时不重复 polish 子树。
    ks::ui::BindWidgetTheme(contentHostWidget, [contentHostWidget]()
    {
        const QString style = collapsePanelStyle(contentHostWidget);
        if (contentHostWidget->styleSheet() != style)
        {
            contentHostWidget->setStyleSheet(style);
        }
    });
    contentHostWidget->setVisible(expanded);
    contentHostWidget->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);

    QVBoxLayout* contentHostLayout = new QVBoxLayout(contentHostWidget);
    contentHostLayout->setContentsMargins(4, 4, 4, 4);
    contentHostLayout->setSpacing(4);
    contentHostLayout->addWidget(contentWidget);

    sectionLayout->addWidget(headerButton, 0);
    sectionLayout->addWidget(contentHostWidget, 0);

    QObject::connect(headerButton, &QToolButton::toggled, sectionWidget,
        [headerButton, contentHostWidget, sectionWidget](const bool checked) {
            // 只折叠配置内容区，不影响时间轴和事件表；
            // 折叠后根布局会把释放出的高度全部交给下方事件表。
            headerButton->setArrowType(checked ? Qt::DownArrow : Qt::RightArrow);
            contentHostWidget->setVisible(checked);
            sectionWidget->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);
            sectionWidget->updateGeometry();
            if (QWidget* parentPointer = sectionWidget->parentWidget())
            {
                parentPointer->updateGeometry();
            }
        });

    return sectionWidget;
}

void ProcessTraceMonitorWidget::initializeUi()
{
    // 根布局：
    // - 顶部：可选进程与监控目标双栏；
    // - 中部：固定 Provider 说明与开始/停止控制；
    // - 下方：筛选器 + 事件表。
    m_rootLayout = new QVBoxLayout(this);
    m_rootLayout->setContentsMargins(6, 6, 6, 6);
    m_rootLayout->setSpacing(6);

    // 顶部配置内容统一放入默认展开的 Collapse：
    // - 包含可选进程、监控目标、控制栏和事件筛选区；
    // - 时间轴不放入折叠段，便于持续保留可见的时间窗口交互；
    // - 折叠段的垂直策略为 Maximum，避免再次抢占下方事件表剩余空间。
    m_configurationPanel = new QWidget(this);
    m_configurationPanel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);
    QVBoxLayout* configurationLayout = new QVBoxLayout(m_configurationPanel);
    configurationLayout->setContentsMargins(0, 0, 0, 0);
    configurationLayout->setSpacing(6);

    m_topSplitter = new QSplitter(Qt::Horizontal, m_configurationPanel);
    configurationLayout->addWidget(m_topSplitter, 0);

    // 可选进程面板：
    // - 提供当前进程快照、关键词过滤与“添加到监控目标”入口；
    // - 手动 PID 添加与过滤栏放在同一工具行，宽度不足时整组换到下一行。
    m_availablePanel = new QWidget(m_topSplitter);
    ks::ui::StylePrimaryContentPanel(m_availablePanel, false);
    QVBoxLayout* availableLayout = new QVBoxLayout(m_availablePanel);
    availableLayout->setContentsMargins(6, 6, 6, 6);
    availableLayout->setSpacing(6);

    // 目标选择动作拥有一个中性工具面；搜索与手动 PID 都使用共享独立输入底色。
    QWidget* availableToolbar = new WrappingToolbarHost(m_availablePanel);
    ks::ui::StylePrimaryToolbar(availableToolbar);
    // 流式布局按实际宽度换行，窄窗口下按钮文字保持完整。
    ks::ui::FlowLayout* availableHeaderLayout = new ks::ui::FlowLayout(availableToolbar, 0, 8, 6);
    availableHeaderLayout->setContentsMargins(8, 6, 8, 6);
    availableHeaderLayout->addWidget(new QLabel(QStringLiteral("可选进程"), availableToolbar));

    m_availableFilterEdit = new QLineEdit(m_availablePanel);
    m_availableFilterEdit->setPlaceholderText(QStringLiteral("按 PID / 进程名 / 路径 / 用户过滤"));
    m_availableFilterEdit->setStyleSheet(blueInputStyle());
    ks::ui::StyleSearchField(m_availableFilterEdit);
    // 流式布局按控件自身宽度摆放，设最大宽度不起作用；只给出能完整显示占位提示的最小宽度。
    m_availableFilterEdit->setMinimumWidth(260);
    availableHeaderLayout->addWidget(m_availableFilterEdit);

    m_availableRefreshButton = createIconButton(
        m_availablePanel,
        ":/Icon/process_refresh.svg",
        QStringLiteral("刷新当前系统进程快照"));
    m_availableRefreshButton->setStyleSheet(blueButtonStyle());
    availableHeaderLayout->addWidget(m_availableRefreshButton);

    m_createTargetButton = createTextButton(
        m_availablePanel,
        ":/Icon/desktop_create.svg",
        QStringLiteral("启动新程序"),
        QStringLiteral("以挂起状态启动新程序并加入监控目标，之后可恢复或终止"));
    m_createTargetButton->setStyleSheet(blueButtonStyle());
    availableHeaderLayout->addWidget(m_createTargetButton);

    m_addSelectedButton = createTextButton(
        m_availablePanel,
        ":/Icon/plus.svg",
        QStringLiteral("加入目标"),
        QStringLiteral("把选中的进程加入监控目标"));
    m_addSelectedButton->setStyleSheet(blueButtonStyle());
    availableHeaderLayout->addWidget(m_addSelectedButton);

    // 手动 PID 的标签、输入框和按钮放进同一个容器，换行时保持相邻。
    QWidget* manualPidField = new QWidget(availableToolbar);
    QHBoxLayout* manualPidLayout = new QHBoxLayout(manualPidField);
    manualPidLayout->setContentsMargins(0, 0, 0, 0);
    manualPidLayout->addWidget(new QLabel(QStringLiteral("手动 PID"), manualPidField), 0);

    // 手动 PID：共享数值输入框，默认十进制、0x 开头按十六进制；PID 0 不是有效目标，下限为 1。
    m_manualPidEdit = new ks::ui::NumericValueEdit(manualPidField, 10);
    m_manualPidEdit->setRange(1, 0xFFFFFFFFULL);
    m_manualPidEdit->setPlaceholderText(QStringLiteral("输入十进制或 0x 十六进制 PID"));
    ks::ui::StyleStandaloneInput(m_manualPidEdit);
    m_manualPidEdit->setMinimumWidth(120);
    m_manualPidEdit->setMaximumWidth(160);
    manualPidLayout->addWidget(m_manualPidEdit, 0);

    m_addManualPidButton = createTextButton(
        manualPidField,
        ":/Icon/plus.svg",
        QStringLiteral("加入"),
        QStringLiteral("按输入 PID 加入监控目标"));
    m_addManualPidButton->setStyleSheet(blueButtonStyle());
    manualPidLayout->addWidget(m_addManualPidButton, 0);
    ks::ui::NormalizeToolbarRow(manualPidLayout);
    availableHeaderLayout->addWidget(manualPidField);

    availableLayout->addWidget(availableToolbar);
    ks::ui::NormalizeToolbarLayout(availableHeaderLayout);

    m_availableStatusLabel = new QLabel(QStringLiteral("● 等待首次刷新进程快照"), m_availablePanel);
    ks::ui::ApplyStatusRole(m_availableStatusLabel, ks::ui::StatusRole::Idle);
    availableLayout->addWidget(m_availableStatusLabel, 0);

    m_availableTable = new ks::ui::VisibleTableWidget(m_availablePanel);
    // 逐页引导目标：可选进程表
    m_availableTable->setProperty("ks_tour_target", QStringLiteral("ks_process_trace_available_table"));
    // 可选进程仅用于加入监控目标，复制由已有菜单提供。
    ks::ui::SetTableActionBarMode(m_availableTable, ks::ui::TableActionBarMode::None);
    m_availableTable->setColumnCount(AvailableProcessColumnCount);
    m_availableTable->setHorizontalHeaderLabels(QStringList{
        QStringLiteral("PID"),
        QStringLiteral("进程名"),
        QStringLiteral("路径"),
        QStringLiteral("用户")
        });
    m_availableTable->setAlternatingRowColors(true);
    m_availableTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_availableTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_availableTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    // 可选进程表也允许右键复制当前/选中行：
    // - 复制动作不改变监控状态；
    // - 加入目标仍在 Actions.cpp 中统一判断运行态，避免采集中修改根目标。
    m_availableTable->setContextMenuPolicy(Qt::CustomContextMenu);
    m_availableTable->setSortingEnabled(false);
    m_availableTable->verticalHeader()->setVisible(false);
    m_availableTable->setAutoFillBackground(false);
    m_availableTable->setAttribute(Qt::WA_StyledBackground, true);
    if (m_availableTable->viewport() != nullptr)
    {
        m_availableTable->viewport()->setAutoFillBackground(false);
        m_availableTable->viewport()->setAttribute(Qt::WA_StyledBackground, true);
    }
    m_availableTable->horizontalHeader()->setSectionResizeMode(AvailableProcessColumnPid, QHeaderView::ResizeToContents);
    m_availableTable->horizontalHeader()->setSectionResizeMode(AvailableProcessColumnName, QHeaderView::ResizeToContents);
    m_availableTable->horizontalHeader()->setSectionResizeMode(AvailableProcessColumnPath, QHeaderView::Stretch);
    m_availableTable->horizontalHeader()->setSectionResizeMode(AvailableProcessColumnUser, QHeaderView::ResizeToContents);
    availableLayout->addWidget(m_availableTable, 1);

    // 监控目标面板：
    // - 默认展示用户手动选择的目标进程；
    // - 运行期若 ETW 识别到“目标进程拉起子进程”，也会自动加入本列表；
    // - 当列表中的进程收到 ETW 退出事件时，会自动从本列表移除。
    m_targetPanel = new QWidget(m_topSplitter);
    ks::ui::StylePrimaryContentPanel(m_targetPanel, false);
    QVBoxLayout* targetLayout = new QVBoxLayout(m_targetPanel);
    targetLayout->setContentsMargins(6, 6, 6, 6);
    targetLayout->setSpacing(6);

    QWidget* targetToolbar = new QWidget(m_targetPanel);
    ks::ui::StylePrimaryToolbar(targetToolbar);
    QHBoxLayout* targetHeaderLayout = new QHBoxLayout(targetToolbar);
    targetHeaderLayout->setContentsMargins(8, 6, 8, 6);
    targetHeaderLayout->setSpacing(6);
    targetHeaderLayout->addWidget(new QLabel(QStringLiteral("监控目标"), m_targetPanel), 0);
    targetHeaderLayout->addStretch(1);

    // 这两个按钮只修改监控列表，提示中写明不影响进程。
    m_removeTargetButton = createTextButton(
        m_targetPanel,
        ":/Icon/rxpf_unregister.svg",
        QStringLiteral("移除"),
        QStringLiteral("从列表移除选中的目标，不影响进程本身"));
    m_removeTargetButton->setStyleSheet(blueButtonStyle());
    targetHeaderLayout->addWidget(m_removeTargetButton, 0);

    m_clearTargetButton = createTextButton(
        m_targetPanel,
        ":/Icon/log_clear.svg",
        QStringLiteral("清空全部"),
        QStringLiteral("从列表移除全部目标，不影响进程本身"));
    m_clearTargetButton->setStyleSheet(blueButtonStyle());
    targetHeaderLayout->addWidget(m_clearTargetButton, 0);

    targetLayout->addWidget(targetToolbar);
    ks::ui::NormalizeToolbarRow(targetHeaderLayout);

    m_targetStatusLabel = new QLabel(QStringLiteral("● 当前没有监控目标"), m_targetPanel);
    ks::ui::ApplyStatusRole(m_targetStatusLabel, ks::ui::StatusRole::Idle);
    targetLayout->addWidget(m_targetStatusLabel, 0);

    m_targetTable = new ks::ui::VisibleTableWidget(m_targetPanel);
    // 目标列表是配置表，不应占据事件表的快照/对比空间。
    ks::ui::SetTableActionBarMode(m_targetTable, ks::ui::TableActionBarMode::None);
    m_targetTable->setColumnCount(TargetProcessColumnCount);
    m_targetTable->setHorizontalHeaderLabels(QStringList{
        QStringLiteral("状态"),
        QStringLiteral("PID"),
        QStringLiteral("进程名"),
        QStringLiteral("路径"),
        QStringLiteral("用户"),
        QStringLiteral("备注")
        });
    m_targetTable->setAlternatingRowColors(true);
    m_targetTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_targetTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_targetTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_targetTable->setContextMenuPolicy(Qt::CustomContextMenu);
    m_targetTable->verticalHeader()->setVisible(false);
    m_targetTable->setAutoFillBackground(false);
    m_targetTable->setAttribute(Qt::WA_StyledBackground, true);
    if (m_targetTable->viewport() != nullptr)
    {
        m_targetTable->viewport()->setAutoFillBackground(false);
        m_targetTable->viewport()->setAttribute(Qt::WA_StyledBackground, true);
    }
    m_targetTable->horizontalHeader()->setSectionResizeMode(TargetProcessColumnState, QHeaderView::ResizeToContents);
    m_targetTable->horizontalHeader()->setSectionResizeMode(TargetProcessColumnPid, QHeaderView::ResizeToContents);
    m_targetTable->horizontalHeader()->setSectionResizeMode(TargetProcessColumnName, QHeaderView::ResizeToContents);
    m_targetTable->horizontalHeader()->setSectionResizeMode(TargetProcessColumnPath, QHeaderView::Stretch);
    m_targetTable->horizontalHeader()->setSectionResizeMode(TargetProcessColumnUser, QHeaderView::ResizeToContents);
    m_targetTable->horizontalHeader()->setSectionResizeMode(TargetProcessColumnRemark, QHeaderView::ResizeToContents);
    targetLayout->addWidget(m_targetTable, 1);

    m_topSplitter->addWidget(m_availablePanel);
    m_topSplitter->addWidget(m_targetPanel);
    m_topSplitter->setStretchFactor(0, 2);
    m_topSplitter->setStretchFactor(1, 3);
    // 可选进程侧的工具行更长，初始宽度多分一些，减少换行。
    m_topSplitter->setSizes(QList<int>{ 580, 420 });

    // 控制栏：
    // - 中间说明固定采用“全量预置 Provider + 进程树辅助快照”；
    // - 用户不再手工勾选事件类型，统一由程序尽可能宽覆盖。
    // 采集控制独立成轻工具带，和上方目标选择以及下方事件过滤区分开。
    m_controlPanel = new QWidget(m_configurationPanel);
    ks::ui::StylePrimaryToolbar(m_controlPanel);
    QHBoxLayout* controlLayout = new QHBoxLayout(m_controlPanel);
    controlLayout->setContentsMargins(6, 6, 6, 6);
    controlLayout->setSpacing(6);

    // 采集策略说明并入启动按钮的悬停提示，控制栏不再被一整行常驻文字占掉宽度。
    m_startButton = createIconButton(
        m_controlPanel,
        ":/Icon/process_start.svg",
        QStringLiteral("开始监控已选择的目标进程。固定启用宽覆盖 ETW Provider，结合进程快照维护目标进程树，只保留与目标有关的事件。"));
    // 逐页引导目标：开始监控按钮
    m_startButton->setProperty("ks_tour_target", QStringLiteral("ks_process_trace_start"));
    m_startButton->setStyleSheet(blueButtonStyle());
    controlLayout->addWidget(m_startButton, 0);

    m_stopButton = createIconButton(
        m_controlPanel,
        ":/Icon/process_terminate.svg",
        QStringLiteral("停止当前进程定向监控"));
    m_stopButton->setStyleSheet(blueButtonStyle());
    controlLayout->addWidget(m_stopButton, 0);

    m_pauseButton = createIconButton(
        m_controlPanel,
        ":/Icon/process_pause.svg",
        QStringLiteral("暂停处理与目标进程相关的事件"));
    m_pauseButton->setStyleSheet(blueButtonStyle());
    controlLayout->addWidget(m_pauseButton, 0);

    m_exportButton = createIconButton(
        m_controlPanel,
        ":/Icon/log_export.svg",
        QStringLiteral("导出当前事件表中可见的结果"));
    m_exportButton->setStyleSheet(blueButtonStyle());
    controlLayout->addWidget(m_exportButton, 0);

    // “完整信息流”开关：与开始、暂停、导出同排，需在统一工具行尺寸之前加入。
    createFullEventStreamToggle(m_controlPanel, controlLayout);

    m_statusLabel = new QLabel(QStringLiteral("● 空闲"), m_controlPanel);
    ks::ui::ApplyStatusRole(m_statusLabel, ks::ui::StatusRole::Idle);
    controlLayout->addWidget(m_statusLabel, 0);

    configurationLayout->addWidget(m_controlPanel, 0);
    ks::ui::NormalizeToolbarRow(controlLayout);

    // 事件筛选区：
    // - 类型单独做下拉框，其他字段使用文本过滤；
    // - 结果表刷新后统一走 applyEventFilter，便于维持交互一致性。
    m_filterPanel = new QWidget(m_configurationPanel);
    ks::ui::StylePrimaryToolbar(m_filterPanel);
    QGridLayout* filterLayout = new QGridLayout(m_filterPanel);
    filterLayout->setContentsMargins(6, 6, 6, 6);
    filterLayout->setHorizontalSpacing(6);
    filterLayout->setVerticalSpacing(6);

    filterLayout->addWidget(new QLabel(QStringLiteral("类型"), m_filterPanel), 0, 0);
    m_eventTypeCombo = new QComboBox(m_filterPanel);
    ks::ui::StylePrimaryCombo(m_eventTypeCombo);
    m_eventTypeCombo->addItems(QStringList{
        QStringLiteral("全部类型"),
        QStringLiteral("进程"),
        QStringLiteral("线程"),
        QStringLiteral("镜像"),
        QStringLiteral("文件"),
        QStringLiteral("注册表"),
        QStringLiteral("网络"),
        QStringLiteral("DNS"),
        QStringLiteral("PowerShell"),
        QStringLiteral("WMI"),
        QStringLiteral("计划任务"),
        QStringLiteral("安全审计"),
        QStringLiteral("Defender"),
        QStringLiteral("其他")
        });
    filterLayout->addWidget(m_eventTypeCombo, 0, 1);

    filterLayout->addWidget(new QLabel(QStringLiteral("Provider"), m_filterPanel), 0, 2);
    m_eventProviderFilterEdit = new QLineEdit(m_filterPanel);
    m_eventProviderFilterEdit->setPlaceholderText(QStringLiteral("Provider 名称"));
    m_eventProviderFilterEdit->setStyleSheet(blueInputStyle());
    filterLayout->addWidget(m_eventProviderFilterEdit, 0, 3);

    filterLayout->addWidget(new QLabel(QStringLiteral("进程"), m_filterPanel), 0, 4);
    m_eventProcessFilterEdit = new QLineEdit(m_filterPanel);
    m_eventProcessFilterEdit->setPlaceholderText(QStringLiteral("PID / 根 PID / 进程名 / 关系"));
    m_eventProcessFilterEdit->setStyleSheet(blueInputStyle());
    filterLayout->addWidget(m_eventProcessFilterEdit, 0, 5);

    filterLayout->addWidget(new QLabel(QStringLiteral("事件"), m_filterPanel), 0, 6);
    m_eventNameFilterEdit = new QLineEdit(m_filterPanel);
    m_eventNameFilterEdit->setPlaceholderText(QStringLiteral("事件名或事件 ID"));
    m_eventNameFilterEdit->setStyleSheet(blueInputStyle());
    filterLayout->addWidget(m_eventNameFilterEdit, 0, 7);

    filterLayout->addWidget(new QLabel(QStringLiteral("详情"), m_filterPanel), 1, 0);
    m_eventDetailFilterEdit = new QLineEdit(m_filterPanel);
    m_eventDetailFilterEdit->setPlaceholderText(QStringLiteral("属性详情关键字"));
    m_eventDetailFilterEdit->setStyleSheet(blueInputStyle());
    filterLayout->addWidget(m_eventDetailFilterEdit, 1, 1, 1, 3);

    filterLayout->addWidget(new QLabel(QStringLiteral("全字段"), m_filterPanel), 1, 4);
    m_eventGlobalFilterEdit = new QLineEdit(m_filterPanel);
    m_eventGlobalFilterEdit->setPlaceholderText(QStringLiteral("对整行文本做统一过滤"));
    m_eventGlobalFilterEdit->setStyleSheet(blueInputStyle());
    // 结果表的五个文本过滤与采集目标/Provider 配置分开，只接管已确认的过滤输入。
    for (QLineEdit* field : {m_eventProviderFilterEdit, m_eventProcessFilterEdit,
        m_eventNameFilterEdit, m_eventDetailFilterEdit, m_eventGlobalFilterEdit})
    {
        ks::ui::StyleSearchField(field);
    }
    filterLayout->addWidget(m_eventGlobalFilterEdit, 1, 5, 1, 3);

    m_eventRegexCheck = new QCheckBox(QStringLiteral("正则"), m_filterPanel);
    m_eventCaseCheck = new QCheckBox(QStringLiteral("区分大小写"), m_filterPanel);
    m_eventInvertCheck = new QCheckBox(QStringLiteral("反向"), m_filterPanel);
    m_eventKeepBottomCheck = new QCheckBox(QStringLiteral("保持贴底"), m_filterPanel);
    m_eventRegexCheck->setToolTip(QStringLiteral("把筛选内容当作正则表达式匹配，而不是普通文字"));
    m_eventCaseCheck->setToolTip(QStringLiteral("筛选时区分英文字母大小写"));
    m_eventInvertCheck->setToolTip(QStringLiteral("反向筛选：只显示不符合条件的记录"));
    m_eventKeepBottomCheck->setToolTip(QStringLiteral("有新记录时自动滚动到底部，便于持续观察最新事件"));
    m_eventKeepBottomCheck->setChecked(true);
    filterLayout->addWidget(m_eventRegexCheck, 2, 0);
    filterLayout->addWidget(m_eventCaseCheck, 2, 1);
    filterLayout->addWidget(m_eventInvertCheck, 2, 2);
    filterLayout->addWidget(m_eventKeepBottomCheck, 2, 3);

    m_eventClearFilterButton = createIconButton(
        m_filterPanel,
        ":/Icon/log_clear.svg",
        QStringLiteral("清空所有事件筛选条件"));
    m_eventClearFilterButton->setStyleSheet(blueButtonStyle());
    ks::ui::NormalizeToolbarControl(m_eventClearFilterButton);
    filterLayout->addWidget(m_eventClearFilterButton, 2, 4);

    m_eventFilterStatusLabel = new QLabel(QStringLiteral("筛选结果：0 / 0"), m_filterPanel);
    ks::ui::ApplyStatusRole(m_eventFilterStatusLabel, ks::ui::StatusRole::Idle);
    filterLayout->addWidget(m_eventFilterStatusLabel, 2, 5, 1, 3);

    configurationLayout->addWidget(m_filterPanel, 0);

    // 仅登记已逐项确认的配置和采集动作，禁止再让纯图标因 Auto 外观丢失底色。
    for (QPushButton* button : {m_availableRefreshButton, m_createTargetButton,
        m_addSelectedButton, m_addManualPidButton, m_removeTargetButton,
        m_clearTargetButton, m_stopButton, m_pauseButton, m_exportButton,
        m_eventClearFilterButton})
    {
        ks::ui::ApplyFlatButtonTheme(button, ks::ui::FlatButtonTone::Neutral,
            ks::ui::FlatButtonAppearance::Solid);
    }
    ks::ui::ApplyFlatButtonTheme(m_startButton, ks::ui::FlatButtonTone::Accent,
        ks::ui::FlatButtonAppearance::Solid);

    m_configurationCollapseWidget = createConfigurationCollapseSection(
        this,
        QStringLiteral("进程定向配置 / 筛选"),
        m_configurationPanel,
        true);
    m_rootLayout->addWidget(m_configurationCollapseWidget, 0);

    // ETW 时间轴：
    // - 高度固定 40px，宽度由根布局自动填满；
    // - 该控件只维护内部时间选区，不从图形点位反向推导事件集合；
    // - 框选结果与下方事件表已有后置筛选器叠加生效。
    m_eventTimelineWidget = new ProcessTraceTimelineWidget(this);
    m_eventTimelineWidget->setTracks(ks::ui::EtwTimelineTracks());
    m_eventTimelineWidget->setToolTip(QStringLiteral(
        "ETW 事件瀑布流时间轴：拖动矩形移动时间窗口；拖动左右边调整边界；滚轮向上放大窗口、向下缩小窗口。"));
    m_rootLayout->addWidget(m_eventTimelineWidget, 0);

    // 完整信息流提示行：放在折叠段外、时间轴下方，配置收起时仍能看到；默认隐藏。
    createFullEventStreamNotice();

    // 事件表：
    // - 单独保留类型、Provider、根 PID、关系等列，便于后续筛选；
    // - Detail 列尽量保存属性摘要，便于用户再做文本二次过滤。
    m_eventTable = new ks::ui::VisibleTableWidget(this);
    // 逐页引导目标：事件列表
    m_eventTable->setProperty("ks_tour_target", QStringLiteral("ks_process_trace_event_table"));
    // ETW 事件是主证据，保留完整冻结/快照能力。
    ks::ui::SetTableActionBarMode(m_eventTable, ks::ui::TableActionBarMode::Full);
    m_eventTable->setColumnCount(EventColumnCount);
    m_eventTable->setHorizontalHeaderLabels(QStringList{
        QStringLiteral("时间(100ns)"),
        QStringLiteral("类型"),
        QStringLiteral("Provider"),
        QStringLiteral("事件ID"),
        QStringLiteral("事件名"),
        QStringLiteral("PID / TID"),
        QStringLiteral("进程"),
        QStringLiteral("根PID"),
        QStringLiteral("关系"),
        QStringLiteral("详情"),
        QStringLiteral("ActivityId")
        });
    m_eventTable->setAlternatingRowColors(true);
    m_eventTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_eventTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_eventTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_eventTable->setContextMenuPolicy(Qt::CustomContextMenu);
    m_eventTable->verticalHeader()->setVisible(false);
    m_eventTable->setAutoFillBackground(false);
    m_eventTable->setAttribute(Qt::WA_StyledBackground, true);
    if (m_eventTable->viewport() != nullptr)
    {
        m_eventTable->viewport()->setAutoFillBackground(false);
        m_eventTable->viewport()->setAttribute(Qt::WA_StyledBackground, true);
    }
    m_eventTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_eventTable->setColumnWidth(EventColumnTime100ns, 160);
    m_eventTable->setColumnWidth(EventColumnType, 82);
    m_eventTable->setColumnWidth(EventColumnProvider, 190);
    m_eventTable->setColumnWidth(EventColumnEventId, 80);
    m_eventTable->setColumnWidth(EventColumnEventName, 180);
    m_eventTable->setColumnWidth(EventColumnPidTid, 110);
    m_eventTable->setColumnWidth(EventColumnProcess, 180);
    m_eventTable->setColumnWidth(EventColumnRootPid, 86);
    m_eventTable->setColumnWidth(EventColumnRelation, 130);
    m_eventTable->setColumnWidth(EventColumnDetail, 440);
    m_eventTable->setColumnWidth(EventColumnActivityId, 260);
    // 默认隐藏几乎每行都相同的列，把宽度让给详情：
    // - 根PID：单目标追踪时每行都是同一个根进程；
    // - ActivityId：多数事件是全零 GUID，且原列宽 260 占地最大。
    // 两列仍保留在事件详情（双击行或右键“查看详情”）里；表头右键菜单可把列勾回。本表不持久化列显隐。
    m_eventTable->setColumnHidden(EventColumnRootPid, true);
    m_eventTable->setColumnHidden(EventColumnActivityId, true);
    ks::ui::InstallHeaderColumnMenu(m_eventTable);
    m_eventTable->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    m_rootLayout->addWidget(m_eventTable, 1);

    // 定时器：
    // - m_uiUpdateTimer：后台线程批量入队后，主线程按固定节奏刷入表格；
    // - m_runtimeRefreshTimer：运行中周期性补做进程快照，辅助维护进程树。
    m_uiUpdateTimer = new QTimer(this);
    m_uiUpdateTimer->setInterval(120);

    m_eventFilterDebounceTimer = new QTimer(this);
    m_eventFilterDebounceTimer->setInterval(180);
    m_eventFilterDebounceTimer->setSingleShot(true);

    m_runtimeRefreshTimer = new QTimer(this);
    m_runtimeRefreshTimer->setInterval(2000);

    updateActionState();
    updateStatusLabel();
}
