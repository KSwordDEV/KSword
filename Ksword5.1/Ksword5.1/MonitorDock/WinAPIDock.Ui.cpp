#include "MonitorNavigationSchema.h"
#include "WinAPIDock.h"
#include "WinAPIEventTableModel.h"
#include "WinAPIEventTimeline.h"
#include "WinAPIParameterEditor.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/DetailLayoutHost.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/MemoryWorkbench/HexView.h"
#include "../UI/TablePresentation.h"
#include "../UI/TableColumnAutoFit.h"
#include <QSpinBox>
#include <QSettings>
#include <QStandardPaths>
#include <QDir>
#include "../UI/CodeTextEdit.h"
#include "../UI/ThemeItemForeground.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/PageControlStyle.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/NumericValueEdit.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/FlowLayout.h"
#include "../UI/SegmentedControl.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ThemeBinding.h"
#include <QGridLayout>
#include <QGroupBox>
#include "../UI/ThemeStatusRole.h"
#include "../UI/FullEventStreamConfirm.h" // “完整信息流”开关的共享文字与悬停说明。
#include "../theme.h"

// ============================================================
// WinAPIDock.Ui.cpp
// 作用：
// 1) 集中构建 WinAPI Dock 的控件层次与布局；
// 2) 保持头文件简洁，避免 UI 代码继续堆大；
// 3) 为按钮统一设置语义 SVG、tooltip 和共享主题状态样式。
// ============================================================

#include <QAbstractItemView>
#include <QCheckBox>
#include <QComboBox>
#include <QCompleter>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QSet>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSize>
#include <QSplitter>
#include <QTableWidget>
#include <QTableView>
#include <QTreeWidget>
#include <QTimer>
#include <QTabWidget>
#include <QToolButton>
#include <QStringList>
#include <QVBoxLayout>

namespace
{
    // configureActionIcon：只接入本页审核过的单色 SVG，进程的多色 Shell 图标不走这里。
    // resourcePath 是资源库原始轮廓；按钮状态和当前底面在绘制时由共享主题引擎读取。
    void configureActionIcon(QPushButton* buttonPointer, const QString& resourcePath)
    {
        if (buttonPointer == nullptr)
        {
            return;
        }
        buttonPointer->setProperty("ksword_theme_icon_managed", true);
        buttonPointer->setIcon(ks::ui::MakeThemeButtonAccentIcon(QIcon(resourcePath), QColor(), buttonPointer));
        buttonPointer->setIconSize(QSize(16, 16));
        buttonPointer->setCursor(Qt::PointingHandCursor);
    }

    // configureIconButton：
    // - 作用：统一设置“仅图标按钮”的图标、提示与尺寸；
    // - 调用：刷新、浏览、开始、停止、导出等简单语义按钮都走这里；
    // - 返回：无返回值，控件为空时直接跳过。
    void configureIconButton(
        QPushButton* buttonPointer,
        const QString& resourcePath,
        const QString& toolTipText)
    {
        if (buttonPointer == nullptr)
        {
            return;
        }

        configureActionIcon(buttonPointer, resourcePath);
        buttonPointer->setText(QString());
        buttonPointer->setToolTip(toolTipText);
        buttonPointer->setAccessibleName(toolTipText);
        KswordTheme::ApplyCompactIconButtonMetrics(buttonPointer);
        // 工具行按字体统一高度，图标动作随之保持方形。
        ks::ui::NormalizeToolbarControl(buttonPointer);
    }

    // ParameterSection：一个参数分区的三件套，由 createParameterSection 一次创建。
    struct ParameterSection
    {
        QGroupBox* group = nullptr;            // group：参数分区（QGroupBox），由调用方加入参数栏或交给折叠分区。
        QVBoxLayout* layout = nullptr;         // layout：分区纵向布局；表单之后还可追加按钮、表格、状态等内容。
        ks::ui::ParameterForm* form = nullptr; // form：分区内的字段表单，每个字段带一行释义。
    };

    // createParameterSection：
    // - 作用：创建“标题 + 一行用途说明 + 字段表单”的参数分区，留白与分隔线交给共享分区样式；
    // - 调用：目标进程、Agent、采集范围、Raw 设置、事件保留、Fake Success 六个分区各调用一次，
    //         需要折叠的分区随后把 group 交给 FoldParameterSection；
    // - 输入：owner 父控件；title 分区标题中文源文；description 分区说明中文源文，可为空；
    // - 返回：ParameterSection，表单已加入分区布局，字段由调用方按阅读顺序 addField。
    ParameterSection createParameterSection(
        QWidget* const owner,
        const QString& title,
        const QString& description)
    {
        ParameterSection section;

        // 1) 分区与纵向布局：布局自身不加边距，四边留白由共享分区样式唯一拥有。
        section.group = new QGroupBox(title, owner);
        section.layout = new QVBoxLayout(section.group);
        section.layout->setContentsMargins(0, 0, 0, 0);
        section.layout->setSpacing(8);
        ks::ui::StyleParameterSection(section.group);

        // 2) 分区说明插在标题下方，写明这个分区让用户决定什么。
        ks::ui::SetParameterSectionDescription(section.group, description);

        // 3) 字段表单：标签列宽在整页对齐，窄栏自动改为标签在上、字段在下。
        section.form = new ks::ui::ParameterForm(section.group);
        section.layout->addWidget(section.form);
        return section;
    }

}

void WinAPIDock::initializeUi()
{
    m_rootLayout = new QVBoxLayout(this);
    m_rootLayout->setContentsMargins(8, 8, 8, 8);
    m_rootLayout->setSpacing(8);

    // 配置独立滚动，生命周期动作固定，事件结果不再被多列配置区挤压。
    auto* workspace = new ks::ui::ParameterWorkspace(this, 500);
    // 保存工作区指针：事件右键预填伪造规则后，要把规则分区滚动到可见位置。
    m_parameterWorkspace = workspace;
    m_rootLayout->addWidget(workspace, 1);

    // ---------- 分区 1：目标进程 ----------
    // 用户先输入进程名/PID，再从带图标的下拉候选中选中目标；候选里没有时可直接填写 PID。
    const ParameterSection targetSection = createParameterSection(
        workspace,
        QStringLiteral("目标进程"),
        QStringLiteral("选择要注入 Agent 并记录 API 调用的进程"));
    m_processPanel = targetSection.group;
    // 逐页引导目标：目标进程分区
    m_processPanel->setProperty("ks_tour_target", QStringLiteral("ks_winapi_target_section"));

    m_processCombo = new QComboBox(m_processPanel);
    m_processCombo->setEditable(true);
    m_processCombo->setInsertPolicy(QComboBox::NoInsert);
    m_processCombo->setMaxVisibleItems(24);
    m_processCombo->setMinimumWidth(0);
    m_processCombo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_processCombo->setMinimumContentsLength(18);
    m_processCombo->setStyleSheet(blueInputStyle());
    m_processCombo->setToolTip(QStringLiteral("输入进程名、PID 或路径片段后选择目标。未选择候选时，也可直接输入数字 PID。"));
    if (m_processCombo->lineEdit() != nullptr)
    {
        m_processCombo->lineEdit()->setPlaceholderText(QStringLiteral("输入进程名 / PID / 路径，然后从下拉列表选择"));
        m_processCombo->lineEdit()->setClearButtonEnabled(true);
    }
    if (m_processCombo->completer() != nullptr)
    {
        m_processCombo->completer()->setCaseSensitivity(Qt::CaseInsensitive);
        m_processCombo->completer()->setFilterMode(Qt::MatchContains);
        m_processCombo->completer()->setCompletionMode(QCompleter::PopupCompletion);
    }

    m_processRefreshButton = new QPushButton(m_processPanel);
    configureIconButton(
        m_processRefreshButton,
        QStringLiteral(":/Icon/process_refresh.svg"),
        QStringLiteral("刷新进程候选列表"));

    m_processStatusLabel = new QLabel(QStringLiteral("● 输入进程名或刷新候选列表"), m_processPanel);
    ks::ui::ApplyStatusRole(m_processStatusLabel, ks::ui::StatusRole::Idle);
    m_processStatusLabel->setWordWrap(true);

    // 指定 PID 与进程下拉同属“选目标”：非空时优先于下拉选择；共享数值输入框默认十进制、
    // 0x 开头按十六进制，范围 1～0xFFFFFFFF，留空合法（表示使用上方下拉选择）。
    m_manualPidEdit = new ks::ui::NumericValueEdit(m_processPanel, 10);
    m_manualPidEdit->setRange(1, 0xFFFFFFFFULL);
    m_manualPidEdit->setAllowEmpty(true, 0);
    m_manualPidEdit->setPlaceholderText(QStringLiteral("留空则使用上方选择"));
    m_manualPidEdit->setStyleSheet(blueInputStyle());

    // 字段按阅读顺序登记：进程下拉（含刷新）→ 指定 PID → 候选列表状态；
    // combineFields 统一下拉与刷新按钮的行高，替代原先逐个调用的工具行度量。
    targetSection.form->addField(
        QStringLiteral("进程"),
        ks::ui::ParameterForm::combineFields({ m_processCombo, m_processRefreshButton }, 0, targetSection.form),
        QStringLiteral("输入名称、PID 或路径片段后从候选中选中；按钮重新列出进程"));
    targetSection.form->addField(
        QStringLiteral("目标 PID（高级）"),
        m_manualPidEdit,
        QStringLiteral("十进制 PID，0x 开头按十六进制；填写后优先于上方选择"));
    targetSection.form->addWideField(m_processStatusLabel);
    workspace->parameters()->addWidget(targetSection.group);

    // ---------- 分区 2：WinAPI Agent 会话 ----------
    // Agent 是注入目标进程的监控 DLL；监控运行期间这些字段由 updateActionState 统一禁用。
    const ParameterSection agentSection = createParameterSection(
        workspace,
        QStringLiteral("WinAPI Agent 会话"),
        QStringLiteral("注入目标进程的监控 DLL；监控运行中不能修改"));
    QGroupBox* const sessionGroup = agentSection.group;
    m_sessionPanel = sessionGroup;

    m_agentDllPathEdit = new QLineEdit(m_sessionPanel);
    m_agentDllPathEdit->setText(defaultDllPathHint());
    m_agentDllPathEdit->setToolTip(QStringLiteral("Agent DLL 路径；安装监控时根据目标进程位数自动选择同目录下的 APIMonitor_x86.dll 或 APIMonitor_x64.dll。"));
    m_agentDllPathEdit->setStyleSheet(blueInputStyle());

    m_browseAgentDllButton = new QPushButton(m_sessionPanel);
    configureIconButton(
        m_browseAgentDllButton,
        QStringLiteral(":/Icon/process_open_folder.svg"),
        QStringLiteral("浏览 Agent DLL 路径"));

    m_autoInjectChildCheck = new QCheckBox(QStringLiteral("自动注入子进程"), m_sessionPanel);

    // Agent 路径与浏览按钮排成一个字段；自动注入子进程属于注入方式，放在同一分区。
    agentSection.form->addField(
        QStringLiteral("Agent DLL"),
        ks::ui::ParameterForm::combineFields({ m_agentDllPathEdit, m_browseAgentDllButton }, 0, agentSection.form),
        QStringLiteral("标准文件名按目标位数自动换用 x86/x64 版；自定义 DLL 须位数一致"));
    agentSection.form->addWideField(
        m_autoInjectChildCheck,
        QStringLiteral("子进程创建成功后自动注入对应位数的 Agent 并继续监控"));
    workspace->parameters()->addWidget(sessionGroup);

    // ---------- 分区 3：采集范围 ----------
    // 决定记录哪些 API 类别，以及是否附带调用栈、是否为其余导出装 Raw 补充 Hook。
    const ParameterSection captureSection = createParameterSection(
        workspace,
        QStringLiteral("采集范围"),
        QStringLiteral("选择要记录的 API 类别，以及是否附带调用栈和 Raw 补充 Hook"));
    QGroupBox* const categoryFrame = captureSection.group;

    m_hookFileCheck = new QCheckBox(QStringLiteral("文件 API"), categoryFrame);
    m_hookRegistryCheck = new QCheckBox(QStringLiteral("注册表 API"), categoryFrame);
    m_hookNetworkCheck = new QCheckBox(QStringLiteral("网络 API"), categoryFrame);
    m_hookProcessCheck = new QCheckBox(QStringLiteral("进程 API"), categoryFrame);
    m_hookMemoryCheck = new QCheckBox(QStringLiteral("内存 API"), categoryFrame);
    m_hookThreadCheck = new QCheckBox(QStringLiteral("线程 API"), categoryFrame);
    m_hookServiceCheck = new QCheckBox(QStringLiteral("服务 API"), categoryFrame);
    m_hookSecurityCheck = new QCheckBox(QStringLiteral("权限 API"), categoryFrame);
    m_hookCryptoCheck = new QCheckBox(QStringLiteral("加密 API"), categoryFrame);
    m_hookComCheck = new QCheckBox(QStringLiteral("COM API"), categoryFrame);
    m_hookWindowCheck = new QCheckBox(QStringLiteral("窗口 API"), categoryFrame);
    m_hookGuiCheck = new QCheckBox(QStringLiteral("GUI API"), categoryFrame);
    m_hookGuiCheck->setToolTip(QStringLiteral("GDI、绘图与 DC 调用单独采集，默认关闭；窗口生命周期、消息和菜单属于窗口 API。"));
    m_hookLoaderCheck = new QCheckBox(QStringLiteral("加载器 API"), categoryFrame);
    m_hookClipboardCheck = new QCheckBox(QStringLiteral("剪贴板 API"), categoryFrame);
    auto* callStackOptionsRow = new QWidget(categoryFrame);
    m_captureCallStackCheck = new QCheckBox(QStringLiteral("采集强类型调用栈"), callStackOptionsRow);
    m_rawFallbackCheck = new QCheckBox(QStringLiteral("Raw 补充 Hook（强类型优先）"), categoryFrame);
    m_rawDefaultDenyListCheck = new QCheckBox(QStringLiteral("启用默认高频/高风险黑名单"), categoryFrame);

    // ---------- 分区 4：Raw 补充 Hook 设置（折叠） ----------
    // 低频参数默认折叠；未勾选 Raw 补充 Hook 时两个编辑框由 updateActionState 禁用。
    const ParameterSection rawSection = createParameterSection(
        workspace,
        QStringLiteral("Raw 补充 Hook 设置"),
        QStringLiteral("勾选上方“Raw 补充 Hook”后可编辑"));
    QGroupBox* const rawConfigurationFrame = rawSection.group;

    auto* moduleListEditor = new CodeTextEdit(rawConfigurationFrame);
    auto* denyListEditor = new CodeTextEdit(rawConfigurationFrame);
    moduleListEditor->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
    denyListEditor->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
    moduleListEditor->setLineNumbersVisible(false);
    moduleListEditor->setCompactMode(true);
    denyListEditor->setLineNumbersVisible(false);
    denyListEditor->setCompactMode(true);
    m_rawModuleListEdit = moduleListEditor;
    m_rawDenyListEdit = denyListEditor;

    m_hookFileCheck->setChecked(true);
    m_hookRegistryCheck->setChecked(true);
    m_hookNetworkCheck->setChecked(true);
    m_hookProcessCheck->setChecked(true);
    m_hookMemoryCheck->setChecked(true);
    m_hookThreadCheck->setChecked(true);
    m_hookServiceCheck->setChecked(true);
    m_hookSecurityCheck->setChecked(true);
    m_hookCryptoCheck->setChecked(true);
    m_hookComCheck->setChecked(true);
    m_hookWindowCheck->setChecked(true);
    m_hookGuiCheck->setChecked(false);
    m_hookLoaderCheck->setChecked(false);
    m_hookClipboardCheck->setChecked(false);
    m_autoInjectChildCheck->setChecked(false);
    m_captureCallStackCheck->setChecked(false);
    m_rawFallbackCheck->setChecked(true);
    m_rawDefaultDenyListCheck->setChecked(true);
    m_rawModuleListEdit->setPlainText(defaultRawHookModulesText());
    m_rawDenyListEdit->clear();
    m_rawModuleListEdit->setStyleSheet(blueInputStyle());
    m_rawDenyListEdit->setStyleSheet(blueInputStyle());
    m_rawModuleListEdit->setFixedHeight(76);
    m_rawDenyListEdit->setFixedHeight(76);
    m_rawModuleListEdit->setPlaceholderText(QStringLiteral("ntdll.dll;KernelBase.dll;ws2_32.dll;wininet.dll;..."));
    m_rawDenyListEdit->setPlaceholderText(QStringLiteral("额外规则，例如 MyHotApi;SomePrefix*；默认黑名单由上方复选框控制"));

    m_hookFileCheck->setToolTip(QStringLiteral("CreateFileW / ReadFile / WriteFile 等文件访问相关 API。"));
    m_hookRegistryCheck->setToolTip(QStringLiteral("RegOpenKeyExW / RegQueryValueExW / RegSetValueExW / RegDeleteValueW / RegEnum* 等注册表相关 API。"));
    m_hookNetworkCheck->setToolTip(QStringLiteral("connect / WSAConnect / send / WSASend / sendto / recv / WSARecv / recvfrom 等网络相关 API。"));
    m_hookProcessCheck->setToolTip(QStringLiteral("CreateProcessW 等进程控制相关 API。"));
    m_hookLoaderCheck->setToolTip(QStringLiteral("LoadLibraryW / LoadLibraryExW 等模块加载相关 API。该类 Hook 对 GUI 进程稳定性风险更高，默认关闭。"));
    m_hookClipboardCheck->setToolTip(QStringLiteral("OpenClipboard / GetClipboardData / SetClipboardData / OleGetClipboard 等剪贴板相关 API。独立于「进程 API」分类，也是「剪贴板保护」杂项页复用的同一套 Hook。"));
    m_autoInjectChildCheck->setToolTip(QStringLiteral("启用后，Agent 会在受支持的 CreateProcess 系列调用成功时自动注入子进程，并继续监控后代；支持 x86 与 x64 进程，自动选择对应 Agent。"));
    m_captureCallStackCheck->setToolTip(QStringLiteral("可增加监控开销；仅采集强类型调用，最多 8 帧，可能含监控内部帧或因详情空间不足而缺失。"));
    // Raw 补充 Hook 与默认黑名单：含义写在字段下方的释义行，悬停提示补充排除规则与生效范围。
    m_rawFallbackCheck->setToolTip(QStringLiteral("强类型表已收录的导出不装 Raw Hook；扫描哪些模块见下方设置"));
    m_rawDefaultDenyListCheck->setToolTip(QStringLiteral("只作用于 Raw Hook；关闭后额外黑名单仍然生效"));
    m_rawModuleListEdit->setToolTip(QStringLiteral("分号分隔模块名。Agent 只扫描已加载模块，后续 LoadLibrary 后会重试补装。"));
    m_rawDenyListEdit->setToolTip(QStringLiteral("用户额外黑名单，分号分隔函数名，支持 prefix*。内置默认黑名单由上方复选框控制，不需要复制到这里。当前内置默认：%1").arg(defaultRawHookDenyListText()));

    auto* categoryChoices = new QWidget(categoryFrame);
    categoryChoices->setObjectName(QStringLiteral("winapi_hook_category_choices"));
    auto* categoryFlow = new ks::ui::FlowLayout(categoryChoices, 0, 12, 6);
    categoryFlow->addWidget(m_hookFileCheck);
    categoryFlow->addWidget(m_hookRegistryCheck);
    categoryFlow->addWidget(m_hookNetworkCheck);
    categoryFlow->addWidget(m_hookProcessCheck);
    categoryFlow->addWidget(m_hookMemoryCheck);
    categoryFlow->addWidget(m_hookThreadCheck);
    categoryFlow->addWidget(m_hookServiceCheck);
    categoryFlow->addWidget(m_hookSecurityCheck);
    categoryFlow->addWidget(m_hookCryptoCheck);
    categoryFlow->addWidget(m_hookComCheck);
    categoryFlow->addWidget(m_hookWindowCheck);
    categoryFlow->addWidget(m_hookGuiCheck);
    categoryFlow->addWidget(m_hookLoaderCheck);
    categoryFlow->addWidget(m_hookClipboardCheck);
    auto* callStackOptionsLayout = new ks::ui::FlowLayout(callStackOptionsRow, 0, 6, 6);
    callStackOptionsLayout->addWidget(m_captureCallStackCheck);
    auto* captureModeHelp = new QLabel(callStackOptionsRow);
    captureModeHelp->setObjectName(QStringLiteral("winapi_capture_mode_help"));
    captureModeHelp->setAlignment(Qt::AlignCenter);
    captureModeHelp->setFixedSize(KswordTheme::CompactIconButtonSize());
    captureModeHelp->setAccessibleName(QStringLiteral("强类型与 Raw 的区别"));
    captureModeHelp->setToolTip(QStringLiteral("<qt><p><b>强类型：</b>已知函数签名的 API，记录参数、返回值和耗时。</p><p><b>Raw：</b>其他导出，只记录函数地址和原始寄存器/栈槽，不读取指针内容，不含返回值和耗时。</p><p><b>此开关：</b>为强类型调用采集最多 8 帧调用栈，Raw 不支持。</p><p>实际覆盖情况见“API 覆盖”。</p></qt>"));
    const QPointer<QLabel> helpTarget(captureModeHelp);
    ks::ui::BindWidgetTheme(captureModeHelp, [helpTarget]() {
        if (helpTarget)
            helpTarget->setPixmap(ks::ui::MakeThemeAccentIcon(QIcon(QStringLiteral(":/Icon/winapi_capture_help.svg")))
                .pixmap(KswordTheme::CompactIconSize()));
    });
    callStackOptionsLayout->addWidget(captureModeHelp);

    // 采集范围分区：类别勾选在前，附加采集与 Raw 选项随后，每项下方一行释义。
    captureSection.form->addField(
        QStringLiteral("Hook 分类"),
        categoryChoices,
        QStringLiteral("勾选要记录的 API 类别；GUI、加载器、剪贴板默认关闭"));
    captureSection.form->addWideField(
        callStackOptionsRow,
        QStringLiteral("只对强类型调用采集，最多 8 帧，会增加监控开销"));
    captureSection.form->addWideField(
        m_rawFallbackCheck,
        QStringLiteral("为扫描模块里的其余导出装入口 Hook，只记地址和原始参数，无返回值"));
    captureSection.form->addWideField(
        m_rawDefaultDenyListCheck,
        QStringLiteral("Raw 跳过字符串、堆、锁、时间等高频 API；建议保持开启"));
    workspace->parameters()->addWidget(captureSection.group);

    // Raw 设置分区：两个多行编辑框各占一行字段，分隔符与通配写法写在释义里。
    rawSection.form->addField(
        QStringLiteral("扫描模块"),
        m_rawModuleListEdit,
        QStringLiteral("分号分隔模块名；只扫描已加载模块，之后加载的会自动补装"));
    rawSection.form->addField(
        QStringLiteral("额外黑名单"),
        m_rawDenyListEdit,
        QStringLiteral("分号分隔函数名，支持“前缀*”写法；内置黑名单无需重复填写"));
    workspace->parameters()->addWidget(ks::ui::FoldParameterSection(rawConfigurationFrame));

    QHBoxLayout* const sessionButtonLayout = workspace->actions();
    sessionButtonLayout->setSpacing(6);

    m_startButton = new QPushButton(m_sessionPanel);
    // 逐页引导目标：启动监控按钮
    m_startButton->setProperty("ks_tour_target", QStringLiteral("ks_winapi_start"));
    configureIconButton(
        m_startButton,
        QStringLiteral(":/Icon/process_start.svg"),
        QStringLiteral("启动 WinAPI 监控"));

    m_r0InjectCheck = new QCheckBox(QStringLiteral("R0注入"), m_sessionPanel);
    m_r0InjectCheck->setObjectName(QStringLiteral("win_api_r0_injection"));
    m_r0InjectCheck->setToolTip(QStringLiteral("使用驱动为目标进程加载 Agent；需要可用的 R0 驱动。"));
    const QString monitorSettingsRoot = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    m_r0InjectCheck->setChecked(false);
    if (!monitorSettingsRoot.isEmpty()) {
        QSettings monitorSettings(QDir(monitorSettingsRoot).filePath(QStringLiteral("api-monitor-view.ini")), QSettings::IniFormat);
        m_r0InjectCheck->setChecked(monitorSettings.value(QStringLiteral("use_r0_injection"), false).toBool());
    }

    m_pauseEventsCheck = new QCheckBox(QStringLiteral("暂停"), m_sessionPanel);
    m_pauseEventsCheck->setToolTip(QStringLiteral("暂停时停止接收事件，并由 Agent 暂时移除 Hook；恢复时重新安装 Hook。"));

    m_stopButton = new QPushButton(m_sessionPanel);
    configureIconButton(
        m_stopButton,
        QStringLiteral(":/Icon/process_stop.svg"),
        QStringLiteral("停止 WinAPI 监控"));

    m_terminateHookButton = new QPushButton(m_sessionPanel);
    configureIconButton(
        m_terminateHookButton,
        QStringLiteral(":/Icon/process_terminate.svg"),
        QStringLiteral("手动终止目标进程中的 Hook"));

    m_exportButton = new QPushButton(m_sessionPanel);
    configureIconButton(
        m_exportButton,
        QStringLiteral(":/Icon/log_export.svg"),
        QStringLiteral("导出筛选事件为 CSV 或 TSV，包含 A/B 视图的全部列"));

    m_clearEventButton = new QPushButton(m_sessionPanel);
    configureIconButton(
        m_clearEventButton,
        QStringLiteral(":/Icon/log_clear.svg"),
        QStringLiteral("清空当前事件表"));

    sessionButtonLayout->addWidget(m_startButton, 0);
    sessionButtonLayout->addWidget(m_r0InjectCheck, 0);
    sessionButtonLayout->addWidget(m_pauseEventsCheck, 0);
    sessionButtonLayout->addWidget(m_stopButton, 0);
    sessionButtonLayout->addWidget(m_terminateHookButton, 0);

    sessionButtonLayout->addStretch(1);
    ks::ui::NormalizeToolbarRow(sessionButtonLayout);


    m_sessionStatusLabel = new QLabel(QStringLiteral("● 空闲"), m_sessionPanel);
    ks::ui::ApplyStatusRole(m_sessionStatusLabel, ks::ui::StatusRole::Idle);
    m_sessionStatusLabel->setWordWrap(true);
    workspace->results()->addWidget(m_sessionStatusLabel);

    // ---------- 分区 5：事件保留与归档 ----------
    // 文本预算限制界面内存中的事件量；收到的原始包另写入磁盘归档，二者分开显示。
    const ParameterSection archiveSection = createParameterSection(
        workspace,
        QStringLiteral("事件保留与归档"),
        QStringLiteral("限制界面保留的事件量；收到的原始事件另存到磁盘归档"));
    QGroupBox* const archiveGroup = archiveSection.group;
    QVBoxLayout* const archiveLayout = archiveSection.layout;
    m_eventMemoryBudget = new QSpinBox(archiveGroup);
    m_eventMemoryBudget->setRange(16, 65536);
    m_eventMemoryBudget->setSuffix(QStringLiteral(" MiB"));
    m_eventMemoryBudget->setKeyboardTracking(false);
    const QString settingsRoot = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    QSettings archiveSettings(QDir(settingsRoot).filePath(QStringLiteral("api-monitor-view.ini")), QSettings::IniFormat);
    m_eventMemoryBudget->setValue(archiveSettings.value(QStringLiteral("memoryMiB"), 512).toInt());
    m_eventArchive.setMemoryCapacity(static_cast<std::size_t>(m_eventMemoryBudget->value()) * 1024 * 1024);
    archiveSection.form->addField(
        QStringLiteral("文本预算"),
        m_eventMemoryBudget,
        QStringLiteral("事件文本的估算上限，超出后移出最早的事件；默认 512 MiB"));
    // 归档状态与“打开归档目录”是结果和动作，不属于字段，排在表单之后。
    m_diskArchiveStatus = new QLabel(QStringLiteral("归档：等待开始监控"), archiveGroup);
    m_diskArchiveStatus->setWordWrap(true);
    m_diskArchiveStatus->setTextInteractionFlags(Qt::TextSelectableByMouse);
    archiveLayout->addWidget(m_diskArchiveStatus);
    m_openDiskArchiveButton = new QPushButton(QStringLiteral("打开归档目录"), archiveGroup);
    m_openDiskArchiveButton->setEnabled(false);
    archiveLayout->addWidget(m_openDiskArchiveButton, 0, Qt::AlignLeft);
    workspace->parameters()->addWidget(archiveGroup);

    // ---------- 分区 6：Fake Success（折叠） ----------
    // 规则会改变目标程序行为，分区说明写明后果；规则表和增删/启停按钮仍在同一分区。
    const ParameterSection fakeSection = createParameterSection(
        workspace,
        QStringLiteral("Fake Success（命中 API 直接伪返回）"),
        QStringLiteral("命中的调用跳过原 API 并返回指定值，会改变目标程序行为；启动监控时生效"));
    QGroupBox* const fakeSuccessPanel = fakeSection.group;
    QVBoxLayout* const fakeSuccessLayout = fakeSection.layout;

    // 控件按表单阅读顺序创建，键盘 Tab 顺序与显示顺序一致。
    // 返回模板与错误码类型改用命名取值下拉框（选项带说明，只能选列表项）；
    // 错误码值与 32 位栈清理字节改用共享数值输入框（默认十进制，0x 开头按十六进制）。
    // 返回值仍是文本输入：它需要接受 -1 这类按补码写入的负数，共享数值框只接受非负数。
    m_fakeModuleEdit = new QLineEdit(fakeSuccessPanel);
    m_fakeApiEdit = new QLineEdit(fakeSuccessPanel);
    m_fakeReturnTypeCombo = new ks::ui::EnumValueCombo(fakeSuccessPanel);
    m_fakeReturnValueEdit = new QLineEdit(fakeSuccessPanel);
    m_fakeLastErrorKindCombo = new ks::ui::EnumValueCombo(fakeSuccessPanel);
    m_fakeLastErrorValueEdit = new ks::ui::NumericValueEdit(fakeSuccessPanel, 10);
    m_fakeX86StackBytesEdit = new ks::ui::NumericValueEdit(fakeSuccessPanel, 10);
    m_fakeRawFallbackCheck = new QCheckBox(QStringLiteral("Raw 导出也可 Fake（只伪造标量返回值）"), fakeSuccessPanel);

    // 精确匹配规则写在字段释义行里，悬停提示不再重复同一句话。
    m_fakeModuleEdit->setPlaceholderText(QStringLiteral("KernelBase.dll"));
    m_fakeApiEdit->setPlaceholderText(QStringLiteral("CreateFileW"));
    m_fakeReturnValueEdit->setPlaceholderText(QStringLiteral("0 / 1 / 0x0 / 0xFFFFFFFFFFFFFFFF"));
    m_fakeLastErrorValueEdit->setPlaceholderText(QStringLiteral("0 表示 ERROR_SUCCESS"));
    m_fakeReturnValueEdit->setText(QStringLiteral("0"));
    // 错误码值：必填，范围 0～0xFFFFFFFF，默认 0（与“添加规则”时的校验一致）。
    m_fakeLastErrorValueEdit->setRange(0, 0xFFFFFFFFULL);
    m_fakeLastErrorValueEdit->setText(QStringLiteral("0"));
    // 32 位栈清理字节：留空合法（按已知签名计算），填写时范围 0～65532，4 的倍数在添加规则时再检查。
    m_fakeX86StackBytesEdit->setRange(0, 65532);
    m_fakeX86StackBytesEdit->setAllowEmpty(true, 0);
    m_fakeModuleEdit->setStyleSheet(blueInputStyle());
    m_fakeApiEdit->setStyleSheet(blueInputStyle());
    m_fakeReturnValueEdit->setStyleSheet(blueInputStyle());
    m_fakeLastErrorValueEdit->setStyleSheet(blueInputStyle());
    m_fakeX86StackBytesEdit->setStyleSheet(blueInputStyle());
    m_fakeX86StackBytesEdit->setPlaceholderText(QStringLiteral("留空：已知签名自动计算"));
    m_fakeX86StackBytesEdit->setToolTip(QStringLiteral("仅用于 32 位 Fake：留空时使用已知 API 签名；未知导出必须填写。stdcall 填写参数占用的栈字节数，cdecl 填 0；不支持 fastcall 或浮点/结构返回。"));

    // 返回模板：选项数值只是列表序号，写入规则的 INI 令牌仍保存在每个选项的 Qt::UserRole 里，
    // comboCurrentDataText 读取 currentData() 时得到与改造前相同的令牌；选项文字不附数值。
    // addFakeTokenOption：追加一个命名选项，并把 INI 令牌写入该选项的 Qt::UserRole。
    // 输入：combo 目标下拉框；value 选项序号；label/description 中文源文或类型名；token 写入规则的令牌。
    const auto addFakeTokenOption = [](
        ks::ui::EnumValueCombo* const combo,
        const qint64 value,
        const QString& label,
        const QString& description,
        const QString& token)
    {
        combo->addOption(value, label, description);
        combo->setItemData(combo->count() - 1, token, Qt::UserRole);
    };
    m_fakeReturnTypeCombo->setRawInputAllowed(false);
    m_fakeReturnTypeCombo->setValueDisplayRadix(0);
    addFakeTokenOption(m_fakeReturnTypeCombo, 0, QStringLiteral("Scalar / RAX"),
        QStringLiteral("通用整数返回值"), QStringLiteral("scalar"));
    addFakeTokenOption(m_fakeReturnTypeCombo, 1, QStringLiteral("BOOL"),
        QStringLiteral("TRUE/FALSE 类返回值"), QStringLiteral("bool"));
    addFakeTokenOption(m_fakeReturnTypeCombo, 2, QStringLiteral("HANDLE / PVOID"),
        QStringLiteral("句柄或指针类返回值"), QStringLiteral("handle"));
    addFakeTokenOption(m_fakeReturnTypeCombo, 3, QStringLiteral("DWORD / UINT / int"),
        QStringLiteral("32 位整数返回值"), QStringLiteral("dword"));
    addFakeTokenOption(m_fakeReturnTypeCombo, 4, QStringLiteral("NTSTATUS"),
        QStringLiteral("内核状态码返回值"), QStringLiteral("ntstatus"));
    addFakeTokenOption(m_fakeReturnTypeCombo, 5, QStringLiteral("HRESULT"),
        QStringLiteral("COM 结果码返回值"), QStringLiteral("hresult"));
    addFakeTokenOption(m_fakeReturnTypeCombo, 6, QStringLiteral("LSTATUS"),
        QStringLiteral("注册表 API 错误码返回值"), QStringLiteral("lstatus"));
    addFakeTokenOption(m_fakeReturnTypeCombo, 7, QStringLiteral("SOCKET / int (WSA)"),
        QStringLiteral("套接字 API 返回值"), QStringLiteral("socket"));
    m_fakeReturnTypeCombo->setStyleSheet(blueInputStyle());

    // 错误码类型：同样只能选列表项，令牌保存在 Qt::UserRole；默认第一项“不修改 LastError”。
    m_fakeLastErrorKindCombo->setRawInputAllowed(false);
    m_fakeLastErrorKindCombo->setValueDisplayRadix(0);
    addFakeTokenOption(m_fakeLastErrorKindCombo, 0, QStringLiteral("不修改 LastError"),
        QStringLiteral("保留调用前的线程错误码"), QStringLiteral("none"));
    addFakeTokenOption(m_fakeLastErrorKindCombo, 1, QStringLiteral("SetLastError"),
        QStringLiteral("返回前写入 Win32 错误码"), QStringLiteral("win32"));
    addFakeTokenOption(m_fakeLastErrorKindCombo, 2, QStringLiteral("WSASetLastError"),
        QStringLiteral("返回前写入 Winsock 错误码"), QStringLiteral("wsa"));
    m_fakeLastErrorKindCombo->setStyleSheet(blueInputStyle());
    m_fakeRawFallbackCheck->setChecked(false);
    // Fake Raw 开关保留悬停释义，与同区其它复选框一致。
    m_fakeRawFallbackCheck->setToolTip(QStringLiteral("开启后强类型表外的导出也能按规则伪造返回值"));

    // Fake 规则字段：取值格式与范围写进释义，和“添加规则”时的校验保持一致。
    // 错误码值在“不修改”时仍参与校验并写入规则（Agent 不使用），因此保持显示而不隐藏。
    ks::ui::ParameterForm* const fakeForm = fakeSection.form;
    fakeForm->addField(
        QStringLiteral("模块"),
        m_fakeModuleEdit,
        QStringLiteral("精确匹配模块名，需带扩展名"));
    fakeForm->addField(
        QStringLiteral("API"),
        m_fakeApiEdit,
        QStringLiteral("精确匹配导出名，区分 A/W 后缀"));
    fakeForm->addField(
        QStringLiteral("返回模板"),
        m_fakeReturnTypeCombo,
        QStringLiteral("只影响结果显示；只伪造返回值，不写输出参数"));
    // 返回值替代原 API 的结果、直接改变目标程序看到的行为：标签用风险色标出。
    ks::ui::ParameterFieldRow* const fakeReturnValueRow = fakeForm->addField(
        QStringLiteral("返回值"),
        m_fakeReturnValueEdit,
        QStringLiteral("十进制或 0x 十六进制，可填 -1；默认 0"));
    fakeReturnValueRow->setRisky(true);
    fakeForm->addField(
        QStringLiteral("错误码类型"),
        m_fakeLastErrorKindCombo,
        QStringLiteral("返回前写入 Win32 或 WSA 错误码；默认不修改"));
    fakeForm->addField(
        QStringLiteral("错误码值"),
        m_fakeLastErrorValueEdit,
        QStringLiteral("十进制或 0x 十六进制，0 到 0xFFFFFFFF；类型为“不修改”时不使用"));
    fakeForm->addField(
        QStringLiteral("32 位栈清理字节"),
        m_fakeX86StackBytesEdit,
        QStringLiteral("仅 32 位目标使用；留空按已知签名计算，或填 0–65532 内 4 的倍数"));
    fakeForm->addWideField(
        m_fakeRawFallbackCheck,
        QStringLiteral("关闭时只能 Fake 强类型 API；32 位未知导出须填栈清理字节"));

    auto* fakeButtonLayout = new QGridLayout();
    fakeButtonLayout->setContentsMargins(0, 0, 0, 0);
    fakeButtonLayout->setSpacing(6);
    m_fakeAddRuleButton = new QPushButton(QStringLiteral("添加规则"), fakeSuccessPanel);
    m_fakeRemoveRuleButton = new QPushButton(QStringLiteral("删除选中"), fakeSuccessPanel);
    m_fakeApplyRuleButton = new QPushButton(QStringLiteral("应用规则并启动"), fakeSuccessPanel);
    m_fakeStopRuleButton = new QPushButton(QStringLiteral("停止会话"), fakeSuccessPanel);
    // Fake Success 保留解释性文字，用同一套图标区分增删规则与会话启停。
    configureActionIcon(m_fakeAddRuleButton, QStringLiteral(":/Icon/plus.svg"));
    configureActionIcon(m_fakeRemoveRuleButton, QStringLiteral(":/Icon/log_clear.svg"));
    configureActionIcon(m_fakeApplyRuleButton, QStringLiteral(":/Icon/process_start.svg"));
    configureActionIcon(m_fakeStopRuleButton, QStringLiteral(":/Icon/process_stop.svg"));
    m_fakeAddRuleButton->setToolTip(QStringLiteral("把上方输入加入规则表；启动 WinAPI 监控时写入 Agent 配置并生效。"));
    m_fakeRemoveRuleButton->setToolTip(QStringLiteral("删除规则表当前选中的 Fake Success 规则。"));
    m_fakeApplyRuleButton->setToolTip(QStringLiteral("用当前规则表写入配置并启动 WinAPI Agent。若会话已运行，请先停止再应用。"));
    m_fakeStopRuleButton->setToolTip(QStringLiteral("停止当前 WinAPI Agent 会话；Fake Success 不支持运行中热更新。"));
    // 规则动作按两列排列，保留真实确认/停止入口，不压缩成四个挤在一起的按钮。
    fakeButtonLayout->addWidget(m_fakeAddRuleButton, 0, 0);
    fakeButtonLayout->addWidget(m_fakeRemoveRuleButton, 0, 1);
    fakeButtonLayout->addWidget(m_fakeApplyRuleButton, 1, 0);
    fakeButtonLayout->addWidget(m_fakeStopRuleButton, 1, 1);
    for (QPushButton* button : { m_fakeAddRuleButton, m_fakeRemoveRuleButton, m_fakeApplyRuleButton, m_fakeStopRuleButton })
        ks::ui::NormalizeToolbarControl(button);
    fakeSuccessLayout->addLayout(fakeButtonLayout);

    m_fakeRuleTable = new ks::ui::VisibleTableWidget(fakeSuccessPanel);
    // 返回规则是本页配置，添加/删除由本页按钮负责。
    ks::ui::SetTableActionBarMode(m_fakeRuleTable, ks::ui::TableActionBarMode::None);
    m_fakeRuleTable->setColumnCount(FakeRuleColumnCount);
    m_fakeRuleTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_fakeRuleTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_fakeRuleTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_fakeRuleTable->setAlternatingRowColors(true);
    m_fakeRuleTable->setHorizontalHeaderLabels(
        QStringList{
            QStringLiteral("模块"),
            QStringLiteral("API"),
            QStringLiteral("返回模板"),
            QStringLiteral("返回值"),
            QStringLiteral("错误类型"),
            QStringLiteral("错误值"),
            QStringLiteral("32 位栈清理字节")
        });
    m_fakeRuleTable->horizontalHeader()->setSectionResizeMode(FakeRuleColumnModule, QHeaderView::ResizeToContents);
    m_fakeRuleTable->horizontalHeader()->setSectionResizeMode(FakeRuleColumnApi, QHeaderView::ResizeToContents);
    m_fakeRuleTable->horizontalHeader()->setSectionResizeMode(FakeRuleColumnReturnType, QHeaderView::ResizeToContents);
    m_fakeRuleTable->horizontalHeader()->setSectionResizeMode(FakeRuleColumnReturnValue, QHeaderView::ResizeToContents);
    m_fakeRuleTable->horizontalHeader()->setSectionResizeMode(FakeRuleColumnLastErrorKind, QHeaderView::ResizeToContents);
    m_fakeRuleTable->horizontalHeader()->setSectionResizeMode(FakeRuleColumnLastErrorValue, QHeaderView::ResizeToContents);
    m_fakeRuleTable->horizontalHeader()->setSectionResizeMode(FakeRuleColumnX86StackBytes, QHeaderView::Stretch);
    m_fakeRuleTable->setMaximumHeight(170);
    fakeSuccessLayout->addWidget(m_fakeRuleTable, 0);

    m_fakeRuleStatusLabel = new QLabel(QStringLiteral("规则：0 条；启动会话时应用。"), fakeSuccessPanel);
    ks::ui::ApplyStatusRole(m_fakeRuleStatusLabel, ks::ui::StatusRole::Idle);
    fakeSuccessLayout->addWidget(m_fakeRuleStatusLabel, 0);
    fakeSuccessLayout->addStretch(1);

    // 保存折叠分区外层控件：事件右键“用此 API 新建伪造规则”时展开它并滚动到这里。
    m_fakeSuccessSection = ks::ui::FoldParameterSection(fakeSuccessPanel);
    workspace->parameters()->addWidget(m_fakeSuccessSection);

    // 六个分区的标签列在整页对齐，字段起始位置一致；窄栏时各表单自行改为标签在上。
    ks::ui::ParameterForm::alignLabelColumns({
        targetSection.form,
        agentSection.form,
        captureSection.form,
        rawSection.form,
        archiveSection.form,
        fakeSection.form });

    m_filterPanel = new QWidget(this);
    ks::ui::StylePrimaryToolbar(m_filterPanel);
    QHBoxLayout* const filterLayout = new QHBoxLayout(m_filterPanel);
    filterLayout->setContentsMargins(8, 6, 8, 6);
    filterLayout->setSpacing(6);

    m_eventFilterEdit = new QLineEdit(m_filterPanel);
    m_eventFilterEdit->setPlaceholderText(QStringLiteral("过滤 API / 分类 / 结果 / 详情"));
    m_eventFilterEdit->setStyleSheet(blueInputStyle());
    ks::ui::StyleSearchField(m_eventFilterEdit);

    m_eventFilterClearButton = new QPushButton(m_filterPanel);
    configureIconButton(
        m_eventFilterClearButton,
        QStringLiteral(":/Icon/log_cancel_track.svg"),
        QStringLiteral("清空事件过滤条件"));

    m_eventKeepBottomCheck = new QCheckBox(QStringLiteral("保持贴底"), m_filterPanel);
    m_eventKeepBottomCheck->setChecked(true);
    m_eventKeepBottomCheck->setToolTip(QStringLiteral("新事件到来时自动滚动到最底部。"));
    m_showEventDetails = new QCheckBox(QStringLiteral("显示详情"), m_filterPanel);
    m_showEventDetails->setChecked(false);

    // 完整信息流开关：可勾选按钮，默认关、不保存到设置，每次启动都是关；
    // 文字与悬停说明来自共享入口，开启前的风险确认和上限切换在 WinAPIDock.FullStream.cpp。
    m_fullEventStreamButton = new QPushButton(ks::ui::FullEventStreamButtonText(), m_filterPanel);
    m_fullEventStreamButton->setCheckable(true);
    m_fullEventStreamButton->setChecked(false);
    m_fullEventStreamButton->setToolTip(ks::ui::FullEventStreamToolTip());
    m_fullEventStreamButton->setAccessibleName(ks::ui::FullEventStreamButtonText());

    m_eventFilterStatusLabel = new QLabel(QStringLiteral("筛选结果：0 / 0"), m_filterPanel);
    ks::ui::ApplyStatusRole(m_eventFilterStatusLabel, ks::ui::StatusRole::Idle);

    filterLayout->addWidget(m_eventFilterEdit, 1);
    filterLayout->addWidget(m_eventFilterClearButton, 0);
    filterLayout->addWidget(m_eventKeepBottomCheck, 0);
    filterLayout->addWidget(m_showEventDetails, 0);
    filterLayout->addWidget(m_fullEventStreamButton, 0);
    filterLayout->addWidget(m_eventFilterStatusLabel, 0);
    filterLayout->addWidget(m_exportButton);
    filterLayout->addWidget(m_clearEventButton);
    ks::ui::NormalizeToolbarRow(filterLayout);
    // 只连接事件过滤条与结果Tab，不更改参数工作区标题等其它组件之间的间距。
    QWidget* const eventResults = new QWidget(this);
    auto* const eventResultsLayout = new QVBoxLayout(eventResults);
    eventResultsLayout->setContentsMargins(0, 0, 0, 0);
    eventResultsLayout->setSpacing(0);
    eventResultsLayout->addWidget(m_filterPanel);
    workspace->results()->addWidget(eventResults, 1);

    m_eventTable = new ks::ui::TableActionTableView(this);
    // 逐页引导目标：API 事件表
    m_eventTable->setProperty("ks_tour_target", QStringLiteral("ks_winapi_event_table"));
    m_eventModel = new WinAPIEventTableModel(m_eventTable);
    m_eventProxy = new WinAPIEventFilterModel(m_eventTable);
    m_eventProxy->setSourceModel(m_eventModel);
    m_eventTable->setModel(m_eventProxy);
    m_eventTable->setProperty("ks_i18n_preserve_model_data", true);
    ks::ui::SetTableActionBarMode(m_eventTable, ks::ui::TableActionBarMode::Full);
    m_eventTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_eventTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_eventTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_eventTable->setAlternatingRowColors(true);
    ks::ui::InstallThemeItemForegroundDelegate(m_eventTable);
    m_eventTable->setContextMenuPolicy(Qt::CustomContextMenu);
    m_eventTable->setWordWrap(false);
    m_eventTable->verticalHeader()->setSectionResizeMode(QHeaderView::Fixed);
    m_eventTable->verticalHeader()->setDefaultSectionSize(22);
    m_eventTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    // The event table has well-defined columns; sampling empty rows compresses B to unreadable widths.
    ks::ui::SetTableColumnAutoFitEnabled(m_eventTable, false);
    m_eventTable->setColumnWidth(EventColumnTime100ns,
        m_eventTable->fontMetrics().horizontalAdvance(QStringLiteral("00:00:00.000")) + 24);
    m_eventTable->setColumnWidth(EventColumnCategory, 72);
    m_eventTable->setColumnWidth(EventColumnApi, 190);
    m_eventTable->setColumnWidth(EventColumnResult, 100);
    m_eventTable->setColumnWidth(EventColumnPidTid, 112);
    m_eventTable->setColumnWidth(EventColumnDetail, 440);
    const auto widthFor = [this](const QString& sample) { return m_eventTable->fontMetrics().horizontalAdvance(sample) + 28; };
    m_eventTable->setColumnWidth(ks::monitor::Pid, widthFor(QStringLiteral("4294967295")));
    m_eventTable->setColumnWidth(ks::monitor::Tid, widthFor(QStringLiteral("4294967295")));
    m_eventTable->setColumnWidth(ks::monitor::Duration, widthFor(QStringLiteral("99999.9999 ms")));
    m_eventTable->setColumnWidth(ks::monitor::CallerModule, widthFor(QStringLiteral("combase.dll [snapshot]")));
    m_eventTable->setColumnWidth(ks::monitor::CallerAddress, widthFor(QStringLiteral("0xFFFFFFFFFFFFFFFF")));
    m_eventTable->setColumnWidth(ks::monitor::MemoryKind, widthFor(QStringLiteral("uncommitted [snapshot]")));
    m_eventTable->setColumnWidth(ks::monitor::CaptureKind, widthFor(QStringLiteral("采集方式")));
    m_eventTable->setAutoFillBackground(false);
    m_eventTable->setAttribute(Qt::WA_StyledBackground, true);
    if (m_eventTable->viewport() != nullptr)
    {
        m_eventTable->viewport()->setAutoFillBackground(false);
        m_eventTable->viewport()->setAttribute(Qt::WA_StyledBackground, true);
    }
    m_resultTabs = new QTabWidget(this);
    ks::ui::StyleJoinedResultTabs(m_resultTabs, m_filterPanel);
    auto* eventPage = new QWidget(m_resultTabs);
    auto* eventPageLayout = new QVBoxLayout(eventPage);
    eventPageLayout->setContentsMargins(0, 0, 0, 0); eventPageLayout->setSpacing(6);
    m_apiTimeline = new WinAPIEventTimeline(eventPage, m_eventModel, m_eventProxy, m_eventTable, m_eventKeepBottomCheck);
    eventPageLayout->addWidget(m_apiTimeline);
    auto* eventSplitter = new QSplitter(Qt::Vertical, eventPage);
    eventSplitter->addWidget(m_eventTable);
    auto* detailPane = new QWidget(eventSplitter);
    auto* detailLayout = new QVBoxLayout(detailPane);
    detailLayout->setContentsMargins(0, 0, 0, 0); detailLayout->setSpacing(6);
    auto* detailActions = new QWidget(detailPane);
    auto* detailActionsLayout = new QHBoxLayout(detailActions);
    detailActionsLayout->setContentsMargins(0, 0, 0, 0);
    m_eventDetails = new ks::ui::StructuredFieldView(detailActions);
    m_eventDetails->setDocumentOnly();
    if (auto* search = m_eventDetails->findChild<QLineEdit*>()) search->hide();
    detailActionsLayout->addWidget(m_eventDetails);
    detailActions->setMaximumHeight(m_eventDetails->fontMetrics().height() + 24);
    detailLayout->addWidget(detailActions, 0);
    auto* detailColumns = new QSplitter(Qt::Horizontal, detailPane);
    detailColumns->setChildrenCollapsible(false);
    const auto makeFields = [detailColumns](const QString& title) {
        auto* pane = new QWidget(detailColumns);
        pane->setMinimumWidth(0); pane->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Expanding);
        auto* column = new QVBoxLayout(pane); column->setContentsMargins(0, 0, 0, 0); column->setSpacing(4);
        column->addWidget(new QLabel(title, pane));
        auto* tree = new QTreeWidget(pane);
        tree->setColumnCount(2); tree->setHeaderLabels({QStringLiteral("名称"), QStringLiteral("值")});
        tree->setRootIsDecorated(false); tree->setAlternatingRowColors(true);
        tree->setMinimumWidth(0); tree->header()->setSectionResizeMode(0, QHeaderView::Interactive);
        tree->header()->setSectionResizeMode(1, QHeaderView::Stretch);
        tree->setColumnWidth(0, tree->fontMetrics().horizontalAdvance(QStringLiteral("调用者模块")) + 64);
        ks::ui::ApplyTablePresentation(tree);
        column->addWidget(tree, 1);
        return tree;
    };
    m_eventProperties = makeFields(QStringLiteral("属性"));
    m_eventParameters = makeFields(QStringLiteral("参数"));
    auto* hexPane = new QWidget(detailColumns);
    hexPane->setMinimumWidth(0); hexPane->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Expanding);
    auto* hexLayout = new QVBoxLayout(hexPane); hexLayout->setContentsMargins(0, 0, 0, 0); hexLayout->setSpacing(4);
    hexLayout->addWidget(new QLabel(QStringLiteral("未分配 HEX / ASCII"), hexPane));
    m_eventHex = new ks::ui::HexView(hexPane);
    m_eventHex->setEditable(false); m_eventHex->setInspectorVisible(false);
    m_eventHex->setBytesPerRow(8);
    m_eventHex->setStatusBarVisible(false); m_eventHex->setMinimumWidth(0);
    hexLayout->addWidget(m_eventHex, 1);
    detailColumns->setStretchFactor(0, 4); detailColumns->setStretchFactor(1, 4); detailColumns->setStretchFactor(2, 3);
    detailColumns->setSizes({420, 420, 340});
    detailLayout->addWidget(detailColumns, 1);
    eventSplitter->addWidget(detailPane);
    eventPageLayout->addWidget(eventSplitter, 1);
    m_parameterEditor = new WinAPIParameterEditor(eventPage);
    m_parameterEditor->hide(); eventPageLayout->addWidget(m_parameterEditor);
    m_eventDetailHost = ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_eventTable, m_eventDetails, eventPage, eventSplitter, m_eventTable, detailPane);
    if (m_eventDetailHost) m_eventDetailHost->setBottomDetailWeight(450);
    // The detail checkbox remains independent of the two column presets.
    auto* viewA = new QToolButton(m_filterPanel); viewA->setText(QStringLiteral("A")); viewA->setCheckable(true);
    auto* viewB = new QToolButton(m_filterPanel); viewB->setText(QStringLiteral("B")); viewB->setCheckable(true);
    viewA->setToolTip(QStringLiteral("调用视图")); viewB->setToolTip(QStringLiteral("来源视图"));
    ks::ui::NormalizeToolbarControl(viewA); ks::ui::NormalizeToolbarControl(viewB);
    auto* columnModes = new QHBoxLayout(); columnModes->setContentsMargins(0, 0, 0, 0); columnModes->setSpacing(0);
    columnModes->addWidget(viewA); columnModes->addWidget(viewB);
    filterLayout->insertLayout(filterLayout->indexOf(m_eventFilterStatusLabel), columnModes);
    ks::ui::InstallSegmentedButtons(columnModes, {viewA, viewB});
    const auto applyColumns = [this, viewA, viewB](bool sourceView) {
        const QSet<int> common{ks::monitor::Time, ks::monitor::Api,
            ks::monitor::Pid, ks::monitor::Tid};
        const QSet<int> calls{ks::monitor::Sequence, ks::monitor::Module, ks::monitor::Summary, ks::monitor::ReturnValue, ks::monitor::Status,
            ks::monitor::ProcessName};
        const QSet<int> origins{ks::monitor::CallerModule, ks::monitor::CallerAddress, ks::monitor::MemoryKind,
            ks::monitor::Duration, ks::monitor::CaptureKind};
        for (int column = 0; column < EventColumnCount; ++column) {
            if (column == EventColumnDetail) continue;
            m_eventTable->setColumnHidden(column, !common.contains(column)
                && !(sourceView ? origins : calls).contains(column));
        }
        m_eventTable->setColumnHidden(EventColumnDetail, !m_showEventDetails->isChecked());
        viewA->setChecked(!sourceView); viewB->setChecked(sourceView);
    };
    connect(viewA, &QToolButton::clicked, this, [applyColumns]() { applyColumns(false); });
    connect(viewB, &QToolButton::clicked, this, [applyColumns]() { applyColumns(true); });
    auto* eventHeader = m_eventTable->horizontalHeader();
    eventHeader->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(eventHeader, &QHeaderView::customContextMenuRequested, this, [this, eventHeader, viewA, viewB](const QPoint& point) {
        QMenu menu(this); menu.setStyleSheet(KswordTheme::ContextMenuStyle());
        for (int column = 0; column < EventColumnCount; ++column) {
            auto* action = menu.addAction(m_eventModel->headerData(column, Qt::Horizontal).toString());
            action->setCheckable(true); action->setChecked(!m_eventTable->isColumnHidden(column)); action->setData(column);
        }
        if (auto* action = menu.exec(eventHeader->mapToGlobal(point))) {
            const int column = action->data().toInt();
            if (column == EventColumnDetail) m_showEventDetails->setChecked(action->isChecked());
            else { m_eventTable->setColumnHidden(column, !action->isChecked()); viewA->setChecked(false); viewB->setChecked(false); }
        }
    });
    applyColumns(false);
    ks::monitor::AddMonitorNavigationTab(m_resultTabs, eventPage, QStringLiteral("winapi-events"));
    QWidget* coveragePanel = new QWidget(m_resultTabs);
    auto* coverageLayout = new QVBoxLayout(coveragePanel);
    auto* coverageFilterLayout = new QHBoxLayout();
    m_coveragePidCombo = new QComboBox(coveragePanel);
    ks::ui::StylePrimaryCombo(m_coveragePidCombo);
    m_coveragePidCombo->setToolTip(QStringLiteral("选择覆盖快照的进程 PID"));
    m_coverageFilterEdit = new QLineEdit(coveragePanel);
    m_coverageFilterEdit->setPlaceholderText(QStringLiteral("筛选 API / Hook 类型 / 覆盖状态 / 原因"));
    m_coverageFilterEdit->setStyleSheet(blueInputStyle());
    ks::ui::StyleSearchField(m_coverageFilterEdit);
    coverageFilterLayout->addWidget(m_coveragePidCombo);
    coverageFilterLayout->addWidget(m_coverageFilterEdit, 1);
    ks::ui::NormalizeToolbarRow(coverageFilterLayout);
    coverageLayout->addLayout(coverageFilterLayout);
    m_coverageStatusLabel = new QLabel(QStringLiteral("覆盖快照：等待 Agent 完整快照"), coveragePanel);
    coverageLayout->addWidget(m_coverageStatusLabel);
    auto* coverageBoundary = new QLabel(QStringLiteral("覆盖边界：任意 COM 方法、直接系统调用、启动监控前的调用及未识别的原生异步完成路径。Raw 仅采集入口。"), coveragePanel);
    coverageBoundary->setWordWrap(true);
    coverageLayout->addWidget(coverageBoundary);
    m_coverageTable = new ks::ui::TableActionTableView(coveragePanel);
    // 逐页引导目标：API 覆盖表
    m_coverageTable->setProperty("ks_tour_target", QStringLiteral("ks_winapi_coverage_table"));
    // API 覆盖为辅助能力快照，紧凑导出可保留原始状态。
    ks::ui::SetTableActionBarMode(m_coverageTable, ks::ui::TableActionBarMode::Compact);
    initializeCoverageTable();
    m_coverageTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_coverageTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_coverageTable->setAlternatingRowColors(true);
    m_coverageTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_coverageTable->horizontalHeader()->setStretchLastSection(true);
    m_coverageTable->setColumnWidth(3, 240);
    m_coverageTable->setColumnWidth(4, 120);
    m_coverageTable->setColumnWidth(5, 140);
    auto* coverageSplitter = new QSplitter(Qt::Vertical, coveragePanel);
    coverageSplitter->addWidget(m_coverageTable);
    coverageSplitter->addWidget(createEventRulesPanel(coverageSplitter));
    coverageSplitter->setStretchFactor(0, 2); coverageSplitter->setStretchFactor(1, 1);
    coverageLayout->addWidget(coverageSplitter, 1);
    ks::monitor::AddMonitorNavigationTab(m_resultTabs, coveragePanel, QStringLiteral("winapi-coverage"));
    eventResultsLayout->addWidget(m_resultTabs, 1);
    workspace->finish();

    // 参数已有统一输入面，结果工具行只登记明确动作，避免套第二层高亮配置底板。
    for (QPushButton* button : {m_processRefreshButton, m_browseAgentDllButton,
        m_stopButton, m_exportButton, m_clearEventButton, m_eventFilterClearButton, m_fullEventStreamButton,
        m_fakeAddRuleButton, m_fakeRemoveRuleButton, m_fakeStopRuleButton})
    {
        ks::ui::ApplyFlatButtonTheme(button, ks::ui::FlatButtonTone::Neutral,
            ks::ui::FlatButtonAppearance::Solid);
    }
    for (QPushButton* button : {m_startButton, m_fakeApplyRuleButton})
    {
        ks::ui::ApplyFlatButtonTheme(button, ks::ui::FlatButtonTone::Accent,
            ks::ui::FlatButtonAppearance::Solid);
    }
    ks::ui::ApplyFlatButtonTheme(m_terminateHookButton, ks::ui::FlatButtonTone::Danger,
        ks::ui::FlatButtonAppearance::Solid);
    connect(m_resultTabs, &QTabWidget::currentChanged, this, [this](int index) { if (index == 1 && m_coverageDirty) updateCoverageView(); });
    connect(m_coveragePidCombo, &QComboBox::currentIndexChanged, this, [this]() { updateCoverageView(); });
    connect(m_coverageFilterEdit, &QLineEdit::textChanged, this, [this]() { updateCoverageView(); });

    m_uiFlushTimer = new QTimer(this);
    m_uiFlushTimer->setInterval(120);


}
