#include "ProcessCreatePage.h"

#include "ProcessCreateFlagCatalog.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/CodeTextEdit.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/FlagMaskEditor.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/NumericValueEdit.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ProcessSelector.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QCheckBox>
#include <QDateTime>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QVBoxLayout>

#include <limits>
#include <utility>

// ============================================================
// ProcessCreatePage.cpp
// 作用：创建进程页的骨架与常用分区（启动方式与标志、程序与参数、令牌来源、窗口与控制台），
//       以及结果区（结论摘要、进度行、结果日志）和结果相关的公开接口。
// 低频分区见 ProcessCreatePage.Advanced.cpp；字段显隐与请求读取见 ProcessCreatePage.Request.cpp。
// ============================================================

namespace
{
    // kParameterColumnMinimumWidth：两列参数分区每列的最小正文宽度（逻辑像素）。
    constexpr int kParameterColumnMinimumWidth = 320;
    // kResultLogMinimumHeight：结果日志的最小高度，保证至少能看到几行返回信息。
    constexpr int kResultLogMinimumHeight = 140;
    // kEnvironmentEditorHeight：环境变量编辑框的固定高度，约 3~4 行。
    constexpr int kEnvironmentEditorHeight = 72;
    // kUInt32Maximum：32 位无符号字段允许的最大值。
    constexpr quint64 kUInt32Maximum = std::numeric_limits<std::uint32_t>::max();

    // createBrowseButton 作用：创建与输入框同高的“浏览”纯图标按钮。
    // 调用方式：createBrowseButton(parent, QStringLiteral("浏览选择可执行文件"))。
    // 传入：parent 父控件；toolTip 悬停说明源文。传出：已接入共享按钮主题与图标尺寸的按钮。
    QPushButton* createBrowseButton(QWidget* const parent, const QString& toolTip)
    {
        auto* button = new QPushButton(QIcon(QStringLiteral(":/Icon/process_open_folder.svg")), QString(), parent);
        button->setToolTip(toolTip);
        // 纯图标动作：先套共享紧凑尺寸，再交给工具行几何与输入框同高。
        KswordTheme::ApplyCompactIconButtonMetrics(button);
        button->setProperty("ksword_toolbar_icon_only", true);
        ks::ui::ApplyFlatButtonTheme(button, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
        ks::ui::NormalizeToolbarControl(button);
        return button;
    }
}

ProcessCreatePage::ProcessCreatePage(QWidget* const parent)
    : QWidget(parent)
{
    // 1) 页根：四边留白由外层 Tab 框架统一提供，页内不再叠加外围间距。
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(0, 0, 0, 0);
    rootLayout->setSpacing(0);
    m_workspace = new ks::ui::ParameterWorkspace(this, 600);
    m_workspace->useWideParameterLayout(60);
    rootLayout->addWidget(m_workspace);

    // 2) 常用分区：启动方式、程序参数、令牌来源与窗口外观。
    QGroupBox* modeSection = buildModeSection();
    QGroupBox* programSection = buildProgramSection();
    QGroupBox* tokenSourceSection = buildTokenSourceSection();
    m_tokenSourceSection = tokenSourceSection;
    QGroupBox* windowSection = buildWindowSection();

    // 3) 低频分区默认折叠：令牌特权、安全属性与输出结构初值；
    //    高级启动信息（STARTUPINFOW 结构大小、保留字段与标准句柄）保留折叠入口但默认展开，字段常显。
    m_tokenPrivilegeGroup = buildTokenPrivilegeSection();
    m_tokenPrivilegeSection = ks::ui::FoldParameterSection(m_tokenPrivilegeGroup);
    QGroupBox* advancedStartupGroup = buildAdvancedStartupSection();
    m_advancedStartupSection = ks::ui::FoldParameterSection(advancedStartupGroup, true);
    ks::ui::SetFoldParameterSectionSummary(advancedStartupGroup, QStringLiteral("通常保持默认"));
    m_securityGroup = buildSecuritySection();
    QWidget* securitySection = ks::ui::FoldParameterSection(m_securityGroup);
    m_processInfoGroup = buildProcessInfoSection();
    QWidget* processInfoSection = ks::ui::FoldParameterSection(m_processInfoGroup);
    ks::ui::SetFoldParameterSectionSummary(m_processInfoGroup, QStringLiteral("通常无需修改"));

    // 4) 按阅读顺序加入参数区，再在宽屏拆成两列；窄屏按原顺序回到单列。
    QVBoxLayout* contentLayout = m_workspace->parameters();
    contentLayout->addWidget(modeSection);
    contentLayout->addWidget(programSection);
    contentLayout->addWidget(tokenSourceSection);
    contentLayout->addWidget(m_tokenPrivilegeSection);
    contentLayout->addWidget(windowSection);
    contentLayout->addWidget(m_advancedStartupSection);
    contentLayout->addWidget(securitySection);
    contentLayout->addWidget(processInfoSection);
    ks::ui::ArrangeParameterColumns(
        contentLayout,
        { modeSection, programSection, tokenSourceSection, m_tokenPrivilegeSection },
        { windowSection, m_advancedStartupSection, securitySection, processInfoSection },
        kParameterColumnMinimumWidth);

    // 5) 固定执行区与结果区，最后统一补齐参数区输入的主题与行高。
    buildResultArea();
    m_workspace->finish();

    // 6) 接好显隐联动后按默认值同步一次，与当前模式无关的字段直接隐藏。
    connectApplicability();
    syncApplicability();
    updateTokenPrivilegeSummary();
}

void ProcessCreatePage::setLaunchHandler(std::function<void()> handler)
{
    m_launchHandler = std::move(handler);
}

void ProcessCreatePage::setApplyTokenHandler(std::function<void()> handler)
{
    m_applyTokenHandler = std::move(handler);
}

QPushButton* ProcessCreatePage::launchButton() const
{
    return m_launchButton;
}

QGroupBox* ProcessCreatePage::createSection(
    const QString& title,
    const QString& description,
    ks::ui::ParameterForm** const formOut)
{
    // 分区 = 标题 + 一行用途说明 + 字段表单；表单自身不留外边距，由分区统一负责。
    auto* group = new QGroupBox(title, m_workspace);
    auto* groupLayout = new QVBoxLayout(group);
    auto* form = new ks::ui::ParameterForm(group);
    groupLayout->addWidget(form);
    ks::ui::StyleParameterSection(group);
    ks::ui::SetParameterSectionDescription(group, description);
    if (formOut != nullptr)
    {
        *formOut = form;
    }
    return group;
}

ks::ui::NumericValueEdit* ProcessCreatePage::createNumberEdit(
    QWidget* const parent,
    const quint64 maximum,
    const QString& placeholder)
{
    // 默认十进制、0x 开头按十六进制，与旧页面的解析规则一致；留空等于 0。
    auto* edit = new ks::ui::NumericValueEdit(parent, 10);
    edit->setRange(0, maximum);
    edit->setAllowEmpty(true, 0);
    if (!placeholder.isEmpty())
    {
        // 页面自带占位文字时，把进制规则写进悬停提示，避免用户不知道按哪种进制解析。
        edit->setPlaceholderText(placeholder);
        edit->setToolTip(QStringLiteral("十进制，0x 开头按十六进制"));
    }
    return edit;
}

QGroupBox* ProcessCreatePage::buildModeSection()
{
    ks::ui::ParameterForm* form = nullptr;
    QGroupBox* group = createSection(
        QStringLiteral("启动方式与标志"),
        QStringLiteral("选择创建方式，并决定新进程以什么状态启动"),
        &form);

    // 1) 创建方式：只能从列表选择；说明行跟随当前选项。
    m_methodCombo = new ks::ui::EnumValueCombo(form);
    // 逐页引导目标：创建方式下拉框。
    m_methodCombo->setProperty("ks_tour_target", QStringLiteral("ks_process_create_method"));
    m_methodCombo->setRawInputAllowed(false);
    m_methodCombo->setValueDisplayRadix(0);
    m_methodCombo->setOptions(process_create_catalog::CreateMethodOptions());
    m_methodCombo->setValue(0);
    form->addField(QStringLiteral("创建方式"), m_methodCombo);

    // 2) 创建标志：位标志勾选与原始十六进制值双向同步。
    //    原始值框按十六进制解析（旧页面按十进制），说明行写明进制，避免按十进制输入得到错误的位。
    m_creationFlagsEditor = new ks::ui::FlagMaskEditor(form);
    m_creationFlagsEditor->setFlags(process_create_catalog::CreationFlagOptions());
    m_creationFlagsEditor->setValue(0);
    ks::ui::ParameterFieldRow* flagsRow = form->addField(
        QStringLiteral("创建标志"),
        m_creationFlagsEditor,
        QStringLiteral("控制挂起、新控制台和优先级等；原始值按十六进制"));
    flagsRow->setToolTip(QStringLiteral("dwCreationFlags"));

    // 3) 句柄继承：对应 bInheritHandles。
    m_inheritHandleCheck = new QCheckBox(QStringLiteral("继承可继承句柄"), form);
    m_inheritHandleCheck->setToolTip(QStringLiteral("bInheritHandles"));
    form->addWideField(m_inheritHandleCheck, QStringLiteral("子进程可直接使用当前进程中可继承的句柄"));
    return group;
}

QGroupBox* ProcessCreatePage::buildProgramSection()
{
    ks::ui::ParameterForm* form = nullptr;
    QGroupBox* group = createSection(
        QStringLiteral("程序与参数"),
        QStringLiteral("要启动的程序、命令行和运行环境，未勾选的项不传"),
        &form);
    // 逐页引导目标：“程序与参数”分区。
    group->setProperty("ks_tour_target", QStringLiteral("ks_process_create_program"));

    // 1) 程序路径：勾选后才显示路径行；路径行由输入框和浏览按钮组成。
    m_useApplicationNameCheck = new QCheckBox(QStringLiteral("指定程序路径"), form);
    m_useApplicationNameCheck->setToolTip(QStringLiteral("lpApplicationName"));
    form->addWideField(m_useApplicationNameCheck, QStringLiteral("不勾选时由命令行第一段决定程序"));
    m_applicationNameEdit = new QLineEdit(form);
    m_applicationNameEdit->setPlaceholderText(QStringLiteral("可执行文件完整路径"));
    m_applicationBrowseButton = createBrowseButton(form, QStringLiteral("浏览选择可执行文件"));
    m_applicationNameRow = form->addField(
        QStringLiteral("程序路径"),
        ks::ui::ParameterForm::combineFields({ m_applicationNameEdit, m_applicationBrowseButton }, 0, form));

    // 2) 命令行：完整命令行，系统可能就地修改。
    m_useCommandLineCheck = new QCheckBox(QStringLiteral("指定命令行"), form);
    m_useCommandLineCheck->setToolTip(QStringLiteral("lpCommandLine"));
    form->addWideField(m_useCommandLineCheck);
    m_commandLineEdit = new QLineEdit(form);
    m_commandLineEdit->setPlaceholderText(QStringLiteral("例如: \"C:\\Windows\\System32\\notepad.exe\" C:\\test.txt"));
    m_commandLineRow = form->addField(
        QStringLiteral("命令行"),
        m_commandLineEdit,
        QStringLiteral("程序路径含空格时用引号包住"));

    // 3) 工作目录：勾选后才显示；留空时与 KSword 当前目录相同。
    m_useCurrentDirectoryCheck = new QCheckBox(QStringLiteral("指定工作目录"), form);
    m_useCurrentDirectoryCheck->setToolTip(QStringLiteral("lpCurrentDirectory"));
    form->addWideField(m_useCurrentDirectoryCheck);
    m_currentDirectoryEdit = new QLineEdit(form);
    m_currentDirectoryEdit->setPlaceholderText(QStringLiteral("留空则与 KSword 当前目录相同"));
    m_currentDirectoryBrowseButton = createBrowseButton(form, QStringLiteral("浏览选择工作目录"));
    m_currentDirectoryRow = form->addField(
        QStringLiteral("工作目录"),
        ks::ui::ParameterForm::combineFields({ m_currentDirectoryEdit, m_currentDirectoryBrowseButton }, 0, form),
        QStringLiteral("子进程启动时的当前目录"));

    // 4) 环境变量：每行一个“名称=值”；填写后子进程只得到这些变量。
    m_useEnvironmentCheck = new QCheckBox(QStringLiteral("自定义环境变量"), form);
    m_useEnvironmentCheck->setToolTip(QStringLiteral("lpEnvironment"));
    form->addWideField(m_useEnvironmentCheck);
    auto* environmentEditor = new CodeTextEdit(form);
    environmentEditor->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
    environmentEditor->setLineNumbersVisible(false);
    environmentEditor->setCompactMode(true);
    environmentEditor->setFixedHeight(kEnvironmentEditorHeight);
    environmentEditor->setPlaceholderText(QStringLiteral("每行一个 名称=值"));
    m_environmentEditor = environmentEditor;
    m_environmentRow = form->addField(
        QStringLiteral("环境变量"),
        m_environmentEditor,
        QStringLiteral("填写后子进程只得到这些变量；留空则继承当前环境"));
    m_environmentUnicodeCheck = new QCheckBox(QStringLiteral("按 Unicode 传递环境块"), form);
    m_environmentUnicodeCheck->setToolTip(QStringLiteral("CREATE_UNICODE_ENVIRONMENT"));
    m_environmentUnicodeCheck->setChecked(true);
    m_environmentUnicodeRow = form->addWideField(
        m_environmentUnicodeCheck,
        QStringLiteral("取消时按系统代码页传递"));
    return group;
}

QGroupBox* ProcessCreatePage::buildTokenSourceSection()
{
    ks::ui::ParameterForm* form = nullptr;
    QGroupBox* group = createSection(
        QStringLiteral("令牌来源"),
        QStringLiteral("从指定进程取得令牌，用它的身份启动新进程"),
        &form);

    // 1) 来源进程 PID：使用共享进程选择器；仍可直接输入十进制 PID 或 0x 前缀值。
    m_tokenSourceProcessSelector = new ks::ui::ProcessSelector(form);
    m_tokenSourceProcessSelector->setObjectName(QStringLiteral("process_create_token_source_selector"));
    if (QComboBox* const sourcePidCombo = m_tokenSourceProcessSelector->comboBox())
    {
        sourcePidCombo->setObjectName(QStringLiteral("process_create_token_source_pid"));
        sourcePidCombo->setToolTip(ks::i18n::sourceText(
            QStringLiteral("令牌来源进程，可从列表选择或直接输入 PID")));
        if (sourcePidCombo->lineEdit() != nullptr)
        {
            sourcePidCombo->lineEdit()->setPlaceholderText(
                ks::i18n::sourceText(QStringLiteral("选择进程或输入 PID")));
        }
    }
    form->addField(
        QStringLiteral("来源进程 PID"),
        m_tokenSourceProcessSelector,
        QStringLiteral("需要有权限打开该进程的令牌"));

    // 2) 令牌访问权限：位标志勾选；0 时由后端使用默认访问掩码。
    m_tokenAccessEditor = new ks::ui::FlagMaskEditor(form);
    m_tokenAccessEditor->setFlags(process_create_catalog::TokenAccessOptions());
    m_tokenAccessEditor->setValue(process_create_catalog::kDefaultTokenDesiredAccess);
    ks::ui::ParameterFieldRow* accessRow = form->addField(
        QStringLiteral("令牌访问权限"),
        m_tokenAccessEditor,
        QStringLiteral("打开令牌时申请的权限；原始值按十六进制，0 表示使用默认值"));
    accessRow->setToolTip(QStringLiteral("DesiredAccess"));

    // 3) 主令牌：模拟令牌不能直接用于创建进程，通常保持勾选。
    m_tokenDuplicatePrimaryCheck = new QCheckBox(QStringLiteral("先复制为主令牌"), form);
    m_tokenDuplicatePrimaryCheck->setToolTip(QStringLiteral("DuplicateTokenEx(TokenPrimary)"));
    m_tokenDuplicatePrimaryCheck->setChecked(true);
    form->addWideField(m_tokenDuplicatePrimaryCheck, QStringLiteral("通常保持勾选"));
    return group;
}

QGroupBox* ProcessCreatePage::buildWindowSection()
{
    ks::ui::ParameterForm* form = nullptr;
    QGroupBox* group = createSection(
        QStringLiteral("窗口与控制台"),
        QStringLiteral("主窗口和控制台的外观，勾选启动标志后显示对应字段"),
        &form);

    // 1) 自定义启动信息：取消时后端使用系统默认的启动信息。
    m_useStartupInfoCheck = new QCheckBox(QStringLiteral("自定义启动信息"), form);
    m_useStartupInfoCheck->setToolTip(QStringLiteral("lpStartupInfo"));
    m_useStartupInfoCheck->setChecked(true);
    form->addWideField(m_useStartupInfoCheck, QStringLiteral("取消时使用系统默认的启动信息"));

    // 2) 启动标志：决定下方哪些窗口字段生效并显示。
    m_startupFlagsEditor = new ks::ui::FlagMaskEditor(form);
    m_startupFlagsEditor->setFlags(process_create_catalog::StartupFlagOptions());
    m_startupFlagsEditor->setValue(0);
    m_startupFlagsRow = form->addField(
        QStringLiteral("启动标志"),
        m_startupFlagsEditor,
        QStringLiteral("决定下面哪些窗口字段生效；原始值按十六进制"));
    m_startupFlagsRow->setToolTip(QStringLiteral("STARTUPINFO.dwFlags"));

    // 3) 显示方式：命名取值，仍接受 0~65535 的原始数字；说明行跟随当前选项。
    m_showWindowCombo = new ks::ui::EnumValueCombo(form);
    m_showWindowCombo->setOptions(process_create_catalog::ShowWindowOptions());
    m_showWindowCombo->setRawRange(0, 0xFFFF);
    m_showWindowCombo->setValueDisplayRadix(10);
    m_showWindowCombo->setValue(0);
    m_showWindowRow = form->addField(QStringLiteral("显示方式"), m_showWindowCombo);
    m_showWindowRow->setToolTip(QStringLiteral("wShowWindow"));

    // 4) 标题与桌面：不受启动标志控制，自定义启动信息时始终可填。
    m_titleEdit = new QLineEdit(form);
    m_titleRow = form->addField(
        QStringLiteral("窗口标题"),
        m_titleEdit,
        QStringLiteral("控制台窗口标题，留空使用程序名"));
    m_titleRow->setToolTip(QStringLiteral("lpTitle"));
    m_desktopEdit = new QLineEdit(form);
    m_desktopEdit->setPlaceholderText(QStringLiteral("winsta0\\default"));
    m_desktopRow = form->addField(
        QStringLiteral("目标桌面"),
        m_desktopEdit,
        QStringLiteral("留空则在当前桌面启动"));
    m_desktopRow->setToolTip(QStringLiteral("lpDesktop"));

    // 5) 位置与大小：成对字段排在一行，单位为像素。
    m_xEdit = createNumberEdit(form, kUInt32Maximum, QStringLiteral("X"));
    m_yEdit = createNumberEdit(form, kUInt32Maximum, QStringLiteral("Y"));
    m_positionRow = form->addField(
        QStringLiteral("窗口位置"),
        ks::ui::ParameterForm::combineFields({ m_xEdit, m_yEdit }, -1, form),
        QStringLiteral("左上角坐标，单位为像素"));
    m_xSizeEdit = createNumberEdit(form, kUInt32Maximum, QStringLiteral("宽度"));
    m_ySizeEdit = createNumberEdit(form, kUInt32Maximum, QStringLiteral("高度"));
    m_sizeRow = form->addField(
        QStringLiteral("窗口大小"),
        ks::ui::ParameterForm::combineFields({ m_xSizeEdit, m_ySizeEdit }, -1, form),
        QStringLiteral("单位为像素"));

    // 6) 控制台缓冲区与颜色：只对控制台程序有意义。
    m_xCountCharsEdit = createNumberEdit(form, kUInt32Maximum, QStringLiteral("宽度"));
    m_yCountCharsEdit = createNumberEdit(form, kUInt32Maximum, QStringLiteral("高度"));
    m_countCharsRow = form->addField(
        QStringLiteral("控制台缓冲区"),
        ks::ui::ParameterForm::combineFields({ m_xCountCharsEdit, m_yCountCharsEdit }, -1, form),
        QStringLiteral("按字符计的宽度和高度"));
    m_fillAttributeEditor = new ks::ui::FlagMaskEditor(form);
    m_fillAttributeEditor->setFlags(process_create_catalog::ConsoleFillOptions());
    m_fillAttributeEditor->setValue(0);
    m_fillAttributeRow = form->addField(
        QStringLiteral("控制台颜色"),
        m_fillAttributeEditor,
        QStringLiteral("前景色和背景色可分别组合；原始值按十六进制"));
    m_fillAttributeRow->setToolTip(QStringLiteral("dwFillAttribute"));
    return group;
}

void ProcessCreatePage::buildResultArea()
{
    // 1) 固定执行区：主动作“执行创建进程”与“恢复默认配置”。
    QHBoxLayout* actionLayout = m_workspace->actions();
    m_launchButton = new QPushButton(
        QIcon(QStringLiteral(":/Icon/process_start.svg")),
        QStringLiteral("执行创建进程"),
        m_workspace);
    // 逐页引导目标：执行创建进程按钮。
    m_launchButton->setProperty("ks_tour_target", QStringLiteral("ks_process_create_launch"));
    m_launchButton->setToolTip(QStringLiteral("按当前参数创建新进程"));
    ks::ui::ApplyFlatButtonTheme(m_launchButton, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
    m_resetButton = new QPushButton(
        QIcon(QStringLiteral(":/Icon/codeeditor_undo.svg")),
        QStringLiteral("恢复默认配置"),
        m_workspace);
    m_resetButton->setToolTip(QStringLiteral("全部参数恢复默认值并清空结果日志"));
    actionLayout->addWidget(m_launchButton);
    actionLayout->addWidget(m_resetButton);
    actionLayout->addStretch(1);

    // 2) 结果分区：结论摘要（首次执行后出现）、进度行（执行中出现）与结果日志。
    auto* resultGroup = new QGroupBox(QStringLiteral("执行与结果"), m_workspace);
    ks::ui::StyleParameterSection(resultGroup);
    auto* resultLayout = new QVBoxLayout(resultGroup);
    m_resultSummaryLabel = new QLabel(resultGroup);
    m_resultSummaryLabel->setWordWrap(true);
    m_resultSummaryLabel->setVisible(false);
    ks::ui::StyleParameterSecondaryText(m_resultSummaryLabel);
    resultLayout->addWidget(m_resultSummaryLabel);
    m_launchProgress = new ks::ui::InlineProgressStrip(resultGroup);
    resultLayout->addWidget(m_launchProgress);

    // 3) 结果日志：只读纯文本，沿用项目内置编辑器。
    auto* resultOutput = new CodeTextEdit(resultGroup);
    resultOutput->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
    resultOutput->setReadOnly(true);
    resultOutput->setMinimumHeight(kResultLogMinimumHeight);
    resultOutput->setPlaceholderText(QStringLiteral("这里显示请求参数摘要、API 返回结果和失败错误码。"));
    m_resultOutput = resultOutput;
    resultLayout->addWidget(m_resultOutput, 1);
    m_workspace->results()->addWidget(resultGroup, 1);

    // 4) 首次执行前显示空态说明，代替空白日志。
    m_workspace->setResultsPlaceholder(QStringLiteral("设置参数后点击“执行创建进程”查看结果"));
}

void ProcessCreatePage::appendResultLine(const QString& lineText)
{
    if (m_resultOutput == nullptr)
    {
        return;
    }

    // 结果框混合固定提示和后端原始详情；仅转换可命中的固定提示，原始错误内容保持逐字不变。
    const QString timeText = QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
    m_resultOutput->appendPlainText(QStringLiteral("[%1] %2").arg(
        timeText,
        ks::i18n::sourceText(lineText)));
    if (m_workspace != nullptr)
    {
        m_workspace->setResultsReady(true);
    }
}

void ProcessCreatePage::beginLaunchFeedback()
{
    // 提交后立即显示结果区，进度行延迟约 400ms 出现，快速完成时不闪烁。
    if (m_workspace != nullptr)
    {
        m_workspace->setResultsReady(true);
    }
    if (m_launchProgress != nullptr)
    {
        m_launchProgress->start(QStringLiteral("正在创建进程"), 0);
    }
}

void ProcessCreatePage::finishLaunchFeedback(
    const bool launchOk,
    const ks::process::CreateProcessResult& result)
{
    // 1) 收起进度行；迟到的更新会被进度行自身忽略。
    if (m_launchProgress != nullptr)
    {
        m_launchProgress->finish();
    }
    if (m_resultSummaryLabel == nullptr)
    {
        return;
    }

    // 2) 结论摘要：成功写出 PID/TID，失败写出错误码并改用危险语气。
    QString summaryText;
    if (launchOk && result.processInfoAvailable)
    {
        summaryText = ks::i18n::sourceText(QStringLiteral("创建成功：PID %1，TID %2"))
            .arg(result.dwProcessId)
            .arg(result.dwThreadId);
    }
    else if (launchOk)
    {
        summaryText = ks::i18n::sourceText(QStringLiteral("创建成功"));
    }
    else
    {
        summaryText = ks::i18n::sourceText(QStringLiteral("创建失败：错误码 %1")).arg(result.win32Error);
    }
    m_resultSummaryLabel->setText(summaryText);
    ks::ui::SetParameterSecondaryTextTone(
        m_resultSummaryLabel,
        launchOk ? ks::ui::ParameterTextTone::Secondary : ks::ui::ParameterTextTone::Danger);
    m_resultSummaryLabel->setVisible(true);
}
