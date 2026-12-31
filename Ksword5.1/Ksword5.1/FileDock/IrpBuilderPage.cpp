#include "IrpBuilderPage.h"

// ============================================================
// IrpBuilderPage.cpp
// 作用：IRP 构造页的控件构造与信号连接。
// - 参数区使用共享 ParameterWorkspace（宽屏两列）与 ParameterForm（标签 + 字段 + 说明行）；
// - 位标志用 FlagMaskEditor、命名取值用 EnumValueCombo、数值用 NumericValueEdit，
//   原始数值仍可直接输入；
// - 显隐、预设与摘要逻辑见 IrpBuilderPage.Mode.cpp，提交与结果见 IrpBuilderPage.Submit.cpp。
// ============================================================

#include "IrpBuilderFormat.h"

#include "../ArkDriverClient/ArkDriverClient.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncUiDispatcher.h"
#include "../UI/CodeEditorWidget.h"
#include "../UI/CodeTextEdit.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/FlagMaskEditor.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/NumericValueEdit.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/VisibleTableWidget.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QCheckBox>
#include <QDir>
#include <QEvent>
#include <QFileDialog>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QSplitter>
#include <QTableWidget>
#include <QVBoxLayout>

namespace
{
    // kRawUInt32Maximum：32 位协议字段允许的原始数值上限。
    constexpr qint64 kRawUInt32Maximum = 0xFFFFFFFFLL;

    // createClassCombo：创建“信息类别”类下拉框（允许直接输入十进制或 0x 数值）。
    // 输入：parent 父控件；options 选项；defaultValue 初始选中值。输出：已填好选项的下拉框。
    ks::ui::EnumValueCombo* createClassCombo(QWidget* parent,
        const QList<ks::ui::EnumValueOption>& options, const qint64 defaultValue)
    {
        auto* combo = new ks::ui::EnumValueCombo(parent);
        combo->setRawInputAllowed(true);
        combo->setRawRange(0, kRawUInt32Maximum);
        combo->setValueDisplayRadix(10);
        combo->setOptions(options);
        combo->setValue(defaultValue);
        return combo;
    }

    // createFlagEditor：创建位标志编辑器并写入初始值（32 位，原始框补零到 8 位）。
    ks::ui::FlagMaskEditor* createFlagEditor(QWidget* parent,
        const QList<ks::ui::FlagMaskOption>& flags, const quint64 initialValue)
    {
        auto* editor = new ks::ui::FlagMaskEditor(parent);
        editor->setFlags(flags);
        editor->setValue(initialValue);
        return editor;
    }

    // createNumberEdit：创建数值输入框；留空等于 0（与原页面“空串按 0 处理”一致）。
    // 输入：radix 默认进制（10 或 16，0x 前缀始终按十六进制）；maximum 允许的最大值；unitSource 单位中文源文。
    // 初始留空，让共享控件的占位提示写明本框的进制规则。
    ks::ui::NumericValueEdit* createNumberEdit(QWidget* parent, const int radix,
        const quint64 maximum, const QString& unitSource = QString())
    {
        auto* edit = new ks::ui::NumericValueEdit(parent, radix);
        edit->setRange(0, maximum);
        edit->setAllowEmpty(true, 0);
        if (!unitSource.isEmpty())
        {
            edit->setUnitSuffix(unitSource);
        }
        return edit;
    }

    // createIconButton：创建纯图标按钮，使用共享紧凑尺寸与中性实底，并配置悬停释义。
    QPushButton* createIconButton(QWidget* parent, const QString& iconPath, const QString& toolTipSource)
    {
        auto* button = new QPushButton(parent);
        button->setIcon(QIcon(iconPath));
        button->setToolTip(toolTipSource);
        // 读屏名称按当前语言写入；悬停提示由运行时翻译接管。
        button->setAccessibleName(ks::i18n::sourceText(toolTipSource));
        KswordTheme::ApplyCompactIconButtonMetrics(button);
        ks::ui::ApplyFlatButtonTheme(button, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
        return button;
    }
}

namespace ks::file
{
    IrpBuilderPage::IrpBuilderPage(QWidget* parent)
        : QWidget(parent)
        , m_dispatcher(std::make_shared<ks::ui::AsyncUiDispatcher>(this))
    {
        // 1) 页根：四边 6px 留白只由本层负责，内部是共享参数工作区（宽屏参数约占 58%）。
        auto* pageLayout = new QVBoxLayout(this);
        pageLayout->setContentsMargins(6, 6, 6, 6);
        pageLayout->setSpacing(6);
        m_workspace = new ks::ui::ParameterWorkspace(this, 480);
        m_workspace->useWideParameterLayout(58);
        pageLayout->addWidget(m_workspace);

        // 2) 七个分区按阅读顺序加入；宽屏时左列放任务/目标/请求类型/打开方式，右列放随请求变化的参数。
        QVBoxLayout* parameters = m_workspace->parameters();
        QWidget* taskSection = buildTaskSection();
        QWidget* targetSection = buildTargetSection();
        QWidget* requestSection = buildRequestTypeSection();
        QWidget* openSection = buildOpenSection();
        QWidget* parameterSection = buildParameterSection();
        QWidget* inputSection = buildInputSection();
        QWidget* advancedSection = buildAdvancedSection();
        for (QWidget* section : { taskSection, targetSection, requestSection, openSection,
                 parameterSection, inputSection, advancedSection })
        {
            parameters->addWidget(section);
        }
        ks::ui::ArrangeParameterColumns(parameters,
            { taskSection, targetSection, requestSection, openSection },
            { parameterSection, inputSection, advancedSection }, 300);
        ks::ui::ParameterForm::alignLabelColumns(m_primaryForms);
        ks::ui::ParameterForm::alignLabelColumns(m_secondaryForms);

        // 3) 固定动作栏与结果区；finish 为参数区内的独立输入补齐共享主题。
        buildActions();
        buildResults();
        m_workspace->finish();

        // 4) 接线后按初始选择（自定义 + IRP_MJ_CREATE）刷新一次显隐、确认项与摘要。
        connectSignals();
        m_constructed = true;
        handleMajorChanged(currentMajor());
        refreshAdvancedSummary();
    }

    IrpBuilderPage::~IrpBuilderPage()
    {
        // 后台线程持有同一投递门；关闭后迟到的结果只结束进度任务，不再触碰控件。
        if (m_dispatcher != nullptr)
        {
            m_dispatcher->close();
        }
    }

    void IrpBuilderPage::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        // 摘要、解码与字节数是按当前语言拼接的文字，语言切换后重新生成。
        if (event->type() == QEvent::LanguageChange && m_constructed)
        {
            refreshOpenSummary();
            refreshAdvancedSummary();
            refreshControlCodeDecode();
            refreshInputByteCount();
        }
    }

    QGroupBox* IrpBuilderPage::createSection(const QString& title, const QString& description,
        ks::ui::ParameterForm*& formOut)
    {
        // 分组 + 纵向布局 + 字段表单；留白与标题样式由共享分区入口统一管理。
        auto* group = new QGroupBox(title, this);
        auto* layout = new QVBoxLayout(group);
        auto* form = new ks::ui::ParameterForm(group);
        layout->addWidget(form);
        ks::ui::StyleParameterSection(group);
        ks::ui::SetParameterSectionDescription(group, description);
        formOut = form;
        return group;
    }

    void IrpBuilderPage::registerApplicableRow(const irp::IrpField field, ks::ui::ParameterFieldRow* row)
    {
        if (row != nullptr)
        {
            m_applicableRows.append(qMakePair(field, row));
        }
    }

    QWidget* IrpBuilderPage::buildTaskSection()
    {
        // 任务：常用操作预设，选中项的说明直接显示在下拉框下方。
        ks::ui::ParameterForm* form = nullptr;
        m_taskGroup = createSection(QStringLiteral("任务"),
            QStringLiteral("选一个常见动作，自动填好下方参数"), form);

        m_presetCombo = new ks::ui::EnumValueCombo(form);
        // 逐页引导目标：常用操作预设。
        m_presetCombo->setProperty("ks_tour_target", QStringLiteral("ks_irp_preset"));
        m_presetCombo->setRawInputAllowed(false);
        m_presetCombo->setValueDisplayRadix(0);
        m_presetCombo->setOptions(irp::presetOptions());
        m_presetCombo->setValue(irp::IrpPresetCustom);
        m_presetCombo->setToolTip(QStringLiteral("预设只填参数，不会自动发送"));
        form->addField(QStringLiteral("常用操作"), m_presetCombo);

        m_primaryForms.append(form);
        return m_taskGroup;
    }

    QWidget* IrpBuilderPage::buildTargetSection()
    {
        // 目标：路径（文件或目录均可选择）与目标栈层。
        ks::ui::ParameterForm* form = nullptr;
        m_targetGroup = createSection(QStringLiteral("目标"),
            QStringLiteral("要打开的文件或目录，以及请求送到哪一层"), form);

        // 1) 路径输入 + 选择文件 + 选择目录，三者排成一行作为一个字段。
        m_pathEdit = new QLineEdit(form);
        // 逐页引导目标：目标路径输入框。
        m_pathEdit->setProperty("ks_tour_target", QStringLiteral("ks_irp_target_path"));
        m_pathEdit->setPlaceholderText(
            QStringLiteral("目标路径，例如 C:\\Windows 或 \\??\\C:\\Windows\\notepad.exe"));
        m_browseFileButton = createIconButton(form,
            QStringLiteral(":/Icon/reg_import.svg"), QStringLiteral("选择目标文件"));
        m_browseFolderButton = createIconButton(form,
            QStringLiteral(":/Icon/process_open_folder.svg"), QStringLiteral("选择目标目录"));
        QWidget* pathField = ks::ui::ParameterForm::combineFields(
            { m_pathEdit, m_browseFileButton, m_browseFolderButton }, 0, form);
        form->addField(QStringLiteral("目标路径"), pathField,
            QStringLiteral("Win32 路径会自动转换为 \\??\\ 命名空间路径；也可直接填 NT 路径。"));

        // 2) 目标栈层：首次打开页面时保持原页面默认的基础文件系统设备（跳过其上的过滤层），
        //    这是本页绕过过滤驱动观察差异的主要用途；常用操作预设仍按原设计固定从栈顶进入。
        m_layerCombo = new ks::ui::EnumValueCombo(form);
        m_layerCombo->setRawInputAllowed(false);
        m_layerCombo->setValueDisplayRadix(0);
        m_layerCombo->setOptions(irp::layerOptions());
        m_layerCombo->setValue(static_cast<qint64>(KSWORD_ARK_FILE_IRP_LAYER_BASE_FS));
        m_layerCombo->setToolTip(QStringLiteral("选择 IRP 送达设备栈的哪一层"));
        form->addField(QStringLiteral("目标栈层"), m_layerCombo);

        m_primaryForms.append(form);
        return m_targetGroup;
    }

    QWidget* IrpBuilderPage::buildRequestTypeSection()
    {
        // 请求类型：主功能码分组显示；子操作只在该请求定义了 IRP_MN_* 或属于控制类请求时出现。
        ks::ui::ParameterForm* form = nullptr;
        m_requestGroup = createSection(QStringLiteral("请求类型"),
            QStringLiteral("选择要发送的请求及其子操作"), form);

        // 1) 主功能码：组与组之间插入分隔线；写入与危险请求带风险圆点，选中后标签变色。
        m_majorCombo = new ks::ui::EnumValueCombo(form);
        m_majorCombo->setRawInputAllowed(false);
        m_majorCombo->setValueDisplayRadix(16);
        const QList<QList<ks::ui::EnumValueOption>> groups = irp::majorOptionGroups();
        for (int groupIndex = 0; groupIndex < groups.size(); ++groupIndex)
        {
            if (groupIndex > 0)
            {
                m_majorCombo->insertSeparator(m_majorCombo->count());
            }
            for (const ks::ui::EnumValueOption& option : groups.at(groupIndex))
            {
                m_majorCombo->addOption(option.value, option.label, option.description, option.risky);
            }
        }
        m_majorCombo->setValue(irp::kMajorCreate);
        m_majorCombo->setToolTip(QStringLiteral("MajorFunction：参数区只显示该请求会用到的字段"));
        form->addField(QStringLiteral("请求"), m_majorCombo);

        // 2) 子操作：按请求类型替换选项，也接受 0..255 的原始数值。
        m_minorCombo = new ks::ui::EnumValueCombo(form);
        m_minorCombo->setRawInputAllowed(true);
        m_minorCombo->setRawRange(0, 0xFF);
        m_minorCombo->setValueDisplayRadix(16);
        // 列表按十六进制显示子操作编号，直接输入的数字却默认按十进制解析，悬停提示写明进制规则。
        m_minorCombo->setToolTip(QStringLiteral("MinorFunction：也可输入数值，十进制，0x 开头按十六进制"));
        registerApplicableRow(irp::IrpField::MinorFunction,
            form->addField(QStringLiteral("子操作"), m_minorCombo));

        m_primaryForms.append(form);
        return m_requestGroup;
    }

    QWidget* IrpBuilderPage::buildOpenSection()
    {
        // 打开方式：每次请求都先打开目标；打开类请求或预设时展开，其它请求折叠并显示摘要。
        ks::ui::ParameterForm* form = nullptr;
        m_openGroup = createSection(QStringLiteral("打开方式"),
            QStringLiteral("每次请求都会先按这些参数打开目标"), form);

        // 1) 申请的权限与共享方式：全不勾选时由驱动使用默认值。
        m_accessEditor = createFlagEditor(form, irp::desiredAccessFlags(), 0);
        form->addField(QStringLiteral("申请的权限"), m_accessEditor,
            QStringLiteral("打开时申请的权限；原始值按十六进制，全不勾选时只申请读属性"))->setToolTip(QStringLiteral("DesiredAccess"));
        m_shareEditor = createFlagEditor(form, irp::shareAccessFlags(), 0);
        form->addField(QStringLiteral("共享方式"), m_shareEditor,
            QStringLiteral("允许其他程序同时读、写或删除；原始值按十六进制，全不勾选等于全部允许"))->setToolTip(QStringLiteral("ShareAccess"));

        // 2) 存在时的处理：会新建或覆盖的取值带风险标记，说明行随选项变化。
        m_dispositionCombo = new ks::ui::EnumValueCombo(form);
        m_dispositionCombo->setRawInputAllowed(true);
        m_dispositionCombo->setRawRange(0, kRawUInt32Maximum);
        m_dispositionCombo->setValueDisplayRadix(10);
        m_dispositionCombo->setOptions(irp::dispositionOptions());
        m_dispositionCombo->setValue(irp::kDispositionOpen);
        form->addField(QStringLiteral("存在时的处理"), m_dispositionCombo)->setToolTip(QStringLiteral("CreateDisposition"));

        // 3) 打开选项：吸收原“FILE_DIRECTORY_FILE / FILE_OPEN_REPARSE_POINT”两个复选框。
        m_optionsEditor = createFlagEditor(form, irp::createOptionFlags(), 0);
        form->addField(QStringLiteral("打开选项"), m_optionsEditor,
            QStringLiteral("驱动会另外加上同步打开与备份打开；原始值按十六进制"))->setToolTip(QStringLiteral("CreateOptions"));

        // 4) 新建属性：只有新建或覆盖时才写入新文件，其它处理方式隐藏。
        m_attributesEditor = createFlagEditor(form, irp::fileAttributeFlags(), 0);
        ks::ui::ParameterFieldRow* attributesRow = form->addField(QStringLiteral("新建属性"), m_attributesEditor,
            QStringLiteral("新建文件时使用的属性；原始值按十六进制，全不勾选时为普通"));
        attributesRow->setToolTip(QStringLiteral("FileAttributes"));
        registerApplicableRow(irp::IrpField::FileAttributes, attributesRow);

        // 5) 只执行打开阶段：非打开类请求才有意义。
        m_createOnlyCheck = new QCheckBox(QStringLiteral("只执行 CREATE"), form);
        m_createOnlyCheck->setToolTip(QStringLiteral(
            "只验证打开阶段，不再下发目标 major，用于单独观察 CREATE 是否被拦截。"));
        registerApplicableRow(irp::IrpField::CreateOnly,
            form->addWideField(m_createOnlyCheck, QStringLiteral("只测试能否打开，不发送后续请求")));

        m_primaryForms.append(form);
        return ks::ui::FoldParameterSection(m_openGroup, true);
    }

    QWidget* IrpBuilderPage::buildParameterSection()
    {
        // 请求参数：每行只对部分请求适用，显隐由 IrpBuilderCatalog::fieldApplies 统一决定。
        ks::ui::ParameterForm* form = nullptr;
        m_parameterGroup = createSection(QStringLiteral("请求参数"),
            QStringLiteral("只显示当前请求会用到的参数"), form);

        // 1) 信息类别：查询与设置分开，设置类只列可设置的类别。
        m_queryFileClassCombo = createClassCombo(form, irp::queryFileClassOptions(), irp::kDefaultQueryFileClass);
        registerApplicableRow(irp::IrpField::QueryFileClass,
            form->addField(QStringLiteral("信息类别"), m_queryFileClassCombo));
        m_setFileClassCombo = createClassCombo(form, irp::setFileClassOptions(), irp::kDefaultSetFileClass);
        registerApplicableRow(irp::IrpField::SetFileClass,
            form->addField(QStringLiteral("信息类别"), m_setFileClassCombo));
        m_queryFsClassCombo = createClassCombo(form, irp::queryFsClassOptions(), irp::kDefaultQueryFsClass);
        registerApplicableRow(irp::IrpField::QueryFsClass,
            form->addField(QStringLiteral("卷信息类别"), m_queryFsClassCombo));
        m_setFsClassCombo = createClassCombo(form, irp::setFsClassOptions(), irp::kDefaultSetFsClass);
        registerApplicableRow(irp::IrpField::SetFsClass,
            form->addField(QStringLiteral("卷信息类别"), m_setFsClassCombo));

        // 2) 目录：查询时选目录信息类别，监视变化时改为 CompletionFilter 位。
        m_directoryClassCombo = createClassCombo(form, irp::directoryClassOptions(), irp::kDefaultDirectoryClass);
        registerApplicableRow(irp::IrpField::DirectoryClass,
            form->addField(QStringLiteral("目录信息类别"), m_directoryClassCombo));
        m_completionFilterEditor = createFlagEditor(form, irp::completionFilterFlags(), irp::kDefaultCompletionFilter);
        ks::ui::ParameterFieldRow* filterRow = form->addField(QStringLiteral("监视的变化"), m_completionFilterEditor,
            QStringLiteral("目录中出现这些变化时请求完成；原始值按十六进制"));
        filterRow->setToolTip(QStringLiteral("CompletionFilter"));
        registerApplicableRow(irp::IrpField::CompletionFilter, filterRow);

        // 3) 电源状态：R0 把它写入 Parameters.Power.State.SystemState。
        m_powerStateCombo = createClassCombo(form, irp::powerStateOptions(), irp::kDefaultPowerState);
        registerApplicableRow(irp::IrpField::PowerState,
            form->addField(QStringLiteral("目标电源状态"), m_powerStateCombo));

        // 4) 控制码：默认十六进制，说明行实时显示 CTL_CODE 拆解结果。
        m_controlCodeEdit = createNumberEdit(form, 16, 0xFFFFFFFFull);
        m_controlCodeEdit->setHexDigits(8);
        m_controlCodeEdit->setToolTip(QStringLiteral("DEVICE_CONTROL/FILE_SYSTEM_CONTROL 的控制码，低两位决定缓冲方式。"));
        m_controlCodeRow = form->addField(QStringLiteral("控制码"), m_controlCodeEdit,
            QStringLiteral("设备或文件系统控制码，按十六进制输入，0x 可省略"));
        registerApplicableRow(irp::IrpField::ControlCode, m_controlCodeRow);

        // 5) 安全信息：读写安全描述符的哪些部分。
        m_securityEditor = createFlagEditor(form, irp::securityInformationFlags(), 0);
        ks::ui::ParameterFieldRow* securityRow = form->addField(QStringLiteral("安全信息"), m_securityEditor,
            QStringLiteral("读写安全描述符的哪些部分；原始值按十六进制，审核列表需要审核权限"));
        securityRow->setToolTip(QStringLiteral("SecurityInformation"));
        registerApplicableRow(irp::IrpField::SecurityInformation, securityRow);

        // 6) 偏移与加锁长度：默认十进制，0x 前缀按十六进制。
        m_byteOffsetEdit = createNumberEdit(form, 10, ~quint64(0), QStringLiteral("字节"));
        ks::ui::ParameterFieldRow* offsetRow = form->addField(QStringLiteral("起始偏移"), m_byteOffsetEdit,
            QStringLiteral("从第几个字节开始，十进制，0x 开头按十六进制；读写需按扇区对齐"));
        offsetRow->setToolTip(QStringLiteral("ByteOffset"));
        registerApplicableRow(irp::IrpField::ByteOffset, offsetRow);
        m_lockLengthEdit = createNumberEdit(form, 10, ~quint64(0), QStringLiteral("字节"));
        ks::ui::ParameterFieldRow* lockLengthRow = form->addField(QStringLiteral("加锁长度"), m_lockLengthEdit,
            QStringLiteral("加锁或解锁的字节数，十进制，0x 开头按十六进制"));
        lockLengthRow->setToolTip(QStringLiteral("LockLength"));
        registerApplicableRow(irp::IrpField::LockLength, lockLengthRow);

        // 7) 查询目录专用：名称筛选、从头列举、每次一项；监视变化专用：同时监视子目录。
        m_patternEdit = new QLineEdit(form);
        m_patternEdit->setPlaceholderText(QStringLiteral("*"));
        registerApplicableRow(irp::IrpField::Pattern,
            form->addField(QStringLiteral("名称筛选"), m_patternEdit,
                QStringLiteral("只列出名称匹配的项，如 *.exe；留空列出全部")));
        m_restartScanCheck = new QCheckBox(QStringLiteral("从第一项重新列举"), form);
        m_restartScanCheck->setToolTip(QStringLiteral("SL_RESTART_SCAN"));
        registerApplicableRow(irp::IrpField::RestartScan, form->addWideField(m_restartScanCheck));
        m_singleEntryCheck = new QCheckBox(QStringLiteral("每次只返回一项"), form);
        m_singleEntryCheck->setToolTip(QStringLiteral("SL_RETURN_SINGLE_ENTRY"));
        registerApplicableRow(irp::IrpField::SingleEntry, form->addWideField(m_singleEntryCheck));
        m_watchTreeCheck = new QCheckBox(QStringLiteral("同时监视子目录"), form);
        m_watchTreeCheck->setToolTip(QStringLiteral("SL_WATCH_TREE"));
        registerApplicableRow(irp::IrpField::WatchTree, form->addWideField(m_watchTreeCheck));

        // 8) 输出缓冲：写入与 SET_* 不显示（发送长度只取输入数据大小，避免补零写入）。
        m_outputBytesEdit = createNumberEdit(form, 10, irp::kMaxOutputBytes, QStringLiteral("字节"));
        m_outputRow = form->addField(QStringLiteral("输出缓冲大小"), m_outputBytesEdit,
            QStringLiteral("接收返回数据的缓冲大小，十进制，0x 开头按十六进制，最大 256 KiB"));
        m_outputRow->setToolTip(QStringLiteral("OutputBytes"));
        registerApplicableRow(irp::IrpField::OutputBytes, m_outputRow);

        // 9) 没有任何适用参数时显示的说明行。
        m_noParameterNote = form->addNote(QStringLiteral("此请求没有额外参数"));

        m_secondaryForms.append(form);
        return m_parameterGroup;
    }

    QWidget* IrpBuilderPage::buildInputSection()
    {
        // 输入数据：只有真正发送数据的请求才显示整块分区。
        ks::ui::ParameterForm* form = nullptr;
        m_inputGroup = createSection(QStringLiteral("输入数据"),
            QStringLiteral("随请求发送的数据，用十六进制填写"), form);

        // 十六进制编辑框：空白、逗号、短横线会被忽略；说明行显示已输入字节数。
        auto* hexEditor = new CodeTextEdit(form);
        hexEditor->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
        hexEditor->setLineNumbersVisible(false);
        hexEditor->setCompactMode(true);
        hexEditor->setPlaceholderText(
            QStringLiteral("内联输入数据，十六进制，例如 01 00 00 00；留空表示无输入。"));
        hexEditor->setToolTip(QStringLiteral(
            "作为 IRP 数据段的输入内容，上限 64 KiB。\n空白、逗号和短横线会被忽略，方便直接粘贴各种转储格式。"));
        hexEditor->setMinimumHeight(96);
        hexEditor->setMaximumHeight(180);
        m_inputHexEdit = hexEditor;
        m_inputRow = form->addWideField(hexEditor);

        m_secondaryForms.append(form);
        return m_inputGroup;
    }

    QWidget* IrpBuilderPage::buildAdvancedSection()
    {
        // 高级：等待超时与锁键值，默认折叠，收起时显示超时摘要。
        ks::ui::ParameterForm* form = nullptr;
        m_advancedGroup = createSection(QStringLiteral("高级"),
            QStringLiteral("一般无需修改"), form);

        // 1) 等待超时：1..60000 毫秒，默认 10000（等于驱动默认值）。
        m_timeoutSpin = new QSpinBox(form);
        m_timeoutSpin->setRange(1, irp::kMaxTimeoutMs);
        m_timeoutSpin->setSingleStep(1000);
        m_timeoutSpin->setSuffix(QStringLiteral(" ms"));
        m_timeoutSpin->setValue(irp::kDefaultTimeoutMs);
        m_timeoutSpin->setToolTip(QStringLiteral("等待完成的毫秒数，上限 60000；超时后 R0 会取消 IRP 并等待其排空。"));
        form->addField(QStringLiteral("等待超时"), m_timeoutSpin,
            QStringLiteral("超过这个时间驱动会取消请求"));

        // 2) 锁键值：读写与加锁请求使用，通常为 0。
        m_lockKeyEdit = createNumberEdit(form, 10, 0xFFFFFFFFull);
        m_lockKeyEdit->setToolTip(QStringLiteral("READ/WRITE 的 Key，或 LOCK_CONTROL 的锁 Key。"));
        registerApplicableRow(irp::IrpField::LockKey,
            form->addField(QStringLiteral("锁键值"), m_lockKeyEdit,
                QStringLiteral("字节范围锁的键值，十进制，0x 开头按十六进制，通常填 0")));

        m_secondaryForms.append(form);
        return ks::ui::FoldParameterSection(m_advancedGroup, false);
    }

    void IrpBuilderPage::buildActions()
    {
        // 固定动作栏：确认项与允许项紧挨发送按钮，只在当前请求需要时出现。
        QHBoxLayout* actions = m_workspace->actions();
        actions->setContentsMargins(0, 0, 0, 0);
        actions->setSpacing(8);

        // 1) 两个确认项。
        m_confirmCheck = new QCheckBox(QStringLiteral("确认修改磁盘或设备"), this);
        m_confirmCheck->setToolTip(QStringLiteral("此请求会改变磁盘或设备状态，勾选后才能发送"));
        m_allowDangerousCheck = new QCheckBox(QStringLiteral("允许电源/PnP 请求"), this);
        m_allowDangerousCheck->setToolTip(QStringLiteral("这类请求可能让目标驱动异常，甚至蓝屏"));

        // 2) 发送按钮：原始 IRP 发送保持危险动作配色与原确认流程。
        m_sendButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_start.svg")),
            QStringLiteral("构造并发送 IRP"), this);
        // 逐页引导目标：构造并发送 IRP 按钮。
        m_sendButton->setProperty("ks_tour_target", QStringLiteral("ks_irp_send"));
        m_sendButton->setToolTip(QStringLiteral("按当前参数构造 IRP 并交给驱动发送"));
        ks::ui::ApplyFlatButtonTheme(m_sendButton, ks::ui::FlatButtonTone::Danger);

        // 3) 等待 R0 完成时的忙碌条（无法中途取消，超时由驱动处理）。
        m_progressStrip = new ks::ui::InlineProgressStrip(this);

        actions->addWidget(m_confirmCheck);
        actions->addWidget(m_allowDangerousCheck);
        actions->addWidget(m_sendButton);
        actions->addWidget(m_progressStrip, 1);
        actions->addStretch(1);
    }

    void IrpBuilderPage::buildResults()
    {
        // 首次发送前结果区显示说明，代替空白表格。
        m_workspace->setResultsPlaceholder(QStringLiteral("设置参数后点击“构造并发送 IRP”查看结果"));

        // 1) 一行摘要。
        m_statusLabel = new QLabel(this);
        m_statusLabel->setWordWrap(true);
        m_statusLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        m_workspace->results()->addWidget(m_statusLabel);

        // 2) 字段表：一次回执是项目/值报告，右键复制即可，不显示快照操作条。
        auto* resultSplitter = new QSplitter(Qt::Vertical, this);
        resultSplitter->setChildrenCollapsible(false);
        auto* table = new ks::ui::VisibleTableWidget(resultSplitter);
        ks::ui::SetTableActionBarMode(table, ks::ui::TableActionBarMode::None);
        table->setColumnCount(2);
        table->setHorizontalHeaderLabels(QStringList{ QStringLiteral("项目"), QStringLiteral("值") });
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->verticalHeader()->setVisible(false);
        table->horizontalHeader()->setStretchLastSection(true);
        table->setAlternatingRowColors(true);
        m_resultTable = table;

        // 3) 输出数据转储：只读共享文本外壳，支持搜索、复制与导出完整文本。
        m_outputEditor = new CodeEditorWidget(resultSplitter);
        m_outputEditor->setReadOnly(true);
        m_outputEditor->setReadOnlyExportEnabled(true);
        m_outputEditor->setWordWrapEnabled(false);
        m_outputEditor->setPlaceholderText(QStringLiteral("目标驱动写回的数据将以十六进制转储显示。"));

        resultSplitter->addWidget(table);
        resultSplitter->addWidget(m_outputEditor);
        resultSplitter->setStretchFactor(0, 1);
        resultSplitter->setStretchFactor(1, 1);
        m_workspace->results()->addWidget(resultSplitter, 1);
    }

    void IrpBuilderPage::connectSignals()
    {
        // 1) 选择文件 / 选择目录：目录类预设与目录请求需要选文件夹。
        connect(m_browseFileButton, &QPushButton::clicked, this, [this]()
        {
            const QString selectedPath = QFileDialog::getOpenFileName(
                this, QStringLiteral("选择 IRP 目标文件"), m_pathEdit->text().trimmed());
            if (!selectedPath.isEmpty())
            {
                m_pathEdit->setText(QDir::toNativeSeparators(selectedPath));
            }
        });
        connect(m_browseFolderButton, &QPushButton::clicked, this, [this]()
        {
            const QString selectedPath = QFileDialog::getExistingDirectory(
                this, QStringLiteral("选择 IRP 目标目录"), m_pathEdit->text().trimmed());
            if (!selectedPath.isEmpty())
            {
                m_pathEdit->setText(QDir::toNativeSeparators(selectedPath));
            }
        });

        // 2) 预设与请求类型：预设只填参数；用户改请求类型后预设恢复为“自定义”。
        connect(m_presetCombo, &ks::ui::EnumValueCombo::valueChanged, this, [this](const qint64 presetId)
        {
            if (!m_syncingPreset && !m_applyingPreset)
            {
                applyPreset(static_cast<int>(presetId));
            }
        });
        connect(m_majorCombo, &ks::ui::EnumValueCombo::valueChanged, this, [this](const qint64 major)
        {
            handleMajorChanged(static_cast<int>(major));
        });
        connect(m_minorCombo, &ks::ui::EnumValueCombo::valueChanged, this, [this](qint64)
        {
            refreshApplicability();
        });
        connect(m_minorCombo, &ks::ui::EnumValueCombo::validityChanged, this, [this](bool)
        {
            refreshApplicability();
        });

        // 3) 打开方式：处理方式影响新建属性与确认项；选项位影响确认项；全部影响折叠摘要。
        connect(m_dispositionCombo, &ks::ui::EnumValueCombo::valueChanged, this, [this](qint64)
        {
            refreshApplicability();
        });
        connect(m_dispositionCombo, &ks::ui::EnumValueCombo::validityChanged, this, [this](bool)
        {
            refreshApplicability();
        });
        connect(m_optionsEditor, &ks::ui::FlagMaskEditor::valueChanged, this, [this](quint64)
        {
            refreshConfirmationControls();
            refreshOpenSummary();
        });
        connect(m_accessEditor, &ks::ui::FlagMaskEditor::valueChanged, this, [this](quint64)
        {
            refreshOpenSummary();
        });
        connect(m_shareEditor, &ks::ui::FlagMaskEditor::valueChanged, this, [this](quint64)
        {
            refreshOpenSummary();
        });
        connect(m_createOnlyCheck, &QCheckBox::toggled, this, [this](bool)
        {
            refreshOpenSummary();
        });

        // 4) 控制码解码、超时摘要与输入字节数。
        connect(m_controlCodeEdit, &ks::ui::NumericValueEdit::valueChanged, this, [this](quint64)
        {
            refreshControlCodeDecode();
        });
        connect(m_controlCodeEdit, &ks::ui::NumericValueEdit::validityChanged, this, [this](bool)
        {
            refreshControlCodeDecode();
        });
        // 留空与填 0 数值相同、不会发出 valueChanged；按文字变化刷新，说明行在进制规则与解码间切换。
        connect(m_controlCodeEdit, &QLineEdit::textChanged, this, [this](const QString&)
        {
            refreshControlCodeDecode();
        });
        connect(m_timeoutSpin, &QSpinBox::valueChanged, this, [this](int)
        {
            refreshAdvancedSummary();
        });
        connect(m_inputHexEdit, &QPlainTextEdit::textChanged, this, [this]()
        {
            refreshInputByteCount();
        });

        // 5) 发送。
        connect(m_sendButton, &QPushButton::clicked, this, [this]()
        {
            submitRequest();
        });
    }
}
