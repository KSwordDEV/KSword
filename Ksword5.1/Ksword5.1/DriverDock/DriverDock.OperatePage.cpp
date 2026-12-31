#include "DriverDock.Internal.h"

// ============================================================
// DriverDock.OperatePage.cpp
// 作用：构建 DriverDock 的“驱动操作”页（原 DriverDock.Ui.cpp 中的裸网格表单）。
// 1) 页面使用共享 ParameterWorkspace：参数正文独立滚动，执行动作固定在动作栏，日志占结果区；
// 2) 参数按用途分两区：“服务标识”（服务名用于全部操作）与“驱动文件与启动方式”（仅注册/更新写入）；
// 3) 启动类型、错误控制使用 EnumValueCombo：每个选项带一句说明，BOOT/SYSTEM 启动与
//    SEVERE/CRITICAL 错误控制标为风险项（可能导致无法开机），字段标签随之变为危险色；
// 4) 控件成员、对象层级与信号接线保持原样：提交仍读取 currentData()（Qt::UserRole 中的 SCM 数值），
//    服务表回填仍用 findData()，五个按钮仍由 DriverDock.Ui.cpp 的原接线驱动。
// ============================================================

#include "../UI/EnumValueCombo.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ToolbarMetrics.h"

#include <QGroupBox>

#include <memory>

using namespace ksword::driver_dock_internal;

namespace
{
    // addServiceEnumOption：
    // - 作用：向 EnumValueCombo 追加一个 SCM 取值选项，并把同一数值写入 Qt::UserRole；
    // - 调用方式：构建启动类型 / 错误控制下拉框时逐项调用；
    // - 传入：combo 目标下拉框；value SCM 常量；label 选项名称中文源文；description 一句说明中文源文；
    //         risky 是否为风险选项；
    // - 传出：无。Qt::UserRole 让既有的 findData()/currentData() 读写路径保持不变。
    void addServiceEnumOption(
        ks::ui::EnumValueCombo* combo,
        const DWORD value,
        const QString& label,
        const QString& description,
        const bool risky)
    {
        combo->addOption(static_cast<qint64>(value), label, description, risky);
        combo->setItemData(combo->count() - 1, static_cast<int>(value), Qt::UserRole);
    }

    // createOperateSection：
    // - 作用：创建一个参数分区（标题 + 用途说明 + 字段表单）；
    // - 传入：title 分区标题（已翻译）；description 用途说明（已翻译）；parent 父控件；
    //         sectionOut 输出分区控件；
    // - 传出：分区内的 ParameterForm。
    ks::ui::ParameterForm* createOperateSection(
        const QString& title,
        const QString& description,
        QWidget* parent,
        QGroupBox** sectionOut)
    {
        // 分区标题下方一行说明写明该分区用于哪些动作。
        auto* section = new QGroupBox(title, parent);
        auto* sectionLayout = new QVBoxLayout(section);
        ks::ui::StyleParameterSection(section);
        ks::ui::SetParameterSectionDescription(section, description);

        // 字段表单只取自然高度，窄窗口自动改为“标签在上”。
        auto* form = new ks::ui::ParameterForm(section);
        sectionLayout->addWidget(form);
        if (sectionOut != nullptr)
        {
            *sectionOut = section;
        }
        return form;
    }

    // createOperateActionButton：
    // - 作用：创建动作栏中的“图标 + 文字”按钮（悬停释义、明确的业务色调）；
    // - 传入：parent 父控件；iconPath 主题 SVG 路径；text 已翻译按钮文字；toolTip 已翻译释义；
    //         tone 业务色调；
    // - 传出：按钮。宽度随文字变化，行高与图标尺寸由动作栏的 NormalizeToolbarLayout 统一；
    //         点击接线仍由 DriverDock::initializeConnections 负责。
    QPushButton* createOperateActionButton(
        QWidget* parent,
        const QString& iconPath,
        const QString& text,
        const QString& toolTip,
        const ks::ui::FlatButtonTone tone)
    {
        auto* button = new QPushButton(QIcon(iconPath), text, parent);
        button->setToolTip(toolTip);
        ks::ui::ApplyFlatButtonTheme(button, tone, ks::ui::FlatButtonAppearance::Solid);
        return button;
    }
}

void DriverDock::initializeOperateTab()
{
    // ===================== 页根与参数工作区 =====================
    // 页根只承载工作区；四周留白由驱动页签的内容框负责，这里不再叠加。
    m_operatePage = new QWidget(m_tabWidget);
    m_operateLayout = new QVBoxLayout(m_operatePage);
    m_operateLayout->setContentsMargins(0, 0, 0, 0);
    m_operateLayout->setSpacing(0);
    auto* workspace = new ks::ui::ParameterWorkspace(m_operatePage, 460);
    workspace->useWideParameterLayout(55);
    m_operateLayout->addWidget(workspace, 1);

    // ===================== 分区一：服务标识 =====================
    QGroupBox* identitySection = nullptr;
    ks::ui::ParameterForm* identityForm = createOperateSection(
        driverText("driver.form.section.identity", QStringLiteral("服务标识")),
        driverText("driver.form.section.identity.description",
            QStringLiteral("服务名用于全部操作；其余字段在注册或更新时写入")),
        m_operatePage,
        &identitySection);

    // 服务名：挂载、卸载、删除、查询都按它定位服务。
    m_serviceNameEdit = new QLineEdit(identityForm);
    // 逐页引导目标：服务名输入框。
    m_serviceNameEdit->setProperty("ks_tour_target", QStringLiteral("ks_driver_operate_service_name"));
    m_serviceNameEdit->setPlaceholderText(
        driverText("driver.form.service_name.placeholder", QStringLiteral("例如 MyDriver")));
    identityForm->addField(
        driverText("driver.form.field.service_name", QStringLiteral("服务名")),
        m_serviceNameEdit,
        driverText("driver.form.help.service_name",
            QStringLiteral("服务注册表键名；在服务列表中双击可带入")));

    // 显示名与描述：只在注册或更新时写入，可留空。
    m_displayNameEdit = new QLineEdit(identityForm);
    m_displayNameEdit->setPlaceholderText(
        driverText("driver.form.display_name.placeholder", QStringLiteral("例如 My Driver Service")));
    identityForm->addField(
        driverText("driver.form.field.display_name", QStringLiteral("显示名")),
        m_displayNameEdit,
        driverText("driver.form.help.display_name", QStringLiteral("服务列表中显示的名称，可留空")));
    m_descriptionEdit = new QLineEdit(identityForm);
    m_descriptionEdit->setPlaceholderText(
        driverText("driver.form.description.placeholder", QStringLiteral("描述（可选）")));
    identityForm->addField(
        driverText("driver.form.field.description", QStringLiteral("描述")),
        m_descriptionEdit,
        driverText("driver.form.help.description", QStringLiteral("写入服务描述，可留空")));

    // ===================== 分区二：驱动文件与启动方式 =====================
    QGroupBox* startSection = nullptr;
    ks::ui::ParameterForm* startForm = createOperateSection(
        driverText("driver.form.section.start", QStringLiteral("驱动文件与启动方式")),
        driverText("driver.form.section.start.description",
            QStringLiteral("注册或更新时写入；引导或系统启动的驱动出错可能导致无法开机")),
        m_operatePage,
        &startSection);

    // 驱动文件：路径输入 + 浏览按钮排成一行。
    m_binaryPathEdit = new QLineEdit(startForm);
    m_binaryPathEdit->setPlaceholderText(
        driverText(
            "driver.form.binary_path.placeholder",
            QStringLiteral("例如 C:\\Windows\\System32\\drivers\\mydrv.sys")));
    m_browsePathButton = new QPushButton(startForm);
    m_browsePathButton->setIcon(QIcon(":/Icon/process_open_folder.svg"));
    m_browsePathButton->setToolTip(
        driverText("driver.form.browse_path.tooltip", QStringLiteral("浏览并选择 .sys 文件")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_browsePathButton);
    // 路径浏览仍是原表单工具，主题绑定不改输入与文件选择逻辑。
    ks::ui::ApplyFlatButtonTheme(m_browsePathButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    startForm->addField(
        driverText("driver.form.field.binary_path", QStringLiteral("驱动文件")),
        ks::ui::ParameterForm::combineFields({ m_binaryPathEdit, m_browsePathButton }, 0, startForm),
        driverText("driver.form.help.binary_path",
            QStringLiteral("完整 .sys 路径，也可用 \\SystemRoot\\ 开头")));

    // 启动类型：选项说明随选择显示在字段下方；引导/系统启动为风险项。
    auto* startTypeCombo = new ks::ui::EnumValueCombo(startForm);
    // 逐页引导目标：启动类型下拉框。
    startTypeCombo->setProperty("ks_tour_target", QStringLiteral("ks_driver_operate_start_type"));
    startTypeCombo->setRawInputAllowed(false);
    startTypeCombo->setValueDisplayRadix(0);
    addServiceEnumOption(startTypeCombo, SERVICE_BOOT_START,
        QStringLiteral("引导启动（BOOT）"),
        QStringLiteral("由启动加载器加载；驱动出错可能导致无法开机"), true);
    addServiceEnumOption(startTypeCombo, SERVICE_SYSTEM_START,
        QStringLiteral("系统启动（SYSTEM）"),
        QStringLiteral("内核初始化时加载；驱动出错可能导致无法开机"), true);
    addServiceEnumOption(startTypeCombo, SERVICE_AUTO_START,
        QStringLiteral("自动启动（AUTO）"),
        QStringLiteral("开机后由服务管理器自动加载"), false);
    addServiceEnumOption(startTypeCombo, SERVICE_DEMAND_START,
        QStringLiteral("手动启动（DEMAND）"),
        QStringLiteral("只在点击挂载或程序请求时加载，测试时推荐"), false);
    addServiceEnumOption(startTypeCombo, SERVICE_DISABLED,
        QStringLiteral("禁用（DISABLED）"),
        QStringLiteral("禁止启动此服务"), false);
    // 新服务默认手动启动：此前列表第一项（引导启动）会被直接提交，测试驱动出错可能导致无法开机。
    startTypeCombo->setValue(static_cast<qint64>(SERVICE_DEMAND_START));
    m_startTypeCombo = startTypeCombo;
    ks::ui::ParameterFieldRow* startTypeRow = startForm->addField(
        driverText("driver.form.field.start_type", QStringLiteral("启动类型")),
        startTypeCombo);
    startTypeRow->setToolTip(driverText("driver.form.tooltip.start_type",
        QStringLiteral("决定 Windows 何时加载此驱动")));

    // 错误控制：驱动加载失败时系统的处理方式；严重/致命为风险项。
    auto* errorControlCombo = new ks::ui::EnumValueCombo(startForm);
    errorControlCombo->setRawInputAllowed(false);
    errorControlCombo->setValueDisplayRadix(0);
    addServiceEnumOption(errorControlCombo, SERVICE_ERROR_IGNORE,
        QStringLiteral("忽略（IGNORE）"),
        QStringLiteral("加载失败时继续开机，不提示"), false);
    addServiceEnumOption(errorControlCombo, SERVICE_ERROR_NORMAL,
        QStringLiteral("正常（NORMAL）"),
        QStringLiteral("加载失败时记录错误并继续开机"), false);
    addServiceEnumOption(errorControlCombo, SERVICE_ERROR_SEVERE,
        QStringLiteral("严重（SEVERE）"),
        QStringLiteral("加载失败时重启并改用上次正确的配置"), true);
    addServiceEnumOption(errorControlCombo, SERVICE_ERROR_CRITICAL,
        QStringLiteral("致命（CRITICAL）"),
        QStringLiteral("加载失败时重启回退；回退仍失败则无法开机"), true);
    // 默认值与旧表单相同：列表第一项“忽略”。
    errorControlCombo->setValue(static_cast<qint64>(SERVICE_ERROR_IGNORE));
    m_errorControlCombo = errorControlCombo;
    ks::ui::ParameterFieldRow* errorControlRow = startForm->addField(
        driverText("driver.form.field.error_control", QStringLiteral("错误控制")),
        errorControlCombo);
    errorControlRow->setToolTip(driverText("driver.form.tooltip.error_control",
        QStringLiteral("驱动加载失败时系统如何处理")));

    // 两个分区：宽屏并排，窄屏按原阅读顺序纵排；标签列宽两区对齐。
    workspace->parameters()->addWidget(identitySection);
    workspace->parameters()->addWidget(startSection);
    ks::ui::ParameterForm::alignLabelColumns({ identityForm, startForm });
    ks::ui::ArrangeParameterColumns(workspace->parameters(), { identitySection }, { startSection }, 300);

    // ===================== 固定动作栏 =====================
    // 顺序沿用旧页面：注册/更新、挂载、卸载、删除、刷新状态；注册为主动作，删除为危险动作。
    m_registerOrUpdateButton = createOperateActionButton(m_operatePage,
        QStringLiteral(":/Icon/codeeditor_save.svg"),
        driverText("driver.form.register_update", QStringLiteral("注册/更新")),
        driverText("driver.form.register_update.tooltip", QStringLiteral("注册新服务或更新现有服务")),
        ks::ui::FlatButtonTone::Accent);
    m_loadDriverButton = createOperateActionButton(m_operatePage,
        QStringLiteral(":/Icon/process_start.svg"),
        driverText("driver.form.load", QStringLiteral("挂载")),
        driverText("driver.form.load.tooltip", QStringLiteral("挂载（启动）驱动服务")),
        ks::ui::FlatButtonTone::Neutral);
    // 逐页引导目标：挂载驱动按钮。
    m_loadDriverButton->setProperty("ks_tour_target", QStringLiteral("ks_driver_operate_load"));
    m_unloadDriverButton = createOperateActionButton(m_operatePage,
        QStringLiteral(":/Icon/process_pause.svg"),
        driverText("driver.form.unload", QStringLiteral("卸载")),
        driverText("driver.form.unload.tooltip", QStringLiteral("卸载（停止）驱动服务")),
        ks::ui::FlatButtonTone::Neutral);
    // 与“清空调试输出”按钮区分；沿用项目中删除类操作（注册表值、引导项等）通用的图标。
    m_deleteServiceButton = createOperateActionButton(m_operatePage,
        QStringLiteral(":/Icon/process_terminate.svg"),
        driverText("driver.form.delete", QStringLiteral("删除注册")),
        driverText("driver.form.delete.tooltip", QStringLiteral("删除驱动服务注册")),
        ks::ui::FlatButtonTone::Danger);
    m_refreshStateButton = createOperateActionButton(m_operatePage,
        QStringLiteral(":/Icon/process_refresh.svg"),
        driverText("driver.form.refresh_state", QStringLiteral("刷新状态")),
        driverText("driver.form.refresh_state.tooltip", QStringLiteral("刷新当前服务状态")),
        ks::ui::FlatButtonTone::Neutral);
    // 参数栏较窄或文字较长时按钮换行，文字保持完整；整组按钮统一行高与图标尺寸。
    auto* actionFlow = new ks::ui::FlowLayout(nullptr, 0, 8, 8);
    workspace->actions()->addLayout(actionFlow, 1);
    for (QPushButton* button : { m_registerOrUpdateButton, m_loadDriverButton,
             m_unloadDriverButton, m_deleteServiceButton, m_refreshStateButton })
    {
        actionFlow->addWidget(button);
    }
    ks::ui::NormalizeToolbarLayout(actionFlow);

    // ===================== 结果区：操作日志 =====================
    m_operateLogOutput = new CodeEditorWidget(m_operatePage);
    m_operateLogOutput->setReadOnly(true);
    m_operateLogOutput->setMaximumBlockCount(1200);
    m_operateLogOutput->setPlaceholderText(
        driverText("driver.form.operation_log.placeholder", QStringLiteral("驱动操作日志显示在这里。")));
    workspace->results()->addWidget(m_operateLogOutput, 1);

    // 第一条日志写入前显示空态说明；日志也会由服务列表右键等其它入口写入，
    // 因此以日志内容首次变化为准切换，切换后立即断开，后续不再整篇读取日志。
    workspace->setResultsPlaceholder(driverText("driver.form.results.placeholder",
        QStringLiteral("执行注册、挂载等操作后，日志显示在这里")));
    auto firstLogConnection = std::make_shared<QMetaObject::Connection>();
    const QPointer<ks::ui::ParameterWorkspace> workspaceGuard(workspace);
    *firstLogConnection = connect(m_operateLogOutput, &CodeEditorWidget::contentChanged, workspace,
        [workspaceGuard, firstLogConnection](const QString&)
        {
            if (!workspaceGuard.isNull())
            {
                workspaceGuard->setResultsReady(true);
            }
            QObject::disconnect(*firstLogConnection);
        });

    // 参数区控件补齐输入底色与行高（含两个 EnumValueCombo），之后登记导航页。
    workspace->finish();
    addNavigationPage(m_tabWidget, m_operatePage, "operations", QIcon(":/Icon/process_main.svg"));
}
