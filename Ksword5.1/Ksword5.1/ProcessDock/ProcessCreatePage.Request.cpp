#include "ProcessCreatePage.h"

#include "ProcessCreateFlagCatalog.h"

#include "../UI/EnumValueCombo.h"
#include "../UI/FlagMaskEditor.h"
#include "../UI/NumericValueEdit.h"
#include "../UI/ProcessSelector.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"

#include <QCheckBox>
#include <QComboBox>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QStringList>
#include <QTableWidget>

#include <limits>
#include <utility>

// ============================================================
// ProcessCreatePage.Request.cpp
// 作用：
// 1) 字段显隐：按创建方式、“使用/自定义”复选框和启动标志显示或隐藏字段行与分区；
// 2) 读取请求：把表单转换为 CreateProcessRequest，字段含义与旧页面一致；
//    STARTUPINFO 中受启动标志控制的字段（显示方式、位置、大小、控制台缓冲区与颜色）
//    只在对应标志勾选时读取，未勾选时按 0 提交——系统本来就忽略这些未启用的字段；
// 3) 恢复默认值。
// ============================================================

namespace
{
    // readNumber 作用：读取共享数值框的值。
    // 调用方式：if (!readNumber(edit, &value)) { 报错; }
    // 传入：edit 数值框（为空时按 0 处理，与旧页面空文本解析为 0 一致）；valueOut 接收数值。
    // 传出：true 表示文本合法（含留空等于 0）；false 表示格式错误或超出该字段范围。
    bool readNumber(const ks::ui::NumericValueEdit* const edit, quint64* const valueOut)
    {
        quint64 value = 0;
        bool parseOk = true;
        if (edit != nullptr)
        {
            value = edit->value(&parseOk);
        }
        if (valueOut != nullptr)
        {
            *valueOut = parseOk ? value : 0;
        }
        return parseOk;
    }

    // readProcessSelectorPid 作用：读取进程选择器中的候选 PID、手输 PID 或唯一进程名。
    // 输入与原数值框保持一致，支持十进制、0x 前缀和留空等于 0。
    bool readProcessSelectorPid(const ks::ui::ProcessSelector* const selector, quint64* const valueOut)
    {
        if (valueOut != nullptr)
        {
            *valueOut = 0;
        }
        if (selector == nullptr)
        {
            return true;
        }

        const QString input = selector->inputText();
        if (input.isEmpty())
        {
            return true;
        }

        const std::uint32_t resolvedPid = selector->resolvedSinglePid();
        if (resolvedPid != 0U)
        {
            if (valueOut != nullptr)
            {
                *valueOut = resolvedPid;
            }
            return true;
        }

        // ProcessSelector 直接输入路径可按候选名解析；数字仍经过原数值解析器和 uint32 范围检查。
        const ks::ui::ParameterNumber parsed = ks::ui::ParseParameterNumber(input, 10);
        if (!parsed.ok || parsed.negative || parsed.overflow
            || parsed.magnitude > std::numeric_limits<std::uint32_t>::max())
        {
            return false;
        }
        if (valueOut != nullptr)
        {
            *valueOut = parsed.magnitude;
        }
        return true;
    }

    // readFlags 作用：读取位标志编辑器的值；原始值框正在显示非法文字时视为失败。
    // 传入：editor 编辑器（为空时按 0 处理）；valueOut 接收 32 位数值。传出：是否合法。
    bool readFlags(const ks::ui::FlagMaskEditor* const editor, std::uint32_t* const valueOut)
    {
        const bool valid = (editor == nullptr) || editor->isValid();
        if (valueOut != nullptr)
        {
            *valueOut = (editor != nullptr && valid) ? static_cast<std::uint32_t>(editor->value()) : 0U;
        }
        return valid;
    }

    // isChecked 作用：复选框存在且已勾选时返回 true。
    bool isChecked(const QCheckBox* const check)
    {
        return check != nullptr && check->isChecked();
    }

    // setRowVisible 作用：显示/隐藏一行字段；行句柄为空时忽略。
    void setRowVisible(ks::ui::ParameterFieldRow* const row, const bool visible)
    {
        if (row != nullptr)
        {
            row->setVisible(visible);
        }
    }

    // setWidgetVisible 作用：显示/隐藏一个分区外壳；控件为空时忽略。
    void setWidgetVisible(QWidget* const widget, const bool visible)
    {
        if (widget != nullptr)
        {
            widget->setVisible(visible);
        }
    }

    // setRowsVisible 作用：批量显示/隐藏一组字段行。
    void setRowsVisible(const QList<ks::ui::ParameterFieldRow*>& rows, const bool visible)
    {
        for (ks::ui::ParameterFieldRow* row : rows)
        {
            setRowVisible(row, visible);
        }
    }

    // FieldReader 作用：按顺序读取多个字段，只记录第一处失败的说明。
    // 调用方式：
    //   FieldReader reader;
    //   startup.cb = reader.u32(m_cbEdit, QStringLiteral("STARTUPINFO.cb 解析失败。"));
    //   if (!reader.ok()) { 报告 reader.error(); }
    // 说明：第一处失败之后的读取仍会执行但不覆盖错误说明，报告结果与“逐项读取、遇错即停”一致。
    class FieldReader final
    {
    public:
        // u64 作用：读取 64 位数值框；失败时记录 errorText 并返回 0。
        quint64 u64(const ks::ui::NumericValueEdit* const edit, const QString& errorText)
        {
            quint64 value = 0;
            if (!readNumber(edit, &value))
            {
                fail(errorText);
            }
            return value;
        }

        // u32 作用：读取 32 位数值框（范围已由控件限制）；失败时记录 errorText 并返回 0。
        std::uint32_t u32(const ks::ui::NumericValueEdit* const edit, const QString& errorText)
        {
            return static_cast<std::uint32_t>(u64(edit, errorText));
        }

        // u16 作用：读取 16 位数值框（范围已由控件限制）；失败时记录 errorText 并返回 0。
        std::uint16_t u16(const ks::ui::NumericValueEdit* const edit, const QString& errorText)
        {
            return static_cast<std::uint16_t>(u64(edit, errorText));
        }

        // flags 作用：读取位标志编辑器；原始值非法时记录 errorText 并返回 0。
        std::uint32_t flags(const ks::ui::FlagMaskEditor* const editor, const QString& errorText)
        {
            std::uint32_t value = 0;
            if (!readFlags(editor, &value))
            {
                fail(errorText);
            }
            return value;
        }

        // fail 作用：只保留第一处失败的说明。
        void fail(const QString& errorText)
        {
            if (m_ok)
            {
                m_ok = false;
                m_error = errorText;
            }
        }

        // ok / error 作用：返回是否全部成功，以及第一处失败的说明。
        bool ok() const
        {
            return m_ok;
        }
        QString error() const
        {
            return m_error;
        }

    private:
        bool m_ok = true;   // m_ok：目前为止是否全部读取成功。
        QString m_error;    // m_error：第一处失败的说明（中文源文）。
    };

    // clearEdits 作用：清空一组输入框（数值框留空等于 0）。
    void clearEdits(const QList<QLineEdit*>& edits)
    {
        for (QLineEdit* edit : edits)
        {
            if (edit != nullptr)
            {
                edit->clear();
            }
        }
    }

    // setChecks 作用：把一组复选框统一设为 checked。
    void setChecks(const QList<QCheckBox*>& checks, const bool checked)
    {
        for (QCheckBox* check : checks)
        {
            if (check != nullptr)
            {
                check->setChecked(checked);
            }
        }
    }
}

bool ProcessCreatePage::isTokenMode() const
{
    // 创建方式 1 表示“使用其它进程的令牌”（CreateProcessAsUserW 路径）。
    return m_methodCombo != nullptr && m_methodCombo->value() == 1;
}

std::uint32_t ProcessCreatePage::currentStartupFlags() const
{
    if (m_startupFlagsEditor == nullptr)
    {
        return 0U;
    }
    return static_cast<std::uint32_t>(m_startupFlagsEditor->value());
}

void ProcessCreatePage::connectApplicability()
{
    // 1) 显隐联动：创建方式、各“使用/自定义”复选框与启动标志变化时重新计算可见字段。
    connect(m_methodCombo, &ks::ui::EnumValueCombo::valueChanged, this, [this](qint64) {
        syncApplicability();
    });
    connect(m_startupFlagsEditor, &ks::ui::FlagMaskEditor::valueChanged, this, [this](quint64) {
        syncApplicability();
    });
    const QList<QCheckBox*> applicabilityChecks{
        m_useApplicationNameCheck, m_useCommandLineCheck, m_useCurrentDirectoryCheck,
        m_useEnvironmentCheck, m_useStartupInfoCheck, m_useProcessSecurityCheck,
        m_useThreadSecurityCheck, m_useProcessInfoCheck
    };
    for (QCheckBox* check : applicabilityChecks)
    {
        connect(check, &QCheckBox::toggled, this, [this](bool) {
            syncApplicability();
        });
    }

    // 2) 选择程序路径后，若命令行为空则自动填入带引号的路径（与旧页面一致，不改变勾选状态）。
    connect(m_applicationNameEdit, &QLineEdit::textChanged, this, [this](const QString& textValue) {
        if (textValue.trimmed().isEmpty() || m_commandLineEdit == nullptr)
        {
            return;
        }
        if (m_commandLineEdit->text().trimmed().isEmpty())
        {
            m_commandLineEdit->setText(QStringLiteral("\"%1\"").arg(textValue.trimmed()));
        }
    });

    // 3) 浏览按钮：选择后自动勾选对应项。
    connect(m_applicationBrowseButton, &QPushButton::clicked, this, [this]() {
        browseApplicationPath();
    });
    connect(m_currentDirectoryBrowseButton, &QPushButton::clicked, this, [this]() {
        browseCurrentDirectory();
    });

    // 4) 执行与恢复默认：执行交给 ProcessDock 提供的回调。
    connect(m_launchButton, &QPushButton::clicked, this, [this]() {
        if (m_launchHandler)
        {
            m_launchHandler();
        }
    });
    connect(m_resetButton, &QPushButton::clicked, this, [this]() {
        resetForm();
    });

    // 5) 令牌特权分区内的两个动作。
    connect(m_applyTokenPrivilegeButton, &QPushButton::clicked, this, [this]() {
        if (m_applyTokenHandler)
        {
            m_applyTokenHandler();
        }
    });
    connect(m_resetTokenPrivilegeButton, &QPushButton::clicked, this, [this]() {
        resetTokenPrivilegeActions();
        appendResultLine(QStringLiteral("已重置全部特权动作到“保持”。"));
    });
}

void ProcessCreatePage::syncApplicability()
{
    // 1) 令牌模式：令牌来源与特权调整两个分区只在借用令牌时显示。
    const bool tokenMode = isTokenMode();
    setWidgetVisible(m_tokenSourceSection, tokenMode);
    setWidgetVisible(m_tokenPrivilegeSection, tokenMode);

    // 2) 程序与参数：勾选“指定/自定义”后才显示对应输入。
    const bool useEnvironment = isChecked(m_useEnvironmentCheck);
    setRowVisible(m_applicationNameRow, isChecked(m_useApplicationNameCheck));
    setRowVisible(m_commandLineRow, isChecked(m_useCommandLineCheck));
    setRowVisible(m_currentDirectoryRow, isChecked(m_useCurrentDirectoryCheck));
    setRowVisible(m_environmentRow, useEnvironment);
    setRowVisible(m_environmentUnicodeRow, useEnvironment);

    // 3) 窗口与控制台：自定义启动信息时显示；受启动标志控制的字段再按对应位显示。
    const bool customStartup = isChecked(m_useStartupInfoCheck);
    const std::uint32_t startupFlags = currentStartupFlags();
    const auto flagEnabled = [customStartup, startupFlags](const std::uint32_t mask) {
        return customStartup && (startupFlags & mask) != 0U;
    };
    setRowVisible(m_startupFlagsRow, customStartup);
    setRowVisible(m_titleRow, customStartup);
    setRowVisible(m_desktopRow, customStartup);
    setRowVisible(m_showWindowRow, flagEnabled(process_create_catalog::kStartfUseShowWindow));
    setRowVisible(m_positionRow, flagEnabled(process_create_catalog::kStartfUsePosition));
    setRowVisible(m_sizeRow, flagEnabled(process_create_catalog::kStartfUseSize));
    setRowVisible(m_countCharsRow, flagEnabled(process_create_catalog::kStartfUseCountChars));
    setRowVisible(m_fillAttributeRow, flagEnabled(process_create_catalog::kStartfUseFillAttribute));
    setWidgetVisible(m_advancedStartupSection, customStartup);

    // 4) 安全属性与输出结构初值：勾选后显示字段；折叠摘要写明是否已自定义。
    const bool customProcessSecurity = isChecked(m_useProcessSecurityCheck);
    const bool customThreadSecurity = isChecked(m_useThreadSecurityCheck);
    setRowsVisible(m_processSecurityRows, customProcessSecurity);
    setRowsVisible(m_threadSecurityRows, customThreadSecurity);
    setRowsVisible(m_processInfoRows, isChecked(m_useProcessInfoCheck));
    if (m_securityGroup != nullptr)
    {
        const bool customSecurity = customProcessSecurity || customThreadSecurity;
        ks::ui::SetFoldParameterSectionSummary(
            m_securityGroup,
            customSecurity ? QStringLiteral("已自定义安全属性") : QStringLiteral("默认安全设置"));
    }
}

ks::process::CreateProcessRequest ProcessCreatePage::buildRequest(
    bool* const buildOk,
    QString* const errorTextOut) const
{
    ks::process::CreateProcessRequest request;
    if (buildOk != nullptr)
    {
        *buildOk = false;
    }
    FieldReader reader;

    // 1) 程序与参数：文字原样（去首尾空白）读取，是否传入由复选框决定。
    request.useApplicationName = isChecked(m_useApplicationNameCheck);
    request.applicationName = (m_applicationNameEdit != nullptr) ? m_applicationNameEdit->text().trimmed().toStdString() : std::string();
    request.useCommandLine = isChecked(m_useCommandLineCheck);
    request.commandLine = (m_commandLineEdit != nullptr) ? m_commandLineEdit->text().trimmed().toStdString() : std::string();
    request.useCurrentDirectory = isChecked(m_useCurrentDirectoryCheck);
    request.currentDirectory = (m_currentDirectoryEdit != nullptr) ? m_currentDirectoryEdit->text().trimmed().toStdString() : std::string();

    // 2) 环境变量：勾选且至少一行非空时才传环境块；勾选但为空时仍传空指针（继承父进程环境）。
    request.useEnvironment = isChecked(m_useEnvironmentCheck);
    request.environmentUnicode = isChecked(m_environmentUnicodeCheck);
    if (request.useEnvironment && m_environmentEditor != nullptr)
    {
        const QStringList envLines = m_environmentEditor->toPlainText().split('\n');
        for (const QString& lineText : envLines)
        {
            const QString trimmedText = lineText.trimmed();
            if (!trimmedText.isEmpty())
            {
                request.environmentEntries.push_back(trimmedText.toStdString());
            }
        }
        if (request.environmentEntries.empty())
        {
            request.useEnvironment = false;
        }
    }

    // 3) 句柄继承与创建标志；创建标志里已含 Unicode 环境位时以最终标志为准。
    request.inheritHandles = isChecked(m_inheritHandleCheck);
    request.creationFlags = reader.flags(m_creationFlagsEditor, QStringLiteral("创建标志的原始值无效。"));
    if ((request.creationFlags & process_create_catalog::kCreationFlagUnicodeEnvironment) != 0U)
    {
        request.environmentUnicode = true;
    }

    // 4) 进程/线程安全属性：只在勾选自定义时读取。
    request.processAttributes.useValue = isChecked(m_useProcessSecurityCheck);
    if (request.processAttributes.useValue)
    {
        auto& attributes = request.processAttributes;
        attributes.nLength = reader.u32(m_processSecurityLengthEdit,
            QStringLiteral("Process SECURITY_ATTRIBUTES.nLength 解析失败。"));
        attributes.securityDescriptor = reader.u64(m_processSecurityDescriptorEdit,
            QStringLiteral("Process SECURITY_ATTRIBUTES.lpSecurityDescriptor 解析失败。"));
        attributes.inheritHandle = isChecked(m_processSecurityInheritCheck);
    }
    request.threadAttributes.useValue = isChecked(m_useThreadSecurityCheck);
    if (request.threadAttributes.useValue)
    {
        auto& attributes = request.threadAttributes;
        attributes.nLength = reader.u32(m_threadSecurityLengthEdit,
            QStringLiteral("Thread SECURITY_ATTRIBUTES.nLength 解析失败。"));
        attributes.securityDescriptor = reader.u64(m_threadSecurityDescriptorEdit,
            QStringLiteral("Thread SECURITY_ATTRIBUTES.lpSecurityDescriptor 解析失败。"));
        attributes.inheritHandle = isChecked(m_threadSecurityInheritCheck);
    }

    // 5) 启动信息：常规字段始终读取；受启动标志控制的字段只在对应位勾选时读取。
    request.startupInfo.useValue = isChecked(m_useStartupInfoCheck);
    if (request.startupInfo.useValue)
    {
        auto& startup = request.startupInfo;
        startup.cb = reader.u32(m_cbEdit, QStringLiteral("STARTUPINFO.cb 解析失败。"));
        startup.lpReserved = (m_reservedEdit != nullptr ? m_reservedEdit->text() : QString()).toStdString();
        startup.lpDesktop = (m_desktopEdit != nullptr ? m_desktopEdit->text() : QString()).toStdString();
        startup.lpTitle = (m_titleEdit != nullptr ? m_titleEdit->text() : QString()).toStdString();
        startup.dwFlags = reader.flags(m_startupFlagsEditor, QStringLiteral("STARTUPINFO.dwFlags 解析失败。"));
        const auto flagSet = [&startup](const std::uint32_t mask) {
            return (startup.dwFlags & mask) != 0U;
        };

        // 5.1) 位置与大小：对应 STARTF_USEPOSITION / STARTF_USESIZE。
        if (flagSet(process_create_catalog::kStartfUsePosition))
        {
            startup.dwX = reader.u32(m_xEdit, QStringLiteral("STARTUPINFO.dwX 解析失败。"));
            startup.dwY = reader.u32(m_yEdit, QStringLiteral("STARTUPINFO.dwY 解析失败。"));
        }
        if (flagSet(process_create_catalog::kStartfUseSize))
        {
            startup.dwXSize = reader.u32(m_xSizeEdit, QStringLiteral("STARTUPINFO.dwXSize 解析失败。"));
            startup.dwYSize = reader.u32(m_ySizeEdit, QStringLiteral("STARTUPINFO.dwYSize 解析失败。"));
        }

        // 5.2) 控制台缓冲区与颜色：对应 STARTF_USECOUNTCHARS / STARTF_USEFILLATTRIBUTE。
        if (flagSet(process_create_catalog::kStartfUseCountChars))
        {
            startup.dwXCountChars = reader.u32(m_xCountCharsEdit, QStringLiteral("STARTUPINFO.dwXCountChars 解析失败。"));
            startup.dwYCountChars = reader.u32(m_yCountCharsEdit, QStringLiteral("STARTUPINFO.dwYCountChars 解析失败。"));
        }
        if (flagSet(process_create_catalog::kStartfUseFillAttribute))
        {
            startup.dwFillAttribute = reader.flags(m_fillAttributeEditor,
                QStringLiteral("STARTUPINFO.dwFillAttribute 解析失败。"));
        }

        // 5.3) 显示方式：对应 STARTF_USESHOWWINDOW；下拉框已把原始数字限制在 0~65535。
        if (flagSet(process_create_catalog::kStartfUseShowWindow) && m_showWindowCombo != nullptr)
        {
            bool showOk = false;
            const qint64 showValue = m_showWindowCombo->value(&showOk);
            if (showOk)
            {
                startup.wShowWindow = static_cast<std::uint16_t>(showValue);
            }
            else
            {
                reader.fail(QStringLiteral("STARTUPINFO.wShowWindow 解析失败。"));
            }
        }

        // 5.4) 保留字段与标准句柄：不受上述启动标志控制，始终读取。
        startup.cbReserved2 = reader.u16(m_cbReserved2Edit, QStringLiteral("STARTUPINFO.cbReserved2 解析失败。"));
        startup.lpReserved2 = reader.u64(m_reserved2PtrEdit, QStringLiteral("STARTUPINFO.lpReserved2 解析失败。"));
        startup.hStdInput = reader.u64(m_stdInputEdit, QStringLiteral("STARTUPINFO.hStdInput 解析失败。"));
        startup.hStdOutput = reader.u64(m_stdOutputEdit, QStringLiteral("STARTUPINFO.hStdOutput 解析失败。"));
        startup.hStdError = reader.u64(m_stdErrorEdit, QStringLiteral("STARTUPINFO.hStdError 解析失败。"));
    }

    // 6) 输出结构初值：只在勾选时读取（后端始终使用自己的输出缓冲区）。
    request.processInfo.useValue = isChecked(m_useProcessInfoCheck);
    if (request.processInfo.useValue)
    {
        auto& processInfo = request.processInfo;
        processInfo.hProcess = reader.u64(m_piProcessHandleEdit, QStringLiteral("PROCESS_INFORMATION.hProcess 解析失败。"));
        processInfo.hThread = reader.u64(m_piThreadHandleEdit, QStringLiteral("PROCESS_INFORMATION.hThread 解析失败。"));
        processInfo.dwProcessId = reader.u32(m_piPidEdit, QStringLiteral("PROCESS_INFORMATION.dwProcessId 解析失败。"));
        processInfo.dwThreadId = reader.u32(m_piTidEdit, QStringLiteral("PROCESS_INFORMATION.dwThreadId 解析失败。"));
    }

    // 7) 令牌模式：来源 PID、访问权限、主令牌选项与特权调整。
    request.tokenModeEnabled = isTokenMode();
    if (reader.ok() && request.tokenModeEnabled)
    {
        ks::process::CreateProcessRequest tokenRequest;
        QString tokenError;
        if (buildTokenPrivilegeRequest(&tokenRequest, &tokenError))
        {
            request.tokenSourcePid = tokenRequest.tokenSourcePid;
            request.tokenDesiredAccess = tokenRequest.tokenDesiredAccess;
            request.duplicatePrimaryToken = tokenRequest.duplicatePrimaryToken;
            request.tokenPrivilegeEdits = std::move(tokenRequest.tokenPrivilegeEdits);
        }
        else
        {
            reader.fail(tokenError);
        }
    }

    // 8) 汇总：任一字段失败时报告第一处失败，请求不可提交。
    if (!reader.ok())
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = reader.error();
        }
        return request;
    }
    if (buildOk != nullptr)
    {
        *buildOk = true;
    }
    if (errorTextOut != nullptr)
    {
        errorTextOut->clear();
    }
    return request;
}

bool ProcessCreatePage::buildTokenPrivilegeRequest(
    ks::process::CreateProcessRequest* const requestOut,
    QString* const errorTextOut) const
{
    // 仅应用令牌调整时不需要路径、环境、启动信息等参数，只校验令牌相关字段。
    const auto failBuild = [errorTextOut](const QString& textValue) {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = textValue;
        }
        return false;
    };
    if (requestOut == nullptr)
    {
        return failBuild(QStringLiteral("内部错误：requestOut 为空。"));
    }

    // 1) 模式检查：只有借用令牌时才能调整令牌。
    ks::process::CreateProcessRequest request;
    request.tokenModeEnabled = isTokenMode();
    if (!request.tokenModeEnabled)
    {
        return failBuild(QStringLiteral("当前不是 Token 模式，无法仅应用令牌调整。"));
    }

    // 2) 来源 PID 与访问权限：解析规则与旧页面一致（十进制，0x 开头按十六进制）。
    quint64 pidValue = 0;
    if (!readProcessSelectorPid(m_tokenSourceProcessSelector, &pidValue))
    {
        return failBuild(QStringLiteral("Token 模式 source PID 解析失败。"));
    }
    request.tokenSourcePid = static_cast<std::uint32_t>(pidValue);
    if (!readFlags(m_tokenAccessEditor, &request.tokenDesiredAccess))
    {
        return failBuild(QStringLiteral("Token 模式 desired access 解析失败。"));
    }

    // 3) 主令牌选项与特权表动作。
    request.duplicatePrimaryToken = isChecked(m_tokenDuplicatePrimaryCheck);
    request.tokenPrivilegeEdits = collectTokenPrivilegeEdits();

    *requestOut = std::move(request);
    if (errorTextOut != nullptr)
    {
        errorTextOut->clear();
    }
    return true;
}

void ProcessCreatePage::resetForm()
{
    // 1) 启动方式与程序参数：恢复为直接创建、全部不传。
    if (m_methodCombo != nullptr)
    {
        m_methodCombo->setValue(0);
    }
    if (m_creationFlagsEditor != nullptr)
    {
        m_creationFlagsEditor->setValue(0);
    }
    setChecks({ m_inheritHandleCheck, m_useApplicationNameCheck, m_useCommandLineCheck,
        m_useCurrentDirectoryCheck, m_useEnvironmentCheck }, false);
    setChecks({ m_environmentUnicodeCheck }, true);
    clearEdits({ m_applicationNameEdit, m_commandLineEdit, m_currentDirectoryEdit });
    if (m_environmentEditor != nullptr)
    {
        m_environmentEditor->clear();
    }

    // 2) 安全属性：不自定义，数值清空（等于 0）。
    setChecks({ m_useProcessSecurityCheck, m_processSecurityInheritCheck,
        m_useThreadSecurityCheck, m_threadSecurityInheritCheck }, false);
    clearEdits({ m_processSecurityLengthEdit, m_processSecurityDescriptorEdit,
        m_threadSecurityLengthEdit, m_threadSecurityDescriptorEdit });

    // 3) 启动信息：保持自定义，所有字段与标志清零。
    setChecks({ m_useStartupInfoCheck }, true);
    if (m_startupFlagsEditor != nullptr)
    {
        m_startupFlagsEditor->setValue(0);
    }
    if (m_showWindowCombo != nullptr)
    {
        m_showWindowCombo->setValue(0);
    }
    if (m_fillAttributeEditor != nullptr)
    {
        m_fillAttributeEditor->setValue(0);
    }
    clearEdits({ m_titleEdit, m_desktopEdit, m_reservedEdit, m_xEdit, m_yEdit, m_xSizeEdit, m_ySizeEdit,
        m_xCountCharsEdit, m_yCountCharsEdit, m_cbEdit, m_cbReserved2Edit, m_reserved2PtrEdit,
        m_stdInputEdit, m_stdOutputEdit, m_stdErrorEdit });

    // 4) 输出结构初值：保持勾选，初值清空。
    setChecks({ m_useProcessInfoCheck }, true);
    clearEdits({ m_piProcessHandleEdit, m_piThreadHandleEdit, m_piPidEdit, m_piTidEdit });

    // 5) 令牌：来源 PID 清空，访问权限恢复默认掩码，特权动作全部保持。
    if (m_tokenSourceProcessSelector != nullptr)
    {
        m_tokenSourceProcessSelector->setPidText(0U);
    }
    if (m_tokenAccessEditor != nullptr)
    {
        m_tokenAccessEditor->setValue(process_create_catalog::kDefaultTokenDesiredAccess);
    }
    setChecks({ m_tokenDuplicatePrimaryCheck }, true);
    resetTokenPrivilegeActions();

    // 6) 结果：清空日志与结论摘要，再写一行提示；正在进行的创建不受影响，进度行保持原状。
    if (m_resultSummaryLabel != nullptr)
    {
        m_resultSummaryLabel->setVisible(false);
    }
    if (m_resultOutput != nullptr)
    {
        m_resultOutput->clear();
    }
    syncApplicability();
    appendResultLine(QStringLiteral("已恢复创建进程表单默认值。"));
}
