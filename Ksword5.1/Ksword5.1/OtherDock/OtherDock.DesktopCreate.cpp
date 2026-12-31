#include "../UI/StructuredFieldView.h"
#include "OtherDock.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ParameterForm.h"
#include "../UI/FlagMaskEditor.h"
#include "../UI/NumericValueEdit.h"
#include "../UI/CodeEditorWidget.h"
#include "../theme.h"
#include "../Internationalization/LanguageManager.h"

// ============================================================
// OtherDock.DesktopCreate.cpp
// 作用说明：
// 1) 承载“桌面管理”页的新建桌面弹窗与 CreateDesktop/CreateDesktopEx 调用；
// 2) 把名称、堆大小、访问掩码、继承句柄、安全描述符等详细参数放入弹窗集中设置；
// 3) “其他进程不可访问”通过私有 DACL + 保留/继承创建句柄实现，避免其它进程按名称打开。
// ============================================================

#include <QCheckBox>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include "../UI/SecondaryPageLayout.h"
#include "../UI/UI_All.h"
#include <QScrollArea>
#include <QGroupBox>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include "../UI/CodeTextEdit.h"
#include <QPushButton>
#include <QStringList>
#include <QVBoxLayout>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <sddl.h>

#ifndef DF_ALLOWOTHERACCOUNTHOOK
#define DF_ALLOWOTHERACCOUNTHOOK 0x0001
#endif

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <utility>
#include <vector>

namespace
{
    // CreateDesktopExWProc：
    // - 作用：动态绑定 CreateDesktopExW，避免旧 SDK 宏条件导致声明缺失；
    // - 返回：成功时返回新桌面句柄，失败时返回 nullptr 并设置 GetLastError。
    using CreateDesktopExWProc = HDESK(WINAPI*)(
        LPCWSTR,
        LPCWSTR,
        DEVMODEW*,
        DWORD,
        ACCESS_MASK,
        LPSECURITY_ATTRIBUTES,
        ULONG,
        PVOID);

    // SecurityDescriptorHolder：
    // - 作用：让 SECURITY_DESCRIPTOR / ACL / LocalFree 缓冲在 CreateDesktop 调用期间保持有效；
    // - 输入：由 buildSecurityDescriptorHolder 按默认/私有/SDDL 三种模式填充；
    // - 输出：descriptor() 返回可传给 SECURITY_ATTRIBUTES 的指针。
    struct SecurityDescriptorHolder
    {
        SECURITY_DESCRIPTOR descriptorStorage{}; // descriptorStorage：私有 DACL 模式下的绝对安全描述符。
        bool descriptorInitialized = false;       // descriptorInitialized：descriptorStorage 是否已初始化。
        std::vector<BYTE> aclBuffer;              // aclBuffer：私有 DACL 内存。
        PSECURITY_DESCRIPTOR localDescriptor = nullptr; // localDescriptor：SDDL API 分配的描述符。

        ~SecurityDescriptorHolder()
        {
            if (localDescriptor != nullptr)
            {
                ::LocalFree(localDescriptor);
            }
        }

        PSECURITY_DESCRIPTOR descriptor() const
        {
            if (localDescriptor != nullptr)
            {
                return localDescriptor;
            }
            if (descriptorInitialized)
            {
                return const_cast<SECURITY_DESCRIPTOR*>(&descriptorStorage);
            }
            return nullptr;
        }
    };

    // queryUserObjectNameForCreateDialog：
    // - 作用：读取当前窗口站名称，用于弹窗展示“创建目标”；
    // - 输入：Win32 用户对象句柄；
    // - 输出：成功返回对象名，失败返回空字符串。
    QString queryUserObjectNameForCreateDialog(HANDLE userObjectHandle)
    {
        if (userObjectHandle == nullptr)
        {
            return QString();
        }

        DWORD requiredBytes = 0;
        ::GetUserObjectInformationW(userObjectHandle, UOI_NAME, nullptr, 0, &requiredBytes);
        if (requiredBytes < sizeof(wchar_t))
        {
            return QString();
        }

        std::vector<wchar_t> nameBuffer(requiredBytes / sizeof(wchar_t) + 1, L'\0');
        const BOOL queryOk = ::GetUserObjectInformationW(
            userObjectHandle,
            UOI_NAME,
            nameBuffer.data(),
            static_cast<DWORD>(nameBuffer.size() * sizeof(wchar_t)),
            &requiredBytes);
        return queryOk != FALSE
            ? QString::fromWCharArray(nameBuffer.data()).trimmed()
            : QString();
    }

    // desktopCreateInputStyle：
    // - 作用：给弹窗输入框使用与主界面一致的蓝色边框风格；
    // - 输入：无；
    // - 输出：Qt stylesheet 字符串。
    QString desktopCreateInputStyle()
    {
        return QStringLiteral(
            "QLineEdit,QSpinBox,QPlainTextEdit{"
            "  border:1px solid %1;"
            "  border-radius:3px;"
            "  background:%2;"
            "  color:%3;"
            "  padding:3px 6px;"
            "}")
            .arg(KswordTheme::BorderHex())
            .arg(KswordTheme::SurfaceHex())
            .arg(KswordTheme::TextPrimaryHex());
    }

    // desktopCreateDefaultAccess：
    // - 作用：提供适合 UI 创建/切换/查询的默认桌面访问掩码；
    // - 输入：无；
    // - 输出：DESKTOP_* 与标准访问权限的组合。
    ACCESS_MASK desktopCreateDefaultAccess()
    {
        return DESKTOP_CREATEWINDOW
            | DESKTOP_CREATEMENU
            | DESKTOP_ENUMERATE
            | DESKTOP_HOOKCONTROL
            | DESKTOP_READOBJECTS
            | DESKTOP_SWITCHDESKTOP
            | DESKTOP_WRITEOBJECTS
            | READ_CONTROL
            | WRITE_DAC;
    }

    // desktopAccessFlagOptions：
    // - 作用：列出新建桌面弹窗可勾选的 12 个访问权限位，顺序即显示顺序；
    // - 调用方式：创建访问掩码编辑器时传给 FlagMaskEditor::setFlags，摘要也用它反查常量名；
    // - 输入：无；
    // - 输出：每项含掩码位、中文名称与 Win32 常量名（常量名只作为悬停提示和摘要文字）。
    QList<ks::ui::FlagMaskOption> desktopAccessFlagOptions()
    {
        return {
            { DESKTOP_CREATEWINDOW, QStringLiteral("创建窗口"), QStringLiteral("DESKTOP_CREATEWINDOW") },
            { DESKTOP_CREATEMENU, QStringLiteral("创建菜单"), QStringLiteral("DESKTOP_CREATEMENU") },
            { DESKTOP_ENUMERATE, QStringLiteral("枚举桌面"), QStringLiteral("DESKTOP_ENUMERATE") },
            { DESKTOP_HOOKCONTROL, QStringLiteral("设置钩子"), QStringLiteral("DESKTOP_HOOKCONTROL") },
            { DESKTOP_JOURNALPLAYBACK, QStringLiteral("日志回放"), QStringLiteral("DESKTOP_JOURNALPLAYBACK") },
            { DESKTOP_JOURNALRECORD, QStringLiteral("日志录制"), QStringLiteral("DESKTOP_JOURNALRECORD") },
            { DESKTOP_READOBJECTS, QStringLiteral("读取对象"), QStringLiteral("DESKTOP_READOBJECTS") },
            { DESKTOP_SWITCHDESKTOP, QStringLiteral("切换桌面"), QStringLiteral("DESKTOP_SWITCHDESKTOP") },
            { DESKTOP_WRITEOBJECTS, QStringLiteral("写入对象"), QStringLiteral("DESKTOP_WRITEOBJECTS") },
            { READ_CONTROL, QStringLiteral("读取权限"), QStringLiteral("READ_CONTROL") },
            { WRITE_DAC, QStringLiteral("修改权限"), QStringLiteral("WRITE_DAC") },
            { WRITE_OWNER, QStringLiteral("修改所有者"), QStringLiteral("WRITE_OWNER") }
        };
    }

    // completeDesiredAccess：
    // - 作用：在访问掩码编辑器的值上补齐 dwDesiredAccess；
    // - 调用方式：生成摘要与真正创建桌面前各调用一次，两处结果一致；
    // - 输入：editorValue 为编辑器当前值（含用户在原始值框写入、未列出的位）；
    // - 输出：最终访问掩码，申请读取/修改权限或修改所有者时自动补齐 READOBJECTS/WRITEOBJECTS。
    ACCESS_MASK completeDesiredAccess(const quint64 editorValue)
    {
        // desiredAccess：截取到 32 位访问掩码后的结果，编辑器上限即 0xFFFFFFFF。
        ACCESS_MASK desiredAccess = static_cast<ACCESS_MASK>(editorValue);

        const bool standardSecurityRequested =
            (desiredAccess & (READ_CONTROL | WRITE_DAC | WRITE_OWNER)) != 0;
        if (standardSecurityRequested)
        {
            desiredAccess |= DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS;
        }
        return desiredAccess;
    }

    // accessMaskToText：
    // - 作用：把访问掩码转换成十六进制和权限名列表；
    // - 输入：desiredAccess 为最终访问掩码；accessOptions 为权限位列表，悬停提示字段即常量名；
    // - 输出：弹窗摘要和日志中的可读文本。
    QString accessMaskToText(
        const ACCESS_MASK desiredAccess,
        const QList<ks::ui::FlagMaskOption>& accessOptions)
    {
        // nameList：desiredAccess 中已置位的权限常量名。
        QStringList nameList;
        for (const ks::ui::FlagMaskOption& option : accessOptions)
        {
            if ((desiredAccess & static_cast<ACCESS_MASK>(option.mask)) != 0)
            {
                nameList << option.toolTip;
            }
        }
        return QStringLiteral("0x%1 (%2)")
            .arg(static_cast<qulonglong>(desiredAccess), 8, 16, QChar('0'))
            .arg(nameList.isEmpty() ? QStringLiteral("无") : nameList.join(QStringLiteral(" | ")))
            .toUpper();
    }

    // buildPrivateDenyAllDescriptor：
    // - 作用：构造“空 DACL”安全描述符，阻止其它进程通过 OpenDesktopW 按名称重新打开；
    // - 输入：holder 用于保存 SECURITY_DESCRIPTOR 和 ACL 内存；
    // - 输出：成功返回 true，失败返回 false 并填充 errorText。
    bool buildPrivateDenyAllDescriptor(SecurityDescriptorHolder& holder, QString& errorText)
    {
        holder.aclBuffer.resize(sizeof(ACL));

        PSECURITY_DESCRIPTOR descriptor = &holder.descriptorStorage;
        PACL privateAcl = reinterpret_cast<PACL>(holder.aclBuffer.data());
        if (::InitializeSecurityDescriptor(descriptor, SECURITY_DESCRIPTOR_REVISION) == FALSE)
        {
            errorText = QStringLiteral("InitializeSecurityDescriptor 失败，错误码=%1").arg(::GetLastError());
            return false;
        }
        holder.descriptorInitialized = true;
        if (::InitializeAcl(privateAcl, static_cast<DWORD>(holder.aclBuffer.size()), ACL_REVISION) == FALSE)
        {
            errorText = QStringLiteral("InitializeAcl 失败，错误码=%1").arg(::GetLastError());
            return false;
        }
        if (::SetSecurityDescriptorDacl(descriptor, TRUE, privateAcl, FALSE) == FALSE)
        {
            errorText = QStringLiteral("SetSecurityDescriptorDacl 失败，错误码=%1").arg(::GetLastError());
            return false;
        }
        return true;
    }

    // buildSddlDescriptor：
    // - 作用：把用户输入的 SDDL 转换为 SECURITY_DESCRIPTOR；
    // - 输入：sddlText 为弹窗中的自定义安全描述符；
    // - 输出：成功返回 true，holder.localDescriptor 负责 LocalFree。
    bool buildSddlDescriptor(
        const QString& sddlText,
        SecurityDescriptorHolder& holder,
        QString& errorText)
    {
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        const BOOL convertOk = ::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            reinterpret_cast<LPCWSTR>(sddlText.utf16()),
            SDDL_REVISION_1,
            &descriptor,
            nullptr);
        if (convertOk == FALSE || descriptor == nullptr)
        {
            errorText = QStringLiteral("SDDL 转换失败，错误码=%1").arg(::GetLastError());
            return false;
        }
        holder.localDescriptor = descriptor;
        return true;
    }

    // loadCreateDesktopExW：
    // - 作用：从 user32.dll 动态获取 CreateDesktopExW；
    // - 输入：无；
    // - 输出：函数指针，系统不支持时返回 nullptr。
    CreateDesktopExWProc loadCreateDesktopExW()
    {
        HMODULE user32Module = ::GetModuleHandleW(L"user32.dll");
        if (user32Module == nullptr)
        {
            return nullptr;
        }
        return reinterpret_cast<CreateDesktopExWProc>(
            ::GetProcAddress(user32Module, "CreateDesktopExW"));
    }

    // createDesktopWithParameters：
    // - 作用：根据弹窗参数调用 CreateDesktopW 或 CreateDesktopExW；
    // - 输入：desktopName/flags/access/securityAttributes/heapSizeKb；
    // - 输出：成功返回 HDESK，失败返回 nullptr 并填充 errorCodeOut。
    HDESK createDesktopWithParameters(
        const QString& desktopName,
        const DWORD flags,
        const ACCESS_MASK desiredAccess,
        SECURITY_ATTRIBUTES* securityAttributes,
        const DWORD heapSizeKb,
        DWORD& errorCodeOut)
    {
        errorCodeOut = ERROR_SUCCESS;
        if (heapSizeKb > 0)
        {
            CreateDesktopExWProc createDesktopExW = loadCreateDesktopExW();
            if (createDesktopExW == nullptr)
            {
                errorCodeOut = ERROR_PROC_NOT_FOUND;
                return nullptr;
            }
            HDESK desktopHandle = createDesktopExW(
                reinterpret_cast<LPCWSTR>(desktopName.utf16()),
                nullptr,
                nullptr,
                flags,
                desiredAccess,
                securityAttributes,
                heapSizeKb,
                nullptr);
            errorCodeOut = desktopHandle != nullptr ? ERROR_SUCCESS : ::GetLastError();
            return desktopHandle;
        }

        HDESK desktopHandle = ::CreateDesktopW(
            reinterpret_cast<LPCWSTR>(desktopName.utf16()),
            nullptr,
            nullptr,
            flags,
            desiredAccess,
            securityAttributes);
        errorCodeOut = desktopHandle != nullptr ? ERROR_SUCCESS : ::GetLastError();
        return desktopHandle;
    }
}

void OtherDock::showCreateDesktopDialog()
{
    kLogEvent dialogEvent;
    info << dialogEvent << "[OtherDock] 打开新建桌面参数弹窗。" << eol;

    QDialog dialog(this);
    dialog.setWindowTitle(QStringLiteral("新建桌面 - 参数设置"));
    ks::ui::StyleSecondaryWindow(&dialog);
    dialog.resize(1060, 760);

    QVBoxLayout* rootLayout = new QVBoxLayout(&dialog);
    rootLayout->setContentsMargins(0, 0, 0, 0);
    rootLayout->setSpacing(0);
    // 创建参数按基础设置与访问预览分列；小窗口自动改为纵向排列。
    auto* scroll = new QScrollArea(&dialog);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    auto* content = new QWidget(scroll);
    auto* contentLayout = new QVBoxLayout(content);
    ks::ui::StyleSecondaryContentLayout(contentLayout);
    scroll->setWidget(content);
    rootLayout->addWidget(scroll, 1);
    auto* primary = new QWidget(content);
    auto* primaryLayout = new QVBoxLayout(primary);
    primaryLayout->setContentsMargins(0, 0, 0, 0);
    primaryLayout->setSpacing(12);
    auto* secondary = new QWidget(content);
    auto* secondaryLayout = new QVBoxLayout(secondary);
    secondaryLayout->setContentsMargins(0, 0, 0, 0);
    secondaryLayout->setSpacing(12);
    QLabel* introLabel = new QLabel(
        QStringLiteral("创建目标为当前进程窗口站；详细参数会直接传入 CreateDesktopW/CreateDesktopExW。"),
        &dialog);
    introLabel->setWordWrap(true);
    contentLayout->addWidget(introLabel);

    // ===================== 基础参数 =====================
    // basicGroup：桌面名称、所属窗口站、堆大小与创建标志；每个字段下方一行说明。
    QGroupBox* basicGroup = new QGroupBox(QStringLiteral("基础参数"), &dialog);
    QVBoxLayout* basicLayout = new QVBoxLayout(basicGroup);
    ks::ui::StyleParameterSection(basicGroup);
    ks::ui::SetParameterSectionDescription(basicGroup, QStringLiteral("设置新桌面的名称、堆大小与创建标志"));
    // basicForm：基础参数字段表单，与“安全与继承”表单共用标签列宽。
    auto* basicForm = new ks::ui::ParameterForm(basicGroup);
    basicLayout->addWidget(basicForm);
    QLineEdit* desktopNameEdit = new QLineEdit(
        QStringLiteral("KswordDesktop_%1").arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd_HHmmss"))),
        basicForm);
    QLineEdit* windowStationEdit = new QLineEdit(
        queryUserObjectNameForCreateDialog(::GetProcessWindowStation()),
        basicForm);
    // heapSizeEdit：桌面堆大小（KB，十进制，0x 前缀按十六进制）；留空或 0 时走 CreateDesktopW 使用系统默认。
    auto* heapSizeEdit = new ks::ui::NumericValueEdit(basicForm, 10);
    heapSizeEdit->setRange(0, 262144);
    heapSizeEdit->setAllowEmpty(true, 0);
    heapSizeEdit->setUnitSuffix(QStringLiteral("KB"));
    QCheckBox* allowOtherAccountHookCheck = new QCheckBox(QStringLiteral("允许其它帐户设置钩子"), basicForm);
    desktopNameEdit->setStyleSheet(desktopCreateInputStyle());
    windowStationEdit->setReadOnly(true);
    windowStationEdit->setStyleSheet(desktopCreateInputStyle());
    heapSizeEdit->setToolTip(QStringLiteral("该桌面可用的界面内存上限，窗口很多时可调大；填 0 表示使用系统默认值"));
    allowOtherAccountHookCheck->setToolTip(QStringLiteral("DF_ALLOWOTHERACCOUNTHOOK"));
    heapSizeEdit->setStyleSheet(desktopCreateInputStyle());
    basicForm->addField(QStringLiteral("桌面名称"), desktopNameEdit,
        QStringLiteral("新桌面的名称，不能为空，也不能含斜杠或反斜杠"));
    basicForm->addField(QStringLiteral("目标窗口站"), windowStationEdit,
        QStringLiteral("新桌面所属的窗口站，固定为本程序当前的窗口站"));
    // 堆大小行：超出范围或无法识别时，校验说明由 NumericValueEdit 自动显示在字段下方。
    basicForm->addField(QStringLiteral("桌面堆大小"), heapSizeEdit,
        QStringLiteral("界面内存上限，单位 KB，十进制；留空或填 0 使用系统默认"));
    basicForm->addField(QStringLiteral("创建标志"), allowOtherAccountHookCheck,
        QStringLiteral("允许其它用户帐户的程序在此桌面设置钩子，通常不勾选"));
    ks::ui::StyleParameterFields(basicGroup);
    primaryLayout->addWidget(basicGroup);

    // ===================== 访问掩码 =====================
    // accessGroup：dwDesiredAccess 位标志；列表外的位在原始值框里保留。
    QGroupBox* accessGroup = new QGroupBox(QStringLiteral("访问掩码（dwDesiredAccess）"), &dialog);
    QVBoxLayout* accessLayout = new QVBoxLayout(accessGroup);
    ks::ui::StyleParameterSection(accessGroup);
    ks::ui::SetParameterSectionDescription(accessGroup, QStringLiteral("决定新桌面句柄可以做哪些操作"));
    // accessForm：只有一行访问掩码编辑器的表单。
    auto* accessForm = new ks::ui::ParameterForm(accessGroup);
    accessLayout->addWidget(accessForm);
    // accessOptions：12 个可勾选的权限位，摘要也按它反查常量名。
    const QList<ks::ui::FlagMaskOption> accessOptions = desktopAccessFlagOptions();
    // accessEditor：访问掩码编辑器，默认值与原复选框默认勾选的组合相同。
    auto* accessEditor = new ks::ui::FlagMaskEditor(accessForm);
    accessEditor->setFlags(accessOptions);
    accessEditor->setValue(desktopCreateDefaultAccess());
    accessForm->addWideField(accessEditor,
        QStringLiteral("原始值按十六进制；勾选读取权限、修改权限或修改所有者会自动补读写对象"));
    ks::ui::StyleParameterFields(accessGroup);
    secondaryLayout->addWidget(accessGroup);

    // ===================== 安全与继承 =====================
    // securityGroup：私有访问、句柄继承/保留、创建后切换与自定义 SDDL。
    QGroupBox* securityGroup = new QGroupBox(QStringLiteral("安全与继承"), &dialog);
    QVBoxLayout* securityLayout = new QVBoxLayout(securityGroup);
    ks::ui::StyleParameterSection(securityGroup);
    ks::ui::SetParameterSectionDescription(securityGroup, QStringLiteral("控制谁能打开新桌面，以及创建后句柄怎样保留"));
    // securityForm：安全选项表单；自定义 SDDL 两行按当前模式显示或隐藏。
    auto* securityForm = new ks::ui::ParameterForm(securityGroup);
    securityLayout->addWidget(securityForm);
    QCheckBox* privateAccessCheck = new QCheckBox(QStringLiteral("其他进程不可访问（仅当前进程和继承句柄的子进程可访问）"), securityForm);
    QCheckBox* inheritableHandleCheck = new QCheckBox(QStringLiteral("返回句柄可继承"), securityForm);
    QCheckBox* keepHandleCheck = new QCheckBox(QStringLiteral("创建后在本进程保留桌面句柄"), securityForm);
    QCheckBox* switchAfterCreateCheck = new QCheckBox(QStringLiteral("创建成功后立即切换到该桌面"), securityForm);
    QCheckBox* customSddlCheck = new QCheckBox(QStringLiteral("使用自定义 SDDL 安全描述符"), securityForm);
    inheritableHandleCheck->setToolTip(QStringLiteral("允许本程序启动的子进程继承这个桌面句柄"));
    keepHandleCheck->setToolTip(QStringLiteral("创建后不关闭句柄，保持桌面存在；取消勾选则桌面可能在无人使用时被系统回收"));
    switchAfterCreateCheck->setToolTip(QStringLiteral("创建后立即切换过去，按桌面管理页的“自动切回”设置返回"));
    customSddlCheck->setToolTip(QStringLiteral("改用下方手写的 SDDL 字符串精确指定谁能访问该桌面，而不使用上面的勾选项"));
    auto* sddlEdit = new CodeTextEdit(securityForm);
    sddlEdit->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
    sddlEdit->setLineNumbersVisible(false);
    sddlEdit->setCompactMode(true);
    privateAccessCheck->setToolTip(QStringLiteral("使用空 DACL 阻止其它进程按名称打开；当前进程使用创建返回句柄，子进程需要继承该句柄。"));
    inheritableHandleCheck->setChecked(true);
    keepHandleCheck->setChecked(true);
    sddlEdit->setPlaceholderText(QStringLiteral("示例：D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)"));
    sddlEdit->setFixedHeight(58);
    sddlEdit->setStyleSheet(desktopCreateInputStyle());
    securityForm->addWideField(privateAccessCheck,
        QStringLiteral("其它程序无法按名称打开；勾选时强制保留句柄并允许继承"));
    securityForm->addWideField(inheritableHandleCheck,
        QStringLiteral("本程序启动的子进程可以继承这个桌面句柄"));
    securityForm->addWideField(keepHandleCheck,
        QStringLiteral("不勾选时创建后立即关闭句柄，无人使用的桌面会被回收"));
    securityForm->addWideField(switchAfterCreateCheck,
        QStringLiteral("切换后原桌面的窗口会暂时看不到，创建前会再次确认"));
    // customSddlRow / sddlRow：私有访问模式下不使用 SDDL，两行一起隐藏；未勾选自定义时隐藏输入框。
    ks::ui::ParameterFieldRow* customSddlRow = securityForm->addWideField(customSddlCheck,
        QStringLiteral("用下方的 SDDL 字符串指定谁能访问此桌面"));
    ks::ui::ParameterFieldRow* sddlRow = securityForm->addField(QStringLiteral("安全描述符"), sddlEdit,
        QStringLiteral("按 SDDL 语法写访问规则，格式参考框内示例"));
    ks::ui::StyleParameterFields(securityGroup);
    securityLayout->setSpacing(8);
    primaryLayout->addWidget(securityGroup);
    primaryLayout->addStretch(1);
    // 基础参数与安全选项位于同一列，两张表单的标签列等宽。
    ks::ui::ParameterForm::alignLabelColumns({ basicForm, securityForm });

    // 参数摘要由本页按控件状态生成，使用统一编辑器以支持英语模式下的即时重绘。
    ks::ui::StructuredFieldView* summaryEdit = new ks::ui::StructuredFieldView(&dialog);

    summaryEdit->setMinimumHeight(164);
    auto* summaryGroup = new QGroupBox(QStringLiteral("参数摘要"), secondary);
    auto* summaryLayout = new QVBoxLayout(summaryGroup);
    summaryLayout->addWidget(summaryEdit);
    ks::ui::StyleSecondarySection(summaryGroup);
    secondaryLayout->addWidget(summaryGroup);
    secondaryLayout->addStretch(1);
    contentLayout->addWidget(ks::ui::CreateSecondaryColumns(primary, secondary, content, 920, 3, 2), 1);

    QDialogButtonBox* buttonBox = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    buttonBox->button(QDialogButtonBox::Ok)->setText(QStringLiteral("创建"));
    buttonBox->button(QDialogButtonBox::Ok)->setIcon(QIcon(":/Icon/desktop_create.svg"));
    buttonBox->button(QDialogButtonBox::Cancel)->setText(QStringLiteral("取消"));
    ks::ui::StyleSecondaryButtonBox(buttonBox);
    ks::ui::StyleSecondaryFooter(buttonBox);
    rootLayout->addWidget(buttonBox);

    std::function<void()> updateSummary = [&]() {
        const ACCESS_MASK desiredAccess = completeDesiredAccess(accessEditor->value());
        const DWORD flags = allowOtherAccountHookCheck->isChecked() ? DF_ALLOWOTHERACCOUNTHOOK : 0;
        // heapValid / heapSizeKb：堆大小输入是否合法及其数值（KB），0 表示使用系统默认。
        bool heapValid = false;
        const quint64 heapSizeKb = heapSizeEdit->value(&heapValid);
        // heapText：摘要中的堆大小文字；输入不合法时如实写明，创建时会再次拦截。
        const QString heapText = !heapValid
            ? QStringLiteral("输入无效")
            : (heapSizeKb == 0 ? QStringLiteral("系统默认") : QStringLiteral("%1 KB").arg(heapSizeKb));
        ks::ui::FieldDocument lines;
        lines.field(QStringLiteral("桌面"), QStringLiteral("%1\\%2").arg(QStringLiteral("%1").arg(windowStationEdit->text())).arg(QStringLiteral("%1").arg(desktopNameEdit->text().trimmed())));
        lines.field(QStringLiteral("堆大小"), heapText);
        lines.field(QStringLiteral("创建标志"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(flags), 8, 16, QChar('0')).toUpper()));
        lines.field(QStringLiteral("访问掩码"), QStringLiteral("%1").arg(accessMaskToText(desiredAccess, accessOptions)));
        lines.field(QStringLiteral("安全模式"), QStringLiteral("%1").arg(privateAccessCheck->isChecked()
            ? QStringLiteral("私有空 DACL，外部进程不能按名称 OpenDesktopW")
            : (customSddlCheck->isChecked() ? QStringLiteral("自定义 SDDL") : QStringLiteral("默认 Token DACL"))));
        lines.field(QStringLiteral("句柄策略"), QStringLiteral("继承=%1").arg(QStringLiteral("%1").arg(inheritableHandleCheck->isChecked() ? QStringLiteral("是") : QStringLiteral("否"))));
        lines.field(QStringLiteral("保留"), QStringLiteral("%1").arg(keepHandleCheck->isChecked() ? QStringLiteral("是") : QStringLiteral("否")));
        lines.field(QStringLiteral("创建后切换"), QStringLiteral("%1").arg(switchAfterCreateCheck->isChecked() ? QStringLiteral("是") : QStringLiteral("否")));
        summaryEdit->setDocument(lines);
    };

    // syncSecurityOptions：
    // - 作用：私有访问模式下强制保留并继承句柄（复选框保持勾选并灰显，表示被强制）；
    //   该模式不使用 SDDL，自定义 SDDL 两行直接隐藏；未勾选自定义 SDDL 时隐藏输入框；
    // - 调用方式：私有访问或自定义 SDDL 勾选变化时调用，弹窗打开前也调用一次；
    // - 输入/输出：无，读取复选框状态并刷新摘要。
    auto syncSecurityOptions = [&]() {
        const bool privateMode = privateAccessCheck->isChecked();
        inheritableHandleCheck->setChecked(privateMode ? true : inheritableHandleCheck->isChecked());
        keepHandleCheck->setChecked(privateMode ? true : keepHandleCheck->isChecked());
        inheritableHandleCheck->setEnabled(!privateMode);
        keepHandleCheck->setEnabled(!privateMode);
        customSddlRow->setVisible(!privateMode);
        sddlRow->setVisible(!privateMode && customSddlCheck->isChecked());
        updateSummary();
    };

    // 访问掩码来自复选框或原始值框，任何一处变化都刷新摘要。
    QObject::connect(accessEditor, &ks::ui::FlagMaskEditor::valueChanged, &dialog, [&](quint64) {
        updateSummary();
    });
    QObject::connect(desktopNameEdit, &QLineEdit::textChanged, &dialog, [&](const QString&) {
        updateSummary();
    });
    // 堆大小按文字变化刷新，输入不合法时摘要同样更新为“输入无效”。
    QObject::connect(heapSizeEdit, &QLineEdit::textChanged, &dialog, [&](const QString&) {
        updateSummary();
    });
    QObject::connect(allowOtherAccountHookCheck, &QCheckBox::toggled, &dialog, [&](bool) {
        updateSummary();
    });
    QObject::connect(privateAccessCheck, &QCheckBox::toggled, &dialog, [&](bool) {
        syncSecurityOptions();
    });
    QObject::connect(inheritableHandleCheck, &QCheckBox::toggled, &dialog, [&](bool) {
        updateSummary();
    });
    QObject::connect(keepHandleCheck, &QCheckBox::toggled, &dialog, [&](bool) {
        updateSummary();
    });
    QObject::connect(switchAfterCreateCheck, &QCheckBox::toggled, &dialog, [&](bool) {
        updateSummary();
    });
    QObject::connect(customSddlCheck, &QCheckBox::toggled, &dialog, [&](bool) {
        syncSecurityOptions();
    });
    QObject::connect(sddlEdit, &QPlainTextEdit::textChanged, &dialog, [&]() {
        updateSummary();
    });
    QObject::connect(buttonBox, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);

    QObject::connect(buttonBox, &QDialogButtonBox::accepted, &dialog, [&]() {
        const QString desktopName = desktopNameEdit->text().trimmed();
        if (desktopName.isEmpty() || desktopName.contains(QChar('\\')) || desktopName.contains(QChar('/')))
        {
            QMessageBox::warning(&dialog, QStringLiteral("新建桌面"), QStringLiteral("桌面名称不能为空，也不能包含路径分隔符。"));
            return;
        }

        // heapInputValid / heapSizeKb：堆大小是否合法及其数值（KB）；范围与原数值框相同，0 到 262144。
        bool heapInputValid = false;
        const quint64 heapSizeKb = heapSizeEdit->value(&heapInputValid);
        if (!heapInputValid)
        {
            QMessageBox::warning(&dialog, QStringLiteral("新建桌面"), QStringLiteral("桌面堆大小需为 0 到 262144 之间的整数，单位 KB。"));
            return;
        }
        // 访问掩码原始值框里有无法识别的文字时不创建，避免按上一次的合法值悄悄提交。
        if (!accessEditor->isValid())
        {
            QMessageBox::warning(&dialog, QStringLiteral("新建桌面"), QStringLiteral("访问掩码的原始值无法识别，请改正后再创建。"));
            return;
        }

        // 勾选“创建成功后立即切换”时，在创建前确认并备好自动切回；
        // 取消或准备失败都不创建，保留对话框供用户调整。
        DesktopReturnPlan returnPlan;
        if (switchAfterCreateCheck->isChecked())
        {
            // returnSeconds：桌面管理页“自动切回”下拉框的当前选择。
            const int returnSeconds = selectedDesktopReturnSeconds();
            const QString stationName = windowStationEdit->text().trimmed();
            const QString targetText = stationName.isEmpty()
                ? desktopName
                : QStringLiteral("%1\\%2").arg(stationName, desktopName);
            if (!confirmDesktopSwitch(
                    &dialog,
                    ks::i18n::sourceText(QStringLiteral("新建并切换到桌面")),
                    targetText,
                    ks::i18n::sourceText(QStringLiteral(
                        "切换后，当前桌面上的所有窗口（包括本程序）会暂时看不到。"
                        "新建的桌面是空的，上面不会自动启动任何程序。")),
                    returnSeconds))
            {
                return;
            }
            QString returnErrorText;
            if (!prepareDesktopReturn(returnSeconds, returnPlan, returnErrorText))
            {
                QMessageBox::warning(&dialog, QStringLiteral("新建桌面"), returnErrorText);
                return;
            }
        }

        SecurityDescriptorHolder securityHolder;
        QString securityErrorText;
        if (privateAccessCheck->isChecked())
        {
            if (!buildPrivateDenyAllDescriptor(securityHolder, securityErrorText))
            {
                QMessageBox::warning(&dialog, QStringLiteral("新建桌面"), securityErrorText);
                return;
            }
        }
        else if (customSddlCheck->isChecked())
        {
            if (!buildSddlDescriptor(sddlEdit->toPlainText().trimmed(), securityHolder, securityErrorText))
            {
                QMessageBox::warning(&dialog, QStringLiteral("新建桌面"), securityErrorText);
                return;
            }
        }

        SECURITY_ATTRIBUTES securityAttributes{};
        securityAttributes.nLength = sizeof(securityAttributes);
        securityAttributes.bInheritHandle = privateAccessCheck->isChecked() || inheritableHandleCheck->isChecked();
        securityAttributes.lpSecurityDescriptor = securityHolder.descriptor();

        const DWORD createFlags = allowOtherAccountHookCheck->isChecked() ? DF_ALLOWOTHERACCOUNTHOOK : 0;
        const ACCESS_MASK desiredAccess = completeDesiredAccess(accessEditor->value());
        DWORD createErrorCode = ERROR_SUCCESS;
        HDESK desktopHandle = createDesktopWithParameters(
            desktopName,
            createFlags,
            desiredAccess,
            &securityAttributes,
            static_cast<DWORD>(heapSizeKb),
            createErrorCode);
        if (desktopHandle == nullptr)
        {
            err << dialogEvent
                << "[OtherDock] 新建桌面失败, desktop="
                << desktopName.toStdString()
                << ", code="
                << createErrorCode
                << eol;
            QMessageBox::warning(
                &dialog,
                QStringLiteral("新建桌面"),
                QStringLiteral("CreateDesktop 失败，错误码=%1。").arg(createErrorCode));
            return;
        }

        // 句柄继承位再次显式同步到返回句柄上，避免不同 API 路径对 SECURITY_ATTRIBUTES 的处理差异。
        const BOOL inheritHandleFlag = privateAccessCheck->isChecked() || inheritableHandleCheck->isChecked();
        if (::SetHandleInformation(
            desktopHandle,
            HANDLE_FLAG_INHERIT,
            inheritHandleFlag ? HANDLE_FLAG_INHERIT : 0) == FALSE)
        {
            warn << dialogEvent
                << "[OtherDock] 新建桌面后设置句柄继承位失败, desktop="
                << desktopName.toStdString()
                << ", code="
                << ::GetLastError()
                << eol;
        }

        const bool shouldKeepHandle = privateAccessCheck->isChecked() || keepHandleCheck->isChecked();
        if (shouldKeepHandle)
        {
            CreatedDesktopRecord record;
            record.windowStationName = windowStationEdit->text().trimmed();
            record.desktopName = desktopName;
            record.desktopHandle = desktopHandle;
            record.handleLease = std::shared_ptr<void>(desktopHandle, [](void* handle) {
                if (handle) ::CloseDesktop(reinterpret_cast<HDESK>(handle));
            });
            record.desiredAccess = desiredAccess;
            record.privateAccess = privateAccessCheck->isChecked();
            record.inheritableHandle = inheritHandleFlag != FALSE;
            m_createdDesktopHandles.push_back(record);
        }

        bool switched = false;
        DWORD switchErrorCode = ERROR_SUCCESS;
        if (switchAfterCreateCheck->isChecked())
        {
            switched = ::SwitchDesktop(desktopHandle) != FALSE;
            switchErrorCode = switched ? ERROR_SUCCESS : ::GetLastError();
        }
        if (switched)
        {
            // 切换成功后按确认框写明的方式计时返回。
            startDesktopReturn(returnPlan, desktopName);
        }
        if (!shouldKeepHandle)
        {
            ::CloseDesktop(desktopHandle);
        }

        const QString statusText = QStringLiteral("新建桌面成功：%1\\%2；私有=%3；保留句柄=%4%5")
            .arg(windowStationEdit->text().trimmed(), desktopName)
            .arg(privateAccessCheck->isChecked() ? QStringLiteral("是") : QStringLiteral("否"))
            .arg(shouldKeepHandle ? QStringLiteral("是") : QStringLiteral("否"))
            .arg(switchAfterCreateCheck->isChecked()
                ? QStringLiteral("；切换=%1").arg(switched ? QStringLiteral("成功") : QStringLiteral("失败:%1").arg(switchErrorCode))
                : QString());
        if (m_desktopStatusLabel != nullptr)
        {
            m_desktopStatusLabel->setText(statusText);
        }

        info << dialogEvent
            << "[OtherDock] 新建桌面成功, desktop="
            << desktopName.toStdString()
            << ", desiredAccess="
            << static_cast<unsigned long>(desiredAccess)
            << ", privateAccess="
            << (privateAccessCheck->isChecked() ? 1 : 0)
            << ", keepHandle="
            << (shouldKeepHandle ? 1 : 0)
            << eol;
        refreshDesktopList();
        dialog.accept();
    });

    syncSecurityOptions();
    ks::ui::applyResponsiveWindowGeometry(&dialog, this, QSize(1060, 760), QSize(560, 420));
    dialog.exec();
}
