#pragma once

// ============================================================
// ProcessCreatePage.h
// 作用：
// 1) “进程 → 创建进程”参数页：按用途分区（启动方式与标志 / 程序与参数 / 令牌来源 /
//    令牌特权调整 / 窗口与控制台 / 高级启动信息 / 安全属性 / 输出结构初值），
//    每个字段带简短说明；只在勾选“使用/自定义”或对应启动标志后显示相关字段；
// 2) 位掩码字段使用共享 FlagMaskEditor（原始十六进制仍可直接编辑），显示方式使用
//    EnumValueCombo（仍接受原始数字），数值字段使用 NumericValueEdit（默认十进制，0x 开头按十六进制）；
// 3) 页面只负责收集参数、显示结果；真正的创建调用、令牌来源身份校验和日志仍由 ProcessDock 执行。
//
// 调用方式（ProcessDock 内）：
//   auto* page = new ProcessCreatePage(m_sideTabWidget);
//   page->setLaunchHandler([this]() { executeCreateProcessRequest(); });
//   page->setApplyTokenHandler([this]() { executeApplyTokenPrivilegeEditsOnly(); });
//   bool ok = false; QString error;
//   const auto request = page->buildRequest(&ok, &error);
// ============================================================

#include "../ksword/process/process.h"

#include <QList>
#include <QString>
#include <QWidget>

#include <functional>

class QCheckBox;
class QGroupBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPoint;
class QPushButton;
class QTableWidget;
class QVBoxLayout;

namespace ks::ui
{
    class EnumValueCombo;
    class FlagMaskEditor;
    class InlineProgressStrip;
    class NumericValueEdit;
    class ProcessSelector;
    class ParameterFieldRow;
    class ParameterForm;
    class ParameterWorkspace;
}

class ProcessCreatePage final : public QWidget
{
public:
    // 构造函数作用：创建全部分区、字段、执行按钮与结果区，并接好字段显隐联动。
    // 传入：parent 为承载页面的 Tab 控件。
    explicit ProcessCreatePage(QWidget* parent);

    // setLaunchHandler 作用：设置“执行创建进程”按钮的处理函数（由 ProcessDock 提供）。
    // 传入：handler 在按钮点击时于 UI 线程调用；为空时点击无动作。
    void setLaunchHandler(std::function<void()> handler);
    // setApplyTokenHandler 作用：设置“仅应用令牌调整”按钮的处理函数。
    // 传入：handler 在按钮点击时于 UI 线程调用；为空时点击无动作。
    void setApplyTokenHandler(std::function<void()> handler);

    // buildRequest 作用：把当前表单转换为 CreateProcessRequest。
    // 调用方式：执行创建前调用一次，按 buildOk 判断是否可以提交。
    // 传入：buildOk 接收是否解析成功；errorTextOut 接收失败原因（中文源文，已翻译前缀由调用方拼接）。
    // 传出：请求对象；失败时内容不完整，不能提交。
    ks::process::CreateProcessRequest buildRequest(bool* buildOk, QString* errorTextOut) const;
    // buildTokenPrivilegeRequest 作用：只读取令牌来源与特权表，供“仅应用令牌调整”使用。
    // 传入：requestOut 接收令牌字段；errorTextOut 接收失败原因。
    // 传出：true 表示 requestOut 可交给 ApplyTokenPrivilegeEditsByPid。
    bool buildTokenPrivilegeRequest(ks::process::CreateProcessRequest* requestOut, QString* errorTextOut) const;
    // isTokenMode 作用：返回当前是否选择“使用其它进程的令牌”。
    bool isTokenMode() const;

    // appendResultLine 作用：在结果日志末尾追加一行带时间的文字，并显示结果区。
    // 传入：lineText 为固定中文提示（自动翻译）或后端原始详情（原样显示）。
    void appendResultLine(const QString& lineText);
    // beginLaunchFeedback 作用：提交创建后显示结果区与“正在创建进程”进度行。
    void beginLaunchFeedback();
    // finishLaunchFeedback 作用：创建结束后收起进度行，并在结果区顶部写出结论摘要。
    // 传入：launchOk 为调用是否成功；result 为后端返回的结果快照。
    void finishLaunchFeedback(bool launchOk, const ks::process::CreateProcessResult& result);
    // launchButton 作用：返回执行按钮，供调用方在提交期间禁用/恢复。
    QPushButton* launchButton() const;

    // resetForm 作用：把全部字段恢复为默认值，清空结果日志并写入一行提示。
    void resetForm();

private:
    // ---------- 构造辅助（ProcessCreatePage.cpp） ----------
    // createSection 作用：创建一个参数分区（标题 + 说明 + 字段表单）。
    // 传入：title 分区标题源文；description 分区说明源文；formOut 接收分区内的字段表单。
    // 传出：分区控件，尚未加入任何布局。
    QGroupBox* createSection(const QString& title, const QString& description, ks::ui::ParameterForm** formOut);
    // buildModeSection 作用：创建“启动方式与标志”分区（创建方式、创建标志、句柄继承）。
    QGroupBox* buildModeSection();
    // buildProgramSection 作用：创建“程序与参数”分区（程序路径、命令行、工作目录、环境变量）。
    QGroupBox* buildProgramSection();
    // buildTokenSourceSection 作用：创建“令牌来源”分区，只在令牌模式下显示。
    QGroupBox* buildTokenSourceSection();
    // buildWindowSection 作用：创建“窗口与控制台”分区（启动标志、显示方式、位置、大小、颜色）。
    QGroupBox* buildWindowSection();
    // buildResultArea 作用：创建结果区（结论摘要、进度行、结果日志）。
    void buildResultArea();
    // createNumberEdit 作用：创建一个默认十进制、留空等于 0 的数值输入框。
    // 传入：parent 父控件；maximum 允许的最大值；placeholder 占位文字源文（为空时使用进制说明）。
    ks::ui::NumericValueEdit* createNumberEdit(QWidget* parent, quint64 maximum, const QString& placeholder = QString());

    // ---------- 低频分区（ProcessCreatePage.Advanced.cpp） ----------
    // buildTokenPrivilegeSection 作用：创建“令牌特权调整”分区（特权表与两个动作按钮）。
    QGroupBox* buildTokenPrivilegeSection();
    // buildAdvancedStartupSection 作用：创建“高级启动信息”分区（结构大小、保留字段、标准句柄）。
    QGroupBox* buildAdvancedStartupSection();
    // buildSecuritySection 作用：创建“安全属性”分区（进程/线程 SECURITY_ATTRIBUTES）。
    QGroupBox* buildSecuritySection();
    // buildProcessInfoSection 作用：创建“输出结构初值”分区（PROCESS_INFORMATION 初值）。
    QGroupBox* buildProcessInfoSection();
    // showTokenPrivilegeContextMenu 作用：特权表右键菜单，复制当前行。
    void showTokenPrivilegeContextMenu(const QPoint& localPosition);
    // resetTokenPrivilegeActions 作用：把特权表全部动作恢复为“保持”。
    void resetTokenPrivilegeActions();
    // updateTokenPrivilegeSummary 作用：刷新“令牌特权调整”折叠时的摘要（将调整的项数）。
    void updateTokenPrivilegeSummary();
    // collectTokenPrivilegeEdits 作用：读取特权表中非“保持”的动作。
    std::vector<ks::process::TokenPrivilegeEdit> collectTokenPrivilegeEdits() const;
    // browseApplicationPath / browseCurrentDirectory 作用：浏览选择程序路径/工作目录并自动勾选对应项。
    void browseApplicationPath();
    void browseCurrentDirectory();

    // ---------- 显隐与读取（ProcessCreatePage.Request.cpp） ----------
    // connectApplicability 作用：把“使用/自定义”复选框、创建方式与启动标志接到 syncApplicability。
    void connectApplicability();
    // syncApplicability 作用：按当前模式与勾选状态显示/隐藏字段行和分区。
    void syncApplicability();
    // currentStartupFlags 作用：返回启动标志编辑器的当前值（32 位）。
    std::uint32_t currentStartupFlags() const;

    // ---------- 共享骨架 ----------
    ks::ui::ParameterWorkspace* m_workspace = nullptr; // m_workspace：参数/动作/结果三区骨架。
    std::function<void()> m_launchHandler;            // m_launchHandler：执行创建的回调。
    std::function<void()> m_applyTokenHandler;        // m_applyTokenHandler：仅应用令牌调整的回调。

    // ---------- 启动方式与标志 ----------
    ks::ui::EnumValueCombo* m_methodCombo = nullptr;         // m_methodCombo：0 直接创建，1 借用令牌。
    ks::ui::FlagMaskEditor* m_creationFlagsEditor = nullptr; // m_creationFlagsEditor：dwCreationFlags。
    QCheckBox* m_inheritHandleCheck = nullptr;               // m_inheritHandleCheck：bInheritHandles。

    // ---------- 程序与参数 ----------
    QCheckBox* m_useApplicationNameCheck = nullptr;     // m_useApplicationNameCheck：是否传 lpApplicationName。
    QLineEdit* m_applicationNameEdit = nullptr;         // m_applicationNameEdit：程序路径。
    QPushButton* m_applicationBrowseButton = nullptr;   // m_applicationBrowseButton：浏览程序路径。
    ks::ui::ParameterFieldRow* m_applicationNameRow = nullptr; // m_applicationNameRow：程序路径行。
    QCheckBox* m_useCommandLineCheck = nullptr;         // m_useCommandLineCheck：是否传 lpCommandLine。
    QLineEdit* m_commandLineEdit = nullptr;             // m_commandLineEdit：完整命令行。
    ks::ui::ParameterFieldRow* m_commandLineRow = nullptr; // m_commandLineRow：命令行行。
    QCheckBox* m_useCurrentDirectoryCheck = nullptr;    // m_useCurrentDirectoryCheck：是否传 lpCurrentDirectory。
    QLineEdit* m_currentDirectoryEdit = nullptr;        // m_currentDirectoryEdit：工作目录。
    QPushButton* m_currentDirectoryBrowseButton = nullptr; // m_currentDirectoryBrowseButton：浏览工作目录。
    ks::ui::ParameterFieldRow* m_currentDirectoryRow = nullptr; // m_currentDirectoryRow：工作目录行。
    QCheckBox* m_useEnvironmentCheck = nullptr;         // m_useEnvironmentCheck：是否传 lpEnvironment。
    QPlainTextEdit* m_environmentEditor = nullptr;      // m_environmentEditor：每行一个 KEY=VALUE。
    ks::ui::ParameterFieldRow* m_environmentRow = nullptr; // m_environmentRow：环境变量编辑行。
    QCheckBox* m_environmentUnicodeCheck = nullptr;     // m_environmentUnicodeCheck：环境块按 Unicode 传递。
    ks::ui::ParameterFieldRow* m_environmentUnicodeRow = nullptr; // m_environmentUnicodeRow：Unicode 选项行。

    // ---------- 令牌来源与特权 ----------
    QWidget* m_tokenSourceSection = nullptr;             // m_tokenSourceSection：令牌来源分区（令牌模式才显示）。
    ks::ui::ProcessSelector* m_tokenSourceProcessSelector = nullptr; // m_tokenSourceProcessSelector：令牌来源 PID 选择器。
    ks::ui::FlagMaskEditor* m_tokenAccessEditor = nullptr;   // m_tokenAccessEditor：令牌访问掩码。
    QCheckBox* m_tokenDuplicatePrimaryCheck = nullptr;   // m_tokenDuplicatePrimaryCheck：先复制为主令牌。
    QGroupBox* m_tokenPrivilegeGroup = nullptr;          // m_tokenPrivilegeGroup：特权调整原分组（折叠摘要用）。
    QWidget* m_tokenPrivilegeSection = nullptr;          // m_tokenPrivilegeSection：特权调整折叠外壳。
    QTableWidget* m_tokenPrivilegeTable = nullptr;       // m_tokenPrivilegeTable：特权名 + 动作下拉框。
    QPushButton* m_applyTokenPrivilegeButton = nullptr;  // m_applyTokenPrivilegeButton：仅应用令牌调整。
    QPushButton* m_resetTokenPrivilegeButton = nullptr;  // m_resetTokenPrivilegeButton：特权动作全部恢复为保持。

    // ---------- 窗口与控制台（STARTUPINFO 常用字段） ----------
    QCheckBox* m_useStartupInfoCheck = nullptr;          // m_useStartupInfoCheck：自定义启动信息。
    ks::ui::FlagMaskEditor* m_startupFlagsEditor = nullptr; // m_startupFlagsEditor：STARTUPINFO.dwFlags。
    ks::ui::ParameterFieldRow* m_startupFlagsRow = nullptr; // m_startupFlagsRow：启动标志行。
    ks::ui::EnumValueCombo* m_showWindowCombo = nullptr;  // m_showWindowCombo：wShowWindow。
    ks::ui::ParameterFieldRow* m_showWindowRow = nullptr; // m_showWindowRow：显示方式行。
    QLineEdit* m_titleEdit = nullptr;                     // m_titleEdit：lpTitle。
    ks::ui::ParameterFieldRow* m_titleRow = nullptr;      // m_titleRow：窗口标题行。
    QLineEdit* m_desktopEdit = nullptr;                   // m_desktopEdit：lpDesktop。
    ks::ui::ParameterFieldRow* m_desktopRow = nullptr;    // m_desktopRow：目标桌面行。
    ks::ui::NumericValueEdit* m_xEdit = nullptr;          // m_xEdit：dwX。
    ks::ui::NumericValueEdit* m_yEdit = nullptr;          // m_yEdit：dwY。
    ks::ui::ParameterFieldRow* m_positionRow = nullptr;   // m_positionRow：窗口位置行。
    ks::ui::NumericValueEdit* m_xSizeEdit = nullptr;      // m_xSizeEdit：dwXSize。
    ks::ui::NumericValueEdit* m_ySizeEdit = nullptr;      // m_ySizeEdit：dwYSize。
    ks::ui::ParameterFieldRow* m_sizeRow = nullptr;       // m_sizeRow：窗口大小行。
    ks::ui::NumericValueEdit* m_xCountCharsEdit = nullptr; // m_xCountCharsEdit：dwXCountChars。
    ks::ui::NumericValueEdit* m_yCountCharsEdit = nullptr; // m_yCountCharsEdit：dwYCountChars。
    ks::ui::ParameterFieldRow* m_countCharsRow = nullptr; // m_countCharsRow：控制台缓冲区行。
    ks::ui::FlagMaskEditor* m_fillAttributeEditor = nullptr; // m_fillAttributeEditor：dwFillAttribute。
    ks::ui::ParameterFieldRow* m_fillAttributeRow = nullptr; // m_fillAttributeRow：控制台颜色行。

    // ---------- 高级启动信息 ----------
    QWidget* m_advancedStartupSection = nullptr;          // m_advancedStartupSection：高级启动信息折叠外壳。
    ks::ui::NumericValueEdit* m_cbEdit = nullptr;         // m_cbEdit：STARTUPINFO.cb。
    QLineEdit* m_reservedEdit = nullptr;                  // m_reservedEdit：lpReserved。
    ks::ui::NumericValueEdit* m_cbReserved2Edit = nullptr; // m_cbReserved2Edit：cbReserved2（16 位）。
    ks::ui::NumericValueEdit* m_reserved2PtrEdit = nullptr; // m_reserved2PtrEdit：lpReserved2。
    ks::ui::NumericValueEdit* m_stdInputEdit = nullptr;   // m_stdInputEdit：hStdInput。
    ks::ui::NumericValueEdit* m_stdOutputEdit = nullptr;  // m_stdOutputEdit：hStdOutput。
    ks::ui::NumericValueEdit* m_stdErrorEdit = nullptr;   // m_stdErrorEdit：hStdError。

    // ---------- 安全属性 ----------
    QGroupBox* m_securityGroup = nullptr;                 // m_securityGroup：安全属性原分组（折叠摘要用）。
    QCheckBox* m_useProcessSecurityCheck = nullptr;       // m_useProcessSecurityCheck：传 lpProcessAttributes。
    ks::ui::NumericValueEdit* m_processSecurityLengthEdit = nullptr; // m_processSecurityLengthEdit：进程 SA nLength。
    ks::ui::NumericValueEdit* m_processSecurityDescriptorEdit = nullptr; // m_processSecurityDescriptorEdit：进程 SA 描述符地址。
    QCheckBox* m_processSecurityInheritCheck = nullptr;   // m_processSecurityInheritCheck：进程 SA bInheritHandle。
    QList<ks::ui::ParameterFieldRow*> m_processSecurityRows; // m_processSecurityRows：进程 SA 字段行。
    QCheckBox* m_useThreadSecurityCheck = nullptr;        // m_useThreadSecurityCheck：传 lpThreadAttributes。
    ks::ui::NumericValueEdit* m_threadSecurityLengthEdit = nullptr; // m_threadSecurityLengthEdit：线程 SA nLength。
    ks::ui::NumericValueEdit* m_threadSecurityDescriptorEdit = nullptr; // m_threadSecurityDescriptorEdit：线程 SA 描述符地址。
    QCheckBox* m_threadSecurityInheritCheck = nullptr;    // m_threadSecurityInheritCheck：线程 SA bInheritHandle。
    QList<ks::ui::ParameterFieldRow*> m_threadSecurityRows; // m_threadSecurityRows：线程 SA 字段行。

    // ---------- 输出结构初值 ----------
    QGroupBox* m_processInfoGroup = nullptr;              // m_processInfoGroup：输出结构原分组（折叠摘要用）。
    QCheckBox* m_useProcessInfoCheck = nullptr;           // m_useProcessInfoCheck：填写 PROCESS_INFORMATION 初值。
    ks::ui::NumericValueEdit* m_piProcessHandleEdit = nullptr; // m_piProcessHandleEdit：hProcess 初值。
    ks::ui::NumericValueEdit* m_piThreadHandleEdit = nullptr;  // m_piThreadHandleEdit：hThread 初值。
    ks::ui::NumericValueEdit* m_piPidEdit = nullptr;      // m_piPidEdit：dwProcessId 初值。
    ks::ui::NumericValueEdit* m_piTidEdit = nullptr;      // m_piTidEdit：dwThreadId 初值。
    QList<ks::ui::ParameterFieldRow*> m_processInfoRows;  // m_processInfoRows：输出结构字段行。

    // ---------- 执行与结果 ----------
    QPushButton* m_launchButton = nullptr;                // m_launchButton：执行创建进程。
    QPushButton* m_resetButton = nullptr;                 // m_resetButton：恢复默认配置。
    QLabel* m_resultSummaryLabel = nullptr;               // m_resultSummaryLabel：最近一次创建的结论摘要。
    ks::ui::InlineProgressStrip* m_launchProgress = nullptr; // m_launchProgress：创建进行中的进度行（跨次复用）。
    QPlainTextEdit* m_resultOutput = nullptr;             // m_resultOutput：请求摘要、返回结果与错误码日志。
};
