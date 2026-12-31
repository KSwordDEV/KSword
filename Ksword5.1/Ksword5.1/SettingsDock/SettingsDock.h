#pragma once

#include "AppearanceSettings.h"

#include <QWidget>
#include <memory>

class QButtonGroup;
class QCheckBox;
class QComboBox;
class QFormLayout;
class QLabel;
class QLineEdit;
class QPushButton;
class QRadioButton;
class QShowEvent;
class QSlider;
class QSpinBox;
class QTabWidget;
class QToolButton;
class QVBoxLayout;
class CodeEditorWidget;

namespace ks::ui
{
    class ThemePreviewWidget;
    class StartupSplashPreview;
}

class SettingsDock : public QWidget
{
    Q_OBJECT

public:
    // 构造函数作用：
    // - 初始化“设置”页签容器；
    // - 加载外观 JSON 配置并同步到 UI；
    // - 对外发出外观设置变化信号。
    // 调用方式：MainWindow 创建 SettingsDock 时自动调用。
    // 入参 parent：Qt 父对象指针。
    explicit SettingsDock(QWidget* parent = nullptr);

    // applySettings 作用：保存当前设置并发出变更信号；由对话框固定操作栏调用。
    void applySettings();

    // currentAppearanceSettings 作用：
    // - 返回当前内存中的外观设置快照。
    // 调用方式：MainWindow 初始化时读取一次默认设置。
    // 返回：AppearanceSettings 配置结构体副本。
    ks::settings::AppearanceSettings currentAppearanceSettings() const;

    // showLanguageSettingsTab 作用：切换到“语言”页签，供欢迎页快捷入口调用。
    void showLanguageSettingsTab();

    // showBugcheckDiagnosticsSettings 作用：切换到“功能”页签并滚动到“蓝屏诊断”分组。
    // 调用方式：杂项“蓝屏诊断”说明页的“打开设置”按钮经 MainWindow 在设置窗口显示后调用。
    // 入参：无；返回：无。分组未创建时只切换页签。
    void showBugcheckDiagnosticsSettings();

    // 输入真实监听状态、端点与错误；主窗口在打开设置或启停后调用，不保存偏好。
    void setMcpServiceState(bool running, const QString& endpoint, const QString& error);
    void setMcpOperationLog(const QString& text); // 回填主窗口保留的完整日志，原文不翻译。
    void appendMcpOperationLog(const QString& line); // 增量追加，阅读旧记录时保持滚动位置。
    void clearMcpOperationLog(); // 收到主窗口清空通知后重置当前视图。

protected:
    void changeEvent(QEvent* event) override;
    // showEvent：
    // - 作用：首次显示时在所在顶层窗口（设置窗口）上启用逐页首次引导，重复调用只保留第一次；
    // - 传入 event：显示事件；无返回值。
    void showEvent(QShowEvent* event) override;

signals:
    // appearanceSettingsChanged 作用：
    // - 当用户点击“应用”并保存成功后通知主窗口；
    // - 主题/背景会立即应用，启动相关选项用于下次启动。
    // 调用方式：内部保存成功后 emit。
    // 入参 settings：最新界面与启动配置。
    void appearanceSettingsChanged(const ks::settings::AppearanceSettings& settings);

    // pendingChangesChanged 作用：同步对话框固定“应用”按钮的可用状态。
    void pendingChangesChanged(bool hasPendingChanges);

    // 用户请求本次会话启停；主窗口处理后回填真实状态，取消设置不回滚此即时动作。
    void mcpServiceEnabledRequested(bool enabled);
    void mcpOperationLogClearRequested(); // 用户即时清空本次 MCP 日志，不提交其它设置。

    // bugcheckDiagnosticsAutoInstallChanged 作用：通知主窗口更新本次已加载配置与页面入口显示状态。
    void bugcheckDiagnosticsAutoInstallChanged(bool enabled);

    // bugcheckDiagnosticsRenderModeChanged：保存模式后同步主窗口的下一次自动安装参数。
    void bugcheckDiagnosticsRenderModeChanged(int renderMode);

    // bugcheckDiagnosticsInstalledForSession 作用：本次安装完成后显示蓝屏诊断入口并上传运行期资源。
    void bugcheckDiagnosticsInstalledForSession();

    // bugcheckDiagnosticsInstallationStarted 作用：用户明确请求本次安装后立即显示入口，便于查看状态和失败原因。
    void bugcheckDiagnosticsInstallationStarted();

private:
    // initializeUi 作用：
    // - 构建 SettingsDock 的根布局与 Tab 容器。
    // 调用方式：构造函数内部调用。
    void initializeUi();

    // initializeAppearanceTab 作用：
    // - 创建“外观 / 语言 / 启动”三个标签页控件，并保持一套统一的保存逻辑。
    // 调用方式：initializeUi 内部调用。
    void initializeAppearanceTab();

    // 各页只创建与排列控件；全部建立后统一连接待应用信号。
    void initializeLanguageTab();
    void initializeStartupTab();
    void initializeStartupSplashSection(QVBoxLayout* layout); // 使用共享设置分区创建三种布局和两张底图选择。
    void updateStartupSplashPreview(); // 从待应用下拉选项更新图像，不保存或弹出启动窗口。
    void initializeAppearanceSupplement(QVBoxLayout* appearanceRootLayout);

    // initializeVerdictGuidanceOption 作用：在“交互与滚动”分区追加“在列表下方显示原因与建议”开关。
    // - 调用方式：initializeAppearanceTab 在详情页显示方案一行之后调用；
    // - 入参 form：分区表单，开关作为一行加入；parent：开关的父控件（分区）；
    // - 无返回值；勾选变化只标记待应用，点击“应用”后才写入全局偏好。
    void initializeVerdictGuidanceOption(QFormLayout* form, QWidget* parent);

    // syncVerdictGuidanceCheckBox 作用：按当前全局偏好回填开关，不产生待应用改动。
    // - 调用方式：applySettingsToUi 回填配置时，以及说明条上的关闭按钮改动偏好后调用；
    // - 无入参、无返回值；保留调用前的 m_isApplyingUiState，可在回填过程中嵌套调用。
    void syncVerdictGuidanceCheckBox();

    // verdictGuidanceChangePending 作用：判断开关与已生效的全局偏好是否不同。
    // - 调用方式：saveAndEmitFromUi 判断“是否有改动”时调用；
    // - 无入参；返回 true 表示点击“应用”需要改动偏好。
    bool verdictGuidanceChangePending() const;

    // applyVerdictGuidanceFromUi 作用：把开关状态写入全局偏好（值没变时不写也不广播）。
    // - 调用方式：saveAndEmitFromUi 保存成功后调用；
    // - 无入参、无返回值。
    void applyVerdictGuidanceFromUi();

    // initializeFeaturesTab 作用：
    // - 创建“功能”标签页，承载 R0 功能提示等运行行为开关；
    // - 控件沿用统一的“应用”保存流程。
    // 调用方式：initializeAppearanceTab 后、读取配置前调用。
    void initializeFeaturesTab();

    // initializeOnlineScanTab 作用：
    // - 创建“在线扫描”标签页控件（VirusTotal/ThreatBook API Key 输入与保存按钮）。
    // 调用方式：initializeUi 后、读取配置前调用。
    // 返回：无。
    void initializeOnlineScanTab();

    // MCP 设置页复用二级设置布局；配置回填、收集与预览分别接入现有保存流程。
    void initializeMcpTab();
    void applyMcpSettingsToUi(const ks::settings::AppearanceSettings& settings);
    void collectMcpSettingsFromUi(ks::settings::AppearanceSettings& settings) const;
    void refreshMcpServiceState(); // 根据最近的真实状态刷新文案和启停按钮。
    void requestMcpPathValidation(bool forceRefresh = false);
    void refreshMcpClientConfiguration(); // 仅更新当前 PID 的配置预览，不运行脚本。
    void refreshMcpInstallPrompt(); // 读取随程序嵌入的规范提示词，语言切换时刷新原文。

    // initializeBugcheckDiagnosticsControls 作用：在“功能”标签追加配置化蓝屏诊断的三种操作。
    // 调用方式：initializeFeaturesTab 创建完已有分组后调用。
    // 入参 featuresRootLayout：功能页根布局，必须非空；返回：无。
    void initializeBugcheckDiagnosticsControls(QVBoxLayout* featuresRootLayout);

    // refreshBugcheckDiagnosticsStatusText 作用：根据持久化配置和当前异步操作状态刷新说明文本。
    // 调用方式：初始化、配置保存、安装完成及语言切换后调用；传入传出：无。
    void refreshBugcheckDiagnosticsStatusText();

    // setBugcheckDiagnosticsAutoInstall 作用：只写入自动安装开关，不提交同页其它待应用设置。
    // 调用方式：点击自动安装或取消自动安装按钮时调用。
    // 入参 enabled：true=后续驱动成功启动后安装；false=后续驱动不安装；返回：无。
    void setBugcheckDiagnosticsAutoInstall(bool enabled);

    // installBugcheckDiagnosticsForCurrentSession 作用：后台发送 R0 安装 IOCTL，仅影响当前驱动生命周期。
    // 调用方式：点击“本次安装”按钮时调用；返回：无，结果通过状态文本和信号反馈。
    void installBugcheckDiagnosticsForCurrentSession();

    // setBugcheckDiagnosticsRenderMode：只保存用户选中的模式；已提权时异步切换当前驱动。
    // 入参 renderMode：共享协议模式值；保存失败会恢复选项，未安装时等待下一次安装。
    void setBugcheckDiagnosticsRenderMode(int renderMode);

    // configureBugcheckDiagnosticsForCurrentSession：共用后台安装/切换模式的结果回投路径。
    // 入参 action：INSTALL 或 SET_RENDER_MODE；返回：无，UI 状态和信号报告结果。
    void configureBugcheckDiagnosticsForCurrentSession(unsigned long action);

    // setBugcheckDiagnosticsControlsBusy 作用：安装期间禁用三个操作，防止并发 BGP 扫描与回调注册。
    // 调用方式：后台任务发出前和回投完成后调用；入参 busy：是否正在安装；返回：无。
    void setBugcheckDiagnosticsControlsBusy(bool busy);

    // bindAppearanceSignals 作用：
    // - 绑定外观页所有控件事件到“待应用”流程；
    // - 仅在点击应用按钮后才触发保存与生效。
    // 调用方式：initializeAppearanceTab 末尾调用。
    void bindAppearanceSignals();

    // bindOnlineScanSignals 作用：
    // - 绑定在线扫描 API Key 输入框和保存按钮；
    // - 输入变更只标记待保存，点击保存后复用统一设置落盘流程。
    // 调用方式：initializeOnlineScanTab 末尾调用。
    // 返回：无。
    void bindOnlineScanSignals();

    // loadSettingsFromJson 作用：
    // - 读取 JSON 配置并刷新 UI。
    // 调用方式：构造函数末尾调用。
    void loadSettingsFromJson();

    // applySettingsToUi 作用：
    // - 把配置结构体回填到各控件显示。
    // 调用方式：loadSettingsFromJson/内部回滚时调用。
    // 入参 settings：待显示的界面与启动配置。
    void applySettingsToUi(const ks::settings::AppearanceSettings& settings);

    // collectSettingsFromUi 作用：
    // - 从控件读取用户输入，组装配置结构体。
    // 调用方式：保存前调用。
    // 返回：由当前 UI 生成的配置结构体。
    ks::settings::AppearanceSettings collectSettingsFromUi() const;

    // markPendingChanges 作用：
    // - 标记当前 UI 有未应用改动；
    // - 刷新“应用按钮”可用态与提示文案。
    // 调用方式：任意设置控件值变化后调用。
    // 入参 triggerReason：触发原因文本（调试与日志辅助）。
    void markPendingChanges(const QString& triggerReason);

    // updateApplyButtonState 作用：
    // - 根据 m_hasPendingChanges 更新应用按钮状态；
    // - 统一维护“是否有待应用改动”的视觉反馈。
    // 调用方式：标记待应用后、保存成功后、加载配置后调用。
    void updateApplyButtonState();

    // updateSystemDefaultFontItemText 作用：
    // - 按当前语言刷新字体下拉框第 0 项“系统默认”的显示文本；
    // - 只修改显示角色，稳定的 Qt::UserRole 空字符串语义保持不变。
    // 调用方式：初始化字体列表及 LanguageChange 时调用；传入传出：无。
    void updateSystemDefaultFontItemText();

    // saveAndEmitFromUi 作用：
    // - 从 UI 采集配置并写入 JSON；
    // - 保存成功后发出变更信号。
    // 调用方式：用户交互触发时调用。
    // 入参 triggerReason：触发原因文本（用于日志）。
    void saveAndEmitFromUi(const QString& triggerReason);

    // updateThemeButtonStyle 作用：
    // - 根据当前选中状态更新主题按钮样式高亮。
    // 调用方式：按钮点击后、配置加载后调用。
    void updateThemeButtonStyle();

    // updateThemeColorPreview 作用：刷新当前主题色预览与“恢复默认”按钮状态。
    // 调用方式：载入配置、选择颜色或恢复默认后调用。
    void updateThemeColorPreview();

    // updateThemeComponentPreview 更新待应用配色；非空覆盖参数用于选色器实时预览。
    // null字符串使用当前待应用值，取消选色时无参调用即可还原；不保存或应用设置。
    void updateThemeComponentPreview(const QString& accentOverride = QString(),
        const QString& backgroundOverride = QString());

    // chooseCustomThemeColor 作用：先展示极端颜色风险提示，再打开颜色选择器。
    // 调用方式：点击“自定义主题色”按钮时调用。
    void chooseCustomThemeColor();

    // resetThemeColorToDefault 作用：清除自定义主题色，恢复内置默认主题色。
    // 调用方式：点击“一键复原”按钮时调用。
    void resetThemeColorToDefault();

    // updateMainBackgroundColorPreview 作用：刷新独立主背景色预览与恢复按钮状态。
    // 调用方式：载入配置、切换主题、选择颜色或恢复默认后调用。
    void updateMainBackgroundColorPreview();

    // chooseCustomMainBackgroundColor 作用：打开主背景色选择器，不改变主题强调色。
    // 调用方式：点击“自定义主背景色”按钮时调用。
    void chooseCustomMainBackgroundColor();

    // resetMainBackgroundColorToDefault 作用：清除自定义主背景色并恢复跟随深浅主题。
    // 调用方式：点击“恢复默认背景色”按钮时调用。
    void resetMainBackgroundColorToDefault();

    // updateOpacityValueLabel 作用：
    // - 同步透明度百分比文本标签。
    // 调用方式：滑条值变化时调用。
    // 入参 opacityPercent：0~100 透明度值。
    void updateOpacityValueLabel(int opacityPercent);

    // openBackgroundFileDialog 作用：
    // - 打开文件选择对话框，供用户挑选背景图路径。
    // 调用方式：点击“浏览背景图”按钮时调用。
    void openBackgroundFileDialog();

    // resetBackgroundPathToDefault 作用：
    // - 把背景图路径恢复为默认 Style/ksword_background.png。
    // 调用方式：点击“恢复默认背景路径”按钮时调用。
    void resetBackgroundPathToDefault();

    // launchTaskmgrHijackScript 作用：
    // - 从程序当前目录启动 TaskmgrHijack.ps1；
    // - install=true 时写入 taskmgr.exe IFEO Debugger，install=false 时移除该配置；
    // - 脚本自身负责在非管理员环境下触发 UAC 提权。
    // 调用方式：点击“映像劫持任务管理器”或“还原任务管理器”按钮时调用。
    // 入参 install：true=安装映像劫持；false=卸载并还原任务管理器。
    // 返回：无返回值；启动失败会弹窗并写日志。
    void launchTaskmgrHijackScript(bool install);

    // parseWindowScaleFactorFromUi 作用：
    // - 从输入框解析并校正启动窗口缩放因子；
    // - 非法输入会自动回退到 1.0。
    // 调用方式：collectSettingsFromUi 内部调用。
    // 返回：合法缩放因子（0.50~2.00）。
    double parseWindowScaleFactorFromUi() const;

private:
    // m_tabWidget 作用：设置页签容器，当前至少包含“外观”页。
    QTabWidget* m_tabWidget = nullptr;

    // m_appearanceTab 作用：外观设置页 QWidget 容器。
    QWidget* m_appearanceTab = nullptr;

    // m_languageTab 作用：界面语言设置页 QWidget 容器。
    QWidget* m_languageTab = nullptr;

    // m_startupTab 作用：启动行为设置页 QWidget 容器。
    QWidget* m_startupTab = nullptr;

    // m_featuresTab 作用：功能设置页 QWidget 容器。
    QWidget* m_featuresTab = nullptr;

    // m_onlineScanTab 作用：在线扫描 API Key 设置页 QWidget 容器。
    QWidget* m_onlineScanTab = nullptr;

    // MCP 页保持原控件身份；运行状态与待应用偏好分开保存。
    struct McpPathValidationState;
    std::shared_ptr<McpPathValidationState> m_mcpPathValidation;
    QWidget* m_mcpTab = nullptr; // 设置窗口中的 MCP 分类页。
    QCheckBox* m_mcpAutoStartCheckBox = nullptr; // 待保存的自动启动偏好。
    QLineEdit* m_mcpPythonCommandEdit = nullptr; // 客户端 Python 命令或可执行文件路径。
    QLineEdit* m_mcpSidecarPathEdit = nullptr; // 客户端 sidecar 脚本路径。
    QComboBox* m_mcpConfigFormatCombo = nullptr; // JSON/TOML 预览格式，不参与保存。
    QLabel* m_mcpStatusLabel = nullptr; // 实际监听状态，不根据自动启动偏好推断。
    QLabel* m_mcpEndpointLabel = nullptr; // 当前进程的本地管道名。
    QLabel* m_mcpErrorLabel = nullptr; // 最近一次启动失败原因。
    QLabel* m_mcpConfigHintLabel = nullptr; // 路径与权限的连接说明。
    QPushButton* m_mcpStartButton = nullptr; // 本次启用动作。
    QPushButton* m_mcpStopButton = nullptr; // 本次停止动作。
    QPushButton* m_mcpCopyButton = nullptr; // 复制完整客户端配置。
    CodeEditorWidget* m_mcpConfigPreview = nullptr; // 配置规范文本的唯一文档。
    CodeEditorWidget* m_mcpLogViewer = nullptr; // 只读操作日志，共用编辑器搜索/复制/导出。
    QPushButton* m_mcpClearLogButton = nullptr; // 清空主窗口保留的本次日志。
    CodeEditorWidget* m_mcpInstallPromptViewer = nullptr; // 与发布 README 同源的 agent 安装提示词。
    QPushButton* m_mcpInstallPromptCopyButton = nullptr; // 复制完整提示词供 agent 执行安装。
    bool m_mcpServiceRunning = false; // 主窗口回填的真实监听状态。
    QString m_mcpServiceEndpoint; // 当前 PID 端点的值快照。
    QString m_mcpServiceError; // 最近一次监听失败的值快照。

    // m_themeButtonGroup 作用：三种主题按钮的互斥分组。
    QButtonGroup* m_themeButtonGroup = nullptr;

    // m_detailSchemeCombo：四种详情位置对应稳定枚举，选择后仍待统一应用。
    QComboBox* m_detailSchemeCombo = nullptr;

    // m_verdictGuidanceCheckBox：列表页“原因与建议”说明条的全局开关，勾选后仍待统一应用。
    QCheckBox* m_verdictGuidanceCheckBox = nullptr;

    // m_languageCombo 作用：列出 languages 目录中发现并通过校验的语言包。
    QComboBox* m_languageCombo = nullptr;

    // m_textAntialiasingCheckBox 作用：控制应用默认字体是否启用文本抗锯齿。
    QCheckBox* m_textAntialiasingCheckBox = nullptr;

    // m_fontCombo 作用：
    // - 第 0 项以空 itemData 表示“系统默认”，其余项保存系统字体 family；
    // - 显示文本可以随语言变化，但持久化语义不依赖翻译文本。
    QComboBox* m_fontCombo = nullptr;

    // m_followSystemButton 作用：选择“跟随系统主题”模式。
    QToolButton* m_followSystemButton = nullptr;

    // m_lightModeButton 作用：选择“浅色主题”模式。
    QToolButton* m_lightModeButton = nullptr;

    // m_darkModeButton 作用：选择“深色主题”模式。
    QToolButton* m_darkModeButton = nullptr;

    // m_themeComponentPreview 仅绘制颜色样例；不创建业务Dock或改全局外观。
    ks::ui::ThemePreviewWidget* m_themeComponentPreview = nullptr;

    // m_chooseThemeColorButton / m_resetThemeColorButton：主题色选择与一键恢复按钮。
    QPushButton* m_chooseThemeColorButton = nullptr;
    QPushButton* m_resetThemeColorButton = nullptr;

    // 主背景色与主题强调色独立保存；选择按钮显示色块与待应用的 RGB 值。
    QPushButton* m_chooseMainBackgroundColorButton = nullptr;
    QPushButton* m_resetMainBackgroundColorButton = nullptr;

    // m_backgroundPathEdit 作用：编辑背景图路径文本。
    QLineEdit* m_backgroundPathEdit = nullptr;

    // m_browseBackgroundButton 作用：打开背景图文件选择器。
    QToolButton* m_browseBackgroundButton = nullptr;

    // m_resetBackgroundButton 作用：恢复默认背景图路径。
    QToolButton* m_resetBackgroundButton = nullptr;

    // m_backgroundOpacitySlider 作用：调整背景图透明度。
    QSlider* m_backgroundOpacitySlider = nullptr;

    // m_backgroundOpacityValueLabel 作用：显示透明度百分比文本。
    QLabel* m_backgroundOpacityValueLabel = nullptr;

    // 共享主题控件底色单独调节，保留文字、图标与窗口背景图的原有不透明度。
    QSlider* m_controlBackgroundOpacitySlider = nullptr;
    QLabel* m_controlBackgroundOpacityValueLabel = nullptr;

    // m_backgroundTransparencyCheckBox 作用：让背景图自身的透明区域透出窗口后方。
    QCheckBox* m_backgroundTransparencyCheckBox = nullptr;

    // m_backgroundTranslucencyMaterialCombo 作用：选择透明背景效果（自动/云母/直透桌面）。
    QComboBox* m_backgroundTranslucencyMaterialCombo = nullptr;

    // m_backgroundBlurRadiusSlider 作用：调整背景图自绘玻璃模糊的半径强度。
    QSlider* m_backgroundBlurRadiusSlider = nullptr;

    // m_backgroundBlurRadiusValueLabel 作用：显示当前模糊半径强度百分比。
    QLabel* m_backgroundBlurRadiusValueLabel = nullptr;

    // m_acrylicTintOpacitySlider 作用：调整磨砂玻璃着色层不透明度。
    QSlider* m_acrylicTintOpacitySlider = nullptr;

    // m_acrylicTintOpacityValueLabel 作用：显示磨砂着色不透明度百分比。
    QLabel* m_acrylicTintOpacityValueLabel = nullptr;

    // m_desktopTintOpacitySlider 作用：调整直透桌面模式着色层不透明度。
    QSlider* m_desktopTintOpacitySlider = nullptr;

    // m_desktopTintOpacityValueLabel 作用：显示直透着色不透明度百分比。
    QLabel* m_desktopTintOpacityValueLabel = nullptr;

    // 日志通知设置：控制右侧通知卡片的开关、等级、时长与堆叠位置。
    QCheckBox* m_notificationCardsEnabledCheckBox = nullptr;
    QComboBox* m_notificationMinimumLevelCombo = nullptr;
    QSpinBox* m_notificationLogDisplaySecondsSpin = nullptr;
    QSpinBox* m_notificationMaximumVisibleLogCardsSpin = nullptr;
    QCheckBox* m_notificationLogHeightLimitCheckBox = nullptr;
    QSpinBox* m_notificationLogMaximumLinesSpin = nullptr;
    QComboBox* m_notificationDisplayPlacementCombo = nullptr;
    QComboBox* m_notificationStackDirectionCombo = nullptr;

    // m_startupMaximizedCheckBox 作用：设置下次启动时是否默认最大化显示。
    QCheckBox* m_startupMaximizedCheckBox = nullptr;
    QCheckBox* m_startupMouselessCheckBox = nullptr;

    // m_startupTopMostCheckBox 作用：设置启动后是否默认启用最高级窗口置顶。
    QCheckBox* m_startupTopMostCheckBox = nullptr;

    // m_startupAutoAdminCheckBox 作用：设置下次启动时是否先尝试申请管理员权限。
    QCheckBox* m_startupAutoAdminCheckBox = nullptr;

    // m_startupAutoInstallR0DriverCheckBox 作用：设置下次启动时是否自动安装并启动 KswordARK 驱动。
    QCheckBox* m_startupAutoInstallR0DriverCheckBox = nullptr;

    // m_preventMultipleInstancesCheckBox 作用：设置普通启动时是否防止同时运行多个实例。
    QCheckBox* m_preventMultipleInstancesCheckBox = nullptr;

    // m_unlockerShellContextMenuCheckBox 作用：设置是否启用系统右键“文件解锁器”菜单。
    QCheckBox* m_unlockerShellContextMenuCheckBox = nullptr;

    // m_suppressR0FeaturePromptsCheckBox 作用：设置是否关闭 R0 驱动未启用或权限不足时的自动提示。
    QCheckBox* m_suppressR0FeaturePromptsCheckBox = nullptr;

    // m_dumpAutoCheckCheckBox 作用：设置启动后是否检查系统近期的新崩溃转储。
    QCheckBox* m_dumpAutoCheckCheckBox = nullptr;

    // m_bugcheckDiagnosticsSection 作用：“功能”页里的“蓝屏诊断”分组，供外部入口滚动定位。
    QWidget* m_bugcheckDiagnosticsSection = nullptr;

    // m_bugcheckDiagnosticsStatusLabel 作用：展示自动安装配置和当前会话安装结果。
    QLabel* m_bugcheckDiagnosticsStatusLabel = nullptr;

    // m_bugcheckDiagnosticsRenderModeCombo：选择原诊断面板或 Linux 风格二维码页面。
    QComboBox* m_bugcheckDiagnosticsRenderModeCombo = nullptr;

    // m_enableBugcheckDiagnosticsAutoInstallButton 作用：写入后续驱动启动时自动安装的配置项。
    QPushButton* m_enableBugcheckDiagnosticsAutoInstallButton = nullptr;

    // m_disableBugcheckDiagnosticsAutoInstallButton 作用：移除后续驱动启动时自动安装的配置项。
    QPushButton* m_disableBugcheckDiagnosticsAutoInstallButton = nullptr;

    // m_installBugcheckDiagnosticsForSessionButton 作用：向当前已经加载的驱动发送一次安装 IOCTL。
    QPushButton* m_installBugcheckDiagnosticsForSessionButton = nullptr;

    // m_bugcheckDiagnosticsInstallBusy 作用：记录异步安装 IOCTL 是否仍在执行。
    bool m_bugcheckDiagnosticsInstallBusy = false;

    // m_installTaskmgrHijackButton 作用：调用当前目录 TaskmgrHijack.ps1 安装 taskmgr.exe IFEO 映像劫持。
    QPushButton* m_installTaskmgrHijackButton = nullptr;

    // m_uninstallTaskmgrHijackButton 作用：调用当前目录 TaskmgrHijack.ps1 移除 taskmgr.exe IFEO 映像劫持。
    QPushButton* m_uninstallTaskmgrHijackButton = nullptr;

    // 右上角权限按钮排的显示开关，逐个按钮一个复选框。
    // 顺序与按钮排本身一致（UIAccess / Admin / Debug / System / R0 / 虚拟化），
    // 这样设置页读起来和界面上看到的是同一个次序。
    QCheckBox* m_privilegeUiAccessCheckBox = nullptr;
    QCheckBox* m_privilegeAdminCheckBox = nullptr;
    QCheckBox* m_privilegeDebugCheckBox = nullptr;
    QCheckBox* m_privilegeSystemCheckBox = nullptr;
    QCheckBox* m_privilegeR0CheckBox = nullptr;
    QCheckBox* m_privilegeHvmCheckBox = nullptr;
    QCheckBox* m_privilegeDdmaCheckBox = nullptr;
    // m_hvmDisplayNameCombo 作用：选择硬件虚拟化按钮上显示 HVM / R-1。
    QComboBox* m_hvmDisplayNameCombo = nullptr;

    // m_uiAnimationsCheckBox 作用：应用内界面动画总开关；关闭后平滑滚动一并失效。
    QCheckBox* m_uiAnimationsCheckBox = nullptr;

    // m_smoothScrollingCheckBox 作用：设置全局滚动区域是否启用滚轮缓动。
    QCheckBox* m_smoothScrollingCheckBox = nullptr;

    // m_sliderWheelAdjustCheckBox 作用：设置滚轮是否可直接调值和切换标签页；默认只滚动。
    QCheckBox* m_sliderWheelAdjustCheckBox = nullptr;

    QComboBox* m_startupSplashLayoutCombo = nullptr; // 下次启动使用的布局，itemData保存稳定枚举值。
    QComboBox* m_startupSplashBackgroundCombo = nullptr; // 下次启动使用的内置底图，与布局独立。
    ks::ui::StartupSplashPreview* m_startupSplashPreview = nullptr; // 当前两个待应用选项的等比预览。
    // m_startupWindowScaleSpin 作用：设置下次启动主窗口的缩放百分比（50~200，重启生效）。
    QSpinBox* m_startupWindowScaleSpin = nullptr;

    // m_startupWindowScaleHintLabel 作用：说明缩放的生效时机与系统缩放的叠加关系。
    QLabel* m_startupWindowScaleHintLabel = nullptr;

    // m_virusTotalApiKeyEdit 作用：编辑 VirusTotal 在线扫描 API Key。
    QLineEdit* m_virusTotalApiKeyEdit = nullptr;

    // m_threatBookApiKeyEdit 作用：编辑 ThreatBook（微步在线）在线扫描 API Key。
    QLineEdit* m_threatBookApiKeyEdit = nullptr;

    // m_applySettingsButton 作用：统一提交当前设置改动并触发实际生效。

    // m_saveOnlineScanKeysButton 作用：在线扫描页单独保存 API Key 的按钮。
    QPushButton* m_saveOnlineScanKeysButton = nullptr;

    // m_currentAppearanceSettings 作用：缓存当前有效界面与启动配置。
    ks::settings::AppearanceSettings m_currentAppearanceSettings;

    // m_pendingCustomThemeColor 作用：保存尚未点击“应用”的自定义主题色色值；空值表示默认色。
    QString m_pendingCustomThemeColor;

    // m_pendingCustomMainBackgroundColor 作用：保存尚未应用的独立主背景色；空值表示跟随深浅主题。
    QString m_pendingCustomMainBackgroundColor;

    // m_isApplyingUiState 作用：标记“正在回填 UI”，防止触发递归保存。
    bool m_isApplyingUiState = false;

    // m_hasPendingChanges 作用：标记是否存在“未点击应用”的待生效改动。
    bool m_hasPendingChanges = false;
};
