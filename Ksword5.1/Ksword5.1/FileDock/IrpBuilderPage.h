#pragma once

// ============================================================
// IrpBuilderPage.h
// 作用：文件 > “IRP 构造”页面。
// 1) 参数按用途分区：任务（常用操作）/ 目标 / 请求类型 / 打开方式 / 请求参数 / 输入数据 / 高级；
// 2) 字段是否显示与提交时是否读取，统一由 IrpBuilderCatalog::fieldApplies 决定；
// 3) 会修改磁盘或设备的请求，发送前必须勾选固定底栏里的确认项，电源/PnP 类再加一项允许；
// 4) 结果区首次发送前显示说明，发送后列出目标路径、发送时间、各阶段状态与输出数据转储。
//
// 实现拆分：
// - IrpBuilderPage.cpp：构造各分区与固定动作栏、结果区；
// - IrpBuilderPage.Mode.cpp：请求类型切换、预设填充、字段显隐、确认项与折叠摘要；
// - IrpBuilderPage.Submit.cpp：收集参数、后台提交与结果呈现。
//
// 调用方式：FileDock::initializeIrpBuilderPage 中 new IrpBuilderPage(m_rootTabWidget) 后加入根 Tab。
// ============================================================

#include "IrpBuilderCatalog.h"

#include <QList>
#include <QPair>
#include <QString>
#include <QWidget>

#include <cstdint>
#include <memory>
#include <vector>

class CodeEditorWidget;
class QCheckBox;
class QEvent;
class QGroupBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QTableWidget;

namespace ks::ui
{
    class AsyncUiDispatcher;
    class EnumValueCombo;
    class FlagMaskEditor;
    class InlineProgressStrip;
    class NumericValueEdit;
    class ParameterFieldRow;
    class ParameterForm;
    class ParameterWorkspace;
}

namespace ksword::ark
{
    struct FileIrpSubmitRequestParams;
    struct FileIrpSubmitResult;
}

namespace ks::file
{
    class IrpBuilderPage final : public QWidget
    {
    public:
        // 构造函数：创建全部分区、连接信号并按“自定义 + IRP_MJ_CREATE”初始化显隐。
        // 输入：parent 父控件（通常为 FileDock 的竖排根 Tab）。
        explicit IrpBuilderPage(QWidget* parent = nullptr);
        // 析构函数：关闭后台完成消息的投递门，迟到的提交结果不再访问已销毁的控件。
        ~IrpBuilderPage() override;

    protected:
        // changeEvent：语言切换后重算本页拼接的动态文字（摘要、控制码解码、字节数）。
        void changeEvent(QEvent* event) override;

    private:
        // ======================= 构造（IrpBuilderPage.cpp） =======================
        // createSection：创建一个参数分区（分组 + 纵向布局 + 字段表单）并登记共享分区样式。
        // 输入：title 分区标题中文源文；description 分区说明中文源文；formOut 输出表单。
        // 输出：分区分组，调用方把它（或其折叠包装）加入参数布局。
        QGroupBox* createSection(const QString& title, const QString& description, ks::ui::ParameterForm*& formOut);
        // buildTaskSection ~ buildAdvancedSection：分别构造七个参数分区，返回加入参数布局的控件。
        QWidget* buildTaskSection();
        QWidget* buildTargetSection();
        QWidget* buildRequestTypeSection();
        QWidget* buildOpenSection();
        QWidget* buildParameterSection();
        QWidget* buildInputSection();
        QWidget* buildAdvancedSection();
        // buildActions：固定动作栏（确认项、允许项、发送按钮、进度条）。
        void buildActions();
        // buildResults：结果区（摘要、字段表、输出数据转储）与首次发送前的说明。
        void buildResults();
        // connectSignals：把各字段的变化接到显隐、摘要与确认项刷新。
        void connectSignals();
        // registerApplicableRow：登记“随请求类型显隐”的字段行，refreshApplicability 统一处理。
        void registerApplicableRow(irp::IrpField field, ks::ui::ParameterFieldRow* row);

        // ======================= 模式（IrpBuilderPage.Mode.cpp） =======================
        // handleMajorChanged：请求类型变化后的统一处理；userDriven 为 true 时填默认值并解除预设。
        void handleMajorChanged(int major);
        // rebuildMinorOptions：按请求类型替换子操作选项并选中默认子操作。
        void rebuildMinorOptions(int major);
        // applyMajorDefaults：用户切换请求类型时填入该类型的常用默认值（输出缓冲、按目录打开）。
        void applyMajorDefaults(int major);
        // applyPreset：按预设编号填充全部参数；自定义预设不改参数。
        void applyPreset(int presetId);
        // resetPresetToCustom：用户手动改请求类型后，把预设下拉框恢复为“自定义”。
        void resetPresetToCustom();
        // refreshApplicability：按当前请求类型/子操作/处理方式刷新全部字段与分区的显隐。
        void refreshApplicability();
        // refreshConfirmationControls：按当前选择显示或隐藏确认项与允许项；不再需要时同时取消勾选。
        void refreshConfirmationControls();
        // refreshOpenSummary / refreshAdvancedSummary：刷新两个折叠分区收起时的摘要。
        void refreshOpenSummary();
        void refreshAdvancedSummary();
        // refreshControlCodeDecode：在控制码下方显示设备类型、功能号、访问要求与缓冲方式。
        void refreshControlCodeDecode();
        // refreshOutputLabel：读取类请求把“输出缓冲大小”改称“读取长度”。
        void refreshOutputLabel();
        // refreshInputByteCount：在输入数据下方显示已输入字节数，解析失败时显示原因。
        void refreshInputByteCount();
        // currentContext：读取当前请求类型、子操作与处理方式（不合法的处理方式按会修改磁盘计）。
        irp::IrpFieldContext currentContext() const;
        // currentMajor：当前请求类型（主功能码）。
        int currentMajor() const;
        // currentCreateOptions：当前打开选项位（含“按目录打开”“打开链接本身”两位）。
        quint32 currentCreateOptions() const;

        // ======================= 提交（IrpBuilderPage.Submit.cpp） =======================
        // collectRequest：按适用性表读取字段并组装请求；字段不合法时弹出说明并返回 false。
        // 输出：params 完整请求；ntPathOut 归一化后的 NT 路径。
        bool collectRequest(ksword::ark::FileIrpSubmitRequestParams& params, QString& ntPathOut);
        // confirmBeforeSubmit：检查确认项与允许项，电源/PnP 类请求再弹一次确认；返回是否继续。
        bool confirmBeforeSubmit(int major, qint64 disposition, quint32 createOptions);
        // submitRequest：发送按钮入口——收集参数、后台提交、完成后回填结果。
        void submitRequest();
        // setSubmitting：切换“发送中”状态（按钮文字、进度条、关键控件可用性）。
        void setSubmitting(bool submitting);
        // showSubmitResult：在界面线程把一次提交结果写入摘要、字段表和输出转储。
        void showSubmitResult(const ksword::ark::FileIrpSubmitResult& result, const QString& outputDump,
            const QString& ntPath, const QString& sentAtText);
        // appendResultRow：向结果表追加一行“项目 / 值”；name 为中文源文，按当前语言显示。
        void appendResultRow(const QString& name, const QString& value);

        // ---------- 页面骨架 ----------
        ks::ui::ParameterWorkspace* m_workspace = nullptr; // m_workspace：参数/结果两栏骨架。
        QGroupBox* m_taskGroup = nullptr;       // m_taskGroup：“任务”分区。
        QGroupBox* m_targetGroup = nullptr;     // m_targetGroup：“目标”分区。
        QGroupBox* m_requestGroup = nullptr;    // m_requestGroup：“请求类型”分区。
        QGroupBox* m_openGroup = nullptr;       // m_openGroup：“打开方式”折叠分区（原分组）。
        QGroupBox* m_parameterGroup = nullptr;  // m_parameterGroup：“请求参数”分区。
        QGroupBox* m_inputGroup = nullptr;      // m_inputGroup：“输入数据”分区，不发送数据的请求整块隐藏。
        QGroupBox* m_advancedGroup = nullptr;   // m_advancedGroup：“高级”折叠分区（原分组）。
        QList<ks::ui::ParameterForm*> m_primaryForms;   // m_primaryForms：第一列表单，标签列等宽。
        QList<ks::ui::ParameterForm*> m_secondaryForms; // m_secondaryForms：第二列表单，标签列等宽。

        // ---------- 任务 / 目标 / 请求类型 ----------
        ks::ui::EnumValueCombo* m_presetCombo = nullptr;  // m_presetCombo：常用操作预设，只填参数不发送。
        QLineEdit* m_pathEdit = nullptr;                  // m_pathEdit：目标 Win32/NT 路径。
        QPushButton* m_browseFileButton = nullptr;        // m_browseFileButton：选择目标文件。
        QPushButton* m_browseFolderButton = nullptr;      // m_browseFolderButton：选择目标目录。
        ks::ui::EnumValueCombo* m_layerCombo = nullptr;   // m_layerCombo：目标栈层（KSWORD_ARK_FILE_IRP_LAYER_*）。
        ks::ui::EnumValueCombo* m_majorCombo = nullptr;   // m_majorCombo：请求类型（IRP_MJ_*），分组显示。
        ks::ui::EnumValueCombo* m_minorCombo = nullptr;   // m_minorCombo：子操作（IRP_MN_*），按请求类型替换选项。

        // ---------- 打开方式 ----------
        ks::ui::FlagMaskEditor* m_accessEditor = nullptr;     // m_accessEditor：DesiredAccess。
        ks::ui::FlagMaskEditor* m_shareEditor = nullptr;      // m_shareEditor：ShareAccess。
        ks::ui::EnumValueCombo* m_dispositionCombo = nullptr; // m_dispositionCombo：CreateDisposition。
        ks::ui::FlagMaskEditor* m_optionsEditor = nullptr;    // m_optionsEditor：CreateOptions（含原两个复选框）。
        ks::ui::FlagMaskEditor* m_attributesEditor = nullptr; // m_attributesEditor：FileAttributes，只在新建/覆盖时显示。
        QCheckBox* m_createOnlyCheck = nullptr;               // m_createOnlyCheck：只执行打开阶段。

        // ---------- 请求参数 ----------
        ks::ui::EnumValueCombo* m_queryFileClassCombo = nullptr; // m_queryFileClassCombo：查询文件信息类别。
        ks::ui::EnumValueCombo* m_setFileClassCombo = nullptr;   // m_setFileClassCombo：设置文件信息类别。
        ks::ui::EnumValueCombo* m_queryFsClassCombo = nullptr;   // m_queryFsClassCombo：查询卷信息类别。
        ks::ui::EnumValueCombo* m_setFsClassCombo = nullptr;     // m_setFsClassCombo：设置卷信息类别。
        ks::ui::EnumValueCombo* m_directoryClassCombo = nullptr; // m_directoryClassCombo：目录信息类别。
        ks::ui::FlagMaskEditor* m_completionFilterEditor = nullptr; // m_completionFilterEditor：监视的变化。
        ks::ui::EnumValueCombo* m_powerStateCombo = nullptr;     // m_powerStateCombo：目标系统电源状态。
        ks::ui::NumericValueEdit* m_controlCodeEdit = nullptr;   // m_controlCodeEdit：FSCTL/IOCTL 控制码（默认十六进制）。
        ks::ui::FlagMaskEditor* m_securityEditor = nullptr;      // m_securityEditor：SECURITY_INFORMATION。
        ks::ui::NumericValueEdit* m_byteOffsetEdit = nullptr;    // m_byteOffsetEdit：起始偏移（默认十进制）。
        ks::ui::NumericValueEdit* m_lockLengthEdit = nullptr;    // m_lockLengthEdit：加锁长度（默认十进制）。
        QLineEdit* m_patternEdit = nullptr;                      // m_patternEdit：目录名称筛选。
        QCheckBox* m_restartScanCheck = nullptr;                 // m_restartScanCheck：从第一项重新列举。
        QCheckBox* m_singleEntryCheck = nullptr;                 // m_singleEntryCheck：每次只返回一项。
        QCheckBox* m_watchTreeCheck = nullptr;                   // m_watchTreeCheck：同时监视子目录。
        ks::ui::NumericValueEdit* m_outputBytesEdit = nullptr;   // m_outputBytesEdit：输出缓冲大小/读取长度。
        ks::ui::ParameterFieldRow* m_outputRow = nullptr;        // m_outputRow：输出缓冲行，按请求改标签。
        ks::ui::ParameterFieldRow* m_controlCodeRow = nullptr;   // m_controlCodeRow：控制码行，说明行显示解码。
        ks::ui::ParameterFieldRow* m_noParameterNote = nullptr;  // m_noParameterNote：“此请求没有额外参数”。

        // ---------- 输入数据 / 高级 ----------
        QPlainTextEdit* m_inputHexEdit = nullptr;           // m_inputHexEdit：十六进制输入数据。
        ks::ui::ParameterFieldRow* m_inputRow = nullptr;    // m_inputRow：输入数据行，说明行显示字节数。
        QSpinBox* m_timeoutSpin = nullptr;                  // m_timeoutSpin：等待超时（毫秒）。
        ks::ui::NumericValueEdit* m_lockKeyEdit = nullptr;  // m_lockKeyEdit：锁键值。

        // ---------- 固定动作栏 ----------
        QCheckBox* m_confirmCheck = nullptr;          // m_confirmCheck：确认修改磁盘或设备，仅在需要时显示。
        QCheckBox* m_allowDangerousCheck = nullptr;   // m_allowDangerousCheck：允许电源/PnP 类请求，仅危险请求显示。
        QPushButton* m_sendButton = nullptr;          // m_sendButton：构造并发送（危险动作配色）。
        ks::ui::InlineProgressStrip* m_progressStrip = nullptr; // m_progressStrip：等待 R0 完成时的忙碌条。

        // ---------- 结果区 ----------
        QLabel* m_statusLabel = nullptr;              // m_statusLabel：一行结果摘要。
        QTableWidget* m_resultTable = nullptr;        // m_resultTable：项目/值结果表。
        CodeEditorWidget* m_outputEditor = nullptr;   // m_outputEditor：输出数据十六进制转储（只读，可搜索导出）。

        // ---------- 状态 ----------
        QList<QPair<irp::IrpField, ks::ui::ParameterFieldRow*>> m_applicableRows; // m_applicableRows：随请求显隐的字段行。
        std::shared_ptr<ks::ui::AsyncUiDispatcher> m_dispatcher; // m_dispatcher：后台结果回投门，析构时关闭。
        int m_lastMajor = -1;           // m_lastMajor：上次处理过的请求类型，避免重复填默认值。
        bool m_constructed = false;     // m_constructed：构造完成后才响应语言切换与字段变化。
        bool m_applyingPreset = false;  // m_applyingPreset：正在填充预设，期间不解除预设、不填请求默认值。
        bool m_syncingPreset = false;   // m_syncingPreset：程序恢复“自定义”时忽略预设下拉框的变化信号。
        bool m_submitting = false;      // m_submitting：后台提交是否在进行。
    };
}
