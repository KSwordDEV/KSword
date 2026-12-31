#pragma once

// ============================================================
// FileMetadataEditorForms.h
// 作用：
// 1) 文件属性窗口中“基础属性 / ADS / EA / 安全与权限”几组参数表单的构建函数；
// 2) 只负责创建参数分区、字段行与一行说明，并按当前选择显隐无关字段；
//    暂存补丁、后台读取与写入仍由 FileDetailDialog 负责，本模块不碰文件；
// 3) 字段统一使用共享 ParameterForm / EnumValueCombo / FlagMaskEditor，
//    分区统一使用 StyleParameterSection + SetParameterSectionDescription。
//
// 调用方式（详情窗口内）：
//   const ks::fileui::MetadataBinaryEditorForm editor = ks::fileui::CreateMetadataBinaryEditorSection(
//       page, ks::fileui::MetadataBinaryEditorKind::Stream);
//   workspace->parameters()->addWidget(editor.group);
//   // 之后按原逻辑读取 editor.nameEdit / editor.formatCombo->currentIndex() 等字段。
// ============================================================

#include <QtGlobal>

#include <array>

class CodeTextEdit;
class QCheckBox;
class QDateTimeEdit;
class QGroupBox;
class QLineEdit;
class QWidget;

namespace ks::ui
{
    class EnumValueCombo;
    class FlagMaskEditor;
    class ParameterForm;
}

namespace ks::fileui
{
    // MetadataBinaryEditorKind：二进制元数据编辑分区的种类。
    enum class MetadataBinaryEditorKind
    {
        Stream,            // Stream：命名数据流（ADS）。
        ExtendedAttribute  // ExtendedAttribute：扩展属性（EA），额外带“必需扩展属性”开关。
    };

    // MetadataBinaryEditorForm：ADS / EA 编辑分区创建出的控件集合。
    struct MetadataBinaryEditorForm
    {
        QGroupBox* group = nullptr;                    // group：编辑分区，调用方加入参数区。
        ks::ui::ParameterForm* form = nullptr;         // form：分区内的字段行表单，用于跨分区对齐标签列。
        QLineEdit* nameEdit = nullptr;                 // nameEdit：数据流名称或 EA 名称。
        ks::ui::EnumValueCombo* formatCombo = nullptr; // formatCombo：内容格式，选项顺序即取值（0 文本 UTF-8，1 十六进制）。
        QCheckBox* needEaCheck = nullptr;              // needEaCheck：仅 EA 分区创建，对应 FILE_NEED_EA；ADS 分区为空。
        QCheckBox* removeCheck = nullptr;              // removeCheck：勾选后暂存为删除操作。
        CodeTextEdit* dataEdit = nullptr;              // dataEdit：内容编辑器（按格式解析为字节）。
    };

    // CreateMetadataBinaryEditorSection：创建 ADS 或 EA 的编辑分区。
    // 输入：parent 为页根控件；kind 选择 ADS 或 EA。
    // 输出：控件集合；勾选“删除”时自动隐藏格式、内容（以及 EA 的必需开关）三行，取值保持不变。
    // 调用方式：buildMetadataAdsPage / buildMetadataEaPage 构建参数区时调用一次。
    MetadataBinaryEditorForm CreateMetadataBinaryEditorSection(QWidget* parent, MetadataBinaryEditorKind kind);

    // SecurityAceEditorForm：“权限编辑”分区创建出的控件集合。
    struct SecurityAceEditorForm
    {
        QGroupBox* group = nullptr;                         // group：权限编辑分区，调用方加入参数区。
        ks::ui::ParameterForm* form = nullptr;              // form：分区内的字段行表单。
        QLineEdit* accountEdit = nullptr;                   // accountEdit：账户名或 SID。
        ks::ui::EnumValueCombo* accessModeCombo = nullptr;  // accessModeCombo：取值为 ACCESS_MODE（GRANT/SET/DENY）。
        ks::ui::EnumValueCombo* presetCombo = nullptr;      // presetCombo：权限预设，取值为预设序号 0~5。
        ks::ui::EnumValueCombo* inheritanceCombo = nullptr; // inheritanceCombo：继承范围，取值为序号 0~3。
        ks::ui::FlagMaskEditor* accessMaskEditor = nullptr; // accessMaskEditor：最终写入 ACE 的访问掩码。
    };

    // CreateSecurityAceEditorSection：创建“权限编辑”分区。
    // 输入：parent 为页根控件；directoryTarget 为 true 时显示“继承”行（文件没有子对象，隐藏该行并保持“仅当前对象”）。
    // 输出：控件集合；切换预设会按旧版规则重写权限掩码，初始按默认预设“修改”填好。
    // 调用方式：buildSecurityTab 构建参数区时调用一次。
    SecurityAceEditorForm CreateSecurityAceEditorSection(QWidget* parent, bool directoryTarget);

    // SecurityPresetAccessMask：把权限预设序号换算为写入 ACE 的访问掩码。
    // 规则与旧版一致：先由预设得到组合，再按“读 / 写 / 执行 / 删除 / 改 DACL / 改所有者”
    // 六个组合是否完整包含逐项合成，因此“完全控制”写入 0x001F01BF。
    // 输入：presetIndex 预设序号（越界按“读取”处理）。输出：32 位访问掩码。
    quint64 SecurityPresetAccessMask(qint64 presetIndex);

    // MetadataBasicPropertiesForm：基础属性页两个分区创建出的控件集合。
    struct MetadataBasicPropertiesForm
    {
        QGroupBox* timeGroup = nullptr;                // timeGroup：文件时间分区。
        QGroupBox* attributeGroup = nullptr;           // attributeGroup：可编辑文件属性分区。
        std::array<QCheckBox*, 4> timeChecks{};        // timeChecks：四个时间字段的“修改”开关（创建/访问/写入/变更）。
        std::array<QDateTimeEdit*, 4> timeEdits{};     // timeEdits：四个本地时间编辑器，初始禁用。
        std::array<QCheckBox*, 6> attributeChecks{};   // attributeChecks：六个可直接切换的属性位（批量时为三态）。
    };

    // CreateMetadataBasicPropertiesSections：创建“文件时间”和“可编辑文件属性”两个分区。
    // 输入：parent 为页内滚动容器；batchMode 为 true 时在属性分区补一行三态说明。
    // 输出：控件集合；复选框的启用、三态与“已改动”记录仍由详情窗口负责。
    // 调用方式：buildMetadataBasicPropertiesPage 调用一次，再把两个分区加入页面布局。
    MetadataBasicPropertiesForm CreateMetadataBasicPropertiesSections(QWidget* parent, bool batchMode);
}
