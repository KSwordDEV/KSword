#pragma once

// ============================================================
// NetworkFirewallRuleEditor.h
// 作用：
// 1) 新增/编辑 Windows 防火墙规则的参数对话框（原 NetworkFirewallPage.cpp 内嵌的编辑器拆出）；
// 2) 参数按“规则 / 匹配程序 / 描述与分组 / 协议与端口 / 地址范围”分区，每个字段带格式说明；
// 3) 端口只在 TCP/UDP 时显示，ICMP 类型只在 ICMPv4/ICMPv6 时显示；提交只读取当前适用的字段；
// 4) 方向、动作、协议使用带中文名称的命名取值下拉框，网络类型使用位标志编辑器；
// 5) 右侧预览列出保存后将写入系统的有效值，帮助在写入前核对匹配范围。
//
// 调用方式：
//   NetworkFirewallRuleEditorDialog dialog(&initialRule, parentWidget);   // 新增时传 nullptr
//   if (dialog.exec() == QDialog::Accepted)
//   {
//       NetworkFirewallPage::FirewallRuleEntry entry = dialog.ruleEntry();
//       // 页面随后补齐协议/方向/动作/网络类型的展示文本与规则指纹，再写入系统。
//   }
// ============================================================

#include "NetworkFirewallPage.h"

#include <QDialog>

class QCheckBox;
class QEvent;
class QGroupBox;
class QLineEdit;
class QPushButton;

namespace ks::ui
{
    class EnumValueCombo;
    class FlagMaskEditor;
    class ParameterFieldRow;
    class ParameterForm;
    class ParameterWorkspace;
    class StructuredFieldView;
}

// NetworkFirewallRuleEditorDialog：防火墙规则参数对话框。
// - 输入：可选的初始规则（编辑已有规则或审计证据预填）；
// - 处理：收集并校验用户输入，只把当前协议适用的字段写入结果；
// - 返回：accept 后通过 ruleEntry() 取回规则快照（不含展示文本与指纹）。
class NetworkFirewallRuleEditorDialog final : public QDialog
{
public:
    // 构造函数：
    // - initialRuleEntry：编辑或预填时的初始规则；新增空白规则时传 nullptr；
    // - parent：父窗口，用于居中与屏幕可用区域钳制；
    // - 处理：创建参数分区、预览与固定动作栏，并载入初始值。
    explicit NetworkFirewallRuleEditorDialog(
        const NetworkFirewallPage::FirewallRuleEntry* initialRuleEntry,
        QWidget* parent = nullptr);

    // ruleEntry 作用：
    // - 返回用户确认后的规则快照；
    // - 只在 exec() 返回 Accepted 后有意义；
    // - protocolText/directionText/actionText/profilesText/fingerprintText 由页面补齐。
    NetworkFirewallPage::FirewallRuleEntry ruleEntry() const;

protected:
    // changeEvent 作用：语言切换后重建预览，使预览中的取值名称跟随当前语言。
    void changeEvent(QEvent* event) override;

private:
    // buildUi 作用：
    // - 创建参数工作区、五个参数分区、写入预览和动作按钮；
    // - 无输入参数；无返回值。
    void buildUi();

    // createSection 作用：
    // - 创建一个参数分区（标题 + 用途说明 + 字段表单）；
    // - title/description 为中文源文；formOut 输出分区内的字段表单；
    // - 返回：分区组框，调用方负责加入参数布局。
    QGroupBox* createSection(const QString& title, const QString& description, ks::ui::ParameterForm** formOut);

    // connectFieldSignals 作用：
    // - 把字段变化接到“协议适用性刷新”和“预览刷新”；
    // - 无输入参数；无返回值。
    void connectFieldSignals();

    // loadRuleEntry 作用：
    // - 把初始规则写入各字段；
    // - ruleEntry：编辑或预填的初始规则；无返回值。
    void loadRuleEntry(const NetworkFirewallPage::FirewallRuleEntry& ruleEntry);

    // refreshProtocolDependentRows 作用：
    // - 按当前协议显示或隐藏端口、ICMP 类型与“端口不会写入”提醒；
    // - 无输入参数；无返回值。
    void refreshProtocolDependentRows();

    // schedulePreviewRefresh 作用：
    // - 把同一轮事件内的多次字段变化合并为一次预览重建；
    // - 无输入参数；无返回值。
    void schedulePreviewRefresh();

    // refreshPreview 作用：
    // - 按当前字段生成“保存后写入”的有效值文档并交给预览视图；
    // - 无输入参数；无返回值。
    void refreshPreview();

    // buildRuleEntryFromUi 作用：
    // - 校验必填项并读取当前适用字段，生成规则快照；
    // - ruleEntryOut：输出规则；
    // - 返回：校验通过返回 true；失败时在对应字段下方显示原因并聚焦该字段。
    bool buildRuleEntryFromUi(NetworkFirewallPage::FirewallRuleEntry* ruleEntryOut);

    // browseApplicationPath 作用：
    // - “程序”行浏览按钮的处理函数，用系统文件选择器挑选可执行文件；
    // - 无输入参数；无返回值，用户取消时输入框保持原值。
    void browseApplicationPath();

    // currentProtocolValue 作用：
    // - 读取协议下拉框当前取值；
    // - okOut：输出当前文字是否为合法协议（可为空）；
    // - 返回：协议号；不合法时返回 0。
    long currentProtocolValue(bool* okOut) const;

private:
    ks::ui::ParameterWorkspace* m_workspace = nullptr;        // m_workspace：参数/预览两栏骨架与固定动作栏。
    QLineEdit* m_nameEdit = nullptr;                          // m_nameEdit：规则名称（必填）。
    QLineEdit* m_descriptionEdit = nullptr;                   // m_descriptionEdit：规则描述（可选）。
    QLineEdit* m_applicationEdit = nullptr;                   // m_applicationEdit：程序完整路径（可选）。
    QLineEdit* m_serviceEdit = nullptr;                       // m_serviceEdit：服务短名（可选）。
    QLineEdit* m_localPortsEdit = nullptr;                    // m_localPortsEdit：本地端口列表（仅 TCP/UDP）。
    QLineEdit* m_remotePortsEdit = nullptr;                   // m_remotePortsEdit：远端端口列表（仅 TCP/UDP）。
    QLineEdit* m_icmpTypesEdit = nullptr;                     // m_icmpTypesEdit：ICMP 类型与代码（仅 ICMPv4/ICMPv6）。
    QLineEdit* m_localAddressesEdit = nullptr;                // m_localAddressesEdit：本地地址列表（可选）。
    QLineEdit* m_remoteAddressesEdit = nullptr;               // m_remoteAddressesEdit：远端地址列表（可选）。
    QLineEdit* m_groupingEdit = nullptr;                      // m_groupingEdit：规则分组名（可选）。
    ks::ui::EnumValueCombo* m_protocolCombo = nullptr;        // m_protocolCombo：协议（命名取值，也接受协议号）。
    ks::ui::EnumValueCombo* m_directionCombo = nullptr;       // m_directionCombo：入站/出站。
    ks::ui::EnumValueCombo* m_actionCombo = nullptr;          // m_actionCombo：允许/阻止。
    QCheckBox* m_enabledCheck = nullptr;                      // m_enabledCheck：保存后是否启用规则。
    ks::ui::FlagMaskEditor* m_profilesEditor = nullptr;       // m_profilesEditor：网络类型位掩码（域/专用/公用）。
    ks::ui::ParameterFieldRow* m_nameRow = nullptr;           // m_nameRow：名称行，用于显示必填校验说明。
    ks::ui::ParameterFieldRow* m_profilesRow = nullptr;       // m_profilesRow：网络类型行，用于显示至少一项的校验说明。
    ks::ui::ParameterFieldRow* m_localPortsRow = nullptr;     // m_localPortsRow：本地端口行，按协议显隐。
    ks::ui::ParameterFieldRow* m_remotePortsRow = nullptr;    // m_remotePortsRow：远端端口行，按协议显隐。
    ks::ui::ParameterFieldRow* m_icmpTypesRow = nullptr;      // m_icmpTypesRow：ICMP 类型行，按协议显隐。
    ks::ui::ParameterFieldRow* m_portNoteRow = nullptr;       // m_portNoteRow：协议不支持端口但已填端口时的提醒行。
    QGroupBox* m_extraSection = nullptr;                      // m_extraSection：描述与分组折叠分区。
    ks::ui::StructuredFieldView* m_previewView = nullptr;     // m_previewView：保存后写入内容的只读预览。
    QPushButton* m_saveButton = nullptr;                      // m_saveButton：校验并保存（写入由页面执行）。
    QPushButton* m_cancelButton = nullptr;                    // m_cancelButton：关闭窗口，不写入任何更改。
    NetworkFirewallPage::FirewallRuleEntry m_ruleEntry;       // m_ruleEntry：初始规则副本，accept 后保存最终结果。
    bool m_previewScheduled = false;                          // m_previewScheduled：是否已有排队中的预览重建。
};
