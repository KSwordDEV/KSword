#pragma once
#include "../../../shared/usermode/backend/network/NetworkPolicy.h"
#include <QPointer>
#include <QWidget>
#include <functional>
class QLineEdit;
class QComboBox;
class QDoubleSpinBox;
class QSpinBox;
class QCheckBox;
class QLabel;
class QPushButton;
class QTableView;
namespace ks::ui
{
class AsyncOperation;
class MetricAreaWindow;
class EnumValueCombo;      // 命名取值下拉：DSCP / 802.1p / 策略优先顺序。
class InlineProgressStrip; // 读取与应用策略时的细进度行。
class ParameterFieldRow;   // 参数字段行句柄，用于按应用范围显隐路径行。
class ParameterWorkspace;  // 参数/结果两栏骨架，用于结果区首次读取前的空态。
} // namespace ks::ui
class NetworkQosPage final : public QWidget
{
  public:
    explicit NetworkQosPage(QWidget *parent = nullptr);
    ~NetworkQosPage() override;

    // prefillApplicationDraft（实现见 NetworkQosPage.Prefill.cpp）：
    // - 作用：为指定程序新建一条“按程序限速”的策略草稿，只填编辑区，不保存、不写入系统；
    // - 调用方式：NetworkDock 切到本页后调用（报文表、Cross-View 右键“为此程序限速”）；
    //   编辑区有未保存的修改时先请用户确认替换，取消则保留原内容；
    // - 参数 applicationPath：程序完整路径；
    // - 返回：已填入为 true；路径为空或用户取消替换时为 false。
    bool prefillApplicationDraft(const QString &applicationPath);

  protected:
    void changeEvent(QEvent *) override;

  private:
    void refresh();
    void save();
    void remove();
    void toggle();
    void selected();
    const ks::r3::network::QosPolicy* selectedPolicy() const;
    void reset();
    void updateButtons();
    void refreshArea();
    void exportPolicies();
    void importPolicy();
    ks::r3::network::QosPolicy form() const;
    void setForm(const ks::r3::network::QosPolicy &policy);
    void publishPolicies(std::vector<ks::r3::network::QosPolicy> policies, const QString &selectedId);
    void mutate(std::function<ks::r3::network::NetworkPolicyResult()> operation, bool updateEditor = false);
    // hasUnsavedDraft（实现见 NetworkQosPage.Prefill.cpp）：
    // - 作用：判断编辑区相对最近一次新建 / 载入是否有尚未保存的修改；
    // - 返回：有修改为 true；只读的系统 / 提供者策略恒为 false。
    bool hasUnsavedDraft() const;
    ks::ui::AsyncOperation *m_operation = nullptr;
    // m_draftBaseline：最近一次新建、载入或预填后的编辑区快照，hasUnsavedDraft 与它比较。
    ks::r3::network::QosPolicy m_draftBaseline;
    // m_draftGeneration：编辑区被“为此程序限速”替换的次数；保存回写时据此跳过已被替换的编辑区。
    std::uint64_t m_draftGeneration = 0;
    QLineEdit *m_path = nullptr, *m_source = nullptr, *m_destination = nullptr;
    QComboBox *m_scope = nullptr, *m_protocol = nullptr;
    QDoubleSpinBox *m_rate = nullptr;
    // m_dscp：DSCP 标记（-1 不修改，0~63 含 EF/AF/CS 命名等级）；m_priority：802.1p 优先级（-1 不修改，0~7）；
    // m_precedence：策略优先顺序（0~255，默认 127）。三者都接受直接输入原始数字。
    ks::ui::EnumValueCombo *m_dscp = nullptr, *m_priority = nullptr, *m_precedence = nullptr;
    ks::ui::ParameterWorkspace *m_workspace = nullptr;  // m_workspace：参数/结果两栏骨架，首次读取完成前结果区显示空态。
    ks::ui::InlineProgressStrip *m_progress = nullptr;  // m_progress：读取/应用策略期间的忙碌进度行，操作结束即隐藏。
    ks::ui::ParameterFieldRow *m_pathRow = nullptr;     // m_pathRow：应用路径字段行，仅“指定应用映像”范围时显示。
    QSpinBox *m_sourceStart = nullptr, *m_sourceEnd = nullptr, *m_destStart = nullptr, *m_destEnd = nullptr;
    QCheckBox *m_enabled = nullptr;
    QLabel *m_status = nullptr, *m_identity = nullptr;
    QPushButton *m_save = nullptr, *m_remove = nullptr, *m_toggle = nullptr, *m_refresh = nullptr, *m_new = nullptr;
    QPushButton *m_edit = nullptr, *m_browse = nullptr;
    QTableView *m_table = nullptr;
    class Model;
    Model *m_model = nullptr;
    std::vector<ks::r3::network::QosPolicy> m_policies;
    QString m_editingId;
    bool m_managed = true;
    std::uint64_t m_originalRateBytes = 0;
    double m_originalRateDisplay = 0;
    QPointer<ks::ui::MetricAreaWindow> m_area;
};
