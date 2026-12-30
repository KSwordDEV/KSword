#pragma once

// ============================================================
// NetworkDock.ManualRequestForm.h
// 作用：
// 1) 保存“请求构造”页共享参数控件的类型化指针：命名取值下拉（地址族/套接字类型/协议）、
//    位标志编辑器（创建/发送/接收标志）、按模式显隐的字段行，以及执行时的细进度行；
// 2) 按当前输入统一显隐只在特定模式下生效的字段：手动套接字参数、本地绑定、读取响应、
//    TCP 专用选项（禁用小包合并、发送后半关闭），并刷新随模式变化的说明行与折叠摘要；
// 3) 对象挂在请求构造页下（QObject 父子关系），随页面一起销毁；NetworkDock 只持有一个裸指针，
//    与页面上其它 m_manual* 控件指针的生命周期一致。
//
// 调用方式：
//   auto* form = new NetworkManualRequestForm(m_manualRequestPage);
//   form->apiCombo = m_manualApiCombo; ...（逐项登记控件与字段行）
//   form->connectApplicability();        // 连接模式相关信号
//   form->syncApplicability();           // 按当前输入刷新一次显隐
// ============================================================

#include <QObject>
#include <QString>

class QCheckBox;
class QComboBox;
class QGroupBox;

namespace ks::ui
{
    class EnumValueCombo;
    class FlagMaskEditor;
    class InlineProgressStrip;
    class ParameterFieldRow;
    class ParameterWorkspace;
}

// NetworkManualRequestForm：请求构造页的控件登记与模式显隐逻辑。
// 本类不持有业务状态，也不发起请求；请求组装仍在 NetworkDock::executeManualRequest。
class NetworkManualRequestForm final : public QObject
{
public:
    // 构造函数：parent 传请求构造页容器，表单对象随页面销毁。
    explicit NetworkManualRequestForm(QObject* parent);

    // connectApplicability：把模式相关控件的变化信号接到 syncApplicability。
    // 调用方式：全部控件与字段行登记完成后调用一次；重复调用会重复连接，请勿重复。
    void connectApplicability();

    // syncApplicability：按当前输入显隐模式相关字段、刷新说明行与折叠摘要。
    // 输入：无（读取已登记控件的当前状态）。输出：无。
    void syncApplicability();

    // normalizeSocketCombos：把三个命名取值下拉中的原始数字整理为对应选项文字。
    // 用途：模式切换时其它连接直接写入了数字文本，展开手动参数前统一成可读的选项名称。
    void normalizeSocketCombos();

    // overrideEnabled：是否勾选“手动指定套接字参数”。
    bool overrideEnabled() const;

    // effectiveProtocolIsTcp：执行器实际使用的协议是否为 IPPROTO_TCP（6）。
    // 规则与执行器一致：未手动指定时按请求模式；手动指定时看协议下拉的取值，非法取值按否处理。
    // 用途：TCP_NODELAY 与 shutdown(SD_SEND) 只在该条件下生效。
    bool effectiveProtocolIsTcp() const;

    // effectiveSocketIsStream：执行器实际创建的是否为流式套接字（SOCK_STREAM，1）。
    // 用途：流式套接字必须先连接，决定“发送前先连接”的说明文字。
    bool effectiveSocketIsStream() const;

    // receiveEnabled：是否勾选“发送后读取响应”。
    bool receiveEnabled() const;

    // bindEnabled：是否勾选“绑定本地地址”。
    bool bindEnabled() const;

    // ---------- 模式输入（与 NetworkDock 的 m_manual* 成员指向同一控件） ----------
    QComboBox* apiCombo = nullptr;            // apiCombo：请求模式（TCP/UDP）。
    QComboBox* payloadFormatCombo = nullptr;  // payloadFormatCombo：载荷格式（文本/十六进制）。
    QCheckBox* overrideCheck = nullptr;       // overrideCheck：是否手动指定套接字参数。
    QCheckBox* bindCheck = nullptr;           // bindCheck：是否先绑定本地地址。
    QCheckBox* receiveCheck = nullptr;        // receiveCheck：发送后是否读取响应。

    // ---------- 共享参数控件 ----------
    ks::ui::EnumValueCombo* addressFamilyCombo = nullptr; // addressFamilyCombo：地址族（AF_*）。
    ks::ui::EnumValueCombo* socketTypeCombo = nullptr;    // socketTypeCombo：套接字类型（SOCK_*）。
    ks::ui::EnumValueCombo* protocolCombo = nullptr;      // protocolCombo：协议（IPPROTO_*）。
    ks::ui::FlagMaskEditor* socketFlagsEditor = nullptr;  // socketFlagsEditor：WSASocket 创建标志。
    ks::ui::FlagMaskEditor* sendFlagsEditor = nullptr;    // sendFlagsEditor：send/sendto 标志。
    ks::ui::FlagMaskEditor* receiveFlagsEditor = nullptr; // receiveFlagsEditor：recv/recvfrom 标志。

    // ---------- 按模式显隐的字段行 ----------
    ks::ui::ParameterFieldRow* connectRow = nullptr;        // connectRow：发送前先连接（说明随套接字类型变化）。
    ks::ui::ParameterFieldRow* payloadRow = nullptr;        // payloadRow：载荷编辑区（说明随载荷格式变化）。
    ks::ui::ParameterFieldRow* addressFamilyRow = nullptr;  // addressFamilyRow：地址族，仅手动指定时显示。
    ks::ui::ParameterFieldRow* socketTypeRow = nullptr;     // socketTypeRow：套接字类型，仅手动指定时显示。
    ks::ui::ParameterFieldRow* protocolRow = nullptr;       // protocolRow：协议，仅手动指定时显示。
    ks::ui::ParameterFieldRow* socketFlagsRow = nullptr;    // socketFlagsRow：创建标志，仅手动指定时显示。
    ks::ui::ParameterFieldRow* localAddressRow = nullptr;   // localAddressRow：本地地址，仅绑定时显示。
    ks::ui::ParameterFieldRow* localPortRow = nullptr;      // localPortRow：本地端口，仅绑定时显示。
    ks::ui::ParameterFieldRow* receiveMaxBytesRow = nullptr; // receiveMaxBytesRow：最大读取字节，仅读取响应时显示。
    ks::ui::ParameterFieldRow* receiveTimeoutRow = nullptr; // receiveTimeoutRow：接收超时，仅读取响应时显示。
    ks::ui::ParameterFieldRow* receiveFlagsRow = nullptr;   // receiveFlagsRow：接收标志，仅读取响应时显示。
    ks::ui::ParameterFieldRow* shutdownRow = nullptr;       // shutdownRow：发送后半关闭，仅 TCP 时显示。
    ks::ui::ParameterFieldRow* noDelayRow = nullptr;        // noDelayRow：小数据立即发送，仅 TCP 时显示。

    // ---------- 分区、工作区与进度 ----------
    QGroupBox* socketGroup = nullptr;                    // socketGroup：折叠的“套接字参数”分区。
    QGroupBox* advancedGroup = nullptr;                  // advancedGroup：折叠的“连接选项”分区。
    ks::ui::ParameterWorkspace* workspace = nullptr;     // workspace：参数/结果两栏骨架，用于结果区空态切换。
    ks::ui::InlineProgressStrip* progressStrip = nullptr; // progressStrip：执行请求时的细进度行（忙碌滑块 + 用时）。
};
