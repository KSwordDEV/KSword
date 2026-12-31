#pragma once

#include "../ksword/network/network_port_diagnostics.h"
#include <QWidget>

class QLabel;
class QPoint;
class QPushButton;
class QSpinBox;
class QComboBox;
class QTableWidget;
class CodeEditorWidget;
namespace ks::ui { class AsyncOperation; class InlineProgressStrip; }

// 网络主页面的端口诊断页；查询与写操作走独立的值化后台请求，不借用页面 QObject。
class PortDiagnosticsPage final : public QWidget
{
public:
    explicit PortDiagnosticsPage(QWidget* parent = nullptr);
    ~PortDiagnosticsPage() override;

    // prefillPort：
    // - 作用：供网络页 TCP/UDP 表“诊断此端口”调用，只把端口和协议写进输入框，不启动诊断；
    // - 调用方式：NetworkDock 切到本页后调用；输入变化会按原有逻辑清掉旧结果；
    // - 入参 port：本地端口（1~65535）；protocol：TCP 或 UDP；
    // - 返回：true 表示已填入；正在诊断或解除时不改输入并返回 false，状态行写明原因。
    bool prefillPort(std::uint16_t port, ks::network::PortProtocol protocol);

private:
    // 占用表右键菜单：弹出前冻结所选记录的 PID、创建时间与映像路径，再提供进程详情与文件页定位。
    void showOwnerContextMenu(const QPoint& position);
    // 根据输入查询；输入变更先清除旧结果，避免对别的端口执行旧快照动作。
    void diagnose();
    void invalidateSnapshot();
    // 用户确认后按已复制的目标执行结束进程或 TCP 断开，再展示后台回读结果。
    void release(ks::network::PortReleaseAction action);
    // 仅应用值快照；更新表格、绑定结论和错误报告，不枚举进程。
    void showSnapshot(const ks::network::PortDiagnosticSnapshot& snapshot);
    void updateSelection();
    void setBusy(bool busy);
    // 稳定记录索引保存在单元格 UserRole，排序不会改变它与后台记录的对应关系。
    int selectedRecord() const;

    ks::ui::AsyncOperation* m_operation = nullptr; // 页面析构先关闭异步投递门禁。
    ks::ui::AsyncOperation* m_iconOperation = nullptr; // 图标异步回补，不阻塞诊断结果与操作状态。
    QSpinBox* m_port = nullptr;                    // 只接受 1..65535 的本地端口。
    QComboBox* m_protocol = nullptr;               // TCP/UDP 查询范围。
    QPushButton* m_diagnose = nullptr;             // 主动查询入口。
    QPushButton* m_release = nullptr;              // 明确结束占用进程的入口。
    QPushButton* m_disconnect = nullptr;           // 只对可终止的 IPv4 活动 TCP 行启用。
    QTableWidget* m_owners = nullptr;              // 紧凑占用证据表，五列。
    QTableWidget* m_probes = nullptr;              // 最多四条独占绑定结果。
    QLabel* m_details = nullptr;                  // 所选进程路径、远端和身份说明。
    QLabel* m_status = nullptr;                   // 诊断与动作结果摘要。
    ks::ui::InlineProgressStrip* m_progress = nullptr; // 诊断与解除期间的进度行，紧跟状态摘要，空闲时隐藏。
    CodeEditorWidget* m_report = nullptr;          // 仅错误时出现的可复制诊断报告。
    ks::network::PortDiagnosticSnapshot m_snapshot; // 当前表格对应的完整值快照。
    bool m_hasSnapshot = false;                   // 输入变化或初次进入时禁止执行旧动作。
    bool m_busy = false;                          // 查询/确认/动作期间统一禁用相关控件。
};
