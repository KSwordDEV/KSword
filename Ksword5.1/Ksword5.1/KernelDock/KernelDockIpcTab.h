#include "../UI/StructuredFieldView.h"
#pragma once

// ============================================================
// KernelDockIpcTab.h
// 作用说明：
// 1) 提供只读 IPC 视图；
// 2) 聚合 NamedPipe、ALPC 与通信对象枚举页；
// 3) 不暴露任何写路径或破坏性动作。
// ============================================================

#include "../Framework.h"
#include "../ArkDriverClient/ArkDriverTypes.h"

#include <QWidget>

#include <cstdint>

class CodeEditorWidget;
class QLabel;
class QLineEdit;
class QPushButton;
class QHBoxLayout;
class QTableWidget;
class QTabWidget;

namespace ks::ui
{
    // ProcessSelector：共享“选择进程”控件（候选下拉 + 刷新），ALPC 查询的 PID 输入改用它。
    class ProcessSelector;
    // InlineProgressStrip：ALPC 页工具栏下方的页内进度行，定义见 UI/InlineProgressStrip.h。
    class InlineProgressStrip;
}

namespace ksword::kernel_ipc
{
    // AlpcHandlePicker：ALPC 查询的句柄值下拉，列出所选进程的 ALPC 端口句柄，定义见 KernelAlpcHandlePicker.h。
    class AlpcHandlePicker;
}

class KernelDockIpcTab final : public QWidget
{
public:
    explicit KernelDockIpcTab(QWidget* parent = nullptr);
    ~KernelDockIpcTab() override = default;

private:
    void initializeUi();
    void initializeConnections();
    void initializeAlpcPage();
    void refreshAlpcQuery();
    void applyIpcSummaryResult();
    void applyAlpcQueryResult();
    ks::ui::FieldDocument buildAlpcDetail(int rowIndex) const;
    void updateAlpcDetailForRow(int rowIndex);
    ks::ui::FieldDocument buildIpcSummaryDetail(int rowIndex) const;
    void updateIpcSummaryDetailForRow(int rowIndex);
    void copyIpcSummaryCurrentRow() const;
    void copyAlpcCurrentRow() const;
    // applyPendingAlpcQueryTarget：
    // - 作用：取走其它页面“在 ALPC 查询中打开”留下的目标，预填进程与句柄值；
    // - 调用方式：ALPC 页建页后（runQuery=false，紧接着的首次查询会用上预填值），
    //   以及收到跨页请求通知时（runQuery=true）；
    // - 入参 runQuery：预填后是否立即查询；已有查询在进行时改为结束后再查一次；
    // - 返回：无；ALPC 页尚未建好时不取目标，留给建页流程。
    void applyPendingAlpcQueryTarget(bool runQuery);
    // runQueuedAlpcRequery：查询结果提交后调用；预填时恰逢查询在进行，则在这里补查一次；无返回值。
    void runQueuedAlpcRequery();
    static QString formatHex32(std::uint32_t value);
    static QString formatHex64(std::uint64_t value);
    static QString statusText(long statusValue);

private:
    QTabWidget* m_innerTabWidget = nullptr;

    QWidget* m_alpcPage = nullptr;
    QHBoxLayout* m_alpcToolbarLayout = nullptr;
    ks::ui::ProcessSelector* m_alpcProcessSelector = nullptr; // m_alpcProcessSelector：ALPC 查询的目标进程，可从候选中选，也可直接输入 PID。
    ksword::kernel_ipc::AlpcHandlePicker* m_alpcHandlePicker = nullptr; // m_alpcHandlePicker：句柄值输入，列出所选进程的 ALPC 端口句柄供选择，也可直接输入十六进制值。
    QPushButton* m_alpcRefreshButton = nullptr;
    QLabel* m_alpcStatusLabel = nullptr;
    ks::ui::InlineProgressStrip* m_alpcProgressStrip = nullptr; // m_alpcProgressStrip：ALPC 工具栏下方的查询进度行（IPC 摘要 →（可选）ALPC 端口），跨多次查询复用。
    QTableWidget* m_ipcSummaryTable = nullptr;
    QTableWidget* m_alpcTable = nullptr;
    ks::ui::StructuredFieldView* m_alpcDetailEditor = nullptr;

    std::uint32_t m_alpcProcessId = 0;
    std::uint64_t m_alpcHandleValue = 0;
    bool m_alpcRequeryQueued = false; // m_alpcRequeryQueued：跨页预填时已有查询在进行，结果提交后需要按新输入再查一次。
    ksword::ark::IpcSummaryAuditResult m_lastIpcSummaryResult;
    ksword::ark::AlpcPortQueryResult m_lastAlpcResult;
};
