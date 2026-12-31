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
    static QString formatHex32(std::uint32_t value);
    static QString formatHex64(std::uint64_t value);
    static QString statusText(long statusValue);

private:
    QTabWidget* m_innerTabWidget = nullptr;

    QWidget* m_alpcPage = nullptr;
    QHBoxLayout* m_alpcToolbarLayout = nullptr;
    ks::ui::ProcessSelector* m_alpcProcessSelector = nullptr; // m_alpcProcessSelector：ALPC 查询的目标进程，可从候选中选，也可直接输入 PID。
    QLineEdit* m_alpcHandleEdit = nullptr;
    QPushButton* m_alpcRefreshButton = nullptr;
    QLabel* m_alpcStatusLabel = nullptr;
    ks::ui::InlineProgressStrip* m_alpcProgressStrip = nullptr; // m_alpcProgressStrip：ALPC 工具栏下方的查询进度行（IPC 摘要 →（可选）ALPC 端口），跨多次查询复用。
    QTableWidget* m_ipcSummaryTable = nullptr;
    QTableWidget* m_alpcTable = nullptr;
    ks::ui::StructuredFieldView* m_alpcDetailEditor = nullptr;

    std::uint32_t m_alpcProcessId = 0;
    std::uint64_t m_alpcHandleValue = 0;
    ksword::ark::IpcSummaryAuditResult m_lastIpcSummaryResult;
    ksword::ark::AlpcPortQueryResult m_lastAlpcResult;
};
