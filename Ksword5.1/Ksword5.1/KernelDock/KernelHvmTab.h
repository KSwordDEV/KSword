#include "../UI/StructuredFieldView.h"
#pragma once

#include "../ArkDriverClient/ArkDriverTypes.h"

#include <QWidget>

#include <cstdint>
#include <functional>
#include <vector>

class QLabel;
class QPushButton;
class QShowEvent;
class QTableWidget;
class CodeEditorWidget;

// KernelHvmTab presents VT-x/EPT capability, reversible resource preparation,
// per-CPU VMX validation, a one-shot VMCALL guest, VM-exit evidence, and teardown.
class KernelHvmTab final : public QWidget
{
public:
    enum class FeatureArea
    {
        Ept,
        NestedVmx,
        Evmcs
    };

    explicit KernelHvmTab(QWidget* parent = nullptr);
    KernelHvmTab(FeatureArea featureArea, QWidget* parent);
    ~KernelHvmTab() override = default;
    void testPreparedBackend() { selfTestBackend(); }
    std::function<void(bool)> onBusyChanged;

    // showFeatureDialog：打开某个功能区的独立窗口（EPT / Nested VMX / Hyper-V eVMCS）。
    // - 调用方式：由本页（「虚拟化」Dock 的硬件虚拟化证据页）的「Nested VMX 验证...」「Hyper-V eVMCS 验证...」两个按钮调用；
    // - 传入 parent：窗口父控件；featureArea：要打开的功能区；
    // - 无返回值。窗口非模态、关闭即释放。
    static void showFeatureDialog(QWidget* parent, FeatureArea featureArea);

protected:
    void showEvent(QShowEvent* event) override;

private:
    void initializeUi();
    void refreshAsync();
    void applyMetrics(ksword::ark::HvmMetricsResult result);
    void applyStatus(ksword::ark::HvmStatusResult result);
    void runControlAsync(
        unsigned long command,
        bool force,
        bool enableEptEvents = false,
        bool enableNestedVmx = false,
        bool enableEvmcs = false);
    void applyControl(
        unsigned long command,
        ksword::ark::HvmControlResult control,
        ksword::ark::HvmStatusResult status);
    void prepareBackend();
    void selfTestBackend();
    void launchControlledGuest();
    void teardownBackend();
    void startResident();
    void stopResident();
    void validateNested();
    void validateEvmcs();
    // createFeatureDialogButtons：在 EPT 页上建「Nested VMX 验证...」「Hyper-V eVMCS 验证...」两个按钮。
    // - 调用方式：initializeUi 内调用一次；其它功能区不建，两个成员保持空指针。
    void createFeatureDialogButtons();
    void addEptRule();
    void queryEptRule();
    void removeEptRule();
    void clearEptRules();
    void queryEvents();
    void clearEvents();
    // pickEptRuleId：查询/移除共用的规则选择窗口。列出此页记录过的规则，也可以直接输入 ID。
    // - 传入 title：窗口标题；idLabel：ID 输入框的标签；minimumId/defaultId：输入范围下限与初值；
    //   acceptText：确认按钮文字；ruleIdOut：输出，用户确认时写入选定的 ID；
    // - 返回：true 表示用户确认，false 表示取消。
    bool pickEptRuleId(
        const QString& title,
        const QString& idLabel,
        int minimumId,
        int defaultId,
        const QString& acceptText,
        int& ruleIdOut);
    // rememberEptRule：按一次成功的规则操作更新 m_knownEptRules。
    // - 传入 operation：KSWORD_ARK_HVM_EPT_RULE_*；requestedRuleId：请求里的规则 ID；response：驱动回报。
    void rememberEptRule(
        unsigned long operation,
        unsigned long requestedRuleId,
        const KSWORD_ARK_HVM_EPT_RULE_RESPONSE& response);
    void runEptRuleAsync(
        unsigned long operation,
        unsigned long ruleId,
        unsigned long deniedAccess,
        std::uint64_t physicalAddress,
        std::uint64_t pageCount,
        bool log,
        bool allowOnce);
    // applyEptRule：在 UI 线程呈现规则操作结果；requestedRuleId 用于移除成功后从已知列表删掉对应项。
    void applyEptRule(
        unsigned long operation,
        unsigned long requestedRuleId,
        ksword::ark::HvmEptRuleResult result,
        ksword::ark::HvmStatusResult status);
    void runEventQueryAsync(bool clear);
    void applyEvents(
        bool clear,
        ksword::ark::HvmEventResult result);
    bool confirmTyped(const QString& warning, const QString& phrase);
    void updateButtons();
    ks::ui::FieldDocument buildDetail(
        const KSWORD_ARK_QUERY_HVM_RESPONSE& response) const;
    static QString featureText(std::uint64_t flags);
    static QString stateText(std::uint32_t flags);
    static QString implementationText(std::uint32_t implementation);
    static QString nestedStateText(std::uint32_t state);
    // executionStageText：逐 CPU 的执行阶段。AMD 侧「执行状态」那一列用它——
    // 驱动回报的是 0..7 的序号，摆一个裸数字等于什么都没说。
    static QString executionStageText(std::uint32_t stage);
    static QString ntStatusText(long status);
    static QString fixedAscii(const char* text, int capacity);

    QLabel* m_statusLabel = nullptr;
    QLabel* m_summaryLabel = nullptr;
    QPushButton* m_refreshButton = nullptr;
    QPushButton* m_prepareButton = nullptr;
    QPushButton* m_selfTestButton = nullptr;
    QPushButton* m_launchButton = nullptr;
    QPushButton* m_teardownButton = nullptr;
    QPushButton* m_startResidentButton = nullptr;
    QPushButton* m_stopResidentButton = nullptr;
    QPushButton* m_featureActionButton = nullptr;
    // m_nestedDialogButton / m_evmcsDialogButton：打开 Nested VMX、Hyper-V eVMCS 窗口，只在 EPT 页存在。
    QPushButton* m_nestedDialogButton = nullptr;
    QPushButton* m_evmcsDialogButton = nullptr;
    QTableWidget* m_cpuTable = nullptr;
    ks::ui::StructuredFieldView* m_detailEdit = nullptr;
    FeatureArea m_featureArea = FeatureArea::Ept;
    KSWORD_ARK_QUERY_HVM_RESPONSE m_snapshot{};
    // KnownEptRule：此页通过添加或查询拿到过的一条 EPT 规则，只用于查询/移除窗口里的选择列表。
    struct KnownEptRule
    {
        unsigned long ruleId = 0;          // 驱动分配的规则 ID。
        std::uint64_t physicalAddress = 0; // 规则覆盖的起始物理页。
        std::uint64_t pageCount = 0;       // 覆盖的 4 KiB 页数。
        unsigned long deniedAccess = 0;    // 驱动回报的实际移除权限掩码。
    };
    // m_knownEptRules：此页记录的规则；清空成功或驱动报告规则数为 0 时一并清空。
    std::vector<KnownEptRule> m_knownEptRules;
    bool m_firstRefreshStarted = false;
    bool m_operationRunning = false;
    bool m_supported = false;
};
