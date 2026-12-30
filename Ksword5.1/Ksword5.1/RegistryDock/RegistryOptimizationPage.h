#include "../UI/StructuredFieldView.h"
#pragma once

// ============================================================
// RegistryOptimizationPage.h
// Purpose:
// 1) Dynamically load Dism++ style registry optimization JSON from profiles/;
// 2) Build the System Optimization UI at runtime instead of hardcoding rows;
// 3) Apply selected registry/service/explorer actions with explicit confirmation.
// ============================================================

#include "RegistryWorkbenchAccess.h"
#include "RegistryExternalActionSession.h"
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>
#include <QSet>
#include <QWidget>

#include <cstdint>
#include <memory>

class QLabel;
class QLineEdit;
class QPushButton;
class QSplitter;
class QTableWidget;
class QTreeWidget;
class QTimer;
class CodeEditorWidget;
class QShowEvent;
class QEvent;
namespace ks::ui { class AsyncOperation; }

// RegistryOptimizationPage:
// - Input: parent widget plus profiles/registry_optimization_items.json at runtime;
// - Processing: parses item/group/scope/state/action objects and creates controls per visible row;
// - Return behavior: QWidget subclass has no direct return value; status is surfaced in the UI.
class RegistryOptimizationPage final : public QWidget
{
public:
    // Constructor:
    // - Input parent: Qt parent widget owning this page;
    // - Processing: builds controls, wires signals, then loads the JSON profile;
    // - Return: no explicit return value.
    explicit RegistryOptimizationPage(QWidget* parent = nullptr);
    ~RegistryOptimizationPage() override;

protected:
    void showEvent(QShowEvent* event) override;
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    // OptimizationState:
    // - Input: parsed from one JSON states[] object;
    // - Processing: stores label, detection condition, warning, and action list;
    // - Return: value object used by table controls.
    struct OptimizationState
    {
        QString tagText;
        QString labelText;
        QString conditionText;
        QString warningText;
        QVector<QJsonObject> actionList;
    };

    // OptimizationScope:
    // - Input: parsed from one JSON scopes[] object;
    // - Processing: groups state choices by Current/Default/System scope;
    // - Return: value object used by one table row.
    struct OptimizationScope
    {
        QString scopeText;
        QString conditionText;
        QVector<OptimizationState> stateList;
    };

    // OptimizationItem:
    // - Input: parsed from one top-level JSON item object;
    // - Processing: keeps item metadata and all scope definitions;
    // - Return: value object stored in m_itemList.
    struct OptimizationItem
    {
        int groupIndex = 0;
        int itemIndex = 0;
        QString groupNameText;
        QString itemNameText;
        QString itemTypeText;
        QString groupConditionText;
        QString itemConditionText;
        QString warningText;
        QVector<OptimizationScope> scopeList;
    };

    // VisibleRow:
    // - Input: item/scope indexes selected by current group/filter;
    // - Processing: maps QTableWidget rows back to parsed model objects;
    // - Return: lightweight row reference.
    struct VisibleRow
    {
        int itemIndex = -1;
        int scopeIndex = -1;
        QString targetLabel;
        bool targetEnabled = false;
    };

    struct PreparedScopeRow
    {
        VisibleRow source;
        QStringList columns;
    };
    struct ScopeProjection
    {
        QVector<PreparedScopeRow> rows;
        quint64 revision = 0;
    };

    struct ProfileLoadResult
    {
        QString path;
        QString error;
        bool found = false;
        bool parsed = false;
        QVector<OptimizationItem> items;
    };

    // RegistryJumpKey：
    // - 用途：行右键“在注册表页打开”的一个候选注册表键；
    // - 来源：当前作用域下各状态的动作 Key/NewKey 与条件里 RegExist 的 Key，弹菜单前一次性收集。
    struct RegistryJumpKey
    {
        QString keyPath;          // keyPath：配置里的键路径（已去掉首尾空白与末尾反斜杠）。
        bool nativeView = false;  // nativeView：至少有一处按默认视图访问这个键。
        bool wow64View = false;   // wow64View：至少有一处按 32 位视图（Wow64=True）访问这个键。
    };

private:
    // ColumnPreset：
    // - 用途：记录系统优化表格当前使用的 A/B/自定义列组；
    // - A：操作视图，B：诊断视图，Custom：用户通过表头菜单手动改列。
    enum class ColumnPreset
    {
        A,
        B,
        Custom
    };

private:
    void initializeUi();
    void initializeConnections();
    void loadOptimizationProfile();
    void presentOptimizationProfile();
    QStringList profileCandidatePaths() const;
    void rebuildGroupTree();
    void rebuildItemTable();
    void continueItemProjection();
    void scheduleVisibleRowWidgets();
    void materializeVisibleRowWidgets();
    void setTargetForRow(int row, const QString& label, bool enabled);
    void refreshVisibleStates();
    void refreshVisibleRowState(int tableRow);
    void cancelStateRefresh();
    void updateDetailPanel(int tableRow);
    void updateStatusText(const QString& text);
    void applyColumnPreset(ColumnPreset preset);
    void refreshColumnPresetButtonStyles();
    void showHeaderColumnMenu(const QPoint& localPos);
    bool isColumnVisibleInPreset(int columnIndex, ColumnPreset preset) const;
    // showItemContextMenu：
    // - 用途：优化项行右键菜单，提供“在注册表页打开”（多个键时用子菜单逐个列出）；
    // - 输入 localPos：表格视口坐标；弹菜单前冻结命中行和键列表，共享复制/导出项由表格交互层自动追加；
    // - 返回：无。
    void showItemContextMenu(const QPoint& localPos);
    // registryKeysForRow：
    // - 用途：收集某一表格行（项目 + 作用域）的动作与条件涉及的全部注册表键，按出现顺序去重；
    // - 输入 tableRow：表格行号；行号无效或表格正在重建时返回空列表；
    // - 返回：去重后的键列表，不读取注册表。
    QVector<RegistryJumpKey> registryKeysForRow(int tableRow) const;

    const OptimizationState* selectedTargetStateForRow(int tableRow) const;
    const OptimizationState* detectedStateForScope(const OptimizationScope& scope) const;
    bool applyVisibleRow(int tableRow);
    void beginStateApply(int tableRow, const OptimizationItem& item, const OptimizationScope& scope, const OptimizationState& state);
    void continueStateApply();
    void finishStateApply();
    void cancelStateApply(const QString& reasonText = QString());
    void completePendingAction(bool actionOk, const QString& errorText);
    void setApplyControlsEnabled(bool enabled);
    struct ExternalActionResult { bool ok = false; bool canceled = false; bool published = false; QString error; };
    bool startExternalAction(const QJsonObject& actionObject, QString* errorTextOut);
    static ExternalActionResult executeExternalAction(const QJsonObject& actionObject, const QString& appDir,
        const QString& currentDir, const std::shared_ptr<ks::registry::external::Session::Work>& work);
    static bool actionRequiresExternalProcess(const QJsonObject& actionObject);
    struct OrdinaryActionResult
    {
        bool ok = false;
        bool restartExplorer = false;
        ks::ui::FieldDocument details;
    };
    void submitOrdinaryAction(const QJsonObject& action, const RegistryValueState* original = nullptr);
    void prepareColorAction(const QJsonObject& action);
    void acceptOrdinaryAction(const OrdinaryActionResult& result, quint64 generation);
    static bool describeActionResult(const QJsonObject& action, bool ok, const QString& error,
        ks::ui::FieldDocument* detailLinesOut, bool* restartExplorerOut);
    static bool executeAction(
        const QJsonObject& actionObject,
        ks::ui::FieldDocument* detailLinesOut,
        bool* restartExplorerOut, const RegistryValueState* original = nullptr);

    static bool executeRegistryWriteAction(const QJsonObject& actionObject, QString* errorTextOut, const RegistryValueState* capturedOriginal = nullptr);
    static bool executeRegistryDeleteAction(const QJsonObject& actionObject, QString* errorTextOut);
    static bool executeRegistryMoveAction(const QJsonObject& actionObject, QString* errorTextOut);
    static bool executeServiceStartAction(const QJsonObject& actionObject, QString* errorTextOut);
    static bool executeExplorerNotifyAction(const QJsonObject& actionObject, QString* errorTextOut);

    static bool evaluateConditionText(const QString& conditionText);

private:
    QPushButton* m_columnPresetAButton = nullptr; // A 列组按钮：默认操作视图。
    QPushButton* m_columnPresetBButton = nullptr; // B 列组按钮：条件/警告诊断视图。
    QLineEdit* m_filterEdit = nullptr;           // Free-text filter for group/item/scope names.
    QPushButton* m_reloadButton = nullptr;       // Reloads JSON from profiles at runtime.
    QPushButton* m_refreshStateButton = nullptr; // Re-evaluates visible row state conditions.
    QPushButton* m_cancelApplyButton = nullptr;  // Cancels the current external optimization action sequence.
    QTimer* m_filterDebounceTimer = nullptr;     // 延迟合并连续筛选输入。
    QSplitter* m_splitter = nullptr;             // Left groups, right item list/details.
    QTreeWidget* m_groupTree = nullptr;          // Dynamic group tree from JSON group_name.
    QTableWidget* m_itemTable = nullptr;         // Dynamic option rows and per-row controls.
    ks::ui::StructuredFieldView* m_detailText = nullptr;    // 选中项目/动作的只读详情，支持语言切换重绘。
    QLabel* m_statusLabel = nullptr;             // Profile load/apply status.

    std::unique_ptr<ks::ui::AsyncOperation> m_profileOperation;
    std::unique_ptr<ks::ui::AsyncOperation> m_ordinaryOperation;
    bool m_ordinaryReceipt = false;
    bool m_stateApplyCancelRequested = false;
    QString m_stateApplyCancelReason;
    bool m_deferredProfileReload = false;
    bool m_deferredItemRebuild = false;
    bool m_profileRequested = false;
    bool m_profilePresentationDirty = false;
    QString m_loadedProfilePath;                 // Actual JSON path selected from candidates.
    QVector<OptimizationItem> m_itemList;        // Parsed top-level optimization items.
    QVector<VisibleRow> m_visibleRows;           // Current table row to model mapping.
    ColumnPreset m_columnPreset = ColumnPreset::A; // 当前列组预设。
    std::unique_ptr<ks::ui::AsyncOperation> m_scopeOperation;
    std::shared_ptr<ScopeProjection> m_scopeProjection;
    QTimer* m_scopeProjectionTimer = nullptr;
    QTimer* m_rowWidgetTimer = nullptr;
    QSet<int> m_rowsWithWidgets;
    quint64 m_scopeProjectionRevision = 0;
    qsizetype m_nextScopeProjectionRow = 0;
    bool m_scopeProjectionClearing = false;
    bool m_rebuildingTable = false;              // Guards refresh signals during table rebuild.
    bool m_stateRefreshInProgress = false;       // 可见状态后台刷新是否仍在执行。
    std::uint64_t m_stateRefreshGeneration = 0;  // 忽略过期后台状态结果。
    bool m_stateApplyInProgress = false;         // 当前是否正在串行应用优化动作。
    int m_stateApplyTableRow = -1;               // 应用开始时对应的表格行。
    QString m_stateApplyItemName;                // 应用中的项目名称。
    QString m_stateApplyTargetLabel;             // 应用中的目标状态名称。
    QVector<QJsonObject> m_stateApplyActions;    // 保持原 JSON 顺序的待执行动作。
    int m_stateApplyNextActionIndex = 0;         // 下一项待执行动作索引。
    QJsonObject m_stateApplyActiveAction;        // 当前异步外部动作。
    ks::ui::FieldDocument m_stateApplyDetailLines;         // 当前动作序列的诊断信息。
    bool m_stateApplyAllOk = true;               // 所有已完成动作是否成功。
    bool m_stateApplyRestartExplorer = false;    // 是否需要提示 Explorer 重启。
    std::shared_ptr<ks::registry::external::Session> m_externalSession; // Worker-local process + retained temporary-resource cleanup.

};
