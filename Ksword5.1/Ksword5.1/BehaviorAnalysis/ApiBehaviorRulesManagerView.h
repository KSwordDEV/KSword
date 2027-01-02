#pragma once

// ============================================================
// ApiBehaviorRulesManagerView.h
// 作用：规则管理页的内部类声明，只供 ApiBehaviorRulesManager.cpp（界面与状态）和
//       ApiBehaviorRulesManager.Actions.cpp（保存、导入导出、定位等动作）两个实现文件使用。
// 对外入口仍是 ApiBehaviorRulesManager.h 中的 CreateApiBehaviorRulesManager / SelectApiBehaviorRule。
// ============================================================

#include "ApiBehaviorRulesCatalog.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/ThemeStatusRole.h"

#include <QByteArray>
#include <QHash>
#include <QString>
#include <QVector>
#include <QWidget>

#include <optional>

class QCheckBox;
class QComboBox;
class QDialog;
class QEvent;
class QLabel;
class QLineEdit;
class QObject;
class QPushButton;
class CodeEditorWidget;

namespace ks::ui
{
    class AsyncOperation;
    class DetailLayoutHost;
    class TableActionTableView;
}

namespace ks::behavior_analysis
{
    class RuleConditionEditor;
}

namespace ks::behavior_analysis::rules_manager_detail
{
    using rules_catalog::Action;
    using rules_catalog::Request;
    using rules_catalog::Result;
    using rules_catalog::RuleRow;
    using rules_catalog::Span;

    // 规则管理页：上方范围与搜索，中间目录与详情，下方条件编辑与固定动作。
    class ApiBehaviorRulesManager final : public QWidget
    {
    public:
        explicit ApiBehaviorRulesManager(QWidget* parent);
        // 析构先关闭异步投递，已受理的写入事务只持值请求（实现在 ApiBehaviorRulesManager.cpp）。
        ~ApiBehaviorRulesManager() override;
        // 定位并选中一条规则；目录未就绪时记住请求，读取完成后再选中。
        bool selectRule(const QString& ruleId);

    protected:
        void changeEvent(QEvent* event) override; // 语言切换只刷新文字，不重读文件。
        bool eventFilter(QObject* watched, QEvent* event) override; // JSON 窗口的打开/保存快捷键转给本页。

    private:
        void labels(); // 刷新全部静态文字。
        void state(); // 按草稿、目录与事务状态刷新按钮、提示和身份行。
        void rows(); // 范围或搜索变化时重建目录，保留当前选择。
        void select(); // 当前行变化：保存旧条件草稿，载入新行详情与条件。
        void captureCondition(); // 把条件编辑器的最新文字记入草稿表。
        bool mergeCondition(); // 把所有已改条件写回 JSON 草稿；失败时返回 false 并提示原因。
        // 提交一次文件事务：action 为动作；path 为导入/导出路径；confirmed 表示替换草稿已确认；
        // overrideText 有值时导出这段文本（用于导出正式规则备份），否则使用当前草稿。
        void submit(Action action, QString path = {}, bool confirmed = false, std::optional<QString> overrideText = std::nullopt);
        void chooseImport(); // 选择外部规则文件载入草稿。
        void chooseExport(bool formalBackup); // 导出当前草稿，或导出正式规则作为备份。
        bool replaceDraft(); // 有未保存修改时确认替换。
        void saveRules(); // 合入条件 → 确认 → 校验并保存。
        void discardChanges(); // 确认后重新读取规则文件。
        void newDraft(); // JSON 窗口的“新建”：确认后换成空白草稿。
        void restoreDefault(); // 载入默认规则备份到草稿。
        void showJson(); // 打开 JSON 编辑窗口（高级）。
        void showOriginal(); // 只读查看所选规则的完整原文。
        void openOriginalUrl(); // 用浏览器打开来源规则原文链接。
        // 规则选择器（实现在 ApiBehaviorRulesManager.Actions.cpp）：
        // toggleRule：启用列勾选变化；entry 为当前范围目录下标，enabled 为新状态。改写草稿后重新检查。
        void toggleRule(int entry, bool enabled);
        // toggleSource：来源开关变化；sourceId 为来源 ID，enabled 为新状态。
        void toggleSource(const QString& sourceId, bool enabled);
        // rewriteSelection：把 add 加入、remove 移出草稿根对象上 key 对应的停用列表；成功时刷新勾选并提交检查。
        // 返回 false 表示正在处理、条件合入失败或草稿无法解析（已提示原因）。
        bool rewriteSelection(const char* key, const QStringList& add, const QStringList& remove);
        // applySelection：从 text（草稿全文）读出两个停用列表，刷新启用列与来源开关。
        void applySelection(const QString& text);
        // sourceBar：按当前范围里出现的来源重建或同步来源开关（来源集合不变时只同步勾选与文字）。
        void sourceBar();
        QString text() const; // 当前 JSON 草稿全文（实现在 ApiBehaviorRulesManager.cpp）。
        bool conditionsDirty() const; // 是否有尚未写回 JSON 的条件修改。
        const QVector<RuleRow>& scopeRows() const; // 当前范围的目录。
        const RuleRow* currentRow() const; // 当前选中行，没有时为空。
        ks::ui::FieldDocument ruleDocument(const RuleRow& row) const; // 组装所选规则详情。
        // 记录并显示操作结果；argumentIsCode 为 true 时把参数当诊断码翻译。
        void status(const QString& message, const QString& argument = {}, bool argumentIsCode = false,
            ks::ui::StatusRole role = ks::ui::StatusRole::Info);
        void renderStatus(); // 按当前语言重绘最近一次结果。

        ks::ui::AsyncOperation* m_worker = nullptr; // 唯一文件事务。
        ks::ui::TableActionTableView* m_table = nullptr; // 规则目录表。
        rules_catalog::CatalogModel* m_model = nullptr; // 目录模型。
        ks::ui::StructuredFieldView* m_fields = nullptr; // 所选规则详情。
        ks::ui::DetailLayoutHost* m_details = nullptr; // 共享详情布局。
        QComboBox* m_scope = nullptr; // 范围：当前规则 / 来源规则。
        QLineEdit* m_filter = nullptr; // 目录搜索。
        QWidget* m_sourceBar = nullptr; // 来源开关行：按来源整体启用或停用。
        QLabel* m_sourceLabel = nullptr; // 来源开关行的前导文字。
        QVector<QCheckBox*> m_sourceChecks; // 每个来源一个勾选框，顺序同 m_sourceIds。
        QStringList m_sourceIds; // 来源开关对应的来源 ID。
        RuleConditionEditor* m_condition = nullptr; // 可编辑规则的条件编辑器。
        CodeEditorWidget* m_json = nullptr; // JSON 草稿唯一所有者。
        QDialog* m_jsonWindow = nullptr; // JSON 编辑窗口，隐藏时保留草稿与撤销历史。
        QDialog* m_originalWindow = nullptr; // 原文只读窗口，按需创建。
        CodeEditorWidget* m_originalView = nullptr; // 原文只读视图。
        QLabel* m_intro = nullptr; // 页首一句用途说明。
        QLabel* m_identity = nullptr; // 规则文件与保存状态。
        QLabel* m_catalogIdentity = nullptr; // 目录数量与新旧关系。
        QLabel* m_status = nullptr; // 最近一次操作结果。
        QLabel* m_conditionIdentity = nullptr; // 条件区标题：正在编辑哪条规则，或只读原因。
        QLabel* m_jsonIdentity = nullptr; // JSON 窗口内的身份行。
        QLabel* m_jsonStatus = nullptr; // JSON 窗口内的结果行。
        QPushButton* m_save = nullptr; // 保存规则（主动作）。
        QPushButton* m_discard = nullptr; // 放弃修改。
        QPushButton* m_full = nullptr; // 编辑 JSON（高级）。
        QPushButton* m_restoreDefault = nullptr; // 恢复默认规则。
        QPushButton* m_reload = nullptr; // 重新读取（图标）。
        QPushButton* m_import = nullptr; // 导入（图标）。
        QPushButton* m_export = nullptr; // 导出（图标）。
        QPushButton* m_viewOriginal = nullptr; // 查看原文（只读规则）。
        QPushButton* m_openUrl = nullptr; // 查看原规则链接（来源规则）。
        QPushButton* m_jsonValidate = nullptr; // JSON 窗口：检查规则。
        QPushButton* m_jsonSave = nullptr; // JSON 窗口：保存规则。
        QString m_profile; // 正式规则文件路径。
        QString m_defaultPath; // 默认规则备份路径。
        QString m_origin; // 草稿来源路径；空表示新建空白草稿。
        QString m_savedText; // 正式文件最近一次读取/保存成功的文本。
        QByteArray m_baseline; // 正式文件最近一次读取/保存成功的字节。
        bool m_baselineKnown = false; // 正式文件是否已成功读取（缺失也算已知）。
        bool m_baselineExists = false; // 正式文件是否存在。
        bool m_defaultExists = false; // 默认规则备份是否存在。
        bool m_loading = false; // 程序载入条件时不记草稿。
        QString m_snapshot; // 当前目录实际校验过的 JSON 原文。
        QString m_selected; // 正在编辑条件的规则 ID（仅可编辑规则）。
        QString m_selectedKey; // 当前选中行的稳定键，跨重建保留选择。
        QString m_pendingSelection; // 目录就绪前收到的定位请求。
        QHash<QString, QString> m_conditions; // 规则 ID → 未写回的条件草稿。
        Result m_catalog; // 最近一次校验成功的目录与来源规则。
        QString m_statusMessage; // 最近结果的源文模板。
        QString m_statusArgument; // 模板参数（路径、数量或诊断码）。
        bool m_statusArgumentIsCode = false; // 参数是否为需要翻译的诊断码。
        ks::ui::StatusRole m_statusRole = ks::ui::StatusRole::Info; // 结果语气。
    };
}
