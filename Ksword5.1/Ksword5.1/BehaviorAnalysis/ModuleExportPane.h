#pragma once

// ============================================================
// ModuleExportPane.h
// 作用：
// 1) 模块选择窗右侧的“导出函数”栏：状态行 + 导出函数表，外加一个交给宿主放进参数区的筛选框；
// 2) 宿主每次换模块时调用 setTarget，本栏在后台线程从磁盘模块文件解析导出表，
//    不读取目标进程内存，结果回到界面线程后只在模块仍一致时写入表格；
// 3) 按调用页的用途（导出名 / RVA）判断所选导出能否使用，不能用时给出原因。
// 调用方式：
//   auto* pane = new ModuleExportPane(parent, ModuleExportUse::Rva, QStringLiteral("ExampleFunction"));
//   form->addRow(label, pane->searchField());            // 筛选框放进参数区
//   pane->selectionChanged = [&] { updateActions(); };   // 选区变化时刷新确认按钮
//   pane->setTarget(target);                             // 选中模块后列出导出
//   if (pane->blockedReason().isEmpty()) { auto chosen = pane->selectedExport(); }
// ============================================================

#include "ProcessModulePickerDialog.h"
#include "../../../KswordCLI/BehaviorAnalysis/Control/ModuleExportList.h"

#include <QString>
#include <QWidget>

#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

class QLabel;
class QLineEdit;
class QStandardItemModel;

namespace ks::ui
{
    class AsyncOperation;
    class TableActionTableView;
}

namespace ks::behavior_analysis
{
    // ModuleExportTarget：要列出导出函数的模块（只含值）。
    struct ModuleExportTarget
    {
        std::uint32_t pid = 0; // 模块所在进程 PID。
        std::uint64_t creation = 0; // 进程创建时间（FILETIME），解析前后核对身份。
        QString moduleName; // 模块文件名，用于状态文字。
        QString modulePath; // 模块完整路径，从这个文件解析导出表。
        std::uint64_t baseAddress = 0; // 模块加载基址，用于核对回投结果是否仍对应当前模块。
        std::uint32_t sizeBytes = 0; // 已加载映像大小，用于与文件头比对。
        bool operator==(const ModuleExportTarget&) const = default;
    };

    // ModuleExportPane：导出函数栏；不附加调试，不修改目标进程。
    class ModuleExportPane final : public QWidget
    {
    public:
        // 构造：use 为调用页用途（不能是 None）；preferredExport 为期望的导出名或十六进制 RVA，可空。
        ModuleExportPane(QWidget* parent, ModuleExportUse use, const QString& preferredExport);
        // 析构：先关闭后台任务回投门禁并清空回调，迟到结果与销毁期间的信号不再访问宿主。
        ~ModuleExportPane() override;

        // searchField：返回导出筛选框，宿主把它放进参数区；本栏仍负责它的筛选逻辑。
        QLineEdit* searchField() const;
        // setTarget：换成新的模块（空值表示没有选中模块）；相同模块重复调用不会重新解析。
        void setTarget(const std::optional<ModuleExportTarget>& target);
        // selectedExport：所选导出可用时返回它，否则返回空。
        std::optional<PickedModuleExport> selectedExport() const;
        // blockedReason：已选了导出但不能用时返回原因，没有选中或可用时返回空串。
        QString blockedReason() const;

        std::function<void()> selectionChanged; // 选区或列表变化通知宿主刷新确认按钮。
        std::function<void()> activated; // 双击一行可用导出时通知宿主直接确认。

    private:
        using Entry = ks::cli::behavior_analysis::control::ModuleExportEntry; // 后端导出项。
        using Result = ks::cli::behavior_analysis::control::ModuleExportListResult; // 后端解析结果。

        // submit：为当前模块提交后台解析，旧请求由新请求替代。
        void submit();
        // applyResult：界面线程写入解析结果；模块已变化时丢弃。
        void applyResult(const ModuleExportTarget& requested, const Result& result);
        // clearRows：清空表格与导出项副本。
        void clearRows();
        // applyFilter：按筛选框隐藏不匹配的行；选中行被隐藏时清除选择。
        void applyFilter();
        // selectPreferred：列表载入后按期望导出名或 RVA 自动选中一行。
        void selectPreferred();
        // selectedEntry：返回当前唯一选中行对应的导出项，没有时返回空指针。
        const Entry* selectedEntry() const;
        // displayName：导出名；没有名称时写成“序号 N”。
        QString displayName(const Entry& entry) const;
        // reasonFor：按用途判断导出项能否使用，能用时返回空串。
        QString reasonFor(const Entry& entry) const;
        // setStatus：更新状态行文字与颜色。
        void setStatus(const QString& text, bool warning, bool error);
        // refreshStatus：有选中行时显示所选项或原因，否则显示载入概要。
        void refreshStatus();
        // notifySelection：转发选区变化给宿主。
        void notifySelection();

        ModuleExportUse m_use = ModuleExportUse::Rva; // 调用页用途。
        QString m_preferredExport; // 期望的导出名或十六进制 RVA。
        QLabel* m_status = nullptr; // 栏顶状态行：读取中、失败原因、概要或所选项。
        QLineEdit* m_search = nullptr; // 导出筛选框（由宿主放进参数区）。
        ks::ui::TableActionTableView* m_table = nullptr; // 导出函数表，只用于选择。
        QStandardItemModel* m_model = nullptr; // 表格模型，行号与 m_entries 下标一致。
        ks::ui::AsyncOperation* m_operation = nullptr; // 单个在途解析任务。
        std::optional<ModuleExportTarget> m_target; // 当前要显示的模块。
        std::vector<Entry> m_entries; // 表格各行对应的导出项副本。
        QString m_summary; // 载入完成后的概要文字，没有选中行时显示。
        bool m_summaryWarning = false; // 概要是否需要提醒色（部分读取、大小不一致）。
        bool m_summaryError = false; // 概要是否为失败原因。
    };
}
