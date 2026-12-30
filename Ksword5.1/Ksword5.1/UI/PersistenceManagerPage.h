#pragma once

// ============================================================
// UI/PersistenceManagerPage.h
// 作用：持久化内容管理页（普通 QWidget，不带 Q_OBJECT）。
// - 页头说明 + 检查范围 + 工具行（搜索、告知范围、类别、显示未发现、刷新）+ 摘要 + 进度条；
// - 6 列清单占主要空间；底部固定选中说明、动作行（删除、退出时删除、打开所在位置、复制位置、到原页面处理）与状态行；
// - 检查与删除走两个 AsyncOperation：检查最新优先、可取消；删除为事务，不合并不取消。
// 实现：
// - PersistenceManagerPage.cpp：构造布局、检查、表格、筛选、摘要、语言切换与访问器；
// - PersistenceManagerPage.Actions.cpp：选中行、选中说明与按钮状态、动作可用性、删除、退出时删除、打开位置、
//   复制、原页面、右键菜单、删除回执；
// - PersistenceManagerPageState.h：私有 State 定义与两个实现文件共用的列号、数据角色和小工具。
// 不新增痕迹：不使用 QSettings，不保存列宽、几何、筛选或复选框状态。
// ============================================================

#include "../ksword/persist/persist_types.h"

#include <QString>
#include <QWidget>

#include <cstdint>
#include <functional>
#include <memory>
#include <vector>

class QEvent;
class QHideEvent;
class QPoint;
class QShowEvent;

namespace ks::log
{
    class TraceEvent;  // TraceEvent：日志事件（即 kLogEvent），删除回执沿用提交时的事件，只按引用传递。
}

namespace ks::ui
{
    class AsyncOperation;

    // PersistenceOwnerNavigator：“到原页面处理”的导航回调。
    // 传入 ownerKey："page:<dockKey>/<pageId>"、"settings"、"plugins"、"r0"、"autostart"；宿主对未知键忽略。
    using PersistenceOwnerNavigator = std::function<void(const QString& ownerKey)>;

    // PersistenceManagerPage：持久化内容管理页。
    // 调用方式：由 PersistenceManagerDialog 构造并放进窗口根布局；以后也可直接作为页签页。
    class PersistenceManagerPage final : public QWidget
    {
    public:
        // ActionAvailability：按“全部所选”算出的动作可用性；底栏按钮、右键菜单与选中说明共用。
        struct ActionAvailability
        {
            int selectedCount = 0;          // selectedCount：选中行数。
            int deletableCount = 0;         // deletableCount：现在可删除的行数（IsRemovableNow）。
            int exitEligibleCount = 0;      // exitEligibleCount：可登记退出时删除的行数（IsExitQueueEligible）。
            int exitQueuedCount = 0;        // exitQueuedCount：可登记行里已在退出队列中的行数。
            int queuedCount = 0;            // queuedCount：所选行里已在退出队列中的行数（含登记后已不存在、现在不能登记的行）。
            int blockedCount = 0;           // blockedCount：既不能立即删除也不能登记退出时删除的行数。
            bool canDelete = false;         // canDelete：至少 1 行可删除且没有删除事务在跑。
            bool canToggleExit = false;     // canToggleExit：可登记或可取消登记（见 exitToggleCancels），且不是救援实例、没有删除在跑。
            bool exitToggleCancels = false; // exitToggleCancels：所选里有已登记行且可登记行已全部在队列中，按钮显示“取消退出时删除”。
            bool canOpenLocation = false;   // canOpenLocation：恰好 1 行且位置可定位（文件、目录、注册表、服务）。
            bool canCopyLocation = false;   // canCopyLocation：至少 1 行。
            bool canOpenOwner = false;      // canOpenOwner：恰好 1 行且处理方式为原页面处理、ownerKey 非空。
        };

        // 构造函数作用：建立页面全部控件与两个异步控制器；不在构造时检查（首次显示时自动检查一次）。
        // 传入：ownerNavigator 为“到原页面处理”回调（可为空，为空时该按钮恒禁用）；parent 为父控件。
        explicit PersistenceManagerPage(PersistenceOwnerNavigator ownerNavigator, QWidget* parent = nullptr);

        // 析构函数作用：第一步关闭两个异步控制器（scan、remove 依次 close），再释放状态。
        ~PersistenceManagerPage() override;

        // refresh 作用：重新检查全部位置（工具行刷新按钮与删除完成后调用）；删除事务在跑时不提交，
        // 页面隐藏时只记下请求，下次显示时再检查。
        void refresh();

    protected:
        // showEvent 作用：第一次显示时自动检查一次；之后显示不自动检查。
        void showEvent(QShowEvent* event) override;

        // hideEvent 作用：隐藏时只取消检查，删除事务继续。
        void hideEvent(QHideEvent* event) override;

        // changeEvent 作用：语言切换时调用 retranslate()。
        void changeEvent(QEvent* event) override;

    private:
        struct State;
        std::unique_ptr<State> m;  // m：页面私有状态，定义在 PersistenceManagerPageState.h，只在 UI 线程访问。

        // ---------------- PersistenceManagerPage.cpp ----------------

        // buildLayout 作用：构造页头、范围行、工具行、摘要、进度条、表格与底栏，并连接信号。
        void buildLayout();

        // retranslate 作用：重设表头、下拉项、按钮、提示、页头说明，并按现有结果重写单元格文字。
        void retranslate();

        // submitScan 作用：按当前环境组装 ScanRequest 并提交检查（最新优先）。
        void submitScan();

        // applyScanResult 作用：应用一次成功检查的结果，按行身份恢复选中与滚动位置。
        // 传入：result 为检查结果（已复制进共享指针）。
        void applyScanResult(const std::shared_ptr<const ks::persist::ScanResult>& result);

        // rebuildRows 作用：按 m->result 重建全部表格行（关闭排序后填充，再恢复排序）。
        void rebuildRows();

        // applyRowFilter 作用：按搜索框、告知范围、类别、显示未发现过滤行（只隐藏，不重新检查），并更新空态占位。
        void applyRowFilter();

        // refreshExitQueueMarks 作用：登记或取消退出时删除后，按 ExitQueue 当前内容更新各行状态文字，不重新检查。
        void refreshExitQueueMarks();

        // refreshSummary 作用：更新摘要行（显示数、可见大小合计、退出时删除数、检查时间、无法读取数）。
        void refreshSummary();

        // removeOperation 作用：返回删除控制器，供 Actions 提交删除事务。
        ks::ui::AsyncOperation* removeOperation() const;

        // ownerNavigator 作用：返回构造时传入的原页面导航回调。
        const PersistenceOwnerNavigator& ownerNavigator() const;

        // setStatusText 作用：设置底栏状态行文字（固定文字，语言切换时不重新生成）。
        void setStatusText(const QString& text);

        // setStatusProducer 作用：设置底栏状态行的文字生成函数并立即显示；语言切换时重新调用它生成文字。
        // 传入：producer 只捕获值，返回当前语言的状态文字；空函数清空状态行。
        void setStatusProducer(std::function<QString()> producer);

        // exeDirectory 作用：返回检查与删除共用的主程序目录（不带末尾反斜杠），保证复核时位置写法一致。
        const std::wstring& exeDirectory() const;

        // listViewport 作用：返回清单表格的 viewport，右键菜单用它把 viewport 坐标换算成屏幕坐标。
        QWidget* listViewport() const;

        // isRescueInstance 作用：当前是否为救援实例（qApp 属性 ksword_rescue_desktop）。
        bool isRescueInstance() const;

        // isElevated 作用：当前进程是否已提权（构造时用 isCurrentProcessElevated 算好）。
        bool isElevated() const;

        // isRemoveRunning 作用：是否有删除事务在跑。
        bool isRemoveRunning() const;

        // setRemoveRunning 作用：记录删除事务开始或结束，并刷新按钮状态。
        void setRemoveRunning(bool running);

        // ---------------- PersistenceManagerPage.Actions.cpp ----------------

        // refreshSelection 作用：更新选中说明与底栏按钮的启用状态、文字和悬停说明。
        void refreshSelection();

        // selectedRows 作用：返回当前选中的可见行对应的结果行副本（按表格选择，不看首行）。
        std::vector<ks::persist::ScanRow> selectedRows() const;

        // computeAvailability 作用：按全部所选行计算动作可用性。
        ActionAvailability computeAvailability(const std::vector<ks::persist::ScanRow>& rows) const;

        // deleteSelected 作用：确认后删除所选里现在可删除的行；其余列入“本次不处理”并写明原因。
        void deleteSelected();

        // toggleExitDeletion 作用：所选可登记行全部已在队列时取消所选全部登记（含已不存在的登记行，不确认），否则确认后登记。
        void toggleExitDeletion();

        // openSelectedLocation 作用：文件与目录在资源管理器中定位；注册表与服务跳到 KSword 自己的页面。
        void openSelectedLocation();

        // copySelectedLocations 作用：把所选行的完整位置复制到剪贴板，多选时每行一个。
        void copySelectedLocations();

        // openSelectedOwner 作用：调用原页面导航回调打开负责该行的页面。
        void openSelectedOwner();

        // showContextMenu 作用：在表格位置弹出与底栏相同动作的右键菜单（显式不透明样式）。
        // 传入：position 为表格 viewport 坐标。
        void showContextMenu(const QPoint& position);

        // applyRemoveOutcomes 作用：汇总删除回执写入状态行，从退出队列移除已删除的行，并自动重新检查。
        // 传入：outcomes 为 Remove 返回的回执；itemCounts 为提交时与目标同序的位置数（状态行写部分删除的位置总数）；
        //       removeEvent 为提交删除时创建的日志事件，完成日志沿用它。
        void applyRemoveOutcomes(const std::vector<ks::persist::RemoveOutcome>& outcomes,
            const std::vector<std::uint32_t>& itemCounts,
            const ks::log::TraceEvent& removeEvent);
    };
}
