#pragma once

// ============================================================
// UI/PersistenceManagerPageState.h
// 作用：持久化内容管理页的私有状态与两个实现文件共用的小工具（不带 Q_OBJECT）。
// - 只由 PersistenceManagerPage.cpp 与 PersistenceManagerPage.Actions.cpp 包含，其它代码不要包含；
// - State 的所有成员只在 UI 线程访问；
// - 表格列号与单元格数据角色在这里统一定义，两个文件按同一套读写。
// ============================================================

#include "PersistenceManagerPage.h"

#include <QList>
#include <QString>
#include <QStringList>

#include <exception>
#include <functional>
#include <memory>
#include <string>
#include <vector>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;

namespace ks::ui
{
    class InlineProgressStrip;
    class VisibleTableWidget;

    namespace persistence_page
    {
        // 表格列号：与 ResultTableHost 登记的稳定列 ID 一一对应。
        inline constexpr int kColumnName = 0;      // kColumnName：名称列。
        inline constexpr int kColumnLocation = 1;  // kColumnLocation：位置列。
        inline constexpr int kColumnSize = 2;      // kColumnSize：大小列。
        inline constexpr int kColumnNotice = 3;    // kColumnNotice：告知列。
        inline constexpr int kColumnState = 4;     // kColumnState：状态列。
        inline constexpr int kColumnHandling = 5;  // kColumnHandling：处理方式列。
        inline constexpr int kColumnCount = 6;     // kColumnCount：列总数。

        // 单元格数据角色（数值与 Qt::UserRole 起的偏移一致）。
        inline constexpr int kRoleRowKey = Qt::UserRole;         // kRoleRowKey：名称列保存行身份（MakeRowKey）。
        inline constexpr int kRoleSortKey = Qt::UserRole + 1;    // kRoleSortKey：数值排序键。
        inline constexpr int kRoleDataIndex = Qt::UserRole + 2;  // kRoleDataIndex：名称列保存行在 State::rows 里的下标。

        // rowKeyText 作用：返回一行的界面行身份文字（与 ExitQueue 键相同）。
        inline QString rowKeyText(const ks::persist::ScanRow& row)
        {
            return QString::fromStdWString(ks::persist::MakeRowKey(row.entryId, row.instanceKey));
        }

        // isMissingState 作用：未发现与无法检查的行只在“显示未发现的位置”勾选时列出，处理方式列显示“—”。
        inline bool isMissingState(const ks::persist::RowState state)
        {
            return state == ks::persist::RowState::NotFound || state == ks::persist::RowState::CannotCheck;
        }

        // exceptionText 作用：把 worker 抛出的异常转成可显示的说明。
        // 传入：failure 为 AsyncOperation 交来的异常。传出：未知异常或空异常返回空串（调用方写“未知错误”）。
        inline QString exceptionText(const std::exception_ptr& failure)
        {
            try
            {
                if (failure)
                {
                    std::rethrow_exception(failure);
                }
            }
            catch (const std::exception& caughtError)
            {
                return QString::fromUtf8(caughtError.what());
            }
            catch (...)
            {
            }
            return QString();
        }
    }

    // State：页面私有状态；所有成员只在 UI 线程访问。
    struct PersistenceManagerPage::State
    {
        AsyncOperation* scan = nullptr;                         // scan：检查控制器（submit，最新优先，单个在途）。
        AsyncOperation* remove = nullptr;                       // remove：删除控制器（submitTransaction，不合并不取消）。
        std::shared_ptr<const ks::persist::ScanResult> result;  // result：最近一次成功应用的检查结果（含采样时间）。
        std::vector<ks::persist::ScanRow> rows;                 // rows：界面使用的行副本；状态随退出队列更新。
        std::vector<ks::persist::RowState> baseStates;          // baseStates：每行去掉“退出时删除”标记后的原始状态。
        QStringList selectedKeys;                               // selectedKeys：当前选中行身份，重建表格后按它恢复选中。
        PersistenceOwnerNavigator navigator;                    // navigator：“到原页面处理”回调，可为空。
        std::wstring exeDir;                                    // exeDir：主程序目录，检查与删除共用同一写法。
        QString accountName;                                    // accountName：当前账户“域\账户名”，范围行显示。
        std::function<QString()> statusProducer;                // statusProducer：状态行文字生成函数，语言切换时重新调用。
        bool scanning = false;                                  // scanning：是否有检查在进行（界面视角）。
        bool rescanOnShow = false;                              // rescanOnShow：隐藏期间有检查请求（如删除完成），下次显示时再检查。
        bool removeRunning = false;                             // removeRunning：是否有删除事务在跑。
        bool elevated = false;                                  // elevated：当前进程是否已提权。

        QLabel* intro = nullptr;                    // intro：页头说明（Markdown）。
        QLabel* scope = nullptr;                    // scope：检查范围行。
        QLineEdit* search = nullptr;                // search：搜索名称或位置。
        QComboBox* notice = nullptr;                // notice：告知范围下拉。
        QComboBox* category = nullptr;              // category：类别下拉。
        QCheckBox* showMissing = nullptr;           // showMissing：显示未发现的位置。
        QPushButton* refreshButton = nullptr;       // refreshButton：重新检查（纯图标）。
        QLabel* summary = nullptr;                  // summary：摘要行。
        InlineProgressStrip* progress = nullptr;    // progress：检查进度条（可取消）。
        VisibleTableWidget* table = nullptr;        // table：6 列清单。
        QLabel* placeholder = nullptr;              // placeholder：清单中央的空态或“正在检查”文字。
        QLabel* selectionTitle = nullptr;           // selectionTitle：选中说明第 1 行（名称 · 位置 / 多选汇总）。
        QLabel* selectionWhen = nullptr;            // selectionWhen：写入时机。
        QLabel* selectionAfter = nullptr;           // selectionAfter：删除后影响。
        QLabel* selectionNote = nullptr;            // selectionNote：说明（有才显示）。
        QPushButton* deleteButton = nullptr;        // deleteButton：删除（危险实底）。
        QPushButton* exitButton = nullptr;          // exitButton：退出时删除 / 取消退出时删除。
        QPushButton* openLocationButton = nullptr;  // openLocationButton：打开所在位置。
        QPushButton* copyButton = nullptr;          // copyButton：复制位置（纯图标）。
        QPushButton* ownerButton = nullptr;         // ownerButton：到原页面处理。
        QLabel* status = nullptr;                   // status：状态行。
    };
}
