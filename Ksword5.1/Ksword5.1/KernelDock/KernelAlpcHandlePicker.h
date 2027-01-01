#pragma once

// ============================================================
// KernelAlpcHandlePicker.h
// 作用：
// 1) 内核 › IPC › ALPC 查询的“句柄值”输入：可编辑下拉框 + 重新列出按钮；
// 2) 选定进程后在后台列出该进程的 ALPC 端口句柄（复用句柄页同一套系统句柄快照与类型表），
//    选中一项即得到句柄值；仍可直接输入十六进制句柄值；
// 3) 列不出或没有 ALPC 端口句柄时，在下拉列表里写明原因（不可选的说明行）。
// 调用方式：
// - 所在页在目标进程变化时调用 setTargetProcess(pid)；连续输入会合并成一次列举；
// - 查询时调用 handleText() 取十六进制文字，再按原规则解析；
// - 其它页面预填时调用 setHandleValue(handleValue)。
// ============================================================

#include <QString>
#include <QWidget>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

class QComboBox;
class QPushButton;
class QTimer;

namespace ks::ui
{
    class AsyncUiDispatcher;
}

namespace ksword::kernel_ipc
{
    class AlpcHandlePicker final : public QWidget
    {
    public:
        // 构造：建立下拉框、重新列出按钮与合并计时器，不访问系统；选定进程后才后台列举。
        explicit AlpcHandlePicker(QWidget* parent = nullptr);
        // 析构：先关闭回投门禁，迟到的后台结果不再访问本控件。
        ~AlpcHandlePicker() override;

        // comboBox：返回内部可编辑下拉框，供所在页连接文字变化信号；不转移所有权。
        QComboBox* comboBox() const;

        // handleText：
        // - 作用：返回可交给原解析规则的句柄文字；
        // - 规则：输入框文字正好是某个句柄行时返回该行句柄值（0x 开头的十六进制），
        //   否则返回输入框原文（已去掉两端空白），手动输入照旧生效；
        // - 返回：句柄文字，可能为空。
        QString handleText() const;

        // setHandleValue：
        // - 作用：预填一个句柄值；列表里已有该句柄时选中那一行，否则把十六进制值写进输入框；
        // - 入参 handleValue：要预填的句柄值；0 表示清空输入；
        // - 返回：无。只写输入，不触发查询；所在页的文字变化连接会照常收到通知。
        void setHandleValue(std::uint64_t handleValue);

        // setTargetProcess：
        // - 作用：切换要列举的进程；PID 变化时清掉上一进程列表里选中的句柄，显示“正在列出”，
        //   短暂合并连续输入后在后台列举；PID 为 0 时只显示提示行；
        // - 入参 processId：目标进程 PID，0 表示尚未选定进程；
        // - 返回：无；PID 未变化时不做任何事。
        void setTargetProcess(std::uint32_t processId);

    private:
        // Entry：一条 ALPC 端口句柄的值快照，在工作线程生成。
        struct Entry
        {
            std::uint64_t handleValue = 0;    // handleValue：句柄值。
            std::uint64_t objectAddress = 0;  // objectAddress：端口对象地址，系统未提供时为 0。
            std::uint32_t grantedAccess = 0;  // grantedAccess：句柄访问掩码。
            QString objectName;               // objectName：端口对象名，未读到时为空。
            bool nameAvailable = false;       // nameAvailable：对象名查询是否完成（允许结果为空）。
            bool nameFailed = false;          // nameFailed：对象名查询已尝试但失败。
        };

        // ListResult：一次列举的完整结果，在工作线程生成，回到界面线程后写入下拉框。
        struct ListResult
        {
            std::uint32_t processId = 0;             // processId：本次列举的目标 PID。
            bool snapshotOk = false;                 // snapshotOk：是否读到了系统句柄表。
            std::size_t processHandleCount = 0;      // processHandleCount：目标进程在快照里的句柄总数。
            std::size_t unresolvedTypeCount = 0;     // unresolvedTypeCount：目标进程里类型名没读出来的句柄数。
            std::vector<Entry> entries;              // entries：目标进程的 ALPC 端口句柄，按句柄值升序。
            QString diagnosticText;                  // diagnosticText：句柄快照的诊断说明，失败时用于括号里的细节。
        };

        // collectAlpcHandles：工作线程里读取系统对象类型表与句柄快照，筛出目标进程的 ALPC 端口句柄；不访问控件。
        static ListResult collectAlpcHandles(std::uint32_t processId);
        // startListingIfIdle：没有在途列举时为当前目标进程启动一次后台列举；有在途任务时等它结束再判断。
        void startListingIfIdle();
        // reloadCurrentProcess：重新列出按钮的动作，保留输入并为当前进程重新列举。
        void reloadCurrentProcess();
        // handleListingFinished：界面线程收尾；目标已变化时丢弃结果并为新目标列举，否则写入列表。
        void handleListingFinished(ListResult result);
        // applyListResult：重建下拉列表，保留选中的句柄或已输入的文字；弹层展开时推迟到收起后。
        void applyListResult(const ListResult& result);
        // showStatusOnly：清空句柄行，只保留一条不可选的说明行，输入文字保持不变。
        void showStatusOnly(const QString& statusText);
        // addStatusItem：追加一条不可选的说明行。
        void addStatusItem(const QString& statusText);
        // chosenEntryIndex：输入框文字正好等于某个句柄行时返回该行下标，否则返回 -1。
        int chosenEntryIndex() const;
        // updateRefreshButton：按“已选定进程且没有在途列举”刷新重新列出按钮的可用状态与释义。
        void updateRefreshButton();
        // formatHandleValue：把句柄值格式化为 0x 开头的大写十六进制。
        static QString formatHandleValue(std::uint64_t handleValue);
        // entryNameText：把一条句柄的对象名状态转换为列表里显示的名称文字。
        static QString entryNameText(const Entry& entry);

        QComboBox* m_combo = nullptr;              // m_combo：可编辑句柄下拉框，文字可直接当十六进制句柄值输入。
        QPushButton* m_refreshButton = nullptr;    // m_refreshButton：重新列出当前进程 ALPC 端口句柄的图标按钮。
        QTimer* m_debounceTimer = nullptr;         // m_debounceTimer：合并连续输入 PID 的单次计时器。
        std::shared_ptr<ks::ui::AsyncUiDispatcher> m_dispatcher; // m_dispatcher：后台结果回投门禁，析构第一步关闭。
        std::uint32_t m_targetProcessId = 0;       // m_targetProcessId：当前要列举的进程 PID，0 表示未选定。
        bool m_listing = false;                    // m_listing：是否有一次列举仍在进行，保证同时只有一个在途任务。
    };
}
