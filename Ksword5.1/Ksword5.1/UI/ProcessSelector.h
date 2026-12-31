#pragma once

// ============================================================
// ProcessSelector.h
// 作用：
// 1) 全程序共用的“选择进程”控件：可编辑下拉框 + 刷新按钮，替代手敲 PID 的输入框；
//    原为监控页的 MonitorProcessSelector，现提升为共享组件；
// 2) 候选与 WinAPI 页同一形态（进程名  [PID n]  映像路径），来自后台 Toolhelp 快照；
// 3) 首次显示时自动载入候选，刷新按钮可手动重载；输入框仍可直接输入 PID。
// 调用方式：
// - 只要单个进程的页面：用 resolvedSinglePid() 取 PID，用 setPidText() 预填；
// - 需要多个 PID 的页面：用 inputText() 自行解析，或把 resolvedSinglePid() 追加到自己的列表里。
// ============================================================

#include <QString>
#include <QWidget>

#include <cstdint>
#include <memory>
#include <vector>

class QComboBox;
class QPushButton;
class QShowEvent;

namespace ks::ui
{
    class AsyncUiDispatcher;
}

namespace ks::ui
{
    class ProcessSelector final : public QWidget
    {
    public:
        // 构造：建立下拉框与刷新按钮，不访问系统；首次显示时才后台枚举进程。
        explicit ProcessSelector(QWidget* parent = nullptr);
        // 析构：先关闭回投门禁，迟到的后台结果不再访问本控件。
        ~ProcessSelector() override;

        // comboBox：返回内部下拉框，供调用页设置占位符、提示与回车动作；不转移所有权。
        QComboBox* comboBox() const;
        // inputText：返回输入框当前文字（已去掉两端空白）。
        QString inputText() const;
        // chosenCandidatePid：输入框文字正好是某个候选行时返回该行 PID，否则返回 0。
        std::uint32_t chosenCandidatePid() const;
        // uniquePidForName：输入文字与唯一一个候选的进程名相同（不区分大小写）时返回其 PID，否则返回 0。
        std::uint32_t uniquePidForName() const;
        // resolvedSinglePid：
        // - 作用：把输入解释成一个进程 PID，供只接受单个进程的页面使用；
        // - 规则：选中了候选行 → 该行 PID；输入纯十进制数字 → 该数字；输入与唯一候选同名 → 该候选 PID；
        //   其它情况（空、多个 PID、同名进程不止一个、无法识别）返回 0，由调用页提示用户；
        // - 返回：PID，0 表示无法确定。
        std::uint32_t resolvedSinglePid() const;
        // chosenCandidateName / chosenCandidateImagePath：
        // - 作用：输入框文字正好是某个候选行时，返回该行的进程文件名 / 映像完整路径；
        // - 用途：按“映像名”或“路径”匹配的页面，可以直接填名称或路径，不必只填 PID；
        // - 返回：没有选中候选（用户改过文字或只输入了数字）时返回空字符串；路径查询失败的候选路径也为空。
        QString chosenCandidateName() const;
        QString chosenCandidateImagePath() const;
        // chosenCandidateCreationTime：
        // - 作用：输入框文字正好是某个候选行时，返回该进程实例的创建时间（FILETIME，100ns 单位）；
        // - 用途：需要“PID + 创建时间”锁定进程实例的页面，用它代替让用户手填 FILETIME；
        // - 返回：没有选中候选或快照时读取失败（如受保护进程）返回 0。
        std::uint64_t chosenCandidateCreationTime() const;
        // resolvedSingleCreationTime：
        // - 作用：与 resolvedSinglePid() 配套，返回同一个进程实例的创建时间；
        // - 规则：选中了候选行 → 快照时记录的值；否则对 resolvedSinglePid() 的 PID 现场查询一次；
        // - 返回：FILETIME（100ns）；PID 无法确定、进程已退出或无权读取时返回 0，由调用页提示用户。
        std::uint64_t resolvedSingleCreationTime() const;
        // setPidText：
        // - 作用：预填一个 PID；候选已载入且包含该 PID 时选中那一行，否则只把数字写进输入框；
        // - 入参 pid：要预填的 PID；0 表示清空输入；
        // - 返回：无。只写输入，不触发任何业务动作（调用页自己的 textChanged 连接会照常收到通知）。
        void setPidText(std::uint32_t pid);
        // refreshCandidates：后台重新枚举进程并刷新候选；刷新中重复调用会被忽略；无返回值。
        void refreshCandidates();

    protected:
        // showEvent：首次显示时载入一次候选，之后只在用户点刷新时重载。
        void showEvent(QShowEvent* event) override;

    private:
        // Candidate：一行候选的值快照，在工作线程生成，回到界面线程后写入下拉框。
        struct Candidate
        {
            std::uint32_t pid = 0;   // 系统进程号。
            QString name;            // 快照中的进程文件名。
            QString imagePath;       // 映像完整路径，查询失败时为空。
            std::uint64_t creationTime100ns = 0; // 进程实例创建时间（FILETIME），读取失败时为 0。
        };

        // collectCandidates：工作线程里用 Toolhelp 快照枚举进程，按 PID 升序返回；不访问任何控件。
        static std::vector<Candidate> collectCandidates();
        // applyCandidates：界面线程里重建候选，保留用户已选中的 PID 或已输入的文字。
        void applyCandidates(std::vector<Candidate> candidates);

        QComboBox* m_combo = nullptr;              // 可编辑候选下拉框，文字可直接当 PID 输入。
        QPushButton* m_refreshButton = nullptr;    // 刷新候选的图标按钮。
        std::shared_ptr<ks::ui::AsyncUiDispatcher> m_dispatcher; // 后台结果回投门禁，析构第一步关闭。
        bool m_refreshing = false;                 // 是否有一次枚举仍在进行，防止并发刷新。
        bool m_initialRefreshDone = false;         // 首次显示是否已触发过自动载入。
    };
}
