#pragma once

// ============================================================
// MonitorProcessSelector.h
// 作用：
// 1) 监控页通用的“目标进程”选择器：可编辑下拉框 + 刷新按钮；
// 2) 候选与 WinAPI 页同一形态（进程名  [PID n]  映像路径），来自后台 Toolhelp 快照；
// 3) 首次显示时自动载入候选，刷新按钮可手动重载；输入框仍可直接输入 PID，
//    文字如何解释（单个或多个 PID）由调用页决定。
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

namespace ks::monitor
{
    class MonitorProcessSelector final : public QWidget
    {
    public:
        // 构造：建立下拉框与刷新按钮，不访问系统；首次显示时才后台枚举进程。
        explicit MonitorProcessSelector(QWidget* parent = nullptr);
        // 析构：先关闭回投门禁，迟到的后台结果不再访问本控件。
        ~MonitorProcessSelector() override;

        // comboBox：返回内部下拉框，供调用页设置占位符、提示与回车动作；不转移所有权。
        QComboBox* comboBox() const;
        // inputText：返回输入框当前文字（已去掉两端空白）。
        QString inputText() const;
        // chosenCandidatePid：输入框文字正好是某个候选行时返回该行 PID，否则返回 0。
        std::uint32_t chosenCandidatePid() const;
        // uniquePidForName：输入文字与唯一一个候选的进程名相同（不区分大小写）时返回其 PID，否则返回 0。
        std::uint32_t uniquePidForName() const;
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
