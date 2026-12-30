#pragma once

#include "KernelCleanImageBaseline.h"

#include <QWidget>
#include <QSet>
#include <QPersistentModelIndex>

#include <atomic>
#include <cstdint>
#include <memory>
#include <vector>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPoint;
class QPushButton;
class QShowEvent;
class QTableWidget;

namespace ks::ui
{
    class InlineProgressStrip;
}

// 内核可执行节完整性页。
//
// 它把每个已加载模块的可执行节内容与经过重定位的磁盘净映像做全量逐字节比对。
// 无论代码页是怎么变成可写的，只要 .text 被改过，这里就会留下差异区间。
//
// 差异分两类：落在 PE 动态重定位位点上的（import optimization / retpoline，属于
// 启动期的正常改写），以及无法用任何已知机制解释的。后者在 HVCI 正在强制执行的
// 机器上尤其严重——那种环境下内核代码页本来就不应该能被改写。
class KernelTextIntegrityTab final : public QWidget
{
public:
    explicit KernelTextIntegrityTab(QWidget* parent = nullptr);
    ~KernelTextIntegrityTab() override;

protected:
    void showEvent(QShowEvent* event) override;

private:
    // RangeJumpPlan — 差异区间表右键菜单或双击时冻结的一行跳转信息。
    // 全部取自该行单元格本身，扫描追加新行或筛选变化都不会让它指向别的区间。
    struct RangeJumpPlan
    {
        bool rowValid = false;          // rowValid：是否命中一条差异区间行。
        std::uint64_t address = 0;      // address：“内核地址”列保存的区间起始地址。
        bool canDisassemble = false;    // canDisassemble：地址是否落在内核半区。
        QString sourceDescription;      // sourceDescription：反汇编窗口显示的来源说明（模块 节+RVA）。
        QString pageId;                 // pageId：kernel Dock 的专项页 id。
    };

    void initializeUi();

    // buildRangeJumpPlan：按差异区间表的行号冻结该行的跳转信息。
    // - 输入 tableRow：表格视觉行号，负数表示没有命中行；
    // - 返回：RangeJumpPlan；行号无效或单元格缺失时 rowValid 为 false。
    RangeJumpPlan buildRangeJumpPlan(int tableRow) const;

    // showRangeContextMenu：差异区间表右键菜单（反汇编此处 / 转到专项页）。
    // - 输入 position：表格视口坐标，来自 customContextMenuRequested；
    // - 复制与导出由共享表格菜单在显示时自动补齐。
    void showRangeContextMenu(const QPoint& position);

    // openDisassemblyForRangeRow：双击差异区间行时打开只读反汇编窗口。
    // - 输入 tableRow：被双击的表格行号；没有内核地址时不做任何事。
    void openDisassemblyForRangeRow(int tableRow);

    void startScan();
    void cancelScan();
    void appendModuleResult(const ks::kernel::KernelTextIntegrityResult& result);
    void finishScan(bool cancelled);
    void rebuildRangeTable();
    void appendRangeRows(const ks::kernel::KernelTextIntegrityResult& result);
    void updateVerdict();

    static QString originText(ks::kernel::KernelTextDiffRange::Origin origin);
    static QString byteText(const std::vector<std::uint8_t>& bytes);
    static QString hex64(std::uint64_t value);
    static QString hex32(std::uint32_t value);

    QLabel* m_verdictLabel = nullptr;
    QLabel* m_statusLabel = nullptr;
    QLineEdit* m_moduleFilterEdit = nullptr;
    QComboBox* m_backendCombo = nullptr;
    QCheckBox* m_unexplainedOnlyCheck = nullptr;
    QPushButton* m_scanButton = nullptr;
    QPushButton* m_cancelButton = nullptr;
    QTableWidget* m_moduleTable = nullptr;
    QTableWidget* m_rangeTable = nullptr;

    std::vector<ks::kernel::KernelTextIntegrityResult> m_results;
    QSet<QPersistentModelIndex> m_rangeExclusions;
    std::shared_ptr<std::atomic_bool> m_cancelFlag;
    bool m_firstScanStarted = false;
    bool m_scanRunning = false;
    bool m_scanCancelled = false;
    std::uint32_t m_unexplainedRangeCount = 0U;
    std::uint32_t m_knownRangeCount = 0U;
    std::uint32_t m_unparsedModuleCount = 0U;
    std::uint32_t m_untrustedModuleCount = 0U;
    std::uint32_t m_incompleteModuleCount = 0U;
    // HVCI 是否处于强制执行状态，决定「无法解释的差异」的定级。
    bool m_hvciEnforcing = false;
    bool m_hvciEvidenceUsable = false;

    // 页内进度：工具栏下方的进度行，按“已比对模块数 / 待比对模块数”显示，跨多次扫描复用。
    ks::ui::InlineProgressStrip* m_progressStrip = nullptr; // m_progressStrip：扫描进度行；取消沿用工具栏的取消按钮。
    qint64 m_scanModuleTotal = 0; // m_scanModuleTotal：本轮按模块过滤后预计比对的模块数；0 表示尚未得到或无法得到总数。
};
