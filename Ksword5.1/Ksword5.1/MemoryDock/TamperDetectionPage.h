#include "../UI/StructuredFieldView.h"
#pragma once

// ============================================================
// TamperDetectionPage.h
// 作用：
// - 对同一段内存同时走多条相互独立的读取路径，逐页互比，找出"CPU 读到的内容"
//   与"内存里真实的内容"不一致的页。
//
// 为什么需要这一页（它和既有的内存对比不是一回事）：
// - 内存 vs 磁盘映像的比对（ImageDiff / 注入扫描）能抓到普通的 inline hook，
//   但**抓不到 SLAT / EPT 级别的隐藏**：那种隐藏让处理器取指时走真页、读数据时
//   走影子页，而影子页里放的正是磁盘上那份原始字节。于是"内存 vs 磁盘"会得到
//   完美一致的结果，隐藏者要的就是这个效果。
// - 拆穿它的唯一办法是一条**不经过 CPU 页表**的读取路径。本项目里那条路径是
//   DDMA（磁盘控制器总线主控 DMA）：数据由 HBA 直接搬进指定物理页，不受
//   SLAT / EPT 约束。CPU 侧与 DMA 侧对同一物理页给出不同答案，就是重定向的判据。
//
// 关键设计（都是判据的一部分，不是实现细节）：
// - **物理地址只翻译一次**。R0 物理读与 DDMA 读必须落在同一个物理页上，否则
//   两次翻译之间的任何变化都会被算成内容差异，而那是个假读数。
// - **多轮采样**。内存随时可能正在被合法写入（自修改代码、热补丁、数据页），
//   一次不一致与一次篡改在单轮里无法区分。只有每一轮都不一致才升为结论。
// - **读失败不是"干净"**。任何一条路径失败、不可用或未覆盖，该页的结论只能是
//   "无法判定"，绝不允许良性化成"未发现问题"。
// - 判定矩阵与四态语义在 shared/evidence/MemoryTamperCrossView.h，Qt-free，
//   由离线套件穷举覆盖。本页只负责采集与展示，不自己下结论。
// ============================================================

#include "MemoryAccessBackend.h"

#include "../../../shared/evidence/MemoryTamperCrossView.h"

#include <QString>
#include <QHash>
#include <memory>
#include <QWidget>

#include <cstdint>
#include <functional>
#include <memory>
#include <vector>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class CodeEditorWidget;
class QPushButton;
class QSpinBox;
class QShowEvent;
class QHideEvent;
class QTableWidget;
class QTimer;
class QGroupBox;

namespace ks::memory_detail { class CoreListModel; }

namespace ks::ui
{
    class VisibleTableWidget;
    class ParameterWorkspace;
    class ParameterFieldRow;
    class InlineProgressStrip;
}

namespace ksword::memory_dock
{
    struct TamperScanControl; // 后台采集与界面共享的进度/停止标记，定义见 TamperDetectionScan.h。

    // TamperPageResult：一页的采集与结论。
    struct TamperPageResult
    {
        std::uint64_t virtualAddress = 0;
        std::uint64_t physicalAddress = 0;
        bool physicalAddressValid = false;
        QString translateFailureText;
        Ksword::Evidence::TamperFinding finding;
    };

    // TamperScanRequest：一次扫描的全部输入，拷贝到工作线程，不含任何 Qt 控件。
    struct TamperScanRequest
    {
        std::uint32_t processId = 0;
        std::uint64_t startAddress = 0;
        std::uint64_t pageCount = 0;
        int roundCount = 3;
        bool useUserMode = true;
        bool useKernelVirtual = true;
        bool useKernelPhysical = true;
        bool useHvm = true;
        bool useDma = true;
        // 两条静态参考。它们不反映内存现状，只回答"这一页本来该是什么样"，
        // 因此与活体路径分属不同的组，跨组分歧的含义也不同。
        bool useImageSection = false;
        bool useOnDiskImage = false;
        // 磁盘映像归一化需要加载基址与文件路径：同一份文件在不同基址上的字节
        // 并不相同（重定位），拿文件原样去比每一次正常加载都会被报成差异。
        std::uint64_t moduleBaseAddress = 0;
        QString moduleFilePath;
        ksword::memory_backend::DdmaSession ddmaSession;
    };

    // 不带 Q_OBJECT：本页不声明自有信号槽，全部用 lambda + connect(this, ...)，
    // 与同目录的 DdmaPage / SystemMemoryAuditPage 一致，省掉一次 moc。
    class TamperDetectionPage final : public QWidget
    {
    public:
        explicit TamperDetectionPage(QWidget* parent = nullptr);
        ~TamperDetectionPage() override;

        // setAttachedProcess：由 MemoryDock 在附加/分离时同步过来。
        void setAttachedProcess(std::uint32_t processId, const QString& processName);

        // setModuleCandidates：把当前进程的模块列表同步过来，供目标下拉框使用。
        // 每一项是 (显示文本, 基址, 大小)。
        struct ModuleCandidate
        {
            QString displayText;
            QString filePath;
            std::uint64_t baseAddress = 0;
            std::uint64_t sizeBytes = 0;
        };
        struct ModuleCandidateSnapshot {
            std::vector<ModuleCandidate> entries;
            QHash<QString, int> rowsByKey;
            static QString identity(const ModuleCandidate& entry) {
                return QString::number(entry.baseAddress) + QLatin1Char(':') + QString::number(entry.sizeBytes)
                    + QLatin1Char(':') + QString::number(entry.filePath.size()) + QLatin1Char(':') + entry.filePath;
            }
        };
        void setModuleCandidates(const std::shared_ptr<const ModuleCandidateSnapshot>& candidates);

        // refreshChannelAvailability：DDMA 会话变化时由 MemoryDock 调用。
        void refreshChannelAvailability();
        void setHvmAvailabilityRequester(std::function<void()> request);
        std::uint64_t hvmAvailabilityEpoch() const { return m_channelQueryVersion; }
        void invalidateHvmAvailability();
        void applyHvmAvailability(std::uint64_t epoch, bool usable, const QString& reason);

    private:
        void showEvent(QShowEvent* event) override;
        void hideEvent(QHideEvent* event) override;
        void requestHvmAvailability();
        std::function<void()> m_requestHvmAvailability;
        std::uint64_t m_channelQueryVersion = 0, m_channelPublishedVersion = 0;
        void buildUi();
        void wireSignals();
        void startScan();
        void applyScanResults(const std::vector<TamperPageResult>& results);
        void renderSelectedDetail();
        void updateRunButtonState();
        bool parseScanRange(std::uint64_t& startOut, std::uint64_t& pageCountOut, QString& errorOut) const;
        // buildTargetSection/buildLivePathSection/buildReferenceSection/buildPrincipleSection：
        // 分别创建“检查范围”“活体读取路径”“静态参考”“检查原理”四个参数分区并返回分组。
        QGroupBox* buildTargetSection();
        QGroupBox* buildLivePathSection();
        QGroupBox* buildReferenceSection();
        QGroupBox* buildPrincipleSection();
        // pollScanProgress：扫描进行中按约 100ms 读取已完成页数并刷新进度行。
        void pollScanProgress();
        // requestScanCancel：用户点击进度行的停止按钮时置位停止标记。
        void requestScanCancel();

        std::uint32_t m_attachedPid = 0;
        QString m_attachedProcessName;
        std::shared_ptr<const ModuleCandidateSnapshot> m_moduleCandidates = std::make_shared<ModuleCandidateSnapshot>();
        ks::memory_detail::CoreListModel* m_candidateModel = nullptr;
        std::uint64_t m_candidateContextGeneration = 0;
        std::vector<TamperPageResult> m_results;
        bool m_scanInFlight = false;
        std::uint64_t m_scanGeneration = 0;

        QComboBox* m_targetCombo = nullptr;
        QLineEdit* m_rangeStartEdit = nullptr;  // 目标选"自定义范围"时的起始地址。
        QCheckBox* m_useUserModeCheck = nullptr;
        QCheckBox* m_useKernelVirtualCheck = nullptr;
        QCheckBox* m_useKernelPhysicalCheck = nullptr;
        QCheckBox* m_useHvmCheck = nullptr;
        QCheckBox* m_useDmaCheck = nullptr;
        QCheckBox* m_useImageSectionCheck = nullptr;
        QCheckBox* m_useOnDiskImageCheck = nullptr;
        QSpinBox* m_roundSpin = nullptr;
        QSpinBox* m_maxPageSpin = nullptr;
        QPushButton* m_runButton = nullptr;
        QLabel* m_statusLabel = nullptr;
        QLabel* m_channelHintLabel = nullptr;
        ks::ui::VisibleTableWidget* m_resultTable = nullptr;
        ks::ui::StructuredFieldView* m_detailText = nullptr;

        ks::ui::ParameterWorkspace* m_workspace = nullptr;      // 参数/动作/结果工作区；首次执行前结果区显示空态说明。
        ks::ui::ParameterFieldRow* m_rangeStartRow = nullptr;   // “起始地址”行：仅目标为自定义范围时显示。
        ks::ui::ParameterFieldRow* m_onDiskImageRow = nullptr;  // “磁盘映像”行：仅选中具体模块时显示。
        ks::ui::InlineProgressStrip* m_progressStrip = nullptr; // 动作栏内的进度行，按已完成页数显示进度。
        QTimer* m_progressTimer = nullptr;                      // 扫描进行中约 100ms 读取一次已完成页数。
        std::shared_ptr<TamperScanControl> m_scanControl;       // 当前扫描的进度/停止标记；没有扫描时为空。
        std::uint64_t m_scanTotalPages = 0;                     // 当前扫描请求的总页数，供进度与停止后的说明使用。
    };
}
