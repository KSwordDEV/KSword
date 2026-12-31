#pragma once

#include "DiskDeletedEntryForensics.h"
#include "DiskFileSystemForensics.h"
#include "DiskRawFileSystemBrowser.h"
#include "DiskTaskProgress.h"

#include <QWidget>

#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;
class QTableView;
namespace ks::ui
{
    template<typename RowT> class FlatTableModel;
    class InlineProgressStrip;
    // NumericValueEdit：参数页共用的数值输入框，簇号反查的簇号字段使用它（默认十进制）。
    class NumericValueEdit;
}
class QAction;
class QToolButton;

namespace ks::misc
{
    struct DiskForensicsSelection
    {
        int diskIndex = -1;
        unsigned long backend = 1UL;
        std::uint64_t partitionOffset = 0;
        std::uint64_t partitionLength = 0;
        std::uint32_t logicalSectorSize = 512U;
        std::uint32_t backendMask = 1U;
        std::uint32_t capabilityFlags = 0U;
        QString displayText;
    };

    class DiskFileSystemForensicsPanel final : public QWidget
    {
    public:
        using SelectionProvider =
            std::function<std::optional<DiskForensicsSelection>()>;
        using JumpCallback = std::function<void(std::uint64_t)>;

        DiskFileSystemForensicsPanel(
            SelectionProvider selectionProvider,
            JumpCallback jumpCallback,
            QWidget* parent = nullptr);
        // 析构函数：页面关闭时停止仍在进行的原始文件导出/PE 读取（二者都只读磁盘）。
        ~DiskFileSystemForensicsPanel() override;

    private:
        // beginRawTransfer：开始一次原始文件长读取（导出或 PE 读取），显示字节进度与停止按钮。
        // 传入：stageTemplate 为含 %1/%2 的阶段中文源文；totalBytes 为文件大小。
        // 返回：交给后台线程的控制句柄（节流投递进度，并携带停止标志）。
        DiskJobControl beginRawTransfer(const QString& stageTemplate, std::uint64_t totalBytes);
        // applyRawProgress：主线程收到节流后的原始读取进度；generation 不是当前任务时丢弃。
        void applyRawProgress(std::uint64_t generation, std::uint64_t doneBytes, std::uint64_t totalBytes);
        // finishRawTransfer：结束原始读取的进度显示并清除停止标志（成功、失败、停止都调用）。
        void finishRawTransfer();
        void initializeUi();
        void initializeConnections();
        void probeCurrentPartition();
        void resolveCurrentFile();
        void reverseLookupCurrentCluster();
        void scanDeletedEntries();
        void eraseSelectedDeletedEntry();
        void browseRawDirectory();
        void previewSelectedRawFile();
        void exportSelectedRawFile();
        void analyzeSelectedRawPe();
        void applyProbeResult(
            DiskForensicsSelection selection,
            FileSystemProbeResult result);
        void applyExtentResult(FileExtentResult result);
        void applyReverseResult(ReverseClusterResult result);
        void applyDeletedResult(
            DiskForensicsSelection selection,
            DeletedEntryScanResult result);
        void applyEraseResult(ExtentEraseResult result);
        void applyRawDirectoryResult(
            DiskForensicsSelection selection,
            RawDirectoryResult result);
        void applyRawReadResult(RawFileReadResult result);
        // applyRawExportResult：canceled 为 true 表示用户停止，临时文件已放弃。
        void applyRawExportResult(RawFileExportResult result, bool canceled);

        const RawFileEntry* selectedRawEntry() const;
        const DeletedDirectoryEntry* selectedDeletedEntry() const;

        SelectionProvider m_selectionProvider;
        JumpCallback m_jumpCallback;
        QPushButton* m_probeButton = nullptr;
        QLabel* m_probeSummaryLabel = nullptr;
        QTableWidget* m_probeTable = nullptr;
        QLineEdit* m_rawPathEdit = nullptr;
        QPushButton* m_rawUpButton = nullptr;
        QPushButton* m_rawListButton = nullptr;
        QPushButton* m_rawPreviewButton = nullptr;
        QPushButton* m_rawExportButton = nullptr;
        QToolButton* m_rawMoreButton = nullptr;
        QAction* m_rawPeAction = nullptr;
        QLabel* m_rawSummaryLabel = nullptr;
        QTableView* m_rawTable = nullptr;
        ks::ui::FlatTableModel<RawFileEntry>* m_rawModel = nullptr;
        QLineEdit* m_filePathEdit = nullptr;
        QPushButton* m_fileBrowseButton = nullptr;
        QPushButton* m_extentButton = nullptr;
        QTableView* m_extentTable = nullptr;
        ks::ui::FlatTableModel<PhysicalFileExtent>* m_extentModel = nullptr;
        QLineEdit* m_volumePathEdit = nullptr;
        ks::ui::NumericValueEdit* m_clusterEdit = nullptr; // m_clusterEdit：要反查的逻辑簇号，十进制，0x 前缀按十六进制。
        QPushButton* m_reverseButton = nullptr;
        QTableView* m_reverseTable = nullptr;
        ks::ui::FlatTableModel<ReverseClusterEntry>* m_reverseModel = nullptr;
        QPushButton* m_deletedScanButton = nullptr;
        QPushButton* m_deletedEraseButton = nullptr;
        QLabel* m_deletedSummaryLabel = nullptr;
        QTableView* m_deletedTable = nullptr;
        ks::ui::FlatTableModel<DeletedDirectoryEntry>* m_deletedModel = nullptr;
        std::optional<DiskForensicsSelection> m_deletedSelection;
        std::optional<DiskForensicsSelection> m_rawSelection;
        ForensicFileSystemKind m_rawFileSystem =
            ForensicFileSystemKind::Unknown;
        bool m_busy = false;
        ks::ui::InlineProgressStrip* m_rawProgressStrip = nullptr;     // m_rawProgressStrip：原始浏览区的导出/PE 读取进度与停止，列目录与预览也用它显示忙碌进度。
        ks::ui::InlineProgressStrip* m_deletedProgressStrip = nullptr; // m_deletedProgressStrip：删除项扫描/擦除的忙碌进度。
        ks::ui::InlineProgressStrip* m_reverseProgressStrip = nullptr; // m_reverseProgressStrip：簇号反查的忙碌进度。
        ks::ui::InlineProgressStrip* m_probeProgressStrip = nullptr;   // m_probeProgressStrip：探测当前分区的忙碌进度。
        ks::ui::InlineProgressStrip* m_extentProgressStrip = nullptr;  // m_extentProgressStrip：解析文件物理区间的忙碌进度。
        std::uint64_t m_rawRunGeneration = 0;                          // m_rawRunGeneration：原始读取任务代次，丢弃旧任务的迟到进度。
        DiskCancelFlag m_rawCancelFlag;                                // m_rawCancelFlag：进行中原始读取的停止标志，空表示没有任务。
        QString m_rawStageTemplate;                                    // m_rawStageTemplate：进行中原始读取的阶段文字模板。
    };
}
