#include "../Framework.h"
#include "OfflineSegmentOverview.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/MainWindowNavigation.h"
#include "../UI/ThemedMessageBox.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ToolbarMetrics.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/FileArtifact.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/NetworkTrafficRead.h"

#include <QFile>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QPointer>
#include <QPushButton>
#include <algorithm>

namespace ks::behavior_analysis
{
    // 构造时传入原详情宿主，返回共享字段详情上方的紧凑动作带；点击冻结当前原记录。
    // 导航：行为分析→事件工作台→网络记录详情；不另建页面或详情文档。
    QWidget* OfflineSegmentOverview::createNetworkExportActions(QWidget* parent)
    {
        m_networkExportActions = new QWidget(parent);
        auto* layout = new QHBoxLayout(m_networkExportActions); // 动作带布局；四边由原详情宿主负责，不另叠卡片。
        layout->setContentsMargins(0, 0, 0, 0);
        m_networkExportPcap = new QPushButton(m_networkExportActions);
        m_networkExportJson = new QPushButton(m_networkExportActions);
        m_networkExportPcap->setText(QStringLiteral("PCAP")); // 格式短名区分同类导出动作。
        m_networkExportJson->setText(QStringLiteral("JSONL"));
        m_networkExportPcap->setObjectName(QStringLiteral("aa_network_record_pcap"));
        m_networkExportJson->setObjectName(QStringLiteral("aa_network_record_jsonl"));
        for (auto* button : {m_networkExportPcap, m_networkExportJson}) // 同类动作沿用主题图标与统一尺寸。
        {
            ks::ui::SetThemeButtonIcon(button, QIcon(QStringLiteral(":/Icon/behavior_analysis_memory_dump.svg")));
            layout->addWidget(button);
        }
        layout->addStretch();
        ks::ui::NormalizeToolbarRow(layout);
        const auto submit = [this](bool pcap) // 点击时只冻结当前详情，不读取目录草稿。
        {
            if (m_selection && m_activeArchiveSample && !m_nativeSelection && !m_nativeHistorySelection)
            {
                if (const auto* row = retainedRecord(*m_selection))
                {
                    exportNetworkRecord(*m_activeArchiveSample, *row, pcap);
                }
            }
        };
        connect(m_networkExportPcap, &QPushButton::clicked, this, [submit]() { submit(true); });
        connect(m_networkExportJson, &QPushButton::clicked, this, [submit]() { submit(false); });
        updateNetworkExportActions();
        return m_networkExportActions;
    }

    // 无I/O；使用保留的详情行更新资格，滑窗外选中记录仍沿同一采样导出。
    void OfflineSegmentOverview::updateNetworkExportActions()
    {
        using ks::i18n::sourceText;
        if (!m_networkExportActions)
        {
            return;
        }
        const auto* row = m_selection && !m_nativeSelection && !m_nativeHistorySelection ? retainedRecord(*m_selection) : nullptr; // 原详情来源。
        const bool available = m_snapshot && !m_snapshot->live && row && row->network &&
            row->segmentOrdinal && row->sequence && m_activeArchiveSample &&
            m_snapshot->projectId == m_activeArchiveSample->projectId &&
            m_snapshot->sampleId == m_activeArchiveSample->sample.id &&
            m_snapshot->sampleDescriptionHash == m_activeArchiveSample->sample.descriptionHash &&
            row->evidenceLane == Ksword::BehaviorAnalysis::ProjectEvidenceLane::NetworkTraffic; // 零坐标不能转成最新段或首批预览。
        m_networkExportActions->setVisible(available);
        m_networkExportPcap->setEnabled(available && !m_fileExportBusy);
        m_networkExportJson->setEnabled(available && !m_fileExportBusy);
        m_networkExportPcap->setAccessibleName(sourceText(QStringLiteral("导出此网络记录为 PCAP")));
        m_networkExportJson->setAccessibleName(sourceText(QStringLiteral("导出此网络记录为 JSONL")));
        m_networkExportPcap->setToolTip(sourceText(QStringLiteral("导出此网络记录为 PCAP")) + QLatin1Char('\n') +
            sourceText(QStringLiteral("导出这条网络记录保存的全部字节；PCAP 打不开时可改用 JSONL。")));
        m_networkExportJson->setToolTip(sourceText(QStringLiteral("导出此网络记录为 JSONL")) + QLatin1Char('\n') +
            sourceText(QStringLiteral("导出这条网络记录保存的全部字节；PCAP 打不开时可改用 JSONL。")));
    }

    // 输入菜单或详情冻结的采样和原始行，后台重开只读项目并编码完整原记录；失败只显示回执。
    void OfflineSegmentOverview::exportNetworkRecord(SampleRequest sample, SegmentRow row, bool pcap)
    {
        using ks::i18n::sourceText;
        namespace project = Ksword::BehaviorAnalysis;
        const auto title = sourceText(pcap ? QStringLiteral("导出此网络记录为 PCAP") : QStringLiteral("导出此网络记录为 JSONL")); // 格式属于本次请求。
        if (m_fileExportBusy || !row.network || row.evidenceLane != project::ProjectEvidenceLane::NetworkTraffic ||
            !row.segmentOrdinal || !row.sequence || sample.projectId.isEmpty() || sample.sample.id.isEmpty())
        {
            ks::ui::OpenThemedTextMessage(this, QMessageBox::Information, title,
                sourceText(QStringLiteral("这条网络记录现在无法导出，可能已有导出在进行；稍后重新选中记录再试。")));
            return;
        }
        const QPointer<OfflineSegmentOverview> alive(this); // 原生保存框会运行嵌套消息循环，保存前核对页面寿命。
        const auto path = QFileDialog::getSaveFileName(this, title, // 路径选择复用既有Qt保存框，新文件写入策略与载荷导出一致。
            QStringLiteral("network-%1-%2.%3").arg(row.segmentOrdinal).arg(row.sequence).arg(pcap ? QStringLiteral("pcap") : QStringLiteral("jsonl")),
            pcap ? QStringLiteral("PCAP (*.pcap)") : QStringLiteral("JSONL (*.jsonl)"), nullptr, QFileDialog::DontConfirmOverwrite);
        if (!alive || path.isEmpty() || m_fileExportBusy)
        {
            return;
        }
        struct Request
        {
            SampleRequest sample; // 不借用页面随后切换的目录状态。
            quint64 ordinal; // 非零原归档段。
            quint64 sequence; // 非零Stored记录序号。
            bool pcap; // 明确格式，不在失败时悄悄换格式。
            QString path; // 本次用户选择的目的地。
        };
        struct Result
        {
            QString message; // 包括冻结来源、成功字节数或原失败原因。
            bool saved = false; // 完整写入且flush/close成功才发布成功。
        };
        if (!m_fileExport)
        {
            m_fileExport = new ks::ui::AsyncOperation(this); // 与已有文件导出共用单个值事务槽。
        }
        m_fileExportBusy = true;
        updateNetworkExportActions();
        // 已受理标志只控制本次回执；单槽拒绝不能清掉其它导出或当前详情。
        const bool accepted = m_fileExport->submitTransaction<Request, Result>({std::move(sample), row.segmentOrdinal, row.sequence, pcap, path},
            [](const Request& request) // 已受理的保存事务独立于页面寿命完成，后台不借用控件。
            {
                Result result; // 写失败保留精确来源，不修改旧详情或选择。
                result.message = request.sample.projectId + u'/' + request.sample.sample.id +
                    QStringLiteral(" · raw-network/%1#%2\n").arg(request.ordinal).arg(request.sequence) + request.path;
                project::ProjectDocument document; // 只读已有项目，不启动采集或第二writer。
                auto status = document.Open(request.sample.manifestPath.toStdWString(), project::ProjectAccess::ReadOnly); // 原清单打开结果。
                project::SampleRecord stored; // 后台核对冻结的采样描述和配置身份。
                if (status)
                {
                    status = document.ReadSample(request.sample.sample.id.toStdString(), stored);
                }
                if (status && (document.Info()->projectId != request.sample.projectId.toStdString() ||
                    stored.info.descriptionHash != request.sample.sample.descriptionHash.toStdString() ||
                    stored.info.revisionId != request.sample.sample.revisionId.toStdString() ||
                    stored.info.snapshotId != request.sample.sample.snapshotId.toStdString()))
                {
                    status = {project::ProjectError::InvalidArgument, ERROR_INVALID_DATA, "network-export-sample-identity"};
                }
                if (!status)
                {
                    result.message += QStringLiteral("\n") + QString::fromUtf8(status.detail) +
                        QStringLiteral(" · Win32 %1").arg(status.nativeError);
                    return result;
                }
                // exported只在整段核验成功后携带完整文件字节；不使用当前详情的有限预览。
                const auto exported = project::BuildNetworkTrafficExport(document, request.sample.sample.id.toStdString(),
                    request.ordinal, request.sequence,
                    request.pcap ? project::NetworkTrafficExportFormat::Pcap : project::NetworkTrafficExportFormat::JsonLines);
                if (!exported.status)
                {
                    result.message += QStringLiteral("\n") + QString::fromUtf8(exported.status.detail) +
                        QStringLiteral(" · Win32 %1").arg(exported.status.nativeError);
                    return result;
                }
                QFile output(request.path); // 复用原载荷导出的NewOnly/短写/flush流程，不覆盖已有文件。
                if (!output.open(QIODevice::WriteOnly | QIODevice::NewOnly))
                {
                    result.message += QStringLiteral("\n") + output.errorString();
                    return result;
                }
                qint64 written = 0; // 已落盘字节数，不把部分文件称为成功。
                const auto length = static_cast<qint64>(exported.bytes.size()); // 共享编码器限制单记录大小。
                while (written < length)
                {
                    const auto count = output.write(reinterpret_cast<const char*>(exported.bytes.data()) + written,
                        length - written); // 本轮实际写入量，允许短写继续。
                    if (count <= 0)
                    {
                        result.message += QStringLiteral("\n") + output.errorString();
                        return result;
                    }
                    written += count;
                }
                if (!output.flush())
                {
                    result.message += QStringLiteral("\n") + output.errorString();
                    return result;
                }
                output.close();
                result.saved = output.error() == QFileDevice::NoError;
                result.message += result.saved ? QStringLiteral("\n%1 bytes").arg(written) : QStringLiteral("\n") + output.errorString();
                return result;
            }, [this, title](const Result& result, quint64)
            {
                m_fileExportBusy = false;
                updateNetworkExportActions();
                ks::ui::OpenThemedTextMessage(this, result.saved ? QMessageBox::Information : QMessageBox::Warning, title, result.message);
                return true;
            }, [this, title](std::exception_ptr)
            {
                m_fileExportBusy = false;
                updateNetworkExportActions();
                ks::ui::OpenThemedTextMessage(this, QMessageBox::Warning, title, QStringLiteral("network-record-export-worker-exception"));
            });
        if (!accepted)
        {
            m_fileExportBusy = false;
            updateNetworkExportActions();
            ks::ui::OpenThemedTextMessage(this, QMessageBox::Warning, title, sourceText(QStringLiteral("导出没有开始，请稍后重试。")));
        }
    }

    // 输入图菜单冻结的采样及raw-file证据ID；导出完整原档或循环ksword编码，不读取当前同名文件。
    void OfflineSegmentOverview::exportFileArtifact(std::shared_ptr<const SegmentSnapshot> snapshot,
        quint64 ordinal, bool xorEncoded)
    {
        using ks::i18n::sourceText;
        const auto title = sourceText(xorEncoded ? QStringLiteral("导出（XOR 编码）") : QStringLiteral("导出此文件")); // 本次编码选择的统一标题。
        const auto unavailable = [this, &title](const QString& reason) // 归档资格和提交失败统一使用原文本消息外壳。
        {
            ks::ui::OpenThemedTextMessage(this, QMessageBox::Information, title, reason);
        };
        if (m_fileExportBusy)
        {
            unavailable(sourceText(QStringLiteral("上一次导出还没完成，请稍候。")));
            return;
        }
        if (!snapshot || !m_lastSampleRequest ||
            snapshot->projectId != m_lastSampleRequest->projectId || snapshot->sampleId != m_lastSampleRequest->sample.id ||
            snapshot->sampleDescriptionHash != m_lastSampleRequest->sample.descriptionHash ||
            QFileInfo(snapshot->path).absoluteFilePath().compare(
                QFileInfo(SampleRawSegmentPath(*m_lastSampleRequest)).absoluteFilePath(), Qt::CaseInsensitive) != 0)
        {
            unavailable(sourceText(QStringLiteral("记录已变化，请重新选中后再导出。")));
            return;
        }
        const auto found = std::find_if(snapshot->fileArtifacts.cbegin(), snapshot->fileArtifacts.cend(),
            [ordinal](const auto& artifact) { return artifact.ordinal == ordinal; }); // 只接受本次图中已核验记录。
        if (found == snapshot->fileArtifacts.cend() || !found->complete)
        {
            unavailable(found != snapshot->fileArtifacts.cend() && !found->state.empty()
                ? QString::fromStdString(found->state)
                : sourceText(QStringLiteral("记录已变化，请重新选中后再导出。")));
            return;
        }
        const auto sample = *m_lastSampleRequest; // 文件选择器期间可以切历史，输出请求仍绑定原项目/采样。
        auto name = QString::fromStdString(found->fileName); // 使用已采文件名，不沿原磁盘路径查当前文件。
        if (name.isEmpty())
        {
            name = QStringLiteral("raw-file-%1.bin").arg(ordinal);
        }
        if (xorEncoded)
        {
            name += QStringLiteral(".ksword.xor"); // 扩展名直接标明归档编码，后续可用同一密钥还原。
        }
        const QPointer<OfflineSegmentOverview> alive(this); // 原生保存对话框嵌套消息循环后的寿命保护。
        const auto path = QFileDialog::getSaveFileName(this, title, name);
        if (!alive || path.isEmpty())
        {
            return;
        }
        // 保存对话框嵌套消息循环期间可能已提交另一导出；不能取消或覆盖已在写入的任务。
        if (m_fileExportBusy)
        {
            unavailable(sourceText(QStringLiteral("上一次导出还没完成，请稍候。")));
            return;
        }
        struct Request
        {
            SampleRequest sample; // 本次导出的完整目录身份。
            quint64 ordinal; // 本采样的文件归档段。
            bool xorEncoded; // 原文件/XOR选择只属于本次导出。
            QString path; // 用户明确选择的输出位置。
        };
        struct Result
        {
            Ksword::BehaviorAnalysis::ProjectResult status; // 共享导出器原失败，不以UI写文件代替核验。
            QString path; // 已发布目的文件。
            std::string sha256; // 实际导出字节的摘要，XOR时是编码字节摘要。
        };
        if (!m_fileExport)
        {
            m_fileExport = new ks::ui::AsyncOperation(this); // 明确单个在途导出，不与后台读档互相取消。
        }
        m_fileExportBusy = true;
        updateNetworkExportActions(); // 文件与网络共用导出槽，两个入口同步显示在途资格。
        const bool accepted = m_fileExport->submit<Request, Result>({sample, ordinal, xorEncoded, path},
            [](const Request& request, const ks::ui::AsyncOperationToken& token)
            {
                namespace project = Ksword::BehaviorAnalysis;
                Result result; // 默认路径保留，失败也可定位请求目的地。
                result.path = request.path;
                project::ProjectDocument document; // 只读项目句柄，不开启第二writer。
                result.status = document.Open(request.sample.manifestPath.toStdWString(), project::ProjectAccess::ReadOnly);
                project::SampleRecord sample; // 后台再次核对原清单和冻结的采样描述。
                if (result.status && (document.Info()->projectId != request.sample.projectId.toStdString() ||
                    !document.ReadSample(request.sample.sample.id.toStdString(), sample) ||
                    sample.info.descriptionHash != request.sample.sample.descriptionHash.toStdString()))
                {
                    result.status = {project::ProjectError::InvalidArgument, ERROR_INVALID_DATA, "file-export-sample-identity"};
                }
                if (result.status && token.isCanceled())
                {
                    result.status = {project::ProjectError::IoError, ERROR_CANCELLED, "file-export-cancelled"};
                }
                if (result.status)
                {
                    result.status = project::ExportFileArtifact(document, request.sample.sample.id.toStdString(),
                        request.ordinal, request.path.toStdWString(), request.xorEncoded ? "ksword" : "", result.sha256);
                }
                return result;
            }, [this, xorEncoded](const Result& result, quint64)
            {
                m_fileExportBusy = false;
                updateNetworkExportActions(); // 恢复当前网络详情的资格，不沿用任务开始时的选区。
                const auto text = result.status ? result.path + QStringLiteral("\nSHA256 ") + QString::fromStdString(result.sha256)
                    : QString::fromUtf8(result.status.detail) + QStringLiteral(" · Win32 %1").arg(result.status.nativeError);
                if (!result.status || xorEncoded)
                {
                    // 失败，或导出的是 XOR 编码文件（扫描器无法直接分析）：只显示结果。
                    ks::ui::OpenThemedTextMessage(this, result.status ? QMessageBox::Information : QMessageBox::Warning,
                        sourceText(QStringLiteral("导出此文件")), text);
                    return true;
                }
                // 原样导出成功：结果框里提供“用扫描器打开”，把导出的文件交给扫描器继续分析。
                auto* box = new QMessageBox(QMessageBox::Information, sourceText(QStringLiteral("导出此文件")), text,
                    QMessageBox::Close, this); // 全局消息框主题自动套用不透明样式。
                box->setAttribute(Qt::WA_DeleteOnClose);
                box->setWindowModality(Qt::WindowModal);
                auto* scan = box->addButton(sourceText(QStringLiteral("用扫描器打开")), QMessageBox::ActionRole);
                scan->setToolTip(sourceText(QStringLiteral("把导出的文件填进扫描器，点“扫描”后才开始分析。")));
                const auto path = result.path; // 导出的实际文件路径。
                connect(scan, &QAbstractButton::clicked, this, [path]()
                {
                    ks::ui::RequestOpenFileInScanner(path);
                });
                box->open();
                return true;
            }, [this](std::exception_ptr)
            {
                m_fileExportBusy = false;
                updateNetworkExportActions();
                ks::ui::OpenThemedTextMessage(this, QMessageBox::Warning, sourceText(QStringLiteral("导出此文件")),
                    sourceText(QStringLiteral("导出时出错，请重试。")) + QStringLiteral(" (file-artifact-export-worker-exception)"));
            });
        if (!accepted)
        {
            m_fileExportBusy = false;
            updateNetworkExportActions();
            unavailable(sourceText(QStringLiteral("导出没有开始，请稍后重试。")));
        }
    }
}
