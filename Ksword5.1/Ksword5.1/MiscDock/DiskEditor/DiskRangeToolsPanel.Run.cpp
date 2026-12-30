#include "DiskRangeToolsPanel.h"

// ============================================================
// DiskRangeToolsPanel.Run.cpp
// 作用：
// 1) 读取当前操作适用的参数并做与拆分前相同的校验（同样的输入得到同样的磁盘读写效果）；
// 2) 占用页面忙碌状态，在后台线程执行 DiskRangeJobs，节流约 100ms 向界面投递字节进度；
// 3) 进度条提供停止：只读任务随时可停；写盘停在完整写完的块之后并报告已写入范围；
// 4) 回到主线程后更新结果区、操作日志与状态栏，写盘后刷新结构解析。
// ============================================================

#include "DiskEditorBackend.h"
#include "DiskEditorFormat.h"

#include "../../Framework.h"
#include "../../Framework/PrivilegeElevationPrompt.h"
#include "../../Internationalization/LanguageManager.h"
#include "../../SettingsDock/AppearanceSettings.h"
#include "../../UI/CodeEditorWidget.h"
#include "../../UI/EnumValueCombo.h"
#include "../../UI/FlatTableModel.h"
#include "../../UI/InlineProgressStrip.h"
#include "../../UI/NumericValueEdit.h"
#include "../../UI/ParameterWorkspace.h"
#include "../../UI/TableInteractionSupport.h"

#include <QCheckBox>
#include <QDateTime>
#include <QFileInfo>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QMetaObject>
#include <QPointer>
#include <QSignalBlocker>
#include <QTableView>

#include <algorithm>
#include <limits>
#include <thread>

namespace
{
    using ks::misc::diskeditor_detail::HexOffsetText;

    // kProgressPostIntervalMs：后台进度投递到界面的最小间隔。
    constexpr int kProgressPostIntervalMs = 100;

    // toProgressValue：把无符号字节数夹取到 InlineProgressStrip 使用的 qint64 范围。
    qint64 toProgressValue(const std::uint64_t value)
    {
        return static_cast<qint64>(std::min<std::uint64_t>(
            value,
            static_cast<std::uint64_t>(std::numeric_limits<qint64>::max())));
    }

    // rangeTargetText：生成“磁盘 @ 偏移 + 长度”的结果标题片段（不含需要翻译的文字）。
    QString rangeTargetText(const QString& devicePath, const std::uint64_t offset, const std::uint64_t length)
    {
        return QStringLiteral("%1 @ %2 + %3")
            .arg(devicePath)
            .arg(HexOffsetText(offset))
            .arg(ks::misc::DiskEditorBackend::formatBytes(length));
    }
}

namespace ks::misc
{
    void DiskRangeToolsPanel::executeCurrentOperation()
    {
        // 执行按钮只有一个入口，按当前操作分派到对应的参数收集函数。
        switch (currentOperation())
        {
        case DiskRangeOperation::Search:
            runSearch();
            break;
        case DiskRangeOperation::Hash:
            runHash();
            break;
        case DiskRangeOperation::Export:
            runExport();
            break;
        case DiskRangeOperation::Import:
            runImport();
            break;
        case DiskRangeOperation::Compare:
            runCompare();
            break;
        case DiskRangeOperation::Scan:
            runScan();
            break;
        }
    }

    bool DiskRangeToolsPanel::readTargetRange(const bool needLength, std::uint64_t& offsetOut, std::uint64_t& lengthOut)
    {
        // 偏移：与拆分前相同，格式无效时弹出原提示。
        bool ok = false;
        offsetOut = m_offsetEdit->value(&ok);
        if (!ok)
        {
            QMessageBox::warning(this, QStringLiteral("磁盘工具"), QStringLiteral("工具偏移格式无效。"));
            return false;
        }

        // 长度：只有用到长度的操作才读取并校验（导入的长度由文件决定）。
        lengthOut = 0;
        if (needLength)
        {
            lengthOut = m_lengthEdit->value(&ok);
            if (!ok)
            {
                QMessageBox::warning(this, QStringLiteral("磁盘工具"), QStringLiteral("工具长度格式无效。"));
                return false;
            }
            if (lengthOut == 0)
            {
                QMessageBox::warning(this, QStringLiteral("磁盘工具"), QStringLiteral("工具长度不能为 0。"));
                return false;
            }
        }

        // 磁盘容量：偏移不得越界，长度超出末尾时截短到末尾。
        const DiskDeviceInfo* disk = m_host.currentDisk ? m_host.currentDisk() : nullptr;
        if (disk != nullptr && disk->sizeBytes != 0)
        {
            if (offsetOut >= disk->sizeBytes)
            {
                QMessageBox::warning(this, QStringLiteral("磁盘工具"), QStringLiteral("工具偏移超出磁盘容量。"));
                return false;
            }
            const std::uint64_t maxLength = disk->sizeBytes - offsetOut;
            if (needLength && lengthOut > maxLength)
            {
                lengthOut = maxLength;
            }
        }
        return true;
    }

    bool DiskRangeToolsPanel::readCountField(ks::ui::NumericValueEdit* edit, const QString& fieldLabel, std::uint64_t& valueOut)
    {
        // 数量字段有范围限制；无效时字段下方已有提示，这里再给出对话框并把焦点放回字段。
        bool ok = false;
        valueOut = edit->value(&ok);
        if (ok)
        {
            return true;
        }
        QMessageBox::warning(this, QStringLiteral("磁盘工具"),
            QStringLiteral("“%1”无效，请按字段下方的提示修正。").arg(ks::i18n::sourceText(fieldLabel)));
        edit->setFocus();
        return false;
    }

    void DiskRangeToolsPanel::runSearch()
    {
        // 前置条件：已选磁盘、页面空闲。
        const DiskDeviceInfo* disk = m_host.currentDisk ? m_host.currentDisk() : nullptr;
        if (disk == nullptr)
        {
            m_host.appendLog(QStringLiteral("搜索失败：未选择磁盘。"));
            return;
        }
        if (m_hostBusy)
        {
            m_host.appendLog(QStringLiteral("搜索请求被忽略：当前已有后台任务。"));
            return;
        }

        // 参数：范围、搜索内容、内容格式、命中上限。
        std::uint64_t offset = 0;
        std::uint64_t length = 0;
        if (!readTargetRange(true, offset, length))
        {
            return;
        }
        if (m_patternEdit->text().trimmed().isEmpty())
        {
            QMessageBox::warning(this, QStringLiteral("磁盘搜索"), QStringLiteral("搜索模式为空。"));
            return;
        }
        std::uint64_t maxHits = 0;
        if (!readCountField(m_maxHitsEdit, QStringLiteral("最多命中"), maxHits))
        {
            return;
        }

        // 冻结本次请求的全部输入，后台线程只使用这些副本。
        const QString devicePath = disk->devicePath;
        const QString patternText = m_patternEdit->text();
        const auto mode = static_cast<DiskSearchPatternMode>(m_patternModeCombo->value());
        const int maxResults = static_cast<int>(maxHits);
        m_searchResultModel->clearRows();
        m_host.setStatus(QStringLiteral("状态：正在搜索磁盘范围..."));
        m_host.appendLog(QStringLiteral("开始搜索：offset=%1 length=%2 pattern=%3")
            .arg(HexOffsetText(offset))
            .arg(DiskEditorBackend::formatBytes(length))
            .arg(patternText));

        JobRequest request;
        request.operation = DiskRangeOperation::Search;
        request.taskName = QStringLiteral("搜索");
        request.stageTemplate = QStringLiteral("正在搜索：%1 / %2");
        request.targetText = rangeTargetText(devicePath, offset, length);
        request.plannedTotal = length;
        startJob(request, [devicePath, offset, length, patternText, mode, maxResults](const DiskJobControl& control)
        {
            return DiskRangeJobs::searchRange(devicePath, offset, length, patternText, mode, maxResults, control);
        });
    }

    void DiskRangeToolsPanel::runHash()
    {
        // 前置条件：已选磁盘、页面空闲。
        const DiskDeviceInfo* disk = m_host.currentDisk ? m_host.currentDisk() : nullptr;
        if (disk == nullptr)
        {
            m_host.appendLog(QStringLiteral("哈希失败：未选择磁盘。"));
            return;
        }
        if (m_hostBusy)
        {
            m_host.appendLog(QStringLiteral("哈希请求被忽略：当前已有后台任务。"));
            return;
        }

        // 参数：范围与算法。
        std::uint64_t offset = 0;
        std::uint64_t length = 0;
        if (!readTargetRange(true, offset, length))
        {
            return;
        }
        const QString devicePath = disk->devicePath;
        const auto algorithm = static_cast<QCryptographicHash::Algorithm>(m_hashAlgorithmCombo->value());
        m_host.setStatus(QStringLiteral("状态：正在计算范围哈希..."));
        m_host.appendLog(QStringLiteral("开始哈希：offset=%1 length=%2 algorithm=%3")
            .arg(HexOffsetText(offset))
            .arg(DiskEditorBackend::formatBytes(length))
            .arg(m_hashAlgorithmCombo->currentText()));

        JobRequest request;
        request.operation = DiskRangeOperation::Hash;
        request.taskName = QStringLiteral("哈希");
        request.stageTemplate = QStringLiteral("正在计算哈希：%1 / %2");
        request.targetText = rangeTargetText(devicePath, offset, length);
        request.plannedTotal = length;
        startJob(request, [devicePath, offset, length, algorithm](const DiskJobControl& control)
        {
            return DiskRangeJobs::hashRange(devicePath, offset, length, algorithm, control);
        });
    }

    void DiskRangeToolsPanel::runExport()
    {
        // 前置条件：已选磁盘、页面空闲。
        const DiskDeviceInfo* disk = m_host.currentDisk ? m_host.currentDisk() : nullptr;
        if (disk == nullptr)
        {
            m_host.appendLog(QStringLiteral("导出失败：未选择磁盘。"));
            return;
        }
        if (m_hostBusy)
        {
            m_host.appendLog(QStringLiteral("导出请求被忽略：当前已有后台任务。"));
            return;
        }

        // 参数：范围与保存路径。
        std::uint64_t offset = 0;
        std::uint64_t length = 0;
        if (!readTargetRange(true, offset, length))
        {
            return;
        }
        const QString filePath = m_fileEdit->text().trimmed();
        if (filePath.isEmpty())
        {
            QMessageBox::warning(this, QStringLiteral("镜像导出"), QStringLiteral("请先选择导出文件路径。"));
            return;
        }
        const QString devicePath = disk->devicePath;
        m_host.setStatus(QStringLiteral("状态：正在导出镜像片段..."));
        m_host.appendLog(QStringLiteral("开始导出：offset=%1 length=%2 file=%3")
            .arg(HexOffsetText(offset))
            .arg(DiskEditorBackend::formatBytes(length))
            .arg(filePath));

        JobRequest request;
        request.operation = DiskRangeOperation::Export;
        request.taskName = QStringLiteral("导出");
        request.stageTemplate = QStringLiteral("正在导出：%1 / %2");
        request.targetText = QStringLiteral("%1 -> %2").arg(rangeTargetText(devicePath, offset, length), filePath);
        request.plannedTotal = length;
        startJob(request, [devicePath, offset, length, filePath](const DiskJobControl& control)
        {
            return DiskRangeJobs::exportRangeToFile(devicePath, offset, length, filePath, control);
        });
    }

    void DiskRangeToolsPanel::runImport()
    {
        // 前置条件：已选磁盘、页面空闲、只读保护关闭、已勾选写盘确认。
        const DiskDeviceInfo* disk = m_host.currentDisk ? m_host.currentDisk() : nullptr;
        if (disk == nullptr)
        {
            m_host.appendLog(QStringLiteral("导入失败：未选择磁盘。"));
            return;
        }
        if (m_hostBusy)
        {
            m_host.appendLog(QStringLiteral("导入请求被忽略：当前已有后台任务。"));
            return;
        }
        if (m_host.readOnlyProtected && m_host.readOnlyProtected())
        {
            QMessageBox::information(this, QStringLiteral("镜像导入"), QStringLiteral("只读保护已开启，请先关闭只读保护。"));
            return;
        }
        if (!m_writeAcknowledgeCheck->isChecked())
        {
            return;
        }

        // 参数：只需起始偏移与写入来源文件（写入长度等于文件大小）。
        std::uint64_t offset = 0;
        std::uint64_t ignoredLength = 0;
        if (!readTargetRange(false, offset, ignoredLength))
        {
            return;
        }
        const QString filePath = m_fileEdit->text().trimmed();
        if (filePath.isEmpty())
        {
            QMessageBox::warning(this, QStringLiteral("镜像导入"), QStringLiteral("请先选择导入文件。"));
            return;
        }

        // 冻结目标后再确认：对话框里显示的磁盘与偏移就是实际写入位置。
        const QString devicePath = disk->devicePath;
        const std::uint32_t bytesPerSector = disk->bytesPerSector;
        const bool requireAligned = m_host.requireSectorAligned ? m_host.requireSectorAligned() : true;
        if (!ks::settings::dangerousActionConfirmationsSuppressed())
        {
            // 确认改为直接点击：不再要求输入确认短语，默认聚焦“否”避免误触。
            const QPointer<DiskRangeToolsPanel> alive(this);
            const auto importDecision = QMessageBox::warning(
                this,
                QStringLiteral("确认导入写盘"),
                QStringLiteral("该操作会把文件直接写入 %1 @ %2，覆盖原有数据且不可撤销。\n文件：%3\n\n确认写入？")
                    .arg(devicePath)
                    .arg(HexOffsetText(offset))
                    .arg(filePath),
                QMessageBox::Yes | QMessageBox::No,
                QMessageBox::No);
            if (alive.isNull())
            {
                return;
            }
            if (importDecision != QMessageBox::Yes)
            {
                m_host.appendLog(QStringLiteral("导入已取消：用户在确认中选择了否。"));
                return;
            }
        }
        else
        {
            m_host.appendLog(QStringLiteral(
                "高风险提示：重复危险确认已关闭；镜像导入仍可能破坏分区表、文件系统或启动数据。"));
        }

        // 每次写入都要重新勾选确认。
        {
            const QSignalBlocker blocker(m_writeAcknowledgeCheck);
            m_writeAcknowledgeCheck->setChecked(false);
        }
        m_host.setStatus(QStringLiteral("状态：正在导入文件到磁盘..."));
        m_host.appendLog(QStringLiteral("开始导入：offset=%1 file=%2").arg(HexOffsetText(offset), filePath));

        JobRequest request;
        request.operation = DiskRangeOperation::Import;
        request.taskName = QStringLiteral("导入");
        request.stageTemplate = QStringLiteral("正在写入磁盘：%1 / %2");
        request.targetText = QStringLiteral("%1 -> %2 @ %3").arg(filePath, devicePath, HexOffsetText(offset));
        request.plannedTotal = static_cast<std::uint64_t>(std::max<qint64>(0, QFileInfo(filePath).size()));
        request.writesDisk = true;
        startJob(request, [devicePath, offset, filePath, bytesPerSector, requireAligned](const DiskJobControl& control)
        {
            return DiskRangeJobs::importFileToRange(devicePath, offset, filePath, bytesPerSector, requireAligned, control);
        });
    }

    void DiskRangeToolsPanel::runCompare()
    {
        // 前置条件：已选磁盘、页面空闲。
        const DiskDeviceInfo* disk = m_host.currentDisk ? m_host.currentDisk() : nullptr;
        if (disk == nullptr)
        {
            m_host.appendLog(QStringLiteral("对比失败：未选择磁盘。"));
            return;
        }
        if (m_hostBusy)
        {
            m_host.appendLog(QStringLiteral("对比请求被忽略：当前已有后台任务。"));
            return;
        }

        // 参数：范围、对比文件、差异明细上限。
        std::uint64_t offset = 0;
        std::uint64_t length = 0;
        if (!readTargetRange(true, offset, length))
        {
            return;
        }
        const QString filePath = m_fileEdit->text().trimmed();
        if (filePath.isEmpty())
        {
            QMessageBox::warning(this, QStringLiteral("文件对比"), QStringLiteral("请先选择对比文件。"));
            return;
        }
        std::uint64_t maxDifferencesValue = 0;
        if (!readCountField(m_maxDifferencesEdit, QStringLiteral("最多列出差异"), maxDifferencesValue))
        {
            return;
        }
        const QString devicePath = disk->devicePath;
        const int maxDifferences = static_cast<int>(maxDifferencesValue);
        m_host.setStatus(QStringLiteral("状态：正在对比磁盘范围和文件..."));
        m_host.appendLog(QStringLiteral("开始对比：offset=%1 length=%2 file=%3")
            .arg(HexOffsetText(offset))
            .arg(DiskEditorBackend::formatBytes(length))
            .arg(filePath));

        // 计划总量为范围与文件长度的交集，与实际对比长度一致。
        const qint64 fileSize = std::max<qint64>(0, QFileInfo(filePath).size());
        JobRequest request;
        request.operation = DiskRangeOperation::Compare;
        request.taskName = QStringLiteral("对比");
        request.stageTemplate = QStringLiteral("正在对比：%1 / %2");
        request.targetText = QStringLiteral("%1 <-> %2").arg(rangeTargetText(devicePath, offset, length), filePath);
        request.plannedTotal = std::min<std::uint64_t>(length, static_cast<std::uint64_t>(fileSize));
        startJob(request, [devicePath, offset, length, filePath, maxDifferences](const DiskJobControl& control)
        {
            return DiskRangeJobs::compareRangeWithFile(devicePath, offset, length, filePath, maxDifferences, control);
        });
    }

    void DiskRangeToolsPanel::runScan()
    {
        // 前置条件：已选磁盘、页面空闲。
        const DiskDeviceInfo* disk = m_host.currentDisk ? m_host.currentDisk() : nullptr;
        if (disk == nullptr)
        {
            m_host.appendLog(QStringLiteral("坏道扫描失败：未选择磁盘。"));
            return;
        }
        if (m_hostBusy)
        {
            m_host.appendLog(QStringLiteral("坏道扫描请求被忽略：当前已有后台任务。"));
            return;
        }

        // 参数：范围与块大小。
        std::uint64_t offset = 0;
        std::uint64_t length = 0;
        if (!readTargetRange(true, offset, length))
        {
            return;
        }
        std::uint64_t blockValue = 0;
        if (!readCountField(m_blockSizeEdit, QStringLiteral("扫描块大小"), blockValue))
        {
            return;
        }
        const QString devicePath = disk->devicePath;
        const std::uint32_t blockBytes = static_cast<std::uint32_t>(blockValue);
        m_host.setStatus(QStringLiteral("状态：正在坏道扫描..."));
        m_host.appendLog(QStringLiteral("开始坏道扫描：offset=%1 length=%2 block=%3")
            .arg(HexOffsetText(offset))
            .arg(DiskEditorBackend::formatBytes(length))
            .arg(blockBytes));

        JobRequest request;
        request.operation = DiskRangeOperation::Scan;
        request.taskName = QStringLiteral("坏道扫描");
        request.stageTemplate = QStringLiteral("正在扫描：%1 / %2");
        request.targetText = rangeTargetText(devicePath, offset, length);
        request.plannedTotal = length;
        startJob(request, [devicePath, offset, length, blockBytes](const DiskJobControl& control)
        {
            return DiskRangeJobs::scanReadableBlocks(devicePath, offset, length, blockBytes, control);
        });
    }

    void DiskRangeToolsPanel::startJob(const JobRequest& request, JobFunction job)
    {
        // 占用宿主忙碌状态；宿主已忙（极少见，按钮本应已禁用）时放弃本次请求。
        if (!m_host.tryBeginBusy || !m_host.tryBeginBusy())
        {
            return;
        }
        ++m_runGeneration;
        const std::uint64_t generation = m_runGeneration;
        m_running = true;
        m_runningWritesDisk = request.writesDisk;
        m_activeRequest = request;
        m_activeCancelFlag = std::make_shared<std::atomic_bool>(false);

        // 结果区：显示本次任务的身份与进行中说明，清掉上一次的明细。
        m_workspace->setResultsReady(true);
        // 一次性多参数替换：文件路径里即使含 %1 之类字符也不会被再次替换。
        m_resultHeaderLabel->setText(QStringLiteral("%1：%2，开始于 %3").arg(
            ks::i18n::sourceText(request.taskName),
            request.targetText,
            QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"))));
        m_resultSummaryLabel->setText(request.writesDisk
            ? QStringLiteral("正在写入磁盘，停止后已写入的部分不会还原。")
            : QStringLiteral("正在执行，可随时停止。"));
        ks::ui::SetParameterSecondaryTextTone(m_resultSummaryLabel,
            request.writesDisk ? ks::ui::ParameterTextTone::Warning : ks::ui::ParameterTextTone::Secondary);
        m_resultDetailEdit->clear();
        m_resultDetailEdit->setVisible(false);
        m_searchResultTable->setVisible(request.operation == DiskRangeOperation::Search);

        // 进度条：字节进度按百分比显示，阶段文字写明已处理/总字节；写盘的停止说明后果。
        const DiskCancelFlag cancelFlag = m_activeCancelFlag;
        const QPointer<DiskRangeToolsPanel> safeThis(this);
        m_progressStrip->setCancelToolTip(request.writesDisk
            ? ks::i18n::sourceText(QStringLiteral("停止后已写入的部分不会还原"))
            : QString());
        m_progressStrip->setCancelHandler([safeThis, cancelFlag, generation]()
        {
            cancelFlag->store(true, std::memory_order_release);
            if (!safeThis.isNull() && safeThis->m_runGeneration == generation && safeThis->m_host.appendLog)
            {
                safeThis->m_host.appendLog(QStringLiteral("已请求停止，当前数据块处理完后停止。"));
            }
        });
        m_progressStrip->start(
            FormatDiskByteStage(request.stageTemplate, 0, request.plannedTotal),
            toProgressValue(request.plannedTotal));

        // 后台控制句柄：进度回调先节流，再用 QPointer 守卫投递到主线程。
        DiskJobControl control;
        control.cancelFlag = cancelFlag;
        const auto throttle = std::make_shared<DiskProgressThrottle>(kProgressPostIntervalMs);
        control.progress = [safeThis, throttle, generation](const std::uint64_t doneBytes, const std::uint64_t totalBytes)
        {
            if (!throttle->shouldPost(doneBytes, totalBytes) || safeThis.isNull())
            {
                return;
            }
            QMetaObject::invokeMethod(
                safeThis.data(),
                [safeThis, generation, doneBytes, totalBytes]()
                {
                    if (!safeThis.isNull())
                    {
                        safeThis->applyJobProgress(generation, doneBytes, totalBytes);
                    }
                },
                Qt::QueuedConnection);
        };

        // 后台线程：执行任务体；页面已关闭时写盘结果记入框架日志，避免写入无人知晓。
        const bool writesDisk = request.writesDisk;
        std::thread([safeThis, generation, control, job = std::move(job), writesDisk]()
        {
            DiskRangeJobOutcome outcome = job(control);
            if (safeThis.isNull())
            {
                if (writesDisk)
                {
                    kLogEvent closedPageEvent;
                    warn << closedPageEvent
                        << QStringLiteral("[磁盘编辑] 页面已关闭，导入写盘结束：")
                        << outcome.result.summary
                        << QStringLiteral(" | ")
                        << outcome.result.detailLines.join(QStringLiteral(" | "))
                        << eol;
                }
                return;
            }
            QMetaObject::invokeMethod(
                safeThis.data(),
                [safeThis, generation, outcome = std::move(outcome)]() mutable
                {
                    if (!safeThis.isNull())
                    {
                        safeThis->applyJobOutcome(generation, std::move(outcome));
                    }
                },
                Qt::QueuedConnection);
        }).detach();
    }

    void DiskRangeToolsPanel::applyJobProgress(const std::uint64_t generation, const std::uint64_t doneBytes, const std::uint64_t totalBytes)
    {
        // 只接受当前任务的进度，旧任务或已结束任务的迟到进度直接丢弃。
        if (!m_running || generation != m_runGeneration)
        {
            return;
        }
        m_progressStrip->setStage(FormatDiskByteStage(m_activeRequest.stageTemplate, doneBytes, totalBytes));
        m_progressStrip->setProgress(toProgressValue(doneBytes), toProgressValue(totalBytes));
    }

    void DiskRangeToolsPanel::applyJobOutcome(const std::uint64_t generation, DiskRangeJobOutcome outcome)
    {
        // 旧任务的结果不再展示。
        if (generation != m_runGeneration)
        {
            return;
        }

        // 搜索结果表的右键菜单仍打开时，延后到菜单关闭再提交（与拆分前相同）。
        if (m_activeRequest.operation == DiskRangeOperation::Search
            && ks::ui::IsTableUiCommitBlockedByContextMenu({ m_searchResultTable }))
        {
            const QPointer<DiskRangeToolsPanel> safeThis(this);
            ks::ui::DeferTableUiCommitIfContextMenuOpen(
                this,
                QStringLiteral("disk-editor-search-result-apply"),
                { m_searchResultTable },
                [safeThis, generation, outcome = std::move(outcome)]() mutable
                {
                    if (!safeThis.isNull())
                    {
                        safeThis->applyJobOutcome(generation, std::move(outcome));
                    }
                });
            return;
        }

        // 结束本次任务的进度显示与停止入口。
        const JobRequest request = m_activeRequest;
        m_running = false;
        m_runningWritesDisk = false;
        m_activeCancelFlag.reset();
        m_progressStrip->setCancelHandler({});
        m_progressStrip->finish();

        // 日志与状态栏：停止、失败、成功三种情况分别记录。
        DiskRangeTaskResult& result = outcome.result;
        const QString& taskName = request.taskName;
        ks::ui::ParameterTextTone summaryTone = ks::ui::ParameterTextTone::Secondary;
        bool showFailureBox = false;
        if (outcome.canceled)
        {
            m_host.appendLog(QStringLiteral("%1已停止：%2").arg(taskName, result.summary));
            m_host.setStatus(QStringLiteral("状态：%1").arg(result.summary));
            summaryTone = ks::ui::ParameterTextTone::Warning;
        }
        else if (!result.errorText.isEmpty())
        {
            m_host.appendLog(QStringLiteral("%1失败：%2").arg(taskName, result.errorText));
            m_host.setStatus(QStringLiteral("状态：%1失败：%2").arg(taskName, result.errorText));
            summaryTone = ks::ui::ParameterTextTone::Danger;
            showFailureBox = true;
        }
        else
        {
            m_host.appendLog(QStringLiteral("%1：%2").arg(taskName, result.summary));
            m_host.setStatus(QStringLiteral("状态：%1").arg(result.summary));
        }
        for (const QString& line : result.detailLines)
        {
            m_host.appendLog(QStringLiteral("%1明细：%2").arg(taskName, line));
        }

        // 结果区：摘要变色；搜索命中进表格，其它明细进编辑器。
        m_resultSummaryLabel->setText(showFailureBox
            ? QStringLiteral("%1失败：%2").arg(taskName, result.errorText)
            : result.summary);
        ks::ui::SetParameterSecondaryTextTone(m_resultSummaryLabel, summaryTone);
        if (request.operation == DiskRangeOperation::Search)
        {
            showSearchRows(std::move(result.searchResults));
        }
        else if (!result.detailLines.isEmpty())
        {
            m_resultDetailEdit->setRawText(result.detailLines.join(QLatin1Char('\n')));
            m_resultDetailEdit->setVisible(true);
        }

        // 失败对话框：权限不足时改为提权提示，避免与旧失败框冲突（与拆分前相同）。
        if (showFailureBox)
        {
            const bool privilegePromptHandled =
                ks::ui::promptForPrivilegeFailure(this, taskName, result.errorText);
            if (!privilegePromptHandled)
            {
                QMessageBox::warning(
                    this,
                    QStringLiteral("磁盘工具"),
                    QStringLiteral("%1失败：%2").arg(taskName, result.errorText));
            }
        }

        // 释放忙碌状态；只要真的写入过磁盘（完成、停止或中途失败）就刷新结构解析。
        if (m_host.endBusy)
        {
            m_host.endBusy();
        }
        if (request.writesDisk && outcome.bytesWritten > 0 && m_host.refreshStructureAfterWrite)
        {
            m_host.refreshStructureAfterWrite();
        }
    }

    void DiskRangeToolsPanel::showSearchRows(std::vector<DiskSearchResult> hits)
    {
        // 命中按顺序编号后整体替换模型快照。
        std::vector<DiskSearchDisplayRow> rows;
        rows.reserve(hits.size());
        for (std::size_t index = 0; index < hits.size(); ++index)
        {
            rows.push_back({ index + 1, std::move(hits[index]) });
        }
        m_searchResultModel->setRows(std::move(rows));
        m_searchResultTable->setVisible(true);
    }
}
