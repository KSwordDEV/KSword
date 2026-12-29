#include "DiskFileSystemForensicsPanel.h"

// ============================================================
// DiskFileSystemForensicsPanel.Progress.cpp
// 作用：
// - 文件系统取证页原始浏览区“导出选中文件 / 分析原始 PE”两条长读取的进度与停止；
// - beginRawTransfer 在主线程准备进度行与停止标志，并返回交给后台线程的控制句柄；
// - 后台每读完一块调用进度回调，约 100ms 节流后用 QPointer 守卫投递回主线程。
// ============================================================

#include "../../UI/InlineProgressStrip.h"

#include <QMetaObject>
#include <QPointer>

#include <algorithm>
#include <limits>

namespace
{
    // kRawProgressPostIntervalMs：后台读取进度投递到界面的最小间隔。
    constexpr int kRawProgressPostIntervalMs = 100;

    // toStripValue：把无符号字节数夹取到进度行使用的 qint64 范围。
    qint64 toStripValue(const std::uint64_t value)
    {
        return static_cast<qint64>(std::min<std::uint64_t>(
            value,
            static_cast<std::uint64_t>(std::numeric_limits<qint64>::max())));
    }
}

namespace ks::misc
{
    DiskJobControl DiskFileSystemForensicsPanel::beginRawTransfer(
        const QString& stageTemplate,
        const std::uint64_t totalBytes)
    {
        // 新任务：递增代次、建立停止标志并记住阶段模板。
        ++m_rawRunGeneration;
        const std::uint64_t generation = m_rawRunGeneration;
        m_rawCancelFlag = std::make_shared<std::atomic_bool>(false);
        m_rawStageTemplate = stageTemplate;

        // 进度行：百分比 + 已读/总量；停止只影响只读的读取，导出的临时文件会被放弃。
        const DiskCancelFlag cancelFlag = m_rawCancelFlag;
        m_rawProgressStrip->setCancelHandler([cancelFlag]()
        {
            cancelFlag->store(true, std::memory_order_release);
        });
        m_rawProgressStrip->start(FormatDiskByteStage(stageTemplate, 0, totalBytes), toStripValue(totalBytes));

        // 后台回调：先节流，再用 QPointer 守卫投递到主线程，从不在工作线程触碰控件。
        DiskJobControl control;
        control.cancelFlag = cancelFlag;
        const auto throttle = std::make_shared<DiskProgressThrottle>(kRawProgressPostIntervalMs);
        const QPointer<DiskFileSystemForensicsPanel> safeThis(this);
        control.progress = [safeThis, throttle, generation](const std::uint64_t doneBytes, const std::uint64_t allBytes)
        {
            if (!throttle->shouldPost(doneBytes, allBytes) || safeThis.isNull())
            {
                return;
            }
            QMetaObject::invokeMethod(
                safeThis.data(),
                [safeThis, generation, doneBytes, allBytes]()
                {
                    if (!safeThis.isNull())
                    {
                        safeThis->applyRawProgress(generation, doneBytes, allBytes);
                    }
                },
                Qt::QueuedConnection);
        };
        return control;
    }

    void DiskFileSystemForensicsPanel::applyRawProgress(
        const std::uint64_t generation,
        const std::uint64_t doneBytes,
        const std::uint64_t totalBytes)
    {
        // 只接受当前任务的进度；已结束或旧任务的迟到进度直接丢弃。
        if (!m_rawCancelFlag || generation != m_rawRunGeneration)
        {
            return;
        }
        m_rawProgressStrip->setStage(FormatDiskByteStage(m_rawStageTemplate, doneBytes, totalBytes));
        m_rawProgressStrip->setProgress(toStripValue(doneBytes), toStripValue(totalBytes));
    }

    void DiskFileSystemForensicsPanel::finishRawTransfer()
    {
        // 清除停止标志与停止按钮，并收起进度行（成功、失败、停止都调用）。
        m_rawCancelFlag.reset();
        m_rawStageTemplate.clear();
        m_rawProgressStrip->setCancelHandler({});
        m_rawProgressStrip->finish();
    }
}
