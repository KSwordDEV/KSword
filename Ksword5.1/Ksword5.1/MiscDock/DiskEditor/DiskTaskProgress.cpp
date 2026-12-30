#include "DiskTaskProgress.h"

// ============================================================
// DiskTaskProgress.cpp
// 作用：
// 1) 实现磁盘后台任务共用的取消检查、进度回调、投递节流；
// 2) 实现 UI 线程使用的“已处理/总量”阶段文字格式化。
// ============================================================

#include "DiskEditorBackend.h"

#include "../../Internationalization/LanguageManager.h"

namespace ks::misc
{
    bool DiskJobControl::cancelRequested() const noexcept
    {
        // 没有取消标志的任务（例如页面关闭后仍需完成的写盘）恒视为未取消。
        if (!cancelFlag)
        {
            return false;
        }
        return cancelFlag->load(std::memory_order_acquire);
    }

    void DiskJobControl::reportProgress(const std::uint64_t doneBytes, const std::uint64_t totalBytes) const
    {
        // 回调为空表示调用方不关心进度，直接忽略。
        if (!progress)
        {
            return;
        }
        progress(doneBytes, totalBytes);
    }

    DiskProgressThrottle::DiskProgressThrottle(const int intervalMs)
        : m_interval(intervalMs > 0 ? intervalMs : 0)
    {
    }

    bool DiskProgressThrottle::shouldPost(const std::uint64_t doneBytes, const std::uint64_t totalBytes)
    {
        // 首次进度与最终完成进度必须放行，保证界面起止状态准确。
        const auto now = std::chrono::steady_clock::now();
        const bool finished = totalBytes > 0 && doneBytes >= totalBytes;
        if (!m_posted || finished)
        {
            m_posted = true;
            m_lastPost = now;
            return true;
        }

        // 中间进度至少间隔 m_interval 才投递一次，其余丢弃（最新值会在下一次放行时带上）。
        if (now - m_lastPost < m_interval)
        {
            return false;
        }
        m_lastPost = now;
        return true;
    }

    QString FormatDiskByteStage(const QString& templateSource, const std::uint64_t doneBytes, const std::uint64_t totalBytes)
    {
        // 模板先按当前语言翻译，字节数使用与日志一致的单位格式。
        const QString translatedTemplate = ks::i18n::sourceText(templateSource);
        const QString doneText = DiskEditorBackend::formatBytes(doneBytes);

        // 总量未知时第二个占位显示破折号，避免出现“0 B”误导为已完成。
        const QString totalText = totalBytes > 0
            ? DiskEditorBackend::formatBytes(totalBytes)
            : QStringLiteral("—");
        return translatedTemplate.arg(doneText, totalText);
    }
}
