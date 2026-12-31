#include "../Framework.h"
#include "OfflineSegmentOverview.h"
#include "SegmentEventPresentation.h"

#include <QComboBox>
#include <QDateTime>
#include <QLineEdit>
#include <QSignalBlocker>
#include <QTime>
#include <QTimeZone>
#include <algorithm>
#include <cmath>
#include <limits>

// ============================================================
// OfflineSegmentOverview.TimeRange.cpp
// 作用：时间筛选输入的显示与解析。
// - FILETIME 时钟：输入框显示本地时间（HH:mm:ss.zzz），也接受“+秒”（相对本窗口最早事件）；
// - QPC 时钟：没有可靠的换算频率，输入框保留原始计数；
// - 瀑布拖选写入时记住精确刻度，文字未改动时按精确值筛选，避免显示到毫秒造成误差。
// 调用方式：applyTimeRange 调 parseTimeBound；瀑布 range 回调调 setTimeDraft；
//          followApiSample/followLive 调 timeDraftMatchesApplied 判断是否清空草稿。
// ============================================================

namespace ks::behavior_analysis
{
    namespace
    {
        constexpr quint64 kFileTimeUnixEpoch = 116444736000000000ULL; // FILETIME 到 Unix 纪元的 100ns 偏移。
        constexpr quint64 kFileTimeTicksPerMs = 10000ULL; // 1 毫秒等于 10000 个 FILETIME 刻度。

        // 判断时钟键是否为 FILETIME（墙上时间）；QPC 键形如 qpc:...。
        bool IsFileTimeClock(const QString& clockKey)
        {
            return clockKey == QStringLiteral("filetime");
        }

        // 把 FILETIME 刻度转成本地时间；早于 1970 年或无效时返回无效值。
        QDateTime LocalTimeOf(quint64 fileTime)
        {
            if (fileTime < kFileTimeUnixEpoch)
            {
                return {};
            }
            return QDateTime::fromMSecsSinceEpoch(static_cast<qint64>((fileTime - kFileTimeUnixEpoch) / kFileTimeTicksPerMs))
                .toLocalTime();
        }

        // 把本地时间换算回 FILETIME 刻度；时间早于 1970 年时返回空。
        std::optional<quint64> FileTimeOf(const QDateTime& local)
        {
            if (!local.isValid())
            {
                return std::nullopt;
            }
            const auto ms = local.toMSecsSinceEpoch(); // UTC 毫秒。
            if (ms < 0)
            {
                return std::nullopt;
            }
            return kFileTimeUnixEpoch + static_cast<quint64>(ms) * kFileTimeTicksPerMs;
        }
    }

    // 返回当前快照中指定时钟最早的刻度；“+秒”与只写时分秒的输入都以它为基准。
    std::optional<quint64> OfflineSegmentOverview::earliestClockValue(const QString& clockKey) const
    {
        if (!m_snapshot || clockKey.isEmpty())
        {
            return std::nullopt;
        }
        std::optional<quint64> earliest; // 已扫描行中的最小刻度。
        // 只扫描当前窗口的原记录（有界），不访问归档。
        for (const auto& row : m_snapshot->rows)
        {
            const auto clock = SegmentEventClock(row); // 记录自身声明的时钟。
            if (!clock || SegmentEventClockKey(*clock) != clockKey)
            {
                continue;
            }
            earliest = earliest ? std::min(*earliest, clock->value) : clock->value;
        }
        return earliest;
    }

    // 刻度转输入框文字：FILETIME 显示本地时间，跨天时带日期；QPC 显示原始计数。
    QString OfflineSegmentOverview::formatTimeBound(const QString& clockKey, quint64 value) const
    {
        if (IsFileTimeClock(clockKey))
        {
            const auto time = LocalTimeOf(value); // 要显示的本地时间。
            if (time.isValid())
            {
                const auto first = earliestClockValue(clockKey); // 窗口最早事件，用于判断是否跨天。
                const auto firstTime = first ? LocalTimeOf(*first) : QDateTime();
                const bool sameDay = !firstTime.isValid() || firstTime.date() == time.date(); // 同一天只显示时分秒。
                return time.toString(sameDay ? QStringLiteral("HH:mm:ss.zzz") : QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz"));
            }
        }
        return QString::number(value);
    }

    // 输入框文字转刻度；空文字表示该端不限制。返回 false 表示无法识别，调用方保留旧范围并提示。
    // 入参 start：true 解析起点输入框，false 解析终点输入框（用于匹配拖选留下的精确值）。
    bool OfflineSegmentOverview::parseTimeBound(const QString& clockKey, const QString& text, bool start,
        std::optional<quint64>& bound) const
    {
        const auto trimmed = text.trimmed(); // 去掉首尾空白后的输入。
        if (trimmed.isEmpty())
        {
            bound.reset();
            return true;
        }
        // 1) 拖选写入且未改动：使用精确刻度。
        const auto& exact = start ? m_exactStart : m_exactEnd; // 对应端的精确刻度。
        const auto& exactText = start ? m_exactStartText : m_exactEndText; // 写入时的显示文字。
        if (exact && trimmed == exactText)
        {
            bound = exact;
            return true;
        }
        // 2) 纯数字：QPC 为原始计数；FILETIME 只接受完整刻度（15 位以上），短数字不猜。
        bool numeric = false; // 是否整串都是十进制数字。
        const auto raw = trimmed.toULongLong(&numeric);
        if (numeric && !trimmed.startsWith(u'+') && !trimmed.startsWith(u'-'))
        {
            if (!IsFileTimeClock(clockKey) || trimmed.size() >= 15)
            {
                bound = raw;
                return true;
            }
        }
        // 3) “+秒”：相对本窗口最早事件，只对 FILETIME 生效。
        if (trimmed.startsWith(u'+'))
        {
            QString number = trimmed.mid(1).trimmed(); // 去掉加号后的秒数文字。
            if (number.endsWith(QChar(0x79D2)) || number.endsWith(u's') || number.endsWith(u'S'))
            {
                number.chop(1); // 允许写“+30秒”或“+30s”。
            }
            bool valid = false; // 秒数是否为有效数字。
            const double seconds = number.trimmed().toDouble(&valid);
            const auto first = earliestClockValue(clockKey); // 换算基准。
            if (!valid || !std::isfinite(seconds) || seconds < 0 || !first || !IsFileTimeClock(clockKey))
            {
                return false;
            }
            const long double ticks = static_cast<long double>(seconds) * 10000000.0L; // 秒换算成 100ns 刻度。
            if (ticks > static_cast<long double>((std::numeric_limits<quint64>::max)() - *first))
            {
                return false;
            }
            bound = *first + static_cast<quint64>(ticks);
            return true;
        }
        if (!IsFileTimeClock(clockKey))
        {
            return false; // QPC 没有墙上时间，只接受原始计数。
        }
        // 4) 带日期的本地时间。
        const QStringList dateFormats{QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz"), QStringLiteral("yyyy-MM-dd HH:mm:ss"),
            QStringLiteral("yyyy-MM-dd HH:mm")}; // 允许省略毫秒或秒。
        for (const auto& format : dateFormats)
        {
            const auto local = QDateTime::fromString(trimmed, format); // Qt 按本地时区解释。
            if (local.isValid())
            {
                bound = FileTimeOf(local);
                return bound.has_value();
            }
        }
        // 5) 只有时分秒：日期取本窗口最早事件所在的本地日期。
        const QStringList timeFormats{QStringLiteral("HH:mm:ss.zzz"), QStringLiteral("HH:mm:ss"), QStringLiteral("HH:mm")};
        const auto first = earliestClockValue(clockKey); // 提供日期的基准事件。
        const auto firstTime = first ? LocalTimeOf(*first) : QDateTime();
        for (const auto& format : timeFormats)
        {
            const auto time = QTime::fromString(trimmed, format); // 本地时分秒。
            if (time.isValid() && firstTime.isValid())
            {
                bound = FileTimeOf(QDateTime(firstTime.date(), time, firstTime.timeZone()));
                return bound.has_value();
            }
        }
        return false;
    }

    // 瀑布拖选后填入输入框：选择对应时钟，显示可读文字，并记住精确刻度。
    void OfflineSegmentOverview::setTimeDraft(const QString& clockKey, std::optional<quint64> low, std::optional<quint64> high)
    {
        const QSignalBlocker clockGuard(m_timeClock); // 手势与手工输入共用同一个时钟草稿入口。
        m_timeClock->setCurrentIndex(m_timeClock->findData(clockKey));
        m_exactStart = low;
        m_exactEnd = high;
        m_exactStartText = low ? formatTimeBound(clockKey, *low) : QString();
        m_exactEndText = high ? formatTimeBound(clockKey, *high) : QString();
        m_start->setText(m_exactStartText);
        m_end->setText(m_exactEndText);
    }

    // 判断输入框是否仍表示已应用的范围；是则“恢复实时”可以一并清空，否则保留用户未应用的草稿。
    bool OfflineSegmentOverview::timeDraftMatchesApplied() const
    {
        std::optional<quint64> start; // 起点输入框解析结果。
        std::optional<quint64> end; // 终点输入框解析结果。
        const auto key = m_timeKey.isEmpty() ? m_timeClock->currentData().toString() : m_timeKey; // 已应用范围所属时钟。
        if (!parseTimeBound(key, m_start->text(), true, start) || !parseTimeBound(key, m_end->text(), false, end))
        {
            return false;
        }
        return start == m_lower && end == m_upper;
    }
}
