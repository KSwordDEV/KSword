#include "LiveEtwCapture.h"
#include "SegmentEtwFilterProjection.h"
#include "../UI/AsyncOperation.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/CapturedProcessImage.h"

#include <QJsonDocument>
#include <QJsonObject>
#include <algorithm>
#include <iterator>
#include <objbase.h>

namespace ks::behavior_analysis
{
namespace
{
    constexpr std::size_t kProcessRows = 120; // 保留最近约两分钟的活动区间，不限采集时长。
    constexpr std::size_t kEtwRows = 4096 - kProcessRows; // 预览总预算与离线视图一致。
    constexpr quint64 kProcessIntervalMs = 1000; // 预设活动分析的最短区间。
    constexpr quint64 kArchiveIntervalMs = 5000; // 周期刷盘，也限制常驻的段创建频率。
    constexpr qsizetype kArchiveBatch = 256; // 单段最多含这些观察，收尾记录独立写入。
    constexpr qsizetype kArchiveQueue = 4096; // 慢磁盘不阻塞 ETW 回调；队列满显式计数。

    // 常驻采集仍使用共享投递门禁，但长时间等待不占用短任务的并发名额。
    struct PoolCapacityLease
    {
        QThreadPool* pool = QThreadPool::globalInstance(); // 与 AsyncOperation 的实际派发池一致。
        PoolCapacityLease() { pool->releaseThread(); }
        ~PoolCapacityLease() { pool->reserveThread(); }
    };

    // 把系统 FILETIME 作为无符号刻度读回，保持原始 100ns 精度。
    quint64 FileTicks(const FILETIME& value)
    {
        return (static_cast<quint64>(value.dwHighDateTime) << 32) | value.dwLowDateTime;
    }

    // 函数作用域内保留目标进程身份。析构只关闭自己的查询句柄。
    struct TargetHandle
    {
        HANDLE value = nullptr; // 仅查询和等待，不改变目标状态。
        ~TargetHandle()
        {
            if (value)
            {
                CloseHandle(value);
            }
        }
    };

    // 工作线程读到的累计计数，采样间以单调时间而不是系统 UTC 相减。
    struct ProcessCounters
    {
        quint64 tickMs = 0; // 读取完成时的单调毫秒。
        quint64 cpu100ns = 0; // 用户态及内核态累计 CPU 时间。
        std::optional<IO_COUNTERS> io; // 原生累计 I/O；读取失败保持未知。
    };

    // 从原进程句柄读取计数并复核创建时间，返回 Win32 错误或零。
    DWORD ReadCounters(HANDLE target, quint64 expectedCreation, ProcessCounters& counters)
    {
        FILETIME created{}, exited{}, kernel{}, user{}; // 进程身份和 CPU 计数。
        if (!GetProcessTimes(target, &created, &exited, &kernel, &user))
        {
            return GetLastError();
        }
        if (FileTicks(created) != expectedCreation)
        {
            return ERROR_INVALID_PARAMETER;
        }
        IO_COUNTERS io{}; // 与 CPU 同轮读取的累计 I/O。
        if (GetProcessIoCounters(target, &io))
        {
            counters.io = io;
        }
        counters.cpu100ns = FileTicks(kernel) + FileTicks(user);
        counters.tickMs = GetTickCount64();
        return ERROR_SUCCESS;
    }

    // 比较两个同实例快照。系统异常回退的计数不填成零。
    LiveProcessObservation AnalyzeInterval(quint64 creation, const ProcessCounters& prev, const ProcessCounters& next)
    {
        LiveProcessObservation result; // 界面显示的区间及证据。
        result.creationTime = creation;
        result.elapsedMs = next.tickMs - prev.tickMs;
        result.cpu100ns = next.cpu100ns - prev.cpu100ns;
        if (prev.io && next.io)
        {
            if (next.io->ReadTransferCount >= prev.io->ReadTransferCount)
            {
                result.readBytes = next.io->ReadTransferCount - prev.io->ReadTransferCount;
            }
            if (next.io->WriteTransferCount >= prev.io->WriteTransferCount)
            {
                result.writeBytes = next.io->WriteTransferCount - prev.io->WriteTransferCount;
            }
        }
        return result;
    }
}

LiveEtwCapture::LiveEtwCapture(LiveArchiveProject project, quint32 pid, QUuid provider)
    : m_pid(pid), m_provider(provider.isNull() ? QString() : provider.toString().toUpper()), m_project(std::move(project))
{
    // 无项目时只使用内存 UUID；正式项目登记后以磁盘采样身份为准。
    m_snapshot.projectId = m_project.projectId;
    m_snapshot.sampleId = QUuid::createUuid().toString(QUuid::WithoutBraces);
    m_snapshot.live = true;
    m_snapshot.end = SegmentEnd::Complete;
}

LiveEtwReceipt LiveEtwCapture::collect(const ks::ui::AsyncOperationToken& token)
{
    const PoolCapacityLease releaseCapacity; // 从实际执行线程释放共享池的计数名额，结束时成对恢复。
    // 打开指定对象并保留句柄，目标退出时结束采集，防止按同 PID 续采。
    const auto target = std::shared_ptr<TargetHandle>(new TargetHandle{
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, m_pid)}); // 回调保留同一实例句柄。
    FILETIME created{}, exited{}, kernel{}, user{}; // 只使用创建时间作为进程身份。
    if (!target->value || !GetProcessTimes(target->value, &created, &exited, &kernel, &user))
    {
        return {false, false, QStringLiteral("OpenProcess/GetProcessTimes: %1").arg(GetLastError())};
    }
    m_created = FileTicks(created);
    FILETIME start{}; // 回调会丢弃采样边界之前的事件。
    GetSystemTimePreciseAsFileTime(&start);
    m_started = FileTicks(start);
    if (WaitForSingleObject(target->value, 0) != WAIT_TIMEOUT)
    {
        return {false, false, QStringLiteral("WaitForSingleObject: %1").arg(ERROR_PROCESS_ABORTED)};
    }

    ProcessCounters previous; // 第一份成功读取的同实例基线。
    m_processError = ReadCounters(target->value, m_created, previous);
    if (m_processError != ERROR_SUCCESS)
    {
        return {false, false, QStringLiteral("GetProcessTimes: %1").arg(m_processError)};
    }
    // 原句柄已核验PID、创建时间和存活；只在本次启动查询一次映像，不在ETW回调逐条打开PID。
    if (!m_provider.isEmpty())
    {
        m_processImage = Ksword::BehaviorAnalysis::CaptureVerifiedProcessImage(target->value, m_pid, m_created);
    }

    if (token.isCanceled() || m_stop.load())
    {
        LiveEtwReceipt canceled; // 尚未启用来源，也没有待清退的原生会话。
        canceled.end = CaptureEnd::Requested;
        return canceled;
    }

    if (!m_project.manifest.isEmpty())
    {
        auto sample = m_writer.open(m_project, m_pid); // 目标资格核实后登记，返回提交身份。
        const std::lock_guard lock(m_mutex); // 只发布值，不在锁内做磁盘 I/O。
        if (!sample)
        {
            m_archive = m_writer.status();
            LiveEtwReceipt failed;
            failed.error = m_archive.error;
            failed.archive = m_archive;
            return failed;
        }
        m_snapshot.sampleId = sample->sample.id;
        m_registeredSample = std::move(sample);
        m_acceptArchive = true;
    }
    m_end = CaptureEnd::Requested;
    if (token.isCanceled() || m_stop.load())
    {
        return recover(); // 已登记的采样需要独立的真实结束记录。
    }
    if (!m_provider.isEmpty())
    {
        m_behavior.emplace(); // 仅原采集worker加载本次固定规则，不占用ETW回调或UI线程。
    }
    m_collecting.store(true);
    m_ready.store(true);
    // 同一次启动可启用明确选择的辅助来源。独立报告 ETW 失败。
    if (!m_provider.isEmpty())
    {
        GUID guid{}; // 由已校验的 QUuid 生成的标准 ETW provider 身份。
        const auto provider = m_provider.toStdWString(); // Windows 使用的原生字符串。
        if (CLSIDFromString(provider.c_str(), &guid) == S_OK)
        {
            ks::r3::monitor::EtwFilterState filter; // 冻结本次采集选择。
            filter.processId = m_pid;
            filter.minimumLevel = 5;
            filter.providers = {{provider, guid, true, 5, 0}};
            m_controller.setRawEventCallback([this, target](const ks::r3::monitor::EtwEvent& event, const EVENT_RECORD& record) {
                FILETIME through{}; // 先取寿命水位再检查原句柄，不将未来时间事件归给当前实例。
                GetSystemTimePreciseAsFileTime(&through);
                const auto wait = WaitForSingleObject(target->value, 0); // 原句柄是否仍指向活目标。
                if (wait == WAIT_TIMEOUT && event.timestamp <= FileTicks(through))
                {
                    append(event, record);
                }
                else if (wait == WAIT_OBJECT_0)
                {
                    FILETIME created{}, exited{}, kernel{}, user{}; // 排空期间只接收旧实例的时段。
                    if (GetProcessTimes(target->value, &created, &exited, &kernel, &user) &&
                        FileTicks(created) == m_created && event.timestamp < FileTicks(exited))
                    {
                        append(event, record);
                    }
                }
            });
            (void)m_controller.start(filter);
        }
    }
    quint64 lastArchive = GetTickCount64(); // 单调节拍，档案写入不会以预览容量为界。
    while (!token.isCanceled() && !m_stop.load())
    {
        const auto wait = WaitForSingleObject(target->value, 100); // 目标退出立即唤醒，停止请求最多等待一个周期。
        if (wait != WAIT_TIMEOUT)
        {
            m_end = wait == WAIT_OBJECT_0 ? CaptureEnd::TargetExited : CaptureEnd::ProcessError;
            m_processError = wait == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS;
            break;
        }
        const auto now = GetTickCount64(); // 同轮使用一份时间判断值。
        if (now - lastArchive >= kArchiveIntervalMs)
        {
            flushArchive(false);
            lastArchive = now;
        }
        if (now - previous.tickMs < kProcessIntervalMs)
        {
            publishPreview(); // ETW可独立更新，不等下一次进程活动区间，也不重算已有原行。
            continue;
        }
        ProcessCounters current; // 同一进程实例的下一份累计计数。
        m_processError = ReadCounters(target->value, m_created, current);
        if (m_processError != ERROR_SUCCESS || current.cpu100ns < previous.cpu100ns)
        {
            if (m_processError == ERROR_SUCCESS)
            {
                m_processError = ERROR_INVALID_DATA;
            }
            m_end = CaptureEnd::ProcessError;
            break;
        }
        appendProcess(AnalyzeInterval(m_created, previous, current));
        previous = current;
        publishPreview(); // 合并本轮两个来源的最终窗口后只发布一次行为结果。
    }
    // 冻结终态前完成真正的 STOP、消费排空与句柄关闭。
    return recover(); // 快速退出也要保存已消费的真实记录。
}

// 用与实时 ETW 相同的行序号和时间域发布一个真实计数区间。
void LiveEtwCapture::appendProcess(const LiveProcessObservation& observation)
{
    const std::lock_guard lock(m_mutex); // 序号与 ETW 消费回调共享。
    SegmentRow row; // 预设分析记录无 ETW 原始报头和归档偏移。
    row.pid = m_pid;
    row.liveProcess = observation;
    LARGE_INTEGER qpc{}; // 区间提交时使用同一个本机接收时钟。
    if (QueryPerformanceCounter(&qpc))
    {
        row.receiveQpc = static_cast<quint64>(qpc.QuadPart);
    }
    appendRow(std::move(row), m_processRows, kProcessRows);
}

void LiveEtwCapture::append(const ks::r3::monitor::EtwEvent& event, const EVENT_RECORD& record)
{
    // 相关 PID 只表示记录上下文。核对退出时间，排除新实例的迟到报头。
    if (event.processId != m_pid || event.timestamp < m_created || event.timestamp < m_started ||
        QString::fromStdWString(event.providerText).compare(m_provider, Qt::CaseInsensitive) != 0)
    {
        return;
    }
    const std::lock_guard lock(m_mutex); // 写入和快照发布不能交叉修改列表。
    LARGE_INTEGER qpc{}; // 本端收到事件时的单调时钟。
    SegmentRow row; // 同一总览模型中的直接来源行。
    if (QueryPerformanceCounter(&qpc))
    {
        row.receiveQpc = static_cast<quint64>(qpc.QuadPart);
    }
    row.pid = event.processId;
    row.tid = event.threadId;
    auto namedEvent = event; // 保留同次payload字段，仅追加可信报头名称；后续筛选使用这一冻结副本。
    if (m_processImage)
    {
        row.processName = QString::fromUtf8(m_processImage->name.data(),
            static_cast<qsizetype>(m_processImage->name.size()));
        row.processCreationFileTime = m_created; // 只来自原句柄及本回调已经通过的实例寿命窗口。
        namedEvent.filterFields.insert_or_assign("header_process_name", row.processName.toStdWString());
        namedEvent.filterFields.insert_or_assign("header_process_creation", std::to_wstring(m_created));
        const auto target = namedEvent.filterFields.find("target_pid"); // 不把报头名称借给明确不同的payload目标。
        if (target == namedEvent.filterFields.end() || target->second == std::to_wstring(m_pid))
        {
            namedEvent.filterFields.emplace("process_name", row.processName.toStdWString());
        }
    }
    else
    {
        const auto name = event.filterFields.find("process_name"); // 只有同条payload解码名称时，不赋予创建代次。
        if (name != event.filterFields.end())
        {
            const auto text = QString::fromStdWString(name->second).toUtf8().toStdString(); // 原payload已解码文本。
            if (!text.empty() && text.size() <= 1024 && text.find('\0') == std::string::npos &&
                Ksword::Evidence::WriteJson(Ksword::Evidence::JsonValue::makeString(text)).size() <= 1100)
            {
                row.processName = QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size()));
            }
        }
    }
    row.liveEtw = LiveEtwHeader{m_provider, event.timestamp, event.eventId, event.version, event.opcode};
    row.archivedEtw.emplace(); // 实时行使用同一可消费详情字段，不改变原采集来源身份。
    row.archivedEtw->originalBytes = record.UserDataLength;
    row.archivedEtw->storedBytes = record.UserData && record.UserDataLength
        ? record.UserDataLength : 0;
    row.archivedEtw->malformed = record.UserDataLength != 0 && !record.UserData;
    row.archivedEtw->filterProjection = SegmentEtwFilterProjection::FromRecord(record, namedEvent); // 同次字段及已采报头名称。
    appendRow(std::move(row), m_etwRows, kEtwRows);
}

// 滚动淘汰只影响未来的视图快照；序号不复用，也不改变当前采集状态。
void LiveEtwCapture::appendRow(SegmentRow row, std::deque<SegmentRow>& window, std::size_t limit)
{
    row.sequence = ++m_snapshot.liveRevision;
    row.liveSourceSequence = row.sequence; // 与原writer写入liveSequence同源；段号仍为0，未冒充已提交坐标。
    if (m_acceptArchive)
    {
        if (m_archiveQueue.size() < kArchiveQueue)
        {
            m_archiveQueue.append(row);
        }
        else
        {
            ++m_archive.dropped;
        }
    }
    window.push_back(std::move(row));
    // 完整信息流开启时预览窗口不淘汰；归档队列的上限和计数在上面照旧，采集本身不受影响。
    // 关闭后超出上限的旧行由 worker 的 trimPreviewWindows 一次裁回，回调线程里每次最多淘汰一行。
    if (!m_fullStream.load(std::memory_order_relaxed) && window.size() > limit)
    {
        window.pop_front();
        ++m_evicted;
    }
}

// 关闭完整信息流后裁回原窗口：锁内交换出整个窗口，只把最近 limit 行移回；移出的旧行随本地容器在锁外释放。
bool LiveEtwCapture::trimPreviewWindows()
{
    if (m_fullStream.load())
    {
        return false; // 完整信息流开启中，不裁剪。
    }
    std::deque<SegmentRow> releasedProcess; // 从进程活动窗口交换出来的行，函数返回时在锁外释放。
    std::deque<SegmentRow> releasedEtw; // 从 ETW 窗口交换出来的行，函数返回时在锁外释放。
    {
        const std::lock_guard lock(m_mutex); // 与回调线程的追加串行；锁内只做交换和有界移动。
        // 把 window 裁到最近 limit 行：超出的旧行留在 released 里，计入预览淘汰数。
        const auto trim = [this](std::deque<SegmentRow>& window, std::size_t limit, std::deque<SegmentRow>& released)
        {
            if (window.size() <= limit)
            {
                return;
            }
            released.swap(window); // O(1)：整个窗口转到本地容器。
            const auto keepFrom = released.size() - limit; // 要保留的最近 limit 行的起点。
            for (auto it = released.begin() + static_cast<std::ptrdiff_t>(keepFrom); it != released.end(); ++it)
            {
                window.push_back(std::move(*it)); // 最多移动 limit 行。
            }
            m_evicted += static_cast<quint64>(keepFrom);
        };
        trim(m_processRows, kProcessRows, releasedProcess);
        trim(m_etwRows, kEtwRows, releasedEtw);
    }
    return !releasedProcess.empty() || !releasedEtw.empty();
}

// 从 GUI 回读归档状态值，互斥只覆盖短的队列交换和回执发布。
LiveArchiveStatus LiveEtwCapture::archiveStatus() const
{
    const std::lock_guard lock(m_mutex); // 读取已发布状态。
    return m_archive;
}

// 给目录刷新和工具条返回同一份冻结的采样身份。未登记时返回空值。
std::optional<SampleRequest> LiveEtwCapture::registeredSample() const
{
    const std::lock_guard lock(m_mutex); // 采样身份冻结后的本地副本。
    return m_registeredSample;
}

// 只回读当前采样 ID，供工具条区分临时窗口和其他采样的旧结果。
QString LiveEtwCapture::sampleId() const
{
    const std::lock_guard lock(m_mutex); // 与项目登记时的身份切换串行。
    return m_snapshot.sampleId;
}

// 收尾先排空已接纳的观察，只有原生停止成功后才写最终记录。
void LiveEtwCapture::flushArchive(bool final)
{
    QList<SegmentRow> pending; // 此次交给磁盘线程的冻结队列。
    quint64 dropped = 0; // 完成时实际归档队列丢失数。
    quint64 observed = 0; // 全程实际接纳的预览观测数。
    {
        const std::lock_guard lock(m_mutex); // 交换队列后立即放开供消费者继续入队。
        if (!m_acceptArchive)
        {
            return;
        }
        pending.swap(m_archiveQueue);
        dropped = m_archive.dropped;
        observed = m_snapshot.liveRevision;
        if (final)
        {
            m_acceptArchive = false;
        }
    }

    qsizetype next = 0; // 已确认的本批前缀；失败批次不纳入已确认。
    while (next < pending.size())
    {
        const auto size = (std::min)(kArchiveBatch, pending.size() - next); // 有界段正文。
        if (!m_writer.write(pending.mid(next, size)))
        {
            break;
        }
        next += size;
    }
    if (final && next == pending.size() && m_writer.status().error.isEmpty())
    {
        const auto native = m_controller.evidence(); // 终态只使用实际清退回执。
        const auto reason = m_end == CaptureEnd::TargetExited ? QStringLiteral("target-exited")
            : m_end == CaptureEnd::ProcessError ? QStringLiteral("process-error") : QStringLiteral("requested");
        const auto end = QJsonDocument(QJsonObject{{QStringLiteral("kind"), QStringLiteral("qt-live-end-v1")},
            {QStringLiteral("reason"), reason}, {QStringLiteral("observed"), QString::number(observed)},
            {QStringLiteral("headerPid"), QString::number(m_pid)},
            {QStringLiteral("creationFileTime"), QString::number(m_created)},
            {QStringLiteral("provider"), m_provider.isEmpty() ? QJsonValue(QJsonValue::Null) : QJsonValue(m_provider)},
            {QStringLiteral("archiveQueueDropped"), QString::number(dropped)},
            {QStringLiteral("nativeTailUnconfirmed"), native.tailDeliveryUnconfirmed},
            {QStringLiteral("eventsLost"), native.statisticsKnown ? QJsonValue(QString::number(native.eventsLost)) : QJsonValue(QJsonValue::Null)}})
            .toJson(QJsonDocument::Compact).toStdString(); // 用正式封装写入终态元数据。
        m_writer.write({}, end);
    }
    const auto& written = m_writer.status(); // 工作线程实际刷盘并回读的前缀。
    const bool failed = !written.error.isEmpty(); // 失败后不跳写破损段之后的文件。
    if (final || failed)
    {
        m_writer.close();
    }
    const std::lock_guard lock(m_mutex); // 向界面发布，保留同时增加的丢失数。
    m_archive.verifiedSegments = written.verifiedSegments;
    m_archive.finished = written.finished;
    m_archive.error = written.error;
    if (failed)
    {
        m_archive.dropped += static_cast<quint64>(pending.size() - next + m_archiveQueue.size());
        m_archiveQueue.clear();
        m_acceptArchive = false;
    }
}

EtwCoverage LiveEtwCapture::coverage() const
{
    if (m_provider.isEmpty())
    {
        return EtwCoverage::Disabled;
    }
    // 结合控制器及消费者的状态，区分启动中、真正可用及失败。
    const auto state = m_controller.evidence(); // Windows 分阶段回执。
    if ((state.startAttempted && state.startStatus != ERROR_SUCCESS) || state.threadStartFailed ||
        (state.openAttempted && state.openStatus != ERROR_SUCCESS) || state.callbackFailed || state.processCompleted ||
        (!state.providers.empty() && state.providers.front().status != ERROR_SUCCESS))
    {
        return EtwCoverage::Unavailable;
    }
    return state.processAttempted ? EtwCoverage::Active : EtwCoverage::Starting;
}

// 仅原worker调用：在锁内冻结窗口，锁外求值，最后原子发布完整快照。
// 完整信息流：窗口不再有上限，锁内只复制上次发布之后的新行，和上次发布的行在锁外拼接，不在锁内整份复制；
// 同时按上次组装耗时节流（至少 100 毫秒、约为耗时的 4 倍），避免 worker 长时间停在组装预览上而耽误刷盘。
void LiveEtwCapture::publishPreview(bool final)
{
    const bool trimmed = trimPreviewWindows(); // 关闭完整信息流后先裁回原窗口，裁过就必须重新发布。
    const bool fullStream = m_fullStream.load(); // 本轮按哪种方式组装。
    const auto startedMs = GetTickCount64(); // 本轮开始的单调毫秒，用于节流与耗时统计。
    if (fullStream && !final && startedMs < m_nextFullPublishMs)
    {
        return; // 完整信息流下未到下一次发布时间；收尾时不受限制。
    }
    SegmentSnapshot snapshot; // 本轮唯一最终行窗口，规则运行期间允许回调继续接纳新记录。
    QList<SegmentRow> publishedRows; // 完整信息流：上次发布的行（与已发布预览共享数据，不在锁内复制）。
    QList<SegmentRow> freshProcess; // 完整信息流：进程活动窗口里上次发布之后的新行。
    QList<SegmentRow> freshEtw; // 完整信息流：ETW 窗口里上次发布之后的新行。
    bool incremental = false; // 本轮是否只拼接新行。
    quint64 evicted = 0; // 组装时的预览淘汰累计数。
    {
        const std::lock_guard lock(m_mutex); // 合并两个来源时固定同一采样及接纳修订。
        if (!m_ready.load() || (!trimmed && m_preview && m_preview->liveRevision == m_snapshot.liveRevision))
        {
            return; // 没有新行且没有裁剪时不组装窗口、不重跑规则。
        }
        snapshot = m_snapshot;
        evicted = m_evicted;
        // 只在上次也是完整信息流组装、同一采样、期间没有任何淘汰时拼接，否则按窗口整份重组。
        incremental = fullStream && !trimmed && m_preview && m_preview->fullStream &&
            m_preview->sampleId == m_snapshot.sampleId && m_evicted == m_publishedEvicted;
        if (incremental)
        {
            publishedRows = m_preview->rows; // 隐式共享，O(1)。
            // 两个窗口都按序号递增追加，新行都在尾部：从尾部向前找到第一条已发布的行。
            const auto collectTail = [this](const std::deque<SegmentRow>& window, QList<SegmentRow>& out)
            {
                auto first = window.cend(); // 新行段的起点。
                while (first != window.cbegin() && std::prev(first)->sequence > m_publishedSequence)
                {
                    --first;
                }
                for (auto it = first; it != window.cend(); ++it)
                {
                    out.append(*it);
                }
            };
            collectTail(m_processRows, freshProcess);
            collectTail(m_etwRows, freshEtw);
        }
        else
        {
            snapshot.rows.reserve(static_cast<qsizetype>(m_processRows.size() + m_etwRows.size()));
            std::merge(m_processRows.cbegin(), m_processRows.cend(), m_etwRows.cbegin(), m_etwRows.cend(),
                std::back_inserter(snapshot.rows), [](const SegmentRow& left, const SegmentRow& right) {
                    return left.sequence < right.sequence;
                });
        }
    }
    if (incremental)
    {
        // 锁外拼接：新行序号都大于已发布行，按序号合并两路新行后接在末尾，整体仍按序号排列。
        snapshot.rows = std::move(publishedRows);
        snapshot.rows.reserve(snapshot.rows.size() + freshProcess.size() + freshEtw.size());
        std::merge(freshProcess.cbegin(), freshProcess.cend(), freshEtw.cbegin(), freshEtw.cend(),
            std::back_inserter(snapshot.rows), [](const SegmentRow& left, const SegmentRow& right) {
                return left.sequence < right.sequence;
            });
    }
    snapshot.fullStream = fullStream; // 界面据此判断能否只插入新行。
    if (m_behavior)
    {
        m_behavior->project(snapshot, [] { return false; }); // 有界窗口包括停止时已排空尾部，不丢取消后的真实末行。
    }
    m_publishedSequence = snapshot.rows.isEmpty() ? 0 : snapshot.rows.constLast().sequence;
    m_publishedEvicted = evicted;
    if (fullStream)
    {
        const auto spentMs = GetTickCount64() - startedMs; // 本轮组装与规则求值耗时。
        m_nextFullPublishMs = GetTickCount64() + (std::max)(static_cast<quint64>(100), spentMs * 4);
    }
    const std::lock_guard lock(m_mutex); // 行、命中、诊断和规则身份在同一次发布中交给UI。
    m_preview = std::move(snapshot);
}

// GUI只复制worker已发布结果；不合并行、不读profile、不逐行求值。
// displayedRows：界面当前行数，小于 0 表示不比较；修订相同而行数不同（裁回窗口）时仍返回新投影。
std::optional<SegmentSnapshot> LiveEtwCapture::preview(const QString& displayedSample, quint64 displayedRevision,
    bool keepExistingEvidence, qsizetype displayedRows) const
{
    const std::lock_guard lock(m_mutex); // 快照拥有字段及命中，回调缓冲不泄漏到UI。
    if (!m_preview || (keepExistingEvidence && !m_preview->liveRevision) ||
        (displayedSample == m_preview->sampleId && displayedRevision == m_preview->liveRevision &&
            (displayedRows < 0 || displayedRows == m_preview->rows.size())))
    {
        return std::nullopt;
    }
    return m_preview;
}

LiveEtwReceipt LiveEtwCapture::recover()
{
    const bool stopped = m_controller.stopChecked(); // 原生所有者负责清退同一会话。
    flushArchive(stopped);
    publishPreview(true); // STOP消费排空后冻结最终窗口，保持live身份及未提交的零段号；收尾不受完整信息流节流限制。
    m_collecting.store(false);
    return receipt(stopped);
}

LiveEtwReceipt LiveEtwCapture::receipt(bool stopped) const
{
    const auto state = m_controller.evidence(); // 真实 provider、消费与收尾回执。
    LiveEtwReceipt result; // 由工作线程一次性发布给总览。
    result.ready = m_ready.load();
    result.processError = m_processError;
    result.end = m_end;
    result.recovery = !stopped;
    if (state.statisticsKnown)
    {
        result.loss = state.eventsLost;
    }
    if (!m_provider.isEmpty() && (!state.startSucceeded || state.threadStartFailed || !state.processAttempted ||
        state.callbackFailed || !stopped || state.tailDeliveryUnconfirmed ||
        (!state.providers.empty() && state.providers.front().status != ERROR_SUCCESS) ||
        (state.processCompleted && state.processStatus != ERROR_SUCCESS && state.processStatus != ERROR_CANCELLED)))
    {
        // stopChecked 会更新普通状态，原生错误从结构回执读取。
        const auto provider = state.providers.empty() ? ERROR_SUCCESS : state.providers.front().status;
        const auto stopError = state.stopStatuses.empty() ? ERROR_SUCCESS : state.stopStatuses.back();
        result.etwIssue = QStringLiteral("StartTrace=%1, EnableTrace=%2, OpenTrace=%3, ProcessTrace=%4, Stop=%5, CloseTrace=%6")
            .arg(state.startStatus).arg(provider).arg(state.openStatus).arg(state.processStatus)
            .arg(stopError).arg(state.closeStatus);
        if (!stopped)
        {
            result.error = result.etwIssue;
        }
    }
    const std::lock_guard lock(m_mutex); // 同时返回最终的行预算回执。
    result.evicted = m_evicted;
    result.hasRows = m_snapshot.liveRevision != 0;
    result.archive = m_archive;
    return result;
}
}
