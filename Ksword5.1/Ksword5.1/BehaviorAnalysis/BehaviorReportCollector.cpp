#include "../Framework.h"
#include "BehaviorReportCollector.h"
#include "BehaviorReportFileFacts.h"
#include "BehaviorReportFiles.h"
#include "BehaviorReportIoc.h"
#include "BehaviorReportPackets.h"
#include "BehaviorReportScreenshots.h"
#include "BehaviorReportRefine.h"
#include "BehaviorReportSignatures.h"
#include "BehaviorReportStory.h"

#include <algorithm>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <tuple>

// ============================================================
// BehaviorReportCollector.cpp
// 作用：后台读取一个采样并汇总成 ReportData。
// 数据流：
//   1) 打开项目清单取项目标题与采样环境；
//   2) ReadOfflineSegment（总览投影，最近窗口）+ 旁路观察者逐行汇总 IOC、行为、时间线；
//   3) 规则命中取总览投影的命中（含全采样每路最近 1024 条命中行），不够时继续读更早的命中页；
//   4) 进程树来自全采样进程映像表；跨进程与同进程操作由旁路观察者逐行按原请求的目标实例区分；
//   5) 目标映像只在本地盘符路径时现算 SHA-256 与签名；
//   6) 最后合并同一路径的不同写法、生成行为要点。
// 读取没有完整结束时，旁路观察者提交的内容全部丢弃，IOC 改用快照里的记录并标注范围。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    namespace json = Ksword::Evidence;
    using Lane = Ksword::BehaviorAnalysis::ProjectEvidenceLane;
    using AnchorKey = std::tuple<int, quint64, quint64>;

    // kMaxEarlierHitPages：为补齐命中额外读取的最多页数（每页约 1024 条命中/通道，每页都要完整核验一次）。
    constexpr quint64 kMaxEarlierHitPages = 8;

    // ParseObject：把计划或回执原文解析成 JSON 对象；空串或解析失败返回 Null。
    json::JsonValue ParseObject(const QString& text)
    {
        if (text.isEmpty())
        {
            return {};
        }
        const auto utf8 = text.toUtf8(); // UTF-8 原文。
        auto parsed = json::ParseJson(std::string_view(utf8.constData(), static_cast<std::size_t>(utf8.size())),
            json::UntrustedJsonLimits()); // 解析结果。
        return parsed.ok() && parsed.value.asObject() ? parsed.value : json::JsonValue();
    }

    // U64：读取对象的无符号整数成员（接受数字或十进制字符串）。
    std::optional<quint64> U64(const json::JsonValue& object, std::string_view key)
    {
        const auto* field = object.find(key); // 成员。
        std::uint64_t value = 0; // 数值。
        if (field && field->tryGetU64(value))
        {
            return static_cast<quint64>(value);
        }
        return std::nullopt;
    }

    // Bool：读取对象的布尔成员，缺失返回 nullopt。
    std::optional<bool> Bool(const json::JsonValue& object, std::string_view key)
    {
        const auto* field = object.find(key); // 成员。
        bool value = false; // 布尔值。
        if (field && field->tryGetBool(value))
        {
            return value;
        }
        return std::nullopt;
    }

    // Pid32：64 位 PID 转 32 位，越界返回 0。
    quint32 Pid32(quint64 pid)
    {
        return pid <= (std::numeric_limits<quint32>::max)() ? static_cast<quint32>(pid) : 0;
    }

    // EventLess：命中按时间排序（FILETIME 在前，其次同一 QPC 身份，最后时间未知按原顺序）。
    bool EventLess(const ReportEventRef& left, const ReportEventRef& right)
    {
        const auto rank = [](const ReportEventRef& event)
        {
            if (event.clock.key == QLatin1String("filetime"))
            {
                return std::make_tuple(0, QString(), event.clock.value);
            }
            if (!event.clock.key.isEmpty())
            {
                return std::make_tuple(1, event.clock.key, event.clock.value);
            }
            return std::make_tuple(2, QString(), quint64(0));
        };
        return rank(left) < rank(right);
    }

    // FillIdentity：报告身份来自冻结的请求（不读当前目录状态）。
    void FillIdentity(const ReportRequest& request, ReportIdentity& identity)
    {
        const auto& sample = request.sample.sample; // 目录行。
        identity.projectId = request.sample.projectId;
        identity.projectTitle = request.projectTitle;
        identity.manifestPath = request.sample.manifestPath;
        identity.sampleId = sample.id;
        identity.sampleTitle = sample.title;
        identity.sampleCreatedUtc = sample.createdUtc;
        identity.sampleDescriptionHash = sample.descriptionHash;
        identity.sampleRevisionId = sample.revisionId;
        identity.sampleSnapshotId = sample.snapshotId;
        identity.sampleNotes = sample.notes;
        identity.generatedUtc = ReportCurrentFiletime();
    }

    // ReadProjectContext：只读打开项目，补项目标题（请求里为空时）与采样登记时的环境标识。
    void ReadProjectContext(const ReportRequest& request, ReportData& data)
    {
        namespace project = Ksword::BehaviorAnalysis;
        project::ProjectDocument document; // 只读项目句柄。
        auto status = document.Open(request.sample.manifestPath.toStdWString(), project::ProjectAccess::ReadOnly); // 打开结果。
        if (status && document.Info() && data.identity.projectTitle.isEmpty())
        {
            data.identity.projectTitle = QString::fromStdString(document.Info()->settings.title);
        }
        project::SampleRecord record; // 采样登记记录。
        if (status)
        {
            status = document.ReadSample(request.sample.sample.id.toStdString(), record);
        }
        if (status && record.samplingEnvironment)
        {
            data.identity.machineId = QString::fromStdString(record.samplingEnvironment->machineId);
            data.identity.bootId = QString::fromStdString(record.samplingEnvironment->bootId);
        }
        data.coverage.projectReadFailed = !status;
    }

    // FillCoverage：把快照的读取结果、各通道行数、规则身份写进覆盖范围。
    void FillCoverage(const SegmentSnapshot& snapshot, ReportCoverage& coverage)
    {
        coverage.end = snapshot.end;
        coverage.osError = snapshot.osError;
        coverage.lastVerifiedOrdinal = snapshot.lastVerifiedOrdinal;
        coverage.failedOrdinal = snapshot.failedOrdinal;
        coverage.mixed = snapshot.mixed;
        coverage.network = snapshot.networkReadback;
        coverage.lanes.clear();
        for (const auto& [lane, rows] : snapshot.windowRowCounts)
        {
            ReportLaneCount count; // 一条通道。
            count.lane = lane;
            count.rows = rows;
            coverage.lanes.push_back(count);
        }
        const bool api = snapshot.hasArchivedApi || snapshot.apiArchiveSource.has_value() || !snapshot.apiPlanJson.isEmpty(); // 主通道是 API。
        const bool etw = !snapshot.etwPlanJson.isEmpty() || snapshot.hasArchivedEtw; // 主通道是 ETW。
        coverage.primaryLaneKind = api ? QStringLiteral("api") : etw ? QStringLiteral("etw") : QStringLiteral("primary");
        coverage.verifiedRows = snapshot.verifiedRows;
        coverage.verifiedApiClueRows = snapshot.verifiedApiClueRows;
        coverage.behaviorState = snapshot.behavior.state;
        coverage.behaviorError = snapshot.behavior.error;
        coverage.historyError = snapshot.behaviorHistory.error;
        coverage.replayPresetSet = snapshot.behavior.presetSet;
        coverage.replaySourceSha256 = snapshot.behavior.sourceSha256;
        coverage.replayDisabledRules = snapshot.behavior.disabledRules;
        coverage.replayDisabledSources = snapshot.behavior.disabledSources;
        coverage.replayDisabledRuleCount = snapshot.behavior.disabledRuleCount;
        coverage.recordedPresetSet = snapshot.recordedRulePresetSet;
        coverage.recordedSourceSha256 = snapshot.recordedRuleSourceSha256;
        coverage.eligibleRows = snapshot.behaviorHistory.eligibleRows;
        coverage.qtArchiveDropped = snapshot.qtArchiveDropped;
        coverage.captureIntegrityJson = snapshot.apiCaptureIntegrityJson;
        coverage.fileArtifactError = snapshot.fileArtifactError;
        coverage.fileArtifacts = static_cast<quint64>(snapshot.fileArtifacts.size());
        coverage.hasCallbackBatch = snapshot.callbackBatch.has_value();
    }

    // FillCapture：监控方式、计划时长、开始/结束时间与目标退出信息。
    void FillCapture(const SegmentSnapshot& snapshot, const ReportRequest& request, const json::JsonValue& apiPlan,
        const json::JsonValue& etwPlan, const json::JsonValue& startup, quint64 firstRowUtc, ReportCapture& capture)
    {
        capture.apiPlanJson = snapshot.apiPlanJson;
        capture.etwPlanJson = snapshot.etwPlanJson;
        capture.startupJson = snapshot.apiStartupJson;
        capture.processExitJson = snapshot.apiProcessExitJson;
        capture.terminationJson = snapshot.apiTerminationJson;
        // 1) 方式：API 计划 → ETW 计划 → 快照来源 → 回调批次。
        if (apiPlan.asObject())
        {
            const auto source = ReportMetadataText(apiPlan, "archiveSource"); // 归档来源。
            const auto mode = ReportMetadataText(apiPlan, "captureMode"); // 采集方式。
            if (source == QLatin1String("cooperative-pipe"))
            {
                capture.methodKey = mode == QLatin1String("explicit-r3-attachment")
                    ? QStringLiteral("api-attach") : QStringLiteral("api-cooperative");
            }
            else
            {
                capture.methodKey = QStringLiteral("api-jsonl-follow");
            }
            capture.multiProcess = Bool(apiPlan, "multiProcessApi").value_or(false);
            capture.mixedEtw = Bool(apiPlan, "mixedEtw").value_or(false);
            capture.requestedDurationMs = U64(apiPlan, "durationMs");
        }
        else if (etwPlan.asObject())
        {
            capture.methodKey = ReportMetadataText(etwPlan, "etwProfile").isEmpty()
                ? QStringLiteral("etw-only") : QStringLiteral("etw-kernel");
            capture.requestedDurationMs = U64(etwPlan, "durationMs");
        }
        else if (snapshot.apiArchiveSource)
        {
            capture.methodKey = *snapshot.apiArchiveSource == Ksword::Evidence::ApiMonitorArchiveSource::CooperativePipe
                ? QStringLiteral("api-cooperative") : QStringLiteral("api-jsonl-import");
        }
        else if (snapshot.callbackBatch)
        {
            capture.methodKey = QStringLiteral("callback");
        }
        else
        {
            capture.methodKey = QStringLiteral("unknown");
        }
        capture.mixedEtw = capture.mixedEtw || snapshot.mixed.has_value();
        capture.network = snapshot.networkReadback.has_value();

        // 2) 首末事件：全采样活动时间桶（FILETIME），没有时用逐行统计。
        const auto activity = snapshot.activity.constFind(QStringLiteral("filetime")); // 墙上时间活动。
        if (activity != snapshot.activity.constEnd() && activity->maximum != 0)
        {
            capture.firstEventUtc = activity->minimum;
            capture.lastEventUtc = activity->maximum;
        }
        else
        {
            capture.firstEventUtc = firstRowUtc;
        }
        // 3) 开始时间：启动回执 → 第一条事件 → 采样创建时间。
        if (const auto utc = U64(startup, "utc100ns"); utc && *utc != 0)
        {
            capture.startUtc = *utc;
            capture.startSource = QStringLiteral("startup");
        }
        else if (capture.firstEventUtc != 0)
        {
            capture.startUtc = capture.firstEventUtc;
            capture.startSource = QStringLiteral("first-event");
        }
        else if (request.sample.sample.createdUtc != 0)
        {
            capture.startUtc = request.sample.sample.createdUtc;
            capture.startSource = QStringLiteral("sample-created");
        }
        else
        {
            capture.startSource = QStringLiteral("none");
        }
        // 4) 目标退出：终段回执；状态键 HTML 与 JSON 共用（没有回执时为 unknown，不写成“仍在运行”）。
        const auto exitReceipt = ParseObject(snapshot.apiProcessExitJson); // 退出回执。
        capture.targetExited = Bool(exitReceipt, "exited");
        capture.exitCode = U64(exitReceipt, "exitCode");
        capture.targetState = !capture.targetExited ? QStringLiteral("unknown")
            : *capture.targetExited ? QStringLiteral("exited") : QStringLiteral("running");
    }

    // FindImage：在进程映像表里找实例的映像；creation 为 0 时只在该 PID 唯一时返回。
    const Ksword::Evidence::CapturedProcessImage* FindImage(const SegmentProcessImages& images, quint32 pid, quint64 creation)
    {
        if (creation != 0)
        {
            const auto exact = images.find({pid, creation}); // 精确实例。
            return exact != images.end() && exact->second.image ? &*exact->second.image : nullptr;
        }
        const Ksword::Evidence::CapturedProcessImage* found = nullptr; // 唯一匹配。
        for (const auto& [instance, entry] : images)
        {
            if (instance.first != pid || !entry.image)
            {
                continue;
            }
            if (found)
            {
                return nullptr;
            }
            found = &*entry.image;
        }
        return found;
    }

    // DetailsFrom：归档的进程详情转成报告字段；没有详情时返回 known 为 false 的空值。
    ReportProcessDetails DetailsFrom(const Ksword::Evidence::CapturedProcessDetailsPtr& source)
    {
        ReportProcessDetails details; // 报告字段。
        if (!source)
        {
            return details;
        }
        details.known = true;
        details.commandLineKnown = source->commandLine.has_value();
        details.commandLine = QString::fromStdString(source->commandLine.value_or(std::string()));
        details.commandLineTruncated = source->commandLineTruncated;
        details.parentPid = source->parentPid;
        details.parentCreation = source->parentCreation;
        details.parentImagePath = QString::fromStdString(source->parentImagePath);
        details.user = QString::fromStdString(source->user.empty() ? source->userSid : source->user); // 名称查不到时用 SID。
        details.integrity = QString::fromStdString(source->integrity);
        details.elevated = source->elevated;
        details.sessionId = source->sessionId;
        details.architecture = QString::fromStdString(source->architecture);
        return details;
    }

    // FillTarget：目标来自 API 计划 → ETW 计划 → 启动回执 → 进程树最早的根。
    void FillTarget(const SegmentSnapshot& snapshot, const json::JsonValue& apiPlan, const json::JsonValue& etwPlan,
        const json::JsonValue& startup, ReportTarget& target)
    {
        target.source = QStringLiteral("none");
        // 1) API 计划：processImage；合作管道时 readerPid 就是目标。
        if (apiPlan.asObject())
        {
            const auto* image = apiPlan.find("processImage"); // 计划里的目标映像。
            if (image && image->asObject() && U64(*image, "pid").value_or(0) != 0)
            {
                target.pid = Pid32(U64(*image, "pid").value_or(0));
                target.creation = U64(*image, "creationFileTime").value_or(0);
                target.imagePath = ReportMetadataText(*image, "imagePath");
                target.details = DetailsFrom(Ksword::Evidence::ReadCapturedProcessDetails(image->find("details")));
                target.source = QStringLiteral("api-plan");
            }
            else if (ReportMetadataText(apiPlan, "archiveSource") == QLatin1String("cooperative-pipe")
                && U64(apiPlan, "readerPid").value_or(0) != 0)
            {
                target.pid = Pid32(U64(apiPlan, "readerPid").value_or(0));
                target.creation = U64(apiPlan, "readerCreation100ns").value_or(0);
                target.source = QStringLiteral("api-plan");
            }
        }
        // 2) ETW 计划：headerPid；内核采集时用 attributionTarget。
        if (target.pid == 0 && etwPlan.asObject())
        {
            quint64 pid = U64(etwPlan, "headerPid").value_or(0); // 报头目标 PID。
            quint64 creation = U64(etwPlan, "processCreationFileTime").value_or(0); // 目标创建时间。
            const auto* attribution = etwPlan.find("attributionTarget"); // 内核采集的归属目标。
            if (pid == 0 && attribution && attribution->asObject())
            {
                pid = U64(*attribution, "pid").value_or(0);
                creation = U64(*attribution, "creationFileTime").value_or(0);
            }
            if (pid != 0)
            {
                target.pid = Pid32(pid);
                target.creation = creation;
                target.source = QStringLiteral("etw-plan");
            }
        }
        // 3) 启动回执。
        if (target.pid == 0 && U64(startup, "pid").value_or(0) != 0)
        {
            target.pid = Pid32(U64(startup, "pid").value_or(0));
            target.creation = U64(startup, "creationFileTime").value_or(0);
            target.source = QStringLiteral("startup");
        }
        // 4) 进程树：没有创建者记录、创建时间最早的实例。
        if (target.pid == 0)
        {
            const SegmentProcessInstance* best = nullptr; // 候选根。
            for (const auto& [instance, entry] : snapshot.processImages)
            {
                if (!entry.creations.empty() || instance.second == 0)
                {
                    continue;
                }
                if (!best || instance.second < best->second)
                {
                    best = &instance;
                }
            }
            if (best)
            {
                target.pid = best->first;
                target.creation = best->second;
                target.source = QStringLiteral("process-tree");
            }
        }
        // 5) 映像路径：计划没有时从进程映像表补。
        if (target.imagePath.isEmpty() && target.pid != 0)
        {
            if (const auto* image = FindImage(snapshot.processImages, target.pid, target.creation))
            {
                target.imagePath = QString::fromStdString(image->imagePath);
            }
        }
        if (!target.details.known && target.pid != 0)
        {
            if (const auto* image = FindImage(snapshot.processImages, target.pid, target.creation))
            {
                target.details = DetailsFrom(image->details); // 计划里没有时用记录里保存的详情。
            }
        }
        target.name = QString::fromStdString(Ksword::Evidence::CapturedImageName(target.imagePath.toStdString()));
    }

    // HitAccumulator：命中明细的去重与上限。
    struct HitAccumulator
    {
        std::set<AnchorKey> rows;                                        // 已列出的命中记录坐标。
        std::set<std::tuple<int, quint64, quint64, std::string>> pairs;  // (记录坐标, 规则 ID) 去重。
        std::vector<ReportRuleHit> hits;                                 // 命中明细。
        bool truncated = false;                                          // 超出上限。
    };

    // AddSnapshotHits：把一份快照的命中并入累积器；超出记录上限的命中不再收录。
    void AddSnapshotHits(const SegmentSnapshot& snapshot, HitAccumulator& accumulator, std::size_t maxRows)
    {
        for (const auto& match : snapshot.behavior.matches)
        {
            if (match.rowOffset < 0 || match.rowOffset >= snapshot.rows.size())
            {
                continue;
            }
            const AnchorKey key{static_cast<int>(match.lane), match.segment, match.rawSequence}; // 记录坐标。
            if (!accumulator.rows.contains(key) && accumulator.rows.size() >= maxRows)
            {
                accumulator.truncated = true;
                continue;
            }
            if (!accumulator.pairs.emplace(static_cast<int>(match.lane), match.segment, match.rawSequence, match.behavior.ruleId).second)
            {
                continue;
            }
            accumulator.rows.insert(key);
            ReportRuleHit hit; // 新命中。
            hit.behavior = match.behavior;
            hit.severity = ReportSeverityOf(match.behavior, &hit.severityText);
            hit.attack = ReportAttackTags(match.behavior);
            hit.event = MakeReportEventRef(snapshot.rows.at(match.rowOffset));
            accumulator.hits.push_back(std::move(hit));
        }
    }

    // ReadEarlierHits：全采样命中行多于单次读取保留的条数时，按命中上界逐页读取更早的命中。
    // 返回 false 表示被取消；读取失败只记在 coverage 里。
    bool ReadEarlierHits(const ReportRequest& request, const QString& path, const SegmentSnapshot& first,
        const CancelCheck& isCanceled, const ReportProgress& progress, HitAccumulator& accumulator, ReportCoverage& coverage)
    {
        const auto& eligible = first.behaviorHistory.eligibleRows; // 各通道全采样命中行数。
        const std::size_t maxRows = (std::max)(request.maxRuleHitRows, quint32(1)); // 命中记录上限。
        std::map<Lane, quint64> seen; // 各通道已取得的命中行数。
        std::map<Lane, quint64> lowest; // 各通道已取得命中行的最小序号（下一页的上界）。
        const auto absorb = [&seen, &lowest](const SegmentBehaviorHistory& history)
        {
            bool any = false; // 本页是否有新命中行。
            for (const auto& row : history.rows)
            {
                ++seen[row.evidenceLane];
                auto [position, inserted] = lowest.emplace(row.evidenceLane, row.sequence);
                if (!inserted)
                {
                    position->second = (std::min)(position->second, row.sequence);
                }
                any = true;
            }
            return any;
        };
        absorb(first.behaviorHistory);
        for (quint64 page = 0; page < kMaxEarlierHitPages && accumulator.rows.size() < maxRows; ++page)
        {
            // 1) 组装窗口：原始行全部排除，只取各通道更早的命中。
            SegmentRowWindow window; // 本页读取窗口。
            bool more = false; // 是否还有通道没取完。
            for (const auto& [lane, count] : eligible)
            {
                const auto found = lowest.find(lane); // 当前上界。
                const bool remaining = found != lowest.end() && seen[lane] < count; // 该通道还有更早的命中。
                window.semanticBefore[lane] = remaining ? found->second : 0;
                window.before[lane] = 0;
                more = more || remaining;
            }
            if (!more)
            {
                break;
            }
            for (const Lane lane : {Lane::Primary, Lane::MixedEtw, Lane::NetworkTraffic})
            {
                window.before.try_emplace(lane, 0);
                window.semanticBefore.try_emplace(lane, 0);
            }
            // 2) 读取并合并；失败或没有新命中就停止。
            if (progress)
            {
                progress(ReportStage::ReadEarlierHits, page + 1);
            }
            const auto snapshot = ReadOfflineSegment(path, isCanceled, &request.sample, 0, SegmentProjection::Overview, window); // 本页快照。
            ++coverage.earlierHitPagesRead;
            if (snapshot.end == SegmentEnd::Canceled || (isCanceled && isCanceled()))
            {
                return false;
            }
            if (snapshot.end == SegmentEnd::WrongSample || snapshot.behavior.state != SegmentBehaviorState::Ready
                || !snapshot.behaviorHistory.error.isEmpty())
            {
                coverage.earlierHitPagesFailed = true;
                break;
            }
            AddSnapshotHits(snapshot, accumulator, maxRows);
            if (!absorb(snapshot.behaviorHistory))
            {
                break;
            }
        }
        return true;
    }

    // BuildRuleStats：按规则汇总已列出的命中（级别、次数、首末时间、来源署名）。
    void BuildRuleStats(ReportData& data)
    {
        std::map<QString, ReportRuleStat> stats; // 规则 ID → 统计。
        for (const auto& hit : data.hits)
        {
            const auto& behavior = hit.behavior; // 命中规则。
            const auto ruleId = QString::fromStdString(behavior.ruleId); // 规则 ID。
            auto& stat = stats[ruleId];
            if (stat.ruleId.isEmpty())
            {
                stat.ruleId = ruleId;
                stat.title = QString::fromStdString(behavior.title.empty() ? behavior.summary : behavior.title);
                stat.titleZh = QString::fromStdString(behavior.titleZh.empty() ? behavior.summaryZh : behavior.titleZh);
                stat.sourceId = QString::fromStdString(behavior.sourceId);
                stat.sourceRuleId = QString::fromStdString(behavior.sourceRuleId);
                stat.attack = hit.attack;
                stat.author = ReportMetadataText(behavior.sourceMetadata, "author");
                stat.license = ReportMetadataText(behavior.sourceMetadata, "license");
                stat.url = ReportSourceUrl(behavior);
            }
            ++stat.hits;
            stat.severity = (std::max)(stat.severity, hit.severity);
            if (hit.event.clock.key == QLatin1String("filetime") && hit.event.clock.value != 0)
            {
                const auto when = hit.event.clock.value; // 命中时间。
                stat.firstUtc = stat.firstUtc == 0 ? when : (std::min)(stat.firstUtc, when);
                stat.lastUtc = (std::max)(stat.lastUtc, when);
            }
        }
        data.ruleStats.clear();
        for (auto& [ruleId, stat] : stats)
        {
            Q_UNUSED(ruleId);
            data.ruleStats.push_back(std::move(stat));
        }
        std::sort(data.ruleStats.begin(), data.ruleStats.end(), [](const ReportRuleStat& left, const ReportRuleStat& right)
        {
            if (left.severity != right.severity)
            {
                return left.severity > right.severity;
            }
            if (left.hits != right.hits)
            {
                return left.hits > right.hits;
            }
            return left.ruleId < right.ruleId;
        });
    }

    // BuildProcessTree：进程映像表转成节点（按创建时间排序），附事件数与命中数。
    void BuildProcessTree(const SegmentSnapshot& snapshot, const ReportIocCollector& collector, ReportData& data)
    {
        std::map<quint32, int> instancesPerPid; // 每个 PID 的实例数（唯一时可以归入创建时间未知的记录）。
        for (const auto& [instance, entry] : snapshot.processImages)
        {
            Q_UNUSED(entry);
            ++instancesPerPid[instance.first];
        }
        std::map<SegmentProcessInstance, quint64> hitsPerInstance; // 命中数。
        for (const auto& hit : data.hits)
        {
            ++hitsPerInstance[{hit.event.pid, hit.event.creation}];
        }
        data.processes.clear();
        for (const auto& [instance, entry] : snapshot.processImages)
        {
            ReportProcessNode node; // 新节点。
            node.pid = instance.first;
            node.creation = instance.second;
            if (entry.image)
            {
                node.imagePath = QString::fromStdString(entry.image->imagePath);
                node.name = QString::fromStdString(entry.image->name.empty()
                    ? Ksword::Evidence::CapturedImageName(entry.image->imagePath) : entry.image->name);
            }
            if (entry.image)
            {
                node.details = DetailsFrom(entry.image->details);
            }
            if (!entry.creations.empty())
            {
                const auto& creation = entry.creations.begin()->second; // 第一条创建记录。
                node.hasParent = true;
                node.parentPid = creation.actor.first;
                node.parentCreation = creation.actor.second;
                node.createApi = creation.api;
            }
            node.isTarget = data.target.pid != 0 && node.pid == data.target.pid
                && (data.target.creation == 0 || node.creation == data.target.creation);
            if (node.isTarget && !node.details.known)
            {
                node.details = data.target.details; // 监控目标的详情保存在采集计划里。
            }
            // 没有创建记录的进程，用详情里的创建者补父子关系（例如监控目标由同一采样里的进程启动）。
            if (!node.hasParent && node.details.parentPid != 0 && node.details.parentCreation != 0)
            {
                node.hasParent = true;
                node.parentPid = node.details.parentPid;
                node.parentCreation = node.details.parentCreation;
            }
            // 创建记录里的命令行作为后备：子进程很快退出时查不到它自己的命令行。
            if (!node.details.commandLineKnown)
            {
                node.details.commandLine = collector.commandLineFor(node.pid, node.creation);
                node.details.commandLineKnown = !node.details.commandLine.isEmpty();
            }
            const bool uniquePid = instancesPerPid[node.pid] == 1; // PID 是否唯一。
            node.events = collector.eventsFor(node.pid, node.creation, uniquePid);
            const auto exact = hitsPerInstance.find({node.pid, node.creation}); // 精确实例命中。
            node.hits = exact == hitsPerInstance.end() ? 0 : exact->second;
            if (uniquePid && node.creation != 0)
            {
                const auto unknown = hitsPerInstance.find({node.pid, 0}); // 创建时间未知的命中。
                node.hits += unknown == hitsPerInstance.end() ? 0 : unknown->second;
            }
            data.processes.push_back(std::move(node));
        }
        std::sort(data.processes.begin(), data.processes.end(), [](const ReportProcessNode& left, const ReportProcessNode& right)
        {
            return std::tie(left.creation, left.pid) < std::tie(right.creation, right.pid);
        });
        if (data.processes.size() > kReportProcessLimit)
        {
            data.processes.resize(kReportProcessLimit);
            data.processesTruncated = true;
        }
    }

    // AddSnapshotIocs：读完才知道的 IOC：全部进程映像与落地文件路径（来源键分别为 process-image 与 file-artifact）。
    // 落地文件的哈希由 CollectReportFiles 加入，只取最后写成的内容，不含中间状态。
    // 进程映像的首次时间取进程创建时间。
    void AddSnapshotIocs(const SegmentSnapshot& snapshot, ReportIocCollector& collector)
    {
        for (const auto& [instance, entry] : snapshot.processImages)
        {
            if (entry.image && !entry.image->imagePath.empty())
            {
                collector.addIoc(ReportIocKind::Process, QString::fromStdString(entry.image->imagePath),
                    QStringLiteral("process-image"), QStringLiteral("other"), QStringLiteral("process-image"),
                    instance.first, false, instance.second);
            }
        }
        for (const auto& artifact : snapshot.fileArtifacts)
        {
            const auto& source = artifact.observation.source; // 原事件来源。
            const auto path = QString::fromStdString(artifact.observation.path); // 落地路径。
            const quint64 when = source.stream == "raw" ? source.timestamp100ns : 0; // API 来源的 FILETIME。
            const auto operation = QStringLiteral("file-artifact-") + QString::fromStdString(artifact.observation.operation); // 操作键。
            collector.addIoc(ReportIocKind::File, path, operation, ReportOperationClass(operation),
                QStringLiteral("file-artifact"), source.pid, false, when);
        }
    }
}

// 后台主流程：读取 → 命中 → 进程树 → 跨进程 → 目标哈希 → IOC 输出 → 判定。
ReportData CollectBehaviorReport(const ReportRequest& request, const CancelCheck& isCanceled, const ReportProgress& progress)
{
    ReportData data; // 结果。
    const auto canceled = [&isCanceled]() { return isCanceled && isCanceled(); };
    const auto notify = [&progress](ReportStage stage, quint64 rows)
    {
        if (progress)
        {
            progress(stage, rows);
        }
    };
    data.timelineLimit = (std::max)(request.maxTimelineItems, quint32(1));
    data.hitRowLimit = (std::max)(request.maxRuleHitRows, quint32(1));
    data.iocLimit = (std::max)(request.maxIocPerKind, quint32(1));

    // 1) 身份与项目上下文。
    FillIdentity(request, data.identity);
    ReadProjectContext(request, data);
    if (canceled())
    {
        data.canceled = true;
        return data;
    }

    // 2) 读取采样：最近窗口 + 旁路观察者覆盖全部已核验记录。
    notify(ReportStage::ReadSample, 0);
    const auto path = SampleRawSegmentPath(request.sample); // raw/1 规范路径。
    if (path.isEmpty())
    {
        data.readFailed = true;
        data.coverage.end = SegmentEnd::WrongSample;
        return data;
    }
    ReportIocCollector collector(data.iocLimit, data.timelineLimit); // 逐行聚合器。
    const OfflineRowVisitor visitor = collector.visitor(); // 读取旁路观察者。
    const OfflineReadProgress rowsRead = [&notify](quint64 rows) { notify(ReportStage::ReadSample, rows); }; // 已读条数。
    const auto snapshot = ReadOfflineSegment(path, isCanceled, &request.sample, 0, SegmentProjection::Overview,
        SegmentRowWindow{}, {}, rowsRead, &visitor); // 完整核验的快照。
    if (canceled() || snapshot.end == SegmentEnd::Canceled)
    {
        data.canceled = true;
        return data;
    }
    FillCoverage(snapshot, data.coverage);
    const bool noData = snapshot.rows.isEmpty() && snapshot.verifiedRows == 0 && snapshot.processImages.empty(); // 什么都没读到。
    if (snapshot.end == SegmentEnd::WrongSample || (snapshot.end != SegmentEnd::Complete && noData))
    {
        data.readFailed = true;
        return data;
    }

    // 3) 旁路观察者的结果只在完整读完时采用；否则丢弃，改用快照里的记录并标注范围。
    //    只有“完整”或“已核验前缀”（采样未结束、达到读取上限）的快照行可以用；
    //    损坏或无法核验时快照里可能是诊断用的前缀行，不拿来统计 IOC。
    if (snapshot.end != SegmentEnd::Complete)
    {
        collector.resetCommitted();
    }
    if (collector.committedRows() == 0 && !snapshot.rows.isEmpty())
    {
        const bool rowsVerified = snapshot.end == SegmentEnd::Complete || snapshot.end == SegmentEnd::IncompleteSample
            || snapshot.end == SegmentEnd::PreviewLimit; // 快照行是否都已核验。
        if (rowsVerified)
        {
            for (const auto& row : snapshot.rows)
            {
                collector.addCommittedRow(row);
            }
            data.coverage.iocFromWindowOnly = true;
        }
        else
        {
            data.coverage.iocUnavailable = true;
        }
    }

    // 4) 计划、回执、监控方式与目标。
    const auto apiPlan = ParseObject(snapshot.apiPlanJson); // API 采集计划。
    const auto etwPlan = ParseObject(snapshot.etwPlanJson); // ETW 采集计划。
    const auto startup = ParseObject(snapshot.apiStartupJson); // 启动回执。
    FillCapture(snapshot, request, apiPlan, etwPlan, startup, collector.firstEventUtc(), data.capture);
    FillTarget(snapshot, apiPlan, etwPlan, startup, data.target);
    data.target.commandLine = data.target.details.commandLineKnown ? data.target.details.commandLine
        : collector.commandLineFor(data.target.pid, data.target.creation);

    // 5) 规则命中：本次快照的命中，不够时继续读更早的命中页。
    HitAccumulator accumulator; // 命中累积器。
    AddSnapshotHits(snapshot, accumulator, data.hitRowLimit);
    if (snapshot.behavior.state == SegmentBehaviorState::Ready)
    {
        if (!ReadEarlierHits(request, path, snapshot, isCanceled, progress, accumulator, data.coverage))
        {
            data.canceled = true;
            return data;
        }
    }
    data.hits = std::move(accumulator.hits);
    data.hitRowsListed = static_cast<quint64>(accumulator.rows.size());
    data.hitsTruncated = accumulator.truncated;
    // 网络报文：解码后参与规则求值，命中和其它来源一起排序、统计。
    if (!CollectReportPackets(request, snapshot, isCanceled, collector, data))
    {
        data.canceled = true;
        return data;
    }
    std::stable_sort(data.hits.begin(), data.hits.end(), [](const ReportRuleHit& left, const ReportRuleHit& right)
    {
        return EventLess(left.event, right.event);
    });
    BuildRuleStats(data);
    for (const auto& hit : data.hits)
    {
        collector.markTimelineHit(hit.event, QString::fromStdString(hit.behavior.ruleId), hit.severity);
    }

    // 6) 进程树（跨进程与同进程操作已由旁路观察者逐行统计，finish 时输出）。
    BuildProcessTree(snapshot, collector, data);
    if (canceled())
    {
        data.canceled = true;
        return data;
    }

    // 7) 窗口截图、落地文件与目标映像：目标在导出时现算哈希与签名（只对本地盘符路径）。
    notify(ReportStage::HashFiles, 0);
    if (!CollectReportScreenshots(request, isCanceled, data) || !CollectReportFiles(request, snapshot, isCanceled, collector, data))
    {
        data.canceled = true;
        return data;
    }
    if (request.hashTargetFiles)
    {
        data.target.file = ComputeReportFileFacts(data.target.imagePath, isCanceled);
        if (canceled())
        {
            data.canceled = true;
            return data;
        }
    }
    else
    {
        data.target.file.skipReason = QStringLiteral("disabled");
    }

    // 8) IOC 补充来源与输出（导出时现算的目标哈希来源键为 export）。
    AddSnapshotIocs(snapshot, collector);
    if (data.target.file.computed)
    {
        collector.addIoc(ReportIocKind::Hash, data.target.file.sha256, QStringLiteral("target-image-now"),
            QStringLiteral("other"), QStringLiteral("export"), data.target.pid, false, 0, data.target.imagePath);
    }
    data.coverage.rowsVisited = collector.committedRows();
    data.coverage.rowsDiscarded = collector.discardedRows();
    data.coverage.etwRowsUndecoded = collector.undecodedEtwRows();
    for (auto& lane : data.coverage.lanes)
    {
        const auto found = collector.committedLaneRows().find(lane.lane); // 该通道遍历的行数。
        lane.visited = found == collector.committedLaneRows().end() ? 0 : found->second;
    }
    collector.finish(data);
    MergePacketNames(data); // 网络清单已经生成，补上报文里的域名与解析结果。

    // 9) 合并同一路径的不同写法、生成行为要点、总体判定、行为签名与 ATT&CK、行为概览主线。
    RefineReportPaths(data);
    MarkExecutedFiles(data); // 设备路径已能换成盘符，可以和进程树对照。
    BuildReportHighlights(data);
    ComputeReportVerdict(data);
    BuildReportSignatures(data);
    BuildReportStory(data);
    return data;
}
}
