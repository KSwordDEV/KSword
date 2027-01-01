#include "OfflineSegmentOverview.h"
#include "BehaviorAnalysisPropagationGraph.h"
#include "BehaviorAnalysisPropagationProjection.h"
#include "NativeExecutionPresentation.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/InlineProgressRun.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/ResultTableHost.h"

#include <QCheckBox>
#include <QFileDialog>
#include <QComboBox>
#include <QLineEdit>
#include <QLabel>
#include <QMetaObject>
#include <QPushButton>
#include <QSignalBlocker>
#include <QVariant>
#include <algorithm>
#include <chrono>

namespace ks::behavior_analysis
{
namespace
{
// 原worker和GUI线程共用单调时钟；返回纳秒整数，不当作UTC或像素完成时间。
QString ArchiveReadNowNs()
{
    return QString::number(std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

// 将原读侧终态转成固定机器键；输入原枚举，未知新增值明确返回unknown。
QString ArchiveReadEndKey(SegmentEnd end)
{
    switch (end)
    {
    case SegmentEnd::Complete:
        return QStringLiteral("complete");
    case SegmentEnd::Unavailable:
        return QStringLiteral("unavailable");
    case SegmentEnd::Truncated:
        return QStringLiteral("truncated");
    case SegmentEnd::Invalid:
        return QStringLiteral("invalid");
    case SegmentEnd::Unsupported:
        return QStringLiteral("unsupported");
    case SegmentEnd::PreviewLimit:
        return QStringLiteral("preview_limit");
    case SegmentEnd::Canceled:
        return QStringLiteral("canceled");
    case SegmentEnd::WrongSample:
        return QStringLiteral("wrong_sample");
    case SegmentEnd::InvalidCheckpoint:
        return QStringLiteral("invalid_checkpoint");
    case SegmentEnd::IncompleteSample:
        return QStringLiteral("incomplete_sample");
    case SegmentEnd::InvalidCallbackBatch:
        return QStringLiteral("invalid_callback_batch");
    case SegmentEnd::CallbackProjectRequired:
        return QStringLiteral("callback_project_required");
    }
    return QStringLiteral("unknown");
}

// 输入原不可变结果，输出已有身份和标量工作量；不遍历正文、关系或另读文件。
QJsonObject ArchiveReadResultDiagnostics(const SegmentSnapshot& result)
{
    const QJsonObject source{ // 来源取结果实值，不能从当前目录选择补齐读失败的空身份。
        {QStringLiteral("path"), result.path},
        {QStringLiteral("projectId"), result.projectId},
        {QStringLiteral("sampleId"), result.sampleId},
        {QStringLiteral("sampleDescriptionHash"), result.sampleDescriptionHash},
        {QStringLiteral("stream"), QString::number(result.stream)},
        {QStringLiteral("ordinal"), QString::number(result.ordinal)}};
    QJsonObject counts{ // 字符串保留64位精度；各计数保持原含义，不相加冒充全历史分析量。
        {QStringLiteral("apiSegmentsRead"), QString::number(result.apiSegmentsRead)},
        {QStringLiteral("apiSegmentsReused"), QString::number(result.apiSegmentsReused)},
        {QStringLiteral("etwSegmentsRead"), QString::number(result.etwSegmentsRead)},
        {QStringLiteral("etwSegmentsReused"), QString::number(result.etwSegmentsReused)},
        {QStringLiteral("etwRowsProjected"), QString::number(result.etwRowsProjected)},
        {QStringLiteral("verifiedRows"), QString::number(result.verifiedRows)},
        {QStringLiteral("lastVerifiedOrdinal"), QString::number(result.lastVerifiedOrdinal)},
        {QStringLiteral("failedOrdinal"), QString::number(result.failedOrdinal)},
        {QStringLiteral("windowRows"), QString::number(result.rows.size())}};
    // 可选lane缺失保留null；不能把未读来源解释为成功空数据。
    counts.insert(QStringLiteral("etwVerifiedRows"), result.mixed
        ? QJsonValue(QString::number(result.mixed->etwVerifiedRows)) : QJsonValue(QJsonValue::Null));
    counts.insert(QStringLiteral("networkRecords"), result.networkReadback
        ? QJsonValue(QString::number(result.networkReadback->records)) : QJsonValue(QJsonValue::Null));
    return {{QStringLiteral("source"), source}, {QStringLiteral("end"), ArchiveReadEndKey(result.end)},
        {QStringLiteral("counts"), counts}};
}
}

// 仅从原GUI生命周期边界更新一个固定属性，供桥的有界snapshot直接投影。
void OfflineSegmentOverview::exposeArchiveReadDiagnostics()
{
    const QJsonObject diagnostics{ // 无请求/无已发布归档结果使用null，客户端保持Unknown。
        {QStringLiteral("schemaVersion"), 1},
        {QStringLiteral("clock"), QStringLiteral("steady_clock_nanoseconds")},
        {QStringLiteral("request"), m_archiveReadRequest.isEmpty()
            ? QJsonValue(QJsonValue::Null) : QJsonValue(m_archiveReadRequest)},
        {QStringLiteral("published"), m_archiveReadPublished.isEmpty()
            ? QJsonValue(QJsonValue::Null) : QJsonValue(m_archiveReadPublished)}};
    m_status->setProperty("ksword_archive_read_diagnostics", QVariant::fromValue(diagnostics));
}

// 输入明确请求终态及可用worker结果；只更新诊断，不改变原发布资格或保旧策略。
void OfflineSegmentOverview::finishArchiveReadDiagnostics(const QString& state, const SegmentSnapshot* result)
{
    const bool published = state == QStringLiteral("published_complete") ||
        state == QStringLiteral("published_partial"); // 部分结果发布与完整读终态分别保留。
    m_archiveReadRequest.insert(QStringLiteral("state"), state);
    m_archiveReadRequest.insert(QStringLiteral("finishedNs"), ArchiveReadNowNs());
    m_archiveReadRequest.insert(QStringLiteral("resultPublished"), published);
    // 丢弃自动追读时没有运行publish，不能从上一请求的m_latestEnd补出complete。
    m_archiveReadRequest.insert(QStringLiteral("effectiveEnd"), result &&
        !m_archiveReadRequest.value(QStringLiteral("guiCommitFinishedNs")).isNull()
        ? QJsonValue(ArchiveReadEndKey(m_latestEnd))
        : state == QStringLiteral("canceled") ? QJsonValue(QStringLiteral("canceled")) : QJsonValue(QJsonValue::Null));
    if (result)
    {
        m_archiveReadRequest.insert(QStringLiteral("result"), ArchiveReadResultDiagnostics(*result));
    }
    if (published && result)
    {
        // 仅本次实际替换视图才推进发布代次；失败/取消继续保留旧结果的原身份。
        m_archiveReadPublished = ArchiveReadResultDiagnostics(*result);
        m_archiveReadPublished.insert(QStringLiteral("generation"), m_archiveReadRequest.value(QStringLiteral("generation")));
        m_archiveReadPublished.insert(QStringLiteral("guiCommittedNs"), m_archiveReadRequest.value(QStringLiteral("guiCommitFinishedNs")));
    }
    exposeArchiveReadDiagnostics();
}

// 打开系统文件选择器。取消对话框时不触碰当前证据。
void OfflineSegmentOverview::chooseSegment()
{
    using ks::i18n::sourceText;
    const auto path = QFileDialog::getOpenFileName(this, sourceText(QStringLiteral("打开采样数据文件")),
        m_lastPath, sourceText(QStringLiteral("行为分析采样数据 (*.ksaseg)")), nullptr, QFileDialog::ReadOnly);
    openSegment(path);
}

// 用目录的稳定 ID 构造首个 raw 段路径。最终文件身份由后台读取器核对。
bool OfflineSegmentOverview::openSampleArchive(const SampleRequest& sample, const SampleSensitiveClue* clue)
{
    // 完整信息流已开启时整份采样都会读入，线索一定在列表里，不需要按线索截出历史窗口。
    if (clue && clue->sequence && clue->sequence < UINT64_MAX && !m_fullEventStream)
    {
        // 项目线索可以位于最近4096行以前；以原包序号结束窗口，保证同一原包能够被定位。
        SegmentRowWindow window; // 只限定线索所属API主流，不推算其它来源的时间。
        window.before[Ksword::BehaviorAnalysis::ProjectEvidenceLane::Primary] = clue->sequence + 1;
        window.semanticBefore[Ksword::BehaviorAnalysis::ProjectEvidenceLane::Primary] = clue->sequence + 1;
        return openSegment(SampleRawSegmentPath(sample), sample, clue, false, window,
            QList<SegmentRowWindow>{SegmentRowWindow{}});
    }
    return openSegment(SampleRawSegmentPath(sample), sample, clue);
}

// 冻结路径与目录身份后交给后台。只有仍有效的请求可以切换证据来源。
bool OfflineSegmentOverview::openSegment(const QString& path, std::optional<SampleRequest> sample,
    const SampleSensitiveClue* clue, bool followPrefix, const SegmentRowWindow& window,
    std::optional<QList<SegmentRowWindow>> navigation, bool resumeWindowFollow, std::optional<SegmentRowAnchor> record)
{
    if (path.isEmpty() || m_reading)
    {
        return false;
    }
    if (!followPrefix)
    {
        if (window.latest() && !navigation && !clue && !record)
            m_followReadSession = CreateOfflineSegmentReadSession(); // 手动完整重读仍重新核验；历史查询不消费活动游标。
        // 用户主动打开历史、重读或返回当前采样后，由本次请求持有展示权，迟到首段不得抢回。
        m_pendingStartedSample.reset();
        m_openStartedSample = false;
        if (m_apiFollowOrigin && (!sample || sample->manifestPath != m_apiFollowOrigin->sample.manifestPath ||
            sample->projectId != m_apiFollowOrigin->sample.projectId ||
            sample->sample.id != m_apiFollowOrigin->sample.sample.id ||
            sample->sample.descriptionHash != m_apiFollowOrigin->sample.sample.descriptionHash))
        {
            m_apiFollowOrigin.reset(); // 用户换采样即撤原追读来源；同采样翻页和重读仍保留身份。
        }
        const bool sameSample = sample && m_lastSampleRequest &&
            sample->manifestPath == m_lastSampleRequest->manifestPath &&
            sample->projectId == m_lastSampleRequest->projectId &&
            sample->sample.id == m_lastSampleRequest->sample.id &&
            sample->sample.descriptionHash == m_lastSampleRequest->sample.descriptionHash; // 重读同一采样不解除用户暂停。
        m_apiPrefixAttempt = 0;
        m_networkPrefixAttempt = 0;
        m_etwPrefixAttempt = 0;
        m_filePrefixAttempt = 0;
        m_allowApiPrefixFollow = sample.has_value();
        m_followingLive = sample.has_value() && (!sameSample || m_followingLive); // 新采样开始追读，同采样遵守已有浏览状态。
    }
    if (!window.latest() || navigation)
    {
        m_followingLive = false; // 历史翻页只暂停界面追读，原采集及归档继续运行。
    }
    struct Request
    {
        QString path; // 明确选择的归档文件路径。
        std::optional<SampleRequest> sample; // 可选项目约束，和路径一起冻结。
        SegmentRowWindow window; // 各来源独立序号边界，不能从显示筛选或排序位置补造。
        std::shared_ptr<OfflineSegmentReadSession> session;
        bool fullStream = false; // 提交时冻结的“完整信息流”开关：true 时读取不裁剪到最近窗口。
    };
    struct ReadResult
    {
        std::shared_ptr<const SegmentSnapshot> snapshot; // 原worker不可变正文，GUI继续共享同一个所有者。
        QString workerStartedNs; // 真实业务worker入口，不含线程池排队。
        QString workerFinishedNs; // 读取和传播投影结束、不可变结果构造完成后的边界。
    };
    m_lastPath = path;
    m_lastSampleRequest = sample;
    m_lastRowWindow = window;
    m_lastWindowNavigation = navigation;
    m_lastResumeWindowFollow = resumeWindowFollow;
    m_lastClue = clue ? std::optional<SampleSensitiveClue>(*clue) : std::nullopt;
    m_lastRecordAnchor = record;
    m_recordMissing = false;
    m_clueMissing = false;
    m_reading = true;
    if (!followPrefix)
    {
        // 用户发起的读取显示页内进度（阶段 + 用时 + 取消）；自动追读不打扰当前浏览。
        m_readProgressRun = ks::ui::BeginInlineProgressRun(m_readProgress, QStringLiteral("behavior_analysis_read"),
            QStringLiteral("正在读取采样"), 0);
        // BeginInlineProgressRun 会清掉上一轮的取消动作；每轮重新接上构造时的“取消读取”。
        m_readProgress->setCancelHandler([this]() { cancelRead(); });
        m_readProgress->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("取消读取，保留当前显示的结果。")));
    }
    updateText();
    const auto anchor = m_lastClue; // 冻结锚点，排队回执独立于后续请求。
    const auto session = sample && m_allowApiPrefixFollow && window.latest() && !navigation && !clue && !record
        ? m_followReadSession : std::shared_ptr<OfflineSegmentReadSession>{};
    const QJsonObject requestedSource{ // 请求身份在move前冻结，不使用未来目录选择或旧成功快照。
        {QStringLiteral("path"), path},
        {QStringLiteral("manifestPath"), sample ? sample->manifestPath : QString()},
        {QStringLiteral("projectId"), sample ? sample->projectId : QString()},
        {QStringLiteral("sampleId"), sample ? sample->sample.id : QString()},
        {QStringLiteral("sampleDescriptionHash"), sample ? sample->sample.descriptionHash : QString()}};
    QJsonObject before; // 最多三路原请求序号边界，不遍历归档内容。
    for (const auto& boundary : window.before)
    {
        before.insert(RawLaneName(boundary.first), QString::number(boundary.second));
    }
    m_archiveReadRequest = {{QStringLiteral("generation"), QJsonValue::Null},
        {QStringLiteral("state"), QStringLiteral("submitting")}, {QStringLiteral("source"), requestedSource},
        {QStringLiteral("followPrefix"), followPrefix}, {QStringLiteral("rowWindowBefore"), before},
        {QStringLiteral("requestedNs"), ArchiveReadNowNs()}, {QStringLiteral("workerStartedNs"), QJsonValue::Null},
        {QStringLiteral("workerFinishedNs"), QJsonValue::Null}, {QStringLiteral("guiCommitStartedNs"), QJsonValue::Null},
        {QStringLiteral("guiCommitFinishedNs"), QJsonValue::Null}, {QStringLiteral("finishedNs"), QJsonValue::Null},
        {QStringLiteral("resultPublished"), false}, {QStringLiteral("effectiveEnd"), QJsonValue::Null},
        {QStringLiteral("result"), QJsonValue::Null}};
    exposeArchiveReadDiagnostics(); // 清空本次计时与结果；已发布来源独立保留。
    const auto accepted = m_read->submit<Request, ReadResult>({path, std::move(sample), window, session, m_fullEventStream},
        [](const Request& requested, const ks::ui::AsyncOperationToken& token) {
            const auto workerStartedNs = ArchiveReadNowNs(); // 原worker真实入口，只携值不接触QObject。
            const CancelCheck canceled = [&token]() {
                return token.isCanceled();
            }; // 读档与全历史传播投影使用同一取消令牌，不再开第二个后台任务。
            token.reportProgress(0, 0, QStringLiteral("读取采样数据"), 0, 2); // 阶段 1/2：逐段读取并校验。
            // 已读条数随读取推进上报；总量未知，进度行显示忙碌条加“已读 N 条”。阶段沿用上一次。
            const OfflineReadProgress rowsRead = [&token](quint64 rows) {
                token.reportProgress(static_cast<qint64>(rows), 0);
            };
            // 完整信息流时读侧不裁剪最近窗口；追读会话按上限种类分开累计，切换后首轮会整份重读一次。
            auto result = ReadOfflineSegment(requested.path, canceled,
                requested.sample ? &*requested.sample : nullptr, 0, SegmentProjection::Overview, requested.window, requested.session,
                rowsRead, nullptr, requested.fullStream);
            if (!canceled() && result.end != SegmentEnd::Canceled)
            {
                token.reportProgress(0, 0, QStringLiteral("整理关系图"), 1, 2); // 阶段 2/2：生成关系图。
                result.propagationRelations = std::make_shared<const std::vector<PropagationRelation>>(
                    ProjectPropagationGraph(result, canceled)); // 完整关系只在原worker生成，GUI不再重算。
            }
            if (canceled())
            {
                result.end = SegmentEnd::Canceled; // 半份关系草稿不能作为成功空结果进入发布链。
            }
            const auto frozen = std::make_shared<const SegmentSnapshot>(std::move(result)); // 原正文不深复制。
            return ReadResult{frozen, workerStartedNs, ArchiveReadNowNs()};
        },
        [this, anchor, record, followPrefix, navigation, resumeWindowFollow](const ReadResult& readResult, quint64 generation) {
            const auto frozen = readResult.snapshot; // 延期回调共享原结果，不把worker端点改成桥观察时间。
            m_archiveReadRequest.insert(QStringLiteral("generation"), QString::number(generation));
            m_archiveReadRequest.insert(QStringLiteral("state"), QStringLiteral("awaiting_commit"));
            m_archiveReadRequest.insert(QStringLiteral("workerStartedNs"), readResult.workerStartedNs);
            m_archiveReadRequest.insert(QStringLiteral("workerFinishedNs"), readResult.workerFinishedNs);
            m_archiveReadRequest.insert(QStringLiteral("result"), ArchiveReadResultDiagnostics(*frozen));
            exposeArchiveReadDiagnostics();
            // 表格操作暂时锁定更新时，推迟结果并在提交时复查代次。
            const auto commit = ks::ui::ResultTableHost::submitGroup(this, QStringLiteral("behavior_analysis_segment"),
                {m_host}, [this, frozen, generation, anchor, record, followPrefix, navigation, resumeWindowFollow]() {
                    const auto& segment = *frozen; // 延期闭包只共享不可变结果，保留原代次及菜单提交屏障。
                    if (m_read->isCurrent(generation))
                    {
                        if (followPrefix && (!m_followingLive || liveViewInteracting()))
                        {
                            // 用户浏览优先于已在途的自动追读；恢复实时后重读最新独立水位。
                            m_reading = false;
                            m_apiPrefixAttempt = 0;
                            m_networkPrefixAttempt = 0;
                            m_etwPrefixAttempt = 0;
                            m_filePrefixAttempt = 0;
                            updateText();
                            finishArchiveReadDiagnostics(QStringLiteral("discarded"), &segment);
                            m_read->completeDeferred(generation);
                            if (m_pendingStartedSample)
                            {
                                QMetaObject::invokeMethod(this, [this]() {
                                    openPendingStartedSample(); // 自动追读因交互让位后，同样释放等待首段的原读取槽。
                                }, Qt::QueuedConnection);
                            }
                            return;
                        }
                        const bool locateRecord = record && record == m_lastRecordAnchor; // 发布过程可重建树，不丢失原请求意图。
                        m_archiveReadRequest.insert(QStringLiteral("guiCommitStartedNs"), ArchiveReadNowNs());
                        publish(segment, frozen);
                        m_archiveReadRequest.insert(QStringLiteral("guiCommitFinishedNs"), ArchiveReadNowNs());
                        // 直接使用原publish资格；complete但保旧/未定位也不冒本次成功发布。
                        finishArchiveReadDiagnostics(m_latestPublished
                            ? (m_latestEnd == SegmentEnd::Complete ? QStringLiteral("published_complete") : QStringLiteral("published_partial"))
                            : (m_latestEnd == SegmentEnd::Canceled ? QStringLiteral("canceled") : QStringLiteral("not_published")), &segment);
                        if (m_latestPublished && navigation)
                        {
                            // 仅完整读侧发布的来源记录返回栈；未核验旧档不能伪造可返回窗口。
                            m_windowHistory = segment.rowWindowAvailable ? *navigation : QList<SegmentRowWindow>{};
                            m_followingLive = resumeWindowFollow; // 最近窗口失败不能恢复跟随并触发隐式重试。
                            updateText(); // 同步恢复跟随的真实状态，避免工具条仍显示发布前的暂停状态。
                        }
                        // 同时核对采样、段、记录和原包分类坐标，避免跳到回读时已更新的行。
                        if (anchor && anchor == m_lastClue)
                        {
                            const auto row = m_latestPublished ? std::find_if(segment.rows.cbegin(), segment.rows.cend(), [&](const SegmentRow& candidate) {
                                return RowAnchor(candidate) == SegmentRowAnchor{Ksword::BehaviorAnalysis::ProjectEvidenceLane::Primary,
                                        anchor->segment, anchor->sequence} &&
                                    candidate.archivedApi && candidate.archivedApi->sourceSequence == anchor->sourceSequence &&
                                    candidate.archivedApi->archiveSource == anchor->archiveSource && candidate.archivedApi->api == anchor->api;
                            }) : segment.rows.cend(); // 未发布的回读不能提供定位目标。
                            if (row != segment.rows.cend())
                            {
                                // 已定位后，普通重读沿用总览当前选择，允许用户自由查看别的记录。
                                m_lastClue.reset();
                                m_revealedRecord = RowAnchor(*row); // 线索定位同样只揭示当前精确原包。
                                applyFilters();
                                selectRecord(RowAnchor(*row), true);
                            }
                            else
                            {
                                m_clueMissing = true;
                                updateText();
                            }
                        }
                        // 原包导航与项目线索分开；只在同一请求成功发布后定位，不借旧表行宣称成功。
                        if (locateRecord && m_latestPublished)
                        {
                            m_revealedRecord = *record; // 仅成功发布后揭示，失败仍保留原窗口及旧pin。
                            applyFilters();
                            selectRecord(*record, true);
                        }
                    }
                    m_read->completeDeferred(generation);
                });
            if (commit == ks::ui::UiCommitSubmission::Rejected)
            {
                publish({});
                finishArchiveReadDiagnostics(QStringLiteral("commit_rejected"));
            }
            return commit != ks::ui::UiCommitSubmission::Deferred;
        },
        [this](std::exception_ptr) {
            publish({});
            // 异常未返回worker值时端点保持null，不用GUI失败时刻补造worker耗时。
            m_archiveReadRequest.insert(QStringLiteral("generation"), QString::number(m_read->generation()));
            finishArchiveReadDiagnostics(QStringLiteral("failed"));
        });
    if (!accepted)
    {
        publish({});
        finishArchiveReadDiagnostics(QStringLiteral("rejected"));
    }
    else
    {
        m_archiveReadRequest.insert(QStringLiteral("generation"), QString::number(accepted));
        if (m_archiveReadRequest.value(QStringLiteral("state")).toString() == QStringLiteral("submitting"))
        {
            m_archiveReadRequest.insert(QStringLiteral("state"), QStringLiteral("running"));
        }
        exposeArchiveReadDiagnostics(); // 即使极快请求无busy/revision变化，也保留本次真实代次。
        // 用户发起的读取回到事件视图（收起开始表单），API 源读端不受影响；
        // 自动追读只在后台补新段，用户已切到开始表单时不把页面切走。
        if (!followPrefix)
        {
            m_apiCaptureToggle->setChecked(false);
        }
    }
    return accepted != 0;
}

// 取消按钮与异步门禁同步，已排队的旧提交不能改写视图。
void OfflineSegmentOverview::cancelRead()
{
    if (m_reading)
    {
        m_allowApiPrefixFollow = false;
        m_pendingStartedSample.reset(); // 明确取消后，读槽释放不能重新启动待打开的采样。
        m_openStartedSample = false;
        m_read->cancel();
        SegmentSnapshot canceled; // 独立回执，不携带待发布行。
        canceled.end = SegmentEnd::Canceled;
        publish(canceled);
        finishArchiveReadDiagnostics(QStringLiteral("canceled")); // 保留被取消的请求代次，不借cancel递增的门禁号。
    }
}

// 发布完整段或有真实记录的已验证前缀。失败保留原段及详情。
void OfflineSegmentOverview::publish(const SegmentSnapshot& result, std::shared_ptr<const SegmentSnapshot> frozen)
{
    m_reading = false;
    ks::ui::FinishInlineProgressRun(m_readProgress, m_readProgressRun); // 成功、失败、取消都收起本轮进度。
    m_latestEnd = result.end;
    m_latestOsError = result.end == SegmentEnd::Unavailable ? result.osError : 0; // 打不开文件时保留 Win32 码。
    m_latestLegacyApi = result.checkpoint == SegmentCheckpoint::ApiLegacyUnpublished;
    m_latestOffset = result.failureOffset;
    m_latestVerifiedOrdinal = result.lastVerifiedOrdinal;
    m_latestFailedOrdinal = result.failedOrdinal;
    m_latestMixed = result.mixed;
    m_latestNetwork = result.networkReadback; // 来源状态跟随本次请求，旧列表保留原数据身份。
    m_latestNativeFailure = result.nativeExecution.state == Ksword::Evidence::NativeHistoryState::Failed
        ? NativeExecutionStatus(result.nativeExecution) : QString(); // 当前请求的错误，不借用旧完整快照。
    // 现有读取槽空闲后再补读在途期间到达的新段，避免嵌套提交覆盖当前代次。
    if (m_allowApiPrefixFollow || m_pendingStartedSample)
    {
        QMetaObject::invokeMethod(this, [this]() {
            openPendingStartedSample(); // 消费在历史读取期间已经发布的首段，不依赖下一次来源通知。
            followCommittedApiPrefix(); // 已受理首段时由原m_reading门禁避免重入。
        }, Qt::QueuedConnection);
    }
    // 重读同一文件失败时，旧结果保留原范围并附加本次失败回执。
    const bool keepComplete = m_snapshot && m_snapshot->path == result.path
        && m_snapshot->end == SegmentEnd::Complete && result.end != SegmentEnd::Complete
        && !(result.nativeHistoryOnly && result.nativeExecution.state == Ksword::Evidence::NativeHistoryState::Limited);
    // 已连续核验到上限的原生窗口可以替换旧历史；失败和取消继续保留上次完整结果。
    m_latestPublished = result.end == SegmentEnd::Complete ||
        (!keepComplete && result.end != SegmentEnd::Canceled && result.ordinal &&
            (!result.rows.isEmpty() || result.nativeHistoryOnly ||
                (result.networkReadback && result.networkReadback->lastOrdinal))); // 成功空网络段仍有独立已核验回执。
    if (m_lastWindowNavigation && (!m_lastClue || result.rowWindowAvailable))
    {
        // 翻页失败保留原表和导航栈；来源尚在采集的已核验前缀仍可用于历史浏览。
        const bool validPrefix = result.rowWindowAvailable && result.ordinal && !result.failedOrdinal &&
            (result.end == SegmentEnd::Complete || result.end == SegmentEnd::IncompleteSample || result.end == SegmentEnd::PreviewLimit) &&
            (!result.mixed || !result.mixed->etwFailedOrdinal) &&
            (!result.networkReadback || !result.networkReadback->failedOrdinal);
        m_latestPublished = validPrefix; // 已完整核验的空窗口也可发布，不因旧页完整而拒绝活动采样前缀。
        // 返回栈属于原已发布来源；独立文件被替换为其它段头身份时也不能提交旧栈。
        const bool sameSource = m_snapshot && m_snapshot->path == result.path &&
            m_snapshot->projectId == result.projectId && m_snapshot->sampleId == result.sampleId &&
            m_snapshot->sampleDescriptionHash == result.sampleDescriptionHash &&
            m_snapshot->stream == result.stream && m_snapshot->ordinal == result.ordinal;
        if (!m_lastClue && !sameSource && m_latestPublished)
        {
            m_latestPublished = false;
            m_latestEnd = SegmentEnd::WrongSample;
        }
    }
    if (m_lastRecordAnchor)
    {
        const auto requested = *m_lastRecordAnchor; // 同lane/段/序号核验，不把独立来源同号记录当成目标。
        const bool present = std::any_of(result.rows.cbegin(), result.rows.cend(),
            [requested](const SegmentRow& row) { return RowAnchor(row) == requested; });
        m_recordMissing = !present && result.end != SegmentEnd::Canceled;
        m_latestPublished = m_latestPublished && present; // 未找到原包时保留旧窗口和成功导航栈。
    }
    if (!m_latestPublished)
    {
        updateText();
        return;
    }

    m_livePreviewEnabled = false;
    m_activeArchiveSample = m_lastSampleRequest; // 只有成功发布才更新结果所属目录。
    setActiveSnapshot(result, std::move(frozen));
}

// 在同一模型发布实时或档案快照。同源增量沿用已提交的筛选和选择。
void OfflineSegmentOverview::setActiveSnapshot(const SegmentSnapshot& result, std::shared_ptr<const SegmentSnapshot> frozen)
{
    if (result.live)
    {
        m_archiveReadPublished = {}; // 实时预览已替换模型，不再把上次归档回执称为当前已显示结果。
        exposeArchiveReadDiagnostics();
    }
    // 回调段若已被替换，同一个 Stored 序号可能指向不同的原包。
    const bool sameCallbackBatch = m_snapshot && (result.callbackBatch
        ? m_snapshot->callbackBatch && m_snapshot->callbackBatch->sha256 == result.callbackBatch->sha256
        : !m_snapshot->callbackBatch); // 核验同路径回调的实际文件内容。
    // 同采样追读的段号会推进；以项目及采样描述身份保留筛选，不能每次封段清空用户草稿。
    const bool sameSample = m_snapshot && !result.projectId.isEmpty() && !result.sampleId.isEmpty()
        && !result.sampleDescriptionHash.isEmpty() && m_snapshot->live == result.live
        && m_snapshot->projectId == result.projectId && m_snapshot->sampleId == result.sampleId
        && m_snapshot->sampleDescriptionHash == result.sampleDescriptionHash;
    const bool sameFile = m_snapshot && m_snapshot->live == result.live && m_snapshot->path == result.path
        && m_snapshot->projectId == result.projectId && m_snapshot->sampleId == result.sampleId
        && m_snapshot->sampleDescriptionHash == result.sampleDescriptionHash
        && m_snapshot->stream == result.stream && m_snapshot->ordinal == result.ordinal; // 无项目单段沿用原文件约束。
    const bool same = sameCallbackBatch && (sameSample || sameFile); // 回调文件内容变化仍不继承旧序号选择。
    if (!same || result.rowWindow.latest())
    {
        m_windowHistory.clear(); // 新采样或明确返回最近窗口后，不继承旧采样的历史路径。
    }
    const auto revealedBefore = m_revealedRecord; // 完整信息流增量刷新要求临时揭示的原包不变。
    if (!same || (m_lastWindowNavigation && !m_lastRecordAnchor))
    {
        m_revealedRecord.reset(); // 换采样或成功普通历史导航结束旧pin，失败不经过此发布入口。
    }
    const auto previous = m_snapshot; // 替换前正在显示的快照；完整信息流追读据此只插入新到的行。
    m_snapshot = frozen ? std::move(frozen) : std::make_shared<const SegmentSnapshot>(result); // 归档直接接管worker结果，实时值入口保持兼容。
    ++m_snapshotRevision; // 三屏判定据此区分“这次监控产生了结果”和“仍是开始前的旧结果”。
    m_propagation->setSnapshot(m_snapshot); // 图与表使用同一不可变证据，不触发第二次读档。
    if (m_objects)
    {
        m_objects->refreshObjectLabels(); // 对象字典随快照更新，选中的事件不变时节点身份也要重新解析。
    }
    updateSelectedObjectActions(); // 旧节点仍保留来源，但新快照不能继承它的现场操作资格。
    if (!same)
    {
        const QSignalBlocker guard(m_keyword); // 新段重置关键字，不提交临时模型。
        m_keyword->clear();
        m_selection.reset();
        m_selectedRowSnapshot.reset();
        m_lower.reset();
        m_upper.reset();
        m_timeKey.clear(); // 新采样不继承旧来源时钟或已应用范围的身份。
        m_timeName.clear();
        m_start->clear();
        m_end->clear();
        m_invalidRange = false;
        m_filterCategories.clear();
        m_objectFilter.reset();
        m_viewedObject.reset();
        m_exactStart.reset(); // 新采样不继承上一次拖选的精确刻度。
        m_exactEnd.reset();
        // 新采样有网络记录时默认勾选“流量”，让网络连接直接可见；用户取消勾选后同采样内保持。
        const bool hasNetwork = std::any_of(result.rows.cbegin(), result.rows.cend(),
            [](const SegmentRow& row) { return row.network.has_value(); });
        const QSignalBlocker networkGuard(m_networkSource); // 由下方 applyFilters 统一刷新。
        m_networkSource->setChecked(hasNetwork);
    }
    fillTimeClocks(same); // 选项来自完整身份，同采样增量保留草稿，缺失时不静默切轴。
    updateArchiveRelations(same);
    fillCategories(same);
    // 完整信息流下同采样追读：筛选条件没变，只对新到的行筛选并插入，旧行留在原位置（选中与滚动位置不丢）。
    // 条件不满足（换采样、旧行被移出、规则结果变化等）时整表重建。
    const bool appended = same && revealedBefore == m_revealedRecord && appendFullStreamRows(previous);
    if (!appended)
    {
        applyFilters();
    }
}
}
