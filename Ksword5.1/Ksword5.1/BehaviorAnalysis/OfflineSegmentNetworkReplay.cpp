#include "../Framework.h"
#include "OfflineSegmentNetworkReplay.h"
#include "OfflineRowVisitorScope.h"
#include "OfflineSegmentObjects.h"
#include "GroupControlPresentation.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectNetworkEvidence.h"

#include <algorithm>
#include <limits>

namespace ks::behavior_analysis
{
// 主流读取完成后复用正式网络读侧，不启动采集、不取得writer或目标进程控制权。
// fullStream：完整信息流时网络记录不设条数上限，主流行也不按合计 4096 行裁剪；为 false 时与原行为一致。
void AppendOfflineNetworkReplay(SegmentSnapshot& snapshot, const SampleRequest& expected,
    const CancelCheck& isCanceled, quint64 maxSegments, const SegmentRowWindow& window, OfflineReadProgressCounter* progress,
    const OfflineRowVisitor* visitor, bool fullStream)
{
    namespace project = Ksword::BehaviorAnalysis;
    OfflineRowVisitorScope rowVisitor(visitor); // 网络各段的旁路观察状态；漏掉的退出路径由析构补丢弃。
    if (snapshot.end == SegmentEnd::Canceled || snapshot.end == SegmentEnd::WrongSample || isCanceled())
    {
        return;
    }
    project::ProjectDocument document; // 本后台调用独占的只读项目租约。
    const auto opened = document.Open(expected.manifestPath.toStdWString(), project::ProjectAccess::ReadOnly); // 打开结果。
    if (!opened)
    {
        // 打不开项目时不再静默返回：写入带原因的网络读取状态，总览据此提示“网络数据没有读取”。
        // 后台线程不调用翻译；diagnostic 按行组织：前两行是中文源文（总览可逐行 sourceText），末行是原始错误名与错误码。
        QString diagnostic = QStringLiteral("没有读取网络数据：无法打开项目。"); // 第 1 行：发生了什么。
        diagnostic += QLatin1Char('\n') + ProjectErrorSentenceSource(opened.error); // 第 2 行：原因与怎么办。
        diagnostic += QLatin1Char('\n') + QString::fromLatin1(project::ProjectErrorName(opened.error)); // 第 3 行：原始码。
        if (opened.nativeError != 0)
        {
            diagnostic += QLatin1Char(' ') + QString::number(opened.nativeError);
        }
        snapshot.networkReadback = SegmentSnapshot::NetworkReadback{SegmentEnd::Unavailable, 0, 0, 0, diagnostic};
        return;
    }
    project::SampleRecord sample; // 再核对当前冻结采样，防止目录切换混入另一任务。
    const auto sampleId = expected.sample.id.toStdString(); // 原结果对应的sample UUID。
    if (document.Info()->projectId != expected.projectId.toStdString() ||
        !document.ReadSample(sampleId, sample) ||
        sample.info.descriptionHash != expected.sample.descriptionHash.toStdString())
    {
        snapshot.end = SegmentEnd::WrongSample;
        snapshot.rows.clear();
        return;
    }
    // 对象菜单的强身份需要机器与启动标识，只取采样登记时冻结的值，不读当前机器。
    if (sample.samplingEnvironment)
    {
        snapshot.objects.machineId = QString::fromStdString(sample.samplingEnvironment->machineId);
        snapshot.objects.bootId = QString::fromStdString(sample.samplingEnvironment->bootId);
    }

    // 网络独立保留1024行，主流预先有界窗口按来源均衡裁剪，不混用三路记录序号。
    SegmentActivitySummary stagedActivity; // 每个网络段的轻量草稿，坏尾不污染先前成功摘要。
    SegmentObjectDictionary stagedObjects; // 每个网络段的对象编号草稿，整段核验通过才并入。
    SegmentBehaviorHistory stagedBehavior;
    Ksword::BehaviorAnalysis::Rules::ApiPresetLoadCache behaviorRules;
    const auto behaviorDatabase = Ksword::BehaviorAnalysis::Rules::LoadApiPresetDatabase(behaviorRules);
    project::ProjectNetworkReplayObserver observer; // 复用原扫描，不为打点再读一遍归档。
    observer.record = [&](const auto& packet)
    {
        SegmentRow row;
        row.sequence = packet.flow.recordSequence;
        row.offset = packet.flow.recordOffset;
        row.segmentOrdinal = packet.segmentOrdinal;
        row.type = 3;
        row.version = 1;
        row.decoded = true;
        row.pid = packet.flow.observation.processId;
        row.receiveQpc = packet.flow.observation.receiveQpc;
        row.evidenceLane = project::ProjectEvidenceLane::NetworkTraffic;
        row.network = SegmentNetworkEvidence{packet.flow, packet.source, packet.sourceTrust, 0, {}, {}};
        AddSegmentActivity(stagedActivity, row);
        row.network->inlineFileOffset = packet.inlineFileOffset.value_or(0);
        row.network->preview = QByteArray(reinterpret_cast<const char*>(packet.bytes.data()), static_cast<qsizetype>(packet.bytes.size()));
        row.network->processImage = packet.processImage;
        if (packet.processImage)
        {
            row.processName = QString::fromStdString(packet.processImage->name);
            row.processImagePath = QString::fromStdString(packet.processImage->imagePath);
        }
        RememberOfflineObject(stagedObjects, row); // 窗口外的包同样登记对象编号。
        // 暂存点：放在行补齐载荷前缀与名称之后，与活动、对象草稿同批，在窗口裁剪之前。
        // 此时共享读侧还没升级来源核验等级、也没匹配映像，段 commit 后观察者即可视为已核验。
        rowVisitor.stage(row);
        if (progress)
        {
            progress->add(1); // 每个已核验网络包计一条读取进度。
        }
        if (!isCanceled()) RetainSegmentBehavior(stagedBehavior, row, window, *behaviorDatabase);
    };
    observer.verifiedSegment = [&]()
    {
        MergeSegmentActivity(snapshot.activity, stagedActivity);
        stagedActivity.clear();
        MergeOfflineObjects(snapshot.objects, std::move(stagedObjects)); // 整段核验通过才提交对象编号，草稿随之清空。
        MergeSegmentBehaviorHistory(snapshot.behaviorHistory, stagedBehavior);
        stagedBehavior = {};
        rowVisitor.commit(); // 提交点：本段计数、完整段及来源链核验通过，草稿刚并入快照，观察者同步提交。
    };
    // 网络读取保留的最近包数：共享读侧的 maxRows 为 0 表示一条都不保留，没有“不限”取值；
    // 完整信息流时传 size_t 最大值，读侧“超过上限才淘汰”的判断永远不成立，等同不限。
    const std::size_t networkRowLimit = fullStream ? (std::numeric_limits<std::size_t>::max)() : std::size_t{1024};
    auto network = project::ReadProjectNetworkReplay(document, sampleId, isCanceled, maxSegments, networkRowLimit,
        window.boundary(project::ProjectEvidenceLane::NetworkTraffic), observer); // 网络窗口仍只约束本通道正文。
    // 共享读侧在坏段、取消或段计数溢出时直接返回，不发提交通知：最后一段若有暂存，这里统一丢弃（没有暂存时不通知）。
    rowVisitor.discard();
    if (network.canceled || isCanceled())
    {
        snapshot.rows.clear();
        snapshot.end = SegmentEnd::Canceled;
        return;
    }
    if (!network.checkpoint.ordinal && network.status && !network.previewLimited)
    {
        return;
    }
    const auto end = !network.status ? SegmentEnd::InvalidCheckpoint :
        network.previewLimited ? SegmentEnd::PreviewLimit : SegmentEnd::Complete; // 网络读取自己的完成范围。
    snapshot.networkReadback = SegmentSnapshot::NetworkReadback{end, network.checkpoint.ordinal,
        network.totalRecords, network.failedOrdinal, QString::fromUtf8(network.status.detail)};
    if (network.checkpoint.ordinal)
    {
        snapshot.windowRowCounts[project::ProjectEvidenceLane::NetworkTraffic] = network.eligibleRecords;
        snapshot.rowWindowAvailable = true; // 耗尽的窗口仍保留本来源已核验计数。
        if (snapshot.end == SegmentEnd::Unavailable && !snapshot.ordinal && !snapshot.failedOrdinal)
        {
            // 仅确认主raw确实缺失时，才由独立网络检查点提供项目历史发布资格；访问拒绝不等于缺失。
            const auto attributes = GetFileAttributesW(reinterpret_cast<const wchar_t*>(snapshot.path.utf16()));
            const auto error = attributes == INVALID_FILE_ATTRIBUTES ? GetLastError() : ERROR_SUCCESS;
            if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND)
            {
                snapshot.end = end; // 网络坏尾保留InvalidCheckpoint，不能用已验前缀冒充全链成功。
                snapshot.stream = static_cast<quint32>(ks::cli::behavior_analysis::archive::StreamKind::Raw);
            }
        }
    }

    // 保留API与ETW各自的近期行；三路不按未经校准的来源时间做全局排序。
    const auto networkRows = static_cast<qsizetype>(network.records.size()); // 实际追加的网络窗口。
    QList<SegmentRow> rows; // 完整发布的新窗口，不改变旧选择锚的来源身份。
    if (fullStream)
    {
        // 完整信息流：主流各行全部保留，不按合计 4096 行裁剪；网络包照旧接在主流之后。
        rows = std::move(snapshot.rows);
        rows.reserve(rows.size() + networkRows);
    }
    else
    {
        const qsizetype primaryBudget = 4096 - networkRows; // 列表总预算沿用原4096行。
        qsizetype etwCount = 0; // 主流窗口中独立raw-etw行数。
        for (const auto& row : snapshot.rows)
        {
            if (row.evidenceLane == project::ProjectEvidenceLane::MixedEtw)
            {
                ++etwCount;
            }
        }
        const auto apiCount = snapshot.rows.size() - etwCount; // API及原主流中的其他真实行。
        const auto apiKeep = (std::min)(apiCount, primaryBudget - (std::min)(etwCount, primaryBudget / 2));
        const auto etwKeep = (std::min)(etwCount, primaryBudget - apiKeep); // 一路不足时另一侧使用余量。
        qsizetype skipApi = apiCount - apiKeep; // 从各路开头淘汰，保留原路顺序与坐标。
        qsizetype skipEtw = etwCount - etwKeep; // 不因追加网络包而只留下某一路。
        rows.reserve(apiKeep + etwKeep + networkRows);
        for (auto& row : snapshot.rows)
        {
            auto& skip = row.evidenceLane == project::ProjectEvidenceLane::MixedEtw ? skipEtw : skipApi;
            if (skip > 0)
            {
                --skip;
                continue;
            }
            rows.append(std::move(row));
        }
    }

    // 网络包直接采用共享读侧的真实记录坐标、来源绑定与已保留字节，不从端口推断强实例。
    for (auto& packet : network.records)
    {
        SegmentRow row; // 与API和ETW共用的只读事件行。
        row.sequence = packet.flow.recordSequence;
        row.offset = packet.flow.recordOffset;
        row.segmentOrdinal = packet.segmentOrdinal;
        row.type = 3;
        row.version = 1;
        row.decoded = true;
        row.pid = packet.flow.observation.processId;
        row.receiveQpc = packet.flow.observation.receiveQpc;
        row.evidenceLane = project::ProjectEvidenceLane::NetworkTraffic;
        if (packet.processImage)
        {
            // 名称来自正式读侧已匹配的检查点窗口；不填强实例字段，不改变图和实时控制资格。
            row.processName = QString::fromStdString(packet.processImage->name);
            row.processImagePath = QString::fromStdString(packet.processImage->imagePath);
        }
        row.network = SegmentNetworkEvidence{packet.flow, std::move(packet.source), packet.sourceTrust,
            packet.inlineFileOffset.value_or(0), QByteArray(reinterpret_cast<const char*>(packet.bytes.data()),
                static_cast<qsizetype>(packet.bytes.size())), std::move(packet.processImage)};
        rows.append(std::move(row));
    }
    snapshot.rows = std::move(rows);
    if (network.checkpoint.ordinal && snapshot.projectId.isEmpty())
    {
        snapshot.projectId = expected.projectId;
        snapshot.sampleId = expected.sample.id;
    }
    if (network.checkpoint.ordinal && !snapshot.ordinal)
    {
        snapshot.ordinal = 1; // 仅作项目回放的逻辑锚点，网络实际段号仍保存在每行及独立回执。
    }
}
}
