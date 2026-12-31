#include "ReplayStatusText.h"

// 采样读取状态文案的实现：只做字符串翻译与拼接，不读文件、不改归档、不重新校验。
// 状态行只写结论（已确认几段、哪一段出了什么问题、能做什么），内部码与端点放进技术信息。

namespace Ksword::Features::BehaviorAnalysis {
namespace {

namespace Project = Ksword::BehaviorAnalysis;

// 把 ASCII 文本逐字节转成宽字符串（诊断码、来源 ID、UUID 都是 ASCII）。
// 调用：Ascii("corrupt/replayRawSequence")。入参 text：ASCII 文本。返回：同内容宽字符串。
std::wstring Ascii(std::string_view text)
{
    std::wstring result; // 逐字节拷贝的结果。
    result.reserve(text.size());
    for (const char ch : text) {
        result.push_back(static_cast<wchar_t>(static_cast<unsigned char>(ch)));
    }
    return result;
}

// 把项目读取结果写成“类别/步骤”诊断串，与 ProjectReplay.cpp 的诊断格式一致。
// 调用：ProjectDiagnostic(evidence.status)。入参 result：项目读取结果。返回：ASCII 诊断串。
std::string ProjectDiagnostic(const Project::ProjectResult& result)
{
    return std::string(Project::ProjectErrorName(result.error)) + "/" + result.detail;
}

// 判断诊断串是否以给定前缀开头。
// 调用：StartsWith(diagnostic, "block.")。入参：诊断串与前缀。返回：是否匹配。
bool StartsWith(std::string_view text, std::string_view prefix)
{
    return text.substr(0, prefix.size()) == prefix;
}

// 按 Win32 错误码给出更具体的原因；返回 false 表示没有专门说法。
// 调用：DescribeSystemError(error, description)。入参 error：Win32 码；description：命中时覆盖 summary/advice。
bool DescribeSystemError(std::uint32_t error, ReplayDiagnosticDescription& description)
{
    // 常见文件错误直接说明原因，其余交给诊断类别。
    switch (error) {
    case 2:   // ERROR_FILE_NOT_FOUND
    case 3:   // ERROR_PATH_NOT_FOUND
        description.summary = L"找不到采样文件";
        description.advice = L"采样可能已被删除或移动，刷新项目后重试";
        return true;
    case 5:   // ERROR_ACCESS_DENIED
        description.summary = L"没有权限读取采样文件";
        description.advice = L"检查项目文件夹权限后重试";
        return true;
    case 32:  // ERROR_SHARING_VIOLATION
    case 33:  // ERROR_LOCK_VIOLATION
        description.summary = L"采样文件被其它程序占用";
        description.advice = L"关闭占用该文件的程序后重试";
        return true;
    case 995:  // ERROR_OPERATION_ABORTED
    case 1223: // ERROR_CANCELLED
        description.summary = L"读取已取消";
        description.advice = L"需要时重新读取";
        return true;
    default:
        return false;
    }
}

// 按诊断串的形态给出默认说法；先识别特殊码，再按“类别/步骤”或“分组.字段”归类。
// 调用：DescribeByCode(diagnostic, description)。入参：诊断串；description：写入 summary/advice。
void DescribeByCode(std::string_view diagnostic, ReplayDiagnosticDescription& description)
{
    // 特殊情况：回调采样只能在所属项目里查看，这不是错误，给出正面指引。
    if (diagnostic == kCallbackProjectOnly || diagnostic == kCallbackProjectRequired ||
        diagnostic == "raw.callbackPlanMissing" || diagnostic == "raw.documentProjectRequired") {
        description.summary = L"打开该回调采样所属的项目并选择对应采样";
        return;
    }
    if (diagnostic == "view.scanLimit") {
        description.summary = L"预览只读取了部分记录";
        description.advice = L"完整读取采样后可查看全部记录";
        return;
    }
    if (diagnostic == "read.canceled" || diagnostic.find("ancel") != std::string_view::npos) {
        description.summary = L"读取已取消";
        description.advice = L"需要时重新读取";
        return;
    }
    if (diagnostic == "truncated") {
        description.summary = L"采样数据不完整";
        description.advice = L"可能仍在写入或已被截断，稍后重新读取";
        return;
    }

    // “类别/步骤”形态来自项目读取器，类别决定说法。
    const auto slash = diagnostic.find('/');                   // 类别与步骤的分隔位置。
    const auto category = diagnostic.substr(0, slash);         // 类别名或“分组.字段”。
    if (slash != std::string_view::npos) {
        if (category == "notFound") {
            description.summary = L"找不到采样数据";
            description.advice = L"采样可能已被删除或尚未写入，刷新项目后重试";
        } else if (category == "corrupt" || category == "recoveryRequired") {
            description.summary = L"采样数据校验失败，可能已损坏";
            description.advice = L"已确认的部分仍可查看";
        } else if (category == "unsupported") {
            description.summary = L"不支持这种采样数据";
            description.advice = L"请用更新版本的 KSword 打开";
        } else if (category == "invalidArgument") {
            description.summary = L"所选项目或采样无效";
            description.advice = L"重新选择项目和采样";
        } else if (category == "staleRevision") {
            description.summary = L"项目在读取过程中被修改";
            description.advice = L"重新读取即可获取最新内容";
        } else if (category == "writerBusy" || category == "alreadyOpen") {
            description.summary = L"项目正被写入";
            description.advice = L"稍后重新读取";
        } else if (category == "limitExceeded") {
            description.summary = L"采样数据超出可读取的上限";
            description.advice = L"已读取的部分仍可查看";
        } else if (category == "unsafePath") {
            description.summary = L"项目位置不安全";
            description.advice = L"把项目放在本地磁盘的普通文件夹中再打开";
        } else {
            description.summary = L"读取采样数据失败";
            description.advice = L"重新读取；仍失败时检查项目文件";
        }
        return;
    }

    // “分组.字段”形态来自段内逐块校验：文件读写、段格式与记录内容分别说明。
    if (StartsWith(diagnostic, "file.")) {
        description.summary = L"读取采样文件失败";
        description.advice = L"确认文件仍存在且未被占用后重试";
    } else if (StartsWith(diagnostic, "segment.")) {
        description.summary = L"无法识别采样数据格式";
        description.advice = L"该文件可能不是 KSword 采样数据，或需要更新版本打开";
    } else {
        description.summary = L"采样数据校验失败，可能已损坏";
        description.advice = L"已确认的部分仍可查看";
    }
}

} // namespace

ReplayDiagnosticDescription DescribeReplayDiagnostic(std::string_view diagnostic, std::uint64_t failureOffset,
    std::uint32_t systemError)
{
    ReplayDiagnosticDescription description; // 返回给调用方的三段文案。
    if (diagnostic.empty()) {
        return description;
    }
    DescribeByCode(diagnostic, description);

    // 回调采样的指引不是错误，不附内部码。
    if (description.advice.empty() && description.summary.starts_with(L"打开该回调采样")) {
        return description;
    }
    // Win32 码更具体时覆盖默认说法（例如读取失败 + 32 = 被占用）。
    DescribeSystemError(systemError, description);

    // 技术信息：诊断码、出错位置与 Win32 码，只放在末尾括号里。
    description.technical = Ascii(diagnostic);
    if (failureOffset != 0) {
        description.technical += L"，偏移 " + std::to_wstring(failureOffset) + L" 字节";
    }
    if (systemError != 0) {
        description.technical += L"，错误 " + std::to_wstring(systemError);
    }
    return description;
}

std::wstring FormatReplayDiagnostic(const ReplayDiagnosticDescription& description)
{
    // 空描述返回空串，调用方据此判断“没有诊断”。
    if (description.summary.empty()) {
        return {};
    }
    std::wstring text = description.summary; // 一行结论：原因在前。
    if (!description.advice.empty()) {
        text += L"：" + description.advice;
    }
    if (!description.technical.empty()) {
        text += L"（" + description.technical + L"）";
    }
    return text;
}

std::wstring ReplayDiagnosticTechnical(const SegmentEvidence& evidence)
{
    return DescribeReplayDiagnostic(evidence.diagnostic, evidence.failureOffset, evidence.systemError).technical;
}

// 状态行用的一行诊断；没有诊断时返回空串。
std::wstring ReplayDiagnosticText(const SegmentEvidence& evidence)
{
    return FormatReplayDiagnostic(DescribeReplayDiagnostic(evidence.diagnostic, evidence.failureOffset, evidence.systemError));
}

// 回调批次详情：先写本批条数、读取状态与丢失，再写范围说明，来源游标与摘要放在技术信息。
std::wstring CallbackReplayDetails(const CallbackReplayBatch& batch)
{
    const auto count = [](std::optional<std::uint64_t> value) {
        return value ? std::to_wstring(*value) : std::wstring(L"未知");
    }; // 缺失的计数写“未知”，已知 0 照常显示。
    const auto& end = batch.end; // 本批读取的结束回执。
    using Project::CallbackBatchState;
    const wchar_t* state = L"读取状态未知"; // 本批读取结束时的状态说明。
    switch (end.state) {
    case CallbackBatchState::CaughtUp: state = L"已读到读取时的最新记录"; break;
    case CallbackBatchState::MoreAvailable: state = L"还有后续记录未读取"; break;
    case CallbackBatchState::SnapshotRace: state = L"读取期间有新记录写入，本批可能不完整"; break;
    case CallbackBatchState::NotRead: break;
    }

    // 结论：条数、状态、丢失。
    std::wstring text = L"回调记录：本批 " + std::to_wstring(end.returnedCount) + L" 条（单批上限 " +
        std::to_wstring(batch.plan.maxRecords) + L"）· " + state; // 详情正文。
    text += L"\r\n丢失：缓冲区覆盖 " + count(end.lostBeforeFirst) + L" 条，累计丢弃 " + count(end.droppedCount) + L" 条";
    // 范围说明：PID/TID 只作参考，关系需另行确认。
    text += L"\r\n监控覆盖：未知。PID/TID 只作参考，未与进程、线程的启动时间核对；写入、执行与跨进程关系需结合其它记录确认。";

    // 技术信息：来源、游标与段摘要。
    text += L"\r\n\r\n技术信息\r\n来源：" + Ascii(Project::kProjectCallbackSourceId) +
        L" · 来源代次 " + Ascii(batch.plan.sourceEpoch) +
        L"\r\n读取位置（请求起点 / 下次起点 / 读取时最新）：" + std::to_wstring(batch.plan.afterSequence) + L" / " +
        std::to_wstring(end.nextSequence) + L" / " + std::to_wstring(end.latestSequence) +
        L"\r\n采样数据 SHA-256：" + Ascii(batch.prefixSha256) + L"\r\n";
    return text;
}

// 单来源检查点状态：只写已确认几段、是否全部确认、哪一段出了什么问题。
std::wstring DescribeReplayCheckpoint(const ReplayCheckpoint& checkpoint, const SegmentEvidence& evidence)
{
    if (evidence.nativeHistoryOnly) {
        return L"该采样只有原生执行历史，已全部确认";
    }
    // 全部确认：附段数；末尾仍在写入的部分不显示。
    if (checkpoint.state == CheckpointState::Verified) {
        std::wstring status = L"采样数据已全部确认（共 " + std::to_wstring(checkpoint.lastVerifiedOrdinal) + L" 段）"; // 状态正文。
        if (evidence.fileBytes > evidence.decodedPrefixBytes) {
            status += L"，末尾尚未写完的数据未显示";
        }
        return status;
    }
    // 部分确认：先写已确认的前缀，再写下一段的情况。
    if (checkpoint.state == CheckpointState::Pending || checkpoint.state == CheckpointState::Partial) {
        std::wstring status = checkpoint.lastVerifiedOrdinal
            ? L"已确认前 " + std::to_wstring(checkpoint.lastVerifiedOrdinal) + L" 段；"
            : std::wstring(); // 状态正文。
        status += L"第 " + std::to_wstring(checkpoint.pendingOrdinal) + L" 段";
        if (checkpoint.state == CheckpointState::Pending) {
            status += L"还没有写完，稍后重新读取可继续";
        } else {
            status += L"：" + ReplayDiagnosticText(evidence);
        }
        return status;
    }
    return {};
}

// 快速预览状态，返回以“ · ”开头的补充文字，由页面接在“快速预览 · 采样名”之后。
std::wstring DescribeReplayPreview(const ReplayCheckpoint& checkpoint, const SegmentEvidence& evidence)
{
    if (evidence.nativeHistoryOnly) {
        return L" · 只有原生执行历史，详见下方历史列表";
    }
    std::wstring text; // 补充文字。
    if (checkpoint.state == CheckpointState::PreviewLimited) {
        text = L" · 预览只确认了第 1 段，完整读取后可查看其余部分";
    } else if (checkpoint.state == CheckpointState::NotPublished) {
        text = evidence.apiClues ? L" · API 导入记录已确认" : L" · 没有找到结束标记（可能仍在写入或来自旧版本）";
    } else if (checkpoint.state == CheckpointState::Verified) {
        text = L" · 第 1 段已全部确认";
    }
    if (!evidence.diagnostic.empty()) {
        text += L" · 部分可读：" + ReplayDiagnosticText(evidence);
    }
    return text;
}

// 混合采样（主要记录 + ETW）的状态，每个来源一行。
std::wstring DescribeMixedReplay(const ProjectReplayEvidence& evidence)
{
    const bool hasNetwork = evidence.network &&
        (evidence.network->checkpoint.ordinal || !evidence.network->status);
    if (!evidence.mixedEtw && !hasNetwork) {
        return {};
    }
    // 单个来源的一行状态：已确认段数、终态、下一段情况、未写完的尾部。
    const auto describe = [](const wchar_t* label, const ReplayCheckpoint& checkpoint, const SegmentEvidence& raw) {
        std::wstring text = std::wstring(label) + L"："; // 该来源的状态行。
        if (checkpoint.lastVerifiedOrdinal) {
            text += L"已确认 " + std::to_wstring(checkpoint.lastVerifiedOrdinal) + L" 段";
        } else {
            text += L"尚无已确认的数据";
        }
        switch (checkpoint.state) {
        case CheckpointState::Verified: text += L"，全部确认"; break;
        case CheckpointState::PreviewLimited: text += L"，预览只读取了第 1 段"; break;
        case CheckpointState::Pending:
            text += L"；第 " + std::to_wstring(checkpoint.pendingOrdinal) + L" 段还没有写完"; break;
        case CheckpointState::Partial:
            text += L"；第 " + std::to_wstring(checkpoint.pendingOrdinal) + L" 段：" + ReplayDiagnosticText(raw); break;
        case CheckpointState::NotPublished: text += L"，没有找到结束标记（旧版本采样）"; break;
        default: break;
        }
        if (!raw.diagnostic.empty() && checkpoint.state != CheckpointState::Partial &&
            checkpoint.state != CheckpointState::Pending) {
            text += L"；" + ReplayDiagnosticText(raw);
        }
        if (raw.fileBytes > raw.decodedPrefixBytes) {
            text += L"；末尾尚未写完的数据未显示";
        }
        return text;
    };
    const wchar_t* primaryName = evidence.checkpoint.kind == ReplayCheckpointKind::PassiveApi
        ? L"API 调用" : L"主要记录"; // 主来源名称。
    auto text = describe(primaryName, evidence.checkpoint, evidence.raw); // 多行状态。
    if (evidence.mixedEtw) {
        text += L"\r\n" + describe(L"ETW 事件", evidence.mixedEtw->checkpoint, evidence.mixedEtw->raw);
    }
    return text;
}

// 网络流量状态：已确认段数与记录数、丢失情况、失败段与预览限制；来源 ID 与停止原因放在技术信息。
std::wstring DescribeNetworkReplay(const Project::ProjectNetworkReplay& evidence)
{
    const auto& checkpoint = evidence.checkpoint; // 最后完整确认的网络段。
    std::wstring text = L"网络流量："; // 状态正文。
    if (evidence.canceled) {
        return text + L"读取已取消，结果未更新";
    }
    if (checkpoint.ordinal) {
        // 记录数：空归档写明“监控期间没有捕获到网络通信”。
        if (!evidence.totalRecords) {
            text += L"已确认 " + std::to_wstring(checkpoint.ordinal) + L" 段，监控期间没有捕获到网络通信";
        } else {
            text += L"已确认 " + std::to_wstring(checkpoint.ordinal) + L" 段，共 " +
                std::to_wstring(evidence.totalRecords) + L" 条记录";
            if (evidence.records.size() < evidence.totalRecords) {
                text += L"（显示最近 " + std::to_wstring(evidence.records.size()) + L" 条）";
            }
        }
        // 丢失：只列非零项；计数饱和说明实际更多。
        const auto& loss = checkpoint.loss; // 本段正文记录的丢失计数。
        if (loss.queueDropped || loss.sourceLost || loss.sourceLossUnquantified) {
            std::wstring parts; // 逐项丢失说明。
            if (loss.queueDropped) parts += L"队列丢弃 " + std::to_wstring(loss.queueDropped) + L" 条";
            if (loss.sourceLost) parts += (parts.empty() ? L"" : L"，") + std::wstring(L"来源缺失 ") + std::to_wstring(loss.sourceLost) + L" 条";
            if (loss.sourceLossUnquantified) parts += (parts.empty() ? L"" : L"，") + std::wstring(L"另有数量未知的丢失");
            text += L"\r\n最近一段有丢失：" + parts;
            if (loss.queueCounterSaturated || loss.sourceCounterSaturated) {
                text += L"（计数已达上限，实际更多）";
            }
        }
    } else {
        text += L"尚无已确认的数据（未监控网络，或第一段还没有写完）";
    }
    if (!evidence.status) {
        const auto failure = DescribeReplayDiagnostic(ProjectDiagnostic(evidence.status), 0, evidence.status.nativeError);
        text += L"\r\n第 " + std::to_wstring(evidence.failedOrdinal) + L" 段读取失败：" + FormatReplayDiagnostic(failure);
    }
    if (evidence.previewLimited) {
        text += L"\r\n预览只读取了部分网络记录，完整读取后可查看其余部分";
    }
    return text;
}

// 完整技术信息：保留原状态行里的段坐标、字节端点、来源与诊断码，供详情末尾使用。
std::wstring ReplayTechnicalDetails(const ProjectReplayEvidence& evidence)
{
    // 检查点状态的内部名称，只在技术信息里出现。
    const auto stateName = [](CheckpointState state) -> const wchar_t* {
        switch (state) {
        case CheckpointState::NotChecked: return L"未检查";
        case CheckpointState::NotPublished: return L"没有结束标记";
        case CheckpointState::Pending: return L"下一段尚未写完";
        case CheckpointState::Partial: return L"下一段校验失败";
        case CheckpointState::Verified: return L"全部确认";
        case CheckpointState::PreviewLimited: return L"预览限制";
        }
        return L"未知";
    };
    // 单个来源的技术行：目录、已确认段、端点与诊断。
    const auto lane = [&](const wchar_t* label, const wchar_t* directory, const ReplayCheckpoint& checkpoint,
                          const SegmentEvidence& raw) {
        std::wstring text = std::wstring(label) + L"：" + directory + L"/" + std::to_wstring(checkpoint.lastVerifiedOrdinal) +
            L" · 状态 " + stateName(checkpoint.state); // 该来源的技术行。
        if (checkpoint.kind == ReplayCheckpointKind::PassiveApi) {
            text += checkpoint.apiArchiveSource == Ksword::Evidence::ApiMonitorArchiveSource::CooperativePipe
                ? L" · API 来源：合作管道" : L" · API 来源：被动导入";
        }
        text += L" · 采样数据末端 " + std::to_wstring(checkpoint.rawEnd) + L" 字节";
        if (checkpoint.recordsEnd) {
            text += L" · records 末端 " + std::to_wstring(checkpoint.recordsEnd) + L" 字节";
        }
        if (checkpoint.pendingOrdinal) {
            text += L" · 待处理段 " + std::to_wstring(checkpoint.pendingOrdinal);
        }
        text += L" · 文件 " + std::to_wstring(raw.fileBytes) + L" 字节，已解码 " + std::to_wstring(raw.decodedPrefixBytes) + L" 字节";
        if (!raw.diagnostic.empty()) {
            text += L"\r\n  诊断：" + ReplayDiagnosticTechnical(raw);
        }
        return text + L"\r\n";
    };

    // 主来源、ETW 来源、网络来源依次输出。
    std::wstring text = lane(evidence.checkpoint.kind == ReplayCheckpointKind::PassiveApi ? L"API 调用" : L"主要记录",
        L"raw", evidence.checkpoint, evidence.raw); // 技术信息正文。
    if (evidence.mixedEtw) {
        text += lane(L"ETW 事件", L"raw-etw", evidence.mixedEtw->checkpoint, evidence.mixedEtw->raw);
    }
    if (evidence.apiSourcePackets) {
        text += L"API 来源包累计：" + std::to_wstring(evidence.apiSourcePackets) + L"\r\n";
    }
    if (evidence.network) {
        const auto& network = *evidence.network; // 网络来源的读取结果。
        const auto& checkpoint = network.checkpoint;
        text += L"网络流量：raw-network/" + std::to_wstring(checkpoint.ordinal) + L" · 记录 " +
            std::to_wstring(network.totalRecords) + L" · 段末端 " + std::to_wstring(checkpoint.endOffset) +
            L" 字节 · 末序号 " + std::to_wstring(checkpoint.lastSequence) + L" · 窗口 " +
            std::to_wstring(network.records.size()) + L" 条\r\n";
        text += L"  来源：" + Ascii(checkpoint.source.sourceId) + L" · 停止原因：" + Ascii(checkpoint.stopReason) + L"\r\n";
        text += L"  丢失：队列丢弃 " + std::to_wstring(checkpoint.loss.queueDropped) + L" · 来源缺失 " +
            std::to_wstring(checkpoint.loss.sourceLost) + L" · 数量未知的丢失：" +
            (checkpoint.loss.sourceLossUnquantified ? L"有" : L"无") +
            (checkpoint.loss.queueCounterSaturated || checkpoint.loss.sourceCounterSaturated ? L" · 计数已饱和" : L"") + L"\r\n";
        if (!network.status) {
            text += L"  失败段 " + std::to_wstring(network.failedOrdinal) + L"：" + Ascii(ProjectDiagnostic(network.status)) +
                L"，错误 " + std::to_wstring(network.status.nativeError) + L"\r\n";
        }
    }
    if (evidence.windowReadFailed) {
        text += L"分页读取：未完成\r\n";
    }
    return text;
}

} // namespace Ksword::Features::BehaviorAnalysis
