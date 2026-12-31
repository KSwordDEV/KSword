#include "LightPrivateExecutionCandidatesFields.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/TimeFormat.h"
#include <cwchar>

namespace Ksword::Features::BehaviorAnalysis {
namespace {
// 将服务返回的 ASCII 标识转换为显示文字，不解析调用摘要。
std::wstring Wide(std::string_view text) {
    return {text.begin(), text.end()};
}
// 输入已核验的原调用，返回内存操作的中文名称；释放和解除映射只是请求。
const wchar_t* Operation(const private_execution::PrivateMemoryCall& call)
{
    if (!call.record.apiMemoryLifecycle)
    {
        return L"记录格式不可用";
    }
    switch (call.record.apiMemoryLifecycle->operation)
    {
    case Ksword::Evidence::ApiMemoryOperation::Allocate:
        return L"分配内存";
    case Ksword::Evidence::ApiMemoryOperation::Protect:
        return L"修改保护";
    case Ksword::Evidence::ApiMemoryOperation::Free:
        return L"释放（仅请求）";
    case Ksword::Evidence::ApiMemoryOperation::Unmap:
    case Ksword::Evidence::ApiMemoryOperation::UnmapEx:
        return L"解除映射（仅请求）";
    case Ksword::Evidence::ApiMemoryOperation::ProtectWin32:
        return L"修改保护（VirtualProtect）";
    case Ksword::Evidence::ApiMemoryOperation::AllocateWin32:
        return L"分配内存（VirtualAllocEx）";
    case Ksword::Evidence::ApiMemoryOperation::FreeWin32:
        return L"释放（VirtualFreeEx，仅请求）";
    }
    return L"未知";
}
// ProcessText 返回“PID n · 启动于 …”；未知时写“进程未知”。
std::wstring ProcessText(bool known, std::uint64_t pid, std::uint64_t creation)
{
    return known ? L"PID " + std::to_wstring(pid) + L" · " + Ui::FormatStartedAt(creation) : std::wstring(L"进程未知");
}
// 向同一详情正文追加原调用的位置、有效字段及实际输出，不查询当前目标。
void AppendCall(std::wstring& text, const private_execution::PrivateMemoryCall& call)
{
    text += L"\r\nAPI：" + Wide(call.record.operation) + L" · " + Operation(call);
    text += L"\r\n记录位置：" + PrivateCandidateCoordinate(call);
    if (!call.record.apiMemoryLifecycle)
    {
        return;
    }
    const auto& f = *call.record.apiMemoryLifecycle; // 严格解码后的字段，缺失的字段按有效位显示为未知。
    using namespace Ksword::Evidence;
    const bool unmap = IsApiMemoryUnmap(f); // 解除映射的输入不是字节范围，也没有新保护。
    text += L"\r\n目标进程：" + ProcessText((f.flags & ApiMemoryTargetIdentity) != 0, f.targetPid, f.targetCreationFileTime);
    text += (f.flags & ApiMemoryTargetStable) ? L"（调用前后是同一进程）" : L"（调用前后是否同一进程未知）";
    text += L"\r\n调用方：" + (call.record.headerPid ? L"PID " + std::to_wstring(*call.record.headerPid) : std::wstring(L"PID 未知")) +
        L" · " + ((f.flags & ApiMemoryActorIdentity) ? Ui::FormatStartedAt(f.actorCreationFileTime) : std::wstring(L"启动时间未知"));
    if (unmap)
    {
        text += L"\r\n解除映射的输入地址：" + ((f.flags & ApiMemoryRequestedBase) ? PrivateCandidateHex(f.requestedBase) : std::wstring(L"未知"));
    }
    else
    {
        // 长度与实际输出只按有效位展示，不用请求范围冒充实际范围。
        text += L"\r\n请求起点 / 字节：" + ((f.flags & ApiMemoryRequestedBase) ? PrivateCandidateHex(f.requestedBase) : std::wstring(L"未知")) + L" / " +
            ((f.flags & ApiMemoryRequestedBytes) ? Ui::FormatCount(f.requestedBytes) : std::wstring(L"未知"));
        text += L"\r\n实际起点 / 字节：" + ((f.flags & ApiMemoryOutputBase) ? PrivateCandidateHex(f.outputBase) : std::wstring(L"未知")) + L" / " +
            ((f.flags & ApiMemoryOutputBytes) ? Ui::FormatCount(f.outputBytes) : std::wstring(L"未知"));
    }
    text += L"\r\n返回状态（NTSTATUS）：" + (f.returnValid ? PrivateCandidateHex(static_cast<std::uint32_t>(f.status)) : std::wstring(L"未知"));
    if (unmap)
    {
        text += L"\r\n实际解除映射的范围未知，不能作为执行范围候选。";
    }
    else if (IsApiMemoryFree(f))
    {
        text += L"\r\n释放方式：" + PrivateCandidateHex(f.freeType) + L"；实际释放的范围、是否已释放和当前是否还在都未知。";
    }
    else if (f.operation == ApiMemoryOperation::Allocate || f.operation == ApiMemoryOperation::Protect ||
        f.operation == ApiMemoryOperation::AllocateWin32 || f.operation == ApiMemoryOperation::ProtectWin32)
    {
        // 只有分配或修改保护有新保护；分配类型只属于分配请求。
        text += L"\r\n新保护：" + PrivateCandidateHex(f.newProtection);
        if (f.operation == ApiMemoryOperation::Allocate || f.operation == ApiMemoryOperation::AllocateWin32)
        {
            text += L" · 分配类型 " + PrivateCandidateHex(f.allocationType);
        }
        text += L"\r\n原保护：" + ((f.flags & ApiMemoryOldProtection) ? PrivateCandidateHex(f.oldProtection) : std::wstring(L"未知"));
    }
    // 技术信息：内部坐标与原值。
    text += L"\r\n事件类型：" + Wide(ApiMemoryLifecycleEventType(f));
    text += L"\r\n项目 / 采样：" + Wide(call.evidence.projectId) + L" / " + Wide(call.evidence.sampleId);
    text += L"\r\n来源 / 代次：" + Wide(call.evidence.sourceId) + L" / " + Wide(call.evidence.sourceEpoch);
    text += L"\r\n来源序号：" + (call.evidence.sourceSequence ? std::to_wstring(*call.evidence.sourceSequence) : std::wstring(L"未知"));
    text += L"\r\n来源 API 会话：" + (call.record.apiSourceSession ? std::to_wstring(*call.record.apiSourceSession) : std::wstring(L"未知"));
    text += L"\r\n字节位置：记录 " + std::to_wstring(call.record.recordOffset) + L" · 块 " +
        std::to_wstring(call.record.blockOrdinal) + L" · 内联 " + std::to_wstring(call.record.inlineOffset) +
        L" / " + std::to_wstring(call.record.inlineBytes) + L" 字节";
    text += L"\r\n段摘要：" + Wide(call.sha256);
    text += L"\r\n字段有效位：" + PrivateCandidateHex(f.flags) + L" · 指针宽度 " + std::to_wstring(f.pointerBits) + L" 位";
    text += L"\r\n调用进入 / 返回 QPC：" + std::to_wstring(f.enterQpc) + L" / " + std::to_wstring(f.returnQpc);
    text += L"\r\n启动时间原值：目标 " + Ui::FormatFileTimeRaw(f.targetCreationFileTime) + L" · 调用方 " + Ui::FormatFileTimeRaw(f.actorCreationFileTime);
}
}

// 输入完整64位地址/标志，输出无截断十六进制文字。
std::wstring PrivateCandidateHex(std::uint64_t value) {
    wchar_t text[24]{}; // 足够容纳0x前缀、16位数字和终止字符。
    swprintf_s(text, L"0x%llX", static_cast<unsigned long long>(value));
    return text;
}

// 返回原采样中的记录段与记录序号，绝不以来源序号替代文件坐标。
std::wstring PrivateCandidateCoordinate(const private_execution::PrivateMemoryCall& call) {
    return call.evidence.raw ? L"第 " + std::to_wstring(call.evidence.raw->segmentOrdinal) + L" 段第 " +
        std::to_wstring(call.evidence.raw->sequence) + L" 条" : std::wstring(L"位置未知");
}

// 将已准备的子范围及其 API 来源显示到范围草稿说明与记录里。
std::wstring FormatLightPrivateExecutionOrigin(const private_execution::PrivateExecutionRangeDraft& draft) {
    return L"候选来源：" + PrivateCandidateCoordinate(draft.origin) + L" · " + Wide(draft.origin.record.operation) +
        L"\r\n目标进程：PID " + std::to_wstring(draft.targetPid) + L" · " + Ui::FormatStartedAt(draft.targetCreationFileTime) +
        L"\r\n范围：" + PrivateCandidateHex(draft.address) + L" · " + Ui::FormatCount(draft.bytes) +
        L" 字节\r\n这段内存现在是否还在、是否已被释放未知；纳入时由监控会话重新核对。";
}

// 生成列表选中行的唯一详情；复制、搜索及导出都使用这份结果。
std::wstring FormatLightPrivateExecutionCandidate(const private_execution::PrivateExecutionCandidate& candidate)
{
    const bool unmap = candidate.origin.record.apiMemoryLifecycle &&
        Ksword::Evidence::IsApiMemoryUnmap(*candidate.origin.record.apiMemoryLifecycle); // 请求没有输出范围或保护。
    std::wstring text = !unmap && candidate.rangeCandidate ? L"可以作为执行范围候选" : L"不能作为执行范围候选";
    if (unmap)
    {
        text += L"：这是解除映射请求，实际范围未知";
    }
    else
    {
        text += candidate.executableProtection ? L"\r\n新保护包含执行权限" : L"\r\n新保护不含执行权限";
    }
    text += candidate.strongTarget ? L" · 目标进程已确认" : L" · 目标进程未确认";
    AppendCall(text, candidate.origin);
    text += L"\r\n候选原因：" + Wide(candidate.reason);
    text += L"\r\n之后相关的释放请求：" + std::to_wstring(candidate.freeRequestCount) + L" 个（列出 " +
        std::to_wstring(candidate.freeRequests.size()) + L" 个）";
    for (const auto& link : candidate.freeRequests) // 保留每个相关释放请求的原调用。
    {
        text += L"\r\n\r\n之后的释放请求：";
        text += link.requestedRangeOverlaps ? L"请求范围与候选相交" : L"请求范围是否相交未知或不相交";
        text += link.requestedBaseInside ? L" · 请求地址在候选范围内" : L" · 请求地址不在候选范围内";
        AppendCall(text, link.call);
    }
    text += unmap ? L"\r\n\r\n解除映射只记录了输入地址和返回值；实际范围、后续执行与因果未知。" :
        L"\r\n\r\n实际释放范围和当前是否还在都未知；分配成功或带执行权限只说明保护设置，要看是否真的执行需用执行范围监视。";
    return text;
}

// 输入同一候选及 A/B 视角，输出互补的精简单元格；详情仍保留全部字段。
std::vector<std::wstring> LightPrivateExecutionCandidateCells(const private_execution::PrivateExecutionCandidate& candidate, bool provenance)
{
    const auto& call = candidate.origin; // 每行一个原调用，不跨行合并分配。
    if (provenance)
    {
        return {PrivateCandidateCoordinate(call), Wide(call.evidence.sourceId) + L" / " + Wide(call.evidence.sourceEpoch),
            call.evidence.sourceSequence ? std::to_wstring(*call.evidence.sourceSequence) : std::wstring(L"未知"),
            std::to_wstring(candidate.freeRequestCount)};
    }
    const auto& f = call.record.apiMemoryLifecycle; // 本行严格解码后的字段，可空时显示未知。
    const bool free = f && Ksword::Evidence::IsApiMemoryFree(*f); // 只有释放显示“释放请求”。
    const bool unmap = f && Ksword::Evidence::IsApiMemoryUnmap(*f); // 不借用释放或保护标签。
    const bool rangeOperation = f && (f->operation == Ksword::Evidence::ApiMemoryOperation::Allocate ||
        f->operation == Ksword::Evidence::ApiMemoryOperation::Protect); // 只有两类操作有实际输出范围。
    constexpr auto outputFlags = Ksword::Evidence::ApiMemoryOutputBase | Ksword::Evidence::ApiMemoryOutputBytes;
    const bool actualRange = rangeOperation && f->returnValid && f->status >= 0 &&
        (f->flags & outputFlags) == outputFlags; // 两项范围必须来自同一次成功返回。
    return {Operation(call),
        ProcessText(f && (f->flags & Ksword::Evidence::ApiMemoryTargetIdentity) != 0, f ? f->targetPid : 0, f ? f->targetCreationFileTime : 0),
        actualRange ? PrivateCandidateHex(f->outputBase) : std::wstring(L"实际范围未知"),
        actualRange ? Ui::FormatCount(f->outputBytes) : std::wstring(L"未知"),
        unmap ? std::wstring(L"无（解除映射请求）") : free ? std::wstring(L"无（释放请求）") :
        rangeOperation ? PrivateCandidateHex(f->newProtection) + (candidate.executableProtection ? L" · 可执行" : L" · 不可执行") :
        std::wstring(L"未知")};
}
} // namespace Ksword::Features::BehaviorAnalysis
