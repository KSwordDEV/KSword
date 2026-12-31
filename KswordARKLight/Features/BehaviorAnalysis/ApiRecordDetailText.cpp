#include "ApiRecordDetailText.h"
#include "NativeExecutionPresentation.h"
#include "RecordedProcessNames.h"

#include "../../Ui/AddressInput.h"
#include "../../Ui/TimeFormat.h"
#include "../../../shared/evidence/ApiCallbackEntryProjection.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"
#include "../../../shared/evidence/ApiNativeProcessCreateProjection.h"
#include "../../../shared/evidence/ApiSectionMapProjection.h"
#include "../../../shared/evidence/ApiTransferSourceView.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"

#include <cwchar>
#include <initializer_list>
#include <string_view>
#include <utility>

// API 结构化记录详情的实现：结论只写用户判断所需的事实，原始字段与 JSON 放进技术信息。
// 全部值来自已核验的同一条记录，缺失的字段写“未知”，不从其它记录或现场补值。

namespace Ksword::Features::BehaviorAnalysis {
namespace {

using ks::r3::process::Utf8ToWide;

// 向多行文本追加“名称：值”一行；首行不加换行。
// 调用：Line(text, L"结果", L"成功")。入参：目标文本、名称、值。无返回值。
void Line(std::wstring& text, std::wstring_view label, const std::wstring& value)
{
    if (!text.empty()) {
        text += L"\r\n";
    }
    text.append(label);
    text += L"：";
    text += value;
}

// 已知时写十进制数，否则写“未知”。调用：KnownNumber(fields.targetPid, hasTarget)。
std::wstring KnownNumber(std::uint64_t value, bool known)
{
    return known ? std::to_wstring(value) : std::wstring(L"未知");
}

// 已知时写 0x 十六进制地址，否则写“未知”。调用：KnownAddress(fields.address, hasAddress)。
std::wstring KnownAddress(std::uint64_t value, bool known)
{
    return known ? Ui::FormatAddress(value) : std::wstring(L"未知");
}

// 已知时写“N 字节”，否则写“未知”。调用：KnownBytes(fields.requestedBytes, hasBytes)。
std::wstring KnownBytes(std::uint64_t value, bool known)
{
    return known ? std::to_wstring(value) + L" 字节" : std::wstring(L"未知");
}

// 写 FILETIME 原值（技术信息用），未知时写“未知”。调用：RawFileTime(fields.actorCreationFileTime, hasActor)。
std::wstring RawFileTime(std::uint64_t value, bool known)
{
    return known ? Ui::FormatFileTimeRaw(value) : std::wstring(L"未知");
}

// 目标身份调用前后是否一致。调用：StableText(identityKnown, stableBit)。
std::wstring StableText(bool identityKnown, bool stable)
{
    if (!identityKnown) {
        return L"未知";
    }
    return stable ? L"调用前后一致" : L"调用前后不一致";
}

// 调用进入与返回时的计时器刻度（技术信息用）。调用：QpcPair(enter, enterKnown, ret, retKnown)。
std::wstring QpcPair(std::uint64_t enterQpc, bool enterKnown, std::uint64_t returnQpc, bool returnKnown)
{
    return KnownNumber(enterQpc, enterKnown) + L" / " + KnownNumber(returnQpc, returnKnown);
}

// 内存保护值写成“读写执行（0x40）”；修饰位追加在后面。调用：ProtectionText(fields.newProtection)。
std::wstring ProtectionText(std::uint64_t value)
{
    const wchar_t* name = L"其它"; // 基本保护类型名称。
    switch (value & 0xFFu) {
    case 0x01: name = L"不可访问"; break;
    case 0x02: name = L"只读"; break;
    case 0x04: name = L"读写"; break;
    case 0x08: name = L"写时复制"; break;
    case 0x10: name = L"仅执行"; break;
    case 0x20: name = L"执行、读"; break;
    case 0x40: name = L"执行、读写"; break;
    case 0x80: name = L"执行、写时复制"; break;
    default: break;
    }
    std::wstring text = name; // 名称与修饰位。
    if (value & 0x100u) text += L" + 保护页";
    if (value & 0x200u) text += L" + 不缓存";
    if (value & 0x400u) text += L" + 写合并";
    return text + L"（" + Ui::FormatAddress(value) + L"）";
}

// 位标志集合写成“名称、名称（0x…）”；没有已知位时只写十六进制。
// 调用：FlagText(value, {{0x1000, L"提交"}, ...})。入参：值与位名表。返回：界面文字。
std::wstring FlagText(std::uint64_t value, std::initializer_list<std::pair<std::uint64_t, const wchar_t*>> names)
{
    std::wstring text; // 已识别的位名称。
    for (const auto& [bit, label] : names) {
        if (value & bit) {
            text += (text.empty() ? L"" : L"、");
            text += label;
        }
    }
    return text.empty() ? Ui::FormatAddress(value) : text + L"（" + Ui::FormatAddress(value) + L"）";
}

// 分配类型（AllocationType）。
std::wstring AllocationTypeText(std::uint64_t value)
{
    return FlagText(value, {{0x1000, L"提交"}, {0x2000, L"保留"}, {0x80000, L"重置"}, {0x100000, L"自顶向下"},
        {0x200000, L"写入监视"}, {0x400000, L"物理内存"}, {0x1000000, L"撤销重置"}, {0x20000000, L"大页"}});
}

// 释放方式（FreeType）。
std::wstring FreeTypeText(std::uint64_t value)
{
    return FlagText(value, {{0x4000, L"取消提交"}, {0x8000, L"释放"}});
}

// 记录 JSON 原文（技术信息末尾）。
std::wstring JsonText(const Ksword::Evidence::JsonValue& document)
{
    return Utf8ToWide(Ksword::Evidence::WriteJson(document, 2));
}

// 回调进入前观察：回调地址、注册者与即将执行回调的线程。
ApiRecordDetailParts CallbackEntryDetail(const EvidenceRecord& record)
{
    const auto& fields = record.apiCallbackEntry->fields; // 注册与进入前两套身份。
    ApiRecordDetailParts parts; // 返回的两段文字。
    parts.summary = L"回调进入前观察\r\n" + std::wstring(CallbackEntryObservationNote());
    Line(parts.summary, L"回调地址", Ui::FormatAddress(fields.callbackAddress));
    Line(parts.summary, L"注册回调的进程", FormatRecordProcess(record, fields.registeringPid,
        fields.registeringProcessCreationFileTime, fields.registeringPid != 0));
    Line(parts.summary, L"注册回调的线程", FormatRecordThread(fields.registeringTid,
        fields.registeringThreadCreationFileTime, fields.registeringTid != 0));
    Line(parts.summary, L"即将执行回调的进程", FormatRecordProcess(record, fields.currentPid,
        fields.currentProcessCreationFileTime, fields.currentPid != 0));
    Line(parts.summary, L"即将执行回调的线程", FormatRecordThread(fields.currentTid,
        fields.currentThreadCreationFileTime, fields.currentTid != 0));
    parts.technical = JsonText(Ksword::Evidence::ApiCallbackEntrySourceDocument(*record.apiCallbackEntry));
    return parts;
}

// 上下文恢复请求：只有调用前请求。
ApiRecordDetailParts ContextRestoreDetail(const EvidenceRecord& record)
{
    ApiRecordDetailParts parts; // 返回的两段文字。
    parts.summary = L"上下文恢复请求\r\n只记录调用前的请求；调用结果、耗时和最终恢复的 IP 未知。";
    parts.technical = JsonText(Ksword::Evidence::ApiContextRestoreSourceDocument(*record.apiContextRestore));
    return parts;
}

// NT 进程创建：结果、创建者、新进程与初始线程。
ApiRecordDetailParts NativeProcessCreateDetail(const EvidenceRecord& record)
{
    using namespace Ksword::Evidence;
    const auto& fields = *record.apiNativeProcessCreate; // 严格核验的 ANPC1 字段。
    const auto outcome = ApiNativeProcessCreateCallOutcome(fields); // 由原 NTSTATUS 判定的结果。
    ApiRecordDetailParts parts; // 返回的两段文字。
    parts.summary = L"创建进程（NT 调用）";
    std::wstring result = outcome == ApiNativeProcessCreateOutcome::Succeeded ? L"成功"
        : outcome == ApiNativeProcessCreateOutcome::Failed ? L"失败" : L"未知"; // 结果文字。
    if (fields.flags & NativeCreateReturned) {
        result += L"（状态 " + FormatNtStatusCode(fields.ntStatus) + L"）";
    }
    Line(parts.summary, L"结果", result);
    Line(parts.summary, L"创建者", FormatRecordProcess(record, fields.creatorPid, fields.creatorCreationFileTime,
        (fields.flags & NativeCreateCreatorProcess) != 0));
    Line(parts.summary, L"新进程", FormatRecordProcess(record, fields.targetPid, fields.targetCreationFileTime,
        (fields.flags & NativeCreateTargetProcess) != 0));
    Line(parts.summary, L"初始线程", FormatRecordThread(fields.targetTid, fields.targetThreadCreationFileTime,
        (fields.flags & NativeCreateTargetThread) != 0));
    parts.technical = JsonText(ApiNativeProcessCreateSourceDocument(fields));
    return parts;
}

// Win32 进程创建：结果、创建者、新进程与初始线程，并说明本条只记录创建调用。
ApiRecordDetailParts ProcessCreateDetail(const EvidenceRecord& record)
{
    using namespace Ksword::Evidence;
    const auto& fields = *record.apiProcessCreate; // 同包 APC1 字段。
    ApiRecordDetailParts parts; // 返回的两段文字。
    parts.summary = L"创建进程";
    Line(parts.summary, L"结果", record.apiProcessCreateSucceeded ? L"成功" : L"失败");
    Line(parts.summary, L"创建者", FormatRecordProcess(record, record.headerPid.value_or(0), fields.actorCreationFileTime,
        (fields.flags & ApiProcessCreateActorIdentity) != 0));
    Line(parts.summary, L"新进程", FormatRecordProcess(record, fields.targetPid, fields.targetCreationFileTime,
        (fields.flags & ApiProcessCreateTargetIdentity) != 0));
    Line(parts.summary, L"初始线程", FormatRecordThread(fields.targetTid, fields.targetThreadCreationFileTime,
        (fields.flags & ApiProcessCreateThreadIdentity) != 0));
    Line(parts.summary, L"范围", L"本条只记录创建调用；监控是否接入新进程、新进程是否执行，见对应采样的监控状态与执行记录。");
    parts.technical = JsonText(ApiProcessCreateSourceDocument(fields, record.apiProcessCreateSucceeded));
    return parts;
}

// 恢复线程：结果、目标、恢复前指令地址与挂起计数。
ApiRecordDetailParts ThreadResumeDetail(const EvidenceRecord& record)
{
    using namespace Ksword::Evidence;
    const auto& fields = *record.apiThreadResume; // 同包 AATR1 字段。
    ApiRecordDetailParts parts; // 返回的两段文字。
    parts.summary = L"恢复线程";
    Line(parts.summary, L"结果", record.threadResumeOutcome == ApiThreadResumeOutcome::Succeeded ? L"成功"
        : record.threadResumeOutcome == ApiThreadResumeOutcome::Failed ? L"失败" : L"未知");
    Line(parts.summary, L"调用进程", FormatRecordProcess(record, record.headerPid.value_or(0), fields.actorCreationFileTime,
        (fields.flags & ApiThreadResumeActorIdentity) != 0));
    Line(parts.summary, L"目标进程", FormatRecordProcess(record, fields.targetPid, fields.targetCreationFileTime,
        (fields.flags & ApiThreadResumeTargetIdentity) != 0));
    Line(parts.summary, L"目标线程", FormatRecordThread(fields.targetTid, fields.targetThreadCreationFileTime,
        (fields.flags & ApiThreadResumeThreadIdentity) != 0));
    Line(parts.summary, L"恢复前指令地址", KnownAddress(fields.observedIp, (fields.flags & ApiThreadResumeControlIp) != 0));
    Line(parts.summary, L"恢复前挂起计数", KnownNumber(fields.previousSuspendCount,
        (fields.flags & ApiThreadResumePreviousSuspendCount) != 0));
    Line(parts.summary, L"范围", L"恢复前指令地址是调用前读到的值；线程之后是否执行需看执行记录。");
    parts.technical = JsonText(ApiThreadResumeSourceDocument(fields, record.threadResumeOutcome));
    return parts;
}

// 内存生命周期：操作、结果、调用与目标进程、地址与大小、保护；字段显示条件与旧版保持一致。
ApiRecordDetailParts MemoryLifecycleDetail(const EvidenceRecord& record)
{
    using namespace Ksword::Evidence;
    const auto& f = *record.apiMemoryLifecycle; // AAIM 核验通过的不可变字段。
    const bool unmap = f.operation == ApiMemoryOperation::Unmap; // 解除映射只有原输入基址和返回状态。
    ApiRecordDetailParts parts; // 返回的两段文字。

    // 结论：操作名称与结果（NTSTATUS 附在结果后）。
    parts.summary = IsApiMemoryUnmap(f) ? L"解除内存映射" : IsApiMemoryFree(f) ? L"释放内存"
        : f.operation == ApiMemoryOperation::Protect || f.operation == ApiMemoryOperation::ProtectWin32 ? L"修改内存保护"
        : f.operation == ApiMemoryOperation::Allocate || f.operation == ApiMemoryOperation::AllocateWin32 ? L"分配内存"
        : L"内存操作";
    std::wstring result = !f.returnValid ? L"未知" : ApiMemoryLifecycleSucceeded(f) ? L"成功" : L"失败"; // 结果文字。
    if (f.returnValid) {
        result += L"（状态 " + FormatNtStatusCode(f.status) + L"）";
    }
    Line(parts.summary, L"结果", result);
    Line(parts.summary, L"调用进程", FormatRecordProcess(record, record.headerPid.value_or(0), f.actorCreationFileTime,
        (f.flags & ApiMemoryActorIdentity) != 0));
    Line(parts.summary, L"目标进程", FormatRecordProcess(record, f.targetPid, f.targetCreationFileTime,
        (f.flags & ApiMemoryTargetIdentity) != 0));

    // 地址与大小：解除映射只有输入基址；其它操作区分请求值与实际返回值。
    Line(parts.summary, unmap ? L"解除映射地址" : L"请求地址", KnownAddress(f.requestedBase, (f.flags & ApiMemoryRequestedBase) != 0));
    if (!unmap) {
        Line(parts.summary, L"请求大小", KnownBytes(f.requestedBytes, (f.flags & ApiMemoryRequestedBytes) != 0));
        Line(parts.summary, L"实际地址", KnownAddress(f.outputBase, (f.flags & ApiMemoryOutputBase) != 0));
        Line(parts.summary, L"实际大小", KnownBytes(f.outputBytes, (f.flags & ApiMemoryOutputBytes) != 0));
    }
    // 各操作只显示自身参数。
    if (f.operation == ApiMemoryOperation::Allocate) {
        Line(parts.summary, L"分配类型", AllocationTypeText(f.allocationType));
    }
    if (f.operation == ApiMemoryOperation::Allocate || f.operation == ApiMemoryOperation::Protect) {
        Line(parts.summary, L"新保护", ProtectionText(f.newProtection));
    } else if (f.operation == ApiMemoryOperation::Free) {
        Line(parts.summary, L"释放方式", FreeTypeText(f.freeType));
    }
    if (!unmap && (f.flags & ApiMemoryOldProtection)) {
        Line(parts.summary, L"原保护", ProtectionText(f.oldProtection));
    }
    Line(parts.summary, L"范围", unmap
        ? L"只记录输入地址与调用返回；实际解除的范围、之后是否执行需结合其它记录判断。"
        : L"只记录本次调用的请求与返回；释放的完整范围、之后是否执行需结合其它记录判断。");

    // 技术信息：原始数值、有效位与计时器刻度。
    const auto eventType = ApiMemoryLifecycleEventType(f); // 稳定事件类型，不作跨事件归因。
    Line(parts.technical, L"生命周期事件类型", std::wstring(eventType.begin(), eventType.end()));
    Line(parts.technical, L"字段有效位", Ui::FormatAddress(f.flags));
    Line(parts.technical, L"调用位数", std::to_wstring(f.pointerBits) + L" 位");
    Line(parts.technical, L"来源会话", std::to_wstring(record.memorySourceSession));
    Line(parts.technical, L"输入进程句柄", Ui::FormatAddress(f.inputProcessHandle));
    Line(parts.technical, L"调用进程启动时间原值", RawFileTime(f.actorCreationFileTime, (f.flags & ApiMemoryActorIdentity) != 0));
    Line(parts.technical, L"目标进程启动时间原值", RawFileTime(f.targetCreationFileTime, (f.flags & ApiMemoryTargetIdentity) != 0));
    Line(parts.technical, L"目标身份", StableText((f.flags & ApiMemoryTargetIdentity) != 0, (f.flags & ApiMemoryTargetStable) != 0));
    Line(parts.technical, L"返回值有效", f.returnValid ? L"是" : L"否");
    Line(parts.technical, L"调用进入 / 返回计时器刻度", QpcPair(f.enterQpc, f.enterQpc != 0, f.returnQpc, f.returnQpc != 0));
    Line(parts.technical, L"分配代次", L"未知");
    return parts;
}

// 写入内存 / 创建远程线程（AAIP1）：结果、进程、线程、地址与字节数。
ApiRecordDetailParts TransferDetail(const EvidenceRecord& record)
{
    using namespace Ksword::Evidence;
    const auto& fields = *record.apiTransfer; // 同一行已核验的参数及有效位。
    const auto outcome = record.apiTransferOutcome; // 按 Win32/NT 返回约定解释的结果。
    const bool targetKnown = (fields.flags & ApiInjectionTargetIdentity) != 0; // 目标进程身份是否有效。
    ApiRecordDetailParts parts; // 返回的两段文字。

    // 结论：操作、结果、调用与目标进程、新线程。
    parts.summary = fields.operation == ApiInjectionOperation::MemoryWrite ? L"写入目标进程内存"
        : fields.operation == ApiInjectionOperation::ThreadCreate ? L"在目标进程创建线程" : L"跨进程操作";
    Line(parts.summary, L"结果", outcome == ApiInjectionOutcome::Succeeded ? L"成功"
        : outcome == ApiInjectionOutcome::Failed ? L"失败"
        : outcome == ApiInjectionOutcome::Partial ? L"部分成功" : L"未知");
    Line(parts.summary, L"调用进程", FormatRecordProcess(record, record.headerPid.value_or(0), fields.actorCreationFileTime,
        (fields.flags & ApiInjectionActorIdentity) != 0));
    std::wstring target = FormatRecordProcess(record, fields.targetPid, fields.targetCreationFileTime, targetKnown); // 目标进程。
    if (targetKnown && !(fields.flags & ApiInjectionTargetStable)) {
        target += L"（调用前后身份不一致）";
    }
    Line(parts.summary, L"目标进程", target);
    if (fields.flags & ApiInjectionThreadIdentity) {
        Line(parts.summary, L"新线程", FormatRecordThread(fields.targetTid, fields.targetThreadCreationFileTime, true));
    }

    // 地址与字节数：请求范围、实际完成长度与线程入口分列。
    if (fields.flags & ApiInjectionAddress) {
        Line(parts.summary, L"写入起始地址", Ui::FormatAddress(fields.address));
    }
    if (fields.operation == ApiInjectionOperation::MemoryWrite) {
        Line(parts.summary, L"请求写入", std::to_wstring(fields.requestedBytes) + L" 字节");
    }
    if (fields.flags & ApiInjectionCompletedLength) {
        Line(parts.summary, L"实际写入", std::to_wstring(fields.completedBytes) + L" 字节");
    }
    if (fields.flags & ApiInjectionStartAddress) {
        Line(parts.summary, L"请求线程入口", Ui::FormatAddress(fields.startAddress));
    }
    Line(parts.summary, L"范围", L"只列出 API 返回确认的写入与创建请求；线程入口是请求值，是否执行需看执行记录。");

    // 技术信息：句柄、计时器刻度、FILETIME 原值与写入映射观察。
    Line(parts.technical, L"字段有效位", Ui::FormatAddress(fields.flags));
    Line(parts.technical, L"输入句柄", Ui::FormatAddress(fields.inputHandle));
    Line(parts.technical, L"调用进入 / 返回计时器刻度", QpcPair(fields.enterQpc, true, fields.returnQpc, true));
    Line(parts.technical, L"调用进程启动时间原值", RawFileTime(fields.actorCreationFileTime, (fields.flags & ApiInjectionActorIdentity) != 0));
    Line(parts.technical, L"目标进程启动时间原值", RawFileTime(fields.targetCreationFileTime, targetKnown));
    Line(parts.technical, L"新线程启动时间原值", RawFileTime(fields.targetThreadCreationFileTime,
        (fields.flags & ApiInjectionThreadIdentity) != 0));
    if (const auto mapping = BuildApiWriteMappingView(record.apiWriteMapping)) {
        parts.technical += L"\r\n" + std::wstring(mapping->name); // 写入映射观察的分组标题。
        for (const auto& field : mapping->fields) {
            Line(parts.technical, field.name, Utf8ToWide(field.value));
        }
    }
    return parts;
}

} // namespace

ApiRecordDetailParts BuildApiApcDetail(const EvidenceRecord& record)
{
    if (!record.apiApc) {
        return {};
    }
    using namespace Ksword::Evidence;
    const auto& fields = *record.apiApc; // 同一原包参数及有效位。
    const bool ntApi = record.apiClue == L"NtQueueApcThread" || record.apiClue == L"NtQueueApcThreadEx" ||
        record.apiClue == L"NtQueueApcThreadEx2"; // NT 接口有三个参数，Win32 只有一个。
    const bool hasQueueFlags = record.apiClue == L"QueueUserAPC2" || record.apiClue == L"NtQueueApcThreadEx2"; // 带调度标志的接口。
    ApiRecordDetailParts parts; // 返回的两段文字。

    // 结论：结果、进程、线程、例程地址与参数。
    parts.summary = L"APC 入队";
    Line(parts.summary, L"结果", record.apcOutcome == ApiApcQueueOutcome::Accepted ? L"已接受入队"
        : record.apcOutcome == ApiApcQueueOutcome::Failed ? L"失败" : L"未知");
    Line(parts.summary, L"调用进程", FormatRecordProcess(record, record.headerPid.value_or(0), fields.actorCreationFileTime,
        (fields.flags & ApiApcActorIdentity) != 0));
    Line(parts.summary, L"目标进程", FormatRecordProcess(record, fields.targetPid, fields.targetCreationFileTime,
        (fields.flags & ApiApcTargetIdentity) != 0));
    Line(parts.summary, L"目标线程", FormatRecordThread(fields.targetTid, fields.targetThreadCreationFileTime,
        (fields.flags & ApiApcThreadIdentity) != 0));
    Line(parts.summary, L"APC 例程地址", KnownAddress(fields.routineAddress, (fields.flags & ApiApcRoutineAddress) != 0));
    Line(parts.summary, L"参数 1", Ui::FormatAddress(fields.argument1));
    Line(parts.summary, L"参数 2", ntApi ? Ui::FormatAddress(fields.argument2) : std::wstring(L"不适用"));
    Line(parts.summary, L"参数 3", ntApi ? Ui::FormatAddress(fields.argument3) : std::wstring(L"不适用"));
    if (hasQueueFlags) {
        Line(parts.summary, L"调度标志", KnownAddress(fields.queueFlags, (fields.flags & ApiApcQueueFlags) != 0));
    }
    Line(parts.summary, L"范围", L"入队成功后 APC 是否投递或执行需看执行记录；例程地址为请求值。");

    // 技术信息：操作类型、有效位、句柄、计时器刻度与 FILETIME 原值。
    Line(parts.technical, L"操作类型", std::to_wstring(static_cast<std::uint64_t>(fields.operation)));
    Line(parts.technical, L"字段有效位", Ui::FormatAddress(fields.flags));
    Line(parts.technical, L"输入线程句柄", Ui::FormatAddress(fields.inputThreadHandle));
    if (record.apiClue == L"NtQueueApcThreadEx" || record.apiClue == L"NtQueueApcThreadEx2") {
        Line(parts.technical, L"Reserve 句柄", Ui::FormatAddress(fields.reserveHandle));
    }
    Line(parts.technical, L"调用进入 / 返回计时器刻度", QpcPair(fields.enterQpc, true, fields.returnQpc, true));
    Line(parts.technical, L"调用进程启动时间原值", RawFileTime(fields.actorCreationFileTime, (fields.flags & ApiApcActorIdentity) != 0));
    Line(parts.technical, L"目标进程启动时间原值", RawFileTime(fields.targetCreationFileTime, (fields.flags & ApiApcTargetIdentity) != 0));
    Line(parts.technical, L"目标线程启动时间原值", RawFileTime(fields.targetThreadCreationFileTime,
        (fields.flags & ApiApcThreadIdentity) != 0));
    Line(parts.technical, L"目标身份", StableText(true, (fields.flags & ApiApcTargetStable) != 0));
    return parts;
}

ApiRecordDetailParts BuildApiContextDetail(const EvidenceRecord& record)
{
    if (!record.apiContext) {
        return {};
    }
    using namespace Ksword::Evidence;
    const auto& fields = *record.apiContext; // 当前调用的请求参数，不是当前线程上下文。
    const bool controlKnown = (fields.flags & ApiContextControlRegisters) != 0; // IP/SP 请求值是否已读取。
    const bool identitiesKnown = (fields.flags & (ApiContextTargetIdentity | ApiContextThreadIdentity)) ==
        (ApiContextTargetIdentity | ApiContextThreadIdentity); // 稳定性复核是否具备完整目标身份。
    ApiRecordDetailParts parts; // 返回的两段文字。

    // 结论：结果、进程、线程与请求的寄存器值。
    parts.summary = L"设置线程上下文";
    Line(parts.summary, L"结果", record.contextOutcome == ApiContextOutcome::Accepted ? L"已接受请求"
        : record.contextOutcome == ApiContextOutcome::Failed ? L"失败" : L"未知");
    Line(parts.summary, L"调用进程", FormatRecordProcess(record, record.headerPid.value_or(0), fields.actorCreationFileTime,
        (fields.flags & ApiContextActorIdentity) != 0));
    Line(parts.summary, L"目标进程", FormatRecordProcess(record, fields.targetPid, fields.targetCreationFileTime,
        (fields.flags & ApiContextTargetIdentity) != 0));
    Line(parts.summary, L"目标线程", FormatRecordThread(fields.targetTid, fields.targetThreadCreationFileTime,
        (fields.flags & ApiContextThreadIdentity) != 0));
    Line(parts.summary, L"请求指令指针（IP）", KnownAddress(fields.requestedIp, controlKnown));
    Line(parts.summary, L"请求栈指针（SP）", KnownAddress(fields.requestedSp, controlKnown));
    Line(parts.summary, L"请求寄存器组（ContextFlags）", KnownAddress(fields.contextFlags, (fields.flags & ApiContextFlags) != 0));
    Line(parts.summary, L"请求上下文位数", std::to_wstring(fields.contextArchitecture) + L" 位");
    Line(parts.summary, L"范围", L"IP、SP 与寄存器组都是请求值；上下文是否生效、之后是否执行需看执行记录。");

    // 技术信息：操作类型、有效位、句柄与输入地址、计时器刻度、FILETIME 原值。
    Line(parts.technical, L"操作类型", std::to_wstring(static_cast<std::uint64_t>(fields.operation)));
    Line(parts.technical, L"字段有效位", Ui::FormatAddress(fields.flags));
    Line(parts.technical, L"输入线程句柄", Ui::FormatAddress(fields.inputThreadHandle));
    Line(parts.technical, L"输入 CONTEXT 地址", Ui::FormatAddress(fields.inputContextAddress));
    Line(parts.technical, L"调用进入 / 返回计时器刻度", QpcPair(fields.enterQpc, true, fields.returnQpc, true));
    Line(parts.technical, L"调用进程启动时间原值", RawFileTime(fields.actorCreationFileTime, (fields.flags & ApiContextActorIdentity) != 0));
    Line(parts.technical, L"目标进程启动时间原值", RawFileTime(fields.targetCreationFileTime, (fields.flags & ApiContextTargetIdentity) != 0));
    Line(parts.technical, L"目标线程启动时间原值", RawFileTime(fields.targetThreadCreationFileTime,
        (fields.flags & ApiContextThreadIdentity) != 0));
    Line(parts.technical, L"目标身份", StableText(identitiesKnown, (fields.flags & ApiContextTargetStable) != 0));
    return parts;
}

ApiRecordDetailParts BuildApiSectionMapDetail(const EvidenceRecord& record)
{
    if (!record.apiSectionMap) {
        return {};
    }
    using namespace Ksword::Evidence;
    const auto& fields = *record.apiSectionMap; // 公共范围投影字段。
    ApiRecordDetailParts parts; // 返回的两段文字。

    // 结论：结果、进程、请求与实际映射范围、保护。
    parts.summary = L"映射节视图";
    Line(parts.summary, L"结果", record.sectionMapOutcome == ApiSectionMapOutcome::Accepted ? L"已接受请求"
        : record.sectionMapOutcome == ApiSectionMapOutcome::Failed ? L"失败" : L"未知");
    Line(parts.summary, L"调用进程", FormatRecordProcess(record, record.headerPid.value_or(0), fields.actorCreationFileTime,
        (fields.flags & ApiSectionMapActorIdentity) != 0));
    Line(parts.summary, L"目标进程", FormatRecordProcess(record, fields.targetPid, fields.targetCreationFileTime,
        (fields.flags & ApiSectionMapTargetIdentity) != 0));
    Line(parts.summary, L"请求地址", KnownAddress(fields.requestedBase, (fields.flags & ApiSectionMapRequestedBase) != 0));
    Line(parts.summary, L"请求大小", KnownBytes(fields.requestedBytes, (fields.flags & ApiSectionMapRequestedBytes) != 0));
    Line(parts.summary, L"实际地址", KnownAddress(fields.mappedBase, (fields.flags & ApiSectionMapMappedBase) != 0));
    Line(parts.summary, L"实际大小", KnownBytes(fields.mappedBytes, (fields.flags & ApiSectionMapMappedBytes) != 0));
    Line(parts.summary, L"请求保护", ProtectionText(fields.requestedProtection));
    Line(parts.summary, L"范围", L"只记录映射调用的请求与返回；视图内容、之后是否执行需结合其它记录判断。");

    // 技术信息：与主程序同源的完整字段视图。
    const auto source = ApiSectionMapSourceDocument(*record.apiSectionMap, record.apiSectionMapReturn,
        record.sectionMapOutcome, record.apiSectionMapPacket); // 唯一原值文档。
    const auto group = BuildApiSectionMapSourceView(source); // 不保留另一套字段列表。
    for (const auto& field : group.fields) {
        Line(parts.technical, std::wstring(field.name), Utf8ToWide(field.value));
    }
    return parts;
}

ApiRecordDetailParts BuildApiRecordDetail(const EvidenceRecord& record)
{
    // 分支顺序与旧版 ApiTransferDetails 相同：一条记录只按第一种匹配的结构字段格式化。
    if (record.apiCallbackEntry) return CallbackEntryDetail(record);
    if (record.apiContextRestore) return ContextRestoreDetail(record);
    if (record.apiNativeProcessCreate) return NativeProcessCreateDetail(record);
    if (record.apiProcessCreate) return ProcessCreateDetail(record);
    if (record.apiThreadResume) return ThreadResumeDetail(record);
    if (record.apiMemoryLifecycle) return MemoryLifecycleDetail(record);
    if (record.apiContext) return BuildApiContextDetail(record);
    if (record.apiSectionMap) return BuildApiSectionMapDetail(record);
    if (record.apiApc) return BuildApiApcDetail(record);
    if (record.apiTransfer) return TransferDetail(record);
    return {};
}

std::wstring CombineApiRecordDetail(const ApiRecordDetailParts& parts)
{
    if (parts.summary.empty() && parts.technical.empty()) {
        return {};
    }
    std::wstring text = parts.summary; // 结论在前。
    if (!parts.technical.empty()) {
        text += L"\r\n\r\n技术信息\r\n" + parts.technical;
    }
    return text + L"\r\n";
}

std::vector<ApiDetailAddress> CollectApiRecordAddresses(const EvidenceRecord& record)
{
    using namespace Ksword::Evidence;
    std::vector<ApiDetailAddress> addresses; // 按详情顺序收集的地址。
    // 输入用途、地址、是否已知与所属进程；只收集已知地址。
    const auto add = [&addresses](const wchar_t* label, std::uint64_t address, bool known,
        std::uint64_t processId, std::uint64_t creation) {
        if (known) {
            addresses.push_back({label, address, static_cast<std::uint32_t>(processId), creation});
        }
    };
    if (record.apiCallbackEntry) {
        const auto& fields = record.apiCallbackEntry->fields; // 回调地址属于即将执行回调的进程。
        add(L"回调地址", fields.callbackAddress, true, fields.currentPid, fields.currentProcessCreationFileTime);
    } else if (record.apiThreadResume) {
        const auto& fields = *record.apiThreadResume; // 恢复前 IP 属于目标进程。
        add(L"恢复前指令地址", fields.observedIp, (fields.flags & ApiThreadResumeControlIp) != 0,
            fields.targetPid, fields.targetCreationFileTime);
    } else if (record.apiMemoryLifecycle) {
        const auto& f = *record.apiMemoryLifecycle; // 地址属于目标进程。
        add(L"请求地址", f.requestedBase, (f.flags & ApiMemoryRequestedBase) != 0, f.targetPid, f.targetCreationFileTime);
        add(L"实际地址", f.outputBase, (f.flags & ApiMemoryOutputBase) != 0, f.targetPid, f.targetCreationFileTime);
    } else if (record.apiContext) {
        const auto& fields = *record.apiContext; // 请求 IP/SP 属于目标进程。
        const bool registersKnown = (fields.flags & ApiContextControlRegisters) != 0; // IP/SP 请求值是否已读取。
        add(L"请求指令指针（IP）", fields.requestedIp, registersKnown, fields.targetPid, fields.targetCreationFileTime);
        add(L"请求栈指针（SP）", fields.requestedSp, registersKnown, fields.targetPid, fields.targetCreationFileTime);
    } else if (record.apiSectionMap) {
        const auto& fields = *record.apiSectionMap; // 映射地址属于目标进程。
        add(L"请求地址", fields.requestedBase, (fields.flags & ApiSectionMapRequestedBase) != 0,
            fields.targetPid, fields.targetCreationFileTime);
        add(L"实际地址", fields.mappedBase, (fields.flags & ApiSectionMapMappedBase) != 0,
            fields.targetPid, fields.targetCreationFileTime);
    } else if (record.apiApc) {
        const auto& fields = *record.apiApc; // 例程地址属于目标进程。
        add(L"APC 例程地址", fields.routineAddress, (fields.flags & ApiApcRoutineAddress) != 0,
            fields.targetPid, fields.targetCreationFileTime);
    } else if (record.apiTransfer) {
        const auto& fields = *record.apiTransfer; // 写入地址与线程入口属于目标进程。
        add(L"写入起始地址", fields.address, (fields.flags & ApiInjectionAddress) != 0,
            fields.targetPid, fields.targetCreationFileTime);
        add(L"请求线程入口", fields.startAddress, (fields.flags & ApiInjectionStartAddress) != 0,
            fields.targetPid, fields.targetCreationFileTime);
    }
    return addresses;
}

std::wstring FormatNtStatusCode(std::int32_t status)
{
    wchar_t text[16]{}; // “0xC0000005”格式化缓冲。
    swprintf_s(text, L"0x%08X", static_cast<unsigned int>(static_cast<std::uint32_t>(status)));
    return text;
}

std::wstring FormatRecordProcess(const EvidenceRecord& record, std::uint64_t processId,
    std::uint64_t creation100ns, bool known)
{
    if (!known || processId == 0) {
        return L"未知";
    }
    // 名称只取同一记录里 PID 与启动时间都相符的资料：来源进程用报头名称，目标进程用已保存的目标映像。
    std::wstring name; // 已保存的映像名，可为空。
    if (record.headerPid && *record.headerPid == processId && RecordedSourceCreation(record) == creation100ns) {
        name = RecordedSourceName(record);
    } else if (record.targetProcessImage && record.targetProcessImage->pid == processId &&
        record.targetProcessImage->creationFileTime == creation100ns) {
        name = Utf8ToWide(record.targetProcessImage->name);
    }
    return Ui::FormatProcessIdentity(name, static_cast<std::uint32_t>(processId), creation100ns);
}

std::wstring FormatRecordThread(std::uint64_t threadId, std::uint64_t creation100ns, bool known)
{
    if (!known || threadId == 0) {
        return L"未知";
    }
    return L"TID " + std::to_wstring(threadId) + L" · " + Ui::FormatStartedAt(creation100ns);
}

} // namespace Ksword::Features::BehaviorAnalysis
