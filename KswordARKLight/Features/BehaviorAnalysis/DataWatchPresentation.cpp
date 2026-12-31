#include "DataWatchPresentation.h"

#include "ApiTransferPresentation.h"
#include "NativeExecutionPresentation.h"
#include "NativeSessionApiFields.h"
#include "LightPrivateExecutionCandidatesFields.h"
#include "../../Ui/AddressInput.h"
#include "../../Ui/TimeFormat.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"

#include <algorithm>
#include <cwchar>
#include <string_view>

namespace Ksword::Features::BehaviorAnalysis {
namespace {

namespace native = ks::cli::behavior_analysis::control;
namespace rules = Ksword::BehaviorAnalysis::Rules;
using CaptureControl = Ksword::BehaviorAnalysis::ApiTransferControl;

// Wide 把后端给出的 ASCII 编号（停点 ID、阶段名等）转成宽字符，不做编码转换。
std::wstring Wide(std::string_view text) {
    return std::wstring(text.begin(), text.end());
}

// Hex 返回十六进制地址文字“0x7FF6…”；界面上的地址一律十六进制。
std::wstring Hex(std::uint64_t value) {
    return Ui::FormatAddress(value);
}

// StageText 返回“（阶段 xxx，Win32 n）”形式的技术后缀；阶段为空且错误码为 0 时返回空串。
// 入参 stage：后端稳定阶段名（可为空指针）；win32：Win32 错误码。
std::wstring StageText(const char* stage, unsigned long win32) {
    const std::string_view name = stage ? stage : "";
    if (name.empty() && win32 == 0) return {};
    std::wstring text = L"（";
    if (!name.empty()) text += L"阶段 " + Wide(name);
    if (win32 != 0) text += (name.empty() ? L"" : L"，") + std::wstring(L"Win32 ") + std::to_wstring(win32);
    return text + L"）";
}

// YesNo 返回“是/否”。
const wchar_t* YesNo(bool value) {
    return value ? L"是" : L"否";
}

// ThreadText 返回“线程 TID n · 启动于 …”；线程启动时间为 0 时写“启动时间未确认”。
std::wstring ThreadText(std::uint64_t tid, std::uint64_t creation) {
    return L"线程 TID " + std::to_wstring(tid) + L" · " +
        (creation ? Ui::FormatStartedAt(creation) : std::wstring(L"启动时间未确认"));
}

// ImageWriteMode 判断当前会话是否为“映像页被写入前”模式（转换后以当前绑定为准）。
bool ImageWriteMode(const LightDataWatchSnapshot& status) {
    return status.binding ? status.binding->imageWritePages : status.request.imageWritePages;
}

// ExecutionMode 判断当前会话是否监视执行（不是写入）。
bool ExecutionMode(const LightDataWatchSnapshot& status) {
    return !ImageWriteMode(status) && (status.binding ? status.binding->writeWatchBytes == 0
        : status.request.privateExecution || status.request.imageExecutionAttachment || status.request.suspendedImageLaunch);
}

// ImageFunctionMode 判断当前会话是否为模块函数断点（含启动程序入口）。
bool ImageFunctionMode(const LightDataWatchSnapshot& status) {
    return status.binding
        ? ExecutionMode(status) && !status.binding->rangeBytes && !status.binding->explicitPrivateAddress &&
            !status.binding->executePointerExport && (status.binding->moduleBase != 0 || status.binding->waitingForModule)
        : status.request.imageExecutionAttachment || status.request.suspendedImageLaunch;
}

// PageRangeMode 判断当前会话是否为“执行范围内任一页”。
bool PageRangeMode(const LightDataWatchSnapshot& status) {
    return !ImageWriteMode(status) &&
        (status.binding ? status.binding->rangeBytes != 0 : status.request.privateRangeBytes != 0);
}

// ObjectText 返回本次请求的“监视对象 · 触发方式”说明。
std::wstring ObjectText(const LightDataWatchRequest& request) {
    if (request.suspendedImageLaunch) return L"启动程序 · 停在程序入口";
    if (request.imageWritePages) return L"已有进程的地址 · 映像页被写入前";
    if (request.imageExecutionAttachment) return request.imageRva ? L"已有进程的函数 · 按模块内偏移" : L"已有进程的函数 · 按导出函数名";
    if (request.privateAddress) {
        return request.privateRangeBytes ? L"已有进程的地址 · 执行范围内任一页"
            : request.privateExecution ? L"已有进程的地址 · 执行到该地址时" : L"已有进程的地址 · 写入该地址时";
    }
    if (!request.executable.empty()) {
        return request.privateExecution ? L"配合程序 · 指针指向的入口被执行时"
            : request.indirect ? L"配合程序 · 指针指向的区间被写入时" : L"配合程序 · 数据导出被写入时";
    }
    return L"尚未开始";
}

// AppendThreadEnrollment 追加线程登记来源（同一事件的线程登记记录）；零值与未知分别显示。
void AppendThreadEnrollment(std::wstring& text, const std::optional<native::NativeThreadEnrollment>& enrollment) {
    text += enrollment ? L"\r\n线程登记来源：同一事件的线程登记记录" : L"\r\n线程登记来源：未知";
    text += L"\r\n登记时已有停点数：" + (enrollment ? std::to_wstring(enrollment->enrolledAfterStop) : std::wstring(L"未知"));
    text += L"\r\n事件发生时已登记线程数：" + (enrollment ? std::to_wstring(enrollment->enrolledThreads) : std::wstring(L"未知"));
    if (enrollment) {
        const auto& thread = enrollment->thread; // 事件线程本身，不由页面当前选择补造。
        text += L"\r\n触发线程：" + ThreadText(thread.tid, thread.creationTime) +
            L"（启动时间原值 " + Ui::FormatFileTimeRaw(thread.creationTime) + L"）";
        text += L"\r\n进程实例编号：" + Wide(thread.identity.processInstanceId);
        text += L"\r\n线程实例编号：" + Wide(thread.identity.threadId);
    }
}

// AppendConditionReceipt 追加本次条件与判定计数；只读启动时冻结的条件原文，不读当前编辑框。
// 语法说明不再混入记录（放在条件输入框的帮助里）。
void AppendConditionReceipt(std::wstring& text, const LightDataWatchSnapshot& result) {
    const auto& report = result.condition; // 监控会话发布的真/假/未知计数。
    text += L"\r\n停下条件：" + result.request.condition;
    if (result.displayedStop && result.stopReason == native::NativeStopReason::ManualPause) {
        text += L"\r\n当前是手动暂停，不判断条件，也不会自动继续；下面的计数来自之前的真实命中。";
    }
    const auto observed = result.conditionStopObservation ? result.conditionStopObservation : result.displayedStop;
    const auto* observedResponsibility = observed ? native::DataWatchHeldStop(*observed) : nullptr;
    const bool matchingDecision = observedResponsibility && observed->group && report.last &&
        report.last->event == observedResponsibility->event && report.last->groupId == observedResponsibility->groupId &&
        report.last->stateRevision == observed->group->stateRevision &&
        !(observed == result.displayedStop && (result.stopReason == native::NativeStopReason::ManualPause ||
            native::IsDataWatchStepStop(*observed)));
    if (result.conditionStopObservation && observedResponsibility && observed->group) {
        text += L"\r\n目标已停下，但条件还没有判定，暂时不能继续、单步或读取内存。";
        text += L"\r\n事件 " + std::to_wstring(observedResponsibility->event.serial) + L" · 停止组 " +
            Wide(observedResponsibility->groupId) + L" · 修订 " + std::to_wstring(observed->group->stateRevision);
        if (matchingDecision) text += L"\r\n同一事件已有判定结果，但没有放行操作。";
    } else if (result.displayedStop && result.displayedStop->pending && !matchingDecision &&
        result.stopReason != native::NativeStopReason::ManualPause) {
        text += L"\r\n当前停下的位置还没有判定结果；下面是更早一次的判定。";
    }
    text += L"\r\n判定为真 / 假 / 未知：" + std::to_wstring(report.trueCount) + L" / " +
        std::to_wstring(report.falseCount) + L" / " + std::to_wstring(report.unknownCount) + L" 次";
    if (!report.last) {
        return;
    }
    const auto& decision = *report.last; // 条件事件可晚于最近一次手动暂停或只读读取。
    const auto truth = decision.evaluation.truth;
    text += matchingDecision ? L"\r\n当前事件的条件：" : L"\r\n最近一次判定：";
    text += truth == rules::Truth::True ? L"真，已停下" : truth == rules::Truth::False ? L"假" : L"未知";
    text += L"（事件 " + std::to_wstring(decision.event.serial) + L" · 停止组 " + Wide(decision.groupId) +
        L" · 修订 " + std::to_wstring(decision.stateRevision) + L"）";
    if (decision.evaluation.fault != rules::EvaluationFault::None) {
        text += decision.evaluation.fault == rules::EvaluationFault::Budget ? L"\r\n条件计算超出上限，结果按未知处理" :
            decision.evaluation.fault == rules::EvaluationFault::DivisionByZero ? L"\r\n条件里出现除以零，结果按未知处理" :
            L"\r\n条件的输入无效，结果按未知处理";
        text += L"（" + Wide(rules::EvaluationFaultId(decision.evaluation.fault)) + L"）";
    }
    if (decision.failureStage) {
        // 结束并恢复后仍能查看自动继续的失败原因；正常结束不改写这条记录。
        text += L"\r\n自动继续没有确认成功" + StageText(decision.failureStage, decision.releaseError);
    } else if (decision.release == native::ReleaseResult::Continued) {
        text += L"\r\n条件为假或未知，已自动继续";
    }
}

// AppendStopRegisters 追加停下位置的寄存器与调用栈；历史停点只供查看，不参与继续或单步资格判断。
void AppendStopRegisters(std::wstring& text, const LightDataWatchSnapshot& result) {
    const auto& snapshot = result.displayedStop ? result.displayedStop : result.lastDisplayedStop;
    if (!snapshot || !snapshot->responsibility || !snapshot->pending || !snapshot->group) return;
    const auto& stop = *snapshot->responsibility;
    text += result.displayedStop ? L"\r\n\r\n当前停下位置的寄存器" : L"\r\n\r\n最近一次停下位置的寄存器（只读）";
    text += L"\r\n停点 " + Wide(stop.stopId) + L" · 事件 " + std::to_wstring(stop.event.serial) +
        L" · 修订 " + std::to_wstring(snapshot->group->stateRevision);
    text += L"\r\n停止组 " + Wide(stop.groupId);
    const auto thread = std::find_if(snapshot->frozenThreads.begin(), snapshot->frozenThreads.end(), [&](const auto& item) {
        return item.identity == stop.actualEventThread && item.tid == snapshot->pending->tid;
    });
    text += L"\r\n" + ThreadText(snapshot->pending->tid,
        thread != snapshot->frozenThreads.end() ? thread->creationTime : 0);
    if (native::IsDataWatchStepStop(*snapshot)) {
        AppendThreadEnrollment(text, LightDataWatchThreadEnrollment(*snapshot)); // 单步只取本次快照；普通命中已由最近命中展示。
    }
    text += NativeStopStackDetails(snapshot->stack); // 没有寄存器时也显示调用栈缺失或读取失败。
    const auto& registers = snapshot->registers;
    if (!registers || thread == snapshot->frozenThreads.end() || registers->thread != thread->identity ||
        stop.event != snapshot->pending->event) {
        text += L"\r\nRIP / RAX / RSP：未取得（没有同一事件线程的冻结寄存器）";
        return;
    }
    // values 用途：一行寄存器文字；零值也是有效读数，统一用完整 64 位十六进制。
    wchar_t values[96]{};
    swprintf_s(values, L"\r\nRIP：0x%016llX\r\nRAX：0x%016llX\r\nRSP：0x%016llX",
        static_cast<unsigned long long>(registers->rip), static_cast<unsigned long long>(registers->rax),
        static_cast<unsigned long long>(registers->rsp));
    text += values;
    // 其余通用寄存器与标志按原顺序显示同一事件的值。
    for (const auto& field : native::NativeStopRegisterFields) {
        if (field.value == &native::NativeStopRegisters::rip || field.value == &native::NativeStopRegisters::rax ||
            field.value == &native::NativeStopRegisters::rsp) continue;
        std::wstring label(field.name, field.name + std::char_traits<char>::length(field.name));
        for (auto& character : label) {
            if (character >= L'a' && character <= L'z') character -= L'a' - L'A';
        }
        swprintf_s(values, L"\r\n%s：0x%016llX", label.c_str(),
            static_cast<unsigned long long>((*registers).*(field.value)));
        text += values;
    }
}

// AppendBytes 追加一行字节（大写十六进制，空格分隔）；没有字节时写“无”。
void AppendBytes(std::wstring& text, const wchar_t* label, const std::vector<std::uint8_t>& bytes) {
    text += label;
    if (bytes.empty()) {
        text += L"无";
        return;
    }
    for (const auto byte : bytes) {
        wchar_t value[4]{}; // value 用途：单个字节的两位十六进制与空格。
        swprintf_s(value, L"%02X ", static_cast<unsigned int>(byte));
        text += value;
    }
}

// AppendRequest 追加本次请求的监视对象、进程和位置。
void AppendRequest(std::wstring& text, const LightDataWatchSnapshot& result) {
    const auto& request = result.request;
    text += L"\r\n\r\n监视对象：" + ObjectText(request);
    if (request.suspendedImageLaunch) {
        text += L"\r\n程序：" + request.executable;
        text += L"\r\n位置：" + DataWatchImageSiteText(request);
        if (result.launch) {
            const auto& launch = *result.launch;
            text += L"\r\n以挂起方式创建：" + std::wstring(YesNo(launch.createdSuspended));
            text += L"\r\n恢复运行前已附加：" + std::wstring(YesNo(launch.ownerAttachedBeforeResume));
            text += L"\r\n恢复运行前已设置入口断点：" + std::wstring(YesNo(launch.breakpointArmedBeforeResume));
            text += L"\r\n已解除初始挂起：" + std::wstring(YesNo(launch.initialSuspendReleased));
            text += L"\r\n入口之前运行的 TLS 回调和加载器代码不在监视范围内；API Agent 是否就绪未知。";
            text += L"\r\n启动过程" + StageText(launch.stage, launch.win32Error);
        }
    } else if (request.imageWritePages) {
        text += L"\r\n进程：" + DataWatchProcessText(request.targetPid, request.targetCreationFileTime);
        text += L"\r\n映像页起点：" + Hex(request.privateAddress) + L" · 范围 " +
            Ui::FormatCount(request.privateRangeBytes) + L" 字节 / " + std::to_wstring(request.privateRangeBytes / 4096) + L" 页";
        text += L"\r\n只支持 4 KiB 对齐、初始可写的映像页；不处理写时复制和其它程序修改保护的情况。";
    } else if (request.imageExecutionAttachment) {
        text += L"\r\n进程：" + DataWatchProcessText(request.targetPid, request.targetCreationFileTime);
        text += L"\r\n模块：" + request.executable;
        text += L"\r\n位置：" + DataWatchImageSiteText(request);
        if (!request.definitionId.empty()) text += L"\r\n来自断点定义：" + Wide(request.definitionId);
        text += L"\r\n使用硬件执行断点，不修改内存保护，不需要调试符号。";
    } else if (request.privateAddress) {
        text += L"\r\n进程：" + DataWatchProcessText(request.targetPid, request.targetCreationFileTime);
        text += (request.privateRangeBytes ? L"\r\n范围起点：" : L"\r\n地址：") + Hex(request.privateAddress);
        if (!request.privateRangeBytes && !request.privateExecution) {
            text += L" · 写入宽度 " + std::to_wstring(request.bytes) + L" 字节";
        }
        if (request.privateRangeBytes) {
            text += L"\r\n范围：" + Ui::FormatCount(request.privateRangeBytes) + L" 字节 / " +
                std::to_wstring(request.privateRangeBytes / 4096) + L" 页";
            text += L"\r\n监视期间临时去掉这段内存的执行权限，结束时恢复原保护。";
            text += L"\r\n不支持 POPF、SS、特权指令，以及需要同时打开两页的跨页取指。";
        }
    } else if (!request.executable.empty()) {
        text += L"\r\n程序：" + request.executable;
        text += L"\r\n数据导出：" + Wide(request.exportName);
        if (!request.privateExecution) text += L" · 写入宽度 " + std::to_wstring(request.bytes) + L" 字节";
    }
}

// AppendBinding 追加断点实际所在的地址与区域（来自监控会话，不随草稿变化）。
void AppendBinding(std::wstring& text, const LightDataWatchSnapshot& result) {
    if (!result.binding) return;
    const auto& binding = *result.binding;
    if (binding.waitingForModule) {
        text += L"\r\n断点状态：等待模块加载，加载前不会命中。";
        return;
    }
    text += (binding.rangeBytes ? binding.imageWritePages ? L"\r\n映像页起点：" : L"\r\n执行范围起点："
        : L"\r\n断点地址：") + Hex(binding.address);
    if (!binding.imageWritePages && !binding.writeWatchBytes && !binding.explicitPrivateAddress &&
        !binding.executePointerExport && binding.moduleBase) {
        // 只有监控会话确认过的模块基址才显示为实际位置。
        text += L"\r\n模块基址：" + Hex(binding.moduleBase);
        text += L"\r\n模块内偏移：" + Hex(binding.rva);
        if (binding.imageSha256) {
            text += L"\r\n已核对的模块文件 SHA-256：" + Wide(*binding.imageSha256);
        }
    }
    text += binding.rangeBytes ? (binding.imageWritePages ? L"\r\n写入监视范围：" : L"\r\n执行监视范围：") +
        Ui::FormatCount(binding.rangeBytes) + L" 字节 / " + std::to_wstring(binding.rangeBytes / 4096) + L" 页" :
        binding.writeWatchBytes == 0 ? std::wstring(L"\r\n当前监视：执行") :
        L"\r\n当前监视：写入 · " + std::to_wstring(binding.writeWatchBytes) + L" 字节";
    if (binding.pointerExportAddress) {
        text += L"\r\n指针导出地址：" + Hex(binding.pointerExportAddress);
    }
    if (binding.explicitPrivateAddress || binding.pointerExportAddress || binding.imageWritePages) {
        text += (binding.imageWritePages ? L"\r\n映像分配基址：" : L"\r\n私有分配基址：") + Hex(binding.allocationBase) +
            L" · 区域大小 " + Ui::FormatCount(binding.regionBytes) + L" 字节";
        wchar_t protection[24]{}; // protection 用途：内存保护值的十六进制文字。
        swprintf_s(protection, L"0x%lX", static_cast<unsigned long>(binding.regionProtection));
        text += L"\r\n所在区域：" + Hex(binding.regionBase) + L" · 保护 " + protection;
    }
    if (!binding.imageWritePages && !binding.executionRanges.empty()) {
        std::uint64_t total = 0; // total 用途：已成功纳入的执行范围合计字节数。
        for (const auto& range : binding.executionRanges) {
            total += range.bytes;
            text += L"\r\n已纳入执行范围：" + Hex(range.base) + L" · " + Ui::FormatCount(range.bytes) + L" 字节 / " +
                std::to_wstring(range.bytes / 4096) + L" 页 · 分配基址 " + Hex(range.allocationBase);
        }
        text += L"\r\n已纳入范围合计：" + Ui::FormatCount(total) + L" 字节 / " + std::to_wstring(total / 4096) + L" 页";
    }
}

// AppendControlReceipts 追加暂停、恢复失败、结束、纳入范围、单步与改为执行断点的结果。
void AppendControlReceipts(std::wstring& text, const LightDataWatchSnapshot& result) {
    if (result.armedPause) {
        const auto& pause = *result.armedPause;
        const wchar_t* state = L"未知"; // state 用途：手动暂停请求的结果。
        switch (pause.state) {
        case native::NativeArmedPauseState::Pending: state = L"已受理，等待目标停下"; break;
        case native::NativeArmedPauseState::Held: state = L"目标已停下"; break;
        case native::NativeArmedPauseState::Preempted: state = L"暂停之前目标已因其它事件停下，不算手动暂停"; break;
        case native::NativeArmedPauseState::Rejected: state = L"请求被拒绝"; break;
        case native::NativeArmedPauseState::Cancelled: state = L"请求已取消"; break;
        case native::NativeArmedPauseState::Ended: state = L"目标已结束"; break;
        case native::NativeArmedPauseState::RecoveryRequired: state = L"需要结束并恢复"; break;
        }
        text += L"\r\n\r\n手动暂停：" + std::wstring(state) + StageText(pause.stage, pause.win32Error);
        text += L"\r\n暂停的进程：" + DataWatchProcessText(pause.request.pid, pause.request.processCreationTime);
        text += L"\r\n暂停请求编号：" + Wide(pause.request.requestId);
        text += L"\r\n所属会话 / 代次：" + Wide(pause.owner.sessionId) + L" / " + Wide(pause.owner.epoch);
        if (pause.groupId) text += L"\r\n停止组：" + Wide(*pause.groupId);
        if (pause.event) text += L"\r\n事件：" + Wide(pause.event->backendInstanceId) + L" / " + std::to_wstring(pause.event->serial);
    }
    if (!result.nativeStage.empty()) {
        text += L"\r\n\r\n监控会话阶段：" + Wide(result.nativeStage);
        text += result.nativeTarget.attached ? L"\r\n目标仍附加着" : L"\r\n目标未附加";
        text += result.nativeClean ? L" · 已清理干净" : L" · 尚未清理干净";
    }
    if (result.firstRecoveryFailure) {
        const auto& failure = *result.firstRecoveryFailure;
        text += L"\r\n第一次恢复失败" + StageText(failure.stage, failure.win32Error);
        if (failure.pendingEvent) text += L" · 事件 " + std::to_wstring(failure.pendingEvent->serial);
        if (failure.releaseRequestId) text += L" · 继续请求 " + Wide(*failure.releaseRequestId);
    }
    if (result.retirement) {
        text += result.retirement->kind == native::NativeRetirementKind::Detached
            ? L"\r\n结束结果：已脱离进程" : L"\r\n结束结果：目标已退出，退出事件已放行";
    }
    if (!result.request.imageWritePages && result.executionRange) {
        const auto& range = *result.executionRange;
        text += L"\r\n\r\n纳入执行范围：" + std::wstring(range.added ? L"成功" : L"未成功") +
            (range.rollbackComplete ? L"，已还原" : L"") + StageText(range.stage, range.win32Error);
        text += L"\r\n请求范围：" + Hex(range.request.address) + L" · " + Ui::FormatCount(range.request.bytes) + L" 字节";
        text += L"\r\n请求编号：" + Wide(range.request.stop.requestId);
        text += L"\r\n停止组 / 停点：" + Wide(range.request.stop.groupId) + L" / " + Wide(range.request.stop.stopId);
        text += L"\r\n事件序号：" + std::to_wstring(range.request.stop.event.serial) + L" · 操作后修订 " + std::to_wstring(range.stateRevision);
    }
    if (!result.request.imageWritePages && result.executionRangeOrigin) {
        text += L"\r\n最近一次纳入的来源：\r\n" + FormatLightPrivateExecutionOrigin(*result.executionRangeOrigin);
    }
    if (result.step) {
        const auto& step = *result.step; // 最近一次单步的请求与地址来自同一结果。
        text += L"\r\n\r\n单步：" + std::wstring(step.resourcesRestored ? L"已完成并恢复" : L"资源尚未恢复") +
            StageText(step.stage, step.win32Error);
        text += L"\r\n起始地址：" + Hex(step.startIp) + L" · 停下地址：" +
            (step.observedIp ? Hex(*step.observedIp) : std::wstring(L"未知"));
        text += L"\r\n请求编号：" + Wide(step.request.release.requestId);
    }
}

// AppendFollowReceipts 追加“改为执行断点”的两种结果（同址写转执行、映像写入后转执行）。
void AppendFollowReceipts(std::wstring& text, const LightDataWatchSnapshot& result) {
    if (const auto& follow = result.executionFollow; !result.request.imageWritePages && follow) {
        text += L"\r\n\r\n改为执行断点：" + std::wstring(follow->converted ? L"成功" : L"未成功") +
            (follow->rollbackComplete ? L"，已还原" : L"") + StageText(follow->stage, follow->win32Error);
        text += L"\r\n请求编号：" + Wide(follow->request.stop.requestId);
        text += L"\r\n原来的写入事件单独保留。";
    }
    if (const auto& follow = result.imageExecutionFollow; follow) {
        const auto& stop = follow->request.stop; // 请求与入口取自保留的结果，不随当前草稿变化。
        text += L"\r\n\r\n映像页写入后改为执行断点：" + std::wstring(follow->converted ? L"成功" : L"未成功") +
            (follow->rollbackComplete ? L"，已还原" : L"") + StageText(follow->stage, follow->win32Error);
        if (follow->request.modulePath.empty()) {
            // 按地址转换与按模块重绑是两种请求；后者不能把未填写的地址 0 显示为执行入口。
            text += L"\r\n执行入口：" + Hex(follow->request.address);
        } else {
            text += L"\r\n模块：" + follow->request.modulePath;
            text += follow->request.rva ? L"\r\n模块内偏移：" + Hex(*follow->request.rva)
                : L"\r\n导出函数：" + ks::r3::process::Utf8ToWide(follow->request.exactExport);
        }
        text += L"\r\n原断点地址：" + Hex(follow->previousAddress);
        text += L"\r\n请求编号：" + Wide(stop.requestId);
        text += L"\r\n停止组 / 停点：" + Wide(stop.groupId) + L" / " + Wide(stop.stopId);
        text += L"\r\n修订 " + std::to_wstring(stop.expectedStateRevision) + L" · 事件 " +
            Wide(stop.event.backendInstanceId) + L" / " + std::to_wstring(stop.event.serial);
        text += L"\r\n转换后目标保持停下，需要手动继续；原来的写入记录单独保留。";
    }
}

// AppendHit 追加最近一次命中与映像页写入的详情。
void AppendHit(std::wstring& text, const LightDataWatchSnapshot& result) {
    if (result.lastHit) {
        const auto& hit = *result.lastHit;
        const bool current = result.stopReason != native::NativeStopReason::ManualPause && result.displayedStop &&
            result.displayedStop->breakpointHit; // 当前停下的位置是否就是这次写入命中。
        text += hit.execution ? L"\r\n\r\n最近执行命中" : current ? L"\r\n\r\n当前写入命中" : L"\r\n\r\n最近写入命中";
        if (hit.execution) {
            text += (result.binding && result.binding->rangeBytes ? L"：范围内执行地址 " : L"：执行地址 ") + Hex(hit.address);
        } else {
            wchar_t mask[16]{}; // mask 用途：被改变字节的位掩码。
            swprintf_s(mask, L"0x%X", static_cast<unsigned int>(hit.changedByteMask));
            text += L"：变化字节掩码 " + std::wstring(mask);
        }
        text += L"\r\n触发" + ThreadText(hit.tid, hit.threadCreation);
        text += L"\r\n命中编号：" + hit.token;
        AppendThreadEnrollment(text, hit.threadEnrollment); // 最近命中保留自己的登记记录。
    }
    const auto imageWriteStop = result.displayedStop && result.displayedStop->breakpoint &&
        result.displayedStop->breakpoint->imageWritePages && result.displayedStop->breakpoint->imageWrite
        ? result.displayedStop : result.lastImageWriteStop; // 非映像停点不覆盖最近一次映像写入。
    const auto* imageWrite = imageWriteStop && imageWriteStop->breakpoint && imageWriteStop->breakpoint->imageWrite
        ? &*imageWriteStop->breakpoint->imageWrite : nullptr;
    if (!imageWrite) return;
    text += imageWrite->completed ? L"\r\n\r\n最近映像页写入：写入已完成" : L"\r\n\r\n最近映像页写入：停在写入之前";
    text += L"\r\n事件序号 " + std::to_wstring(imageWrite->sequence) + L" · " + ThreadText(imageWrite->tid, imageWrite->threadCreation);
    text += L"\r\n指令地址：" + Hex(imageWrite->instructionAddress) + L" · 写保护故障地址：" + Hex(imageWrite->faultAddress);
    text += imageWrite->advanceSupported ? L" · 实际写入地址：" + Hex(imageWrite->writeAddress)
        : std::wstring(L" · 实际写入地址：未知（这条指令不支持受控推进）");
    AppendBytes(text, L"\r\n写入前字节：", imageWrite->before);
    if (imageWrite->completed) AppendBytes(text, L"\r\n写入后字节：", imageWrite->after);
    if (imageWrite->decodeError) text += L"\r\n指令解码错误：" + std::to_wstring(imageWrite->decodeError);
    text += imageWrite->advanceSupported
        ? L"\r\n可以继续、单步进入或单步越过：写入完成并重新设置监视后会再次停下，需要再点继续才运行；写入前不能单步跳出。"
        : L"\r\n这条指令不支持受控推进，目标保持停在写入之前；请结束并恢复。";
}

} // namespace

std::wstring DataWatchStateText(const LightDataWatchSnapshot& status) {
    const bool imageWrite = ImageWriteMode(status);
    const bool execution = ExecutionMode(status);
    const bool image = ImageFunctionMode(status);
    const bool pageExecution = PageRangeMode(status);
    switch (status.state) {
    case LightDataWatchState::Idle: return L"尚未开始";
    case LightDataWatchState::Starting:
        return status.binding && status.binding->waitingForModule ? L"正在等待模块加载，加载前不会命中" : L"正在附加并设置断点";
    case LightDataWatchState::Armed:
        if (status.continuing) return L"正在执行操作";
        if (status.armedPause && status.armedPause->state == native::NativeArmedPauseState::Pending) return L"正在暂停，等待目标停下";
        return imageWrite ? L"已设置，等待映像页被写入" : image ? L"已设置，等待函数被执行" :
            pageExecution ? L"已设置，等待范围内的代码执行" : execution ? L"已设置，等待地址被执行" : L"已设置，等待数据被写入";
    case LightDataWatchState::Held:
        if (status.continuing) return L"正在执行操作";
        if (status.conditionStopObservation) return L"已停下，条件还没有判定（暂不可操作）";
        if (status.stopReason == native::NativeStopReason::ManualPause) return L"已手动暂停，可以继续或读取内存";
        if (execution && status.imageExecutionFollow && status.imageExecutionFollow->converted && status.displayedStop &&
            status.displayedStop->responsibility &&
            status.displayedStop->responsibility->event == status.imageExecutionFollow->request.stop.event &&
            status.displayedStop->responsibility->groupId == status.imageExecutionFollow->request.stop.groupId &&
            status.displayedStop->responsibility->stopId == status.imageExecutionFollow->request.stop.stopId) {
            return L"已改为执行断点，原写入位置仍停着";
        }
        if (imageWrite && status.displayedStop && status.displayedStop->breakpoint && status.displayedStop->breakpoint->imageWrite) {
            return status.displayedStop->breakpoint->imageWrite->completed ? L"映像页写入已完成，仍停着" : L"停在映像页写入之前";
        }
        if (status.displayedStop && native::IsDataWatchStepStop(*status.displayedStop)) return L"单步完成，已停下";
        if (execution && status.displayedStop && status.displayedStop->breakpointHit && status.displayedStop->breakpointHit->dataChange) {
            return L"已改为执行断点，原写入位置仍停着";
        }
        return image ? L"已停在函数入口" : pageExecution ? L"已停在范围内的代码执行处" :
            execution ? L"已停在地址执行处" : L"数据被写入，已停下";
    case LightDataWatchState::Stepping: return L"正在单步";
    case LightDataWatchState::Closing: return L"正在结束并恢复";
    case LightDataWatchState::Closed: return L"已结束，已脱离进程";
    case LightDataWatchState::Exited: return L"目标进程已退出，已结束";
    case LightDataWatchState::Failed:
        return imageWrite ? L"映像页写入监视没有设置成功" : image ? L"函数断点没有设置成功" :
            execution ? L"执行断点没有设置成功" : L"写入断点没有设置成功";
    case LightDataWatchState::RecoveryRequired: return L"还没确认恢复完成，请点“结束并恢复”";
    case LightDataWatchState::Cancelled: return L"已取消启动";
    }
    return L"状态未知";
}

std::wstring DataWatchImageSiteText(const LightDataWatchRequest& request) {
    if (request.imageRva) {
        return L"模块内偏移 " + Hex(*request.imageRva);
    }
    if (request.suspendedImageLaunch) return L"程序入口点";
    return L"导出函数 " + Wide(request.exportName);
}

std::wstring DataWatchProcessText(std::uint32_t pid, std::uint64_t creation) {
    if (pid == 0) return L"尚未接入进程";
    return L"PID " + std::to_wstring(pid) + L" · " + Ui::FormatStartedAt(creation);
}

bool DataWatchStopRegisters(const LightDataWatchSnapshot& result, DataWatchRegisters& registers) {
    const auto& snapshot = result.displayedStop;
    if (!snapshot || !snapshot->responsibility || !snapshot->pending || !snapshot->registers) return false;
    const auto& stop = *snapshot->responsibility;
    const auto thread = std::find_if(snapshot->frozenThreads.begin(), snapshot->frozenThreads.end(), [&](const auto& item) {
        return item.identity == stop.actualEventThread && item.tid == snapshot->pending->tid;
    });
    // 只接受同一事件、同一线程的冻结寄存器，与完整记录里的判断一致。
    if (thread == snapshot->frozenThreads.end() || snapshot->registers->thread != thread->identity ||
        stop.event != snapshot->pending->event) return false;
    registers.rip = snapshot->registers->rip;
    registers.rsp = snapshot->registers->rsp;
    registers.rax = snapshot->registers->rax;
    return true;
}

std::wstring BuildDataWatchRecordText(const LightDataWatchSnapshot& result) {
    std::wstring text = L"状态：" + DataWatchStateText(result);
    // 项目：本次启动时冻结的项目设置。
    if (result.request.openExistingProject) {
        text += L"\r\n项目：" + result.request.projectDirectory + L"（本次新建一个采样）";
    } else {
        text += result.request.projectDirectory.empty() ? std::wstring(L"\r\n项目：未保存（没有打开项目）")
            : L"\r\n项目：" + result.request.projectDirectory;
    }
    if (!result.projectId.empty()) text += L"\r\n项目编号：" + Wide(result.projectId);
    if (result.displayedStop && result.stopReason == native::NativeStopReason::ManualPause) {
        text += L"\r\n停下原因：手动暂停（不是断点命中）。可以继续、读取内存或结束并恢复；不能单步或保存停点证据。";
    }
    if (result.pid) text += L"\r\n接入的进程：" + DataWatchProcessText(result.pid, result.creation) +
        L"（启动时间原值 " + Ui::FormatFileTimeRaw(result.creation) + L"）";
    if (result.enrolledThreads) text += L"\r\n已登记线程：" + std::to_wstring(*result.enrolledThreads) + L" 个";
    AppendRequest(text, result);
    AppendBinding(text, result);
    AppendControlReceipts(text, result);
    if (!result.request.condition.empty()) {
        text += L"\r\n";
        AppendConditionReceipt(text, result);
    }
    AppendFollowReceipts(text, result);
    AppendHit(text, result);
    AppendStopRegisters(text, result);
    if (!result.diagnostic.empty()) text += L"\r\n\r\n" + result.diagnostic;
    if (result.request.privateRangeBytes && !result.request.imageWritePages && !result.nativeStage.empty()) {
        text += L"\r\n执行范围监视阶段：" + Wide(result.nativeStage);
    }
    if (!result.memoryDumpDiagnostic.empty()) text += L"\r\n" + result.memoryDumpDiagnostic;
    text += L"\r\n\r\n" + FormatLightProcessGroupMemoryArchive(result.memoryProject);
    if (result.memory) {
        text += L"\r\n" + FormatLightProcessGroupMemory(*result.memory); // 只显示已读取的结果，不按当前地址重新读取。
    }
    text += FormatLightNativeExecution(result.execution);
    if (result.api) text += FormatLightNativeSessionApi(*result.api);
    if (result.apiStartup) text += FormatLightNativeSessionApiProgress(*result.apiStartup);
    if (result.apiCheckpoint && result.apiRules) {
        text += FormatLightNativeSessionApiCheckpoint(*result.apiCheckpoint, *result.apiRules);
    }
    if (result.apiTransfers) text += ApiTransferProgress(*result.apiTransfers);
    if (!result.apiDiagnostic.empty()) text += L"\r\n" + result.apiDiagnostic;
    return text;
}

std::vector<Ui::FieldGroup> BuildDataWatchSummaryGroups(const LightDataWatchSnapshot& result, const std::wstring& lastMessage) {
    using Ui::FieldEntry;
    std::vector<Ui::FieldGroup> groups; // groups 用途：概要页签的全部分组。
    // 第一组：结论与监视对象。
    Ui::FieldGroup state{L"状态", {}};
    state.fields.push_back({L"状态", DataWatchStateText(result)});
    if (!lastMessage.empty()) state.fields.push_back({L"最近消息", lastMessage});
    if (result.active || result.state != LightDataWatchState::Idle) {
        const auto pid = result.pid ? result.pid : result.request.targetPid;
        const auto creation = result.pid ? result.creation : result.request.targetCreationFileTime;
        if (pid) state.fields.push_back({L"进程", DataWatchProcessText(pid, creation), std::to_wstring(pid)});
        state.fields.push_back({L"监视对象", ObjectText(result.request)});
        if (result.request.suspendedImageLaunch || result.request.imageExecutionAttachment) {
            state.fields.push_back({L"位置", DataWatchImageSiteText(result.request)});
        }
        if (!result.request.executable.empty()) {
            state.fields.push_back({result.request.imageExecutionAttachment ? L"模块" : L"程序", result.request.executable});
        }
        if (result.binding) {
            state.fields.push_back(result.binding->waitingForModule
                ? FieldEntry{L"断点地址", L"等待模块加载"}
                : FieldEntry{L"断点地址", Hex(result.binding->address)});
        } else if (result.request.privateAddress) {
            state.fields.push_back({L"请求地址", Hex(result.request.privateAddress)});
        }
        if (!result.request.condition.empty()) {
            const auto& report = result.condition;
            state.fields.push_back({L"停下条件", result.request.condition + L"（真 " + std::to_wstring(report.trueCount) +
                L" / 假 " + std::to_wstring(report.falseCount) + L" / 未知 " + std::to_wstring(report.unknownCount) + L"）"});
        }
    }
    groups.push_back(std::move(state));
    // 第二组：停下位置（有命中或当前停着时才显示）。
    Ui::FieldGroup stop{L"停下位置", {}};
    if (result.lastHit) {
        const auto& hit = *result.lastHit;
        if (hit.execution) {
            stop.fields.push_back({L"命中地址", Hex(hit.address)});
        } else {
            wchar_t mask[16]{}; // mask 用途：变化字节掩码的十六进制文字。
            swprintf_s(mask, L"0x%X", static_cast<unsigned int>(hit.changedByteMask));
            stop.fields.push_back({L"变化字节掩码", mask});
        }
        stop.fields.push_back({L"触发线程", ThreadText(hit.tid, hit.threadCreation), std::to_wstring(hit.tid)});
    }
    DataWatchRegisters registers;
    if (DataWatchStopRegisters(result, registers)) {
        stop.fields.push_back({L"RIP", Ui::FormatAddressPadded(registers.rip)});
        stop.fields.push_back({L"RSP", Ui::FormatAddressPadded(registers.rsp)});
        stop.fields.push_back({L"RAX", Ui::FormatAddressPadded(registers.rax)});
    }
    if (!stop.fields.empty()) groups.push_back(std::move(stop));
    // 第三组：保存位置。
    Ui::FieldGroup saveGroup{L"保存", {}};
    saveGroup.fields.push_back({L"项目", result.memoryProject.projectDirectory.empty()
        ? std::wstring(L"未保存（没有打开项目）") : result.memoryProject.projectDirectory});
    if (!result.memoryProject.sampleId.empty()) saveGroup.fields.push_back({L"采样", Wide(result.memoryProject.sampleId)});
    if (result.memoryProject.archiveBlocked) saveGroup.fields.push_back({L"内存保存", L"已停止（之前的保存失败），请查看完整记录"});
    groups.push_back(std::move(saveGroup));
    // 技术信息：内部编号与原值，默认折叠。
    std::vector<FieldEntry> technical; // technical 用途：技术信息组的字段。
    if (result.creation) technical.push_back({L"启动时间原值", Ui::FormatFileTimeRaw(result.creation)});
    if (!result.projectId.empty()) technical.push_back({L"项目编号", Wide(result.projectId)});
    if (!result.nativeStage.empty()) technical.push_back({L"监控会话阶段", Wide(result.nativeStage)});
    if (!result.request.definitionId.empty()) technical.push_back({L"断点定义编号", Wide(result.request.definitionId)});
    if (result.binding && result.binding->moduleBase) technical.push_back({L"模块基址", Hex(result.binding->moduleBase)});
    if (result.displayedStop && result.displayedStop->responsibility) {
        const auto& responsibility = *result.displayedStop->responsibility;
        technical.push_back({L"停点", Wide(responsibility.stopId)});
        technical.push_back({L"停止组", Wide(responsibility.groupId)});
        technical.push_back({L"事件序号", std::to_wstring(responsibility.event.serial)});
    }
    if (result.lastHit) technical.push_back({L"命中编号", result.lastHit->token});
    if (!technical.empty()) groups.push_back(Ui::MakeTechnicalFieldGroup(std::move(technical)));
    return groups;
}

std::wstring DataWatchCaptureMemberText(const native::ExecutionGroupSessionEntry& entry) {
    return DataWatchProcessText(entry.control.pid, entry.control.processCreationTime);
}

std::wstring DataWatchCaptureTechnicalText(const native::ExecutionGroupSessionEntry& entry) {
    return L"采样 " + Wide(entry.owner.sampleId) + L"\r\n会话 " + Wide(entry.owner.sessionId) +
        L"\r\n代次 " + Wide(entry.owner.epoch) + L"\r\n后端 " + Wide(entry.owner.backendInstanceId) +
        L"\r\n启动时间原值 " + Ui::FormatFileTimeRaw(entry.control.processCreationTime);
}

std::wstring DataWatchCaptureStopText(const native::NativeControlResult& control) {
    std::wstring text;
    if (control.group) text += L"\r\n停止组 " + Wide(control.group->groupId) + L" · 修订 " +
        std::to_wstring(control.group->stateRevision) + L" · 成员修订 " + std::to_wstring(control.group->membershipRevision);
    if (control.pending) text += L"\r\n事件 " + std::to_wstring(control.pending->event.serial) +
        L" · 线程 TID " + std::to_wstring(control.pending->tid);
    if (const auto* stop = native::DataWatchHeldStop(control)) text += L"\r\n停点 " + Wide(stop->stopId);
    return text;
}

std::wstring DataWatchCaptureStepText(const native::NativeStepReceipt& step) {
    const wchar_t* state = L"未知"; // state 用途：单步结果的中文说明。
    switch (step.state) {
    case native::NativeStepState::Running: state = L"进行中"; break;
    case native::NativeStepState::Completed: state = L"已完成"; break;
    case native::NativeStepState::Interrupted: state = L"被其它事件打断"; break;
    case native::NativeStepState::Cancelled: state = L"已取消"; break;
    case native::NativeStepState::Exited: state = L"目标已退出"; break;
    case native::NativeStepState::RecoveryRequired: state = L"需要恢复"; break;
    case native::NativeStepState::IterationObserved: state = L"观察到一次循环迭代"; break;
    }
    std::wstring text = L"\r\n单步：" + std::wstring(state) + StageText(step.stage, step.win32Error);
    text += L"\r\n单步" + ThreadText(step.request.tid, step.request.threadCreationTime);
    text += L"\r\n起始地址 " + Hex(step.startIp);
    if (step.destination) text += L" · 目标地址 " + Hex(*step.destination);
    if (step.observedIp) text += L" · 实际停下地址 " + Hex(*step.observedIp);
    if (step.observedEvent) text += L"\r\n停下事件 " + std::to_wstring(step.observedEvent->serial);
    if (step.stopGroupId) text += L" · 停止组 " + Wide(*step.stopGroupId);
    text += step.resourcesRestored ? L"\r\n单步占用的资源已恢复" : L"\r\n单步占用的资源尚未恢复";
    return text;
}

const wchar_t* DataWatchCaptureActionText(CaptureControl::ExecutionAction action) {
    using Action = CaptureControl::ExecutionAction;
    switch (action) {
    case Action::BindImage: return L"设置函数断点";
    case Action::Resume: return L"继续";
    case Action::StepInto: return L"单步进入";
    case Action::StepOver: return L"单步越过";
    case Action::StepOut: return L"单步跳出";
    case Action::CancelStep: return L"取消单步";
    }
    return L"未知操作";
}

} // namespace Ksword::Features::BehaviorAnalysis
