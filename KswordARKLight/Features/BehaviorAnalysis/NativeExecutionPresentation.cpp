#include "NativeExecutionPresentation.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectNativeExecution.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"

namespace Ksword::Features::BehaviorAnalysis {

// 活停点与历史复用后端同一规范栈文档，只添加标题，不补帧、读取现场或解析函数名。
std::wstring NativeStopStackDetails(const std::shared_ptr<const ks::cli::behavior_analysis::control::NativeStopStack>& stack)
{
    const auto source = Ksword::BehaviorAnalysis::NativeStopStackDocument(stack); // 缺失仍是null，不显示为成功零帧。
    const auto title = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE ? L"\r\n调用栈（同停点）\r\n" : L"\r\nCall stack (same stop)\r\n";
    return title + ks::r3::process::Utf8ToWide(Evidence::WriteJson(source, 2)); // 原地址、模块、已有函数名与诊断完整保留。
}

// 所有真实身份、地址、阶段和 raw 坐标均保留在原规范源中，文本只加阅读边界。
std::wstring NativeExecutionDetails(const Evidence::JsonValue& source)
{
    const auto canonical = Evidence::WriteJson(source, 2); // 无损 JSON，Qt 字段视图消费同一文档。
    std::string kind; // 原生历史和API候选共享原文，不共享推断语义。
    const auto* type = source.find("kind"); // 后台规范来源类型。
    const bool history = type && type->tryGetString(kind) && kind == "native-execution-history";
    const auto* native = source.find("native"); // 独立历史的原生来源文档。
    const auto* nativeType = native ? native->find("kind") : nullptr; // 判断是否为独立映像写事务。
    std::string nativeKind; // 只使用归档中的协议种类。
    const bool imageWrite = history && nativeType && nativeType->tryGetString(nativeKind) &&
        nativeKind == "native-image-write-v1";
    const bool chinese = PRIMARYLANGID(::GetThreadUILanguage()) == LANG_CHINESE; // 详情开头使用当前Win32界面语言。
    std::wstring title = history ? chinese ? L"原生执行历史" : L"Native execution history"
        : chinese ? L"API 与原生执行一致性候选" : L"API/native execution consistency candidate"; // 当前详情业务类别。
    std::wstring note = history
        ? chinese ? L"历史观察保留原始停点、绑定和寄存器；不授予实时控制权。"
            : L"Historical observations preserve the original stop, binding and registers; no live control is granted."
        : chinese ? L"候选不证明注入、因果、区域版本或跨来源时序；进入尝试与指令完成按原记录分别呈现。"
            : L"A candidate does not prove injection, causality, region version or cross-source ordering; attempts and completions remain distinct.";
    if (imageWrite)
    {
        const auto* observation = native->find("observation"); // 阶段只由原归档文档决定。
        std::string stage; // 缺少有效阶段时保留通用历史说明。
        title = chinese ? L"映像页写入历史" : L"Image-page write history";
        if (observation && observation->tryGetString(stage))
        {
            if (stage == "image-page-write-before")
            {
                note = chinese ? L"映像页写入前；详情字节及事件身份均来自归档。"
                    : L"Image-page write before; byte details and event identity come from the archive.";
            }
            else if (stage == "image-page-write-completed")
            {
                note = chinese ? L"映像页写入完成；详情字节及事件身份均来自归档。"
                    : L"Image-page write completed; byte details and event identity come from the archive.";
            }
        }
    }
    if (history && native && Evidence::IsNativeExceptionDocument(*native))
    {
        const bool continuation = nativeType && nativeType->tryGetString(nativeKind) &&
            nativeKind == "native-exception-continuation-v1"; // 回执独立于异常事实，不按缺失observation分型。
        title = continuation ? chinese ? L"原生异常继续回执" : L"Native exception continuation receipt"
            : chinese ? L"原生异常历史" : L"Native exception history";
        note = chinese ? L"异常历史保留原始事件与栈；继续回执单独保存，不构成执行观察或执行站点。"
            : L"Exception history preserves the original event and stack. Continuation receipts are separate; neither is an execution observation or execution site.";
    }
    if (history && native && Ksword::BehaviorAnalysis::IsNativeImageLoadJournalDocument(*native))
    {
        // 输入仍是已核验的规范原文，只改阅读标题；不为终态日志补造执行位置或线程。
        title = chinese ? L"映像装载终态日志" : L"Image-load terminal journal";
        note = chinese ? L"保留原装载事件与观察关闭状态；日志完整性不代表当前映像映射或内容版本已确认。"
            : L"Preserves original load events and observer closure. Journal completeness does not confirm the current image mapping or content version.";
    }
    const auto* candidateType = source.find("candidateType"); // 仅规范源声明决定恢复候选类型。
    std::string candidateKind; // 后台写入的原候选类型，不从 API 文本重建。
    const bool resume = !history && candidateType && candidateType->tryGetString(candidateKind) &&
        candidateKind == "thread-resume"; // 恢复仅为独立第五类，不改变历史观察文档。
    const bool restore = !history && candidateKind == "context-restore-request"; // AACR1是独立调用前请求。
    const bool callback = !history && candidateKind == "callback-entry"; // AACB1观察不回填执行或返回。
    const auto* entry = source.find("entryRequest"); // 范围候选没有入口请求，不替它构造本地／跨进程分类。
    const auto* sameProcess = source.find("sameProcess"); // 同一规范源的显式布尔作用域。
    bool localContinuation = false; // 未知旧档保持无标签，不能把缺失值解释成跨进程。
    const std::wstring scope = !history && entry && entry->asObject() && sameProcess && sameProcess->tryGetBool(localContinuation)
        ? std::wstring(callback ? chinese ? L"同进程观察\r\n" : L"Same-process observation\r\n"
            : chinese ? localContinuation ? L"本地接续\r\n" : L"跨进程请求\r\n"
            : localContinuation ? L"Local continuation\r\n" : L"Cross-process request\r\n") : std::wstring(); // 仅添加阅读提示，完整原文不变。
    const std::wstring heading = callback ? chinese ? L"回调进入前观察一致性候选"
        : L"Callback pre-entry observation consistency candidate" : restore ? chinese ? L"上下文恢复请求执行一致性候选"
        : L"Context-restore request execution consistency candidate" : resume ? chinese ? L"恢复线程执行一致性候选"
        : L"Thread-resume execution consistency candidate" : title; // 恢复候选沿用专属分类标题。
    const std::wstring resumeNote = chinese
        ? L"恢复前 IP 是调用前读取值，不是执行或上下文设置。原挂起计数为 1 仅表示原调用消减最后一次挂起；后续独立原生观察只证明精确线程与 IP 一致，不反推恢复导致执行。"
        : L"The pre-resume IP was read before the call; it is not an execution observation or context-setting request. A previous suspend count of 1 only means the call decremented the final suspend count. A later independent native observation establishes an exact thread/IP match, not that resume caused execution."; // 恢复候选的固定因果边界说明。
    const std::wstring detailNote = callback ? std::wstring(Evidence::ApiCallbackEntryObservationText(chinese))
        : restore ? chinese ? L"仅记录调用前请求；调用结果、耗时和最终恢复 IP 未知。"
        : L"Entry-only request; call outcome, duration and final restored IP are unknown."
        : resume ? resumeNote : note; // 原生同IP观察不回填请求结果或最终恢复位置。
    return heading + L"\r\n" + detailNote + L"\r\n\r\n" +
        scope + ks::r3::process::Utf8ToWide(canonical);
}

}
