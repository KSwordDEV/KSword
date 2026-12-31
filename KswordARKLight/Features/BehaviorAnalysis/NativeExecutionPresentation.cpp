#include "NativeExecutionPresentation.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectNativeExecution.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"

namespace Ksword::Features::BehaviorAnalysis {

// 回调进入前观察的统一说明，事件详情、匹配详情与关系树共用。
std::wstring_view CallbackEntryObservationNote() noexcept
{
    return L"只观察到系统即将调用用户回调；回调是否执行及其结果未知，需要之后同一监控会话的原生事件确认。";
}

// 断点命中与历史共用后端同一规范栈文档，只添加标题，不补帧、读取现场或解析函数名。
// 调用方式：text += NativeStopStackDetails(stack)；返回以换行开头的“调用栈”段落。
std::wstring NativeStopStackDetails(const std::shared_ptr<const ks::cli::behavior_analysis::control::NativeStopStack>& stack)
{
    const auto source = Ksword::BehaviorAnalysis::NativeStopStackDocument(stack); // 缺失仍是null，不显示为成功零帧。
    return L"\r\n调用栈（断点命中时）\r\n" + ks::r3::process::Utf8ToWide(Evidence::WriteJson(source, 2)); // 原地址、模块、已有函数名与诊断完整保留。
}

// 输入规范来源文档，输出详情文本：先写标题与适用范围，再写作用域，最后在“技术信息”里附完整原始记录。
// 调用方式：text = NativeExecutionDetails(candidate.sourceDocument)；不读取文件，也不授予实时控制。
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

    // 默认标题与说明：历史记录只供查看；匹配记录只说明双方的进程、线程与地址相符。
    std::wstring title = history ? L"原生执行历史" : L"API 请求与原生执行匹配"; // 当前详情业务类别。
    std::wstring note = history
        ? L"历史记录保留当时的断点位置、绑定和寄存器，只供查看，不能用来控制目标。"
        : L"只表示两条记录的进程、线程与地址相符；是否构成注入或因果关系需结合其它记录判断。执行入口尝试与指令完成分别列出。";
    if (imageWrite)
    {
        const auto* observation = native->find("observation"); // 阶段只由原归档文档决定。
        std::string stage; // 缺少有效阶段时保留通用历史说明。
        title = L"映像页写入历史";
        if (observation && observation->tryGetString(stage))
        {
            if (stage == "image-page-write-before")
            {
                note = L"映像页写入前；字节与事件信息来自采样数据。";
            }
            else if (stage == "image-page-write-completed")
            {
                note = L"映像页写入完成；字节与事件信息来自采样数据。";
            }
        }
    }

    // 异常与映像加载记录有各自的标题和适用范围。
    if (history && native && Evidence::IsNativeExceptionDocument(*native))
    {
        const bool continuation = nativeType && nativeType->tryGetString(nativeKind) &&
            nativeKind == "native-exception-continuation-v1"; // 回执独立于异常事实，不按缺失observation分型。
        title = continuation ? L"原生异常的继续处理记录" : L"原生异常历史";
        note = L"异常历史保留原始事件与调用栈；继续处理记录单独保存。两者只记录异常及其处理结果，执行位置见执行历史。";
    }
    if (history && native && Ksword::BehaviorAnalysis::IsNativeImageLoadJournalDocument(*native))
    {
        // 输入仍是已核验的规范原文，只改阅读标题；不为结束记录补造执行位置或线程。
        title = L"映像加载结束记录";
        note = L"列出监控期间的映像加载事件与监控结束状态；当前的映像映射和内容版本需另行确认。";
    }

    // 匹配记录的类型只由规范源声明决定，不从 API 文本重建。
    const auto* candidateType = source.find("candidateType"); // 仅规范源声明决定恢复候选类型。
    std::string candidateKind; // 后台写入的原候选类型。
    const bool resume = !history && candidateType && candidateType->tryGetString(candidateKind) &&
        candidateKind == "thread-resume"; // 恢复线程是独立的第五类，不改变历史观察文档。
    const bool restore = !history && candidateKind == "context-restore-request"; // 上下文恢复是独立的调用前请求。
    const bool callback = !history && candidateKind == "callback-entry"; // 回调进入前观察不回填执行或返回。
    const auto* entry = source.find("entryRequest"); // 范围候选没有入口请求，不替它构造本地／跨进程分类。
    const auto* sameProcess = source.find("sameProcess"); // 同一规范源的显式布尔作用域。
    bool localContinuation = false; // 未知旧档保持无标签，不能把缺失值解释成跨进程。
    const std::wstring scope = !history && entry && entry->asObject() && sameProcess && sameProcess->tryGetBool(localContinuation)
        ? std::wstring(callback ? L"作用范围：同一进程内的观察\r\n"
            : localContinuation ? L"作用范围：同一进程内继续执行\r\n" : L"作用范围：跨进程请求\r\n")
        : std::wstring(); // 仅添加阅读提示，完整原文不变。

    // 三类专属匹配记录使用各自标题与说明。
    const std::wstring heading = callback ? L"回调进入前的观察与原生执行匹配"
        : restore ? L"上下文恢复请求与原生执行匹配"
        : resume ? L"恢复线程请求与原生执行匹配" : title;
    const std::wstring resumeNote =
        L"恢复前 IP 是调用前读到的指令地址。原挂起计数为 1 表示这次调用解除了最后一次挂起；"
        L"之后的原生观察只说明同一线程在该地址执行，两者的因果需另行判断。"; // 恢复线程匹配的适用范围。
    const std::wstring detailNote = callback ? std::wstring(CallbackEntryObservationNote())
        : restore ? L"只记录调用前的请求；调用结果、耗时和最终恢复的 IP 未知。"
        : resume ? resumeNote : note;

    // 结论在前，完整原始记录放在“技术信息”。
    return heading + L"\r\n" + detailNote + L"\r\n" + scope +
        L"\r\n技术信息（原始记录）\r\n" + ks::r3::process::Utf8ToWide(canonical);
}

}
