#include "../Framework.h"
#include "NativeExecutionPresentation.h"
#include "ApiTransferPresentation.h"
#include "OfflineSegmentReader.h"
#include "BehaviorInputFormat.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectNativeExecution.h"
#include "../../../KswordCLI/BehaviorAnalysis/Control/NativeStep.h"
#include "../../../KswordCLI/BehaviorAnalysis/Control/NativeDebugOwner.h"
#include "../Internationalization/LanguageManager.h"

namespace ks::behavior_analysis {
namespace {
// 输入共享 JSON 字段，递归生成同值字段；协议字段名称保留原名以便跨端核对。
ks::ui::FieldNode Node(const QString& name, const Ksword::Evidence::JsonValue& value)
{
    ks::ui::FieldNode node; // 与规范源一一对应，复制和导出不维护第二份数据。
    node.name = name;
    node.translateName = false;
    if (const auto* object = value.asObject())
    {
        node.kind = ks::ui::FieldNode::Kind::Section;
        for (const auto& field : *object) // 当前对象的原字段顺序。
        {
            node.children.append(Node(QString::fromStdString(field.first), field.second));
        }
    }
    else
    {
        std::string text; // 字符串不额外套 JSON 引号，数值/空值保持无损协议表示。
        node.value = QString::fromStdString(value.tryGetString(text) ? text : Ksword::Evidence::WriteJson(value));
    }
    return node;
}

// 输入已归档的字节数组，按原顺序格式化十六进制值；缺失或无效数据保持空白。
QString ImageWriteBytesText(const Ksword::Evidence::JsonValue* value)
{
    const auto* bytes = value ? value->asArray() : nullptr; // 只读取写事务记录的字节数组。
    if (!bytes || bytes->empty())
    {
        return {};
    }
    QString text; // 保持目标地址中的原字节顺序。
    for (const auto& item : *bytes)
    {
        std::uint64_t byte = 0; // 当前协议字节，非法值不转换成展示事实。
        if (!item.tryGetU64(byte) || byte > 0xff)
        {
            return {};
        }
        if (!text.isEmpty())
        {
            text += QLatin1Char(' ');
        }
        text += QStringLiteral("%1").arg(byte, 2, 16, QLatin1Char('0')).toUpper();
    }
    return text;
}
}

// 回执属于实际提交的请求；保留状态码和未知观察值，不能以请求受理替代指令完成。
void AppendNativeStepFields(ks::ui::FieldDocument& document,
    const ks::cli::behavior_analysis::control::NativeStepReceipt& step)
{
    using ks::i18n::sourceText;
    document.field(QStringLiteral("请求 ID"), QString::fromStdString(step.request.release.requestId))
        .field(QStringLiteral("单步状态"), sourceText(NativeStepStateText(step.state)))
        .field(QStringLiteral("步进状态码"), QString::number(static_cast<int>(step.state)))
        .field(QStringLiteral("诊断阶段"), QString::fromLatin1(step.stage))
        .field(QStringLiteral("Win32 错误"), QString::number(step.win32Error))
        .field(QStringLiteral("起始指令地址"), QStringLiteral("0x%1").arg(step.startIp, 0, 16));

    // 已观察地址只来自本请求回执；取消或中断且未观察时明确显示未知，不借用新停点。
    document.field(QStringLiteral("已观察指令地址"), step.observedIp
            ? QStringLiteral("0x%1").arg(*step.observedIp, 0, 16) : sourceText(QStringLiteral("未知")))
        .field(QStringLiteral("步进资源已恢复"), step.resourcesRestored ? QStringLiteral("是") : QStringLiteral("否"), true)
        .field(QStringLiteral("停止组 ID"), step.stopGroupId
            ? QString::fromStdString(*step.stopGroupId) : sourceText(QStringLiteral("未知")))
        .field(QStringLiteral("原生事件序号"), step.observedEvent
            ? QString::number(step.observedEvent->serial) : sourceText(QStringLiteral("未知")));
}

// 输入写事务自己的冻结快照，输出同一字段文档中的来源及字节，不参与实时动作资格判断。
void AppendNativeImageWriteFields(ks::ui::FieldDocument& document,
    const ks::cli::behavior_analysis::control::NativeControlResult& state)
{
    using ks::i18n::sourceText;
    if (!state.breakpoint || !state.breakpoint->imageWrite)
    {
        return;
    }
    const auto& write = *state.breakpoint->imageWrite; // 观察独立于转换后的当前映像执行绑定。
    // 输入原观察的字节序列，输出按目标地址顺序排列的十六进制文本。
    const auto bytesText = [](const std::vector<std::uint8_t>& bytes) {
        QString text; // 按目标地址中的原顺序保存字节，不补读当前内存。
        for (const auto byte : bytes) // 本次原观察中的单个字节。
        {
            if (!text.isEmpty())
            {
                text += QLatin1Char(' ');
            }
            text += QStringLiteral("%1").arg(static_cast<unsigned int>(byte), 2, 16, QLatin1Char('0')).toUpper();
        }
        return text.isEmpty() ? sourceText(QStringLiteral("无字节")) : text;
    };

    document.section(QStringLiteral("最近一次映像页写入"))
        .field(QStringLiteral("进程"), FormatProcessInstance(state.pid, state.processCreationTime))
        .field(QStringLiteral("进程 FILETIME"), QString::number(state.processCreationTime))
        .field(QStringLiteral("写事务序号"), QString::number(write.sequence))
        .field(QStringLiteral("映像写阶段"), sourceText(write.completed
            ? QStringLiteral("写后字节已读取") : QStringLiteral("写入之前")))
        .field(QStringLiteral("指令地址"), QStringLiteral("0x%1").arg(write.instructionAddress, 0, 16))
        .field(QStringLiteral("写故障地址"), QStringLiteral("0x%1").arg(write.faultAddress, 0, 16))
        .field(QStringLiteral("写入线程 TID"), QString::number(write.tid))
        .field(QStringLiteral("写入线程启动于"), FormatProcessStartTime(write.threadCreation))
        .field(QStringLiteral("写入线程 FILETIME"), QString::number(write.threadCreation))
        .field(QStringLiteral("可以受控执行这条写入"), write.advanceSupported ? QStringLiteral("是") : QStringLiteral("否"), true)
        .field(QStringLiteral("指令解码错误"), QString::number(write.decodeError));

    // 观察的真实事件坐标随同字节一起复制和导出，后续停点不会替它改写来源。
    if (state.group)
    {
        document.field(QStringLiteral("停止组 ID"), QString::fromStdString(state.group->groupId));
    }
    if (state.responsibility)
    {
        document.field(QStringLiteral("停点 ID"), QString::fromStdString(state.responsibility->stopId))
            .field(QStringLiteral("后端实例 ID"), QString::fromStdString(state.responsibility->event.backendInstanceId))
            .field(QStringLiteral("原生事件序号"), QString::number(state.responsibility->event.serial));
    }
    if (write.advanceSupported)
    {
        // 未完成事务的after仍显示未取得，不能用before或后来的执行停点补齐。
        document.field(QStringLiteral("实际写入地址"), QStringLiteral("0x%1").arg(write.writeAddress, 0, 16))
            .field(QStringLiteral("实际写入字节数"), QString::number(write.before.size()))
            .field(QStringLiteral("写前字节"), bytesText(write.before))
            .field(QStringLiteral("写后字节"), write.completed
                ? bytesText(write.after) : sourceText(QStringLiteral("尚未取得")));
    }
}

// 输入历史包装文档，输出阶段及事务字节摘要；缺失值不从现场补齐。
QString NativeExecutionObservationText(const Ksword::Evidence::JsonValue& source)
{
    const auto* native = source.find("native"); // 历史包装中的规范原生文档。
    if (native && Ksword::BehaviorAnalysis::IsNativeImageLoadJournalDocument(*native))
    {
        // 装载终态只描述原观察日志，不借不存在的线程、指令或停点生成执行摘要。
        return ks::i18n::sourceText(QStringLiteral("映像装载终态日志"));
    }
    if (native && Ksword::Evidence::IsNativeExceptionDocument(*native))
    {
        const auto* type = native->find("kind"); // 只用格式模块已识别的种类，不猜异常正文键。
        std::string kind; // 事实与Continue回执分开显示。
        const bool continuation = type && type->tryGetString(kind) && kind == "native-exception-continuation-v1";
        return ks::i18n::sourceText(continuation ? QStringLiteral("原生异常继续回执") : QStringLiteral("原生异常历史"));
    }
    const auto* observation = native ? native->find("observation") : nullptr; // 原始观察阶段。
    std::string stage; // 只使用协议阶段，不按 API 名称推断类型。
    if (!observation || !observation->tryGetString(stage))
    {
        return ks::i18n::sourceText(QStringLiteral("独立原生观察"));
    }
    if (stage == "instruction-completed")
    {
        return ks::i18n::sourceText(QStringLiteral("已观察指令完成"));
    }
    if (stage == "execution-enter-attempt")
    {
        return ks::i18n::sourceText(QStringLiteral("已观察执行入口尝试"));
    }
    if (stage != "image-page-write-before" && stage != "image-page-write-completed")
    {
        return ks::i18n::sourceText(QStringLiteral("独立原生观察"));
    }

    const auto* write = native->find("imageWrite"); // 写事务事实与执行历史字段分栏保存。
    const auto* sequenceField = write ? write->find("sequence") : nullptr; // before/after 共享的事务序号。
    std::uint64_t sequence = 0; // 仅在协议提供合法序号时显示关联身份。
    const auto title = stage == "image-page-write-before"
        ? ks::i18n::sourceText(QStringLiteral("映像页写入前"))
        : ks::i18n::sourceText(QStringLiteral("映像页写入完成"));
    QString text = title; // 标题明确区分写前观察与受控指令完成。
    if (sequenceField && sequenceField->tryGetU64(sequence))
    {
        text += ks::i18n::sourceText(QStringLiteral(" · 写事务 %1")).arg(sequence);
    }

    const auto* addressField = write ? write->find("writeAddress") : nullptr; // 不从指令地址替代实际写入地址。
    const auto* widthField = write ? write->find("writeBytes") : nullptr; // 原记录的写入宽度。
    std::uint64_t address = 0; // 已记录的目标地址，缺失时不显示。
    std::uint64_t width = 0; // 已记录的宽度，缺失时不显示。
    if (addressField && widthField && addressField->tryGetU64(address) && widthField->tryGetU64(width))
    {
        text += ks::i18n::sourceText(QStringLiteral(" · 地址 0x%1 / %2 字节"))
            .arg(QString::number(address, 16).toUpper()).arg(width);
    }

    const auto* supportedField = write ? write->find("advanceSupported") : nullptr; // 保留解码器对可推进性的原判断。
    bool supported = false; // 缺失或非布尔值不冒充支持。
    if (supportedField && supportedField->tryGetBool(supported) && !supported)
    {
        const auto* errorField = write->find("decodeError"); // 未支持时显示原解码错误码。
        std::uint64_t error = 0; // 归档中实际保存的解码错误码。
        text += errorField && errorField->tryGetU64(error)
            ? ks::i18n::sourceText(QStringLiteral(" · 不支持推进（解码错误 %1）")).arg(error)
            : ks::i18n::sourceText(QStringLiteral(" · 不支持受控推进"));
    }
    else if (write)
    {
        const auto before = ImageWriteBytesText(write->find("before")); // 写前快照，保持原字节顺序。
        const auto after = ImageWriteBytesText(write->find("after")); // 写后快照，保持原字节顺序。
        if (!before.isEmpty())
        {
            text += ks::i18n::sourceText(QStringLiteral(" · 写前 %1")).arg(before);
        }
        if (!after.isEmpty())
        {
            text += ks::i18n::sourceText(QStringLiteral(" · 写后 %1")).arg(after);
        }
    }
    return text;
}

// 与历史详情共用Node和后端唯一投影，不读取目标、加载符号或维护另一份栈字段数据。
void AppendNativeStopStackFields(ks::ui::FieldDocument& document,
    const std::shared_ptr<const ks::cli::behavior_analysis::control::NativeStopStack>& stack)
{
    const auto source = Ksword::BehaviorAnalysis::NativeStopStackDocument(stack); // 可空规范源，缺失不能解释为零帧成功。
    auto node = Node(QStringLiteral("调用栈"), source); // 原帧数组完整保留JSON，和历史详情搜索/复制/导出一致。
    node.translateName = true;
    if (!document.nodes.isEmpty() && document.nodes.last().kind == ks::ui::FieldNode::Kind::Section)
    {
        document.nodes.last().children.append(node); // 插入原寄存器/成员分区，不改变后续字段归属或外层布局。
    }
    else
    {
        document.nodes.append(node);
    }
}

// 输入已核验的原恢复行，追加与CLI及候选详情完全同源的字段，搜索、复制、导出仍由原文档负责。
void AppendApiThreadResumeFields(ks::ui::FieldDocument& document, const SegmentApiClue& clue)
{
    if (!clue.apiThreadResume)
    {
        return;
    }
    const auto source = Ksword::Evidence::ApiThreadResumeSourceDocument(
        *clue.apiThreadResume, clue.resumeOutcome); // 同一原包的规范JSON，缺有效位仍保留null。
    document.section(QStringLiteral("恢复线程参数"))
        .note(QStringLiteral("恢复前 IP 是调用前读取值，不是执行或上下文设置；恢复结果和原挂起计数不构成线程执行证明。"));
    document.nodes.append(Node(QStringLiteral("apiThreadResume"), source)); // 不维护隐藏副本或第二套字段树。
}

// 输入同包创建字段，追加同一规范文档；不借Ready或独立执行观察回填创建结果。
void AppendApiProcessCreateFields(ks::ui::FieldDocument& document, const SegmentApiClue& clue)
{
    if (clue.apiNativeProcessCreate)
    {
        // 原API详情→字段详情→共享FieldDocument；只接来源数据，沿用同类创建/恢复详情结构。
        const auto source = Ksword::Evidence::ApiNativeProcessCreateSourceDocument(*clue.apiNativeProcessCreate); // 唯一原文。
        document.section(QStringLiteral("进程创建参数"))
            .note(QStringLiteral("创建结果独立于 Ready 和执行观察；初始线程身份仅表示所属子进程。"));
        document.nodes.append(Node(QStringLiteral("apiNativeProcessCreate"), source));
        return;
    }
    if (!clue.apiProcessCreate)
    {
        return;
    }
    const auto source = Ksword::Evidence::ApiProcessCreateSourceDocument(
        *clue.apiProcessCreate, clue.apiProcessCreateSucceeded); // 三端共用的无损原文与null语义。
    document.section(QStringLiteral("进程创建参数"))
        .note(QStringLiteral("创建结果独立于 Ready 和执行观察；初始线程身份仅表示所属子进程。"));
    document.nodes.append(Node(QStringLiteral("apiProcessCreate"), source)); // 搜索、复制、导出沿用原字段源。
}

// 输入AACR1原行，追加同一规范来源；详情不要求已经发生独立执行观察。
void AppendApiContextRestoreFields(ks::ui::FieldDocument& document, const SegmentApiClue& clue)
{
    if (!clue.apiContextRestore)
    {
        return;
    }
    const auto source = Ksword::Evidence::ApiContextRestoreSourceDocument(*clue.apiContextRestore); // 唯一字段数据源。
    document.section(QStringLiteral("上下文恢复请求（AACR1）"))
        .note(QStringLiteral("仅记录调用前请求；调用结果、耗时和最终恢复 IP 未知。"));
    document.nodes.append(Node(QStringLiteral("apiContextRestore"), source)); // 复用共享结构字段视图。
}

// 输入已核验AACB1原行，在原字段文档追加唯一规范源；不新增详情布局或采集路径。
void AppendApiCallbackEntryFields(ks::ui::FieldDocument& document, const SegmentApiClue& clue)
{
    if (!clue.apiCallbackEntry)
    {
        return;
    }
    const auto source = Ksword::Evidence::ApiCallbackEntrySourceDocument(*clue.apiCallbackEntry); // 完整18字段，缺返回保持null。
    document.section(QStringLiteral("回调进入前观察（AACB1）"))
        .note(QStringLiteral("仅观察到即将调用用户回调；实际执行、返回结果和耗时未知。"));
    document.nodes.append(Node(QStringLiteral("apiCallbackEntry"), source)); // 搜索、复制、导出沿同一规范字段源。
}

// 同一文档负责字段展示、搜索、复制与导出；完整 native 原文包含实际 PID 和线程代次。
ks::ui::FieldDocument NativeExecutionDocument(const Ksword::Evidence::JsonValue& source)
{
    using ks::i18n::sourceText;
    ks::ui::FieldDocument document; // 共享详情框架使用的唯一规范文档。
    std::string kind; // 独立历史与API候选共用字段外壳，标题保留各自语义。
    const auto* type = source.find("kind"); // 来源类型由后台投影固定。
    const bool history = type && type->tryGetString(kind) && kind == "native-execution-history";
    const auto* native = source.find("native"); // 历史条目的真实原生文档。
    const auto* nativeType = native ? native->find("kind") : nullptr; // 区分指令停点与独立映像写事务。
    std::string nativeKind; // 只接受已归档协议种类。
    const bool imageWrite = history && nativeType && nativeType->tryGetString(nativeKind) &&
        nativeKind == "native-image-write-v1";
    const bool exception = history && native && Ksword::Evidence::IsNativeExceptionDocument(*native); // 异常不进入默认执行标题。
    const bool imageLoadJournal = history && native &&
        Ksword::BehaviorAnalysis::IsNativeImageLoadJournalDocument(*native); // 装载终态沿唯一正文分型，不能算执行观察。
    const auto* candidateType = source.find("candidateType"); // 第五类按规范源区分，不按 API 名猜测。
    std::string candidateKind; // 完整来源声明中的候选类型。
    const bool resume = !history && candidateType && candidateType->tryGetString(candidateKind) &&
        candidateKind == "thread-resume"; // 原生历史不因出现同名字段改变自身语义。
    const bool restore = !history && candidateKind == "context-restore-request"; // AACR1追加类别，不套用恢复线程返回语义。
    const bool callback = !history && candidateKind == "callback-entry"; // 原pre-entry与独立native分开显示。
    document.title = imageLoadJournal ? sourceText(QStringLiteral("映像装载终态日志"))
        : exception ? NativeExecutionObservationText(source)
        : imageWrite ? sourceText(QStringLiteral("映像页写入历史")) : history ? QStringLiteral("原生执行历史") : resume
        ? QStringLiteral("恢复线程执行一致性候选") : restore ? QStringLiteral("上下文恢复请求执行一致性候选")
        : callback ? QStringLiteral("回调进入前观察一致性候选") : QStringLiteral("API 与原生执行一致性候选");
    document.note(imageLoadJournal
        ? QStringLiteral("保留原装载事件与观察关闭状态；当前映像映射和内容版本需另行确认。")
        : exception ? QStringLiteral("异常历史保留原始事件与栈；继续回执单独保存，不构成执行观察或执行站点。") : imageWrite
        ? sourceText(QStringLiteral("当前记录：%1。写入阶段与字节均来自归档；历史不授予实时控制权。"))
            .arg(NativeExecutionObservationText(source))
        : history ? QStringLiteral("历史观察保留原始停点、绑定和寄存器；不授予实时控制权。")
        : QStringLiteral("候选不证明注入、因果、区域版本或跨来源时序；进入尝试与指令完成按原记录分别呈现。"));
    if (resume)
    {
        document.note(QStringLiteral("恢复前 IP 是调用前读取值，不是执行或上下文设置。原挂起计数为 1 仅表示原调用消减最后一次挂起；后续独立原生观察只证明精确线程与 IP 一致，不反推恢复导致执行。"));
    }
    if (restore)
    {
        document.note(QStringLiteral("仅记录调用前请求；调用结果、耗时和最终恢复 IP 未知。"));
    }
    if (callback)
    {
        document.note(QStringLiteral("仅观察到即将调用用户回调；实际执行、返回结果和耗时未知。"));
    }
    const auto* entry = source.find("entryRequest"); // 只有入口请求才有本地／跨进程作用域，范围候选不补造。
    const auto* sameProcess = source.find("sameProcess"); // 作用域与树标题读取同一份规范来源字段。
    bool localContinuation = false; // 缺失、null 或其它类型都不会成为跨进程声明。
    if (!history && entry && entry->asObject() && sameProcess && sameProcess->tryGetBool(localContinuation))
    {
        document.note(callback ? QStringLiteral("同进程观察")
            : localContinuation ? QStringLiteral("本地接续") : QStringLiteral("跨进程请求")); // AACB1只声明强身份一致，不推断接续成功。
    }
    Q_UNUSED(source); // 原始协议只用于内部关联，不加入可搜索、复制或导出的字段文档。
    return document;
}

// 本摘要只描述实际读取范围，不把候选窗口为空解释为没有执行。
QString NativeExecutionStatus(const Ksword::Evidence::ApiNativeExecutionProjection<SegmentRow>& projection)
{
    using Ksword::Evidence::NativeHistoryState;
    using ks::i18n::sourceText;
    if (projection.state == NativeHistoryState::NotRequested)
    {
        return {};
    }
    if (projection.state == NativeHistoryState::Failed)
    {
        return sourceText(QStringLiteral("原生历史读取失败：段 %1；%2；Win32 %3。已发布的其他来源结果仍保留。"))
            .arg(projection.failedOrdinal).arg(QString::fromLatin1(projection.problem.detail)).arg(projection.problem.nativeError);
    }
    if (projection.state == NativeHistoryState::Canceled)
    {
        return sourceText(QStringLiteral("原生历史读取已取消。"));
    }
    auto text = sourceText(QStringLiteral("原生历史：已核验 %1 条，执行候选保留 %2 / 匹配 %3；请求输入淘汰 %4。"))
        .arg(projection.verifiedNativeCount).arg(projection.candidates.size()).arg(projection.candidateCount).arg(projection.evictedMaps);
    return text;
}
}
