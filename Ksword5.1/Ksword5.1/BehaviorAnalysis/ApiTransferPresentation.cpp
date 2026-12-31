#include "ApiTransferPresentation.h"
#include "BehaviorRuleText.h"
#include "OfflineSegmentReader.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/MainWindowNavigation.h"
#include "../UI/StructuredFieldView.h"
#include "../../../KswordCLI/BehaviorAnalysis/Detection/ApiTransferChain.h"
#include "../../../shared/evidence/ApiTransferSourceView.h"
#include "../../../shared/evidence/ApiSectionMapProjection.h"

#include <QAction>
#include <QMenu>

#include <string_view>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;

    // OptionalApiValue：有效位齐全时显示数值（16 进制带 0x），缺位显示“未知”，有效零值原样保留。
    QString OptionalApiValue(std::uint64_t flags, std::uint64_t required, std::uint64_t value, int radix = 10)
    {
        if ((flags & required) != required)
        {
            return QStringLiteral("未知");
        }
        return radix == 16 ? HexText(value) : QString::number(value);
    }

    // StartedAt：FILETIME 显示为“启动于 本地时间”；0 显示未知。
    QString StartedAt(std::uint64_t filetime)
    {
        return filetime == 0 ? sourceText(QStringLiteral("未知"))
            : sourceText(QStringLiteral("启动于 %1")).arg(FiletimeLocalText(filetime));
    }

    // OptionalStartedAt：有效位齐全时显示启动时间，否则显示未知。
    QString OptionalStartedAt(std::uint64_t flags, std::uint64_t required, std::uint64_t filetime)
    {
        return (flags & required) == required ? StartedAt(filetime) : sourceText(QStringLiteral("未知"));
    }

    // OutcomeText：调用结果；未知不按 API 名称推断成功。
    QString OutcomeText(Ksword::Evidence::ApiInjectionOutcome outcome)
    {
        using Outcome = Ksword::Evidence::ApiInjectionOutcome;
        switch (outcome)
        {
        case Outcome::Succeeded:
            return QStringLiteral("成功");
        case Outcome::Failed:
            return QStringLiteral("失败");
        case Outcome::Partial:
            return QStringLiteral("部分成功");
        default:
            return QStringLiteral("未知");
        }
    }

    // RecordCoordinate：证据坐标写成“记录 #序号（第 N 段）”，缺失时为未知。
    QString RecordCoordinate(const Ksword::BehaviorAnalysis::Detection::EvidenceRef& evidence)
    {
        if (!evidence.raw)
        {
            return sourceText(QStringLiteral("未知"));
        }
        return sourceText(QStringLiteral("记录 #%1（第 %2 段）")).arg(evidence.raw->sequence).arg(evidence.raw->segmentOrdinal);
    }

    // AppendTechnical：在文档末尾追加默认折叠的“技术信息”分区。
    void AppendTechnical(ks::ui::FieldDocument& document, const QList<QPair<QString, QString>>& fields)
    {
        document.section(QStringLiteral("技术信息"));
        for (const auto& [name, value] : fields)
        {
            document.field(name, value);
        }
        document.nodes.last().initiallyExpanded = false;
    }

    // 两份冻结来源原文先显示共享摘要，再把原始 JSON 收进一个折叠分区（只出现一次）。
    void AppendApiTransferSourceSummary(ks::ui::FieldDocument& document,
        const QString& networkTraffic, const QString& agentEtw)
    {
        const auto parse = [](const QString& text)
        {
            if (text.isEmpty())
            {
                return Ksword::Evidence::JsonValue::makeNull();
            }
            const auto utf8 = text.toUtf8(); // 只读借用的 UTF-8。
            const auto parsed = Ksword::Evidence::ParseJson(
                std::string_view(utf8.constData(), static_cast<std::size_t>(utf8.size())));
            return parsed.ok() ? parsed.value : Ksword::Evidence::JsonValue::makeNull();
        };
        const auto groups = Ksword::Evidence::BuildApiTransferSourceView(parse(networkTraffic), parse(agentEtw));
        for (const auto& group : groups)
        {
            auto& section = document.section(QString::fromWCharArray(group.name));
            for (const auto& field : group.fields)
            {
                section.field(QString::fromWCharArray(field.name),
                    QString::fromUtf8(field.value.data(), static_cast<int>(field.value.size())), field.translate);
            }
        }
        if (networkTraffic.isEmpty() && agentEtw.isEmpty())
        {
            return;
        }
        document.section(QStringLiteral("原始记录"));
        if (!networkTraffic.isEmpty())
        {
            document.field(QStringLiteral("网络原始记录"), networkTraffic);
        }
        if (!agentEtw.isEmpty())
        {
            document.field(QStringLiteral("ETW 原始记录"), agentEtw);
        }
        document.nodes.last().initiallyExpanded = false;
    }

    // JumpTarget：右键菜单冻结的一条跳转目标。
    struct JumpTarget
    {
        QString text; // 菜单文字（已翻译）。
        quint32 pid = 0; // 目标进程 PID。
        quint64 creation = 0; // 进程启动时间（FILETIME），0 表示按 PID 打开。
        std::optional<quint64> address; // 有值时跳到内存工作台的地址，否则打开进程详情。
    };
}

    // 跨进程写入/创建线程的调用参数；缺有效位的值显示未知，句柄只作原始参数。
    void AppendApiTransferFields(ks::ui::FieldDocument& document, const SegmentApiClue& clue)
    {
        if (!clue.apiTransfer)
        {
            return;
        }
        const auto& fields = *clue.apiTransfer; // 同一记录已核验的字段。
        using namespace Ksword::Evidence;
        document.section(QStringLiteral("跨进程调用参数"))
            .field(QStringLiteral("调用结果"), OutcomeText(clue.apiTransferOutcome), true)
            .field(QStringLiteral("传入句柄"), HexText(fields.inputHandle));

        // 进程与线程：PID + 启动时间。
        if (fields.flags & ApiInjectionActorIdentity)
        {
            document.field(QStringLiteral("源进程"), StartedAt(fields.actorCreationFileTime));
        }
        if (fields.flags & ApiInjectionTargetIdentity)
        {
            document.field(QStringLiteral("目标 PID"), QString::number(fields.targetPid))
                .field(QStringLiteral("目标进程"), StartedAt(fields.targetCreationFileTime))
                .field(QStringLiteral("调用前后目标未变"),
                    fields.flags & ApiInjectionTargetStable ? QStringLiteral("是") : QStringLiteral("否"), true);
        }
        if (fields.flags & ApiInjectionThreadIdentity)
        {
            document.field(QStringLiteral("返回的线程 TID"), QString::number(fields.targetTid))
                .field(QStringLiteral("返回的线程"), StartedAt(fields.targetThreadCreationFileTime));
        }

        // 写入请求与实际完成量分开；线程入口是请求值。
        if (fields.operation == ApiInjectionOperation::MemoryWrite)
        {
            document.field(QStringLiteral("请求写入字节数"), QString::number(fields.requestedBytes));
        }
        if (fields.flags & ApiInjectionAddress)
        {
            document.field(QStringLiteral("写入地址"), HexText(fields.address));
        }
        if (fields.flags & ApiInjectionCompletedLength)
        {
            document.field(QStringLiteral("实际写入字节数"), QString::number(fields.completedBytes));
        }
        if (fields.flags & ApiInjectionStartAddress)
        {
            document.field(QStringLiteral("请求的线程入口"), HexText(fields.startAddress));
        }
        const auto mapping = BuildApiWriteMappingView(clue.apiWriteMapping); // 同一记录的写入映射观察。
        if (mapping)
        {
            auto& section = document.section(QString::fromWCharArray(mapping->name));
            for (const auto& field : mapping->fields)
            {
                section.field(QString::fromWCharArray(field.name), QString::fromStdString(field.value), field.translate);
            }
        }
        AppendTechnical(document, {
            {QStringLiteral("调用进入 QPC"), QString::number(fields.enterQpc)},
            {QStringLiteral("调用返回 QPC"), QString::number(fields.returnQpc)},
            {QStringLiteral("源进程创建 FILETIME"), QString::number(fields.actorCreationFileTime)},
            {QStringLiteral("目标进程创建 FILETIME"), QString::number(fields.targetCreationFileTime)},
            {QStringLiteral("判断范围"), sourceText(QStringLiteral("以上是这次调用的参数和返回值；线程入口是请求值，是否执行需看执行记录。"))}});
    }

    // APC 入队参数：入队结果只说明系统是否接收请求。
    void AppendApiApcFields(ks::ui::FieldDocument& document, const SegmentApiClue& clue)
    {
        if (!clue.apiApc)
        {
            return;
        }
        const auto& fields = *clue.apiApc; // 同一记录的 APC 字段，旧记录扩展字段为零。
        using namespace Ksword::Evidence;
        const auto outcome = clue.apcOutcome == ApiApcQueueOutcome::Accepted ? QStringLiteral("接受入队")
            : clue.apcOutcome == ApiApcQueueOutcome::Failed ? QStringLiteral("失败") : QStringLiteral("未知"); // 入队结果。
        document.section(QStringLiteral("APC 入队参数"))
            .field(QStringLiteral("APC 入队结果"), outcome, true)
            .field(QStringLiteral("传入线程句柄"), HexText(fields.inputThreadHandle))
            .field(QStringLiteral("源进程"), OptionalStartedAt(fields.flags, ApiApcActorIdentity, fields.actorCreationFileTime))
            .field(QStringLiteral("目标 PID"), OptionalApiValue(fields.flags, ApiApcTargetIdentity, fields.targetPid), true)
            .field(QStringLiteral("目标进程"), OptionalStartedAt(fields.flags, ApiApcTargetIdentity, fields.targetCreationFileTime))
            .field(QStringLiteral("目标线程 TID"), OptionalApiValue(fields.flags, ApiApcThreadIdentity, fields.targetTid), true)
            .field(QStringLiteral("目标线程"), OptionalStartedAt(fields.flags, ApiApcThreadIdentity, fields.targetThreadCreationFileTime))
            .field(QStringLiteral("请求的 APC 例程"), OptionalApiValue(fields.flags, ApiApcRoutineAddress, fields.routineAddress, 16), true)
            .field(QStringLiteral("调用前后目标未变"), fields.flags & ApiApcTargetStable
                ? QStringLiteral("是") : QStringLiteral("否"), true);

        // QueueUserAPC 只有 data 参数；NT 接口才有参数 2/3。
        const bool native = clue.api == QLatin1String("NtQueueApcThread") ||
            clue.api == QLatin1String("NtQueueApcThreadEx") ||
            clue.api == QLatin1String("NtQueueApcThreadEx2"); // 是否 NT 接口。
        document.field(QStringLiteral("APC 参数 1"), HexText(fields.argument1));
        if (clue.api == QLatin1String("QueueUserAPC2") || clue.api == QLatin1String("NtQueueApcThreadEx2"))
        {
            document.field(QStringLiteral("APC 调度标志"), OptionalApiValue(fields.flags, ApiApcQueueFlags, fields.queueFlags, 16), true);
        }
        if (clue.api == QLatin1String("NtQueueApcThreadEx") || clue.api == QLatin1String("NtQueueApcThreadEx2"))
        {
            document.field(QStringLiteral("APC Reserve 句柄"), HexText(fields.reserveHandle));
        }
        document.field(QStringLiteral("APC 参数 2"), native ? HexText(fields.argument2) : QStringLiteral("不适用"), !native)
            .field(QStringLiteral("APC 参数 3"), native ? HexText(fields.argument3) : QStringLiteral("不适用"), !native);
        AppendTechnical(document, {
            {QStringLiteral("APC 操作类型"), QString::number(static_cast<std::uint64_t>(fields.operation))},
            {QStringLiteral("APC 字段有效位"), HexText(fields.flags)},
            {QStringLiteral("调用进入 QPC"), QString::number(fields.enterQpc)},
            {QStringLiteral("调用返回 QPC"), QString::number(fields.returnQpc)},
            {QStringLiteral("判断范围"), sourceText(QStringLiteral("接受入队表示系统接收了请求；APC 是否投递和执行需看执行记录。"))}});
    }

    // 线程上下文请求：IP/SP/ContextFlags 都是请求值。
    void AppendApiContextFields(ks::ui::FieldDocument& document, const SegmentApiClue& clue)
    {
        if (!clue.apiContext)
        {
            return;
        }
        const auto& fields = *clue.apiContext; // 同一记录的请求参数。
        using namespace Ksword::Evidence;
        const auto outcome = clue.contextOutcome == ApiContextOutcome::Accepted ? QStringLiteral("接受请求")
            : clue.contextOutcome == ApiContextOutcome::Failed ? QStringLiteral("失败") : QStringLiteral("未知"); // 调用返回。
        const bool identitiesKnown = (fields.flags & (ApiContextTargetIdentity | ApiContextThreadIdentity)) ==
            (ApiContextTargetIdentity | ApiContextThreadIdentity); // 进程和线程身份是否齐全。
        const auto stable = !identitiesKnown ? QStringLiteral("未知") : fields.flags & ApiContextTargetStable
            ? QStringLiteral("是") : QStringLiteral("否"); // 调用前后是否未变。
        document.section(QStringLiteral("线程上下文请求"))
            .field(QStringLiteral("请求结果"), outcome, true)
            .field(QStringLiteral("传入线程句柄"), HexText(fields.inputThreadHandle))
            .field(QStringLiteral("传入 CONTEXT 地址"), HexText(fields.inputContextAddress))
            .field(QStringLiteral("源进程"), OptionalStartedAt(fields.flags, ApiContextActorIdentity, fields.actorCreationFileTime))
            .field(QStringLiteral("目标 PID"), OptionalApiValue(fields.flags, ApiContextTargetIdentity, fields.targetPid), true)
            .field(QStringLiteral("目标进程"), OptionalStartedAt(fields.flags, ApiContextTargetIdentity, fields.targetCreationFileTime))
            .field(QStringLiteral("目标线程 TID"), OptionalApiValue(fields.flags, ApiContextThreadIdentity, fields.targetTid), true)
            .field(QStringLiteral("目标线程"), OptionalStartedAt(fields.flags, ApiContextThreadIdentity, fields.targetThreadCreationFileTime))
            .field(QStringLiteral("调用前后目标未变"), stable, true)
            .field(QStringLiteral("请求的 ContextFlags"), OptionalApiValue(fields.flags, ApiContextFlags, fields.contextFlags, 16), true)
            .field(QStringLiteral("请求的指令地址 IP"), OptionalApiValue(fields.flags, ApiContextControlRegisters, fields.requestedIp, 16), true)
            .field(QStringLiteral("请求的栈地址 SP"), OptionalApiValue(fields.flags, ApiContextControlRegisters, fields.requestedSp, 16), true);
        AppendTechnical(document, {
            {QStringLiteral("上下文操作类型"), QString::number(static_cast<std::uint64_t>(fields.operation))},
            {QStringLiteral("上下文字段有效位"), HexText(fields.flags)},
            {QStringLiteral("请求 CONTEXT 位数"), QString::number(fields.contextArchitecture)},
            {QStringLiteral("调用进入 QPC"), QString::number(fields.enterQpc)},
            {QStringLiteral("调用返回 QPC"), QString::number(fields.returnQpc)},
            {QStringLiteral("判断范围"), sourceText(QStringLiteral("IP、SP 和 ContextFlags 是请求值；上下文是否生效、之后是否执行需看执行记录。"))}});
    }

    // 节映射：沿用共享字段视图，与 Light 显示一致。
    void AppendApiSectionMapFields(ks::ui::FieldDocument& document, const SegmentApiClue& clue)
    {
        if (!clue.apiSectionMap)
        {
            return;
        }
        const auto source = Ksword::Evidence::ApiSectionMapSourceDocument(
            *clue.apiSectionMap, clue.apiSectionMapReturn, clue.sectionMapOutcome, clue.apiSectionMapPacket); // 原值来源。
        const auto group = Ksword::Evidence::BuildApiSectionMapSourceView(source); // 共享字段视图。
        auto& section = document.section(QString::fromWCharArray(group.name));
        for (const auto& field : group.fields)
        {
            section.field(QString::fromWCharArray(field.name),
                QString::fromUtf8(field.value.data(), static_cast<int>(field.value.size())), field.translate);
        }
    }

    // 内存分配/保护/释放/解除映射：请求、输出和返回分开显示，地址带 0x。
    void AppendApiMemoryLifecycleFields(ks::ui::FieldDocument& document, const SegmentApiClue& clue)
    {
        if (!clue.apiMemoryLifecycle)
        {
            return;
        }
        using namespace Ksword::Evidence;
        const auto& f = *clue.apiMemoryLifecycle; // 同一记录的字段与有效位。
        const auto eventType = ApiMemoryLifecycleEventType(f); // 内部事件类型（技术信息）。
        const bool unmap = f.operation == ApiMemoryOperation::Unmap; // 解除映射只有输入基址。
        const auto kind = f.operation == ApiMemoryOperation::Allocate ? QStringLiteral("分配") :
            f.operation == ApiMemoryOperation::Protect ? QStringLiteral("修改保护") :
            f.operation == ApiMemoryOperation::Free ? QStringLiteral("释放请求") :
            unmap ? QStringLiteral("解除映射请求") : QStringLiteral("未知"); // 操作种类。
        const auto stable = !(f.flags & ApiMemoryTargetIdentity) ? QStringLiteral("未知") :
            f.flags & ApiMemoryTargetStable ? QStringLiteral("是") : QStringLiteral("否"); // 调用前后是否未变。
        document.section(QStringLiteral("内存操作"))
            .field(QStringLiteral("操作"), kind, true)
            .field(QStringLiteral("传入进程句柄"), HexText(f.inputProcessHandle))
            .field(QStringLiteral("源进程"), OptionalStartedAt(f.flags, ApiMemoryActorIdentity, f.actorCreationFileTime))
            .field(QStringLiteral("目标 PID"), OptionalApiValue(f.flags, ApiMemoryTargetIdentity, f.targetPid), true)
            .field(QStringLiteral("目标进程"), OptionalStartedAt(f.flags, ApiMemoryTargetIdentity, f.targetCreationFileTime))
            .field(QStringLiteral("调用前后目标未变"), stable, true)
            .field(unmap ? QStringLiteral("解除映射的基址") : QStringLiteral("请求的基址"),
                OptionalApiValue(f.flags, ApiMemoryRequestedBase, f.requestedBase, 16), true);
        if (!unmap)
        {
            // 解除映射没有长度参数，不把保留零显示成字节数。
            document.field(QStringLiteral("请求的字节数"), OptionalApiValue(f.flags, ApiMemoryRequestedBytes, f.requestedBytes), true)
                .field(QStringLiteral("实际返回的基址"), OptionalApiValue(f.flags, ApiMemoryOutputBase, f.outputBase, 16), true)
                .field(QStringLiteral("实际返回的字节数"), OptionalApiValue(f.flags, ApiMemoryOutputBytes, f.outputBytes), true);
        }
        if (f.operation == ApiMemoryOperation::Allocate)
        {
            document.field(QStringLiteral("分配类型"), HexText(f.allocationType));
        }
        if (f.operation == ApiMemoryOperation::Allocate || f.operation == ApiMemoryOperation::Protect)
        {
            document.field(QStringLiteral("请求的内存保护"), HexText(f.newProtection));
        }
        else if (f.operation == ApiMemoryOperation::Free)
        {
            document.field(QStringLiteral("释放类型"), HexText(f.freeType));
        }
        if (!unmap)
        {
            document.field(QStringLiteral("原内存保护"), OptionalApiValue(f.flags, ApiMemoryOldProtection, f.oldProtection, 16), true);
        }
        // 返回状态：AAIM3/4 保存的是 Win32 错误码，更早的版本保存 NTSTATUS。
        QString status; // 返回状态文字。
        if (!f.returnValid)
        {
            status = sourceText(QStringLiteral("未知"));
        }
        else if (f.encodingVersion >= 3)
        {
            status = f.flags & ApiMemoryWin32Succeeded ? sourceText(QStringLiteral("成功"))
                : sourceText(QStringLiteral("失败（Win32 错误 %1）")).arg(static_cast<std::uint32_t>(f.status));
        }
        else
        {
            status = NtStatusText(static_cast<std::uint32_t>(f.status));
        }
        document.field(QStringLiteral("返回状态"), status);
        AppendTechnical(document, {
            {QStringLiteral("内部事件类型"), QString::fromLatin1(eventType.data(), static_cast<qsizetype>(eventType.size()))},
            {QStringLiteral("内存字段有效位"), HexText(f.flags)},
            {QStringLiteral("调用方位数"), QString::number(f.pointerBits)},
            {QStringLiteral("来源会话 ID"), QString::number(clue.memorySourceSession)},
            {QStringLiteral("调用进入 QPC"), f.enterQpc ? QString::number(f.enterQpc) : sourceText(QStringLiteral("未知"))},
            {QStringLiteral("调用返回 QPC"), f.returnQpc ? QString::number(f.returnQpc) : sourceText(QStringLiteral("未知"))},
            {QStringLiteral("判断范围"), unmap
                ? sourceText(QStringLiteral("只记录解除映射的基址和返回状态；实际范围和之后的执行需看其它记录。"))
                : sourceText(QStringLiteral("只记录这次内存请求和返回；实际释放范围和之后的执行需看其它记录。"))}});
    }

    // 写入后 APC 入队的候选：累计次数与最近一对记录。
    void AppendApiApcProgress(ks::ui::FieldDocument& document, std::uint64_t candidates,
        const Ksword::BehaviorAnalysis::Detection::ApiApcTransferLink* latest)
    {
        document.section(QStringLiteral("写入后 APC 入队（候选）"))
            .field(QStringLiteral("累计次数"), QString::number(candidates));
        if (latest)
        {
            document.field(QStringLiteral("写入记录"), RecordCoordinate(latest->write))
                .field(QStringLiteral("APC 入队记录"), RecordCoordinate(latest->queue))
                .field(QStringLiteral("源进程 PID"), QString::number(latest->actorPid))
                .field(QStringLiteral("源进程"), StartedAt(latest->actorCreationFileTime))
                .field(QStringLiteral("目标 PID"), QString::number(latest->targetPid))
                .field(QStringLiteral("目标进程"), StartedAt(latest->targetCreationFileTime))
                .field(QStringLiteral("目标线程 TID"), QString::number(latest->targetTid))
                .field(QStringLiteral("目标线程"), StartedAt(latest->targetThreadCreationFileTime))
                .field(QStringLiteral("写入地址"), HexText(latest->writtenAddress))
                .field(QStringLiteral("实际写入字节数"), QString::number(latest->writtenBytes))
                .field(QStringLiteral("请求的 APC 例程"), HexText(latest->requestedRoutineAddress));
        }
        document.note(QStringLiteral("接受入队表示系统接收了请求；APC 是否投递和执行需看执行记录。"));
    }

    // 写入后修改线程上下文的候选：累计次数与最近一对记录。
    void AppendApiContextProgress(ks::ui::FieldDocument& document, std::uint64_t candidates,
        const Ksword::BehaviorAnalysis::Detection::ApiContextTransferLink* latest)
    {
        document.section(QStringLiteral("写入后修改线程上下文（候选）"))
            .field(QStringLiteral("累计次数"), QString::number(candidates));
        if (latest)
        {
            document.field(QStringLiteral("写入记录"), RecordCoordinate(latest->write))
                .field(QStringLiteral("上下文请求记录"), RecordCoordinate(latest->context))
                .field(QStringLiteral("源进程 PID"), QString::number(latest->actorPid))
                .field(QStringLiteral("源进程"), StartedAt(latest->actorCreationFileTime))
                .field(QStringLiteral("目标 PID"), QString::number(latest->targetPid))
                .field(QStringLiteral("目标进程"), StartedAt(latest->targetCreationFileTime))
                .field(QStringLiteral("目标线程 TID"), QString::number(latest->targetTid))
                .field(QStringLiteral("目标线程"), StartedAt(latest->targetThreadCreationFileTime))
                .field(QStringLiteral("写入地址"), HexText(latest->writtenAddress))
                .field(QStringLiteral("实际写入字节数"), QString::number(latest->writtenBytes))
                .field(QStringLiteral("请求的指令地址 IP"), HexText(latest->requestedIp))
                .field(QStringLiteral("请求的栈地址 SP"), HexText(latest->requestedSp))
                .field(QStringLiteral("请求 CONTEXT 位数"), QString::number(latest->contextArchitecture));
        }
        document.note(QStringLiteral("IP、SP 和 ContextFlags 是请求值；上下文是否生效、之后是否执行需看执行记录。"));
    }

    // 写入后创建线程的候选：累计次数、最近一对记录，以及同采样网络/ETW 摘要（原文折叠一次）。
    void AppendApiTransferProgress(ks::ui::FieldDocument& document, std::uint64_t candidates,
        std::uint64_t evictedWrites, const Ksword::BehaviorAnalysis::Detection::ApiTransferLink* latest,
        const QString& networkTraffic, const QString& agentEtw)
    {
        document.section(QStringLiteral("写入后创建线程（候选）"))
            .field(QStringLiteral("累计次数"), QString::number(candidates))
            .field(QStringLiteral("超出缓存未关联的写入"), QString::number(evictedWrites));
        if (latest)
        {
            document.field(QStringLiteral("写入记录"), RecordCoordinate(latest->write))
                .field(QStringLiteral("创建线程记录"), RecordCoordinate(latest->threadCreate))
                .field(QStringLiteral("源进程 PID"), QString::number(latest->actorPid))
                .field(QStringLiteral("源进程"), StartedAt(latest->actorCreationFileTime))
                .field(QStringLiteral("目标 PID"), QString::number(latest->targetPid))
                .field(QStringLiteral("目标进程"), StartedAt(latest->targetCreationFileTime))
                .field(QStringLiteral("写入地址"), HexText(latest->writtenAddress))
                .field(QStringLiteral("实际写入字节数"), QString::number(latest->writtenBytes))
                .field(QStringLiteral("请求的线程入口"), HexText(latest->requestedStartAddress));
        }
        document.note(QStringLiteral("候选只表示先写入、后请求创建线程；线程是否执行需看执行记录。"));
        AppendApiTransferSourceSummary(document, networkTraffic, agentEtw);
    }

    // 右键跳转：进程按 PID + 启动时间打开；地址在目标进程的内存工作台打开。
    int AppendApiClueJumpActions(QMenu& menu, const SegmentRow& row, bool addSeparator)
    {
        if (!row.archivedApi)
        {
            return 0;
        }
        using namespace Ksword::Evidence;
        const auto& clue = *row.archivedApi; // 同一记录的 API 字段。
        QList<JumpTarget> targets; // 冻结的跳转目标。
        // 1) 源进程：包头 PID + 已采到的启动时间。
        if (row.pid && *row.pid != 0)
        {
            quint64 creation = row.processCreationFileTime.value_or(0); // 源进程启动时间。
            if (clue.apiTransfer && (clue.apiTransfer->flags & ApiInjectionActorIdentity))
            {
                creation = clue.apiTransfer->actorCreationFileTime;
            }
            targets.append({creation ? sourceText(QStringLiteral("打开源进程（PID %1）")).arg(*row.pid)
                : sourceText(QStringLiteral("按 PID 打开源进程 %1")).arg(*row.pid), *row.pid, creation, std::nullopt});
        }
        // 2) 目标进程及其地址：按各协议的有效位取值。
        quint32 targetPid = 0; // 目标 PID。
        quint64 targetCreation = 0; // 目标启动时间。
        QList<QPair<QString, quint64>> addresses; // 菜单文字与地址。
        if (clue.apiTransfer && (clue.apiTransfer->flags & ApiInjectionTargetIdentity))
        {
            const auto& f = *clue.apiTransfer; // 写入/创建线程字段。
            targetPid = static_cast<quint32>(f.targetPid);
            targetCreation = f.targetCreationFileTime;
            if (f.flags & ApiInjectionAddress)
            {
                addresses.append({sourceText(QStringLiteral("在内存工作台查看写入地址 %1")).arg(HexText(f.address)), f.address});
            }
            if (f.flags & ApiInjectionStartAddress)
            {
                addresses.append({sourceText(QStringLiteral("在内存工作台查看请求的线程入口 %1")).arg(HexText(f.startAddress)), f.startAddress});
            }
        }
        else if (clue.apiApc && (clue.apiApc->flags & ApiApcTargetIdentity))
        {
            const auto& f = *clue.apiApc; // APC 字段。
            targetPid = static_cast<quint32>(f.targetPid);
            targetCreation = f.targetCreationFileTime;
            if (f.flags & ApiApcRoutineAddress)
            {
                addresses.append({sourceText(QStringLiteral("在内存工作台查看 APC 例程 %1")).arg(HexText(f.routineAddress)), f.routineAddress});
            }
        }
        else if (clue.apiContext && (clue.apiContext->flags & ApiContextTargetIdentity))
        {
            const auto& f = *clue.apiContext; // 上下文字段。
            targetPid = static_cast<quint32>(f.targetPid);
            targetCreation = f.targetCreationFileTime;
            if (f.flags & ApiContextControlRegisters)
            {
                addresses.append({sourceText(QStringLiteral("在内存工作台查看请求的指令地址 %1")).arg(HexText(f.requestedIp)), f.requestedIp});
            }
        }
        else if (clue.apiMemoryLifecycle && (clue.apiMemoryLifecycle->flags & ApiMemoryTargetIdentity))
        {
            const auto& f = *clue.apiMemoryLifecycle; // 内存操作字段。
            targetPid = static_cast<quint32>(f.targetPid);
            targetCreation = f.targetCreationFileTime;
            if (f.flags & ApiMemoryOutputBase)
            {
                addresses.append({sourceText(QStringLiteral("在内存工作台查看返回的基址 %1")).arg(HexText(f.outputBase)), f.outputBase});
            }
            else if (f.flags & ApiMemoryRequestedBase)
            {
                addresses.append({sourceText(QStringLiteral("在内存工作台查看请求的基址 %1")).arg(HexText(f.requestedBase)), f.requestedBase});
            }
        }
        if (targetPid != 0)
        {
            targets.append({sourceText(QStringLiteral("打开目标进程（PID %1）")).arg(targetPid), targetPid, targetCreation, std::nullopt});
            for (const auto& [text, address] : addresses)
            {
                targets.append({text, targetPid, targetCreation, address});
            }
        }
        if (targets.isEmpty())
        {
            return 0;
        }
        if (addSeparator)
        {
            menu.addSeparator();
        }
        // 3) 菜单项：点击时使用冻结值；进程已退出或 PID 被复用时由目标页拒绝。
        for (const auto& target : targets)
        {
            auto* action = menu.addAction(target.text); // 菜单项。
            const auto frozen = target; // 冻结的目标。
            QObject::connect(action, &QAction::triggered, &menu, [frozen]()
            {
                if (frozen.address)
                {
                    ks::ui::RequestOpenProcessAddressInWorkbench(frozen.pid, frozen.creation, *frozen.address);
                }
                else
                {
                    ks::ui::RequestOpenProcessDetail(frozen.pid, frozen.creation);
                }
            });
            if (target.address && target.creation == 0)
            {
                action->setEnabled(false);
                action->setToolTip(sourceText(QStringLiteral("缺少目标进程启动时间，无法确认是同一进程")));
            }
        }
        return static_cast<int>(targets.size());
    }
}
