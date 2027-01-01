#include "../Framework.h"
#include "SegmentEventPresentation.h"
#include "OfflineSegmentReader.h"
#include "OfflineSegmentBehaviorPresentation.h"
#include "CallbackArchivePresentation.h"
#include "SegmentEtwFilterProjection.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/SandboxEventProjection.h"
#include "../Internationalization/LanguageManager.h"

#include <QHash>
#include <QDateTime>
#include <QUuid>
#include <algorithm>

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;

    // 事件表、关键字筛选与复制导出共用这一名称。原始协议字段继续由详情显示。
    QString SegmentEventName(const SegmentRow& row)
    {
        if (row.archivedApi)
        {
            if (row.archivedApi->apiCallbackEntry)
            {
                return sourceText(QStringLiteral("回调进入前观察")); // 内部事件不显示为虚构系统API调用。
            }
            return row.archivedApi->api + QStringLiteral("()");
        }
        if (row.archivedEtw && row.archivedEtw->filterProjection &&
            !row.archivedEtw->filterProjection->row().eventName.isEmpty())
        {
            return row.archivedEtw->filterProjection->row().eventName;
        }
        if (row.network)
        {
            const auto& flow = row.network->flow.observation; // 已核验网络记录的协议与实际观测长度。
            const auto protocol = flow.transport == ks::cli::behavior_analysis::archive::NetworkTransport::Tcp
                ? QStringLiteral("TCP") : QStringLiteral("UDP"); // 不从端口猜测应用协议。
            return flow.observedBytes
                ? sourceText(QStringLiteral("%1 网络通信 %2 字节")).arg(protocol).arg(*flow.observedBytes)
                : sourceText(QStringLiteral("%1 网络通信")).arg(protocol);
        }
        if (row.archivedCallback)
        {
            return CallbackArchiveRowLabel();
        }
        if (row.liveEtw)
        {
            return sourceText(QStringLiteral("ETW 事件 %1 / v%2")).arg(row.liveEtw->eventId).arg(row.liveEtw->version);
        }
        if (row.liveProcess)
        {
            return sourceText(QStringLiteral("进程活动分析"));
        }
        if (row.eventKind)
        {
            return sourceText(QStringLiteral("事件种类 %1")).arg(*row.eventKind);
        }
        if (row.type == 3 && row.version == 1 && row.decoded)
        {
            return sourceText(QStringLiteral("原始记录"));
        }
        return sourceText(QStringLiteral("未识别的记录（类型 %1 / v%2）")).arg(row.type).arg(row.version);
    }

    // 统一读取真实时间字段；来源没有同域时间时不使用 PID 或显示序号补值。
    std::optional<SegmentEventClockPoint> SegmentEventClock(const SegmentRow& row)
    {
        if (row.archivedApi && row.archivedApi->time != 0)
        {
            return SegmentEventClockPoint{SegmentEventClockDomain::FileTime, row.archivedApi->time};
        }
        if (row.liveEtw && row.liveEtw->fileTime != 0)
        {
            return SegmentEventClockPoint{SegmentEventClockDomain::FileTime, row.liveEtw->fileTime};
        }
        if (row.archivedCallback && row.archivedCallback->timeUtc100ns > 0)
        {
            return SegmentEventClockPoint{SegmentEventClockDomain::FileTime,
                static_cast<quint64>(row.archivedCallback->timeUtc100ns)};
        }
        if (row.network)
        {
            const auto& observation = row.network->flow.observation; // 使用来源时间，不拿接收QPC替换来源时钟。
            if (observation.sourceTimestamp != 0)
            {
                const auto domain = row.network->source.clockDomain ==
                    ks::cli::behavior_analysis::archive::NetworkTimeDomain::FileTime
                    ? SegmentEventClockDomain::FileTime : SegmentEventClockDomain::Qpc;
                const auto& source = row.network->source; // 时钟身份严格来自已归档的同一来源绑定。
                const auto epoch = QUuid::fromRfc4122(QByteArray(
                    reinterpret_cast<const char*>(source.sourceEpoch.data()),
                    static_cast<qsizetype>(source.sourceEpoch.size()))); // UUID零值不授予来源代次。
                return SegmentEventClockPoint{domain, observation.sourceTimestamp,
                    QString::fromStdString(source.clockId), epoch.isNull() ? QString() : epoch.toString(QUuid::WithoutBraces)};
            }
            return std::nullopt; // 网络来源时间未知时，接收QPC不能冒充同一个来源时刻。
        }
        if (row.receiveQpc)
        {
            return SegmentEventClockPoint{SegmentEventClockDomain::Qpc, *row.receiveQpc, {},
                row.archivedEtw ? row.archivedEtw->sourceEpoch : QString()};
        }
        return std::nullopt;
    }

    // 时钟域名称明确写入泳道，避免用户把同数值的 QPC 和 FILETIME 当成同一时刻。
    QString SegmentEventClockName(SegmentEventClockDomain domain)
    {
        return domain == SegmentEventClockDomain::FileTime ? QStringLiteral("FILETIME")
            : QStringLiteral("QPC");
    }

    // FILETIME保留共同墙钟；QPC必须同时携带时钟ID与采集代次，不按频率或PID猜同钟。
    QString SegmentEventClockKey(const SegmentEventClockPoint& point)
    {
        if (point.domain == SegmentEventClockDomain::FileTime)
        {
            return QStringLiteral("filetime");
        }
        if (point.clockId.isEmpty() || point.sourceEpoch.isEmpty())
        {
            return {};
        }
        return QStringLiteral("qpc:%1:%2:%3").arg(point.clockId.size()).arg(point.clockId, point.sourceEpoch);
    }

    // 轴标题和范围草稿使用同一完整身份；窄窗显示可省略，悬停保留完整文本。
    QString SegmentEventClockGroupName(const SegmentEventClockPoint& point)
    {
        if (point.domain == SegmentEventClockDomain::FileTime)
        {
            return sourceText(QStringLiteral("本地时间")); // 墙上时间统一换算为本地时间显示，原始刻度只在详情。
        }
        if (SegmentEventClockKey(point).isEmpty())
        {
            return sourceText(QStringLiteral("QPC（来源未知）"));
        }
        return QStringLiteral("QPC · %1 · %2").arg(point.clockId, point.sourceEpoch);
    }

    // 轴标签保留原始单位，FILETIME 同时显示可读墙上时间但不替换原值。
    QString SegmentEventClockLabel(SegmentEventClockDomain domain, quint64 value)
    {
        if (domain == SegmentEventClockDomain::FileTime)
        {
            constexpr quint64 epoch = 116444736000000000ULL;
            if (value >= epoch)
            {
                const auto time = QDateTime::fromMSecsSinceEpoch(
                    static_cast<qint64>((value - epoch) / 10000)).toLocalTime();
                if (time.isValid())
                {
                    return time.toString(QStringLiteral("HH:mm:ss.zzz")); // 轴标签和悬停只显示本地时间。
                }
            }
        }
        return QStringLiteral("%1 %2").arg(SegmentEventClockName(domain), QString::number(value));
    }

    // 通道、段号和原始记录序号共同构成表格、瀑布、详情可复用的稳定身份。
    QString SegmentEventSourceIdentity(const SegmentRow& row)
    {
        if (row.segmentOrdinal == 0 && row.liveSourceSequence)
        {
            return QStringLiteral("live/#%1").arg(*row.liveSourceSequence);
        }
        return QStringLiteral("%1/%2 #%3").arg(RawLaneName(row.evidenceLane))
            .arg(row.segmentOrdinal).arg(row.sequence);
    }

    // 仅把原始 FILETIME 转为本地显示；QPC 保持原始 tick，避免混淆时钟域。
    QString SegmentEventTime(const SegmentRow& row)
    {
        const auto point = SegmentEventClock(row); // 原事件时刻与时钟域，不推导跨域偏移。
        if (!point)
        {
            return QStringLiteral("—");
        }
        if (point->domain == SegmentEventClockDomain::FileTime)
        {
            constexpr quint64 epoch = 116444736000000000ULL; // Windows FILETIME到Unix纪元的100ns偏移。
            if (point->value >= epoch)
            {
                const auto time = QDateTime::fromMSecsSinceEpoch(
                    static_cast<qint64>((point->value - epoch) / 10000)); // 显示层只降到毫秒。
                if (time.isValid())
                {
                    return time.toLocalTime().toString(QStringLiteral("HH:mm:ss.zzz"));
                }
            }
        }
        return SegmentEventClockLabel(point->domain, point->value); // 原始刻度仍可在表格核对。
    }

    // 过滤完成后调用；indices传入同一快照的行下标，返回同一组行的稳定时间顺序。
    // 先缓存时钟身份，避免排序比较反复解析网络UUID或创建分组字符串。
    void SortSegmentEventRows(const SegmentSnapshot& snapshot, QList<qsizetype>& indices)
    {
        struct TimedRow
        {
            qsizetype index; // 指向未修改的snapshot.rows，规则命中与详情继续使用原行身份。
            QString clockKey; // 非空表示可比较时钟；不同键之间只分组，不计算时间差。
            quint64 value = 0; // 同组内使用的原始刻度，缺少时钟身份时不参与比较。
        };
        QList<TimedRow> ordered; // 与过滤结果等长的轻量排序投影，不复制载荷或行为命中。
        ordered.reserve(indices.size());
        for (const auto index : indices) // 输入只来自当前窗口的过滤结果。
        {
            const auto clock = SegmentEventClock(snapshot.rows.at(index)); // 冻结该行的原始事件时钟。
            ordered.append({index, clock ? SegmentEventClockKey(*clock) : QString(),
                clock ? clock->value : 0});
        }
        // 已知时钟组在前，缺少时间或完整QPC身份的行在后；后者保留归档次序。
        std::stable_sort(ordered.begin(), ordered.end(), [](const TimedRow& left, const TimedRow& right)
        {
            if (left.clockKey.isEmpty() != right.clockKey.isEmpty())
            {
                return !left.clockKey.isEmpty();
            }
            if (left.clockKey.isEmpty())
            {
                return false; // 不按未知刻度、PID或接收顺序猜测事件时间。
            }
            if (left.clockKey != right.clockKey)
            {
                return left.clockKey < right.clockKey; // 分组键顺序不是跨时钟事件的先后。
            }
            return left.value < right.value; // 同刻度由stable_sort保留原始来源次序。
        });
        for (qsizetype position = 0; position < ordered.size(); ++position)
        {
            indices[position] = ordered.at(position).index; // 仅改变显示投影，原证据、规则下标与锚点保持不变。
        }
    }

    // 在窗口更新时生成一次文本索引，绘制和搜索不逐单元格扫描全量命中列表。
    QList<SegmentEventSemantic> SegmentEventSemantics(const SegmentSnapshot& snapshot)
    {
        QList<SegmentEventSemantic> semantics(snapshot.rows.size()); // 原行下标与显示语义严格一一对应。
        QHash<qsizetype, QStringList> summaries; // 沿用已有多标题排列，不新增展开或折叠交互。
        for (const auto& match : snapshot.behavior.matches)
        {
            if (match.rowOffset < 0 || match.rowOffset >= snapshot.rows.size())
            {
                continue;
            }
            const auto& row = snapshot.rows.at(match.rowOffset); // 只允许同快照同原包的规则改变显示名称。
            if (!snapshot.rowWindow.containsSemantic(row.evidenceLane, row.sequence)) continue;
            const quint64 sourceSequence = row.archivedApi ? row.archivedApi->sourceSequence
                : row.network ? row.network->flow.observation.producerSequence.value_or(0)
                : row.liveSourceSequence.value_or(0); // 与正式求值器采用同一来源序号规则。
            if (row.evidenceLane != match.lane || row.segmentOrdinal != match.segment || row.sequence != match.rawSequence
                || sourceSequence != match.sourceSequence)
            {
                continue;
            }
            const bool chinese = ks::i18n::LanguageManager::instance().currentLanguageId() == QStringLiteral("zh-CN");
            const auto& title = chinese && !match.behavior.titleZh.empty() ? match.behavior.titleZh : match.behavior.title;
            const auto explanation = SegmentBehaviorSummary(match); // 原规则当前语言释义，不自行改写规则结论。
            auto summary = title.empty() ? explanation : QString::fromStdString(title); // 同次原规则标题。
            if (!explanation.isEmpty() && explanation != summary)
            {
                summary += QStringLiteral(" · ") + explanation; // 语义行同时保留实际标题与解释，不混入原始调用名。
            }
            if (!summary.isEmpty())
            {
                summaries[match.rowOffset].append(summary);
                // 原规则属性大小写不敏感；缺省info沿原引擎规则显示绿色，不升级为风险结论。
                const auto* original = match.behavior.sourceMetadata.find("originalRule"); // 同次规则原文。
                int severity = 0; // 本次命中明确提供的展示级别。
                if (original && original->asObject())
                {
                    for (const auto& [key, value] : *original->asObject())
                    {
                        if (QString::fromStdString(key).compare(QStringLiteral("severity"), Qt::CaseInsensitive) != 0)
                        {
                            continue;
                        }
                        std::string text; // 原级别字符串；非字符串级别不从其它文案推断。
                        const auto level = value.tryGetString(text) ? QString::fromStdString(text).toLower() : QString(); // 原级别规范化。
                        severity = level == QStringLiteral("critical") || level == QStringLiteral("high") ? 3
                            : level == QStringLiteral("medium") ? 2 : level == QStringLiteral("low") ? 1 : 0;
                    }
                }
                semantics[match.rowOffset].severity = std::max(semantics.at(match.rowOffset).severity, severity);
            }
        }
        for (auto item = summaries.cbegin(); item != summaries.cend(); ++item)
        {
            semantics[item.key()].text = item.value().join(QStringLiteral("；"));
        }
        return semantics;
    }

    // 规范对象优先；加载调用的同包摘要带标签展示，不反解为路径。
    QString SegmentEventTarget(const SegmentRow& row)
    {
        if (row.archivedApi && row.archivedApi->apiCallbackEntry)
        {
            return QStringLiteral("0x%1").arg(row.archivedApi->apiCallbackEntry->fields.callbackAddress, 0, 16); // 原用户callback地址，不是注册API或wrapper。
        }
        if (row.archivedEtw && row.archivedEtw->filterProjection)
        {
            return row.archivedEtw->filterProjection->row().targetText;
        }
        if (row.archivedApi && row.archivedApi->behaviorObservation)
        {
            for (const auto& parameter : row.archivedApi->behaviorObservation->parameters) // 精确布局解码的原参数。
            {
                if (parameter.id == "file.path" || parameter.id == "registry.path" || parameter.id == "module.name"
                    || parameter.id == "process.application" || parameter.id == "service.name" || parameter.id == "network.host")
                {
                    if (const auto* text = std::get_if<std::string>(&parameter.value))
                    {
                        return QString::fromStdString(*text);
                    }
                }
            }
            if (row.archivedApi->behaviorObservation->moduleLoadSummary)
            {
                return sourceText(QStringLiteral("加载参数摘要：%1"))
                    .arg(QString::fromStdWString(*row.archivedApi->behaviorObservation->moduleLoadSummary));
            }
        }
        if (row.archivedApi && row.archivedApi->targetProcessImage)
        {
            return QString::fromStdString(row.archivedApi->targetProcessImage->imagePath);
        }
        if (row.archivedApi && row.archivedApi->apiMemoryLifecycle)
        {
            const auto& memory = *row.archivedApi->apiMemoryLifecycle; // 同次请求地址有效位，不借输出值补输入。
            if (memory.flags & Ksword::Evidence::ApiMemoryRequestedBase)
            {
                return QStringLiteral("0x%1").arg(memory.requestedBase, 0, 16);
            }
        }
        if (row.archivedApi && row.archivedApi->apiTransfer)
        {
            const auto& transfer = *row.archivedApi->apiTransfer; // 写入地址和线程入口分别核对各自有效位。
            if (transfer.flags & Ksword::Evidence::ApiInjectionAddress)
            {
                return QStringLiteral("0x%1").arg(transfer.address, 0, 16);
            }
            if (transfer.flags & Ksword::Evidence::ApiInjectionStartAddress)
            {
                return QStringLiteral("0x%1").arg(transfer.startAddress, 0, 16);
            }
        }
        if (row.network)
        {
            const auto projection = Ksword::BehaviorAnalysis::Rules::ProjectSandboxNetworkEvent(
                row.network->flow.observation, row.network->flow.capture); // 已核验网络端点的共享格式。
            const auto endpoint = [&projection](const char* address, const char* port)
            {
                const auto host = projection.data.find(address); // 当前同包端点地址。
                const auto service = projection.data.find(port); // 可空端口，零端口原样保留。
                return host == projection.data.end() ? QString() : QStringLiteral("[%1]%2")
                    .arg(QString::fromStdString(host->second.value), service == projection.data.end() ? QString()
                        : QStringLiteral(":%1").arg(QString::fromStdString(service->second.value)));
            };
            return endpoint("sourceAddress", "sourcePort") + QStringLiteral(" → ")
                + endpoint("destinationAddress", "destinationPort");
        }
        return {};
    }

    // API无明确返回约定时仅显示原协议结果位；零错误码本身不构成成功证据。
    QString SegmentEventResult(const SegmentRow& row)
    {
        if (row.archivedEtw && row.archivedEtw->filterProjection)
        {
            return row.archivedEtw->filterProjection->row().statusText;
        }
        if (row.archivedApi)
        {
            const auto& api = *row.archivedApi; // 当前原调用返回，不混用相邻事件状态。
            if (api.apiCallbackEntry)
            {
                return sourceText(QStringLiteral("只记录到调用前，结果未知")); // EntryOnly零结果码不能变成成功。
            }
            if (api.behaviorObservation)
            {
                const auto& observation = *api.behaviorObservation; // 已登记精确返回约定。
                return sourceText(observation.succeeded ? QStringLiteral("成功") : QStringLiteral("失败"))
                    + QStringLiteral(" · 0x%1").arg(observation.returnBits, 0, 16);
            }
            if (api.apiMemoryLifecycle && api.apiMemoryLifecycle->returnValid)
            {
                return sourceText(api.apiMemoryLifecycle->status >= 0 ? QStringLiteral("成功") : QStringLiteral("失败"))
                    + QStringLiteral(" · NTSTATUS 0x%1").arg(static_cast<quint32>(api.apiMemoryLifecycle->status), 0, 16);
            }
            const bool succeeded = api.apiTransferOutcome == Ksword::Evidence::ApiInjectionOutcome::Succeeded
                || api.apcOutcome == Ksword::Evidence::ApiApcQueueOutcome::Accepted
                || api.contextOutcome == Ksword::Evidence::ApiContextOutcome::Accepted
                || api.sectionMapOutcome == Ksword::Evidence::ApiSectionMapOutcome::Accepted
                || api.resumeOutcome == Ksword::Evidence::ApiThreadResumeOutcome::Succeeded; // 仅原调用返回，不代表执行确认。
            const bool failed = api.apiTransferOutcome == Ksword::Evidence::ApiInjectionOutcome::Failed
                || api.apcOutcome == Ksword::Evidence::ApiApcQueueOutcome::Failed
                || api.contextOutcome == Ksword::Evidence::ApiContextOutcome::Failed
                || api.sectionMapOutcome == Ksword::Evidence::ApiSectionMapOutcome::Failed
                || api.resumeOutcome == Ksword::Evidence::ApiThreadResumeOutcome::Failed; // 独立强类型返回结果。
            if (succeeded || failed || api.apiTransferOutcome == Ksword::Evidence::ApiInjectionOutcome::Partial)
            {
                return sourceText(succeeded ? QStringLiteral("调用成功") : failed ? QStringLiteral("调用失败") : QStringLiteral("部分完成"));
            }
            return sourceText(QStringLiteral("结果未解析（%1 / 0x%2 / 0x%3）"))
                .arg(api.resultKind).arg(static_cast<quint32>(api.resultCode), 0, 16).arg(api.resultBits, 0, 16);
        }
        if (row.network)
        {
            return sourceText(QStringLiteral("已保留 %1 字节")).arg(row.network->flow.capture.capturedLength);
        }
        return {};
    }

    // 汇总“对象/路径”可跳转的对象：参数里的文件、注册表、服务，目标进程，以及目标进程内的地址。
    // 只读取原记录已解码字段；地址必须带目标进程 PID 与启动时间，避免 PID 复用时跳错进程。
    QList<SegmentEventNavigationTarget> SegmentEventNavigationTargets(const SegmentRow& row)
    {
        QList<SegmentEventNavigationTarget> targets; // 按原字段出现顺序返回，调用方决定菜单排列。
        const auto addText = [&targets](SegmentEventTargetKind kind, const QString& text)
        {
            // 空文本不生成入口；同种类同文本只保留一次，避免菜单重复。
            if (text.trimmed().isEmpty())
            {
                return;
            }
            for (const auto& existing : targets)
            {
                if (existing.kind == kind && existing.text.compare(text, Qt::CaseInsensitive) == 0)
                {
                    return;
                }
            }
            SegmentEventNavigationTarget target; // 文本类对象：文件、注册表键或服务名。
            target.kind = kind;
            target.text = text.trimmed();
            targets.append(target);
        };
        const auto addProcess = [&targets](quint64 pid, quint64 creation, const QString& imagePath)
        {
            // PID 超出 32 位或为零时不提供跳转，进程详情页只接受 32 位 PID。
            if (!pid || pid > UINT32_MAX)
            {
                return;
            }
            SegmentEventNavigationTarget target; // 目标进程：PID + 启动时间。
            target.kind = SegmentEventTargetKind::Process;
            target.pid = static_cast<quint32>(pid);
            target.processCreation = creation;
            target.text = imagePath;
            targets.append(target);
        };
        const auto addAddress = [&targets](quint64 pid, quint64 creation, quint64 address)
        {
            // 内存工作台要求 PID 与启动时间同时可用；内核地址交给专门入口，这里不提供。
            if (!pid || pid > UINT32_MAX || !creation || !address || address >= 0xFFFF800000000000ULL)
            {
                return;
            }
            SegmentEventNavigationTarget target; // 目标进程内的用户态地址。
            target.kind = SegmentEventTargetKind::Address;
            target.pid = static_cast<quint32>(pid);
            target.processCreation = creation;
            target.address = address;
            targets.append(target);
        };

        if (row.archivedApi && row.archivedApi->behaviorObservation)
        {
            // 精确布局解码的参数：文件、注册表、服务、可执行文件与模块。
            for (const auto& parameter : row.archivedApi->behaviorObservation->parameters)
            {
                const auto* value = std::get_if<std::string>(&parameter.value); // 只接受文本参数。
                if (!value)
                {
                    continue;
                }
                const auto text = QString::fromStdString(*value); // 参数原文。
                if (parameter.id == "file.path" || parameter.id == "process.application")
                {
                    addText(SegmentEventTargetKind::File, text);
                }
                else if (parameter.id == "module.name" && (text.contains(u'\\') || text.contains(u'/')))
                {
                    addText(SegmentEventTargetKind::File, text); // 只有带目录的模块名才能在文件页定位。
                }
                else if (parameter.id == "registry.path")
                {
                    addText(SegmentEventTargetKind::Registry, text);
                }
                else if (parameter.id == "service.name")
                {
                    addText(SegmentEventTargetKind::Service, text);
                }
            }
        }
        if (row.archivedApi && row.archivedApi->targetProcessImage)
        {
            // 创建进程事件：子进程的 PID、启动时间与映像路径来自同一份已核验资料。
            const auto& image = *row.archivedApi->targetProcessImage;
            const auto path = QString::fromStdString(image.imagePath);
            addProcess(image.pid, image.creationFileTime, path);
            addText(SegmentEventTargetKind::File, path);
        }
        // 跨进程写入、APC、上下文与内存操作的源/目标进程和地址跳转由 AppendApiClueJumpActions（ApiTransferPresentation）提供，
        // 这里不重复生成，避免菜单出现两组相同入口。
        if (row.archivedApi && row.archivedApi->apiCallbackEntry)
        {
            // 用户回调进入前观察：回调地址属于记录里的当前进程。
            const auto& fields = row.archivedApi->apiCallbackEntry->fields;
            addAddress(fields.currentPid, fields.currentProcessCreationFileTime, fields.callbackAddress);
        }
        return targets;
    }

    // 仅根据原行已解码的来源和分类归入显示泳道，不从规则文本或PID猜测类别。
    quint16 SegmentEventCategory(const SegmentRow& row)
    {
        if (row.network)
        {
            return 65005;
        }
        if (row.archivedApi)
        {
            const auto& family = row.archivedApi->family; // 生产分类器保存的稳定业务分类。
            if (family.startsWith(QStringLiteral("file-")))
            {
                return 65000;
            }
            if (family.startsWith(QStringLiteral("registry-")))
            {
                return 65001;
            }
            if (family.startsWith(QStringLiteral("memory-")) || family == QStringLiteral("section-map"))
            {
                return 65002;
            }
            // 读取或恢复线程上下文的原始分类以 context- 开头，同样属于线程事件。
            if (family.startsWith(QStringLiteral("thread-")) || family.startsWith(QStringLiteral("context-"))
                || family == QStringLiteral("apc-queue"))
            {
                return 65003;
            }
            if (family.startsWith(QStringLiteral("process-")) || family.startsWith(QStringLiteral("module-")))
            {
                return 65004;
            }
            if (family.startsWith(QStringLiteral("network-")))
            {
                return 65005;
            }
            if (family.startsWith(QStringLiteral("service-")))
            {
                return 65006;
            }
            return 65008;
        }
        if (row.archivedEtw && row.archivedEtw->filterProjection)
        {
            // 复用规则来源投影的正式Provider/事件目录，不按本地化事件名猜类别。
            const auto type = Ksword::BehaviorAnalysis::Rules::ProjectSandboxEtwEvent(
                row.archivedEtw->filterProjection->ruleEvent()).eventType.value; // 本条真实业务类型。
            if (type.starts_with("file."))
            {
                return 65000;
            }
            if (type.starts_with("registry."))
            {
                return 65001;
            }
            if (type.starts_with("memory."))
            {
                return 65002;
            }
            if (type.starts_with("thread."))
            {
                return 65003;
            }
            if (type.starts_with("process.") || type.starts_with("image."))
            {
                return 65004;
            }
            if (type.starts_with("network."))
            {
                return 65005;
            }
            if (type.starts_with("service."))
            {
                return 65006;
            }
            return 65008;
        }
        if (row.category)
        {
            return *row.category;
        }
        if (row.liveEtw)
        {
            return 65008;
        }
        return row.liveProcess ? 65004 : 65008;
    }

    // 类别名只承担浏览含义，原包编号、API族和全部规则来源仍可在详情中查看。
    QString SegmentEventCategoryName(quint16 category)
    {
        switch (category)
        {
        case 65000: return sourceText(QStringLiteral("文件"));
        case 65001: return sourceText(QStringLiteral("注册表"));
        case 65002: return sourceText(QStringLiteral("内存"));
        case 65003: return sourceText(QStringLiteral("线程"));
        case 65004: return sourceText(QStringLiteral("进程"));
        case 65005: return sourceText(QStringLiteral("网络"));
        case 65006: return sourceText(QStringLiteral("服务"));
        case 65007: return sourceText(QStringLiteral("其他事件"));
        case 65008: return sourceText(QStringLiteral("其他事件"));
        case 65009: return sourceText(QStringLiteral("其他事件"));
        default: return sourceText(QStringLiteral("类别 %1")).arg(category);
        }
    }
}
