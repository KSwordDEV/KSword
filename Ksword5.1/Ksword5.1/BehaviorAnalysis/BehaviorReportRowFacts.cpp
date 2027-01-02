#include "../Framework.h"
#include "BehaviorReportRowFacts.h"
#include "BehaviorReportMemory.h"
#include "BehaviorReportRowParts.h"
#include "BehaviorAnalysisPropagationProjection.h"
#include "SegmentEventPresentation.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/SandboxEventProjection.h"

#include <array>
#include <initializer_list>
#include <optional>

// ============================================================
// BehaviorReportRowFacts.cpp
// 作用：把一条采样记录转成报告用的语言无关事实（事件摘要、操作类、关注程度、汇总键、时间线候选、IOC、网络事实）。
// 规则：
// - 只读记录里已解码的字段，不读文件、不查询进程、不调用翻译；
// - ETW 记录没解码时按读侧同样的方式自行解码，仍失败则只保留报头；
// - 线程、内存、上下文类 API 先按原请求的目标实例判断：进程对自己做的操作记为常见活动，不进时间线；
// - 常见系统活动（系统 DLL、注册表只读、设备等）与 KSword 监控自身的记录都不进时间线。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    namespace archive = ks::cli::behavior_analysis::archive;
    namespace rules = Ksword::BehaviorAnalysis::Rules;
    using Lane = Ksword::BehaviorAnalysis::ProjectEvidenceLane;
    using namespace rowparts;

    // kDetailTextLimit：API 详情文本作为对象显示时的最大字符数。
    constexpr qsizetype kDetailTextLimit = 300;

    // ContainsAny：文本（不区分大小写）是否包含任一关键词。
    bool ContainsAny(const QString& text, std::initializer_list<const char*> needles)
    {
        for (const auto* needle : needles)
        {
            if (text.contains(QLatin1String(needle), Qt::CaseInsensitive))
            {
                return true;
            }
        }
        return false;
    }

    // IsKeyApiFamily：可能进入时间线的 API 分类（写、改、连、起进程、跨进程类操作）。
    // 模块加载不进时间线：LoadLibrary 大多只给文件名，非系统目录的模块在模块清单与行为要点里列出。
    bool IsKeyApiFamily(const QString& family)
    {
        static const std::array<const char*, 27> keys{"file-write", "file-copy", "file-open", "registry-write",
            "file-delete", "file-rename", "registry-create", "registry-delete", "network-connect", "network-download",
            "process-shell-execute", "mutex-create", "credential-decrypt", "com-create", "driver-load",
            "network-request", "network-name-query", "network-session", "process-start", "service-control",
            "memory-write", "section-map", "thread-create", "thread-context", "context-restore-request",
            "apc-queue", "window-hook"}; // 关键分类。
        for (const auto* key : keys)
        {
            if (family == QLatin1String(key))
            {
                return true;
            }
        }
        return false;
    }

    // IsTargetedFamily：以另一个进程或线程为目标的 API 分类（需要判断是不是对自己做的）。
    bool IsTargetedFamily(const QString& family)
    {
        return family.startsWith(QLatin1String("memory-")) || family.startsWith(QLatin1String("thread-"))
            || family == QLatin1String("section-map") || family == QLatin1String("context-read")
            || family == QLatin1String("context-restore-request") || family == QLatin1String("apc-queue");
    }

    // IsInjectionFamily：目标未知时仍值得关注的分类（写内存、建线程、排 APC、改上下文、映射区段）。
    bool IsInjectionFamily(const QString& family)
    {
        return family == QLatin1String("memory-write") || family == QLatin1String("thread-create")
            || family == QLatin1String("apc-queue") || family == QLatin1String("thread-context")
            || family == QLatin1String("section-map");
    }

    // AddIoc：向结果追加一项 IOC 并立即分类；原文为空时忽略。
    void AddIoc(ReportRowFacts& facts, ReportIocKind kind, const QString& value, const QString& operation,
        const QString& operationClass, quint32 pid, const QString& detail = {}, bool weakPid = false)
    {
        const auto trimmed = value.trimmed(); // 去掉首尾空白的原文。
        if (trimmed.isEmpty())
        {
            return;
        }
        ReportIocObservation observation; // 新观察。
        observation.kind = kind;
        observation.value = trimmed;
        observation.operation = operation;
        observation.operationClass = operationClass;
        observation.source = facts.event.sourceKind;
        observation.detail = detail;
        observation.pid = pid;
        observation.weakPid = weakPid;
        ClassifyObservation(observation);
        facts.iocs.push_back(std::move(observation));
    }

    // AddHostIoc：主机名按字面量分为 IP 或域名。
    void AddHostIoc(ReportRowFacts& facts, const QString& host, const QString& operation, const QString& operationClass,
        quint32 pid, const QString& detail)
    {
        auto value = host.trimmed(); // 主机原文。
        if (value.startsWith(QLatin1Char('[')) && value.endsWith(QLatin1Char(']')))
        {
            value = value.mid(1, value.size() - 2); // [IPv6] 写法去掉方括号。
        }
        AddIoc(facts, ReportLooksLikeIp(value) ? ReportIocKind::Ip : ReportIocKind::Domain, value, operation,
            operationClass, pid, detail);
    }

    // PrimaryRelevance：记录的关注程度取“主对象”那项 IOC 的结果；没有对应种类的 IOC 时返回 fallback。
    void TakeRelevanceFrom(ReportRowFacts& facts, ReportIocKind kind, ReportRelevanceLevel fallback, const QString& fallbackReason)
    {
        for (const auto& observation : facts.iocs)
        {
            if (observation.kind == kind)
            {
                facts.relevance = observation.relevance;
                facts.reason = observation.reason;
                return;
            }
        }
        facts.relevance = fallback;
        facts.reason = fallbackReason;
    }

    // MarkRoutine：把记录标为常见活动。
    void MarkRoutine(ReportRowFacts& facts, const QString& reason)
    {
        facts.relevance = ReportRelevanceLevel::Routine;
        facts.reason = reason;
    }

    // ApplyRelation：线程、内存、上下文类请求的目标实例；进程对自己做的操作记为常见活动。
    void ApplyRelation(const SegmentRow& row, const QString& family, ReportRowFacts& facts)
    {
        const auto relation = ProjectPropagationRequest(row); // 与传播图同一判据的请求关系。
        if (!relation || !relation->actor || !relation->target || relation->kind == 5)
        {
            // 目标未知：注入相关的分类仍值得关注，其余（保护、分配、释放…）折叠。
            if (!IsInjectionFamily(family))
            {
                MarkRoutine(facts, QStringLiteral("target-unknown"));
            }
            return;
        }
        facts.relationKind = relation->kind;
        facts.event.processRelation = ProcessRelationOf(relation->actor->pid, relation->actor->processCreation,
            relation->target->pid, relation->target->processCreation);
        facts.event.targetPid = relation->target->pid <= 0xFFFFFFFFULL ? static_cast<quint32>(relation->target->pid) : 0;
        facts.event.targetTid = relation->target->tid <= 0xFFFFFFFFULL ? static_cast<quint32>(relation->target->tid) : 0;
        facts.event.targetCreation = relation->target->processCreation;
        facts.event.targetName = relation->target->name;
        if (facts.event.processRelation == 1)
        {
            MarkRoutine(facts, QStringLiteral("self-process"));
        }
    }

    // FillApiNetwork：API 网络调用的网络事实（连接、打开请求、发送、域名解析）与时间线对象。
    void FillApiNetwork(const SegmentApiClue& api, const ApiParams& params, ReportRowFacts& facts)
    {
        auto& network = facts.network; // 网络事实。
        network.api = api.api;
        network.source = QStringLiteral("api");
        const auto& family = api.family; // 分类键。
        const bool sendRequest = api.api.contains(QLatin1String("sendrequest"), Qt::CaseInsensitive); // 发送请求。
        const bool openRequest = api.api.contains(QLatin1String("openrequest"), Qt::CaseInsensitive); // 打开请求。
        if (family == QLatin1String("network-name-query"))
        {
            network.kind = ReportNetworkFactKind::Dns;
            network.host = params.networkHost;
            network.addresses = params.networkAddresses.split(QLatin1Char(','), Qt::SkipEmptyParts);
            facts.event.target = params.networkHost;
        }
        else if (family == QLatin1String("network-session") && !params.networkHost.isEmpty())
        {
            network.kind = ReportNetworkFactKind::Connect;
            network.host = params.networkHost;
            network.port = params.networkPort ? static_cast<quint32>(*params.networkPort) : 0;
            network.handle = DetailHexField(api.detailText, QLatin1String("handle="));
        }
        else if (family == QLatin1String("network-connect"))
        {
            // 套接字连接：对端地址与端口来自调用参数，直接作为网络对端。
            network.kind = params.remoteAddress.isEmpty() ? ReportNetworkFactKind::None : ReportNetworkFactKind::Endpoint;
            network.host = params.remoteAddress;
            network.port = static_cast<quint32>(params.remotePort.value_or(0));
            network.protocol = params.socketType == 1 ? QStringLiteral("tcp") : params.socketType == 2 ? QStringLiteral("udp") : QString(); // 类型没有采到时不写协议。
            network.direction = QStringLiteral("outbound");
        }
        else if (openRequest)
        {
            network.kind = ReportNetworkFactKind::OpenRequest;
            network.method = params.networkMethod;
            network.path = params.networkObject;
            network.parent = DetailHexField(api.detailText, QLatin1String("connect="));
            network.handle = DetailHexField(api.detailText, QLatin1String("handle="));
            facts.event.method = params.networkMethod;
            facts.event.target = params.networkObject;
        }
        else if (sendRequest)
        {
            network.kind = ReportNetworkFactKind::Send;
            network.parent = DetailHexField(api.detailText, QLatin1String("request="));
            network.bodyBytes = DetailDecimalField(api.detailText, QLatin1String("optionallen=")).value_or(0);
            facts.event.bodyBytes = network.bodyBytes;
            facts.event.target.clear();
        }
    }

    // FillApiFacts：API 记录的事件名、操作类、对象、IOC、关注程度与汇总键。
    void FillApiFacts(const SegmentRow& row, ReportRowFacts& facts)
    {
        const auto& api = *row.archivedApi; // API 线索。
        const auto params = ReadApiParams(api); // 已解码参数。
        const quint32 pid = row.pid.value_or(0); // 调用方 PID。
        const auto& family = api.family; // 稳定分类键。
        const auto operationClass = ReportOperationClass(family, api.api); // 操作类。
        facts.event.sourceKind = QStringLiteral("api");
        facts.event.event = api.apiCallbackEntry ? QStringLiteral("callback-entry") : api.api;
        facts.event.category = SegmentEventCategory(row);
        facts.event.operationClass = operationClass;
        facts.summaryCategory = ReportCategoryKey(facts.event.category);
        facts.summaryOperation = family.isEmpty() ? QStringLiteral("unclassified") : family;

        // 1) IOC：文件、进程、命令行、模块（启动进程时映像按“启动”记）。
        const auto startClass = QStringLiteral("start"); // 启动进程的操作类。
        AddIoc(facts, ReportIocKind::File, params.filePath, family, operationClass, pid);
        AddIoc(facts, ReportIocKind::File, params.fileSourcePath, family + QStringLiteral("-source"), QStringLiteral("read"), pid);
        AddIoc(facts, ReportIocKind::File, params.application, QStringLiteral("process-start-image"), startClass, pid);
        AddIoc(facts, ReportIocKind::Process, params.application, family, startClass, pid);
        AddIoc(facts, ReportIocKind::CommandLine, params.commandLine, family, startClass, pid);
        AddIoc(facts, ReportIocKind::Module, params.moduleName, family, operationClass, pid);
        if (HasDirectory(params.moduleName))
        {
            AddIoc(facts, ReportIocKind::File, params.moduleName, family, operationClass, pid);
        }
        // 2) IOC：注册表、网络、服务。
        const auto registry = ApiRegistryText(params); // 注册表对象。
        AddIoc(facts, ReportIocKind::Registry, registry, family, operationClass, pid, params.registryData);
        const auto port = params.networkPort ? QString::number(*params.networkPort) : QString(); // 端口文本。
        AddHostIoc(facts, params.networkHost, family, operationClass, pid, port);
        AddIoc(facts, ReportIocKind::Domain, params.networkDomain, family, operationClass, pid, port);
        const auto url = ApiUrlText(params); // 请求地址。
        AddIoc(facts, ReportIocKind::Url, params.url.isEmpty() ? url : params.url, family, operationClass, pid);
        AddIoc(facts, ReportIocKind::Ip, params.remoteAddress, family, operationClass, pid,
            params.remotePort ? QString::number(*params.remotePort) : QString());
        AddIoc(facts, ReportIocKind::Mutex, params.mutexName, family, operationClass, pid);
        AddIoc(facts, ReportIocKind::Service, params.serviceName, family, operationClass, pid, params.serviceBinary);
        AddIoc(facts, ReportIocKind::File, params.serviceBinary, QStringLiteral("service-binary"), operationClass, pid);
        // 3) 创建子进程：子进程映像与命令行归到子进程。
        if (api.targetProcessImage)
        {
            const auto& image = *api.targetProcessImage; // 已核验的子进程映像。
            AddIoc(facts, ReportIocKind::Process, QString::fromStdString(image.imagePath), QStringLiteral("created"), startClass, image.pid);
            if (!params.commandLine.isEmpty())
            {
                facts.commandPid = image.pid;
                facts.commandCreation = image.creationFileTime;
                facts.commandLine = params.commandLine;
            }
        }

        // 4) 对象：按文件、进程映像、注册表、服务、URL、主机、模块、子进程顺序取第一个非空值；协议记录不作为对象。
        const auto hostText = port.isEmpty() || params.networkHost.isEmpty()
            ? params.networkHost : params.networkHost + QLatin1Char(':') + port; // 主机与端口。
        const auto remoteText = params.remoteAddress.isEmpty() || !params.remotePort ? params.remoteAddress
            : params.remoteAddress + QLatin1Char(':') + QString::number(*params.remotePort); // 套接字对端。
        const auto shellText = (params.shellVerb.isEmpty() ? QString() : params.shellVerb + QLatin1Char(' ')) + params.shellFile
            + (params.shellParameters.isEmpty() ? QString() : QLatin1Char(' ') + params.shellParameters); // 外壳启动：动作、文件与参数。
        QString target = !params.url.isEmpty() ? params.url
            : !remoteText.isEmpty() ? remoteText
            : !params.shellFile.isEmpty() ? shellText
            : !params.mutexName.isEmpty() ? params.mutexName
            : family == QLatin1String("file-rename") && !params.fileSourcePath.isEmpty()
                ? params.fileSourcePath + QStringLiteral(" → ") + params.filePath
            : !params.filePath.isEmpty() ? params.filePath
            : !params.application.isEmpty() ? params.application
            : !registry.isEmpty() ? registry
            : !params.serviceName.isEmpty() ? params.serviceName
            : !url.isEmpty() ? url
            : !hostText.isEmpty() ? hostText
            : !params.moduleName.isEmpty() ? params.moduleName
            : api.targetProcessImage ? QString::fromStdString(api.targetProcessImage->imagePath) : QString();
        if (target.isEmpty() && !IsEncodedProtocol(api.detailText))
        {
            target = api.detailText.trimmed().left(kDetailTextLimit);
        }
        if (family == QLatin1String("registry-write") && !registry.isEmpty() && !params.registryData.isEmpty())
        {
            target = registry + QStringLiteral(" = ") + params.registryData; // 写入的数据直接跟在值名后面。
        }
        facts.event.target = target;

        // 5) 关注程度：按分类取主对象的结果；线程、内存类看目标实例；其它分类按固定规则。
        if (family.startsWith(QLatin1String("file-")))
        {
            TakeRelevanceFrom(facts, ReportIocKind::File, ReportRelevanceLevel::Routine, QStringLiteral("empty"));
        }
        else if (family.startsWith(QLatin1String("registry-")))
        {
            TakeRelevanceFrom(facts, ReportIocKind::Registry, ReportRelevanceLevel::Routine, QStringLiteral("unresolved-key"));
        }
        else if (family.startsWith(QLatin1String("module-")))
        {
            TakeRelevanceFrom(facts, ReportIocKind::Module, ReportRelevanceLevel::Routine, QStringLiteral("module-query"));
        }
        else if (family == QLatin1String("service-control"))
        {
            TakeRelevanceFrom(facts, ReportIocKind::Service, ReportRelevanceLevel::Routine, QStringLiteral("service-query"));
        }
        else if (family == QLatin1String("mutex-create"))
        {
            TakeRelevanceFrom(facts, ReportIocKind::Mutex, ReportRelevanceLevel::Routine, QStringLiteral("empty"));
        }
        else if (family == QLatin1String("token-privilege") || family == QLatin1String("com-create"))
        {
            // 启用特权、创建 COM 对象本身很常见；敏感的特权与组件由规则单独命中。
            MarkRoutine(facts, QStringLiteral("other-event"));
        }
        else if (family == QLatin1String("process-query") || family == QLatin1String("process-enumeration")
            || family == QLatin1String("system-query"))
        {
            MarkRoutine(facts, QStringLiteral("system-query"));
        }
        else if (family == QLatin1String("callback-entry") || family.isEmpty())
        {
            MarkRoutine(facts, QStringLiteral("other-event"));
        }
        else if (IsTargetedFamily(family))
        {
            ApplyRelation(row, family, facts);
        }
        if (family.startsWith(QLatin1String("network-")))
        {
            FillApiNetwork(api, params, facts);
        }

        // 6) 时间线：关键分类且值得关注才进入；内存、线程类操作的对象不稳定，只按进程、API 与目标去重。
        facts.timelineCandidate = IsKeyApiFamily(family) && facts.relevance == ReportRelevanceLevel::Notable;
        const bool objectStable = facts.event.category != 65002 && facts.event.category != 65003; // 对象可作为去重键。
        facts.timelineKey = QStringLiteral("api|") + QString::number(pid) + QLatin1Char('|') + api.api + QLatin1Char('|')
            + (objectStable ? facts.event.target.toLower() : QString::number(facts.event.targetPid));
    }

    // FillEtwFacts：ETW 记录的事件名、操作类、对象、IOC、关注程度与汇总键；没解码时只留报头。
    void FillEtwFacts(const SegmentRow& row, ReportRowFacts& facts)
    {
        facts.event.sourceKind = QStringLiteral("etw");
        const quint32 pid = row.pid.value_or(0); // 报头 PID。
        const auto projection = DecodedEtw(row); // 解码结果。
        if (!projection)
        {
            facts.etwUndecoded = row.archivedEtw.has_value();
            facts.event.category = 65008;
            facts.event.operationClass = QStringLiteral("other");
            facts.summaryCategory = QStringLiteral("other");
            facts.summaryOperation = QStringLiteral("etw-undecoded");
            MarkRoutine(facts, QStringLiteral("other-event"));
            if (row.liveEtw)
            {
                facts.event.event = row.liveEtw->provider + QLatin1Char('#') + QString::number(row.liveEtw->eventId);
            }
            return;
        }
        const auto& decoded = projection->row(); // MonitorDock 解码行。
        const auto normalized = rules::ProjectSandboxEtwEvent(projection->ruleEvent()); // 规范化字段。
        const auto& type = normalized.eventType.value; // 规范事件类型。
        const auto text = [](const rules::SandboxEventProjection::Text& value)
        {
            return QString::fromStdString(value.value);
        };
        facts.event.category = EtwCategory(type);
        facts.event.event = !decoded.eventName.isEmpty() ? decoded.eventName
            : decoded.providerName + QLatin1Char('#') + QString::number(decoded.eventId);
        const auto operation = QString::fromStdString(type) + QLatin1Char('/') + facts.event.event; // 原操作键。
        // 操作类：ETW 的文件 Create 是打开或新建，只有确认新建（fileCreated）时才记为新建。
        const auto operationClass = type == "file.etw" && normalized.fileCreated
            ? QStringLiteral("create") : ReportOperationClass(operation);
        facts.event.operationClass = operationClass;
        facts.summaryCategory = ReportCategoryKey(facts.event.category);
        facts.summaryOperation = operation;

        // 1) 文件：新建文件名优先，其次解码的文件路径；重命名同时记下新路径。
        QString filePath = text(normalized.targetFilename); // 文件对象。
        if (filePath.isEmpty() && type == "file.etw")
        {
            filePath = !decoded.filePathText.isEmpty() ? decoded.filePathText : text(normalized.path);
        }
        AddIoc(facts, ReportIocKind::File, filePath, operation, operationClass, pid);
        if (type == "file.etw")
        {
            AddIoc(facts, ReportIocKind::File, decoded.fileNewPathText, operation, operationClass, pid);
        }
        // 2) 模块加载、进程启动、命令行。
        QString module = text(normalized.imageLoaded); // 加载的模块。
        if (module.isEmpty() && (type == "image.load" || type == "image.unload"))
        {
            module = decoded.imagePathText;
        }
        AddIoc(facts, ReportIocKind::Module, module, operation, operationClass, pid);
        QString image; // 新进程映像。
        QString command; // 新进程命令行。
        if (type == "process.start")
        {
            image = !decoded.imagePathText.isEmpty() ? decoded.imagePathText : text(normalized.path);
            command = !decoded.commandLineText.isEmpty() ? decoded.commandLineText : text(normalized.commandLine);
            const quint32 child = decoded.targetPidValid ? decoded.targetPid : 0; // 新进程 PID。
            AddIoc(facts, ReportIocKind::Process, image, operation, operationClass, child);
            AddIoc(facts, ReportIocKind::CommandLine, command, operation, operationClass, child);
            if (child != 0 && !command.trimmed().isEmpty())
            {
                facts.commandPid = child;
                facts.commandLine = command.trimmed();
            }
        }
        // 3) 注册表：成功写入的 targetObject 优先，其次解码的键与值名。
        QString registry = text(normalized.targetObject); // 注册表对象。
        if (registry.isEmpty() && type == "registry.etw")
        {
            const bool defaultValue = decoded.registryValueNameText.isEmpty() && normalized.registrySet == rules::RegistrySetState::Succeeded; // 写入了没有名字的默认值。
            registry = RegistryValueText(decoded.registryKeyPathText,
                defaultValue ? QString::fromLatin1(kDefaultValueName) : decoded.registryValueNameText);
        }
        AddIoc(facts, ReportIocKind::Registry, registry, operation, operationClass, pid);
        // 4) 网络：目的地址与端口、域名或主机名。
        const auto port = decoded.destinationPortValid ? QString::number(decoded.destinationPort) : QString(); // 端口。
        const auto destination = decoded.destinationIpText.trimmed(); // 目的地址。
        AddIoc(facts, ReportIocKind::Ip, destination, operation, operationClass, pid, port);
        AddHostIoc(facts, decoded.domainText, operation, operationClass, pid, QString());
        if (decoded.hostText.trimmed().compare(decoded.domainText.trimmed(), Qt::CaseInsensitive) != 0)
        {
            AddHostIoc(facts, decoded.hostText, operation, operationClass, pid, QString());
        }
        if (type == "network.etw" && !destination.isEmpty())
        {
            facts.network.kind = ReportNetworkFactKind::Endpoint;
            facts.network.host = destination;
            facts.network.port = decoded.destinationPortValid ? decoded.destinationPort : 0;
            facts.network.source = QStringLiteral("etw");
            facts.network.protocol = ContainsAny(operation, {"udp"}) ? QStringLiteral("udp")
                : ContainsAny(operation, {"tcp"}) ? QStringLiteral("tcp") : QString();
            facts.network.direction = QStringLiteral("outbound");
        }

        // 5) 对象：按文件、注册表、模块、映像、命令行、网络顺序取第一个非空值。
        const auto endpoint = destination.isEmpty() || port.isEmpty() ? destination : destination + QLatin1Char(':') + port; // 目的端点。
        facts.event.target = !filePath.isEmpty() ? filePath
            : !registry.isEmpty() ? registry
            : !module.isEmpty() ? module
            : !image.isEmpty() ? image
            : !command.isEmpty() ? command
            : !endpoint.isEmpty() ? endpoint
            : !decoded.domainText.isEmpty() ? decoded.domainText
            : decoded.targetText;

        // 6) 关注程度：文件、注册表、模块看主对象；进程启动与网络关注；线程生命周期与其它 ETW 事件折叠。
        if (type == "file.etw")
        {
            TakeRelevanceFrom(facts, ReportIocKind::File, ReportRelevanceLevel::Routine, QStringLiteral("empty"));
        }
        else if (type == "registry.etw")
        {
            TakeRelevanceFrom(facts, ReportIocKind::Registry, ReportRelevanceLevel::Routine, QStringLiteral("unresolved-key"));
        }
        else if (type == "image.load" || type == "image.unload")
        {
            TakeRelevanceFrom(facts, ReportIocKind::Module, ReportRelevanceLevel::Routine, QStringLiteral("system-module"));
        }
        else if (type == "thread.start" || type == "thread.exit")
        {
            MarkRoutine(facts, QStringLiteral("thread-lifecycle"));
        }
        else if (type != "process.start" && type != "network.etw")
        {
            MarkRoutine(facts, QStringLiteral("other-event"));
        }

        // 7) 时间线：值得关注的进程启动、文件新建/写/删/改名、注册表写/删/建键、网络事件。
        const auto& name = facts.event.event; // 事件名。
        const bool keyFile = type == "file.etw"
            && (normalized.fileCreated || ContainsAny(name, {"createnewfile", "write", "delete", "rename"})); // 文件关键事件。
        const bool keyRegistry = type == "registry.etw" && ContainsAny(name, {"setvalue", "delete", "createkey"}); // 注册表关键事件。
        facts.timelineCandidate = facts.relevance == ReportRelevanceLevel::Notable
            && (type == "process.start" || keyFile || keyRegistry || type == "network.etw");
        facts.timelineKey = QStringLiteral("etw|") + QString::number(pid) + QLatin1Char('|') + name
            + QLatin1Char('|') + facts.event.target.toLower();
    }

    // FillNetworkFacts：网络流记录的对端、IOC、网络事实与汇总键。
    void FillNetworkFacts(const SegmentRow& row, ReportRowFacts& facts)
    {
        const auto& flow = row.network->flow.observation; // 已核验的流元数据。
        const bool tcp = flow.transport == archive::NetworkTransport::Tcp; // 传输协议。
        const bool outbound = flow.direction == archive::NetworkDirection::Outbound; // 方向。
        const bool weak = flow.processAttribution != archive::NetworkFlowMetadata::ProcessAttribution::VerifiedInstance; // 推测归属。
        const bool ipv4 = flow.family == archive::NetworkFamily::IPv4; // 地址族。
        facts.networkFlow = true;
        facts.event.sourceKind = QStringLiteral("network");
        facts.event.category = 65005;
        facts.event.event = tcp ? QStringLiteral("TCP") : QStringLiteral("UDP");
        facts.event.operationClass = QStringLiteral("connect");
        facts.event.pid = flow.processId;
        facts.event.creation = weak ? 0 : flow.processCreatedUtc100ns;
        if (row.network->processImage)
        {
            facts.event.processName = QString::fromStdString(row.network->processImage->name);
        }
        const QString operation = QString(tcp ? QStringLiteral("tcp") : QStringLiteral("udp"))
            + (outbound ? QStringLiteral("-outbound") : QStringLiteral("-inbound")); // 原操作键。
        facts.summaryCategory = QStringLiteral("network");
        facts.summaryOperation = operation;

        // 对端：按方向取；通配地址不作为 IOC。
        const auto* peer = flow.PeerEndpoint(); // 对端。
        if (!peer)
        {
            MarkRoutine(facts, QStringLiteral("other-event"));
            return;
        }
        const auto address = FormatAddress(peer->address, ipv4); // 对端地址文本。
        const auto port = peer->port ? QString::number(*peer->port) : QString(); // 对端端口。
        QString endpoint = address; // 端点写法。
        if (!port.isEmpty())
        {
            endpoint = ipv4 ? address + QLatin1Char(':') + port : QLatin1Char('[') + address + QStringLiteral("]:") + port;
        }
        facts.event.target = (outbound ? QStringLiteral("→ ") : QStringLiteral("← ")) + endpoint;
        if (!IsWildcardAddress(peer->address, ipv4))
        {
            AddIoc(facts, ReportIocKind::Ip, address, operation, facts.event.operationClass, flow.processId, port, weak);
            facts.network.kind = ReportNetworkFactKind::Endpoint;
            facts.network.host = address;
            facts.network.port = peer->port ? *peer->port : 0;
            facts.network.protocol = tcp ? QStringLiteral("tcp") : QStringLiteral("udp");
            facts.network.direction = outbound ? QStringLiteral("outbound") : QStringLiteral("inbound");
            facts.network.source = QStringLiteral("network");
            facts.network.weakPid = weak;
        }
        facts.timelineCandidate = true;
        facts.timelineKey = QStringLiteral("net|") + QString::number(flow.processId) + QLatin1Char('|') + operation
            + QLatin1Char('|') + endpoint;
    }

    // FillCallbackFacts：内核回调记录（进程创建关注；线程通知与句柄操作折叠）。
    void FillCallbackFacts(const SegmentRow& row, ReportRowFacts& facts)
    {
        facts.event.sourceKind = QStringLiteral("callback");
        const bool process = row.evidenceLane == Lane::CallbackProcessCreate; // 进程创建回调。
        const bool thread = row.evidenceLane == Lane::CallbackThreadNotify; // 线程通知回调。
        facts.event.category = process ? 65004 : thread ? 65003 : 65008;
        facts.event.event = process ? QStringLiteral("callback-process-create")
            : thread ? QStringLiteral("callback-thread-notify") : QStringLiteral("callback-object-handle");
        facts.event.operationClass = ReportOperationClass(facts.event.event);
        facts.event.target = !row.processImagePath.isEmpty() ? row.processImagePath : row.processName;
        facts.summaryCategory = ReportCategoryKey(facts.event.category);
        facts.summaryOperation = facts.event.event;
        if (!process)
        {
            MarkRoutine(facts, thread ? QStringLiteral("thread-lifecycle") : QStringLiteral("other-event"));
        }
        facts.timelineCandidate = process;
        facts.timelineKey = QStringLiteral("cb|") + QString::number(static_cast<int>(row.evidenceLane)) + QLatin1Char('|')
            + QString::number(row.segmentOrdinal) + QLatin1Char('|') + QString::number(row.sequence);
    }
}

// 一条记录的全部事实：先填公共字段，再按来源分别提取。
ReportRowFacts ExtractReportRowFacts(const SegmentRow& row)
{
    ReportRowFacts facts; // 结果。
    // 1) 公共字段：时间、坐标、进程。
    if (const auto clock = SegmentEventClock(row))
    {
        facts.event.clock.key = SegmentEventClockKey(*clock);
        facts.event.clock.value = clock->value;
    }
    facts.event.anchor = RowAnchor(row);
    facts.event.pid = row.pid.value_or(0);
    facts.event.creation = row.processCreationFileTime.value_or(0);
    facts.event.processName = row.processName;
    if (row.archivedApi)
    {
        facts.event.sourceSequence = row.archivedApi->sourceSequence;
        if (facts.event.creation == 0)
        {
            facts.event.creation = row.archivedApi->callerCreation.value_or(0);
        }
    }

    // 2) 按来源提取：API、ETW、网络、内核回调，其余记作其他记录。
    if (row.archivedApi)
    {
        FillApiFacts(row, facts);
        // 内存与执行类调用的已采参数，供内存加载链分析（不改变本行的关注程度与折叠原因）。
        facts.memory = ReportMemoryEventFromRow(row);
    }
    else if (row.archivedEtw || row.liveEtw)
    {
        FillEtwFacts(row, facts);
    }
    else if (row.network)
    {
        FillNetworkFacts(row, facts);
    }
    else if (row.archivedCallback)
    {
        FillCallbackFacts(row, facts);
    }
    else
    {
        facts.event.sourceKind = QStringLiteral("other");
        facts.event.category = SegmentEventCategory(row);
        facts.event.operationClass = QStringLiteral("other");
        facts.event.event = row.liveProcess ? QStringLiteral("process-activity")
            : QStringLiteral("record-") + QString::number(row.type) + QStringLiteral("-v") + QString::number(row.version);
        facts.summaryCategory = ReportCategoryKey(facts.event.category);
        facts.summaryOperation = row.liveProcess ? QStringLiteral("process-activity") : QStringLiteral("record");
        MarkRoutine(facts, QStringLiteral("other-event"));
    }
    // 3) 主对象是 KSword 监控自身的记录整条排除（不进时间线）。
    for (const auto& observation : facts.iocs)
    {
        if (observation.relevance == ReportRelevanceLevel::Instrumentation)
        {
            facts.relevance = ReportRelevanceLevel::Instrumentation;
            facts.reason = observation.reason;
            facts.timelineCandidate = false;
            break;
        }
    }
    return facts;
}

// 命中证据只需要事件摘要；复用同一提取，丢弃 IOC。
ReportEventRef MakeReportEventRef(const SegmentRow& row)
{
    return ExtractReportRowFacts(row).event;
}

// IPv4 点分十进制，或只含十六进制数字、冒号与点且至少两个冒号的 IPv6。
bool ReportLooksLikeIp(const QString& text)
{
    if (text.isEmpty() || text.size() > 45)
    {
        return false;
    }
    const auto parts = text.split(QLatin1Char('.')); // IPv4 四段。
    if (parts.size() == 4 && !text.contains(QLatin1Char(':')))
    {
        for (const auto& part : parts)
        {
            bool ok = false; // 是否为数字。
            const int value = part.toInt(&ok); // 段值。
            if (!ok || part.isEmpty() || part.size() > 3 || value < 0 || value > 255)
            {
                return false;
            }
        }
        return true;
    }
    if (text.count(QLatin1Char(':')) < 2)
    {
        return false;
    }
    for (const QChar character : text)
    {
        const auto lower = character.toLower(); // 小写字符。
        const bool hex = character.isDigit() || (lower >= QLatin1Char('a') && lower <= QLatin1Char('f')); // 十六进制数字。
        if (!hex && character != QLatin1Char(':') && character != QLatin1Char('.'))
        {
            return false;
        }
    }
    return true;
}

QString ReportRelevanceKey(ReportRelevanceLevel level)
{
    switch (level)
    {
    case ReportRelevanceLevel::Routine: return QStringLiteral("routine");
    case ReportRelevanceLevel::Instrumentation: return QStringLiteral("instrumentation");
    case ReportRelevanceLevel::Notable: break;
    }
    return QStringLiteral("notable");
}
}
