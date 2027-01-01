#include "../Framework.h"
#include "BehaviorReportRowFacts.h"
#include "BehaviorReportPolicy.h"

#include <QHostAddress>
#include <QUrl>
#include "SegmentEtwFilterProjection.h"
#include "SegmentEventPresentation.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/SandboxEventProjection.h"

#include <algorithm>
#include <array>
#include <initializer_list>
#include <memory>
#include <optional>
#include <string_view>
#include <variant>

// ============================================================
// BehaviorReportRowFacts.cpp
// 作用：把一条采样记录转成报告用的语言无关事实（事件摘要、汇总键、时间线候选、IOC）。
// 规则：只读记录里已解码的字段，不读文件、不查询进程、不调用翻译；
//      ETW 记录没解码时按读侧同样的方式自行解码，仍失败则只保留报头。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    namespace archive = ks::cli::behavior_analysis::archive;
    namespace rules = Ksword::BehaviorAnalysis::Rules;
    using Lane = Ksword::BehaviorAnalysis::ProjectEvidenceLane;

    // kDetailTextLimit：API 详情文本作为对象兜底显示时的最大字符数。
    constexpr qsizetype kDetailTextLimit = 300;

    // ApiParams：一条 API 记录里报告关心的参数（已按精确布局解码）。
    struct ApiParams
    {
        QString filePath;        // file.path。
        QString fileSourcePath;  // file.sourcePath（复制、移动的源）。
        QString registryPath;    // registry.path。
        QString registryKey;     // registry.key。
        QString registrySubkey;  // registry.subkey。
        QString registryValue;   // registry.valueName。
        QString networkHost;     // network.host。
        QString networkMethod;   // network.method，仅使用本条调用的已解码值。
        QString networkObject;   // network.object（请求路径）。
        QString networkDomain;   // network.domainLower。
        std::optional<quint64> networkPort; // network.port。
        QString application;     // process.application（新进程映像）。
        QString commandLine;     // process.commandLine（新进程命令行）。
        QString serviceName;     // service.name。
        QString serviceBinary;   // service.binaryPath。
        QString moduleName;      // module.name。
    };

    // ReadApiParams：从行为观察的参数表读取报告关心的字段；没有观察时全部为空。
    ApiParams ReadApiParams(const SegmentApiClue& api)
    {
        ApiParams params; // 结果。
        if (!api.behaviorObservation)
        {
            return params;
        }
        for (const auto& parameter : api.behaviorObservation->parameters)
        {
            const auto* text = std::get_if<std::string>(&parameter.value); // 文本参数。
            const auto* number = std::get_if<std::uint64_t>(&parameter.value); // 数值参数。
            if (number && parameter.id == "network.port")
            {
                params.networkPort = *number;
                continue;
            }
            if (!text)
            {
                continue;
            }
            const auto value = QString::fromStdString(*text).trimmed(); // 参数原文。
            const std::string_view id = parameter.id; // 参数稳定 ID。
            if (id == "file.path")
            {
                params.filePath = value;
            }
            else if (id == "file.sourcePath")
            {
                params.fileSourcePath = value;
            }
            else if (id == "registry.path")
            {
                params.registryPath = value;
            }
            else if (id == "registry.key")
            {
                params.registryKey = value;
            }
            else if (id == "registry.subkey")
            {
                params.registrySubkey = value;
            }
            else if (id == "registry.valueName")
            {
                params.registryValue = value;
            }
            else if (id == "network.host")
            {
                params.networkHost = value;
            }
            else if (id == "network.method")
            {
                params.networkMethod = value;
            }
            else if (id == "network.object")
            {
                params.networkObject = value;
            }
            else if (id == "network.domainLower")
            {
                params.networkDomain = value;
            }
            else if (id == "process.application")
            {
                params.application = value;
            }
            else if (id == "process.commandLine")
            {
                params.commandLine = value;
            }
            else if (id == "service.name")
            {
                params.serviceName = value;
            }
            else if (id == "service.binaryPath")
            {
                params.serviceBinary = value;
            }
            else if (id == "module.name")
            {
                params.moduleName = value;
            }
        }
        return params;
    }

    // RegistryValueText：注册表键与值名拼成与 ETW targetObject 相同的写法（键\值名）。
    QString RegistryValueText(const QString& key, const QString& valueName)
    {
        if (key.isEmpty())
        {
            return {};
        }
        return valueName.isEmpty() ? key : key + QLatin1Char('\\') + valueName;
    }

    // ApiRegistryText：API 记录的注册表对象，优先 registry.path，其次 key\subkey。
    QString ApiRegistryText(const ApiParams& params)
    {
        if (!params.registryPath.isEmpty())
        {
            return RegistryValueText(params.registryPath, params.registryValue);
        }
        if (params.registryKey.isEmpty())
        {
            return {};
        }
        const auto key = params.registrySubkey.isEmpty()
            ? params.registryKey : params.registryKey + QLatin1Char('\\') + params.registrySubkey; // 键路径。
        return RegistryValueText(key, params.registryValue);
    }

    // ApiUrlText：主机 + 可选端口 + 请求路径；没有请求路径时返回空（只有主机时记作域名或 IP）。
    QString ApiUrlText(const ApiParams& params)
    {
        // 绝对 HTTP(S) 地址可独立证明；相对路径不从上一次连接或复用的句柄补主机。
        if (params.networkObject.isEmpty()) return {};
        const QUrl absolute(params.networkObject, QUrl::StrictMode); // 只做本地语法检查。
        if (absolute.isValid() && !absolute.host().isEmpty()
            && (absolute.scheme() == QLatin1String("http") || absolute.scheme() == QLatin1String("https")))
        {
            return params.networkObject;
        }
        if (params.networkHost.isEmpty())
        {
            return {};
        }
        auto text = params.networkHost; // IPv6 与端口之间需要方括号。
        if (text.contains(QLatin1Char(':')) && !text.startsWith(QLatin1Char('[')))
        {
            text = QLatin1Char('[') + text + QLatin1Char(']');
        }
        if (params.networkPort)
        {
            text += QLatin1Char(':') + QString::number(*params.networkPort);
        }
        if (!params.networkObject.startsWith(QLatin1Char('/')))
        {
            text += QLatin1Char('/');
        }
        return text + params.networkObject;
    }

    // HasDirectory：路径里是否有目录分隔符（只有带目录的模块名才当作文件路径）。
    bool HasDirectory(const QString& path)
    {
        return path.contains(QLatin1Char('\\')) || path.contains(QLatin1Char('/'));
    }

    // FormatAddress：网络字节序地址转标准文本（IPv6 按 RFC 5952 压缩最长的零段）。
    QString FormatAddress(const std::array<std::uint8_t, 16>& address, archive::NetworkFamily family)
    {
        if (family == archive::NetworkFamily::IPv4)
        {
            return QStringLiteral("%1.%2.%3.%4").arg(QString::number(address[0]), QString::number(address[1]),
                QString::number(address[2]), QString::number(address[3]));
        }
        std::array<quint16, 8> groups{}; // 8 个 16 位分组。
        for (std::size_t index = 0; index < groups.size(); ++index)
        {
            groups[index] = static_cast<quint16>((address[index * 2] << 8) | address[index * 2 + 1]);
        }
        // 找最长的连续零分组（至少两个）。
        int bestStart = -1; // 最长零段起点。
        int bestLength = 0; // 最长零段长度。
        int scan = 0; // 扫描位置。
        while (scan < 8)
        {
            if (groups[static_cast<std::size_t>(scan)] != 0)
            {
                ++scan;
                continue;
            }
            int end = scan; // 零段终点（不含）。
            while (end < 8 && groups[static_cast<std::size_t>(end)] == 0)
            {
                ++end;
            }
            if (end - scan >= 2 && end - scan > bestLength)
            {
                bestStart = scan;
                bestLength = end - scan;
            }
            scan = end;
        }
        // 按分组拼接，最长零段写成 "::"。
        QString text; // 结果。
        int group = 0; // 当前分组。
        while (group < 8)
        {
            if (group == bestStart)
            {
                text += QStringLiteral("::");
                group += bestLength;
                continue;
            }
            if (!text.isEmpty() && !text.endsWith(QLatin1Char(':')))
            {
                text += QLatin1Char(':');
            }
            text += QString::number(groups[static_cast<std::size_t>(group)], 16);
            ++group;
        }
        return text;
    }

    // IsWildcard：地址是否全零（通配地址不作为 IOC）。
    bool IsWildcard(const std::array<std::uint8_t, 16>& address, archive::NetworkFamily family)
    {
        const std::size_t length = family == archive::NetworkFamily::IPv4 ? 4 : 16; // 有效字节数。
        for (std::size_t index = 0; index < length; ++index)
        {
            if (address[index] != 0)
            {
                return false;
            }
        }
        return true;
    }

    // IsLoopback：地址是否为回环（127.0.0.0/8 或 ::1）。
    bool IsLoopback(const std::array<std::uint8_t, 16>& address, archive::NetworkFamily family)
    {
        if (family == archive::NetworkFamily::IPv4)
        {
            return address[0] == 127;
        }
        for (std::size_t index = 0; index < 15; ++index)
        {
            if (address[index] != 0)
            {
                return false;
            }
        }
        return address[15] == 1;
    }

    // DecodedEtw：取 ETW 记录的解码结果；读侧没解码时按同样方式自行解码，失败返回空。
    std::shared_ptr<const SegmentEtwFilterProjection> DecodedEtw(const SegmentRow& row)
    {
        if (!row.archivedEtw)
        {
            return {};
        }
        if (row.archivedEtw->filterProjection)
        {
            return row.archivedEtw->filterProjection;
        }
        const auto& metadata = row.archivedEtw->pendingMetadata; // 同条原始 JSON。
        if (metadata.isEmpty())
        {
            return {};
        }
        const auto parsed = Ksword::Evidence::ParseJson(
            std::string_view(metadata.constData(), static_cast<std::size_t>(metadata.size()))); // 元字段解析结果。
        if (!parsed.ok())
        {
            return {};
        }
        return SegmentEtwFilterProjection::FromArchived(parsed.value, row.archivedEtw->pendingPayload);
    }

    // EtwCategory：ETW 规范事件类型转显示类别编号（与事件表同一映射）。
    quint16 EtwCategory(const std::string& type)
    {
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
        return type.starts_with("service.") ? 65006 : 65008;
    }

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

    // IsKeyApiFamily：进入时间线的 API 分类（写、改、连、起进程、跨进程类操作）。
    bool IsKeyApiFamily(const QString& family)
    {
        static const std::array<const char*, 16> keys{"file-write", "file-copy", "registry-write",
            "network-request", "network-name-query", "network-session", "process-start", "service-control",
            "memory-write", "section-map", "thread-create", "thread-context", "context-restore-request",
            "apc-queue", "window-hook", "callback-entry"}; // 关键分类。
        for (const auto* key : keys)
        {
            if (family == QLatin1String(key))
            {
                return true;
            }
        }
        return false;
    }

    // AddIoc：向结果追加一项 IOC；原文为空时忽略。
    void AddIoc(ReportRowFacts& facts, ReportIocKind kind, const QString& value, const QString& operation,
        quint32 pid, const QString& detail = {}, bool weakPid = false)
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
        observation.detail = detail;
        observation.pid = pid;
        observation.weakPid = weakPid;
        facts.iocs.push_back(std::move(observation));
    }

    // AddHostIoc：主机名按字面量分为 IP 或域名。
    void AddHostIoc(ReportRowFacts& facts, const QString& host, const QString& operation, quint32 pid,
        const QString& detail)
    {
        if (host.isEmpty()) return;
        auto value = host.trimmed(); // 主机原文。
        if (value.startsWith(QLatin1Char('[')) && value.endsWith(QLatin1Char(']')))
        {
            value = value.mid(1, value.size() - 2); // [IPv6] 写法去掉方括号。
        }
        if (ReportLooksLikeIp(value))
        {
            AddIoc(facts, ReportIocKind::Ip, value, operation, pid, detail);
            return;
        }
        // ETW 可能给出未经规范化的单个数字、端口或整段地址。原文保留在事件中。
        const auto ace = QUrl::toAce(value); // 只接受有效主机，排除非标准数值 IP 和数字服务参数。
        QHostAddress address;
        if (!ace.isEmpty() && !address.setAddress(value) &&
            std::any_of(ace.cbegin(), ace.cend(), [](char ch) { return ch >= 'a' && ch <= 'z'; }))
        {
            AddIoc(facts, ReportIocKind::Domain, value, operation, pid, detail);
        }
    }

    // FillApiFacts：API 记录的事件名、对象、IOC 与汇总键。
    void FillApiFacts(const SegmentRow& row, ReportRowFacts& facts)
    {
        const auto& api = *row.archivedApi; // API 线索。
        const auto params = ReadApiParams(api); // 已解码参数。
        const quint32 pid = facts.event.pid; // 调用方 PID。
        const auto& family = api.family; // 稳定分类键。
        facts.event.sourceKind = QStringLiteral("api");
        facts.event.event = api.apiCallbackEntry ? QStringLiteral("callback-entry") : api.api;
        facts.event.category = SegmentEventCategory(row);
        facts.summaryCategory = ReportCategoryKey(facts.event.category);
        facts.summaryOperation = family.isEmpty() ? QStringLiteral("unclassified") : family;

        if (api.behaviorObservation)
        {
            facts.event.apiSucceeded = api.behaviorObservation->succeeded; // API 返回值与响应状态分别解释。
        }
        if (family == QLatin1String("network-request") || family == QLatin1String("service-control"))
        {
            facts.summaryOperation += QLatin1Char('/') + api.api; // 同族内的打开、发送或控制需分别计数。
        }

        // 1) IOC：文件、进程、命令行、模块。
        AddIoc(facts, ReportIocKind::File, params.filePath, family, pid);
        AddIoc(facts, ReportIocKind::File, params.fileSourcePath, family + QStringLiteral("-source"), pid);
        AddIoc(facts, ReportIocKind::File, params.application, QStringLiteral("process-start-image"), pid);
        AddIoc(facts, ReportIocKind::Process, params.application, family, pid);
        AddIoc(facts, ReportIocKind::CommandLine, params.commandLine, family, pid);
        AddIoc(facts, ReportIocKind::Module, params.moduleName, family, pid);
        if (HasDirectory(params.moduleName))
        {
            AddIoc(facts, ReportIocKind::File, params.moduleName, family, pid);
        }
        // 2) IOC：注册表、网络、服务。
        const auto registry = ApiRegistryText(params); // 注册表对象。
        AddIoc(facts, ReportIocKind::Registry, registry, family, pid);
        const auto port = params.networkPort ? QString::number(*params.networkPort) : QString(); // 端口文本。
        // 共享解码器只给合格的主机名生成 domainLower，不再把原 host 重复计成第二次域名。
        if (!params.networkDomain.isEmpty())
        {
            AddIoc(facts, ReportIocKind::Domain, params.networkDomain, family, pid, port);
        }
        else if (ReportLooksLikeIp(params.networkHost))
        {
            AddHostIoc(facts, params.networkHost, family, pid, port);
        }
        const auto url = ApiUrlText(params); // 仅使用同一条调用内可验证的地址。
        const auto requestObject = url.isEmpty() ? params.networkObject : url; // 仅有路径时独立存放。
        AddIoc(facts, url.isEmpty() ? ReportIocKind::RequestPath : ReportIocKind::Url,
            requestObject, family, pid, params.networkMethod);
        AddIoc(facts, ReportIocKind::Service, params.serviceName, family, pid, params.serviceBinary);
        AddIoc(facts, ReportIocKind::File, params.serviceBinary, QStringLiteral("service-binary"), pid);
        // 3) 创建子进程：子进程映像与命令行归到子进程。
        if (api.targetProcessImage)
        {
            const auto& image = *api.targetProcessImage; // 已核验的子进程映像。
            const auto path = QString::fromStdString(image.imagePath); // 子进程路径。
            AddIoc(facts, ReportIocKind::Process, path, QStringLiteral("created"), image.pid);
            if (!params.commandLine.isEmpty())
            {
                facts.commandPid = image.pid;
                facts.commandCreation = image.creationFileTime;
                facts.commandLine = params.commandLine;
            }
        }

        // 4) 对象：按文件、注册表、服务、网络、模块、子进程顺序取第一个非空值，最后用原包详情。
        const auto hostText = port.isEmpty() || params.networkHost.isEmpty()
            ? params.networkHost : params.networkHost + QLatin1Char(':') + port; // 主机与端口。
        QString target = !params.filePath.isEmpty() ? params.filePath
            : !params.application.isEmpty() ? params.application
            : !registry.isEmpty() ? registry
            : !params.serviceName.isEmpty() ? params.serviceName
            : !requestObject.isEmpty() ? (params.networkMethod + QLatin1Char(' ') + requestObject).trimmed()
            : !hostText.isEmpty() ? hostText
            : !params.moduleName.isEmpty() ? params.moduleName
            : api.targetProcessImage ? QString::fromStdString(api.targetProcessImage->imagePath) : QString();
        if (target.isEmpty())
        {
            target = api.detailText.trimmed().left(kDetailTextLimit);
        }
        facts.event.target = target;

        // 5) 时间线：关键分类才进入；内存、线程类操作的对象不稳定，只按进程与 API 去重。
        facts.timelineCandidate = IsKeyApiFamily(family);
        if (family == QLatin1String("network-request") || family == QLatin1String("network-session"))
        {
            return; // 单独保留每一次请求与返回，避免同一路径的多次尝试被合并。
        }
        const bool objectStable = facts.event.category != 65002 && facts.event.category != 65003; // 对象可作为去重键。
        facts.timelineKey = QStringLiteral("api|") + QString::number(pid) + QLatin1Char('|') + api.api + QLatin1Char('|')
            + (objectStable ? target.toLower() : QString());
    }

    // 仅有记录上下文时保留 PID 线索，不沿用报头名称和创建代次给目标进程记账。
    void KeepContext(ReportEventRef& event, const QString& reason)
    {
        event.attribution = reason;
        event.contextPid = event.pid;
        event.pid = 0;
        event.creation = 0;
        event.processName.clear();
    }

    // FillEtwFacts：ETW 记录的事件名、对象、IOC 与汇总键；没解码时只留报头。
    void FillEtwFacts(const SegmentRow& row, ReportRowFacts& facts)
    {
        facts.event.sourceKind = QStringLiteral("etw");
        // 默认保留报头为上下文，解码不完整时也不能把它升级为行为发起者。
        KeepContext(facts.event, QStringLiteral("etw-header"));
        const auto projection = DecodedEtw(row); // 解码结果。
        if (!projection)
        {
            facts.etwUndecoded = row.archivedEtw.has_value();
            facts.event.category = 65008;
            facts.summaryCategory = QStringLiteral("etw-context");
            facts.summaryOperation = QStringLiteral("etw-undecoded");
            if (row.liveEtw)
            {
                facts.event.event = row.liveEtw->provider + QLatin1Char('#') + QString::number(row.liveEtw->eventId);
            }
            return;
        }
        const auto& decoded = projection->row(); // MonitorDock 解码行。
        const auto normalized = rules::ProjectSandboxEtwEvent(projection->ruleEvent()); // 规范化字段。
        const auto& type = normalized.eventType.value; // 规范事件类型。
        // 已知的生命周期事件按载荷关联主体。报头只说明采集上下文，不能从中推测其它进程的代次。
        const bool lifecycle = type == "process.start" || type == "process.exit" || type == "thread.start"
            || type == "thread.exit" || type == "image.load" || type == "image.unload";
        if (lifecycle && decoded.targetPidValid && decoded.targetPid && decoded.targetPid != UINT32_MAX)
        {
            facts.event.pid = decoded.targetPid;
            facts.event.attribution = QStringLiteral("etw-subject");
            if (decoded.targetPid == facts.event.contextPid)
            {
                facts.event.creation = row.processCreationFileTime.value_or(0);
                facts.event.processName = row.processName;
            }
        }
        const quint32 pid = facts.event.pid ? facts.event.pid : facts.event.contextPid; // IOC 保留弱关联。
        const auto text = [](const rules::SandboxEventProjection::Text& value)
        {
            return QString::fromStdString(value.value);
        };
        facts.event.category = EtwCategory(type);
        facts.event.event = !decoded.eventName.isEmpty() ? decoded.eventName
            : decoded.providerName + QLatin1Char('#') + QString::number(decoded.eventId);
        const auto operation = QString::fromStdString(type) + QLatin1Char('/') + facts.event.event; // 原操作键。
        facts.summaryCategory = ReportCategoryKey(facts.event.category);
        facts.summaryOperation = operation;
        if (type == "etw.event" || type == "process.event")
        {
            facts.summaryCategory = QStringLiteral("etw-context"); // 包括调度、电源等系统事件。
        }

        // 1) 文件：新建文件名优先，其次解码的文件路径；重命名同时记下新路径。
        QString filePath = text(normalized.targetFilename); // 文件对象。
        if (filePath.isEmpty() && type == "file.etw")
        {
            filePath = !decoded.filePathText.isEmpty() ? decoded.filePathText : text(normalized.path);
        }
        // 监控文件的常规查询单列；写入、删除和改名仍按真实操作展示，不按路径排除证据。
        if (type == "file.etw" && !filePath.isEmpty() && !normalized.fileCreated
            && (facts.event.event.compare(QLatin1String("Create"), Qt::CaseInsensitive) == 0
                || facts.event.event.compare(QLatin1String("Read"), Qt::CaseInsensitive) == 0
                || facts.event.event.startsWith(QLatin1String("Query"), Qt::CaseInsensitive))
            && policy::MonitorFile(filePath.toLower().replace(QLatin1Char('/'), QLatin1Char('\\')).toStdU16String(), pid))
        {
            facts.event.attribution = QStringLiteral("monitor-path");
            facts.summaryCategory = QStringLiteral("monitor-file");
        }
        AddIoc(facts, ReportIocKind::File, filePath, operation, pid);
        if (type == "file.etw")
        {
            AddIoc(facts, ReportIocKind::File, decoded.fileNewPathText, operation, pid);
        }
        // 2) 模块加载、进程启动、命令行。
        QString module = text(normalized.imageLoaded); // 加载的模块。
        if (module.isEmpty() && type == "image.load")
        {
            module = decoded.imagePathText;
        }
        AddIoc(facts, ReportIocKind::Module, module, operation, pid);
        QString image; // 新进程映像。
        QString command; // 新进程命令行。
        if (type == "process.start")
        {
            image = !decoded.imagePathText.isEmpty() ? decoded.imagePathText : text(normalized.path);
            command = !decoded.commandLineText.isEmpty() ? decoded.commandLineText : text(normalized.commandLine);
            const quint32 child = facts.event.pid; // 新进程 PID。
            AddIoc(facts, ReportIocKind::Process, image, operation, child);
            AddIoc(facts, ReportIocKind::CommandLine, command, operation, child);
            if (child != 0 && !command.trimmed().isEmpty())
            {
                facts.commandPid = child;
                facts.commandCreation = facts.event.creation;
                facts.commandLine = command.trimmed();
            }
        }
        // 3) 注册表：成功写入的 targetObject 优先，其次解码的键与值名。
        QString registry = text(normalized.targetObject); // 注册表对象。
        if (registry.isEmpty() && type == "registry.etw")
        {
            registry = RegistryValueText(decoded.registryKeyPathText, decoded.registryValueNameText);
        }
        AddIoc(facts, ReportIocKind::Registry, registry, operation, pid);
        // 4) 网络：目的地址与端口、域名或主机名。
        const auto port = decoded.destinationPortValid ? QString::number(decoded.destinationPort) : QString(); // 端口。
        const auto destination = decoded.destinationIpText.trimmed(); // 目的地址。
        AddIoc(facts, ReportIocKind::Ip, destination, operation, pid, port);
        AddHostIoc(facts, decoded.domainText, operation, pid, QString());
        if (decoded.hostText.trimmed().compare(decoded.domainText.trimmed(), Qt::CaseInsensitive) != 0)
        {
            AddHostIoc(facts, decoded.hostText, operation, pid, QString());
        }

        // 只有 ETW 报头时，所有 IOC 均保留为推测归属，避免误认配置访问与系统调度为样本动作。
        if (!facts.event.pid)
        {
            for (auto& observation : facts.iocs)
            {
                observation.weakPid = true;
            }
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

        // 6) 时间线：进程启动、文件新建/写/删/改名、注册表写/删/建键、网络事件。
        const auto& name = facts.event.event; // 事件名。
        const bool keyFile = type == "file.etw"
            && (normalized.fileCreated || ContainsAny(name, {"createnewfile", "write", "delete", "rename"})); // 文件关键事件。
        const bool keyRegistry = type == "registry.etw" && ContainsAny(name, {"setvalue", "delete", "createkey"}); // 注册表关键事件。
        facts.timelineCandidate = type == "process.start" || keyFile || keyRegistry || type == "network.etw";
        facts.timelineKey = QStringLiteral("etw|") + QString::number(pid) + QLatin1Char('|') + operation
            + QLatin1Char('|') + facts.event.target.toLower();
    }

    // FillNetworkFacts：网络流记录的对端、IOC 与汇总键。
    void FillNetworkFacts(const SegmentRow& row, ReportRowFacts& facts)
    {
        const auto& flow = row.network->flow.observation; // 已核验的流元数据。
        const bool tcp = flow.transport == archive::NetworkTransport::Tcp; // 传输协议。
        const bool outbound = flow.direction == archive::NetworkDirection::Outbound; // 方向。
        const bool weak = flow.processAttribution != archive::NetworkFlowMetadata::ProcessAttribution::VerifiedInstance; // 推测归属。
        facts.networkFlow = true;
        facts.event.sourceKind = QStringLiteral("network");
        facts.event.category = 65005;
        facts.event.event = tcp ? QStringLiteral("TCP") : QStringLiteral("UDP");
        facts.event.pid = flow.processId == UINT32_MAX ? 0 : flow.processId;
        facts.event.attribution = facts.event.pid ? QStringLiteral("network-verified") : QStringLiteral("unknown");
        facts.event.creation = weak ? 0 : flow.processCreatedUtc100ns;
        if (row.network->processImage)
        {
            facts.event.processName = QString::fromStdString(row.network->processImage->name);
        }
        if (weak)
        {
            KeepContext(facts.event, QStringLiteral("network-inferred"));
        }
        const QString operation = QString(tcp ? QStringLiteral("tcp") : QStringLiteral("udp"))
            + (outbound ? QStringLiteral("-outbound") : QStringLiteral("-inbound")); // 原操作键。
        facts.summaryCategory = QStringLiteral("network");
        facts.summaryOperation = operation;

        // 对端：按方向取；通配地址不作为 IOC，回环地址单独标注。
        const auto* peer = flow.PeerEndpoint(); // 对端。
        if (!peer)
        {
            return;
        }
        const auto address = FormatAddress(peer->address, flow.family); // 对端地址文本。
        const auto port = peer->port ? QString::number(*peer->port) : QString(); // 对端端口。
        QString endpoint = address; // 端点写法。
        if (!port.isEmpty())
        {
            endpoint = flow.family == archive::NetworkFamily::IPv6
                ? QLatin1Char('[') + address + QStringLiteral("]:") + port
                : address + QLatin1Char(':') + port;
        }
        facts.event.target = (outbound ? QStringLiteral("→ ") : QStringLiteral("← ")) + endpoint;
        if (!IsWildcard(peer->address, flow.family))
        {
            const auto tag = IsLoopback(peer->address, flow.family) ? operation + QStringLiteral("-loopback") : operation; // 操作键。
            AddIoc(facts, ReportIocKind::Ip, address, tag, flow.processId, port, weak);
        }
        facts.timelineCandidate = true;
        facts.timelineKey = QStringLiteral("net|") + QString::number(flow.processId) + QLatin1Char('|') + operation
            + QLatin1Char('|') + endpoint;
    }

    // FillCallbackFacts：内核回调记录（进程创建、线程通知）。
    void FillCallbackFacts(const SegmentRow& row, ReportRowFacts& facts)
    {
        facts.event.sourceKind = QStringLiteral("callback");
        const bool process = row.evidenceLane == Lane::CallbackProcessCreate; // 进程创建回调。
        const bool thread = row.evidenceLane == Lane::CallbackThreadNotify; // 线程通知回调。
        facts.event.category = process ? 65004 : thread ? 65003 : 65008;
        facts.event.event = process ? QStringLiteral("callback-process-create")
            : thread ? QStringLiteral("callback-thread-notify") : QStringLiteral("callback-object-handle");
        facts.event.target = !row.processImagePath.isEmpty() ? row.processImagePath : row.processName;
        facts.summaryCategory = ReportCategoryKey(facts.event.category);
        facts.summaryOperation = facts.event.event;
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
    if (facts.event.pid == UINT32_MAX) facts.event.pid = 0; // 无效 PID 不作为实例。
    facts.event.attribution = facts.event.pid ? QStringLiteral("record") : QStringLiteral("unknown");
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
        facts.event.event = row.liveProcess ? QStringLiteral("process-activity")
            : QStringLiteral("record-") + QString::number(row.type) + QStringLiteral("-v") + QString::number(row.version);
        facts.summaryCategory = ReportCategoryKey(facts.event.category);
        facts.summaryOperation = row.liveProcess ? QStringLiteral("process-activity") : QStringLiteral("record");
    }
    // 去重时也区分 PID 复用、不同归属依据与成功/失败，避免一条事件代表互相矛盾的结果。
    if (facts.timelineCandidate && !facts.timelineKey.isEmpty())
    {
        const auto outcome = !facts.event.apiSucceeded ? QLatin1Char('?')
            : *facts.event.apiSucceeded ? QLatin1Char('1') : QLatin1Char('0'); // 归档中的返回结果。
        facts.timelineKey.prepend(facts.event.attribution + QLatin1Char('|') + QString::number(facts.event.creation)
            + QLatin1Char('|') + outcome + QLatin1Char('|'));
    }
    return facts;
}

// 命中证据只需要事件摘要；复用同一提取，丢弃 IOC。
ReportEventRef MakeReportEventRef(const SegmentRow& row)
{
    return ExtractReportRowFacts(row).event;
}

// 仅接受点分四段 IPv4 或 IPv6。Qt 也接受单个数字作 IPv4，不能把这种输入当成已观察 IP。
bool ReportLooksLikeIp(const QString& text)
{
    if (text.isEmpty()) return false;
    const auto value = text.startsWith(QLatin1Char('[')) && text.endsWith(QLatin1Char(']'))
        ? text.mid(1, text.size() - 2) : text; // 去掉 IPv6 端点的括号。
    if (!value.contains(QLatin1Char(':')))
    {
        if (value.count(QLatin1Char('.')) != 3) return false;
        for (const auto& part : value.split(QLatin1Char('.')))
        {
            if (part.isEmpty() || part.size() > 3 || (part.size() > 1 && part.front() == QLatin1Char('0')))
            {
                return false;
            }
        }
    }
    QHostAddress address; // 本地解析字面量，不触发 DNS。
    return address.setAddress(value);
}
}
