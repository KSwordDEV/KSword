#include "../Framework.h"
#include "BehaviorReportRowParts.h"
#include "../../../shared/evidence/BehaviorReportClassify.h"

#include <string_view>
#include <variant>

// ============================================================
// BehaviorReportRowParts.cpp
// 作用：行事实提取的内部工具实现（参数读取、规范写法、详情字段、ETW 解码、关注程度分类）。
// 约定：只读记录里已解码的字段，不读文件、不查询进程、不调用翻译。
// ============================================================

namespace ks::behavior_analysis::report::rowparts
{
namespace
{
    namespace classify = ksword::evidence::report;

    // Utf8：QString 转 UTF-8 std::string，供 shared/evidence 的纯值分类使用。
    std::string Utf8(const QString& text)
    {
        return text.toStdString();
    }

    // Latin：静态 std::string_view（稳定键）转 QString。
    QString Latin(std::string_view key)
    {
        return QString::fromLatin1(key.data(), static_cast<qsizetype>(key.size()));
    }

    // OperationFromKey：操作类键转回枚举；不认识的键返回 Other。
    classify::OperationClass OperationFromKey(const QString& key)
    {
        for (int value = 0; value <= static_cast<int>(classify::OperationClass::Hook); ++value)
        {
            const auto candidate = static_cast<classify::OperationClass>(value); // 候选操作类。
            if (key == Latin(classify::OperationClassKey(candidate)))
            {
                return candidate;
            }
        }
        return classify::OperationClass::Other;
    }

    // Apply：把 shared 分类结果写回观察。
    void Apply(ReportIocObservation& observation, const classify::RelevanceResult& result)
    {
        observation.relevance = static_cast<ReportRelevanceLevel>(static_cast<int>(result.relevance));
        observation.reason = Latin(result.reason);
    }

    // FieldStart：在详情串里找 key 的位置（须位于串首或空格之后）；找不到返回 -1。
    qsizetype FieldStart(const QString& detail, QLatin1String key)
    {
        qsizetype from = 0; // 搜索起点。
        while (true)
        {
            const auto position = detail.indexOf(key, from, Qt::CaseInsensitive); // 候选位置（字段名不区分大小写）。
            if (position < 0)
            {
                return -1;
            }
            if (position == 0 || detail.at(position - 1) == QLatin1Char(' '))
            {
                return position + key.size();
            }
            from = position + 1;
        }
    }
}

// 参数按稳定 ID 读取；同一 ID 出现多次时取最后一次（与事件详情一致）。
ApiParams ReadApiParams(const SegmentApiClue& api)
{
    ApiParams params; // 结果。
    if (!api.behaviorObservation)
    {
        return params;
    }
    bool urlCut = false; // 网址只有前一部分，不能当作完整地址列进清单。
    for (const auto& parameter : api.behaviorObservation->parameters)
    {
        const auto* text = std::get_if<std::string>(&parameter.value); // 文本参数。
        const auto* number = std::get_if<std::uint64_t>(&parameter.value); // 数值参数。
        if (number && parameter.id == "network.port")
        {
            params.networkPort = *number;
            continue;
        }
        if (number && parameter.id == "network.remotePort")
        {
            params.remotePort = *number;
            continue;
        }
        if (number && parameter.id == "network.socketType")
        {
            params.socketType = *number;
            continue;
        }
        if (number && parameter.id == "network.urlCut")
        {
            urlCut = *number != 0;
            continue;
        }
        if (!text)
        {
            continue;
        }
        // 参数 ID → 字段的对应表；表外的参数不影响报告。
        struct Binding
        {
            std::string_view id;        // 参数稳定 ID。
            QString ApiParams::*field;  // 对应字段。
        };
        static constexpr Binding kBindings[] = {
            {"file.path", &ApiParams::filePath},
            {"file.sourcePath", &ApiParams::fileSourcePath},
            {"registry.path", &ApiParams::registryPath},
            {"registry.key", &ApiParams::registryKey},
            {"registry.subkey", &ApiParams::registrySubkey},
            {"registry.valueName", &ApiParams::registryValue},
            {"network.host", &ApiParams::networkHost},
            {"network.object", &ApiParams::networkObject},
            {"network.method", &ApiParams::networkMethod},
            {"network.domainLower", &ApiParams::networkDomain},
            {"process.application", &ApiParams::application},
            {"process.commandLine", &ApiParams::commandLine},
            {"service.name", &ApiParams::serviceName},
            {"service.binaryPath", &ApiParams::serviceBinary},
            {"module.name", &ApiParams::moduleName},
            {"registry.valueData", &ApiParams::registryData},
            {"network.remoteAddress", &ApiParams::remoteAddress},
            {"network.url", &ApiParams::url},
            {"process.shellFile", &ApiParams::shellFile},
            {"process.shellVerb", &ApiParams::shellVerb},
            {"process.shellParameters", &ApiParams::shellParameters},
            {"mutex.name", &ApiParams::mutexName},
            {"network.addresses", &ApiParams::networkAddresses}};
        const std::string_view id = parameter.id; // 参数稳定 ID。
        for (const auto& binding : kBindings)
        {
            if (binding.id == id)
            {
                // 采到了值名而且是空的，说明操作的是默认值；没有采到值名时字段保持为空。
                params.*(binding.field) = text->empty() && binding.field == &ApiParams::registryValue
                    ? QString::fromLatin1(kDefaultValueName) : QString::fromStdString(*text).trimmed();
                break;
            }
        }
    }
    if (urlCut)
    {
        params.url.clear();
    }
    return params;
}

QString RegistryValueText(const QString& key, const QString& valueName)
{
    if (key.isEmpty())
    {
        return {};
    }
    return valueName.isEmpty() ? key : key + QLatin1Char('\\') + valueName;
}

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

QString ApiUrlText(const ApiParams& params)
{
    if (params.networkHost.isEmpty() || params.networkObject.isEmpty())
    {
        return {};
    }
    auto text = params.networkHost; // 主机。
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

bool HasDirectory(const QString& path)
{
    return path.contains(QLatin1Char('\\')) || path.contains(QLatin1Char('/'));
}

// IPv6 压缩：找最长的连续零分组（至少两个）写成 "::"。
QString FormatAddress(const std::array<std::uint8_t, 16>& address, bool ipv4)
{
    if (ipv4)
    {
        return QStringLiteral("%1.%2.%3.%4").arg(QString::number(address[0]), QString::number(address[1]),
            QString::number(address[2]), QString::number(address[3]));
    }
    std::array<quint16, 8> groups{}; // 8 个 16 位分组。
    for (std::size_t index = 0; index < groups.size(); ++index)
    {
        groups[index] = static_cast<quint16>((address[index * 2] << 8) | address[index * 2 + 1]);
    }
    int bestStart = -1; // 最长零段起点。
    int bestLength = 0; // 最长零段长度。
    int scan = 0;       // 扫描位置。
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

bool IsWildcardAddress(const std::array<std::uint8_t, 16>& address, bool ipv4)
{
    const std::size_t length = ipv4 ? 4 : 16; // 有效字节数。
    for (std::size_t index = 0; index < length; ++index)
    {
        if (address[index] != 0)
        {
            return false;
        }
    }
    return true;
}

// 十六进制字段：接受 0x 前缀，读到第一个非十六进制字符为止。
quint64 DetailHexField(const QString& detail, QLatin1String key)
{
    const auto start = FieldStart(detail, key); // 数值起点。
    if (start < 0)
    {
        return 0;
    }
    auto position = start; // 扫描位置。
    if (detail.mid(position, 2).compare(QLatin1String("0x"), Qt::CaseInsensitive) == 0)
    {
        position += 2;
    }
    auto end = position; // 数值终点。
    while (end < detail.size() && end - position < 16 && QStringLiteral("0123456789abcdefABCDEF").contains(detail.at(end)))
    {
        ++end;
    }
    bool ok = false; // 是否解析成功。
    const auto value = detail.mid(position, end - position).toULongLong(&ok, 16); // 句柄值。
    return ok ? value : 0;
}

std::optional<quint64> DetailDecimalField(const QString& detail, QLatin1String key)
{
    const auto start = FieldStart(detail, key); // 数值起点。
    if (start < 0)
    {
        return std::nullopt;
    }
    auto end = start; // 数值终点。
    while (end < detail.size() && end - start < 20 && detail.at(end).isDigit())
    {
        ++end;
    }
    bool ok = false; // 是否解析成功。
    const auto value = detail.mid(start, end - start).toULongLong(&ok, 10); // 十进制值。
    return ok ? std::optional<quint64>(value) : std::nullopt;
}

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

// 按种类分别判断；IP 与域名只排除本机与不合法的值，其余保留。
void ClassifyObservation(ReportIocObservation& observation)
{
    const auto value = Utf8(observation.value); // UTF-8 原文。
    const auto operation = OperationFromKey(observation.operationClass); // 操作类。
    switch (observation.kind)
    {
    case ReportIocKind::File:
        Apply(observation, classify::ClassifyFileActivity(value, operation));
        break;
    case ReportIocKind::Module:
        Apply(observation, classify::ClassifyModuleActivity(value, operation));
        break;
    case ReportIocKind::Registry:
        Apply(observation, classify::ClassifyRegistryActivity(value, operation));
        observation.persistence = observation.relevance == ReportRelevanceLevel::Notable
            && classify::IsModifyingOperation(operation) && classify::IsPersistenceRegistryKey(value);
        break;
    case ReportIocKind::Service:
        Apply(observation, classify::ClassifyServiceActivity(operation));
        break;
    case ReportIocKind::Mutex:
        Apply(observation, classify::ClassifyMutexActivity(value));
        break;
    case ReportIocKind::Process:
        if (classify::IsInstrumentationPath(value))
        {
            Apply(observation, {classify::Relevance::Instrumentation, "ksword-monitor"});
        }
        break;
    case ReportIocKind::Ip:
    {
        const auto scope = classify::ClassifyIpAddress(value); // 地址范围。
        observation.scope = Latin(classify::AddressScopeKey(scope));
        if (scope == classify::AddressScope::Loopback || scope == classify::AddressScope::Unspecified)
        {
            Apply(observation, {classify::Relevance::Routine, "local-address"});
        }
        else if (scope == classify::AddressScope::Multicast || scope == classify::AddressScope::LinkLocal)
        {
            Apply(observation, {classify::Relevance::Routine, "special-address"});
        }
        break;
    }
    case ReportIocKind::Domain:
        if (!classify::LooksLikeHostName(value))
        {
            Apply(observation, {classify::Relevance::Routine, "not-a-host-name"});
        }
        else if (observation.value.compare(QLatin1String("localhost"), Qt::CaseInsensitive) == 0)
        {
            Apply(observation, {classify::Relevance::Routine, "local-address"});
        }
        break;
    default:
        break;
    }
}

bool IsEncodedProtocol(const QString& text)
{
    return classify::IsEncodedProtocolText(Utf8(text.left(16)));
}

int ProcessRelationOf(quint64 actorPid, quint64 actorCreation, quint64 targetPid, quint64 targetCreation)
{
    switch (classify::ClassifyProcessRelation(actorPid, actorCreation, targetPid, targetCreation))
    {
    case classify::ProcessRelation::SameProcess: return 1;
    case classify::ProcessRelation::OtherProcess: return 2;
    case classify::ProcessRelation::Unknown: break;
    }
    return 0;
}
}
