#pragma once

// ============================================================
// BehaviorReportRowParts.h
// 作用：BehaviorReportRowFacts.cpp 使用的内部工具（只供报告的行事实提取与网络汇总使用）：
// - ReadApiParams：从 API 记录的行为观察里读出报告关心的参数；
// - 注册表、URL、地址的规范写法；
// - 监控详情串里句柄与长度字段的读取（如 "handle=0x2CD4DB2D540"、"optionalLen=561"）；
// - ETW 记录的解码结果；
// - 关注程度分类的 Qt 包装（规则本身在 shared/evidence/BehaviorReportClassify）。
// 线程：读取工作线程内调用；不访问 QObject，不调用 LanguageManager。
// ============================================================

#include "BehaviorReportRowFacts.h"
#include "SegmentEtwFilterProjection.h"

#include <QString>

#include <array>
#include <cstdint>
#include <memory>
#include <optional>

namespace ks::behavior_analysis::report::rowparts
{
    // ApiParams：一条 API 记录里报告关心的参数（已按精确布局解码）。
    struct ApiParams
    {
        QString filePath;        // file.path。
        QString fileSourcePath;  // file.sourcePath（复制、移动的源）。
        QString registryPath;    // registry.path。
        QString registryKey;     // registry.key。
        QString registrySubkey;  // registry.subkey。
        QString registryValue;   // registry.valueName；读写默认值时为 kDefaultValueName。
        QString networkHost;     // network.host。
        QString networkObject;   // network.object（请求路径）。
        QString networkMethod;   // network.method（请求方法）。
        QString networkDomain;   // network.domainLower。
        std::optional<quint64> networkPort; // network.port。
        QString application;     // process.application（新进程映像）。
        QString commandLine;     // process.commandLine（新进程命令行）。
        QString serviceName;     // service.name。
        QString serviceBinary;   // service.binaryPath。
        QString moduleName;      // module.name。
        QString registryData;    // registry.valueData（写入的数据，可能只有前一部分）。
        QString remoteAddress;   // network.remoteAddress（套接字连接的对端地址）。
        std::optional<quint64> remotePort; // network.remotePort。
        quint64 socketType = 0;  // network.socketType：1 是 TCP，2 是 UDP，0 未知。
        QString url;             // network.url（下载或已发送请求的完整网址；只采到前一部分时为空）。
        QString shellFile;       // process.shellFile（外壳启动的文件）。
        QString shellVerb;       // process.shellVerb（外壳启动的动作，如 runas）。
        QString shellParameters; // process.shellParameters。
        QString mutexName;       // mutex.name。
        QString networkAddresses; // network.addresses（域名解析得到的地址，逗号分隔）。
    };

    // ReadApiParams：从行为观察的参数表读取报告关心的字段；没有观察时全部为空。
    ApiParams ReadApiParams(const SegmentApiClue& api);

    // kDefaultValueName：注册表默认值没有名字，按 Sysmon 的写法显示；导出清单时据此区分键与值。
    inline constexpr char kDefaultValueName[] = "(Default)";

    // RegistryValueText：注册表键与值名拼成与 ETW targetObject 相同的写法（键\值名）。
    QString RegistryValueText(const QString& key, const QString& valueName);

    // ApiRegistryText：API 记录的注册表对象，优先 registry.path，其次 key\subkey。
    QString ApiRegistryText(const ApiParams& params);

    // ApiUrlText：主机 + 可选端口 + 请求路径；没有主机或请求路径时返回空。
    QString ApiUrlText(const ApiParams& params);

    // HasDirectory：路径里是否有目录分隔符。
    bool HasDirectory(const QString& path);

    // FormatAddress：网络字节序地址转标准文本（IPv6 按 RFC 5952 压缩最长的零段）。
    // 入参 ipv4：true 时只看前 4 字节。
    QString FormatAddress(const std::array<std::uint8_t, 16>& address, bool ipv4);

    // IsWildcardAddress：地址是否全零（通配地址不作为 IOC）。
    bool IsWildcardAddress(const std::array<std::uint8_t, 16>& address, bool ipv4);

    // DetailHexField：在监控详情串里读取 "<key>0x<十六进制>" 字段（key 须位于串首或空格之后），找不到返回 0。
    // 例：DetailHexField("session=0x1 host=a port=80 handle=0x2C", "handle=") == 0x2C。
    quint64 DetailHexField(const QString& detail, QLatin1String key);

    // DetailDecimalField：读取 "<key><十进制>" 字段，找不到返回 std::nullopt。
    std::optional<quint64> DetailDecimalField(const QString& detail, QLatin1String key);

    // DecodedEtw：取 ETW 记录的解码结果；读侧没解码时按同样方式自行解码，失败返回空。
    std::shared_ptr<const SegmentEtwFilterProjection> DecodedEtw(const SegmentRow& row);

    // EtwCategory：ETW 规范事件类型转显示类别编号（与事件表同一映射）。
    quint16 EtwCategory(const std::string& type);

    // ClassifyObservation：按种类、原文与操作类写入关注程度、原因、地址范围与自启动标记。
    void ClassifyObservation(ReportIocObservation& observation);

    // IsEncodedProtocol：文本是否为监控内部协议记录（AACR1|… 之类），这类文本不作为“对象”显示。
    bool IsEncodedProtocol(const QString& text);

    // ProcessRelationOf：发起方与目标的关系：0 未知，1 同一进程，2 另一个进程。
    int ProcessRelationOf(quint64 actorPid, quint64 actorCreation, quint64 targetPid, quint64 targetCreation);
}
