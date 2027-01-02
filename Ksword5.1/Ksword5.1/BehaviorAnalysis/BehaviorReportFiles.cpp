#include "../Framework.h"
#include "BehaviorReportFiles.h"
#include "BehaviorReportRowParts.h"

#include "../../../KswordCLI/BehaviorAnalysis/Project/DroppedFiles.h"
#include "../../../shared/evidence/BehaviorReportClassify.h"

#include <QUuid>

#include <algorithm>
#include <map>
#include <utility>

// ============================================================
// BehaviorReportFiles.cpp
// 作用：报告的文件部分。读取与静态分析由共享模块完成，这里负责：
//   转成报告字段 → 与进程树对照，标出运行过的文件 → 哈希加入 IOC → 生成可下载的 IOC 清单。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    namespace project = Ksword::BehaviorAnalysis;
    namespace stix = Ksword::Evidence::Stix;
    namespace classify = ksword::evidence::report;

    // kIndicatorLimit：下载清单的条数上限，超出部分仍在报告的 JSON 文件里。
    constexpr std::size_t kIndicatorLimit = 5000;

    // IsNotable：条目是否值得分享。
    bool IsNotable(const ReportIocEntry& entry)
    {
        return entry.relevance == QLatin1String("notable") && !entry.valueTruncated;
    }

    // ProcessNote：涉及的进程，写进 IOC 说明。
    std::string ProcessNote(const ReportData& data, const ReportIocEntry& entry)
    {
        QStringList names; // 进程名，去重。
        for (const auto& node : data.processes)
        {
            const bool involved = entry.pids.contains(node.pid) || entry.weakPids.contains(node.pid); // 是否涉及这个进程。
            if (involved && !node.name.isEmpty() && !names.contains(node.name) && names.size() < 4)
            {
                names.append(node.name);
            }
        }
        return names.join(QStringLiteral(", ")).toStdString();
    }

    // AddEntries：把一类 IOC 里符合条件的条目转成统一格式。
    template<typename Accept, typename Fill>
    void AddEntries(const ReportData& data, ReportIocKind kind, std::vector<stix::Indicator>& out, const Accept& accept, const Fill& fill)
    {
        for (const auto& entry : data.iocs[static_cast<std::size_t>(kind)].entries)
        {
            if (out.size() >= kIndicatorLimit)
            {
                return;
            }
            if (!IsNotable(entry) || !accept(entry))
            {
                continue;
            }
            stix::Indicator item; // 新条目。
            item.value = entry.value.toStdString();
            item.first = entry.firstUtc;
            item.note = ProcessNote(data, entry);
            fill(entry, item);
            out.push_back(std::move(item));
        }
    }
}

// 顺序：读取并分析 → 转成报告字段 → 哈希加入 IOC。
bool CollectReportFiles(const ReportRequest& request, const SegmentSnapshot& snapshot, const CancelCheck& isCanceled,
    ReportIocCollector& collector, ReportData& data)
{
    if (snapshot.fileArtifacts.empty())
    {
        return true;
    }
    project::ProjectDocument document; // 只读项目。
    if (!document.Open(request.sample.manifestPath.toStdWString(), project::ProjectAccess::ReadOnly))
    {
        return true; // 打不开项目的原因已经写在覆盖范围里。
    }
    const auto list = project::CollectDroppedFiles(document, request.sample.sample.id.toStdString(), &snapshot.fileArtifacts, isCanceled); // 落地文件。
    if (list.canceled)
    {
        return false;
    }
    for (const auto& item : list.files)
    {
        const auto& source = item.artifact.observation.source; // 写入事件。
        ReportDroppedFile file; // 报告字段。
        file.path = QString::fromStdString(item.path);
        file.operation = QString::fromStdString(item.artifact.observation.operation);
        file.pid = source.pid;
        file.creation = source.processCreation100ns;
        file.firstUtc = item.first;
        file.versions = item.versions;
        file.size = item.artifact.identity ? item.artifact.identity->size : item.artifact.sampledBytes;
        file.sha256 = QString::fromStdString(item.artifact.contentSha256);
        file.facts = item.facts;
        file.skipped = QString::fromStdString(item.skipped);
        const auto node = std::find_if(data.processes.cbegin(), data.processes.cend(), [&file](const ReportProcessNode& value)
        {
            return value.pid == file.pid && (file.creation == 0 || value.creation == file.creation);
        }); // 写入文件的进程。
        file.processName = node == data.processes.cend() ? QString() : node->name;
        if (!file.sha256.isEmpty())
        {
            collector.addIoc(ReportIocKind::Hash, file.sha256, QStringLiteral("file-artifact-sha256"), QStringLiteral("other"),
                QStringLiteral("file-artifact"), file.pid, false, file.firstUtc, file.path);
        }
        data.droppedFiles.push_back(std::move(file));
    }
    return true;
}

void MarkExecutedFiles(ReportData& data)
{
    std::map<QString, quint64> launches; // 小写盘符写法的映像路径 → 最后一次启动的时间。
    for (const auto& node : data.processes)
    {
        auto& last = launches[ReportDisplayPath(data, node.imagePath).toLower()]; // 这个映像最后一次启动。
        last = (std::max)(last, node.creation);
    }
    for (auto& file : data.droppedFiles)
    {
        // 写入之后又启动过才算运行了写出的内容；写入之前就在运行的进程用的是旧内容。
        const auto launch = file.path.isEmpty() ? launches.end() : launches.find(ReportDisplayPath(data, file.path).toLower());
        file.executed = launch != launches.end() && file.firstUtc != 0 && launch->second >= file.firstUtc;
    }
}

std::vector<stix::Indicator> ReportIndicators(const ReportData& data)
{
    std::vector<stix::Indicator> out; // 输出。
    const auto all = [](const ReportIocEntry&) { return true; };
    const auto publicHost = [](const ReportIocEntry& entry) { return classify::IsShareableHost(entry.value.toStdString()); }; // 域名在公网有效。
    const auto publicUrl = [](const ReportIocEntry& entry) { return classify::IsShareableHost(classify::UrlHost(entry.value.toStdString())); }; // 网址指向公网。
    const auto kind = [](stix::IndicatorKind value) // 只需要设置种类的条目。
    {
        return [value](const ReportIocEntry&, stix::Indicator& item) { item.kind = value; };
    };
    // 1) 网络：只有公网的地址、域名与网址适合分享，内网与本机的在别处没有意义。
    AddEntries(data, ReportIocKind::Ip, out, [](const ReportIocEntry& entry) { return entry.scope == QLatin1String("public"); },
        [](const ReportIocEntry& entry, stix::Indicator& item)
        {
            item.kind = entry.value.contains(QLatin1Char(':')) ? stix::IndicatorKind::Ipv6 : stix::IndicatorKind::Ipv4;
        });
    AddEntries(data, ReportIocKind::Domain, out, publicHost, kind(stix::IndicatorKind::Domain));
    AddEntries(data, ReportIocKind::Url, out, publicUrl, kind(stix::IndicatorKind::Url));
    // 2) 文件：监控目标与落地文件，带全部哈希。
    const auto addFile = [&out](const QString& path, const QString& sha256, const std::optional<project::StaticFileFacts>& facts, quint64 first, const QString& note)
    {
        if (sha256.isEmpty() || out.size() >= kIndicatorLimit)
        {
            return;
        }
        stix::Indicator item; // 文件条目。
        item.kind = stix::IndicatorKind::File;
        item.value = path.toStdString();
        item.sha256 = sha256.toStdString();
        item.md5 = facts ? facts->md5 : std::string();
        item.sha1 = facts ? facts->sha1 : std::string();
        item.first = first;
        item.note = note.toStdString();
        out.push_back(std::move(item));
    };
    addFile(data.target.imagePath, data.target.file.sha256, data.target.file.details, data.capture.startUtc, QStringLiteral("target"));
    for (const auto& file : data.droppedFiles)
    {
        addFile(file.path, file.sha256, file.facts, file.firstUtc, file.processName);
    }
    // 3) 自启动注册表项：写入值时最后一段是值名。
    AddEntries(data, ReportIocKind::Registry, out, [](const ReportIocEntry& entry) { return entry.persistence; },
        [](const ReportIocEntry& entry, stix::Indicator& item)
        {
            item.kind = stix::IndicatorKind::Registry;
            const auto slash = entry.value.lastIndexOf(QLatin1Char('\\')); // 键与值名的分隔。
            if (entry.operationClasses.contains(QLatin1String("write")) && slash > 0)
            {
                item.value = entry.value.left(slash).toStdString();
                const auto name = entry.value.mid(slash + 1); // 值名；默认值没有名字，只给出键。
                item.valueName = name == QLatin1String(rowparts::kDefaultValueName) ? std::string() : name.toStdString();
            }
        });
    AddEntries(data, ReportIocKind::Mutex, out, all, kind(stix::IndicatorKind::Mutex));
    return out;
}

QByteArray ReportIocCsv(const ReportData& data)
{
    return QByteArray::fromStdString(stix::BuildIndicatorCsv(ReportIndicators(data)));
}

QByteArray ReportStixBundle(const ReportData& data)
{
    stix::BundleInput input; // 生成包的内容。
    input.title = (data.identity.sampleTitle.isEmpty() ? data.identity.sampleId : data.identity.sampleTitle).toStdString();
    input.created = data.identity.generatedUtc;
    input.malicious = data.verdict == ReportVerdict::High;
    input.indicators = ReportIndicators(data);
    for (const auto& item : data.attack)
    {
        input.techniques.push_back({item.id.toStdString(), item.name.toStdString()});
    }
    input.newUuid = [] { return QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString(); };
    return QByteArray::fromStdString(Ksword::Evidence::WriteJson(stix::BuildStixBundle(input)));
}
}
