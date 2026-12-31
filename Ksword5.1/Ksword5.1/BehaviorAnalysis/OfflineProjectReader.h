#pragma once

#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectDocument.h"
#include <QList>
#include <QString>
#include <functional>

namespace ks::behavior_analysis
{
    enum class ReadStatus { Ready, Unavailable, Invalid, Unsupported, Canceled };

    // ReadReason：读取或创建失败的细分原因，供项目页给出“发生了什么 + 怎么办”。
    // 只追加新值，不重排旧值；None 表示没有更具体的原因（成功或未知失败）。
    enum class ReadReason
    {
        None,          // 没有细分原因。
        NotFound,      // 文件或文件夹不存在。
        FolderExists,  // 新建项目时目标文件夹已经存在。
        AccessDenied,  // 没有读取或写入权限。
        InUse,         // 文件被其它程序占用，或项目正在被写入。
        NotLocal,      // 路径不在本地磁盘（网络路径或没有盘符）。
        Link,          // 路径中有符号链接、联接目录或别名路径。
        WrongFile,     // 选中的文件不是行为分析项目清单。
        LineEnding,    // 换行符、BOM 或文字编码被改动。
        TooLarge,      // 文件超过读取上限。
        VersionTooNew, // 项目版本或功能比当前程序新。
        HashMismatch,  // 内容与记录的校验值不一致。
        Corrupt,       // 内容格式损坏或字段不合法。
        Changed,       // 读取期间项目被修改。
        Interrupted    // 项目上次写入没有完成，需要恢复。
    };

    struct ReadProblem
    {
        ReadStatus status = ReadStatus::Ready; // 文件可用性与格式问题分别报告。
        QString relativeFile;                 // 失败文件相对项目根的路径。
        ReadReason reason = ReadReason::None;  // 细分原因；旧调用只填前两项时保持 None。
        quint32 nativeError = 0;               // 原生错误码（Win32），没有时为 0。
    };

    struct SampleSummary
    {
        QString id;              // 目录中的采样 UUID。
        QString title;           // 采样创建时写入的标题。
        quint64 createdUtc = 0;  // FILETIME UTC，保留 100ns 精度。
        QString revisionId;      // 采样冻结时引用的项目修订。
        QString snapshotId;      // 冻结配置快照 UUID。
        QString descriptionHash; // sample.json 预期 SHA-256。
        QString notes;           // 独立备注元数据的原文，不属于冻结的采样描述散列。
    };

    struct ProjectSnapshot
    {
        QString manifestPath;     // 本次读取的规范清单路径。
        QString id;               // 项目 UUID。
        QString title;            // 当前修订的项目标题。
        QString revisionId;       // 清单指定的当前修订。
        quint64 generation = 0;   // 清单发布时的代次。
        QList<SampleSummary> samples; // 仅来自清单指定的采样目录页。
        std::vector<Ksword::BehaviorAnalysis::BreakpointDefinition> breakpointDefinitions; // 当前已提交修订的定义，旧项目为空。
        ReadProblem problem;
        bool created = false;     // 本次请求已在磁盘上创建了项目；之后失败的重试应改为打开。
    };

    struct SampleRequest
    {
        QString manifestPath; // 已展示的项目路径，切换时随选择一起冻结。
        QString projectId;    // 已展示的项目 UUID。
        SampleSummary sample; // 已展示的目录行及其预期散列。
    };

    struct SampleDetails
    {
        QString configurationTitle; // 快照中冻结的标题。
        QString configurationNotes; // 快照中冻结的说明。
        QString configurationHash;  // 快照中记录的配置语义散列。
        std::optional<qsizetype> breakpointCount; // 扩展快照冻结的定义数量，旧快照缺省。
        ReadProblem problem;
    };

    using CancelCheck = std::function<bool()>; // 由调用者提供可跨线程读的取消查询。
    // ProjectReadProgress：后台报告“已读采样条数 / 采样总数”的回调；可为空，线程安全由调用者保证。
    using ProjectReadProgress = std::function<void(qint64 done, qint64 total)>;

    // 后台根据清单路径读取目录及采样摘要，返回带状态的只读值快照。
    // progress 可选：每读完一页目录报告一次已读条数，用于页内进度。
    ProjectSnapshot ReadProjectCatalog(const QString& manifestPath, const CancelCheck& isCanceled,
        const ProjectReadProgress& progress = {});
    // 在尚不存在的本地目录提交新项目，再返回项目目录。已有目录不参与创建。
    // 返回值的 created 表示文件夹已建成；即使随后读取失败，重试也应改为打开。
    ProjectSnapshot CreateProjectCatalog(const QString& manifestPath, const CancelCheck& isCanceled,
        const ProjectReadProgress& progress = {});
    // 后台按冻结请求读取已选采样及配置；出错时不提交任何新详情。
    SampleDetails ReadSampleDetails(const SampleRequest& request, const CancelCheck& isCanceled);
}
