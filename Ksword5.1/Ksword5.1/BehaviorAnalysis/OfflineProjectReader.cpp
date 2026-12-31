#include "OfflineProjectReader.h"
#include "../../../shared/evidence/EvidenceJson.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QRegularExpression>
#include <QSet>
#include <QStringConverter>
#include <algorithm>
#include <cstdint>

#include <windows.h>

namespace ks::behavior_analysis
{
namespace
{
    using Ksword::Evidence::JsonValue;
    using Ksword::Evidence::JsonType;
    namespace project = Ksword::BehaviorAnalysis;

    // ReasonFromWin32 作用：把打开文件时的 Win32 错误码归到项目页能解释的原因。
    // 入参 error：GetLastError() 的值；返回：对应的细分原因，未知码返回 None。
    ReadReason ReasonFromWin32(quint32 error)
    {
        switch (error)
        {
        case ERROR_FILE_NOT_FOUND:
        case ERROR_PATH_NOT_FOUND:
            return ReadReason::NotFound;
        case ERROR_ACCESS_DENIED:
            return ReadReason::AccessDenied;
        case ERROR_SHARING_VIOLATION:
        case ERROR_LOCK_VIOLATION:
            return ReadReason::InUse;
        default:
            return ReadReason::None;
        }
    }

    // ProbeOpenError 作用：QFile 打不开时，用只读、全共享方式再试一次，取得真实 Win32 错误码。
    // 调用方式：仅在打开失败后调用；不写入、不保留句柄。
    // 入参 path：要探测的绝对路径；返回：失败时的 Win32 错误码，探测成功打开时返回 0。
    quint32 ProbeOpenError(const QString& path)
    {
        const std::wstring nativePath = QDir::toNativeSeparators(path).toStdWString(); // CreateFileW 使用的本机路径。
        const HANDLE handle = ::CreateFileW(nativePath.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr); // 只为取得错误码，立即关闭。
        if (handle == INVALID_HANDLE_VALUE)
        {
            return static_cast<quint32>(::GetLastError());
        }
        ::CloseHandle(handle);
        return 0;
    }

    // 将共享项目读侧的错误映射到目录既有状态与细分原因，file 是显示用的相对路径。
    // 入参 result：共享项目文档的回执（含原生错误码）；返回：带原因和原生码的读取问题。
    ReadProblem ProjectProblem(project::ProjectResult result, const QString& file)
    {
        ReadProblem problem{ReadStatus::Unavailable, file}; // 默认按“无法读取”处理。
        problem.nativeError = result.nativeError;
        switch (result.error)
        {
        case project::ProjectError::Unsupported:
            problem.status = ReadStatus::Unsupported;
            problem.reason = ReadReason::VersionTooNew;
            break;
        case project::ProjectError::Corrupt:
            problem.status = ReadStatus::Invalid;
            problem.reason = ReadReason::Corrupt;
            break;
        case project::ProjectError::StaleRevision:
            problem.status = ReadStatus::Invalid;
            problem.reason = ReadReason::Changed;
            break;
        case project::ProjectError::LimitExceeded:
            problem.status = ReadStatus::Invalid;
            problem.reason = ReadReason::TooLarge;
            break;
        case project::ProjectError::UnsafePath:
            problem.status = ReadStatus::Invalid;
            problem.reason = ReadReason::Link;
            break;
        case project::ProjectError::RecoveryRequired:
            problem.status = ReadStatus::Invalid;
            problem.reason = ReadReason::Interrupted;
            break;
        // 以下几类仍属“暂时无法读取”，只细分原因，状态保持 Unavailable。
        case project::ProjectError::AlreadyExists:
            problem.reason = ReadReason::FolderExists;
            break;
        case project::ProjectError::NotFound:
            problem.reason = ReadReason::NotFound;
            break;
        case project::ProjectError::WriterBusy:
        case project::ProjectError::AlreadyOpen:
            problem.reason = ReadReason::InUse;
            break;
        case project::ProjectError::ReadOnly:
            problem.reason = ReadReason::AccessDenied;
            break;
        default:
            problem.reason = ReasonFromWin32(result.nativeError);
            break;
        }
        return problem;
    }

    // PathProblem 作用：路径某一级不是普通本地文件或文件夹时，判断具体原因。
    // 入参 info：出问题的那一级路径；directory：这一级应是文件夹还是文件；file：显示用相对路径。
    // 返回：不存在、链接或格式异常三种之一。
    ReadProblem PathProblem(const QFileInfo& info, bool directory, const QString& file)
    {
        ReadProblem problem{ReadStatus::Unavailable, file}; // 默认按不存在处理。
        if (!info.exists() && !info.isSymLink())
        {
            problem.reason = ReadReason::NotFound;
        }
        else if (info.isSymLink() || info.isJunction())
        {
            problem.status = ReadStatus::Invalid;
            problem.reason = ReadReason::Link;
        }
        else if (directory ? !info.isDir() : !info.isFile())
        {
            problem.status = ReadStatus::Invalid;
            problem.reason = ReadReason::Corrupt;
        }
        else
        {
            // 规范路径与所选路径不一致：通常是 subst 盘符、短文件名或其它别名路径。
            problem.status = ReadStatus::Invalid;
            problem.reason = ReadReason::Link;
        }
        return problem;
    }

    // A1 离线元数据格式的读取配额，与已发布目录分页一致。
    constexpr auto kDocumentLimit = 4 * 1024 * 1024;
    constexpr quint64 kSamplesPerPage = 256;
    constexpr quint64 kSampleLimit = 4096;
    constexpr quint64 kGenerationLimit = 8192;

    // 从 JSON 读取严格字符串；缺失或类型不符返回空字符串。
    QString Text(const JsonValue& object, std::string_view key)
    {
        const auto* field = object.find(key); // 原始字段，不把数值隐式转为文本。
        std::string utf8; // 保留解析器解码后的原始 UTF-8。
        return field && field->tryGetString(utf8) ? QString::fromStdString(utf8) : QString();
    }

    // 将 A0 的十进制字符串读为 u64，不接受符号、前导零或溢出。
    bool Number(const JsonValue& object, std::string_view key, quint64& result)
    {
        static const QRegularExpression decimal(QStringLiteral("\\A(?:0|[1-9][0-9]*)\\z"));
        const QString text = Text(object, key); // 严格格式检查后才转换数值。
        if (!decimal.match(text).hasMatch())
        {
            return false;
        }
        bool valid = false; // Qt 转换返回的上界检查。
        result = text.toULongLong(&valid);
        return valid;
    }

    // 校验可用于目录名的标准 UUID，排除全零哨兵。
    bool IsId(const QString& id)
    {
        static const QRegularExpression uuid(QStringLiteral(
            "\\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\\z"));
        return id != QLatin1String("00000000-0000-0000-0000-000000000000") && uuid.match(id).hasMatch();
    }

    // 校验原文 SHA-256 的规范小写形式。
    bool IsHash(const QString& hash)
    {
        static const QRegularExpression sha256(QStringLiteral("\\A[0-9a-f]{64}\\z"));
        return sha256.match(hash).hasMatch();
    }

    // 校验标题或说明原文长度与控制字符；说明允许换行和制表符。
    bool IsText(const QString& value, qsizetype maxBytes, bool multiline = false)
    {
        return !value.isNull() && (multiline || !value.isEmpty()) && value.toUtf8().size() <= maxBytes
            && std::none_of(value.cbegin(), value.cend(), [multiline](QChar character) {
                return character.unicode() < 32 && !(multiline && (character == u'\n' || character == u'\t'));
            });
    }

    // 比较明确的 JSON null；缺少字段不能被解释为未采集。
    bool IsNull(const JsonValue& object, std::string_view key)
    {
        const auto* field = object.find(key);
        return field && field->isNull();
    }

    // 校验每一级路径的可见身份，只接受所选本地项目下的普通文件。
    bool IsDirectPath(const QFileInfo& info, bool directory)
    {
        return !info.isSymLink() && !info.isJunction()
            && (directory ? info.isDir() : info.isFile())
            && QDir::cleanPath(info.canonicalFilePath()).compare(info.absoluteFilePath(), Qt::CaseInsensitive) == 0;
    }

    // 读取指定相对路径的 UTF-8 JSON，并在解析前复核原始字节散列。
    ReadProblem ReadDocument(const QDir& root, const QString& relativeFile, const QString& expectedHash,
        const CancelCheck& isCanceled, JsonValue& document)
    {
        if (isCanceled())
        {
            return { ReadStatus::Canceled, relativeFile };
        }
        QString path = root.absolutePath(); // 每次只拼接已冻结的规范分量。
        const auto parts = relativeFile.split(u'/');
        for (qsizetype index = 0; index < parts.size(); ++index)
        {
            path += QLatin1Char('/') + parts.at(index);
            const QFileInfo info(path); // 当前这一级的文件系统身份。
            const bool directory = index + 1 < parts.size(); // 中间级必须是文件夹，最后一级必须是文件。
            if (!IsDirectPath(info, directory))
            {
                return PathProblem(info, directory, relativeFile);
            }
        }

        // 用只读、带上界的读取应对在途修改和非法大文件。
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly))
        {
            ReadProblem problem{ReadStatus::Unavailable, relativeFile}; // 打不开时补上真实的 Win32 原因。
            problem.nativeError = ProbeOpenError(path);
            problem.reason = ReasonFromWin32(problem.nativeError);
            return problem;
        }
        const QByteArray bytes = file.read(kDocumentLimit + 1); // 保留原文供散列和验证。
        if (file.error() != QFileDevice::NoError)
        {
            return { ReadStatus::Unavailable, relativeFile };
        }
        // 超限、换行/BOM 被改、散列不符分别报告，项目页据此给出不同的处理建议。
        if (bytes.size() > kDocumentLimit)
        {
            return { ReadStatus::Invalid, relativeFile, ReadReason::TooLarge };
        }
        if (bytes.startsWith("\xef\xbb\xbf") || bytes.contains('\r'))
        {
            return { ReadStatus::Invalid, relativeFile, ReadReason::LineEnding };
        }
        if (!expectedHash.isEmpty() && QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex()
            != expectedHash.toLatin1())
        {
            return { ReadStatus::Invalid, relativeFile, ReadReason::HashMismatch };
        }

        // 公共纯值解析器拒绝重复键、溢出和浮点；独立检查 UTF-8 编码。
        QStringDecoder decoder(QStringDecoder::Utf8, QStringConverter::Flag::Stateless);
        const QString decoded = decoder.decode(bytes);
        if (decoder.hasError() || decoded.isEmpty())
        {
            return { ReadStatus::Invalid, relativeFile, ReadReason::LineEnding };
        }
        Ksword::Evidence::JsonLimits limits;
        limits.maxDepth = 32;
        limits.maxStringBytes = 64 * 1024;
        limits.maxTotalBytes = kDocumentLimit;
        limits.maxContainerItems = kSamplesPerPage;
        limits.maxTotalNodes = 4096;
        auto parsed = Ksword::Evidence::ParseJson(std::string_view(bytes.constData(), bytes.size()), limits);
        if (!parsed.ok() || !parsed.value.asObject())
        {
            return { ReadStatus::Invalid, relativeFile, ReadReason::Corrupt };
        }
        document = std::move(parsed.value);
        return {};
    }

    // 读取项目清单、采样目录使用的根目录；不接受 UNC 或链接项目根。
    bool ResolveRoot(const QString& manifestPath, QDir& root)
    {
        const QFileInfo selection(manifestPath);
        root = selection.absoluteDir();
        const auto path = root.absolutePath();
        return selection.fileName().compare(QLatin1String("project.ksaproj"), Qt::CaseInsensitive) == 0
            && path.size() >= 3 && path.at(1) == u':' && path.at(2) == u'/'
            && IsDirectPath(QFileInfo(path), true);
    }

    // RootProblem 作用：ResolveRoot 失败后说明具体原因（选错文件、非本地磁盘、链接或不存在）。
    // 入参 manifestPath：用户选择的清单路径；file：显示用文件名；返回：带原因的读取问题。
    ReadProblem RootProblem(const QString& manifestPath, const QString& file)
    {
        const QFileInfo selection(manifestPath); // 用户选择的清单。
        const auto path = selection.absoluteDir().absolutePath(); // 清单所在的项目文件夹。
        if (selection.fileName().compare(QLatin1String("project.ksaproj"), Qt::CaseInsensitive) != 0)
        {
            return { ReadStatus::Invalid, file, ReadReason::WrongFile };
        }
        if (path.size() < 3 || path.at(1) != u':' || path.at(2) != u'/')
        {
            return { ReadStatus::Unavailable, file, ReadReason::NotLocal };
        }
        return PathProblem(QFileInfo(path), true, file);
    }

    // 提取目录记录与描述文件共用的五个原始字段。
    bool ReadSummary(const JsonValue& document, SampleSummary& result)
    {
        result.id = Text(document, "sampleId");
        result.title = Text(document, "title");
        result.revisionId = Text(document, "revisionId");
        result.snapshotId = Text(document, "snapshotId");
        return IsId(result.id) && IsId(result.revisionId) && IsId(result.snapshotId)
            && IsText(result.title, 1024) && Number(document, "createdUtc", result.createdUtc) && result.createdUtc;
    }

    // 校验目录页的项目、代次、页号及行数，然后往后台快照添加唯一采样。
    bool AppendPage(const JsonValue& document, const QString& projectId, quint64 generation,
        quint64 pageId, quint64 rowCount, QSet<QString>& ids, QList<SampleSummary>& rows)
    {
        quint64 actualGeneration = 0;
        quint64 actualPage = 0;
        const auto* field = document.find("samples");
        const auto* entries = field ? field->asArray() : nullptr;
        if (Text(document, "kind") != QLatin1String("sample-catalog-page") || Text(document, "projectId") != projectId
            || !Number(document, "generation", actualGeneration) || actualGeneration != generation
            || !Number(document, "pageId", actualPage) || actualPage != pageId
            || !entries || entries->size() != rowCount)
        {
            return false;
        }
        for (const auto& entry : *entries)
        {
            SampleSummary row; // 该页中的新采样身份与描述散列。
            row.descriptionHash = Text(entry, "descriptionHash");
            if (!ReadSummary(entry, row) || !IsHash(row.descriptionHash) || ids.contains(row.id))
            {
                return false;
            }
            ids.insert(row.id);
            rows.append(std::move(row));
        }
        return true;
    }
}

// 只读目录快照沿主清单的引用读取，不扫描样本目录或抢占写者。
ProjectSnapshot ReadProjectCatalog(const QString& manifestPath, const CancelCheck& isCanceled,
    const ProjectReadProgress& progress)
{
    const auto headFile = QStringLiteral("project.ksaproj"); // 生产写者的正式发布指针。
    ProjectSnapshot snapshot;
    snapshot.manifestPath = manifestPath;
    QDir root;
    if (!ResolveRoot(manifestPath, root))
    {
        snapshot.problem = RootProblem(manifestPath, headFile);
        return snapshot;
    }
    JsonValue head; // 整次读取只绑定第一次读取的清单代次。
    snapshot.problem = ReadDocument(root, headFile, {}, isCanceled, head);
    if (snapshot.problem.status != ReadStatus::Ready)
    {
        return snapshot;
    }
    if (Text(head, "kind") != QLatin1String("behavior-analysis-project"))
    {
        snapshot.problem = { ReadStatus::Invalid, headFile, ReadReason::WrongFile };
        return snapshot;
    }

    const auto* version = head.find("version");
    const auto* features = head.find("requiredFeatures");
    const auto* required = features ? features->asArray() : nullptr;
    std::uint64_t number = 0; // 公共 JSON 解析器要求的数值输出类型。
    std::string feature; // 基础功能的名称，扩展项目也必须声明它。
    std::string extension; // 可选断点扩展，由共享读取器负责精确校验。
    const bool extended = required && required->size() == 2 && (*required)[1].tryGetString(extension)
        && extension == project::kBreakpointDefinitionsFeature; // 只认可已实现的扩展。
    if (!version || version->type() != JsonType::UInt || !version->tryGetU64(number) || number != 1
        || !required || (!extended && required->size() != 1) || !required->front().tryGetString(feature)
        || feature != project::kOfflineProjectFeature || Text(head, "producer") != QLatin1String("KswordCLI")
        || Text(head, "storagePolicy") != QLatin1String("local-ntfs-offline-metadata"))
    {
        snapshot.problem = { ReadStatus::Unsupported, headFile, ReadReason::VersionTooNew };
        return snapshot;
    }

    // 清单必须绑定合法项目身份、当前修订和不可变目录根。
    snapshot.id = Text(head, "projectId");
    snapshot.title = Text(head, "title");
    snapshot.revisionId = Text(head, "currentRevisionId");
    const auto* reference = head.find("catalogRoot");
    quint64 catalogGeneration = 0;
    const auto catalogHash = reference ? Text(*reference, "hash") : QString();
    if (!IsId(snapshot.id) || !IsId(snapshot.revisionId) || !IsText(snapshot.title, 1024)
        || !Number(head, "journalGeneration", snapshot.generation) || snapshot.generation > kGenerationLimit
        || !reference || !Number(*reference, "generation", catalogGeneration) || !catalogGeneration
        || catalogGeneration > snapshot.generation || !IsHash(catalogHash))
    {
        snapshot.problem = { ReadStatus::Invalid, headFile, ReadReason::Corrupt };
        return snapshot;
    }

    // 扩展配置由项目文档校验并解码，同一目录读取只接受最初清单对应的提交。
    if (extended)
    {
        project::ProjectDocument document; // 本次只读快照，读取过程不持写租约。
        const auto opened = document.Open(manifestPath.toStdWString(), project::ProjectAccess::ReadOnly); // 共享存储回执。
        if (!opened)
        {
            snapshot.problem = ProjectProblem(opened, headFile);
            return snapshot;
        }
        const auto* info = document.Info(); // 与 Qt 已读取的头部代次和修订线相比较。
        if (!info || info->projectId != snapshot.id.toStdString() || info->generation != snapshot.generation ||
            info->revisionId != snapshot.revisionId.toStdString() || !info->settings.breakpointDefinitions)
        {
            snapshot.problem = {ReadStatus::Invalid, headFile, ReadReason::Changed};
            return snapshot;
        }
        snapshot.breakpointDefinitions = *info->settings.breakpointDefinitions;
    }

    const auto catalogFolder = QStringLiteral("catalog/%1/").arg(catalogGeneration);
    const auto catalogFile = catalogFolder + QStringLiteral("manifest.json");
    JsonValue catalog; // 包含只读页的顺序和预期散列。
    snapshot.problem = ReadDocument(root, catalogFile, catalogHash, isCanceled, catalog);
    if (snapshot.problem.status != ReadStatus::Ready)
    {
        return snapshot;
    }
    quint64 sampleCount = 0;
    quint64 actualGeneration = 0;
    const auto* hashes = catalog.find("pageHashes");
    const auto* pages = hashes ? hashes->asArray() : nullptr;
    if (Text(catalog, "kind") != QLatin1String("sample-catalog") || Text(catalog, "projectId") != snapshot.id
        || !Number(catalog, "generation", actualGeneration) || actualGeneration != catalogGeneration
        || !Number(catalog, "sampleCount", sampleCount) || sampleCount > kSampleLimit
        || !pages || pages->size() != (sampleCount + kSamplesPerPage - 1) / kSamplesPerPage)
    {
        snapshot.problem = { ReadStatus::Invalid, catalogFile, ReadReason::Corrupt };
        return snapshot;
    }

    QSet<QString> sampleIds; // 整个目录中禁止重复或跨页冲突的采样 ID。
    snapshot.samples.reserve(static_cast<qsizetype>(sampleCount));
    if (progress)
    {
        progress(0, static_cast<qint64>(sampleCount)); // 先报告总数，页内进度从 0 开始。
    }
    for (std::size_t pageIndex = 0; pageIndex < pages->size(); ++pageIndex)
    {
        std::string hash;
        const auto pageId = static_cast<quint64>(pageIndex + 1);
        const auto pageFile = catalogFolder + QString::number(pageId) + QStringLiteral(".json");
        if (!(*pages)[pageIndex].tryGetString(hash) || !IsHash(QString::fromStdString(hash)))
        {
            snapshot.problem = { ReadStatus::Invalid, catalogFile, ReadReason::Corrupt };
            break;
        }
        JsonValue page;
        snapshot.problem = ReadDocument(root, pageFile, QString::fromStdString(hash), isCanceled, page);
        if (snapshot.problem.status != ReadStatus::Ready)
        {
            break;
        }
        const auto expectedRows = std::min(kSamplesPerPage, sampleCount - pageIndex * kSamplesPerPage);
        if (!AppendPage(page, snapshot.id, catalogGeneration, pageId, expectedRows, sampleIds, snapshot.samples))
        {
            snapshot.problem = { ReadStatus::Invalid, pageFile, ReadReason::Corrupt };
            break;
        }
        if (progress)
        {
            progress(static_cast<qint64>(snapshot.samples.size()), static_cast<qint64>(sampleCount)); // 每读完一页报告一次。
        }
    }
    if (snapshot.problem.status != ReadStatus::Ready)
    {
        snapshot.samples.clear(); // 不将残缺目录当作完整结果发布。
    }
    else if (!snapshot.samples.isEmpty() && !isCanceled())
    {
        // 备注独立于不可变目录；批量读取沿用共享项目文档，不直接写采样描述或猜文件名。
        project::ProjectDocument document; // 校验备注所依附的正式项目与初始目录是同一代。
        auto read = document.Open(manifestPath.toStdWString());
        if (read && (document.Info()->projectId != snapshot.id.toStdString() ||
            document.Info()->generation != snapshot.generation))
        {
            read = {project::ProjectError::StaleRevision, 0, "sampleNotesProjectChanged"};
        }
        std::vector<project::SampleNote> savedNotes; // 每份非空备注都带原采样 UUID。
        if (read)
        {
            read = document.ListSampleNotes(savedNotes);
        }
        if (!read)
        {
            snapshot.problem = ProjectProblem(read, QStringLiteral("notes.json"));
            snapshot.samples.clear();
        }
        else
        {
            QHash<QString, QString> bySample; // 线性装配备注，避免目录逐行反复查找全部采样。
            for (const auto& note : savedNotes)
            {
                bySample.insert(QString::fromStdString(note.sampleId), QString::fromStdString(note.notes));
            }
            for (auto& sample : snapshot.samples)
            {
                sample.notes = bySample.value(sample.id);
            }
        }
    }
    return snapshot;
}

// 由显式创建请求调用。清单提交后释放写租约，再读回项目及目录，返回真实回执。
ProjectSnapshot CreateProjectCatalog(const QString& manifestPath, const CancelCheck& isCanceled,
    const ProjectReadProgress& progress)
{
    const QFileInfo manifest(manifestPath); // 新建项目对话框给出的项目清单路径。
    const QDir directory = manifest.absoluteDir(); // 用户输入的新项目文件夹。
    {
        ProjectSnapshot failure; // 失败时不发布新项目身份。
        if (isCanceled())
        {
            failure.problem = {ReadStatus::Canceled, manifestPath};
            return failure;
        }
        const QFileInfo folder(directory.absolutePath()); // 已存在的文件夹、文件或链接均不能复用。
        if (folder.isSymLink() || folder.isJunction())
        {
            failure.problem = {ReadStatus::Invalid, directory.absolutePath(), ReadReason::Link};
            return failure;
        }
        if (folder.exists())
        {
            failure.problem = {ReadStatus::Invalid, directory.absolutePath(), ReadReason::FolderExists};
            return failure;
        }
        const auto path = directory.absolutePath(); // 只接受带盘符的本地路径。
        if (path.size() < 3 || path.at(1) != u':' || path.at(2) != u'/')
        {
            failure.problem = {ReadStatus::Unavailable, path, ReadReason::NotLocal};
            return failure;
        }

        project::ProjectDocument document; // 共享存储写者只在此作用域持有租约。
        const project::RevisionSettings settings{directory.dirName().toUtf8().toStdString(), {}}; // 文件夹名称是初始项目标题。
        const auto created = document.Create(directory.absolutePath().toStdWString(), settings); // 实际落盘结果。
        if (!created)
        {
            failure.problem = ProjectProblem(created, directory.absolutePath());
            return failure;
        }
    }
    auto snapshot = ReadProjectCatalog(manifestPath, isCanceled, progress); // 读回刚建成的项目。
    snapshot.created = true; // 文件夹已建成：读取失败时重试应改为打开，不能再次新建。
    return snapshot;
}

// 目录行绑定描述文件，描述文件再绑定冻结的配置快照。
SampleDetails ReadSampleDetails(const SampleRequest& request, const CancelCheck& isCanceled)
{
    SampleDetails result;
    const auto& expected = request.sample;
    const auto folder = QStringLiteral("samples/%1/").arg(expected.id);
    const auto descriptionFile = folder + QStringLiteral("sample.json");
    QDir root;
    if (!ResolveRoot(request.manifestPath, root))
    {
        result.problem = RootProblem(request.manifestPath, descriptionFile);
        return result;
    }
    if (!IsId(expected.id) || !IsId(expected.snapshotId) || !IsHash(expected.descriptionHash))
    {
        result.problem = { ReadStatus::Invalid, descriptionFile, ReadReason::Corrupt };
        return result;
    }

    JsonValue description;
    result.problem = ReadDocument(root, descriptionFile, expected.descriptionHash, isCanceled, description);
    if (result.problem.status != ReadStatus::Ready)
    {
        return result;
    }
    if (Text(description, "kind") != QLatin1String("offline-sample")
        || Text(description, "producer") != QLatin1String("KswordCLI")
        || Text(description, "status") != QLatin1String("not-collected"))
    {
        result.problem = { ReadStatus::Unsupported, descriptionFile, ReadReason::VersionTooNew };
        return result;
    }
    SampleSummary actual; // 核对目录摘要没有被不同采样的描述替换。
    const auto snapshotHash = Text(description, "snapshotHash");
    if (Text(description, "projectId") != request.projectId || !ReadSummary(description, actual)
        || actual.id != expected.id || actual.revisionId != expected.revisionId || actual.snapshotId != expected.snapshotId
        || actual.title != expected.title || actual.createdUtc != expected.createdUtc || !IsHash(snapshotHash)
        || !IsNull(description, "requestedBackend") || !IsNull(description, "actualBackend")
        || !IsNull(description, "initialTarget"))
    {
        result.problem = { ReadStatus::Invalid, descriptionFile, ReadReason::Corrupt };
        return result;
    }

    const auto snapshotFile = folder + QStringLiteral("snapshots/%1.json").arg(expected.snapshotId);
    JsonValue snapshot;
    result.problem = ReadDocument(root, snapshotFile, snapshotHash, isCanceled, snapshot);
    if (result.problem.status != ReadStatus::Ready)
    {
        return result;
    }
    const auto* config = snapshot.find("config");
    result.configurationTitle = config ? Text(*config, "title") : QString();
    result.configurationNotes = config ? Text(*config, "notes") : QString();
    result.configurationHash = Text(snapshot, "configSemanticHash");
    if (Text(snapshot, "kind") != QLatin1String("offline-config-snapshot")
        || Text(snapshot, "projectId") != request.projectId || Text(snapshot, "sampleId") != expected.id
        || Text(snapshot, "snapshotId") != expected.snapshotId || Text(snapshot, "revisionId") != expected.revisionId
        || !IsHash(Text(snapshot, "revisionHash")) || !IsHash(result.configurationHash)
        || !IsText(result.configurationTitle, 1024) || !IsText(result.configurationNotes, 64 * 1024, true))
    {
        result.problem = { ReadStatus::Invalid, snapshotFile, ReadReason::Corrupt };
    }
    else if (config && config->find(project::kBreakpointDefinitionsKey))
    {
        // 复用扩展配置解析和语义散列核验，从本采样快照取定义数量。
        project::ProjectDocument document; // 独立只读句柄，保持当前历史采样身份。
        const auto opened = document.Open(request.manifestPath.toStdWString(), project::ProjectAccess::ReadOnly); // 项目读取回执。
        if (!opened)
        {
            result.problem = ProjectProblem(opened, snapshotFile);
            return result;
        }
        project::SampleRecord frozen; // 由项目文档核验且解码后的冻结配置。
        const auto read = document.ReadSample(expected.id.toStdString(), frozen); // 同一采样的读取回执。
        if (!read)
        {
            result.problem = ProjectProblem(read, snapshotFile);
        }
        else if (document.Info()->projectId != request.projectId.toStdString() ||
            frozen.info.descriptionHash != expected.descriptionHash.toStdString() ||
            !frozen.frozenSettings.breakpointDefinitions)
        {
            result.problem = {ReadStatus::Invalid, snapshotFile, ReadReason::Changed};
        }
        else
        {
            result.breakpointCount = static_cast<qsizetype>(frozen.frozenSettings.breakpointDefinitions->size());
        }
    }
    return result;
}
}
