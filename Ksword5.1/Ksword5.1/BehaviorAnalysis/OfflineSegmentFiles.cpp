#include "../Framework.h"
#include "OfflineSegmentFiles.h"
#include "../Internationalization/LanguageManager.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectDocument.h"

#include <QStringList>

namespace ks::behavior_analysis
{
namespace
{
    namespace project = Ksword::BehaviorAnalysis;
    using ks::i18n::sourceText;

    // 编码串的固定前缀：采样身份不符，或项目读取返回的错误。
    const QString kIdentityError = QStringLiteral("sample-identity");
    const QString kProjectErrorPrefix = QStringLiteral("project");
    const QChar kSeparator = QLatin1Char('|'); // 编码串字段分隔符，阶段码里不含此字符。

    // ProjectErrorReason：
    // - 作用：把项目读取错误枚举翻译成一句原因；
    // - 入参 error：ProjectError 的整数值；
    // - 返回：当前语言的原因短句。
    QString ProjectErrorReason(int error)
    {
        switch (static_cast<project::ProjectError>(error))
        {
        case project::ProjectError::NotFound:
            return sourceText(QStringLiteral("记录文件不存在"));
        case project::ProjectError::IoError:
            return sourceText(QStringLiteral("读取磁盘失败"));
        case project::ProjectError::Corrupt:
            return sourceText(QStringLiteral("记录已损坏"));
        case project::ProjectError::LimitExceeded:
            return sourceText(QStringLiteral("记录超过读取上限"));
        case project::ProjectError::StaleRevision:
            return sourceText(QStringLiteral("记录正在写入"));
        case project::ProjectError::WriterBusy:
            return sourceText(QStringLiteral("项目正被其他程序写入"));
        case project::ProjectError::Unsupported:
            return sourceText(QStringLiteral("记录格式版本不受支持"));
        case project::ProjectError::RecoveryRequired:
            return sourceText(QStringLiteral("项目需要先修复"));
        case project::ProjectError::UnsafePath:
            return sourceText(QStringLiteral("记录路径不安全"));
        default:
            return sourceText(QStringLiteral("读取失败"));
        }
    }
}

    // 输入正式采样目录与已验证快照，输出仅含归档元数据的文件lane，不访问当前同名磁盘文件。
    void AppendOfflineFileArtifacts(SegmentSnapshot& snapshot, const SampleRequest& expected,
        const CancelCheck& isCanceled)
    {
        if ((isCanceled && isCanceled()) || snapshot.projectId != expected.projectId || snapshot.sampleId != expected.sample.id)
        {
            return;
        }
        project::ProjectDocument document; // 独立只读目录句柄，绝不申请第二写租约。
        auto status = document.Open(expected.manifestPath.toStdWString(), project::ProjectAccess::ReadOnly);
        project::SampleRecord sample; // 核对用户冻结的目录身份，避免读取换项目后的同名记录。
        if (status && (document.Info()->projectId != expected.projectId.toStdString() ||
            !document.ReadSample(expected.sample.id.toStdString(), sample) ||
            sample.info.descriptionHash != expected.sample.descriptionHash.toStdString()))
        {
            snapshot.fileArtifactError = kIdentityError; // 后台线程只写编码串，界面线程再翻译。
            return;
        }
        if (status)
        {
            status = project::ListFileArtifacts(document, expected.sample.id.toStdString(), snapshot.fileArtifacts);
        }
        if (isCanceled && isCanceled())
        {
            snapshot.fileArtifacts.clear(); // 不发布已取消任务的额外lane结果。
            return;
        }
        if (!status)
        {
            // 编码：project|错误枚举|Win32 码|内部阶段码。
            snapshot.fileArtifactError = QStringList{kProjectErrorPrefix,
                QString::number(static_cast<int>(status.error)), QString::number(status.nativeError),
                QString::fromLatin1(status.detail ? status.detail : "")}.join(kSeparator);
        }
    }

    // 输入编码串，返回“无法读取落地文件记录：原因。可重新读取后再试。（Win32 N · 阶段码）”。
    QString FileArtifactErrorText(const QString& stored)
    {
        if (stored.isEmpty())
        {
            return {};
        }
        if (stored == kIdentityError || stored == QStringLiteral("file-artifact-sample-identity"))
        {
            return sourceText(QStringLiteral("无法读取落地文件记录：项目或采样已被替换，请重新打开采样。"));
        }
        const QStringList fields = stored.split(kSeparator); // project、错误枚举、Win32 码、阶段码。
        if (fields.size() < 4 || fields.at(0) != kProjectErrorPrefix)
        {
            return sourceText(QStringLiteral("无法读取落地文件记录（%1）")).arg(stored); // 无法识别的旧格式原样放进括号。
        }
        // 原因在前，下一步居中，原始码放在末尾括号里。
        QStringList codes; // 末尾括号里的原始码。
        const uint nativeError = fields.at(2).toUInt(); // Win32 错误码，0 表示没有。
        if (nativeError)
        {
            codes.append(QStringLiteral("Win32 %1").arg(nativeError));
        }
        const QString detail = fields.mid(3).join(kSeparator); // 内部阶段码。
        if (!detail.isEmpty())
        {
            codes.append(detail);
        }
        QString text = sourceText(QStringLiteral("无法读取落地文件记录：%1。可重新读取后再试。"))
            .arg(ProjectErrorReason(fields.at(1).toInt()));
        if (!codes.isEmpty())
        {
            text += sourceText(QStringLiteral("（%1）")).arg(codes.join(QStringLiteral(" · ")));
        }
        return text;
    }
}
