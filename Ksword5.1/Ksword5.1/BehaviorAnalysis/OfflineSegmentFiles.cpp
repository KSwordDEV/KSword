#include "../Framework.h"
#include "OfflineSegmentFiles.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectDocument.h"

namespace ks::behavior_analysis
{
    // 输入正式采样目录与已验证快照，输出仅含归档元数据的文件lane，不访问当前同名磁盘文件。
    void AppendOfflineFileArtifacts(SegmentSnapshot& snapshot, const SampleRequest& expected,
        const CancelCheck& isCanceled)
    {
        if ((isCanceled && isCanceled()) || snapshot.projectId != expected.projectId || snapshot.sampleId != expected.sample.id)
        {
            return;
        }
        namespace project = Ksword::BehaviorAnalysis;
        project::ProjectDocument document; // 独立只读目录句柄，绝不申请第二写租约。
        auto status = document.Open(expected.manifestPath.toStdWString(), project::ProjectAccess::ReadOnly);
        project::SampleRecord sample; // 核对用户冻结的目录身份，避免读取换项目后的同名记录。
        if (status && (document.Info()->projectId != expected.projectId.toStdString() ||
            !document.ReadSample(expected.sample.id.toStdString(), sample) ||
            sample.info.descriptionHash != expected.sample.descriptionHash.toStdString()))
        {
            snapshot.fileArtifactError = QStringLiteral("file-artifact-sample-identity");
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
            snapshot.fileArtifactError = QString::fromStdString(status.detail) + QStringLiteral(" · Win32 %1").arg(status.nativeError);
        }
    }
}
