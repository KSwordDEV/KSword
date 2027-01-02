#include "../Framework.h"
#include "BehaviorReportScreenshots.h"

#include "../../../KswordCLI/BehaviorAnalysis/Project/WindowScreenshots.h"

#include <QBuffer>
#include <QImage>

#include <algorithm>
#include <string>
#include <utility>
#include <vector>

// ============================================================
// BehaviorReportScreenshots.cpp
// 作用：从项目读取窗口截图，核对摘要后缩小到报告宽度，供 HTML 内嵌。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    namespace project = Ksword::BehaviorAnalysis;

    constexpr std::size_t kEmbeddedLimit = 24;          // 报告里最多内嵌的张数。
    constexpr qsizetype kEmbeddedBytes = 12 * 1024 * 1024; // 内嵌图像的总字节上限，避免报告大到打不开。
    constexpr int kEmbeddedWidth = 1280;                // 内嵌图像的最大宽度。

    // FitToReport：宽图缩小到报告宽度；解不开时返回空。
    QByteArray FitToReport(const std::string& png)
    {
        const auto source = QByteArray::fromRawData(png.data(), static_cast<qsizetype>(png.size())); // 原图内容。
        const auto image = QImage::fromData(source, "PNG"); // 原图。
        if (image.isNull())
        {
            return {};
        }
        if (image.width() <= kEmbeddedWidth)
        {
            return QByteArray(png.data(), static_cast<qsizetype>(png.size()));
        }
        QByteArray out; // 缩小后的图像。
        QBuffer buffer(&out); // 写入端。
        buffer.open(QIODevice::WriteOnly);
        return image.scaledToWidth(kEmbeddedWidth, Qt::SmoothTransformation).save(&buffer, "PNG") ? out : QByteArray();
    }
}

bool CollectReportScreenshots(const ReportRequest& request, const CancelCheck& isCanceled, ReportData& data)
{
    project::ProjectDocument document; // 只读项目。
    if (!document.Open(request.sample.manifestPath.toStdWString(), project::ProjectAccess::ReadOnly))
    {
        return true; // 打不开项目的原因已经写在覆盖范围里。
    }
    const auto sample = request.sample.sample.id.toStdString(); // 采样 UUID。
    std::vector<project::Screenshot> shots; // 全部截图的说明。
    data.screenshotsDamaged = !project::ListScreenshots(document, sample, shots);
    std::size_t embedded = 0; // 已内嵌张数。
    qsizetype bytes = 0;      // 已内嵌字节数。
    for (const auto& item : shots)
    {
        if (isCanceled && isCanceled())
        {
            return false;
        }
        ReportScreenshot shot; // 报告字段。
        shot.ordinal = item.ordinal;
        shot.time = item.time;
        shot.pid = item.pid;
        shot.creation = item.creation;
        shot.title = QString::fromStdString(item.title);
        shot.width = item.width;
        shot.height = item.height;
        shot.sha256 = QString::fromStdString(item.sha256);
        const auto node = std::find_if(data.processes.cbegin(), data.processes.cend(), [&shot](const ReportProcessNode& value)
        {
            return value.pid == shot.pid && (shot.creation == 0 || value.creation == shot.creation);
        }); // 窗口所属进程。
        shot.processName = node == data.processes.cend() ? QString() : node->name;
        // 前面的截图优先内嵌；超出张数，或者这一张放不进剩余的大小时，只列说明。
        if (embedded < kEmbeddedLimit && bytes < kEmbeddedBytes)
        {
            project::Screenshot checked; // 读取时重新核对的说明。
            std::string png;             // 原图。
            if (project::ReadScreenshot(document, sample, item.ordinal, checked, png))
            {
                shot.png = FitToReport(png);
            }
            data.screenshotsDamaged = data.screenshotsDamaged || shot.png.isEmpty();
            if (shot.png.size() > kEmbeddedBytes - bytes)
            {
                shot.png.clear();
            }
            embedded += shot.png.isEmpty() ? 0 : 1;
            bytes += shot.png.size();
        }
        data.screenshots.push_back(std::move(shot));
    }
    return true;
}
}
