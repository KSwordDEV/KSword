#include "../Framework.h"
#include "BehaviorReportExport.h"
#include "BehaviorReportCollector.h"
#include "BehaviorReportFileWrite.h"
#include "BehaviorReportHtml.h"
#include "BehaviorReportJson.h"
#include "BehaviorReportPackets.h"
#include "OfflineSegmentReader.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/InlineProgressRun.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/ThemedMessageBox.h"

#include <QAbstractButton>
#include <QApplication>
#include <QCoreApplication>
#include <QDesktopServices>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QMessageBox>
#include <QPushButton>
#include <QSaveFile>
#include <QStandardPaths>
#include <QStringList>
#include <QUrl>

#include <exception>
#include <string>

// ============================================================
// BehaviorReportExport.cpp
// 作用：共享报告导出器（UI 线程）。
// 流程：入口按钮 → exportSample：冻结请求与词条快照 → 保存框（HTML，JSON 同名）→ 后台任务：
//      收集（读取采样、汇总）→ 生成 JSON 与 HTML → 两份都写进临时文件后依次改名提交
//      （失败时两份都保持原样，见 BehaviorReportFileWrite.cpp）→ UI 线程提示结果。
// 约定：同一时间只允许一份导出；后台不调用 LanguageManager，也不碰任何 QObject；可随时取消。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    using ks::i18n::sourceText;

    // kStageCount：后台阶段数（进度行显示“第几步 / 共几步”）。
    constexpr int kStageCount = static_cast<int>(ReportStage::Count);
    // kStripOwner：进度行轮次的所有者标签。
    const char kStripOwner[] = "behavior_report";

    // ExportJob：交给后台的值请求。
    struct ExportJob
    {
        ReportRequest request;                 // 冻结的导出请求。
        ks::i18n::SourceTextSnapshot texts;    // UI 线程冻结的词条快照。
        QString htmlPath;                      // HTML 目标路径。
        QString jsonPath;                      // JSON 目标路径。
        QString capturePath;                   // 抓包文件目标路径，采样有网络报文时才会写。
        QString productVersion;                // KSword 版本（UI 线程读取）。
    };

    // ExportOutcome：后台结果种类。
    enum class ExportOutcome
    {
        Saved,       // 两份文件都已保存。
        Canceled,    // 已取消。
        ReadFailed,  // 采样读不出，没有生成报告。
        WriteFailed  // 写文件失败，两份都没有保存。
    };

    // ExportResult：后台结果（只含值）。
    struct ExportResult
    {
        ExportOutcome outcome = ExportOutcome::Canceled; // 结果种类。
        ReportWriteResult write;                          // 写文件结果。
        SegmentEnd end = SegmentEnd::Unavailable;         // 读取终态（读取失败时）。
        quint32 osError = 0;                              // 读取失败的 Win32 错误码。
        ReportVerdict verdict = ReportVerdict::RulesNotRun; // 总体判定。
        bool incomplete = false;                          // 数据不完整。
        QString capturePath;                              // 已保存的抓包文件，没有时为空。
        bool captureFailed = false;                       // 采样有网络报文，但抓包文件没能保存。
    };

    // StageSource：阶段的中文源文（后台只传源文，UI 线程翻译）。
    QString StageSource(ReportStage stage)
    {
        switch (stage)
        {
        case ReportStage::ReadSample: return QStringLiteral("读取采样数据");
        case ReportStage::ReadEarlierHits: return QStringLiteral("读取更早的规则命中");
        case ReportStage::HashFiles: return QStringLiteral("计算目标文件哈希");
        case ReportStage::Render: return QStringLiteral("生成报告");
        case ReportStage::Write: return QStringLiteral("写入文件");
        case ReportStage::Count: break;
        }
        return QStringLiteral("生成报告");
    }

    // VerdictSourceText：判定的中文源文（与 HTML 报告一致）。
    QString VerdictSourceText(ReportVerdict verdict)
    {
        switch (verdict)
        {
        case ReportVerdict::High: return QStringLiteral("发现高危行为");
        case ReportVerdict::Medium: return QStringLiteral("发现可疑行为");
        case ReportVerdict::Low: return QStringLiteral("发现低危行为");
        case ReportVerdict::Hint: return QStringLiteral("有规则提示");
        case ReportVerdict::NoHits: return QStringLiteral("未命中规则");
        case ReportVerdict::RulesNotRun: break;
        }
        return QStringLiteral("规则没有运行");
    }

    // SuggestedFileName：建议文件名：采样标题去掉文件名非法字符，空时用采样 UUID 前 8 位。
    QString SuggestedFileName(const ReportRequest& request)
    {
        QString name = request.sample.sample.title.trimmed(); // 采样标题。
        for (auto& character : name)
        {
            const auto code = character.unicode(); // 字符编码。
            if (code < 0x20 || QStringLiteral("\\/:*?\"<>|").contains(character))
            {
                character = QLatin1Char('_');
            }
        }
        name = name.left(60).trimmed();
        if (name.isEmpty())
        {
            name = request.sample.sample.id.left(8);
        }
        return name + QStringLiteral("-report.html");
    }

    // ReadFailureText：采样读不出时的说明（先说发生了什么，错误码在最后）。
    QString ReadFailureText(const ExportResult& result)
    {
        QString reason; // 原因短句。
        switch (result.end)
        {
        case SegmentEnd::Unavailable:
            reason = sourceText(QStringLiteral("采样文件打不开"));
            break;
        case SegmentEnd::WrongSample:
            reason = sourceText(QStringLiteral("采样与项目记录不一致，重新打开项目后再试"));
            break;
        case SegmentEnd::IncompleteSample:
            reason = sourceText(QStringLiteral("采样还没有保存任何数据"));
            break;
        default:
            reason = sourceText(QStringLiteral("采样数据无法核验")) + QStringLiteral(" (") + ReportEndKey(result.end) + QLatin1Char(')');
            break;
        }
        if (result.osError != 0)
        {
            reason = sourceText(QStringLiteral("%1（错误 %2）")).arg(reason).arg(result.osError);
        }
        return sourceText(QStringLiteral("无法读取这个采样，报告没有生成：%1")).arg(reason);
    }

    // LeftoverText：
    // - 作用：列出写入后没能删除的多余文件（临时文件或被替换下来的旧文件）；
    // - 入参 write：写文件结果；返回：以换行开头的说明与路径列表，没有多余文件时为空串。
    QString LeftoverText(const ReportWriteResult& write)
    {
        if (write.leftovers.isEmpty())
        {
            return {};
        }
        QString text = QLatin1Char('\n') + sourceText(QStringLiteral("下面的多余文件没能删除，可以手动删除：")); // 说明与列表。
        for (const auto& path : write.leftovers)
        {
            text += QLatin1Char('\n') + QDir::toNativeSeparators(path);
        }
        return text;
    }

    // UnrestoredText：
    // - 作用：列出没能改回原名的原有文件（内容仍在备份名下），告诉用户怎样手动恢复；
    // - 入参 write：写文件结果；返回：以换行开头的说明与“备份名 → 原名”列表，没有时为空串。
    QString UnrestoredText(const ReportWriteResult& write)
    {
        const auto count = qMin(write.unrestored.size(), write.unrestoredTargets.size()); // 成对的条目数。
        if (count == 0)
        {
            return {};
        }
        QString text = QLatin1Char('\n')
            + sourceText(QStringLiteral("原有文件的内容仍然保留，把左边的文件改名为右边的名字即可恢复：")); // 说明与列表。
        for (qsizetype index = 0; index < count; ++index)
        {
            text += QLatin1Char('\n') + QStringLiteral("%1 → %2").arg(QDir::toNativeSeparators(write.unrestored.at(index)),
                QDir::toNativeSeparators(write.unrestoredTargets.at(index)));
        }
        return text;
    }

    // WriteFailureText：写文件失败时的说明（原因 → 原有文件是否保持原样 → 多余文件）。
    QString WriteFailureText(const ReportWriteResult& write)
    {
        QString reason; // 原因短句。
        if (write.error.endsWith(QLatin1String("-readonly")))
        {
            const auto& path = write.error.startsWith(QLatin1String("json")) ? write.jsonPath : write.htmlPath; // 只读的那份文件。
            reason = sourceText(QStringLiteral("%1 是只读文件，取消它的只读属性后重试")).arg(QDir::toNativeSeparators(path));
        }
        else if (write.error.endsWith(QLatin1String("-open")))
        {
            reason = sourceText(QStringLiteral("无法创建文件"));
        }
        else if (write.error.endsWith(QLatin1String("-commit")))
        {
            reason = sourceText(QStringLiteral("无法替换目标文件，它可能正被其他程序占用"));
        }
        else
        {
            reason = sourceText(QStringLiteral("写入文件失败"));
        }
        if (!write.errorText.isEmpty())
        {
            reason += QStringLiteral(" (") + write.errorText + QLatin1Char(')');
        }
        if (write.errorCode != 0)
        {
            reason = sourceText(QStringLiteral("%1（错误 %2）")).arg(reason).arg(write.errorCode);
        }
        // 两份都撤回成功：原有文件（如果有）保持原样；有文件没能改回原名时换一种说法并列出恢复方法。
        const QString headline = write.unrestored.isEmpty()
            ? sourceText(QStringLiteral("报告没有保存，两份文件都没有写入：%1")).arg(reason)
            : sourceText(QStringLiteral("报告没有保存，原有文件没能全部改回原名：%1")).arg(reason); // 首行结论。
        return headline + UnrestoredText(write) + LeftoverText(write);
    }

    // RunExportJob：后台完整流程；只用值和冻结的词条快照。
    ExportResult RunExportJob(const ExportJob& job, const ks::ui::AsyncOperationToken& token)
    {
        ExportResult result; // 结果。
        const CancelCheck canceled = [&token]() { return token.isCanceled(); }; // 取消查询。
        const ReportProgress progress = [&token](ReportStage stage, quint64 rows)
        {
            token.reportProgress(static_cast<qint64>(rows), 0, StageSource(stage), static_cast<int>(stage), kStageCount);
        };
        // 1) 收集。
        auto data = CollectBehaviorReport(job.request, canceled, progress); // 报告数据。
        if (data.canceled || token.isCanceled())
        {
            return result;
        }
        if (data.readFailed)
        {
            result.outcome = ExportOutcome::ReadFailed;
            result.end = data.coverage.end;
            result.osError = data.coverage.osError;
            return result;
        }
        // 2) 抓包文件先写进临时文件，报告里要写它的文件名；报告保存成功后才改成正式名字。
        QSaveFile capture(job.capturePath); // 没有提交时析构会删除临时文件。
        bool captureReady = false;          // 抓包内容是否已写好。
        if (data.packets.network)
        {
            const auto saved = capture.open(QIODevice::WriteOnly) ? SaveReportCapture(job.request, capture, canceled)
                : ReportCaptureResult{0, true, false}; // 写入结果。
            if (saved.canceled)
            {
                return result;
            }
            captureReady = !saved.failed && saved.packets != 0;
            result.captureFailed = saved.failed;
            data.packets.captureFile = captureReady ? QFileInfo(job.capturePath).fileName() : QString();
        }
        // 3) 生成 JSON 与 HTML。
        data.identity.productVersion = job.productVersion;
        progress(ReportStage::Render, 0);
        const auto json = BuildBehaviorReportJson(data); // JSON 文档。
        const auto html = BuildBehaviorReportHtml(data, job.texts); // HTML 字节。
        if (token.isCanceled())
        {
            return result;
        }
        // 4) 写两份文件。
        progress(ReportStage::Write, 0);
        result.write = WriteBehaviorReportFiles(job.htmlPath, job.jsonPath, html, json, canceled);
        result.verdict = data.verdict;
        result.incomplete = data.incomplete;
        result.outcome = result.write.saved ? ExportOutcome::Saved
            : result.write.canceled ? ExportOutcome::Canceled : ExportOutcome::WriteFailed;
        // 5) 报告已就位，抓包文件改成正式名字；失败时报告仍然有效，只在提示里说明。
        if (result.write.saved && captureReady)
        {
            const bool committed = capture.commit(); // 是否已替换到目标位置。
            result.capturePath = committed ? job.capturePath : QString();
            result.captureFailed = !committed;
        }
        return result;
    }
}

// 全局唯一实例，由 qApp 拥有；第一次调用时创建（UI 线程）。
BehaviorReportExporter* BehaviorReportExporter::shared()
{
    static QPointer<BehaviorReportExporter> instance; // 唯一实例。
    if (!instance)
    {
        instance = new BehaviorReportExporter(qApp);
    }
    return instance.data();
}

// 构造：创建唯一的后台任务控制器，登记状态与进度回调。
BehaviorReportExporter::BehaviorReportExporter(QObject* owner)
    : QObject(owner)
{
    m_operation = new ks::ui::AsyncOperation(this);
    m_operation->setStateChangedCallback([this]()
    {
        if (!m_operation->isBusy())
        {
            finishStrip();
        }
        notifyBusy();
    });
    m_operation->setProgressCallback([this](const ks::ui::AsyncProgress& progress)
    {
        auto* strip = qobject_cast<ks::ui::InlineProgressStrip*>(m_strip.data()); // 本次导出的进度行。
        if (!strip || m_stripRun == 0 || !ks::ui::IsInlineProgressRunCurrent(strip, m_stripRun))
        {
            return;
        }
        QString stage = progress.stageSource.isEmpty() ? QString() : sourceText(progress.stageSource); // 阶段文字。
        if (progress.stageIndex == static_cast<int>(ReportStage::ReadSample) && progress.done > 0)
        {
            stage = sourceText(QStringLiteral("%1（已读 %2 条）")).arg(stage).arg(progress.done);
        }
        if (!stage.isEmpty())
        {
            strip->setStage(stage);
        }
        if (progress.hasStage())
        {
            strip->setProgress(progress.stageIndex, progress.stageCount);
        }
    });
}

// 析构：先关闭投递门禁，后台迟到的结果不再回到本对象。
BehaviorReportExporter::~BehaviorReportExporter()
{
    if (m_operation)
    {
        m_operation->close();
    }
}

bool BehaviorReportExporter::busy() const
{
    return m_dialogOpen || (m_operation && m_operation->isBusy());
}

QString BehaviorReportExporter::disabledReason() const
{
    if (m_dialogOpen)
    {
        return sourceText(QStringLiteral("正在选择报告的保存位置。"));
    }
    if (m_operation && m_operation->isBusy())
    {
        return sourceText(QStringLiteral("正在导出报告，完成后才能再导出。"));
    }
    return {};
}

// 受理一次导出：检查请求 → 保存框 → 同名 JSON 覆盖确认 → 冻结快照 → 提交后台任务。
bool BehaviorReportExporter::exportSample(QWidget* parent, const ReportRequest& request, ks::ui::InlineProgressStrip* strip)
{
    const auto title = sourceText(QStringLiteral("导出报告")); // 对话框标题。
    // 1) 忙碌或请求不完整时不受理。
    if (busy())
    {
        ks::ui::OpenThemedTextMessage(parent, QMessageBox::Information, title, disabledReason());
        return false;
    }
    if (request.sample.projectId.isEmpty() || request.sample.sample.id.isEmpty() || SampleRawSegmentPath(request.sample).isEmpty())
    {
        ks::ui::OpenThemedTextMessage(parent, QMessageBox::Information, title,
            sourceText(QStringLiteral("没有可以导出的采样，请先在列表中选择一项采样。")));
        return false;
    }
    // 2) 保存框：原生对话框会运行嵌套消息循环，返回后核对页面是否还在。
    const QPointer<QWidget> alive(parent); // 发起页面。
    const QPointer<ks::ui::InlineProgressStrip> stripAlive(strip); // 发起页面的进度行。
    const auto directory = m_lastDirectory.isEmpty()
        ? QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation) : m_lastDirectory; // 默认文件夹。
    m_dialogOpen = true;
    notifyBusy();
    QString htmlPath = QFileDialog::getSaveFileName(parent, title, QDir(directory).filePath(SuggestedFileName(request)),
        sourceText(QStringLiteral("网页报告 (*.html *.htm)"))); // 用户选择的 HTML 路径。
    m_dialogOpen = false;
    notifyBusy();
    if ((parent && !alive) || htmlPath.isEmpty())
    {
        return false;
    }
    // 3) 规范后缀；JSON 与 HTML 同名同目录。
    const bool suffixAdded = QFileInfo(htmlPath).suffix().compare(QLatin1String("html"), Qt::CaseInsensitive) != 0
        && QFileInfo(htmlPath).suffix().compare(QLatin1String("htm"), Qt::CaseInsensitive) != 0; // 是否补了后缀。
    if (suffixAdded)
    {
        htmlPath += QStringLiteral(".html");
    }
    const QFileInfo htmlInfo(htmlPath); // HTML 路径信息。
    const auto jsonPath = QDir(htmlInfo.absolutePath()).filePath(htmlInfo.completeBaseName() + QStringLiteral(".json")); // JSON 路径。
    // 4) 保存框没有确认过的同名文件，导出前再确认一次。
    QStringList existing; // 将被替换的文件。
    if (suffixAdded && htmlInfo.exists())
    {
        existing.append(QDir::toNativeSeparators(htmlPath));
    }
    const auto capturePath = QDir(htmlInfo.absolutePath()).filePath(htmlInfo.completeBaseName() + QStringLiteral(".pcapng")); // 抓包文件路径。
    for (const auto& path : {jsonPath, capturePath})
    {
        if (QFileInfo::exists(path))
        {
            existing.append(QDir::toNativeSeparators(path));
        }
    }
    if (!existing.isEmpty())
    {
        // 确认框放在堆上并用 QPointer 跟踪：父页面在嵌套消息循环里被关闭时，确认框随之销毁，不会重复释放。
        const QPointer<QMessageBox> confirm = new QMessageBox(QMessageBox::Question, title,
            sourceText(QStringLiteral("下面的文件已存在，导出会替换它们，替换后无法恢复：\n%1")).arg(existing.join(QLatin1Char('\n'))),
            QMessageBox::NoButton, parent); // 覆盖确认框（全局主题自动套用不透明样式）。
        auto* replace = confirm->addButton(sourceText(QStringLiteral("替换文件")), QMessageBox::AcceptRole); // 确认按钮。
        confirm->addButton(sourceText(QStringLiteral("取消")), QMessageBox::RejectRole);
        m_dialogOpen = true;
        notifyBusy();
        confirm->exec();
        m_dialogOpen = false;
        notifyBusy();
        const bool replaceConfirmed = confirm && confirm->clickedButton() == replace; // 用户确认替换。
        if (confirm)
        {
            delete confirm.data();
        }
        if ((parent && !alive) || !replaceConfirmed)
        {
            return false;
        }
    }
    if (busy())
    {
        ks::ui::OpenThemedTextMessage(parent, QMessageBox::Information, title, disabledReason());
        return false;
    }
    m_lastDirectory = htmlInfo.absolutePath();

    // 5) 冻结请求、词条快照与版本；占用发起页面的进度行（其它操作正在用时不抢）。
    ExportJob job; // 后台请求。
    job.request = request;
    job.texts = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
    job.htmlPath = htmlPath;
    job.jsonPath = jsonPath;
    job.capturePath = capturePath;
    job.productVersion = QCoreApplication::applicationVersion();
    m_parent = parent;
    m_strip = stripAlive.data();
    m_stripRun = 0;
    if (stripAlive && !stripAlive->isActive())
    {
        m_stripRun = ks::ui::BeginInlineProgressRun(stripAlive.data(), QString::fromLatin1(kStripOwner), StageSource(ReportStage::ReadSample), 0);
        stripAlive->setCancelHandler([this]() { m_operation->cancel(); });
        stripAlive->setCancelToolTip(sourceText(QStringLiteral("取消导出，不保存文件")));
    }
    // 6) 提交后台任务。
    const auto accepted = m_operation->submit<ExportJob, ExportResult>(job,
        [](const ExportJob& value, const ks::ui::AsyncOperationToken& token) { return RunExportJob(value, token); },
        [this](const ExportResult& result, quint64)
        {
            finishStrip();
            if (result.outcome == ExportOutcome::Saved)
            {
                QString verdict = sourceText(VerdictSourceText(result.verdict)); // 判定文字。
                if (result.incomplete)
                {
                    verdict += sourceText(QStringLiteral("（数据不完整）"));
                }
                const auto text = sourceText(QStringLiteral("报告已保存。")) + QLatin1Char('\n')
                    + sourceText(QStringLiteral("判定：%1")).arg(verdict) + QLatin1Char('\n')
                    + sourceText(QStringLiteral("网页报告：%1")).arg(QDir::toNativeSeparators(result.write.htmlPath)) + QLatin1Char('\n')
                    + sourceText(QStringLiteral("数据文件：%1")).arg(QDir::toNativeSeparators(result.write.jsonPath))
                    + (result.capturePath.isEmpty() ? QString() : QLatin1Char('\n')
                        + sourceText(QStringLiteral("抓包文件：%1")).arg(QDir::toNativeSeparators(result.capturePath)))
                    + (result.captureFailed ? QLatin1Char('\n') + sourceText(QStringLiteral("抓包文件没有保存，报告本身不受影响。")) : QString())
                    + LeftoverText(result.write); // 结果说明（被替换下来的旧文件没删掉时附在最后）。
                showMessage(true, text, result.write.htmlPath);
            }
            else if (result.outcome == ExportOutcome::ReadFailed)
            {
                showMessage(false, ReadFailureText(result));
            }
            else if (result.outcome == ExportOutcome::WriteFailed)
            {
                showMessage(false, WriteFailureText(result.write));
            }
            return true;
        },
        [this](std::exception_ptr)
        {
            finishStrip();
            showMessage(false, sourceText(QStringLiteral("生成报告时出错，请重试。")));
        });
    if (accepted == 0)
    {
        finishStrip();
        ks::ui::OpenThemedTextMessage(parent, QMessageBox::Warning, title, sourceText(QStringLiteral("导出没有开始，请稍后重试。")));
        notifyBusy();
        return false;
    }
    notifyBusy();
    return true;
}

// 忙碌状态有变化时才通知，避免入口反复刷新。
void BehaviorReportExporter::notifyBusy()
{
    const bool now = busy(); // 当前忙碌状态。
    if (now == m_lastBusy)
    {
        return;
    }
    m_lastBusy = now;
    emit busyChanged();
}

// 只结束本次导出占用的那一轮进度行。
void BehaviorReportExporter::finishStrip()
{
    auto* strip = qobject_cast<ks::ui::InlineProgressStrip*>(m_strip.data()); // 进度行。
    if (strip && m_stripRun != 0)
    {
        ks::ui::FinishInlineProgressRun(strip, m_stripRun);
    }
    m_stripRun = 0;
}

// 结果提示：成功时带“打开报告”“打开所在文件夹”；失败时显示原因与错误码。
void BehaviorReportExporter::showMessage(bool success, const QString& text, const QString& htmlPath)
{
    const auto title = sourceText(QStringLiteral("导出报告")); // 标题。
    QWidget* owner = m_parent ? m_parent->window() : QApplication::activeWindow(); // 提示框父窗口。
    if (!success)
    {
        ks::ui::OpenThemedTextMessage(owner, QMessageBox::Warning, title, text);
        return;
    }
    auto* box = new QMessageBox(QMessageBox::Information, title, text, QMessageBox::Close, owner); // 全局主题自动套用不透明样式。
    box->setTextFormat(Qt::PlainText);
    box->setAttribute(Qt::WA_DeleteOnClose);
    box->setWindowModality(Qt::WindowModal);
    auto* openReport = box->addButton(sourceText(QStringLiteral("打开报告")), QMessageBox::ActionRole); // 打开报告。
    auto* openFolder = box->addButton(sourceText(QStringLiteral("打开所在文件夹")), QMessageBox::ActionRole); // 打开文件夹。
    openReport->setToolTip(sourceText(QStringLiteral("用默认浏览器打开网页报告")));
    openFolder->setToolTip(sourceText(QStringLiteral("在资源管理器中定位报告文件")));
    QObject::connect(openReport, &QAbstractButton::clicked, box, [htmlPath]()
    {
        QDesktopServices::openUrl(QUrl::fromLocalFile(htmlPath));
    });
    QObject::connect(openFolder, &QAbstractButton::clicked, box, [htmlPath]()
    {
        std::string error; // 资源管理器打开失败的原因（不提示，用户可改用打开报告）。
        ks::process::OpenFolderByPath(QDir::toNativeSeparators(htmlPath).toStdString(), &error);
    });
    box->open();
}
}
