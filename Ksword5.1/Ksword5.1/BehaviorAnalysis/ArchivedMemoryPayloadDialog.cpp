#include "../Framework.h"
#include "ArchivedMemoryPayloadDialog.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/MemorySnapshotReader.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ArchivedSourceRuleAnalysis.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/BehaviorPresets.h"
#include "BehaviorInputFormat.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/CodeEditorWidget.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ResultTableHost.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/TablePresentation.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/UI_All.h"
#include "../theme.h"

#include <QCheckBox>
#include <QCryptographicHash>
#include <QDialog>
#include <QEvent>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QSpinBox>
#include <QStandardItemModel>
#include <QTableView>
#include <QTimer>
#include <QVBoxLayout>
#include <limits>

namespace ks::behavior_analysis
{
    namespace
    {
        namespace project = Ksword::BehaviorAnalysis;
        namespace memory = ks::cli::behavior_analysis::memory;
        using Json = Ksword::Evidence::JsonValue;
        using ks::i18n::sourceText;

        struct PayloadRequest
        {
            SampleRequest sample; // 原工具窗冻结的目录身份，不从后台读取当前列表。
            quint64 ordinal = 1; // 用户请求的raw-memory段号，前序逐段核验。
            std::optional<memory::Range> range; // 缺省使用该段计划范围，显式子范围不扩大。
        };

        struct PayloadResult
        {
            PayloadRequest request; // 实际读取请求，后续编辑不会改变它。
            project::ProjectResult status; // 打开、身份或段读取的首个失败。
            project::ProjectResult selection; // 所选范围是否具有连续完整的原字节。
            quint64 checkedOrdinal = 0; // 成功前缀末段或失败段，供原位重试诊断。
            memory::Range range; // 实际选取范围，属于此结果。
            QString report; // 完整原plan/end、页诊断及成功页字节计数。
            std::string bytes; // 仅完整所选范围才有字节，缺页不补零。
            bool verified = false; // 只有段及其前序全部通过后发布新结果。
        };

        struct ExportRequest
        {
            std::shared_ptr<const PayloadResult> payload; // 保存框打开前冻结的已读结果。
            QString path; // 用户明确选择的新文件，不覆盖既有文件。
        };

        struct ExportResult
        {
            QString path; // 本次实际输出路径，失败时也保留定位。
            QString error; // QFile原生错误，失败不丢内存结果。
            qint64 written = 0; // 实际写入长度，部分写不冒充成功。
            bool complete = false; // 全写及flush均成功才置位。
        };

        // SegmentRow：段列表的一行，全部来自已核验的归档段，不访问活进程。
        struct SegmentRow
        {
            quint64 ordinal = 0; // 段号（从 1 开始）。
            quint64 pid = 0; // 读取时的目标 PID，计划里缺失时为 0。
            quint64 creation = 0; // 读取时的目标创建时间（FILETIME）。
            quint64 base = 0; // 计划范围起点。
            quint64 length = 0; // 计划范围字节数。
            quint64 capturedBytes = 0; // 实际读到的字节数。
            quint64 unavailablePages = 0; // 读不到的页数。
            bool complete = false; // 计划范围是否全部读到。
            quint64 savedUtc = 0; // 段头记录的保存时间（UTC FILETIME），0 表示段头没有这个值。
        };

        // SegmentListResult：列段结果；status 为首个失败（列到末尾时为成功）。
        struct SegmentListResult
        {
            std::vector<SegmentRow> rows; // 已核验的段，按段号升序。
            project::ProjectResult status; // 打开、身份核对或读段失败；正常读到末尾为成功。
            bool truncated = false; // 达到 4096 段上限时为 true。
            quint64 latestOrdinal = 0; // 段头探测到的最新段号；0 表示没有段或探测失败。
        };

        // ListSegments：后台按段号顺序核验每一段，直到没有下一段；可随时取消，取消时返回已列出的部分。
        SegmentListResult ListSegments(const SampleRequest& request, const ks::ui::AsyncOperationToken& token)
        {
            SegmentListResult result; // 值结果，不持有项目句柄或控件。
            project::ProjectDocument document; // 只读打开，不取得写租约。
            result.status = document.Open(request.manifestPath.toStdWString(), project::ProjectAccess::ReadOnly);
            if (!result.status || token.isCanceled())
            {
                return result;
            }
            project::SampleRecord sample; // 用目录散列复核采样身份。
            result.status = document.ReadSample(request.sample.id.toStdString(), sample);
            if (!result.status)
            {
                return result;
            }
            if (document.Info()->projectId != request.projectId.toStdString() ||
                sample.info.descriptionHash != request.sample.descriptionHash.toStdString())
            {
                result.status = {project::ProjectError::StaleRevision, 0, "memory-payload-sample-identity"};
                return result;
            }
            // 先只读段头找出最新段号：进度可以显示“第几段 / 共几段”，列完后默认选中这一段。
            // 探测失败不阻止列段，逐段核验仍以读到不存在的段为结束。
            std::uint64_t latest = 0; // 段头探测出的最新段号。
            if (project::FindLatestMemorySnapshotOrdinal(document, sample.info.sampleId, latest))
            {
                result.latestOrdinal = latest;
            }
            std::optional<std::uint64_t> previous; // 首段不猜序号，后段紧邻前段。
            for (quint64 ordinal = 1; ordinal <= 4096; ++ordinal)
            {
                if (token.isCanceled())
                {
                    return result;
                }
                const auto total = ordinal <= result.latestOrdinal ? static_cast<qint64>(result.latestOrdinal) : 0; // 总量未知时显示忙碌条。
                token.reportProgress(static_cast<qint64>(ordinal), total, QStringLiteral("正在列出历史内存段"));
                project::ArchivedMemorySnapshot snapshot; // 当前段，读完即释放。
                const auto status = project::ReadMemorySnapshot(document, sample.info.sampleId, ordinal, previous, snapshot);
                if (!status)
                {
                    // 读到不存在的下一段即正常结束；其它失败如实返回。
                    if (status.error != project::ProjectError::NotFound)
                    {
                        result.status = status;
                    }
                    return result;
                }
                previous = snapshot.boundary.lastSequence;
                SegmentRow row; // 本段摘要。
                row.ordinal = ordinal;
                row.base = snapshot.range.base;
                row.length = snapshot.range.length;
                row.capturedBytes = snapshot.capturedBytes;
                row.unavailablePages = snapshot.unavailablePages;
                row.complete = snapshot.completeRange;
                row.savedUtc = snapshot.segmentCreatedUtc100ns; // 段头里的保存时间，计划里的 QPC 不换算成墙钟。
                if (const auto* target = snapshot.plan.find("target"))
                {
                    std::uint64_t value = 0; // 计划里的数值字段。
                    if (const auto* pid = target->find("pid"); pid && pid->tryGetU64(value))
                    {
                        row.pid = value;
                    }
                    if (const auto* creation = target->find("creationFileTime"); creation && creation->tryGetU64(value))
                    {
                        row.creation = value;
                    }
                }
                result.rows.push_back(row);
            }
            result.truncated = true;
            return result;
        }

        // 输入起点文本：默认十六进制，可带 0x；输出非零u64。
        std::optional<quint64> ParseRangeBase(const QString& text)
        {
            const auto value = ParseHexAddressText(text); // 与断点页地址输入同一规则。
            return value && *value ? std::optional<quint64>(*value) : std::nullopt;
        }

        // 输入十进制或显式0x文本，输出非零u64；不接受符号、表达式和八进制。
        std::optional<quint64> ParseRangeNumber(const QString& text)
        {
            const auto trimmed = text.trimmed(); // 只移除首尾空白。
            const bool hex = trimmed.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive);
            const auto digits = hex ? trimmed.mid(2) : trimmed; // 纯数字正文。
            if (digits.isEmpty())
            {
                return std::nullopt;
            }
            for (const auto digit : digits)
            {
                const auto lower = digit.toLower(); // 十六进制字母范围。
                if (!(digit >= u'0' && digit <= u'9') && !(hex && lower >= u'a' && lower <= u'f'))
                {
                    return std::nullopt;
                }
            }
            bool valid = false; // Qt承担溢出校验。
            const auto number = digits.toULongLong(&valid, hex ? 16 : 10);
            return valid && number ? std::optional<quint64>(number) : std::nullopt;
        }

        // 输入归档端点，生成无损数值字段，供全文文档保留段序号和边界。
        Json Boundary(const ks::cli::behavior_analysis::archive::RawEvidenceBoundary& boundary)
        {
            return Json::makeObject({
                {"byteOffset", Json::makeString(std::to_string(boundary.byteOffset))},
                {"blockOrdinal", Json::makeString(std::to_string(boundary.blockOrdinal))},
                {"lastSequence", Json::makeString(std::to_string(boundary.lastSequence))}
            });
        }

        // 输入冻结采样及范围，后台只读同一项目，逐段使用共享核验器；取消不发布半成品。
        PayloadResult ReadPayload(const PayloadRequest& request, const ks::ui::AsyncOperationToken& token)
        {
            PayloadResult result; // 完整值结果，无页面或进程句柄。
            result.request = request;
            project::ProjectDocument document; // 仅持项目只读句柄，不取得写租约。
            result.status = document.Open(request.sample.manifestPath.toStdWString(), project::ProjectAccess::ReadOnly);
            if (!result.status || token.isCanceled())
            {
                return result;
            }
            project::SampleRecord sample; // 用原sample描述散列复核目录身份。
            result.status = document.ReadSample(request.sample.sample.id.toStdString(), sample);
            if (!result.status)
            {
                return result;
            }
            if (document.Info()->projectId != request.sample.projectId.toStdString() ||
                sample.info.descriptionHash != request.sample.sample.descriptionHash.toStdString() ||
                sample.info.revisionId != request.sample.sample.revisionId.toStdString() ||
                sample.info.snapshotId != request.sample.sample.snapshotId.toStdString())
            {
                result.status = {project::ProjectError::StaleRevision, 0, "memory-payload-sample-identity"};
                return result;
            }

            std::optional<std::uint64_t> previous; // 首段不猜序号，后段严格紧邻已核验前段。
            project::ArchivedMemorySnapshot snapshot; // 循环只保留当前段，避免缓存全部历史载荷。
            Ksword::Evidence::JsonArray prefix; // 已核验前缀的散列和实际端点。
            for (quint64 ordinal = 1; ordinal <= request.ordinal; ++ordinal)
            {
                if (token.isCanceled())
                {
                    return result;
                }
                result.checkedOrdinal = ordinal;
                token.reportProgress(static_cast<qint64>(ordinal), static_cast<qint64>(request.ordinal),
                    QStringLiteral("正在核对历史内存段"));
                result.status = project::ReadMemorySnapshot(document, sample.info.sampleId, ordinal, previous, snapshot);
                if (!result.status)
                {
                    return result;
                }
                previous = snapshot.boundary.lastSequence;
                prefix.push_back(Json::makeObject({
                    {"ordinal", Json::makeString(std::to_string(ordinal))},
                    {"sha256", Json::makeString(snapshot.sha256)},
                    {"boundary", Boundary(snapshot.boundary)}
                }));
            }
            result.range = request.range.value_or(snapshot.range); // 范围属于此轮实际读到的段。
            if (token.isCanceled())
            {
                return result;
            }
            const auto database = project::Rules::LoadApiPresetDatabase(); // 沿现有行为规则入口冻结同目录来源包，只在原worker读取一次。
            project::Rules::SourceRuleDatabase unavailable; // 主规则文件或来源对象缺失时生成明确技术错误，不改变归档读取状态。
            unavailable.error = database.error.empty() ? "source-rules-not-loaded" : database.error;
            const auto& source = database.error.empty() && database.sourceRules ? *database.sourceRules : unavailable; // 不在来源失败时借用旧库。
            const auto analysis = project::AnalyzeArchivedSourceMemory(snapshot, request.ordinal, source,
                result.range, result.bytes, [&token]
                {
                    return token.isCanceled(); // 复用原AsyncOperation取消，不建立新线程或保留页面对象。
                });
            result.selection = analysis.selection; // 来源包装载或内容求值错误独立于原载荷完整性，不能禁用已核验字节导出。
            if (token.isCanceled())
            {
                return result;
            }

            Ksword::Evidence::JsonArray pages; // 每一页完整元数据及成功字节计数，不删去失败页。
            for (const auto& page : snapshot.pages)
            {
                if (token.isCanceled())
                {
                    return result;
                }
                pages.push_back(Json::makeObject({
                    {"sequence", Json::makeString(std::to_string(page.sequence))},
                    {"offset", Json::makeString(std::to_string(page.offset))},
                    {"metadata", page.metadata},
                    {"verifiedBytes", Json::makeString(std::to_string(page.bytes.size()))}
                }));
            }
            const QByteArray selected = QByteArray::fromRawData(result.bytes.data(),
                static_cast<qsizetype>(result.bytes.size())); // 散列只借用同一完整选区字节，避免额外复制整块载荷。
            const auto report = Json::makeObject({ // 技术字段是归档文档，不将原JSON键翻译成另一套数据。
                {"projectManifest", Json::makeString(request.sample.manifestPath.toUtf8().toStdString())},
                {"projectId", Json::makeString(request.sample.projectId.toStdString())},
                {"sampleId", Json::makeString(sample.info.sampleId)},
                {"sampleDescriptionSha256", Json::makeString(sample.info.descriptionHash)},
                {"revisionId", Json::makeString(sample.info.revisionId)},
                {"snapshotId", Json::makeString(sample.info.snapshotId)},
                {"createdUtc", Json::makeString(std::to_string(sample.info.createdUtc))},
                {"ordinal", Json::makeString(std::to_string(request.ordinal))},
                {"sourceSha256", Json::makeString(snapshot.sha256)},
                // 与CLI共用已核验来源字段；旧档未知保持null，报告不把读取动作视为现场dump。
                {"readBackend", snapshot.readBackend ? Json::makeString(*snapshot.readBackend) : Json::makeNull()},
                {"verifiedPrefix", Json::makeArray(std::move(prefix))},
                {"plan", snapshot.plan},
                {"end", snapshot.end},
                {"capturedBytes", Json::makeString(std::to_string(snapshot.capturedBytes))},
                {"unavailablePages", Json::makeString(std::to_string(snapshot.unavailablePages))},
                {"snapshotCompleteRange", Json::makeBool(snapshot.completeRange)},
                {"selectedBase", Json::makeString(std::to_string(result.range.base))},
                {"selectedBytes", Json::makeString(std::to_string(result.range.length))},
                {"selectedCompleteRange", Json::makeBool(static_cast<bool>(result.selection))},
                {"selectionIssue", Json::makeString(result.selection.detail)},
                {"selectedSha256", result.selection
                    ? Json::makeString(QCryptographicHash::hash(selected, QCryptographicHash::Sha256).toHex().toStdString())
                    : Json::makeNull()},
                {"pages", Json::makeArray(std::move(pages))},
                {"sourceRuleAnalysis", project::ArchivedSourceRuleAnalysisDocument(analysis)} // 两端使用同一技术报告，错误及Unknown不伪装成归档读取失败。
            });
            result.report = QString::fromStdString(Ksword::Evidence::WriteJson(report, 2));
            result.verified = true;
            return result;
        }

        // 输入已读原字节与新路径，后台全写并flush；既有文件拒绝，失败回执保留部分写入长度。
        ExportResult ExportPayload(const ExportRequest& request)
        {
            ExportResult result; // 每次导出独立回执，不回写已读快照。
            result.path = request.path;
            QFile output(request.path); // NewOnly避免保存框确认与写入之间覆盖既有文件。
            if (!output.open(QIODevice::WriteOnly | QIODevice::NewOnly))
            {
                result.error = output.errorString();
                return result;
            }
            const auto& bytes = request.payload->bytes; // 固定读结果，绝不重新查询源归档或活PID。
            const auto length = static_cast<qint64>(bytes.size()); // 导出当前已读完整选区，不按旧固定快照大小门槛截断。
            while (result.written < length)
            {
                const auto count = output.write(bytes.data() + result.written, length - result.written); // 允许短写后继续。
                if (count <= 0)
                {
                    result.error = output.errorString();
                    return result;
                }
                result.written += count;
            }
            if (!output.flush())
            {
                result.error = output.errorString();
                return result;
            }
            output.close();
            result.complete = output.error() == QFileDevice::NoError;
            if (!result.complete)
            {
                result.error = output.errorString();
            }
            return result;
        }

        // 导航：行为分析→项目采样→历史内存载荷；参数执行窗复用共享骨架和全文编辑器。
        class PayloadDialog final : public QDialog
        {
        public:
            // 输入冻结采样及宿主，构造参数草稿；显式读取前不打开项目或源文件。
            PayloadDialog(QWidget* parent, const SampleRequest& sample) : QDialog(parent), m_sample(sample)
            {
                setObjectName(QStringLiteral("behavior_analysis_archived_memory_payload"));
                setAttribute(Qt::WA_DeleteOnClose);
                setProperty("ksword_secondary_keep_layout", true); // 参数工具由ParameterWorkspace拥有结构，详情框架不重排。
                ks::ui::StyleSecondaryWindow(this); // 唯一根主题拥有者，显式不透明底面及菜单各状态。
                auto* root = new QVBoxLayout(this); // 页根留白只交给ParameterWorkspace。
                root->setContentsMargins(0, 0, 0, 0);
                auto* workspace = new ks::ui::ParameterWorkspace(this, 360); // 参数滚动、动作固定，报告自行滚动。
                root->addWidget(workspace);

                m_identity = new QLabel(workspace); // 全程显示同一采样，长路径可换行。
                m_identity->setTextFormat(Qt::PlainText);
                m_identity->setWordWrap(true);
                m_identity->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred); // 长清单路径不撑宽窄窗。
                m_identity->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
                workspace->parameters()->addWidget(m_identity);
                auto* section = new QGroupBox(workspace); // 范围参数使用共享自然高度表单。
                m_section = section;
                auto* form = new QFormLayout(section); // 窄窗长标签折行，不引入横向滚动。
                ks::ui::StyleSecondaryForm(form, 100);
                form->setRowWrapPolicy(QFormLayout::WrapLongRows); // 段号与范围在窄参数栏自然换行。
                m_ordinal = new QSpinBox(section);
                m_ordinal->setObjectName(QStringLiteral("behavior_analysis_memory_payload_ordinal"));
                m_ordinal->setRange(1, 4096);
                m_subrange = new QCheckBox(section); // 未勾选时使用所读段的完整计划范围。
                m_base = new QLineEdit(section);
                m_length = new QLineEdit(section);
                m_base->setObjectName(QStringLiteral("behavior_analysis_memory_payload_base"));
                m_length->setObjectName(QStringLiteral("behavior_analysis_memory_payload_bytes"));
                m_base->setMaxLength(20);
                m_length->setMaxLength(20);
                m_ordinalLabel = new QLabel(section); // buddy标签随语言更新，不修改控件值。
                m_baseLabel = new QLabel(section);
                m_lengthLabel = new QLabel(section);
                m_ordinalLabel->setBuddy(m_ordinal);
                m_baseLabel->setBuddy(m_base);
                m_lengthLabel->setBuddy(m_length);
                form->addRow(m_ordinalLabel, m_ordinal);
                form->addRow(m_subrange);
                form->addRow(m_baseLabel, m_base);
                form->addRow(m_lengthLabel, m_length);
                ks::ui::StyleParameterSection(section);
                workspace->parameters()->addWidget(section);
                m_hint = new QLabel(workspace); // 简短说明位于参数区，报告保留主要空间。
                m_hint->setWordWrap(true);
                workspace->parameters()->addWidget(m_hint);
                workspace->parameters()->addStretch();

                // 结果区：进度行 → 状态 → 段列表 → 本段摘要 → 技术详情（JSON，默认收起）。
                m_progress = new ks::ui::InlineProgressStrip(workspace);
                workspace->results()->addWidget(m_progress);
                m_status = new QLabel(workspace); // 读取/导出错误独立于最后成功的全文结果。
                m_status->setTextFormat(Qt::PlainText);
                m_status->setWordWrap(true);
                m_status->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred); // 原生错误长路径也留在结果区宽度内。
                m_status->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
                workspace->results()->addWidget(m_status);
                m_segments = new ks::ui::TableActionTableView(workspace); // 段列表：选中即读。
                m_segments->setObjectName(QStringLiteral("behavior_analysis_memory_payload_segments"));
                m_segmentModel = new QStandardItemModel(0, 6, m_segments); // 段号、保存时间、进程、起点、字节、完整性。
                m_segments->setSelectionMode(QAbstractItemView::SingleSelection);
                m_segments->setSelectionBehavior(QAbstractItemView::SelectRows);
                m_segments->setEditTriggers(QAbstractItemView::NoEditTriggers);
                m_segments->verticalHeader()->hide();
                ks::ui::ResultTableCapabilities capabilities; // 段列表只用于选择，复制/导出走紧凑操作条。
                capabilities.actionBar = ks::ui::TableActionBarMode::Compact;
                capabilities.headerClickSorting = false;
                ks::ui::ResultTableHost::ensure(m_segments)->bindModel(m_segmentModel,
                    {{0, QStringLiteral("ordinal")}, {1, QStringLiteral("saved_at")}, {2, QStringLiteral("process")},
                        {3, QStringLiteral("base")}, {4, QStringLiteral("bytes")}, {5, QStringLiteral("complete")}}, capabilities);
                ks::ui::ApplyTablePresentation(m_segments);
                workspace->results()->addWidget(m_segments, 1);
                m_summary = new QLabel(workspace); // 本段读取摘要，一句话结论。
                m_summary->setTextFormat(Qt::PlainText);
                m_summary->setWordWrap(true);
                m_summary->setTextInteractionFlags(Qt::TextSelectableByMouse);
                workspace->results()->addWidget(m_summary);
                m_details = new QPushButton(workspace); // 技术详情折叠入口。
                m_details->setCheckable(true);
                workspace->results()->addWidget(m_details, 0, Qt::AlignLeft);
                m_report = new CodeEditorWidget(workspace); // 搜索、复制、全文文本导出共用同一原文。
                m_report->setObjectName(QStringLiteral("behavior_analysis_memory_payload_report"));
                m_report->setReadOnly(true);
                m_report->setReadOnlyExportEnabled(true);
                m_report->hide();
                workspace->results()->addWidget(m_report, 1);
                m_list = new QPushButton(workspace); // 重新列出段。
                m_read = new QPushButton(workspace); // 读取与二进制导出均为显式执行。
                m_save = new QPushButton(workspace);
                m_cancel = new QPushButton(workspace);
                m_close = new QPushButton(workspace);
                m_read->setObjectName(QStringLiteral("behavior_analysis_memory_payload_read"));
                m_save->setObjectName(QStringLiteral("behavior_analysis_memory_payload_export"));
                m_cancel->setObjectName(QStringLiteral("behavior_analysis_memory_payload_cancel"));
                ks::ui::SetThemeButtonIcon(m_list, QIcon(QStringLiteral(":/Icon/process_list.svg")));
                ks::ui::SetThemeButtonIcon(m_read, QIcon(QStringLiteral(":/Icon/memwb_tab_hex.svg")));
                ks::ui::ApplyFlatButtonTheme(m_read, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
                ks::ui::SetThemeButtonIcon(m_save, QIcon(QStringLiteral(":/Icon/behavior_analysis_memory_dump.svg")));
                ks::ui::SetThemeButtonIcon(m_cancel, QIcon(QStringLiteral(":/Icon/process_stop.svg")));
                KswordTheme::ApplyStandardIconButtonMetrics(m_cancel);
                workspace->actions()->addWidget(m_list);
                workspace->actions()->addWidget(m_read);
                workspace->actions()->addWidget(m_save);
                workspace->actions()->addWidget(m_cancel);
                workspace->actions()->addStretch();
                workspace->actions()->addWidget(m_close);

                m_operation = new ks::ui::AsyncOperation(this); // 单个在途任务，读取和写文件不并行。
                m_operation->setStateChangedCallback([this] { updateActions(); });
                m_operation->setProgressCallback([this](const ks::ui::AsyncProgress& progress) { m_progress->setProgress(progress); });
                m_progress->setCancelHandler([this] {
                    m_operation->cancel(); // 取消后不再回投结果，进度行立即收起。
                    m_progress->finish();
                    setStatus(sourceText(QStringLiteral("读取已取消，保留上次结果。")));
                });
                connect(m_list, &QPushButton::clicked, this, [this] { listSegments(); });
                connect(m_details, &QPushButton::toggled, this, [this](bool shown) {
                    m_report->setVisible(shown);
                    retranslateDetails();
                });
                connect(m_segments->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this] {
                    // 选中即读：段号跟随选中行，未勾选子范围时直接读取该段。
                    const auto rows = m_segments->selectionModel()->selectedRows(); // 唯一选中行。
                    if (rows.size() != 1)
                    {
                        return;
                    }
                    const auto ordinal = m_segmentModel->item(rows.front().row(), 0)->data(Qt::UserRole).toULongLong();
                    m_ordinal->setValue(static_cast<int>(ordinal));
                    if (!m_subrange->isChecked() && !m_operation->isBusy())
                    {
                        read();
                    }
                });
                connect(m_read, &QPushButton::clicked, this, [this] { read(); });
                connect(m_save, &QPushButton::clicked, this, [this] { save(); });
                connect(m_cancel, &QPushButton::clicked, this, [this] {
                    m_operation->cancel(); // 不清空原结果，等待当前段核验自然返回。
                    m_progress->finish();
                    setStatus(sourceText(QStringLiteral("读取已取消，保留上次结果。")));
                });
                connect(m_close, &QPushButton::clicked, this, &QDialog::close);
                connect(m_subrange, &QCheckBox::toggled, this, [this] { updateActions(); });
                connect(m_base, &QLineEdit::textChanged, this, [this] { updateActions(); });
                connect(m_length, &QLineEdit::textChanged, this, [this] { updateActions(); });
                retranslate(); // 首帧完成标签、释义、输入底色和布局准备。
                setStatus(sourceText(QStringLiteral("正在列出这个采样保存的内存段…")));
                workspace->finish();
                updateActions();
                ks::ui::applyResponsiveWindowGeometry(this, parent, QSize(1040, 720), QSize(520, 400));
                listSegments(); // 打开即列出段，只读历史归档，不访问活进程。
            }

            // 析构第一步关闭回投门禁；已受理导出事务仍由值资源完成。
            ~PayloadDialog() override
            {
                m_operation->close();
            }

        protected:
            // 仅刷新静态文本，语言切换不清草稿、已读报告或来源身份。
            void changeEvent(QEvent* event) override
            {
                QDialog::changeEvent(event);
                if (event->type() == QEvent::LanguageChange)
                {
                    retranslate();
                }
            }

        private:
            // 无输入，返回当前有效范围草稿；未勾选由读取器采用plan范围。
            std::optional<memory::Range> draftRange() const
            {
                const auto base = ParseRangeBase(m_base->text()); // 地址默认十六进制，可带 0x。
                const auto length = ParseRangeNumber(m_length->text()); // 长度默认十进制，带 0x 时为十六进制。
                if (!base || !length || *length > (std::numeric_limits<quint64>::max)() - *base)
                {
                    return std::nullopt;
                }
                return memory::Range{*base, *length};
            }

            // 输入当前操作提示，失败使用共享语义色；报告不受提示更新影响。
            void setStatus(const QString& text, bool failed = false)
            {
                m_status->setText(text);
                ks::ui::ApplyStatusRole(m_status, failed ? ks::ui::StatusRole::Error : ks::ui::StatusRole::Info);
            }

            // 无输入，按在途任务与已读范围更新动作；改参数不会取消旧结果的导出资格。
            void updateActions()
            {
                const bool busy = m_operation->isBusy(); // 真实在途状态，取消仍等待worker返回。
                m_list->setEnabled(!busy);
                m_read->setEnabled(!busy && (!m_subrange->isChecked() || draftRange().has_value()));
                m_save->setEnabled(!busy && m_result && m_result->selection && !m_result->bytes.empty());
                // 可用时写动作，不可用时写原因。
                m_read->setToolTip(m_read->isEnabled() ? sourceText(QStringLiteral("读取所选段，核对通过后显示内容。"))
                    : busy ? sourceText(QStringLiteral("正在读取，请稍候或点取消。"))
                    : sourceText(QStringLiteral("子范围的起始地址或字节数无法识别。")));
                m_save->setToolTip(m_save->isEnabled() ? sourceText(QStringLiteral("把读到的完整范围导出为新文件；不会覆盖已有文件。"))
                    : busy ? sourceText(QStringLiteral("正在读取，请稍候。"))
                    : !m_result ? sourceText(QStringLiteral("请先读取一段。"))
                    : sourceText(QStringLiteral("所选范围没有全部读到，不能导出二进制。")));
                m_cancel->setEnabled(busy && !m_exporting);
                m_base->setEnabled(m_subrange->isChecked());
                m_length->setEnabled(m_subrange->isChecked());
            }

            // 列出采样里保存的全部内存段；失败时保留已列出的部分并说明原因。
            void listSegments()
            {
                if (m_operation->isBusy())
                {
                    return;
                }
                setStatus(sourceText(QStringLiteral("正在列出这个采样保存的内存段…")));
                m_progress->start(sourceText(QStringLiteral("正在列出历史内存段")));
                m_operation->submit<SampleRequest, SegmentListResult>(m_sample, ListSegments,
                    [this](const SegmentListResult& result, std::uint64_t) {
                        m_progress->finish();
                        m_segmentModel->removeRows(0, m_segmentModel->rowCount());
                        for (const auto& row : result.rows)
                        {
                            QList<QStandardItem*> items{
                                new QStandardItem(QString::number(row.ordinal)),
                                new QStandardItem(FormatProcessStartTime(row.savedUtc)), // 本地时间；段头缺值时显示“未知”。
                                new QStandardItem(row.pid ? FormatProcessInstance(static_cast<std::uint32_t>(row.pid), row.creation)
                                    : sourceText(QStringLiteral("未知"))),
                                new QStandardItem(QStringLiteral("0x%1").arg(QString::number(row.base, 16).toUpper())),
                                new QStandardItem(QStringLiteral("%1 / %2").arg(row.capturedBytes).arg(row.length)),
                                new QStandardItem(row.complete ? sourceText(QStringLiteral("完整"))
                                    : sourceText(QStringLiteral("缺 %1 页")).arg(row.unavailablePages))};
                            items[0]->setData(QVariant::fromValue<qulonglong>(row.ordinal), Qt::UserRole);
                            for (auto* item : items)
                            {
                                item->setEditable(false);
                            }
                            m_segmentModel->appendRow(items);
                        }
                        if (!result.status)
                        {
                            setStatus(sourceText(QStringLiteral("列出内存段时出错：%1 已列出 %2 段。"))
                                .arg(ProjectFailureText(result.status)).arg(result.rows.size()), true);
                        }
                        else if (result.rows.empty())
                        {
                            setStatus(sourceText(QStringLiteral("这个采样没有保存内存快照。在“断点”页停下时读取内存并保存后，会出现在这里。")));
                        }
                        else
                        {
                            setStatus(sourceText(result.truncated
                                ? QStringLiteral("共列出 %1 段（已达上限）。选中一段即可读取。")
                                : QStringLiteral("共 %1 段。选中一段即可读取。")).arg(result.rows.size()));
                        }
                        updateActions();
                        if (!result.rows.empty())
                        {
                            // 默认选中最新一段；选中会触发“选中即读”，排到列段任务收尾之后，避免读取被当前任务挡住。
                            QTimer::singleShot(0, this, [this]() { selectNewestSegment(); });
                        }
                        return true;
                    },
                    [this](std::exception_ptr) {
                        m_progress->finish();
                        setStatus(sourceText(QStringLiteral("列出内存段时出错，请重试。")), true);
                    });
            }

            // selectNewestSegment：
            // - 作用：列段完成后选中列表最后一行（段号最大、最新保存的一段），并滚动到可见；
            // - 调用：列段结果回调排队调用；用户已经手动选了某一段时保持原选择；
            // - 入参/返回：无。选中后由“选中即读”同步段号并读取。
            void selectNewestSegment()
            {
                const int rows = m_segmentModel->rowCount(); // 当前列出的段数。
                if (rows == 0 || m_segments->selectionModel()->hasSelection())
                {
                    return;
                }
                m_segments->selectRow(rows - 1);
                m_segments->scrollTo(m_segmentModel->index(rows - 1, 0));
            }

            // 技术详情入口文字随展开状态切换。
            void retranslateDetails()
            {
                m_details->setText(m_details->isChecked() ? sourceText(QStringLiteral("收起技术详情"))
                    : sourceText(QStringLiteral("查看技术详情")));
                m_details->setToolTip(sourceText(QStringLiteral("显示读取计划、逐页诊断与校验值（JSON）。")));
            }

            // 显式读取点击：冻结段号和范围，仅成功核验后替换原报告；失败保留原结果。
            void read()
            {
                if (m_operation->isBusy())
                {
                    return;
                }
                PayloadRequest request{m_sample, static_cast<quint64>(m_ordinal->value()), std::nullopt}; // 值请求。
                if (m_subrange->isChecked())
                {
                    request.range = draftRange();
                    if (!request.range)
                    {
                        return;
                    }
                }
                setStatus(sourceText(QStringLiteral("正在读取第 %1 段…")).arg(request.ordinal));
                m_progress->start(sourceText(QStringLiteral("正在核对历史内存段")), static_cast<qint64>(request.ordinal));
                m_operation->submit<PayloadRequest, PayloadResult>(request, ReadPayload,
                    [this](const PayloadResult& result, std::uint64_t) {
                        m_progress->finish();
                        if (!result.verified)
                        {
                            setStatus(sourceText(QStringLiteral("读取第 %1 段失败：%2 上次的结果仍保留。"))
                                .arg(result.checkedOrdinal).arg(ProjectFailureText(result.status)), true);
                            return true;
                        }
                        // 新请求缺页或越界时保留上次完整载荷；失败草稿不能改写报告及导出身份。
                        if (!result.selection && m_result && m_result->selection)
                        {
                            setStatus(sourceText(QStringLiteral("第 %1 段的所选范围没有全部读到：%2 上次的结果仍保留。"))
                                .arg(result.request.ordinal).arg(ProjectFailureText(result.selection)), true);
                            return true;
                        }
                        m_result = std::make_shared<const PayloadResult>(result); // 只替换完整核验的结果。
                        m_report->setRawText(result.report);
                        m_summary->setText(sourceText(QStringLiteral("第 %1 段：0x%2 起 %3 字节。")).arg(result.request.ordinal)
                            .arg(QString::number(result.range.base, 16).toUpper()).arg(result.range.length));
                        setStatus(sourceText(result.selection
                            ? QStringLiteral("已读取第 %1 段，可以导出二进制。")
                            : QStringLiteral("已读取第 %1 段，但所选范围没有全部读到，不能导出二进制。"))
                            .arg(result.request.ordinal), !result.selection);
                        updateActions();
                        return true;
                    },
                    [this](std::exception_ptr) {
                        m_progress->finish();
                        setStatus(sourceText(QStringLiteral("读取时出错，上次的结果仍保留。")), true);
                    });
            }

            // 显式导出点击：先冻结已读结果再打开文件框，取消与失败都不丢失原字节和报告。
            void save()
            {
                if (m_operation->isBusy() || !m_result || !m_result->selection || m_result->bytes.empty())
                {
                    return;
                }
                const auto payload = m_result; // 文件框期间仍属于此份已读快照。
                const QPointer<PayloadDialog> guard(this); // 文件选择器嵌套事件期间保护窗口生命周期。
                const auto path = QFileDialog::getSaveFileName(this, sourceText(QStringLiteral("导出历史内存原字节")),
                    QStringLiteral("memory-%1-%2.bin").arg(payload->request.ordinal).arg(payload->range.base, 0, 16),
                    sourceText(QStringLiteral("二进制文件 (*.bin);;所有文件 (*)")), nullptr, QFileDialog::DontConfirmOverwrite);
                if (!guard || path.isEmpty())
                {
                    return;
                }
                m_exporting = true;
                setStatus(sourceText(QStringLiteral("正在导出已读历史内存原字节…")));
                m_operation->submitTransaction<ExportRequest, ExportResult>({payload, path}, ExportPayload,
                    [this](const ExportResult& result, std::uint64_t) {
                        m_exporting = false;
                        setStatus(result.complete
                            ? sourceText(QStringLiteral("已导出 %1 字节：%2")).arg(result.written).arg(result.path)
                            : sourceText(QStringLiteral("导出失败，只写入了 %1 字节，文件不完整：%2\n%3。读到的内容仍保留，可以重试。"))
                                .arg(result.written).arg(result.path, result.error), !result.complete);
                        updateActions();
                        return true;
                    },
                    [this](std::exception_ptr) {
                        m_exporting = false;
                        setStatus(sourceText(QStringLiteral("历史内存操作异常，保留上次结果。")), true);
                    });
            }

            // 无输入，更新固定控件正文；原JSON报告保持归档字节的技术字段和数据。
            void retranslate()
            {
                setWindowTitle(sourceText(QStringLiteral("历史内存快照")));
                m_identity->setText(sourceText(QStringLiteral("采样：%1\n项目：%2")).arg(m_sample.sample.title.isEmpty()
                    ? m_sample.sample.id : m_sample.sample.title, m_sample.manifestPath));
                m_identity->setToolTip(sourceText(QStringLiteral("项目 ID：%1\n采样 ID：%2\n描述 SHA-256：%3"))
                    .arg(m_sample.projectId, m_sample.sample.id, m_sample.sample.descriptionHash));
                m_section->setTitle(sourceText(QStringLiteral("读取范围")));
                m_ordinalLabel->setText(sourceText(QStringLiteral("段号")));
                m_ordinal->setToolTip(sourceText(QStringLiteral("也可以在右侧列表里选中一段。")));
                m_subrange->setText(sourceText(QStringLiteral("只读取其中一部分")));
                m_subrange->setToolTip(sourceText(QStringLiteral("不勾选时读取整段；勾选后填写起始地址和字节数。")));
                m_baseLabel->setText(sourceText(QStringLiteral("起始地址")));
                m_lengthLabel->setText(sourceText(QStringLiteral("字节数")));
                m_base->setPlaceholderText(QStringLiteral("0x..."));
                m_base->setToolTip(sourceText(QStringLiteral("十六进制，可带 0x。")));
                m_length->setToolTip(sourceText(QStringLiteral("默认十进制；带 0x 时按十六进制。")));
                m_hint->setText(sourceText(QStringLiteral("只读取这个采样里已保存的内存快照，读不到的页会标出，不补零。")));
                m_list->setText(sourceText(QStringLiteral("重新列出")));
                m_list->setToolTip(sourceText(QStringLiteral("重新列出这个采样保存的内存段。")));
                m_read->setText(sourceText(QStringLiteral("读取所选段")));
                m_save->setText(sourceText(QStringLiteral("导出二进制")));
                m_cancel->setAccessibleName(sourceText(QStringLiteral("取消读取")));
                m_cancel->setToolTip(sourceText(QStringLiteral("取消读取，保留上次的结果。")));
                m_close->setText(sourceText(QStringLiteral("关闭")));
                m_close->setToolTip(sourceText(QStringLiteral("关闭窗口。")));
                m_segmentModel->setHorizontalHeaderLabels({sourceText(QStringLiteral("段号")), sourceText(QStringLiteral("保存时间")),
                    sourceText(QStringLiteral("进程")),
                    sourceText(QStringLiteral("起始地址")), sourceText(QStringLiteral("读到 / 计划字节")), sourceText(QStringLiteral("是否完整"))});
                m_report->setPlaceholderText(sourceText(QStringLiteral("读取后显示读取计划、逐页诊断与校验值。")));
                retranslateDetails();
                updateActions();
            }

            SampleRequest m_sample; // 工具打开时冻结的原项目与采样。
            ks::ui::InlineProgressStrip* m_progress = nullptr; // 列段与读取的页内进度。
            QTableView* m_segments = nullptr; // 段列表，选中即读。
            QStandardItemModel* m_segmentModel = nullptr; // 段列表模型，第一列 UserRole 存段号。
            QLabel* m_summary = nullptr; // 本段读取摘要。
            QPushButton* m_details = nullptr; // 技术详情（JSON）折叠入口。
            QPushButton* m_list = nullptr; // 重新列出段。
            ks::ui::AsyncOperation* m_operation = nullptr; // 唯一异步控制器，析构先关闭。
            std::shared_ptr<const PayloadResult> m_result; // 上次成功核验的完整结果，草稿独立。
            QLabel* m_identity = nullptr; // 固定项目/sample身份。
            QGroupBox* m_section = nullptr; // 参数共享分区。
            QSpinBox* m_ordinal = nullptr; // 1..4096段号草稿。
            QCheckBox* m_subrange = nullptr; // 是否显式选取子范围。
            QLineEdit* m_base = nullptr; // 子范围地址草稿。
            QLineEdit* m_length = nullptr; // 子范围长度草稿。
            QLabel* m_ordinalLabel = nullptr; // 段号buddy标签。
            QLabel* m_baseLabel = nullptr; // 地址buddy标签。
            QLabel* m_lengthLabel = nullptr; // 长度buddy标签。
            QLabel* m_hint = nullptr; // 读取范围与来源说明。
            QLabel* m_status = nullptr; // 本次动作独立状态。
            CodeEditorWidget* m_report = nullptr; // 全文唯一来源，可搜索复制导出。
            QPushButton* m_read = nullptr; // 显式读取或重试。
            QPushButton* m_save = nullptr; // 完整原字节新文件导出。
            QPushButton* m_cancel = nullptr; // 取消只读任务。
            QPushButton* m_close = nullptr; // 关闭工具。
            bool m_exporting = false; // 已提交写事务不提供读取消入口。
        };
    }

    // 输入冻结目录行打开非模态参数窗，返回前不读取文件，也不改变工作台导航。
    void ShowArchivedMemoryPayloadDialog(QWidget* parent, const SampleRequest& sample)
    {
        auto* dialog = new PayloadDialog(parent, sample); // Qt关闭时释放，后台只带值资源。
        dialog->show();
    }
}
