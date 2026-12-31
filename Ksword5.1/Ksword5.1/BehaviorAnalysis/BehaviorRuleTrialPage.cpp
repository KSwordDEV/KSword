#include "BehaviorRuleTrialPage.h"
#include "../Framework.h"
#include "BehaviorRuleDraft.h"
#include "BehaviorRuleDraftJsonEdit.h"
#include "BehaviorRuleText.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/CodeEditorWidget.h"
#include "../UI/CodeTextEdit.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QComboBox>
#include <QDateTime>
#include <QDoubleSpinBox>
#include <QEvent>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QGroupBox>
#include <QLabel>
#include <QPointer>
#include <QPushButton>
#include <QSaveFile>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QStringDecoder>
#include <QTextCursor>
#include <QTextDocument>
#include <QTimer>
#include <QVBoxLayout>

#include <cmath>
#include <iterator>
#include <optional>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;
    namespace rule = Ksword::BehaviorAnalysis::Rules;
    namespace json = Ksword::Evidence;

    enum class Operation { Idle, Open, Save, Validate, Replay }; // 唯一进行中操作的类型。
    enum class FileError { None, FileAccess, Size, Utf8 }; // 文件错误种类。

    // 提交给线程池的冻结请求。
    struct Request
    {
        Operation operation = Operation::Idle; // 操作类型。
        QString path; // 打开或保存的文件。
        QString text; // 本次保存或检查的草稿快照。
        quint64 revision = 0; // 提交时的编辑代次。
    };

    // 文件操作回执。
    struct FileResult
    {
        FileError error = FileError::None; // 错误种类。
        QString detail; // 文件系统原始说明。
        QString text; // 打开成功时的文件内容。
    };

    // 规则类型选项：草稿 mode 值与中文说明。
    struct ModeOption
    {
        const char* value; // JSON 中的 mode 原值。
        const char16_t* label; // 表单显示的中文源文。
    };
    constexpr ModeOption kModes[] = {
        {"countAtLeast", u"至少出现 N 次"},
        {"countEqual", u"恰好出现 N 次"},
        {"sequence", u"按先后顺序出现"}
    };

    // 把规则引擎返回的 UTF-8 文本转为 QString。
    QString DisplayUtf8(std::string_view bytes)
    {
        return QString::fromUtf8(bytes.data(), static_cast<qsizetype>(bytes.size()));
    }

    // 线程池读取草稿：有界读取并严格校验 UTF-8；失败时界面保留原草稿。
    FileResult ReadDraft(const Request& request)
    {
        QFile file(request.path); // 用户选择的文件。
        if (!file.open(QIODevice::ReadOnly))
        {
            return {FileError::FileAccess, file.errorString(), {}};
        }
        const auto bytes = file.read(static_cast<qint64>(BehaviorRuleMaxBytes) + 1); // 有界读取。
        if (file.error() != QFileDevice::NoError)
        {
            return {FileError::FileAccess, file.errorString(), {}};
        }
        if (bytes.size() > static_cast<qsizetype>(BehaviorRuleMaxBytes))
        {
            return {FileError::Size, {}, {}};
        }
        QStringDecoder decoder(QStringDecoder::Utf8, QStringConverter::Flag::Stateless); // 严格解码。
        const QString text = decoder.decode(bytes);
        if (decoder.hasError())
        {
            return {FileError::Utf8, {}, {}};
        }
        return {FileError::None, {}, text};
    }

    // 线程池原子保存草稿；失败时保留目标文件原内容。
    FileResult SaveDraft(const Request& request)
    {
        const auto bytes = request.text.toUtf8(); // 要写入的 UTF-8。
        if (bytes.size() > static_cast<qsizetype>(BehaviorRuleMaxBytes))
        {
            return {FileError::Size, {}, {}};
        }
        QSaveFile file(request.path); // 原子写入。
        if (!file.open(QIODevice::WriteOnly) || file.write(bytes) != bytes.size() || !file.commit())
        {
            return {FileError::FileAccess, file.errorString(), {}};
        }
        return {};
    }

    // 可换行、可选中的纯文本标签。
    QLabel* WrappedLabel(QWidget* parent)
    {
        auto* label = new QLabel(parent); // 页面拥有的标签。
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        label->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        label->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        return label;
    }

    // 三值判断的界面文字。
    QString TruthText(rule::Truth truth)
    {
        switch (truth)
        {
        case rule::Truth::True: return sourceText(QStringLiteral("命中"));
        case rule::Truth::False: return sourceText(QStringLiteral("未命中"));
        default: return sourceText(QStringLiteral("未知"));
        }
    }

    // 生成可复制、可导出的检查结果；诊断码翻译成原因，原始码放在括号里。
    QString FormatCheck(const BehaviorRuleCheck& result)
    {
        QStringList lines; // 结果各行。
        if (!result.error.empty())
        {
            lines << sourceText(QStringLiteral("检查未通过：%1")).arg(RuleDraftErrorText(DisplayUtf8(result.error)));
            if (!result.pointer.empty())
            {
                lines << sourceText(QStringLiteral("位置：%1")).arg(DisplayUtf8(result.pointer));
            }
            if (result.offset)
            {
                lines << sourceText(QStringLiteral("文件第 %1 字节附近")).arg(qulonglong(*result.offset));
            }
            if (result.expressionLocation)
            {
                const auto& point = *result.expressionLocation; // 条件内的位置。
                lines << sourceText(QStringLiteral("条件第 %1 行第 %2 列")).arg(qulonglong(point.line)).arg(qulonglong(point.byteColumn));
            }
            return lines.join(QLatin1Char('\n'));
        }
        lines << sourceText(QStringLiteral("检查通过。规则 %1，示例事件 %2 条。"))
            .arg(DisplayUtf8(result.ruleId)).arg(qulonglong(result.eventCount));
        if (!result.replay)
        {
            return lines.join(QLatin1Char('\n'));
        }

        // 试运行汇总：触发次数及三种结果的数量。
        const auto& replay = *result.replay; // 试运行结果。
        if (replay.windows.empty())
        {
            lines << sourceText(QStringLiteral("没有触发判断：示例事件里没有符合 anchor 的事件。"));
        }
        else
        {
            qulonglong hits = 0; // 命中次数。
            qulonglong misses = 0; // 未命中次数。
            qulonglong unknown = 0; // 未知次数。
            for (const auto& window : replay.windows)
            {
                hits += window.truth == rule::Truth::True ? 1 : 0;
                misses += window.truth == rule::Truth::False ? 1 : 0;
                unknown += window.truth != rule::Truth::True && window.truth != rule::Truth::False ? 1 : 0;
            }
            lines << sourceText(QStringLiteral("触发判断 %1 次：命中 %2 次，未命中 %3 次，未知 %4 次。"))
                .arg(qulonglong(replay.windows.size())).arg(hits).arg(misses).arg(unknown);
        }
        if (replay.duplicateEvents)
        {
            lines << sourceText(QStringLiteral("合并了 %1 条重复事件。")).arg(qulonglong(replay.duplicateEvents));
        }
        const auto runIssues = ReplayIssueText(replay.issues); // 整次试运行的注意事项。
        if (!runIssues.isEmpty())
        {
            lines << sourceText(QStringLiteral("注意：%1")).arg(runIssues);
        }

        // 每次判断：结果、时间范围、注意事项与命中依据。
        for (const auto& window : replay.windows)
        {
            lines << QString();
            lines << sourceText(QStringLiteral("anchor 事件 %1：%2")).arg(qulonglong(window.anchorOrdinal)).arg(TruthText(window.truth));
            if (window.range)
            {
                lines << sourceText(QStringLiteral("时间范围：%1 – %2（单位 100 纳秒）"))
                    .arg(qulonglong(window.range->start100ns)).arg(qulonglong(window.range->end100ns));
            }
            const auto issues = ReplayIssueText(window.issues); // 这次判断的注意事项。
            if (!issues.isEmpty())
            {
                lines << sourceText(QStringLiteral("注意：%1")).arg(issues);
            }
            if (!window.stepOrdinals.empty())
            {
                QStringList steps; // 计入的 step 事件。
                for (const auto ordinal : window.stepOrdinals)
                {
                    steps << QString::number(qulonglong(ordinal));
                }
                lines << sourceText(QStringLiteral("计入的 step 事件：%1")).arg(steps.join(QStringLiteral(", ")));
            }
        }
        return lines.join(QLatin1Char('\n'));
    }

    // “规则试验”页：参数区放表单、写法说明和草稿编辑器，固定动作在下，结果在右。
    class BehaviorRuleTrialPage final : public QWidget
    {
    public:
        explicit BehaviorRuleTrialPage(QWidget* parent);
        ~BehaviorRuleTrialPage() override;

    protected:
        void changeEvent(QEvent* event) override; // 语言切换时重绘文字，保留草稿与结果。

    private:
        void retranslate(); // 刷新全部文字。
        void refreshState(); // 刷新按钮、身份与状态。
        void refreshReportIdentity(); // 刷新结果来源行。
        void open(); // 打开草稿文件。
        void save(); // 保存草稿文件。
        void check(Operation operation); // 检查或试运行。
        void applyFile(const Request& request, const FileResult& result); // 发布文件回执。
        QString currentDraftText() const; // 当前草稿全文。
        QString documentText() const; // 编辑器全文（段落分隔换成 \n），用于定位表单字段。
        QString fileStatus() const; // 最近一次文件操作的状态文字。
        void syncFormFromDraft(); // 从草稿读取规则类型、时间窗、阈值到表单。
        void applyFormToDraft(); // 把表单值写回草稿对应字段。
        bool applyEdit(const draft_json::TextEdit& edit); // 在编辑器中执行一处替换，保留撤销历史。

        ks::ui::ParameterWorkspace* m_workspace = nullptr; // 共享参数页骨架。
        ks::ui::AsyncOperation* m_worker = nullptr; // 唯一进行中任务。
        CodeTextEdit* m_draft = nullptr; // 草稿编辑器。
        CodeEditorWidget* m_report = nullptr; // 只读结果。
        QLabel* m_title = nullptr; // 页标题。
        QLabel* m_purpose = nullptr; // 一句话用途。
        QLabel* m_draftIdentity = nullptr; // 草稿文件与保存状态。
        QLabel* m_help = nullptr; // 写法说明正文。
        QGroupBox* m_formGroup = nullptr; // 规则设置分区。
        QGroupBox* m_helpGroup = nullptr; // 写法说明折叠分区。
        QComboBox* m_mode = nullptr; // 规则类型。
        QDoubleSpinBox* m_window = nullptr; // 时间窗（秒）。
        QSpinBox* m_threshold = nullptr; // 阈值。
        ks::ui::ParameterFieldRow* m_modeRow = nullptr; // 规则类型行。
        ks::ui::ParameterFieldRow* m_windowRow = nullptr; // 时间窗行。
        ks::ui::ParameterFieldRow* m_thresholdRow = nullptr; // 阈值行。
        QTimer* m_syncTimer = nullptr; // 草稿编辑后延迟同步表单。
        QLabel* m_progress = nullptr; // 操作状态。
        QLabel* m_reportIdentity = nullptr; // 结果来源。
        QPushButton* m_open = nullptr; // 打开（图标）。
        QPushButton* m_save = nullptr; // 保存（图标）。
        QPushButton* m_validate = nullptr; // 检查规则。
        QPushButton* m_replay = nullptr; // 试运行（主动作）。
        Operation m_operation = Operation::Idle; // 进行中的操作。
        Operation m_lastFileOperation = Operation::Idle; // 最近完成的文件操作。
        Operation m_reportOperation = Operation::Idle; // 最近结果对应的操作。
        bool m_workerFailed = false; // 后台异常。
        bool m_formValid = false; // 表单是否与草稿同步。
        bool m_applyingForm = false; // 正在把表单写回草稿，避免回环。
        FileResult m_fileResult; // 最近文件回执。
        QString m_path; // 草稿绑定的文件。
        QString m_unmodifiedText; // 未编辑时的原文。
        QString m_requestPath; // 最近一次打开/保存的路径。
        QString m_reportPath; // 结果对应的草稿路径。
        QDateTime m_reportAt; // 结果时间。
        quint64 m_revision = 0; // 草稿编辑代次。
        quint64 m_reportRevision = 0; // 结果对应的代次。
        std::optional<BehaviorRuleCheck> m_result; // 最近结果。
    };

    // 构造：参数区为固定表单 + 折叠说明 + 编辑器，结果区显示上次结果。
    BehaviorRuleTrialPage::BehaviorRuleTrialPage(QWidget* parent) : QWidget(parent)
    {
        setObjectName(QStringLiteral("ks_behavior_rule_trial"));
        auto* root = new QVBoxLayout(this); // 无重复留白的页根。
        root->setContentsMargins(0, 0, 0, 0);
        m_workspace = new ks::ui::ParameterWorkspace(this);
        m_workspace->useWideParameterLayout(55);
        root->addWidget(m_workspace);

        // 1) 固定页头：标题、用途、草稿身份和规则设置表单。
        auto* header = m_workspace->parameterHeader(); // 正文上方固定区。
        auto* headerOwner = header->parentWidget(); // 页头宿主。
        m_title = WrappedLabel(headerOwner);
        auto titleFont = m_title->font(); // 只加粗标题。
        titleFont.setBold(true);
        m_title->setFont(titleFont);
        m_purpose = WrappedLabel(headerOwner);
        ks::ui::StyleParameterSecondaryText(m_purpose);
        m_draftIdentity = WrappedLabel(headerOwner);
        header->addWidget(m_title);
        header->addWidget(m_purpose);
        header->addWidget(m_draftIdentity);
        m_formGroup = new QGroupBox(QStringLiteral("规则设置"), headerOwner); // 分区标题由界面语言自动翻译。
        auto* formLayout = new QVBoxLayout(m_formGroup); // 分区内布局。
        auto* form = new ks::ui::ParameterForm(m_formGroup);
        formLayout->addWidget(form);
        m_mode = new QComboBox(form);
        for (const auto& option : kModes)
        {
            m_mode->addItem(QString(), QString::fromLatin1(option.value));
        }
        m_window = new QDoubleSpinBox(form);
        m_window->setDecimals(3);
        m_window->setRange(0.0, static_cast<double>(rule::MaxWindow100ns) / 10000000.0);
        m_threshold = new QSpinBox(form);
        m_threshold->setRange(0, 1000000);
        m_modeRow = form->addField(QStringLiteral("规则类型"), m_mode);
        m_windowRow = form->addField(QStringLiteral("时间窗（秒）"), m_window, QStringLiteral("每次 anchor 出现时，回看这段时间内的 step 事件"));
        m_thresholdRow = form->addField(QStringLiteral("次数 N"), m_threshold);
        ks::ui::StyleParameterSection(m_formGroup);
        header->addWidget(m_formGroup);

        // 2) 正文视口：折叠的写法说明 + 草稿编辑器（编辑器自带滚动）。
        auto* viewport = new QWidget(m_workspace); // 参数正文视口。
        auto* editorLayout = new QVBoxLayout(viewport); // 说明在上、编辑器占满剩余高度。
        editorLayout->setContentsMargins(0, 0, 0, 0);
        // 折叠前写好标题：折叠后标题交给折叠按钮显示和翻译。
        m_helpGroup = new QGroupBox(QStringLiteral("写法说明"), viewport);
        auto* helpLayout = new QVBoxLayout(m_helpGroup); // 说明正文布局。
        m_help = WrappedLabel(m_helpGroup);
        helpLayout->addWidget(m_help);
        editorLayout->addWidget(ks::ui::FoldParameterSection(m_helpGroup, false));
        m_draft = new CodeTextEdit(viewport);
        m_draft->setObjectName(QStringLiteral("ks_behavior_rule_editor"));
        m_draft->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::Json);
        m_draft->setLineWrapMode(QPlainTextEdit::WidgetWidth);
        m_draft->setTabChangesFocus(true);
        m_draft->setMinimumSize(0, 0);
        m_unmodifiedText = DisplayUtf8(BehaviorRuleExample());
        m_draft->setPlainText(m_unmodifiedText);
        editorLayout->addWidget(m_draft, 1);
        m_workspace->setParameterViewport(viewport);

        // 3) 固定动作：打开/保存用图标，检查与试运行保留文字。
        auto* actions = m_workspace->actions(); // 固定底栏。
        auto* actionOwner = actions->parentWidget(); // 按钮宿主。
        m_open = new QPushButton(actionOwner);
        m_save = new QPushButton(actionOwner);
        m_validate = new QPushButton(actionOwner);
        m_replay = new QPushButton(actionOwner);
        m_replay->setObjectName(QStringLiteral("ks_behavior_rule_trial_run"));
        KswordTheme::ApplyStandardIconButtonMetrics(m_open);
        KswordTheme::ApplyStandardIconButtonMetrics(m_save);
        ks::ui::SetThemeButtonIcon(m_open, QIcon(QStringLiteral(":/Icon/process_open_folder.svg")));
        ks::ui::SetThemeButtonIcon(m_save, QIcon(QStringLiteral(":/Icon/disk_save.svg")));
        ks::ui::ApplyFlatButtonTheme(m_replay, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        auto* actionPanel = new QWidget(actionOwner); // 窄窗换行宿主。
        auto* actionFlow = new ks::ui::FlowLayout(actionPanel, 0, 8, 6);
        for (auto* button : {m_open, m_save, m_validate, m_replay})
        {
            actionFlow->addWidget(button);
        }
        actions->addWidget(actionPanel, 1);
        ks::ui::NormalizeToolbarLayout(actionFlow);

        // 4) 结果区：来源行、结果文本、状态行；首次结果前显示空态说明。
        auto* results = m_workspace->results(); // 结果布局。
        auto* resultOwner = results->parentWidget(); // 结果宿主。
        m_progress = WrappedLabel(resultOwner);
        m_reportIdentity = WrappedLabel(resultOwner);
        m_report = new CodeEditorWidget(resultOwner);
        m_report->setObjectName(QStringLiteral("ks_behavior_rule_receipt"));
        m_report->setReadOnly(true);
        m_report->setReadOnlyExportEnabled(true);
        m_report->setWordWrapEnabled(true);
        m_report->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Ignored);
        results->addWidget(m_reportIdentity);
        results->addWidget(m_report, 1);
        results->addWidget(m_progress);
        m_workspace->setResultsPlaceholder(QStringLiteral("写好规则后点“检查规则”或“试运行”，结果显示在这里。"));
        m_workspace->finish();

        // 5) 信号：编辑代次、表单双向同步、按钮动作。
        m_syncTimer = new QTimer(this);
        m_syncTimer->setSingleShot(true);
        m_syncTimer->setInterval(250);
        m_worker = new ks::ui::AsyncOperation(this);
        m_worker->setStateChangedCallback([this]() { refreshState(); });
        connect(m_draft, &QPlainTextEdit::textChanged, this, [this]()
        {
            ++m_revision;
            refreshReportIdentity();
            if (!m_applyingForm)
            {
                m_syncTimer->start();
            }
        });
        connect(m_syncTimer, &QTimer::timeout, this, [this]() { syncFormFromDraft(); });
        connect(m_draft->document(), &QTextDocument::modificationChanged, this, [this]() { refreshState(); });
        connect(m_mode, &QComboBox::currentIndexChanged, this, [this]() { applyFormToDraft(); });
        connect(m_window, &QDoubleSpinBox::valueChanged, this, [this]() { applyFormToDraft(); });
        connect(m_threshold, &QSpinBox::valueChanged, this, [this]() { applyFormToDraft(); });
        connect(m_open, &QPushButton::clicked, this, [this]() { open(); });
        connect(m_save, &QPushButton::clicked, this, [this]() { save(); });
        connect(m_validate, &QPushButton::clicked, this, [this]() { check(Operation::Validate); });
        connect(m_replay, &QPushButton::clicked, this, [this]() { check(Operation::Replay); });
        retranslate();
        syncFormFromDraft();
    }

    // 析构：先关闭异步投递，再由 Qt 清理控件。
    BehaviorRuleTrialPage::~BehaviorRuleTrialPage()
    {
        m_worker->close();
    }

    // 语言切换只重绘文字。
    void BehaviorRuleTrialPage::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event->type() == QEvent::LanguageChange && m_worker)
        {
            retranslate();
        }
    }

    // 全部文字；写法说明分行翻译，JSON 关键字保持原样。
    void BehaviorRuleTrialPage::retranslate()
    {
        m_title->setText(sourceText(QStringLiteral("规则试验")));
        m_purpose->setText(sourceText(QStringLiteral("写一条规则并用示例事件试运行，结果只在本页显示，不会写入正式规则。")));
        for (int index = 0; index < m_mode->count() && index < static_cast<int>(std::size(kModes)); ++index)
        {
            m_mode->setItemText(index, sourceText(QString::fromUtf16(kModes[index].label)));
        }
        m_draft->setAccessibleName(m_title->text());
        m_validate->setText(sourceText(QStringLiteral("检查规则")));
        m_replay->setText(sourceText(QStringLiteral("试运行")));
        m_report->setAccessibleName(sourceText(QStringLiteral("试验结果")));

        // 写法说明：可用字段来自规则准备器的真实字段表。
        QStringList fields; // 可用字段及类型。
        for (const auto& [id, type] : BehaviorRuleFields())
        {
            fields << DisplayUtf8(id) + QStringLiteral(" (") +
                (type == rule::FieldType::U64 ? QStringLiteral("u64") : QStringLiteral("text")) + QLatin1Char(')');
        }
        const QStringList guide{ // 写法说明各行。
            sourceText(QStringLiteral("规则由 step（要统计的事件）和 anchor（触发判断的事件）组成。每遇到一个 anchor，就回看时间窗内的 step。")),
            sourceText(QStringLiteral("规则类型、时间窗和次数可以在上方表单里改，草稿会同步更新。")),
            sourceText(QStringLiteral("predicate 可以写 true/false、字段测试对象，或表达式字符串，如 source.headerPid == 42u64。")),
            sourceText(QStringLiteral("字段测试的运算符：eq、ne、lt、le、gt、ge、contains、startsWith、endsWith、isNull、isComplete。")),
            sourceText(QStringLiteral("可用字段：%1")).arg(fields.join(QStringLiteral(", "))),
            sourceText(QStringLiteral("表达式支持括号、&&、||、! 和比较；要用数值运算时把 expressionProfile 设为 predicate-expr-v3。")),
            sourceText(QStringLiteral("位运算参与比较时要加括号，如 (source.headerPid & 0xffu64) == 42u64。")),
            sourceText(QStringLiteral("v3 还支持“条件 ? 值1 : 值2”，两个分支的类型要一致。")),
            sourceText(QStringLiteral("数值写成带引号的十进制，如 “42”。缺失的字段按未知处理，不当作 0。")),
            sourceText(QStringLiteral("replay 里写示例事件：ordinal、time100ns（单位 100 纳秒）、eventType、phase、fields。")),
            sourceText(QStringLiteral("示例事件无法证明真实采集是否完整，缺少数据的判断显示为未知。"))
        };
        m_help->setText(guide.join(QLatin1Char('\n')));
        m_draft->setAccessibleDescription(m_purpose->text());
        if (m_result)
        {
            m_report->setRawText(FormatCheck(*m_result));
        }
        refreshState();
        refreshReportIdentity();
    }

    // 按钮可用性、草稿身份与状态行；打开文件期间锁定草稿。
    void BehaviorRuleTrialPage::refreshState()
    {
        const bool busy = m_worker->isBusy(); // 是否有任务进行中。
        const bool dirty = m_draft->document()->isModified(); // 草稿是否有未保存修改。
        m_draft->setReadOnly(busy && m_operation == Operation::Open);
        const auto fileName = QFileInfo(m_path).fileName(); // 草稿文件名。
        m_draftIdentity->setText(m_path.isEmpty() ? sourceText(QStringLiteral("未保存的试验草稿"))
            : dirty ? sourceText(QStringLiteral("%1（有未保存的修改）")).arg(fileName) : fileName);
        m_draftIdentity->setToolTip(m_path);
        m_open->setAccessibleName(sourceText(QStringLiteral("打开试验草稿")));
        m_save->setAccessibleName(sourceText(QStringLiteral("保存试验草稿")));
        const auto busyTip = sourceText(QStringLiteral("请等待当前操作完成")); // 进行中的统一提示。
        for (auto* button : {m_open, m_save, m_validate, m_replay})
        {
            button->setEnabled(!busy);
        }
        m_open->setToolTip(busy ? busyTip : sourceText(QStringLiteral("打开已保存的试验草稿，会替换当前草稿")));
        m_save->setToolTip(busy ? busyTip : sourceText(QStringLiteral("把草稿保存到文件，不影响正式规则")));
        m_validate->setToolTip(busy ? busyTip : sourceText(QStringLiteral("检查规则写法和字段类型，不运行示例事件")));
        m_replay->setToolTip(busy ? busyTip : sourceText(QStringLiteral("检查后用草稿里的示例事件运行规则")));
        const auto busyText = m_operation == Operation::Open ? sourceText(QStringLiteral("正在打开草稿…"))
            : m_operation == Operation::Save ? sourceText(QStringLiteral("正在保存草稿…"))
            : sourceText(QStringLiteral("正在检查规则…")); // 进行中的状态。
        const auto status = busy ? busyText
            : m_workerFailed ? sourceText(QStringLiteral("操作出错，草稿已保留，请重试。")) : fileStatus(); // 状态行文字。
        m_progress->setVisible(!status.isEmpty());
        m_progress->setText(status);
        ks::ui::ApplyStatusRole(m_progress, busy ? ks::ui::StatusRole::Info
            : m_workerFailed || m_fileResult.error != FileError::None ? ks::ui::StatusRole::Error
            : ks::ui::StatusRole::Success);
    }

    // 结果来源行：操作、时间和草稿文件；草稿改过后提示结果已过期。
    void BehaviorRuleTrialPage::refreshReportIdentity()
    {
        if (!m_result)
        {
            m_reportIdentity->setText(sourceText(QStringLiteral("尚未检查或试运行")));
            return;
        }
        const auto action = m_reportOperation == Operation::Replay ? m_replay->text() : m_validate->text(); // 结果类型。
        const auto origin = m_reportPath.isEmpty() ? sourceText(QStringLiteral("未保存的草稿"))
            : QFileInfo(m_reportPath).fileName(); // 草稿来源。
        auto text = sourceText(QStringLiteral("%1 · %2 · %3")).arg(action,
            m_reportAt.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")), origin); // 来源行。
        if (m_reportRevision != m_revision || m_reportPath != m_path)
        {
            text += QLatin1Char('\n') + sourceText(QStringLiteral("草稿已修改，下面是上次的结果。"));
        }
        if (m_reportIdentity->text() != text)
        {
            m_reportIdentity->setText(text);
        }
        m_reportIdentity->setToolTip(m_reportPath);
    }

    // 打开：未保存修改需确认，按钮写动作本身。
    void BehaviorRuleTrialPage::open()
    {
        if (m_worker->isBusy())
        {
            return;
        }
        const QPointer<BehaviorRuleTrialPage> alive(this); // 文件选择器的嵌套事件循环保护。
        const auto path = QFileDialog::getOpenFileName(this, m_open->accessibleName(), m_path,
            sourceText(QStringLiteral("规则试验草稿 (*.aarules.json *.json);;所有文件 (*)"))); // 用户选择。
        if (!alive || path.isEmpty())
        {
            return;
        }
        if (m_draft->document()->isModified() &&
            AskRuleChoice(this, m_open->accessibleName(),
                sourceText(QStringLiteral("当前草稿有未保存的修改，打开文件会替换它。")),
                sourceText(QStringLiteral("替换后无法撤销。")), {sourceText(QStringLiteral("替换草稿"))}) != 0)
        {
            return;
        }
        if (!alive)
        {
            return;
        }
        const Request request{Operation::Open, QFileInfo(path).absoluteFilePath(), {}, m_revision}; // 冻结请求。
        m_operation = request.operation;
        m_workerFailed = false;
        m_worker->submit<Request, FileResult>(request,
            [](const Request& input, const ks::ui::AsyncOperationToken&)
            {
                return ReadDraft(input);
            },
            [this, request](const FileResult& result, std::uint64_t)
            {
                applyFile(request, result);
                return true;
            },
            [this](std::exception_ptr) { m_workerFailed = true; });
    }

    // 保存：首次保存选择路径；保存期间仍可继续编辑。
    void BehaviorRuleTrialPage::save()
    {
        if (m_worker->isBusy())
        {
            return;
        }
        auto path = m_path; // 已绑定的路径。
        const QPointer<BehaviorRuleTrialPage> alive(this); // 文件选择器保护。
        if (path.isEmpty())
        {
            path = QFileDialog::getSaveFileName(this, m_save->accessibleName(), QStringLiteral("rule.aarules.json"),
                sourceText(QStringLiteral("规则试验草稿 (*.aarules.json *.json);;所有文件 (*)")));
        }
        if (!alive || path.isEmpty())
        {
            return;
        }
        const Request request{Operation::Save, QFileInfo(path).absoluteFilePath(), currentDraftText(), m_revision}; // 冻结快照。
        m_operation = request.operation;
        m_workerFailed = false;
        m_worker->submitTransaction<Request, FileResult>(request, SaveDraft,
            [this, request](const FileResult& result, std::uint64_t)
            {
                applyFile(request, result);
                return true;
            },
            [this](std::exception_ptr) { m_workerFailed = true; });
    }

    // 检查或试运行：后台调用正式规则引擎，只读取草稿里的示例事件。
    void BehaviorRuleTrialPage::check(Operation operation)
    {
        if (m_worker->isBusy())
        {
            return;
        }
        const Request request{operation, m_path, currentDraftText(), m_revision}; // 冻结草稿。
        m_operation = operation;
        m_lastFileOperation = Operation::Idle;
        m_fileResult = {};
        m_workerFailed = false;
        m_worker->submit<Request, BehaviorRuleCheck>(request,
            [](const Request& input, const ks::ui::AsyncOperationToken&)
            {
                const auto bytes = input.text.toUtf8(); // 规则解析器需要 UTF-8。
                return CheckBehaviorRuleDraft({bytes.constData(), static_cast<std::size_t>(bytes.size())},
                    input.operation == Operation::Replay);
            },
            [this, request](const BehaviorRuleCheck& result, std::uint64_t)
            {
                m_result = result;
                m_reportRevision = request.revision;
                m_reportOperation = request.operation;
                m_reportPath = request.path;
                m_reportAt = QDateTime::currentDateTime();
                m_report->setRawText(FormatCheck(result));
                m_workspace->setResultsReady(true);
                refreshReportIdentity();
                return true;
            },
            [this](std::exception_ptr) { m_workerFailed = true; });
    }

    // 发布文件回执：失败时草稿、路径和结果都保留。
    void BehaviorRuleTrialPage::applyFile(const Request& request, const FileResult& result)
    {
        m_lastFileOperation = request.operation;
        m_requestPath = request.path;
        m_fileResult = {result.error, result.detail, {}};
        if (result.error != FileError::None)
        {
            return;
        }
        m_path = request.path;
        if (request.operation == Operation::Open)
        {
            m_unmodifiedText = result.text;
            m_draft->setPlainText(result.text);
            m_draft->document()->setModified(false);
            syncFormFromDraft();
        }
        else
        {
            m_unmodifiedText = request.text;
            // 保存期间又编辑过时保留未保存标记。
            m_draft->document()->setModified(m_revision != request.revision);
        }
        refreshReportIdentity();
    }

    // 草稿全文：未编辑时沿用原文换行，编辑后保留不换行空格。
    QString BehaviorRuleTrialPage::currentDraftText() const
    {
        if (!m_draft->document()->isModified())
        {
            return m_unmodifiedText;
        }
        return documentText();
    }

    // 编辑器全文：与 QTextCursor 位置一一对应。
    QString BehaviorRuleTrialPage::documentText() const
    {
        auto text = m_draft->document()->toRawText(); // 原始文档文本。
        text.replace(QChar::ParagraphSeparator, QLatin1Char('\n'));
        return text;
    }

    // 文件操作状态：成功写文件名，失败写原因。
    QString BehaviorRuleTrialPage::fileStatus() const
    {
        if (m_lastFileOperation == Operation::Idle)
        {
            return {};
        }
        const auto fileName = QFileInfo(m_requestPath).fileName(); // 目标文件名。
        if (m_fileResult.error == FileError::None)
        {
            return (m_lastFileOperation == Operation::Open ? sourceText(QStringLiteral("已打开 %1"))
                : sourceText(QStringLiteral("已保存到 %1"))).arg(fileName);
        }
        QString reason; // 失败原因。
        switch (m_fileResult.error)
        {
        case FileError::Size: reason = sourceText(QStringLiteral("草稿超过 256 KiB。")); break;
        case FileError::Utf8: reason = sourceText(QStringLiteral("文件不是 UTF-8 编码，转为 UTF-8 后重试。")); break;
        case FileError::FileAccess: reason = m_fileResult.detail; break;
        default: break;
        }
        return (m_lastFileOperation == Operation::Open ? sourceText(QStringLiteral("无法打开 %1：%2"))
            : sourceText(QStringLiteral("无法保存到 %1：%2"))).arg(fileName, reason);
    }

    // 从草稿读取三个字段到表单；JSON 无法解析时禁用表单并写明原因。
    void BehaviorRuleTrialPage::syncFormFromDraft()
    {
        const auto bytes = documentText().toUtf8(); // 当前草稿 UTF-8。
        const auto parsed = json::ParseJson({bytes.constData(), static_cast<std::size_t>(bytes.size())}); // 解析结果。
        const auto readText = [&parsed](std::string_view key) -> std::optional<QString>
        {
            std::string value; // 成员原值。
            const auto* field = parsed.value.find(key); // 顶层成员。
            if (!field || !field->tryGetString(value))
            {
                return std::nullopt;
            }
            return QString::fromStdString(value);
        };
        const auto mode = parsed.ok() ? readText("mode") : std::nullopt; // 规则类型原值。
        const int modeIndex = mode ? m_mode->findData(*mode) : -1; // 对应选项。
        m_formValid = parsed.ok() && modeIndex >= 0;
        const QSignalBlocker blockMode(m_mode);
        const QSignalBlocker blockWindow(m_window);
        const QSignalBlocker blockThreshold(m_threshold);
        if (m_formValid)
        {
            m_mode->setCurrentIndex(modeIndex);
            bool ok = false; // 数值是否可解析。
            const auto window = readText("window100ns").value_or(QString()).toULongLong(&ok); // 时间窗（100ns）。
            if (ok)
            {
                m_window->setValue(static_cast<double>(window) / 10000000.0);
            }
            const auto threshold = readText("threshold").value_or(QString()).toLongLong(&ok); // 阈值。
            if (ok && threshold >= 0 && threshold <= m_threshold->maximum())
            {
                m_threshold->setValue(static_cast<int>(threshold));
            }
        }
        const bool sequence = m_mode->currentData().toString() == QStringLiteral("sequence"); // 顺序类型不用阈值。
        m_mode->setEnabled(m_formValid);
        m_window->setEnabled(m_formValid);
        m_threshold->setEnabled(m_formValid && !sequence);
        m_modeRow->setValidationMessage(!parsed.ok() ? QStringLiteral("草稿 JSON 有语法错误，修正后才能用表单修改")
            : !m_formValid ? QStringLiteral("草稿里的规则类型无法识别，可在下方草稿中修改") : QString());
        m_thresholdRow->setHelpText(sequence ? QStringLiteral("“按先后顺序出现”不使用次数") : QString());
        m_threshold->setToolTip(sequence ? sourceText(QStringLiteral("“按先后顺序出现”不使用次数")) : QString());
    }

    // 把表单值写回草稿：只改对应字段的值，顺序类型删除阈值。
    void BehaviorRuleTrialPage::applyFormToDraft()
    {
        if (!m_formValid || m_draft->isReadOnly())
        {
            return;
        }
        const auto mode = m_mode->currentData().toString(); // 选中的规则类型。
        const auto window = static_cast<qulonglong>(std::llround(m_window->value() * 10000000.0)); // 时间窗（100ns）。
        m_applyingForm = true;
        bool ok = applyEdit(draft_json::SetStringMember(documentText(), QStringLiteral("mode"), mode));
        ok = ok && applyEdit(draft_json::SetStringMember(documentText(), QStringLiteral("window100ns"),
            QString::number(window), QStringLiteral("mode")));
        if (mode == QStringLiteral("sequence"))
        {
            ok = ok && applyEdit(draft_json::RemoveMember(documentText(), QStringLiteral("threshold")));
        }
        else
        {
            ok = ok && applyEdit(draft_json::SetStringMember(documentText(), QStringLiteral("threshold"),
                QString::number(m_threshold->value()), QStringLiteral("window100ns")));
        }
        m_applyingForm = false;
        syncFormFromDraft();
        if (!ok)
        {
            m_modeRow->setValidationMessage(QStringLiteral("无法定位草稿中的字段，请直接在草稿里修改"));
        }
    }

    // 执行一处替换：放进一个撤销步骤，保留其余排版。
    bool BehaviorRuleTrialPage::applyEdit(const draft_json::TextEdit& edit)
    {
        if (!edit.valid)
        {
            return false;
        }
        if (edit.length == 0 && edit.replacement.isEmpty())
        {
            return true; // 没有变化。
        }
        QTextCursor cursor(m_draft->document()); // 编辑光标。
        cursor.beginEditBlock();
        cursor.setPosition(static_cast<int>(edit.begin));
        cursor.setPosition(static_cast<int>(edit.begin + edit.length), QTextCursor::KeepAnchor);
        cursor.insertText(edit.replacement);
        cursor.endEditBlock();
        return true;
    }
}

// 工厂：页面所有权交给 parent。
QWidget* CreateBehaviorRuleTrialPage(QWidget* parent)
{
    return new BehaviorRuleTrialPage(parent);
}
}
