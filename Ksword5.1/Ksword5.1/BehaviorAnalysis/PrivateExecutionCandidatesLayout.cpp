#include "../Framework.h"
#include "PrivateExecutionCandidatesPane.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/FlowLayout.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ResultTableHost.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/TablePresentation.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QFormLayout>
#include <QGroupBox>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QStandardItemModel>
#include <QTableView>
#include <QVBoxLayout>

namespace ks::behavior_analysis
{
    // 输入父控件、稳定ID及说明，返回共享主题文字动作；复杂范围动作保留明确文字。
    static QPushButton* CandidateAction(QWidget* parent, const char* id, const QString& title, const QString& hint)
    {
        auto* button = new QPushButton(ks::i18n::sourceText(title), parent); // 初始正文沿用原文，图标动作仍允许空标题。
        button->setObjectName(QString::fromLatin1(id));
        auto& language = ks::i18n::LanguageManager::instance(); // 原有tooltip绑定保留，正文由运行时翻译热更新。
        language.bindToolTip(button, {}, hint);
        return button;
    }

    // 输入父分区，返回自然高度、纯文本、可换行的状态标签；长ID不撑宽参数栏。
    static QLabel* CandidateLabel(QWidget* parent)
    {
        auto* label = new QLabel(parent); // 仅展示纯值，不把归档字符串解释成HTML。
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        label->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        return label;
    }

    // 与原NativeSessionApiPane/PrivateExecutionRangePane相同：参数正文内只建共享分区。
    void PrivateExecutionCandidatesPane::BuildLayout()
    {
        auto& language = ks::i18n::LanguageManager::instance(); // 固定文案使用统一双语绑定。
        auto* root = new QVBoxLayout(this); // 页根四边留白由原ParameterWorkspace唯一负责。
        root->setContentsMargins(0, 0, 0, 0);
        root->setSpacing(8);
        setObjectName(QStringLiteral("behavior_analysis_private_candidates"));
        auto* section = new QGroupBox(this); // 参数→查询结果→选中范围按流程自然排列。
        section->setTitle(ks::i18n::sourceText(QStringLiteral("从 API 记录选执行范围")));
        auto* body = new QVBoxLayout(section); // 分区外观/内边距由StyleParameterSection管理。
        auto* form = new QFormLayout;
        ks::ui::StyleSecondaryForm(form, 100);
        m_through = new QSpinBox(section);
        m_through->setObjectName(QStringLiteral("private_candidates_through"));
        m_through->setRange(1, 128);
        m_through->setValue(1);
        m_through->setMaximumWidth(180);
        m_through->setToolTip(ks::i18n::sourceText(QStringLiteral("从第 1 段读到这里；段越多结果越全，读取越慢。")));
        auto* label = new QLabel(section); // 截止段是显式扫描范围，不表示当前最新完整尾部。
        label->setBuddy(m_through);
        label->setText(ks::i18n::sourceText(QStringLiteral("读到第几段（1–128）")));
        form->addRow(label, m_through);
        body->addLayout(form);

        auto* queries = new QWidget(section); // 查询动作可换行，窄栏不裁切文字。
        auto* queryFlow = new ks::ui::FlowLayout(queries, 0, 8, 8);
        m_read = CandidateAction(queries, "private_candidates_read", {},
            QStringLiteral("按所填段数读取第一页候选；读取失败时保留已显示的结果。"));
        m_read->setAccessibleName(ks::i18n::sourceText(QStringLiteral("读取候选")));
        KswordTheme::ApplyStandardIconButtonMetrics(m_read);
        ks::ui::SetThemeButtonIcon(m_read, QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
        m_next = CandidateAction(queries, "private_candidates_next", QStringLiteral("下一页"),
            QStringLiteral("沿用已显示结果的读取范围，读取下一页（每页最多 8 条）。"));
        queryFlow->addWidget(m_read);
        queryFlow->addWidget(m_next);
        ks::ui::NormalizeToolbarLayout(queryFlow);
        body->addWidget(queries);

        // 结果（状态、来源、候选表）放进独立容器：宿主可移到结果区，未移动时仍显示在本分区里。
        m_resultsBox = new QWidget(section);
        m_resultsBox->setObjectName(QStringLiteral("behavior_analysis_private_candidates_results"));
        auto* resultsLayout = new QVBoxLayout(m_resultsBox);
        resultsLayout->setContentsMargins(0, 0, 0, 0);
        resultsLayout->setSpacing(6);
        m_status = CandidateLabel(m_resultsBox);
        m_source = CandidateLabel(m_resultsBox);
        resultsLayout->addWidget(m_status);
        resultsLayout->addWidget(m_source);
        body->addWidget(m_resultsBox);

        // 三列只呈现原调用/坐标、实际范围和候选状态；强实例及原包字段放入折叠详情。
        m_table = new ks::ui::TableActionTableView(m_resultsBox);
        m_table->setObjectName(QStringLiteral("private_candidates_rows"));
        m_model = new QStandardItemModel(0, 3, m_table);
        m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_table->setSelectionMode(QAbstractItemView::SingleSelection);
        m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_table->setWordWrap(false);
        m_table->verticalHeader()->hide();
        ks::ui::ResultTableCapabilities capabilities; // 候选表在结果区使用紧凑操作条（复制、导出）。
        capabilities.actionBar = ks::ui::TableActionBarMode::Compact;
        capabilities.headerClickSorting = false;
        ks::ui::ResultTableHost::ensure(m_table)->bindModel(m_model,
            {{0, QStringLiteral("call")}, {1, QStringLiteral("actual")}, {2, QStringLiteral("state")}}, capabilities);
        ks::ui::ApplyTablePresentation(m_table);
        m_table->setColumnWidth(0, 180);
        m_table->setColumnWidth(1, 205);
        m_table->setColumnWidth(2, 205);
        m_table->setToolTip(ks::i18n::sourceText(QStringLiteral("双击一行把它的整段范围填入下方“追加监视的执行范围”。")));
        m_table->setContextMenuPolicy(Qt::CustomContextMenu); // 右键：填入范围、内存工作台查看、复制。
        resultsLayout->addWidget(m_table);

        auto* rangeForm = new QFormLayout; // 需要同时看到候选与明确子范围，不因选行覆盖旧草稿。
        ks::ui::StyleSecondaryForm(rangeForm, 100);
        m_address = new QLineEdit(section);
        m_address->setObjectName(QStringLiteral("private_candidates_address"));
        m_address->setMaxLength(20);
        language.bindPlaceholder(m_address, {}, QStringLiteral("十六进制，可带 0x"));
        auto* addressLabel = new QLabel(section);
        addressLabel->setText(ks::i18n::sourceText(QStringLiteral("起始地址")));
        addressLabel->setBuddy(m_address);
        rangeForm->addRow(addressLabel, m_address);
        m_pages = new QLineEdit(section); // NX页数使用完整十进制输入，沿用标准主题。
        m_pages->setObjectName(QStringLiteral("private_candidates_pages"));
        m_pages->setText(QStringLiteral("1"));
        m_pages->setMaximumWidth(180);
        auto* pagesLabel = new QLabel(section); // 长度明确以4KiB整页表达。
        pagesLabel->setText(ks::i18n::sourceText(QStringLiteral("页数（每页 4 KB）")));
        pagesLabel->setBuddy(m_pages);
        rangeForm->addRow(pagesLabel, m_pages);
        body->addLayout(rangeForm);
        auto* drafts = new QWidget(section);
        auto* draftFlow = new ks::ui::FlowLayout(drafts, 0, 8, 8);
        m_load = CandidateAction(drafts, "private_candidates_load", QStringLiteral("填入候选整段"),
            QStringLiteral("把选中候选的整段范围填到上面；不裁剪也不扩大。"));
        m_prepare = CandidateAction(drafts, "private_candidates_prepare", QStringLiteral("填入追加范围"),
            QStringLiteral("把上面的范围交给“追加监视的执行范围”；仍需在那里点追加。"));
        draftFlow->addWidget(m_load);
        draftFlow->addWidget(m_prepare);
        ks::ui::NormalizeToolbarLayout(draftFlow);
        body->addWidget(drafts);
        m_draftSource = CandidateLabel(section);
        m_eligibility = CandidateLabel(section);
        body->addWidget(m_draftSource);
        body->addWidget(m_eligibility);
        ks::ui::StyleParameterSection(section);
        root->addWidget(section);

        auto* details = new QGroupBox(this); // 完整原包字段默认折叠，不在参数区展开大型详情。
        // 折叠入口读取现有组标题，须在交给共享框架前写入真实正文。
        details->setTitle(ks::i18n::sourceText(QStringLiteral("候选详情")));
        auto* detailBody = new QVBoxLayout(details);
        m_fields = new ks::ui::StructuredFieldView(details);
        m_fields->setSearchTargetPrefix(QStringLiteral("private_execution_candidates"));
        m_fields->setValueModelProjection();
        m_fields->setHiddenProjectionDeferred();
        detailBody->addWidget(m_fields);
        ks::ui::StyleParameterSection(details);
        root->addWidget(ks::ui::FoldParameterSection(details, false));
        ks::ui::StyleParameterFields(section);
    }
}
