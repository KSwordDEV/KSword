#include "../Framework.h"
#include "PrivateExecutionCandidatesPane.h"
#include "PrivateExecutionCandidatesFields.h"
#include "BehaviorInputFormat.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/StructuredFieldView.h"

#include <QDateTime>
#include <QTimeZone>
#include <QEvent>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QStandardItemModel>
#include <QTableView>
#include <algorithm>

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;

    // 输入原成功页，投影最多8行只读单元格；语言变化时保留同页原选择，读取不排序。
    void PrivateExecutionCandidatesPane::RenderRows(bool keepSelection)
    {
        const auto selected = keepSelection ? SelectedRow() : -1; // 仅同页语言变化保留行索引。
        const QSignalBlocker blocked(m_table->selectionModel()); // 重建期间不发布半成品选择/草稿来源。
        m_model->removeRows(0, m_model->rowCount());
        m_model->setHorizontalHeaderLabels({sourceText(QStringLiteral("调用 / 段:记录")),
            sourceText(QStringLiteral("实际范围")), sourceText(QStringLiteral("状态 / 释放"))});
        m_read->setAccessibleName(sourceText(QStringLiteral("读取候选"))); // 纯图标动作的名称也随语言更新。
        if (m_shown && m_shown->page)
        {
            for (const auto& row : m_shown->page->rows) // 每页有界，不遍历全部归档或查询当前进程。
            {
                const auto& record = row.origin.record; // 每行保留核心原序，表头禁止重排业务排序。
                const auto call = QStringLiteral("%1\n%2:%3").arg(QString::fromStdString(record.operation))
                    .arg(record.segmentOrdinal).arg(record.recordSequence);
                const QStringList values{call, PrivateCandidateRange(row), PrivateCandidateState(row)};
                QList<QStandardItem*> items; // 最多三个单元格，归档数据不进入可编辑角色。
                for (const auto& value : values)
                {
                    auto* item = new QStandardItem(value); // 模型拥有item；tooltip保留被截断的完整文本。
                    item->setEditable(false);
                    item->setToolTip(value);
                    items.push_back(item);
                }
                m_model->appendRow(items);
            }
        }

        // 内部只滚动候选表，父ParameterWorkspace继续承担参数正文滚动；不新套滚动壳。
        const auto line = m_table->fontMetrics().height(); // 真实字体高度，缩放后保留两行原调用坐标。
        const auto rowHeight = (std::max)(40, line * 2 + 12);
        m_table->verticalHeader()->setDefaultSectionSize(rowHeight);
        m_table->setFixedHeight(rowHeight * 4 + m_table->horizontalHeader()->sizeHint().height() + 8);
        m_fields->setFixedHeight((std::max)(220, line * 10 + 60)); // 大字段只在共享折叠分区中按需显示。
        if (selected >= 0 && selected < m_model->rowCount())
        {
            m_table->selectRow(selected);
        }
    }

    // 鼠标/键盘选择都只更新单一字段文档，不执行读档、填参或AddRange。
    void PrivateExecutionCandidatesPane::SelectionChanged()
    {
        ks::ui::FieldDocument document; // 单一来源文档，旧页与最新失败分别保留身份。
        if (m_shown)
        {
            document = PrivateExecutionCandidatesFields(*m_shown, SelectedRow());
        }
        else if (m_attempt)
        {
            document = PrivateExecutionCandidatesFields(*m_attempt, -1);
        }
        if (m_attempt && m_shown && m_attempt != m_shown)
        {
            document.section(QStringLiteral("最近一次读取失败"));
            document.field(QStringLiteral("结果"), ProjectFailureText(m_attempt->result));
            document.field(QStringLiteral("项目目录"), QString::fromStdWString(m_attempt->context.projectDirectory));
            document.field(QStringLiteral("采样 ID"), QString::fromStdString(m_attempt->context.sampleId));
            document.field(QStringLiteral("读到第几段"), QString::number(m_attempt->request.throughOrdinal));
        }
        m_fields->setDocument(document);
        Render();
    }

    // 仅使用已冻结结果/本轮资格更新提示；用户更改截止段不改写结果来源或清空范围输入。
    void PrivateExecutionCandidatesPane::Render()
    {
        const bool bound = SameExecutionCandidatesBinding(m_context, m_context); // 目录/sample/目标强实例完整。
        const bool current = CurrentPage(); // 旧页仍可读，但未匹配本轮时不能准备或翻页。
        const bool idle = !m_workerBusy && !m_pending;
        m_read->setEnabled(bound && idle);
        m_next->setEnabled(current && idle && m_shown->page->nextAfter.has_value());

        QString status = sourceText(QStringLiteral("尚未读取候选。选好读到第几段后点“读取候选”。")); // 初始态不画成空结果。
        if (m_pending)
        {
            status = sourceText(QStringLiteral("正在读取第 1–%1 段…已显示的结果和填写的范围会保留。"))
                .arg(m_pending->throughOrdinal);
        }
        else if (m_attempt && (!m_attempt->result || m_attempt != m_shown))
        {
            status = sourceText(QStringLiteral("读取候选失败：%1 已显示的结果保留，可以重试。"))
                .arg(ProjectFailureText(m_attempt->result));
        }
        else if (m_shown && m_shown->page)
        {
            const auto& page = *m_shown->page; // 此处所有计数都是旧结果自己的已核验前缀。
            status = sourceText(QStringLiteral("本页 %1 条；范围候选共 %2 条，释放请求 %3 条，无法解析的记录 %4 条，旧格式记录 %5 条。"))
                .arg(page.rows.size()).arg(page.rangeCandidateCount).arg(page.freeRequestCount)
                .arg(page.malformedLifecycleCount).arg(page.legacyLifecycleCount);
            if (page.rows.empty())
            {
                status += QLatin1Char('\n') + sourceText(QStringLiteral("读取成功，这一页没有可用的内存调用记录。"));
            }
        }
        if (!m_notice.isEmpty())
        {
            status += QLatin1Char('\n') + sourceText(m_notice);
        }
        m_status->setText(status);

        if (m_shown && m_shown->page)
        {
            const auto& page = *m_shown->page; // 不把新截止段值贴到旧页的来源说明上。
            constexpr std::uint64_t epoch = 116444736000000000ULL; // FILETIME到Unix毫秒的固定纪元差。
            const auto completed = m_shown->readFileTime >= epoch
                ? FormatProcessStartTime(m_shown->readFileTime) : sourceText(QStringLiteral("未知")); // 本地时间。
            auto source = sourceText(QStringLiteral("结果来源：%1\n项目 %2 / 采样 %3 / 读到第 %4 段 / 读取于 %5"))
                .arg(QString::fromStdWString(m_shown->context.projectDirectory), QString::fromStdString(page.scope.projectId),
                    QString::fromStdString(page.scope.sampleId)).arg(page.throughOrdinal).arg(completed);
            if (!current)
            {
                source += QLatin1Char('\n') + sourceText(QStringLiteral("这是上一次监控的结果，只能查看。"));
            }
            if (static_cast<std::uint64_t>(m_through->value()) != page.throughOrdinal)
            {
                source += QLatin1Char('\n') + sourceText(QStringLiteral("段数已修改；已显示的结果和下一页仍按原段数读取。"));
            }
            m_source->setText(source);
        }
        else
        {
            m_source->setText(sourceText(QStringLiteral("将从这里读取：%1 / 采样 %2"))
                .arg(QString::fromStdWString(m_context.projectDirectory), QString::fromStdString(m_context.sampleId)));
        }

        const auto selected = SelectedRow(); // 唯一选区索引，所有现场准备资格均独立于数据可读性。
        const auto* row = current && selected >= 0 && static_cast<std::size_t>(selected) < m_shown->page->rows.size() ?
            &m_shown->page->rows[static_cast<std::size_t>(selected)] : nullptr;
        const auto* fields = row && row->origin.record.apiMemoryLifecycle ? &*row->origin.record.apiMemoryLifecycle : nullptr;
        const bool rangeOperation = fields && (fields->operation == Ksword::Evidence::ApiMemoryOperation::Allocate ||
            fields->operation == Ksword::Evidence::ApiMemoryOperation::Protect); // 只有分配/保护具有实际输出范围。
        const bool target = fields && row->strongTarget && fields->targetPid == m_context.target.pid &&
            fields->targetCreationFileTime == m_context.target.creationFileTime;
        const bool eligible = idle && current && m_attempt == m_shown && target && rangeOperation && row->rangeCandidate &&
            m_context.nxBinding && m_context.fullHeld && m_context.target.attached;
        m_load->setEnabled(eligible && row->wholeRangeDraft.has_value());
        m_prepare->setEnabled(eligible && DraftMatchesSelection());

        auto eligibility = sourceText(QStringLiteral("本轮目标：%1。追加范围需要目标在整页执行监视中完全停下，候选属于同一进程，范围在实际分配内并按整页对齐。"))
            .arg(FormatProcessInstance(m_context.target.pid, m_context.target.creationFileTime)); // 描述当前目标和明确动作前提。
        eligibility += QLatin1Char('\n') + sourceText(QStringLiteral("整页执行监视：%1；完全停下：%2；已附加：%3。"))
            .arg(sourceText(m_context.nxBinding ? QStringLiteral("是") : QStringLiteral("否")),
                sourceText(m_context.fullHeld ? QStringLiteral("是") : QStringLiteral("否")),
                sourceText(m_context.target.attached ? QStringLiteral("是") : QStringLiteral("否")));
        if (row && !target)
        {
            eligibility += QLatin1Char('\n') + sourceText(QStringLiteral("选中候选的目标进程与本轮调试目标不同。"));
        }
        if (fields && fields->operation == Ksword::Evidence::ApiMemoryOperation::Unmap)
        {
            eligibility += QLatin1Char('\n') + sourceText(QStringLiteral("解除映射的调用没有输出范围，不能用来追加。"));
        }
        m_eligibility->setText(eligibility);
        if (m_draftPage && m_draftOrigin)
        {
            m_draftSource->setText(sourceText(QStringLiteral("范围来自：采样 %1 / 第 %2 段第 %3 条；切换选择不会改写来源。"))
                .arg(QString::fromStdString(m_draftPage->page->scope.sampleId))
                .arg(m_draftOrigin->segmentOrdinal).arg(m_draftOrigin->sequence));
        }
        else
        {
            m_draftSource->setText(sourceText(QStringLiteral("尚未填写范围。选中一条候选后填写，或双击该行。")));
        }
    }

    // 字体/语言改变只处理最多8行及当前文档；不创建新读取，也不改变用户子范围输入。
    void PrivateExecutionCandidatesPane::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (m_model && m_fields && (event->type() == QEvent::LanguageChange || event->type() == QEvent::FontChange))
        {
            RenderRows(true);
            SelectionChanged();
        }
    }
}
