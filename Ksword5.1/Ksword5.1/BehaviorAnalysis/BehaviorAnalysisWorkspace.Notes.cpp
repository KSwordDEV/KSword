#include "../Framework.h"
#include "BehaviorAnalysisWorkspace.h"
#include "SampleCatalogModel.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"

#include <QItemSelectionModel>
#include <QStyledItemDelegate>
#include <QTableView>

namespace ks::behavior_analysis
{
using ks::i18n::sourceText;

// 原备注列delegate只增加编辑资格和生命周期跟踪，Enter提交与Esc取消沿用QStyledItemDelegate。
class BehaviorAnalysisWorkspace::SampleNotesDelegate final : public QStyledItemDelegate
{
public:
    // 输入工作台所有者，delegate由原表格持有；不创建额外编辑器或保存通道。
    explicit SampleNotesDelegate(BehaviorAnalysisWorkspace* workspace)
        : QStyledItemDelegate(workspace->m_samples), m_workspace(workspace)
    {
    }

    // 输入Qt提供的编辑宿主、显示参数和目录索引；仅在项目空闲且草稿身份相符时返回原生editor。
    QWidget* createEditor(QWidget* parent, const QStyleOptionViewItem& option,
        const QModelIndex& index) const override
    {
        if (m_workspace->m_noteEditor)
        {
            m_workspace->m_noteEditor->setFocus(Qt::OtherFocusReason);
            return nullptr; // 重复编辑只回到原文本，不替换尚未提交的editor。
        }
        const auto* sample = m_workspace->m_catalog->sampleAt(index.row()); // 本次编辑对应的正式目录身份。
        if (m_workspace->m_readingProject || m_workspace->m_savingNote || m_workspace->m_project.id.isEmpty() ||
            index.model() != m_workspace->m_catalog || index.column() != SampleCatalogModel::kNotesColumn || !sample ||
            !(m_workspace->m_catalog->flags(index) & Qt::ItemIsEditable) ||
            (m_workspace->m_noteEdit && m_workspace->m_noteEdit->target.sample.id != sample->id))
        {
            return nullptr; // 已在途的目录读取和异采样失败草稿均不能开启新编辑。
        }

        QWidget* editor = QStyledItemDelegate::createEditor(parent, option, index); // 保留Qt默认文本编辑、提交和取消。
        if (editor)
        {
            m_workspace->m_noteEditor = editor;
            m_workspace->m_showDetailsAfterRead = false; // 双击和键盘入口同样不让排队详情抢走编辑焦点。
            QObject::connect(editor, &QObject::destroyed, m_workspace, [workspace = m_workspace]() {
                // 销毁后QPointer已清空；排队到原提交/关闭链之后，失败草稿仍由原门禁保留。
                workspace->updateStatus();
                workspace->refreshProjectWhenIdle();
            }, Qt::QueuedConnection);
            m_workspace->updateStatus(); // 实际editor存活期间禁用项目切换入口。
        }
        return editor;
    }

private:
    BehaviorAnalysisWorkspace* m_workspace; // 原工作台拥有delegate和表格，生命周期回调均绑定该工作台。
};

// 无输入输出；只替换备注列delegate，其余列与模型的setData保存入口保持原样。
void BehaviorAnalysisWorkspace::installSampleNotesDelegate()
{
    m_samples->setItemDelegateForColumn(SampleCatalogModel::kNotesColumn, new SampleNotesDelegate(this));
}

// 无输入；按当前真实目录行定位备注列，返回后由原模型提交保存或保留失败草稿。
void BehaviorAnalysisWorkspace::beginSampleNotesEdit()
{
    if (m_noteEditor)
    {
        m_noteEditor->setFocus(Qt::OtherFocusReason);
        return; // 工具带重复点击不重开editor，保留当前行内文本。
    }
    if (m_readingProject || m_savingNote || m_project.id.isEmpty())
    {
        return;
    }
    const QModelIndex note = m_catalog->index(m_samples->currentIndex().row(), SampleCatalogModel::kNotesColumn); // 当前选择对应的备注单元格。
    if (!note.isValid() || !(m_catalog->flags(note) & Qt::ItemIsEditable))
    {
        return; // 另一采样的失败草稿仍由重试或放弃入口处理，不借新选区改写。
    }
    m_showDetailsAfterRead = false; // 取消尚未显示的详情请求，让备注编辑保留输入焦点。
    m_samples->selectionModel()->setCurrentIndex(note,
        QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    m_samples->scrollTo(note); // 列表在窄窗中仍由原视口负责滚动。
    m_samples->setFocus(Qt::OtherFocusReason);
    m_samples->edit(note); // 复用 setData → editSampleNotes → 原异步项目写租约。
}

bool BehaviorAnalysisWorkspace::editSampleNotes(const SampleSummary& sample, const QString& notes)
{
    if (m_readingProject || m_savingNote || m_project.id.isEmpty() ||
        (m_noteEdit && m_noteEdit->target.sample.id != sample.id))
    {
        return false;
    }
    if (!m_noteEdit)
    {
        // 首次编辑冻结正式原文；失败后修改只替换草稿，不把失败草稿当成新落盘基准。
        m_noteEdit = NoteEdit{{m_project.manifestPath, m_project.id, sample}, sample.notes, notes};
    }
    else
    {
        m_noteEdit->draft = notes;
    }
    saveSampleNotes();
    return true; // 即使写入暂不可用，表中也保留已受理的草稿和原位恢复动作。
}

void BehaviorAnalysisWorkspace::saveSampleNotes()
{
    if (!m_noteEdit || m_savingNote || m_noteSave->isBusy())
    {
        return;
    }
    m_savingNote = true;
    m_noteProblem.clear();
    m_catalog->setNoteEditState(m_noteEdit->target.sample.id, true);
    updateStatus();
    const auto ticket = m_noteSave->submitTransaction<NoteEdit, Ksword::BehaviorAnalysis::ProjectResult>(*m_noteEdit,
        [](const NoteEdit& edit) {
            // 原子写入只使用请求时冻结的项目与采样，绝不从后台读取当前 UI 选区。
            Ksword::BehaviorAnalysis::ProjectDocument document;
            const auto opened = document.Open(edit.target.manifestPath.toStdWString(),
                Ksword::BehaviorAnalysis::ProjectAccess::ReadWrite);
            if (!opened)
            {
                return opened;
            }
            if (document.Info()->projectId != edit.target.projectId.toStdString())
            {
                return Ksword::BehaviorAnalysis::ProjectResult{Ksword::BehaviorAnalysis::ProjectError::StaleRevision,
                    0, "sampleNotesProjectChanged"};
            }
            return document.SaveSampleNotes(edit.target.sample.id.toStdString(),
                edit.target.sample.descriptionHash.toStdString(), edit.draft.toUtf8().toStdString(),
                edit.original.toUtf8().toStdString());
        }, [this](const Ksword::BehaviorAnalysis::ProjectResult& result, quint64) {
            m_savingNote = false;
            if (result)
            {
                // 更新同一采样的已保存备注，模型不重建，当前行与其它读取结果均保留。
                for (auto& sample : m_project.samples)
                {
                    if (sample.id == m_noteEdit->target.sample.id)
                    {
                        sample.notes = m_noteEdit->draft;
                    }
                }
                if (m_selected.id == m_noteEdit->target.sample.id)
                {
                    m_selected.notes = m_noteEdit->draft;
                }
                m_catalog->setNotes(m_noteEdit->target.sample.id, m_noteEdit->draft);
                m_noteEdit.reset();
            }
            else
            {
                using Ksword::BehaviorAnalysis::ProjectError;
                m_noteProblem = result.error == ProjectError::WriterBusy
                    ? sourceText(QStringLiteral("项目正在监控中或被其它程序写入，请稍后重试。"))
                    : result.error == ProjectError::StaleRevision
                    ? sourceText(QStringLiteral("备注或采样已在别处更新，请放弃修改并重新读取后再编辑。"))
                    : result.error == ProjectError::InvalidArgument
                    ? sourceText(QStringLiteral("备注格式无效或超过 64 KiB，请修改后重试。"))
                    : sourceText(QStringLiteral("保存备注失败，草稿已保留，请稍后重试（%1）。"))
                        .arg(QString::fromLatin1(Ksword::BehaviorAnalysis::ProjectErrorName(result.error)));
            }
            m_catalog->setNoteEditState(m_noteEdit ? m_noteEdit->target.sample.id : QString(), false);
            updateStatus();
            refreshProjectWhenIdle(); // 保存成功后接上在途采样登记；失败草稿仍阻止刷新。
            return true;
        }, [this](std::exception_ptr) {
            m_savingNote = false;
            m_noteProblem = sourceText(QStringLiteral("无法保存备注，草稿已保留。"));
            m_catalog->setNoteEditState(m_noteEdit->target.sample.id, false);
            updateStatus();
        });
    if (!ticket)
    {
        m_savingNote = false;
        m_noteProblem = sourceText(QStringLiteral("无法保存备注，草稿已保留。"));
        m_catalog->setNoteEditState(m_noteEdit->target.sample.id, false);
        updateStatus();
    }
}

void BehaviorAnalysisWorkspace::discardSampleNotes()
{
    if (!m_noteEdit || m_savingNote)
    {
        return;
    }
    m_catalog->setNotes(m_noteEdit->target.sample.id, m_noteEdit->original);
    m_noteEdit.reset();
    m_noteProblem.clear();
    m_catalog->setNoteEditState({}, false);
    openProject(m_project.manifestPath); // 明确放弃后回读正式备注，同时处理并发修改造成的过期基准。
}
}
