#include "../Framework.h"
#include "SampleCatalogModel.h"
#include "../Internationalization/LanguageManager.h"

#include <QDateTime>
#include <QTimeZone>

namespace ks::behavior_analysis
{
    // 输入 FILETIME（100ns，UTC），返回本地时间文字；0 返回空串。
    QString DisplaySampleTime(quint64 ticks)
    {
        if (ticks == 0)
        {
            return {};
        }
        constexpr qint64 epochOffsetMillis = 11644473600000; // FILETIME 与 Unix 纪元的毫秒差。
        const auto utc = QDateTime::fromMSecsSinceEpoch(
            static_cast<qint64>(ticks / 10000) - epochOffsetMillis, QTimeZone::utc()); // 先按 UTC 还原时刻。
        return utc.toLocalTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
    }

    SampleCatalogModel::SampleCatalogModel(QObject* parent) : QAbstractTableModel(parent)
    {
        // 数据只在项目读取或明确备注编辑后更新，不增加轮询或常驻采集。
    }

    int SampleCatalogModel::rowCount(const QModelIndex& parent) const
    {
        return parent.isValid() ? 0 : static_cast<int>(m_rows.size());
    }

    int SampleCatalogModel::columnCount(const QModelIndex& parent) const
    {
        return parent.isValid() ? 0 : kColumnCount;
    }

    // 输入单元格与角色；返回显示文字、编辑原文或悬停提示。记录数和状态只在读取过该采样后才有值。
    QVariant SampleCatalogModel::data(const QModelIndex& index, int role) const
    {
        const auto* sample = sampleAt(index.row()); // 单元格绑定的真实目录行。
        if (!index.isValid() || !sample)
        {
            return {};
        }
        if (role == Qt::EditRole)
        {
            return index.column() == kNotesColumn ? QVariant(sample->notes) : QVariant();
        }
        if (role == Qt::ToolTipRole && index.column() == kNotesColumn && sample->id == m_pendingSample)
        {
            return ks::i18n::sourceText(m_saving ? QStringLiteral("正在保存备注…")
                : QStringLiteral("备注尚未保存。可继续编辑，或重试保存。"));
        }
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole)
        {
            return {};
        }
        // summary：这一行读取过后留下的记录数与状态；未读取过时为空指针。
        const auto summaryIt = m_readSummaries.constFind(sample->id);
        const SampleReadSummary* summary = summaryIt == m_readSummaries.cend() ? nullptr : &summaryIt.value();
        switch (index.column())
        {
        case kOrdinalColumn:
            return index.row() + 1;
        case kTimeColumn:
            return DisplaySampleTime(sample->createdUtc);
        case kTitleColumn:
            return sample->title;
        case kRecordsColumn:
            if (!summary)
            {
                return role == Qt::ToolTipRole
                    ? QVariant(ks::i18n::sourceText(QStringLiteral("选中这一行后读取记录数。")))
                    : QVariant(QStringLiteral("—"));
            }
            return summary->records;
        case kStatusColumn:
            if (!summary)
            {
                return role == Qt::ToolTipRole
                    ? QVariant(ks::i18n::sourceText(QStringLiteral("选中这一行后读取状态。")))
                    : QVariant(QStringLiteral("—"));
            }
            return role == Qt::ToolTipRole && !summary->statusHint.isEmpty() ? summary->statusHint : summary->status;
        case kNotesColumn:
            return sample->notes;
        default:
            return {};
        }
    }

    QVariant SampleCatalogModel::headerData(int section, Qt::Orientation orientation, int role) const
    {
        if (orientation == Qt::Horizontal && role == Qt::DisplayRole)
        {
            switch (section)
            {
            case kOrdinalColumn:
                return ks::i18n::sourceText(QStringLiteral("序号"));
            case kTimeColumn:
                return ks::i18n::sourceText(QStringLiteral("时间"));
            case kTitleColumn:
                return ks::i18n::sourceText(QStringLiteral("名称"));
            case kRecordsColumn:
                return ks::i18n::sourceText(QStringLiteral("记录数"));
            case kStatusColumn:
                return ks::i18n::sourceText(QStringLiteral("状态"));
            case kNotesColumn:
                return ks::i18n::sourceText(QStringLiteral("备注"));
            }
        }
        return QAbstractTableModel::headerData(section, orientation, role);
    }

    Qt::ItemFlags SampleCatalogModel::flags(const QModelIndex& index) const
    {
        auto result = QAbstractTableModel::flags(index); // 保留行选择与键盘遍历能力。
        const auto* sample = sampleAt(index.row()); // 待保存草稿不因切换列表行而变更身份。
        if (index.isValid() && index.column() == kNotesColumn && sample && !m_saving &&
            (m_pendingSample.isEmpty() || m_pendingSample == sample->id))
        {
            result |= Qt::ItemIsEditable;
        }
        return result;
    }

    bool SampleCatalogModel::setData(const QModelIndex& index, const QVariant& value, int role)
    {
        if (role != Qt::EditRole || !(flags(index) & Qt::ItemIsEditable) || !saveNotes)
        {
            return false;
        }
        const auto sample = *sampleAt(index.row()); // 先冻结稳定身份及编辑前原文，再通知宿主。
        const auto notes = value.toString(); // 原样保留用户备注，不隐式裁剪空格或转义为富文本。
        if (notes == sample.notes)
        {
            return true;
        }
        if (!saveNotes(sample, notes))
        {
            return false;
        }
        m_rows[index.row()].notes = notes;
        emit dataChanged(index, index, {Qt::DisplayRole, Qt::EditRole, Qt::ToolTipRole});
        return true;
    }

    void SampleCatalogModel::replaceRows(const QList<SampleSummary>& rows)
    {
        beginResetModel();
        m_rows = rows;
        endResetModel();
    }

    void SampleCatalogModel::retranslate()
    {
        emit headerDataChanged(Qt::Horizontal, 0, kColumnCount - 1);
        if (!m_rows.isEmpty())
        {
            emit dataChanged(index(0, 0), index(rowCount() - 1, kColumnCount - 1), {Qt::DisplayRole, Qt::ToolTipRole});
        }
    }

    const SampleSummary* SampleCatalogModel::sampleAt(int row) const
    {
        return row >= 0 && row < m_rows.size() ? &m_rows.at(row) : nullptr;
    }

    void SampleCatalogModel::setNotes(const QString& sampleId, const QString& notes)
    {
        for (int row = 0; row < rowCount(); ++row)
        {
            if (m_rows[row].id == sampleId)
            {
                m_rows[row].notes = notes; // 仅更新匹配的备注，不重置模型或丢失当前单元格编辑状态。
                emit dataChanged(index(row, kNotesColumn), index(row, kNotesColumn));
                return;
            }
        }
    }

    void SampleCatalogModel::setNoteEditState(const QString& sampleId, bool saving)
    {
        m_pendingSample = sampleId;
        m_saving = saving;
        retranslate(); // 通知视图重读备注提示及编辑资格，保持表格选区不变。
    }

    // 保存读取结果并只刷新这一行的记录数和状态两列；结果相同时不发通知。
    void SampleCatalogModel::setReadSummary(const QString& sampleId, const SampleReadSummary& summary)
    {
        if (sampleId.isEmpty())
        {
            return;
        }
        const auto existing = m_readSummaries.constFind(sampleId); // 上次保存的结果。
        if (existing != m_readSummaries.cend() && existing->records == summary.records &&
            existing->status == summary.status && existing->statusHint == summary.statusHint &&
            existing->problem == summary.problem)
        {
            return;
        }
        m_readSummaries.insert(sampleId, summary);
        for (int row = 0; row < rowCount(); ++row)
        {
            if (m_rows[row].id == sampleId)
            {
                emit dataChanged(index(row, kRecordsColumn), index(row, kStatusColumn), {Qt::DisplayRole, Qt::ToolTipRole});
                return;
            }
        }
    }
}
