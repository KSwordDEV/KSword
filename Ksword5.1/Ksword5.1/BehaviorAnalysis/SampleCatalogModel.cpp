#include "../Framework.h"
#include "SampleCatalogModel.h"
#include "../Internationalization/LanguageManager.h"

#include <QDateTime>
#include <QTimeZone>

namespace ks::behavior_analysis
{
    QString DisplaySampleTime(quint64 ticks)
    {
        constexpr qint64 epochOffsetMillis = 11644473600000; // FILETIME 与 Unix 纪元的毫秒差。
        const auto utc = QDateTime::fromMSecsSinceEpoch(
            static_cast<qint64>(ticks / 10000) - epochOffsetMillis, QTimeZone::utc()); // 保留毫秒显示精度。
        return utc.toString(Qt::ISODateWithMs);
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
        return parent.isValid() ? 0 : 3;
    }

    QVariant SampleCatalogModel::data(const QModelIndex& index, int role) const
    {
        const auto* sample = sampleAt(index.row()); // 单元格绑定的真实目录行。
        if (!index.isValid() || !sample)
        {
            return {};
        }
        if (role == Qt::EditRole)
        {
            return index.column() == 2 ? QVariant(sample->notes) : QVariant();
        }
        if (role == Qt::ToolTipRole && index.column() == 2 && sample->id == m_pendingSample)
        {
            return ks::i18n::sourceText(m_saving ? QStringLiteral("正在保存备注…")
                : QStringLiteral("备注尚未保存。可继续编辑，或重试保存。"));
        }
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole)
        {
            return {};
        }
        switch (index.column())
        {
        case 0:
            return index.row() + 1;
        case 1:
            return DisplaySampleTime(sample->createdUtc);
        case 2:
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
            case 0:
                return ks::i18n::sourceText(QStringLiteral("序号"));
            case 1:
                return ks::i18n::sourceText(QStringLiteral("时间"));
            case 2:
                return ks::i18n::sourceText(QStringLiteral("备注"));
            }
        }
        return QAbstractTableModel::headerData(section, orientation, role);
    }

    Qt::ItemFlags SampleCatalogModel::flags(const QModelIndex& index) const
    {
        auto result = QAbstractTableModel::flags(index); // 保留行选择与键盘遍历能力。
        const auto* sample = sampleAt(index.row()); // 待保存草稿不因切换列表行而变更身份。
        if (index.isValid() && index.column() == 2 && sample && !m_saving &&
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
        emit headerDataChanged(Qt::Horizontal, 0, 2);
        if (!m_rows.isEmpty())
        {
            emit dataChanged(index(0, 2), index(rowCount() - 1, 2), {Qt::ToolTipRole});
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
                emit dataChanged(index(row, 2), index(row, 2));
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
}
