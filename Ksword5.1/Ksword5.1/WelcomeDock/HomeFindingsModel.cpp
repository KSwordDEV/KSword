#include "HomeFindingsModel.h"

#include "HomeHealthText.h"
#include "../Internationalization/LanguageManager.h"

#include <utility>

namespace ks::home
{
    HomeFindingsModel::HomeFindingsModel(QObject* parent)
        : QAbstractTableModel(parent)
    {
    }

    void HomeFindingsModel::setFindings(QVector<HealthFinding> findings)
    {
        // 一次体检结果整体替换，行数变化大，用模型重置最简单可靠。
        beginResetModel();
        m_findings = std::move(findings);
        endResetModel();
    }

    const HealthFinding* HomeFindingsModel::findingAt(const int row) const
    {
        if (row < 0 || row >= m_findings.size())
        {
            return nullptr;
        }
        return &m_findings.at(row);
    }

    void HomeFindingsModel::retranslate()
    {
        // 只通知文字与表头变化，行序、选区、滚动位置都保持不动。
        if (!m_findings.isEmpty())
        {
            emit dataChanged(index(0, 0), index(m_findings.size() - 1, ColumnCount - 1));
        }
        emit headerDataChanged(Qt::Horizontal, 0, ColumnCount - 1);
    }

    int HomeFindingsModel::rowCount(const QModelIndex& parent) const
    {
        return parent.isValid() ? 0 : static_cast<int>(m_findings.size());
    }

    int HomeFindingsModel::columnCount(const QModelIndex& parent) const
    {
        return parent.isValid() ? 0 : ColumnCount;
    }

    QVariant HomeFindingsModel::data(const QModelIndex& index, const int role) const
    {
        const HealthFinding* finding = index.isValid() ? findingAt(index.row()) : nullptr;
        if (finding == nullptr)
        {
            return QVariant();
        }

        // 判定列：徽章文字走 DisplayRole，等级与排序键走自定义角色，原因放提示。
        if (index.column() == ColumnVerdict)
        {
            switch (role)
            {
            case Qt::DisplayRole:
                return HealthFindingVerdictText(*finding);
            case ks::ui::kVerdictLevelRole:
                return static_cast<int>(finding->level);
            case ks::ui::kVerdictSortRole:
                return ks::ui::VerdictSeverityRank(finding->level);
            case Qt::ToolTipRole:
                return HealthFindingReasonText(*finding);
            default:
                return QVariant();
            }
        }

        if (role != Qt::DisplayRole && role != Qt::ToolTipRole)
        {
            return QVariant();
        }
        switch (index.column())
        {
        case ColumnCategory:
            return HealthCategoryTitle(finding->category);
        case ColumnObject:
            return finding->objectText;
        case ColumnReason:
            return HealthFindingReasonText(*finding);
        case ColumnLocation:
            return finding->locationText;
        default:
            return QVariant();
        }
    }

    QVariant HomeFindingsModel::headerData(const int section, const Qt::Orientation orientation, const int role) const
    {
        if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
        {
            return QAbstractTableModel::headerData(section, orientation, role);
        }
        switch (section)
        {
        case ColumnVerdict:
            return ks::i18n::sourceText(QStringLiteral("判定"));
        case ColumnCategory:
            return ks::i18n::sourceText(QStringLiteral("类别"));
        case ColumnObject:
            return ks::i18n::sourceText(QStringLiteral("对象"));
        case ColumnReason:
            return ks::i18n::sourceText(QStringLiteral("原因"));
        case ColumnLocation:
            return ks::i18n::sourceText(QStringLiteral("位置"));
        default:
            return QVariant();
        }
    }
}
