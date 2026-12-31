#include "../Framework.h"
#include "NetworkTrafficPacketModel.h"
#include "GroupControlPresentation.h"
#include "../Internationalization/LanguageManager.h"

#include <QStringList>

namespace ks::behavior_analysis {
using ks::i18n::sourceText;

int NetworkTrafficPacketModel::rowCount(const QModelIndex& parent) const
{
    return parent.isValid() || !m_view ? 0 : static_cast<int>(m_view->packets.size());
}

int NetworkTrafficPacketModel::columnCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : 7;
}

QVariant NetworkTrafficPacketModel::data(const QModelIndex& index, int role) const
{
    const auto* row = index.isValid() ? Row(index.row()) : nullptr; // 本行报文。
    if (row == nullptr || (role != Qt::DisplayRole && role != Qt::ToolTipRole)) {
        return {};
    }
    // 进程列：进程名 (PID)；未确认实例时悬停说明只是线索。
    const auto processText = [&]() {
        return ProcessLabelText(row->processName, row->pid);
    };
    switch (index.column()) {
    case 0:
        return row->time.isEmpty() ? sourceText(QStringLiteral("未知")) : row->time;
    case 1:
        return row->outbound ? sourceText(QStringLiteral("发出")) : sourceText(QStringLiteral("接收"));
    case 2:
        return row->localEndpoint;
    case 3:
        return row->remoteEndpoint;
    case 4:
        return row->protocol;
    case 5:
        return QString::number(row->length);
    case 6:
        if (role == Qt::ToolTipRole) {
            // 悬停：已确认实例显示启动时间，否则说明 PID 只是线索。
            QStringList lines{row->verifiedInstance
                ? ProcessIdentityText(row->processName, row->pid, row->creationFileTime)
                : processText() + QStringLiteral(" · ") + sourceText(QStringLiteral("PID 只是线索，未确认进程实例"))};
            if (!row->imagePath.isEmpty()) {
                lines.append(row->imagePath);
            }
            return lines.join(QLatin1Char('\n'));
        }
        return processText();
    default:
        break;
    }
    return {};
}

QVariant NetworkTrafficPacketModel::headerData(int section, Qt::Orientation orientation, int role) const
{
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole) {
        return {};
    }
    const QStringList titles{QStringLiteral("时间"), QStringLiteral("方向"), QStringLiteral("本地地址"),
        QStringLiteral("远端地址"), QStringLiteral("协议"), QStringLiteral("长度"), QStringLiteral("进程")}; // 中文源文。
    return section >= 0 && section < titles.size() ? sourceText(titles.at(section)) : QVariant();
}

void NetworkTrafficPacketModel::SetView(std::shared_ptr<const NetworkTrafficView> view)
{
    beginResetModel(); // 整份结果替换，调用方随后恢复或重设选择。
    m_view = std::move(view);
    endResetModel();
}

const NetworkPacketRow* NetworkTrafficPacketModel::Row(int row) const
{
    if (!m_view || row < 0 || row >= static_cast<int>(m_view->packets.size())) {
        return nullptr;
    }
    return &m_view->packets.at(static_cast<std::size_t>(row));
}

void NetworkTrafficPacketModel::Relocalize()
{
    emit headerDataChanged(Qt::Horizontal, 0, 6); // 表头重译。
    if (rowCount() > 0) {
        emit dataChanged(index(0, 0), index(rowCount() - 1, 6)); // 方向、未知等短词重译。
    }
}

} // namespace ks::behavior_analysis
