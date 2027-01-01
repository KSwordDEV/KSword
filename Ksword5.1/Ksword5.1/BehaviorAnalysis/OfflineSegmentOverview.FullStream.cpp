#include "../Framework.h"
#include "OfflineSegmentOverview.h"
#include "LiveEtwCapture.h"

// ============================================================
// OfflineSegmentOverview.FullStream.cpp
// 作用：行为分析“监控与事件”事件表的“完整信息流”开关。
// 导航入口：行为分析 → 监控与事件 → 顶部工具行（与重新读取、翻页、来源筛选同排）。
// 行为：
// - 开关默认关、不保存到配置；从关变开先弹共享风险确认，取消就把开关恢复为关、不改任何上限；
// - 开启后在后台重读当前采样，读取不再裁剪到最近 4096 行，事件表显示整份采样；翻页控件灰显并写原因；
// - 关闭后同样在后台重读最近窗口，恢复 4096 行上限与翻页；重读完成前列表保留原结果；
// - 实时跟随（监控进行中）沿用原追读：磁盘只读新提交的段，事件表只插入新到的行（见 appendFullStreamRows）；
// - “仅 ETW”监控的实时预览：开关通过 LiveEtwCapture::setFullStream 传给采集会话，只放开预览窗口，
//   归档队列与采集本身不变；事件表同样只插入新到的行。
// 事件表增量插入需要表格模型的完整定义，实现在 OfflineSegmentOverview.cpp。
// ============================================================

#include "../Internationalization/LanguageManager.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FullEventStreamConfirm.h"
#include "../UI/ThemeStatusRole.h"

#include <QLabel>
#include <QPushButton>
#include <QSignalBlocker>
#include <algorithm>
#include <map>

namespace ks::behavior_analysis
{
using ks::i18n::sourceText;

// createFullStreamControls：
// - 作用：创建“完整信息流”开关和开启期间的常驻提示；
// - 调用方式：构造函数在翻页按钮之后调用，再把开关放进工具行、把提示放到事件表上方；
// - 入参 parent：两个控件的初始父对象（放进布局时会改挂到实际容器）；出参：写入 m_fullStreamToggle / m_fullStreamStatus。
void OfflineSegmentOverview::createFullStreamControls(QWidget* parent)
{
    // 开关：可勾选文字按钮，默认关；含义不适合单个图标，保留文字，悬停说明取共享文案。
    m_fullStreamToggle = new QPushButton(ks::ui::FullEventStreamButtonText(), parent);
    m_fullStreamToggle->setObjectName(QStringLiteral("aa_archive_full_stream"));
    m_fullStreamToggle->setCheckable(true);
    m_fullStreamToggle->setChecked(false);
    m_fullStreamToggle->setToolTip(ks::ui::FullEventStreamToolTip());
    m_fullStreamToggle->setAccessibleName(ks::ui::FullEventStreamButtonText());
    // 与其它页面的同一开关一致：中性实底，勾选态由共享按钮主题给出选中底色。
    ks::ui::ApplyFlatButtonTheme(m_fullStreamToggle, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);

    // 常驻提示：只在开关开启期间显示；自动换行适配窄窗，文字可选中复制。
    m_fullStreamStatus = new QLabel(parent);
    m_fullStreamStatus->setObjectName(QStringLiteral("aa_archive_full_stream_status"));
    m_fullStreamStatus->setWordWrap(true);
    m_fullStreamStatus->setTextFormat(Qt::PlainText);
    m_fullStreamStatus->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_fullStreamStatus->hide();

    // 只响应用户点击（含键盘空格）；代码里用 QSignalBlocker 恢复勾选状态时不会再次进入。
    connect(m_fullStreamToggle, &QPushButton::clicked, this, [this](bool checked) {
        setFullEventStream(checked);
    });
}

// setFullEventStream：
// - 作用：处理用户切换开关；从关变开先确认风险，确认后才放开上限；从开变关直接恢复上限；
// - 调用方式：开关 clicked 信号；
// - 入参 enabled：开关的新勾选状态；出参：无。
void OfflineSegmentOverview::setFullEventStream(bool enabled)
{
    if (enabled == m_fullEventStream)
    {
        updateText(); // 状态没有变化，只同步开关与提示的显示。
        return;
    }
    if (enabled && !ks::ui::ConfirmFullEventStream(this, sourceText(QStringLiteral("行为分析事件表"))))
    {
        // 用户取消：开关回到关，上限、读取和列表都不变。
        const QSignalBlocker guard(m_fullStreamToggle);
        m_fullStreamToggle->setChecked(false);
        return;
    }
    m_fullEventStream = enabled;
    if (m_live)
    {
        // “仅 ETW”监控的实时预览窗口由采集会话维护：原子开关传进去，只影响预览窗口，归档队列与采集不变。
        m_live->setFullStream(enabled);
    }
    reloadForFullStream(); // 按新上限在后台重读当前采样；没有可重读的结果时只记录开关。
    updateText();
}

// reloadForFullStream：
// - 作用：按当前开关重读正在显示的采样（最近窗口），读取在原后台读槽进行，不阻塞界面；
// - 调用方式：setFullEventStream 切换后调用；
// - 规则：实时“仅 ETW”预览由采集会话自己保留最近记录，不重读；正在读取时先取消，再按新上限重读同一采样。
void OfflineSegmentOverview::reloadForFullStream()
{
    if (m_snapshot && m_snapshot->live)
    {
        return; // 实时预览不是归档读取结果，结束监控后打开本次监控记录即可按新上限读取。
    }
    QString path; // 要重读的归档入口路径。
    std::optional<SampleRequest> sample; // 要重读的项目采样身份；单独打开的文件为空。
    if (m_snapshot)
    {
        path = m_snapshot->path; // 优先重读正在显示的结果，和“查看最新记录”取同一来源。
        sample = m_activeArchiveSample;
    }
    else if (!m_lastPath.isEmpty())
    {
        path = m_lastPath; // 还没有成功显示过结果时，沿用最近一次读取请求。
        sample = m_lastSampleRequest;
    }
    if (path.isEmpty())
    {
        return; // 还没有打开任何采样：只记录开关，下次打开时生效。
    }
    if (m_reading)
    {
        cancelRead(); // 在途读取按旧上限进行，先取消；取消回执只刷新状态，列表保留原结果。
    }
    // 普通最近窗口读取：新建追读会话，之后的实时跟随只在这份会话上增量读取新段。
    openSegment(path, sample);
}

// updateFullStreamText：
// - 作用：刷新开关文字、悬停说明、勾选状态，以及开启期间事件表上方的常驻提示；
// - 调用方式：updateText 末尾调用（语言切换、读取状态和列表变化都会经过这里）；
// - 入参 shownRecords：表中当前显示的记录数（筛选之后，规则释义行不重复计数）；出参：无。
void OfflineSegmentOverview::updateFullStreamText(qsizetype shownRecords)
{
    if (!m_fullStreamToggle || !m_fullStreamStatus)
    {
        return;
    }
    // 开关文字与说明取共享文案，语言切换时同步。
    m_fullStreamToggle->setText(ks::ui::FullEventStreamButtonText());
    m_fullStreamToggle->setAccessibleName(ks::ui::FullEventStreamButtonText());
    m_fullStreamToggle->setToolTip(ks::ui::FullEventStreamToolTip());
    if (m_fullStreamToggle->isChecked() != m_fullEventStream)
    {
        const QSignalBlocker guard(m_fullStreamToggle); // 只同步显示，不再次触发切换。
        m_fullStreamToggle->setChecked(m_fullEventStream);
    }
    m_fullStreamStatus->setVisible(m_fullEventStream);
    if (!m_fullEventStream)
    {
        m_fullStreamStatus->clear();
        ks::ui::ApplyStatusRole(m_fullStreamStatus, ks::ui::StatusRole::None);
        return;
    }

    // 常驻提示：先写开启状态与内存风险，再写条数和当前列表的实际范围。
    QString text = ks::ui::FullEventStreamActiveText();
    if (m_snapshot)
    {
        text += u' ' + sourceText(QStringLiteral("已读取 %1 条，表中显示 %2 条。"))
            .arg(m_snapshot->rows.size()).arg(shownRecords);
    }
    if (m_snapshot && m_snapshot->live)
    {
        // “仅 ETW”实时预览：开启后采集会话不再移出旧记录，开启前已经移出的只能在本次监控记录里查看。
        text += u' ' + sourceText(QStringLiteral("“仅 ETW”监控的实时列表从开启时起保留全部新记录；开启前已移出的记录，结束后点“打开本次监控记录”查看。"));
    }
    else if (m_snapshot && !m_snapshot->fullStream)
    {
        // 列表还是切换前按上限读取的结果：读取中说明进度，读取失败或取消时给出重读入口。
        text += u' ' + (m_reading
            ? sourceText(QStringLiteral("正在读取全部记录，完成前列表仍是之前的结果。"))
            : sourceText(QStringLiteral("列表仍是按上限读取的结果，点“重新读取”读取全部记录。")));
    }
    m_fullStreamStatus->setText(text);
    ks::ui::ApplyStatusRole(m_fullStreamStatus, ks::ui::StatusRole::Warning);
}

// fullStreamDelta：
// - 作用：比对同一采样前后两次完整读取，给出旧行在新快照里的下标和新增行；只用整数和行坐标比较，不复制行；
// - 调用方式：appendFullStreamRows 在插入新行前调用；
// - 规则：两份快照里每个来源通道都必须是连续的一段；旧快照每个通道的行必须依次等于新快照该通道的前几行
//   （通道、段号、记录序号及“仅摘要”标记都相同），通道段的先后也不能变；任一条不满足就返回空，调用方整表重建；
// - 入参 previous：替换前显示的快照；next：新快照；返回：对应关系或空。
std::optional<OfflineSegmentOverview::FullStreamDelta> OfflineSegmentOverview::fullStreamDelta(
    const SegmentSnapshot& previous, const SegmentSnapshot& next)
{
    using Lane = Ksword::BehaviorAnalysis::ProjectEvidenceLane;
    if (next.rows.size() < previous.rows.size())
    {
        return std::nullopt; // 新快照行更少：有旧行被移出，不能只做追加。
    }

    // 新快照：按通道收集行下标（保持原顺序），同时确认每个通道是连续的一段。
    std::map<Lane, QList<qsizetype>> freshByLane; // 各通道在新快照里的行下标。
    QList<Lane> freshOrder; // 新快照里各通道段的先后。
    for (qsizetype index = 0; index < next.rows.size(); ++index)
    {
        const auto lane = next.rows.at(index).evidenceLane; // 本行所属的来源通道。
        auto& list = freshByLane[lane];
        if (list.isEmpty())
        {
            freshOrder.append(lane);
        }
        else if (freshOrder.last() != lane)
        {
            return std::nullopt; // 同一通道被别的通道隔开：旧行的相对次序不再可靠。
        }
        list.append(index);
    }

    // 旧快照：逐行找到它在新快照同一通道里的位置，并核对行坐标完全一致。
    FullStreamDelta delta; // 返回给调用方的对应关系。
    delta.remap.resize(previous.rows.size());
    std::map<Lane, qsizetype> used; // 各通道已经对应上的旧行数。
    QList<Lane> oldOrder; // 旧快照里各通道段的先后。
    for (qsizetype index = 0; index < previous.rows.size(); ++index)
    {
        const auto& row = previous.rows.at(index); // 旧快照的本行。
        auto& rank = used[row.evidenceLane]; // 本行在所属通道里的序位。
        if (rank == 0)
        {
            oldOrder.append(row.evidenceLane);
        }
        else if (oldOrder.last() != row.evidenceLane)
        {
            return std::nullopt; // 旧快照里通道不连续，同样不做增量。
        }
        const auto found = freshByLane.find(row.evidenceLane);
        if (found == freshByLane.end() || rank >= found->second.size())
        {
            return std::nullopt; // 新快照里这一通道的行比旧快照少。
        }
        const auto target = found->second.at(rank); // 新快照里对应位置的下标。
        const auto& candidate = next.rows.at(target); // 新快照对应位置的行。
        if (RowAnchor(candidate) != RowAnchor(row) || candidate.semanticOnly != row.semanticOnly)
        {
            return std::nullopt; // 行坐标或显示方式变了：旧窗口有滑动，整表重建。
        }
        delta.remap[index] = target;
        ++rank;
    }

    // 旧快照的通道段先后必须保持；新出现的通道可以在任意位置，它的行都是新增行。
    qsizetype laneCursor = 0; // 在新快照通道次序里向后查找的位置。
    for (const auto lane : oldOrder)
    {
        while (laneCursor < freshOrder.size() && freshOrder.at(laneCursor) != lane)
        {
            ++laneCursor;
        }
        if (laneCursor == freshOrder.size())
        {
            return std::nullopt;
        }
        ++laneCursor;
    }

    // 没有被旧行占用的新下标就是新增行，按源行下标升序收集。
    QList<bool> mapped(next.rows.size(), false); // 新快照各行是否已有旧行对应。
    for (const auto target : delta.remap)
    {
        mapped[target] = true;
    }
    for (qsizetype index = 0; index < next.rows.size(); ++index)
    {
        if (!mapped.at(index))
        {
            delta.added.append(index);
        }
    }
    return delta;
}
}
