#include "../Framework.h"
#include "OfflineSegmentOverview.h"
#include "NativeExecutionPresentation.h"
#include "CallbackArchivePresentation.h"
#include "ApiTransferPresentation.h"
#include "OfflineSegmentBehaviorPresentation.h"
#include "SegmentEventPresentation.h"
#include "SegmentEtwFilterProjection.h"
#include "BehaviorAnalysisPropagationGraph.h"
#include "LiveEtwCapture.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ResultTableHost.h"
#include "../UI/TableColumnAutoFit.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QAbstractTableModel>
#include <QApplication>
#include <QCheckBox>
#include <QButtonGroup>
#include <QBrush>
#include <QFont>
#include <QHBoxLayout>
#include <QComboBox>
#include <QDialog>
#include <QEvent>
#include <QElapsedTimer>
#include <QFocusEvent>
#include <QHeaderView>
#include <QImage>
#include <QItemSelectionModel>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMap>
#include <QMouseEvent>
#include <QPainter>
#include <QPaintEvent>
#include <QPixmap>
#include <QPushButton>
#include <QToolButton>
#include <QTimer>
#include <QSignalBlocker>
#include <QScrollArea>
#include <QScrollBar>
#include <QResizeEvent>
#include <QSplitter>
#include <QStackedWidget>
#include <QStyledItemDelegate>
#include <QStyleOptionViewItem>
#include <QVBoxLayout>
#include <QWheelEvent>
#include <algorithm>
#include <cmath>
#include <functional>
#include <limits>
#include <iterator>
#include <objbase.h>
#include <Shellapi.h>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;

    // 固定业务目录始终可见；未知原始类别另行追加，不挤占已有类别。
    QList<int> BrowseCategories()
    {
        return {65000, 65001, 65002, 65003, 65004, 65005, 65006, 65008};
    }

    QIcon BrowseCategorySource(int number)
    {
        const auto icon = number == 65000 ? QStringLiteral(":/Icon/behavior_analysis_category_file.svg")
            : number == 65001 ? QStringLiteral(":/Icon/behavior_analysis_category_registry.svg")
            : number == 65002 ? QStringLiteral(":/Icon/memwb_tab_hex.svg")
            : number == 65003 ? QStringLiteral(":/Icon/process_threads.svg")
            : number == 65004 ? QStringLiteral(":/Icon/process_main.svg")
            : number == 65005 ? QStringLiteral(":/Icon/behavior_analysis_network_on.svg")
            : number == 65006 ? QStringLiteral(":/Icon/disk_tools.svg")
            : QStringLiteral(":/Icon/process_list.svg");
        return QIcon(icon);
    }

    QIcon BrowseCategoryIcon(int number)
    {
        return ks::ui::MakeThemeAccentIcon(BrowseCategorySource(number));
    }

    // 图标与同一滚动内容中的轨道共用28px列宽；窄窗由专业视口整体横向滚动。
    class EventCategoryStrip final : public QWidget
    {
    public:
        explicit EventCategoryStrip(QWidget* parent) : QWidget(parent)
        {
            auto* row = new QHBoxLayout(this);
            row->setContentsMargins(4, 0, 4, 0);
            row->setSpacing(0);
            row->setAlignment(Qt::AlignLeft);
        }

        void fitRows()
        {
            const int height = KswordTheme::CompactIconButtonSize().height();
            if (minimumHeight() != height || maximumHeight() != height) setFixedHeight(height);
            setMinimumWidth(layout()->count() * KswordTheme::CompactIconButtonSize().width() + 8);
        }

    protected:
        void resizeEvent(QResizeEvent* event) override
        {
            QWidget::resizeEvent(event);
            fitRows();
        }

    };

    // 复用标准单元格绘制，仅让选中态仍能看出模型提供的严重度底色。
    class SegmentEventDelegate final : public QStyledItemDelegate
    {
    public:
        using QStyledItemDelegate::QStyledItemDelegate;

    protected:
        // 输入原单元格选项和模型索引，输出带严重度叠色及文字对比校准的标准选项。
        void initStyleOption(QStyleOptionViewItem* option, const QModelIndex& index) const override
        {
            QStyledItemDelegate::initStyleOption(option, index);
            const bool semantic = option->backgroundBrush.style() != Qt::NoBrush;
            option->features.setFlag(QStyleOptionViewItem::WrapText, semantic);
            option->textElideMode = semantic ? Qt::ElideNone : Qt::ElideRight;
            if (option->backgroundBrush.style() == Qt::NoBrush)
            {
                return; // 普通原始行完全保留共享表格主题及选择状态。
            }
            const auto risk = option->backgroundBrush.color(); // 原模型的半透明风险色。
            const auto blend = [&risk](const QColor& base)
            {
                const auto alpha = risk.alphaF(); // 只做半透明覆盖，不改变风险颜色档位。
                return QColor::fromRgbF(risk.redF() * alpha + base.redF() * (1 - alpha),
                    risk.greenF() * alpha + base.greenF() * (1 - alpha),
                    risk.blueF() * alpha + base.blueF() * (1 - alpha));
            };
            const auto selected = blend(option->palette.color(QPalette::Highlight)); // 保留选中强调与风险色。
            const auto normal = blend(option->palette.color(option->features & QStyleOptionViewItem::Alternate
                ? QPalette::AlternateBase : QPalette::Base)); // 与当前交替行实际底面一致。
            option->palette.setColor(QPalette::Highlight, selected);
            option->palette.setColor(QPalette::HighlightedText,
                KswordTheme::EnsureTextContrast(option->palette.color(QPalette::HighlightedText), selected));
            option->palette.setColor(QPalette::Text,
                KswordTheme::EnsureTextContrast(option->palette.color(QPalette::Text), normal));
        }
    };

    // 创建可复制的普通文本标签，归档路径始终按文本显示。
    QLabel* EvidenceLabel(QWidget* parent)
    {
        auto* label = new QLabel(parent); // 状态或来源说明。
        label->setWordWrap(true);
        label->setTextFormat(Qt::PlainText);
        label->setTextInteractionFlags(Qt::TextSelectableByMouse);
        return label;
    }

    // 为明确无来源的字段返回缺失标记，保留合法的零值。
    template<class Number>
    QString EvidenceNumber(const std::optional<Number>& value)
    {
        return value ? QString::number(static_cast<qulonglong>(*value)) : QStringLiteral("—");
    }

    // 详情沿用事件表的统一名称，保证表、瀑布和详情不会各自解释同一原行。
    QString RowLabel(const SegmentRow& row)
    {
        return SegmentEventName(row);
    }

    // 只接受十进制 u64。空输入表示该端点未限定。
    bool ParseBound(const QString& text, std::optional<quint64>& bound)
    {
        if (text.isEmpty())
        {
            bound.reset();
            return true;
        }
        for (const auto character : text) // 检查每个输入字符，拒绝符号和非十进制格式。
        {
            if (character < u'0' || character > u'9')
            {
                return false;
            }
        }
        bool valid = false; // Qt 返回的转换与溢出结果。
        bound = text.toULongLong(&valid);
        return valid;
    }

    // 仅用真实字段匹配关键字，缺失占位符不属于归档内容。
    template<class Number>
    bool MatchesNumber(const std::optional<Number>& value, const QString& keyword)
    {
        return value && EvidenceNumber(value).contains(keyword);
    }

    // 输入同包ETW解码投影和关键字，匹配既有名称及属性；不再次解码或查询现场。
    bool MatchesEtwKeyword(const SegmentRow& row, const QString& keyword)
    {
        if (!row.archivedEtw || !row.archivedEtw->filterProjection)
        {
            return false;
        }
        const auto& decoded = row.archivedEtw->filterProjection->row(); // 与详情共用原MonitorDock拥有型字段。
        return decoded.providerName.contains(keyword, Qt::CaseInsensitive)
            || decoded.eventName.contains(keyword, Qt::CaseInsensitive)
            || decoded.taskName.contains(keyword, Qt::CaseInsensitive)
            || decoded.opcodeName.contains(keyword, Qt::CaseInsensitive)
            || decoded.levelText.contains(keyword, Qt::CaseInsensitive)
            || decoded.detailSummary.contains(keyword, Qt::CaseInsensitive)
            || decoded.detailVisibleText.contains(keyword, Qt::CaseInsensitive);
    }

    // 映射文件回执；失败位置由调用者附在文本后。
    QString EndText(SegmentEnd result)
    {
        switch (result)
        {
        case SegmentEnd::Complete:
            return sourceText(QStringLiteral("归档已读至文件末尾。"));
        case SegmentEnd::Truncated:
            return sourceText(QStringLiteral("归档尾部不完整。"));
        case SegmentEnd::Invalid:
            return sourceText(QStringLiteral("归档封装或记录校验失败。"));
        case SegmentEnd::Unsupported:
            return sourceText(QStringLiteral("归档版本、编码或必需记录不受支持。"));
        case SegmentEnd::PreviewLimit:
            return sourceText(QStringLiteral("已达到离线预览上限。"));
        case SegmentEnd::Canceled:
            return sourceText(QStringLiteral("已取消读取。"));
        case SegmentEnd::Unavailable:
            return sourceText(QStringLiteral("无法读取归档文件。"));
        case SegmentEnd::WrongSample:
            return sourceText(QStringLiteral("归档文件与所选项目或采样不匹配。"));
        case SegmentEnd::InvalidCheckpoint:
            return sourceText(QStringLiteral("无法验证项目检查点或其引用的归档数据。"));
        case SegmentEnd::IncompleteSample:
            return sourceText(QStringLiteral("归档尚未收尾。"));
        case SegmentEnd::InvalidCallbackBatch:
            return sourceText(QStringLiteral("KSwordARK 回调归档读取或核验失败。"));
        case SegmentEnd::CallbackProjectRequired:
            return sourceText(QStringLiteral("请从项目与采样打开 KSwordARK 回调归档。"));
        }
        return {};
    }
}

// 表格只保存原行索引及语义行标志；两种行共用原始坐标、详情及导出模型。
class SegmentTableModel final : public QAbstractTableModel
{
public:
    // 输入真实视图owner；图标查询只借用归档路径，不打开当前PID或改写名称。
    explicit SegmentTableModel(QObject* parent = nullptr) : QAbstractTableModel(parent)
    {
        m_iconRead = new ks::ui::AsyncOperation(this); // 单个在途共享异步槽，快照换代合并请求。
        m_processPlaceholder = ks::ui::MakeThemeAccentIcon(QIcon(QStringLiteral(":/Icon/process_main.svg"))); // 动态主题占位。
    }

    // 关闭回投门禁；后台图标查询只持值路径及QImage，不持模型指针。
    ~SegmentTableModel() override
    {
        m_iconRead->close();
    }

    // model 接收展平的真实行，根层返回当前结果的行数及固定列数。
    int rowCount(const QModelIndex& parent = {}) const override
    {
        return parent.isValid() ? 0 : static_cast<int>(m_indices.size());
    }

    int columnCount(const QModelIndex& parent = {}) const override
    {
        return parent.isValid() ? 0 : 8;
    }

    // 将指定单元格映射到冻结行。进程列只显示真正可证实的名称。
    QVariant data(const QModelIndex& index, int role) const override
    {
        const auto* row = at(index.row()); // 该视图行对应的归档记录。
        if (!index.isValid() || !row)
        {
            return {};
        }
        const bool semantic = m_semanticRows.at(index.row()); // 此显示行是原行下方的规则释义。
        const auto& meaning = m_semantics.at(m_indices.at(index.row())); // 同原行已核对的规则结果。
        if (role == Qt::BackgroundRole && semantic)
        {
            // 固定风险色保留数据语义，低透明度整行覆盖不改变普通事件行底色。
            const QColor colors[] = {QColor(40, 170, 90, 44), QColor(220, 185, 30, 48),
                QColor(235, 130, 35, 48), QColor(220, 55, 55, 48)}; // 绿、黄、橙、红。
            return QBrush(colors[std::clamp(meaning.severity, 0, 3)]);
        }
        if (role == Qt::FontRole && semantic && index.column() == 5)
        {
            QFont font; // 仅强调语义解析，应用字体仍由共享视图提供。
            font.setBold(true);
            return font;
        }
        if (role == Qt::DecorationRole && index.column() == 2)
        {
            return m_icons.value(row->processImagePath, m_processPlaceholder); // 异步图标前使用主题占位。
        }
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole)
        {
            return {};
        }
        if (index.column() == 2 && role == Qt::ToolTipRole)
        {
            if (row->network && row->network->processImage)
            {
                // 资料创建代次只描述已采名称所属窗口，与原包的强实例归属分别呈现。
                return row->processImagePath + QStringLiteral(" · ") +
                    sourceText(QStringLiteral("名称资料创建 FILETIME：%1"))
                        .arg(row->network->processImage->creationFileTime);
            }
            const auto identity = sourceText(QStringLiteral("PID %1 · FILETIME %2"))
                .arg(EvidenceNumber(row->pid), EvidenceNumber(row->processCreationFileTime));
            if (row->processImagePath.isEmpty())
            {
                return sourceText(QStringLiteral("名称未采集")) + QStringLiteral(" · ") + identity;
            }
            return row->processImagePath + QStringLiteral(" · ") + identity;
        }
        if (index.column() == 0 && role == Qt::ToolTipRole)
        {
            const auto clock = SegmentEventClock(*row); // 悬停时仍展示该原行的真实时钟域。
            const auto time = clock ? SegmentEventClockGroupName(*clock) + QStringLiteral(" · ")
                + SegmentEventClockLabel(clock->domain, clock->value) : QStringLiteral("—");
            return sourceText(QStringLiteral("原始来源：%1\n事件时间：%2"))
                .arg(SegmentEventSourceIdentity(*row), time);
        }
        // 各列悬停与复制沿用同一完整文本，列宽省略不截断真实值。
        switch (index.column())
        {
        case 0:
            return QString::number(row->sequence);
        case 1:
            return SegmentEventTime(*row);
        case 2:
            return row->processName.isEmpty() ? sourceText(QStringLiteral("名称未采集")) : row->processName;
        case 3:
            return EvidenceNumber(row->pid);
        case 4:
            return EvidenceNumber(row->tid);
        case 5:
            return semantic ? meaning.text : RowLabel(*row);
        case 6:
            return m_targets.at(m_indices.at(index.row()));
        case 7:
            return m_results.at(m_indices.at(index.row()));
        default:
            return {};
        }
    }

    // 给 Qt 返回表头文本。轴列准确注明此段内使用的时钟域。
    QVariant headerData(int section, Qt::Orientation direction, int role) const override
    {
        if (direction == Qt::Horizontal && section == 1 && role == Qt::ToolTipRole)
        {
            return sourceText(QStringLiteral("当前已读窗口按时钟及来源代次分组，同组按原始时间升序排列；未知身份保留归档顺序，不表示全采样时间对齐。"));
        }
        if (direction == Qt::Horizontal && role == Qt::DisplayRole)
        {
            switch (section)
            {
            case 0:
                return sourceText(QStringLiteral("编号"));
            case 1:
                return sourceText(QStringLiteral("时间"));
            case 2:
                return sourceText(QStringLiteral("进程名"));
            case 3:
                return QStringLiteral("PID");
            case 4:
                return QStringLiteral("TID");
            case 5:
                return sourceText(QStringLiteral("操作名"));
            case 6:
                return sourceText(QStringLiteral("对象/路径"));
            case 7:
                return sourceText(QStringLiteral("结果"));
            }
        }
        return QAbstractTableModel::headerData(section, direction, role);
    }

    // 通过模型事务替换可见索引；调用方在提交后恢复原锚点。
    void replace(std::shared_ptr<const SegmentSnapshot> snapshot, const QList<qsizetype>& indices,
        QList<SegmentEventSemantic> semantics, bool includeSemantics = true,
        const QSet<qsizetype>& rawVisible = {})
    {
        beginResetModel();
        m_snapshot = std::move(snapshot);
        m_semantics = std::move(semantics);
        m_indices.clear();
        m_semanticRows.clear();
        m_targets.clear();
        m_results.clear();
        m_recordCount = indices.size();
        // 单元格绘制不再次遍历原字段；目标与结果和原始行共享固定下标。
        if (includeSemantics)
        {
            for (const auto& row : m_snapshot->rows) // 瀑布不读单元格文本，不重复投影对象和结果。
            {
                const auto target = SegmentEventTarget(row); // 当前原包对象，无值保持明确缺失。
                const auto result = SegmentEventResult(row); // 当前原包结果，不从零错误码猜成功。
                m_targets.append(target.isEmpty() ? QStringLiteral("—") : target);
                m_results.append(result.isEmpty() ? QStringLiteral("—") : result);
            }
        }
        for (const auto sourceIndex : indices) // 每条原记录只追加一次，释义紧随且不参与独立排序。
        {
            if (!includeSemantics || rawVisible.contains(sourceIndex))
            {
                m_indices.append(sourceIndex);
                m_semanticRows.append(false);
            }
            if (includeSemantics && !m_semantics.at(sourceIndex).text.isEmpty())
            {
                m_indices.append(sourceIndex);
                m_semanticRows.append(true);
            }
        }
        endResetModel();
        if (includeSemantics)
        {
            requestProcessIcons(); // 纯瀑布投影不请求图标，不产生重复Shell任务。
        }
    }

    // 返回当前可见原记录数；语义行不算新证据或新的瀑布点。
    qsizetype recordCount() const
    {
        return m_recordCount;
    }

    // 返回视图行绑定的记录，超出当前范围时返回 nullptr。
    const SegmentRow* at(int row) const
    {
        return m_snapshot && row >= 0 && row < m_indices.size() ? &m_snapshot->rows.at(m_indices.at(row)) : nullptr;
    }

    // 在显示范围内按原始通道坐标定位行，找不到返回无效索引。
    QModelIndex locate(SegmentRowAnchor anchor, bool semantic = false) const
    {
        QModelIndex original; // 语义消失时仍可回到同一原包，不跳到另一记录。
        for (int row = 0; row < rowCount(); ++row) // 只遍历受配额限制的视图行。
        {
            if (RowAnchor(*at(row)) == anchor)
            {
                if (m_semanticRows.at(row) == semantic)
                {
                    return index(row, 0);
                }
                original = index(row, 0);
            }
        }
        return original;
    }

    // 输入视图行号，返回是否是语义行；供选择恢复使用，不改变原包锚点。
    bool isSemantic(int row) const
    {
        return row >= 0 && row < m_semanticRows.size() && m_semanticRows.at(row);
    }

    // 语言变更仅通知表头与可见行文案，保持当前模型和选择。
    void retranslate()
    {
        emit headerDataChanged(Qt::Horizontal, 0, 7);
        if (rowCount())
        {
            emit dataChanged(index(0, 0), index(rowCount() - 1, 7));
        }
    }

private:
    // 输入为当前模型已发布的归档路径；后台复用系统Shell图标，UI回投只更新装饰角色。
    void requestProcessIcons()
    {
        QSet<QString> wanted; // 当前可见原记录需要的路径，缓存不跨所有历史窗口无限增长。
        for (const auto sourceIndex : m_indices)
        {
            const auto& path = m_snapshot->rows.at(sourceIndex).processImagePath; // 已采名称资料中的原路径。
            if (!path.isEmpty())
            {
                wanted.insert(path);
            }
        }
        for (auto icon = m_icons.begin(); icon != m_icons.end();)
        {
            icon = wanted.contains(icon.key()) ? std::next(icon) : m_icons.erase(icon); // 移除不再显示的历史图标。
        }
        QStringList pending; // 一次提交全部未命中路径，重复原始/语义行不重复查询。
        for (const auto& path : wanted)
        {
            if (!m_icons.contains(path))
            {
                pending.append(path);
            }
        }
        if (pending.isEmpty())
        {
            m_iconRead->cancel(); // 当前图标已齐，不接收上一可见窗口的迟到装饰。
            return;
        }
        m_iconRead->submit<QStringList, QHash<QString, QImage>>(std::move(pending),
            [](const QStringList& paths, const ks::ui::AsyncOperationToken& token)
            {
                // COM及HICON由当前工作线程释放，禁止将QPixmap或页面对象送入worker。
                struct ComScope
                {
                    bool initialized = SUCCEEDED(::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)); // 当前线程COM所有权。
                    // 只撤销当前工作线程本次成功的COM初始化。
                    ~ComScope()
                    {
                        if (initialized)
                        {
                            ::CoUninitialize();
                        }
                    }
                } com;
                QHash<QString, QImage> images; // 拥有型像素结果，不携带原生图标句柄。
                for (const auto& path : paths)
                {
                    if (token.isCanceled())
                    {
                        break;
                    }
                    SHFILEINFOW shell{}; // 当前原路径对应的Shell缓存图标。
                    const auto found = ::SHGetFileInfoW(reinterpret_cast<const wchar_t*>(path.utf16()), 0,
                        &shell, sizeof(shell), SHGFI_ICON | SHGFI_SMALLICON); // 仅工作线程执行，失败保留占位。
                    images.insert(path, found && shell.hIcon ? QImage::fromHICON(shell.hIcon) : QImage());
                    if (shell.hIcon)
                    {
                        ::DestroyIcon(shell.hIcon);
                    }
                }
                return images;
            }, [this](const QHash<QString, QImage>& images, std::uint64_t)
            {
                for (auto image = images.cbegin(); image != images.cend(); ++image)
                {
                    m_icons.insert(image.key(), image.value().isNull()
                        ? m_processPlaceholder
                        : QIcon(QPixmap::fromImage(image.value()))); // 真实图标保留多色，不按当前PID换图。
                }
                if (rowCount())
                {
                    emit dataChanged(index(0, 2), index(rowCount() - 1, 2), {Qt::DecorationRole});
                }
                return true;
            }, [](std::exception_ptr) {}); // 图标失败不影响真实事件及完整详情显示。
    }

    std::shared_ptr<const SegmentSnapshot> m_snapshot; // 归档的整份只读投影。
    ks::ui::AsyncOperation* m_iconRead = nullptr; // 归档路径图标的唯一异步工作槽。
    QHash<QString, QIcon> m_icons; // 当前窗口的路径图标，绝不按可能复用的PID缓存。
    QIcon m_processPlaceholder; // 无归档路径或Shell未命中时的共享主题图标。
    QList<qsizetype> m_indices; // 当前显示的源行号，按段内记录顺序。
    QList<bool> m_semanticRows; // 与显示行等长，标明是否为原记录下的规则语义行。
    QList<SegmentEventSemantic> m_semantics; // 与冻结原始行等长的已核对语义及风险色。
    QStringList m_targets; // 同包对象/路径的完整显示文本。
    QStringList m_results; // 同包结果的完整显示文本。
    qsizetype m_recordCount = 0; // 去除语义重复后的可见原始记录数。
};

// 按完整时钟身份分别缩放瀑布；不同QPC时钟和代次不互相换算或混排。
// 仅调整当前视口的行；滚动或列宽变化时分批计算，不扫描整份模型。
class VisibleSemanticRowHeights final : public QObject
{
public:
    VisibleSemanticRowHeights(QTableView* table, SegmentTableModel* model)
        : QObject(table), m_table(table), m_model(model)
    {
        m_timer.setSingleShot(true);
        connect(&m_timer, &QTimer::timeout, this, [this] { updateVisible(); });
        connect(table->verticalScrollBar(), &QScrollBar::valueChanged, this, [this] { schedule(); });
        connect(table->horizontalHeader(), &QHeaderView::sectionResized, this, [this] { schedule(); });
        connect(model, &QAbstractItemModel::modelReset, this, [this] { schedule(); });
        table->viewport()->installEventFilter(this);
    }

protected:
    bool eventFilter(QObject* watched, QEvent* event) override
    {
        if (watched == m_table->viewport() && (event->type() == QEvent::Resize || event->type() == QEvent::Show ||
            event->type() == QEvent::FontChange || event->type() == QEvent::StyleChange)) schedule();
        return QObject::eventFilter(watched, event);
    }

private:
    void schedule()
    {
        if (m_updating) return; // 行高调整自身的滚动信号不重置本批游标。
        m_nextRow = -1;
        m_timer.start(0);
    }
    void updateVisible()
    {
        if (!m_table->isVisible() || m_model->rowCount() == 0) return;
        const int first = qMax(0, m_table->rowAt(0));
        int row = m_nextRow < 0 ? first : qMax(first, m_nextRow);
        QElapsedTimer budget; budget.start();
        int count = 0;
        m_updating = true;
        while (row < m_model->rowCount() && m_table->verticalHeader()->sectionViewportPosition(row) < m_table->viewport()->height())
        {
            if (m_model->isSemantic(row)) m_table->resizeRowToContents(row);
            else if (m_table->rowHeight(row) != m_table->verticalHeader()->defaultSectionSize())
                m_table->setRowHeight(row, m_table->verticalHeader()->defaultSectionSize());
            ++row;
            if (++count >= 128 || budget.elapsed() >= 4) break;
        }
        m_updating = false;
        if (row < m_model->rowCount() && m_table->verticalHeader()->sectionViewportPosition(row) < m_table->viewport()->height())
        {
            m_nextRow = row;
            m_timer.start(0); // 继续当前视口尚未处理的行，不重新扫描已完成部分。
        }
        else m_nextRow = -1;
    }
    QTableView* m_table;
    SegmentTableModel* m_model;
    QTimer m_timer;
    int m_nextRow = -1;
    bool m_updating = false;
};

class SegmentWaterfall final : public QWidget
{
public:
    // 使用原生焦点和当前面板 palette，输入回调只影响本页显示。
    explicit SegmentWaterfall(QWidget* parent) : QWidget(parent)
    {
        setFocusPolicy(Qt::StrongFocus);
        setMinimumHeight(105);
        setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Expanding);
    }

    // 输入同一快照及SortSegmentEventRows稳定排序后的可见源行索引；同步更新瀑布，不持有索引引用。
    // 轴范围仍取完整快照，选区和类别沿用表格共用的原始身份；无返回值。
    void setRows(const SegmentSnapshot* segment, const QList<qsizetype>& orderedIndices,
        std::optional<SegmentRowAnchor> selected, const QList<int>& categories)
    {
        const auto identity = segment->path + u'\n' + segment->projectId + u'\n' + segment->sampleId;
        if (identity != m_identity) m_windows.clear();
        m_identity = identity;
        m_rows.clear();
        m_ranges.clear();
        m_activity = segment->activity; // 已核验全前缀活动独立于表格最近窗口。
        if (m_activity.isEmpty())
        {
            for (const auto& row : segment->rows)
            {
                AddSegmentActivity(m_activity, row); // 实时和旧独立入口仍可显示其实际可用范围。
            }
        }
        for (auto activity = m_activity.cbegin(); activity != m_activity.cend(); ++activity)
        {
            auto& range = m_ranges[activity.key()]; // 摘要保留原时钟域，绝不伪造事件跳转坐标。
            range.clock = activity->clock;
            range.minimum = activity->minimum;
            range.maximum = activity->maximum;
            range.lanes = categories;
            for (const auto& [bucket, category] : activity->points)
            {
                range.lanes.append(category);
            }
        }
        m_selected = selected;
        m_dragging = false; // 新快照发布取消旧像素手势，不让旧时钟键访问已撤出的轴。
        m_keyAnchor.reset(); // 过滤或快照换代后，旧键盘范围草稿不能继续解释新行集。
        for (const auto& row : segment->rows) // 轴范围来自整份预览，过滤不重定位轴。
        {
            const auto clock = SegmentEventClock(row); // 使用事件自身声明的时钟，不以QPC覆盖FILETIME。
            const auto key = clock ? SegmentEventClockKey(*clock) : QString(); // 未知身份保留在表中，不制造共同时间轴。
            if (!key.isEmpty())
            {
                auto& range = m_ranges[key]; // 每个完整身份独立维护刻度和类别。
                if (!range.minimum) range.lanes = categories;
                range.clock = *clock;
                range.minimum = range.minimum ? std::min(*range.minimum, clock->value) : clock->value;
                range.maximum = range.maximum ? std::max(*range.maximum, clock->value) : clock->value;
                range.lanes.append(laneKey(row));
            }
        }
        for (auto& range : m_ranges) // 每个时钟的类别独立排序，泳道编号不跨域复用。
        {
            std::sort(range.lanes.begin(), range.lanes.end());
            range.lanes.erase(std::unique(range.lanes.begin(), range.lanes.end()), range.lanes.end());
        }
        for (auto window = m_windows.begin(); window != m_windows.end();)
        {
            const auto found = m_ranges.constFind(window.key());
            if (found == m_ranges.cend() || window->last < *found->minimum || window->first > *found->maximum)
                window = m_windows.erase(window);
            else
            {
                window->first = std::max(window->first, *found->minimum);
                window->last = std::min(window->last, *found->maximum);
                ++window;
            }
        }
        for (const auto sourceIndex : orderedIndices) // 与表格共用已排序原行，不创建临时表模型。
        {
            const auto& row = segment->rows.at(sourceIndex); // 当前快照内的原始行，载荷和RowAnchor不复制换源。
            const auto clock = SegmentEventClock(row); // 筛选视图只生成可定位的有时钟记录。
            const auto key = clock ? SegmentEventClockKey(*clock) : QString(); // 与完整快照使用同一可比较资格。
            if (!key.isEmpty())
            {
                m_rows.append({*clock, key, laneKey(row), RowAnchor(row)});
                ++m_ranges[key].visibleCount; // 当前可见标记数决定该轴的最小绘制高度。
            }
        }
        // 输入已按相同clockKey/原始刻度稳定排序；排除未知时钟不改变已知组及同刻度原始顺序。
        setEnabled(!m_ranges.isEmpty()); // 空筛选仍可重新框选、缩放或右键恢复。
        // 单时钟默认完整展示本窗口时间范围；不能按事件数把后段节点推到数千像素外。
        qsizetype requestedHeight = 0; // 多时钟仍各自保留标签及可操作高度。
        for (auto clock = m_ranges.cbegin(); clock != m_ranges.cend(); ++clock)
        {
            requestedHeight += domainBandHeight(clock.key());
        }
        setMinimumHeight(static_cast<int>(std::clamp<qsizetype>(requestedHeight, 240, 8000)));
        int columns = static_cast<int>(BrowseCategories().size());
        for (auto clock = m_ranges.cbegin(); clock != m_ranges.cend(); ++clock)
            columns = std::max(columns, laneCount(clock.key()));
        setMinimumWidth(columns * KswordTheme::CompactIconButtonSize().width() + 8);
        update();
    }

    // 输入原包锚点或空选择，只更新高亮；切换原生详情时清除API标记，保持QPC轴和窗口。
    void setSelected(std::optional<SegmentRowAnchor> anchor)
    {
        m_selected = anchor;
        update();
    }

    // 拖动期间不得替换像素映射范围，单次手势固定在起始时钟域。
    bool isDragging() const { return m_dragging; }

    // 实际已应用的时间条件与拖动草稿分离；重筛选后仍保留边界条。
    void setTimeSelection(const QString& key, std::optional<quint64> low, std::optional<quint64> high)
    {
        m_selectionClock = key;
        m_selectionLow = low;
        m_selectionHigh = high;
        update();
    }

    std::function<void(SegmentRowAnchor)> pick; // 点击或键盘定位后的原始通道坐标。
    std::function<void(const QString&, quint64, std::optional<quint64>)> range; // 完整时钟身份内的半开范围。
    std::function<void()> beginInteraction; // 手势开始即冻结显示，防止在途归档回投更换时间轴。
    std::function<void()> resetRange; // 只清除时间条件与缩放，不改变类别、来源或采集。

protected:
    // 分别绘制 QPC 与 FILETIME 区域；不同域各自使用自己的真实刻度范围。
    void paintEvent(QPaintEvent* event) override
    {
        QPainter painter(this); // 当前面板的绘制上下文。
        if (m_ranges.isEmpty())
        {
            return;
        }
        const auto ink = palette().color(QPalette::Text); // 继承窗口文字角色。
        const auto accent = palette().color(QPalette::Highlight); // 主题强调色。
        painter.setPen(ink);
        for (auto group = m_ranges.cbegin(); group != m_ranges.cend(); ++group)
        {
            const auto& domain = group.key(); // 以下坐标函数只接受完整时钟键。
            const auto& range = clockRange(domain); // 当前泳道所属时钟的独立端点。
            const auto bounds = domainBounds(domain); // 域标签区域与数据绘图区分开。
            const auto axis = plot(domain); // 每个域独立映射真实最小与最大刻度。
            const auto window = visibleWindow(domain);
            const auto minimum = SegmentEventClockLabel(range.clock.domain, window.first);
            const auto maximum = SegmentEventClockLabel(range.clock.domain, window.last);
            const auto title = sourceText(QStringLiteral("%1 · %2"))
                .arg(SegmentEventClockGroupName(range.clock), minimum); // 轴名与选择器显示相同身份。
            painter.setPen(ink);
            painter.drawText(QRect(bounds.left(), bounds.top(), bounds.width(), fontMetrics().height()),
                Qt::AlignLeft | Qt::AlignVCenter, fontMetrics().elidedText(title, Qt::ElideMiddle, bounds.width()));
            painter.drawText(QRect(bounds.left(), bounds.bottom() - fontMetrics().height(), bounds.width(),
                    fontMetrics().height()), Qt::AlignRight | Qt::AlignVCenter, maximum);
            if (m_dragging && domain == m_dragDomain)
            {
                QColor fill = accent; // 范围草稿使用半透明主题强调色。
                fill.setAlpha(50);
                const QRect band(QPoint(axis.left(), m_origin.y()), QPoint(axis.right(), m_cursor.y()));
                painter.fillRect(band.normalized().intersected(axis), fill);
                painter.setPen(QPen(accent, 2));
                painter.drawLine(axis.left(), band.top(), axis.right(), band.top());
                painter.drawLine(axis.left(), band.bottom(), axis.right(), band.bottom());
            }
            else if (domain == m_selectionClock && (m_selectionLow || m_selectionHigh)
                && (!m_selectionHigh || *m_selectionHigh > 0))
            {
                const auto low = m_selectionLow.value_or(*range.minimum);
                const auto high = m_selectionHigh ? *m_selectionHigh - 1 : *range.maximum;
                if (low <= window.last && high >= window.first)
                {
                    const int firstY = tickY(domain, std::max(low, window.first));
                    const int lastY = tickY(domain, std::min(high, window.last));
                    QColor fill = accent;
                    fill.setAlpha(32);
                    painter.fillRect(QRect(QPoint(axis.left(), firstY), QPoint(axis.right(), lastY)).normalized(), fill);
                    painter.setPen(QPen(accent, 2));
                    painter.drawLine(axis.left(), firstY, axis.right(), firstY);
                    painter.drawLine(axis.left(), lastY, axis.right(), lastY);
                }
            }

            painter.setPen(palette().color(QPalette::Mid));
            for (int lane = 0; lane < laneCount(domain); ++lane) // 每域的类别泳道互相独立。
            {
                const int x = laneX(domain, lane); // 当前域内该泳道的水平坐标。
                painter.drawLine(x, axis.top(), x, axis.bottom());
            }

            // 灰点为累计活动摘要，亮点为当前匹配窗口；桶位置与真实代表原包身份分别保留。
            painter.save();
            painter.setOpacity(0.45);
            painter.setPen(Qt::NoPen);
            painter.setBrush(ink);
            QSet<QPoint> contextPainted; // 同像素合并只减少重绘，不淘汰累计历史。
            const auto activity = m_activity.constFind(domain); // 同一时钟摘要已在setRows生成。
            if (activity != m_activity.cend())
            {
                for (const auto& [bucket, category] : activity->points)
                {
                    const auto value = std::clamp(bucket << activity->shift, activity->minimum, activity->maximum); // 桶起点只用于近似打点。
                    if (value < window.first || value > window.last)
                    {
                        continue;
                    }
                    const auto lane = std::lower_bound(range.lanes.cbegin(), range.lanes.cend(), category) - range.lanes.cbegin();
                    const QPoint position(laneX(domain, static_cast<int>(lane)), tickY(domain, value)); // 桶位置不冒充原包时间。
                    if (!contextPainted.contains(position))
                    {
                        contextPainted.insert(position);
                        painter.drawEllipse(position, 2, 2);
                    }
                }
            }
            painter.restore();

            std::optional<QPoint> selected; // 每个域最多保留一个当前选择点。
            QSet<QPoint> painted; // 同像素的密集记录共用字形，原记录及键盘导航不删减。
            for (const auto& row : m_rows)
            {
                if (row.key != domain)
                {
                    continue;
                }
                if (row.clock.value < window.first || row.clock.value > window.last) continue;
                const auto position = markPosition(row); // 原始刻度及来源类别映射到当前域。
                if (m_selected == row.anchor)
                {
                    selected = position;
                }
                // 当前窗口也仅打点，精确选择仍交给原事件表和详情。
                const QRect node(position - QPoint(3, 3), QSize(6, 6));
                if (!event->rect().intersects(node) || painted.contains(position)) continue;
                painted.insert(position);
                painter.setPen(Qt::NoPen);
                painter.setBrush(accent);
                painter.drawEllipse(position, 3, 3);
            }
            if (selected)
            {
                painter.setPen(QPen(accent, 2));
                painter.setBrush(Qt::NoBrush);
                const int radius = 5; // 所选事件只加细环，不恢复大图标。
                painter.drawEllipse(*selected, radius, radius);
            }
            if (range.visibleCount == 0 && (activity == m_activity.cend() || activity->points.empty()))
            {
                painter.setPen(ink);
                painter.drawText(axis, Qt::AlignCenter | Qt::TextWordWrap,
                    sourceText(QStringLiteral("没有记录符合当前筛选。")));
            }
        }
        if (hasFocus() && m_keyboardFocus)
        {
            painter.setPen(QPen(ink, 1, Qt::DotLine));
            painter.drawRect(rect().adjusted(0, 0, -1, -1));
        }
    }

    // 开始显示范围草稿，并固定该次鼠标手势的时钟域。
    void mousePressEvent(QMouseEvent* event) override
    {
        if (event->button() == Qt::RightButton)
        {
            if (beginInteraction) beginInteraction();
            m_dragging = false;
            m_keyAnchor.reset();
            m_windows.clear();
            m_selectionLow.reset();
            m_selectionHigh.reset();
            if (resetRange) resetRange();
            update();
            event->accept();
            return;
        }
        m_keyboardFocus = false;
        const auto position = event->position().toPoint(); // Qt逻辑坐标中的鼠标落点。
        const auto domain = domainAt(position.y()); // 两个时钟区各自命中原始时间范围。
        if (domain && event->button() == Qt::LeftButton && plot(*domain).contains(position))
        {
            setFocus(Qt::MouseFocusReason); // 点击瀑布后保留方向键定位入口，不把焦点留在旧表行。
            m_dragDomain = *domain;
            m_cursor = m_origin = position;
            m_dragging = true;
            if (beginInteraction)
            {
                beginInteraction();
            }
            update();
        }
    }

    // 滚轮只改变当前时钟的可见窗口，鼠标所指时刻保持在同一屏幕位置。
    void wheelEvent(QWheelEvent* event) override
    {
        if (m_dragging) { event->accept(); return; } // 框选手势期间保持起始像素映射不变。
        const auto position = event->position().toPoint();
        const auto domain = domainAt(position.y());
        if (!domain || !plot(*domain).contains(position)) return;
        const auto& range = clockRange(*domain);
        const auto fullSpan = *range.maximum - *range.minimum;
        const auto window = visibleWindow(*domain);
        if (!fullSpan) { event->accept(); return; }
        const double steps = event->angleDelta().y() ? event->angleDelta().y() / 120.0
            : event->pixelDelta().y() / 60.0;
        if (!steps) return;
        const auto axis = plot(*domain);
        const long double anchor = std::clamp(static_cast<long double>(position.y() - axis.top())
            / std::max(1, axis.height() - 1), 0.0L, 1.0L);
        const auto span = window.last - window.first;
        const long double scaled = static_cast<long double>(span) * std::pow(0.8L, std::clamp(steps, -8.0, 8.0));
        const auto nextSpan = scaled >= static_cast<long double>(fullSpan) ? fullSpan
            : scaled <= 1 ? quint64(1) : static_cast<quint64>(scaled);
        const long double offset = static_cast<long double>(window.first - *range.minimum)
            + anchor * static_cast<long double>(span) - anchor * static_cast<long double>(nextSpan);
        const auto maxOffset = fullSpan - nextSpan;
        const auto nextOffset = offset <= 0 ? quint64(0) : offset >= static_cast<long double>(maxOffset)
            ? maxOffset : static_cast<quint64>(offset);
        const ClockWindow next{*range.minimum + nextOffset, *range.minimum + nextOffset + nextSpan};
        if (next.first != window.first || next.last != window.last)
        {
            if (beginInteraction) beginInteraction();
            m_windows.insert(*domain, next);
            update();
        }
        event->accept();
    }

    // 拖动只预览，限制在起始域自己的绘图区，不跨入另一时钟轴。
    void mouseMoveEvent(QMouseEvent* event) override
    {
        if (m_dragging)
        {
            const auto axis = plot(m_dragDomain); // 拖动过程不重新推断或切换域。
            m_cursor.setY(std::clamp(event->position().toPoint().y(), axis.top(), axis.bottom()));
            update();
        }
    }

    // 点按选择最近可见记录，拖动同时支持正向及反向且提交半开区间。
    void mouseReleaseEvent(QMouseEvent* event) override
    {
        if (!m_dragging || event->button() != Qt::LeftButton)
        {
            return;
        }
        mouseMoveEvent(event);
        m_dragging = false;
        if (std::abs(m_origin.y() - m_cursor.y()) >= 4)
        {
            emitRange(m_dragDomain, tick(m_dragDomain, m_origin.y()), tick(m_dragDomain, m_cursor.y()));
        }
        else if (pick)
        {
            std::optional<SegmentRowAnchor> closest; // 可见亮点和累计灰点共同选择最近的真实原包。
            int nearest = 13; // 保留原12逻辑像素命中阈值，同距时优先当前可见行。
            const auto consider = [&](QPoint position, SegmentRowAnchor anchor) {
                const int distance = (position - m_origin).manhattanLength(); // 与原绘点使用同一逻辑坐标。
                if (distance < nearest && anchor.sequence)
                {
                    nearest = distance;
                    closest = anchor;
                }
            };
            const auto window = visibleWindow(m_dragDomain); // 缩放后窗外点不能被轴端钳位误选。
            for (const auto& row : m_rows)
            {
                if (row.key == m_dragDomain && row.clock.value >= window.first && row.clock.value <= window.last)
                {
                    consider(markPosition(row), row.anchor);
                }
            }
            const auto activity = m_activity.constFind(m_dragDomain); // 摘要只提供原始代表锚点，不按桶号造序号。
            if (activity != m_activity.cend())
            {
                const auto& lanes = clockRange(m_dragDomain).lanes; // 与paintEvent共用类别泳道。
                for (const auto& [point, anchor] : activity->anchors)
                {
                    if (!anchor.segment)
                    {
                        continue; // 历史灰点须有实际归档段；实时亮点segment=0仍由上面的可见行选择。
                    }
                    const auto value = std::clamp(point.first << activity->shift, activity->minimum, activity->maximum);
                    if (value < window.first || value > window.last)
                    {
                        continue;
                    }
                    const auto lane = std::lower_bound(lanes.cbegin(), lanes.cend(), point.second) - lanes.cbegin();
                    consider(QPoint(laneX(m_dragDomain, static_cast<int>(lane)), tickY(m_dragDomain, value)), anchor);
                }
            }
            if (closest)
            {
                pick(*closest);
            }
        }
        update();
    }

    // 方向键按时钟域和原始刻度访问记录；Shift范围不可跨时钟域。
    void keyPressEvent(QKeyEvent* event) override
    {
        m_keyboardFocus = true;
        const auto current = std::find_if(m_rows.cbegin(), m_rows.cend(), [this](const Mark& mark) {
            return m_selected == mark.anchor;
        });
        if (event->key() == Qt::Key_Escape)
        {
            m_dragging = false;
            m_keyAnchor.reset();
        }
        else if (event->key() == Qt::Key_Return && m_keyAnchor && current != m_rows.cend())
        {
            if (SegmentEventClockKey(*m_keyAnchor) == current->key)
            {
                emitRange(current->key, m_keyAnchor->value, current->clock.value);
            }
            m_keyAnchor.reset();
        }
        else if (m_rows.isEmpty() || (event->key() != Qt::Key_Up && event->key() != Qt::Key_Down))
        {
            QWidget::keyPressEvent(event);
            return;
        }
        else
        {
            const bool down = event->key() == Qt::Key_Down; // 下键进入更晚刻度，上键进入更早刻度。
            const auto row = current == m_rows.cend() ? 0 : current - m_rows.cbegin(); // 当前可见刻度行。
            if ((event->modifiers() & Qt::ShiftModifier) &&
                (!m_keyAnchor || SegmentEventClockKey(*m_keyAnchor) != m_rows.at(row).key))
            {
                m_keyAnchor = m_rows.at(row).clock;
            }
            if (!(event->modifiers() & Qt::ShiftModifier))
            {
                m_keyAnchor.reset();
            }
            auto next = current == m_rows.cend() ? 0 : std::clamp<qsizetype>(row + (down ? 1 : -1), 0, m_rows.size() - 1);
            if ((event->modifiers() & Qt::ShiftModifier) && m_keyAnchor &&
                m_rows.at(next).key != SegmentEventClockKey(*m_keyAnchor))
            {
                next = row; // Shift到域边界停止扩选，普通方向键仍可进入另一个时钟域。
            }
            if (pick)
            {
                pick(m_rows.at(next).anchor);
            }
        }
        update();
    }

    // 键盘进入时绘出焦点，鼠标点击不显示额外焦点矩形。
    void focusInEvent(QFocusEvent* event) override
    {
        m_keyboardFocus = event->reason() != Qt::MouseFocusReason;
        QWidget::focusInEvent(event);
        update();
    }

private:
    struct ClockWindow { quint64 first, last; };

    ClockWindow visibleWindow(const QString& domain) const
    {
        const auto found = m_windows.constFind(domain);
        return found == m_windows.cend() ? ClockWindow{*clockRange(domain).minimum, *clockRange(domain).maximum}
            : found.value();
    }

    int tickY(const QString& domain, quint64 tick) const
    {
        const auto window = visibleWindow(domain);
        const long double fraction = window.first == window.last ? 0.5L
            : tick <= window.first ? 0.0L : tick >= window.last ? 1.0L
            : static_cast<long double>(tick - window.first) / (window.last - window.first);
        const auto axis = plot(domain);
        return axis.top() + qRound(static_cast<double>(fraction) * std::max(0, axis.height() - 1));
    }
    struct Mark
    {
        SegmentEventClockPoint clock; // 事件原始时钟域与刻度，不做跨域换算。
        QString key; // 完整时钟与来源代次构成的稳定轴身份。
        int lane; // 原类别编号或网络记录的独立可视泳道。
        SegmentRowAnchor anchor; // 表内对应的实际通道和记录坐标。
    };

    struct ClockRange
    {
        SegmentEventClockPoint clock{}; // 当前轴的原始时钟身份，用于标题和单位。
        std::optional<quint64> minimum; // 当前时钟域完整快照中的最小原始刻度。
        std::optional<quint64> maximum; // 当前时钟域完整快照中的最大原始刻度。
        QList<int> lanes; // 当前时钟域实际出现的类别泳道。
        qsizetype visibleCount = 0; // 当前过滤后在本域绘制的事件标记数量。
    };

    // 输入已登记的完整时钟键，返回本次快照冻结的独立范围；不在绘制期间插入键。
    const ClockRange& clockRange(const QString& domain) const
    {
        return m_ranges.constFind(domain).value();
    }

    // 根据用户点击的纵坐标返回时钟域；只有单域时整个面板归该域。
    std::optional<QString> domainAt(int y) const
    {
        const auto probe = QPoint(rect().center().x(), y); // 命中点必须位于保留了四边留白的域面内部。
        for (auto group = m_ranges.cbegin(); group != m_ranges.cend(); ++group)
        {
            if (domainBounds(group.key()).contains(probe))
            {
                return group.key();
            }
        }
        return std::nullopt;
    }

    // 返回指定域的完整显示带，混合采样分别保留独立刻度区域。
    QRect domainBounds(const QString& domain) const
    {
        const auto bounds = rect().adjusted(4, 2, -4, -2); // 四周保留自绘边缘。
        qsizetype total = 0; // 各时钟的自然高度总和，仅用于分配绘图区。
        qsizetype before = 0; // 本轴前面的累计自然高度，不比较事件刻度。
        for (auto group = m_ranges.cbegin(); group != m_ranges.cend(); ++group)
        {
            const auto height = domainBandHeight(group.key()); // 本轴按可见事件密度留出空间。
            total += height;
            if (group.key() < domain)
            {
                before += height;
            }
        }
        const int top = static_cast<int>(bounds.height() * before / total); // 各轴边界共用整数映射，避免重叠。
        const int bottom = static_cast<int>(bounds.height() * (before + domainBandHeight(domain)) / total);
        return QRect(bounds.left(), bounds.top() + top, bounds.width(), bottom - top);
    }

    // 记录密度不扩大最小高度；单域随视口伸展，多域才使用内部纵向滚动。
    qsizetype domainBandHeight(const QString&) const
    {
        return 240;
    }

    // 域标签保留各自最小/最大刻度所在范围，避免与事件泳道文字重叠。
    QRect plot(const QString& domain) const
    {
        auto bounds = domainBounds(domain);
        bounds.setWidth(laneCount(domain) * KswordTheme::CompactIconButtonSize().width());
        const int inset = fontMetrics().height() + 2; // 顶端和底端为该域保留标签行。
        return bounds.adjusted(0, inset, 0, -inset);
    }

    // 只给网络记录一个显示位置，负值不会与归档的无符号类别编号相撞。
    static int laneKey(const SegmentRow& row)
    {
        return SegmentEventCategory(row);
    }

    // 返回指定域内的泳道数；横向显示类别仍只用于浏览，不改变过滤。
    int laneCount(const QString& domain) const
    {
        return static_cast<int>(clockRange(domain).lanes.size());
    }

    // 计算指定时钟域和泳道的中心。
    int laneX(const QString& domain, int lane) const
    {
        const auto axis = plot(domain); // 泳道定位只使用该时钟域的数据面。
        const int pitch = KswordTheme::CompactIconButtonSize().width();
        return axis.left() + lane * pitch + pitch / 2;
    }

    // 将记录映射到其时钟域内的纵向刻度与类别泳道。
    QPoint markPosition(const Mark& mark) const
    {
        const auto& range = clockRange(mark.key); // 当前点的独立刻度端点。
        const auto lane = std::lower_bound(range.lanes.cbegin(), range.lanes.cend(), mark.lane) - range.lanes.cbegin();
        return {laneX(mark.key, static_cast<int>(lane)), tickY(mark.key, mark.clock.value)};
    }

    // 按当前轴窗口解释框选像素，不把稀疏事件间的选择吸附成另一片时间。
    quint64 tick(const QString& domain, int y) const
    {
        const auto window = visibleWindow(domain);
        const auto axis = plot(domain);
        if (y <= axis.top() || window.first == window.last) return window.first;
        if (y >= axis.bottom()) return window.last;
        const auto span = window.last - window.first;
        const long double offset = static_cast<long double>(y - axis.top())
            / std::max(1, axis.height() - 1) * static_cast<long double>(span);
        return offset >= static_cast<long double>(span) ? window.last
            : window.first + static_cast<quint64>(offset);
    }

    // 范围包含两端命中的刻度，并把精确时钟域传给显示过滤。
    void emitRange(const QString& domain, quint64 first, quint64 last)
    {
        const auto [low, high] = std::minmax(first, last); // 顺拖与倒拖得到相同范围。
        if (range)
        {
            const auto end = high == std::numeric_limits<quint64>::max()
                ? std::nullopt : std::optional{high + 1}; // 半开终点避免最大无符号刻度溢出。
            range(domain, low, end);
        }
    }

    QList<Mark> m_rows; // 当前筛选中可定位的记录。
    QMap<QString, ClockRange> m_ranges; // 完整时钟身份到独立轴范围，不给未知QPC创建伪共同轴。
    SegmentActivitySummary m_activity; // 累计时间桶；不持有全量事件或载荷。
    QMap<QString, ClockWindow> m_windows;
    QString m_identity;
    QString m_selectionClock;
    std::optional<quint64> m_selectionLow, m_selectionHigh;
    std::optional<SegmentRowAnchor> m_selected; // 表与瀑布共用的选择身份。
    std::optional<SegmentEventClockPoint> m_keyAnchor; // 键盘范围的时钟域与刻度起点。
    QString m_dragDomain; // 鼠标手势锁定的完整时钟键。
    QPoint m_origin; // 鼠标拖动起点。
    QPoint m_cursor; // 鼠标拖动当前点。
    bool m_dragging = false; // 正在预览鼠标范围。
    bool m_keyboardFocus = false; // 焦点矩形只用于键盘输入。
};

// 将项目上下文之外的独立段读取、过滤与详情放在现有总览页内。
OfflineSegmentOverview::OfflineSegmentOverview(QWidget* parent) : QWidget(parent)
{
    m_read = new ks::ui::AsyncOperation(this);
    auto* layout = new QVBoxLayout(this); // 外层页框统一提供边距。
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(6);

    // 上排保留输入及归档操作，第二排的会话动作可以独立浮出。
    auto* header = new QWidget(this); // 采集参数与归档读入保持在总览。
    auto* controls = new ks::ui::FlowLayout(header, 8, 8, 6); // 随窗口宽度换行。
    ks::ui::StylePrimaryToolbar(header);
    m_open = new QPushButton(header);
    KswordTheme::ApplyStandardIconButtonMetrics(m_open); // 打开归档沿用文件夹图标及悬停释义，缩短工具行。
    ks::ui::SetThemeButtonIcon(m_open, QIcon(QStringLiteral(":/Icon/process_open_folder.svg")));
    m_retry = new QPushButton(header);
    m_retry->setObjectName(QStringLiteral("aa_archive_retry"));
    KswordTheme::ApplyStandardIconButtonMetrics(m_retry);
    ks::ui::SetThemeButtonIcon(m_retry, QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
    m_cancel = new QPushButton(header);
    KswordTheme::ApplyStandardIconButtonMetrics(m_cancel);
    ks::ui::SetThemeButtonIcon(m_cancel, QIcon(QStringLiteral(":/Icon/process_stop.svg")));
    layout->addWidget(header);
    layout->addWidget(createActionToolbar());
    auto* actions = static_cast<ks::ui::FlowLayout*>(m_actionStrip->layout()); // 工具条创建的共享流式布局。
    createLiveControls(controls, actions);
    // 参数与证据共用总览正文。切换时不重建原表、详情、关系图或时间选择。
    m_captureContent = new QStackedWidget(this);
    auto* evidencePage = new QWidget(m_captureContent); // 原总览证据视图仍使用原有控件和数据模型。
    auto* evidenceLayout = new QVBoxLayout(evidencePage); // 控件间距沿用原总览，外边距仍由工作台负责。
    evidenceLayout->setContentsMargins(0, 0, 0, 0);
    evidenceLayout->setSpacing(6);
    m_captureContent->addWidget(evidencePage);
    createApiCaptureControls(actions);
    actions->addWidget(m_floatActions);
    controls->addWidget(m_open);
    controls->addWidget(m_retry);
    controls->addWidget(m_cancel);
    // 历史导航沿用共享工具带与现有资源，不增加新的图标体系或固定宽度。
    m_earlierWindow = new QPushButton(header);
    m_earlierWindow->setObjectName(QStringLiteral("aa_archive_earlier"));
    KswordTheme::ApplyStandardIconButtonMetrics(m_earlierWindow);
    ks::ui::SetThemeButtonIcon(m_earlierWindow, QIcon(QStringLiteral(":/Icon/file_nav_back.svg")));
    controls->addWidget(m_earlierWindow);
    m_laterWindow = new QPushButton(header);
    m_laterWindow->setObjectName(QStringLiteral("aa_archive_later"));
    KswordTheme::ApplyStandardIconButtonMetrics(m_laterWindow);
    ks::ui::SetThemeButtonIcon(m_laterWindow, QIcon(QStringLiteral(":/Icon/file_nav_forward.svg")));
    controls->addWidget(m_laterWindow);
    m_latestWindow = new QPushButton(header);
    m_latestWindow->setObjectName(QStringLiteral("aa_archive_latest"));
    KswordTheme::ApplyStandardIconButtonMetrics(m_latestWindow);
    ks::ui::SetThemeButtonIcon(m_latestWindow, QIcon(QStringLiteral(":/Icon/behavior_analysis_global_continue.svg")));
    controls->addWidget(m_latestWindow);
    ks::ui::NormalizeToolbarLayout(actions);
    m_status = EvidenceLabel(header); // 读回状态并入同一工具行，不再独占证据区高度。
    m_status->setObjectName(QStringLiteral("aa_archive_read_status"));
    m_status->setWordWrap(false);

    // 唯一类别入口使用共享纯图标按钮；空选仍表示全部。
    m_categories = new EventCategoryStrip(evidencePage);
    m_categoryButtons = new QButtonGroup(m_categories);
    m_categoryButtons->setExclusive(false);

    // 下方用共享面板承载瀑布及证据表，详情分隔条可由用户调整。
    auto* vertical = new QSplitter(Qt::Vertical, this); // 上区记录，下区详情。
    auto* upper = new QSplitter(Qt::Horizontal, vertical); // 左瀑布与右表。
    upper->setChildrenCollapsible(false);
    auto* sidebar = new QWidget(upper); // 瀑布与实际类别所在的窄栏。
    auto* filter = new QVBoxLayout(sidebar); // 不压缩多选列表的内部滚动区。
    filter->setContentsMargins(8, 8, 8, 8);
    ks::ui::StylePrimaryContentPanel(sidebar, false);
    auto* laneBody = new QWidget(sidebar);
    auto* laneLayout = new QVBoxLayout(laneBody);
    laneLayout->setContentsMargins(0, 0, 0, 0);
    laneLayout->setSpacing(0);
    laneLayout->addWidget(m_categories);
    m_waterfall = new SegmentWaterfall(laneBody);
    m_waterfall->setEnabled(false);
    laneLayout->addWidget(m_waterfall, 1);
    auto* waterfallScroll = new QScrollArea(sidebar); // 时间轴独立滚动，类别与来源工具保持可见。
    waterfallScroll->setFrameShape(QFrame::NoFrame);
    waterfallScroll->setWidgetResizable(true);
    waterfallScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    waterfallScroll->setWidget(laneBody);
    filter->addWidget(waterfallScroll, 1);

    // 时间端点由独立草稿输入明确提交，输入键和拖动共用同一过滤路径。
    auto* tablePane = new QWidget(upper); // 事件行、时间工具、当前过滤回执。
    auto* tableLayout = new QVBoxLayout(tablePane); // 保持工具与表左右对齐。
    tableLayout->setContentsMargins(0, 0, 0, 0);
    tableLayout->setSpacing(6);
    auto* quickBand = header; // 归档动作和显示筛选共用全宽工具行，窄窗由原FlowLayout换行。
    auto* quickTools = controls; // 不再在事件表上方另占一排工具带。
    m_keyword = new QLineEdit(quickBand);
    m_keyword->setMaxLength(128);
    ks::ui::StyleSearchField(m_keyword);
    // 独立段的来源仅为记录声明，保留相应入口并明确未取得验证资格。
    m_apiSource = new QCheckBox(quickBand);
    m_etwSource = new QCheckBox(quickBand);
    m_networkSource = new QCheckBox(quickBand);
    m_apiSource->setEnabled(false);
    m_etwSource->setEnabled(false);
    m_networkSource->setEnabled(false);
    m_more = new QPushButton(quickBand);
    m_more->setCheckable(true);
    m_clear = new QPushButton(quickBand);
    KswordTheme::ApplyStandardIconButtonMetrics(m_more);
    KswordTheme::ApplyStandardIconButtonMetrics(m_clear);
    ks::ui::SetThemeButtonIcon(m_more, QIcon(QStringLiteral(":/Icon/system_time.svg")));
    ks::ui::SetThemeButtonIcon(m_clear, QIcon(QStringLiteral(":/Icon/log_clear.svg")));
    quickTools->addWidget(m_apiSource);
    quickTools->addWidget(m_etwSource);
    quickTools->addWidget(m_networkSource);
    m_monitorFiltersButton = new QPushButton(quickBand); // 三路详细筛选沿用既有配置页。
    ks::ui::SetThemeButtonIcon(m_monitorFiltersButton, QIcon(QStringLiteral(":/Icon/filter_funnel.svg")));
    KswordTheme::ApplyStandardIconButtonMetrics(m_monitorFiltersButton);
    quickTools->addWidget(m_monitorFiltersButton);
    quickTools->addWidget(m_more);
    quickTools->addWidget(m_clear);
    m_fullscreenGraph = new QPushButton(sourceText(QStringLiteral("全屏关系图")), quickBand);
    m_fullscreenGraph->setObjectName(QStringLiteral("aa_propagation_fullscreen"));
    ks::ui::SetThemeButtonIcon(m_fullscreenGraph, QIcon(QStringLiteral(":/Icon/titlebar_maximize.svg")));
    quickTools->addWidget(m_fullscreenGraph);
    quickTools->addWidget(m_status);
    quickTools->addExpandingWidget(m_keyword, 155); // 伸缩输入放在行尾，避免先吃满宽度把后续控件强制挤到下一排。
    ks::ui::NormalizeToolbarLayout(quickTools);

    auto* timeBand = new QWidget(tablePane); // 时间范围工具带。
    m_timeBand = timeBand;
    auto* timeTools = new ks::ui::FlowLayout(timeBand, 8, 8, 6); // 小窗口分行。
    ks::ui::StylePrimaryToolbar(timeBand);
    m_timeClock = new QComboBox(timeBand); // 复用标准下拉主题；选择只编辑时间草稿，不立即筛选。
    m_timeClock->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_timeClock->setMinimumContentsLength(14); // 长来源身份不撑开整排，完整值由悬停显示。
    m_timeClock->setMaximumWidth(m_timeClock->fontMetrics().horizontalAdvance(QString(32, u'0')) + 32);
    m_start = new QLineEdit(timeBand);
    m_end = new QLineEdit(timeBand);
    m_startLabel = new QLabel(timeBand);
    m_endLabel = new QLabel(timeBand);
    m_startLabel->setBuddy(m_start);
    m_endLabel->setBuddy(m_end);
    m_apply = new QPushButton(timeBand);
    m_reset = new QPushButton(timeBand);
    for (auto* input : {m_start, m_end}) // 20 位无符号端点，宽度由字体度量。
    {
        input->setMaximumWidth(input->fontMetrics().horizontalAdvance(QString(20, u'0')) + 28);
    }
    timeTools->addWidget(m_timeClock);
    timeTools->addWidget(m_startLabel);
    timeTools->addWidget(m_start);
    timeTools->addWidget(m_endLabel);
    timeTools->addWidget(m_end);
    timeTools->addWidget(m_apply);
    timeTools->addWidget(m_reset);
    ks::ui::NormalizeToolbarLayout(timeTools);
    tableLayout->addWidget(timeBand);
    timeBand->hide();
    m_filterStatus = EvidenceLabel(tablePane);
    tableLayout->addWidget(m_filterStatus);

    // 结果表走共享复制和导出，当前过滤后的显示模型是唯一可导出行集。
    m_table = new ks::ui::TableActionTableView(tablePane);
    m_table->setObjectName(QStringLiteral("aa_archive_event_table"));
    m_model = new SegmentTableModel(m_table);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setWordWrap(true); // 代理仅允许彩色语义行换行。
    m_table->setItemDelegate(new SegmentEventDelegate(m_table)); // 不覆盖业务模型、选区或复制导出链。
    m_table->verticalHeader()->hide();
    m_host = ks::ui::ResultTableHost::ensure(m_table);
    ks::ui::ResultTableCapabilities capabilities; // 有限记录不提供快照对比。
    capabilities.headerClickSorting = false;
    capabilities.actionBar = ks::ui::TableActionBarMode::Compact;
    m_host->bindModel(m_model, {{0, QStringLiteral("sequence")}, {1, QStringLiteral("event_time")},
        {2, QStringLiteral("process")}, {3, QStringLiteral("pid")}, {4, QStringLiteral("tid")},
        {5, QStringLiteral("event")}, {6, QStringLiteral("target")}, {7, QStringLiteral("result")}}, capabilities);
    // 八列为用户指定的主表，不额外拆A/B；数值列按完整内容定宽，窄窗保留数据横滚。
    ks::ui::SetTableColumnAutoFitEnabled(m_table, true); // 复用共享内容感知分配，长文本列消化宽屏余量。
    m_table->horizontalHeader()->setStretchLastSection(false);
    for (int column = 0; column < 8; ++column) // ID列不得被全局自动压缩成省略号。
    {
        m_table->horizontalHeader()->setSectionResizeMode(column,
            column == 5 || column == 6 ? QHeaderView::Stretch : QHeaderView::ResizeToContents);
    }
    m_table->setColumnWidth(5, 260);
    m_table->setColumnWidth(6, 260);
    ks::ui::RequestTableColumnAutoFit(m_table); // 共享入口保留可读下限和用户手动列宽。
    new VisibleSemanticRowHeights(m_table, m_model); // 只按实际视口及列宽更新语义行高度。
    tableLayout->addWidget(m_table, 1);
    m_table->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_table, &QWidget::customContextMenuRequested, this, [this](const QPoint& position)
    {
        const auto index = m_table->indexAt(position); // 右键位置，空白处不能沿用旧选区控制对象。
        const auto* row = index.isValid() ? m_model->at(index.row()) : nullptr; // 值复制跨越菜单事件循环。
        showEventContextMenu(position, row ? std::optional<SegmentRow>(*row) : std::nullopt);
    });
    upper->setStretchFactor(0, 0);
    upper->setStretchFactor(1, 1);
    upper->setSizes({248, 680}); // 图标和轨道以同一紧凑列宽排列。
    vertical->addWidget(upper);

    createPropagationWindow(); // 同一快照驱动独立全屏图，总览不再为图或占位控件分配高度。

    // 关系来自未接入的字典解析；底部只放可证实的当前记录字段。
    auto* detailsPane = new QWidget(vertical); // 详情来源说明和规范字段文档。
    auto* detailsLayout = new QVBoxLayout(detailsPane); // 单一滚动责任在共享详情内。
    detailsLayout->setContentsMargins(0, 0, 0, 0);
    detailsLayout->addWidget(createNetworkExportActions(detailsPane)); // 动作与原字段详情共用宿主和对象身份。
    m_details = new ks::ui::StructuredFieldView(detailsPane);
    m_details->setObjectName(QStringLiteral("aa_archive_event_details"));
    m_details->setValueModelProjection();
    m_details->setHiddenProjectionDeferred();
    detailsLayout->addWidget(m_details, 1);
    detailsLayout->addWidget(createObjectEvidence(detailsPane)); // 既有对象引用跟随详情，不挤占传播图主区。
    vertical->addWidget(detailsPane);
    vertical->setSizes({600, 0});
    vertical->setStretchFactor(0, 3);
    vertical->setStretchFactor(1, 1);
    evidenceLayout->addWidget(vertical, 1);
    layout->addWidget(m_captureContent, 1);
    ks::ui::DetailLayoutRegistry::registerStructuredHost(m_table, m_details, this, vertical, upper, detailsPane);

    // 绑定归档专用动作，焦点留在用户当前使用的控件。
    connect(m_open, &QPushButton::clicked, this, &OfflineSegmentOverview::chooseSegment);
    connect(m_retry, &QPushButton::clicked, this, [this]() {
        openSegment(m_lastPath, m_lastSampleRequest, m_lastClue ? &*m_lastClue : nullptr,
            false, m_lastRowWindow, m_lastWindowNavigation, m_lastResumeWindowFollow, m_lastRecordAnchor);
    });
    connect(m_earlierWindow, &QPushButton::clicked, this, [this]() { browseArchiveWindow(true); });
    connect(m_laterWindow, &QPushButton::clicked, this, [this]() { browseArchiveWindow(false); });
    connect(m_latestWindow, &QPushButton::clicked, this, &OfflineSegmentOverview::showLatestArchiveWindow);
    connect(m_fullscreenGraph, &QPushButton::clicked, this, &OfflineSegmentOverview::showPropagationWindow);
    connect(m_cancel, &QPushButton::clicked, this, &OfflineSegmentOverview::cancelRead);
    connect(m_apiSource, &QCheckBox::toggled, this, &OfflineSegmentOverview::applyFilters);
    connect(m_etwSource, &QCheckBox::toggled, this, &OfflineSegmentOverview::applyFilters);
    connect(m_networkSource, &QCheckBox::toggled, this, &OfflineSegmentOverview::applyFilters);
    connect(m_keyword, &QLineEdit::textChanged, this, &OfflineSegmentOverview::applyFilters);
    connect(m_more, &QPushButton::toggled, m_timeBand, &QWidget::setVisible);
    connect(m_monitorFiltersButton, &QPushButton::clicked, this, &OfflineSegmentOverview::showMonitorFilters);
    connect(m_clear, &QPushButton::clicked, this, &OfflineSegmentOverview::clearFilters);
    connect(m_apply, &QPushButton::clicked, this, &OfflineSegmentOverview::applyTimeRange);
    connect(m_timeClock, &QComboBox::currentIndexChanged, this, [this]() { updateText(); }); // 只同步草稿可用性。
    connect(m_start, &QLineEdit::returnPressed, this, &OfflineSegmentOverview::applyTimeRange);
    connect(m_end, &QLineEdit::returnPressed, this, &OfflineSegmentOverview::applyTimeRange);
    connect(m_reset, &QPushButton::clicked, this, [this]() {
        m_start->clear();
        m_end->clear();
        applyTimeRange();
    });
    connect(m_categoryButtons, &QButtonGroup::idToggled, this, [this](int id, bool checked) {
        if (checked) m_filterCategories.insert(static_cast<quint16>(id));
        else m_filterCategories.remove(static_cast<quint16>(id));
        applyFilters();
    });

    // 表、时间轴和详情共用原始通道坐标，两个通道的同号记录不会串选。
    connect(m_table->selectionModel(), &QItemSelectionModel::currentChanged, this,
        [this](const QModelIndex& current, const QModelIndex&) {
            const auto* row = m_model->at(current.row()); // 当前真正存在的表行。
            if (!m_updatingSelection && row)
            {
                pauseLiveView();
                m_selectedSemantic = m_model->isSemantic(current.row()); // 保留同锚点的原始/语义行选择。
                selectRecord(RowAnchor(*row), false);
            }
        });
    m_waterfall->pick = [this](SegmentRowAnchor anchor) {
        locateArchiveRecord(anchor); // 灰点的原包可能已离开热窗口，复用同一异步归档定位入口。
    };
    m_waterfall->beginInteraction = [this]() { pauseLiveView(); }; // 仅暂停展示，所有来源继续采集和归档。
    m_waterfall->range = [this](const QString& domain, quint64 low, std::optional<quint64> high) {
        const QSignalBlocker clockGuard(m_timeClock); // 手势与手工输入使用同一个时钟草稿入口。
        m_timeClock->setCurrentIndex(m_timeClock->findData(domain));
        m_start->setText(QString::number(low));
        m_end->setText(high ? QString::number(*high) : QString());
        applyTimeRange();
    };
    m_waterfall->resetRange = [this]() {
        m_start->clear();
        m_end->clear();
        applyTimeRange(); // 仅清时间，来源、类别、关键字等其它条件保持。
    };
    updateText();
    updateDetails();
}

// 关闭异步回投门禁，线程持有的请求与本窗生命周期无关。
OfflineSegmentOverview::~OfflineSegmentOverview()
{
    if (m_fileExport)
    {
        m_fileExport->close(); // 导出任务持有冻结请求，窗口销毁后不再向旧页面回投。
    }
    m_read->close();
    // 工作线程保留原生采集所有者，页面不等待 ETW 停止。
    if (m_live)
    {
        m_live->requestStop();
    }
    m_liveOperation->close();
}

// 冻结当前目录作为下次采样草稿，既有实时采样和结果不重新归属。
void OfflineSegmentOverview::setProjectContext(const ProjectSnapshot& project, const QString& sampleId,
    const QString& sampleStatus)
{
    if (m_projectManifest != project.manifestPath || m_projectId != project.id)
    {
        m_pendingStartedSample.reset(); // 切换项目只改变查看上下文，不停止原采样，也不让原首段抢占新项目。
        m_openStartedSample = false;
    }
    m_projectManifest = project.manifestPath;
    m_projectRevision = project.revisionId;
    m_projectId = project.id;
    m_sampleId = sampleId;
    m_sampleStatus = sampleStatus;
    updateText();
}

// 从其它标签返回时立即补读最新投影，暂停的历史窗口继续原样保留。
void OfflineSegmentOverview::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    refreshLive();
    followCommittedApiPrefix();
}

// 暂停当前活动采样的界面追读，不停止 API、ETW、网络或归档写入。
void OfflineSegmentOverview::pauseLiveView()
{
    if ((m_snapshot && m_snapshot->live) || m_allowApiPrefixFollow || m_livePreviewEnabled ||
        m_pendingStartedSample || m_openStartedSample)
    {
        m_pendingStartedSample.reset(); // 主动浏览旧窗口后，迟到首段不再持有原开始动作的展示权。
        m_openStartedSample = false;
        m_followingLive = false;
        updateLiveControls();
    }
}

// 界面投影回调不得在鼠标时间范围草稿期间重定位轴。
bool OfflineSegmentOverview::liveViewInteracting() const
{
    return m_waterfall->isDragging();
}

// 遇到语言变更时刷新固定文本，保留冻结数据与 Time 草稿。
void OfflineSegmentOverview::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (event->type() == QEvent::LanguageChange && m_model)
    {
        m_model->retranslate();
        retranslateArchiveRelations();
        if (m_snapshot)
        {
            fillCategories(true); // 横排图标的悬停和无障碍名称同步当前语言，保留类别多选。
            applyFilters();
        }
        else
        {
            updateText();
            updateDetails();
        }
        // 按新语言的按钮自然宽度调整当前浮窗，保留它的拖动位置。
        fitFloatingActionToolbar();
    }
}

// 清空关键字、类别与时间；一次发布结果并恢复选择锚点。
void OfflineSegmentOverview::clearFilters()
{
    m_revealedRecord.reset(); // 清除筛选也结束显式原包临时揭示，不留下隐形例外。
    const QSignalBlocker keywordGuard(m_keyword); // 批量更新后统一刷新。
    const QSignalBlocker categoryGuard(m_categoryButtons); // 批量清除后一次刷新。
    const QSignalBlocker apiGuard(m_apiSource); // 两路来源条件与其它条件一次清除。
    const QSignalBlocker etwGuard(m_etwSource); // 一次性应用来源条件。
    const QSignalBlocker networkGuard(m_networkSource); // 显示筛选清除不停止任何来源。
    m_keyword->clear();
    m_apiSource->setChecked(false);
    m_etwSource->setChecked(false);
    m_networkSource->setChecked(false);
    for (auto* button : m_categoryButtons->buttons()) button->setChecked(false);
    m_filterCategories.clear();
    m_objectFilter.reset();
    clearMonitorExclusions(); // 临时provider/id屏蔽随本窗口快速筛选清除。
    m_start->clear();
    m_end->clear();
    applyTimeRange();
}

// 完整业务目录始终展示；未知原编号和已选类别继续保留，选择仍只影响显示。
void OfflineSegmentOverview::fillCategories(bool preserve)
{
    QSet<quint16> unique; // 本次投影存在的类别。
    for (const auto category : BrowseCategories()) unique.insert(static_cast<quint16>(category));
    for (const auto& row : m_snapshot->rows)
    {
        unique.insert(SegmentEventCategory(row));
    }
    if (preserve)
    {
        unique.unite(m_filterCategories);
    }
    auto numbers = unique.values(); // 按线上编号排序，便于键盘定位。
    std::sort(numbers.begin(), numbers.end());
    const QSignalBlocker guard(m_categoryButtons); // 重建期间不重复过滤。
    int focusedId = -1;
    const auto* focused = QApplication::focusWidget();
    for (auto* button : m_categoryButtons->buttons())
    {
        if (button == focused) focusedId = m_categoryButtons->id(button);
        delete button;
    }
    for (const auto number : numbers)
    {
        const auto title = SegmentEventCategoryName(number); // 悬停及无障碍名称，不添加可见文字。
        auto* button = new QToolButton(m_categories);
        button->setCheckable(true);
        KswordTheme::ApplyCompactIconButtonMetrics(button);
        ks::ui::ApplyFlatButtonTheme(button, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Flat);
        ks::ui::SetThemeButtonIcon(button, BrowseCategorySource(number));
        button->setToolTip(title);
        button->setAccessibleName(title);
        m_categoryButtons->addButton(button, number);
        button->setChecked(m_filterCategories.contains(number));
        m_categories->layout()->addWidget(button);
        button->show(); // 动态重建也需显示新控件，不依赖父窗口再次显示。
        if (number == focusedId) button->setFocus(Qt::OtherFocusReason);
    }
    static_cast<EventCategoryStrip*>(m_categories)->fitRows(); // 语言与窗口宽度变化时不裁切。
}

// 冻结快照的时钟选项只在发布时更新；保留草稿，不能因滑窗淘汰就切换到另一个QPC时钟。
void OfflineSegmentOverview::fillTimeClocks(bool preserve)
{
    const auto draftKey = preserve ? m_timeClock->currentData().toString() : QString(); // 当前未应用草稿的身份。
    const auto draftName = preserve ? m_timeClock->currentText() : QString(); // 旧时钟移出后仍说明原来源。
    QMap<QString, QString> groups; // 完整键到轴名，分组顺序只用于浏览。
    for (const auto& row : m_snapshot->rows)
    {
        const auto clock = SegmentEventClock(row); // 不访问现场，也不按频率猜测同一个时钟。
        const auto key = clock ? SegmentEventClockKey(*clock) : QString(); // 身份不完整的QPC仅在表和详情保留。
        if (!key.isEmpty())
        {
            groups.insert(key, SegmentEventClockGroupName(*clock));
        }
    }
    if (!draftKey.isEmpty() && !groups.contains(draftKey))
    {
        groups.insert(draftKey, draftName); // 草稿时钟没有当前行时禁用应用，保留原草稿输入。
    }
    const QSignalBlocker guard(m_timeClock); // 重建选项不提交范围，也不触发中间状态刷新。
    m_timeClock->clear();
    for (auto group = groups.cbegin(); group != groups.cend(); ++group)
    {
        m_timeClock->addItem(group.value(), group.key());
        m_timeClock->setItemData(m_timeClock->count() - 1, group.value(), Qt::ToolTipRole);
    }
    if (!draftKey.isEmpty())
    {
        m_timeClock->setCurrentIndex(m_timeClock->findData(draftKey));
    }
}

// 数字草稿或时钟身份没有通过验证时，原结果和有效时间范围保持原样。
void OfflineSegmentOverview::applyTimeRange()
{
    if (!m_snapshot)
    {
        return;
    }
    std::optional<quint64> low; // 草稿的包含起始端点。
    std::optional<quint64> high; // 草稿的不包含结束端点。
    const auto key = m_timeClock->currentData().toString(); // 点击时冻结完整身份，不能只取QPC域。
    m_invalidRange = !ParseBound(m_start->text(), low) || !ParseBound(m_end->text(), high)
        || (low && high && *low >= *high) || ((low || high) && key.isEmpty());
    if (m_invalidRange)
    {
        updateText();
        return;
    }
    if (low || high)
    {
        pauseLiveView();
    }
    m_lower = low;
    m_upper = high;
    m_timeKey = key; // 验证成功才提交草稿时钟与来源代次。
    m_timeName = m_timeClock->currentText();
    applyFilters();
}

// 时间限制在已选时钟域内比较原始刻度；其它域的行不混入该区间。
void OfflineSegmentOverview::applyFilters()
{
    if (!m_snapshot)
    {
        return;
    }
    QList<qsizetype> visible; // 当前匹配的源行序号。
    QSet<qsizetype> rawVisible; // 勾选来源才展示对应普通行，原证据仍在快照中。
    visible.reserve(m_snapshot->rows.size());
    const auto keyword = m_keyword->text().trimmed(); // 实际应用的关键字。
    const bool showApi = m_apiSource->isChecked(); // 叠加该来源普通行，语义事件仍由独立命中资格保留。
    const bool showEtw = m_etwSource->isChecked(); // 显示选择不改变底层ETW采集。
    const bool showNetwork = m_networkSource->isChecked(); // 网络与API/ETW允许并集多选。
    auto semantics = SegmentEventSemantics(*m_snapshot); // 仅完整坐标匹配的命中才进入默认语义视图。
    refreshMonitorFilters(); // 只复制原已应用规则，不重新解析配置或启动查询。
    for (qsizetype index = 0; index < m_snapshot->rows.size(); ++index)
    {
        const auto& row = m_snapshot->rows.at(index); // 阻止未知字段误匹配过滤。
        if (m_revealedRecord == RowAnchor(row))
        {
            visible.append(index); // 只揭示精确原包，原来源复选框、关键字和时间草稿保持原样。
            rawVisible.insert(index);
            continue;
        }
        if (m_monitorRowMatches && !m_monitorRowMatches(row))
        {
            continue;
        }
        const bool rawSelected = !row.semanticOnly && ((showApi && row.archivedApi)
            || (showEtw && (row.liveEtw || row.archivedEtw)) || (showNetwork && row.network)); // 摘要补充行不占普通来源窗口。
        if (semantics.at(index).text.isEmpty() && !rawSelected)
        {
            continue;
        }
        if (m_objectFilter && !RowReferencesObject(row, *m_objectFilter))
        {
            continue;
        }
        if (!m_filterCategories.isEmpty() && !m_filterCategories.contains(SegmentEventCategory(row)))
        {
            continue;
        }
        const auto clock = SegmentEventClock(row); // 每行按真实原始时钟字段筛选。
        if ((m_lower || m_upper) && (!clock || SegmentEventClockKey(*clock).isEmpty()
            || SegmentEventClockKey(*clock) != m_timeKey ||
            (m_lower && clock->value < *m_lower) || (m_upper && clock->value >= *m_upper)))
        {
            continue;
        }
        // 关键字只匹配可见归档字段及详情中的编号；时间和来源文字按短路顺序生成，空关键字不格式化。
        if (!keyword.isEmpty() && !SegmentEventName(row).contains(keyword, Qt::CaseInsensitive)
            && !semantics.at(index).text.contains(keyword, Qt::CaseInsensitive)
            && !SegmentEventTarget(row).contains(keyword, Qt::CaseInsensitive)
            && !SegmentEventResult(row).contains(keyword, Qt::CaseInsensitive)
            && !QString::number(row.sequence).contains(keyword) && !MatchesNumber(row.ordinal, keyword)
            && !MatchesNumber(row.category, keyword) && !MatchesNumber(row.receiveQpc, keyword)
            && !(clock && SegmentEventClockLabel(clock->domain, clock->value).contains(keyword, Qt::CaseInsensitive))
            && !SegmentEventSourceIdentity(row).contains(keyword, Qt::CaseInsensitive)
            && !MatchesNumber(row.pid, keyword) && !MatchesNumber(row.tid, keyword)
            && !row.processName.contains(keyword, Qt::CaseInsensitive)
            && !row.processImagePath.contains(keyword, Qt::CaseInsensitive)
            && !(row.network && matchesNetworkKeyword(*row.network, keyword))
            && !MatchesEtwKeyword(row, keyword)
            && !MatchesCallbackKeyword(row, keyword)
            && !(row.archivedApi && row.archivedApi->family.contains(keyword, Qt::CaseInsensitive))
            && !(row.archivedApi && row.archivedApi->module.contains(keyword, Qt::CaseInsensitive))
            && !(row.archivedApi && row.archivedApi->detailText.contains(keyword, Qt::CaseInsensitive))
            && !(row.liveEtw && row.liveEtw->provider.contains(keyword, Qt::CaseInsensitive)))
        {
            continue;
        }
        visible.append(index);
        if (rawSelected) rawVisible.insert(index);
    }

    // 来源块合成统一时间工作台；只重排已过滤窗口，不重建规则或更改原包坐标。
    SortSegmentEventRows(*m_snapshot, visible);
    // 恢复匹配的选中行。过滤掉的选择继续锚定原证据。
    m_updatingSelection = true;
    // 瀑布只消费一次原记录，双行只属于表格展示，不修改图表绘点算法。
    QList<int> lanes;
    for (auto* button : m_categoryButtons->buttons()) lanes.append(m_categoryButtons->id(button));
    std::sort(lanes.begin(), lanes.end());
    m_waterfall->setRows(m_snapshot.get(), visible, m_selection, lanes); // 同步消费唯一排序结果，不重复排序或投影模型。
    m_waterfall->setTimeSelection(m_timeKey, m_lower, m_upper);
    m_model->replace(m_snapshot, visible, std::move(semantics), true, rawVisible);
    if (m_selection)
    {
        selectRecord(*m_selection, false);
    }
    m_updatingSelection = false;
    updateText();
    updateDetails();
}

// 输入树中当前已发布候选，原位切换详情来源并清除旧API高亮；调用方不传入活停点。
void OfflineSegmentOverview::selectNativeExecution(
    const Ksword::Evidence::ApiNativeExecutionCandidate<SegmentRow>& candidate)
{
    if (m_lastRecordAnchor && m_reading)
    {
        cancelRead(); // 主动改选撤销在途原包定位，迟到回执不能覆盖新详情。
    }
    m_lastRecordAnchor.reset();
    m_recordMissing = false;
    m_nativeSelection = candidate; // 自持当前原生文档，模型重建后按完整来源重新核对。
    m_nativeHistorySelection.reset(); // API候选与独立历史各有自己的来源身份。
    m_lastClue.reset(); // 主动浏览原生观察后，迟到的API线索定位不能抢回详情。
    m_clueMissing = false;
    m_selection.reset();
    m_selectedRowSnapshot.reset();
    m_waterfall->setSelected(std::nullopt);
    const QSignalBlocker guard(m_table->selectionModel()); // 清理高亮不能反向触发API选择回调。
    m_table->selectionModel()->clear();
    updateText();
    updateDetails();
}

// 输入独立历史叶，复用现有选择清理及字段详情；不调用任何活owner。
void OfflineSegmentOverview::selectNativeHistory(const Ksword::Evidence::NativeExecutionHistoryEntry& observation)
{
    if (m_lastRecordAnchor && m_reading)
    {
        cancelRead(); // 原生历史选择与原包定位互斥，不把用户带回旧依据。
    }
    m_lastRecordAnchor.reset();
    m_recordMissing = false;
    m_nativeHistorySelection = observation;
    m_nativeSelection.reset();
    m_lastClue.reset();
    m_clueMissing = false;
    m_selection.reset();
    m_selectedRowSnapshot.reset();
    m_waterfall->setSelected(std::nullopt);
    const QSignalBlocker guard(m_table->selectionModel()); // 清掉旧API高亮，不触发原表选择。
    m_table->selectionModel()->clear();
    updateText();
    updateDetails();
}

// 发布实际通道坐标。显示中的记录可同步选中但不会改变控件焦点。
void OfflineSegmentOverview::selectRecord(SegmentRowAnchor anchor, bool scrollTable)
{
    if (!m_updatingSelection)
    {
        if (m_lastRecordAnchor && m_reading)
        {
            cancelRead(); // 用户主动换行时取消未完成的跨窗口定位，后台采集不受影响。
        }
        m_lastRecordAnchor.reset();
        m_recordMissing = false;
    }
    m_nativeSelection.reset(); // 用户选择 API 原包或事件表后，详情回到对应原记录。
    m_nativeHistorySelection.reset();
    // 用户在同一份归档主动浏览其它记录后，仍可追读，但迟到的线索定位不能改回选中行。
    if (!m_updatingSelection && m_lastClue && m_lastSampleRequest && m_snapshot && !m_snapshot->live &&
        m_snapshot->path == m_lastPath && m_snapshot->projectId == m_lastSampleRequest->projectId &&
        m_snapshot->sampleId == m_lastSampleRequest->sample.id &&
        m_snapshot->sampleDescriptionHash == m_lastSampleRequest->sample.descriptionHash)
    {
        m_lastClue.reset();
        m_clueMissing = false;
        updateText();
    }
    m_selection = anchor;
    m_waterfall->setSelected(anchor);
    m_propagation->selectPacket(anchor, scrollTable); // 表/瀑布反向定位图，原包坐标相同，不执行对象动作。
    if (scrollTable)
    {
        m_selectedSemantic = false; // 外部瀑布/图定位优先原始记录，直接点语义行则保留该行。
    }
    const auto found = m_model->locate(anchor, m_selectedSemantic); // 同原包保持原始/语义选择，不互相抢回。
    if (!m_updatingSelection && m_snapshot)
    {
        const auto* row = retainedRecord(anchor); // 包含图和关系树所持窗口外原包，不依赖可见索引。
        if (row)
        {
            m_selectedRowSnapshot = *row;
        }
        else if (m_selectedRowSnapshot && RowAnchor(*m_selectedRowSnapshot) != anchor)
        {
            m_selectedRowSnapshot.reset(); // 新锚点不可借用前一条记录的缓存。
        }
    }
    if (found.isValid() && m_table->currentIndex().row() != found.row())
    {
        const bool wasUpdating = m_updatingSelection; // 保留外层模型事务的门禁。
        m_updatingSelection = true;
        m_table->selectionModel()->setCurrentIndex(found, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
        m_updatingSelection = wasUpdating;
    }
    else if (!found.isValid() && scrollTable && m_snapshot && !m_snapshot->live && m_table->currentIndex().isValid())
    {
        // 显式定位被隐藏的归档记录时，让表格清掉旧高亮，详情仍由实际锚点驱动。
        const bool wasUpdating = m_updatingSelection; // 保留外层选择事务。
        m_updatingSelection = true;
        m_table->selectionModel()->clear();
        m_updatingSelection = wasUpdating;
    }
    if (found.isValid() && scrollTable)
    {
        m_table->scrollTo(found);
    }
    if (!m_updatingSelection)
    {
        updateDetails();
    }
}

// 维持文件身份、最近回执、有效结果数量和查询草稿的清晰区分。
void OfflineSegmentOverview::updateText()
{
    using ks::ui::StatusRole;
    const bool live = m_snapshot && m_snapshot->live; // 决定实际来源标签与可用动作。
    const bool callback = m_snapshot && m_snapshot->callbackBatch; // 当前已发布的回调批次，未核验请求不影响它。
    updateLiveControls();
    updateNetworkExportActions(); // 语言变化沿原刷新入口更新详情动作释义，不重新读取归档。
    m_monitorFiltersButton->setAccessibleName(sourceText(QStringLiteral("筛选器")));
    m_monitorFiltersButton->setToolTip(sourceText(QStringLiteral("打开 API Monitor、ETW 和流量的原筛选配置及导入导出。")));
    m_fullscreenGraph->setText(sourceText(QStringLiteral("打开关系图")));
    m_fullscreenGraph->setToolTip(sourceText(QStringLiteral("在可移动的独立窗口查看进程、线程和文件关系；可缩放或最大化。关闭窗口或按 Esc 返回事件列表。")));
    m_fullscreenGraph->setEnabled(bool(m_snapshot));
    m_propagationWindow->setWindowTitle(sourceText(QStringLiteral("进程线程传播图")));
    m_open->setText(QString());
    m_open->setAccessibleName(sourceText(QStringLiteral("打开归档段")));
    m_open->setToolTip(sourceText(QStringLiteral("选择 Stored v1 归档段并只读打开。")));
    m_retry->setAccessibleName(sourceText(QStringLiteral("重新读取归档")));
    m_retry->setToolTip(m_lastPath.isEmpty() ? m_open->toolTip()
        : sourceText(QStringLiteral("重新读取归档：%1")).arg(m_lastPath));
    m_retry->setEnabled(!m_lastPath.isEmpty() && !m_reading && !m_liveBusy && !m_liveRecovery);
    m_cancel->setAccessibleName(sourceText(QStringLiteral("取消读取")));
    m_cancel->setToolTip(m_cancel->accessibleName());
    m_cancel->setEnabled(m_reading);
    updateArchiveWindowControls(); // 翻页资格来自已发布原始行，不受显示筛选结果影响。
    m_categories->setAccessibleName(sourceText(QStringLiteral("类别")));
    m_categories->setToolTip(sourceText(QStringLiteral("可选多个类别；未选择时显示所有类别。")));
    m_categories->setEnabled(!m_categoryButtons->buttons().isEmpty());
    m_startLabel->setText(sourceText(QStringLiteral("起点（含）")));
    m_endLabel->setText(sourceText(QStringLiteral("终点（不含）")));
    m_apply->setText(sourceText(QStringLiteral("应用时间范围")));
    m_apply->setToolTip(sourceText(QStringLiteral("按当前事件时钟应用时间范围，留空表示不限。")));
    m_reset->setText(sourceText(QStringLiteral("清除时间范围")));
    m_reset->setToolTip(sourceText(QStringLiteral("清除时间限制，保留类别选择。")));
    m_keyword->setAccessibleName(sourceText(QStringLiteral("记录关键字")));
    m_keyword->setPlaceholderText(sourceText(QStringLiteral("筛选事件或网络端点")));
    m_keyword->setToolTip(sourceText(QStringLiteral("只匹配已显示的归档字段。")));
    m_keyword->setEnabled(m_snapshot && !m_snapshot->rows.isEmpty());
    // 根据实际回读的来源启用独立筛选。来源分类不改变已归档的任何行。
    m_apiSource->setText(QStringLiteral("API"));
    m_etwSource->setText(QStringLiteral("ETW"));
    m_networkSource->setText(sourceText(QStringLiteral("流量")));
    const bool hasNetwork = m_snapshot && std::any_of(m_snapshot->rows.cbegin(), m_snapshot->rows.cend(),
        [](const SegmentRow& row) { return row.network.has_value(); }); // 只按本次已核验行开放入口。
    m_networkSource->setEnabled(hasNetwork || m_networkSource->isChecked());
    m_networkSource->setToolTip(sourceText(QStringLiteral("叠加流量普通记录；不改变采集。未勾选来源时仍保留语义事件。")));
    const bool mixed = m_snapshot && m_snapshot->mixed.has_value(); // 当前可见结果是否来自双通道。
    const auto sourceUnavailable = callback ? sourceText(QStringLiteral("此批次的来源为 KSwordARK 回调。"))
        : mixed ? sourceText(QStringLiteral("当前预览没有此来源的已核验事件。"))
        : sourceText(QStringLiteral("独立归档段缺少已验证的 API／ETW 来源绑定。")); // 来源条件不可用的原因。
    const bool archivedApi = m_snapshot && m_snapshot->hasArchivedApi; // 归档来源验证成功时才允许 API 筛选。
    m_apiSource->setEnabled(archivedApi);
    m_apiSource->setToolTip(archivedApi ? sourceText(QStringLiteral("叠加 API 普通记录；不改变采集。未勾选来源时仍保留语义事件。")) : sourceUnavailable);
    const bool archivedEtw = m_snapshot && m_snapshot->hasArchivedEtw; // 来源字段通过正文检查。
    m_etwSource->setEnabled(live || archivedEtw);
    m_etwSource->setToolTip(live || archivedEtw
        ? sourceText(QStringLiteral("叠加 ETW 普通记录；不改变采集。未勾选来源时仍保留语义事件。")) : sourceUnavailable);
    m_more->setText(QString());
    m_more->setAccessibleName(sourceText(QStringLiteral("时间筛选")));
    m_more->setToolTip(sourceText(QStringLiteral("展开或收起当前事件时钟的范围输入。")));
    m_clear->setText(QString());
    m_clear->setAccessibleName(sourceText(QStringLiteral("清除筛选")));
    m_clear->setToolTip(sourceText(QStringLiteral("清除所有显示筛选并保留当前记录。")));
    m_clear->setEnabled(m_snapshot && !m_snapshot->rows.isEmpty());

    // 时间输入只约束当前选择的原始时钟域，不把 QPC 与 FILETIME 混作同一范围。
    const bool hasTime = m_timeClock->count() > 0; // 未知身份QPC不提供可比较的范围选项。
    const auto draftDomain = m_timeClock->currentData().toString(); // 草稿与已应用完整身份分开保留。
    const bool hasDomainTime = m_snapshot && std::any_of(m_snapshot->rows.cbegin(), m_snapshot->rows.cend(),
        [draftDomain](const SegmentRow& row) {
            const auto clock = SegmentEventClock(row); // 读取当前窗口已记录的时钟域。
            return clock && !draftDomain.isEmpty() && SegmentEventClockKey(*clock) == draftDomain;
        });
    const auto domainName = m_timeClock->currentText(); // 范围工具说明当前待应用的完整时钟身份。
    m_timeClock->setAccessibleName(sourceText(QStringLiteral("事件时钟")));
    m_timeClock->setToolTip(sourceText(QStringLiteral("选择时钟及来源代次，点击应用后生效。"))
        + (domainName.isEmpty() ? QString() : QStringLiteral("\n") + domainName));
    m_timeClock->setEnabled(hasTime);
    for (auto* input : {m_start, m_end})
    {
        input->setEnabled(hasDomainTime);
    }
    m_apply->setEnabled(hasDomainTime);
    m_reset->setEnabled(hasDomainTime || m_lower || m_upper);
    m_more->setEnabled(hasTime);
    m_waterfall->setAccessibleName(sourceText(QStringLiteral("归档时间瀑布")));
    m_waterfall->setToolTip(sourceText(QStringLiteral("滚轮以鼠标位置缩放，右键恢复全部时间；拖动框选后两端横条持续标明范围。各时钟及来源代次独立显示，点击定位。身份未采集的 QPC 仅保留在事件表和详情中。")));

    // 读失败仍明确列出本次请求路径，首读前显示项目页传来的场景提示。
    QString status; // 本次归档读取说明。
    StatusRole role = StatusRole::Idle; // 共享主题回执颜色。
    if (m_reading)
    {
        status = sourceText(QStringLiteral("正在读取归档：%1")).arg(m_lastPath);
        role = StatusRole::Info;
    }
    else if (m_lastPath.isEmpty() || (live && m_latestPublished))
    {
        status = live ? QString() : m_sampleStatus;
    }
    else if (m_latestPublished)
    {
        // 终态水位可能早于物理文件末尾，状态分别报告检查点和实际预览范围。
        const bool verified = m_snapshot->checkpoint == SegmentCheckpoint::Verified; // 原始流与记录流均已复核。
        const bool qtRaw = m_snapshot->checkpoint == SegmentCheckpoint::QtRawVerified; // 本端只保存 raw 流。
        if (mixed)
        {
            status = MixedArchiveStatus(*m_snapshot->mixed, m_snapshot->lastVerifiedOrdinal, m_snapshot->failedOrdinal);
        }
        else if (callback)
        {
            status = CallbackArchiveStatus(m_snapshot->rows.size());
        }
        else if (verified)
        {
            status = sourceText(QStringLiteral("已验证项目检查点。"));
        }
        else if (qtRaw)
        {
            status = m_latestEnd == SegmentEnd::Complete ? sourceText(QStringLiteral("已验证 Qt 原始归档和终止记录。"))
                : sourceText(QStringLiteral("已验证 Qt 原始归档前缀。"));
        }
        else if (m_snapshot->checkpoint == SegmentCheckpoint::ApiRawVerified)
        {
            status = sourceText(QStringLiteral("已验证 API 跟随归档检查点。"));
        }
        if (m_snapshot->nativeHistoryOnly)
        {
            status = sourceText(QStringLiteral("当前采样仅显示已核验的原生历史。"));
        }
        if (!m_snapshot->nativeHistoryOnly && !mixed && (status.isEmpty() || m_latestEnd != SegmentEnd::Complete))
        {
            if (!status.isEmpty())
            {
                status += u' ';
            }
            status += EndText(m_latestEnd);
        }
        if (!mixed && !m_snapshot->nativeHistoryOnly)
        {
            status += u' ' + sourceText(QStringLiteral("已校验前缀 %1 / %2 字节。"))
                .arg(m_snapshot->prefixBytes).arg(m_snapshot->fileBytes);
        }
        if (m_snapshot->checkpoint == SegmentCheckpoint::Unpublished)
        {
            status += u' ' + sourceText(QStringLiteral("该归档没有已发布的检查点。"));
        }
        role = m_latestEnd == SegmentEnd::Complete ? StatusRole::Success : StatusRole::Warning;
    }
    else
    {
        const auto endText = m_latestMixed ? MixedArchiveStatus(*m_latestMixed, m_latestVerifiedOrdinal, m_latestFailedOrdinal)
            : m_latestLegacyApi ? sourceText(QStringLiteral("旧 API 跟随归档没有持久提交标记。"))
            : EndText(m_latestEnd); // 项目路径中的旧 API 跟随档只显示未发布回执。
        status = m_latestMixed ? m_lastPath + u'\n' + endText
            : sourceText(QStringLiteral("%1 · %2")).arg(m_lastPath, endText);
        role = m_latestEnd == SegmentEnd::Canceled ? StatusRole::Idle
            : (!m_latestMixed && !m_latestLegacyApi && m_latestEnd == SegmentEnd::IncompleteSample)
                ? StatusRole::Warning : StatusRole::Error;
        if (m_snapshot)
        {
            status += u' ' + sourceText(QStringLiteral("仍显示上次提交的结果。"));
        }
    }
    if (!live && !m_reading && !m_lastPath.isEmpty())
    {
        if (!m_latestPublished && !m_latestNativeFailure.isEmpty())
        {
            status += u' ' + m_latestNativeFailure; // 失败不发布空历史，但仍呈现这次原生链的真实问题。
        }
        // 失败回执使用当前读取的段号，即使表格继续显示上一份完整结果。
        if (!m_latestMixed && m_latestVerifiedOrdinal)
        {
            status += u' ' + sourceText(QStringLiteral("已验证至第 %1 段。")).arg(m_latestVerifiedOrdinal);
        }
        if (!m_latestMixed && m_latestFailedOrdinal)
        {
            status += u' ' + sourceText(QStringLiteral("第 %1 段校验失败。")).arg(m_latestFailedOrdinal);
        }
        if (m_latestOffset && m_latestEnd != SegmentEnd::Complete)
        {
            status += u' ' + sourceText(QStringLiteral("停止位置：%1 字节。")).arg(m_latestOffset);
        }
        if (m_clueMissing)
        {
            status += u' ' + sourceText(QStringLiteral("本次回放未核验到所选线索。"));
            role = StatusRole::Warning;
        }
        if (m_recordMissing)
        {
            status += u' ' + sourceText(QStringLiteral("本次定位未核验到原始记录，保留原窗口和依据详情。"));
            role = StatusRole::Warning;
        }
    }
    // 网络水位独立追加；坏网络段不能被主API流的成功状态掩盖。
    if (m_latestNetwork && !live && !m_reading)
    {
        const auto& network = *m_latestNetwork; // 本次请求的网络结果，失败时旧数据不冒充新成功。
        status += QStringLiteral(" · raw-network · %1 · %2 / %3")
            .arg(EndText(network.end)).arg(network.lastOrdinal).arg(network.records);
        if (!network.diagnostic.isEmpty())
        {
            status += QStringLiteral(" · %1/%2").arg(network.failedOrdinal).arg(network.diagnostic);
        }
        if (network.end != SegmentEnd::Complete)
        {
            role = StatusRole::Warning;
        }
    }
    m_status->setToolTip(status); // 原诊断保留，常驻区只呈现当前操作与可恢复失败。
    const bool showReadStatus = m_reading || (!m_lastPath.isEmpty() && !m_latestPublished)
        || (m_latestPublished && m_latestEnd != SegmentEnd::Complete) || m_clueMissing || m_recordMissing
        || (m_latestNetwork && m_latestNetwork->end != SegmentEnd::Complete); // 真实问题不因删说明被隐藏。
    m_status->setVisible(showReadStatus);
    m_status->setText(m_reading ? sourceText(QStringLiteral("正在读取归档…"))
        : m_recordMissing ? sourceText(QStringLiteral("本次定位未核验到原始记录，保留原窗口和依据详情。"))
        : m_clueMissing ? sourceText(QStringLiteral("本次回放未核验到所选线索。"))
        : m_latestNetwork && m_latestNetwork->end != SegmentEnd::Complete ? sourceText(QStringLiteral("网络归档读取未完成。"))
        : EndText(m_latestEnd));
    ks::ui::ApplyStatusRole(m_status, role);

    // 只保留真实空态、规则失败和错误草稿；归档身份与诊断由规范详情承载。
    const bool ruleFailed = m_snapshot && m_snapshot->behavior.state == SegmentBehaviorState::Failed; // 规则失败不是成功空结果。
    const bool empty = m_snapshot && m_model->recordCount() == 0; // 原始结果空与过滤无匹配分开。
    m_filterStatus->setVisible(m_invalidRange || ruleFailed || empty);
    m_filterStatus->setText(m_invalidRange
        ? sourceText(QStringLiteral("请输入有效的无符号时间刻度，终点必须大于起点。"))
        : ruleFailed ? SegmentBehaviorStatus(m_snapshot->behavior)
        : empty && m_snapshot->rows.isEmpty() ? sourceText(QStringLiteral("本次尚无可显示记录。"))
        : empty ? sourceText(QStringLiteral("没有记录符合当前筛选。")) : QString());
    m_filterStatus->setToolTip(sourceText(QStringLiteral("勾选来源可叠加普通记录；清除筛选恢复默认语义视图。")));
    ks::ui::ApplyStatusRole(m_filterStatus, m_invalidRange || ruleFailed ? StatusRole::Warning : StatusRole::Idle);
}

// 用一个结构化文档呈现记录、可用字段、原始引用及其解析边界。
void OfflineSegmentOverview::updateDetails()
{
    updateNetworkExportActions(); // 原生历史、空选区或非网络记录不沿用上一条网络动作。
    if (m_snapshot && m_nativeHistorySelection)
    {
        const auto& entries = m_snapshot->nativeExecution.observations; // 同采样新快照重新核对原段来源。
        const auto found = std::find_if(entries.begin(), entries.end(), [this](const auto& entry) {
            return Ksword::Evidence::SameNativeExecutionHistory(entry, *m_nativeHistorySelection);
        });
        if (found != entries.end())
        {
            m_nativeHistorySelection = *found;
            updateObjectEvidence(nullptr);
            m_details->setDocument(NativeExecutionDocument(found->sourceDocument));
            return;
        }
        m_nativeHistorySelection.reset(); // 窗口淘汰或段内容变化后不继续展示旧字节。
    }
    if (m_snapshot && m_nativeSelection)
    {
        const auto& candidates = m_snapshot->nativeExecution.candidates; // 新快照必须重新拥有同一候选来源。
        const auto found = std::find_if(candidates.begin(), candidates.end(), [this](const auto& item) {
            return item.kind == m_nativeSelection->kind && item.nativeOrdinal == m_nativeSelection->nativeOrdinal &&
                item.nativeSequence == m_nativeSelection->nativeSequence && RowAnchor(item.request) == RowAnchor(m_nativeSelection->request) &&
                item.nativeRecordOffset == m_nativeSelection->nativeRecordOffset && item.nativeSha256 == m_nativeSelection->nativeSha256 &&
                item.request.offset == m_nativeSelection->request.offset &&
                item.write.has_value() == m_nativeSelection->write.has_value() &&
                (!item.write || (RowAnchor(*item.write) == RowAnchor(*m_nativeSelection->write) &&
                    item.write->offset == m_nativeSelection->write->offset));
        });
        if (found != candidates.end())
        {
            m_nativeSelection = *found;
            updateObjectEvidence(nullptr); // 详情来源为独立执行观察，不沿用旧 API 对象图。
            m_details->setDocument(NativeExecutionDocument(found->sourceDocument));
            return;
        }
        m_nativeSelection.reset(); // 换采样或候选被裁剪后不展示旧来源。
    }
    ks::ui::FieldDocument document; // 详情、查找和导出共享的真实字段。
    document.title = m_snapshot && m_snapshot->live ? QStringLiteral("记录详情") : QStringLiteral("归档记录详情");
    // 采样身份、路径、校验游标及原始回执仍保存在快照中，不进入可复制详情。
    if (m_snapshot && m_selection)
    {
        const auto* selected = retainedRecord(*m_selection); // 同一查询覆盖事件窗口、候选、独立请求及淘汰后选择。
        if (selected)
        {
            const bool filteredOut = !m_model->locate(*m_selection).isValid(); // 保留原详情，并说明表中不可见。
            updateObjectEvidence(selected, filteredOut);
            document.section(QStringLiteral("事件摘要"))
                .field(QStringLiteral("事件"), RowLabel(*selected))
                .field(QStringLiteral("时间"), SegmentEventTime(*selected))
                .field(QStringLiteral("进程"), selected->processName.isEmpty()
                    ? sourceText(QStringLiteral("名称未采集")) : selected->processName)
                .field(QStringLiteral("来源"), selected->network ? sourceText(QStringLiteral("网络监控"))
                    : selected->archivedApi ? sourceText(QStringLiteral("API 监控"))
                    : selected->archivedCallback ? sourceText(QStringLiteral("线程创建观察"))
                    : sourceText(QStringLiteral("系统事件")));
            const auto target = SegmentEventTarget(*selected); // 从同一条已采证据提取可读目标，不读取现场。
            if (!target.isEmpty())
            {
                document.field(QStringLiteral("目标"), target);
            }
            const auto result = SegmentEventResult(*selected); // 只显示来源明确提供的结果，不推断成功。
            if (!result.isEmpty())
            {
                document.field(QStringLiteral("结果"), result);
            }
            // 保留行为规则的易读释义；规则原文和内部定位坐标继续只供程序使用。
            for (const auto& match : m_snapshot->behavior.matches)
            {
                if (match.lane != selected->evidenceLane || match.segment != selected->segmentOrdinal ||
                    match.rawSequence != selected->sequence ||
                    (selected->archivedApi && match.sourceSequence != selected->archivedApi->sourceSequence))
                {
                    continue;
                }
                const bool chinese = ks::i18n::LanguageManager::instance().currentLanguageId()
                    .compare(QStringLiteral("zh-CN"), Qt::CaseInsensitive) == 0;
                const auto& title = chinese && !match.behavior.titleZh.empty()
                    ? match.behavior.titleZh : match.behavior.title;
                const auto titleText = QString::fromStdString(title);
                const auto explanation = SegmentBehaviorSummary(match);
                document.section(QStringLiteral("行为规则命中（当前窗口）"))
                    .field(QStringLiteral("行为释义"), titleText.isEmpty() ? explanation
                        : explanation.isEmpty() || explanation == titleText
                            ? titleText : titleText + QStringLiteral(" · ") + explanation);
            }
            if (filteredOut)
            {
                document.note(QStringLiteral("此事件被当前筛选条件隐藏。"));
            }
            if (selected->archivedCallback && m_snapshot->callbackBatch)
            {
                document.section(QStringLiteral("回调观察详情"))
                    .field(QStringLiteral("观察时间"), SegmentEventTime(*selected))
                    .field(QStringLiteral("采集状态"), CallbackArchiveStatus(m_snapshot->rows.size()));
                m_details->setDocument(document);
                return;
            }
            if (selected->archivedApi)
            {
                const auto& clue = *selected->archivedApi; // 当前已核验的原包，分类允许为空。
                document.section(QStringLiteral("调用详情"))
                    .field(QStringLiteral("调用"), clue.api)
                    .field(QStringLiteral("调用摘要"), clue.detailText.isEmpty()
                        ? sourceText(QStringLiteral("没有附加参数说明。")) : clue.detailText);
                if (selected->archivedApi->behaviorObservation)
                {
                    const auto& observation = *selected->archivedApi->behaviorObservation;
                    document.field(QStringLiteral("记录结果"), sourceText(observation.succeeded
                        ? QStringLiteral("成功") : QStringLiteral("失败")));
                }
                m_details->setDocument(document);
                return;
            }
            if (selected->liveEtw)
            {
                document.section(QStringLiteral("事件详情"));
                if (selected->archivedEtw && selected->archivedEtw->filterProjection)
                {
                    const auto& decoded = selected->archivedEtw->filterProjection->row(); // 同包TDH/规则投影的拥有型字段。
                    document.section(QStringLiteral("ETW 解码字段"));
                    if (!decoded.providerName.isEmpty())
                    {
                        document.field(QStringLiteral("Provider 名称"), decoded.providerName);
                    }
                    if (!decoded.eventName.isEmpty())
                    {
                        document.field(QStringLiteral("事件名称"), decoded.eventName);
                    }
                    if (!decoded.taskName.isEmpty())
                    {
                        document.field(QStringLiteral("任务名称"), decoded.taskName);
                    }
                    if (!decoded.opcodeName.isEmpty())
                    {
                        document.field(QStringLiteral("Opcode 名称"), decoded.opcodeName);
                    }
                    if (!decoded.levelText.isEmpty())
                    {
                        document.field(QStringLiteral("级别"), decoded.levelText);
                    }
                    if (!decoded.detailSummary.isEmpty())
                    {
                        document.field(QStringLiteral("事件摘要"), decoded.detailSummary);
                    }
                    if (!decoded.detailVisibleText.isEmpty())
                    {
                        document.field(QStringLiteral("解码属性"), decoded.detailVisibleText);
                    }
                }
                if (selected->archivedEtw)
                {
                    const auto& payload = *selected->archivedEtw; // 归档声明与实际内联数据分开显示。
                    document.field(QStringLiteral("事件数据大小"), sourceText(QStringLiteral("%1 字节")).arg(payload.originalBytes));
                    if (payload.malformed)
                    {
                        document.note(QStringLiteral("事件数据不完整。"));
                    }
                }
                m_details->setDocument(document);
                return;
            }
            if (selected->liveProcess)
            {
                const auto& analysis = *selected->liveProcess; // 同一个原进程对象的活动区间。
                document.section(QStringLiteral("进程活动分析"))
                    .field(QStringLiteral("进程"), selected->processName.isEmpty()
                        ? sourceText(QStringLiteral("名称未采集")) : selected->processName)
                    .field(QStringLiteral("统计区间（毫秒）"), QString::number(analysis.elapsedMs))
                    .field(QStringLiteral("区间 CPU 时间（毫秒）"), QString::number(analysis.cpu100ns / 10000.0, 'f', 3))
                    .field(QStringLiteral("区间读 I/O 字节"), EvidenceNumber(analysis.readBytes))
                    .field(QStringLiteral("区间写 I/O 字节"), EvidenceNumber(analysis.writeBytes));
                m_details->setDocument(document);
                return;
            }
            document.section(QStringLiteral("事件详情"));
            if (selected->network)
            {
                appendNetworkEvidence(document, *selected->network);
            }
            m_details->setDocument(document);
            return;
        }
    }
    updateObjectEvidence(nullptr);
    if (m_snapshot && m_snapshot->callbackBatch)
    {
        // 空批次状态易读展示；来源代次与游标保留在内部证据中。
        document.note(CallbackArchiveStatus(m_snapshot->rows.size()));
    }
    else
    {
        document.note(QStringLiteral("选择记录以查看字段与引用。"));
    }
    m_details->setDocument(document);
}
}
