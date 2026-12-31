#pragma once

#include <QLabel>
#include <QFormLayout>
#include <QPainter>
#include <QSet>
#include <QPointer>
#include <QMap>
#include <QEvent>
#include <QFontMetricsF>
#include <QTextDocument>
#include <QTextLayout>
#include <QTextOption>
#include <QtMath>
#include <array>
#include <climits>

namespace ks::ui::detail_cards
{
    // 可见字段的原生控件与自然高度缓存；不拥有规范文档的副本。
    struct MaterializedRow
    {
        QPointer<QLabel> label, value; // 仍由原生父控件管理寿命的名称和值。
        int measuredWidth = -1; // 文字自然高度对应的宽度，文字改变时失效。
        int naturalHeight = 0; // 不受上一轮固定高度钳制的自然高度。
        QFont measuredFont; // 自然高度缓存使用的字体。
        // 无输入，返回是否必须保留原控件以维持选区/键盘焦点。
        bool pinned() const { return value && (value->hasFocus() || value->hasSelectedText()); }
    };

    // 共享卡片的有界物化状态；滚动窗口与外卡片几何分别管理。
    struct MaterializedCard
    {
        QPointer<QWidget> widget, firstPane, secondPane, notesPane, columnsHost; // 卡片及共享分栏宿主。
        QPointer<QLabel> heading; // 共享卡片的原始标题控件。
        std::array<QFormLayout*, 3> forms{}; // 两列字段和全宽附注的原生表单。
        QMap<int, MaterializedRow> rows; // 当前窗口与明确保留选区的字段控件。
        std::array<QVector<int>, 3> formRows; // 已挂入布局的行身份，负数表示预算占位。
        std::array<qint64, 3> formFirst{}, formLast{}; // 上一轮布局覆盖的逻辑范围。
        quint64 layoutRevision = 0; // 新文档/字体/宽度或行高校正使缓存失效。
        qint64 windowFirst = 0, windowLast = 0; // 含预取余量的有界物化窗口。
        bool columnsInLayout = false, notesInLayout = true; // 选区保留时的共享宿主挂载状态。
    };

    // 输入原生表单及新窗口字段身份；只移除离开窗口的布局行，保留重叠行的原布局项。
    // 有预算占位项时返回false，由调用者处理占位转实体，不把占位误认为规范字段。
    inline bool retainFormRows(QFormLayout* form, const QSet<int>& wanted)
    {
        for (int position = 0; position < form->rowCount(); ++position)
        {
            const auto* item = form->itemAt(position, QFormLayout::FieldRole); // 普通字段位于FieldRole，附注跨整行。
            if (!item)
            {
                item = form->itemAt(position, QFormLayout::SpanningRole);
            }
            if (!item || !item->widget())
            {
                return false;
            }
        }
        // 从尾到头移除，原生索引不影响尚未处理的行；不隐藏或重挂仍可见的标签。
        for (int position = form->rowCount() - 1; position >= 0; --position)
        {
            const auto* item = form->itemAt(position, QFormLayout::FieldRole); // 此行规范值标签布局项。
            if (!item)
            {
                item = form->itemAt(position, QFormLayout::SpanningRole);
            }
            if (!wanted.contains(item->widget()->property("ksword_card_field").toInt()))
            {
                const auto removed = form->takeRow(position); // 仅释放布局项；控件和选区寿命归原投影管理。
                delete removed.labelItem;
                delete removed.fieldItem;
            }
        }
        return true;
    }

    // 虚拟正文显式拥有画布；不透明时允许Qt搬移已绘像素，而不是整视口清底重画。
    class Canvas final : public QWidget
    {
    public:
        // 输入父控件，画布颜色由投影的唯一主题入口在首帧前设置。
        explicit Canvas(QWidget* parent) : QWidget(parent) {}

        // 输入当前实际底色；透明模式不能错误宣称opaque，变化时才请求绘制。
        void setCanvasColor(const QColor& color)
        {
            if (m_color == color)
            {
                return;
            }
            m_color = color;
            setAttribute(Qt::WA_OpaquePaintEvent, color.alpha() == 255);
            update();
        }
    protected:
        // 绘制当前脏区，QPainter沿用Qt提供的裁剪，不触发额外的布局或重绘。
        void paintEvent(QPaintEvent*) override
        {
            QPainter painter(this); // 当前正文的原生光栅绘制上下文。
            painter.fillRect(rect(), m_color);
        }
    private:
        QColor m_color; // 仅由投影主题入口更新的真实画布色，包含透明度。
    };

    // 名称完整换行长信息类名；测量与绘制使用相同规则，不修改规范字段文本。
    class NameLabel final : public QLabel
    {
    public:
        // 输入原始字段名和卡片父控件，输出具有原生QLabel身份的名称控件。
        NameLabel(const QString& name, QWidget* parent) : QLabel(name, parent)
        {
            setWordWrap(true);
        }

        // 输入可用文字宽度，输出自然高度；允许在无空格的信息类名内部换行。
        int heightForWidth(int width) const override
        {
            return qMax(fontMetrics().height(), fontMetrics().boundingRect(
                QRect(0, 0, qMax(1, width), INT_MAX / 8),
                Qt::TextWordWrap | Qt::TextWrapAnywhere, text()).height());
        }
    protected:
        // 仅绘制名称前景；实底仍归共享卡片，不另铺矩形或改变选区/导出数据源。
        void paintEvent(QPaintEvent*) override
        {
            QPainter painter(this); // 当前名称的绘制上下文，继承Qt脏区裁剪。
            painter.setPen(palette().color(foregroundRole()));
            painter.drawText(contentsRect(), alignment() | Qt::TextWordWrap | Qt::TextWrapAnywhere, text());
        }
    };

    // MeasureValueTextHeight 作用：在后台线程按值标签（ValueLabel）相同的换行规则估算文字高度。
    // 规则：优先在词边界换行，单个词放不下时在任意位置断开（WrapAtWordBoundaryOrAnywhere）；
    //      行距与每行取整方式沿用原 QFontMetrics::boundingRect(TextWordWrap) 估算，只换掉换行规则。
    // 调用方式：投影工作线程测量字段值行高时调用；只读取传入的字体值，不访问任何控件或单例。
    // 传入：font 为渲染字体；width 为值列可用宽度（像素）；text 为规范字段值。
    // 返回：文字占用的整数像素高度；空文本返回单行高度。
    inline int MeasureValueTextHeight(const QFont& font, int width, const QString& text)
    {
        const QFontMetricsF metrics(font); // 与原估算相同的浮点字体度量。
        if (text.isEmpty())
        {
            return qCeil(metrics.height());
        }

        // 与 QPainter 文字排版一致：回车按空格处理，换行转成行分隔符，多行值逐行测量。
        QString prepared = text; // 只在本函数内修改的测量副本，不改规范字段。
        for (QChar& character : prepared)
        {
            if (character == QLatin1Char('\r'))
            {
                character = QLatin1Char(' ');
            }
            else if (character == QLatin1Char('\n'))
            {
                character = QChar::LineSeparator;
            }
        }

        QTextLayout layout(prepared, font); // 后台独立的排版对象，不共享控件状态。
        QTextOption option; // 与值标签内部文档相同的换行规则。
        option.setWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
        layout.setTextOption(option);
        const qreal leading = metrics.leading(); // 相邻两行之间的额外行距。
        const qreal lineWidth = qMax<qreal>(0.0, width); // 每一行的可用宽度。
        qreal height = -leading; // 首行之前不计行距，与原估算一致。
        layout.beginLayout();
        for (QTextLine line = layout.createLine(); line.isValid(); line = layout.createLine())
        {
            line.setLineWidth(lineWidth);
            height = qCeil(height + leading); // 每行起点对齐到整像素。
            height += line.ascent() + line.descent();
        }
        layout.endLayout();
        return qMax(qCeil(metrics.height()), qCeil(height));
    }

    // ValueLabel 作用：字段值标签。保留原生 QLabel 的鼠标/键盘选区、右键复制和可访问文本，
    // 只把内部文档的换行规则改成“优先在词边界换行，放不下时在任意位置换行”，
    // 让无空格的长路径、哈希在窄宽度（约 340px）下完整显示，不再被右侧裁掉。
    // 调用方式：与普通 QLabel 相同（new ValueLabel(parent); setWordWrap(true); setText(...)）。
    //          只有开启自动换行且文字可选中（QLabel 内部使用文档排版）时才改换行规则，其余情况与 QLabel 一致。
    // 说明：QLabel 每次重排内部文档时都会写回默认的“按词换行”，所以在测量与绘制前重新套用；
    //      后台估算使用 MeasureValueTextHeight，与这里是同一换行规则。
    //      setText 之后再改对齐、缩进、边距、换行开关或交互标志也能恢复：这些调用会让 QLabel 在下一次测量或绘制时
    //      写回默认换行，测量时发现后重新套用并重测；绘制时发现后补绘一次；内部文本控件被重建时按子对象增删重新查找文档。
    class ValueLabel final : public QLabel
    {
    public:
        // 输入父控件；文字、换行与交互标志由调用方按原方式设置。
        explicit ValueLabel(QWidget* parent) : QLabel(parent)
        {
        }

        // 输入可用宽度，输出按任意位置换行后的自然高度。
        // 先让原生文档完成本轮排版并套用换行规则，再交给 QLabel 原实现测量；
        // 若 QLabel 在这次测量里才完成待处理的重排（写回了默认换行），重新套用后再测一次，不返回按词换行的高度。
        int heightForWidth(int width) const override
        {
            auto* self = const_cast<ValueLabel*>(this); // 测量需要更新换行缓存，接口本身是 const。
            if (m_applying)
            {
                // 套用过程中的嵌套测量直接走原生实现，避免重入。
                return QLabel::heightForWidth(width);
            }
            self->applyAnywhereWrap();
            const int height = QLabel::heightForWidth(width); // 按当前文档换行规则得到的高度。
            if (!documentWrapReset())
            {
                return height;
            }
            self->m_wrapDirty = true;
            self->applyAnywhereWrap();
            return QLabel::heightForWidth(width);
        }

    protected:
        // 输入 Qt 事件；原生 QLabel 在这些事件后会重排内部文档并恢复默认换行，这里记下需要重新套用。
        bool event(QEvent* event) override
        {
            const bool handled = QLabel::event(event); // 先让原生 QLabel 完成自身处理。
            switch (event->type())
            {
            case QEvent::Resize:
            case QEvent::FontChange:
            case QEvent::ApplicationFontChange:
            case QEvent::StyleChange:
            case QEvent::ContentsRectChange:
            case QEvent::LayoutDirectionChange:
            case QEvent::Polish:
            case QEvent::ChildAdded:
            case QEvent::ChildRemoved:
                // 子对象增删包括 QLabel 重建内部文本控件（例如交互标志先去掉再加回），旧文档已随之销毁。
                m_wrapDirty = true;
                break;
            default:
                break;
            }
            return handled;
        }

        // 绘制前确保内部文档使用任意位置换行，再交给原生 QLabel 绘制文字与选区。
        // 若 QLabel 在本次绘制里才完成待处理的重排并写回默认换行，标记后补绘一次；补绘时不再有待处理重排，随即收敛。
        void paintEvent(QPaintEvent* event) override
        {
            applyAnywhereWrap();
            QLabel::paintEvent(event);
            if (documentWrapReset())
            {
                m_wrapDirty = true;
                update();
            }
        }

    private:
        // 无输入；返回内部文档是否已被 QLabel 写回默认换行（只在开启自动换行且文档存在时成立）。
        // 读取文档当前选项的副本，开销很小，可在每次测量与绘制时调用。
        bool documentWrapReset() const
        {
            return wordWrap() && m_document
                && m_document->defaultTextOption().wrapMode() != QTextOption::WrapAtWordBoundaryOrAnywhere;
        }

        // 无输入输出；文字或几何变化后，先触发 QLabel 的待处理排版，再把文档换行改成任意位置换行。
        // 没有记录到变化、且文档仍是任意位置换行时直接返回，滚动和普通重绘不重复排版；
        // 文档已被 QLabel 写回默认换行（如改对齐、缩进后的重排已经发生）时照常重新套用。
        void applyAnywhereWrap()
        {
            if (m_applying)
            {
                return;
            }
            if (!m_wrapDirty && m_wrappedText == text() && !documentWrapReset())
            {
                return;
            }
            m_wrapDirty = false;
            m_wrappedText = text();
            if (!m_document)
            {
                // QLabel 只为可选中文字创建内部文档；不换行时也先记住文档，之后打开换行能被及时发现。
                // 尚未创建时保持为空，创建时的子对象增加事件会再次标记重新套用。
                m_document = findChild<QTextDocument*>();
            }
            if (!wordWrap() || !m_document)
            {
                // 不换行的标签保持 QLabel 原有单行行为；没有内部文档时没有可改的换行规则。
                return;
            }
            m_applying = true;
            // 原生测量会先完成待处理的文档排版（同时写回默认换行），之后再覆盖成任意位置换行。
            (void)QLabel::heightForWidth(qMax(1, width()));
            QTextOption option = m_document->defaultTextOption(); // 保留 QLabel 设置的对齐方式。
            if (option.wrapMode() != QTextOption::WrapAtWordBoundaryOrAnywhere)
            {
                option.setWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
                m_document->setDefaultTextOption(option);
            }
            m_applying = false;
        }

        QPointer<QTextDocument> m_document; // QLabel 内部文本控件的文档；控件重建后自动失效并重新查找。
        QString m_wrappedText; // 上次套用换行规则时的文字，用于发现 setText 带来的重排。
        bool m_wrapDirty = true; // 几何、字体或样式变化后需要重新套用换行规则。
        bool m_applying = false; // 套用期间的原生测量可能再次请求测量，防止重入。
    };
}
