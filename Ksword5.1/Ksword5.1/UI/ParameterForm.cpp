#include "./ParameterForm.h"

#include "./EnumValueCombo.h"
#include "./FlagMaskEditor.h"
#include "./NumericValueEdit.h"
#include "./ParameterWorkspace.h"
#include "./ThemeStatusRole.h"
#include "./ToolbarMetrics.h"
#include "../Internationalization/LanguageManager.h"

#include <QEvent>
#include <QFont>
#include <QFontMetrics>
#include <QHBoxLayout>
#include <QLabel>
#include <QLayout>
#include <QLayoutItem>
#include <QStyle>

namespace
{
    constexpr int kColumnSpacing = 12;     // 标签列与字段列之间的间距。
    constexpr int kRowSpacing = 8;         // 区内行距，与参数分区的 8px 行距一致。
    constexpr int kNoteExtraSpacing = 4;   // 带说明/校验说明的行之后额外留白，便于区分下一行。
    constexpr int kNoteGap = 4;            // 字段与其说明行之间的间距。
    constexpr int kStackedLabelGap = 4;    // 窄栏模式下标签与字段之间的间距。
    constexpr int kDefaultMinimumField = 180; // 字段列默认最小宽度（逻辑像素）。
    constexpr int kLabelColumnEm = 14;     // 标签列默认最大宽度：约 14 个汉字。
}

namespace ks::ui
{
    // ParameterFormLayout：ParameterForm 的专用布局。
    // 每行由“标签 / 字段 / 校验说明 / 说明”四个槽组成；隐藏字段的整行不参与排版，因此不留空隙。
    // 宽栏时标签列等宽（可跨表单对齐），宽度不足时整表切换为标签在上。
    class ParameterFormLayout final : public QLayout
    {
    public:
        // 构造函数：form 为宿主表单，布局创建即成为其顶层布局。
        explicit ParameterFormLayout(ParameterForm* form)
            : QLayout(form)
            , m_form(form)
        {
        }

        // 析构：布局拥有全部布局项，直接释放（控件本身归宿主表单）；
        // 不走 takeAt，避免析构期间再触发失效与布局请求。
        ~ParameterFormLayout() override
        {
            for (Row& row : m_rows)
            {
                delete row.label;
                delete row.field;
                delete row.status;
                delete row.help;
            }
            m_rows.clear();
        }

        // addRow：登记一行；label/status/help 可为空，field 不能为空。控件会被移入宿主表单。
        void addRow(QWidget* label, QWidget* field, QWidget* status, QWidget* help)
        {
            Row row;
            row.label = createItem(label);
            row.field = createItem(field);
            row.status = createItem(status);
            row.help = createItem(help);
            m_rows.append(row);
            invalidate();
        }

        // ownNaturalLabelWidth：本表单全部带标签行（含当前隐藏的行）中最宽标签的单行宽度。
        // 隐藏行也计入，模式切换显隐字段时标签列宽度保持稳定，不会左右跳动。
        int ownNaturalLabelWidth() const
        {
            int natural = 0;
            for (const Row& row : m_rows)
            {
                auto* label = row.label ? qobject_cast<QLabel*>(row.label->widget()) : nullptr;
                if (label == nullptr || label->text().isEmpty())
                {
                    continue;
                }
                const QMargins margins = label->contentsMargins();
                const int width = label->fontMetrics().size(Qt::TextSingleLine, label->text()).width()
                    + margins.left() + margins.right() + 2 * label->margin() + 2;
                natural = qMax(natural, width);
            }
            return natural;
        }

        // 三个尺寸设置：修改后立即失效缓存并请求重新排版。
        void setLabelColumnMaximum(const int width)
        {
            m_labelColumnMaximum = qMax(0, width);
            invalidate();
        }
        void setMinimumFieldWidth(const int width)
        {
            m_minimumFieldWidth = qMax(0, width);
            invalidate();
        }
        void setMaximumFieldWidth(const int width)
        {
            m_maximumFieldWidth = width > 0 ? width : QWIDGETSIZE_MAX;
            invalidate();
        }

        // lastStacked：最近一次真实排版是否为窄栏模式。
        bool lastStacked() const
        {
            return m_lastStacked;
        }

        // ---- QLayout 接口 ----
        // addItem：外部直接向本布局加入的项按“无标签整行字段”处理。
        void addItem(QLayoutItem* item) override
        {
            if (item == nullptr)
            {
                return;
            }
            Row row;
            row.field = item;
            m_rows.append(row);
            invalidate();
        }

        // count / itemAt / takeAt：按“标签、字段、校验说明、说明”的槽顺序展开全部非空项。
        int count() const override
        {
            int total = 0;
            for (const Row& row : m_rows)
            {
                for (int slot = 0; slot < kSlotCount; ++slot)
                {
                    total += slotItem(row, slot) != nullptr ? 1 : 0;
                }
            }
            return total;
        }

        QLayoutItem* itemAt(const int index) const override
        {
            int cursor = 0;
            for (const Row& row : m_rows)
            {
                for (int slot = 0; slot < kSlotCount; ++slot)
                {
                    QLayoutItem* item = slotItem(row, slot);
                    if (item != nullptr && cursor++ == index)
                    {
                        return item;
                    }
                }
            }
            return nullptr;
        }

        QLayoutItem* takeAt(const int index) override
        {
            int cursor = 0;
            for (int rowIndex = 0; rowIndex < m_rows.size(); ++rowIndex)
            {
                Row& row = m_rows[rowIndex];
                for (int slot = 0; slot < kSlotCount; ++slot)
                {
                    QLayoutItem*& item = slotRef(row, slot);
                    if (item == nullptr || cursor++ != index)
                    {
                        continue;
                    }
                    // 取出单个槽；整行全部为空时移除该行。
                    QLayoutItem* taken = item;
                    item = nullptr;
                    if (!row.label && !row.field && !row.status && !row.help)
                    {
                        m_rows.removeAt(rowIndex);
                    }
                    invalidate();
                    return taken;
                }
            }
            return nullptr;
        }

        // 只声明横向扩展：表单取自然高度，剩余纵向空间留给结果区。
        Qt::Orientations expandingDirections() const override
        {
            return Qt::Horizontal;
        }

        bool hasHeightForWidth() const override
        {
            return true;
        }

        // heightForWidth：按给定宽度试排一次（不移动控件），结果按宽度缓存到下次失效。
        int heightForWidth(const int width) const override
        {
            if (width != m_cachedWidth)
            {
                m_cachedHeight = doLayout(QRect(0, 0, width, 0), false);
                m_cachedWidth = width;
            }
            return m_cachedHeight;
        }

        // sizeHint：宽度 = 标签列 + 间距 + 最宽字段（不少于字段最小宽度），高度按该宽度试排。
        QSize sizeHint() const override
        {
            const QMargins margins = contentsMargins();
            int fieldNatural = m_minimumFieldWidth;
            for (const Row& row : m_rows)
            {
                if (rowVisible(row))
                {
                    fieldNatural = qMax(fieldNatural, qMin(row.field->sizeHint().width(), m_maximumFieldWidth));
                }
            }
            const int labelWidth = labelColumnWidth(100000);
            const int width = (labelWidth > 0 ? labelWidth + kColumnSpacing : 0) + fieldNatural
                + margins.left() + margins.right();
            return QSize(width, heightForWidth(width));
        }

        // minimumSize：宽度只取最宽字段的最小宽度（窄栏时标签在上），高度取自然排版高度。
        QSize minimumSize() const override
        {
            const QMargins margins = contentsMargins();
            int width = 0;
            for (const Row& row : m_rows)
            {
                if (rowVisible(row))
                {
                    width = qMax(width, row.field->minimumSize().width());
                }
            }
            return QSize(width + margins.left() + margins.right(), sizeHint().height());
        }

        void setGeometry(const QRect& rect) override
        {
            QLayout::setGeometry(rect);
            doLayout(rect, true);
        }

        // invalidate：子控件尺寸/显隐/文字变化时由 Qt 调用，清除试排缓存。
        void invalidate() override
        {
            m_cachedWidth = -1;
            QLayout::invalidate();
        }

    private:
        // Row：一行的四个槽，任一槽都可能因控件销毁而变为空。
        struct Row
        {
            QLayoutItem* label = nullptr;   // label：标签，整行字段为空。
            QLayoutItem* field = nullptr;   // field：字段本体。
            QLayoutItem* status = nullptr;  // status：校验说明。
            QLayoutItem* help = nullptr;    // help：说明行。
        };
        static constexpr int kSlotCount = 4; // 每行槽数，顺序与 count/itemAt/takeAt 一致。

        // createItem：为控件创建布局项并移入宿主；空控件返回空项。
        QLayoutItem* createItem(QWidget* widget)
        {
            if (widget == nullptr)
            {
                return nullptr;
            }
            addChildWidget(widget);
            return new QWidgetItem(widget);
        }

        // slotItem / slotRef：按槽号读取或引用一行中的布局项。
        static QLayoutItem* slotItem(const Row& row, const int slot)
        {
            switch (slot)
            {
            case 0: return row.label;
            case 1: return row.field;
            case 2: return row.status;
            default: return row.help;
            }
        }
        static QLayoutItem*& slotRef(Row& row, const int slot)
        {
            switch (slot)
            {
            case 0: return row.label;
            case 1: return row.field;
            case 2: return row.status;
            default: return row.help;
            }
        }

        // rowVisible：字段存在且未被隐藏时该行参与排版。
        static bool rowVisible(const Row& row)
        {
            return row.field != nullptr && !row.field->isEmpty();
        }

        // itemHeight：按给定宽度求布局项高度，支持随宽度换行的控件，并夹在最小/最大高度之间。
        static int itemHeight(QLayoutItem* item, const int width)
        {
            const int preferred = item->hasHeightForWidth()
                ? item->heightForWidth(width) : item->sizeHint().height();
            return qBound(item->minimumSize().height(), preferred, item->maximumSize().height());
        }

        // defaultLabelMaximum：默认标签列上限，约 14 个汉字宽，随宿主字号缩放。
        int defaultLabelMaximum() const
        {
            const QWidget* host = parentWidget();
            const QFontMetrics metrics = host != nullptr ? host->fontMetrics() : QFontMetrics(QFont());
            return metrics.horizontalAdvance(QChar(0x6C49)) * kLabelColumnEm;
        }

        // labelColumnWidth：标签列宽度 = min(对齐组自然宽度, 上限, 可用宽度的 40%)；没有标签时为 0。
        int labelColumnWidth(const int available) const
        {
            const int natural = m_form != nullptr ? m_form->sharedNaturalLabelWidth() : ownNaturalLabelWidth();
            if (natural <= 0)
            {
                return 0;
            }
            const int cap = m_labelColumnMaximum > 0 ? m_labelColumnMaximum : defaultLabelMaximum();
            return qMax(0, qMin(natural, qMin(cap, available * 2 / 5)));
        }

        // doLayout：排版核心。apply 为 false 时只计算总高度，不移动任何控件。
        // 输入：rect 为可用矩形。输出：内容总高度（含上下留白）。
        int doLayout(const QRect& rect, const bool apply) const
        {
            // 1) 计算可用区域、标签列宽度与本次是否改为窄栏。
            const QMargins margins = contentsMargins();
            const QRect area = rect.marginsRemoved(margins);
            const int width = qMax(0, area.width());
            const int labelColumn = labelColumnWidth(width);
            const bool stacked = labelColumn > 0 && labelColumn + kColumnSpacing + m_minimumFieldWidth > width;
            if (apply)
            {
                m_lastStacked = stacked;
            }
            const Qt::LayoutDirection direction = parentWidget() != nullptr
                ? parentWidget()->layoutDirection() : Qt::LeftToRight;
            const auto place = [&](QLayoutItem* item, const QRect& logical)
            {
                if (apply)
                {
                    item->setGeometry(QStyle::visualRect(direction, area, logical));
                }
            };

            // 2) 逐行排版：隐藏行跳过且不计行距。
            int y = area.top();
            bool first = true;
            bool previousHadNote = false;
            for (const Row& row : m_rows)
            {
                if (!rowVisible(row))
                {
                    continue;
                }
                if (!first)
                {
                    y += kRowSpacing + (previousHadNote ? kNoteExtraSpacing : 0);
                }
                first = false;

                // 2.1) 标签位置：宽栏放左列；窄栏或整行字段时放在字段上方。
                const bool labelShown = row.label != nullptr && !row.label->isEmpty();
                const bool besideLabel = labelShown && !stacked;
                int fieldX = area.left();
                int fieldWidth = width;
                if (besideLabel)
                {
                    fieldX = area.left() + labelColumn + kColumnSpacing;
                    fieldWidth = qMax(0, width - labelColumn - kColumnSpacing);
                }
                else if (labelShown)
                {
                    const int labelHeight = itemHeight(row.label, width);
                    place(row.label, QRect(area.left(), y, width, labelHeight));
                    y += labelHeight + kStackedLabelGap;
                }

                // 2.2) 字段：宽度受控件自身最大宽度与表单最大字段宽度限制，靠起始侧对齐。
                const int boundedWidth = qMax(0, qMin(fieldWidth,
                    qMin(row.field->maximumSize().width(), m_maximumFieldWidth)));
                const int fieldHeight = itemHeight(row.field, boundedWidth);
                place(row.field, QRect(fieldX, y, boundedWidth, fieldHeight));
                int rowBottom = y + fieldHeight;

                // 2.3) 宽栏标签与字段首行垂直居中对齐；多行标签从同一位置向下换行。
                if (besideLabel)
                {
                    const QWidget* fieldWidget = row.field->widget();
                    const QWidget* labelWidget = row.label->widget();
                    const int controlLine = qMax(28, (fieldWidget != nullptr
                        ? fieldWidget->fontMetrics().height() : 0) + 12);
                    const int lineHeight = labelWidget != nullptr ? labelWidget->fontMetrics().height() : 0;
                    const int offset = qMax(0, (qMin(fieldHeight, controlLine) - lineHeight) / 2);
                    const int labelHeight = itemHeight(row.label, labelColumn);
                    place(row.label, QRect(area.left(), y + offset, labelColumn, labelHeight));
                    rowBottom = qMax(rowBottom, y + offset + labelHeight);
                }

                // 2.4) 校验说明与说明行紧贴字段下方，宽栏时与字段左对齐。
                int noteBottom = y + fieldHeight;
                bool hasNote = false;
                for (QLayoutItem* note : {row.status, row.help})
                {
                    if (note == nullptr || note->isEmpty())
                    {
                        continue;
                    }
                    noteBottom += kNoteGap;
                    const int noteWidth = besideLabel ? fieldWidth : width;
                    const int noteHeight = itemHeight(note, noteWidth);
                    place(note, QRect(fieldX, noteBottom, noteWidth, noteHeight));
                    noteBottom += noteHeight;
                    hasNote = true;
                }
                previousHadNote = hasNote;
                y = qMax(rowBottom, noteBottom);
            }

            // 3) 总高度：没有可见行时只剩上下留白。
            if (first)
            {
                return margins.top() + margins.bottom();
            }
            return y - rect.top() + margins.bottom();
        }

        ParameterForm* m_form = nullptr;            // m_form：宿主表单，用于读取对齐组的标签宽度。
        QList<Row> m_rows;                          // m_rows：全部行，顺序即显示顺序。
        int m_labelColumnMaximum = 0;               // m_labelColumnMaximum：标签列上限，0 表示按字号自动。
        int m_minimumFieldWidth = kDefaultMinimumField; // m_minimumFieldWidth：字段列最小宽度。
        int m_maximumFieldWidth = QWIDGETSIZE_MAX;  // m_maximumFieldWidth：字段最大宽度。
        mutable int m_cachedWidth = -1;             // m_cachedWidth：试排缓存对应的宽度，-1 表示无缓存。
        mutable int m_cachedHeight = 0;             // m_cachedHeight：试排缓存的高度。
        mutable bool m_lastStacked = false;         // m_lastStacked：最近一次真实排版是否为窄栏。
    };

    // ======================== ParameterFieldRow ========================

    ParameterFieldRow::ParameterFieldRow(ParameterForm* form, QLabel* label, QWidget* field,
        QLabel* help, QLabel* status)
        : QObject(form)
        , m_label(label)
        , m_field(field)
        , m_help(help)
        , m_status(status)
    {
        // 字段被页面直接显隐时，标签与说明跟随；字段销毁时一并隐藏，避免留下孤立的标签。
        field->installEventFilter(this);
        connect(field, &QObject::destroyed, this, [this]()
        {
            for (QLabel* companion : {m_label.data(), m_help.data(), m_status.data()})
            {
                if (companion != nullptr)
                {
                    companion->hide();
                }
            }
        });
    }

    QLabel* ParameterFieldRow::label() const
    {
        return m_label;
    }

    QWidget* ParameterFieldRow::field() const
    {
        return m_field;
    }

    QLabel* ParameterFieldRow::helpLabel() const
    {
        return m_help;
    }

    void ParameterFieldRow::setVisible(const bool visible)
    {
        // 字段可见性是整行的唯一依据；标签与说明在事件过滤与下方同步中跟随。
        if (m_field != nullptr)
        {
            m_field->setVisible(visible);
        }
        syncAuxiliaryVisibility();
    }

    bool ParameterFieldRow::isVisible() const
    {
        return m_field != nullptr && !m_field->isHidden();
    }

    void ParameterFieldRow::setLabelText(const QString& text)
    {
        if (m_label != nullptr)
        {
            m_label->setText(text);
        }
    }

    void ParameterFieldRow::setHelpText(const QString& text)
    {
        m_helpText = text;
        if (m_help != nullptr)
        {
            m_help->setText(text);
        }
        // 说明同时作为字段的可访问描述；页面自己写过的描述不覆盖。
        if (m_field != nullptr)
        {
            const QString current = m_field->accessibleDescription();
            const bool owned = current.isEmpty() || current == m_appliedDescription
                || (!m_appliedDescription.isEmpty() && current == ks::i18n::displayText(m_appliedDescription));
            if (owned)
            {
                m_field->setAccessibleDescription(text);
                m_appliedDescription = text;
            }
        }
        syncAuxiliaryVisibility();
    }

    QString ParameterFieldRow::helpText() const
    {
        return m_helpText;
    }

    void ParameterFieldRow::setToolTip(const QString& toolTip)
    {
        if (m_label != nullptr)
        {
            m_label->setToolTip(toolTip);
        }
        // 字段已有页面自己的提示（例如复选框的 WDK 常量名）时保留页面提示。
        if (m_field != nullptr)
        {
            const QString current = m_field->toolTip();
            const bool owned = current.isEmpty() || current == m_appliedToolTip
                || (!m_appliedToolTip.isEmpty() && current == ks::i18n::displayText(m_appliedToolTip));
            if (owned)
            {
                m_field->setToolTip(toolTip);
                m_appliedToolTip = toolTip;
            }
        }
    }

    void ParameterFieldRow::setRisky(const bool risky)
    {
        m_pageRisk = risky;
        applyRisk();
    }

    bool ParameterFieldRow::isRisky() const
    {
        return m_pageRisk || m_optionRisk;
    }

    void ParameterFieldRow::setValidationMessage(const QString& message)
    {
        if (message == m_validationMessage)
        {
            return;
        }
        m_validationMessage = message;
        if (m_status != nullptr)
        {
            m_status->setText(message);
        }
        syncAuxiliaryVisibility();
    }

    QString ParameterFieldRow::validationMessage() const
    {
        return m_validationMessage;
    }

    bool ParameterFieldRow::eventFilter(QObject* watched, QEvent* event)
    {
        if (watched == m_field.data()
            && (event->type() == QEvent::ShowToParent || event->type() == QEvent::HideToParent))
        {
            syncAuxiliaryVisibility();
        }
        return QObject::eventFilter(watched, event);
    }

    void ParameterFieldRow::syncAuxiliaryVisibility()
    {
        // 校验说明优先于说明行：两者不同时出现，避免一行字段下堆两段文字。
        const bool shown = isVisible();
        const bool showStatus = shown && !m_validationMessage.isEmpty();
        const bool showHelp = shown && !showStatus && !m_helpText.isEmpty();
        // isHidden 与目标相同表示状态不符，只在需要时切换，避免重复触发布局。
        if (m_label != nullptr && m_label->isHidden() == shown)
        {
            m_label->setVisible(shown);
        }
        if (m_status != nullptr && m_status->isHidden() == showStatus)
        {
            m_status->setVisible(showStatus);
        }
        if (m_help != nullptr && m_help->isHidden() == showHelp)
        {
            m_help->setVisible(showHelp);
        }
    }

    void ParameterFieldRow::applyRisk()
    {
        // 风险标记复用全局语义状态色（错误红 + 加粗），标签自身不持有颜色样式。
        if (m_label != nullptr)
        {
            ApplyStatusRole(m_label, isRisky() ? StatusRole::Error : StatusRole::None);
            return;
        }
        // 整行字段没有标签：改由说明行使用危险语气，风险提示仍然可见。
        if (m_help != nullptr)
        {
            SetParameterSecondaryTextTone(m_help,
                isRisky() ? ParameterTextTone::Danger : ParameterTextTone::Secondary);
        }
    }

    void ParameterFieldRow::setOptionRisk(const bool risky)
    {
        if (risky == m_optionRisk)
        {
            return;
        }
        m_optionRisk = risky;
        applyRisk();
    }

    // ======================== ParameterForm ========================

    ParameterForm::ParameterForm(QWidget* parent)
        : QWidget(parent)
    {
        // 横向忽略自然宽度（窄窗口换行而非横向滚动），纵向只取自然高度。
        setProperty("ksword_parameter_form", true);
        setMinimumWidth(0);
        QSizePolicy policy(QSizePolicy::Ignored, QSizePolicy::Maximum);
        policy.setHeightForWidth(true);
        setSizePolicy(policy);
        // 四边留白为 0：留白由所在分区或卡片唯一拥有。
        m_layout = new ParameterFormLayout(this);
        m_layout->setContentsMargins(0, 0, 0, 0);
    }

    ParameterForm::~ParameterForm() = default;

    ParameterFieldRow* ParameterForm::addField(const QString& label, QWidget* field, const QString& help)
    {
        if (field == nullptr)
        {
            return nullptr;
        }
        if (label.isEmpty())
        {
            return addWideField(field, help);
        }
        // 标签：纯文本、可换行；伙伴关系让助记键与读屏软件把标签与字段关联起来。
        auto* labelWidget = new QLabel(label, this);
        labelWidget->setProperty("ksword_parameter_field_label", true);
        labelWidget->setTextFormat(Qt::PlainText);
        labelWidget->setWordWrap(true);
        labelWidget->setMinimumWidth(0);
        labelWidget->setBuddy(field);
        if (field->accessibleName().isEmpty())
        {
            field->setAccessibleName(label);
        }
        return appendRow(labelWidget, field, help, help.isEmpty());
    }

    ParameterFieldRow* ParameterForm::addWideField(QWidget* field, const QString& help)
    {
        if (field == nullptr)
        {
            return nullptr;
        }
        return appendRow(nullptr, field, help, help.isEmpty());
    }

    ParameterFieldRow* ParameterForm::addNote(const QString& text)
    {
        // 整行次级说明本身就是“字段”，不再附带说明行，也不跟随任何选项说明。
        auto* note = new QLabel(text, this);
        note->setProperty("ksword_parameter_form_note", true);
        note->setTextFormat(Qt::PlainText);
        note->setWordWrap(true);
        note->setMinimumWidth(0);
        StyleParameterSecondaryText(note);
        return appendRow(nullptr, note, QString(), false);
    }

    QWidget* ParameterForm::combineFields(const QList<QWidget*>& widgets, const int stretchIndex, QWidget* parent)
    {
        // 零留白容器 + 8px 间距；同排控件经共享工具行度量统一高度并垂直居中。
        auto* host = new QWidget(parent);
        auto* row = new QHBoxLayout(host);
        row->setContentsMargins(0, 0, 0, 0);
        row->setSpacing(8);
        for (int index = 0; index < widgets.size(); ++index)
        {
            if (widgets.at(index) != nullptr)
            {
                row->addWidget(widgets.at(index), index == stretchIndex ? 1 : 0);
            }
        }
        NormalizeToolbarRow(row);
        return host;
    }

    void ParameterForm::alignLabelColumns(const QList<ParameterForm*>& forms)
    {
        // 新建对齐组；组内每个表单排版时都取全组最宽标签作为标签列宽。
        auto group = std::make_shared<QList<QPointer<ParameterForm>>>();
        for (ParameterForm* form : forms)
        {
            if (form != nullptr)
            {
                group->append(QPointer<ParameterForm>(form));
            }
        }
        for (ParameterForm* form : forms)
        {
            if (form == nullptr)
            {
                continue;
            }
            form->m_labelGroup = group;
            form->m_lastNaturalLabelWidth = -1;
            form->m_layout->invalidate();
        }
    }

    void ParameterForm::setLabelColumnMaximum(const int width)
    {
        m_layout->setLabelColumnMaximum(width);
    }

    void ParameterForm::setMinimumFieldWidth(const int width)
    {
        m_layout->setMinimumFieldWidth(width);
    }

    void ParameterForm::setMaximumFieldWidth(const int width)
    {
        m_layout->setMaximumFieldWidth(width);
    }

    QList<ParameterFieldRow*> ParameterForm::rows() const
    {
        return m_rows;
    }

    bool ParameterForm::isStacked() const
    {
        return m_layout->lastStacked();
    }

    bool ParameterForm::event(QEvent* event)
    {
        const bool handled = QWidget::event(event);
        // 本表单标签自然宽度变化（文字、字号、语言）时，通知同组表单按新的组宽度重新排版。
        if (event->type() == QEvent::LayoutRequest && m_labelGroup)
        {
            const int natural = m_layout->ownNaturalLabelWidth();
            if (natural != m_lastNaturalLabelWidth)
            {
                m_lastNaturalLabelWidth = natural;
                for (const QPointer<ParameterForm>& peer : *m_labelGroup)
                {
                    // 同组表单正在析构时，QWidget 先删除布局、后清空 QPointer；layout() 为空即跳过，
                    // 避免经 m_layout 访问已释放的布局。
                    if (!peer.isNull() && peer.data() != this && peer->layout() != nullptr)
                    {
                        peer->m_layout->invalidate();
                    }
                }
            }
        }
        return handled;
    }

    int ParameterForm::sharedNaturalLabelWidth() const
    {
        if (!m_labelGroup)
        {
            return m_layout->ownNaturalLabelWidth();
        }
        int natural = 0;
        for (const QPointer<ParameterForm>& peer : *m_labelGroup)
        {
            // 析构中的同组表单布局已删除（layout() 为空），不再读取其标签宽度。
            if (!peer.isNull() && peer->layout() != nullptr)
            {
                natural = qMax(natural, peer->m_layout->ownNaturalLabelWidth());
            }
        }
        return natural;
    }

    ParameterFieldRow* ParameterForm::appendRow(QLabel* label, QWidget* field, const QString& help,
        const bool followDescription)
    {
        // 1) 校验说明行：不持有自身样式，颜色来自全局语义状态规则（错误红）。
        auto* status = new QLabel(this);
        status->setProperty("ksword_parameter_field_status", true);
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        status->setMinimumWidth(0);
        ApplyStatusRole(status, StatusRole::Error);
        status->hide();

        // 2) 说明行：参数区次级文字，字号不低于正文下限。
        auto* helpLabel = new QLabel(this);
        helpLabel->setProperty("ksword_parameter_field_help", true);
        helpLabel->setTextFormat(Qt::PlainText);
        helpLabel->setWordWrap(true);
        helpLabel->setMinimumWidth(0);
        StyleParameterSecondaryText(helpLabel);
        helpLabel->hide();

        // 3) 登记到布局并创建句柄；说明与共享控件接线在句柄创建后完成。
        m_layout->addRow(label, field, status, helpLabel);
        auto* row = new ParameterFieldRow(this, label, field, helpLabel, status);
        m_rows.append(row);
        row->setHelpText(help);
        wireField(row, field, followDescription);
        row->syncAuxiliaryVisibility();
        return row;
    }

    void ParameterForm::wireField(ParameterFieldRow* row, QWidget* field, const bool followDescription)
    {
        // 数值输入：校验说明直接显示在字段下方。
        if (auto* numeric = qobject_cast<NumericValueEdit*>(field))
        {
            connect(numeric, &NumericValueEdit::validationMessageChanged, row, [row](const QString& message)
            {
                row->setValidationMessage(message);
            });
            row->setValidationMessage(numeric->validationMessage());
            return;
        }
        // 位标志：原始框的校验说明同样显示在字段下方。
        if (auto* flags = qobject_cast<FlagMaskEditor*>(field))
        {
            connect(flags, &FlagMaskEditor::validationMessageChanged, row, [row](const QString& message)
            {
                row->setValidationMessage(message);
            });
            row->setValidationMessage(flags->validationMessage());
            return;
        }
        auto* combo = qobject_cast<EnumValueCombo*>(field);
        if (combo == nullptr)
        {
            return;
        }
        // 命名取值：校验说明、风险选项标记，以及（页面未给说明时）当前选项的说明。
        connect(combo, &EnumValueCombo::validationMessageChanged, row, [row](const QString& message)
        {
            row->setValidationMessage(message);
        });
        row->setValidationMessage(combo->validationMessage());
        connect(combo, &EnumValueCombo::riskChanged, row, [row](const bool risky)
        {
            row->setOptionRisk(risky);
        });
        row->setOptionRisk(combo->isCurrentRisky());
        if (followDescription)
        {
            connect(combo, &EnumValueCombo::descriptionChanged, row, [row](const QString& description)
            {
                row->setHelpText(description);
            });
            row->setHelpText(combo->currentDescription());
        }
    }
}
