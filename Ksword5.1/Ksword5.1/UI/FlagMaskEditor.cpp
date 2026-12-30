#include "./FlagMaskEditor.h"

#include "./FlowLayout.h"
#include "./NumericValueEdit.h"
#include "./ParameterWorkspace.h"

#include <QCheckBox>
#include <QEvent>
#include <QHBoxLayout>
#include <QLabel>
#include <QSignalBlocker>
#include <QVBoxLayout>

namespace ks::ui
{
    FlagMaskEditor::FlagMaskEditor(QWidget* parent)
        : QWidget(parent)
    {
        // 1) 外层只负责纵向排列三块内容，留白由所在分区/字段行拥有。
        auto* root = new QVBoxLayout(this);
        root->setContentsMargins(0, 0, 0, 0);
        root->setSpacing(8);

        // 2) 复选框区：按可用宽度换行，窄窗口不会出现横向滚动。
        m_flagsHost = new QWidget(this);
        m_flagsLayout = new FlowLayout(m_flagsHost, 0, 12, 4);
        root->addWidget(m_flagsHost);

        // 3) 原始值行：简短标签 + 十六进制输入框，右侧留白，不把短数值拉满整行。
        auto* rawRow = new QHBoxLayout();
        rawRow->setContentsMargins(0, 0, 0, 0);
        rawRow->setSpacing(8);
        m_rawLabel = new QLabel(QStringLiteral("原始值"), this);
        StyleParameterSecondaryText(m_rawLabel);
        m_rawEdit = new NumericValueEdit(this, 16);
        m_rawEdit->setHexDigits(m_hexDigits);
        m_rawEdit->setRange(0, m_maximum);
        // 原始框始终有值，占位提示不会出现；进制规则写进悬停提示（默认进制固定为 16，0x 可省略）。
        m_rawEdit->setToolTip(QStringLiteral("十六进制，0x 可省略；可粘贴 WDK 常量值，勾选项同步更新"));
        m_rawLabel->setBuddy(m_rawEdit);
        rawRow->addWidget(m_rawLabel);
        rawRow->addWidget(m_rawEdit);
        rawRow->addStretch(1);
        root->addLayout(rawRow);

        // 4) 未登记位提示：默认隐藏，只有数值里存在列表之外的位时出现。
        m_unknownNote = new QLabel(this);
        m_unknownNote->setWordWrap(true);
        m_unknownNote->setTextFormat(Qt::PlainText);
        StyleParameterSecondaryText(m_unknownNote);
        m_unknownNote->hide();
        root->addWidget(m_unknownNote);

        // 5) 原始框的合法数值即时同步到复选框；校验状态原样转发给字段行。
        connect(m_rawEdit, &NumericValueEdit::valueChanged, this, [this](const quint64 rawValue)
        {
            if (!m_syncing)
            {
                applyValue(rawValue, true);
            }
        });
        connect(m_rawEdit, &NumericValueEdit::validityChanged, this, &FlagMaskEditor::validityChanged);
        connect(m_rawEdit, &NumericValueEdit::validationMessageChanged,
            this, &FlagMaskEditor::validationMessageChanged);
        connect(m_rawEdit, &QLineEdit::editingFinished, this, [this]()
        {
            // 编辑结束后整理成统一格式；不合法时保留原文，方便继续修改。
            if (m_rawEdit->isValid())
            {
                syncRawText();
            }
        });
        updateRawWidth();
        syncRawText();
    }

    void FlagMaskEditor::setFlags(const QList<FlagMaskOption>& flags)
    {
        // 删除旧复选框（布局项随控件销毁自动移除），再按新列表创建。
        for (const FlagEntry& entry : m_flags)
        {
            delete entry.check;
        }
        m_flags.clear();
        for (const FlagMaskOption& option : flags)
        {
            addFlag(option.mask, option.label, option.toolTip);
        }
        syncChecks();
        updateUnknownNote();
    }

    void FlagMaskEditor::addFlag(const quint64 mask, const QString& label, const QString& toolTip)
    {
        if (mask == 0)
        {
            return; // 零掩码无法勾选或清除任何位，直接忽略。
        }
        // 1) 创建复选框；悬停说明为空时显示掩码数值，方便对照 WDK 文档。
        auto* check = new QCheckBox(label, m_flagsHost);
        check->setToolTip(toolTip.isEmpty()
            ? NumericValueEdit::formatValue(mask, 16, m_hexDigits) : toolTip);
        m_flagsLayout->addWidget(check);

        // 2) Tab 顺序：复选框按登记顺序排列，原始框永远排在最后一个复选框之后。
        if (!m_flags.isEmpty())
        {
            QWidget::setTabOrder(m_flags.back().check, check);
        }
        QWidget::setTabOrder(check, m_rawEdit);
        m_flags.append(FlagEntry{check, mask});

        // 3) 用户勾选只改该选项的位，其它位（含未登记位）保持不变。
        connect(check, &QCheckBox::toggled, this, [this, mask](const bool checked)
        {
            if (m_syncing)
            {
                return;
            }
            applyValue(checked ? (m_value | mask) : (m_value & ~mask), false);
        });

        // 4) 新选项按当前数值显示勾选状态，并重新计算未登记位。
        {
            const QSignalBlocker blocker(check);
            check->setChecked((m_value & mask) == mask);
        }
        updateUnknownNote();
    }

    quint64 FlagMaskEditor::value() const
    {
        return m_value;
    }

    void FlagMaskEditor::setValue(const quint64 value)
    {
        applyValue(value, false);
    }

    void FlagMaskEditor::setMaximum(const quint64 maximum, const int hexDigits)
    {
        m_maximum = maximum;
        m_hexDigits = qBound(1, hexDigits, 16);
        m_rawEdit->setHexDigits(m_hexDigits);
        m_rawEdit->setRange(0, m_maximum);
        updateRawWidth();
        syncRawText();
    }

    quint64 FlagMaskEditor::maximum() const
    {
        return m_maximum;
    }

    quint64 FlagMaskEditor::knownMask() const
    {
        quint64 mask = 0;
        for (const FlagEntry& entry : m_flags)
        {
            mask |= entry.mask;
        }
        return mask;
    }

    quint64 FlagMaskEditor::unknownBits() const
    {
        return m_value & ~knownMask();
    }

    void FlagMaskEditor::setRawEditVisible(const bool visible)
    {
        m_rawLabel->setVisible(visible);
        m_rawEdit->setVisible(visible);
    }

    NumericValueEdit* FlagMaskEditor::rawEdit() const
    {
        return m_rawEdit;
    }

    bool FlagMaskEditor::isValid() const
    {
        return m_rawEdit->isValid();
    }

    QString FlagMaskEditor::validationMessage() const
    {
        return m_rawEdit->validationMessage();
    }

    void FlagMaskEditor::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event->type() == QEvent::FontChange)
        {
            updateRawWidth();
        }
    }

    void FlagMaskEditor::applyValue(const quint64 value, const bool fromRaw)
    {
        // 统一入口：先更新数值，再同步复选框/原始框/未登记位提示，最后对外报告变化。
        const bool changed = value != m_value;
        m_value = value;
        syncChecks();
        if (!fromRaw)
        {
            syncRawText();
        }
        updateUnknownNote();
        if (changed)
        {
            emit valueChanged(m_value);
        }
    }

    void FlagMaskEditor::syncChecks()
    {
        // 内部回写期间屏蔽 toggled，避免一次同步又反向改写数值。
        const bool previous = m_syncing;
        m_syncing = true;
        for (const FlagEntry& entry : m_flags)
        {
            const QSignalBlocker blocker(entry.check);
            entry.check->setChecked((m_value & entry.mask) == entry.mask);
        }
        m_syncing = previous;
    }

    void FlagMaskEditor::syncRawText()
    {
        // 原始框写回同样会触发其 valueChanged，用 m_syncing 忽略这次回声。
        const bool previous = m_syncing;
        m_syncing = true;
        m_rawEdit->setValue(m_value);
        m_syncing = previous;
    }

    void FlagMaskEditor::updateUnknownNote()
    {
        const quint64 unknown = unknownBits();
        if (unknown == 0 || m_flags.isEmpty())
        {
            m_unknownNote->hide();
            return;
        }
        // 模板串整体登记在语言包，运行时翻译按模板换成当前语言。
        m_unknownNote->setText(QStringLiteral("另含未列出的位：%1")
            .arg(NumericValueEdit::formatValue(unknown, 16, m_hexDigits)));
        m_unknownNote->show();
    }

    void FlagMaskEditor::updateRawWidth()
    {
        // 宽度 = 最长格式化数值 + 输入框左右留白与单位空隙，字号变化时由布局重新取用。
        const QString sample = QStringLiteral("0x") + QString(m_hexDigits, QLatin1Char('0'));
        m_rawEdit->setMaximumWidth(m_rawEdit->fontMetrics().horizontalAdvance(sample) + 40);
    }
}
