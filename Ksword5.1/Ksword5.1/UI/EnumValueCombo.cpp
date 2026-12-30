#include "./EnumValueCombo.h"

#include "./NumericValueEdit.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QEvent>
#include <QIcon>
#include <QLineEdit>
#include <QPainter>
#include <QPixmap>
#include <QVariant>

#include <limits>

namespace
{
    // 选项元数据保存在模型自身的数据角色里；分隔线或页面自行插入的普通行没有 kOptionRole。
    constexpr int kOptionRole = Qt::UserRole + 301;       // 是否为本控件登记的命名选项。
    constexpr int kValueRole = Qt::UserRole + 302;        // 选项数值（qlonglong）。
    constexpr int kLabelRole = Qt::UserRole + 303;        // 选项名称中文源文。
    constexpr int kDescriptionRole = Qt::UserRole + 304;  // 选项说明中文源文。
    constexpr int kRiskyRole = Qt::UserRole + 305;        // 选项风险标记。

    // placeholderSource：可编辑状态下输入框的占位提示中文源文。
    QString placeholderSource()
    {
        return QStringLiteral("选择选项或输入数字");
    }

    // makeDotPixmap：生成 10×10 逻辑像素的圆点图标。
    // 输入：color 圆点颜色；ratio 设备像素比；filled 为 false 时生成同尺寸透明占位图，
    //       让无风险选项与风险选项的文字左侧对齐。
    // 输出：已设置设备像素比的位图。
    QPixmap makeDotPixmap(const QColor& color, const qreal ratio, const bool filled)
    {
        const qreal safeRatio = ratio > 0.0 ? ratio : 1.0;
        QPixmap pixmap(QSize(10, 10) * safeRatio);
        pixmap.setDevicePixelRatio(safeRatio);
        pixmap.fill(Qt::transparent);
        if (filled)
        {
            // 圆点内缩 1.5px，抗锯齿后边缘不会被裁成方角。
            QPainter painter(&pixmap);
            painter.setRenderHint(QPainter::Antialiasing);
            painter.setPen(Qt::NoPen);
            painter.setBrush(color);
            painter.drawEllipse(QRectF(1.5, 1.5, 7.0, 7.0));
        }
        return pixmap;
    }
}

namespace ks::ui
{
    EnumValueCombo::EnumValueCombo(QWidget* parent)
        : QComboBox(parent)
        , m_rawMinimum(std::numeric_limits<qint64>::min())
        , m_rawMaximum(std::numeric_limits<qint64>::max())
    {
        // 选项文字带数值且由本控件按语言渲染，运行时翻译不应把它当成新源文改写。
        setProperty("ks_i18n_preserve_model_data", true);
        setInsertPolicy(QComboBox::NoInsert);
        setIconSize(QSize(10, 10));
        // 选中行与编辑文字的任何变化都走同一套解析。
        connect(this, &QComboBox::currentIndexChanged, this, [this]()
        {
            reevaluate();
        });
        connect(this, &QComboBox::editTextChanged, this, [this]()
        {
            reevaluate();
        });
        setRawInputAllowed(true);
        reevaluate();
    }

    void EnumValueCombo::setOptions(const QList<EnumValueOption>& options)
    {
        // 记住替换前的合法数值，替换后尽量保持用户的选择。
        bool hadValue = false;
        const qint64 previous = value(&hadValue);
        m_updating = true;
        clear();
        for (const EnumValueOption& option : options)
        {
            addOption(option.value, option.label, option.description, option.risky);
        }
        m_updating = false;
        refreshRiskDecorations();
        if (!hadValue || !setValue(previous))
        {
            reevaluate();
        }
    }

    void EnumValueCombo::addOption(const qint64 value, const QString& label,
        const QString& description, const bool risky)
    {
        // 追加期间暂停对外报告：空文字的新行在写入元数据前不应被解析成“非法”。
        const bool batch = m_updating;
        m_updating = true;
        addItem(QString());
        const int index = count() - 1;
        setItemData(index, true, kOptionRole);
        setItemData(index, static_cast<qlonglong>(value), kValueRole);
        setItemData(index, label, kLabelRole);
        setItemData(index, description, kDescriptionRole);
        setItemData(index, risky, kRiskyRole);
        renderItem(index);
        m_updating = batch;
        if (batch)
        {
            return; // 批量调用方结束后统一刷新装饰并报告。
        }
        refreshRiskDecorations();
        reevaluate();
    }

    void EnumValueCombo::setRawInputAllowed(const bool allowed)
    {
        m_rawAllowed = allowed;
        if (allowed && !isEditable())
        {
            // 每次切换为可编辑都会新建内部输入框，连接与占位提示需要重新登记。
            setEditable(true);
            setInsertPolicy(QComboBox::NoInsert);
            setCompleter(nullptr);
            if (QLineEdit* editor = lineEdit())
            {
                // 文字变化信号早于 textEdited；首次编辑补一次解析，清空的框才能立即提示。
                connect(editor, &QLineEdit::textEdited, this, [this]()
                {
                    if (!m_touched)
                    {
                        m_touched = true;
                        reevaluate();
                    }
                });
                connect(editor, &QLineEdit::editingFinished, this, [this]()
                {
                    normalizeEditedText();
                });
                editor->setPlaceholderText(ks::i18n::displayText(placeholderSource()));
            }
        }
        else if (!allowed && isEditable())
        {
            setEditable(false);
        }
        reevaluate();
    }

    bool EnumValueCombo::rawInputAllowed() const
    {
        return m_rawAllowed;
    }

    void EnumValueCombo::setRawRange(const qint64 minimum, const qint64 maximum)
    {
        m_rawMinimum = qMin(minimum, maximum);
        m_rawMaximum = qMax(minimum, maximum);
        reevaluate();
    }

    void EnumValueCombo::setValueDisplayRadix(const int radix)
    {
        const int normalized = (radix == 10 || radix == 16) ? radix : 0;
        if (normalized == m_valueRadix)
        {
            return;
        }
        m_valueRadix = normalized;
        renderAllItems();
    }

    int EnumValueCombo::valueDisplayRadix() const
    {
        return m_valueRadix;
    }

    qint64 EnumValueCombo::value(bool* ok) const
    {
        const Resolution resolution = resolve();
        if (ok != nullptr)
        {
            *ok = resolution.valid;
        }
        return resolution.valid ? resolution.value : 0;
    }

    bool EnumValueCombo::setValue(const qint64 value)
    {
        // 1) 有同值选项：选中它，并让可编辑框显示该选项的文字。
        const int index = findOptionByValue(value);
        if (index >= 0)
        {
            m_updating = true;
            setCurrentIndex(index);
            if (isEditable() && currentText() != itemText(index))
            {
                setEditText(itemText(index));
            }
            m_updating = false;
            reevaluate();
            return true;
        }
        // 2) 没有同值选项：仅在接受原始数字且在范围内时写入格式化数字。
        if (!m_rawAllowed || !isEditable() || value < m_rawMinimum || value > m_rawMaximum)
        {
            return false;
        }
        m_updating = true;
        setCurrentIndex(-1); // 先清除选中行，否则 Qt 会在模型变化时用旧行文字覆盖数字。
        setEditText(formatValue(value));
        m_updating = false;
        reevaluate();
        return true;
    }

    QString EnumValueCombo::currentDescription() const
    {
        const Resolution resolution = resolve();
        return resolution.optionIndex >= 0
            ? itemData(resolution.optionIndex, kDescriptionRole).toString() : QString();
    }

    bool EnumValueCombo::isCurrentRisky() const
    {
        const Resolution resolution = resolve();
        return resolution.optionIndex >= 0 && itemData(resolution.optionIndex, kRiskyRole).toBool();
    }

    bool EnumValueCombo::isValid() const
    {
        return resolve().valid;
    }

    QString EnumValueCombo::validationMessage() const
    {
        // 未编辑过的空框不提示；其它不合法情况给出可操作的说明。
        const Resolution resolution = resolve();
        if (resolution.valid || (resolution.empty && !m_touched))
        {
            return QString();
        }
        return resolution.message;
    }

    void EnumValueCombo::changeEvent(QEvent* event)
    {
        QComboBox::changeEvent(event);
        if (event->type() == QEvent::LanguageChange)
        {
            renderAllItems();
        }
        else if (event->type() == QEvent::PaletteChange || event->type() == QEvent::StyleChange)
        {
            refreshRiskDecorations();
        }
    }

    EnumValueCombo::Resolution EnumValueCombo::resolve() const
    {
        Resolution resolution;
        // 1) 不可编辑：只看当前行。
        if (!isEditable())
        {
            const int index = currentIndex();
            if (index >= 0 && itemData(index, kOptionRole).toBool())
            {
                resolution.valid = true;
                resolution.value = itemData(index, kValueRole).toLongLong();
                resolution.optionIndex = index;
            }
            else
            {
                resolution.empty = index < 0;
                resolution.message = QStringLiteral("无法识别为选项或数字");
            }
            return resolution;
        }

        // 2) 可编辑：先按文字匹配选项（完整显示文字、当前语言名称或中文源文名称都算）。
        const QString text = currentText().trimmed();
        if (text.isEmpty())
        {
            resolution.empty = true;
            resolution.message = QStringLiteral("请输入数值");
            return resolution;
        }
        for (int index = 0; index < count(); ++index)
        {
            if (!itemData(index, kOptionRole).toBool())
            {
                continue;
            }
            const QString labelSource = itemData(index, kLabelRole).toString();
            if (itemText(index) == text || labelSource == text || ks::i18n::displayText(labelSource) == text)
            {
                resolution.valid = true;
                resolution.value = itemData(index, kValueRole).toLongLong();
                resolution.optionIndex = index;
                return resolution;
            }
        }

        // 3) 再按原始数字解析：0x 前缀按十六进制，否则按十进制；完整 64 位十六进制按补码解释。
        const auto rangeMessage = [this]()
        {
            return QStringLiteral("超出允许范围：%1 到 %2")
                .arg(formatValue(m_rawMinimum), formatValue(m_rawMaximum));
        };
        const ParameterNumber parsed = ParseParameterNumber(text, 10);
        if (!m_rawAllowed || !parsed.ok)
        {
            resolution.message = parsed.overflow ? rangeMessage() : QStringLiteral("无法识别为选项或数字");
            return resolution;
        }
        const quint64 signedLimit = static_cast<quint64>(std::numeric_limits<qint64>::max());
        qint64 number = 0;
        if (parsed.negative)
        {
            if (parsed.magnitude > signedLimit + 1)
            {
                resolution.message = rangeMessage();
                return resolution;
            }
            number = parsed.magnitude == signedLimit + 1
                ? std::numeric_limits<qint64>::min() : -static_cast<qint64>(parsed.magnitude);
        }
        else if (parsed.radix == 16 || parsed.magnitude <= signedLimit)
        {
            number = static_cast<qint64>(parsed.magnitude);
        }
        else
        {
            resolution.message = rangeMessage();
            return resolution;
        }

        // 4) 等于某个选项的数值时直接对应该选项（不受原始范围限制）；否则检查原始范围。
        resolution.optionIndex = findOptionByValue(number);
        if (resolution.optionIndex < 0 && (number < m_rawMinimum || number > m_rawMaximum))
        {
            resolution.message = rangeMessage();
            return resolution;
        }
        resolution.valid = true;
        resolution.value = number;
        return resolution;
    }

    void EnumValueCombo::reevaluate()
    {
        if (m_updating)
        {
            return;
        }
        // 1) 解析当前文字，得出本轮应报告的五项状态。
        const Resolution resolution = resolve();
        const QString message = (resolution.valid || (resolution.empty && !m_touched))
            ? QString() : resolution.message;
        const QString description = resolution.optionIndex >= 0
            ? itemData(resolution.optionIndex, kDescriptionRole).toString() : QString();
        const bool risky = resolution.optionIndex >= 0 && itemData(resolution.optionIndex, kRiskyRole).toBool();

        // 2) 与上次报告比较；首轮全部报告一次，之后只报告变化项。
        const bool first = !m_reported;
        const bool validityFlipped = first || resolution.valid != m_lastValid;
        const bool valueFlipped = resolution.valid && (first || !m_lastValid || resolution.value != m_lastValue);
        const bool messageFlipped = first || message != m_lastMessage;
        const bool descriptionFlipped = first || description != m_lastDescription;
        const bool riskFlipped = first || risky != m_lastRisky;
        m_reported = true;
        m_lastValid = resolution.valid;
        m_lastValue = resolution.valid ? resolution.value : m_lastValue;
        m_lastMessage = message;
        m_lastDescription = description;
        m_lastRisky = risky;

        // 3) 先报告合法性与数值，再报告说明与风险，接收方读到的总是同一轮状态。
        if (validityFlipped)
        {
            emit validityChanged(resolution.valid);
        }
        if (valueFlipped)
        {
            emit valueChanged(resolution.value);
        }
        if (messageFlipped)
        {
            emit validationMessageChanged(message);
        }
        if (descriptionFlipped)
        {
            emit descriptionChanged(description);
        }
        if (riskFlipped)
        {
            emit riskChanged(risky);
        }
    }

    void EnumValueCombo::normalizeEditedText()
    {
        if (!isEditable() || m_updating)
        {
            return;
        }
        // 只整理合法输入；不合法时保留原文，方便用户继续修改。
        const Resolution resolution = resolve();
        if (!resolution.valid)
        {
            return;
        }
        m_updating = true;
        if (resolution.optionIndex >= 0)
        {
            // 数字恰好等于选项值：切换到该选项，让名称、说明与风险标记一起出现。
            if (currentIndex() != resolution.optionIndex)
            {
                setCurrentIndex(resolution.optionIndex);
            }
            if (currentText() != itemText(resolution.optionIndex))
            {
                setEditText(itemText(resolution.optionIndex));
            }
        }
        else
        {
            // 原始数字：清除选中行后写回规范格式，例如 0X0a 整理为 0xA。
            const QString formatted = formatValue(resolution.value);
            if (currentIndex() != -1)
            {
                setCurrentIndex(-1);
            }
            if (currentText() != formatted)
            {
                setEditText(formatted);
            }
        }
        m_updating = false;
        reevaluate();
    }

    void EnumValueCombo::renderItem(const int index)
    {
        if (!itemData(index, kOptionRole).toBool())
        {
            return;
        }
        // 显示文字 = 当前语言名称 + 可选的数值；悬停提示为当前语言说明。
        QString text = ks::i18n::displayText(itemData(index, kLabelRole).toString());
        if (m_valueRadix != 0)
        {
            text += QStringLiteral("  (") + formatValue(itemData(index, kValueRole).toLongLong())
                + QLatin1Char(')');
        }
        if (itemText(index) != text)
        {
            setItemText(index, text);
        }
        const QString description = itemData(index, kDescriptionRole).toString();
        setItemData(index, description.isEmpty() ? QVariant()
            : QVariant(ks::i18n::displayText(description)), Qt::ToolTipRole);
    }

    void EnumValueCombo::renderAllItems()
    {
        // 批量重写期间暂停报告，结束后统一解析一次。
        const bool batch = m_updating;
        m_updating = true;
        for (int index = 0; index < count(); ++index)
        {
            renderItem(index);
        }
        if (QLineEdit* editor = lineEdit())
        {
            editor->setPlaceholderText(ks::i18n::displayText(placeholderSource()));
        }
        m_updating = batch;
        if (!batch)
        {
            reevaluate();
        }
    }

    void EnumValueCombo::refreshRiskDecorations()
    {
        // 1) 没有风险选项：清除写过的装饰，列表不保留无意义的左侧空白。
        bool anyRisky = false;
        for (int index = 0; index < count() && !anyRisky; ++index)
        {
            anyRisky = itemData(index, kOptionRole).toBool() && itemData(index, kRiskyRole).toBool();
        }
        if (!anyRisky)
        {
            if (m_hasRiskDecorations)
            {
                for (int index = 0; index < count(); ++index)
                {
                    setItemData(index, QVariant(), Qt::DecorationRole);
                }
                m_hasRiskDecorations = false;
            }
            return;
        }

        // 2) 圆点颜色按当前输入底色校准到 3:1，颜色或像素比变化时才重新生成图标。
        QColor base = palette().color(QPalette::Base);
        if (!base.isValid() || base.alpha() == 0)
        {
            base = KswordTheme::ControlInputSurfaceColor();
        }
        base.setAlpha(255);
        const QColor dot = KswordTheme::EnsureTextContrast(KswordTheme::ErrorColor(), base, 3.0);
        const qreal ratio = devicePixelRatioF();
        if (m_riskIcon.isNull() || dot.rgb() != m_riskColorKey || !qFuzzyCompare(ratio, m_riskRatioKey))
        {
            m_riskIcon = QIcon(makeDotPixmap(dot, ratio, true));
            m_spacerIcon = QIcon(makeDotPixmap(dot, ratio, false));
            m_riskColorKey = dot.rgb();
            m_riskRatioKey = ratio;
        }

        // 3) 逐行只在图标身份变化时写入，主题重复通知不会反复改动模型。
        for (int index = 0; index < count(); ++index)
        {
            if (!itemData(index, kOptionRole).toBool())
            {
                continue;
            }
            const QIcon& desired = itemData(index, kRiskyRole).toBool() ? m_riskIcon : m_spacerIcon;
            const QIcon current = itemData(index, Qt::DecorationRole).value<QIcon>();
            if (current.cacheKey() != desired.cacheKey())
            {
                setItemData(index, QVariant::fromValue(desired), Qt::DecorationRole);
            }
        }
        m_hasRiskDecorations = true;
    }

    QString EnumValueCombo::formatValue(const qint64 value) const
    {
        // 负数与十进制显示统一用十进制；不显示数值时原始数字仍按十六进制写回。
        if (value < 0 || m_valueRadix == 10)
        {
            return QString::number(value);
        }
        return NumericValueEdit::formatValue(static_cast<quint64>(value), 16, 0);
    }

    int EnumValueCombo::findOptionByValue(const qint64 value) const
    {
        for (int index = 0; index < count(); ++index)
        {
            if (itemData(index, kOptionRole).toBool() && itemData(index, kValueRole).toLongLong() == value)
            {
                return index;
            }
        }
        return -1;
    }
}
