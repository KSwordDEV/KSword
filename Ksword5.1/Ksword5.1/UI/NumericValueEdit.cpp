#include "./NumericValueEdit.h"

#include "./ThemeStatusRole.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QEvent>
#include <QPainter>
#include <QPaintEvent>
#include <QStyle>
#include <QStyleOptionFrame>

namespace
{
    // kErrorRoleText：与 ThemeStatusRole 的 error 状态同名，供自动化与后续样式识别校验失败。
    constexpr const char* kErrorRoleText = "error";
    // kUnitGap：单位后缀与输入文字之间的最小间隔（逻辑像素）。
    constexpr int kUnitGap = 6;

    // digitValue：把单个字符换算成 0~15 的数位值。
    // 输入：ch 为待检查字符。输出：数字/字母对应的数位值，非十六进制字符返回 -1。
    int digitValue(const QChar ch)
    {
        const ushort code = ch.unicode();
        // 十进制数位。
        if (code >= '0' && code <= '9')
        {
            return code - '0';
        }
        // 小写十六进制数位。
        if (code >= 'a' && code <= 'f')
        {
            return code - 'a' + 10;
        }
        // 大写十六进制数位。
        if (code >= 'A' && code <= 'F')
        {
            return code - 'A' + 10;
        }
        return -1;
    }

    // isIntegerSuffix：判断字符是否是 C/WDK 整数常量尾缀（u/U/l/L）。
    // 输入：ch 为文本末尾字符。输出：是尾缀返回 true。
    bool isIntegerSuffix(const QChar ch)
    {
        const ushort code = ch.unicode();
        return code == 'u' || code == 'U' || code == 'l' || code == 'L';
    }
}

namespace ks::ui
{
    ParameterNumber ParseParameterNumber(const QString& text, const int defaultRadix)
    {
        ParameterNumber result;
        // 1) 去掉空白、WinDbg 的 ` 分隔符与下划线，保留其余字符做严格检查。
        QString body;
        body.reserve(text.size());
        for (const QChar ch : text)
        {
            if (ch.isSpace() || ch == QLatin1Char('`') || ch == QLatin1Char('_'))
            {
                continue;
            }
            body.append(ch);
        }
        if (body.isEmpty())
        {
            result.empty = true;
            return result;
        }

        // 2) 记录前导符号；是否接受负数由调用方决定。
        bool negative = false;
        if (body.front() == QLatin1Char('-') || body.front() == QLatin1Char('+'))
        {
            negative = body.front() == QLatin1Char('-');
            body.remove(0, 1);
        }

        // 3) 0x 前缀一律按十六进制，否则按调用方的默认进制。
        int radix = defaultRadix == 16 ? 16 : 10;
        if (body.size() >= 2 && body.at(0) == QLatin1Char('0')
            && (body.at(1) == QLatin1Char('x') || body.at(1) == QLatin1Char('X')))
        {
            radix = 16;
            body.remove(0, 2);
        }

        // 4) 允许最多三个整数尾缀（如 0x80UL），这些字母都不是十六进制数位，剥离不会误伤。
        int suffixCount = 0;
        while (!body.isEmpty() && suffixCount < 3 && isIntegerSuffix(body.back()))
        {
            body.chop(1);
            ++suffixCount;
        }
        if (body.isEmpty())
        {
            return result;
        }

        // 5) 先检查全部字符都属于当前进制，再逐位累加并检测 64 位溢出。
        for (const QChar ch : body)
        {
            const int digit = digitValue(ch);
            if (digit < 0 || digit >= radix)
            {
                return result;
            }
        }
        const quint64 limit = ~quint64(0);
        quint64 value = 0;
        for (const QChar ch : body)
        {
            const quint64 digit = static_cast<quint64>(digitValue(ch));
            if (value > (limit - digit) / static_cast<quint64>(radix))
            {
                result.overflow = true;
                return result;
            }
            value = value * static_cast<quint64>(radix) + digit;
        }

        // 6) 解析成功；负零按非负处理，避免“-0”被当成负数拒绝。
        result.ok = true;
        result.radix = radix;
        result.magnitude = value;
        result.negative = negative && value != 0;
        return result;
    }

    NumericValueEdit::NumericValueEdit(QWidget* parent, const int defaultRadix)
        : QLineEdit(parent)
        , m_defaultRadix(defaultRadix == 16 ? 16 : 10)
    {
        // 用户亲手编辑后才对空必填字段提示，程序写入（setValue/setText）不算编辑。
        // Qt 先发 textChanged 再发 textEdited，首次编辑需在此补一次校验，清空的必填框才能立即提示。
        connect(this, &QLineEdit::textEdited, this, [this]()
        {
            if (!m_touched)
            {
                m_touched = true;
                reevaluate();
            }
        });
        // 任何文本变化（编辑、粘贴、程序写入）都走同一套校验。
        connect(this, &QLineEdit::textChanged, this, [this]()
        {
            reevaluate();
        });
        updateOwnedPlaceholder();
        reevaluate();
    }

    void NumericValueEdit::setDefaultRadix(const int radix)
    {
        const int normalized = radix == 16 ? 16 : 10;
        if (normalized == m_defaultRadix)
        {
            return;
        }
        m_defaultRadix = normalized;
        updateOwnedPlaceholder();
        reevaluate();
    }

    int NumericValueEdit::defaultRadix() const
    {
        return m_defaultRadix;
    }

    void NumericValueEdit::setRange(const quint64 minimum, const quint64 maximum)
    {
        m_minimum = qMin(minimum, maximum);
        m_maximum = qMax(minimum, maximum);
        reevaluate();
    }

    quint64 NumericValueEdit::minimum() const
    {
        return m_minimum;
    }

    quint64 NumericValueEdit::maximum() const
    {
        return m_maximum;
    }

    void NumericValueEdit::setHexDigits(const int digits)
    {
        m_hexDigits = qBound(0, digits, 16);
    }

    int NumericValueEdit::hexDigits() const
    {
        return m_hexDigits;
    }

    void NumericValueEdit::setUnitSuffix(const QString& unitSource)
    {
        if (unitSource == m_unitSource)
        {
            return;
        }
        m_unitSource = unitSource;
        // 可访问描述留给字段行的说明文字（ParameterFieldRow::setHelpText），单位请同时写进说明。
        updateTextMargins();
        update();
    }

    QString NumericValueEdit::unitSuffix() const
    {
        return m_unitSource;
    }

    void NumericValueEdit::setAllowEmpty(const bool allow, const quint64 emptyValue)
    {
        m_allowEmpty = allow;
        m_emptyValue = emptyValue;
        reevaluate();
    }

    bool NumericValueEdit::allowsEmpty() const
    {
        return m_allowEmpty;
    }

    bool NumericValueEdit::hasInput() const
    {
        return !ParseParameterNumber(text(), m_defaultRadix).empty;
    }

    quint64 NumericValueEdit::value(bool* ok) const
    {
        if (ok != nullptr)
        {
            *ok = m_valid;
        }
        return m_valid ? m_value : 0;
    }

    void NumericValueEdit::setValue(const quint64 value)
    {
        // 写入格式与默认进制一致；文本相同 Qt 不发 textChanged，这里补一次校验保持状态准确。
        const QString formatted = formatValue(value, m_defaultRadix, m_hexDigits);
        if (text() == formatted)
        {
            reevaluate();
            return;
        }
        setText(formatted);
    }

    bool NumericValueEdit::isValid() const
    {
        return m_valid;
    }

    QString NumericValueEdit::validationMessage() const
    {
        return m_message;
    }

    QString NumericValueEdit::formatValue(const quint64 value, const int radix, const int hexDigits)
    {
        if (radix != 16)
        {
            return QString::number(value);
        }
        // 十六进制统一为 0x 前缀 + 大写数位，按需补零到指定位数。
        QString digits = QString::number(value, 16).toUpper();
        const int width = qBound(0, hexDigits, 16);
        if (digits.size() < width)
        {
            digits.prepend(QString(width - digits.size(), QLatin1Char('0')));
        }
        return QStringLiteral("0x") + digits;
    }

    void NumericValueEdit::paintEvent(QPaintEvent* event)
    {
        QLineEdit::paintEvent(event);
        const bool showUnit = !m_unitSource.isEmpty();
        const bool showError = !m_message.isEmpty() && isEnabled();
        if (!showUnit && !showError)
        {
            return;
        }
        // 颜色在绘制时求值：输入底色来自本框 palette（主题绑定会写入），不在构造期固化。
        QColor base = palette().color(QPalette::Base);
        if (!base.isValid() || base.alpha() == 0)
        {
            base = KswordTheme::ControlInputSurfaceColor();
        }
        base.setAlpha(255);
        QPainter painter(this);

        // 单位后缀：画在内容区里预留的右侧（RTL 为左侧）边距中，不遮挡输入文字。
        if (showUnit)
        {
            QStyleOptionFrame option;
            initStyleOption(&option);
            const QRect contents = style()->subElementRect(QStyle::SE_LineEditContents, &option, this);
            const QString unitText = ks::i18n::displayText(m_unitSource);
            const int unitWidth = fontMetrics().horizontalAdvance(unitText);
            const bool rtl = layoutDirection() == Qt::RightToLeft;
            const QRect unitRect = rtl
                ? QRect(contents.left(), contents.top(), unitWidth, contents.height())
                : QRect(contents.right() - unitWidth + 1, contents.top(), unitWidth, contents.height());
            const QColor unitColor = isEnabled()
                ? KswordTheme::EnsureTextContrast(KswordTheme::TextSecondaryColor(), base, 4.5)
                : KswordTheme::EnsureTextContrast(KswordTheme::TextDisabledColor(), base, 3.0);
            painter.setPen(unitColor);
            painter.setFont(font());
            painter.drawText(unitRect, Qt::AlignVCenter | (rtl ? Qt::AlignLeft : Qt::AlignRight), unitText);
        }

        // 错误细线：底边内缩 4px 的 2px 线，避开 5px 圆角，颜色取共享错误状态色。
        if (showError)
        {
            const QColor errorColor = KswordTheme::EnsureTextContrast(KswordTheme::ErrorColor(), base, 3.0);
            painter.fillRect(QRect(4, height() - 2, qMax(0, width() - 8), 2), errorColor);
        }
    }

    void NumericValueEdit::changeEvent(QEvent* event)
    {
        QLineEdit::changeEvent(event);
        if (event->type() == QEvent::FontChange || event->type() == QEvent::LanguageChange
            || event->type() == QEvent::LayoutDirectionChange)
        {
            updateTextMargins();
            update();
        }
    }

    void NumericValueEdit::reevaluate()
    {
        const ParameterNumber parsed = ParseParameterNumber(text(), m_defaultRadix);
        bool valid = false;
        quint64 value = 0;
        QString message;
        // 1) 留空：按 allowEmpty 决定合法性；必填字段只在用户编辑过后提示。
        if (parsed.empty)
        {
            valid = m_allowEmpty;
            value = m_emptyValue;
            if (!valid && m_touched)
            {
                message = QStringLiteral("请输入数值");
            }
        }
        // 2) 无法解析或超出 64 位：给出可操作的说明。
        else if (!parsed.ok)
        {
            message = parsed.overflow ? rangeMessage() : QStringLiteral("无法识别为数字");
        }
        // 3) 负数或超出页面给定范围：统一提示允许范围。
        else if (parsed.negative || parsed.magnitude < m_minimum || parsed.magnitude > m_maximum)
        {
            message = rangeMessage();
        }
        else
        {
            valid = true;
            value = parsed.magnitude;
        }

        // 4) 状态写入共享状态属性；只改属性不重新 polish，避免和输入框主题绑定互相触发。
        const bool firstReport = !m_reported;
        const bool validityFlipped = firstReport || valid != m_valid;
        const bool valueFlipped = valid && (firstReport || !m_valid || value != m_value);
        const bool messageFlipped = firstReport || message != m_message;
        m_reported = true;
        m_valid = valid;
        m_value = valid ? value : m_value;
        m_message = message;
        setProperty(kStatusRoleProperty, message.isEmpty() ? QString() : QString::fromLatin1(kErrorRoleText));
        if (messageFlipped)
        {
            update();
        }

        // 5) 按“合法性 → 数值 → 提示文字”的顺序发信号，接收方总能读到一致的当前状态。
        if (validityFlipped)
        {
            emit validityChanged(valid);
        }
        if (valueFlipped)
        {
            emit valueChanged(value);
        }
        if (messageFlipped)
        {
            emit validationMessageChanged(message);
        }
    }

    void NumericValueEdit::updateTextMargins()
    {
        // 没有单位时清零边距；有单位时按当前语言的实际文字宽度预留空间。
        int reserved = 0;
        if (!m_unitSource.isEmpty())
        {
            reserved = fontMetrics().horizontalAdvance(ks::i18n::displayText(m_unitSource)) + kUnitGap;
        }
        const bool rtl = layoutDirection() == Qt::RightToLeft;
        const QMargins margins(rtl ? reserved : 0, 0, rtl ? 0 : reserved, 0);
        if (textMargins() != margins)
        {
            setTextMargins(margins);
        }
    }

    void NumericValueEdit::updateOwnedPlaceholder()
    {
        // 页面自己写过占位提示时保留页面文字；运行时翻译后的同义文字仍视为本控件拥有。
        const QString current = placeholderText();
        const bool owned = current.isEmpty() || current == m_ownedPlaceholder
            || (!m_ownedPlaceholder.isEmpty() && current == ks::i18n::displayText(m_ownedPlaceholder));
        if (!owned)
        {
            return;
        }
        m_ownedPlaceholder = m_defaultRadix == 16
            ? QStringLiteral("十六进制，可带 0x 前缀")
            : QStringLiteral("十进制，0x 开头按十六进制");
        setPlaceholderText(m_ownedPlaceholder);
    }

    QString NumericValueEdit::rangeMessage() const
    {
        // 模板串整体登记在语言包，界面上的 QLabel 由运行时翻译按模板换成当前语言。
        return QStringLiteral("超出允许范围：%1 到 %2")
            .arg(formatValue(m_minimum, m_defaultRadix, 0), formatValue(m_maximum, m_defaultRadix, 0));
    }
}
