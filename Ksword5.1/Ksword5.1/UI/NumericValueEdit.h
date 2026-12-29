#pragma once

// ============================================================
// NumericValueEdit.h
// 作用：
// 1) 参数页共用的数值/地址单行输入：进制规则固定为“0x 前缀按十六进制，否则按本框默认进制”，
//    占位提示直接写出本框的默认进制，避免同一页面里有的框按十进制、有的框按十六进制而用户无从得知；
// 2) 统一的范围检查、可选单位后缀（绘制在输入框右侧，类似 QSpinBox 的 suffix）和校验状态；
// 3) 校验状态写到共享状态属性 ksword_status_role（"error" 或空），并在输入框底边绘制错误细线；
//    ParameterForm 的字段行会把 validationMessage() 显示在字段下方的状态行里（共享状态色）。
//
// 解析规则（ParseParameterNumber）：
// - 忽略空白、WinDbg 地址分隔符 ` 与下划线，例如 fffff800`12345678；
// - 0x/0X 前缀一律按十六进制；没有前缀时按调用方给的默认进制（10 或 16）；
// - 允许 C/WDK 常量尾缀 u/U/l/L（如 0x00000080L），便于直接粘贴头文件里的常量；
// - 前导 + / - 只记录符号，是否接受负数由调用方决定（本输入框只接受非负数）。
//
// 调用方式：
//   auto* timeout = new ks::ui::NumericValueEdit(form, 10);
//   timeout->setRange(1, 60000);
//   timeout->setUnitSuffix(QStringLiteral("毫秒"));   // 中文源文，绘制时按当前语言显示
//   timeout->setAllowEmpty(true, 10000);              // 留空表示使用默认值
//   bool ok = false; const quint64 ms = timeout->value(&ok);
// ============================================================

#include <QLineEdit>
#include <QString>
#include <QtGlobal>

class QEvent;
class QPaintEvent;

namespace ks::ui
{
    // ParameterNumber：一次解析的完整结果，供数值输入框、枚举下拉和位标志编辑器共用。
    struct ParameterNumber
    {
        bool ok = false;        // ok：文本完整解析为整数（不含范围判断）。
        bool empty = false;     // empty：去掉空白与分隔符后没有任何内容。
        bool overflow = false;  // overflow：字符合法但数值超过 64 位无符号上限。
        bool negative = false;  // negative：文本带前导负号且数值非零。
        int radix = 10;         // radix：本次实际采用的进制（0x 前缀时为 16）。
        quint64 magnitude = 0;  // magnitude：不含符号的数值大小。
    };

    // ParseParameterNumber：按共享规则解析参数文本。
    // 输入：text 为用户输入或粘贴的原文；defaultRadix 为没有 0x 前缀时采用的进制，只认 10 和 16，
    //       其它值按 10 处理。
    // 输出：ParameterNumber；ok 为 false 时可用 empty/overflow 区分“未填写/超出 64 位/无法识别”。
    // 调用方式：const auto parsed = ParseParameterNumber(edit->text(), 16);
    ParameterNumber ParseParameterNumber(const QString& text, int defaultRadix);

    class NumericValueEdit final : public QLineEdit
    {
        Q_OBJECT

    public:
        // 构造函数：parent 为父控件；defaultRadix 为默认进制（10 或 16，地址类字段应传 16）。
        // 构造后占位提示即写出进制规则；页面另行 setPlaceholderText 后由页面拥有占位文字。
        explicit NumericValueEdit(QWidget* parent = nullptr, int defaultRadix = 10);

        // setDefaultRadix：修改默认进制并重新校验当前文本。
        // 输入：radix 为 10 或 16。若占位提示仍由本控件拥有，同时改写为新进制的说明。
        void setDefaultRadix(int radix);
        // defaultRadix：返回当前默认进制（10 或 16）。
        int defaultRadix() const;

        // setRange：设置允许的闭区间 [minimum, maximum]；minimum 大于 maximum 时两者交换。
        // 超出范围的输入保持原文，只进入错误状态并给出范围说明。
        void setRange(quint64 minimum, quint64 maximum);
        // minimum / maximum：返回当前允许范围的下限与上限。
        quint64 minimum() const;
        quint64 maximum() const;

        // setHexDigits：setValue 按十六进制写入时补零到的最少位数（0 表示不补零）。
        // 只影响程序写入的格式，不改变用户自己输入的文字。
        void setHexDigits(int digits);
        // hexDigits：返回十六进制补零位数。
        int hexDigits() const;

        // setUnitSuffix：设置单位后缀的中文源文（如“毫秒”“字节”），空字符串表示不显示。
        // 后缀绘制在输入框内右侧并预留文字边距，语言切换时自动按当前语言重新绘制。
        // 绘制的单位读屏软件读不到；页面应在字段说明里写明单位（说明会成为可访问描述）。
        void setUnitSuffix(const QString& unitSource);
        // unitSuffix：返回单位后缀的中文源文。
        QString unitSuffix() const;

        // setAllowEmpty：allow 为 true 时留空视为合法，value() 返回 emptyValue。
        // 适合“留空使用驱动默认值”的字段；页面可用 hasInput() 区分“留空”与“填了同样的值”。
        void setAllowEmpty(bool allow, quint64 emptyValue = 0);
        // allowsEmpty：返回留空是否合法。
        bool allowsEmpty() const;
        // hasInput：去掉空白与分隔符后是否有内容。
        bool hasInput() const;

        // value：返回当前数值。
        // 输入：ok 可为空；非空时写入当前文本是否合法（解析成功、非负且在范围内，或合法留空）。
        // 输出：合法时为数值；不合法时返回 0。
        quint64 value(bool* ok = nullptr) const;
        // setValue：按默认进制格式化后写入文本（十六进制带 0x 前缀并按 hexDigits 补零）。
        // 写入会经过同一套校验，必要时发出 valueChanged / validityChanged。
        void setValue(quint64 value);

        // isValid：当前文本是否合法（严格判断，包括尚未填写的必填字段）。
        bool isValid() const;
        // validationMessage：需要展示给用户的校验说明（中文源文，界面显示时自动翻译）。
        // 合法时为空；必填字段在用户尚未编辑过时也为空，避免页面一打开就满屏报错。
        QString validationMessage() const;

        // formatValue：把数值格式化为参数文本。
        // 输入：value 数值；radix 为 16 时输出 0x 前缀的大写十六进制，否则输出十进制；
        //       hexDigits 为十六进制最少位数（不足补零）。
        // 输出：格式化后的文本，例如 0x00000080 或 4096。
        static QString formatValue(quint64 value, int radix, int hexDigits = 0);

    signals:
        // valueChanged：合法数值发生变化（或从不合法恢复为合法）时发出，参数为新数值。
        void valueChanged(quint64 value);
        // validityChanged：严格合法性翻转时发出。
        void validityChanged(bool valid);
        // validationMessageChanged：需要展示的校验说明变化时发出（空字符串表示无需提示）。
        void validationMessageChanged(const QString& message);

    protected:
        // paintEvent：先由原生/样式表绘制输入框，再叠加单位后缀与错误细线；颜色在绘制时按主题求值。
        void paintEvent(QPaintEvent* event) override;
        // changeEvent：字体、语言、方向变化时重新计算单位后缀占用的文字边距。
        void changeEvent(QEvent* event) override;

    private:
        // reevaluate：重新解析当前文本，更新状态属性并按需发出三个信号。
        void reevaluate();
        // updateTextMargins：按单位后缀实际宽度预留右侧（RTL 为左侧）文字边距。
        void updateTextMargins();
        // updateOwnedPlaceholder：占位提示仍由本控件拥有时，改写为当前默认进制的说明。
        void updateOwnedPlaceholder();
        // rangeMessage：生成“超出允许范围”的中文源文说明，范围按默认进制格式化。
        QString rangeMessage() const;

        int m_defaultRadix = 10;          // m_defaultRadix：没有 0x 前缀时采用的进制。
        int m_hexDigits = 0;              // m_hexDigits：程序写入十六进制时的最少位数。
        quint64 m_minimum = 0;            // m_minimum：允许范围下限。
        quint64 m_maximum = ~quint64(0);  // m_maximum：允许范围上限，默认 64 位全范围。
        quint64 m_emptyValue = 0;         // m_emptyValue：合法留空时 value() 返回的值。
        bool m_allowEmpty = false;        // m_allowEmpty：留空是否合法。
        bool m_touched = false;           // m_touched：用户是否亲手编辑过；决定空必填字段是否提示。
        QString m_unitSource;             // m_unitSource：单位后缀中文源文。
        QString m_ownedPlaceholder;       // m_ownedPlaceholder：本控件写入的占位提示源文，用于判断所有权。

        bool m_valid = false;             // m_valid：最近一次校验的严格合法性。
        quint64 m_value = 0;              // m_value：最近一次合法时的数值。
        QString m_message;                // m_message：最近一次需要展示的校验说明。
        bool m_reported = false;          // m_reported：是否已经对外报告过一次状态（首轮必定发信号）。
    };
}
