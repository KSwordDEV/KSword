#pragma once

// ============================================================
// EnumValueCombo.h
// 作用：
// 1) 参数页共用的“命名取值”下拉框：每个选项有数值、名称、一句说明和风险标记，
//    例如 CreateDisposition 的 FILE_OPEN / FILE_OVERWRITE_IF、FILE_INFORMATION_CLASS、NTSTATUS；
// 2) 同时允许直接输入原始数字（0x 前缀按十六进制，否则按十进制），照顾手里只有 WDK 数值的专家；
//    输入的数字恰好等于某个选项时，自动对应到该选项（说明与风险标记随之更新）；
// 3) 当前选项的说明通过 currentDescription()/descriptionChanged 暴露，ParameterForm 会把它显示在
//    字段下方的说明行；风险选项在列表和当前框内带危险色圆点，并通过 riskChanged 通知字段行变色。
//
// 约定：
// - 选项名称与说明传中文源文；本控件按当前语言渲染选项文字，并在语言切换时自动重绘，
//   同时声明 ks_i18n_preserve_model_data，避免运行时翻译把带数值的选项文字当成新源文改写；
// - 主题由参数区共享入口（StylePrimaryCombo / StyleParameterFields）接管，本控件不再登记主题绑定，
//   只在调色板/样式变化时重画风险圆点。
//
// 调用方式：
//   auto* disposition = new ks::ui::EnumValueCombo(form);
//   disposition->addOption(1, QStringLiteral("打开已有文件"), QStringLiteral("目标不存在时失败"));
//   disposition->addOption(5, QStringLiteral("覆盖或新建"), QStringLiteral("会清空已有内容"), true);
//   connect(disposition, &ks::ui::EnumValueCombo::valueChanged, page, [](qint64 v) { ... });
// ============================================================

#include <QComboBox>
#include <QIcon>
#include <QList>
#include <QRgb>
#include <QString>
#include <QtGlobal>

class QEvent;

namespace ks::ui
{
    // EnumValueOption：一个命名取值。
    struct EnumValueOption
    {
        qint64 value = 0;     // value：选项对应的原始数值。
        QString label;        // label：选项名称中文源文，例如“打开已有文件”。
        QString description;  // description：一句说明中文源文，显示在字段说明行和选项悬停提示里。
        bool risky = false;   // risky：选中后会修改系统/磁盘状态或有较高风险。
    };

    class EnumValueCombo final : public QComboBox
    {
        Q_OBJECT

    public:
        // 构造函数：默认允许输入原始数字，选项文字后附十六进制数值。
        explicit EnumValueCombo(QWidget* parent = nullptr);

        // setOptions：整体替换选项；替换前的合法数值若仍存在（或仍可作为原始数字）则保留。
        void setOptions(const QList<EnumValueOption>& options);
        // addOption：追加一个选项。value 原始数值；label/description 为中文源文；risky 标记风险。
        void addOption(qint64 value, const QString& label, const QString& description = QString(),
            bool risky = false);

        // setRawInputAllowed：allowed 为 true 时下拉框可编辑并接受原始数字；false 时只能选列表项。
        void setRawInputAllowed(bool allowed);
        // rawInputAllowed：返回是否接受原始数字。
        bool rawInputAllowed() const;
        // setRawRange：原始数字允许的闭区间；选项本身的数值不受此限制。
        void setRawRange(qint64 minimum, qint64 maximum);
        // setValueDisplayRadix：选项文字后附数值的进制，16 为 0x 十六进制、10 为十进制、0 为不显示数值。
        void setValueDisplayRadix(int radix);
        // valueDisplayRadix：返回选项数值的显示进制（0/10/16）。
        int valueDisplayRadix() const;

        // value：返回当前数值；ok 非空时写入当前文字是否对应合法选项或合法原始数字。
        qint64 value(bool* ok = nullptr) const;
        // setValue：选中数值相同的第一个选项；没有对应选项且允许原始数字时写入格式化的数字。
        // 返回 false 表示既没有对应选项、也不接受原始数字（或超出原始范围），当前内容保持不变。
        bool setValue(qint64 value);

        // currentDescription：当前对应选项的说明中文源文；原始数字没有对应选项时为空。
        QString currentDescription() const;
        // isCurrentRisky：当前对应选项是否标记为风险选项。
        bool isCurrentRisky() const;
        // isValid：当前文字是否对应合法选项或合法原始数字（严格判断）。
        bool isValid() const;
        // validationMessage：需要展示的校验说明中文源文；合法或用户尚未编辑过时为空。
        QString validationMessage() const;

    signals:
        // valueChanged：合法数值变化（或从不合法恢复为合法）时发出。
        void valueChanged(qint64 value);
        // validityChanged：严格合法性翻转时发出。
        void validityChanged(bool valid);
        // validationMessageChanged：需要展示的校验说明变化时发出（空字符串表示无需提示）。
        void validationMessageChanged(const QString& message);
        // descriptionChanged：当前对应选项的说明源文变化时发出，可直接交给说明行显示。
        void descriptionChanged(const QString& description);
        // riskChanged：当前对应选项的风险标记变化时发出。
        void riskChanged(bool risky);

    protected:
        // changeEvent：语言切换时重绘选项文字与占位提示；调色板/样式变化时重画风险圆点。
        void changeEvent(QEvent* event) override;

    private:
        // Resolution：一次“文字 → 取值”的解析结果。
        struct Resolution
        {
            bool valid = false;     // valid：严格合法。
            qint64 value = 0;       // value：合法时的数值。
            int optionIndex = -1;   // optionIndex：对应的选项行号，原始数字没有对应选项时为 -1。
            QString message;        // message：不合法时的说明源文（不考虑是否编辑过）。
            bool empty = false;     // empty：可编辑状态下文字为空。
        };

        // resolve：按当前文字（可编辑）或当前行（不可编辑）解析取值，不修改任何状态。
        Resolution resolve() const;
        // reevaluate：解析并按需发出五个信号；m_updating 期间跳过，批量修改结束后统一报告。
        void reevaluate();
        // normalizeEditedText：编辑结束时把文字整理为对应选项的文字或规范化的原始数字。
        void normalizeEditedText();
        // renderItem：按当前语言重写一行选项的显示文字与悬停提示。
        void renderItem(int index);
        // renderAllItems：重写全部选项文字，并刷新可编辑框的占位提示。
        void renderAllItems();
        // refreshRiskDecorations：按当前主题生成风险圆点；没有风险选项时清除全部装饰。
        void refreshRiskDecorations();
        // formatValue：按显示进制格式化数值；负数始终用十进制显示。
        QString formatValue(qint64 value) const;
        // findOptionByValue：返回第一个数值相同的选项行号，没有时为 -1。
        int findOptionByValue(qint64 value) const;

        bool m_rawAllowed = false;           // m_rawAllowed：是否接受原始数字（可编辑）。
        qint64 m_rawMinimum = 0;             // m_rawMinimum：原始数字下限（构造时设为 qint64 最小值）。
        qint64 m_rawMaximum = 0;             // m_rawMaximum：原始数字上限（构造时设为 qint64 最大值）。
        int m_valueRadix = 16;               // m_valueRadix：选项文字后附数值的进制，0 表示不显示。
        bool m_updating = false;             // m_updating：批量修改选项时暂停对外报告。
        bool m_touched = false;              // m_touched：用户是否亲手编辑过文字。
        QRgb m_riskColorKey = 0;             // m_riskColorKey：上次生成圆点时使用的颜色，避免重复生成。
        qreal m_riskRatioKey = 0.0;          // m_riskRatioKey：上次生成圆点时的设备像素比。
        bool m_hasRiskDecorations = false;   // m_hasRiskDecorations：当前是否写入过装饰图标。
        QIcon m_riskIcon;                    // m_riskIcon：风险选项的危险色圆点。
        QIcon m_spacerIcon;                  // m_spacerIcon：同尺寸透明占位，让普通选项文字与风险选项对齐。

        bool m_reported = false;             // m_reported：是否已对外报告过一次状态。
        bool m_lastValid = false;            // m_lastValid：上次报告的严格合法性。
        qint64 m_lastValue = 0;              // m_lastValue：上次报告的合法数值。
        QString m_lastMessage;               // m_lastMessage：上次报告的校验说明。
        QString m_lastDescription;           // m_lastDescription：上次报告的选项说明源文。
        bool m_lastRisky = false;            // m_lastRisky：上次报告的风险标记。
    };
}
