#pragma once

// ============================================================
// FlagMaskEditor.h
// 作用：
// 1) 参数页共用的位标志编辑器：一组带名称和悬停说明的复选框（按可用宽度自动换行），
//    与一个原始十六进制输入框双向同步，例如 DesiredAccess、ShareAccess、CreateOptions；
// 2) 原始框给直接粘贴 WDK 常量值的专家使用（0x 可省略，接受 0x00000080L 这类写法）；
// 3) 列表之外的位（未登记的位）原样保留在数值里，显示在原始框中，并在下方单独提示。
//
// 同步规则：
// - 勾选/取消复选框：只置位/清除该选项的掩码位，其它位（含未登记位）保持不变；
// - 一个选项的掩码可以包含多位（如 GENERIC 组合），全部位都置上才显示为勾选，取消时清除全部这些位；
// - 原始框输入合法数字时即时同步复选框；输入不合法时保留上一次合法值并显示校验说明；
//   编辑结束后原始框按 0x + 补零格式整理。
//
// 调用方式：
//   auto* share = new ks::ui::FlagMaskEditor(form);
//   share->setFlags({{0x1, QStringLiteral("允许读"), QStringLiteral("FILE_SHARE_READ")},
//                    {0x2, QStringLiteral("允许写"), QStringLiteral("FILE_SHARE_WRITE")}});
//   share->setValue(0x7);
//   connect(share, &ks::ui::FlagMaskEditor::valueChanged, page, [](quint64 v) { ... });
// ============================================================

#include <QList>
#include <QString>
#include <QWidget>
#include <QtGlobal>

class QCheckBox;
class QEvent;
class QLabel;

namespace ks::ui
{
    class FlowLayout;
    class NumericValueEdit;

    // FlagMaskOption：一个位标志。
    struct FlagMaskOption
    {
        quint64 mask = 0;  // mask：该选项对应的位（可以是多位组合）。
        QString label;     // label：复选框文字中文源文，例如“读取数据”。
        QString toolTip;   // toolTip：悬停说明中文源文，常写 WDK 常量名；为空时显示掩码数值。
    };

    class FlagMaskEditor final : public QWidget
    {
        Q_OBJECT

    public:
        // 构造函数：默认 32 位（最大 0xFFFFFFFF，原始框补零到 8 位），初始值为 0。
        explicit FlagMaskEditor(QWidget* parent = nullptr);

        // setFlags：整体替换选项列表；当前数值保持不变，复选框按数值重新同步。
        void setFlags(const QList<FlagMaskOption>& flags);
        // addFlag：追加一个选项。mask 为位掩码（0 会被忽略）；label/toolTip 为中文源文。
        void addFlag(quint64 mask, const QString& label, const QString& toolTip = QString());

        // value：返回当前数值（最近一次合法值，包含未登记的位）。
        quint64 value() const;
        // setValue：写入数值并同步复选框与原始框；数值变化时发出 valueChanged。
        void setValue(quint64 value);

        // setMaximum：原始框允许的最大值与十六进制补零位数，例如 (0xFFFFFFFF, 8) 或 (~0ULL, 16)。
        void setMaximum(quint64 maximum, int hexDigits);
        // maximum：返回原始框允许的最大值。
        quint64 maximum() const;

        // knownMask：全部已登记选项的掩码并集。
        quint64 knownMask() const;
        // unknownBits：当前数值中不属于任何已登记选项的位。
        quint64 unknownBits() const;

        // setRawEditVisible：显示或隐藏原始值行；隐藏后数值仍可通过 setValue/value 读写。
        void setRawEditVisible(bool visible);
        // rawEdit：返回原始十六进制输入框，供页面设置额外提示或焦点。
        NumericValueEdit* rawEdit() const;

        // isValid：原始框当前文字是否合法。
        bool isValid() const;
        // validationMessage：原始框需要展示的校验说明中文源文；合法时为空。
        QString validationMessage() const;

    signals:
        // valueChanged：数值变化时发出（来自复选框、原始框或 setValue）。
        void valueChanged(quint64 value);
        // validityChanged：原始框合法性翻转时发出。
        void validityChanged(bool valid);
        // validationMessageChanged：原始框需要展示的校验说明变化时发出。
        void validationMessageChanged(const QString& message);

    protected:
        // changeEvent：字号变化时按新字体重新限制原始框宽度，避免数位被裁切。
        void changeEvent(QEvent* event) override;

    private:
        // FlagEntry：一个已创建的复选框与其掩码。
        struct FlagEntry
        {
            QCheckBox* check = nullptr; // check：复选框，归 m_flagsHost 所有。
            quint64 mask = 0;           // mask：对应的位掩码。
        };

        // applyValue：统一写入数值；fromRaw 为 true 时不回写原始框文字，避免打断用户输入。
        void applyValue(quint64 value, bool fromRaw);
        // syncChecks：按当前数值刷新全部复选框，不触发复选框自身的信号。
        void syncChecks();
        // syncRawText：把当前数值按 0x + 补零格式写回原始框。
        void syncRawText();
        // updateUnknownNote：刷新“另含未列出的位”提示的文字与可见性。
        void updateUnknownNote();
        // updateRawWidth：按补零位数限制原始框宽度，避免一个短数值占满整行。
        void updateRawWidth();

        QWidget* m_flagsHost = nullptr;         // m_flagsHost：承载换行复选框的容器。
        FlowLayout* m_flagsLayout = nullptr;    // m_flagsLayout：按可用宽度换行的复选框布局。
        QLabel* m_rawLabel = nullptr;           // m_rawLabel：原始值行的简短标签。
        NumericValueEdit* m_rawEdit = nullptr;  // m_rawEdit：原始十六进制输入框。
        QLabel* m_unknownNote = nullptr;        // m_unknownNote：未登记位提示，没有未登记位时隐藏。
        QList<FlagEntry> m_flags;               // m_flags：已创建的选项，顺序即显示与 Tab 顺序。
        quint64 m_value = 0;                    // m_value：当前数值。
        quint64 m_maximum = 0xFFFFFFFFull;      // m_maximum：原始框允许的最大值。
        int m_hexDigits = 8;                    // m_hexDigits：原始框补零位数。
        bool m_syncing = false;                 // m_syncing：内部回写期间忽略控件回调，防止循环。
    };
}
