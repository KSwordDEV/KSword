#pragma once

// ============================================================
// ParameterForm.h
// 作用：参数分区内的“字段行”布局，供请求构造、参数执行类页面共用。
// 1) 宽栏：标签在左、字段在右，同一表单的标签列等宽；栏宽不足时整表自动改为标签在上、字段在下；
// 2) 每行可带一行说明（次级色、自动换行、字号不低于参数正文 14px/10pt），写在字段正下方；
// 3) 每行可带风险标记（标签使用共享错误状态色）、悬停提示，以及校验说明（共享错误状态色）；
// 4) addField 返回 ParameterFieldRow 句柄：按模式 setVisible(false) 会同时隐藏标签、字段、说明，
//    并且不留空隙——与当前模式无关的字段直接隐藏，而不是灰掉留在原处；
// 5) 字段为 NumericValueEdit / FlagMaskEditor / EnumValueCombo 时自动接线：
//    校验说明显示在字段下方；EnumValueCombo 在未给说明时用当前选项的说明，风险选项让标签变色。
//
// 布局约定：
// - 表单自身四边留白为 0，留白由所在分区/卡片拥有；行距 8px，有说明的行之后多留 4px；
// - 表单只取自然高度（纵向 Maximum），剩余高度留给结果区；横向忽略自然宽度，窄窗口换行而不横向滚动；
// - 键盘 Tab 顺序沿用字段的创建顺序：请按阅读顺序创建字段并 addField。
//
// 调用方式：
//   auto* section = new QGroupBox(QStringLiteral("打开方式"), page);
//   auto* sectionLayout = new QVBoxLayout(section);
//   auto* form = new ks::ui::ParameterForm(section);
//   sectionLayout->addWidget(form);
//   ks::ui::StyleParameterSection(section);
//   ks::ui::SetParameterSectionDescription(section, QStringLiteral("每次请求都会先打开目标"));
//   auto* access = new ks::ui::FlagMaskEditor(form);
//   ks::ui::ParameterFieldRow* accessRow = form->addField(
//       QStringLiteral("申请的权限"), access, QStringLiteral("打开目标时申请的权限，如读、写、删除"));
//   accessRow->setVisible(currentMajorNeedsAccess);   // 模式切换时直接隐藏整行
// ============================================================

#include <QList>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QWidget>

#include <memory>

class QEvent;
class QLabel;

namespace ks::ui
{
    class ParameterForm;
    class ParameterFormLayout;

    // ParameterFieldRow：一行字段的句柄，归所在 ParameterForm 所有，随表单一起销毁。
    class ParameterFieldRow final : public QObject
    {
    public:
        // label：返回标签控件；addWideField/addNote 创建的整行字段没有标签，返回 nullptr。
        QLabel* label() const;
        // field：返回字段控件（页面传入的原对象）。
        QWidget* field() const;
        // helpLabel：返回说明行标签，可用于设置额外的可访问属性；说明为空时该标签隐藏。
        QLabel* helpLabel() const;

        // setVisible：显示或隐藏整行（标签、字段、说明、校验说明一起），隐藏后不占位。
        // 页面直接调用 field()->setVisible() 也会同步整行，二者效果相同。
        void setVisible(bool visible);
        // isVisible：返回该行是否处于显示状态（只看本行自身，不考虑祖先是否可见）。
        bool isVisible() const;

        // setLabelText：修改标签文字（中文源文）；整行字段没有标签时忽略。
        void setLabelText(const QString& text);
        // setHelpText：修改说明行（中文源文），空字符串隐藏说明行；同时作为字段的可访问描述。
        void setHelpText(const QString& text);
        // helpText：返回当前说明源文。
        QString helpText() const;
        // setToolTip：标签与字段共用的悬停提示（中文源文）；字段已有页面自己的提示时只设置标签。
        void setToolTip(const QString& toolTip);
        // setRisky：标记该字段有风险，标签改用共享错误状态色并加粗；
        // 整行字段没有标签时，改为说明行使用危险语气（请同时写明后果）。
        void setRisky(bool risky);
        // isRisky：返回该行当前是否显示风险标记（页面标记或当前选项带风险）。
        bool isRisky() const;
        // setValidationMessage：显示校验说明（共享错误状态色），期间说明行暂时让位；空字符串清除。
        void setValidationMessage(const QString& message);
        // validationMessage：返回当前校验说明源文。
        QString validationMessage() const;

    protected:
        // eventFilter：监听字段自身的显示/隐藏，让标签与说明随字段同步。
        bool eventFilter(QObject* watched, QEvent* event) override;

    private:
        friend class ParameterForm;

        // 构造函数：仅由 ParameterForm 创建。label 可为空（整行字段）；help/status 由表单创建。
        ParameterFieldRow(ParameterForm* form, QLabel* label, QWidget* field, QLabel* help, QLabel* status);
        // syncAuxiliaryVisibility：按字段可见性、说明与校验说明刷新标签/说明/校验行的可见性。
        void syncAuxiliaryVisibility();
        // applyRisk：按页面风险标记与选项风险标记刷新标签的共享状态色。
        void applyRisk();
        // setOptionRisk：由 EnumValueCombo 接线调用，记录当前选项是否带风险。
        void setOptionRisk(bool risky);

        QPointer<QLabel> m_label;      // m_label：标签，整行字段时为空。
        QPointer<QWidget> m_field;     // m_field：字段原对象。
        QPointer<QLabel> m_help;       // m_help：说明行（次级色）。
        QPointer<QLabel> m_status;     // m_status：校验说明行（共享错误状态色）。
        QString m_helpText;            // m_helpText：说明源文。
        QString m_validationMessage;   // m_validationMessage：校验说明源文。
        QString m_appliedToolTip;      // m_appliedToolTip：本句柄写给字段的提示，用于判断是否仍由本句柄拥有。
        QString m_appliedDescription;  // m_appliedDescription：本句柄写给字段的可访问描述。
        bool m_pageRisk = false;       // m_pageRisk：页面通过 setRisky 标记的风险。
        bool m_optionRisk = false;     // m_optionRisk：当前选项带来的风险（EnumValueCombo）。
    };

    // ParameterForm：字段行容器。只负责排版与接线，不修改字段的值、验证器或业务信号。
    class ParameterForm final : public QWidget
    {
    public:
        // 构造函数：parent 一般为参数分区（QGroupBox）；表单需由页面加入分区布局。
        explicit ParameterForm(QWidget* parent = nullptr);
        ~ParameterForm() override;

        // addField：追加一行“标签 + 字段”。
        // 输入：label 标签中文源文（为空时等同 addWideField）；field 字段控件（会被移入本表单）；
        //       help 说明中文源文，可为空。
        // 输出：行句柄，用于按模式显隐、更新说明、标记风险。
        ParameterFieldRow* addField(const QString& label, QWidget* field, const QString& help = QString());
        // addWideField：追加一行不带标签、占满整行的字段（如复选框、组合控件），可带说明。
        ParameterFieldRow* addWideField(QWidget* field, const QString& help = QString());
        // addNote：追加一行整行的次级说明文字（如“此请求没有额外参数”），返回句柄以便按模式显隐。
        ParameterFieldRow* addNote(const QString& text);

        // combineFields：把多个控件排成一行作为一个字段（如路径输入 + 浏览按钮）。
        // 输入：widgets 按顺序排列的控件；stretchIndex 为占据剩余宽度的控件下标（越界表示不伸展）；
        //       parent 为容器父控件。输出：零留白、8px 间距、同高对齐的容器，可直接传给 addField。
        static QWidget* combineFields(const QList<QWidget*>& widgets, int stretchIndex = 0,
            QWidget* parent = nullptr);
        // alignLabelColumns：让同一页面的多个表单共用同一标签列宽（取各自自然宽度的最大值）。
        // 输入：forms 需要对齐的表单；再次调用会把表单移入新的对齐组。
        static void alignLabelColumns(const QList<ParameterForm*>& forms);

        // setLabelColumnMaximum：标签列最大宽度（逻辑像素，0 表示按字号约 14 个汉字）；超出时标签换行。
        void setLabelColumnMaximum(int width);
        // setMinimumFieldWidth：字段列最小宽度，宽度放不下“标签列 + 字段列”时整表改为标签在上。
        void setMinimumFieldWidth(int width);
        // setMaximumFieldWidth：字段最大宽度，避免短输入在宽窗口被无意义地拉满整行。
        void setMaximumFieldWidth(int width);
        // rows：按添加顺序返回全部行句柄。
        QList<ParameterFieldRow*> rows() const;
        // isStacked：最近一次排版是否为“标签在上”的窄栏模式。
        bool isStacked() const;

    protected:
        // event：布局请求时检查本表单的标签自然宽度是否变化，变化则通知同组表单重新排版。
        bool event(QEvent* event) override;

    private:
        friend class ParameterFormLayout;

        // sharedNaturalLabelWidth：同一对齐组内全部表单的标签自然宽度最大值；未分组时为本表单自身。
        int sharedNaturalLabelWidth() const;
        // wireField：为共享参数控件自动接线校验说明、选项说明与选项风险。
        void wireField(ParameterFieldRow* row, QWidget* field, bool followDescription);
        // appendRow：创建说明/校验标签并登记一行，是三个 add 入口的共同实现。
        ParameterFieldRow* appendRow(QLabel* label, QWidget* field, const QString& help, bool followDescription);

        ParameterFormLayout* m_layout = nullptr;  // m_layout：字段行布局，归本控件所有。
        QList<ParameterFieldRow*> m_rows;         // m_rows：行句柄，按添加顺序排列。
        std::shared_ptr<QList<QPointer<ParameterForm>>> m_labelGroup; // m_labelGroup：标签列对齐组，可为空。
        int m_lastNaturalLabelWidth = -1;         // m_lastNaturalLabelWidth：上次通知同组时的自身自然宽度。
    };
}
