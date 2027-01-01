#pragma once
#include <QWidget>
#include <QList>

class QVBoxLayout;
class QHBoxLayout;
class QSplitter;
class QScrollArea;
class QGroupBox;
class QLabel;

// 参数页共享能力一览（同一头文件声明，按职责分文件实现）：
// - ParameterWorkspace.cpp：两栏骨架、参数区字段主题、分区与折叠分区；
// - ParameterWorkspace.Sections.cpp：次级说明文字、分区说明行、折叠分区摘要与展开控制；
// - ParameterWorkspace.Results.cpp：结果区首次执行前的空态说明；
// - 字段行布局见 ParameterForm.h，位标志/命名取值/数值输入见 FlagMaskEditor.h、
//   EnumValueCombo.h、NumericValueEdit.h。

namespace ks::ui
{
    // 参数操作页的两栏骨架；参数独立滚动，执行区固定，结果保留全部可用高度。
    class ParameterWorkspace final : public QWidget
    {
    public:
        explicit ParameterWorkspace(QWidget* parent, int parameterWidth = 480);
        QVBoxLayout* parameters() const { return m_parameters; }
        QVBoxLayout* results() const { return m_results; }
        QHBoxLayout* actions() const { return m_actions; }
        // 多组参数共用的标题/管理动作固定在滚动正文上方；按需创建。
        QVBoxLayout* parameterHeader();
        // 目录选择器等已有内部滚动的正文使用独立视口，避免外层表单滚动再次包树。
        // 构造期间、添加 parameters() 内容之前调用一次；动作栏与自适应分栏继续由框架拥有。
        void setParameterViewport(QWidget* viewport);
        // 明确需要并排比较的参数列保留最小宽度，由同一正文视口承担横纵滚动。
        void enableHorizontalParameterScroll();
        void revealParameter(QWidget* target);
        // 仅参数密集页显式调用；宽屏按百分比分配初始宽度，之后保留用户拖动的分栏比例。
        void useWideParameterLayout(int parameterPercent = 60);
        // 查询面板嵌入并列工作流时，参数在上、动作固定居中、结果占下方空间。
        // 页面构造完成、finish() 前调用；其它页面保持原自适应两栏行为。
        void useStackedLayout();
        // 页面完成构造后调用，只为该参数区内的独立输入控件补齐表面和行高。
        void finish();

        // setResultsPlaceholder：结果区在页面报告第一份结果前显示居中的次级说明，代替空白表格。
        // 输入：text 为中文源文，建议写明下一步，例如“设置参数后点击发送查看结果”；为空时用通用说明。
        // 首次调用进入“等待结果”状态并隐藏 results() 中的全部内容；之后再调用只更新文字。
        // 调用方式：构造期 workspace->setResultsPlaceholder(QStringLiteral("…"))；
        //           执行完成（成功或失败都有可展示内容）后 workspace->setResultsReady(true)。
        void setResultsPlaceholder(const QString& text = QString());
        // setResultsReady：ready 为 true 显示 results() 内容；false 重新显示空态说明
        // （例如参数整体重置、旧结果已不对应当前目标）。未设置过说明时 false 使用通用说明。
        void setResultsReady(bool ready);
        // resultsReady：返回结果内容当前是否可见（未启用空态时恒为 true）。
        bool resultsReady() const;
        // setResultPanelVisible：整块显示或隐藏结果面板。
        // 用途：结果区只放少量状态（例如开始监控页的状态摘要和启动进度）时，
        //       没有内容就隐藏，参数区占满高度，避免参数被压缩到一小截滚动区里。
        // 调用方式：构造期 setResultPanelVisible(false)；状态出现或清空时再调用。
        // 入参 visible：true 显示（上下排列时结果区按内容自然高度，其余给参数区），false 隐藏。
        void setResultPanelVisible(bool visible);
    protected:
        void resizeEvent(QResizeEvent* event) override;
    private:
        // applyResultsState：按 m_resultsReady 在结果正文与空态说明之间切换可见性。
        void applyResultsState();
        QSplitter* m_splitter = nullptr; // 宽窗口左右排列，窄窗口上下排列。
        QScrollArea* m_scroll = nullptr; // 只有参数正文参与滚动，底部动作不滚走。
        QWidget* m_parameterPanel = nullptr;
        QWidget* m_parameterViewport = nullptr;
        QWidget* m_resultPanel = nullptr;
        QWidget* m_resultBody = nullptr; // 结果正文：承载页面加入 results() 的全部内容。
        QLabel* m_resultPlaceholder = nullptr; // 空态说明：页面启用后才创建，与结果正文二选一显示。
        bool m_resultsReady = true; // 结果正文是否可见；启用空态说明后初始为 false。
        QVBoxLayout* m_parameters = nullptr;
        QVBoxLayout* m_parameterHeader = nullptr;
        QVBoxLayout* m_results = nullptr;
        QHBoxLayout* m_actions = nullptr;
        int m_parameterWidth = 480;
        int m_parameterPercent = 0; // 零表示原固定宽参数栏，非零表示页面选择的宽屏比例。
        QList<int> m_horizontalSizes; // 宽窄切换前记住用户的横向分栏比例。
        QList<int> m_verticalSizes; // 独立保留上下排列时的用户高度分配。
        bool m_positioned = false; // 初次分配后保留用户拖动分隔条的位置。
        bool m_stackedLayout = false; // 显式选择上下参数/结果，不按窄面板再套左右栏。
    };

    // 仅由逐页布局明确登记；保留内容、验证器、业务信号与启用状态。
    void StyleParameterFields(QWidget* container);
    // 同步明确登记编辑区的 QSS 与真实 palette；只读日志跟随面板底色，输入单独铺底。
    void StyleWorkspaceTextViews(QWidget* container);
    void StyleParameterSection(QGroupBox* group);
    // 独立条件卡片使用有底色的标题/正文结构，适用于一列内多个列表型参数。
    void StyleParameterCard(QGroupBox* group);
    // 嵌入参数面板的普通页壳与滚动画布复用同一内容底色，不新增页根层。
    void StyleParameterCanvas(QWidget* canvas);
    // 页面完成分区后显式调用：两列分别自然排列；不够两列时按原 layout 顺序回到单列。
    // 不替换任何字段或连接；minimumColumnWidth 是每列正文可用宽度下限，单位为逻辑像素。
    void ArrangeParameterColumns(QVBoxLayout* layout, const QList<QWidget*>& primary,
        const QList<QWidget*>& secondary, int minimumColumnWidth = 300);
    // 将低频参数放入可展开分区，默认折叠，不改变子控件自身 enabled 状态。
    QWidget* FoldParameterSection(QGroupBox* group, bool expanded = false);
    // ExpandFoldParameterSection：
    // - 作用：把 FoldParameterSection 生成的折叠分区展开（等同用户点开标题）；已展开时不变；
    // - 调用方式：结果跳转预填某个折叠分区里的字段后调用，再配合 ParameterWorkspace::revealParameter 滚动露出；
    // - 入参 foldedSection：FoldParameterSection 返回的外层控件；传入其它控件或空指针时返回 false；
    // - 返回：是否找到了折叠标题并处于展开状态。
    // - 只持有原分组指针时改用下方 SetFoldParameterSectionExpanded，可同时支持收起。
    bool ExpandFoldParameterSection(QWidget* foldedSection);

    // ParameterTextTone：参数区次级文字的语气；颜色在主题刷新时按所在面板底色校准到 4.5:1。
    enum class ParameterTextTone
    {
        Secondary, // 分区说明、字段说明、空态说明。
        Danger,    // 风险后果、会修改系统状态的提醒。
        Warning    // 降级、部分生效等需要注意的提醒。
    };

    // StyleParameterSecondaryText：把 QLabel 登记为参数区次级文字（无底色、常规字重、正文字号下限）。
    // 输入：label 目标标签（空指针直接返回）；tone 初始语气。
    // 本标签的颜色由本模块的主题绑定唯一拥有；页面不要再给它写 color 样式。
    // 调用方式：替代页面手写的 setStyleSheet("color:" + TextSecondaryHex())。
    void StyleParameterSecondaryText(QLabel* label, ParameterTextTone tone = ParameterTextTone::Secondary);
    // SetParameterSecondaryTextTone：切换已登记标签的语气并立即重算颜色；未登记的标签会先登记。
    void SetParameterSecondaryTextTone(QLabel* label, ParameterTextTone tone);

    // SetParameterSectionDescription：在分区标题下方显示一行次级说明，写明该分区用来做什么。
    // 输入：group 为已调用或将调用 StyleParameterSection / FoldParameterSection 的分组；
    //       description 为中文源文，空字符串隐藏已有说明。
    // 要求分组已安装 QBoxLayout、QFormLayout 或 QGridLayout（说明插在最上方）；尚无布局时本函数
    // 创建 QVBoxLayout，页面随后应向 group->layout() 添加内容，而不是再 new 一个布局。
    // 输出：说明标签（可再次调用本函数更新文字）；group 为空或布局类型不支持时返回 nullptr。
    // 对折叠分区同样有效：说明位于展开后的正文顶部；折叠时请用 SetFoldParameterSectionSummary。
    QLabel* SetParameterSectionDescription(QGroupBox* group, const QString& description);

    // SetFoldParameterSectionSummary：折叠分区收起时，在标题后显示一段简短摘要（如“读属性 · 全部共享 · 打开已有”）。
    // 输入：group 为传给 FoldParameterSection 的原分组；summary 为中文源文，空字符串清除摘要。
    // 摘要只在收起时绘制，展开后隐藏；同时写入折叠按钮的可访问描述。
    // 输出：找到折叠按钮返回 true；group 未经 FoldParameterSection 包装时返回 false。
    bool SetFoldParameterSectionSummary(QGroupBox* group, const QString& summary);
    // SetFoldParameterSectionExpanded：按模式展开或收起折叠分区（与用户点击标题效果相同）。
    // 输出：找到折叠按钮返回 true。
    bool SetFoldParameterSectionExpanded(QGroupBox* group, bool expanded);
    // IsFoldParameterSectionExpanded：返回折叠分区是否展开；未经包装的分组按自身显式可见性判断。
    bool IsFoldParameterSectionExpanded(const QGroupBox* group);
}
