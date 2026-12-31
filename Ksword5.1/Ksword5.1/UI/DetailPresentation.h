#pragma once

#include <QString>
#include <QIcon>
#include <QColor>

class QWidget;
class QFormLayout;
class QScrollArea;

namespace ks::ui
{
    class StructuredFieldView;
    // DetailSummaryHeaderStyle 作用：摘要头尺寸。
    // - Standard：详情窗口使用，48px 图标、20/16 留白；
    // - Compact：列表页详情区与右侧详情面板使用，32px 图标、16/10 留白，少占正文高度。
    enum class DetailSummaryHeaderStyle
    {
        Standard,
        Compact
    };
    // 创建全宽对象摘要；返回头部，其QHBoxLayout可在右侧继续添加原业务动作。
    // headerStyle 默认 Standard，原有调用方不受影响；传入图标时图标位位于布局第 0 项。
    QWidget* CreateDetailSummaryHeader(QWidget* parent, const QString& title,
        const QString& subtitle = QString(), const QIcon& icon = QIcon(),
        DetailSummaryHeaderStyle headerStyle = DetailSummaryHeaderStyle::Standard);
    // UpdateDetailSummaryHeader 作用：更新 CreateDetailSummaryHeader 创建的摘要头。
    // 调用方式：对象切换或异步图标就绪时调用；header 不是摘要头时直接忽略。
    // 传入：title/subtitle 为已翻译文字（副标题为空时隐藏该行）；icon 为空时隐藏图标位。
    // 行为：图标位在首次需要时创建并插到最左侧；文字和图标未变化时不重写控件。
    void UpdateDetailSummaryHeader(QWidget* header, const QString& title,
        const QString& subtitle, const QIcon& icon);
    // kDetailCardPaneProperty：卡片详情视图（列表页原视图与其镜像）的标记属性名。
    // 由 InstallDetailCardPane / CreateDetailCardMirror 安装时写入，取画布底色时读取。
    inline constexpr char kDetailCardPaneProperty[] = "ksword_detail_card_pane";
    // kDetailProjectionRevisionProperty：卡片投影公布“已显示到卡片上的文档代次”的属性名。
    // 投影接纳新文档、更新卡片前写入（属性变化事件同步送达）；卡片详情据此让摘要头与新卡片同时切换。
    inline constexpr char kDetailProjectionRevisionProperty[] = "ksword_detail_projection_revision";
    // IsMainSurfaceDetailPane 作用：只判断 widget 自身（不查祖先）是否为主工作区窗口里已安装的卡片详情视图。
    // 主工作区窗口指主窗口、ADS 浮动窗和主窗口右侧伸出的详情面板（所属顶层带主工作区层级标记）。
    // 调用方式：卡片投影沿祖先链取画布色时逐层调用。传入：任意控件，可为空。返回：是否使用主工作区数据面色。
    bool IsMainSurfaceDetailPane(const QWidget* widget);
    // DetailCanvasColor 作用：返回 widget 所在详情区域的画布底色；摘要头底色与判定文字对比度共用这一来源。
    // - widget 或其祖先（不越过所属顶层窗口）是主工作区里的卡片详情视图时，返回主工作区数据面色（与表格同层）；
    // - 其余情况（详情窗口、属性页）返回 WindowColor，与原外观一致。
    // 调用方式：主题刷新或绘制时调用，结果不缓存。传入：任意控件，可为空。返回：画布色（两者都由主题主背景种子派生）。
    QColor DetailCanvasColor(const QWidget* widget);
    // 创建带内部标题的无描边详情卡片；返回卡片，其QVBoxLayout可继续添加字段或说明。
    QWidget* CreateDetailCard(const QString& title, QWidget* parent);
    // 为卡片添加两列字段；窄窗按原左右阅读顺序变为单列，返回原QFormLayout供调用方填值。
    void AddDetailFieldColumns(QWidget* card, QFormLayout*& first, QFormLayout*& second);
    // 详情字段按真实宽度换行；只配置表单几何，不改变字段内容或信号。
    void ConfigureDetailForm(QFormLayout* form);
    // 侧栏随所属窗口宽度收缩，maximumWidth为宽屏上限，不改变导航和页签索引。
    void InstallDetailSidebarSizing(QScrollArea* sidebar, int maximumWidth);
    // 原结构化视图继续持有文档与导出逻辑；卡片投影展示同一数据，scrollBody=false用于已有正文滚动区。
    QWidget* CreateDetailFieldProjection(StructuredFieldView* source, QWidget* parent = nullptr,
        bool scrollBody = true, QWidget* toolbarPrefix = nullptr);
    // 统一安装窗口布局框架；保留原页签/字段/动作，首次与惰性页面创建后合并整理。
    void InstallDetailWindowFramework(QWidget* window);
    // 构造完成的首次Show安全点调用，首帧绘制前一次性准备结构；普通刷新不重挂布局。
    void PrepareDetailWindowForShow(QWidget* window);
}
