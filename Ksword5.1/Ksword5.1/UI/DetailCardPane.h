#pragma once

// ============================================================
// DetailCardPane.h
// 作用：
// - 把列表页详情使用的 StructuredFieldView 原地改成属性页样式：
//   顶部是全宽对象摘要（图标、标题、副标题、判定），下面是分组卡片；
// - 字段文档仍由原 StructuredFieldView 持有，搜索、复制、导出照常走原视图；
// - 为另一个顶层窗口（如主窗口右侧伸出的详情面板）提供镜像，镜像随原视图自动同步。
// 约束：
// - 原视图必须已经登记到 DetailLayoutHost（显式布局），安装只替换原视图内部布局，
//   不改变它在分隔器中的父子关系；
// - 本文件只声明接口，控制器挂在原视图上（子 QObject），页面头文件无需新增成员。
// ============================================================

#include "VerdictPresentation.h"

#include <QIcon>
#include <QString>

class QWidget;

namespace ks::ui
{
    class StructuredFieldView;

    // DetailCardSummary 作用：详情卡片顶部对象摘要的数据。
    struct DetailCardSummary
    {
        QString identityKey;   // identityKey：对象身份（如进程身份键）；变化时卡片滚回顶部。
        QString title;         // title：标题（已翻译），为空时隐藏整个摘要头（例如未选中对象）。
        QString subtitle;      // subtitle：副标题（如映像路径），为空时不显示这一行。
        QIcon icon;            // icon：对象图标，为空时不显示图标位。
        QString verdictText;   // verdictText：判定短文本（已翻译），为空时不显示判定。
        VerdictLevel verdictLevel = VerdictLevel::NotChecked; // verdictLevel：判定等级，决定判定文字颜色。
    };

    // DetailCardPaneOptions 作用：安装卡片视图时的外观选项。
    struct DetailCardPaneOptions
    {
        bool compactHeader = true; // compactHeader：紧凑摘要头（32px 图标、较小留白），适合列表页详情区。
    };

    // InstallDetailCardPane 作用：把 source 原地改成“摘要头 + 分组卡片”。
    // 调用方式：页面创建 source 并登记 DetailLayoutHost 之后调用一次；
    //          source 已安装时直接返回 false，不重复安装。
    // 传入：source 为列表页详情字段视图；options 为外观选项。
    // 返回：true 表示本次完成安装。
    bool InstallDetailCardPane(StructuredFieldView* source, const DetailCardPaneOptions& options = {});

    // HasDetailCardPane 作用：判断 source 是否已经安装卡片视图。
    bool HasDetailCardPane(const StructuredFieldView* source);

    // SetDetailCardSummary 作用：更新 source 及其全部镜像的摘要头。
    // 调用方式：页面每次刷新详情文档时调用；内容未变化时不重写控件。
    // 传入：summary.title 为空表示没有对象，摘要头隐藏。
    void SetDetailCardSummary(StructuredFieldView* source, const DetailCardSummary& summary);

    // CreateDetailCardMirror 作用：为另一个窗口创建同一详情的镜像（摘要头 + 卡片）。
    // 调用方式：如主窗口右侧伸出的详情面板在首次显示前调用一次，镜像随 source 的文档和摘要自动同步；
    //          镜像销毁时自动解除同步。
    // 传入：source 为已安装卡片视图的原视图；parent 为镜像的父控件。
    // 返回：镜像根控件；source 未安装卡片视图时返回 nullptr。
    QWidget* CreateDetailCardMirror(StructuredFieldView* source, QWidget* parent);
}
