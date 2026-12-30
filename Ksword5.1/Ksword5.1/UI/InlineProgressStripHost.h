#pragma once

// ============================================================
// InlineProgressStripHost.h
// 作用：
// 1) 给“已有页面类头文件不便新增成员”的场景提供进度行的登记与取回：
//    进度行本身照常放进页面布局，另在 owner 名下挂一个不进布局的登记对象，
//    用 QPointer 记住进度行，取回时只查 owner 的直接子对象，开销与子对象个数成正比；
// 2) 提供“插在某个控件所在行之后”的插入方式：沿 anchor 的父控件链向上找到最近一层
//    纵向 QBoxLayout，把进度行插在包含 anchor 的那一项之后，原布局与控件身份不变；
// 3) 不创建计时器、不写样式表、不扫描整棵控件树。
//
// 调用方式：
//   // 构造期已拿到纵向布局时：
//   ks::ui::InstallInlineProgressStrip(page, QStringLiteral("memory_gpu_progress"), headerLayout);
//   // 布局在别的文件里构建、只拿得到状态标签时：
//   ks::ui::InsertInlineProgressStripAfter(dock, QStringLiteral("memory_module_progress"), statusLabel);
//   // 之后任意时刻取回（未登记或已销毁返回 nullptr，调用方必须判空）：
//   if (auto* strip = ks::ui::FindInlineProgressStrip(page, QStringLiteral("memory_gpu_progress"))) { ... }
//
// 登记名约定：使用小写字母加下划线（例如 memory_gpu_progress），与其它对象名区分。
// ============================================================

#include <QString>

class QBoxLayout;
class QObject;
class QWidget;

namespace ks::ui
{
    class InlineProgressStrip;

    // InstallInlineProgressStrip 作用：创建一条进度行，插入指定布局，并登记到 owner 名下。
    // 调用方式：页面构造期拿到承载工具行的纵向布局后调用一次；同名再次调用直接返回已登记的进度行。
    // 传入：owner 为页面根控件（登记对象挂在它下面）；key 为登记名；
    //       layout 为承载进度行的布局（为空时进度行只挂在 owner 下、不进入布局）；
    //       index 为插入位置，-1 表示追加到末尾。
    // 传出：新建或已登记的进度行；owner 为空或 key 为空时返回 nullptr。
    InlineProgressStrip* InstallInlineProgressStrip(QWidget* owner, const QString& key,
        QBoxLayout* layout, int index = -1);

    // InsertInlineProgressStripAfter 作用：在 anchor 所在的最近一层纵向布局里，紧随 anchor 所在项插入进度行。
    // 调用方式：布局由别的文件构建、只能拿到工具行内某个控件时调用；同名已登记时直接返回原进度行。
    // 传入：owner 为页面根控件；key 为登记名；anchor 为工具行里的任一控件（如状态标签）。
    // 传出：进度行；沿父链找不到可插入的纵向布局时返回 nullptr，不创建悬浮控件。
    InlineProgressStrip* InsertInlineProgressStripAfter(QWidget* owner, const QString& key, QWidget* anchor);

    // FindInlineProgressStrip 作用：按登记名取回进度行。
    // 调用方式：在需要 start/setProgress/finish 的地方调用；只查 owner 的直接子对象。
    // 传入：owner 为登记时的页面根控件；key 为登记名。
    // 传出：进度行；未登记或进度行已销毁时返回 nullptr。
    InlineProgressStrip* FindInlineProgressStrip(const QObject* owner, const QString& key);
}
