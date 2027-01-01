#pragma once

// ============================================================
// FullEventStreamConfirm.h
// 作用：
// - “完整信息流”开关的共享文字与开启前风险确认；
// - ETW 监控、WinAPI 事件、进程定向、行为分析事件表共用，保证四处说法与确认方式一致。
// 调用方式：
// - 页面创建一个可勾选的开关按钮，文字用 FullEventStreamButtonText()，悬停用 FullEventStreamToolTip()；
// - 开关从关变开时调用 ConfirmFullEventStream()，返回 false 就把开关恢复为关，不改变页面上限；
// - 开启后用 FullEventStreamActiveText() 在状态区提示当前处于完整信息流。
// ============================================================

#include <QString>

class QWidget;

namespace ks::ui
{
    // FullEventStreamButtonText：
    // - 作用：返回开关按钮文字（已翻译）；
    // - 入参：无；返回：按钮文字。
    QString FullEventStreamButtonText();

    // FullEventStreamToolTip：
    // - 作用：返回开关按钮的悬停说明（已翻译），写清开启后的效果和会先确认风险；
    // - 入参：无；返回：悬停说明。
    QString FullEventStreamToolTip();

    // FullEventStreamActiveText：
    // - 作用：返回开启后状态区的提示文字（已翻译），提醒用户当前不限条数、注意内存；
    // - 入参：无；返回：提示文字。
    QString FullEventStreamActiveText();

    // ConfirmFullEventStream：
    // - 作用：开启完整信息流（不限显示条数、不再丢弃积压事件）前弹出统一的风险确认框；
    // - 调用方式：if (!ks::ui::ConfirmFullEventStream(this, pageName)) { 把开关恢复为关; return; }
    // - 入参 parent：确认框父窗口；pageName：页面名称（已翻译），写进确认框第一行；
    // - 返回：用户点“开启完整信息流”返回 true；取消、Esc、关窗都返回 false（默认按钮落在取消）。
    bool ConfirmFullEventStream(QWidget* parent, const QString& pageName);
}
