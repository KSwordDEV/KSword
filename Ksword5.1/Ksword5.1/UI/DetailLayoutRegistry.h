#pragma once

// ============================================================
// DetailLayoutRegistry.h
// 作用：
// - 保存全局详情显示方案；
// - 对已创建页面即时广播方案；
// - 让后续懒加载页面注册时直接采用最新方案。
// ============================================================

#include "../SettingsDock/AppearanceSettings.h"

class CodeEditorWidget;
class QAbstractItemView;
class QString;
class QWidget;
class QSplitter;

namespace ks::ui
{
    class DetailLayoutHost;
    class StructuredFieldView;

    class DetailLayoutRegistry final
    {
    public:
        // registerHost：注册一个严格命中页面并返回其控制器；重复注册同一编辑器时复用旧控制器。
        static DetailLayoutHost* registerHost(
            QAbstractItemView* tableView,
            CodeEditorWidget* detailEditor,
            QWidget* ownerWidget);

        // 显式注册：splitter 的两个直接面板由页面指定，不推断现有控件层级。
        static DetailLayoutHost* registerHost(
            QAbstractItemView* tableView,
            CodeEditorWidget* detailEditor,
            QWidget* ownerWidget,
            QSplitter* splitter,
            QWidget* mainPane,
            QWidget* detailPane);

        static DetailLayoutHost* registerStructuredHost(QAbstractItemView* tableView,
            StructuredFieldView* fields, QWidget* ownerWidget);
        static DetailLayoutHost* registerStructuredHost(QAbstractItemView* tableView,
            StructuredFieldView* fields, QWidget* ownerWidget, QSplitter* splitter,
            QWidget* mainPane, QWidget* detailPane);
        static DetailLayoutHost* hostFor(StructuredFieldView* fields);
        static void prepareDataRebuild(StructuredFieldView* fields);

        // enableAdaptiveSidePanel：让已登记的字段详情页选用“自适应详情”（全局方案为下方折叠、主窗口未最大化且右侧放得下时，
        // 详情显示在主窗口右侧外伸的面板里；同一主窗口只显示最近交互的列表页的面板）。
        // 入参 fields：已经 registerStructuredHost 登记的字段详情视图；pageKey：页面键，如 "process.list"（不含 / 或 \）；
        //      titleSource：页面名的中文原文（语言包已有词条，如 "进程列表"），面板标题显示为“详情 · 页面名”。
        // 返回：找到宿主并已转交时为 true；fields 尚未登记（找不到宿主）时为 false。
        // 调用方式：页面在登记宿主（以及安装卡片视图等改动详情视图的步骤）之后调用一次；详情槽里还有字段视图以外
        // 可见内容的页面会被结构护栏拒绝，保持下方折叠。
        static bool enableAdaptiveSidePanel(StructuredFieldView* fields, const QString& pageKey, const QString& titleSource);

        // applyGlobalScheme：更新全局方案并立即重排全部仍存活页面。
        static void applyGlobalScheme(ks::settings::DetailDisplayScheme scheme);

        // globalScheme：返回当前全局方案，供懒加载页面注册时使用。
        static ks::settings::DetailDisplayScheme globalScheme();

        // hostFor / prepareDataRebuild：按原详情编辑器定位页面控制器，并在业务数据重建前清理合成行。
        static DetailLayoutHost* hostFor(CodeEditorWidget* detailEditor);
        static void prepareDataRebuild(CodeEditorWidget* detailEditor);

    private:
        DetailLayoutRegistry() = delete;
    };
}
