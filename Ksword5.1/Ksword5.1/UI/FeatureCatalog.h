#pragma once

// ============================================================
// FeatureCatalog.h
// 作用：功能总目录的精选表。按用户任务分组平铺，一层到底，名字用短名。
// 数据：每条只引用各 Dock 已登记的页面目录 id，不复制页面结构；
//      弹层显示前用已登记目录校验，无效条目隐藏。
// 约束：只在目录与搜索里成组；不改变任何 Dock 或页签的实际位置。
// ============================================================

#include <QString>
#include <QVector>

namespace ks::ui
{
    // FeatureGroup 作用：目录分组，顺序即显示顺序。
    enum class FeatureGroup : int
    {
        Process = 0,   // 进程与程序
        Startup,       // 启动与服务
        KernelDriver,  // 内核与驱动
        Network,       // 网络
        FileSystem,    // 文件、注册表与系统
        Monitor,       // 监控与分析
        Lab,           // 实验室
        Tools,         // 工具与设置（标题栏菜单项）
        Count
    };

    // FeatureFlag 作用：条目标签位。
    enum FeatureFlag : unsigned
    {
        FeatureHighRisk = 0x1,     // 高危：会修改系统或可能导致不稳定。
        FeatureExperimental = 0x2, // 实验：功能仍在验证。
        FeatureNeedsDriver = 0x4   // 需驱动：依赖 KswordARK 驱动。
    };

    // FeatureEntry：目录中的一条。
    struct FeatureEntry
    {
        FeatureGroup group;     // group：所属分组。
        const char* dockKey;    // dockKey：Dock 布局键；Tools 组为空。
        const char* pageId;     // pageId：页面目录 id；Tools 组为菜单动作的 objectName。
        const char* title;      // title：中文源短名，显示时翻译。
        const char* aliases;    // aliases：搜索别名，竖线分隔，可为空。
        unsigned flags;         // flags：FeatureFlag 组合。
    };

    // FeatureCatalogEntries 作用：返回全部精选条目。
    const QVector<FeatureEntry>& FeatureCatalogEntries();

    // FeatureGroupTitle 作用：返回分组标题（当前语言）。
    QString FeatureGroupTitle(FeatureGroup group);

    // FeatureEntryTitle 作用：返回条目短名（当前语言）。
    QString FeatureEntryTitle(const FeatureEntry& entry);

    // FeatureEntryTagText 作用：返回条目的标签文字，如“高危 · 需驱动”，没有标签时为空。
    QString FeatureEntryTagText(const FeatureEntry& entry);
}
