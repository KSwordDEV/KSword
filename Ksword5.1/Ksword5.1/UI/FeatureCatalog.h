#pragma once

// ============================================================
// FeatureCatalog.h
// 作用：功能总目录的精选表。按用户任务分组平铺，一层到底，名字用短名，
//      每条附一句不超过 40 字的用途说明，帮助第一次使用的人看懂各个页签。
// 数据：每条只引用各 Dock 已登记的页面目录 id，不复制页面结构；
//      侧栏显示前用已登记目录校验，无效条目隐藏。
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
        const char* summary;    // summary：中文源用途说明（不超过 40 字），显示时翻译。
        const char* aliases;    // aliases：搜索别名，竖线分隔，可为空。
        unsigned flags;         // flags：FeatureFlag 组合。
    };

    // FeatureCatalogPageRecord：一个已登记页面（或 Dock 根）的只读快照。
    // 用途：侧栏据此校验条目是否存在、是否可用、是否为当前页，并生成“全部页面”区。
    // 来源：主窗口读取各 Dock 的页面目录值生成，不创建任何惰性页面。
    struct FeatureCatalogPageRecord
    {
        QString dockKey;      // dockKey：Dock 布局键。
        QString dockTitle;    // dockTitle：Dock 标题（当前语言）。
        QString pageId;       // pageId：页面目录 id；为空表示 Dock 根。
        QString pathText;     // pathText：形如“内核 › I/O管理 › SSDT”的完整路径。
        bool enabled = true;  // enabled：页面当前可见且可用。
        bool current = false; // current：所属 Dock 是当前页签，且该页是 Dock 内的当前页。
        QString parentId;     // parentId：页面目录里的父页 id；顶层页与 Dock 根为空。
        int depth = 0;        // depth：路径深度，Dock 根为 0，顶层页为 1。
        QString title;        // title：叶子标题（已去助记符），供“全部页面”树显示；Dock 根为 Dock 标题。
    };

    // FeatureCatalogEntries 作用：返回全部精选条目。
    // 调用方式：侧栏、全局搜索直接遍历；返回的静态表在进程生命周期内有效。
    const QVector<FeatureEntry>& FeatureCatalogEntries();

    // FeatureGroupTitle 作用：返回分组标题（当前语言）。
    // 入参 group：分组；返回：翻译后的标题，Count 返回空串。
    QString FeatureGroupTitle(FeatureGroup group);

    // FeatureGroupIconPath 作用：返回分组在图标栏中使用的单色图标资源路径。
    // 入参 group：分组；返回：资源路径（均为 qrc 已登记的单色 SVG）。
    QString FeatureGroupIconPath(FeatureGroup group);

    // FeatureEntryTitle 作用：返回条目短名（当前语言）。
    QString FeatureEntryTitle(const FeatureEntry& entry);

    // FeatureEntrySummary 作用：返回条目的一句话用途说明（当前语言），没有时为空。
    QString FeatureEntrySummary(const FeatureEntry& entry);

    // FeatureEntryTagText 作用：返回条目的标签文字，如“高危 · 需驱动”，没有标签时为空。
    QString FeatureEntryTagText(const FeatureEntry& entry);

    // FeatureCatalogPageKey 作用：Dock 键 + 页 id 组成的查找键。
    // 入参 dockKey/pageId：Dock 布局键与页 id；返回：形如 “process/list” 的键。
    QString FeatureCatalogPageKey(const QString& dockKey, const QString& pageId);
}
