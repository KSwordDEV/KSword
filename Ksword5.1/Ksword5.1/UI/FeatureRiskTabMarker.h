#pragma once

// ============================================================
// FeatureRiskTabMarker.h
// 作用：
// - 按功能目录（FeatureCatalog）里已有的“高危 / 实验”标签，给真实页签加统一标识：
//   目录标为高危的页签换成警告图标，只标实验的页签换成侧栏“实验室”分组同款图标；
// - 同时给这些页签写一句悬停说明，写清后果（例如“可能导致蓝屏”）。
// 约束：
// - 标签只读功能目录，目录没标的页签保持原图标、不加说明，不在这里另立一套风险判断；
// - 不改变页签顺序、标题、索引与导航 id（标题不加后缀，避免影响搜索与页面目录）。
// 实现：FeatureRiskTabMarker.cpp。
// ============================================================

#include <QIcon>

class QTabWidget;
class QWidget;

namespace ks::ui
{
    // FeatureRiskTabIcon 作用：返回页签应使用的图标。
    // 调用方式：tabs->addTab(page, FeatureRiskTabIcon("misc", "misc.dse", originalIcon), title);
    // 传入：dockKey / pageId 为功能目录里的 Dock 键与页 id；fallbackIcon 为页签原图标（可为空图标）。
    // 传出：目录标为高危时返回警告图标；只标实验时返回实验室图标；目录没标或找不到时原样返回 fallbackIcon。
    QIcon FeatureRiskTabIcon(const char* dockKey, const char* pageId, const QIcon& fallbackIcon);

    // ApplyFeatureRiskTabToolTip 作用：目录标为高危或实验时，给页签写一句说明后果的悬停提示。
    // 调用方式：页签加入 tabs 之后调用 ApplyFeatureRiskTabToolTip(tabs, page, "misc", "misc.dse");
    // 传入：tabs 为页签控件；page 为该页签对应的页面；dockKey / pageId 同上。
    // 传出：无；目录没标、page 不在 tabs 里或参数为空时不做任何事。
    void ApplyFeatureRiskTabToolTip(QTabWidget* tabs, QWidget* page, const char* dockKey, const char* pageId);
}
