#pragma once

// ============================================================
// StartupEntryDetail.h
// 作用：
// 1) 启动项字段文档的唯一来源：右键“查看详细信息”弹窗与页内详情共用同一份字段；
// 2) 条目文档顶部带“判定 / 原因 / 建议”，判定与说明来自 StartupVerdict，与判定列、说明条一致；
// 3) 高级注册表树的位置节点、占位节点另有节点文档。
// 约定：只读取已缓存的条目与树节点，不发起任何查询；只能在界面线程调用（读取当前语言文字）。
// ============================================================

#include "StartupDock.h"
#include "../UI/StructuredFieldView.h"

class QTreeWidgetItem;

namespace startup_dock_detail
{
    // BuildStartupEntryDetailDocument 作用：把一条启动项缓存展开成字段文档。
    // - 调用方式：详情弹窗与页内详情都调用它，保证两处字段、顺序与复制/导出范围一致；
    // - 传入 entry：当前选中的启动项缓存记录（m_entryList 中的一项）；
    // - 传出：完整字段文档，首段为“判定”（含原因、建议，正常条目没有原因与建议）。
    ks::ui::FieldDocument BuildStartupEntryDetailDocument(const StartupDock::StartupEntry& entry);

    // BuildStartupRegistryNodeDetailDocument 作用：给高级注册表树的位置节点或占位节点生成字段文档。
    // - 调用方式：注册表页选中非条目节点时，弹窗与页内详情共用；
    // - 传入 treeItem：当前树节点，可为空（返回“空节点”说明）；
    // - 传出：节点类型、显示文本、注册表位置、详情列与子节点数量组成的字段文档。
    ks::ui::FieldDocument BuildStartupRegistryNodeDetailDocument(const QTreeWidgetItem* treeItem);
}
