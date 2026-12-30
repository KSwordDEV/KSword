#include "FileDock.h"

// ============================================================
// FileDock.IrpBuilder.cpp
// 作用：
// - 为 FileDock 的竖排根 Tab 创建“IRP 构造”页；
// - 页面本身（参数分区、显隐规则、提交与结果）在 IrpBuilderPage.* 与
//   IrpBuilderCatalog / IrpBuilderFormat 中实现，避免继续膨胀 FileDock 主文件。
// ============================================================

#include "IrpBuilderPage.h"

#include <QTabWidget>

void FileDock::initializeIrpBuilderPage()
{
    // 页面父对象为竖排根 Tab；FileDock 构造流程随后把它加入 Tab 并绑定标题词条。
    m_irpBuilderPage = new ks::file::IrpBuilderPage(m_rootTabWidget);
}
