#include "KernelDock.h"

// ============================================================
// KernelDock.NavigationFilter.cpp
// 作用：内核 Dock 的“带筛选跳转”入口 KernelDock::applyNavigationFilter。
// - MainWindow::navigateToPageTarget 先通过 activateNavigationDescriptor 切到目标页（惰性页此时已创建），
//   再由 PageNavigationCatalog 的 requires 检测调用本函数；
// - 按页 id 分派：Inline Hook、IAT/EAT、回调遍历（含回调列表 / Minifilter 回调树两个子页 id）由本 Dock 的
//   判定骨架处理；ObjectType 方法指针与统一审计两页转交各自页签类的 applyVerdictFilter；
// - 每一页都只接受自己筛选标签上的 id：未知 id 返回 false 且不清空搜索词；识别后先清空搜索词再切换筛选。
// ============================================================

#include "KernelDockVerdictUi.h"
#include "KernelObjectTypeProcedureTab.h"
#include "KernelPatchHookAuditTab.h"

#include <QWidget>

bool KernelDock::applyNavigationFilter(const QString& pageId, const QString& filterId)
{
    // 本 Dock 自己的三页：交给判定骨架统一处理（清空搜索词、切换筛选、刷新摘要行）。
    if (pageId == QStringLiteral("audit.inline"))
    {
        return KernelDockVerdictAccess::applyNavigationFilter(*this, KernelVerdictPage::InlineHook, filterId);
    }
    if (pageId == QStringLiteral("audit.iat"))
    {
        return KernelDockVerdictAccess::applyNavigationFilter(*this, KernelVerdictPage::IatEatHook, filterId);
    }
    // 回调遍历的父页与两个子页共用一套筛选；筛选只作用于回调列表，树为当前页签时由骨架切回列表。
    if (pageId == QStringLiteral("audit.callbacks")
        || pageId == QStringLiteral("audit.callbacks.list")
        || pageId == QStringLiteral("audit.callbacks.tree"))
    {
        return KernelDockVerdictAccess::applyNavigationFilter(*this, KernelVerdictPage::CallbackEnum, filterId);
    }

    // ObjectType 方法指针页：页签类没有 Q_OBJECT，按 objectName 找到控件后用 dynamic_cast 取回。
    if (pageId == QStringLiteral("object.procedures"))
    {
        auto* procedureTab = dynamic_cast<KernelObjectTypeProcedureTab*>(
            findChild<QWidget*>(QStringLiteral("ksKernelObjectTypeProcedureTab")));
        return procedureTab != nullptr && procedureTab->applyVerdictFilter(filterId);
    }

    // 统一审计页：同样按 objectName 找回页签，筛选校验与清空搜索词由页签自己完成。
    if (pageId == QStringLiteral("audit.unified"))
    {
        auto* auditTab = dynamic_cast<KernelPatchHookAuditTab*>(
            findChild<QWidget*>(QStringLiteral("ksKernelPatchHookAuditTab")));
        return auditTab != nullptr && auditTab->applyVerdictFilter(filterId);
    }

    // 其它页没有判定筛选，只完成跳转。
    return false;
}
