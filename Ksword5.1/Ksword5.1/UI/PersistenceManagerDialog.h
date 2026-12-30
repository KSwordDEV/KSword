#pragma once

// ============================================================
// UI/PersistenceManagerDialog.h
// 作用：持久化内容管理窗（工具菜单里紧挨“后台任务”，非模态，不带 Q_OBJECT）。
// - StyleSecondaryManagerWindow 宿主、初始 1080×700、最低 720×480、根布局四边 6px；
// - 只持有一个 PersistenceManagerPage；关闭只隐藏，保留检查结果、选中项与退出时队列显示。
// 实现：PersistenceManagerDialog.cpp。
// ============================================================

#include "PersistenceManagerPage.h"

#include <QDialog>

namespace ks::ui
{
    // PersistenceManagerDialog：持久化内容管理窗。
    // 调用方式（MainWindow.PersistenceManager.cpp）：
    //   m_persistenceManagerWindow = new ks::ui::PersistenceManagerDialog(this,
    //       [this](const QString& ownerKey) { openPersistenceOwner(ownerKey); });
    class PersistenceManagerDialog final : public QDialog
    {
    public:
        // 构造函数作用：设置窗口标题、宿主样式、几何与根布局，并创建页面。
        // 传入：parent 为主窗口（随主窗口销毁）；ownerNavigator 为“到原页面处理”回调，原样交给页面。
        PersistenceManagerDialog(QWidget* parent, PersistenceOwnerNavigator ownerNavigator);

        // 析构函数作用：页面作为子控件随 QDialog 销毁；页面析构第一步关闭异步控制器。
        ~PersistenceManagerDialog() override;

        // page 作用：返回窗口内的页面（测试与以后换宿主时使用）。传出：页面指针，生命周期同窗口。
        PersistenceManagerPage* page() const;

    private:
        PersistenceManagerPage* m_page = nullptr;  // m_page：窗口内唯一页面，Qt 父子关系负责释放。
    };
}
