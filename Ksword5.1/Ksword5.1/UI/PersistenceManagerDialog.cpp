// ============================================================
// UI/PersistenceManagerDialog.cpp
// 作用：持久化内容管理窗的实现。
// - 宿主样式沿用管理工具窗（StyleSecondaryManagerWindow），保留顶部导航与清单结构；
// - 初始 1080×700、最低 720×480，由共享响应式几何按屏幕可用区钳制；
// - 窗口根布局四边 6px 是页面唯一的外留白；页面本身不带外边距；
// - 关闭只隐藏（QDialog 默认行为），检查结果、选中项与退出时队列显示都保留；
// - 不保存几何、列宽或筛选，不写任何设置。
// ============================================================

#include "PersistenceManagerDialog.h"

#include "SecondaryPageLayout.h"
#include "UI_All.h"
#include "../Internationalization/LanguageManager.h"

#include <QSize>
#include <QVBoxLayout>

#include <utility>

namespace ks::ui
{
    // 构造函数：见头文件。按管理工具窗的统一写法建立宿主，再放入唯一页面。
    PersistenceManagerDialog::PersistenceManagerDialog(QWidget* parent, PersistenceOwnerNavigator ownerNavigator)
        : QDialog(parent)
    {
        // 宿主样式：管理清单窗口保留列表结构，不被详情框架重排。
        StyleSecondaryManagerWindow(this);
        setObjectName(QStringLiteral("ks_persistence_manager"));
        // 窗口标题与工具菜单项同名，写明只涉及 KSword 自己写下的内容。
        setWindowTitle(ks::i18n::sourceText(QStringLiteral("KSword 留下的内容")));
        // 非模态：用户可以一边看清单一边在主窗口操作。
        setModal(false);
        // 几何：初始与最低尺寸介于后台任务窗和快捷键窗之间，位置列需要较宽空间。
        applyResponsiveWindowGeometry(this, parent, QSize(1080, 700), QSize(720, 480));

        // rootLayout：窗口根布局，四边 6px 只由这一层负责。
        auto* rootLayout = new QVBoxLayout(this);
        rootLayout->setContentsMargins(6, 6, 6, 6);
        rootLayout->setSpacing(0);

        // 页面：导航回调原样交给页面；页面随窗口销毁。
        m_page = new PersistenceManagerPage(std::move(ownerNavigator), this);
        rootLayout->addWidget(m_page, 1);
    }

    // 析构函数：见头文件。页面是子控件，由 QDialog 释放；页面析构第一步关闭异步控制器。
    PersistenceManagerDialog::~PersistenceManagerDialog() = default;

    // page：见头文件。
    PersistenceManagerPage* PersistenceManagerDialog::page() const
    {
        return m_page;
    }
}
