// 详情分栏夹具的卡片镜像适配：夹具从不调用 setAdaptiveSidePanel / enableAdaptiveSidePanel，右侧外伸面板不会创建，
// 单一所有者协调器（DetailLayoutHost.SidePanelOwner.cpp，只依赖 Qt）也不会被创建，无需另加适配。
// DetailSidePanel.cpp 仍需链接卡片镜像的两个入口；真实实现（DetailCardPane.cpp）依赖整条
// 卡片投影链，不属于本夹具的被测范围，这里按“来源未安装卡片视图”作答，面板走普通镜像分支。
#include "../Ksword5.1/Ksword5.1/UI/DetailCardPane.h"
#include "../Ksword5.1/Ksword5.1/UI/ShortcutRegistry.h"

#include <QCoreApplication>
#include <QPointer>

#include <utility>

namespace ks::ui
{
    // 快捷键登记表适配：夹具链接的 CodeEditorWidget.cpp（编辑器快捷键）、DetailLayoutHost.Adaptive.cpp 与
    // DetailSidePanel.cpp（“展开或收起当前行详情”）都会调用登记表。真实实现（ShortcutRegistry.cpp）连带后台任务登记
    // 与内存工作台目录，不属于本夹具的被测范围；这里给出空目录：编辑器拿到空清单不绑定快捷键，登记一律视为未登记，
    // 提示不做任何事。夹具从不启用自适应面板，面板相关入口实际不会走到。

    // InstallCommonShortcutCatalog 作用：夹具不安装共有快捷键目录。
    void InstallCommonShortcutCatalog()
    {
    }

    // 构造函数作用：只保存父对象与设置路径（夹具不读写设置）。入参 parent：父对象；settingsPath：设置文件路径。
    ShortcutRegistry::ShortcutRegistry(QObject* parent, QString settingsPath)
        : QObject(parent)
        , m_settingsPath(std::move(settingsPath))
    {
    }

    // instance 作用：与真实实现相同，返回挂在应用对象下的单例（应用退出时随之释放）。返回：登记表对象。
    ShortcutRegistry& ShortcutRegistry::instance()
    {
        static QPointer<ShortcutRegistry> registry; // registry：夹具单例的弱指针。
        if (!registry)
        {
            registry = new ShortcutRegistry(QCoreApplication::instance());
        }
        return *registry;
    }

    // snapshot 作用：夹具的目录为空。返回：空清单。
    QVector<ShortcutRegistry::Command> ShortcutRegistry::snapshot() const
    {
        return {};
    }

    // bindShortcut 作用：夹具不登记快捷键。入参：动作 ID、标题、作用域、快捷键（未使用）。返回：false。
    bool ShortcutRegistry::bindShortcut(const QString&, const QString&, const QString&, QShortcut*)
    {
        return false;
    }

    // setShortcutHint 作用：夹具不改写提示。入参：动作 ID、提示所属对象、说明（未使用）。
    void ShortcutRegistry::setShortcutHint(const QString&, QObject*, const QString&)
    {
    }

    // eventFilter 作用：不拦截任何事件（真实实现用于刷新提示）。入参 owner / event：被观察对象与事件。返回：父类结果。
    bool ShortcutRegistry::eventFilter(QObject* owner, QEvent* event)
    {
        return QObject::eventFilter(owner, event);
    }

    // HasDetailCardPane 作用：夹具中任何来源都视为未安装卡片视图。入参：来源（未使用）。返回：false。
    bool HasDetailCardPane(const StructuredFieldView*)
    {
        return false;
    }

    // CreateDetailCardMirror 作用：夹具中不创建卡片镜像。入参：来源与父控件（未使用）。返回：nullptr。
    QWidget* CreateDetailCardMirror(StructuredFieldView*, QWidget*)
    {
        return nullptr;
    }
}
