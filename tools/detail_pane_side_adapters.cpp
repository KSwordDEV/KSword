// 详情分栏夹具的卡片镜像适配：夹具从不调用 setAdaptiveSidePanel，右侧外伸面板不会创建。
// DetailSidePanel.cpp 仍需链接卡片镜像的两个入口；真实实现（DetailCardPane.cpp）依赖整条
// 卡片投影链，不属于本夹具的被测范围，这里按“来源未安装卡片视图”作答，面板走普通镜像分支。
#include "../Ksword5.1/Ksword5.1/UI/DetailCardPane.h"

namespace ks::ui
{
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
