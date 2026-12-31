// ============================================================
// detail_layout_inactive_adapters.cpp
// 作用：
// - 供只编译 DetailLayoutHost.cpp / .Binding.cpp / .Compatibility.cpp 的本地测试使用；
// - 这些测试不链接自适应右侧面板与下方展开动画所在的源文件
//   （DetailLayoutHost.Adaptive.cpp、DetailLayoutHost.Motion.cpp、DetailSidePanel.cpp），
//   这里按“右侧面板不启用、动画关闭”给出四个成员的空实现，行为与旧版宿主一致；
// - 与 tools/test_detail_layout_first_frame.py 中 BUSINESS_ADAPTERS 的同名桩保持一致。
// 注意：已链接真实 Adaptive/Motion 源文件的测试（如 detail_pane_tests.ps1）不能再加入本文件。
// ============================================================

#include "../Ksword5.1/Ksword5.1/UI/DetailLayoutHost.h"

namespace ks::ui
{
    // sidePresentationWanted 作用：报告是否需要右侧外伸面板。返回：始终 false（本测试不启用）。
    bool DetailLayoutHost::sidePresentationWanted() const
    {
        return false;
    }

    // syncSidePresentation 作用：同步右侧外伸面板显隐。本测试不启用面板，无需任何处理。
    void DetailLayoutHost::syncSidePresentation()
    {
    }

    // startBottomMotion 作用：启动下方详情展开/收起动画。入参：目标是否展开（未使用）。
    // 返回：false，调用方改走瞬时布局。
    bool DetailLayoutHost::startBottomMotion(bool)
    {
        return false;
    }

    // stopBottomMotion 作用：停止下方详情动画。本测试从不启动动画，无需任何处理。
    void DetailLayoutHost::stopBottomMotion()
    {
    }
}
