#pragma once

#include <QCoreApplication>
#include <QVariant>
#include <optional>

namespace ks::action_analyze
{
    // 只有专用无窗口逻辑宿主设置此进程属性；普通主程序保持原能力。
    inline bool IsActionAnalyzeR3LogicMode()
    {
        const auto* application = QCoreApplication::instance();
        return application && application->property("ksword_action_analyze_r3_logic_only").toBool();
    }

    // 无此开关返回空值；有开关时完整处理本次逻辑进程，绝不落入普通启动流程。
    std::optional<int> RunActionAnalyzeLogicHostIfRequested(int& argc, char** argv);
}
