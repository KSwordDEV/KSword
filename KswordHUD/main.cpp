//#include "stdafx.h"
#include "../shared/usermode/KswordAutostartLaunchGuard.h"
#include "KswordHUD.h"
#include <QtWidgets/QApplication>

// main：HUD 入口；创建 QApplication 与主窗口并进入事件循环。
int main(int argc, char *argv[])
{
    // 由“登录时以最高权限运行”的计划任务启动时，先清理用户可控的 Qt/PATH 等环境变量，
    // 必须早于 QApplication，避免管理员进程加载可写目录里的插件或库。
    ks::autostart_launch::SanitizeEnvironmentForAutostartTask();

    QApplication app(argc, argv);
    KswordHUD window;
    return app.exec();
}
