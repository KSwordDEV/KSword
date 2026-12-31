#pragma once

#include "OfflineProjectReader.h"

class QWidget;

namespace ks::behavior_analysis
{
    // 输入点击时冻结的项目/采样，打开独立历史载荷参数窗；只读归档，不访问活进程。
    // 窗口由Qt持有，关闭时释放；读取与导出的结果均留在该窗口，不改写目录选区。
    void ShowArchivedMemoryPayloadDialog(QWidget* parent, const SampleRequest& sample);
}
