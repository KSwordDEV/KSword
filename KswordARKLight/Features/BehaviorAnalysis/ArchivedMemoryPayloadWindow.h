#pragma once

#include "ProjectReplay.h"

namespace Ksword::Features::BehaviorAnalysis {

// 打开冻结采样的内存载荷工具；不创建采集、不读取当前PID。
bool ShowArchivedMemoryPayloadWindow(HWND owner, const ProjectReplayRequest& sample);

}
