#pragma once

#include "DataWatchPage.h"
#include "ProjectReplay.h"
#include <functional>

namespace Ksword::Features::BehaviorAnalysis {

// CreateProjectBreakpointPane 创建“断点”页：左侧是项目断点定义列表（新建、编辑、载入到断点），
// 右侧是实时断点页（由 createEditor 创建，是本页唯一的参数区）。
// 调用方式：由行为分析工作区的“断点”页签工厂调用；入参 parent/bounds：宿主与区域；
// createEditor：实时断点页工厂。返回页面句柄，失败返回 nullptr。
// 定义的读取和保存在单个按需后台任务里完成，只改项目里的定义，不改变已保存的采样或正在进行的监视。
HWND CreateProjectBreakpointPane(HWND parent, const RECT& bounds,
    std::function<HWND(HWND, const RECT&)> createEditor);
// SetProjectBreakpointCatalog 把项目页读到的目录交给“断点”页（只取定义部分）；读取失败的目录不覆盖上次有效目录。
void SetProjectBreakpointCatalog(HWND pane, const ProjectReplayCatalog& catalog);
// ProjectBreakpointEditor 返回“断点”页右侧的实时断点页窗口；不是断点页时返回 nullptr。
HWND ProjectBreakpointEditor(HWND pane);
// PublishProjectBreakpointCatalog 从子窗口沿父链找到“断点”页并同步目录；读取失败的目录不发布。
void PublishProjectBreakpointCatalog(HWND source, const ProjectReplayCatalog& catalog);

}
