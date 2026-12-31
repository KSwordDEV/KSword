#pragma once
#include "../../shared/evidence/ApiCallerSnapshot.h"

namespace apimon {
// 与原Hook栈同生命周期；仅在持有既有重入guard的两个明确入口采集。
inline thread_local Ksword::Evidence::ApiCallerSnapshotV1 g_currentHookCaller{};
void CaptureApiCallerObservation(const void* originalReturnSlot) noexcept;
}
