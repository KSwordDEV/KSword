#pragma once

#include "../../Core/Win32Lean.h"

#include <cstdint>

namespace Ksword::Features::Memory {

// CreateMemoryFeaturePage is the module-local facade for the memory feature UI.
// Inputs are the dock parent and initial bounds; processing creates the
// driver-only memory read/write view; output is the page HWND or null on failure.
HWND CreateMemoryFeaturePage(HWND parent, const RECT& bounds);

// RequestMemoryFeatureProcess forwards an existing process identity to the
// driver-memory page. It only fills local controls; it never auto-reads or
// auto-writes and remains usable when the driver is unavailable.
bool RequestMemoryFeatureProcess(HWND page, DWORD processId);

// RequestMemoryFeatureProcessAddress 转发“进程 + 地址”跳转：选中进程并预填地址，
// 同样只填输入框、不自动读写。调用方：App/MainWindow.cpp 的 MemoryOperations 路由（entity.address 非 0 时）。
bool RequestMemoryFeatureProcessAddress(HWND page, DWORD processId, std::uint64_t address);

} // namespace Ksword::Features::Memory
