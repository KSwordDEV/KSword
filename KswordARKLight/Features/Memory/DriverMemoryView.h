#pragma once

#include "../../Core/Win32Lean.h"

#include <cstdint>

namespace Ksword::Features::Memory {

// CreateDriverMemoryView creates the Win32 child surface for driver-only memory
// read/write. Inputs are parent window and initial bounds; processing registers
// the page class and creates child controls; output is the page HWND or null on
// failure.
HWND CreateDriverMemoryView(HWND parent, const RECT& bounds);

// RequestDriverMemoryViewProcess selects a process as the next read/write
// target without issuing any driver request. It clears the stale editable
// buffer, restores neutral address/length inputs and focuses the address field
// so the user must explicitly choose the range and start a read.
bool RequestDriverMemoryViewProcess(HWND page, DWORD processId);

// RequestDriverMemoryViewProcessAddress 与 RequestDriverMemoryViewProcess 相同，但同时把地址框预填为 address
// （十六进制显示），焦点移到长度框。仍然不发起任何读取或写入；address 为 0 时等同只选进程。
// 返回：目标页已切换为该进程时为 true（操作进行中等情况会拒绝并返回 false）。
bool RequestDriverMemoryViewProcessAddress(HWND page, DWORD processId, std::uint64_t address);

} // namespace Ksword::Features::Memory
