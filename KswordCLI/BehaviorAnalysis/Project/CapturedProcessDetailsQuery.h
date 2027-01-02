#pragma once

// ============================================================
// CapturedProcessDetailsQuery.h
// 作用：用已核验身份的进程句柄查询命令行、父进程、用户、完整性级别、提权状态、会话与位数。
// 调用方式：采集工作线程首次核验进程实例时调用一次；调用方负责先确认句柄的 PID 与创建时间。
// 权限：只需要 PROCESS_QUERY_LIMITED_INFORMATION；任一项查不到就留空，不影响其它项。
// ============================================================

#include "../../../shared/evidence/CapturedProcessDetails.h"

#include <Windows.h>

namespace Ksword::BehaviorAnalysis
{
    // QueryCapturedProcessDetails：
    // 传入 process：已核验的进程句柄（只借用）；creation：该进程创建时间，用来确认父进程没有被 PID 复用。
    // 传出：详情；句柄无效时返回空指针。
    Evidence::CapturedProcessDetailsPtr QueryCapturedProcessDetails(HANDLE process, std::uint64_t creation);
}
