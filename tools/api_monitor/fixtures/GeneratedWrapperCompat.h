#pragma once
#include <cstdint>

// 旧SDK/返回契约夹具的声明模型；不验证生产TLS旁路或Hook重入语义。
// 生产错误叶函数及真实guard只由test_generated_input_capture.py的focused回归验证。
namespace ks::winapi_monitor { struct CallStackSnapshot { std::uint64_t unused = 0; }; }
inline ks::winapi_monitor::CallStackSnapshot g_currentHookStack{};
struct ScopedHookGuard { explicit ScopedHookGuard(bool = true) {} bool bypass() const { return false; } };
struct ApiCallClock {};
inline ApiCallClock BeginApiCallClock() { return {}; }
inline int EndApiCallClock(ApiCallClock) { return 2; }
inline DWORD ReadHookLastError() { return ::GetLastError(); }
inline void WriteHookLastError(DWORD value) { ::SetLastError(value); }
// 这些旧场景只验证Win32返回契约；此处模型复用线程错误槽，不作为WSA/旁路证据。
inline int ReadHookWsaError() { return static_cast<int>(::GetLastError()); }
inline void WriteHookWsaError(int value) { ::SetLastError(static_cast<DWORD>(value)); }
