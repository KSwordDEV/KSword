#pragma once

#include <Windows.h>
#include <DbgHelp.h>

#include <array>
#include <optional>
#include <string>

namespace ks::r3::stack {

// R3线程栈与原生停点共用AMD64展开入口；调用方持有DbgHelp全局锁和自己的冻结现场。
inline STACKFRAME64 InitialFrame(const CONTEXT& context)
{
    STACKFRAME64 frame{}; // DbgHelp工作帧，调用方独立保存，不能改写原CONTEXT。
#if defined(_M_X64)
    frame.AddrPC.Offset = context.Rip;
    frame.AddrFrame.Offset = context.Rbp;
    frame.AddrStack.Offset = context.Rsp;
#endif
    frame.AddrPC.Mode = AddrModeFlat;
    frame.AddrFrame.Mode = AddrModeFlat;
    frame.AddrStack.Mode = AddrModeFlat;
    return frame;
}

// 输入原句柄、可变工作帧与可变CONTEXT副本；返回下一真实帧，读内存策略由调用方提供。
inline bool NextFrame(HANDLE process, HANDLE thread, STACKFRAME64& frame, CONTEXT& context,
    PREAD_PROCESS_MEMORY_ROUTINE64 readMemory,
    PFUNCTION_TABLE_ACCESS_ROUTINE64 functionTable = SymFunctionTableAccess64,
    PGET_MODULE_BASE_ROUTINE64 moduleBase = SymGetModuleBase64)
{
    return StackWalk64(IMAGE_FILE_MACHINE_AMD64, process, thread, &frame, &context,
        readMemory, functionTable, moduleBase, nullptr) != FALSE && frame.AddrPC.Offset != 0;
}

struct ResolvedSymbol {
    std::wstring name; // 仅SymFromAddrW成功后保存真实名称。
    DWORD64 displacement = 0; // 同次成功解析返回的偏移。
};

// 原R3符号解析实现；上限沿用MAX_SYM_NAME，缺失不由地址或模块名补造。
inline std::optional<ResolvedSymbol> ResolveSymbol(HANDLE process, DWORD64 address)
{
    alignas(SYMBOL_INFOW) std::array<unsigned char, sizeof(SYMBOL_INFOW) + MAX_SYM_NAME * sizeof(wchar_t)> buffer{};
    auto* symbol = reinterpret_cast<SYMBOL_INFOW*>(buffer.data()); // DbgHelp可写名称缓冲区。
    symbol->SizeOfStruct = sizeof(*symbol);
    symbol->MaxNameLen = MAX_SYM_NAME;
    DWORD64 displacement = 0; // 只在API成功时发布。
    if (!SymFromAddrW(process, address, &displacement, symbol))
    {
        return {};
    }
    return ResolvedSymbol{std::wstring(symbol->Name, symbol->NameLen), displacement};
}

} // namespace ks::r3::stack
