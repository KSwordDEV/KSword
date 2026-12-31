#include "NativeStopStack.h"

#include "../../R3StackWalk.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/dbghelp_serialization.h"

#include <Psapi.h>
#include <algorithm>
#include <map>
#include <limits>
#include <mutex>
#include <new>
#include <set>
#include <stdexcept>

#pragma comment(lib, "Dbghelp.lib")
#pragma comment(lib, "Psapi.lib")

namespace ks::cli::behavior_analysis::control {
namespace {

constexpr std::size_t kReadBudget = 256 * 1024; // 保留同次展开读取资源预算；耗尽以ERROR_NOT_ENOUGH_QUOTA报告失败，不按帧数截断。

// 仅接纳本地固定盘绝对路径，不使用环境符号路径、UNC、符号服务或自动下载。
bool LocalPath(const std::wstring& path)
{
    if (path.size() < 3 || path[1] != L':' || path[2] != L'\\' ||
        path.find_first_of(L";*") != std::wstring::npos)
    {
        return false;
    }
    const wchar_t root[]{path[0], L':', L'\\', L'\0'}; // 真实盘根，排除映射网络盘。
    return GetDriveTypeW(root) == DRIVE_FIXED;
}

// 输出系统实际返回的完整名称；仅转换API长度字段不可表示或编码无效时保持Unknown。
std::optional<std::string> NameUtf8(std::wstring_view name)
{
    if (name.empty() || name.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)()) ||
        std::any_of(name.begin(), name.end(), [](wchar_t value) { return value < 32 || value == 127; }))
    {
        return {};
    }
    const auto length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name.data(),
        static_cast<int>(name.size()), nullptr, 0, nullptr, nullptr);
    if (!length)
    {
        return {};
    }
    std::string result(static_cast<std::size_t>(length), '\0'); // 由系统返回的精确UTF-8长度。
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name.data(), static_cast<int>(name.size()),
        result.data(), length, nullptr, nullptr))
    {
        return {};
    }
    return result;
}

// DbgHelp选项是DLL级状态，调用期间覆盖本地策略，结束后恢复其它既有使用者的设置。
struct LocalOptions {
    DWORD previous = SymGetOptions(); // 进入共享锁后才读取和设置。
    LocalOptions()
    {
        SymSetOptions(SYMOPT_DEFERRED_LOADS | SYMOPT_UNDNAME | SYMOPT_NO_PROMPTS |
            SYMOPT_FAIL_CRITICAL_ERRORS | SYMOPT_IGNORE_NT_SYMPATH | SYMOPT_IGNORE_CVREC |
            SYMOPT_DISABLE_SYMSRV_AUTODETECT | SYMOPT_PUBLICS_ONLY);
    }
    ~LocalOptions()
    {
        SymSetOptions(previous);
    }
};

} // namespace

class NativeStopStackSession::Impl final {
public:
    HANDLE process = nullptr; // 借用原owner进程强句柄，Reset必须早于关闭句柄。
    bool initialized = false;
    DWORD initializationError = ERROR_SUCCESS;
    struct ModuleEntry {
        std::wstring image, directory; // 实际映像路径及本地符号搜索目录。
        DWORD bytes = 0, timestamp = 0, checksum = 0; // 已加载PE身份，防同基址同路径替换后沿用缓存。
    };
    std::map<DWORD64, ModuleEntry> modules; // 基址对应实际映像；每次地址命中先重新核对归属。
    std::uint64_t imageBytes = 0;
    struct CachedName {
        NativeStopStackFrame frame; // 仅缓存解析资料，不认领其它事件的SP。
        DWORD error = ERROR_SUCCESS; // 负缓存同样保留原解析诊断。
    };
    std::map<DWORD64, CachedName> names; // 按实际地址保存正负解析结果，不因累计地址数丢弃后续名称。
    std::size_t readBytes = 0;
    DWORD readError = ERROR_SUCCESS;
    DWORD symbolError = ERROR_SUCCESS;
    static thread_local Impl* current; // DbgHelp回调没有用户参数，只在持共享锁期间安装。

    // 输入实际PC，按当前进程映像登记本地模块；不枚举全进程、不读取网络路径。
    DWORD64 Module(DWORD64 address)
    {
        MEMORY_BASIC_INFORMATION region{}; // 当前地址的真实映像映射，私有内存不补造模块。
        if (!initialized)
        {
            return 0;
        }
        if (!VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &region, sizeof(region)))
        {
            symbolError = GetLastError();
            return 0;
        }
        if (region.Type != MEM_IMAGE)
        {
            symbolError = ERROR_MOD_NOT_FOUND; // 私有可执行地址可展开，但没有可认证的映像符号。
            return 0;
        }
        const auto base = reinterpret_cast<DWORD64>(region.AllocationBase);
        std::wstring image; // 根据系统实际回执扩容，路径容量不作为模块准入限制。
        std::vector<wchar_t> path(256); // 初始缓冲可增长，不把首次不足当作最终名称。
        for (;;)
        {
            const DWORD length = GetModuleFileNameExW(process, reinterpret_cast<HMODULE>(base),
                path.data(), static_cast<DWORD>(path.size())); // 路径容量须可由Win32 DWORD表示。
            if (!length)
            {
                symbolError = GetLastError();
                return 0;
            }
            if (length < path.size())
            {
                image.assign(path.data(), length);
                break;
            }
            const auto maximum = (std::min)(path.max_size(),
                static_cast<std::size_t>((std::numeric_limits<DWORD>::max)())); // 真实容器与API字段共同容量。
            if (path.size() >= maximum)
            {
                symbolError = ERROR_ARITHMETIC_OVERFLOW;
                return 0;
            }
            path.resize(path.size() > maximum / 2 ? maximum : path.size() * 2);
        }
        MODULEINFO info{}; // 模块实际大小，用于总映像预算及DbgHelp登记。
        if (!LocalPath(image) ||
            !GetModuleInformation(process, reinterpret_cast<HMODULE>(base), &info, sizeof(info)) ||
            reinterpret_cast<DWORD64>(info.lpBaseOfDll) != base || address < base ||
            address - base >= info.SizeOfImage)
        {
            symbolError = ERROR_NOT_SUPPORTED;
            return 0;
        }
        IMAGE_DOS_HEADER dos{}; // 只读当前映像头，核对DbgHelp本地文件确实对应加载映像。
        IMAGE_NT_HEADERS64 pe{}; // 32/64位PE的SizeOfImage与CheckSum字段位于相同偏移。
        SIZE_T actual = 0;
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base), &dos, sizeof(dos), &actual) ||
            actual != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
            static_cast<DWORD>(dos.e_lfanew) > info.SizeOfImage ||
            sizeof(pe) > info.SizeOfImage - static_cast<DWORD>(dos.e_lfanew) ||
            !ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base + dos.e_lfanew), &pe, sizeof(pe), &actual) ||
            actual != sizeof(pe) || pe.Signature != IMAGE_NT_SIGNATURE ||
            (pe.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
                pe.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) ||
            pe.OptionalHeader.SizeOfImage != info.SizeOfImage)
        {
            symbolError = ERROR_BAD_EXE_FORMAT;
            return 0;
        }
        if (const auto found = modules.find(base); found != modules.end())
        {
            if (found->second.image == image && found->second.bytes == info.SizeOfImage &&
                found->second.timestamp == pe.FileHeader.TimeDateStamp &&
                found->second.checksum == pe.OptionalHeader.CheckSum)
            {
                SymSetSearchPathW(process, found->second.directory.c_str());
                return SymGetModuleBase64(process, address) == base ? base : 0;
            }
            SymUnloadModule64(process, base);
            imageBytes -= found->second.bytes;
            modules.erase(found);
            names.clear(); // 地址相同但映像归属已变化，不消费旧正负名称缓存。
        }
        if (!info.SizeOfImage || info.SizeOfImage > (std::numeric_limits<std::uint64_t>::max)() - imageBytes)
        {
            symbolError = ERROR_ARITHMETIC_OVERFLOW;
            return 0;
        }
        imageBytes += info.SizeOfImage;
        // 搜索路径只为本次本地映像所在目录；IGNORE_CVREC拒绝PE中嵌入的任意PDB路径。
        const auto directory = image.substr(0, image.find_last_of(L'\\'));
        modules.emplace(base, ModuleEntry{image, directory, info.SizeOfImage,
            pe.FileHeader.TimeDateStamp, pe.OptionalHeader.CheckSum});
        if (!SymSetSearchPathW(process, directory.c_str()) ||
            !SymLoadModuleExW(process, nullptr, image.c_str(), nullptr, base, info.SizeOfImage, nullptr, 0))
        {
            symbolError = GetLastError();
        }
        return SymGetModuleBase64(process, address) == base ? base : 0;
    }

    // 输入PC和本次真实SP，输出地址事实及可选名称；缓存按真实容量增长，资源失败由捕获入口报告。
    NativeStopStackFrame Frame(DWORD64 address, DWORD64 stackAddress)
    {
        const auto base = Module(address); // 缓存不能绕过当前MEM_IMAGE及地址范围核验。
        if (!base)
        {
            return NativeStopStackFrame{address, stackAddress};
        }
        if (const auto found = names.find(address); found != names.end())
        {
            auto result = found->second.frame;
            result.stackAddress = stackAddress;
            if (found->second.error)
            {
                symbolError = found->second.error;
            }
            return result;
        }
        NativeStopStackFrame result{address, stackAddress}; // 符号失败仍保留真实地址。
        if (base)
        {
            IMAGEHLP_MODULEW64 module{};
            module.SizeOfStruct = sizeof(module);
            const auto& owner = modules.at(base);
            if (SymGetModuleInfoW64(process, address, &module) && module.BaseOfImage == base &&
                module.ImageSize == owner.bytes && module.TimeDateStamp == owner.timestamp &&
                module.CheckSum == owner.checksum)
            {
                result.module = NameUtf8(module.ModuleName);
            }
            else
            {
                symbolError = ERROR_BAD_EXE_FORMAT;
                names.emplace(address, CachedName{result, symbolError});
                return result; // 本地文件/符号不匹配加载PE时，函数与模块名称均保持Unknown。
            }
            SetLastError(ERROR_SUCCESS);
            if (const auto resolved = ks::r3::stack::ResolveSymbol(process, address))
            {
                // 拒绝DbgHelp返回其它模块的最近符号；函数起点和PC必须都属于当前实际映像。
                if (resolved->displacement > address || address - resolved->displacement < base ||
                    address - base >= owner.bytes)
                {
                    symbolError = ERROR_INVALID_ADDRESS;
                    names.emplace(address, CachedName{result, symbolError});
                    return result;
                }
                result.symbol = NameUtf8(resolved->name);
                if (result.symbol)
                {
                    result.displacement = resolved->displacement;
                }
                else
                {
                    symbolError = ERROR_BUFFER_OVERFLOW;
                }
            }
            else
            {
                symbolError = GetLastError();
                if (!symbolError)
                {
                    symbolError = ERROR_NOT_FOUND;
                }
            }
        }
        names.emplace(address, CachedName{result, symbolError});
        return result;
    }

    // StackWalk64读取本事件仍被调试事件冻结的内存；累计预算用尽即返回实际失败。
    static BOOL CALLBACK Read(HANDLE processHandle, DWORD64 address, PVOID output, DWORD bytes, LPDWORD read)
    {
        if (read)
        {
            *read = 0;
        }
        if (!current || bytes > kReadBudget - current->readBytes)
        {
            if (current)
            {
                current->readError = ERROR_NOT_ENOUGH_QUOTA;
            }
            SetLastError(ERROR_NOT_ENOUGH_QUOTA);
            return FALSE;
        }
        current->readBytes += bytes;
        SIZE_T actual = 0; // 只报告实际读取字节，不把部分读取视为完整成功。
        const auto ok = ReadProcessMemory(processHandle, reinterpret_cast<LPCVOID>(address), output, bytes, &actual);
        if (read)
        {
            *read = static_cast<DWORD>(actual);
        }
        if (!ok || actual != bytes)
        {
            current->readError = ok ? ERROR_PARTIAL_COPY : GetLastError();
            return FALSE;
        }
        return TRUE;
    }

    // 输入当前PC，输出模块基址；在DbgHelp回调边界内吸收分配失败，由本次展开报告资源错误。
    DWORD64 WalkModule(DWORD64 address)
    {
        try
        {
            return Module(address);
        }
        catch (const std::bad_alloc&)
        {
            readError = ERROR_NOT_ENOUGH_MEMORY;
        }
        catch (const std::length_error&)
        {
            readError = ERROR_NOT_ENOUGH_MEMORY;
        }
        SetLastError(readError);
        return 0;
    }

    // 继续复用DbgHelp已有展开元数据读取；回调仅登记当前实际PC所在模块。
    static PVOID CALLBACK FunctionTable(HANDLE processHandle, DWORD64 address)
    {
        return current && current->WalkModule(address) ? SymFunctionTableAccess64(processHandle, address) : nullptr;
    }
    static DWORD64 CALLBACK ModuleBase(HANDLE, DWORD64 address)
    {
        return current ? current->WalkModule(address) : 0;
    }
};

thread_local NativeStopStackSession::Impl* NativeStopStackSession::Impl::current = nullptr;

NativeStopStackSession::NativeStopStackSession() : impl_(std::make_unique<Impl>()) {}
NativeStopStackSession::~NativeStopStackSession()
{
    Reset(); // 只有owner清退/析构才销毁会话，不按条件或Query重建。
}

void NativeStopStackSession::Reset()
{
    const std::lock_guard lock(ks::dbghelp::SerializationMutex()); // SymCleanup同样必须持共享锁。
    if (impl_->initialized)
    {
        SymCleanup(impl_->process);
    }
    impl_->initialized = false;
    impl_->initializationError = ERROR_SUCCESS;
    impl_->process = nullptr;
    impl_->modules.clear();
    impl_->names.clear();
    impl_->imageBytes = 0;
}

Ksword::Evidence::ApiStackNamesPtr NativeStopStackSession::ResolveApiAddresses(HANDLE process,
    const ks::winapi_monitor::ApiMonitorEventPacket& packet, std::uint64_t creation)
{
    ks::winapi_monitor::CallStackSnapshot stack;
    FILETIME born{}, exited{}, kernel{}, user{}, now{};
    if (!process || !creation || !packet.sessionIdentity || GetProcessId(process) != packet.pid ||
        !GetProcessTimes(process, &born, &exited, &kernel, &user) ||
        ((std::uint64_t{born.dwHighDateTime} << 32) | born.dwLowDateTime) != creation ||
        WaitForSingleObject(process, 0) != WAIT_TIMEOUT || packet.timestamp100ns < creation ||
        !ks::winapi_monitor::ReadCallStackSnapshot(packet, stack)) return {};
    GetSystemTimeAsFileTime(&now);
    const auto observed = (std::uint64_t{now.dwHighDateTime} << 32) | now.dwLowDateTime;
    if (packet.timestamp100ns > observed) return {};
    const std::lock_guard lock(ks::dbghelp::SerializationMutex());
    const LocalOptions options;
    auto& session = *impl_;
    if (session.process && session.process != process) return {}; // 会话不能借另一进程的DbgHelp登记。
    if (!session.process)
    {
        session.process = process;
        session.initialized = SymInitializeW(process, L"", FALSE) != FALSE;
        session.initializationError = session.initialized ? ERROR_SUCCESS : GetLastError();
    }
    auto result = std::make_shared<Ksword::Evidence::ApiStackNames>();
    result->pid = packet.pid;
    result->creation = creation;
    result->session = packet.sessionIdentity;
    result->packetTime = packet.timestamp100ns;
    result->resolvedTime = observed; // 接收时解析观察；不是Hook时刻的模块加载时间或新栈采样。
    result->count = stack.count;
    for (std::size_t index = 0; index < stack.count; ++index)
    {
        session.symbolError = session.initializationError;
        const auto resolved = session.Frame(stack.frames[index], 0);
        auto& output = result->frames[index];
        output.address = resolved.address;
        if (resolved.module || resolved.symbol)
        {
            MEMORY_BASIC_INFORMATION region{};
            MODULEINFO info{};
            if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(output.address), &region, sizeof(region)) &&
                region.Type == MEM_IMAGE && GetModuleInformation(process,
                    static_cast<HMODULE>(region.AllocationBase), &info, sizeof(info)))
            {
                const auto base = reinterpret_cast<DWORD64>(region.AllocationBase);
                const auto owner = session.modules.find(base);
                if (owner != session.modules.end() && info.SizeOfImage == owner->second.bytes &&
                    output.address >= base && output.address - base < info.SizeOfImage)
                {
                    output.moduleBase = base;
                    output.moduleBytes = info.SizeOfImage;
                    output.module = resolved.module;
                    output.symbol = resolved.symbol;
                }
            }
        }
    }
    if (WaitForSingleObject(process, 0) != WAIT_TIMEOUT) return {};
    result->Index();
    return result;
}

std::shared_ptr<const NativeStopStack> NativeStopStackSession::Capture(HANDLE process, HANDLE thread,
    const CONTEXT& context, const NativeFrozenThread& identity, const NativeEventKey& event)
{
    auto result = std::make_shared<NativeStopStack>(); // 本停点仅构造一次，Query/条件借用同一个不可变结果。
    result->thread = identity;
    result->event = event;
#if defined(_M_X64)
    const std::lock_guard lock(ks::dbghelp::SerializationMutex());
    const LocalOptions options; // 禁止从环境/PE调试记录引入网络搜索。
    auto& session = *impl_;
    session.readBytes = 0;
    session.readError = ERROR_SUCCESS;
    session.symbolError = ERROR_SUCCESS;
    if (!session.process)
    {
        session.process = process;
        session.initialized = SymInitializeW(process, L"", FALSE) != FALSE;
        session.initializationError = session.initialized ? ERROR_SUCCESS : GetLastError();
    }
    session.symbolError = session.initializationError;
    Impl::current = &session;
    struct ClearCurrent {
        ~ClearCurrent() { Impl::current = nullptr; } // 任一路径均移除回调借用，不能跨停点引用现场。
    } clear;
    auto workingContext = context; // StackWalk64会修改输入，原寄存器快照不能被展开器改写。
    auto frame = ks::r3::stack::InitialFrame(context);
    try
    {
        if (!context.Rip)
        {
            result->failed = true;
            result->walkWin32Error = ERROR_INVALID_DATA;
        }
        else
        {
            result->frames.push_back(session.Frame(context.Rip, context.Rsp)); // 首帧始终保存原冻结指令位置。
            std::set<std::pair<DWORD64, DWORD64>> visited; // 全部已见PC/SP现场，用于识别停滞及跨两帧以上的循环。
            visited.emplace(context.Rip, context.Rsp);
            bool firstWalk = true; // DbgHelp首次可以回报输入帧，且只允许这一次重复。
            for (;;)
            {
                SetLastError(ERROR_SUCCESS);
                // 直接区分API失败与成功返回零PC；后者才是可观察的自然栈底。
                const auto advanced = StackWalk64(IMAGE_FILE_MACHINE_AMD64, process, thread, &frame,
                    &workingContext, Impl::Read, Impl::FunctionTable, Impl::ModuleBase, nullptr);
                if (!advanced)
                {
                    const auto error = GetLastError(); // 无系统错误的展开失败仍保留明确解码失败状态。
                    result->walkWin32Error = session.readError ? session.readError : error ? error : ERROR_INVALID_DATA;
                    result->failed = true;
                    break;
                }
                if (!frame.AddrPC.Offset)
                {
                    result->complete = true;
                    break;
                }
                const bool initialFrame = firstWalk && frame.AddrPC.Offset == context.Rip &&
                    frame.AddrStack.Offset == context.Rsp; // 不重复保存已经冻结的首帧。
                firstWalk = false;
                if (!initialFrame)
                {
                    if (!visited.emplace(frame.AddrPC.Offset, frame.AddrStack.Offset).second)
                    {
                        result->walkWin32Error = ERROR_INVALID_DATA;
                        result->failed = true; // 同一PC但不同SP可为真实递归，只有重复现场才认作循环。
                        break;
                    }
                    result->frames.push_back(session.Frame(frame.AddrPC.Offset, frame.AddrStack.Offset));
                }
                if (!frame.AddrReturn.Offset)
                {
                    result->complete = true;
                    break;
                }
            }
        }
    }
    catch (const std::bad_alloc&)
    {
        result->failed = true; // 保留实际已采前缀，不能让动态容器分配失败终止原owner。
        result->complete = false;
        result->walkWin32Error = ERROR_NOT_ENOUGH_MEMORY;
    }
    catch (const std::length_error&)
    {
        result->failed = true; // 实际容器容量无法表示新帧也属于资源失败，不另设固定帧数。
        result->complete = false;
        result->walkWin32Error = ERROR_NOT_ENOUGH_MEMORY;
    }
    // 首次展开失败已经保留原冻结RIP/SP；它不升级为完整栈或符号成功。
    result->symbolWin32Error = session.symbolError;
    if (session.readError)
    {
        result->failed = true;
        result->complete = false;
        result->walkWin32Error = session.readError;
    }
#else
    result->failed = true;
    result->walkWin32Error = ERROR_NOT_SUPPORTED;
#endif
    return result;
}

} // namespace ks::cli::behavior_analysis::control
