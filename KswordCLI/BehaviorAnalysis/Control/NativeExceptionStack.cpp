#include "NativeExceptionStack.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/dbghelp_serialization.h"

#include <DbgHelp.h>
#include <Psapi.h>
#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstring>
#include <cwchar>
#include <map>
#include <set>
#include <utility>
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
#include <source_location>
#endif
namespace ks::cli::behavior_analysis::control {
namespace {
// 采样开始/结束均读取真实QPC；析构只冻结诊断，不操作目标或Continue。
class UnwindClock final {
public:
    NativeStopStack& stack; // 仅借用本次尚未发布的结果对象。
    explicit UnwindClock(NativeStopStack& result, DWORD machine, const NativePendingEvent& observed)
        : stack(result)
    {
        auto& receipt = stack.exceptionUnwind.emplace(); // 固定大小值，无独立采集器或控制账。
        receipt.machine = machine;
        receipt.pointerBytes = machine == IMAGE_FILE_MACHINE_AMD64 ? 8 : machine == IMAGE_FILE_MACHINE_I386 ? 4 : 0;
        receipt.stackLower = observed.exceptionStackLimit;
        receipt.stackUpper = observed.exceptionStackBase;
        LARGE_INTEGER frequency{}, begin{}; // 原系统返回值，任何失败均保持缺失。
        if (QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0)
            receipt.qpcFrequency = static_cast<std::uint64_t>(frequency.QuadPart);
        if (QueryPerformanceCounter(&begin) && begin.QuadPart > 0)
            receipt.beginQpc = static_cast<std::uint64_t>(begin.QuadPart);
    }
    ~UnwindClock()
    {
        auto& receipt = *stack.exceptionUnwind; // 只在本函数栈退出时冻结一次。
        LARGE_INTEGER end{}; // 不使用归档或Continue的时钟补采样时间。
        if (QueryPerformanceCounter(&end) && end.QuadPart > 0)
            receipt.endQpc = static_cast<std::uint64_t>(end.QuadPart);
        if (!receipt.beginQpc || !receipt.endQpc || !receipt.qpcFrequency ||
            *receipt.endQpc < *receipt.beginQpc)
        {
            receipt.stop = NativeExceptionUnwindStop::ClockUnavailable;
            if (receipt.step) receipt.step->wow64LookupStop.reset();
            stack.failed = true;
            stack.complete = false;
            if (!stack.walkWin32Error) stack.walkWin32Error = ERROR_INVALID_TIME;
        }
    }
};
#if defined(_M_X64)
constexpr SIZE_T ReadBudget = static_cast<SIZE_T>(NativeExceptionUnwindBytes); // 采集和归档共用同一预算。
struct Image {
    DWORD64 base = 0; // 目标内存回读的AllocationBase，不用本地模块地址。
    DWORD size = 0; // 已核验PE的SizeOfImage，限制所有RVA。
    IMAGE_DATA_DIRECTORY exception{}; // 映像内异常目录，不访问磁盘文件。
    IMAGE_DATA_DIRECTORY debug{}; // PE32映像中实际映射的调试目录，仅用于FPO资料。
};
class MemoryWalk final {
public:
    HANDLE process; // 调用方借用的原进程句柄。
    HANDLE thread; // 调用方借用的原事件线程句柄。
    SIZE_T used = 0; // 本次请求过的读取字节，失败读取也占预算。
    DWORD error = ERROR_SUCCESS; // 首个失败不可被后续DbgHelp叶回退清除。
    bool x86 = false; // 本次明确I386展开，不让AMD64函数表解释PE32数据。
    DWORD64 x86FrameLower = 0; // 当前元数据证明的EBP记录起点；I386回调不能向其它栈槽搜索。
    DWORD64 x86FrameUpper = 0; // EBP记录及四个参数槽的半开终点，不开放整个栈供猜测。
    bool x86ZeroReturnKnown = false; // 仅当前已精确回读返回槽为0的StackWalk调用窗口。
    DWORD64 x86FunctionStart = 0, x86FunctionBytes = 0; // 当前已核验FPO项的真实函数范围。
    std::optional<DWORD> x86CallerReturn; // 当前已精确回读槽值；仅在本次StackWalk内生效。
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
    const char* diagnosticCallback = "none";
    DWORD64 diagnosticCallbackAddress = 0, diagnosticCallbackBytes = 0;
    const char* diagnosticAccess = "none";
    DWORD64 diagnosticAddress = 0, diagnosticBytes = 0;
    MEMORY_BASIC_INFORMATION diagnosticRegion{};
    bool diagnosticRegionKnown = false;
#endif
    std::map<DWORD64, FPO_DATA> fpo; // 同事件FPO副本，回调返回地址在本次展开内稳定。
    std::map<DWORD64, NativeWow64PdbSource> pdbSources; // 仅本次实际加载并核验成功的模块。
    std::map<DWORD64, NativeWow64PdbSource> pdbFrames; // 只有从PDB取得的PC带来源，不误标映像内FPO。
    std::vector<HANDLE> pdbFiles; // 保持实际PE/PDB来源文件只读至本事件全部元数据查询结束。
    HANDLE symbols = nullptr; // 独占符号token，不接管目标进程既有SymInitialize会话。
    DWORD symbolOptions = 0;
    bool symbolsInitialized = false;
    std::map<DWORD64, Image> images; // 仅本事件的已核验映像头缓存。
    std::map<DWORD64, RUNTIME_FUNCTION> functions; // 二分命中条目的本地稳定副本，回调不返回目标地址。
    std::set<DWORD64> leaves; // 同事件已完整核验无pdata条目的PC，避免预检和回调重复读全表。
    static thread_local MemoryWalk* current; // 四个同步回调借用当前事件，不跨捕获复用。
    NativeExceptionUnwind* receipt = nullptr; // 新异常采样预算；模式核验等旧内部读取不挂此值。
    const std::atomic_bool* cancel = nullptr; // 外部Close只发布取消意图，不接管本事件。
    ULONGLONG started = GetTickCount64(); // 协作超时单调基准，不替代归档QPC。
    DWORD64 stackAllocation = 0; // 已核验SP所在私有栈分配，跨分配读取拒绝。
    ~MemoryWalk()
    {
        if (symbolsInitialized) SymCleanup(symbols);
        for (const auto file : pdbFiles) CloseHandle(file);
        if (symbols) { CloseHandle(symbols); SymSetOptions(symbolOptions); }
    }

    // 拒绝网络盘、UNC、搜索表达式及任何重解析组件；不读取环境/符号服务路径。
    bool LocalFile(const std::wstring& path)
    {
        if (path.size() < 4 || path[1] != L':' || path[2] != L'\\' ||
            path.find_first_of(L";*?/", 2) != std::wstring::npos || path.find(L':', 2) != std::wstring::npos) return false;
        const wchar_t root[]{path[0], L':', L'\\', 0};
        if (GetDriveTypeW(root) != DRIVE_FIXED) return false;
        for (std::size_t start = 3; start < path.size();) {
            if (!Check()) return false;
            const auto slash = path.find(L'\\', start);
            const auto end = slash == std::wstring::npos ? path.size() : slash;
            const auto component = path.substr(start, end - start);
            if (component.empty() || component == L"." || component == L"..") return false;
            const DWORD attributes = GetFileAttributesW(path.substr(0, end).c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
                (end == path.size() ? (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 :
                    (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0)) return false;
            start = end + 1;
        }
        return true;
    }

    // 以系统对当前映像分配的真实文件名定位PE，不从PDB名称推测配对映像。
    bool ImagePath(const Image& image, std::wstring& path)
    {
        std::vector<wchar_t> name(512);
        std::wstring native;
        for (;;) {
            if (!Check()) return false;
            const DWORD length = K32GetMappedFileNameW(process, reinterpret_cast<void*>(image.base),
                name.data(), static_cast<DWORD>(name.size()));
            if (!length) return Fail(GetLastError());
            if (length < name.size()) { native.assign(name.data(), length); break; }
            if (name.size() > MAXDWORD / 2) return Fail(ERROR_NOT_SUPPORTED);
            name.resize(name.size() * 2);
        }
        for (wchar_t drive = L'A'; drive <= L'Z'; ++drive) {
            if (!Check()) return false;
            const wchar_t root[]{drive, L':', L'\\', 0}, device[]{drive, L':', 0};
            if (GetDriveTypeW(root) != DRIVE_FIXED) continue;
            std::vector<wchar_t> target(512);
            DWORD length = 0;
            for (;;) {
                if (!Check()) return false;
                length = QueryDosDeviceW(device, target.data(), static_cast<DWORD>(target.size()));
                if (length || GetLastError() != ERROR_INSUFFICIENT_BUFFER) break;
                if (target.size() > MAXDWORD / 2) return Fail(ERROR_NOT_SUPPORTED);
                target.resize(target.size() * 2);
            }
            if (!length) continue;
            const auto prefix = std::wcslen(target.data());
            if (native.size() > prefix && native[prefix] == L'\\' &&
                !_wcsnicmp(native.c_str(), target.data(), prefix)) {
                path.assign(device); path.append(native.substr(prefix));
                return LocalFile(path) ? true : Fail(ERROR_NOT_SUPPORTED);
            }
        }
        return Fail(ERROR_NOT_SUPPORTED);
    }

    // 本地PE文件读与目标RPM分开计量；只读头/CodeView，仍使用同一次取消/时间检查。
    bool FileBytes(HANDLE file, std::uint64_t size, std::uint64_t offset, void* data, DWORD bytes)
    {
        if (!Check()) return false;
        if (offset > size || bytes > size - offset || offset > MAXLONGLONG) return Fail(ERROR_BAD_EXE_FORMAT);
        LARGE_INTEGER position{}; position.QuadPart = static_cast<LONGLONG>(offset);
        if (!SetFilePointerEx(file, position, nullptr, FILE_BEGIN)) return Fail(GetLastError());
        DWORD copied = 0;
        const BOOL read = ReadFile(file, data, bytes, &copied, nullptr);
        const DWORD code = read ? ERROR_SUCCESS : GetLastError();
        if (!read || copied != bytes) return Fail(read ? ERROR_PARTIAL_COPY : code);
        return Check();
    }

    HANDLE MatchingImage(const Image& image, const std::vector<BYTE>& codeView, std::wstring& path)
    {
        if (!ImagePath(image, path)) return INVALID_HANDLE_VALUE;
        const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) { Fail(GetLastError()); return file; }
        struct Close { HANDLE h; ~Close() { if (h) CloseHandle(h); } } close{file};
        LARGE_INTEGER fileSize{};
        if (!GetFileSizeEx(file, &fileSize) || fileSize.QuadPart <= 0) { Fail(ERROR_BAD_EXE_FORMAT); return INVALID_HANDLE_VALUE; }
        const auto bytes = static_cast<std::uint64_t>(fileSize.QuadPart);
        IMAGE_DOS_HEADER dos{};
        IMAGE_NT_HEADERS32 pe{};
        if (!FileBytes(file, bytes, 0, &dos, sizeof(dos))) return INVALID_HANDLE_VALUE;
        if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < LONG(sizeof(dos))) {
            Fail(ERROR_BAD_EXE_FORMAT); return INVALID_HANDLE_VALUE;
        }
        if (!FileBytes(file, bytes, dos.e_lfanew, &pe, sizeof(pe))) return INVALID_HANDLE_VALUE;
        if (pe.Signature != IMAGE_NT_SIGNATURE || pe.FileHeader.Machine != IMAGE_FILE_MACHINE_I386 ||
            pe.FileHeader.SizeOfOptionalHeader != sizeof(IMAGE_OPTIONAL_HEADER32) ||
            pe.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC || pe.OptionalHeader.SizeOfImage != image.size ||
            pe.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_DEBUG ||
            pe.OptionalHeader.NumberOfRvaAndSizes > IMAGE_NUMBEROF_DIRECTORY_ENTRIES) {
            Fail(ERROR_BAD_EXE_FORMAT); return INVALID_HANDLE_VALUE;
        }
        const auto& debug = pe.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
        if (!debug.Size || debug.Size % sizeof(IMAGE_DEBUG_DIRECTORY) || !Range(image, debug.VirtualAddress, debug.Size)) {
            Fail(ERROR_BAD_EXE_FORMAT); return INVALID_HANDLE_VALUE;
        }
        std::optional<std::uint64_t> raw;
        if (debug.VirtualAddress < pe.OptionalHeader.SizeOfHeaders &&
            debug.Size <= pe.OptionalHeader.SizeOfHeaders - debug.VirtualAddress) raw = debug.VirtualAddress;
        for (WORD i = 0; i < pe.FileHeader.NumberOfSections; ++i) {
            IMAGE_SECTION_HEADER section{};
            if (!FileBytes(file, bytes, std::uint64_t(dos.e_lfanew) + sizeof(pe) + i * sizeof(section), &section, sizeof(section)))
                return INVALID_HANDLE_VALUE;
            if (debug.VirtualAddress < section.VirtualAddress || debug.VirtualAddress - section.VirtualAddress >= section.SizeOfRawData)
                continue;
            const auto delta = debug.VirtualAddress - section.VirtualAddress;
            if (debug.Size > section.SizeOfRawData - delta || raw) { Fail(ERROR_BAD_EXE_FORMAT); return INVALID_HANDLE_VALUE; }
            raw = std::uint64_t(section.PointerToRawData) + delta;
        }
        if (!raw) { Fail(ERROR_BAD_EXE_FORMAT); return INVALID_HANDLE_VALUE; }
        bool matched = false;
        for (DWORD offset = 0; offset < debug.Size; offset += sizeof(IMAGE_DEBUG_DIRECTORY)) {
            IMAGE_DEBUG_DIRECTORY directory{};
            if (!FileBytes(file, bytes, *raw + offset, &directory, sizeof(directory))) return INVALID_HANDLE_VALUE;
            if (directory.Type != IMAGE_DEBUG_TYPE_CODEVIEW) continue;
            if (matched || directory.SizeOfData != codeView.size() || !directory.PointerToRawData) {
                Fail(ERROR_NOT_SUPPORTED); return INVALID_HANDLE_VALUE;
            }
            std::vector<BYTE> actual(codeView.size());
            if (!FileBytes(file, bytes, directory.PointerToRawData, actual.data(), static_cast<DWORD>(actual.size()))) return INVALID_HANDLE_VALUE;
            if (actual != codeView) { Fail(ERROR_NOT_SUPPORTED); return INVALID_HANDLE_VALUE; }
            matched = true;
        }
        if (!matched) { Fail(ERROR_NOT_SUPPORTED); return INVALID_HANDLE_VALUE; }
        LARGE_INTEGER beginning{};
        if (!SetFilePointerEx(file, beginning, nullptr, FILE_BEGIN)) { Fail(GetLastError()); return INVALID_HANDLE_VALUE; }
        pdbFiles.push_back(file); close.h = nullptr;
        return file;
    }

    bool StartSymbols()
    {
        if (symbolsInitialized) return true;
        if (!Check()) return false;
        const HANDLE token = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        if (!token) return Fail(GetLastError());
        symbolOptions = SymGetOptions(); // 调用者已经持有全项目DbgHelp序列化锁。
        symbols = token;
        SymSetOptions(SYMOPT_EXACT_SYMBOLS | SYMOPT_NO_UNQUALIFIED_LOADS | SYMOPT_NO_PROMPTS |
            SYMOPT_FAIL_CRITICAL_ERRORS | SYMOPT_IGNORE_NT_SYMPATH | SYMOPT_IGNORE_CVREC |
            SYMOPT_IGNORE_IMAGEDIR | SYMOPT_NO_IMAGE_SEARCH | SYMOPT_DISABLE_SYMSRV_AUTODETECT);
        // 不置不可撤销的SYMOPT_SECURE；显式本地路径及关闭搜索负责本次范围，退出还原全局选项。
        symbolsInitialized = SymInitializeW(symbols, L"", FALSE) != FALSE;
        return symbolsInitialized ? Check() : Fail(GetLastError());
    }

    // 只在目标内FPO没有覆盖项时尝试原CodeView指定的既有本地PDB；不补表、不猜函数范围。
    FPO_DATA* LookupPdb(const Image& image, DWORD64 address, bool* tableMiss)
    {
        struct Rsds { DWORD signature; GUID guid; DWORD age; };
        static_assert(sizeof(Rsds) == 24);
        if (!pdbSources.contains(image.base)) {
            std::optional<Rsds> identity;
            std::wstring path;
            std::vector<BYTE> codeView; // 来自同一冻结映像的完整原RSDS，不由PDB回填。
            for (DWORD offset = 0; offset < image.debug.Size; offset += sizeof(IMAGE_DEBUG_DIRECTORY)) {
                IMAGE_DEBUG_DIRECTORY directory{};
                if (!ImageBytes(image.base, image.debug.VirtualAddress + offset, &directory, sizeof(directory))) return nullptr;
                if (directory.Type != IMAGE_DEBUG_TYPE_CODEVIEW) continue;
                if (identity || directory.SizeOfData <= sizeof(Rsds) || !directory.AddressOfRawData ||
                    !Range(image, directory.AddressOfRawData, directory.SizeOfData)) {
                    Fail(ERROR_BAD_EXE_FORMAT); return nullptr;
                }
                Rsds rsds{};
                if (!ImageBytes(image.base, directory.AddressOfRawData, &rsds, sizeof(rsds))) return nullptr;
                if (rsds.signature != 0x53445352u) { Fail(ERROR_NOT_SUPPORTED); return nullptr; }
                const GUID empty{};
                if (!std::memcmp(&rsds.guid, &empty, sizeof(GUID))) { Fail(ERROR_BAD_EXE_FORMAT); return nullptr; }
                if (directory.SizeOfData - sizeof(rsds) > ReadBudget - used) {
                    Fail(ERROR_NOT_ENOUGH_QUOTA); return nullptr;
                }
                std::vector<char> name(directory.SizeOfData - sizeof(rsds)); // 长度先受本次真实RPM预算约束。
                if (!ImageBytes(image.base, DWORD64(directory.AddressOfRawData) + sizeof(rsds), name.data(), name.size())) return nullptr;
                const auto zero = std::find(name.begin(), name.end(), '\0');
                if (zero == name.end() || zero == name.begin() ||
                    std::any_of(zero + 1, name.end(), [](char c) { return c != 0; })) {
                    Fail(ERROR_BAD_EXE_FORMAT); return nullptr;
                }
                const int bytes = static_cast<int>(zero - name.begin()); // 全目录先受262144字节RPM配额限制。
                const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name.data(), bytes, nullptr, 0);
                if (!count) { Fail(ERROR_NOT_SUPPORTED); return nullptr; }
                path.resize(count);
                if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name.data(), bytes, path.data(), count)) {
                    Fail(ERROR_NOT_SUPPORTED); return nullptr;
                }
                identity = rsds;
                codeView.resize(sizeof(rsds) + name.size());
                std::memcpy(codeView.data(), &rsds, sizeof(rsds));
                std::memcpy(codeView.data() + sizeof(rsds), name.data(), name.size());
            }
            if (!identity) { Fail(ERROR_NOT_SUPPORTED); return nullptr; }
            const bool local = path.size() >= 7 && !_wcsicmp(path.c_str() + path.size() - 4, L".pdb") && LocalFile(path);
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
            if (!receipt) std::cout << "PDB_METADATA_PATH localEligible=" << local
                << " expectedAge=" << identity->age << " moduleBase=" << image.base << " moduleBytes=" << image.size << '\n';
#endif
            if (!local) { Fail(ERROR_NOT_SUPPORTED); return nullptr; }
            // 持真实本地文件只读句柄，加载期间禁止写/删除；DbgHelp内部文件IO不能计为目标RPM字节。
            const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL, nullptr);
            const DWORD openError = file == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
            if (!receipt) std::cout << "PDB_METADATA_FILE opened=" << (file != INVALID_HANDLE_VALUE)
                << " win32Error=" << openError << '\n';
#endif
            if (file == INVALID_HANDLE_VALUE) { Fail(openError); return nullptr; }
            struct FileClose { HANDLE h; ~FileClose() { if (h) CloseHandle(h); } } close{file};
            pdbFiles.push_back(file); close.h = nullptr;
            std::wstring imagePath;
            const HANDLE imageFile = MatchingImage(image, codeView, imagePath);
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
            if (!receipt) std::cout << "PDB_METADATA_PE matchedFrozenCodeView=" << (imageFile != INVALID_HANDLE_VALUE)
                << " error=" << error << '\n';
#endif
            if (imageFile == INVALID_HANDLE_VALUE) return nullptr;
            if (!StartSymbols() || !Check()) return nullptr;
            const auto directory = path.substr(0, path.find_last_of(L'\\'));
            if (!SymSetSearchPathW(symbols, directory.c_str())) { Fail(GetLastError()); return nullptr; }
            // hFile是实际映像文件，且其完整CodeView已与原目标内存逐字节核对。
            // 直接加载.pdb没有PE架构/匹配上下文，会给出MachineType=0/PdbUnmatched；不能删资格绕过。
            const auto loaded = SymLoadModuleExW(symbols, imageFile, imagePath.c_str(), nullptr, image.base, image.size, nullptr, 0);
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
            const DWORD loadError = loaded ? ERROR_SUCCESS : GetLastError();
            if (!receipt) std::cout << "PDB_METADATA_LOAD returnedBase=" << loaded << " expectedBase=" << image.base
                << " win32Error=" << loadError << '\n';
#endif
            if (loaded != image.base) { Fail(ERROR_NOT_SUPPORTED); return nullptr; }
            IMAGEHLP_MODULEW64 module{};
            module.SizeOfStruct = sizeof(module);
            if (!Check()) return nullptr;
            const BOOL moduleKnown = SymGetModuleInfoW64(symbols, address, &module);
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
            const DWORD moduleError = moduleKnown ? ERROR_SUCCESS : GetLastError();
            if (!receipt) {
                const auto guid = [](const GUID& value) {
                    constexpr char digits[] = "0123456789abcdef";
                    std::string result;
                    for (const auto byte : std::bit_cast<std::array<unsigned char, 16>>(value)) {
                        result.push_back(digits[byte >> 4]); result.push_back(digits[byte & 15]);
                    }
                    return result;
                };
                std::cout << "PDB_METADATA_MODULE queried=" << (moduleKnown != FALSE) << " win32Error=" << moduleError
                    << " symbolType=" << module.SymType << " machine=" << module.MachineType
                    << " base=" << module.BaseOfImage << " bytes=" << module.ImageSize
                    << " age=" << module.PdbAge << " expectedAge=" << identity->age
                    << " signature=" << guid(module.PdbSig70) << " expectedSignature=" << guid(identity->guid)
                    << " pdbUnmatched=" << module.PdbUnmatched << " dbgUnmatched=" << module.DbgUnmatched
                    << " loadedPdbNamePresent=" << (module.LoadedPdbName[0] != 0) << '\n';
            }
#endif
            if (!moduleKnown ||
                module.SymType != SymPdb || module.BaseOfImage != image.base || module.ImageSize != image.size ||
                module.MachineType != IMAGE_FILE_MACHINE_I386 || module.PdbUnmatched || module.DbgUnmatched ||
                !module.LoadedPdbName[0] || module.PdbAge != identity->age ||
                std::memcmp(&module.PdbSig70, &identity->guid, sizeof(GUID)) != 0) {
                Fail(ERROR_NOT_SUPPORTED); return nullptr;
            }
            constexpr char digits[] = "0123456789abcdef";
            std::string signature;
            for (const auto byte : std::bit_cast<std::array<unsigned char, 16>>(identity->guid)) {
                signature.push_back(digits[byte >> 4]); signature.push_back(digits[byte & 15]);
            }
            pdbSources.emplace(image.base, NativeWow64PdbSource{image.base, image.size, signature, identity->age});
        }
        if (!Check()) return nullptr;
        const auto* source = static_cast<const FPO_DATA*>(SymFunctionTableAccess64(symbols, address));
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
        const DWORD tableError = source ? ERROR_SUCCESS : GetLastError();
        if (!receipt) std::cout << "PDB_METADATA_TABLE returned=" << (source != nullptr)
            << " win32Error=" << tableError << '\n';
#endif
        if (!Check()) return nullptr;
        if (!source) {
            if (tableMiss) *tableMiss = true;
            Fail(ERROR_NOT_SUPPORTED);
            return nullptr;
        }
        const FPO_DATA entry = *source; // 复制系统实际项，指针不越过本次本地符号会话。
        if (!entry.cbProcSize || entry.reserved || entry.cbProlog > entry.cbProcSize ||
            entry.ulOffStart >= image.size || entry.cbProcSize > image.size - entry.ulOffStart ||
            address - image.base < entry.ulOffStart || address - image.base - entry.ulOffStart >= entry.cbProcSize) {
            Fail(ERROR_BAD_EXE_FORMAT); return nullptr;
        }
        pdbFrames.emplace(address, pdbSources.at(image.base));
        return &fpo.emplace(address, entry).first->second;
    }
    // 每轮元数据处理和读回调都检查；单次Windows/DbgHelp调用不可被强制中止。
    bool Check()
    {
        if (error) return false;
        if (!receipt) return true;
        if (cancel && cancel->load(std::memory_order_relaxed)) return Fail(ERROR_CANCELLED);
        if (GetTickCount64() - started >= NativeExceptionUnwindMs) return Fail(ERROR_TIMEOUT);
        return true;
    }
    // 保存首错并返回false；回调失败绝不被解释成正常栈底。
    bool Fail(DWORD code
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
        , std::source_location site = std::source_location::current()
#endif
        )
    {
        if (!error) {
            error = code ? code : ERROR_INVALID_DATA;
            if (receipt) {
                receipt->stop = error == ERROR_NOT_ENOUGH_QUOTA ? NativeExceptionUnwindStop::ReadBudget :
                    error == ERROR_TIMEOUT ? NativeExceptionUnwindStop::TimeBudget :
                    error == ERROR_CANCELLED ? NativeExceptionUnwindStop::Cancelled :
                    error == ERROR_NOT_SUPPORTED ? NativeExceptionUnwindStop::Unsupported :
                    error == ERROR_NOT_ENOUGH_MEMORY ? NativeExceptionUnwindStop::ResourceFailure :
                    (error == ERROR_INVALID_DATA || error == ERROR_BAD_EXE_FORMAT || error == ERROR_INVALID_ADDRESS) ?
                        NativeExceptionUnwindStop::InvalidData : NativeExceptionUnwindStop::ReadFailure;
            }
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
            // 只在真实首错已冻结后输出；不新增API探针，不把后续附带错误当首错。
            std::cout << "PDB_FIRST_REJECTION code=" << error << " function=\"" << site.function_name()
                << "\" line=" << site.line() << " callback=" << diagnosticCallback
                << " callbackAddress=" << diagnosticCallbackAddress << " callbackBytes=" << diagnosticCallbackBytes
                << " access=" << diagnosticAccess << " address=" << diagnosticAddress << " bytes=" << diagnosticBytes
                << " x86FrameLower=" << x86FrameLower << " x86FrameUpper=" << x86FrameUpper
                << " stackAllocation=" << stackAllocation << " regionKnown=" << diagnosticRegionKnown;
            if (diagnosticRegionKnown) std::cout << " regionBase=" << reinterpret_cast<DWORD64>(diagnosticRegion.BaseAddress)
                << " regionAllocation=" << reinterpret_cast<DWORD64>(diagnosticRegion.AllocationBase)
                << " regionBytes=" << diagnosticRegion.RegionSize << " regionState=" << diagnosticRegion.State
                << " regionType=" << diagnosticRegion.Type << " regionProtect=" << diagnosticRegion.Protect;
            if (receipt) {
                std::cout << " requestedBytes=" << receipt->requestedBytes << " transferredBytes=" << receipt->transferredBytes;
                if (receipt->stackLower) std::cout << " stackLower=" << *receipt->stackLower;
                if (receipt->stackUpper) std::cout << " stackUpper=" << *receipt->stackUpper;
                if (receipt->step) std::cout << " phase=" << NativeExceptionUnwindPhaseId(receipt->step->phase)
                    << " inputPc=" << receipt->step->inputPc << " inputSp=" << receipt->step->inputSp;
            }
            std::cout << '\n';
#endif
        }
        SetLastError(error);
        return false;
    }
    // 映像验证失败统一保留首错并返回空；空值本身不能成为允许叶展开的依据。
    Image* NoImage(DWORD code
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
        , std::source_location site = std::source_location::current()
#endif
        )
    {
        Fail(code
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
            , site
#endif
            );
        return nullptr;
    }

    // 输入目标地址/长度，检查实际句柄、算术和真实累计配额；输出完整字节或明确失败。
    bool ReadBytes(DWORD64 address, void* output, SIZE_T bytes, SIZE_T* actual = nullptr)
    {
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
        diagnosticAccess = "ReadBytes"; diagnosticAddress = address; diagnosticBytes = bytes;
#endif
        if (actual)
            *actual = 0;
        if (!Check()) return false;
        if (!output || !bytes || address > UINTPTR_MAX || bytes > UINTPTR_MAX - address)
            return Fail(ERROR_INVALID_ADDRESS);
        if (bytes > ReadBudget - used)
            return Fail(ERROR_NOT_ENOUGH_QUOTA);
        used += bytes;
        if (receipt) receipt->requestedBytes = used;
        SIZE_T copied = 0; // ReadProcessMemory报告的真实长度，不把部分读当作完整成功。
        const BOOL ok = ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), output, bytes, &copied);
        const DWORD readError = ok ? ERROR_SUCCESS : GetLastError(); // 先冻结系统返回，不被计量覆盖。
        if (receipt) receipt->transferredBytes += copied;
        if (actual)
            *actual = copied;
        return ok && copied == bytes ? true : Fail(ok ? ERROR_PARTIAL_COPY : readError);
    }

    // PE数据必须来自同一映像分配的已提交页；跨区时逐段确认，所有字节仍经统一预算。
    bool ImageBytes(DWORD64 base, DWORD64 rva, void* output, SIZE_T bytes)
    {
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
        diagnosticAccess = "ImageBytes"; diagnosticAddress = base + rva; diagnosticBytes = bytes; diagnosticRegionKnown = false;
#endif
        if (rva > UINTPTR_MAX - base || bytes > UINTPTR_MAX - (base + rva))
            return Fail(ERROR_INVALID_ADDRESS);
        DWORD64 cursor = base + rva; // 当前待验证目标地址。
        const DWORD64 end = cursor + bytes; // 已检查溢出的半开终点。
        while (cursor < end)
        {
            if (!Check()) return false; // 同一PE也可能跨多个页区，循环受同一取消/时间预算约束。
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
            diagnosticAddress = cursor; diagnosticBytes = end - cursor; diagnosticRegionKnown = false;
#endif
            MEMORY_BASIC_INFORMATION region{}; // 此段必须仍属于目标同一MEM_IMAGE分配。
            if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(cursor), &region, sizeof(region)) != sizeof(region))
                return Fail(GetLastError());
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
            diagnosticRegion = region; diagnosticRegionKnown = true;
#endif
            const auto regionBase = reinterpret_cast<DWORD64>(region.BaseAddress); // 回读区域起点。
            if (region.State != MEM_COMMIT || region.Type != MEM_IMAGE ||
                reinterpret_cast<DWORD64>(region.AllocationBase) != base || (region.Protect & (PAGE_GUARD | PAGE_NOACCESS)) ||
                !region.RegionSize || region.RegionSize > UINTPTR_MAX - regionBase ||
                regionBase + region.RegionSize <= cursor)
                return Fail(ERROR_INVALID_ADDRESS);
            cursor = (std::min)(end, regionBase + region.RegionSize);
        }
        return ReadBytes(base + rva, output, bytes);
    }

    // RVA范围检查不相加，避免伪造的PE目录发生整数溢出。
    bool Range(const Image& image, DWORD64 rva, SIZE_T bytes)
    {
        return rva <= image.size && bytes <= image.size - rva ? true : Fail(ERROR_BAD_EXE_FORMAT);
    }

    // 输入当前PC，输出目标MEM_IMAGE的已核验PE；JIT/私有内存不能冒充无pdata的叶函数。
    Image* Module(DWORD64 address)
    {
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
        diagnosticAccess = "Module"; diagnosticAddress = address; diagnosticBytes = 0; diagnosticRegionKnown = false;
#endif
        if (!Check()) return nullptr;
        MEMORY_BASIC_INFORMATION region{}; // PC所在区域，不能由地址附近的另一模块代替。
        if (error || address > UINTPTR_MAX ||
            VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &region, sizeof(region)) != sizeof(region))
            return NoImage(ERROR_INVALID_ADDRESS);
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
        diagnosticRegion = region; diagnosticRegionKnown = true;
#endif
        if (region.State != MEM_COMMIT || region.Type != MEM_IMAGE || !region.AllocationBase ||
            (region.Protect & PAGE_GUARD))
            return NoImage(ERROR_NOT_SUPPORTED);
        const auto base = reinterpret_cast<DWORD64>(region.AllocationBase); // 当前真实映像分配起点。
        auto found = images.find(base); // 缓存只存在于同一冻结事件内。
        if (found == images.end())
        {
            IMAGE_DOS_HEADER dos{}; // 原映像DOS头，只经ReadProcessMemory读。
            IMAGE_NT_HEADERS64 nt{}; // 本模块只解释AMD64 PE32+展开元数据。
            if (!ImageBytes(base, 0, &dos, sizeof(dos)))
                return nullptr;
            if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < static_cast<LONG>(sizeof(dos)))
                return NoImage(ERROR_BAD_EXE_FORMAT);
            const auto ntRva = static_cast<DWORD>(dos.e_lfanew); // 已排除负值的PE头RVA。
            if (x86)
            {
                IMAGE_NT_HEADERS32 pe{}; // 32位结构按其真实长度读取，不强转64位可选头。
                if (!ImageBytes(base, ntRva, &pe, sizeof(pe)))
                    return nullptr;
                Image image{base, pe.OptionalHeader.SizeOfImage, {}, {}}; // 仅当前PE32的派生范围。
                if (base > UINT32_MAX || pe.Signature != IMAGE_NT_SIGNATURE ||
                    pe.FileHeader.Machine != IMAGE_FILE_MACHINE_I386 ||
                    pe.FileHeader.SizeOfOptionalHeader != sizeof(IMAGE_OPTIONAL_HEADER32) ||
                    pe.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC || !image.size ||
                    image.size > (std::uint64_t{1} << 32) - base || !Range(image, ntRva, sizeof(pe)) ||
                    pe.OptionalHeader.SizeOfHeaders > image.size ||
                    pe.OptionalHeader.SizeOfHeaders < DWORD64(ntRva) + sizeof(pe) ||
                    pe.OptionalHeader.NumberOfRvaAndSizes > IMAGE_NUMBEROF_DIRECTORY_ENTRIES)
                    return NoImage(ERROR_BAD_EXE_FORMAT);
                if (pe.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_DEBUG)
                    image.debug = pe.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
                if ((!image.debug.VirtualAddress != !image.debug.Size) ||
                    image.debug.Size % sizeof(IMAGE_DEBUG_DIRECTORY) ||
                    !Range(image, image.debug.VirtualAddress, image.debug.Size))
                    return NoImage(ERROR_BAD_EXE_FORMAT);
                found = images.emplace(base, image).first;
                return address - base < image.size ? &found->second : NoImage(ERROR_INVALID_ADDRESS);
            }
            if (!ImageBytes(base, ntRva, &nt, sizeof(nt)))
                return nullptr;
            Image image{base, nt.OptionalHeader.SizeOfImage, {}}; // 尚未发布的本地头结果。
            if (nt.Signature != IMAGE_NT_SIGNATURE || nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
                nt.FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64) ||
                nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC || !image.size ||
                image.size > UINTPTR_MAX - base || !Range(image, ntRva, sizeof(nt)) ||
                nt.OptionalHeader.SizeOfHeaders > image.size ||
                nt.OptionalHeader.SizeOfHeaders < ntRva + sizeof(nt) ||
                nt.OptionalHeader.NumberOfRvaAndSizes > IMAGE_NUMBEROF_DIRECTORY_ENTRIES)
                return NoImage(ERROR_BAD_EXE_FORMAT);
            if (nt.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION)
                image.exception = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
            if ((!image.exception.VirtualAddress != !image.exception.Size) ||
                image.exception.VirtualAddress % alignof(DWORD) || image.exception.Size % sizeof(RUNTIME_FUNCTION) ||
                !Range(image, image.exception.VirtualAddress, image.exception.Size))
                return NoImage(ERROR_BAD_EXE_FORMAT);
            found = images.emplace(base, std::move(image)).first;
        }
        if (address < base || address - base >= found->second.size)
            return NoImage(ERROR_INVALID_ADDRESS);
        return &found->second;
    }

    // 原停点及caller展开资格来自目标实际可执行映像页；Module也供元数据读取，不能在其中全局限可执行。
    Image* Code(DWORD64 address)
    {
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
        diagnosticAccess = "Code"; diagnosticAddress = address; diagnosticBytes = 0; diagnosticRegionKnown = false;
#endif
        if (!Check()) return nullptr;
        MEMORY_BASIC_INFORMATION region{};
        const DWORD64 limit = x86 ? 0x100000000ULL : 0x0000800000000000ULL;
        if (!address || address >= limit)
            return NoImage(ERROR_INVALID_ADDRESS);
        if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &region, sizeof(region)) != sizeof(region))
            return NoImage(GetLastError()); // 保存实际查询失败，不能补成已知非执行页。
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
        diagnosticRegion = region; diagnosticRegionKnown = true;
#endif
        if (region.State != MEM_COMMIT || region.Type != MEM_IMAGE ||
            !region.AllocationBase ||
            (region.Protect & (PAGE_GUARD | PAGE_NOACCESS)) ||
            !(region.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)))
            return NoImage(ERROR_NOT_SUPPORTED);
        return Module(address);
    }

    // 输入I386 PC，返回目标PE32映像中覆盖该PC的FPO项；缺资料立即停止，不启用EBP猜测。
    FPO_DATA* LookupX86(DWORD64 address, bool* tableMiss = nullptr)
    {
        const auto cached = fpo.find(address); // 已读取的本地稳定项不重复消耗预算。
        if (cached != fpo.end())
            return &cached->second;
        auto* image = Code(address); // 私有/JIT或不可执行地址不能冒充PE32调用位置。
        if (!image)
            return nullptr;
        const auto rva = address - image->base; // 目标模块内PC偏移。
        std::optional<FPO_DATA> match; // 各FPO目录的实际查找结束后才发布，避免重复目录择一。
        for (DWORD offset = 0; offset < image->debug.Size; offset += sizeof(IMAGE_DEBUG_DIRECTORY))
        {
            IMAGE_DEBUG_DIRECTORY directory{}; // 映像调试目录项，不使用磁盘PointerToRawData。
            if (!ImageBytes(image->base, image->debug.VirtualAddress + offset, &directory, sizeof(directory)))
                return nullptr;
            if (directory.Type != IMAGE_DEBUG_TYPE_FPO)
                continue;
            if (!directory.AddressOfRawData || directory.SizeOfData % sizeof(FPO_DATA) ||
                !Range(*image, directory.AddressOfRawData, directory.SizeOfData))
            {
                Fail(ERROR_BAD_EXE_FORMAT);
                return nullptr;
            }
            DWORD64 lower = 0, upper = directory.SizeOfData / sizeof(FPO_DATA);
            DWORD rangeBegin = 0, rangeEnd = image->size; // 与AMD64一样核对二分路径的排序边界。
            while (lower < upper)
            {
                const auto index = lower + (upper - lower) / 2;
                FPO_DATA entry{}; // 只读实际查找项，大型系统FPO表不整表复制或逐帧重扫。
                if (!ImageBytes(image->base, DWORD64(directory.AddressOfRawData) + index * sizeof(FPO_DATA), &entry, sizeof(entry)))
                    return nullptr;
                if (!entry.cbProcSize || entry.ulOffStart < rangeBegin || entry.ulOffStart >= rangeEnd || entry.reserved ||
                    entry.cbProcSize > rangeEnd - entry.ulOffStart || entry.cbProlog > entry.cbProcSize)
                {
                    Fail(ERROR_BAD_EXE_FORMAT);
                    return nullptr;
                }
                if (rva < entry.ulOffStart)
                {
                    upper = index;
                    rangeEnd = entry.ulOffStart;
                }
                else if (rva - entry.ulOffStart >= entry.cbProcSize)
                {
                    lower = index + 1;
                    rangeBegin = entry.ulOffStart + entry.cbProcSize;
                }
                else
                {
                    if (match)
                    {
                        Fail(ERROR_BAD_EXE_FORMAT);
                        return nullptr;
                    }
                    match = entry;
                    break;
                }
            }
        }
        if (match)
            return &fpo.emplace(address, *match).first->second;
        return LookupPdb(*image, address, tableMiss); // 精确本地PDB仍缺表即partial；缺表不等于FRAME_NONFPO。
    }

    // 二分未命中后逐条验证全表排序及无覆盖，不能让缺页或坏表冒充叶函数。
    bool Absent(const Image& image, DWORD64 pc)
    {
        if (image.exception.Size > ReadBudget - used)
            return Fail(ERROR_NOT_ENOUGH_QUOTA);
        DWORD previousEnd = 0; // 全表验证不重叠且升序，防止损坏表的二分结果被当作缺条目。
        for (DWORD64 offset = 0; offset < image.exception.Size; offset += sizeof(RUNTIME_FUNCTION)) // 当前目录内条目偏移。
        {
            RUNTIME_FUNCTION entry{}; // 当前真实pdata条目，不复制整张表或创建固定容量缓存。
            if (!ImageBytes(image.base, image.exception.VirtualAddress + offset, &entry, sizeof(entry)))
                return false;
            if (entry.BeginAddress < previousEnd || entry.BeginAddress >= entry.EndAddress || entry.EndAddress > image.size ||
                !entry.UnwindData || entry.UnwindData % alignof(DWORD) || !Range(image, entry.UnwindData, 4) ||
                (pc >= entry.BeginAddress && pc < entry.EndAddress))
                return Fail(ERROR_BAD_EXE_FORMAT);
            previousEnd = entry.EndAddress;
        }
        return true;
    }

    // 验证当前函数的xdata及链式元数据确实可读；真正寄存器展开仍交给StackWalk64。
    bool Unwind(const Image& image, RUNTIME_FUNCTION entry)
    {
        std::set<DWORD> seen; // 本链已访问的xdata RVA，阻止损坏链循环。
        for (;;)
        {
            if (!Check()) return false; // 链式xdata也必须让出取消与时间预算。
            if (!seen.insert(entry.UnwindData).second)
                return Fail(ERROR_BAD_EXE_FORMAT);
            std::array<BYTE, 528> data{}; // 4字节头+最多256个编码槽+12字节链，容量来自CountOfCodes的字节表示。
            if (!Range(image, entry.UnwindData, 4) || !ImageBytes(image.base, entry.UnwindData, data.data(), 4))
                return false;
            const BYTE version = data[0] & 7; // 已映射UNWIND_INFO的版本。
            const BYTE flags = data[0] >> 3; // 异常/终止处理或链式标志。
            if ((version != 1 && version != 2) || (flags & ~7) || ((flags & 4) && (flags & 3)))
                return Fail(ERROR_NOT_SUPPORTED);
            const SIZE_T tail = 4 + ((static_cast<SIZE_T>(data[2]) + 1) & ~SIZE_T{1}) * 2; // 编码槽按DWORD对齐后的尾部。
            const SIZE_T bytes = tail + ((flags & 4) ? sizeof(entry) : (flags & 3) ? sizeof(DWORD) : 0); // 本次结构的真实必读长度。
            if (!Range(image, entry.UnwindData, bytes) || !ImageBytes(image.base, entry.UnwindData, data.data(), bytes))
                return false;
            if (!(flags & 4))
                return true; // 必需处理器槽已读，StackWalk64只展开寄存器，不执行语言处理器。
            std::memcpy(&entry, data.data() + tail, sizeof(entry)); // 本链下一真实RUNTIME_FUNCTION。
            if (entry.BeginAddress >= entry.EndAddress || entry.EndAddress > image.size ||
                !entry.UnwindData || entry.UnwindData % alignof(DWORD))
                return Fail(ERROR_BAD_EXE_FORMAT);
        }
    }

    // 返回本地pdata条目指针；只有已确认PE及完整有序表内无此PC才返回无错误的nullptr。
    RUNTIME_FUNCTION* Lookup(DWORD64 address)
    {
        auto* image = Code(address); // 映像内数据页不能因没有pdata而获得AMD64叶函数展开资格。
        if (!image)
            return nullptr;
        const auto rva = address - image->base; // Module已验证PC位于SizeOfImage内。
        if (leaves.contains(address))
            return nullptr;
        auto cached = functions.find(address); // DbgHelp重复查询同一PC不重复消耗元数据读取。
        if (cached != functions.end())
            return &cached->second;
        DWORD64 lower = 0, upper = image->exception.Size / sizeof(RUNTIME_FUNCTION); // 目录内合法条目索引半开区间。
        DWORD rangeBegin = 0, rangeEnd = image->size; // 二分路径的合法排序边界，矛盾不降级为叶函数。
        while (lower < upper)
        {
            const auto index = lower + (upper - lower) / 2; // 防溢出的中间索引。
            const auto entryRva = image->exception.VirtualAddress + index * sizeof(RUNTIME_FUNCTION); // 真实pdata RVA。
            RUNTIME_FUNCTION entry{}; // 当前中间条目仅从目标内存读取。
            if (!Range(*image, entryRva, sizeof(entry)) || !ImageBytes(image->base, entryRva, &entry, sizeof(entry)))
                return nullptr;
            if (entry.BeginAddress < rangeBegin || entry.BeginAddress >= entry.EndAddress || entry.EndAddress > rangeEnd ||
                !entry.UnwindData || entry.UnwindData % alignof(DWORD) || !Range(*image, entry.UnwindData, 4))
            {
                Fail(ERROR_BAD_EXE_FORMAT);
                return nullptr;
            }
            if (rva < entry.BeginAddress)
            {
                upper = index;
                rangeEnd = entry.BeginAddress;
            }
            else if (rva >= entry.EndAddress)
            {
                lower = index + 1;
                rangeBegin = entry.EndAddress;
            }
            else
            {
                if (!Unwind(*image, entry))
                    return nullptr;
                return &functions.emplace(address, entry).first->second; // 只缓存xdata核验通过的真实条目。
            }
        }
        if (Absent(*image, rva)) // 仅缓存完整确认的叶函数；任何失败均保留首错。
            leaves.insert(address);
        return nullptr;
    }

    // StackWalk64四种回调全部自给；读取严格返回实际字节，任何首错均粘滞至本次结束。
    // 输入DbgHelp实际请求，只允许当前PE元数据/代码或原TEB范围中的同一已提交私有栈。
    bool CallbackBytes(DWORD64 address, void* output, DWORD bytes, SIZE_T& actual)
    {
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
        diagnosticAccess = "CallbackBytes"; diagnosticAddress = address; diagnosticBytes = bytes; diagnosticRegionKnown = false;
#endif
        actual = 0;
        if (!Check()) return false;
        // 已读零返回槽的同次StackWalk可请求null；报告实际失败及0字节，不补零数据。
        if (x86 && x86ZeroReturnKnown && !address && bytes && output) return false;
        const DWORD64 addressLimit = x86 ? 0x100000000ULL : 0x0000800000000000ULL; // 当前目标的真实地址宽度。
        if (!bytes || address >= addressLimit || bytes > addressLimit - address)
            return Fail(ERROR_INVALID_ADDRESS);
        MEMORY_BASIC_INFORMATION region{}; // 首区用于区分已映射PE与本线程栈，不扫描寻址。
        if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &region, sizeof(region)) != sizeof(region))
            return Fail(GetLastError());
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
        diagnosticRegion = region; diagnosticRegionKnown = true;
#endif
        if (region.Type == MEM_IMAGE)
        {
            const auto* image = Module(address); // 所有后续页仍由ImageBytes核同一分配及范围。
            if (!image || !Range(*image, address - image->base, bytes) ||
                !ImageBytes(image->base, address - image->base, output, bytes)) return false;
            actual = bytes;
            return true;
        }
        if (!receipt || !receipt->stackLower || !receipt->stackUpper ||
            address < *receipt->stackLower || address >= *receipt->stackUpper ||
            bytes > *receipt->stackUpper - address) return Fail(ERROR_INVALID_ADDRESS);
        if (x86 && (address < x86FrameLower || address >= x86FrameUpper || bytes > x86FrameUpper - address))
            return Fail(ERROR_NOT_SUPPORTED); // 任何查找其它候选返回槽的请求都停止，不返回扫描字节。
        const DWORD64 end = address + bytes; // 已通过上界减法核验，无地址回绕。
        for (DWORD64 cursor = address; cursor < end;)
        {
            if (!Check()) return false;
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
            diagnosticAddress = cursor; diagnosticBytes = end - cursor; diagnosticRegionKnown = false;
#endif
            if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(cursor), &region, sizeof(region)) != sizeof(region))
                return Fail(GetLastError());
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
            diagnosticRegion = region; diagnosticRegionKnown = true;
#endif
            const auto base = reinterpret_cast<DWORD64>(region.BaseAddress); // 本段实际页区起点。
            if (region.State != MEM_COMMIT || region.Type != MEM_PRIVATE ||
                reinterpret_cast<DWORD64>(region.AllocationBase) != stackAllocation ||
                (region.Protect & (PAGE_GUARD | PAGE_NOACCESS)) || base > cursor || !region.RegionSize ||
                region.RegionSize > UINTPTR_MAX - base || base + region.RegionSize <= cursor)
                return Fail(ERROR_INVALID_ADDRESS);
            cursor = (std::min)(end, base + region.RegionSize);
        }
        return ReadBytes(address, output, bytes, &actual);
    }
    static BOOL CALLBACK Read(HANDLE handle, DWORD64 address, PVOID output, DWORD bytes, LPDWORD read)
    {
        if (read)
            *read = 0;
        if (!current)
            return FALSE;
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
        current->diagnosticCallback = "Read"; current->diagnosticCallbackAddress = address; current->diagnosticCallbackBytes = bytes;
#endif
        if (handle != current->process)
            return current->Fail(ERROR_INVALID_HANDLE);
        SIZE_T actual = 0; // 本次真实复制量，不从请求长度补值。
        const bool ok = current->CallbackBytes(address, output, bytes, actual);
        if (read)
            *read = static_cast<DWORD>(actual);
        return ok ? TRUE : FALSE;
    }

    // 输入本次进程及PC，输出本地稳定RUNTIME_FUNCTION；资源异常不能穿越DbgHelp回调边界。
    static PVOID CALLBACK FunctionTable(HANDLE handle, DWORD64 address)
    {
        if (!current || current->error)
            return nullptr;
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
        current->diagnosticCallback = "FunctionTable"; current->diagnosticCallbackAddress = address; current->diagnosticCallbackBytes = 0;
#endif
        if (handle != current->process)
        {
            current->Fail(ERROR_INVALID_HANDLE);
            return nullptr;
        }
        if (!current->Check()) return nullptr;
        // DbgHelp在零返回时查询return-PC-1及无地址0，前者为完整64位UINT64_MAX。
        // 仅此已知终止窗口的两种函数表查询返回空；不认证PC、不读取地址、不清除其它首错。
        if (current->x86 && current->x86ZeroReturnKnown && (!address || address == ~DWORD64{0})) return nullptr;
        if (current->x86 && current->x86FunctionBytes && current->x86CallerReturn && *current->x86CallerReturn &&
            !(address >= current->x86FunctionStart && address - current->x86FunctionStart < current->x86FunctionBytes) &&
            (address == *current->x86CallerReturn || address == DWORD64(*current->x86CallerReturn) - 1))
            return nullptr; // 下一caller的表留到下一轮；当前FPO/精确槽校验不以预取成功为前提。
        try
        {
            return current->x86 ? static_cast<PVOID>(current->LookupX86(address)) :
                static_cast<PVOID>(current->Lookup(address));
        }
        catch (const std::exception&)
        {
            current->Fail(ERROR_NOT_ENOUGH_MEMORY); // 本路径容器只可能因分配或长度失败抛标准异常。
        }
        return nullptr;
    }

    // 输入PC，输出VirtualQueryEx确认的映像基址；不调用SymGetModuleBase或模块文件加载。
    static DWORD64 CALLBACK ModuleBase(HANDLE handle, DWORD64 address)
    {
        if (!current || current->error)
            return 0;
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
        current->diagnosticCallback = "ModuleBase"; current->diagnosticCallbackAddress = address; current->diagnosticCallbackBytes = 0;
#endif
        if (handle != current->process)
        {
            current->Fail(ERROR_INVALID_HANDLE);
            return 0;
        }
        if (!current->Check()) return 0;
        if (current->x86 && current->x86ZeroReturnKnown && !address) return 0;
        try
        {
            const auto* image = current->Module(address); // 与函数表使用同一事件映像缓存。
            return image ? image->base : 0;
        }
        catch (const std::exception&)
        {
            current->Fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        return 0;
    }

    // AMD64只接受平坦地址；不让默认16位地址翻译路径触及其它会话或采集源。
    static DWORD64 CALLBACK Translate(HANDLE handle, HANDLE threadHandle, LPADDRESS64 address)
    {
        if (!current)
            return 0;
#if defined(KSWORD_WOW64_PDB_METADATA_DIAGNOSTIC)
        current->diagnosticCallback = "Translate"; current->diagnosticCallbackAddress = address ? address->Offset : 0;
        current->diagnosticCallbackBytes = 0;
#endif
        if (handle != current->process || threadHandle != current->thread || !address || address->Mode != AddrModeFlat)
        {
            current->Fail(ERROR_NOT_SUPPORTED);
            return 0;
        }
        return address->Offset;
    }
};
thread_local MemoryWalk* MemoryWalk::current = nullptr;

// A single queried region must contain these exact bytes. The narrow helper
// contract does not need cross-region assembly or any search for a return slot.
bool ProbeRegion(MemoryWalk& walk, DWORD64 address, SIZE_T bytes, DWORD64 imageBytes,
    NativeWow64ProbeMapping& mapping)
{
    if (!walk.Check()) return false;
    MEMORY_BASIC_INFORMATION region{};
    if (VirtualQueryEx(walk.process, reinterpret_cast<LPCVOID>(address), &region, sizeof(region)) != sizeof(region))
        return walk.Fail(GetLastError());
    mapping = {reinterpret_cast<DWORD64>(region.AllocationBase), imageBytes,
        reinterpret_cast<DWORD64>(region.BaseAddress), region.RegionSize,
        region.State, region.Type, region.Protect};
    return NativeWow64ProbeMappingValid(mapping, address, bytes, imageBytes != 0);
}

// Try only the initial overflow context, before FPO lookup can record a failure.
// A byte/register mismatch leaves the original metadata route intact. Actual
// read/query/budget failures stay sticky; no metadata failure is ever cleared.
bool CaptureWow64StackProbe(MemoryWalk& walk, const WOW64_CONTEXT& context,
    const NativePendingEvent& observed, NativeWow64StackProbe& proof)
{
    if (observed.exceptionCode != EXCEPTION_STACK_OVERFLOW || observed.exceptionAddress != context.Eip ||
        context.Eip < NativeWow64ProbeTestOffset ||
        !NativeWow64ProbeRegistersValid(context.Esp, context.Eax, context.Ecx)) return false;
    const auto* image = walk.Code(context.Eip);
    if (!image) return false;
    proof.helperAddress = context.Eip - NativeWow64ProbeTestOffset;
    if (proof.helperAddress < image->base || proof.helperAddress - image->base >= image->size ||
        proof.helperCode.size() > image->size - (proof.helperAddress - image->base)) return false;
    if (!ProbeRegion(walk, proof.helperAddress, proof.helperCode.size(), image->size, proof.helperMapping) ||
        proof.helperMapping.allocationBase != image->base) return false;
    if (!walk.ImageBytes(image->base, proof.helperAddress - image->base, proof.helperCode.data(), proof.helperCode.size()))
        return false;
    if (proof.helperCode != NativeWow64ProbeCode) return false;
    // The recognized stage has executed PUSH ECX but has not relocated ESP or
    // the return address. Undo that push and the CALL only, not normal completion.
    proof.stackAddress = context.Esp;
    if (!ProbeRegion(walk, proof.stackAddress, proof.stackBytes.size(), 0, proof.stackMapping))
        return walk.error ? false : walk.Fail(ERROR_NOT_SUPPORTED);
    walk.x86FrameLower = context.Esp;
    walk.x86FrameUpper = DWORD64(context.Esp) + proof.stackBytes.size();
    SIZE_T copied = 0;
    if (!walk.CallbackBytes(context.Esp, proof.stackBytes.data(), static_cast<DWORD>(proof.stackBytes.size()), copied))
        return false;
    const DWORD caller = NativeWow64ProbeDword(proof.stackBytes.data() + 4);
    if (caller < proof.callCode.size()) return walk.Fail(ERROR_NOT_SUPPORTED);
    proof.callAddress = caller - proof.callCode.size();
    const auto* callerImage = walk.Code(caller);
    if (!callerImage) return false;
    if (!ProbeRegion(walk, caller, 1, callerImage->size, proof.returnMapping) ||
        proof.returnMapping.allocationBase != callerImage->base)
        return walk.error ? false : walk.Fail(ERROR_NOT_SUPPORTED);
    if (!ProbeRegion(walk, proof.callAddress, proof.callCode.size(), callerImage->size, proof.callMapping) ||
        proof.callMapping.allocationBase != callerImage->base)
        return walk.error ? false : walk.Fail(ERROR_NOT_SUPPORTED);
    if (!walk.ImageBytes(callerImage->base, proof.callAddress - callerImage->base,
        proof.callCode.data(), proof.callCode.size())) return false;
    if (!walk.receipt || !walk.receipt->stackLower || !walk.receipt->stackUpper ||
        !NativeWow64StackProbeValid(proof, context.Eip, context.Esp, context.Eax, context.Ecx,
            *walk.receipt->stackLower, *walk.receipt->stackUpper, walk.stackAllocation))
        return walk.Fail(ERROR_NOT_SUPPORTED);
    return walk.Check();
}

// Only the first caller of the original probe can use this partial-prolog
// contract. Its EBP record was established by the exact observed prefix before
// the interrupted helper CALL; no later prolog instruction is assumed to run.
bool CaptureWow64ProbeProlog(MemoryWalk& walk, const WOW64_CONTEXT& working,
    const FPO_DATA& metadata, const Image& image, const NativeWow64StackProbe& probe,
    DWORD64 originalTarget, NativeWow64ProbeProlog& proof, std::array<DWORD, 2>& frame)
{
    const DWORD64 function = image.base + metadata.ulOffStart;
    if (metadata.fHasSEH || metadata.cbFrame != FRAME_NONFPO ||
        metadata.cbProlog <= proof.prefixCode.size() || working.Eip != function + proof.prefixCode.size() ||
        working.Ebp != working.Esp || probe.callAddress != function + 8) return false;
    if (!ProbeRegion(walk, function, proof.prefixCode.size(), image.size, proof.codeMapping) ||
        proof.codeMapping.allocationBase != image.base) return false;
    if (!walk.ImageBytes(image.base, metadata.ulOffStart, proof.prefixCode.data(), proof.prefixCode.size())) return false;
    if (proof.prefixCode[0] != 0x55 || proof.prefixCode[1] != 0x8b || proof.prefixCode[2] != 0xec ||
        proof.prefixCode[3] != 0xb8) return false;
    for (std::size_t i = 0; i < probe.callCode.size(); ++i)
        if (proof.prefixCode[8 + i] != probe.callCode[i]) return false;
    static_assert(sizeof(metadata) == 16); // Real I386 FPO_DATA layout, never a synthesized entry.
    std::memcpy(proof.metadata.data(), &metadata, sizeof(metadata));
    if (!ProbeRegion(walk, working.Ebp, proof.frameBytes.size(), 0, proof.stackMapping))
        return walk.error ? false : walk.Fail(ERROR_NOT_SUPPORTED);
    walk.x86FrameLower = working.Ebp;
    walk.x86FrameUpper = DWORD64(working.Ebp) + proof.frameBytes.size();
    SIZE_T copied = 0;
    if (!walk.CallbackBytes(working.Ebp, proof.frameBytes.data(), static_cast<DWORD>(proof.frameBytes.size()), copied))
        return false;
    frame = {NativeWow64ProbeDword(proof.frameBytes.data()), NativeWow64ProbeDword(proof.frameBytes.data() + 4)};
    if (!frame[1]) return walk.Fail(ERROR_NOT_SUPPORTED); // This path does not invent a zero-return terminal.
    const auto* callerImage = walk.Code(frame[1]);
    if (!callerImage) return false;
    if (!ProbeRegion(walk, frame[1], 1, callerImage->size, proof.returnMapping) ||
        proof.returnMapping.allocationBase != callerImage->base)
        return walk.error ? false : walk.Fail(ERROR_NOT_SUPPORTED);
    if (!walk.receipt || !walk.receipt->stackLower || !walk.receipt->stackUpper ||
        !NativeWow64ProbePrologValid(probe, proof, function, metadata.cbProcSize, metadata.cbProlog,
            working.Ebp, frame[0], frame[1], originalTarget,
            *walk.receipt->stackLower, *walk.receipt->stackUpper, walk.stackAllocation))
        return walk.Fail(ERROR_NOT_SUPPORTED);
    return walk.Check();
}
#endif
} // namespace

#if defined(_M_X64)
// 输入原事件强线程及原生上下文，输出已确认WOW64寄存器和TEB32；不读固定TEB64偏移。
bool CaptureWow64Exception(HANDLE process, HANDLE thread, const CONTEXT& nativeContext,
    WOW64_CONTEXT& wow64, NativePendingEvent& observed)
{
    auto& capture = *observed.exceptionCapture; // owner已为本事件建立的新修订记录。
    wow64 = {};
    wow64.ContextFlags = WOW64_CONTEXT_CONTROL | WOW64_CONTEXT_INTEGER | WOW64_CONTEXT_SEGMENTS | WOW64_CONTEXT_DEBUG_REGISTERS;
    if (!Wow64GetThreadContext(thread, &wow64))
    {
        observed.exceptionContextError = GetLastError();
        return false;
    }
    // x64调试器可能停在WOW64原生转换层；两份本事件控制上下文不一致时不采用休眠的x86现场。
    const bool sameControl = nativeContext.Rip == wow64.Eip && nativeContext.Rsp == wow64.Esp &&
        nativeContext.SegCs == wow64.SegCs; // 实际兼容模式上下文一致的直接证据。
    bool sameFault32 = false; // 原生上下文位于WOW64分发层时，另核原异常的PE32指令位置。
    if (!sameControl && observed.exceptionAddress == wow64.Eip)
    {
        try
        {
            MemoryWalk walk{process, thread}; // 同一冻结事件只读PE32映像头，不查询后来的现场。
            walk.x86 = true;
            sameFault32 = walk.Module(wow64.Eip) != nullptr;
        }
        catch (const std::exception&)
        {
            observed.exceptionContextError = ERROR_NOT_ENOUGH_MEMORY;
            return false;
        }
    }
    if ((!sameControl && !sameFault32) || !wow64.Eip || !wow64.Esp || !wow64.SegCs ||
        wow64.SegCs > UINT16_MAX || !wow64.SegFs || wow64.SegFs > UINT16_MAX)
    {
        observed.exceptionContextError = ERROR_NOT_SUPPORTED;
        return false;
    }
    capture.contextMachine = IMAGE_FILE_MACHINE_I386;
    capture.pointerBytes = 4;
    capture.gpr = {wow64.Eax, wow64.Ecx, wow64.Edx, wow64.Ebx, wow64.Esp, wow64.Ebp, wow64.Esi, wow64.Edi};
    capture.ip = wow64.Eip;
    capture.flags = wow64.EFlags;
    capture.cs = wow64.SegCs;
    capture.fs = wow64.SegFs;
    capture.modeProof = sameControl ? 1u : 2u;
    observed.exceptionThreadInstructionPointer = wow64.Eip;
    observed.exceptionThreadStackPointer = wow64.Esp;
    observed.exceptionDebugContext = NativeExceptionDebugContext{wow64.EFlags,
        wow64.Dr0, wow64.Dr1, wow64.Dr2, wow64.Dr3, wow64.Dr6, wow64.Dr7};
    observed.exceptionStackBoundsAttempted = true;
    WOW64_LDT_ENTRY selector{}; // FS描述符来自同一真实线程，不使用进程级猜测。
    if (!Wow64GetThreadSelectorEntry(thread, wow64.SegFs, &selector))
    {
        observed.exceptionStackBoundsError = GetLastError();
        return true; // 寄存器已知与TEB读取失败分别保真。
    }
    const std::uint32_t teb = selector.BaseLow | (std::uint32_t(selector.HighWord.Bytes.BaseMid) << 16) |
        (std::uint32_t(selector.HighWord.Bytes.BaseHi) << 24); // 描述符真实32位基址。
    if (!teb)
    {
        observed.exceptionStackBoundsError = ERROR_INVALID_ADDRESS;
        return true;
    }
    capture.teb = teb;
    struct Tib32 {
        std::uint32_t exceptionList, stackBase, stackLimit, subsystem, fiber, arbitrary, self;
    } tib{}; // NT_TIB32七个32位字段，禁止按宿主指针宽度读取。
    static_assert(sizeof(Tib32) == 28);
    MEMORY_BASIC_INFORMATION tebRegion{}; // TEB必须实际处于完整可读的已提交私有映射。
    if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(std::uintptr_t(teb)), &tebRegion, sizeof(tebRegion)) != sizeof(tebRegion))
    {
        observed.exceptionStackBoundsError = GetLastError();
        return true;
    }
    const auto tebBase = reinterpret_cast<std::uintptr_t>(tebRegion.BaseAddress);
    if (tebRegion.State != MEM_COMMIT || tebRegion.Type != MEM_PRIVATE ||
        (tebRegion.Protect & (PAGE_GUARD | PAGE_NOACCESS)) || tebBase > teb ||
        teb - tebBase > tebRegion.RegionSize || sizeof(tib) > tebRegion.RegionSize - (teb - tebBase))
    {
        observed.exceptionStackBoundsError = ERROR_INVALID_ADDRESS;
        return true;
    }
    SIZE_T actual = 0; // 精确读取的真实字节数。
    const BOOL read = ReadProcessMemory(process, reinterpret_cast<LPCVOID>(std::uintptr_t(teb)), &tib, sizeof(tib), &actual);
    const DWORD readError = read ? ERROR_SUCCESS : GetLastError(); // 先保存原错误，不被随后诊断覆盖。
    if (!read ||
        actual != sizeof(tib))
    {
        observed.exceptionStackBoundsError = readError;
        if (!observed.exceptionStackBoundsError)
            observed.exceptionStackBoundsError = ERROR_PARTIAL_COPY;
        return true;
    }
    if (tib.self != teb || !tib.stackLimit || tib.stackLimit >= tib.stackBase)
    {
        observed.exceptionStackBoundsError = ERROR_INVALID_DATA;
        return true;
    }
    observed.exceptionStackBase = tib.stackBase;
    observed.exceptionStackLimit = tib.stackLimit;
    MEMORY_BASIC_INFORMATION region{}; // 分配基址独立查询，不冒TEB DeallocationStack。
    if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(std::uintptr_t(tib.stackLimit)), &region, sizeof(region)) != sizeof(region))
        observed.exceptionStackBoundsError = GetLastError();
    else
    {
        const auto allocation = reinterpret_cast<std::uint64_t>(region.AllocationBase);
        MEMORY_BASIC_INFORMATION top{}; // 栈界两端须属于同一真实私有分配；不要求故障SP仍在已提交页。
        if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(std::uintptr_t(tib.stackBase - 1)), &top, sizeof(top)) != sizeof(top))
            observed.exceptionStackBoundsError = GetLastError();
        else if (!allocation || allocation > tib.stackLimit || region.Type != MEM_PRIVATE ||
            region.State == MEM_FREE || top.State == MEM_FREE || top.Type != MEM_PRIVATE ||
            top.AllocationBase != region.AllocationBase)
            observed.exceptionStackBoundsError = ERROR_INVALID_ADDRESS;
        else
            observed.exceptionStackAllocationBase = allocation;
    }
    return true;
}

// 输入原WOW64_CONTEXT及强句柄；仅展开映像FPO明确标为NONFPO且DbgHelp与精确EBP记录一致的帧。
std::shared_ptr<const NativeStopStack> CaptureWow64ExceptionStack(HANDLE process, HANDLE thread,
    const WOW64_CONTEXT& context, const NativeFrozenThread& identity, const NativeEventKey& event,
    const NativePendingEvent& observed, const std::atomic_bool* cancel)
{
    auto result = std::make_shared<NativeStopStack>(); // 与AMD64相同的不可变队列正文拥有关系。
    UnwindClock clock(*result, IMAGE_FILE_MACHINE_I386, observed); // 不借AMD64上下文冒32位调用链。
    result->thread = identity;
    result->event = event;
    try
    {
        if (!context.Eip || !context.Esp || GetThreadId(thread) != identity.tid ||
            GetProcessIdOfThread(thread) != GetProcessId(process) || !identity.creationTime || !event.serial ||
            event.backendInstanceId.empty() || observed.event != event || observed.exceptionContextError ||
            observed.exceptionThreadInstructionPointer != context.Eip || observed.exceptionThreadStackPointer != context.Esp ||
            !observed.exceptionCapture || observed.exceptionCapture->contextMachine != IMAGE_FILE_MACHINE_I386 ||
            observed.exceptionCapture->targetMachine != IMAGE_FILE_MACHINE_I386 ||
            observed.exceptionCapture->pointerBytes != 4 ||
            (observed.exceptionCapture->modeProof != 1 && observed.exceptionCapture->modeProof != 2) ||
            observed.exceptionCapture->ip != context.Eip || observed.exceptionCapture->gpr[4] != context.Esp ||
            observed.exceptionCapture->gpr[5] != context.Ebp ||
            observed.exceptionCapture->gpr[0] != context.Eax || observed.exceptionCapture->gpr[1] != context.Ecx ||
            (context.ContextFlags & (WOW64_CONTEXT_CONTROL | WOW64_CONTEXT_INTEGER)) !=
                (WOW64_CONTEXT_CONTROL | WOW64_CONTEXT_INTEGER))
        {
            result->failed = true;
            result->walkWin32Error = ERROR_INVALID_PARAMETER;
            result->exceptionUnwind->stop = NativeExceptionUnwindStop::InvalidData;
            return result;
        }
        result->frames.push_back({context.Eip, context.Esp}); // 仅原CONTEXT首帧，不解释为已展开调用者。
        result->exceptionUnwind->trustedFrames = 1;
        auto& receipt = *result->exceptionUnwind; // 原writer/分析/strict共用此不可变采样回执。
        auto& proofs = receipt.wow64Frames.emplace(); // 空数组也明确本次尝试过受限WOW64路径。
        if (cancel && cancel->load(std::memory_order_relaxed))
        {
            result->failed = true;
            result->walkWin32Error = ERROR_CANCELLED;
            receipt.stop = NativeExceptionUnwindStop::Cancelled;
            return result;
        }
        const std::unique_lock lock(ks::dbghelp::SerializationMutex(), std::try_to_lock); // 共用原唯一锁，忙则立即partial。
        if (!lock.owns_lock())
        {
            result->failed = true;
            result->walkWin32Error = ERROR_BUSY;
            receipt.stop = NativeExceptionUnwindStop::LockBusy;
            return result;
        }
        MemoryWalk walk{process, thread}; // 同一原进线程，所有FPO/映像和栈读取共用原额度。
        walk.x86 = true;
        walk.receipt = &receipt;
        walk.cancel = cancel;
        if (!receipt.beginQpc || !receipt.qpcFrequency)
            walk.Fail(ERROR_INVALID_TIME);
        if (!receipt.stackLower || !receipt.stackUpper || *receipt.stackLower >= *receipt.stackUpper ||
            *receipt.stackUpper > UINT32_MAX || context.Esp < *receipt.stackLower || context.Esp >= *receipt.stackUpper ||
            observed.exceptionStackBoundsError || !observed.exceptionStackAllocationBase)
            walk.Fail(ERROR_NOT_SUPPORTED);
        if (!walk.error)
            walk.stackAllocation = *observed.exceptionStackAllocationBase; // 每次读取仍核原同一私有分配。
        result->frames.reserve(NativeExceptionUnwindFrames); // 接受边之前预留，防止半发布边与帧计数不一致。
        proofs.reserve(NativeExceptionUnwindFrames);
        struct Binding {
            MemoryWalk* previous = MemoryWalk::current; // 仅本同步调用借TLS回调，退出还原。
            ~Binding() { MemoryWalk::current = previous; }
        } binding;
        MemoryWalk::current = &walk;
        auto working = context; // 只更新本地精确链推导的EIP/ESP/EBP，不使用宿主CONTEXT。
        while (!walk.error)
        {
            auto& step = receipt.step.emplace(); // 最后一次失败与实际终止均沿原step保存。
            step.inputPc = working.Eip;
            step.inputSp = working.Esp;
            if (!walk.Check()) break;
            if (result->frames.size() >= NativeExceptionUnwindFrames)
            {
                step.phase = NativeExceptionUnwindPhase::FrameLimit;
                receipt.stop = NativeExceptionUnwindStop::FrameLimit;
                result->truncated = true;
                break;
            }
            if (result->frames.size() == 1)
            {
                NativeWow64StackProbe probe;
                if (CaptureWow64StackProbe(walk, working, observed, probe))
                {
                    const DWORD caller = NativeWow64ProbeDword(probe.stackBytes.data() + 4);
                    receipt.wow64StackProbe = probe;
                    result->frames.push_back({caller, DWORD64(working.Esp) + 8});
                    receipt.trustedFrames = result->frames.size();
                    working.Eip = caller;
                    working.Esp += 8;
                    working.Ecx = NativeWow64ProbeDword(probe.stackBytes.data());
                    // EBP was untouched by this exact helper. The next iteration
                    // still requires real FPO/NONFPO metadata and DbgHelp agreement.
                    continue;
                }
                if (walk.error) break;
            }
            using Rejection = NativeWow64LookupStop;
            bool tableMiss = false;
            const auto* metadata = walk.LookupX86(working.Eip, &tableMiss);
            const auto* image = metadata ? walk.Module(working.Eip) : nullptr; // 相同目标PE32范围。
            if (!metadata || !image) {
                if (walk.error == ERROR_NOT_SUPPORTED)
                    step.wow64LookupStop = metadata ? Rejection::ModuleUnavailable :
                        tableMiss ? Rejection::PdbTableMiss : Rejection::MetadataUnavailable;
                break;
            }
            // Keep the original admission conditions. A reported SEH flag is
            // decisive even if the same entry also has a special frame type.
            if (metadata->fHasSEH) step.wow64LookupStop = Rejection::Seh;
            else if (metadata->cbFrame != FRAME_NONFPO) step.wow64LookupStop = Rejection::FrameType;
            else if (working.Eip - image->base - metadata->ulOffStart < metadata->cbProlog)
            {
                if (result->frames.size() == 2 && receipt.wow64StackProbe &&
                    !receipt.wow64StackProbe->callerProlog)
                {
                    NativeWow64ProbeProlog prolog;
                    std::array<DWORD, 2> record{};
                    if (CaptureWow64ProbeProlog(walk, working, *metadata, *image, *receipt.wow64StackProbe,
                        observed.exceptionCapture->gpr[1], prolog, record))
                    {
                        NativeWow64UnwindFrame proof{image->base + metadata->ulOffStart, metadata->cbProcSize,
                            metadata->cbProlog, working.Ebp, record[0], record[1]};
                        if (const auto source = walk.pdbFrames.find(working.Eip); source != walk.pdbFrames.end())
                            proof.pdb = source->second;
                        receipt.wow64StackProbe->callerProlog = prolog;
                        proofs.push_back(std::move(proof));
                        result->frames.push_back({record[1], DWORD64(working.Ebp) + 8});
                        receipt.trustedFrames = result->frames.size();
                        working.Eip = record[1];
                        working.Esp = working.Ebp + 8;
                        working.Ebp = record[0];
                        continue;
                    }
                    if (walk.error) break;
                }
                step.wow64LookupStop = Rejection::Prolog;
            }
            else if (!working.Ebp || (working.Ebp & 3) || working.Ebp < working.Esp || working.Ebp > UINT32_MAX - 24)
                step.wow64LookupStop = Rejection::FramePointer;
            if (step.wow64LookupStop)
            {
                walk.Fail(ERROR_NOT_SUPPORTED); // 优化/SEH/序言/未知EBP不以结构相似替代证明。
                break;
            }
            walk.x86FrameLower = working.Ebp;
            walk.x86FrameUpper = (std::min)(DWORD64(working.Ebp) + 24, *receipt.stackUpper);
            std::array<DWORD, 2> record{}; // 精确EBP链双DWORD，不逐槽寻找看似可执行的值。
            SIZE_T copied = 0; // 本次完整回读量仍加入统一requested/transferred计量。
            if (!walk.CallbackBytes(working.Ebp, record.data(), sizeof(record), copied)) break;
            STACKFRAME64 frame{}; // 每步重置，只让DbgHelp核验当前元数据帧，不借内部猜测链状态。
            frame.AddrPC = {working.Eip, 0, AddrModeFlat};
            frame.AddrStack = {working.Esp, 0, AddrModeFlat};
            frame.AddrFrame = {working.Ebp, 0, AddrModeFlat};
            auto checkedContext = working; // DbgHelp可以改本地副本，原异常CONTEXT始终不变。
            step.phase = NativeExceptionUnwindPhase::WalkCall;
            walk.x86ZeroReturnKnown = record[1] == 0;
            walk.x86FunctionStart = image->base + metadata->ulOffStart;
            walk.x86FunctionBytes = metadata->cbProcSize;
            walk.x86CallerReturn = record[1];
            const BOOL advanced = StackWalk64(IMAGE_FILE_MACHINE_I386, process, thread, &frame, &checkedContext,
                MemoryWalk::Read, MemoryWalk::FunctionTable, MemoryWalk::ModuleBase, MemoryWalk::Translate);
            walk.x86ZeroReturnKnown = false;
            walk.x86FunctionStart = walk.x86FunctionBytes = 0;
            walk.x86CallerReturn.reset();
            step.advanced = advanced != FALSE;
            step.pc = frame.AddrPC.Offset;
            step.sp = frame.AddrStack.Offset;
            step.returnPc = frame.AddrReturn.Offset;
            step.flat = frame.AddrPC.Mode == AddrModeFlat && frame.AddrStack.Mode == AddrModeFlat;
            step.returnFlat = frame.AddrReturn.Mode == AddrModeFlat;
            if (walk.error || !advanced) { walk.Fail(ERROR_INVALID_DATA); break; }
            if (!step.flat || !step.returnFlat || step.pc != working.Eip || step.sp != working.Esp ||
                step.returnPc != record[1])
            {
                step.phase = step.flat ? NativeExceptionUnwindPhase::FrameProgress : NativeExceptionUnwindPhase::FrameMode;
                walk.Fail(ERROR_INVALID_DATA); // 只有成功DbgHelp与真实槽逐值一致才能接受边。
                break;
            }
            NativeWow64UnwindFrame proof{image->base + metadata->ulOffStart, metadata->cbProcSize,
                metadata->cbProlog, working.Ebp, record[0], record[1]}; // 本次实际元数据与栈记录。
            if (const auto source = walk.pdbFrames.find(working.Eip); source != walk.pdbFrames.end())
                proof.pdb = source->second;
            if (!record[1])
            {
                proofs.push_back(proof);
                step.phase = NativeExceptionUnwindPhase::ZeroReturn;
                receipt.stop = NativeExceptionUnwindStop::Complete;
                result->complete = true;
                break;
            }
            if (!record[0] || record[0] <= working.Ebp || (record[0] & 3) ||
                record[0] >= *receipt.stackUpper || working.Ebp + 8 >= *receipt.stackUpper)
            {
                walk.Fail(ERROR_NOT_SUPPORTED); // 非零返回但未知下一EBP仅保已得前缀，不能冒自然结束。
                break;
            }
            if (!walk.Code(record[1])) break; // 实际caller PC必须是目标PE32可执行页，不接受JIT/宿主模块。
            proofs.push_back(proof);
            result->frames.push_back({record[1], DWORD64(working.Ebp) + 8}); // 仅记录已交叉核验的精确caller。
            receipt.trustedFrames = result->frames.size();
            working.Eip = record[1];
            working.Esp = working.Ebp + 8;
            working.Ebp = record[0];
        }
        result->failed = walk.error != ERROR_SUCCESS;
        result->walkWin32Error = walk.error;
        result->truncated = result->truncated || receipt.stop == NativeExceptionUnwindStop::ReadBudget ||
            receipt.stop == NativeExceptionUnwindStop::TimeBudget;
    }
    catch (const std::exception&)
    {
        result->failed = true;
        result->complete = false;
        result->walkWin32Error = ERROR_NOT_ENOUGH_MEMORY;
        result->exceptionUnwind->stop = NativeExceptionUnwindStop::ResourceFailure;
    }
    return result;
}
#endif
// 当前事件只捕获一次并返回不可变前缀；调用者保留原句柄/事件冻结责任，模块没有控制副作用。
std::shared_ptr<const NativeStopStack> CaptureNativeExceptionStack(HANDLE process, HANDLE thread,
    const CONTEXT& context, const NativeFrozenThread& identity, const NativeEventKey& event,
    const NativePendingEvent& observed, const std::atomic_bool* cancel)
{
    auto result = std::make_shared<NativeStopStack>(); // 最初结果对象分配失败无法构造带身份回执，允许抛bad_alloc。
#if defined(_M_X64)
    UnwindClock clock(*result, IMAGE_FILE_MACHINE_AMD64, observed);
#else
    UnwindClock clock(*result, 0, observed); // 不支持的宿主架构不强转CONTEXT。
#endif
    try
    {
        result->thread = identity;
        result->event = event;
#if defined(_M_X64)
        const DWORD pid = GetProcessId(process); // 基本句柄关联核验，强实例仍由原owner负责。
        if (!pid || !identity.tid || GetThreadId(thread) != identity.tid || GetProcessIdOfThread(thread) != pid ||
            !identity.creationTime || !event.serial || event.backendInstanceId.empty() || !context.Rip || !context.Rsp ||
            observed.event != event || observed.exceptionContextError ||
            observed.exceptionThreadInstructionPointer != context.Rip || observed.exceptionThreadStackPointer != context.Rsp ||
            (context.ContextFlags & (CONTEXT_CONTROL | CONTEXT_INTEGER)) != (CONTEXT_CONTROL | CONTEXT_INTEGER))
        {
            result->failed = true;
            result->walkWin32Error = ERROR_INVALID_PARAMETER;
            result->exceptionUnwind->stop = NativeExceptionUnwindStop::InvalidData;
            return result;
        }
        result->frames.push_back(NativeStopStackFrame{context.Rip, context.Rsp}); // 仅已核验原CONTEXT首帧。
        result->exceptionUnwind->trustedFrames = 1;
        if (cancel && cancel->load(std::memory_order_relaxed))
        {
            result->failed = true;
            result->walkWin32Error = ERROR_CANCELLED;
            result->exceptionUnwind->stop = NativeExceptionUnwindStop::Cancelled;
            return result;
        }
        const std::unique_lock lock(ks::dbghelp::SerializationMutex(), std::try_to_lock); // 锁忙即partial，不阻塞调试事件。
        if (!lock.owns_lock())
        {
            result->failed = true;
            result->walkWin32Error = ERROR_BUSY;
            result->exceptionUnwind->stop = NativeExceptionUnwindStop::LockBusy;
            return result;
        }
        MemoryWalk walk{process, thread}; // 所有元数据和栈读取使用同一256KiB额度。
        walk.receipt = &*result->exceptionUnwind;
        walk.cancel = cancel;
        if (!walk.receipt->beginQpc || !walk.receipt->qpcFrequency)
        {
            result->failed = true;
            result->walkWin32Error = ERROR_INVALID_TIME;
            walk.receipt->stop = NativeExceptionUnwindStop::ClockUnavailable;
            return result;
        }
        if (!walk.receipt->stackLower || !walk.receipt->stackUpper ||
            *walk.receipt->stackLower >= *walk.receipt->stackUpper ||
            context.Rsp < *walk.receipt->stackLower || context.Rsp >= *walk.receipt->stackUpper ||
            *walk.receipt->stackUpper > 0x0000800000000000ULL)
        {
            result->failed = true;
            result->walkWin32Error = ERROR_NOT_SUPPORTED;
            walk.receipt->stop = NativeExceptionUnwindStop::Unsupported; // 无可信提交边界不跨栈搜返回地址。
            return result;
        }
        MEMORY_BASIC_INFORMATION stackRegion{}; // 当前SP须位于原事件所声明的同一私有栈分配。
        if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(context.Rsp), &stackRegion, sizeof(stackRegion)) != sizeof(stackRegion))
            walk.Fail(GetLastError());
        else if (stackRegion.State != MEM_COMMIT || stackRegion.Type != MEM_PRIVATE ||
            (stackRegion.Protect & (PAGE_GUARD | PAGE_NOACCESS)) || !stackRegion.AllocationBase ||
            (observed.exceptionStackAllocationBase &&
                *observed.exceptionStackAllocationBase != reinterpret_cast<DWORD64>(stackRegion.AllocationBase)))
            walk.Fail(ERROR_INVALID_ADDRESS);
        else
            walk.stackAllocation = reinterpret_cast<DWORD64>(stackRegion.AllocationBase);
        struct Binding {
            MemoryWalk* previous = MemoryWalk::current; // 退出时恢复原线程借用，不留下跨事件TLS引用。
            ~Binding()
            {
                MemoryWalk::current = previous;
            }
        } binding;
        MemoryWalk::current = &walk;
        auto working = context; // DbgHelp只修改本地副本，不改原异常寄存器。
        STACKFRAME64 frame{}; // 初始化微软要求的PC/Frame/Stack三个平坦地址。
        frame.AddrPC = {context.Rip, 0, AddrModeFlat};
        frame.AddrStack = {context.Rsp, 0, AddrModeFlat};
        frame.AddrFrame = {context.Rbp, 0, AddrModeFlat};
        std::set<std::pair<DWORD64, DWORD64>> visited; // 全部已见PC/SP，递归同PC不同SP仍允许。
        visited.emplace(context.Rip, context.Rsp);
        bool first = true; // 仅第一次StackWalk64允许原样返回输入帧。
        for (;;)
        {
            auto& step = walk.receipt->step.emplace(); // 固定值，不新增采集或恢复责任。
            step.inputPc = frame.AddrPC.Offset;
            step.inputSp = frame.AddrStack.Offset;
            if (!walk.Check()) break;
            if (result->frames.size() >= NativeExceptionUnwindFrames)
            {
                step.phase = NativeExceptionUnwindPhase::FrameLimit;
                walk.receipt->stop = NativeExceptionUnwindStop::FrameLimit;
                result->truncated = true;
                break;
            }
            walk.Lookup(frame.AddrPC.Offset); // 预先拒绝非映像/损坏或缺失元数据，防止nullptr被DbgHelp当叶函数。
            if (walk.error)
                break;
            step.phase = NativeExceptionUnwindPhase::WalkCall;
            const BOOL advanced = StackWalk64(IMAGE_FILE_MACHINE_AMD64, process, thread, &frame, &working,
                MemoryWalk::Read, MemoryWalk::FunctionTable, MemoryWalk::ModuleBase, MemoryWalk::Translate);
            step.advanced = advanced != FALSE;
            step.pc = frame.AddrPC.Offset;
            step.sp = frame.AddrStack.Offset;
            step.returnPc = frame.AddrReturn.Offset;
            step.flat = frame.AddrPC.Mode == AddrModeFlat && frame.AddrStack.Mode == AddrModeFlat;
            step.returnFlat = frame.AddrReturn.Mode == AddrModeFlat;
            if (walk.error || !advanced)
            {
                walk.Fail(ERROR_INVALID_DATA); // StackWalk64失败一般没有LastError，不能解释为自然栈底。
                break;
            }
            if (frame.AddrPC.Mode != AddrModeFlat || frame.AddrStack.Mode != AddrModeFlat)
            {
                step.phase = NativeExceptionUnwindPhase::FrameMode;
                walk.Fail(ERROR_INVALID_DATA);
                break;
            }
            if (!frame.AddrPC.Offset)
            {
                if (frame.AddrStack.Offset < result->frames.back().stackAddress ||
                    frame.AddrStack.Offset > *walk.receipt->stackUpper ||
                    frame.AddrStack.Offset >= 0x0000800000000000ULL)
                {
                    step.phase = NativeExceptionUnwindPhase::FrameProgress;
                    walk.Fail(ERROR_INVALID_DATA);
                    break;
                }
                step.phase = NativeExceptionUnwindPhase::ZeroPc;
                result->complete = true; // 只有成功展开、平坦地址且无回调失败的零PC才是自然终止。
                walk.receipt->stop = NativeExceptionUnwindStop::Complete;
                break;
            }
            const auto location = std::make_pair(frame.AddrPC.Offset, frame.AddrStack.Offset); // 当前展开位置。
            if (!(first && location == std::make_pair(context.Rip, context.Rsp)))
            {
                if (frame.AddrStack.Offset <= result->frames.back().stackAddress ||
                    frame.AddrStack.Offset < *walk.receipt->stackLower ||
                    frame.AddrStack.Offset >= *walk.receipt->stackUpper ||
                    frame.AddrPC.Offset >= 0x0000800000000000ULL || !visited.insert(location).second)
                {
                    step.phase = NativeExceptionUnwindPhase::FrameProgress;
                    walk.Fail(ERROR_INVALID_DATA);
                    break;
                }
                // StackWalk成功只给出候选值，不能等到下一轮Lookup才验证PC：零返回可能在本轮直接结束。
                // 拒绝时保留本step原输入/输出及此前可信前缀，不能让未接纳地址参与递归分析或Complete。
                if (!walk.Code(location.first)) break;
                result->frames.push_back(NativeStopStackFrame{location.first, location.second});
                walk.receipt->trustedFrames = result->frames.size(); // 成功展开、进展及实际可执行映像核验后才增加。
            }
            first = false;
            // StackWalk64成功输出的AddrReturn就是该帧的返回地址；不得再调用一次后把FALSE冒自然终止。
            // 仅接受刚验收的平坦实际帧和明确平坦零返回，已有粘滞回调错误已在上方拒绝。
            if (step.returnFlat && !step.returnPc)
            {
                step.phase = NativeExceptionUnwindPhase::ZeroReturn;
                result->complete = true;
                walk.receipt->stop = NativeExceptionUnwindStop::Complete;
                break;
            }
        }
        result->failed = walk.error != ERROR_SUCCESS;
        result->walkWin32Error = walk.error;
        result->truncated = result->truncated || walk.receipt->stop == NativeExceptionUnwindStop::ReadBudget ||
            walk.receipt->stop == NativeExceptionUnwindStop::TimeBudget;
        if (result->failed)
            result->complete = false;
#else
        result->failed = true; // x86 CONTEXT不能被猜作AMD64，已有符号栈会话保持原能力。
        result->walkWin32Error = ERROR_NOT_SUPPORTED;
        result->exceptionUnwind->stop = NativeExceptionUnwindStop::Unsupported;
#endif
    }
    catch (const std::exception&)
    {
        result->failed = true;
        result->complete = false;
        result->walkWin32Error = ERROR_NOT_ENOUGH_MEMORY; // 容器分配/长度或锁资源失败均保留已经加入的地址前缀。
        result->exceptionUnwind->stop = NativeExceptionUnwindStop::ResourceFailure;
    }
    return result;
}
} // namespace ks::cli::behavior_analysis::control
