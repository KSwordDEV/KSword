#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "NativeBreakpointImage.h"
#include "NativeImageWriteLayout.h"
#include "NativeImageWriteProtection.h"

#include <TlHelp32.h>

#include <limits>
#include <new>
#include <utility>
#include <vector>

namespace ks::cli::behavior_analysis::control {
namespace {

struct ImageReader {
    HANDLE process;
    std::uintptr_t base;
    std::uint32_t size;

    bool Contains(std::uint32_t rva, std::size_t count) const {
        return rva < size && count <= size - rva;
    }

    bool Read(std::uint32_t rva, void* data, std::size_t count) const {
        SIZE_T got = 0;
        return Contains(rva, count) && ReadProcessMemory(process, reinterpret_cast<void*>(base + rva),
            data, count, &got) && got == count;
    }

    template<class T> bool Read(std::uint32_t rva, T& value) const {
        return Read(rva, &value, sizeof(value));
    }
};

DWORD ReadAmd64Header(const ImageReader& image, IMAGE_NT_HEADERS64& pe, DWORD& sectionTable)
{
    IMAGE_DOS_HEADER dos{};
    if (!image.Read(0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < static_cast<LONG>(sizeof(dos)) ||
        !image.Read(static_cast<DWORD>(dos.e_lfanew), pe) || pe.Signature != IMAGE_NT_SIGNATURE ||
        pe.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 || pe.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        pe.FileHeader.SizeOfOptionalHeader != sizeof(IMAGE_OPTIONAL_HEADER64) ||
        !pe.FileHeader.NumberOfSections || pe.FileHeader.NumberOfSections > 96) return ERROR_BAD_EXE_FORMAT;
    sectionTable = static_cast<DWORD>(dos.e_lfanew) + static_cast<DWORD>(sizeof(pe));
    return ERROR_SUCCESS;
}

DWORD GetImage(DWORD pid, std::wstring_view path, std::uintptr_t& base, DWORD& size) {
    const HANDLE modules = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (modules == INVALID_HANDLE_VALUE) { return GetLastError(); }
    MODULEENTRY32W module{};
    module.dwSize = sizeof(module);
    DWORD error = ERROR_SUCCESS;
    if (!Module32FirstW(modules, &module)) {
        error = GetLastError();
    } else {
        do {
            if (CompareStringOrdinal(module.szExePath, -1, path.data(), static_cast<int>(path.size()), TRUE) != CSTR_EQUAL) {
                continue;
            }
            if (base) { error = ERROR_DUP_NAME; break; }
            base = reinterpret_cast<std::uintptr_t>(module.modBaseAddr);
            size = module.modBaseSize;
        } while (Module32NextW(modules, &module));
        if (!error && GetLastError() != ERROR_NO_MORE_FILES) { error = GetLastError(); }
    }
    CloseHandle(modules);
    return error ? error : base ? ERROR_SUCCESS : ERROR_MOD_NOT_FOUND;
}

DWORD ReadExport(const ImageReader& image, IMAGE_DATA_DIRECTORY entry, std::string_view wanted, DWORD& rva) {
    IMAGE_EXPORT_DIRECTORY exports{};
    constexpr DWORD kMaxExports = 65536;
    if (entry.Size < sizeof(exports) || !image.Contains(entry.VirtualAddress, entry.Size) ||
        !image.Read(entry.VirtualAddress, exports) || exports.NumberOfNames > kMaxExports ||
        exports.NumberOfFunctions > kMaxExports || exports.NumberOfNames > exports.NumberOfFunctions) {
        return ERROR_BAD_EXE_FORMAT;
    }
    if (!exports.NumberOfNames) { return ERROR_PROC_NOT_FOUND; }
    std::vector<DWORD> names(exports.NumberOfNames);
    std::vector<WORD> ordinals(exports.NumberOfNames);
    if (!image.Read(exports.AddressOfNames, names.data(), names.size() * sizeof(names[0])) ||
        !image.Read(exports.AddressOfNameOrdinals, ordinals.data(), ordinals.size() * sizeof(ordinals[0])) ||
        !image.Contains(exports.AddressOfFunctions, exports.NumberOfFunctions * sizeof(DWORD))) {
        return ERROR_BAD_EXE_FORMAT;
    }
    // PE 名称表按字典序排序；按需读取，禁止扫描全导出表或无界读取字符串。
    std::size_t lo = 0;
    std::size_t hi = names.size();
    while (lo < hi) {
        const auto mid = lo + (hi - lo) / 2;
        int cmp = 0;
        for (std::size_t i = 0; i <= wanted.size(); ++i) {
            char byte = 0;
            if (names[mid] >= image.size || i >= image.size - names[mid] ||
                !image.Read(names[mid] + static_cast<DWORD>(i), byte)) { return ERROR_BAD_EXE_FORMAT; }
            const char expected = i == wanted.size() ? '\0' : wanted[i];
            cmp = static_cast<unsigned char>(byte) - static_cast<unsigned char>(expected);
            if (cmp || !byte) { break; }
        }
        if (cmp < 0) { lo = mid + 1; continue; }
        if (cmp > 0) { hi = mid; continue; }
        if (ordinals[mid] >= exports.NumberOfFunctions ||
            !image.Read(exports.AddressOfFunctions + ordinals[mid] * static_cast<DWORD>(sizeof(DWORD)), rva) || !rva) {
            return ERROR_BAD_EXE_FORMAT;
        }
        if (rva >= entry.VirtualAddress && rva - entry.VirtualAddress < entry.Size) { return ERROR_NOT_SUPPORTED; }
        return ERROR_SUCCESS;
    }
    return ERROR_PROC_NOT_FOUND;
}

} // namespace

DWORD ResolveNativeImageSite(HANDLE process, DWORD pid, std::wstring_view path,
    std::optional<std::uint32_t> rva, std::string_view exportName, NativeImageSite& site, std::uint32_t dataBytes,
    bool allowReadOnlyData, std::uintptr_t eventImageBase, std::uint32_t expectedMachine, std::uint32_t ownedExecutionProtection) {
    if (expectedMachine != IMAGE_FILE_MACHINE_AMD64 && expectedMachine != IMAGE_FILE_MACHINE_I386)
        return ERROR_NOT_SUPPORTED; // 仅既有AMD64及WOW64观察握手需要的PE32，不扩其它架构。
    std::uintptr_t base = eventImageBase; // 原调试事件的真实映像基址；普通附加仍从模块表读取。
    DWORD size = 0; // 原PE解析的映像边界，不用磁盘头替代远程头。
    if (!eventImageBase)
    {
        if (const auto error = GetImage(pid, path, base, size)) { return error; }
    }
    else
    {
        MEMORY_BASIC_INFORMATION headerMemory{}; // 映射头区域限制固定长度读取。
        if (!VirtualQueryEx(process, reinterpret_cast<void*>(base), &headerMemory, sizeof(headerMemory)))
        {
            return GetLastError();
        }
        if (headerMemory.State != MEM_COMMIT || headerMemory.Type != MEM_IMAGE ||
            reinterpret_cast<std::uintptr_t>(headerMemory.AllocationBase) != base ||
            reinterpret_cast<std::uintptr_t>(headerMemory.BaseAddress) != base ||
            headerMemory.RegionSize > UINT32_MAX)
        {
            return ERROR_BAD_EXE_FORMAT;
        }
        const ImageReader header{process, base, static_cast<DWORD>(headerMemory.RegionSize)}; // 只借用远程头页。
        IMAGE_DOS_HEADER dosHeader{}; // 初读e_lfanew，完整PE验证仍走下方原逻辑。
        IMAGE_NT_HEADERS32 imageHeader{}; // SizeOfImage在两种可选头同偏移，仅初读范围，随后按机器严格验证。
        if (!header.Read(0, dosHeader) || dosHeader.e_magic != IMAGE_DOS_SIGNATURE ||
            dosHeader.e_lfanew < static_cast<LONG>(sizeof(dosHeader)) ||
            !header.Read(static_cast<DWORD>(dosHeader.e_lfanew), imageHeader))
        {
            return ERROR_BAD_EXE_FORMAT;
        }
        size = imageHeader.OptionalHeader.SizeOfImage;
    }
    if (size > std::numeric_limits<std::uintptr_t>::max() - base) { return ERROR_BAD_EXE_FORMAT; }
    const ImageReader image{process, base, size};
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 pe{}; // 内部规范字段，PE32输入在独立结构读取后逐字段投影。
    DWORD sectionTable = 0; // 原始目标头的真实节表偏移，不按投影后的sizeof推导。
    if (expectedMachine == IMAGE_FILE_MACHINE_I386)
    {
        IMAGE_NT_HEADERS32 pe32{}; // 只为WOW64观察握手解析PE32，不授予执行能力。
        if (!image.Read(0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
            dos.e_lfanew < static_cast<LONG>(sizeof(dos)) ||
            !image.Read(static_cast<DWORD>(dos.e_lfanew), pe32) || pe32.Signature != IMAGE_NT_SIGNATURE ||
            pe32.FileHeader.Machine != IMAGE_FILE_MACHINE_I386 ||
            pe32.FileHeader.SizeOfOptionalHeader != sizeof(IMAGE_OPTIONAL_HEADER32) ||
            pe32.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC ||
            pe32.OptionalHeader.SizeOfImage != size || base > UINT32_MAX || size > (std::uint64_t{1} << 32) - base ||
            !pe32.FileHeader.NumberOfSections || pe32.FileHeader.NumberOfSections > 96 ||
            pe32.OptionalHeader.NumberOfRvaAndSizes > IMAGE_NUMBEROF_DIRECTORY_ENTRIES)
            return ERROR_BAD_EXE_FORMAT;
        pe.FileHeader = pe32.FileHeader;
        pe.OptionalHeader.NumberOfRvaAndSizes = pe32.OptionalHeader.NumberOfRvaAndSizes;
        pe.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT] = pe32.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        sectionTable = static_cast<DWORD>(dos.e_lfanew) + static_cast<DWORD>(sizeof(pe32));
    }
    else
    {
        // 默认调用仍严格限制AMD64，旧断点/数据选择器不因新增观察分支升级能力。
        if (ReadAmd64Header(image, pe, sectionTable) || pe.OptionalHeader.SizeOfImage != size)
            return ERROR_BAD_EXE_FORMAT;
    }
    if (!image.Contains(sectionTable, pe.FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER))) {
        return ERROR_BAD_EXE_FORMAT;
    }
    DWORD addressRva = rva.value_or(0);
    if (!rva) {
        if (pe.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) { return ERROR_PROC_NOT_FOUND; }
        const auto directory = pe.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (!directory.VirtualAddress) { return ERROR_PROC_NOT_FOUND; }
        if (const auto error = ReadExport(image, directory, exportName, addressRva)) { return error; }
    }
    const auto width = dataBytes ? dataBytes : 1; // 数据关注点必须完整位于一个数据节。
    if (!image.Contains(addressRva, width)) { return ERROR_INVALID_ADDRESS; }
    bool eligibleSection = false; // 根据关注点用途区分只执行位置与可写数据。
    for (WORD i = 0; i < pe.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER section{};
        if (!image.Read(sectionTable + i * static_cast<DWORD>(sizeof(section)), section)) { return ERROR_BAD_EXE_FORMAT; }
        if (addressRva >= section.VirtualAddress && width <= section.Misc.VirtualSize &&
            addressRva - section.VirtualAddress <= section.Misc.VirtualSize - width) {
            const bool executable = (section.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0; // PE 节属性。
            eligibleSection = dataBytes ? !executable &&
                (section.Characteristics & (allowReadOnlyData ? IMAGE_SCN_MEM_READ : IMAGE_SCN_MEM_WRITE)) != 0 : executable;
            break;
        }
    }
    MEMORY_BASIC_INFORMATION memory{};
    const auto address = base + addressRva;
    // 同一地址还必须被当前进程映射为对应的内存类型。
    const DWORD eligibleProtection = dataBytes ? PAGE_READWRITE | PAGE_WRITECOPY | (allowReadOnlyData ? PAGE_READONLY : 0) :
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    if (!eligibleSection || (dataBytes && address % dataBytes) ||
        VirtualQueryEx(process, reinterpret_cast<void*>(address), &memory, sizeof(memory)) != sizeof(memory) ||
        reinterpret_cast<std::uintptr_t>(memory.AllocationBase) != base || memory.Type != MEM_IMAGE ||
        memory.State != MEM_COMMIT || (memory.Protect & PAGE_GUARD) ||
        (!(memory.Protect & eligibleProtection) && (!ownedExecutionProtection || dataBytes ||
            [&] { DWORD nx = 0; return !NativeImageExecutionNxProtection(MEM_IMAGE, ownedExecutionProtection, nx) || memory.Protect != nx; }())) ||
        memory.RegionSize < width ||
        address - reinterpret_cast<std::uintptr_t>(memory.BaseAddress) > memory.RegionSize - width) {
        return ERROR_INVALID_ADDRESS;
    }
    // 普通映像站点和指针选择器沿同一解析器取得映射；间接模式随后冻结实际私有目标。
    site = {base, address, addressRva, 0, reinterpret_cast<std::uintptr_t>(memory.AllocationBase),
        reinterpret_cast<std::uintptr_t>(memory.BaseAddress), memory.RegionSize, memory.Protect, memory.AllocationProtect};
    return ERROR_SUCCESS;
}

DWORD ResolveNativeCreateImageEntry(HANDLE process, DWORD pid, std::uintptr_t eventImageBase, NativeImageSite& site)
{
    if (!eventImageBase) return ERROR_INVALID_ADDRESS;
    MEMORY_BASIC_INFORMATION memory{};
    if (VirtualQueryEx(process, reinterpret_cast<const void*>(eventImageBase), &memory, sizeof(memory)) != sizeof(memory)) {
        const auto error = GetLastError();
        return error ? error : ERROR_INVALID_ADDRESS;
    }
    if (memory.State != MEM_COMMIT || memory.Type != MEM_IMAGE || (memory.Protect & PAGE_GUARD) ||
        reinterpret_cast<std::uintptr_t>(memory.BaseAddress) != eventImageBase ||
        reinterpret_cast<std::uintptr_t>(memory.AllocationBase) != eventImageBase || memory.RegionSize > MAXDWORD)
        return ERROR_BAD_EXE_FORMAT;
    const ImageReader headers{process, eventImageBase, static_cast<DWORD>(memory.RegionSize)};
    IMAGE_NT_HEADERS64 pe{};
    DWORD sectionTable = 0;
    if (const auto error = ReadAmd64Header(headers, pe, sectionTable)) return error;
    if (!pe.OptionalHeader.AddressOfEntryPoint) return ERROR_INVALID_ADDRESS;
    NativeImageSite resolved;
    if (const auto error = ResolveNativeImageSite(process, pid, {}, pe.OptionalHeader.AddressOfEntryPoint, {},
        resolved, 0, false, eventImageBase)) return error;
    site = resolved;
    return ERROR_SUCCESS;
}

DWORD FreezeNativeImageExecutionAddress(HANDLE process, std::uint64_t address, NativeImageSite& site)
{
    MEMORY_BASIC_INFORMATION memory{}; // 同一原进程句柄下的当前精确地址映射。
    if (!address || address > std::numeric_limits<std::uintptr_t>::max())
    {
        return ERROR_INVALID_ADDRESS;
    }
    if (VirtualQueryEx(process, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address)),
        &memory, sizeof(memory)) != sizeof(memory))
    {
        const auto error = GetLastError(); // 保留本次查询失败，不沿用旧诊断。
        return error ? error : ERROR_INVALID_ADDRESS;
    }
    const auto base = reinterpret_cast<std::uintptr_t>(memory.AllocationBase); // 当前映像分配基址。
    if (!base || address < base || address - base > UINT32_MAX)
    {
        return ERROR_INVALID_ADDRESS;
    }
    NativeImageSite candidate{base, static_cast<std::uintptr_t>(address),
        static_cast<std::uint32_t>(address - base), 0, base,
        reinterpret_cast<std::uintptr_t>(memory.BaseAddress), memory.RegionSize,
        memory.Protect, memory.AllocationProtect}; // 只固定可见映射属性，不声称PFN或装载代次连续。
    if (const auto error = VerifyNativeImageExecutionSite(process, candidate))
    {
        return error;
    }
    site = candidate;
    return ERROR_SUCCESS;
}

DWORD ResolveNativeImageExecutionAddress(HANDLE process, DWORD pid, std::uint64_t address,
    std::wstring& modulePath, NativeImageSite& site, std::uint32_t expectedMachine)
{
    if (!process || !pid || GetProcessId(process) != pid || WaitForSingleObject(process, 0) != WAIT_TIMEOUT)
        return ERROR_INVALID_HANDLE;
    if (expectedMachine != IMAGE_FILE_MACHINE_AMD64 && expectedMachine != IMAGE_FILE_MACHINE_I386)
        return ERROR_NOT_SUPPORTED;
    USHORT ownerMachine = IMAGE_FILE_MACHINE_UNKNOWN, hostMachine = IMAGE_FILE_MACHINE_UNKNOWN;
    if (!IsWow64Process2(GetCurrentProcess(), &ownerMachine, &hostMachine)) {
        const auto error = GetLastError();
        return error ? error : ERROR_GEN_FAILURE;
    }
    if (ownerMachine != IMAGE_FILE_MACHINE_UNKNOWN || hostMachine != IMAGE_FILE_MACHINE_AMD64)
        return ERROR_NOT_SUPPORTED;
    USHORT processMachine = IMAGE_FILE_MACHINE_UNKNOWN, nativeMachine = IMAGE_FILE_MACHINE_UNKNOWN;
    if (!IsWow64Process2(process, &processMachine, &nativeMachine)) {
        const auto error = GetLastError();
        return error ? error : ERROR_GEN_FAILURE;
    }
    if (nativeMachine != IMAGE_FILE_MACHINE_AMD64 ||
        (processMachine != IMAGE_FILE_MACHINE_UNKNOWN && processMachine != IMAGE_FILE_MACHINE_I386))
        return ERROR_NOT_SUPPORTED;
    const auto actualMachine = processMachine == IMAGE_FILE_MACHINE_UNKNOWN ? nativeMachine : processMachine;
    if (actualMachine != expectedMachine) return ERROR_EXE_MACHINE_TYPE_MISMATCH;
    NativeImageSite frozen;
    if (const auto error = FreezeNativeImageExecutionAddress(process, address, frozen)) return error;
    if (!frozen.rva) return ERROR_INVALID_ADDRESS; // 不把映像头当作入口或退化为PE默认入口。
    const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE) return GetLastError();
    MODULEENTRY32W module{};
    module.dwSize = sizeof(module);
    std::wstring path;
    DWORD error = ERROR_SUCCESS;
    try {
        if (!Module32FirstW(snapshot, &module)) error = GetLastError();
        else {
            do {
                if (reinterpret_cast<std::uintptr_t>(module.modBaseAddr) != frozen.base) continue;
                if (!path.empty()) { error = ERROR_DUP_NAME; break; }
                if (!module.modBaseSize || frozen.rva >= module.modBaseSize) { error = ERROR_INVALID_ADDRESS; break; }
                path = module.szExePath;
            } while (Module32NextW(snapshot, &module));
            if (!error && GetLastError() != ERROR_NO_MORE_FILES) error = GetLastError();
        }
    } catch (const std::bad_alloc&) { error = ERROR_NOT_ENOUGH_MEMORY; }
    CloseHandle(snapshot);
    if (error) return error;
    if (path.empty()) return ERROR_MOD_NOT_FOUND;
    if (path.size() < 4 || path[1] != L':' || path[2] != L'\\' ||
        !((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) ||
        path.find_first_of(L"\"\r\n") != std::wstring::npos) return ERROR_BAD_PATHNAME;
    NativeImageSite resolved;
    // 不传eventImageBase：模块表不能借用仅原调试装载事件才有的loader前解析资格。
    if (const auto failure = ResolveNativeImageSite(process, pid, path, frozen.rva, {}, resolved,
        0, false, 0, expectedMachine)) return failure;
    if (resolved != frozen) return ERROR_INVALID_ADDRESS;
    if (const auto failure = VerifyNativeImageExecutionSite(process, frozen)) return failure;
    if (WaitForSingleObject(process, 0) != WAIT_TIMEOUT) return ERROR_PROCESS_ABORTED;
    modulePath = std::move(path);
    site = frozen;
    return ERROR_SUCCESS;
}

DWORD ReadNativeImageWriteLayout(HANDLE process, std::uint64_t allocationBase, NativeImageWriteLayout& result)
{
    result = {};
    if (!allocationBase || allocationBase >= 0x0000800000000000ULL) return ERROR_INVALID_ADDRESS;
    MEMORY_BASIC_INFORMATION region{};
    if (VirtualQueryEx(process, reinterpret_cast<const void*>(allocationBase), &region, sizeof(region)) != sizeof(region)) {
        const auto error = GetLastError();
        return error ? error : ERROR_INVALID_ADDRESS;
    }
    if (region.State != MEM_COMMIT || region.Type != MEM_IMAGE ||
        reinterpret_cast<std::uintptr_t>(region.AllocationBase) != allocationBase ||
        reinterpret_cast<std::uintptr_t>(region.BaseAddress) != allocationBase || region.RegionSize > MAXDWORD)
        return ERROR_INVALID_ADDRESS;
    IMAGE_NT_HEADERS64 pe{};
    DWORD sectionTable = 0;
    const ImageReader headers{process, static_cast<std::uintptr_t>(allocationBase), static_cast<DWORD>(region.RegionSize)};
    if (const auto error = ReadAmd64Header(headers, pe, sectionTable)) return error;
    const auto& optional = pe.OptionalHeader;
    const auto tableBytes = pe.FileHeader.NumberOfSections * static_cast<DWORD>(sizeof(IMAGE_SECTION_HEADER));
    if (!optional.SizeOfImage || optional.SizeOfImage > 0x0000800000000000ULL - allocationBase ||
        !optional.SizeOfHeaders || optional.SizeOfHeaders > optional.SizeOfImage ||
        sectionTable > optional.SizeOfHeaders || tableBytes > optional.SizeOfHeaders - sectionTable)
        return ERROR_BAD_EXE_FORMAT;
    try {
        NativeImageWriteLayout staged;
        staged.allocationBase = allocationBase;
        staged.header.machine = pe.FileHeader.Machine;
        staged.header.sectionCount = pe.FileHeader.NumberOfSections;
        staged.header.sizeOfImage = optional.SizeOfImage;
        staged.header.sizeOfHeaders = optional.SizeOfHeaders;
        const ImageReader image{process, static_cast<std::uintptr_t>(allocationBase), optional.SizeOfImage};
        for (WORD i = 0; i < pe.FileHeader.NumberOfSections; ++i) {
            IMAGE_SECTION_HEADER raw{};
            if (!image.Read(sectionTable + i * static_cast<DWORD>(sizeof(raw)), raw)) return ERROR_PARTIAL_COPY;
            Ksword::Evidence::SectionMap section;
            section.name.assign(reinterpret_cast<const char*>(raw.Name), sizeof(raw.Name));
            while (!section.name.empty() && !section.name.back()) section.name.pop_back();
            section.virtualAddress = raw.VirtualAddress;
            section.virtualSize = raw.Misc.VirtualSize;
            section.sizeOfRawData = raw.SizeOfRawData;
            section.effectiveVirtualSize = raw.Misc.VirtualSize ? raw.Misc.VirtualSize : raw.SizeOfRawData;
            section.characteristics = raw.Characteristics;
            // 保存畸形表的原字段；纯值分析不为非法范围授予节归属。
            staged.sections.push_back(std::move(section));
        }
        result = std::move(staged);
    } catch (const std::bad_alloc&) { return ERROR_NOT_ENOUGH_MEMORY; }
    return ERROR_SUCCESS;
}

DWORD VerifyNativeImageExecutionSite(HANDLE process, const NativeImageSite& site)
{
    // 地址始终由首次实际装载映像的base+RVA冻结，不让溢出或空记录退化成另一次查询。
    if (!process || !site.base || site.pointerExportAddress || site.allocationBase != site.base ||
        site.rva > std::numeric_limits<std::uintptr_t>::max() - site.base ||
        site.address != site.base + site.rva || !site.regionBytes || site.address < site.regionBase ||
        site.address - site.regionBase >= site.regionBytes)
    {
        return ERROR_INVALID_PARAMETER;
    }
    MEMORY_BASIC_INFORMATION current{}; // 只读取原进程句柄下的原地址，不枚举全模块或采样内存内容。
    if (VirtualQueryEx(process, reinterpret_cast<const void*>(site.address), &current, sizeof(current)) != sizeof(current))
    {
        const auto error = GetLastError();
        return error ? error : ERROR_INVALID_ADDRESS;
    }
    const auto protection = current.Protect & 0xff;
    const bool executable = protection == PAGE_EXECUTE || protection == PAGE_EXECUTE_READ ||
        protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY;
    if (current.State != MEM_COMMIT || current.Type != MEM_IMAGE || !executable ||
        (current.Protect & PAGE_GUARD) != 0 ||
        reinterpret_cast<std::uintptr_t>(current.AllocationBase) != site.allocationBase ||
        reinterpret_cast<std::uintptr_t>(current.BaseAddress) != site.regionBase ||
        current.RegionSize != site.regionBytes || current.Protect != site.regionProtection ||
        current.AllocationProtect != site.allocationProtection)
    {
        return ERROR_INVALID_ADDRESS;
    }
    return ERROR_SUCCESS;
}

namespace {

DWORD ReadPointerRegion(HANDLE process, std::uintptr_t address, std::uint32_t width,
    MEMORY_BASIC_INFORMATION& memory) {
    if ((width != 1 && width != 2 && width != 4 && width != 8) || !address || address % width ||
        width - 1 > std::numeric_limits<std::uintptr_t>::max() - address) return ERROR_INVALID_ADDRESS;
    if (!VirtualQueryEx(process, reinterpret_cast<void*>(address), &memory, sizeof(memory))) return GetLastError();
    const auto region = reinterpret_cast<std::uintptr_t>(memory.BaseAddress);
    const auto protection = memory.Protect & 0xff;
    if (memory.State != MEM_COMMIT || memory.Type != MEM_PRIVATE || !memory.AllocationBase ||
        (memory.Protect & PAGE_GUARD) || (protection != PAGE_READWRITE && protection != PAGE_EXECUTE_READWRITE) ||
        region > address || memory.RegionSize < width || address - region > memory.RegionSize - width) {
        return ERROR_INVALID_ADDRESS;
    }
    return ERROR_SUCCESS;
}

DWORD ReadPointerExport(HANDLE process, std::uintptr_t moduleBase, std::uintptr_t selector, std::uintptr_t& value) {
    MEMORY_BASIC_INFORMATION memory{};
    if (!VirtualQueryEx(process, reinterpret_cast<void*>(selector), &memory, sizeof(memory))) return GetLastError();
    const auto region = reinterpret_cast<std::uintptr_t>(memory.BaseAddress);
    if (memory.State != MEM_COMMIT || memory.Type != MEM_IMAGE ||
        reinterpret_cast<std::uintptr_t>(memory.AllocationBase) != moduleBase || (memory.Protect & PAGE_GUARD) ||
        region > selector || memory.RegionSize < sizeof(std::uint64_t) ||
        selector - region > memory.RegionSize - sizeof(std::uint64_t)) return ERROR_INVALID_ADDRESS;
    std::uint64_t pointer = 0;
    SIZE_T got = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<void*>(selector), &pointer, sizeof(pointer), &got)) return GetLastError();
    if (got != sizeof(pointer)) return ERROR_PARTIAL_COPY;
    if (!pointer || pointer > std::numeric_limits<std::uintptr_t>::max()) return ERROR_INVALID_ADDRESS;
    value = static_cast<std::uintptr_t>(pointer);
    return ERROR_SUCCESS;
}

} // namespace

DWORD ResolveNativePointerDataSite(HANDLE process, DWORD pid, std::wstring_view path,
    std::string_view exportName, std::uint32_t dataBytes, NativeImageSite& site, std::uintptr_t eventImageBase) {
    NativeImageSite selector;
    // 选择器自身必须是完整、对齐的可写数据导出，不把代码或转发器当作指针。
    if (const auto error = ResolveNativeImageSite(process, pid, path, std::nullopt, exportName,
        selector, 8, false, eventImageBase)) return error;
    std::uintptr_t address = 0;
    if (const auto error = ReadPointerExport(process, selector.base, selector.address, address)) return error;
    MEMORY_BASIC_INFORMATION memory{};
    if (const auto error = ReadPointerRegion(process, address, dataBytes, memory)) return error;
    site = selector;
    site.pointerExportAddress = selector.address;
    site.address = address;
    site.allocationBase = reinterpret_cast<std::uintptr_t>(memory.AllocationBase);
    site.regionBase = reinterpret_cast<std::uintptr_t>(memory.BaseAddress);
    site.regionBytes = memory.RegionSize;
    site.regionProtection = memory.Protect;
    return ERROR_SUCCESS;
}

DWORD VerifyNativePointerDataSite(HANDLE process, const NativeImageSite& site, std::uint32_t dataBytes) {
    std::uintptr_t address = 0;
    if (const auto error = ReadPointerExport(process, site.base, site.pointerExportAddress, address)) return error;
    if (address != site.address) return ERROR_INVALID_ADDRESS;
    MEMORY_BASIC_INFORMATION memory{};
    if (const auto error = ReadPointerRegion(process, address, dataBytes, memory)) return error;
    return reinterpret_cast<std::uintptr_t>(memory.AllocationBase) == site.allocationBase &&
        reinterpret_cast<std::uintptr_t>(memory.BaseAddress) == site.regionBase && memory.RegionSize == site.regionBytes &&
        memory.Protect == site.regionProtection ? ERROR_SUCCESS : ERROR_INVALID_ADDRESS;
}

} // namespace ks::cli::behavior_analysis::control
