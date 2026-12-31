#pragma once

#include <Windows.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace ks::cli::behavior_analysis::control {

struct NativeImageWriteLayout;
// 同一原写AV暂停内，只读当前MEM_IMAGE头和节表；不按路径重开文件、不改保护。
// 与ResolveNativeImageSite共用现有AMD64头读器，失败不发布部分布局。
DWORD ReadNativeImageWriteLayout(HANDLE process, std::uint64_t allocationBase, NativeImageWriteLayout& result);

struct NativeImageSite {
    std::uintptr_t base = 0;
    std::uintptr_t address = 0;
    std::uint32_t rva = 0;
    // 间接数据关注点的选择器仍在映像中，实际关注地址冻结为当前私有分配。
    std::uintptr_t pointerExportAddress = 0;
    std::uintptr_t allocationBase = 0;
    std::uintptr_t regionBase = 0;
    std::size_t regionBytes = 0;
    std::uint32_t regionProtection = 0;
    std::uint32_t allocationProtection = 0; // 普通映像执行站点的初始分配保护，与当前页保护分别保留。
    bool operator==(const NativeImageSite&) const = default;
};

// 只解析该进程当前映射的PE；默认AMD64，显式I386才选择既有PE32读器。
// 不装载映像，不查远程符号服务器；解析本身不签发运行控制权。
// eventImageBase非零时必须来自已核对身份/文件的原始调试事件，供loader初始化前使用。
DWORD ResolveNativeImageSite(HANDLE process, DWORD pid, std::wstring_view path,
    std::optional<std::uint32_t> rva, std::string_view exportName, NativeImageSite& site,
    std::uint32_t dataBytes = 0, bool allowReadOnlyData = false, std::uintptr_t eventImageBase = 0,
    std::uint32_t expectedMachine = IMAGE_FILE_MACHINE_AMD64, std::uint32_t ownedExecutionProtection = 0);

// 仅供原CREATE持有期间使用其真实lpBaseOfImage；lpStartAddress可为空且不是PE入口保证。
// 从实际AMD64映像头读取AddressOfEntryPoint，再复用节表/执行映射校验，不按路径或RVA猜测。
DWORD ResolveNativeCreateImageEntry(HANDLE process, DWORD pid, std::uintptr_t eventImageBase, NativeImageSite& site);

// 原owner停止期间复核已冻结的普通映像执行站点，不重新解析导出或按同名路径重绑。
// 只证明本控制边界的可见映射属性；不证明PFN、运行期内容或同址映射代次连续不变。
DWORD VerifyNativeImageExecutionSite(HANDLE process, const NativeImageSite& site);

// 精确调度入口直接冻结当前MEM_IMAGE执行映射；不从写范围或可被改写的PE头推算入口。
DWORD FreezeNativeImageExecutionAddress(HANDLE process, std::uint64_t address, NativeImageSite& site);

// 从原强进程句柄下的精确API地址选择当前实际模块；复用远程PE解析并前后核映射。
// 仅当前查询事实，不签发历史loader/系统分配代次；查询不全不返回部分选择。
// 真实目标架构必须与expectedMachine一致，默认调用仍只接受AMD64。
DWORD ResolveNativeImageExecutionAddress(HANDLE process, DWORD pid, std::uint64_t address,
    std::wstring& modulePath, NativeImageSite& site, std::uint32_t expectedMachine = IMAGE_FILE_MACHINE_AMD64);

// 读取 AMD64 映像中的指针数据导出，冻结其指向的单个可写私有内存区。
// 仅选择一次，不跟随之后改变的指针，也不修改目标内存保护。
// eventImageBase 与直接映像解析相同，只接受已核对文件身份的原始调试事件基址。
DWORD ResolveNativePointerDataSite(HANDLE process, DWORD pid, std::wstring_view path,
    std::string_view exportName, std::uint32_t dataBytes, NativeImageSite& site,
    std::uintptr_t eventImageBase = 0);

// 在停止期间回读选择器和区域属性；失败时停止使用旧地址，不静默重绑。
// VirtualQueryEx 没有分配代次，此核对不证明同地址释放再分配从未发生。
DWORD VerifyNativePointerDataSite(HANDLE process, const NativeImageSite& site, std::uint32_t dataBytes);

} // namespace ks::cli::behavior_analysis::control
