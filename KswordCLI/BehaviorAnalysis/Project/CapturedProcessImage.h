#pragma once

#include "../../../shared/evidence/CapturedProcessImage.h"
#include "../../../shared/evidence/ApiProcessCreateFields.h"
#include "../../../shared/evidence/ApiNativeProcessCreateFields.h"
#include "CapturedProcessDetailsQuery.h"
#include <Windows.h>
#include <memory>

namespace Ksword::BehaviorAnalysis {

// 输入借用句柄与原强身份，返回是否指向同一进程；不按PID打开当前活体。
inline bool CapturedProcessIdentityMatches(HANDLE process, std::uint32_t pid,
    std::uint64_t creation) noexcept
{
    if (!process || process == INVALID_HANDLE_VALUE || !pid || !creation || GetProcessId(process) != pid)
    {
        return false;
    }
    FILETIME created{}, exited{}, kernel{}, user{}; // 同一原对象的创建时间及API要求的其它输出。
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user))
    {
        return false;
    }
    const auto actualCreation = (static_cast<std::uint64_t>(created.dwHighDateTime) << 32) |
        created.dwLowDateTime; // 无损组合原对象创建时间，不接受复用PID的另一代次。
    return actualCreation == creation;
}

// 仅在原capture工作线程首次核验实例时调用；借原句柄，不打开PID、不增加监控或逐事件查询。
// 输入原进程对象及已核验强身份，输出可嵌入原归档的资料；查询失败保持未知。
inline std::optional<Evidence::CapturedProcessImage> CaptureVerifiedProcessImage(
    HANDLE process, std::uint32_t pid, std::uint64_t creation)
{
    if (!CapturedProcessIdentityMatches(process, pid, creation))
    {
        return std::nullopt;
    }
    // 沿用已有QueryFullProcessImageName路径查询，不新增模块枚举或现场监控来源。
    std::wstring path(32768, L'\0'); // 已核验句柄的映像路径缓冲。
    DWORD length = static_cast<DWORD>(path.size()); // 输入容量和实际返回字符数。
    if (!QueryFullProcessImageNameW(process, 0, path.data(), &length) || !length || length >= path.size())
    {
        return std::nullopt;
    }
    path.resize(length);
    const auto bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(),
        static_cast<int>(path.size()), nullptr, 0, nullptr, nullptr); // 冻结路径的UTF-8字节数。
    if (bytes <= 0)
    {
        return std::nullopt;
    }
    Evidence::CapturedProcessImage image; // 不保存句柄，跨端仅传值。
    image.pid = pid;
    image.creationFileTime = creation;
    image.imagePath.resize(static_cast<std::size_t>(bytes));
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(), static_cast<int>(path.size()),
        image.imagePath.data(), bytes, nullptr, nullptr))
    {
        return std::nullopt;
    }
    image.name = Evidence::CapturedImageName(image.imagePath);
    image.details = QueryCapturedProcessDetails(process, creation); // 同一已核验句柄；查不到的项留空。
    return image.name.empty() ? std::nullopt : std::optional(std::move(image));
}

// 原worker输入已核验来源句柄、来源代次及同包APC1；仅冻结创建目标映像，不授予准入或控制资格。
// 复制原返回句柄后再次核对目标强身份；原句柄已关闭、复用或权限不足均返回未知，不重开PID。
inline std::optional<Evidence::CapturedProcessImage> CaptureApiCreatedProcessImage(
    HANDLE sourceProcess, std::uint64_t sourceCreation,
    const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    const auto fields = Evidence::ReadApiProcessCreateFields(packet); // 既有Win32尾记。
    const auto native = Evidence::ReadApiNativeProcessCreateFields(packet); // 独立原NT输出，只在成功且强身份有效时查询。
    const bool nativeIdentity = native && (native->flags & (Evidence::NativeCreateCreatorProcess |
        Evidence::NativeCreateTargetProcess)) == (Evidence::NativeCreateCreatorProcess | Evidence::NativeCreateTargetProcess);
    const bool win32Identity = fields && (fields->flags & (Evidence::ApiProcessCreateActorIdentity |
        Evidence::ApiProcessCreateTargetIdentity)) == (Evidence::ApiProcessCreateActorIdentity | Evidence::ApiProcessCreateTargetIdentity);
    if (!nativeIdentity && !win32Identity)
    {
        return std::nullopt;
    }
    const auto actorCreation = nativeIdentity ? native->creatorCreationFileTime : fields->actorCreationFileTime; // 同包creator。
    const auto processHandle = nativeIdentity ? native->outputProcessHandle : fields->inputProcessHandle; // 原句柄表位模式。
    const auto targetPid = nativeIdentity ? native->targetPid : fields->targetPid; // 目标PID与代次不可分开补造。
    const auto targetCreation = nativeIdentity ? native->targetCreationFileTime : fields->targetCreationFileTime; // 同次原输出代次。
    if (actorCreation != sourceCreation || !processHandle || processHandle > UINTPTR_MAX ||
        !CapturedProcessIdentityMatches(sourceProcess, packet.pid, sourceCreation))
    {
        return std::nullopt;
    }
    const auto original = reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(processHandle)); // 同来源句柄表中的原返回。
    // original只是在原来源句柄表中的返回位模式，不能直接在控制器句柄表中使用。
    HANDLE duplicate = nullptr; // 当前worker拥有的只查询副本；后续返回或异常均由局部所有者关闭。
    if (!DuplicateHandle(sourceProcess, original, GetCurrentProcess(), &duplicate,
        PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0))
    {
        return std::nullopt;
    }
    const std::unique_ptr<void, decltype(&::CloseHandle)> child(duplicate, &::CloseHandle);
    // child只查询同一原返回对象；目标已经退出仍可核对原代次，复制到其它对象则直接拒绝。
    return CaptureVerifiedProcessImage(child.get(), targetPid, targetCreation);
}
}
