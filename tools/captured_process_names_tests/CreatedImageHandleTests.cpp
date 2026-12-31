#include "CreatedImageHandleTests.h"
#include "../../KswordCLI/BehaviorAnalysis/Project/CapturedProcessImage.h"

#include <algorithm>
#include <iterator>
#include <limits>
#include <ostream>

namespace Ksword::Validation
{
    namespace
    {
        namespace capture = Ksword::BehaviorAnalysis; // 生产句柄身份与已采映像入口。
        namespace evidence = Ksword::Evidence; // 同包APC1尾记的正式编码接口。
        namespace monitor = ks::winapi_monitor; // 固定包结构，不发送至产品或采集通道。
        using OwnedHandle = std::unique_ptr<void, decltype(&::CloseHandle)>; // 仅拥有本用例的真实重复句柄。

        // 输入日志流并累计判据；所有失败均输出标签，最终由独立入口返回状态。
        struct Checks
        {
            std::ostream& output; // runner传入的既有输出流。
            unsigned count = 0; // 实际检查的判据数量。
            unsigned failures = 0; // 失败数；不得用setup失败冒充全部用例运行。

            // 输入判据和用途标签，不打开文件、进程或创建任何句柄。
            void Check(bool passed, const char* label)
            {
                ++count;
                output << (passed ? "PASS " : "FAIL ") << label << '\n';
                if (!passed)
                {
                    ++failures;
                }
            }
        };

        // 输入访问权限，从当前进程伪句柄取得真实副本；失败返回空，不按PID重开。
        OwnedHandle DuplicateSelf(DWORD access)
        {
            HANDLE handle = nullptr; // 成功时由返回的局部所有者负责关闭。
            if (!DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(),
                &handle, access, FALSE, 0))
            {
                return OwnedHandle(nullptr, &::CloseHandle);
            }
            return OwnedHandle(handle, &::CloseHandle);
        }

        // 输入自身PID、创建时间及真实目标句柄，输出合成成功返回包；不调用CreateProcess。
        monitor::ApiMonitorEventPacket Packet(DWORD pid, std::uint64_t creation, HANDLE target)
        {
            monitor::ApiMonitorEventPacket packet{}; // 父与子均指自身，仅测试句柄表与强身份防护。
            packet.pid = pid;
            packet.category = static_cast<std::uint32_t>(monitor::EventCategory::Process);
            packet.hookKind = static_cast<std::uint32_t>(monitor::HookKind::Strong);
            packet.snapshotIndex = monitor::kApiCallReturnValueMarker;
            packet.hookAddress = 1;
            constexpr wchar_t api[] = L"CreateProcessW"; // 读取器要求的成功创建API名，仅为内存值。
            constexpr wchar_t module[] = L"KernelBase.dll"; // 正式分类器支持的模块名。
            std::copy_n(api, std::size(api), packet.apiName);
            std::copy_n(module, std::size(module), packet.moduleName);

            evidence::ApiProcessCreateFieldsV1 fields; // 同包声明的原调用方与目标身份。
            fields.flags = evidence::ApiProcessCreateActorIdentity | evidence::ApiProcessCreateTargetIdentity;
            fields.actorCreationFileTime = creation;
            fields.targetPid = pid;
            fields.targetCreationFileTime = creation;
            fields.inputProcessHandle = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(target));
            evidence::StoreApiProcessCreateFields(packet, fields);
            return packet;
        }

        // 输入有效自身源句柄、身份、包及累计器，逐一改变一个原身份字段；不创建新目标。
        void CheckRejections(HANDLE source, DWORD pid, std::uint64_t creation,
            const monitor::ApiMonitorEventPacket& packet, Checks& checks)
        {
            const auto otherPid = pid == 1 ? 2u : 1u; // 保证不同且非零，仅用于拒绝判据。
            auto changed = packet; // 每项从原正确包恢复，避免前一错误掩盖后一错误。
            changed.pid = otherPid;
            checks.Check(!capture::CaptureVerifiedProcessImage(source, otherPid, creation) &&
                !capture::CaptureApiCreatedProcessImage(source, creation, changed), "source-pid-mismatch");

            changed = packet;
            auto fields = *evidence::ReadApiProcessCreateFields(packet); // 原正确尾记，用于单字段变体。
            fields.actorCreationFileTime = creation + 1;
            evidence::StoreApiProcessCreateFields(changed, fields);
            checks.Check(!capture::CaptureVerifiedProcessImage(source, pid, creation + 1) &&
                !capture::CaptureApiCreatedProcessImage(source, creation + 1, changed), "source-creation-mismatch");

            changed = packet;
            fields = *evidence::ReadApiProcessCreateFields(packet);
            fields.targetPid = otherPid;
            evidence::StoreApiProcessCreateFields(changed, fields);
            checks.Check(!capture::CaptureApiCreatedProcessImage(source, creation, changed), "target-pid-mismatch");
            fields.targetPid = pid;
            fields.targetCreationFileTime = creation + 1;
            evidence::StoreApiProcessCreateFields(changed, fields);
            checks.Check(!capture::CaptureApiCreatedProcessImage(source, creation, changed), "target-creation-mismatch");

            // actor代次与外部已核验sourceCreation不同，必须在复制目标句柄之前拒绝。
            changed = packet;
            fields = *evidence::ReadApiProcessCreateFields(packet);
            fields.actorCreationFileTime = creation + 1;
            evidence::StoreApiProcessCreateFields(changed, fields);
            checks.Check(!capture::CaptureApiCreatedProcessImage(source, creation, changed), "actor-creation-mismatch");
            fields = *evidence::ReadApiProcessCreateFields(packet);
            fields.magic = 0;
            evidence::StoreApiProcessCreateFields(changed, fields);
            checks.Check(!capture::CaptureApiCreatedProcessImage(source, creation, changed), "legacy-without-APC1");

            fields = *evidence::ReadApiProcessCreateFields(packet);
            fields.inputProcessHandle = 0;
            evidence::StoreApiProcessCreateFields(changed, fields);
            checks.Check(!capture::CaptureApiCreatedProcessImage(source, creation, changed), "zero-return-handle");
            fields.inputProcessHandle = static_cast<std::uint64_t>(std::numeric_limits<std::uintptr_t>::max() - 65536u);
            evidence::StoreApiProcessCreateFields(changed, fields);
            checks.Check(!capture::CaptureApiCreatedProcessImage(source, creation, changed), "invalid-nonpseudo-return-handle");
        }
    }

    // 输入runner日志流，仅查询自身真实重复句柄；无新进程、磁盘夹具、GUI或采集。
    int RunCreatedImageHandleTests(std::ostream& output)
    {
        Checks checks{output}; // 本次独立入口的判据累计器。
        auto source = DuplicateSelf(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION); // 原来源句柄。
        auto target = DuplicateSelf(PROCESS_QUERY_LIMITED_INFORMATION); // 模拟同一来源表中的原返回句柄。
        FILETIME created{}, exited{}, kernel{}, user{}; // 当前真实进程的时间输出。
        if (!source || !target || !GetProcessTimes(source.get(), &created, &exited, &kernel, &user))
        {
            output << "FAIL created-image-handles-setup error=" << GetLastError() << '\n';
            return 1;
        }
        const auto pid = GetCurrentProcessId(); // 只获取自身PID，不枚举或打开其它目标。
        const auto creation = (static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
        std::wstring path(32768, L'\0'); // 独立查询自身路径的宽字符缓冲。
        DWORD length = static_cast<DWORD>(path.size()); // 查询输入容量及输出字符数。
        if (!creation || !QueryFullProcessImageNameW(source.get(), 0, path.data(), &length) || !length)
        {
            output << "FAIL created-image-handles-path-setup error=" << GetLastError() << '\n';
            return 1;
        }
        path.resize(length);
        const auto bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(),
            static_cast<int>(path.size()), nullptr, 0, nullptr, nullptr); // 独立路径UTF-8字节数。
        if (bytes <= 0)
        {
            output << "FAIL created-image-handles-utf8-setup\n";
            return 1;
        }
        std::string expectedPath(static_cast<std::size_t>(bytes), '\0'); // 原生查询得到的路径比较基准。
        if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path.data(), static_cast<int>(path.size()),
            expectedPath.data(), bytes, nullptr, nullptr))
        {
            output << "FAIL created-image-handles-utf8-conversion\n";
            return 1;
        }

        // 成功路径必须返回自身真实路径与代次，不能只看optional非空。
        checks.Check(capture::CapturedProcessIdentityMatches(source.get(), pid, creation), "source-strong-identity");
        const auto image = capture::CaptureVerifiedProcessImage(source.get(), pid, creation); // 正式来源读取结果。
        checks.Check(image && image->pid == pid && image->creationFileTime == creation &&
            image->imagePath == expectedPath && image->name == evidence::CapturedImageName(expectedPath), "source-real-image-path");
        const auto packet = Packet(pid, creation, target.get()); // 仅内存合成，不声称真实子创建。
        if (!evidence::ReadApiProcessCreateFields(packet))
        {
            output << "FAIL created-image-handles-packet-setup\n";
            return 1;
        }
        const auto captured = capture::CaptureApiCreatedProcessImage(source.get(), creation, packet); // 正式同表复制入口。
        checks.Check(captured && captured->pid == pid && captured->creationFileTime == creation &&
            captured->imagePath == expectedPath && captured->name == evidence::CapturedImageName(expectedPath),
            "same-table-return-handle-real-path");
        CheckRejections(source.get(), pid, creation, packet, checks);

        // 关闭判据放最后：release后不新建句柄、文件或输出流，立即核对失效槽位。
        const auto closed = target.release(); // 即将关闭的真实句柄值，仅用于本次拒绝检查。
        if (!CloseHandle(closed))
        {
            output << "FAIL created-image-handles-close-setup error=" << GetLastError() << '\n';
            return 1;
        }
        const bool closedIdentityRejected = !capture::CapturedProcessIdentityMatches(closed, pid, creation);
        const bool closedReturnRejected = !capture::CaptureApiCreatedProcessImage(source.get(), creation, packet);
        checks.Check(closedIdentityRejected, "closed-handle-identity-rejected");
        checks.Check(closedReturnRejected, "closed-return-handle-rejected");
        output << "CREATED_IMAGE_HANDLES_ONLY checks=" << checks.count << " failures=" << checks.failures << '\n';
        return checks.failures ? 1 : 0;
    }
}
