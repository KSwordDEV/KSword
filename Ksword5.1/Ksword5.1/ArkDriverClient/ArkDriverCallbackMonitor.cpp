#include "ArkDriverClient.h"
#include "../../../shared/driver/KswordArkProcessCreateFactValidation.h"
#include "../../../shared/driver/KswordArkObjectHandleValidation.h" // 与离线读取共用完整wire约束。

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <iterator> // std::begin/end仅用于固定共享原因数组的完整复制。
#include <limits>
#include <sstream>
#include <utility>

static_assert(sizeof(KSWORD_ARK_CALLBACK_MONITOR_CONTROL_REQUEST) == 24U);
static_assert(sizeof(KSWORD_ARK_CALLBACK_MONITOR_STATUS_RESPONSE) == 56U);
static_assert(sizeof(KSWORD_ARK_CALLBACK_MONITOR_EVENT) == 1264U);
static_assert(sizeof(KSWORD_ARK_CALLBACK_MONITOR_READ_REQUEST) == 24U);
static_assert(offsetof(KSWORD_ARK_CALLBACK_MONITOR_READ_RESPONSE, records) == 72U);

namespace ksword::ark
{
    // 输入共享协议请求及原设备文件，输出完整wire；业务失败也保留真实诊断响应。
    IoResult DriverClient::controlThreadGate(DriverHandle& handle, const KSWORD_ARK_THREAD_GATE_REQUEST& request,
        KSWORD_ARK_THREAD_GATE_RESPONSE& output) const
    {
        static_assert(sizeof(request) == 80U && sizeof(output) == 184U); // 固定x64/Win32共同wire。
        output = {}; // IO或结构校验失败不保留上次记录。
        auto input = request; // 低层可写void*只借局部副本，不修改调用者。
        KSWORD_ARK_THREAD_GATE_RESPONSE draft{}; // 严格校验前不向上层发布。
        auto io = deviceIoControl(IOCTL_KSWORD_ARK_THREAD_GATE, &input,
            static_cast<unsigned long>(sizeof(input)), &draft, static_cast<unsigned long>(sizeof(draft)), &handle);
        if (!io.ok) return io; // 保留旧驱动、不支持设备和断开的实际IO错误。
        const auto& record = draft.record; // 同次实际目标记录。
        bool valid = io.bytesReturned == sizeof(draft) && draft.version == KSWORD_ARK_THREAD_GATE_VERSION &&
            draft.size == sizeof(draft) && draft.supported <= 1 && draft.active <= 1 &&
            draft.created <= KSWORD_ARK_THREAD_GATE_CAPACITY && draft.holdMilliseconds == 3000 &&
            record.state <= KSWORD_ARK_THREAD_GATE_BYPASSED; // 已定义状态与固定容量。
        if (record.state)
        {
            valid = valid && record.fact.targetPid == request.targetPid && record.fact.targetTid == request.targetTid &&
                record.fact.targetProcessCreation == request.targetProcessCreation &&
                record.fact.targetThreadCreation == request.targetThreadCreation && record.reason <= KSWORD_ARK_THREAD_GATE_UNLOADING;
        }
        if (request.operation != KSWORD_ARK_THREAD_GATE_QUERY && request.operation != KSWORD_ARK_THREAD_GATE_OPEN &&
            draft.status >= 0) valid = valid && draft.session == request.session; // 不接受跨会话成功回执。
        if (!valid)
        {
            io.ok = false;
            io.win32Error = ERROR_INVALID_DATA;
            io.message = "thread gate response invalid";
            return io;
        }
        output = draft; // 真实业务状态包括失败与PENDING，交给明确控制所有者解释。
        return io;
    }

    // 输入已打开设备与原游标/代次，输出严格绑定本次请求的v4响应；失败保持空结果。
    IoResult DriverClient::readCallbackObjectHandle(DriverHandle& handle,
        const KSWORD_ARK_OBJECT_HANDLE_REQUEST& request, KSWORD_ARK_OBJECT_HANDLE_RESPONSE& output) const
    {
        output = {}; // 失败不能残留上次事实。
        const bool probe = request.maxRecords == 0; // 探测不消费历史。
        IoResult invalid; // 非法请求在访问设备前拒绝。
        invalid.win32Error = ERROR_INVALID_PARAMETER;
        if (request.version != KSWORD_ARK_OBJECT_HANDLE_VERSION || request.size != sizeof(request) ||
            request.flags || request.maxRecords > KSWORD_ARK_OBJECT_HANDLE_MAX_RECORDS ||
            (probe && (request.afterSequence || !object_handle::EmptyEpoch(request.expectedEpoch))) ||
            (!probe && object_handle::EmptyEpoch(request.expectedEpoch))) return invalid;
        KSWORD_ARK_OBJECT_HANDLE_RESPONSE draft{}; // 本次拥有型wire，校验后才公开。
        auto input = request; // 低层void*只借用本地可写副本。
        auto io = deviceIoControl(IOCTL_KSWORD_ARK_CALLBACK_MONITOR_READ, &input,
            static_cast<unsigned long>(sizeof(input)), &draft, static_cast<unsigned long>(sizeof(draft)), &handle);
        if (!io.ok) return io; // 保留旧驱动、不兼容和设备失效的真实错误。
        const auto& header = draft.header; // 原响应与本次请求的绑定。
        if (io.bytesReturned != sizeof(draft) || header.returnedCount > request.maxRecords ||
            header.requestedAfter != request.afterSequence ||
            std::memcmp(header.requestedEpoch, request.expectedEpoch, 16) ||
            !object_handle::ValidBatch(header, std::span(draft.records,
                (std::min)(header.returnedCount, KSWORD_ARK_OBJECT_HANDLE_MAX_RECORDS))) ||
            (!probe && header.state == KSWORD_ARK_OBJECT_HANDLE_READY &&
                !(header.responseFlags & KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE) &&
                header.nextSequence - header.requestedAfter - header.lostBeforeFirst > request.maxRecords))
        {
            io.ok = false;
            io.win32Error = ERROR_INVALID_DATA;
            io.message = "callback object handle response invalid";
            return io; // 不发布部分wire或伪造空成功。
        }
        output = draft;
        return io;
    }
    // 原READ的线程事实能力；输入原游标/代次，输出实际IO错误或严格核验的完整拥有型响应。
    IoResult DriverClient::readCallbackThreadNotify(DriverHandle& handle,
        const KSWORD_ARK_THREAD_NOTIFY_REQUEST& request, KSWORD_ARK_THREAD_NOTIFY_RESPONSE& output) const
    {
        output = {}; // 失败不能保留调用前旧事实。
        const bool probe = request.maxRecords == 0; // 探测与正式消费分开。
        static constexpr unsigned char empty[16]{}; // 零代次不可认证正式游标。
        IoResult invalid; // 请求错误不访问设备。
        invalid.win32Error = ERROR_INVALID_PARAMETER;
        if (request.version != KSWORD_ARK_THREAD_NOTIFY_VERSION || request.size != sizeof(request) || request.flags ||
            request.maxRecords > KSWORD_ARK_THREAD_NOTIFY_MAX_RECORDS || (probe && request.afterSequence) ||
            (!probe && std::memcmp(request.expectedEpoch, empty, sizeof(empty)) == 0)) return invalid;
        KSWORD_ARK_THREAD_NOTIFY_RESPONSE draft{}; // 完整原IO wire先保留局部，不发布半条。
        auto input = request; // 原client低层使用void*，以本地可写副本传参，不丢弃const或改调用者数据。
        auto io = deviceIoControl(IOCTL_KSWORD_ARK_CALLBACK_MONITOR_READ, &input,
            static_cast<unsigned long>(sizeof(input)), &draft, static_cast<unsigned long>(sizeof(draft)), &handle);
        if (!io.ok) return io; // 旧驱动/设备失效均保持原IO错误，不视为无事件。
        const auto& h = draft.header; // 绑定原请求与本次响应的源状态。
        bool valid = io.bytesReturned == sizeof(draft) && h.version == KSWORD_ARK_THREAD_NOTIFY_VERSION &&
            h.size == sizeof(draft) && h.state <= KSWORD_ARK_THREAD_NOTIFY_EPOCH_CHANGED && !h.reserved0 &&
            h.returnedCount <= request.maxRecords && h.requestedAfter == request.afterSequence &&
            std::memcmp(h.requestedEpoch, request.expectedEpoch, sizeof(h.requestedEpoch)) == 0 &&
            !(h.responseFlags & ~(KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_OVERFLOW |
                KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_MORE_AVAILABLE | KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE));
        if (h.state == KSWORD_ARK_THREAD_NOTIFY_READY)
        {
            valid = valid && std::memcmp(h.captureEpoch, empty, sizeof(empty)) != 0 &&
                (h.categoryMask & KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD) &&
                (h.registeredMask & KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD) &&
                (probe || std::memcmp(h.captureEpoch, request.expectedEpoch, sizeof(h.captureEpoch)) == 0);
            if (!probe && !(h.responseFlags & KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_SNAPSHOT_RACE))
            {
                const auto first = h.latestSequence == 0 ? 0 : h.latestSequence >= KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY
                    ? h.latestSequence - KSWORD_ARK_CALLBACK_MONITOR_RING_CAPACITY + 1 : 1; // 按原环容量核覆盖边界。
                const auto lost = first && request.afterSequence < first - 1 ? first - 1 - request.afterSequence : 0;
                const auto base = request.afterSequence + lost; // 不溢出：base不超过本次真实latest。
                valid = valid && h.firstAvailableSequence == first && h.lostBeforeFirst == lost &&
                    h.nextSequence >= base && h.nextSequence <= h.latestSequence &&
                    h.nextSequence - base <= request.maxRecords &&
                    h.returnedCount <= h.nextSequence - base &&
                    (!!lost == !!(h.responseFlags & KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_OVERFLOW)) &&
                    ((h.nextSequence < h.latestSequence) == !!(h.responseFlags & KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_MORE_AVAILABLE));
            }
        }
        else valid = valid && h.returnedCount == 0 && h.nextSequence == request.afterSequence;
        auto sequence = request.afterSequence; // 原事实序号严格单调，不能用返回数组下标补造。
        for (std::size_t index = 0; valid && index < h.returnedCount; ++index)
        {
            const auto& f = draft.records[index]; // 原系统回调内冻结的对象身份。
            valid = f.sequence > sequence && f.sequence <= h.nextSequence && f.timeUtc100ns > 0 &&
                f.receiveQpc > 0 && f.qpcFrequency > 0 && f.sourcePid && f.sourceTid && f.targetPid && f.targetTid &&
                (f.operation == KSWORD_ARK_THREAD_NOTIFY_CREATE || f.operation == KSWORD_ARK_THREAD_NOTIFY_EXIT) &&
                !(f.flags & ~(KSWORD_ARK_THREAD_NOTIFY_SOURCE_STRONG | KSWORD_ARK_THREAD_NOTIFY_TARGET_STRONG)) &&
                (!(f.flags & KSWORD_ARK_THREAD_NOTIFY_SOURCE_STRONG) ||
                    (!f.sourceStatus && f.sourceProcessCreation && f.sourceThreadCreation)) &&
                (!(f.flags & KSWORD_ARK_THREAD_NOTIFY_TARGET_STRONG) ||
                    (!f.targetStatus && f.targetProcessCreation && f.targetThreadCreation));
            sequence = f.sequence;
        }
        if (!valid)
        {
            io.ok = false;
            io.win32Error = ERROR_INVALID_DATA;
            io.message = "callback thread notification response invalid";
            return io; // 无效wire不发布任何原生事实。
        }
        output = draft; // 只复制完整校验通过的本次实际IO结果。
        return io;
    }
    namespace
    {
    // 精确读原callback事实；输入为此前冻结的原生代次/序号，输出只在完整wire校验后发布。
    CallbackProcessCreateFactResult readCallbackProcessCreateFactImpl(const DriverClient& client,
        DriverHandle* handle, const std::array<std::uint8_t, 16>& expectedEpoch, const std::uint64_t sequence)
    {
        CallbackProcessCreateFactResult result; // 实际IO结果与暂未发布的事实。
        KSWORD_ARK_PROCESS_CREATE_FACT_REQUEST request{}; // 显式v2，不触碰旧v1游标格式。
        request.version = KSWORD_ARK_PROCESS_CREATE_FACT_VERSION;
        request.size = static_cast<unsigned long>(sizeof(request));
        request.sequence = sequence;
        std::memcpy(request.expectedEpoch, expectedEpoch.data(), expectedEpoch.size());
        if (sequence != 0 && process_create_fact::EpochEmpty(request.expectedEpoch))
        {
            result.io.win32Error = ERROR_INVALID_PARAMETER;
            result.io.message = "callback process-create fact requires the original capture epoch";
            return result;
        }
        // 使用wire可表示的完整容量，驱动或R3都不按分析门槛截断长命令行。
        std::vector<std::uint8_t> buffer(sizeof(KSWORD_ARK_PROCESS_CREATE_FACT_HEADER) +
            KSWORD_ARK_PROCESS_CREATE_FACT_MAX_BYTES); // 仅本次精确读取分配，不扩固定ring。
        result.io = client.deviceIoControl(IOCTL_KSWORD_ARK_CALLBACK_MONITOR_READ, &request,
            static_cast<unsigned long>(sizeof(request)), buffer.data(),
            static_cast<unsigned long>(buffer.size()), handle);
        if (!result.io.ok)
        {
            // STATUS_REVISION_MISMATCH在旧驱动上经系统映射为ERROR_REVISION_MISMATCH。
            result.unsupported = result.io.win32Error == ERROR_INVALID_FUNCTION ||
                result.io.win32Error == ERROR_NOT_SUPPORTED || result.io.win32Error == ERROR_INVALID_PARAMETER ||
                result.io.win32Error == ERROR_REVISION_MISMATCH;
            result.io.message = result.unsupported ? "callback process-create facts unsupported by current driver" :
                "callback process-create fact read failed, error=" + std::to_string(result.io.win32Error);
            return result;
        }
        KSWORD_ARK_PROCESS_CREATE_FACT_HEADER header{}; // 先在局部验证，不转交半条或坏响应。
        if (result.io.bytesReturned >= sizeof(header) && result.io.bytesReturned <= buffer.size())
        {
            std::memcpy(&header, buffer.data(), sizeof(header));
            if (header.sequence == sequence &&
                std::memcmp(header.requestedEpoch, request.expectedEpoch, sizeof(request.expectedEpoch)) == 0 &&
                process_create_fact::Valid(header, result.io.bytesReturned - sizeof(header)))
            {
                result.header = header;
                result.commandLineUtf16.assign(buffer.begin() + sizeof(header), buffer.begin() + result.io.bytesReturned);
                return result;
            }
        }
        result.io.ok = false;
        result.io.win32Error = ERROR_INVALID_DATA;
        result.io.message = "callback process-create fact response is incomplete or invalid";
        return result;
    }

    } // namespace

    // 复用原控制句柄，不建立采集会话，不按目标PID重开进程。
    CallbackProcessCreateFactResult DriverClient::readCallbackProcessCreateFact(DriverHandle& handle,
        const std::array<std::uint8_t, 16>& expectedEpoch, const std::uint64_t sequence) const
    {
        return readCallbackProcessCreateFactImpl(*this, &handle, expectedEpoch, sequence);
    }

    // 沿原设备访问入口临时取柄；失败保留原deviceIoControl诊断。
    CallbackProcessCreateFactResult DriverClient::readCallbackProcessCreateFact(
        const std::array<std::uint8_t, 16>& expectedEpoch, const std::uint64_t sequence) const
    {
        return readCallbackProcessCreateFactImpl(*this, nullptr, expectedEpoch, sequence);
    }

    namespace
    {
        bool isCallbackMonitorUnsupportedError(const unsigned long win32Error)
        {
            return win32Error == ERROR_INVALID_FUNCTION ||
                win32Error == ERROR_NOT_SUPPORTED ||
                win32Error == ERROR_INVALID_PARAMETER;
        }

        std::wstring fixedCallbackMonitorWideToString(
            const wchar_t* const buffer,
            const std::size_t maxChars)
        {
            if (buffer == nullptr || maxChars == 0U)
            {
                return {};
            }
            std::size_t length = 0U;
            while (length < maxChars && buffer[length] != L'\0')
            {
                ++length;
            }
            return std::wstring(buffer, buffer + length);
        }

        void parseCallbackMonitorStatus(
            CallbackMonitorStatusResult& result,
            const KSWORD_ARK_CALLBACK_MONITOR_STATUS_RESPONSE& response)
        {
            result.version = static_cast<std::uint32_t>(response.version);
            result.runtimeFlags = static_cast<std::uint32_t>(response.runtimeFlags);
            result.categoryMask = static_cast<std::uint32_t>(response.categoryMask);
            result.registeredCategoryMask = static_cast<std::uint32_t>(response.registeredCategoryMask);
            result.ringCapacity = static_cast<std::uint32_t>(response.ringCapacity);
            result.queuedCount = static_cast<std::uint32_t>(response.queuedCount);
            result.latestSequence = static_cast<std::uint64_t>(response.latestSequence);
            result.droppedCount = static_cast<std::uint64_t>(response.droppedCount);
            result.lastStatus = static_cast<long>(response.lastStatus);
            result.minifilterStartStatus = static_cast<long>(response.minifilterStartStatus);
            result.io.ntStatus = result.lastStatus;
        }

        CallbackMonitorStatusResult controlCallbackMonitorImpl(
            const DriverClient& client,
            DriverHandle* const handle,
            const unsigned long action,
            const unsigned long categoryMask)
        {
            CallbackMonitorStatusResult result{};
            KSWORD_ARK_CALLBACK_MONITOR_CONTROL_REQUEST request{};
            KSWORD_ARK_CALLBACK_MONITOR_STATUS_RESPONSE response{};

            request.version = KSWORD_ARK_CALLBACK_MONITOR_PROTOCOL_VERSION;
            request.size = sizeof(request);
            request.action = action;
            request.categoryMask = categoryMask & KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_ALL;
            result.io = client.deviceIoControl(
                IOCTL_KSWORD_ARK_CALLBACK_MONITOR_CONTROL,
                &request,
                static_cast<unsigned long>(sizeof(request)),
                &response,
                static_cast<unsigned long>(sizeof(response)),
                handle);
            result.unsupported = !result.io.ok &&
                isCallbackMonitorUnsupportedError(result.io.win32Error);
            if (result.io.bytesReturned >= sizeof(response))
            {
                parseCallbackMonitorStatus(result, response);
            }
            if (result.io.ok &&
                (result.io.bytesReturned != sizeof(response) ||
                 response.version != KSWORD_ARK_CALLBACK_MONITOR_PROTOCOL_VERSION ||
                 response.size != sizeof(response)))
            {
                result.io.ok = false;
                result.io.win32Error = ERROR_INVALID_DATA;
            }

            std::ostringstream stream;
            stream << "callback-monitor control action=" << action
                << ", ioctl=" << (result.io.ok ? "ok" : "fail")
                << ", win32=" << result.io.win32Error
                << ", mask=0x" << std::hex << result.categoryMask
                << ", registered=0x" << result.registeredCategoryMask
                << ", last=0x" << static_cast<unsigned long>(result.lastStatus)
                << std::dec << ", latest=" << result.latestSequence
                << ", dropped=" << result.droppedCount;
            result.io.message = stream.str();
            return result;
        }

        CallbackMonitorStatusResult queryCallbackMonitorStatusImpl(
            const DriverClient& client,
            DriverHandle* const handle)
        {
            CallbackMonitorStatusResult result{};
            KSWORD_ARK_CALLBACK_MONITOR_LOSS_RESPONSE response{}; // 请求大缓冲；旧驱动仍可返回原56字节前缀。

            result.io = client.deviceIoControl(
                IOCTL_KSWORD_ARK_CALLBACK_MONITOR_QUERY,
                nullptr,
                0UL,
                &response,
                static_cast<unsigned long>(sizeof(response)),
                handle);
            result.unsupported = !result.io.ok &&
                isCallbackMonitorUnsupportedError(result.io.win32Error);
            if (!result.io.ok)
            {
                result.io.message = result.unsupported
                    ? "IOCTL_KSWORD_ARK_CALLBACK_MONITOR_QUERY unsupported by current driver"
                    : "DeviceIoControl(IOCTL_KSWORD_ARK_CALLBACK_MONITOR_QUERY) failed, error=" +
                        std::to_string(result.io.win32Error);
                return result;
            }
            if ((result.io.bytesReturned != sizeof(response.status) && result.io.bytesReturned != sizeof(response)) ||
                response.status.version != KSWORD_ARK_CALLBACK_MONITOR_PROTOCOL_VERSION ||
                response.status.size != sizeof(response.status) ||
                (result.io.bytesReturned == sizeof(response) &&
                    (response.lossVersion != KSWORD_ARK_CALLBACK_MONITOR_LOSS_VERSION || response.lossSize != sizeof(response))))
            {
                result.io.ok = false;
                result.io.win32Error = ERROR_INVALID_DATA;
                result.io.message = "callback-monitor status response is invalid";
                return result;
            }

            parseCallbackMonitorStatus(result, response.status); // 旧状态字段仍来自完全相同的前缀。
            if (result.io.bytesReturned == sizeof(response)) // 只有完整已验证尾部才公开原因账。
            {
                result.lossDiagnosticsAvailable = true;
                result.lossControlBefore = response.controlBefore;
                result.lossControlAfter = response.controlAfter;
                result.lossControlStable = response.controlBefore == response.controlAfter && (response.controlBefore & 1ULL) == 0;
                std::copy(std::begin(response.lifetimeLoss), std::end(response.lifetimeLoss), result.lifetimeLoss);
                std::copy(std::begin(response.objectBusyLoss), std::end(response.objectBusyLoss), result.objectBusyLoss);
            }
            result.io.message = "callback-monitor status query succeeded";
            return result;
        }

        CallbackMonitorReadResult readCallbackMonitorImpl(
            const DriverClient& client,
            DriverHandle* const handle,
            const std::uint64_t afterSequence,
            const unsigned long maxRecords)
        {
            CallbackMonitorReadResult result{};
            const unsigned long requestedRecords = std::min<unsigned long>(
                maxRecords == 0UL ? KSWORD_ARK_CALLBACK_MONITOR_DEFAULT_READ_RECORDS : maxRecords,
                KSWORD_ARK_CALLBACK_MONITOR_MAX_READ_RECORDS);
            constexpr std::size_t responseHeaderBytes =
                offsetof(KSWORD_ARK_CALLBACK_MONITOR_READ_RESPONSE, records);
            const std::size_t outputBytes = responseHeaderBytes +
                (static_cast<std::size_t>(requestedRecords) * sizeof(KSWORD_ARK_CALLBACK_MONITOR_EVENT));
            KSWORD_ARK_CALLBACK_MONITOR_READ_REQUEST request{};
            std::vector<unsigned char> outputBuffer(outputBytes, 0U);

            request.version = KSWORD_ARK_CALLBACK_MONITOR_PROTOCOL_VERSION;
            request.size = sizeof(request);
            request.maxRecords = requestedRecords;
            request.afterSequence = afterSequence;
            result.io = client.deviceIoControl(
                IOCTL_KSWORD_ARK_CALLBACK_MONITOR_READ,
                &request,
                static_cast<unsigned long>(sizeof(request)),
                outputBuffer.data(),
                static_cast<unsigned long>(outputBuffer.size()),
                handle);
            result.unsupported = !result.io.ok &&
                isCallbackMonitorUnsupportedError(result.io.win32Error);
            if (!result.io.ok)
            {
                result.io.message = result.unsupported
                    ? "IOCTL_KSWORD_ARK_CALLBACK_MONITOR_READ unsupported by current driver"
                    : "DeviceIoControl(IOCTL_KSWORD_ARK_CALLBACK_MONITOR_READ) failed, error=" +
                        std::to_string(result.io.win32Error);
                return result;
            }
            if (result.io.bytesReturned < responseHeaderBytes)
            {
                result.io.ok = false;
                result.io.win32Error = ERROR_INSUFFICIENT_BUFFER;
                result.io.message = "callback-monitor read response header is incomplete";
                return result;
            }

            KSWORD_ARK_CALLBACK_MONITOR_READ_RESPONSE header{};
            std::memcpy(&header, outputBuffer.data(), responseHeaderBytes);
            if (header.version != KSWORD_ARK_CALLBACK_MONITOR_PROTOCOL_VERSION ||
                header.entrySize != sizeof(KSWORD_ARK_CALLBACK_MONITOR_EVENT) ||
                header.returnedCount > requestedRecords ||
                header.ringCapacity == 0UL)
            {
                result.io.ok = false;
                result.io.win32Error = ERROR_INVALID_DATA;
                result.io.message = "callback-monitor read protocol header is invalid";
                return result;
            }

            const std::size_t expectedResponseBytes = responseHeaderBytes +
                (static_cast<std::size_t>(header.returnedCount) * header.entrySize);
            if (header.size != expectedResponseBytes ||
                expectedResponseBytes != result.io.bytesReturned ||
                header.nextSequence > header.latestSequence ||
                (header.latestSequence == 0ULL &&
                 (header.firstAvailableSequence != 0ULL ||
                  header.nextSequence != 0ULL ||
                  header.returnedCount != 0UL)) ||
                (header.latestSequence != 0ULL &&
                 (header.firstAvailableSequence == 0ULL ||
                  header.firstAvailableSequence > header.latestSequence)) ||
                (afterSequence <= header.latestSequence &&
                 header.nextSequence < afterSequence) ||
                (afterSequence > header.latestSequence &&
                 (header.responseFlags & KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_OVERFLOW) == 0UL))
            {
                result.io.ok = false;
                result.io.win32Error = ERROR_INVALID_DATA;
                result.io.message = "callback-monitor cursor metadata is invalid";
                return result;
            }

            result.runtimeFlags = static_cast<std::uint32_t>(header.runtimeFlags);
            result.categoryMask = static_cast<std::uint32_t>(header.categoryMask);
            result.responseFlags = static_cast<std::uint32_t>(header.responseFlags);
            result.ringCapacity = static_cast<std::uint32_t>(header.ringCapacity);
            result.firstAvailableSequence = static_cast<std::uint64_t>(header.firstAvailableSequence);
            result.latestSequence = static_cast<std::uint64_t>(header.latestSequence);
            result.nextSequence = static_cast<std::uint64_t>(header.nextSequence);
            result.droppedCount = static_cast<std::uint64_t>(header.droppedCount);
            result.lostBeforeFirst = static_cast<std::uint64_t>(header.lostBeforeFirst);
            const unsigned char* const firstRecord = outputBuffer.data() + responseHeaderBytes;
            std::uint64_t effectiveAfterSequence = afterSequence;
            if (effectiveAfterSequence > result.latestSequence)
            {
                effectiveAfterSequence = 0ULL;
            }
            std::uint64_t expectedFirstSequence = 0ULL;
            if (header.returnedCount != 0UL)
            {
                if (effectiveAfterSequence == std::numeric_limits<std::uint64_t>::max())
                {
                    result.io.ok = false;
                    result.io.win32Error = ERROR_INVALID_DATA;
                    result.io.message = "callback-monitor event record is invalid";
                    return result;
                }
                expectedFirstSequence = std::max(
                    effectiveAfterSequence + 1ULL,
                    result.firstAvailableSequence);
            }
            result.records.reserve(static_cast<std::size_t>(header.returnedCount));
            std::uint64_t previousSequence = 0ULL;
            for (std::size_t recordIndex = 0U;
                 recordIndex < static_cast<std::size_t>(header.returnedCount);
                 ++recordIndex)
            {
                KSWORD_ARK_CALLBACK_MONITOR_EVENT packet{};
                std::memcpy(
                    &packet,
                    firstRecord + (recordIndex * header.entrySize),
                    sizeof(packet));
                if (packet.version != KSWORD_ARK_CALLBACK_MONITOR_PROTOCOL_VERSION ||
                    packet.size != sizeof(packet) ||
                    packet.sequence < header.firstAvailableSequence ||
                    packet.sequence > header.latestSequence ||
                    (recordIndex == 0U && packet.sequence != expectedFirstSequence) ||
                    (previousSequence != 0ULL && packet.sequence != previousSequence + 1ULL))
                {
                    result.io.ok = false;
                    result.io.win32Error = ERROR_INVALID_DATA;
                    result.io.message = "callback-monitor event record is invalid";
                    result.records.clear();
                    return result;
                }
                previousSequence = static_cast<std::uint64_t>(packet.sequence);

                CallbackMonitorEventRow record{};
                record.sequence = static_cast<std::uint64_t>(packet.sequence);
                record.timeUtc100ns = static_cast<std::int64_t>(packet.timeUtc100ns);
                record.category = static_cast<std::uint32_t>(packet.category);
                record.operation = static_cast<std::uint32_t>(packet.operation);
                record.flags = static_cast<std::uint32_t>(packet.flags);
                record.resultStatus = static_cast<long>(packet.resultStatus);
                record.originatingProcessId = static_cast<std::uint32_t>(packet.originatingProcessId);
                record.originatingThreadId = static_cast<std::uint32_t>(packet.originatingThreadId);
                record.targetProcessId = static_cast<std::uint32_t>(packet.targetProcessId);
                record.targetThreadId = static_cast<std::uint32_t>(packet.targetThreadId);
                record.parentProcessId = static_cast<std::uint32_t>(packet.parentProcessId);
                record.sessionId = static_cast<std::uint32_t>(packet.sessionId);
                record.originalAccess = static_cast<std::uint32_t>(packet.originalAccess);
                record.desiredAccess = static_cast<std::uint32_t>(packet.desiredAccess);
                record.objectType = static_cast<std::uint32_t>(packet.objectType);
                record.detailCode = static_cast<std::uint32_t>(packet.detailCode);
                record.address = static_cast<std::uint64_t>(packet.address);
                record.regionSize = static_cast<std::uint64_t>(packet.regionSize);
                record.processName = fixedCallbackMonitorWideToString(
                    packet.processName,
                    KSWORD_ARK_CALLBACK_MONITOR_PROCESS_NAME_CHARS);
                record.path = fixedCallbackMonitorWideToString(
                    packet.path,
                    KSWORD_ARK_CALLBACK_MONITOR_PATH_CHARS);
                result.records.push_back(std::move(record));
            }
            if (previousSequence != 0ULL && previousSequence != result.nextSequence)
            {
                result.io.ok = false;
                result.io.win32Error = ERROR_INVALID_DATA;
                result.io.message = "callback-monitor cursor metadata is invalid";
                result.records.clear();
                return result;
            }

            std::ostringstream stream;
            stream << "callback-monitor read returned=" << header.returnedCount
                << ", next=" << result.nextSequence
                << ", latest=" << result.latestSequence
                << ", lost=" << result.lostBeforeFirst
                << ", dropped=" << result.droppedCount;
            result.io.message = stream.str();
            return result;
        }
    }

    CallbackMonitorStatusResult DriverClient::controlCallbackMonitor(
        const unsigned long action,
        const unsigned long categoryMask) const
    {
        return controlCallbackMonitorImpl(*this, nullptr, action, categoryMask);
    }

    CallbackMonitorStatusResult DriverClient::controlCallbackMonitor(
        DriverHandle& handle,
        const unsigned long action,
        const unsigned long categoryMask) const
    {
        return controlCallbackMonitorImpl(*this, &handle, action, categoryMask);
    }

    CallbackMonitorStatusResult DriverClient::queryCallbackMonitorStatus() const
    {
        return queryCallbackMonitorStatusImpl(*this, nullptr);
    }

    CallbackMonitorStatusResult DriverClient::queryCallbackMonitorStatus(DriverHandle& handle) const
    {
        return queryCallbackMonitorStatusImpl(*this, &handle);
    }

    CallbackMonitorReadResult DriverClient::readCallbackMonitor(
        const std::uint64_t afterSequence,
        const unsigned long maxRecords) const
    {
        return readCallbackMonitorImpl(*this, nullptr, afterSequence, maxRecords);
    }

    CallbackMonitorReadResult DriverClient::readCallbackMonitor(
        DriverHandle& handle,
        const std::uint64_t afterSequence,
        const unsigned long maxRecords) const
    {
        return readCallbackMonitorImpl(*this, &handle, afterSequence, maxRecords);
    }
}
