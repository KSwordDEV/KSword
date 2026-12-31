#include "pch.h"
#include "../../shared/evidence/ApiInjectionFields.h"
#include "../../shared/evidence/ApiApcFields.h"
#include "../../shared/evidence/ApiContextFields.h"
#include "../../shared/evidence/ApiSectionMapFields.h"
#include "../../shared/evidence/ApiMemoryLifecycleFields.h"
#include "../../shared/evidence/ApiMemoryReadFields.h"
#include "../../shared/evidence/ApiContextReadFields.h"
#include "../../shared/evidence/ApiThreadSuspendFields.h"
#include "../../shared/evidence/ApiThreadResumeFields.h"
#include "../../shared/evidence/ApiProcessCreateFields.h"
#include "../../shared/evidence/ApiNativeProcessCreateFields.h"
#include "MonitorPipe.h"
#include "PendingMonitorPackets.h"
#include "../hook/HookCallStack.h"
#include "../hook/ApiContextRestoreObservation.h"
#include "../hook/ApiSectionMapReturnObservation.h"
#include "../hook/ApiSectionReferencePin.h"
#include "../../shared/usermode/backend/Common.h"
#include "../hook/ApiCallbackTransferObservation.h"
#include "MonitorCoverage.h"
#include "ApiMonitorMetadata.h"
#include "../MonitorAgent.h"
#include "../hook/HookEngine.h"
#include "MonitorDiagnostics.h"
#include <Aclapi.h>
#include <Sddl.h>
#include <map>
#include <utility>

namespace apimon
{
    // 一个真实Agent会话一个长寿命账本；历史ticket保留至逐一取消/来源退休，不按数量淘汰。
    class MonitorSectionReferenceSession final {
    public:
        struct Work {
            std::uint64_t next = 0, revision = 0;
            bool queued = false, pending = false, cancel = false, settled = false;
        };
        const std::uint64_t session;
        ApiSectionReferencePin pins;
        ks::r3::common::UniqueHandle host;
        const ks::winapi_monitor::InjectionEndpoint endpoint;
        std::mutex mutex;
        std::atomic_bool accepting{true};
        std::map<std::uint64_t, Work> work;
        Work emergency; // map插入失败时先封Capture，仅此一个未发布ticket仍有固定责任槽。
        std::uint64_t emergencyId = 0, head = 0, tail = 0, stopCursor = 0;
        ULONGLONG retryAfter = 0;
        bool closing = false, retired = false, busy = false, scanned = false, emergencyScanned = false;

        MonitorSectionReferenceSession(std::uint64_t actualSession, HANDLE actualHost,
            const ks::winapi_monitor::InjectionEndpoint& originalEndpoint)
            : session(actualSession), pins(actualSession), host(actualHost), endpoint(originalEndpoint) {}

        Work* Find(std::uint64_t id) noexcept
        {
            if (id && id == emergencyId) return &emergency;
            const auto found = work.find(id);
            return found == work.end() ? nullptr : &found->second;
        }
        void Enqueue(std::uint64_t id, Work& item) noexcept
        {
            item.pending = true;
            if (item.queued) return;
            item.queued = true;
            item.next = 0;
            if (auto* previous = Find(tail)) previous->next = id;
            else head = id;
            tail = id;
        }
    };

    std::uint32_t FlushPendingMonitorEvents(const std::uint32_t maxPacketsToFlush);

    std::uint32_t FlushCoverageSnapshot(std::uint32_t budget);
    static void FlushResumeProducerState();

    namespace
    {
        std::shared_ptr<const CoverageSnapshot> g_sendingCoverage;
        std::uint32_t g_coverageSendIndex = 0;
        std::atomic_uint64_t g_lastCoverageRevision{0};
        std::atomic_uint32_t g_eventFlushesActive{0};
        SRWLOCK g_pipeLock = SRWLOCK_INIT;              // g_pipeLock：保护 g_pipeHandle 的读写与发送序列。
        HANDLE g_pipeHandle = INVALID_HANDLE_VALUE;     // g_pipeHandle：当前已连接的命名管道句柄。
        // g_pipeHandleValue：无锁句柄快照，供 Hook 快速判断“是否监控管道句柄”，避免在 WriteFile Hook 中重入锁导致死锁。
        std::atomic_uintptr_t g_pipeHandleValue{ 0 };
        SRWLOCK g_queueLock = SRWLOCK_INIT;             // g_queueLock：保护待发送事件队列。
        constexpr std::uint32_t kMaxFlushBatchCount = 256;   // 单次发送上限；缓冲不占用目标程序继承的小线程栈。
        PendingMonitorPackets g_pendingPackets; // 初始常驻槽耗尽后按需增长，保留真实分配失败和控制预留。
        // g_pipeLock covers both the copy and the send, including concurrent explicit drains.
        std::array<ks::winapi_monitor::ApiMonitorEventPacket, kMaxFlushBatchCount> g_flushPacketBatch{};
        std::atomic_uint64_t g_droppedPacketCount{0};
        std::uint64_t g_reportedDroppedPacketCount = 0; // sender thread only
        std::uint64_t g_nextQueueTicket = 0; // 原FIFO本地水位；仅queue锁内递增，不上管道、不授来源权限。
        std::uint64_t g_dequeuedTicket = 0; // 原sender/pipe锁内推进，出队不代表写入。
        std::atomic_uint64_t g_writtenTicket{0}; // 只有原WriteFile整包完成才发布。
        using ResumeStage = Ksword::Evidence::ApiResumeProducerStage;
        using ResumeCounts = Ksword::Evidence::ApiResumeProducerCounters;
        std::array<std::array<std::atomic_uint64_t, Ksword::Evidence::kApiResumeProducerCounterCount>, 2> g_resumeCounts{};
        std::array<ResumeCounts, 2> g_sentResumeCounts{}; // 只由原sender使用。
        std::array<bool, 2> g_resumeStateSent{};
        std::uint64_t g_resumeStateRevision = 0;
        std::atomic_bool g_senderStopFlag{ false };    // g_senderStopFlag：后台发送线程停止信号。
        HANDLE g_queueWakeEvent = nullptr;             // g_queueWakeEvent：待发送事件唤醒事件。
        HANDLE g_senderStopEvent = nullptr;            // g_senderStopEvent：中断挂起 OVERLAPPED WriteFile 的手动复位停止事件。
        constexpr DWORD kPipeConnectPollMs = 200;       // kPipeConnectPollMs：等待客户端连接时的轮询间隔。
        constexpr DWORD kPipeConnectTimeoutMs = 45000;  // kPipeConnectTimeoutMs：等待 UI 侧连入的最大时长。
        using LoaderCalloutProbe = BOOLEAN (NTAPI*)(); // 原ntdll查询，只判断当前线程是否处于加载器通知中。
        std::atomic<LoaderCalloutProbe> g_loaderCalloutProbe{nullptr}; // 启动worker解析，Hook内不做模块查找。
        constexpr DWORD kTransferReturnDrainMs = 200; // 原返回封装之后的协作排空预算，不计入原API耗时。

        using SectionSession = MonitorSectionReferenceSession;
        using SectionPinStatus = ApiSectionReferencePinStatus;
        using SectionSlot = std::atomic<std::shared_ptr<SectionSession>>;
        // ticket销毁、移动和本地pin工作不污染原API分别保存的Win32/WSA错误。
        class SectionReferenceErrorScope final {
        public:
            SectionReferenceErrorScope() noexcept : error_(ReadHookLastError()), wsa_(ReadHookWsaError()) {}
            ~SectionReferenceErrorScope() { WriteHookWsaError(wsa_); WriteHookLastError(error_); }
        private:
            DWORD error_;
            int wsa_;
        };
        // 与原SenderThreadSlot相同：DLL退出不通过静态析构提前关闭未确认pin，显式Stop负责清退。
        std::atomic<SectionSlot*> g_sectionSlot{nullptr};

        std::shared_ptr<SectionSession> CurrentSectionSession() noexcept
        {
            const auto slot = g_sectionSlot.load(std::memory_order_acquire);
            return slot ? slot->load(std::memory_order_acquire) : std::shared_ptr<SectionSession>{};
        }

        void WakeSectionSender() noexcept
        {
            if (g_queueWakeEvent) ::SetEvent(g_queueWakeEvent);
        }

        void RecordSectionResult(const ApiSectionReferencePinResult& result) noexcept
        {
            APIMON_DIAG_MARK("section-pin-state", result.pinId, static_cast<std::uint64_t>(result.status));
            APIMON_DIAG_MARK("section-pin-copy", result.duplicateReturned, result.duplicateError);
            APIMON_DIAG_MARK("section-pin-type", static_cast<std::uint32_t>(result.type.ntStatus), result.type.error);
            APIMON_DIAG_MARK("section-pin-delivery", static_cast<DWORD>(result.response.disposition), result.error);
        }

        void PublishSectionResult(SectionSession& session, std::uint64_t id, SectionSession::Work& item,
            const ApiSectionReferencePinResult& result) noexcept
        {
            RecordSectionResult(result);
            item.pending = result.needsDelivery || result.status == SectionPinStatus::ResourceFailure;
            item.settled = !item.pending && (result.status == SectionPinStatus::Cancelled ||
                result.status == SectionPinStatus::Unknown || result.status == SectionPinStatus::Conflict);
            if (item.pending) session.Enqueue(id, item);
        }

        void StartSectionReferences(const MonitorConfig& config, HANDLE originalPipe) noexcept
        {
            namespace m = ks::winapi_monitor;
            try {
                if (config.transferHandoff.pipeName.empty()) return; // 原自动转交未启用，不另建端点。
                auto* slot = g_sectionSlot.load(std::memory_order_acquire);
                if (!slot) {
                    auto candidate = std::make_unique<SectionSlot>();
                    auto* expected = static_cast<SectionSlot*>(nullptr);
                    if (g_sectionSlot.compare_exchange_strong(expected, candidate.get())) slot = candidate.release();
                    else slot = expected;
                }
                if (slot->load()) return; // 旧会话未清退则不能覆盖其原宿主对象、pin或责任。
                const auto actualSession = CurrentMonitorSessionIdentity();
                ULONG peer = 0;
                if (!actualSession || !::GetNamedPipeClientProcessId(originalPipe, &peer) ||
                    peer != config.transferHandoff.hostPid || !config.transferHandoff.hostCreation ||
                    config.transferHandoff.token.empty() || config.transferHandoff.token.size() >= 128) {
                    APIMON_DIAG_MARK("section-host-admission", peer, ERROR_ACCESS_DENIED);
                    return;
                }
                // 首次从原监控管道实际客户端取得对象，再核冻结creation；以后只借此对象，不按PID重绑。
                ks::r3::common::UniqueHandle host(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, peer));
                const auto openError = host.valid() ? ERROR_SUCCESS : ::GetLastError();
                ULONG verifiedPeer = 0;
                if (!host.valid() || ::GetProcessId(host.get()) != peer ||
                    m::SectionReferenceProcessCreation(host.get()) != config.transferHandoff.hostCreation ||
                    ::WaitForSingleObject(host.get(), 0) != WAIT_TIMEOUT ||
                    !::GetNamedPipeClientProcessId(originalPipe, &verifiedPeer) || verifiedPeer != peer) {
                    APIMON_DIAG_MARK("section-host-admission", peer, openError ? openError : ERROR_INVALID_OWNER);
                    return;
                }
                // 构造失败时仍由外层UniqueHandle清退；构造体内不得先接管再抛导致双关。
                auto session = std::make_shared<SectionSession>(actualSession, nullptr, config.transferHandoff);
                session->host = std::move(host);
                slot->store(std::move(session), std::memory_order_release);
            } catch (...) { APIMON_DIAG_MARK("section-host-admission", 0, ERROR_NOT_ENOUGH_MEMORY); }
        }

        void BeginSectionReferenceStop(const std::shared_ptr<SectionSession>& session) noexcept
        {
            if (!session) return;
            session->accepting.store(false, std::memory_order_release);
            std::lock_guard lock(session->mutex);
            session->closing = true; // 原sender分批扫历史并取消，不在业务线程或此锁中等待I/O。
            WakeSectionSender();
        }

        bool RetireSectionReferences(const std::shared_ptr<SectionSession>& session) noexcept
        {
            if (!session) return true;
            std::lock_guard lock(session->mutex);
            if (session->retired) return true;
            if (session->busy) return false;
            // 原持有宿主对象真实signal才证明接收地址空间已结束；不把超时/断管当退休。
            const bool hostEnded = ::WaitForSingleObject(session->host.get(), 0) == WAIT_OBJECT_0;
            if (!hostEnded && (!session->closing || !session->scanned ||
                (session->emergencyId && !session->emergencyScanned) || session->head || session->pins.Outstanding())) return false;
            session->accepting.store(false, std::memory_order_release);
            if (!session->pins.ReleaseAfterReceiverRetired()) return false;
            session->retired = true;
            session->head = session->tail = 0;
            session->host.reset();
            return true; // 全部原ticket已有认证Cancel/拒绝终态，或原宿主地址空间真实终结。
        }

        bool FlushSectionReferenceRequests() noexcept
        {
            auto session = CurrentSectionSession();
            if (!session || RetireSectionReferences(session)) return false;
            std::uint64_t id = 0, revision = 0;
            bool cancel = false;
            {
                std::lock_guard lock(session->mutex);
                if (session->busy || session->retired || ::GetTickCount64() < session->retryAfter) return false;
                // Stop只由原sender递增扫一次历史，避免持锁批量取消拖住尚在返回的原业务线程。
                if (session->closing && !session->scanned) {
                    const auto next = session->work.upper_bound(session->stopCursor);
                    if (next == session->work.end()) session->scanned = true;
                    else { id = next->first; session->stopCursor = id; }
                }
                if (!id && session->closing && session->emergencyId && !session->emergencyScanned) {
                    session->emergencyScanned = true;
                    id = session->emergencyId;
                }
                if (!id && session->head) {
                    id = session->head;
                    auto* item = session->Find(id);
                    session->head = item->next;
                    if (!session->head) session->tail = 0;
                    item->next = 0;
                    item->queued = false;
                }
                if (!id) return false;
                auto& item = *session->Find(id);
                if (session->closing) { item.cancel = true; ++item.revision; }
                if (item.settled || (!session->closing && !item.pending)) return true;
                cancel = item.cancel;
                revision = item.revision;
                session->busy = true;
            }
            ApiSectionReferencePinResult result;
            bool transportOnly = false;
            try {
                if (cancel) result = session->pins.Cancel(id);
                if (!cancel || result.needsDelivery) {
                    ks::r3::common::UniqueHandle pipe(::CreateFileW(session->endpoint.pipeName.c_str(),
                        GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr));
                    if (pipe.valid()) {
                        DWORD mode = PIPE_READMODE_MESSAGE;
                        if (::SetNamedPipeHandleState(pipe.get(), &mode, nullptr, nullptr))
                            result = session->pins.Exchange(id, pipe.get(), session->host.get(), session->endpoint);
                        else { transportOnly = true; result.error = ::GetLastError(); }
                    } else { transportOnly = true; result.error = ::GetLastError(); }
                }
            } catch (...) { transportOnly = true; result.error = ERROR_NOT_ENOUGH_MEMORY; }
            if (transportOnly) {
                result.status = SectionPinStatus::Pending;
                result.needsDelivery = true;
                APIMON_DIAG_MARK("section-transport-retry", id, result.error); // 无pin/ACK新事实，不输出默认值冒充复制或类型结果。
            }
            bool immediatelyReady = false;
            {
                std::lock_guard lock(session->mutex);
                auto& item = *session->Find(id);
                session->busy = false;
                if (item.revision == revision && !transportOnly) PublishSectionResult(*session, id, item, result);
                else session->Enqueue(id, item); // Complete/Cancel在旧回执在途时更新，旧结果不能抹掉新债。
                session->retryAfter = result.needsDelivery || result.status == SectionPinStatus::ResourceFailure
                    ? ::GetTickCount64() + 25 : 0;
                immediatelyReady = !session->retryAfter && (session->head || (session->closing && !session->scanned));
            }
            return immediatelyReady;
        }

        struct PipeSecurity
        {
            PSECURITY_DESCRIPTOR descriptor = nullptr;
            PACL acl = nullptr;
            ~PipeSecurity()
            {
                if (acl) ::LocalFree(acl);
                if (descriptor) ::LocalFree(descriptor);
            }
        };

        bool BuildPipeSecurity(const std::wstring& controllerSid, PipeSecurity& security,
            SECURITY_ATTRIBUTES& attributes, std::wstring* errorTextOut)
        {
            if (controllerSid.empty()) return true;
            PSID controller = nullptr;
            if (!::ConvertStringSidToSidW(controllerSid.c_str(), &controller))
            {
                if (errorTextOut) *errorTextOut = L"ConvertStringSidToSidW failed. error=" + std::to_wstring(::GetLastError());
                return false;
            }
            SID_IDENTIFIER_AUTHORITY systemAuthority = SECURITY_NT_AUTHORITY;
            PSID systemSid = nullptr;
            if (!::AllocateAndInitializeSid(&systemAuthority, 1, SECURITY_LOCAL_SYSTEM_RID,
                0, 0, 0, 0, 0, 0, 0, &systemSid))
            {
                const DWORD error = ::GetLastError();
                ::LocalFree(controller);
                if (errorTextOut) *errorTextOut = L"AllocateAndInitializeSid failed. error=" + std::to_wstring(error);
                return false;
            }
            EXPLICIT_ACCESSW entries[2]{};
            entries[0].grfAccessPermissions = GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE;
            entries[0].grfAccessMode = GRANT_ACCESS;
            entries[0].grfInheritance = NO_INHERITANCE;
            entries[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
            entries[0].Trustee.TrusteeType = TRUSTEE_IS_USER;
            entries[0].Trustee.ptstrName = reinterpret_cast<LPWSTR>(controller);
            entries[1].grfAccessPermissions = GENERIC_ALL;
            entries[1].grfAccessMode = GRANT_ACCESS;
            entries[1].grfInheritance = NO_INHERITANCE;
            entries[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
            entries[1].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
            entries[1].Trustee.ptstrName = reinterpret_cast<LPWSTR>(systemSid);
            const DWORD aclError = ::SetEntriesInAclW(2, entries, nullptr, &security.acl);
            ::FreeSid(systemSid);
            ::LocalFree(controller);
            if (aclError != ERROR_SUCCESS)
            {
                if (errorTextOut) *errorTextOut = L"SetEntriesInAclW for monitor pipe failed. error=" + std::to_wstring(aclError);
                return false;
            }
            security.descriptor = static_cast<PSECURITY_DESCRIPTOR>(::LocalAlloc(LPTR, SECURITY_DESCRIPTOR_MIN_LENGTH));
            if (!security.descriptor || !::InitializeSecurityDescriptor(security.descriptor, SECURITY_DESCRIPTOR_REVISION)
                || !::SetSecurityDescriptorDacl(security.descriptor, TRUE, security.acl, FALSE))
            {
                const DWORD error = ::GetLastError();
                if (errorTextOut) *errorTextOut = L"build monitor pipe security descriptor failed. error=" + std::to_wstring(error);
                return false;
            }
            attributes.nLength = sizeof(attributes);
            attributes.lpSecurityDescriptor = security.descriptor;
            attributes.bInheritHandle = FALSE;
            return true;
        }

        // SenderThreadSlot 作用：
        // - 输入：无；
        // - 处理：返回后台发送线程的唯一持有槽位，槽位本身故意泄漏到进程结束；
        // - 返回：std::unique_ptr<std::thread> 引用，正常 StopMonitorPipeServer 仍会 join/reset。
        // - 原因：目标进程退出时 DLL 静态析构可能早于 worker 线程完成；若静态 std::thread 仍 joinable，
        //   MSVC CRT 会调用 std::terminate，表现为 0xC0000409。泄漏槽位让显式 Stop 负责清理，异常退出交给 OS 回收。
        std::unique_ptr<std::thread>& SenderThreadSlot()
        {
            static auto* const senderThreadPointer = new std::unique_ptr<std::thread>();
            return *senderThreadPointer;
        }

        // CopyWideTextRaw 作用：
        // - 输入：sourceText 为可空宽字符串，targetBuffer/charCount 为目标定长缓冲；
        // - 处理：按 maxChars 限制复制并始终补 NUL，不进行堆分配；
        // - 返回：无返回值，调用者直接使用 targetBuffer。
        void CopyWideTextRaw(
            const wchar_t* const sourceText,
            wchar_t* const targetBuffer,
            const std::size_t charCount,
            const std::size_t maxChars)
        {
            if (targetBuffer == nullptr || charCount == 0)
            {
                return;
            }

            const std::size_t copyLimit = std::min<std::size_t>(charCount - 1, maxChars);
            std::size_t copyLength = 0;
            if (sourceText != nullptr)
            {
                while (copyLength < copyLimit && sourceText[copyLength] != L'\0')
                {
                    targetBuffer[copyLength] = sourceText[copyLength];
                    ++copyLength;
                }
            }
            targetBuffer[copyLength] = L'\0';
        }

        // CopyWideText 作用：
        // - 输入：sourceText 为 std::wstring，targetBuffer/charCount 为协议包字段；
        // - 处理：复用 Raw 版本完成截断复制；
        // - 返回：无返回值，仅写入目标缓冲。
        void CopyWideText(const std::wstring& sourceText, wchar_t* const targetBuffer, const std::size_t charCount)
        {
            CopyWideTextRaw(sourceText.c_str(), targetBuffer, charCount, sourceText.size());
        }

        // QueryNow100ns：无输入；返回发送现场的精确UTC FILETIME数值，供原事件包头使用。
        // 与callback入口及首业务样本使用同一取时来源；不回填时间或放宽真实先后判据。
        std::uint64_t QueryNow100ns()
        {
            FILETIME fileTimeValue{}; // 此次实际发送时刻，不复用入口、请求或上一次采样值。
            ::GetSystemTimePreciseAsFileTime(&fileTimeValue);

            ULARGE_INTEGER largeValue{}; // 无损合并FILETIME高低位，保持原100ns单位和包格式。
            largeValue.LowPart = fileTimeValue.dwLowDateTime;
            largeValue.HighPart = fileTimeValue.dwHighDateTime;
            return static_cast<std::uint64_t>(largeValue.QuadPart);
        }

        void ClosePipeLocked(bool discardBuffered = false)
        {
            // 先清空无锁快照，确保 Hook 侧不会在关闭阶段继续把该句柄当作可用监控管道。
            g_pipeHandleValue.store(0);
            if (g_pipeHandle != INVALID_HANDLE_VALUE)
            {
                // 关闭阶段不再 FlushFileBuffers，避免 UI 已断开或停止读取时把目标线程卡死。
                (void)::CancelIoEx(g_pipeHandle, nullptr);
                APIMON_DIAG_MARK("pipe-close",g_lastCoverageRevision.load(),discardBuffered ? 1 : 0);
                // DisconnectNamedPipe discards unread bytes. Graceful close
                // leaves completed writes available to the reader until EOF.
                if(discardBuffered)(void)::DisconnectNamedPipe(g_pipeHandle);
                ::CloseHandle(g_pipeHandle);
                g_pipeHandle = INVALID_HANDLE_VALUE;
            }
        }

        // WritePendingPacketLocked 作用：
        // - 输入：当前原缓冲字节范围及调用者独占持有的writeEvent；
        // - 处理：等待本次原I/O终态，取消时也先结算OVERLAPPED，再允许缓冲/事件复用；
        // - 返回：只有成功GetOverlappedResult才给出可信字节数，未知错误不冒零字节完成。
        struct PendingPipeWrite
        {
            DWORD bytes = 0;
            bool bytesKnown = false;
            bool mayContinue = false;
        };
        PendingPipeWrite WritePendingBytesLocked(const void* data, DWORD byteCount, const HANDLE writeEvent)
        {
            if (g_pipeHandle == INVALID_HANDLE_VALUE || g_senderStopFlag.load() || !data || !byteCount)
            {
                return {};
            }

            if (writeEvent == nullptr || ::ResetEvent(writeEvent) == FALSE)
            {
                return {};
            }

            OVERLAPPED overlappedValue{};
            overlappedValue.hEvent = writeEvent;
            DWORD bytesWritten = 0;
            bool writeComplete = false;
            bool bytesKnown = false;
            const BOOL writeStarted = ::WriteFile(
                g_pipeHandle,
                data,
                byteCount,
                nullptr,
                &overlappedValue);
            if (writeStarted != FALSE)
            {
                writeComplete = ::GetOverlappedResult(
                    g_pipeHandle,
                    &overlappedValue,
                    &bytesWritten,
                    FALSE) != FALSE;
                bytesKnown = writeComplete;
            }
            else if (::GetLastError() == ERROR_IO_PENDING)
            {
                HANDLE waitHandles[] = { writeEvent, g_senderStopEvent };
                const DWORD waitResult = ::WaitForMultipleObjects(
                    static_cast<DWORD>(std::size(waitHandles)),
                    waitHandles,
                    FALSE,
                    INFINITE);
                if (waitResult == WAIT_OBJECT_0)
                {
                    writeComplete = ::GetOverlappedResult(
                        g_pipeHandle,
                        &overlappedValue,
                        &bytesWritten,
                        FALSE) != FALSE;
                    bytesKnown = writeComplete;
                }
                else
                {
                    // 停止信号或等待异常时，必须先完成取消并等待实际完成，
                    // 否则原OVERLAPPED/缓冲离开作用域后仍可能被内核访问。
                    (void)::CancelIoEx(g_pipeHandle, &overlappedValue);
                    (void)::WaitForSingleObject(writeEvent, INFINITE);
                    bytesKnown = ::GetOverlappedResult(
                        g_pipeHandle,
                        &overlappedValue,
                        &bytesWritten,
                        FALSE) != FALSE;
                }
            }

            if (!bytesKnown || bytesWritten > byteCount) return {};
            APIMON_DIAG_ADD(PipeBytes,bytesWritten);
            return {bytesWritten, true, writeComplete && bytesWritten != 0};
        }

        bool WritePendingPacketLocked(const ks::winapi_monitor::ApiMonitorEventPacket& packetValue,
            const HANDLE writeEvent)
        {
            const auto written = WritePendingBytesLocked(&packetValue, static_cast<DWORD>(sizeof(packetValue)), writeEvent);
            return written.mayContinue && written.bytesKnown && written.bytes == sizeof(packetValue);
        }

        // 单包调用保持原资源责任；普通FIFO批次显式借用自己的同一个事件。
        bool WritePendingPacketLocked(const ks::winapi_monitor::ApiMonitorEventPacket& packetValue)
        {
            const ks::r3::common::UniqueHandle writeEvent(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
            return WritePendingPacketLocked(packetValue, writeEvent.get());
        }

        // EnsureSenderThreadStarted 作用：
        // - 输入：errorTextOut 接收创建停止事件或发送线程失败的诊断，可为空；
        // - 处理：准备队列唤醒/停止事件，并在当前会话没有发送线程时创建唯一发送线程；
        // - 返回：发送线程可用时为 true，创建任何必要同步对象失败时为 false。
        bool EnsureSenderThreadStarted(std::wstring* errorTextOut)
        {
            if (g_queueWakeEvent == nullptr)
            {
                g_queueWakeEvent = ::CreateEventW(nullptr, FALSE, FALSE, nullptr);
                if (g_queueWakeEvent == nullptr)
                {
                    if (errorTextOut != nullptr)
                    {
                        *errorTextOut = L"CreateEventW for monitor queue wake failed. error=" + std::to_wstring(::GetLastError());
                    }
                    return false;
                }
            }
            if (g_senderStopEvent == nullptr)
            {
                g_senderStopEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
                if (g_senderStopEvent == nullptr)
                {
                    if (errorTextOut != nullptr)
                    {
                        *errorTextOut = L"CreateEventW for monitor sender stop failed. error=" + std::to_wstring(::GetLastError());
                    }
                    return false;
                }
            }

            std::unique_ptr<std::thread>& senderThread = SenderThreadSlot();
            if (senderThread != nullptr && senderThread->joinable())
            {
                return true;
            }

            g_senderStopFlag.store(false);
            (void)::ResetEvent(g_senderStopEvent);
            senderThread = std::make_unique<std::thread>([]() {
                // senderBypassScope：
                // - 输入：无；
                // - 处理：后台 pipe 发送线程的 WaitForSingleObject/WriteFile/CloseHandle 等基础 API 不进入监控事件流；
                // - 返回：无返回值，作用域覆盖线程完整生命周期。
                // - 原因：Agent 内部发送线程若被自身 hook 监控，会形成 NtWaitForSingleObject 等事件风暴，严重时拖垮目标进程。
                ScopedInlineHookInternalBypass senderBypassScope;
                while (!g_senderStopFlag.load())
                {
                    (void)FlushPendingMonitorEvents(256);
                    FlushResumeProducerState();
                    (void)FlushCoverageSnapshot(64);
                    if (g_senderStopFlag.load())
                    {
                        break;
                    }
                    const bool sectionReady = FlushSectionReferenceRequests(); // 原线程只在业务队列批次之间交付引用。

                    const auto latest=LatestCoverageSnapshot();
                    ::AcquireSRWLockShared(&g_queueLock);
                    const bool pendingEvents=!g_pendingPackets.Empty();
                    ::ReleaseSRWLockShared(&g_queueLock);
                    if(sectionReady||pendingEvents||g_sendingCoverage||(latest&&latest->revision!=g_lastCoverageRevision.load())) {
                        // A 12k-item snapshot must not incur a 25ms sleep after
                        // every 64 packets. Pipe backpressure already bounds us.
                        ::Sleep(0);continue;
                    }

                    const DWORD waitResult = (g_queueWakeEvent != nullptr)
                        ? ::WaitForSingleObject(g_queueWakeEvent, 25)
                        : WAIT_TIMEOUT;
                    if (waitResult != WAIT_OBJECT_0 && waitResult != WAIT_TIMEOUT)
                    {
                        ::Sleep(25);
                    }
                }
                // 关闭普通写入后仍由原sender持有取消责任；超时/断管不能释放远端可能正在复制的pin。
                const auto sectionSession = CurrentSectionSession();
                BeginSectionReferenceStop(sectionSession);
                while (!RetireSectionReferences(sectionSession)) {
                    if (FlushSectionReferenceRequests()) { ::Sleep(0); continue; }
                    const auto waited = g_queueWakeEvent ? ::WaitForSingleObject(g_queueWakeEvent, 25) : WAIT_FAILED;
                    if (waited != WAIT_OBJECT_0 && waited != WAIT_TIMEOUT) ::Sleep(25);
                }
            });
            return true;
        }

        bool WaitForClientConnection(const HANDLE pipeHandle, const MonitorConfig& configValue, std::wstring* errorTextOut)
        {
            HANDLE connectEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (connectEvent == nullptr)
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = L"CreateEventW for ConnectNamedPipe failed. error=" + std::to_wstring(::GetLastError());
                }
                return false;
            }

            OVERLAPPED overlappedValue{};
            overlappedValue.hEvent = connectEvent;

            const auto cancelAndDrainPendingConnect = [&]() {
                DWORD ignoredTransferredBytes = 0;
                (void)::CancelIoEx(pipeHandle, &overlappedValue);
                (void)::GetOverlappedResult(pipeHandle, &overlappedValue, &ignoredTransferredBytes, TRUE);
            };

            bool connected = false;
            const BOOL connectOk = ::ConnectNamedPipe(pipeHandle, &overlappedValue);
            if (connectOk != FALSE)
            {
                connected = true;
            }
            else
            {
                DWORD lastError = ::GetLastError();
                if (lastError == ERROR_PIPE_CONNECTED)
                {
                    connected = true;
                    ::SetEvent(connectEvent);
                }
                else if (lastError == ERROR_IO_PENDING)
                {
                    DWORD waitedMs = 0;
                    while (waitedMs < kPipeConnectTimeoutMs)
                    {
                        if (StopRequested() || IsStopFlagPresent(configValue))
                        {
                            cancelAndDrainPendingConnect();
                            if (errorTextOut != nullptr)
                            {
                                *errorTextOut = L"ConnectNamedPipe canceled because stop was requested before UI connected.";
                            }
                            ::CloseHandle(connectEvent);
                            return false;
                        }

                        const DWORD waitResult = ::WaitForSingleObject(connectEvent, kPipeConnectPollMs);
                        if (waitResult == WAIT_OBJECT_0)
                        {
                            DWORD transferredBytes = 0;
                            if (::GetOverlappedResult(pipeHandle, &overlappedValue, &transferredBytes, FALSE) != FALSE
                                || ::GetLastError() == ERROR_PIPE_CONNECTED)
                            {
                                connected = true;
                                break;
                            }

                            lastError = ::GetLastError();
                            if (errorTextOut != nullptr)
                            {
                                *errorTextOut = L"ConnectNamedPipe overlapped completion failed. error=" + std::to_wstring(lastError);
                            }
                            ::CloseHandle(connectEvent);
                            return false;
                        }
                        if (waitResult != WAIT_TIMEOUT)
                        {
                            cancelAndDrainPendingConnect();
                            if (errorTextOut != nullptr)
                            {
                                *errorTextOut = L"WaitForSingleObject for ConnectNamedPipe failed. error=" + std::to_wstring(::GetLastError());
                            }
                            ::CloseHandle(connectEvent);
                            return false;
                        }

                        waitedMs += kPipeConnectPollMs;
                    }

                    if (!connected)
                    {
                        cancelAndDrainPendingConnect();
                        if (errorTextOut != nullptr)
                        {
                            *errorTextOut = L"ConnectNamedPipe timed out waiting for WinAPIDock client.";
                        }
                        ::CloseHandle(connectEvent);
                        return false;
                    }
                }
                else
                {
                    if (errorTextOut != nullptr)
                    {
                        *errorTextOut = L"ConnectNamedPipe start failed. error=" + std::to_wstring(lastError);
                    }
                    ::CloseHandle(connectEvent);
                    return false;
                }
            }

            ::CloseHandle(connectEvent);
            return connected;
        }
    }

    MonitorSectionReferenceTicket::~MonitorSectionReferenceTicket()
    {
        CancelMonitorSectionReference(*this); // 原wrapper异常离开或漏走最终包时仍撤销引用资格。
    }

    MonitorSectionReferenceTicket::MonitorSectionReferenceTicket(MonitorSectionReferenceTicket&& other) noexcept
        : session_(std::move(other.session_)), pinId_(std::exchange(other.pinId_, 0)) {}

    MonitorSectionReferenceTicket& MonitorSectionReferenceTicket::operator=(MonitorSectionReferenceTicket&& other) noexcept
    {
        if (this != &other) {
            CancelMonitorSectionReference(*this);
            session_ = std::move(other.session_);
            pinId_ = std::exchange(other.pinId_, 0);
        }
        return *this;
    }

    MonitorSectionReferenceTicket CaptureMonitorSectionReference(HANDLE originalSection, std::uint64_t operation) noexcept
    {
        SectionReferenceErrorScope errors;
        ScopedInlineHookInternalBypass bypass;
        MonitorSectionReferenceTicket ticket;
        if (!ActiveConfig().enableMemory || StopRequested() || EventsPaused() || !CurrentThreadTracked()) return ticket;
        const auto session = CurrentSectionSession();
        if (!session || !session->accepting.load(std::memory_order_acquire) ||
            session->session != CurrentMonitorSessionIdentity()) return ticket;
        // 与退休串行；此锁内仅本地Capture/Cancel，不开管道、不等待ACK或原sender的I/O。
        std::lock_guard lock(session->mutex);
        if (session->retired || session->closing || !session->accepting.load(std::memory_order_acquire)) return ticket;
        const auto captured = session->pins.Capture(originalSection, operation);
        RecordSectionResult(captured);
        if (!captured.pinId) return ticket;
        SectionSession::Work* item = nullptr;
        bool inserted = false;
        try {
            const auto entry = session->work.try_emplace(captured.pinId);
            item = &entry.first->second;
            inserted = entry.second;
        } catch (...) {
            // 已持pin的责任不能因调度节点分配失败而丢失；封住后续Capture，固定槽交原sender取消。
            session->accepting.store(false, std::memory_order_release);
            session->emergencyId = captured.pinId;
            item = &session->emergency;
            APIMON_DIAG_MARK("section-work-allocation", captured.pinId, ERROR_NOT_ENOUGH_MEMORY);
        }
        if (!inserted || captured.status != SectionPinStatus::Captured) {
            item->cancel = true;
            ++item->revision;
            PublishSectionResult(*session, captured.pinId, *item, session->pins.Cancel(captured.pinId));
            WakeSectionSender();
            return ticket;
        }
        ticket.session_ = session;
        ticket.pinId_ = captured.pinId;
        return ticket;
    }

    void CancelMonitorSectionReference(MonitorSectionReferenceTicket& ticket) noexcept
    {
        SectionReferenceErrorScope errors;
        ScopedInlineHookInternalBypass bypass;
        auto session = std::move(ticket.session_);
        const auto id = std::exchange(ticket.pinId_, 0);
        if (!session || !id) return;
        std::lock_guard lock(session->mutex);
        auto* item = session->Find(id);
        if (session->retired || !item) return;
        item->cancel = true;
        ++item->revision;
        PublishSectionResult(*session, id, *item, session->pins.Cancel(id));
        WakeSectionSender();
    }

    void CompleteMonitorSectionReference(MonitorSectionReferenceTicket& ticket,
        const ks::winapi_monitor::ApiMonitorEventPacket& finalPacket, bool queued) noexcept
    {
        SectionReferenceErrorScope errors;
        ScopedInlineHookInternalBypass bypass;
        auto session = std::move(ticket.session_);
        const auto id = std::exchange(ticket.pinId_, 0);
        if (!session || !id) return;
        std::lock_guard lock(session->mutex);
        auto* item = session->Find(id);
        if (session->retired || !item) return;
        ++item->revision;
        ApiSectionReferencePinResult result;
        if (queued && !session->closing && !item->cancel) {
            result = session->pins.Complete(id, finalPacket); // 原AASM2+KST1最终包，不补raw坐标或成功事实。
            RecordSectionResult(result);
            if (result.status != SectionPinStatus::Ready) item->cancel = true;
        } else item->cancel = true;
        if (item->cancel) result = session->pins.Cancel(id); // Complete失败及needsDelivery均留在原取消责任链。
        PublishSectionResult(*session, id, *item, result);
        WakeSectionSender();
    }

    bool StartMonitorPipeServer(const MonitorConfig& configValue, std::wstring* errorTextOut)
    {
        if (errorTextOut != nullptr)
        {
            errorTextOut->clear();
        }
        // 本函数由原Agent worker调用；热Hook不GetProcAddress、不加载模块，更不在DllMain排空。
        const HMODULE nativeModule = ::GetModuleHandleW(L"ntdll.dll"); // 已驻留系统模块，不新增依赖。
        g_loaderCalloutProbe.store(nativeModule ? reinterpret_cast<LoaderCalloutProbe>(
            ::GetProcAddress(nativeModule, "RtlIsThreadWithinLoaderCallout")) : nullptr);

        DWORD pipeMode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT;
#ifdef PIPE_REJECT_REMOTE_CLIENTS
        pipeMode |= PIPE_REJECT_REMOTE_CLIENTS;
#endif

        PipeSecurity pipeSecurity;
        SECURITY_ATTRIBUTES pipeAttributes{};
        SECURITY_ATTRIBUTES* const securityAttributes = configValue.controllerSid.empty() ? nullptr : &pipeAttributes;
        if (securityAttributes != nullptr
            && !BuildPipeSecurity(configValue.controllerSid, pipeSecurity, pipeAttributes, errorTextOut))
        {
            return false;
        }

        HANDLE pipeHandle = ::CreateNamedPipeW(
            configValue.pipeName.c_str(),
            PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED,
            pipeMode,
            1,
            64 * 1024,
            64 * 1024,
            0,
            securityAttributes);
        if (pipeHandle == INVALID_HANDLE_VALUE)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = L"CreateNamedPipeW failed. error=" + std::to_wstring(::GetLastError());
            }
            return false;
        }

        if (!WaitForClientConnection(pipeHandle, configValue, errorTextOut))
        {
            ::CloseHandle(pipeHandle);
            return false;
        }

        ::AcquireSRWLockExclusive(&g_pipeLock);
        ClosePipeLocked();
        g_pipeHandle = pipeHandle;
        g_pipeHandleValue.store(reinterpret_cast<std::uintptr_t>(pipeHandle));
        ::ReleaseSRWLockExclusive(&g_pipeLock);
        BeginCoverageSession(configValue);
        for (auto& counts : g_resumeCounts) for (auto& count : counts) count.store(0);
        g_sentResumeCounts = {};
        g_resumeStateSent = {};
        g_resumeStateRevision = 0;
        g_sendingCoverage.reset();
        g_lastCoverageRevision = 0;
        if (!EnsureSenderThreadStarted(errorTextOut))
        {
            ::AcquireSRWLockExclusive(&g_pipeLock);
            ClosePipeLocked();
            ::ReleaseSRWLockExclusive(&g_pipeLock);
            return false;
        }
        StartSectionReferences(configValue, pipeHandle); // 原真实会话与原监控管道握手完成后，早于安装Hook。
        return true;
    }

    bool DrainMonitorPipeServer(const DWORD timeoutMs, const std::atomic_bool* processDetach)
    {
        APIMON_DIAG_MARK("drain-begin",timeoutMs,g_lastCoverageRevision.load());
        if (g_queueWakeEvent) ::SetEvent(g_queueWakeEvent);
        const ULONGLONG started = ::GetTickCount64();
        for (;;)
        {
            if ((processDetach && processDetach->load()) || !g_pipeHandleValue.load()) return false;
            const auto snapshot = LatestCoverageSnapshot();
            ::AcquireSRWLockShared(&g_queueLock);
            const bool empty = g_pendingPackets.Empty();
            ::ReleaseSRWLockShared(&g_queueLock);
            if (empty && g_eventFlushesActive.load() == 0
                && (!snapshot || g_lastCoverageRevision.load() == snapshot->revision)) {
                APIMON_DIAG_MARK("drain-complete",snapshot ? snapshot->revision : 0,g_lastCoverageRevision.load());
                return true;
            }
            if (timeoutMs != INFINITE && ::GetTickCount64() - started >= timeoutMs)
            {
                APIMON_DIAG_MARK("drain-timeout",snapshot ? snapshot->revision : 0,g_lastCoverageRevision.load());
                return false;
            }
            ::Sleep(10);
        }
    }

    void StopMonitorPipeServer()
    {
        const auto sectionSession = CurrentSectionSession();
        BeginSectionReferenceStop(sectionSession); // 先封新Capture，原sender保留至全部Cancel终态或原宿主真实退出。
        g_senderStopFlag.store(true);
        if (g_senderStopEvent != nullptr)
        {
            // 发送线程正在等待异步 WriteFile 时会自行 CancelIoEx 并回收 OVERLAPPED；
            // 这里不能先关闭 g_pipeHandle，否则发送线程可能在已失效句柄上取完成状态。
            ::SetEvent(g_senderStopEvent);
        }
        if (g_queueWakeEvent != nullptr)
        {
            ::SetEvent(g_queueWakeEvent);
        }
        std::unique_ptr<std::thread>& senderThread = SenderThreadSlot();
        if (senderThread != nullptr && senderThread->joinable())
        {
            senderThread->join();
        }
        senderThread.reset();
        if (RetireSectionReferences(sectionSession)) {
            if (const auto slot = g_sectionSlot.load(std::memory_order_acquire)) {
                auto expected = sectionSession;
                (void)slot->compare_exchange_strong(expected, std::shared_ptr<SectionSession>{});
            }
        }
        APIMON_DIAG_MARK("sender-stopped",g_sendingCoverage ? g_sendingCoverage->items.size() : 0,g_coverageSendIndex);
        EndCoverageSession();
        g_sendingCoverage.reset();

        ::AcquireSRWLockExclusive(&g_pipeLock);
        ClosePipeLocked();
        ::ReleaseSRWLockExclusive(&g_pipeLock);

        ::AcquireSRWLockExclusive(&g_queueLock);
        g_pendingPackets.Clear();
        g_nextQueueTicket = g_dequeuedTicket = 0;
        g_writtenTicket.store(0);
        g_droppedPacketCount.store(0);
        g_reportedDroppedPacketCount = 0;
        ::ReleaseSRWLockExclusive(&g_queueLock);
    }

    bool SendMonitorEvent(
        const ks::winapi_monitor::EventCategory categoryValue,
        const wchar_t* moduleName,
        const wchar_t* apiName,
        const std::int32_t resultCode,
        const std::wstring& detailText)
    {
        return SendMonitorEventRaw(
            categoryValue,
            moduleName,
            apiName,
            resultCode,
            detailText.c_str());
    }

    // 所有业务包共用原环队列、控制包预留和丢失计数，不创建额外发送路径。
    void RecordResumeProducerStage(bool native, ResumeStage stage) noexcept
    {
        const auto index = static_cast<std::size_t>(stage);
        if (index < Ksword::Evidence::kApiResumeProducerCounterCount)
            g_resumeCounts[native ? 1 : 0][index].fetch_add(1, std::memory_order_relaxed);
    }

    static void RecordResumeWriteStage(const ks::winapi_monitor::ApiMonitorEventPacket& packet, ResumeStage stage) noexcept
    {
        if (const auto api = Ksword::Evidence::ApiThreadResumeDeclarationIndex(packet))
            RecordResumeProducerStage(*api == 1, stage); // 损坏正文也保留真实写入分支，不冒有效AATR1。
    }

    static bool QueueMonitorPacket(const ks::winapi_monitor::ApiMonitorEventPacket& packetValue,
        std::uint64_t* ticket = nullptr, const bool* nativeResume = nullptr)
    {
        ::AcquireSRWLockExclusive(&g_queueLock);
        const bool internal = packetValue.category == static_cast<std::uint32_t>(ks::winapi_monitor::EventCategory::Internal);
        if (!g_pendingPackets.TryPush(packetValue, internal))
        {
            g_droppedPacketCount.fetch_add(1);
            if (nativeResume) RecordResumeProducerStage(*nativeResume, ResumeStage::QueueRejected);
            ::ReleaseSRWLockExclusive(&g_queueLock);
            return false;
        }
        const auto queuedTicket = ++g_nextQueueTicket;
        if (ticket) *ticket = queuedTicket;
        if (nativeResume) RecordResumeProducerStage(*nativeResume, ResumeStage::Queued);
        ::ReleaseSRWLockExclusive(&g_queueLock);
        if (g_queueWakeEvent != nullptr) ::SetEvent(g_queueWakeEvent);
        return true;
    }

    // 输入同一已构造的最终包；仅成功跨进程双强线程返回需要在返回应用之前服务原发送队列。
    // 不补IP、不创建handoff；控制器仍独立核原session、历史scope、正式归档和目的对象。
    static bool StrongDestinationReturn(const ks::winapi_monitor::ApiMonitorEventPacket& packet)
    {
        using namespace Ksword::Evidence;
        if (ActiveConfig().transferHandoff.pipeName.empty() || !packet.sessionIdentity) return false;
        const auto identity = [&](const auto& fields, std::uint64_t required) {
            return (fields.flags & required) == required && fields.actorCreationFileTime &&
                fields.targetPid > 4 && fields.targetPid <= MAXDWORD && fields.targetPid != packet.pid &&
                fields.targetCreationFileTime && fields.targetTid && fields.targetTid <= MAXDWORD &&
                fields.targetThreadCreationFileTime >= fields.targetCreationFileTime;
        }; // 只选择排空责任，不给来源/目的新权限；各原协议解码仍核精确API与返回。
        if (const auto fields = ReadApiWindowHookFields(packet))
            return (fields->flags & WindowHookWaitingAccepted) && identity(*fields, kWindowHookIdentity);
        if (const auto fields = ReadApiThreadResumeFields(packet))
            return ApiThreadResumeCallOutcome(packet) == ApiThreadResumeOutcome::Succeeded &&
                identity(*fields, ApiThreadResumeActorIdentity | ApiThreadResumeTargetIdentity |
                    ApiThreadResumeThreadIdentity | ApiThreadResumeTargetStable);
        if (const auto fields = ReadApiInjectionFields(packet))
            return fields->operation == ApiInjectionOperation::ThreadCreate &&
                ApiInjectionCallOutcome(packet, *fields) == ApiInjectionOutcome::Succeeded &&
                identity(*fields, ApiInjectionActorIdentity | ApiInjectionTargetIdentity |
                    ApiInjectionThreadIdentity | ApiInjectionTargetStable);
        if (const auto fields = ReadApiApcFields(packet))
            return fields->operation == ApiApcOperation::Queue &&
                ApiApcCallOutcome(packet) == ApiApcQueueOutcome::Accepted &&
                identity(*fields, ApiApcActorIdentity | ApiApcTargetIdentity | ApiApcThreadIdentity | ApiApcTargetStable);
        if (const auto fields = ReadApiContextFields(packet))
            return fields->operation == ApiContextOperation::Set &&
                ApiContextCallOutcome(packet) == ApiContextOutcome::Accepted &&
                identity(*fields, ApiContextActorIdentity | ApiContextTargetIdentity |
                    ApiContextThreadIdentity | ApiContextTargetStable);
        return false;
    }

    // 输入原包及其实际入队结果/丢包基线；只等已有sender，不在调用线程获取pipe锁或启动另一个I/O。
    // 本包写水位仅证明本地发送完成，不证明控制器归档或目的执行；不安全上下文/超时保留未确认诊断。
    static void DrainDestinationReturn(const ks::winapi_monitor::ApiMonitorEventPacket& packet,
        bool queued, std::uint64_t previousDrops, std::uint64_t ticket)
    {
        ScopedInlineHookInternalBypass bypass; // Sleep及诊断不再触发嵌套Hook，原wrapper保留原返回/错误。
        SectionReferenceErrorScope errors; // 原Win32/WSA错误在新增发送等待及诊断结束后恢复。
        const auto probe = g_loaderCalloutProbe.load(); // 仅借worker已解析函数，缺查询能力时不等待。
        const bool loaderSafe = probe && !probe(); // DllMain/TLS加载器通知中的API返回不阻塞sender。
        DWORD failure = ERROR_SUCCESS; // 这是发送确认结果，不能改写原API结果或充实际丢包数。
        if (!queued) failure = ERROR_NOT_ENOUGH_MEMORY;
        else if (!loaderSafe) failure = ERROR_POSSIBLE_DEADLOCK;
        else {
            // 只等待这个原FIFO包的整包写入；coverage修订、后来的其它业务不延长本次责任。
            if (g_queueWakeEvent) ::SetEvent(g_queueWakeEvent);
            const auto deadline = ::GetTickCount64() + kTransferReturnDrainMs;
            while (g_writtenTicket.load(std::memory_order_acquire) < ticket && g_pipeHandleValue.load() &&
                !g_senderStopFlag.load() && CurrentMonitorSessionIdentity() == packet.sessionIdentity &&
                ::GetTickCount64() < deadline) ::Sleep(1);
            if (CurrentMonitorSessionIdentity() != packet.sessionIdentity) failure = ERROR_OPERATION_ABORTED;
            else if (g_writtenTicket.load(std::memory_order_acquire) < ticket) failure = ERROR_TIMEOUT;
        }
        const auto currentDrops = g_droppedPacketCount.load(); // 排空期间任何发送丢失都不能冒完整送达。
        if (!failure && currentDrops != previousDrops) failure = ERROR_WRITE_FAULT;
        APIMON_DIAG_MARK("transfer-return-drain", packet.apiId, failure);
        if (!failure) return;
        if (Ksword::Evidence::ReadApiThreadResumeFields(packet))
            RecordResumeProducerStage(wcscmp(packet.apiName, L"NtResumeThread") == 0, ResumeStage::DrainIncomplete);
        wchar_t detail[256]{}; // 原内部通知保存真实分支；未确认不等同于该返回必定丢失。
        swprintf_s(detail, L"apiId=%u queued=%u loaderSafe=%u drainBudgetMs=%lu delivery=unconfirmed dropsBefore=%llu dropsAfter=%llu",
            packet.apiId, queued ? 1u : 0u, loaderSafe ? 1u : 0u, kTransferReturnDrainMs,
            static_cast<unsigned long long>(previousDrops), static_cast<unsigned long long>(currentDrops));
        (void)SendMonitorEventRaw(ks::winapi_monitor::EventCategory::Internal, L"Agent",
            L"TransferReturnDeliveryIncomplete", static_cast<std::int32_t>(failure), detail);
    }

    // 仅借原FIFO的稳定批缓冲；每个完整可信字节前缀才逐包发布Written和本地票据。
    static std::uint32_t WritePendingPacketBatchLocked(
        const ks::winapi_monitor::ApiMonitorEventPacket* packets, std::size_t count,
        const HANDLE writeEvent, std::uint64_t firstTicket)
    {
        constexpr auto packetBytes = sizeof(ks::winapi_monitor::ApiMonitorEventPacket);
        static_assert(kMaxFlushBatchCount <= MAXDWORD / packetBytes);
        std::uint32_t confirmed = 0;
        for (std::size_t begin = 0; begin < count;)
        {
            auto end = begin + 1;
            // 控制包/原强目的返回放在本次写末尾；后来的业务不延长其完成票据。
            while (end < count &&
                packets[end - 1].category != static_cast<std::uint32_t>(ks::winapi_monitor::EventCategory::Internal) &&
                !StrongDestinationReturn(packets[end - 1])) ++end;
            const auto total = (end - begin) * packetBytes;
            std::size_t offset = 0;
            while (offset < total)
            {
                const auto written = WritePendingBytesLocked(
                    reinterpret_cast<const unsigned char*>(packets + begin) + offset,
                    static_cast<DWORD>(total - offset), writeEvent);
                if (written.bytesKnown)
                {
                    offset += written.bytes;
                    const auto completePrefix = begin + offset / packetBytes;
                    while (confirmed < completePrefix)
                    {
                        RecordResumeWriteStage(packets[confirmed], ResumeStage::Written);
                        g_writtenTicket.store(firstTicket + confirmed, std::memory_order_release);
                        ++confirmed;
                    }
                }
                if (!written.mayContinue) return confirmed;
            }
            begin = end;
        }
        return confirmed;
    }

    // Hook传入已完成的本次观察及原调用耗时；返回是否进入原队列，不代表刷盘、Ready或控制资格。
    bool SendMonitorSectionMapReturn(const ApiSectionMapReturnObservation& observation,
        const bool hasDuration, const std::uint64_t duration100ns, MonitorSectionReferenceTicket* reference)
    {
        const auto refused = [reference]() noexcept {
            if (reference) CancelMonitorSectionReference(*reference);
            return false;
        };
        if (!ActiveConfig().enableMemory || StopRequested() || EventsPaused() || !CurrentThreadTracked()) {
            return refused();
        }
        const auto operation = observation.fields().operation; // 由严格观察器冻结的普通/Ex操作类型。
        const wchar_t* api = nullptr; // 精确目录名只由合法操作选择，不从摘要解析。
        switch (operation) {
        case Ksword::Evidence::ApiSectionMapReturnOperation::NtMapViewOfSection:
            api = L"NtMapViewOfSection";
            break;
        case Ksword::Evidence::ApiSectionMapReturnOperation::NtMapViewOfSectionEx:
            api = L"NtMapViewOfSectionEx";
            break;
        default:
            return refused();
        }
        Ksword::Evidence::ApiSectionMapReturnPacketMetadata metadata{}; // 同一业务包的原会话、时间和目录快照。
        metadata.pid = ::GetCurrentProcessId();
        metadata.tid = ::GetCurrentThreadId();
        metadata.timestamp100ns = QueryNow100ns();
        metadata.sessionIdentity = CurrentMonitorSessionIdentity();
        metadata.operationId = observation.operationId();
        metadata.apiId = FindApiDefinitionId(L"ntdll", api);
        metadata.hasDuration = hasDuration;
        metadata.duration100ns = duration100ns;
        std::copy(std::begin(kDefinitionSha256), std::end(kDefinitionSha256), metadata.definitionSha256.begin());
        ks::winapi_monitor::ApiMonitorEventPacket packet{}; // 只构一个1000B原业务包，失败不另发旧摘要。
        if (!observation.TryBuildPacket(metadata, packet)) {
            return refused();
        }
        StoreHookCallStack(packet); // 正文277字符，原栈写入器保留可容纳的KST1。
        const bool queued = QueueMonitorPacket(packet);
        if (reference) CompleteMonitorSectionReference(*reference, packet, queued);
        return queued;
    }

    bool SendMonitorContextRestoreRequest(const ApiContextRestoreObservation& observation)
    {
        if (!ActiveConfig().enableThread || StopRequested() || EventsPaused() || !CurrentThreadTracked()) return false;
        const wchar_t* api = nullptr;
        switch (observation.fields().operation)
        {
        case Ksword::Evidence::ApiContextRestoreOperation::NtContinue: api = L"NtContinue"; break;
        case Ksword::Evidence::ApiContextRestoreOperation::RtlRestoreContext: api = L"RtlRestoreContext"; break;
        default: return false;
        }
        ApiContextRestorePacketMetadata metadata{};
        metadata.timestamp100ns = QueryNow100ns();
        metadata.sessionIdentity = CurrentMonitorSessionIdentity();
        metadata.apiId = FindApiDefinitionId(L"ntdll", api);
        metadata.definitionSha256 = kDefinitionSha256;
        ks::winapi_monitor::ApiMonitorEventPacket packetValue{};
        if (!observation.TryBuildPacket(metadata, packetValue)) return false;
        // AACR1正文243字符，只按原栈写入器实际空间保存尾部，不覆盖请求或改栈schema。
        StoreHookCallStack(packetValue);
        return QueueMonitorPacket(packetValue);
    }

    bool SendMonitorCallbackPreEntry(const ApiCallbackRegistrationIdentity& registration,
        const ApiCallbackTransferObservation& entry)
    {
        // 首次池线程尚无业务scope；只放行同会话原注册关系的独立pre-entry包，不放行业务调用。
        if (!ActiveConfig().enableThread || StopRequested() || EventsPaused()) return false;
        ApiCallbackEntryPacketMetadata metadata{}; // 原发送时刻与本次entry时刻分别保留。
        // callback入口使用精确UTC；普通取时可能仍在上一时钟刻度，触发AACB1发送先于请求的严格拒绝。
        // 这里另取真实精确发送时刻，不用max/入口时间回填，也不放宽原包内时间顺序判据。
        FILETIME callbackSendTime{}; // 本次发送现场的真实精确UTC，与原pre-entry请求时刻分别保存。
        ::GetSystemTimePreciseAsFileTime(&callbackSendTime);
        metadata.timestamp100ns = (static_cast<std::uint64_t>(callbackSendTime.dwHighDateTime) << 32) |
            callbackSendTime.dwLowDateTime;
        metadata.sessionIdentity = CurrentMonitorSessionIdentity();
        metadata.definitionSha256 = kDefinitionSha256;
        ks::winapi_monitor::ApiMonitorEventPacket packet{}; // 完整AACB1原包，不借摘要限长路径。
        if (!TryBuildApiCallbackEntryPacket(registration, entry, metadata, packet)) return false;
        // 正文311字符；共享栈写入器按真实余量处理，不覆盖身份字段或另建发送通道。
        StoreHookCallStack(packet);
        return QueueMonitorPacket(packet);
    }

    // QueueMonitorEventRaw：在同一个固定包中封装原事件及可选结构，再进入既有有界环队列。
    static bool QueueMonitorEventRaw(
        const ks::winapi_monitor::EventCategory categoryValue, // 原业务类别。
        const wchar_t* moduleName, // 原模块身份。
        const wchar_t* apiName, // 精确 API 名。
        const std::int32_t resultCode, // 原返回状态或错误码。
        const wchar_t* detailText, // 普通事件的文本摘要。
        const ks::winapi_monitor::EventResultKind resultKind, // 状态解释方式。
        const ks::winapi_monitor::EventKind eventKind, // API 调用或覆盖事件类型。
        const std::uint64_t operationId, // 既有业务操作关联标识。
        const std::uint32_t apiId, // 显式定义 ID，零时按名称查找。
        const std::uint64_t coverageRevision, // 覆盖事件修订，业务耗时可复用其存储槽。
        const bool hasReturnValue = false, // 原返回位是否有效。
        const std::uint64_t returnBits = 0, // 原返回位模式。
        const bool hasDuration = false, // 原耗时是否有效。
        const std::uint64_t duration100ns = 0, // 原调用耗时，单位 100ns。
        const Ksword::Evidence::ApiInjectionFieldsV1* injectionFields = nullptr, // 既有 AAIP1 借用字段。
        const Ksword::Evidence::ApiApcFieldsV1* apcFields = nullptr, // 独立 AAAP1 借用字段。
        const Ksword::Evidence::ApiContextFieldsV1* contextFields = nullptr, // 独立 AACT1 借用字段。
        const Ksword::Evidence::ApiSectionMapFieldsV1* sectionMapFields = nullptr, // 独立 AASM1 借用字段。
        const Ksword::Evidence::ApiMemoryLifecycleFieldsV1* memoryFields = nullptr, // 独立 AAIM1 借用字段。
        const Ksword::Evidence::ApiThreadResumeFieldsV1* resumeFields = nullptr, // 独立 AATR1 借用字段，不改既有参数位置。
        const Ksword::Evidence::ApiProcessCreateFieldsV1* processFields = nullptr, // APC1保留原参数摘要。
        const Ksword::Evidence::ApiNativeProcessCreateFieldsV1* nativeProcessFields = nullptr,
        const Ksword::Evidence::ApiWindowHookFieldsV1* windowHookFields = nullptr,
        const Ksword::Evidence::ApiMemoryReadFieldsV1* memoryReadFields = nullptr,
        const Ksword::Evidence::ApiContextReadFieldsV1* contextReadFields = nullptr,
        const Ksword::Evidence::ApiThreadSuspendFieldsV1* suspendFields = nullptr)
    {
        const bool nativeResume = resumeFields && apiName && wcscmp(apiName, L"NtResumeThread") == 0;
        const bool windowHookResponsibility = windowHookFields &&
            (windowHookFields->flags & Ksword::Evidence::WindowHookWaitingAccepted);
        if (categoryValue != ks::winapi_monitor::EventCategory::Internal) {
            const bool stopped = StopRequested();
            const bool paused = !stopped && EventsPaused();
            const bool scopeRejected = !stopped && !paused && !windowHookResponsibility && !CurrentThreadTracked();
            if (stopped || (paused && !windowHookResponsibility) || scopeRejected) {
                if (resumeFields) RecordResumeProducerStage(nativeResume, stopped ? ResumeStage::Stopping :
                    paused ? ResumeStage::Paused : ResumeStage::ScopeRejected);
                return false;
            }
        }
        ks::winapi_monitor::ApiMonitorEventPacket packetValue{}; // 此次唯一的固定 ABI 事件包。
        packetValue.pid = static_cast<std::uint32_t>(::GetCurrentProcessId());
        packetValue.tid = static_cast<std::uint32_t>(::GetCurrentThreadId());
        packetValue.timestamp100ns = QueryNow100ns();
        packetValue.category = static_cast<std::uint32_t>(categoryValue);
        packetValue.resultCode = resultCode;
        packetValue.resultKind = static_cast<std::uint32_t>(resultKind);
        packetValue.eventKind = static_cast<std::uint32_t>(eventKind);
        packetValue.apiId = apiId ? apiId : FindApiDefinitionId(moduleName, apiName);
        packetValue.operationId = operationId;
        packetValue.snapshotRevision = coverageRevision;
        if (hasReturnValue && eventKind == ks::winapi_monitor::EventKind::ApiCall
            && categoryValue != ks::winapi_monitor::EventCategory::Internal)
        {
            packetValue.snapshotIndex = ks::winapi_monitor::kApiCallReturnValueMarker;
            packetValue.hookAddress = returnBits;
        }
        if (hasDuration && eventKind == ks::winapi_monitor::EventKind::ApiCall
            && categoryValue != ks::winapi_monitor::EventCategory::Internal)
        {
            packetValue.snapshotCount = ks::winapi_monitor::kApiCallDurationMarker;
            packetValue.snapshotRevision = duration100ns;
        }
        packetValue.sessionIdentity = CurrentMonitorSessionIdentity();
        std::memcpy(packetValue.definitionSha256, kDefinitionSha256, sizeof(packetValue.definitionSha256));

        const std::size_t detailLimit = std::min<std::size_t>( // 普通文本摘要的配置长度上限。
            ActiveConfig().detailLimitChars,
            ks::winapi_monitor::kMaxDetailChars - 1);
        CopyWideTextRaw(moduleName, packetValue.moduleName, std::size(packetValue.moduleName), ks::winapi_monitor::kMaxModuleNameChars - 1);
        CopyWideTextRaw(apiName, packetValue.apiName, std::size(packetValue.apiName), ks::winapi_monitor::kMaxApiNameChars - 1);
        // 原WriteFile完整路径扩展仍在同一详情槽，不按摘要配置二次截断。
        const bool writePath = categoryValue == ks::winapi_monitor::EventCategory::File && apiName &&
            wcscmp(apiName, L"WriteFile") == 0 && detailText && wcsstr(detailText, L" pathChars=");
        CopyWideTextRaw(detailText, packetValue.detailText, std::size(packetValue.detailText),
            writePath ? ks::winapi_monitor::kMaxDetailChars - 1 : detailLimit);
        // 结构化字段覆盖同包文本槽，不受普通摘要截断；各类型互斥选择，不增发业务包。
        if (suspendFields && (injectionFields || apcFields || contextFields || sectionMapFields ||
            memoryFields || resumeFields || processFields || nativeProcessFields || windowHookFields ||
            memoryReadFields || contextReadFields)) return false;
        if (contextReadFields && (injectionFields || apcFields || contextFields || sectionMapFields ||
            memoryFields || resumeFields || processFields || nativeProcessFields || windowHookFields ||
            memoryReadFields || suspendFields)) return false;
        if (memoryReadFields && (injectionFields || apcFields || contextFields || sectionMapFields ||
            memoryFields || resumeFields || processFields || nativeProcessFields || windowHookFields ||
            contextReadFields || suspendFields)) return false;
        if (suspendFields && hasReturnValue && eventKind == ks::winapi_monitor::EventKind::ApiCall &&
            categoryValue == ks::winapi_monitor::EventCategory::Thread) {
            // 只写原详情槽；失败、可选空输出和成功旧计数有独立状态。
            Ksword::Evidence::StoreApiThreadSuspendFields(packetValue, *suspendFields);
        }
        else if (contextReadFields && hasReturnValue && eventKind == ks::winapi_monitor::EventKind::ApiCall &&
            categoryValue == ks::winapi_monitor::EventCategory::Thread) {
            // AACQ1与所有既有正文互斥，只占原详情槽；最终原包仍须严格回读。
            Ksword::Evidence::StoreApiContextReadFields(packetValue, *contextReadFields);
        }
        else if (memoryReadFields && hasReturnValue && eventKind == ks::winapi_monitor::EventKind::ApiCall &&
            categoryValue == ks::winapi_monitor::EventCategory::Memory) {
            Ksword::Evidence::StoreApiMemoryReadFields(packetValue, *memoryReadFields);
        }
        else if (injectionFields && hasReturnValue && eventKind == ks::winapi_monitor::EventKind::ApiCall
            && categoryValue != ks::winapi_monitor::EventCategory::Internal) {
            Ksword::Evidence::StoreApiInjectionFields(packetValue, *injectionFields);
        }
        else if (apcFields && hasReturnValue && eventKind == ks::winapi_monitor::EventKind::ApiCall
            && categoryValue == ks::winapi_monitor::EventCategory::Thread) {
            Ksword::Evidence::StoreApiApcFields(packetValue, *apcFields);
        }
        else if (contextFields && hasReturnValue && eventKind == ks::winapi_monitor::EventKind::ApiCall
            && categoryValue == ks::winapi_monitor::EventCategory::Thread) {
            Ksword::Evidence::StoreApiContextFields(packetValue, *contextFields);
        }
        else if (sectionMapFields && hasReturnValue && eventKind == ks::winapi_monitor::EventKind::ApiCall
            && categoryValue == ks::winapi_monitor::EventCategory::Memory) {
            Ksword::Evidence::StoreApiSectionMapFields(packetValue, *sectionMapFields);
        }
        else if (memoryFields && hasReturnValue && eventKind == ks::winapi_monitor::EventKind::ApiCall
            && categoryValue == ks::winapi_monitor::EventCategory::Memory) {
            // 同一个业务包替换详情槽，不新增队列、线程或第二份调用事件。
            Ksword::Evidence::StoreApiMemoryLifecycleFields(packetValue, *memoryFields);
        }
        else if (resumeFields && hasReturnValue && eventKind == ks::winapi_monitor::EventKind::ApiCall
            && categoryValue == ks::winapi_monitor::EventCategory::Thread)
        {
            // 恢复请求独占本包详情槽，保留原返回、耗时和调用栈，不另发旁路事件。
            Ksword::Evidence::StoreApiThreadResumeFields(packetValue, *resumeFields);
        }
        // APC1与KST2共享原包尾部；创建包仅保留不重叠的KST1，避免短摘要时覆盖身份。
        const bool processTrailer = processFields && hasReturnValue &&
            eventKind == ks::winapi_monitor::EventKind::ApiCall &&
            categoryValue == ks::winapi_monitor::EventCategory::Process;
        if (processTrailer)
        {
            Ksword::Evidence::StoreApiProcessCreateFields(packetValue, *processFields);
        }
        // NT创建尾记与KST2/KST1不重叠；严格存包失败不能伪装成已入队的创建事实。
        if (nativeProcessFields && (processFields || injectionFields || apcFields || contextFields ||
            sectionMapFields || memoryFields || resumeFields || memoryReadFields || contextReadFields || suspendFields ||
            !Ksword::Evidence::StoreApiNativeProcessCreateFields(packetValue, *nativeProcessFields)))
        {
            return false;
        }
        if (windowHookFields) Ksword::Evidence::StoreApiWindowHookFields(packetValue, *windowHookFields);
        else StoreHookCallStack(packetValue, processTrailer); // AAWH1使用完整详情槽，不允许KST覆盖散列。
        // 无返回/错API/坏字段或栈覆盖均拒绝本次发送，不能退回旧摘要或进入其它队列。
        if (contextReadFields && !Ksword::Evidence::ReadApiContextReadFields(packetValue)) return false;
        // 原返回与正文必须在栈写入后仍严格一致，不能把坏AATS1降级成摘要发送。
        if (suspendFields && !Ksword::Evidence::ReadApiThreadSuspendFields(packetValue)) return false;

        if (resumeFields) {
            RecordResumeProducerStage(nativeResume, ResumeStage::Built);
            if (!Ksword::Evidence::ReadApiThreadResumeFields(packetValue) ||
                Ksword::Evidence::ApiThreadResumeCallOutcome(packetValue) == Ksword::Evidence::ApiThreadResumeOutcome::Unknown)
                RecordResumeProducerStage(nativeResume, ResumeStage::InvalidFormat);
        }

        const bool destinationReturn = StrongDestinationReturn(packetValue); // 不改变任何原分类/发送scope门。
        if (resumeFields && destinationReturn) RecordResumeProducerStage(nativeResume, ResumeStage::DrainEligible);
        const auto previousDrops = g_droppedPacketCount.load(); // 对本次入队/排空窗口取实际基线。
        std::uint64_t ticket = 0;
        const bool queued = QueueMonitorPacket(packetValue, &ticket, resumeFields ? &nativeResume : nullptr);
        if (destinationReturn) DrainDestinationReturn(packetValue, queued, previousDrops, ticket);
        return queued; // 返回仍表示原队列接收，不冒充writer/strict或远端ACK。
    }

    bool SendMonitorEventRaw(ks::winapi_monitor::EventCategory category,const wchar_t* module,const wchar_t* api,
        std::int32_t result,const wchar_t* detail,ks::winapi_monitor::EventResultKind resultKind,
        ks::winapi_monitor::EventKind kind,std::uint64_t operation,std::uint32_t id,std::uint64_t coverageRevision)
    {
        return QueueMonitorEventRaw(category,module,api,result,detail,resultKind,kind,operation,id,coverageRevision);
    }

    bool SendMonitorEventRawWithReturn(ks::winapi_monitor::EventCategory category,
        const wchar_t* module, const wchar_t* api, std::int32_t result,
        const wchar_t* detail, std::uint64_t returnBits)
    {
        return QueueMonitorEventRaw(category, module, api, result, detail,
            ks::winapi_monitor::EventResultKind::StatusCode,
            ks::winapi_monitor::EventKind::ApiCall, 0, 0, 0, true, returnBits);
    }

    // SendMonitorEventRawWithMetrics：把原类别/模块/API、返回/耗时、关联 ID 与可选字段交给唯一队列。
    // category/module/api/result/detail 为原事件；hasReturnValue/returnBits 与 hasDuration/duration100ns
    // 分别声明原返回和耗时；apiId/resultKind/operationId 为既有身份及语义，其余指针为独立协议。
    bool SendMonitorEventRawWithMetrics(ks::winapi_monitor::EventCategory category,
        const wchar_t* module, const wchar_t* api, std::int32_t result,
        const wchar_t* detail, bool hasReturnValue, std::uint64_t returnBits,
        bool hasDuration, std::uint64_t duration100ns, std::uint32_t apiId,
        ks::winapi_monitor::EventResultKind resultKind, std::uint64_t operationId,
        const Ksword::Evidence::ApiInjectionFieldsV1* injectionFields,
        const Ksword::Evidence::ApiApcFieldsV1* apcFields,
        const Ksword::Evidence::ApiContextFieldsV1* contextFields,
        const Ksword::Evidence::ApiSectionMapFieldsV1* sectionMapFields,
        const Ksword::Evidence::ApiMemoryLifecycleFieldsV1* memoryFields,
        const Ksword::Evidence::ApiThreadResumeFieldsV1* resumeFields, // 尾部独立恢复字段，同步转交唯一队列。
        const Ksword::Evidence::ApiProcessCreateFieldsV1* processFields, // 同步借用原创建身份，不保存指针。
        const Ksword::Evidence::ApiNativeProcessCreateFieldsV1* nativeProcessFields,
        const Ksword::Evidence::ApiWindowHookFieldsV1* windowHookFields,
        const Ksword::Evidence::ApiMemoryReadFieldsV1* memoryReadFields,
        const Ksword::Evidence::ApiContextReadFieldsV1* contextReadFields,
        const Ksword::Evidence::ApiThreadSuspendFieldsV1* suspendFields)
    {
        return QueueMonitorEventRaw(category, module, api, result, detail,
            resultKind,
            ks::winapi_monitor::EventKind::ApiCall, operationId, apiId, 0,
            hasReturnValue, returnBits, hasDuration, duration100ns, injectionFields, apcFields,
            contextFields, sectionMapFields, memoryFields, resumeFields, processFields, nativeProcessFields,
            windowHookFields, memoryReadFields, contextReadFields, suspendFields);
    }

    bool SendHooksInstalledEvent(const std::wstring& detail)
    {
        const auto snapshot = LatestCoverageSnapshot();
        return QueueMonitorEventRaw(ks::winapi_monitor::EventCategory::Internal, L"Agent", L"HooksInstalled", 0,
            detail.c_str(), ks::winapi_monitor::EventResultKind::StatusCode, ks::winapi_monitor::EventKind::ApiCall,
            0, 0, snapshot ? snapshot->revision : 0);
    }

    bool SendHooksRemovedEvent(const std::wstring& detail)
    {
        const auto final=LatestCoverageSnapshot();
        return QueueMonitorEventRaw(ks::winapi_monitor::EventCategory::Internal,L"Agent",L"HooksRemoved",0,detail.c_str(),
            ks::winapi_monitor::EventResultKind::StatusCode,ks::winapi_monitor::EventKind::ApiCall,0,0,final?final->revision:0);
    }

    std::uint32_t FlushCoverageSnapshot(const std::uint32_t budget)
    {
        if (!budget) return 0;
        // Only the sender thread calls this. It bypasses the ordinary event ring entirely.
        auto latest = LatestCoverageSnapshot();
        if (!g_sendingCoverage && latest && latest->revision != g_lastCoverageRevision.load())
        { g_sendingCoverage = std::move(latest); g_coverageSendIndex = 0; }
        if (!g_sendingCoverage) return 0;
        std::uint32_t sent = 0;
        // 每轮复用一个事件，每次最多合写16个原包；完整结算后立即检查业务FIFO。
        // 仅合并字节pipe的I/O，不改变快照包及顺序；失败不确认修订。
        ks::r3::common::UniqueHandle batchWriteEvent;
        ks::winapi_monitor::ApiMonitorEventPacket packets[16]{};
        ::AcquireSRWLockExclusive(&g_pipeLock);
        while (sent < budget && g_sendingCoverage)
        {
            // 一个原I/O在途时不因业务到来取消；结算这至多16KiB后让出已有业务。
            ::AcquireSRWLockShared(&g_queueLock);
            const bool pending = !g_pendingPackets.Empty();
            ::ReleaseSRWLockShared(&g_queueLock);
            if (pending) break;
            if (!batchWriteEvent.valid()) batchWriteEvent.reset(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
            const auto count = static_cast<std::uint32_t>(g_sendingCoverage->items.size());
            const auto remaining = count + 2 - g_coverageSendIndex;
            const auto available = remaining < budget - sent ? remaining : budget - sent;
            const auto batchCount = available < std::size(packets) ? available : static_cast<std::uint32_t>(std::size(packets));
            for (std::uint32_t offset = 0; offset < batchCount; ++offset)
            {
                auto& packet = packets[offset];
                packet = {};
                const auto index = g_coverageSendIndex + offset;
                if (index == 0)
                    packet.eventKind = static_cast<std::uint32_t>(ks::winapi_monitor::EventKind::CoverageBegin);
                else if (index <= count)
                    packet = g_sendingCoverage->items[index - 1];
                else
                {
                    packet.eventKind = static_cast<std::uint32_t>(ks::winapi_monitor::EventKind::CoverageEnd);
                    packet.snapshotIndex = count;
                }
                packet.pid = ::GetCurrentProcessId();
                packet.sessionIdentity = g_sendingCoverage->session;
                packet.snapshotRevision = g_sendingCoverage->revision;
                packet.snapshotCount = count;
                std::memcpy(packet.definitionSha256, kDefinitionSha256, sizeof(packet.definitionSha256));
            }
            const auto byteCount = static_cast<DWORD>(batchCount * sizeof(packets[0]));
            DWORD offset = 0;
            while (offset < byteCount)
            {
                const auto written = WritePendingBytesLocked(
                    reinterpret_cast<const unsigned char*>(packets) + offset, byteCount - offset, batchWriteEvent.get());
                if (!written.bytesKnown || !written.mayContinue || !written.bytes) break;
                offset += written.bytes; // 字节pipe短写从原位置续发，不重复已完成前缀。
            }
            if (offset != byteCount)
            {
                g_sendingCoverage.reset();
                ClosePipeLocked();
                break;
            }
            sent += batchCount;
            g_coverageSendIndex += batchCount;
            if (g_coverageSendIndex == count + 2)
            {
                g_lastCoverageRevision = g_sendingCoverage->revision;
                g_sendingCoverage.reset();
            }
        }
        ::ReleaseSRWLockExclusive(&g_pipeLock);
        return sent;
    }

    std::uint32_t FlushPendingMonitorEvents(const std::uint32_t maxPacketsToFlush)
    {
        struct FlushScope
        {
            FlushScope() { g_eventFlushesActive.fetch_add(1); }
            ~FlushScope() { g_eventFlushesActive.fetch_sub(1); }
        } activeFlush;
        if (maxPacketsToFlush == 0)
        {
            return 0;
        }

        auto& packetBatch = g_flushPacketBatch;
        std::size_t flushCount = 0;

        ::AcquireSRWLockExclusive(&g_pipeLock);
        ::AcquireSRWLockExclusive(&g_queueLock);
        const auto budget = std::min<std::size_t>(maxPacketsToFlush, kMaxFlushBatchCount);
        const auto firstTicket = g_dequeuedTicket + 1;
        while (flushCount < budget && g_pendingPackets.TryPop(packetBatch[flushCount])) ++flushCount;
        g_dequeuedTicket += flushCount;
        ::ReleaseSRWLockExclusive(&g_queueLock);

        if (g_pipeHandle == INVALID_HANDLE_VALUE)
        {
            g_droppedPacketCount.fetch_add(flushCount);
            for (std::size_t i = 0; i < flushCount; ++i)
                RecordResumeWriteStage(packetBatch[i], ResumeStage::WriteFailed);
            ::ReleaseSRWLockExclusive(&g_pipeLock);
            return 0;
        }

        const std::uint64_t dropped = g_droppedPacketCount.load();
        // 每个既有FIFO批次只创建一次事件；每包完成/取消后才复用，析构先于activeFlush退出。
        const ks::r3::common::UniqueHandle batchWriteEvent(
            (flushCount != 0 || dropped != g_reportedDroppedPacketCount)
                ? ::CreateEventW(nullptr, TRUE, FALSE, nullptr) : nullptr);
        if (dropped != g_reportedDroppedPacketCount)
        {
            ks::winapi_monitor::ApiMonitorEventPacket notice{};
            notice.pid = ::GetCurrentProcessId();
            notice.tid = ::GetCurrentThreadId();
            notice.timestamp100ns = QueryNow100ns();
            notice.sessionIdentity = CurrentMonitorSessionIdentity();
            std::memcpy(notice.definitionSha256, kDefinitionSha256, sizeof(notice.definitionSha256));
            notice.category = static_cast<std::uint32_t>(ks::winapi_monitor::EventCategory::Internal);
            CopyWideText(L"Agent", notice.moduleName, std::size(notice.moduleName));
            CopyWideText(L"EventsDropped", notice.apiName, std::size(notice.apiName));
            CopyWideText(std::to_wstring(dropped), notice.detailText, std::size(notice.detailText));
            if (!WritePendingPacketLocked(notice, batchWriteEvent.get()))
            {
                g_droppedPacketCount.fetch_add(flushCount);
                for (std::size_t i = 0; i < flushCount; ++i)
                    RecordResumeWriteStage(packetBatch[i], ResumeStage::WriteFailed);
                ClosePipeLocked();
                ::ReleaseSRWLockExclusive(&g_pipeLock);
                return 0;
            }
            g_reportedDroppedPacketCount = dropped;
        }

        const auto flushedCount = WritePendingPacketBatchLocked(
            packetBatch.data(), flushCount, batchWriteEvent.get(), firstTicket);
        if (flushedCount != flushCount)
        {
            g_droppedPacketCount.fetch_add(flushCount - flushedCount);
            for (std::size_t i = flushedCount; i < flushCount; ++i)
                RecordResumeWriteStage(packetBatch[i], ResumeStage::WriteFailed);
            ClosePipeLocked();
        }

        ::ReleaseSRWLockExclusive(&g_pipeLock);
        return flushedCount;
    }

    static void FlushResumeProducerState()
    {
        // 与coverage相同的唯一sender直接写原管道；无诊断队列、ACK或新来源。
        if (ActiveConfig().transferHandoff.pipeName.empty()) return;
        for (std::size_t api = 0; api < g_resumeCounts.size(); ++api) {
            ::AcquireSRWLockShared(&g_queueLock);
            const bool pending = !g_pendingPackets.Empty();
            ::ReleaseSRWLockShared(&g_queueLock);
            if (pending) return; // 累计诊断也不能抢占已经入队的原业务。
            ResumeCounts counts{};
            for (std::size_t i = 0; i < counts.size(); ++i) counts[i] = g_resumeCounts[api][i].load(std::memory_order_relaxed);
            if (g_resumeStateSent[api] && counts == g_sentResumeCounts[api]) continue;
            ks::winapi_monitor::ApiMonitorEventPacket packet{};
            packet.pid = ::GetCurrentProcessId();
            packet.tid = ::GetCurrentThreadId();
            packet.timestamp100ns = QueryNow100ns();
            packet.sessionIdentity = CurrentMonitorSessionIdentity();
            packet.category = static_cast<std::uint32_t>(ks::winapi_monitor::EventCategory::Internal);
            packet.operationId = api + 1; // 1=ResumeThread，2=NtResumeThread；不是业务operation。
            packet.snapshotRevision = ++g_resumeStateRevision;
            CopyWideTextRaw(L"Agent", packet.moduleName, std::size(packet.moduleName), 5);
            CopyWideTextRaw(L"ResumeProducerState", packet.apiName, std::size(packet.apiName), 19);
            std::memcpy(packet.definitionSha256, kDefinitionSha256, sizeof(packet.definitionSha256));
            Ksword::Evidence::StoreApiResumeProducerCounters(packet, counts);
            ::AcquireSRWLockExclusive(&g_pipeLock);
            const bool sent = WritePendingPacketLocked(packet);
            if (!sent) ClosePipeLocked();
            ::ReleaseSRWLockExclusive(&g_pipeLock);
            if (!sent) return; // 没发出去不能更新“已报告”或冒作0丢失。
            g_sentResumeCounts[api] = counts;
            g_resumeStateSent[api] = true;
        }
    }

    bool IsMonitorPipeHandle(const HANDLE handleValue)
    {
        if (handleValue == nullptr || handleValue == INVALID_HANDLE_VALUE)
        {
            return false;
        }

        const std::uintptr_t monitorPipeHandleValue = g_pipeHandleValue.load();
        if (monitorPipeHandleValue == 0)
        {
            return false;
        }

        // 通过无锁快照比较句柄值，避免 FlushPendingMonitorEvents 持有 g_pipeLock 时，
        // WriteFile Hook 再次尝试加锁造成同线程重入死锁。
        return reinterpret_cast<std::uintptr_t>(handleValue) == monitorPipeHandleValue;
    }
}
