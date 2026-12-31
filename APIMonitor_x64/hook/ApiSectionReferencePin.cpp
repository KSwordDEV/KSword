#include "ApiSectionReferencePin.h"
#include "../../shared/usermode/backend/Common.h"

#include <atomic>
#include <map>
#include <mutex>

namespace apimon {
namespace {
namespace m = ks::winapi_monitor;
namespace e = Ksword::Evidence;
using Status = ApiSectionReferencePinStatus;
using Handle = ks::r3::common::UniqueHandle;

std::atomic<std::uint64_t> nextPin{0}; // 进程内不回绕；Agent重建账本也不重用ticket。

std::uint64_t AllocatePin() noexcept
{
    auto previous = nextPin.load(std::memory_order_relaxed);
    while (previous != UINT64_MAX) {
        if (nextPin.compare_exchange_weak(previous, previous + 1, std::memory_order_relaxed)) return previous + 1;
    }
    return 0;
}
} // namespace

class ApiSectionReferencePin::Impl {
public:
    struct Entry {
        Handle pin;
        std::uint64_t operation = 0;
        std::uint64_t original = 0; // 仅核对同一次原参数，不作为对象身份或传输引用。
        DWORD tid = 0;
        bool ready = false, busy = false, everWritten = false, cancel = false, terminal = false;
        Status state = Status::Captured;
        m::SectionReferenceRequest request;
        m::SectionReferenceTypeResult type;
        BOOL duplicateReturned = FALSE;
        DWORD duplicateError = ERROR_SUCCESS;
        std::optional<m::ApiMonitorEventPacket> completedPacket;
    };
    mutable std::mutex mutex;
    std::map<std::uint64_t, std::shared_ptr<Entry>> entries;
    std::map<std::uint64_t, std::uint64_t> operations; // 保留本会话原编号，拒绝跨生命周期复用。
    const std::uint64_t session, creation;
    const DWORD pid;
    bool retired = false;

    explicit Impl(std::uint64_t actualSession)
        : session(actualSession), creation(m::SectionReferenceProcessCreation(GetCurrentProcess())), pid(GetCurrentProcessId()) {}

    ApiSectionReferencePinResult View(std::uint64_t id, const Entry& entry) const noexcept
    {
        ApiSectionReferencePinResult result;
        result.pinId = id;
        result.status = entry.state;
        result.pinRetained = entry.pin.valid();
        result.needsDelivery = !entry.terminal && (entry.ready || entry.everWritten);
        result.type = entry.type;
        result.duplicateReturned = entry.duplicateReturned;
        result.duplicateError = entry.duplicateError;
        return result;
    }

    void QueueCancel(Entry& entry) noexcept
    {
        entry.cancel = true;
        // busy包括认证后首Write前的小窗口，不能因everWritten尚未置位而提前关pin。
        if ((!entry.everWritten && !entry.busy) ||
            (entry.terminal && entry.state != Status::Held)) {
            entry.pin.reset();
            entry.terminal = true;
            entry.state = Status::Cancelled;
        } else {
            entry.terminal = false;
            entry.state = Status::Pending;
        }
    }
};

ApiSectionReferencePin::ApiSectionReferencePin(std::uint64_t session)
{
    m::SectionReferenceLastError restore;
    impl_ = std::make_unique<Impl>(session);
}

ApiSectionReferencePin::~ApiSectionReferencePin()
{
    m::SectionReferenceLastError restore;
    impl_.reset(); // 原owner已完成接收退休/收发排空；保留业务错误槽。
}

ApiSectionReferencePinResult ApiSectionReferencePin::Capture(HANDLE original, std::uint64_t operation) noexcept
{
    m::SectionReferenceLastError restore;
    ApiSectionReferencePinResult result;
    try {
        if (!operation || !original || original == INVALID_HANDLE_VALUE || !impl_->session || !impl_->creation) {
            result.status = Status::InvalidInput;
            result.error = ERROR_INVALID_PARAMETER;
            return result;
        }
        // 平台查询不持账本锁；原sender慢I/O不会占用wrapper的Capture锁。
        FILETIME captured{};
        GetSystemTimePreciseAsFileTime(&captured); // 捕获入口时刻，不以类型查询结束时刻补原scope。
        HANDLE copied = nullptr;
        SetLastError(ERROR_SUCCESS);
        result.duplicateReturned = DuplicateHandle(GetCurrentProcess(), original, GetCurrentProcess(),
            &copied, 0, FALSE, DUPLICATE_SAME_ACCESS);
        result.duplicateError = GetLastError();
        result.error = result.duplicateError;
        Handle pin(copied);
        if (!result.duplicateReturned) return result;
        result.type = m::QuerySectionReferenceType(pin.get());
        if (result.type.section != 1) {
            result.error = result.type.error ? result.type.error : ERROR_INVALID_DATATYPE;
            return result;
        }
        auto entry = std::make_shared<Impl::Entry>();
        entry->duplicateReturned = result.duplicateReturned;
        entry->duplicateError = result.duplicateError;
        entry->pin = std::move(pin);
        entry->operation = operation;
        entry->original = reinterpret_cast<std::uintptr_t>(original);
        entry->tid = GetCurrentThreadId();
        FILETIME threadCreation{}, threadExit{}, threadKernel{}, threadUser{};
        if (!GetThreadTimes(GetCurrentThread(), &threadCreation, &threadExit, &threadKernel, &threadUser)) {
            result.error = GetLastError();
            return result;
        }
        entry->request.sourcePid = impl_->pid;
        entry->request.sourceTid = entry->tid;
        entry->request.sourceCreation = impl_->creation;
        entry->request.sourceSession = impl_->session;
        entry->request.mapOperationId = operation;
        entry->request.originalSectionValue = entry->original;
        entry->request.sourceThreadCreation = (std::uint64_t(threadCreation.dwHighDateTime) << 32) | threadCreation.dwLowDateTime;
        entry->request.pinCapturedUtc = (std::uint64_t(captured.dwHighDateTime) << 32) | captured.dwLowDateTime;
        if (!entry->request.pinCapturedUtc || entry->request.pinCapturedUtc < impl_->creation ||
            entry->request.pinCapturedUtc < entry->request.sourceThreadCreation) {
            result.error = ERROR_INVALID_DATA;
            return result;
        }
        entry->request.sourcePointerBits = static_cast<DWORD>(sizeof(void*) * 8);
        entry->type = result.type;
        std::lock_guard lock(impl_->mutex);
        if (impl_->retired) {
            result.status = Status::Cancelled;
            result.error = ERROR_OPERATION_ABORTED;
            return result;
        }
        if (const auto old = impl_->operations.find(operation); old != impl_->operations.end()) {
            auto& prior = *impl_->entries.at(old->second);
            impl_->QueueCancel(prior); // 重复原操作号撤旧资格；调用方沿返回ticket排队Cancel。
            result = impl_->View(old->second, prior);
            result.status = Status::Conflict;
            result.error = ERROR_INVALID_DATA;
            return result;
        }
        const auto id = AllocatePin();
        if (!id) {
            result.status = Status::ResourceFailure;
            result.error = ERROR_ARITHMETIC_OVERFLOW;
            return result;
        }
        entry->request.pinId = id;
        entry->request.sourcePin = reinterpret_cast<std::uintptr_t>(entry->pin.get());
        // 先保管pin，再发布operation索引；分配失败精确回滚本次新entry。
        impl_->entries.emplace(id, entry);
        try { impl_->operations.emplace(operation, id); }
        catch (...) { impl_->entries.erase(id); throw; }
        result = impl_->View(id, *entry);
        return result;
    } catch (...) {
        result.status = Status::ResourceFailure;
        result.error = ERROR_NOT_ENOUGH_MEMORY;
        return result;
    }
}

ApiSectionReferencePinResult ApiSectionReferencePin::Complete(std::uint64_t id,
    const m::ApiMonitorEventPacket& packet) noexcept
{
    m::SectionReferenceLastError restore;
    ApiSectionReferencePinResult result;
    try {
        std::lock_guard lock(impl_->mutex);
        const auto found = impl_->entries.find(id);
        if (found == impl_->entries.end()) { result.status = Status::InvalidInput; return result; }
        auto& entry = *found->second;
        if (entry.completedPacket) {
            if (!m::SameSectionReferencePacket(*entry.completedPacket, packet)) {
                impl_->QueueCancel(entry);
                result = impl_->View(id, entry);
                result.status = Status::Conflict;
                result.error = ERROR_INVALID_DATA;
                return result;
            }
            return impl_->View(id, entry);
        }
        if (impl_->retired || entry.cancel) return impl_->View(id, entry);
        const auto fields = e::ReadApiSectionMapReturnFields(packet);
        // 原包由原wrapper线程冻结后交本函数；异步sender不能事后造一个成功包。
        if (!fields || packet.pid != impl_->pid || packet.tid != entry.tid || GetCurrentThreadId() != entry.tid ||
            packet.sessionIdentity != impl_->session || packet.operationId != entry.operation ||
            !(fields->flags & e::ApiSectionMapReturnActorIdentity) || fields->actorCreationFileTime != impl_->creation ||
            e::ApiSectionMapReturnPointerBits(*fields) != sizeof(void*) * 8 ||
            fields->inputSectionHandle != entry.original || fields->ntStatus < 0) {
            impl_->QueueCancel(entry); // Offer已在途/已Held时仍须让控制端撤资格，不能只关闭本地。
            result = impl_->View(id, entry);
            if (!fields || fields->ntStatus >= 0) result.status = Status::Unknown;
            result.error = fields && fields->ntStatus < 0 ? ERROR_SUCCESS : ERROR_INVALID_DATA;
            return result;
        }
        entry.completedPacket = packet;
        if (!entry.terminal) { entry.ready = true; entry.state = Status::Ready; }
        return impl_->View(id, entry);
    } catch (...) {
        result.status = Status::ResourceFailure;
        result.error = ERROR_NOT_ENOUGH_MEMORY;
        return result;
    }
}

ApiSectionReferencePinResult ApiSectionReferencePin::OfferReference(std::uint64_t id) noexcept
{
    m::SectionReferenceLastError restore;
    ApiSectionReferencePinResult result;
    try {
        std::lock_guard lock(impl_->mutex);
        const auto found = impl_->entries.find(id);
        if (found == impl_->entries.end()) { result.status = Status::InvalidInput; return result; }
        auto& entry = *found->second;
        if (!entry.terminal && !entry.cancel && !impl_->retired) { entry.ready = true; entry.state = Status::Ready; }
        return impl_->View(id, entry);
    } catch (...) { result.status = Status::ResourceFailure; result.error = ERROR_NOT_ENOUGH_MEMORY; return result; }
}

ApiSectionReferencePinResult ApiSectionReferencePin::Cancel(std::uint64_t id) noexcept
{
    m::SectionReferenceLastError restore;
    ApiSectionReferencePinResult result;
    try {
        std::lock_guard lock(impl_->mutex);
        const auto found = impl_->entries.find(id);
        if (found == impl_->entries.end()) { result.status = Status::InvalidInput; return result; }
        auto& entry = *found->second;
        impl_->QueueCancel(entry);
        return impl_->View(id, entry);
    } catch (...) {
        result.status = Status::ResourceFailure;
        result.error = ERROR_NOT_ENOUGH_MEMORY;
        return result;
    }
}

ApiSectionReferencePinResult ApiSectionReferencePin::Exchange(std::uint64_t id, HANDLE pipe,
    HANDLE host, const m::InjectionEndpoint& endpoint, DWORD timeout, HANDLE stop) noexcept
{
    m::SectionReferenceLastError restore;
    ApiSectionReferencePinResult result;
    std::shared_ptr<Impl::Entry> entry;
    try {
        m::SectionReferenceRequest request;
        {
            std::lock_guard lock(impl_->mutex);
            const auto found = impl_->entries.find(id);
            if (found == impl_->entries.end()) { result.status = Status::InvalidInput; return result; }
            entry = found->second;
            result = impl_->View(id, *entry);
            if (entry->terminal || impl_->retired) return result;
            if (!entry->ready || entry->busy) { result.status = Status::Pending; return result; }
            entry->busy = true;
            request = entry->request;
            request.action = entry->cancel ? m::SectionReferenceAction::Cancel : m::SectionReferenceAction::Offer;
        }
        ULONG server = 0;
        SetLastError(ERROR_SUCCESS);
        // 使用原准入持有的进程对象核对端点，绝不按裸hostPid重新OpenProcess。
        result.peerAuthenticated = timeout && host && endpoint.hostPid && endpoint.hostCreation &&
            !endpoint.token.empty() && endpoint.token.size() < std::size(request.token) &&
            GetProcessId(host) == endpoint.hostPid &&
            m::SectionReferenceProcessCreation(host) == endpoint.hostCreation &&
            WaitForSingleObject(host, 0) == WAIT_TIMEOUT &&
            GetNamedPipeServerProcessId(pipe, &server) && server == endpoint.hostPid;
        if (!result.peerAuthenticated) result.error = GetLastError() ? GetLastError() : ERROR_ACCESS_DENIED;
        else {
            std::copy(endpoint.token.begin(), endpoint.token.end(), request.token);
            const auto start = GetTickCount64();
            {
                std::lock_guard lock(impl_->mutex);
                entry->everWritten = true; // 在首个Write之前归账；超时也不得关pin。
            }
            result.writeAttempted = true;
            const bool wrote = m::injectionPipeTransfer(pipe, &request, sizeof(request), true, stop, timeout);
            result.error = GetLastError();
            const auto elapsed = GetTickCount64() - start;
            const bool read = wrote && elapsed < timeout && m::injectionPipeTransfer(pipe, &result.response,
                sizeof(result.response), false, stop, static_cast<DWORD>(timeout - elapsed));
            if (!read) result.error = wrote && elapsed >= timeout ? ERROR_TIMEOUT : GetLastError();
            else {
                const auto& response = result.response;
                const bool valid = response.size == sizeof(response) && response.tag == m::kSectionReferenceTag &&
                    response.pinId == id && response.session == impl_->session &&
                    response.operationId == entry->operation && response.typeAttempted <= 1 && response.sectionType <= 2 &&
                    ((response.disposition == m::SectionReferenceDisposition::Held &&
                        request.action == m::SectionReferenceAction::Offer && !response.error &&
                        response.sectionType == 1 && response.duplicateReturned != FALSE) ||
                     (response.disposition == m::SectionReferenceDisposition::Cancelled && !response.error) ||
                     ((response.disposition == m::SectionReferenceDisposition::Unknown ||
                        response.disposition == m::SectionReferenceDisposition::Conflict ||
                        response.disposition == m::SectionReferenceDisposition::Retry) && response.error));
                if (!valid) result.error = ERROR_INVALID_DATA;
                else {
                    result.error = response.error;
                    std::lock_guard lock(impl_->mutex);
                    if (response.disposition != m::SectionReferenceDisposition::Retry) {
                        entry->pin.reset(); // 已认证对端已接管或持有拒绝/取消墓碑，此时才清退源责任。
                        entry->terminal = true;
                        entry->state = response.disposition == m::SectionReferenceDisposition::Held ? Status::Held :
                            response.disposition == m::SectionReferenceDisposition::Cancelled ? Status::Cancelled :
                            response.disposition == m::SectionReferenceDisposition::Conflict ? Status::Conflict : Status::Unknown;
                        if (entry->cancel && response.disposition == m::SectionReferenceDisposition::Held) {
                            entry->terminal = false; // Offer在途时发生Cancel，必须再送取消，不能丢失撤资格责任。
                            entry->state = Status::Pending;
                        }
                    }
                }
            }
        }
        {
            std::lock_guard lock(impl_->mutex);
            entry->busy = false;
            result.pinRetained = entry->pin.valid();
            result.needsDelivery = !entry->terminal && (entry->ready || entry->everWritten);
            result.status = entry->terminal ? entry->state : Status::Pending;
        }
        return result;
    } catch (...) {
        if (entry) {
            std::lock_guard lock(impl_->mutex);
            entry->busy = false;
            result.pinRetained = entry->pin.valid();
            result.needsDelivery = !entry->terminal && (entry->ready || entry->everWritten);
        }
        result.status = Status::ResourceFailure;
        result.error = ERROR_NOT_ENOUGH_MEMORY;
        return result;
    }
}

std::size_t ApiSectionReferencePin::Outstanding() const noexcept
{
    m::SectionReferenceLastError restore;
    std::lock_guard lock(impl_->mutex);
    std::size_t count = 0;
    for (const auto& [id, entry] : impl_->entries) {
        (void)id;
        if (entry->pin.valid() || entry->busy || (!entry->terminal && entry->everWritten)) ++count;
    }
    return count;
}

bool ApiSectionReferencePin::ReleaseAfterReceiverRetired() noexcept
{
    m::SectionReferenceLastError restore;
    std::lock_guard lock(impl_->mutex);
    for (const auto& [id, entry] : impl_->entries) { (void)id; if (entry->busy) return false; }
    impl_->retired = true;
    for (auto& [id, entry] : impl_->entries) {
        (void)id;
        entry->pin.reset();
        entry->terminal = true;
        entry->state = Status::Cancelled;
    }
    return true;
}

} // namespace apimon
