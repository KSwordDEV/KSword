#include "ApiSectionReferenceReceiver.h"

#include <map>
#include <tuple>

namespace Ksword::BehaviorAnalysis {
namespace {
namespace m = ks::winapi_monitor;
namespace e = Ksword::Evidence;
using State = ApiSectionReferenceState;
using ObjectStatus = ApiSectionAliasObjectStatus;
using Handle = ks::r3::common::UniqueHandle;
using SourceKey = std::tuple<DWORD, std::uint64_t, std::uint64_t>;
using Key = std::tuple<DWORD, std::uint64_t, std::uint64_t, std::uint64_t>;

Key AsKey(const ApiSectionAliasMapKey& key) noexcept
{
    return {key.sourcePid, key.sourceCreationFileTime, key.sourceSession, key.mapOperationId};
}

SourceKey SourceOf(const ApiSectionAliasMapKey& key) noexcept
{
    return {key.sourcePid, key.sourceCreationFileTime, key.sourceSession};
}

bool ValidPacket(const m::ApiMonitorEventPacket& packet,
    std::optional<e::ApiSectionMapReturnFieldsV2>& fields) noexcept
{
    fields = e::ReadApiSectionMapReturnFields(packet);
    return fields && fields->ntStatus >= 0 && (fields->flags & e::ApiSectionMapReturnActorIdentity) &&
        fields->actorCreationFileTime;
}

m::SectionReferenceRequest CleanReference(m::SectionReferenceRequest request) noexcept
{
    request.action = m::SectionReferenceAction::Offer;
    std::fill(std::begin(request.token), std::end(request.token), L'\0');
    return request;
}

bool MatchesReference(const m::ApiMonitorEventPacket& packet,
    const m::SectionReferenceRequest& reference) noexcept
{
    std::optional<e::ApiSectionMapReturnFieldsV2> fields;
    return ValidPacket(packet, fields) && packet.pid == reference.sourcePid && packet.tid == reference.sourceTid &&
        packet.sessionIdentity == reference.sourceSession && packet.operationId == reference.mapOperationId &&
        fields->actorCreationFileTime == reference.sourceCreation &&
        fields->inputSectionHandle == reference.originalSectionValue &&
        e::ApiSectionMapReturnPointerBits(*fields) == reference.sourcePointerBits;
}
} // namespace

class ApiSectionReferenceReceiver::Impl {
public:
    struct Source { Handle process; bool retired = false; };
    struct Entry {
        State state = State::WaitingReference;
        DWORD error = ERROR_IO_PENDING;
        std::optional<m::ApiMonitorEventPacket> packet;
        std::optional<m::SectionReferenceRequest> reference;
        std::uint64_t pinId = 0, sourcePin = 0;
        Handle pin;
        std::optional<ApiSectionAliasMapReference> map;
        std::optional<ApiSectionAliasMapReference> conflictingMap;
        std::optional<m::ApiMonitorEventPacket> conflictingPacket; // 原文保留，不用摘要代替矛盾。
        std::optional<m::SectionReferenceRequest> conflictingReference;
        std::uint64_t conflictingPinId = 0, conflictingSourcePin = 0;
        bool conflictDetailsIncomplete = false;
        m::SectionReferenceResponse reply;
        std::optional<ApiSectionAliasObjectResult> registration;
    };
    ApiSectionAliasObjects objects;
    Detection::SampleScope scope;
    m::InjectionEndpoint endpoint;
    std::map<SourceKey, Source> sources;
    std::map<Key, Entry> entries;
    bool ready = false, retired = false;

    ApiSectionReferenceAssociation View(const Entry& entry) const
    {
        ApiSectionReferenceAssociation result;
        result.state = entry.state;
        result.error = entry.error;
        result.registration = entry.registration;
        result.firstMap = entry.map;
        result.conflictingMap = entry.conflictingMap;
        result.conflictingPacket = entry.conflictingPacket;
        result.conflictingReference = entry.conflictingReference;
        result.conflictingPinId = entry.conflictingPinId;
        result.conflictDetailsIncomplete = entry.conflictDetailsIncomplete;
        if (entry.state == State::Associated && entry.map) {
            const auto snapshot = objects.Snapshot(entry.map->key);
            if (snapshot.status == ObjectStatus::Accepted && snapshot.value && !snapshot.value->conflict)
                result.value = snapshot.value;
            else { result.state = State::Unknown; result.error = ERROR_INVALID_DATA; }
        }
        return result;
    }

    void Associate(Entry& entry)
    {
        if (!entry.map || !entry.pin.valid() ||
            (entry.state != State::Held && entry.state != State::Associated)) return;
        // registry自行复制本地候选；Entry保留独立候选，供后续原坐标矛盾走同一真实登记路径。
        entry.registration = objects.RegisterBorrowed(*entry.map, entry.pin.get());
        const auto& registered = *entry.registration;
        if ((registered.status == ObjectStatus::Accepted || registered.status == ObjectStatus::Duplicate) &&
            registered.value && !registered.value->conflict) {
            entry.state = State::Associated;
            entry.error = ERROR_SUCCESS;
        } else {
            entry.state = registered.status == ObjectStatus::Conflict || registered.conflictLatched ? State::Conflict : State::Unknown;
            entry.error = entry.state == State::Conflict ? ERROR_INVALID_DATA : ERROR_NOT_SUPPORTED;
            entry.pin.reset(); // 原registry按其既有契约保留历史canonical；此接收资格永久撤销。
        }
    }

    void Conflict(Entry& entry, const m::SectionReferenceRequest& request) noexcept
    {
        entry.conflictingReference = CleanReference(request);
        entry.conflictingPinId = request.pinId;
        entry.conflictingSourcePin = request.sourcePin;
        entry.state = State::Conflict;
        entry.error = ERROR_INVALID_DATA;
        entry.pin.reset();
    }

    void FinalReply(Entry& entry, m::SectionReferenceResponse& response) noexcept
    {
        if (entry.state == State::Held || entry.state == State::Associated) {
            response.disposition = m::SectionReferenceDisposition::Held;
            response.error = ERROR_SUCCESS;
        } else if (entry.state == State::Cancelled) {
            response.disposition = m::SectionReferenceDisposition::Cancelled;
            response.error = ERROR_SUCCESS;
        } else {
            response.disposition = entry.state == State::Conflict ? m::SectionReferenceDisposition::Conflict :
                m::SectionReferenceDisposition::Unknown;
            response.error = entry.error ? entry.error : ERROR_INVALID_DATA;
        }
        entry.reply = response;
    }
};

ApiSectionReferenceReceiver::ApiSectionReferenceReceiver() : impl_(std::make_unique<Impl>()) {}
ApiSectionReferenceReceiver::~ApiSectionReferenceReceiver() = default;

ObjectStatus ApiSectionReferenceReceiver::Initialize(const Detection::SampleScope& scope, const std::string& domain,
    const m::InjectionEndpoint& endpoint) noexcept
{
    m::SectionReferenceLastError restore;
    try {
        if (impl_->ready) return ObjectStatus::AlreadyInitialized;
        if (endpoint.pipeName.empty() || endpoint.token.empty() || endpoint.token.size() >= 128 ||
            endpoint.hostPid != GetCurrentProcessId() ||
            endpoint.hostCreation != m::SectionReferenceProcessCreation(GetCurrentProcess())) return ObjectStatus::InvalidInput;
        // 先准备可分配副本，避免registry初始化后scope/token赋值失败留下半初始化。
        auto actualScope = scope;
        auto originalEndpoint = endpoint;
        const auto status = impl_->objects.Initialize(scope, domain);
        if (status != ObjectStatus::Accepted) return status;
        impl_->scope = std::move(actualScope);
        impl_->endpoint = std::move(originalEndpoint);
        impl_->ready = true;
        return status;
    } catch (...) { return ObjectStatus::ResourceFailure; }
}

DWORD ApiSectionReferenceReceiver::AdmitSource(HANDLE process, std::uint64_t session) noexcept
{
    m::SectionReferenceLastError restore;
    try {
        if (!impl_->ready || impl_->retired || !session || !process) return ERROR_INVALID_STATE;
        const auto pid = GetProcessId(process);
        const auto creation = m::SectionReferenceProcessCreation(process);
        if (!pid || !creation || WaitForSingleObject(process, 0) != WAIT_TIMEOUT) return ERROR_INVALID_HANDLE;
        const SourceKey key{pid, creation, session};
        if (const auto found = impl_->sources.find(key); found != impl_->sources.end())
            return found->second.retired ? ERROR_OPERATION_ABORTED : ERROR_SUCCESS;
        HANDLE copied = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), process, GetCurrentProcess(), &copied, 0, FALSE,
            DUPLICATE_SAME_ACCESS)) return GetLastError();
        Impl::Source source{Handle(copied), false};
        impl_->sources.emplace(key, std::move(source));
        return ERROR_SUCCESS;
    } catch (...) { return ERROR_NOT_ENOUGH_MEMORY; }
}

m::SectionReferenceResponse ApiSectionReferenceReceiver::Receive(HANDLE pipe,
    const m::SectionReferenceRequest& request, DWORD bytes, DWORD originalScopeError) noexcept
{
    m::SectionReferenceLastError restore;
    m::SectionReferenceResponse response;
    response.pinId = request.pinId;
    response.session = request.sourceSession;
    response.operationId = request.mapOperationId;
    Impl::Entry* acceptedEntry = nullptr;
    try {
        if (!impl_->ready || !m::ValidSectionReferenceRequest(request, bytes)) return response;
        ULONG client = 0;
        if (std::wstring_view(request.token) != impl_->endpoint.token ||
            !GetNamedPipeClientProcessId(pipe, &client) || client != request.sourcePid) {
            response.error = ERROR_ACCESS_DENIED;
            return response; // 未认证消息不能污染合法map墓碑或撤其它来源资格。
        }
        const ApiSectionAliasMapKey key{request.sourcePid, request.sourceCreation,
            request.sourceSession, request.mapOperationId};
        const auto source = impl_->sources.find(SourceOf(key));
        if (source == impl_->sources.end()) { response.error = ERROR_ACCESS_DENIED; return response; }
        if (impl_->retired || source->second.retired) {
            response.disposition = m::SectionReferenceDisposition::Cancelled;
            response.error = ERROR_SUCCESS;
            return response;
        }
        const auto process = source->second.process.get();
        if (GetProcessId(process) != client || m::SectionReferenceProcessCreation(process) != key.sourceCreationFileTime ||
            WaitForSingleObject(process, 0) != WAIT_TIMEOUT) {
            RetireSource(key.sourcePid, key.sourceCreationFileTime, key.sourceSession);
            response.disposition = m::SectionReferenceDisposition::Cancelled;
            response.error = ERROR_SUCCESS;
            return response;
        }
        auto [found, inserted] = impl_->entries.try_emplace(AsKey(key));
        auto& entry = found->second;
        acceptedEntry = &entry; // 至此已有持久墓碑；之后失败才可发送终态并允许源清pin。
        (void)inserted;
        if (entry.state != State::WaitingReference) {
            const auto id = response.pinId, session = response.session, operation = response.operationId;
            response = entry.reply; // 重发/取消/撤范围也保留首次真实复制和类型诊断。
            response.pinId = id;
            response.session = session;
            response.operationId = operation;
        }
        const auto reference = CleanReference(request);
        if ((entry.packet && !MatchesReference(*entry.packet, request)) ||
            (entry.reference && std::memcmp(&*entry.reference, &reference, sizeof(reference)))) {
            impl_->Conflict(entry, request);
            impl_->FinalReply(entry, response);
            return response;
        }
        entry.pinId = request.pinId;
        entry.sourcePin = request.sourcePin;
        entry.reference = reference;
        if (request.action == m::SectionReferenceAction::Cancel) {
            entry.pin.reset();
            if (entry.state != State::Conflict) { entry.state = State::Cancelled; entry.error = ERROR_OPERATION_ABORTED; }
            impl_->FinalReply(entry, response);
            return response;
        }
        if (originalScopeError) {
            // 认证成功但来源范围已撤销：原错误落终态，不能仅重试并留下旧Associated资格。
            entry.pin.reset();
            if (entry.state != State::Conflict) { entry.state = State::Unknown; entry.error = originalScopeError; }
            impl_->FinalReply(entry, response);
            return response;
        }
        if (entry.state != State::WaitingReference) {
            response = entry.reply; // ACK丢失重试沿用本端已有pin；绝不再从源数字句柄取对象。
            response.pinId = request.pinId;
            response.session = request.sourceSession;
            response.operationId = request.mapOperationId;
            impl_->FinalReply(entry, response);
            return response;
        }
        HANDLE copied = nullptr;
        SetLastError(ERROR_SUCCESS);
        response.duplicateReturned = DuplicateHandle(process,
            reinterpret_cast<HANDLE>(static_cast<std::uintptr_t>(request.sourcePin)), GetCurrentProcess(),
            &copied, 0, FALSE, DUPLICATE_SAME_ACCESS); // 无CLOSE_SOURCE，不消费原程序或源账本引用。
        response.duplicateError = GetLastError();
        Handle candidate(copied);
        if (!response.duplicateReturned) {
            entry.state = State::Unknown;
            entry.error = response.duplicateError ? response.duplicateError : ERROR_INVALID_HANDLE;
        } else {
            const auto type = m::QuerySectionReferenceType(candidate.get());
            m::CopySectionReferenceType(type, response);
            if (type.section != 1) {
                entry.state = State::Unknown;
                entry.error = type.error ? type.error : ERROR_INVALID_DATATYPE;
            } else {
                entry.pin = std::move(candidate);
                entry.state = State::Held;
                entry.error = ERROR_IO_PENDING;
                impl_->Associate(entry); // 归档先到时立即用真实EvidenceRef登记；否则仅Held。
            }
        }
        impl_->FinalReply(entry, response);
        return response;
    } catch (...) {
        response.error = ERROR_NOT_ENOUGH_MEMORY;
        if (acceptedEntry) {
            acceptedEntry->state = State::Unknown;
            acceptedEntry->error = response.error;
            acceptedEntry->pin.reset();
            impl_->FinalReply(*acceptedEntry, response);
        }
        // 墓碑都无法创建时保持Retry，源端继续持pin，不能假称已完成清退。
        return response;
    }
}

ApiSectionReferenceAssociation ApiSectionReferenceReceiver::BindArchived(const ApiSectionAliasMapKey& key,
    const m::ApiMonitorEventPacket& packet,
    const Detection::EvidenceRef& evidence) noexcept
{
    m::SectionReferenceLastError restore;
    ApiSectionReferenceAssociation result;
    Impl::Entry* entry = nullptr;
    try {
        std::optional<e::ApiSectionMapReturnFieldsV2> fields;
        if (!impl_->ready || impl_->retired ||
            evidence.projectId != impl_->scope.projectId || evidence.sampleId != impl_->scope.sampleId ||
            !Detection::HasEvidenceLocation(impl_->scope, evidence)) {
            result.error = ERROR_INVALID_DATA;
            return result;
        }
        const auto source = impl_->sources.find(SourceOf(key));
        if (source == impl_->sources.end() || source->second.retired) {
            result.state = State::Cancelled;
            result.error = ERROR_OPERATION_ABORTED;
            return result;
        }
        auto [found, inserted] = impl_->entries.try_emplace(AsKey(key));
        entry = &found->second;
        (void)inserted;
        if (packet.pid != key.sourcePid || packet.sessionIdentity != key.sourceSession ||
            packet.operationId != key.mapOperationId || !ValidPacket(packet, fields) ||
            fields->actorCreationFileTime != key.sourceCreationFileTime) {
            // writer已经给出真实路由与原始坐标；同键坏正文不能只返回错误而留下旧Associated可用。
            if (entry->state != State::Conflict) entry->state = State::Unknown;
            entry->error = ERROR_INVALID_DATA;
            entry->pin.reset();
            entry->conflictingPacket = packet;
            return impl_->View(*entry);
        }
        if ((entry->packet && !m::SameSectionReferencePacket(*entry->packet, packet)) ||
            (entry->reference && !MatchesReference(packet, *entry->reference))) {
            entry->state = State::Conflict;
            entry->error = ERROR_INVALID_DATA;
            entry->pin.reset();
            entry->conflictingPacket = packet;
            return impl_->View(*entry);
        }
        if (!entry->packet) entry->packet = packet;
        if (entry->state == State::Conflict || entry->state == State::Unknown || entry->state == State::Cancelled)
            return impl_->View(*entry);
        ApiSectionAliasMapReference map;
        map.key = key;
        map.evidence = evidence;
        if (entry->map && !(*entry->map == map)) {
            // 已登记时让原registry保留两份实际原文；未登记也永久撤资格，不用后来证据覆盖第一次。
            entry->state = State::Conflict;
            entry->error = ERROR_INVALID_DATA;
            // 先撤资格；矛盾保存若遇资源失败仍不恢复旧Associated。
            entry->conflictingMap = map;
            if (entry->pin.valid()) entry->registration = impl_->objects.RegisterBorrowed(map, entry->pin.get());
            entry->pin.reset();
            return impl_->View(*entry);
        }
        if (!entry->map) entry->map = std::move(map);
        if (entry->state != State::Associated) impl_->Associate(*entry);
        return impl_->View(*entry);
    } catch (...) {
        result.error = ERROR_NOT_ENOUGH_MEMORY;
        if (entry) {
            if (entry->state == State::Conflict) { entry->conflictDetailsIncomplete = true; result.state = State::Conflict; }
            else entry->state = State::Unknown;
            entry->error = result.error;
            entry->pin.reset();
            result.conflictDetailsIncomplete = entry->conflictDetailsIncomplete;
        }
        return result;
    }
}

ApiSectionReferenceAssociation ApiSectionReferenceReceiver::Lookup(const ApiSectionAliasMapKey& key) const noexcept
{
    m::SectionReferenceLastError restore;
    try {
        const auto found = impl_->entries.find(AsKey(key));
        if (found != impl_->entries.end()) return impl_->View(found->second);
        ApiSectionReferenceAssociation result;
        result.state = State::NotFound;
        result.error = ERROR_NOT_FOUND;
        return result;
    } catch (...) { ApiSectionReferenceAssociation result; result.error = ERROR_NOT_ENOUGH_MEMORY; return result; }
}

ApiSectionReferencePair ApiSectionReferenceReceiver::Compare(const ApiSectionAliasMapKey& first,
    const ApiSectionAliasMapKey& second) const noexcept
{
    m::SectionReferenceLastError restore;
    ApiSectionReferencePair result;
    const auto a = impl_->entries.find(AsKey(first));
    const auto b = impl_->entries.find(AsKey(second));
    if (impl_->retired || a == impl_->entries.end() || b == impl_->entries.end() ||
        a->second.state != State::Associated || b->second.state != State::Associated) return result;
    result.objects = impl_->objects.Compare(first, second);
    result.eligible = result.objects.status == ObjectStatus::Accepted;
    return result;
}

bool ApiSectionReferenceReceiver::RetireSource(DWORD pid, std::uint64_t creation, std::uint64_t session) noexcept
{
    m::SectionReferenceLastError restore;
    if (!pid || !creation || !session) return false;
    try {
        auto& source = impl_->sources[{pid, creation, session}];
        source.retired = true;
        source.process.reset();
        for (auto& [key, entry] : impl_->entries) {
            if (std::get<0>(key) != pid || std::get<1>(key) != creation || std::get<2>(key) != session) continue;
            entry.pin.reset();
            if (entry.state != State::Conflict) { entry.state = State::Cancelled; entry.error = ERROR_OPERATION_ABORTED; }
        }
        return true;
    } catch (...) {
        RetireAll(); // 连撤来源墓碑都无法分配时封整个接收器，不留下重新准入窗口。
        return false;
    }
}

void ApiSectionReferenceReceiver::RetireAll() noexcept
{
    m::SectionReferenceLastError restore;
    impl_->retired = true;
    for (auto& [key, source] : impl_->sources) { (void)key; source.retired = true; source.process.reset(); }
    for (auto& [key, entry] : impl_->entries) {
        (void)key;
        entry.pin.reset();
        if (entry.state != State::Conflict) { entry.state = State::Cancelled; entry.error = ERROR_OPERATION_ABORTED; }
    }
}

std::size_t ApiSectionReferenceReceiver::PendingReferenceCount() const noexcept
{
    std::size_t count = 0;
    for (const auto& [key, entry] : impl_->entries) { (void)key; if (entry.pin.valid()) ++count; }
    return count;
}

} // namespace Ksword::BehaviorAnalysis
