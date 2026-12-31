#pragma once

#include "../Detection/InjectionDiscovery.h"
#include "../../../shared/usermode/backend/Common.h"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <tuple>
#include <vector>

namespace Ksword::BehaviorAnalysis {

// 本模块只接原worker交来的真实本地引用；这些枚举不是来源认证或执行授权。
enum class ApiSectionAliasObjectTruth { Unknown, Yes, No };
enum class ApiSectionAliasObjectStatus {
    Accepted, Duplicate, Conflict, NotInitialized, AlreadyInitialized, InvalidInput,
    NotFound, DuplicateFailed, TypeUnknown, NotSection, CompareUnknown,
    CounterOverflow, CapacityExceeded, ResourceFailure
};

// project/sample/machine/boot固定在registry中；操作号只在这个强来源会话内解释。
struct ApiSectionAliasMapKey {
    std::uint32_t sourcePid = 0; // 经原认证通道核验的来源进程编号，不用于OpenProcess。
    std::uint64_t sourceCreationFileTime = 0; // 来源进程创建代次，非零。
    std::uint64_t sourceSession = 0; // 来源实际采集会话，非零，不能由请求自报代替认证。
    std::uint64_t mapOperationId = 0; // 原map操作号，非零，不从句柄数值推导。
    bool operator==(const ApiSectionAliasMapKey&) const = default;
    friend bool operator<(const ApiSectionAliasMapKey& first, const ApiSectionAliasMapKey& second) noexcept {
        return std::tie(first.sourcePid, first.sourceCreationFileTime, first.sourceSession, first.mapOperationId) <
            std::tie(second.sourcePid, second.sourceCreationFileTime, second.sourceSession, second.mapOperationId);
    }
};

struct ApiSectionAliasMapReference {
    ApiSectionAliasMapKey key; // 强来源map键；同键合法矛盾永久保留。
    Detection::EvidenceRef evidence; // 原map证据坐标的拥有型副本，必须属于本采样。
    bool operator==(const ApiSectionAliasMapReference&) const = default;
};

// 只记录本地引用类型查询；不是来源认证，也不是对象名称身份。
struct ApiSectionAliasTypeCheck {
    ApiSectionAliasObjectStatus status = ApiSectionAliasObjectStatus::TypeUnknown;
    ApiSectionAliasObjectTruth section = ApiSectionAliasObjectTruth::Unknown;
    bool apiAvailable = false; // 仅解析已加载ntdll!NtQueryObject。
    DWORD resolveError = ERROR_SUCCESS; // 解析失败时紧接系统API读取的GetLastError。
    bool attempted = false; // 为true时才有下面的原NTSTATUS及长度。
    LONG ntStatus = 0; // 不把NT失败转换成伪Win32 LastError。
    ULONG returnedBytes = 0; // 最后一次原NtQueryObject的ReturnLength。
    ULONG bufferBytes = 0; // 最后一次原调用实际可写容量。
    bool malformed = false; // 返回头、UNICODE_STRING或缓冲区边界不合法。
};

// Unknown与已知不同分开；FALSE且ERROR_NOT_SAME_OBJECT才给No，其余失败保留原错误。
struct ApiSectionAliasObjectComparison {
    ApiSectionAliasObjectTruth sameObjectVerified = ApiSectionAliasObjectTruth::Unknown;
    bool apiAvailable = false; // 仅解析已加载Kernelbase!CompareObjectHandles。
    DWORD resolveError = ERROR_SUCCESS; // 解析失败的实际GetLastError。
    bool attempted = false; // 只对仍由registry或本次调用拥有的两个引用调用API。
    BOOL returned = FALSE; // 原BOOL返回，不用句柄数值相等代替。
    DWORD lastError = ERROR_SUCCESS; // 调用前清零、紧接调用读取；FALSE+0仍Unknown。
    std::uint64_t comparedReferenceId = 0; // 登记时被比较的原canonical/map引用ID。
};

// 此值可复制给纯值消费者；没有HANDLE、外借指针或现场查询资格。
struct ApiSectionAliasObjectValue {
    ApiSectionAliasMapReference map; // 原map键及EvidenceRef。
    std::string referenceDomain; // 原capture分配的唯一registry域，不能跨registry合并数字ID。
    std::uint64_t referenceId = 0; // 本map所持独立pin的opaque编号，非句柄值。
    std::uint64_t sectionObjectId = 0; // 本采样/registry内的opaque对象编号，非内核地址。
    ApiSectionAliasObjectTruth viewBindingQuality = ApiSectionAliasObjectTruth::Unknown;
    ApiSectionAliasObjectTruth viewContinuityQuality = ApiSectionAliasObjectTruth::Unknown;
    bool conflict = false; // 同map键矛盾后永久为true，重发原文不能复活。
    bool conflictDetailsIncomplete = false; // 矛盾已锁存，但查询/真实资源失败使正文未能全部保存。
};

struct ApiSectionAliasObjectResult {
    ApiSectionAliasObjectStatus status = ApiSectionAliasObjectStatus::InvalidInput;
    const char* stage = "input"; // 静态诊断字符串，不在失败路径分配内存。
    std::optional<ApiSectionAliasObjectValue> value; // 只有完整复制成功才提供。
    ApiSectionAliasTypeCheck typeCheck;
    ApiSectionAliasObjectComparison comparison;
    bool duplicateAttempted = false; // 仅RegisterBorrowed执行本进程到本进程的DuplicateHandle。
    BOOL duplicateReturned = FALSE;
    DWORD duplicateLastError = ERROR_SUCCESS; // 紧接原DuplicateHandle读取的LastError。
    bool conflictLatched = false; // 即使返回ResourceFailure，已知矛盾也不被遗忘。
    bool conflictDetailsIncomplete = false;
};

struct ApiSectionAliasObjectConflict {
    ApiSectionAliasMapReference map; // 与首次登记矛盾的原文，不覆盖首次原坐标。
    ApiSectionAliasObjectComparison comparison; // 与该map首次pin的真实比较结果。
};

struct ApiSectionAliasObjectSnapshot {
    ApiSectionAliasObjectStatus status = ApiSectionAliasObjectStatus::NotFound;
    std::optional<ApiSectionAliasObjectValue> value;
    std::vector<ApiSectionAliasObjectConflict> conflicts; // 全部已保存矛盾，无固定淘汰。
};

struct ApiSectionAliasObjectPair {
    ApiSectionAliasObjectStatus status = ApiSectionAliasObjectStatus::InvalidInput;
    std::optional<ApiSectionAliasObjectValue> first, second; // 两个不同map各自独立的pin身份。
    ApiSectionAliasObjectComparison comparison; // 本次实际比较，不由两项objectId相等推定。
};

// 仅原capture的worker串行调用；没有锁、线程、RPC入口或authenticated=true参数。
// 前置：原owner完成端点/强来源/会话/EvidenceRef核验及源端pin到本地引用的可靠转交。
// 本模块不能验证网络请求的上述声明，禁止把外部请求或远端句柄数字直接转交这里。
class ApiSectionAliasObjects final {
public:
    ApiSectionAliasObjects() = default;
    ApiSectionAliasObjects(const ApiSectionAliasObjects&) = delete;
    ApiSectionAliasObjects& operator=(const ApiSectionAliasObjects&) = delete;

    // 原capture为本采样分配非空唯一referenceDomain；只能成功初始化一次，不能Reset换代。
    [[nodiscard]] ApiSectionAliasObjectStatus Initialize(const Detection::SampleScope& scope,
        const std::string& referenceDomain) noexcept;

    // 消费所有权：成功时pin留至registry析构；拒绝/Unknown时本次传入pin自动关闭。
    // 调用方须先移动自己的UniqueHandle，不得把借用句柄重新包装成拥有者。
    [[nodiscard]] ApiSectionAliasObjectResult RegisterOwned(const ApiSectionAliasMapReference& map,
        ks::r3::common::UniqueHandle localSection) noexcept;

    // 借入引用须在整个调用期间保持；只DuplicateHandle(CurrentProcess,...,CurrentProcess)。
    // 原借用引用不关闭；无法确认对象关系时不登记，源端仍须保持原pin等待原owner处理。
    [[nodiscard]] ApiSectionAliasObjectResult RegisterBorrowed(const ApiSectionAliasMapReference& map,
        HANDLE localSection) noexcept;

    // 只比较两个已登记且不同map的独立pin；冲突仍输出实际关系，但status保持Conflict。
    [[nodiscard]] ApiSectionAliasObjectPair Compare(const ApiSectionAliasMapKey& first,
        const ApiSectionAliasMapKey& second) const noexcept;
    [[nodiscard]] ApiSectionAliasObjectSnapshot Snapshot(const ApiSectionAliasMapKey& key) const noexcept;
    std::size_t ReferenceCount() const noexcept { return maps_.size(); }
    std::size_t ObjectCount() const noexcept { return objectCount_; }

private:
    struct ConflictReference {
        ApiSectionAliasObjectConflict value;
        ks::r3::common::UniqueHandle pin; // 矛盾原引用同样保持，绝不提前释放掩盖对象差异。
    };
    struct Entry {
        ApiSectionAliasObjectValue value;
        ks::r3::common::UniqueHandle pin; // 每个map各自独立持有，不借用canonical的数字句柄。
        bool canonical = false; // 对象首次出现时的pin，保持到registry结束。
        std::vector<ConflictReference> conflicts;
    };
    bool Valid(const ApiSectionAliasMapReference& map) const noexcept;
    ApiSectionAliasObjectResult Register(const ApiSectionAliasMapReference& map,
        ks::r3::common::UniqueHandle localSection);
    Detection::SampleScope scope_; // 原capture绑定的项目、采样、机器及启动期。
    std::string referenceDomain_; // 原owner分配，不从PID、名称或hash拼造对象身份。
    bool initialized_ = false;
    std::uint64_t nextReferenceId_ = 1, nextObjectId_ = 1; // 0仅作真实u64计数耗尽哨兵。
    std::size_t objectCount_ = 0; // 真实canonical数量，提交成功后才递增。
    std::map<ApiSectionAliasMapKey, Entry> maps_; // 原capture完整寿命内无淘汰、无按PID重开。
};

} // namespace Ksword::BehaviorAnalysis
