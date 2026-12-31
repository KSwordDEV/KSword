#pragma once

#include "ArchivedEvidenceGraph.h"
#include "../Project/ProjectNativeExecution.h"
#include "NativeExecutionEntryRead.h"
#include "NativeStorePropagation.h"
#include <memory>

namespace Ksword::BehaviorAnalysis::Detection {

// Only call for the original API write/control/native association. No target access or inferred clocks.
Evidence::JsonValue CompareApiWriteDestination(const SampleScope& scope,
    const EvidenceRef& write, const EvidenceRef& request, const std::optional<ApiWriteContentLineage>& content,
    const ArchivedGraphRecord& requestRecord, const ArchivedNativeExecution& execution);

// 同strict循环的完整目的端比较快照；所有store/entry原引用、字节及反例均保留，不裁成展示窗口。
class NativeDestinationEntryHistory final {
public:
    struct State;
    // 输入已验原段和该段已重算的local效果，不读取文件/目标，不再次解码指令。
    void Consume(const ArchivedNativeExecution& execution, std::uint64_t ordinal,
        const NativeStoreInstructionEffects& local);
    // 事务开始只共享旧成功状态；新增段首次写入时复制，失败/取消不会改变旧快照。
    explicit NativeDestinationEntryHistory(std::shared_ptr<const State> previous = {});
    NativeDestinationEntryHistory(const NativeDestinationEntryHistory&) = delete;
    NativeDestinationEntryHistory& operator=(const NativeDestinationEntryHistory&) = delete;
    // 输入完整成功前缀水位，返回只读新快照；无新段复用原快照。
    std::shared_ptr<const State> Finalize(std::uint64_t verifiedRecords);
    // 原来源文档与成功快照的O(log N)行查询；不逐行重扫历史。
    static Evidence::JsonValue WithComparison(const Evidence::JsonValue& source,
        const std::shared_ptr<const State>& snapshot, std::uint64_t ordinal);
private:
    std::shared_ptr<const State> previous_; // caller上次原链pin确认的不可变前缀。
    std::shared_ptr<State> staged_; // 本轮尚未发布的增量结果。
    bool finalized_ = false; // 发布后禁止再次Consume改写已共享的只读快照。
    bool failed_ = false; // Consume异常后草稿作废，不能捕获错误后再Finalize发布部分修改。
};

// 保留三份独立来源坐标。关联说明同一已报告线程在写入范围中被观察，不反推因果。
struct NativeTransferAssociation {
    ApiTransferLink transfer;
    std::uint64_t nativeSegmentOrdinal = 0;
    std::uint64_t nativeRecordSequence = 0;
    std::string nativeSha256;
    std::string observation; // execution-enter-attempt 或 instruction-completed，按原生档实值。
    std::uint64_t instructionAddress = 0;
    std::uint32_t tid = 0;
    std::uint64_t threadCreationFileTime = 0;
    std::optional<std::uint64_t> observedQpc;
    std::uint64_t createEnterQpc = 0;
    // 当前两类档案没有共同启动期时钟证明，保留原值但不比较先后。
    bool commonClockVerified = false;
    // API 与历史文件的声明身份尚未认证；本次匹配不提供区域/内容版本或直接归因。
    bool sourceAuthenticated = false;
    bool regionVersionVerified = false;
    bool causalityConfirmed = false;
};

// 输入来自已通过项目读端核验的 API 图页与原生段，不访问目标进程。
// 创建记录必须就是 transfer.threadCreate，且返回线程的 TID+FILETIME 与原生实际执行线程一致。
// 要求实际 RIP 位于实际写入半开范围；没有共同启动期时钟证明时不推断跨来源先后。
std::optional<NativeTransferAssociation> AssociateNativeTransfer(const SampleScope& scope,
    const ApiTransferLink& transfer, const ArchivedGraphRecord& creation,
    const ArchivedNativeExecution& execution, std::uint64_t nativeSegmentOrdinal);

// APC请求目标线程与实际原生执行线程的一致性候选，不声明队列请求导致执行。
struct NativeApcTransferAssociation {
    ApiApcTransferLink transfer; // 先前写入与后续接受队列请求的两个原坐标。
    std::uint64_t nativeSegmentOrdinal = 0; // 原生执行证据所在独立lane段号。
    std::uint64_t nativeRecordSequence = 0; // 原生执行记录序号。
    std::string nativeSha256; // 核验后的原生段摘要。
    std::string observation; // 进入尝试或单指令完成，保持原阶段。
    std::uint64_t instructionAddress = 0; // 必须等于本候选的请求APC例程入口。
    std::optional<std::uint64_t> observedQpc; // 原生时钟原值，禁止与API时钟比较先后。
    bool commonClockVerified = false; // 无共同启动期时钟证明。
    bool sourceAuthenticated = false; // 无历史生产者认证。
    bool regionVersionVerified = false; // 无区域或内容版本证明。
    bool causalityConfirmed = false; // 同线程同入口仍不证明APC投递路径。
};

// queue必须是transfer.queue指向的原始返回记录；不访问进程，不以入队接受代替执行。
std::optional<NativeApcTransferAssociation> AssociateNativeApcTransfer(const SampleScope& scope,
    const ApiApcTransferLink& transfer, const ArchivedGraphRecord& queue,
    const ArchivedNativeExecution& execution, std::uint64_t nativeSegmentOrdinal);

// 设置上下文请求与独立执行观察的一致性结果，不表示由设置请求导致实际执行。
struct NativeContextTransferAssociation {
    ApiContextTransferLink transfer; // 写入和设置请求的两个已提交原坐标。
    std::uint64_t nativeSegmentOrdinal = 0; // 独立raw-native段号。
    std::uint64_t nativeRecordSequence = 0; // 已核验执行记录的原序号。
    std::string nativeSha256; // 执行段的实际摘要。
    std::string observation; // 原执行阶段，进入尝试和指令完成不混用。
    std::uint64_t instructionAddress = 0; // 与请求IP相等的真实原生指令起点。
    std::optional<std::uint64_t> observedQpc; // 原生时钟原值，不跨来源排序。
    bool commonClockVerified = false; // 未确认共同启动期时钟。
    bool sourceAuthenticated = false; // 文件完整性不认证历史生产者。
    bool regionVersionVerified = false; // 未确认写入与执行之间的内存版本。
    bool causalityConfirmed = false; // 同线程同IP仍不证明请求导致执行。
};

// 输入已核验的写入→请求候选、该请求原包和执行段；返回精确线程/请求IP一致的候选。
// 不访问目标，也不把请求SP或CONTEXT地址用作历史现场读取。
std::optional<NativeContextTransferAssociation> AssociateNativeContextTransfer(const SampleScope& scope,
    const ApiContextTransferLink& transfer, const ArchivedGraphRecord& context,
    const ArchivedNativeExecution& execution, std::uint64_t nativeSegmentOrdinal);

// 无写入前置条件的入口请求。kind：0创建、1 APC、2上下文、4恢复线程、5 AACR1、6 AACB1。
// 只归一实际有效的请求字段；请求地址不因此成为已执行地址或活控制资格。
struct NativeExecutionRequest {
    int kind = 0; // 稳定的入口请求分类。
    std::uint64_t flags = 0; // 原版本化协议有效位，不跨协议解释。
    std::uint32_t actorPid = 0; // API包头声明的来源进程。
    std::uint64_t actorCreationFileTime = 0; // 来源进程创建代次。
    std::uint32_t targetPid = 0; // 原句柄解析出的目标进程。
    std::uint64_t targetCreationFileTime = 0; // 稳定目标进程创建代次。
    std::uint32_t tid = 0; // 原返回或输入线程句柄解析出的线程编号。
    std::uint64_t threadCreationFileTime = 0; // 该强线程的创建代次。
    std::uint64_t requestedAddress = 0; // 创建入口、APC例程、请求IP或恢复前读取的IP，须结合kind解释。
    std::uint64_t enterQpc = 0; // API原进入时点，仅保留不跨源排序。
    std::uint64_t returnQpc = 0; // API原返回时点，不作为原生执行的时间下界。
    bool entryOnly = false; // AACR1/AACB1只有调用前观察；returnQpc=0不是观测到零时点。
    std::uint64_t operationId = 0; // 本次原请求/entry编号，不表示原生设防或调用成功。
    bool sameProcess = false; // 双方PID及创建代次相同；本地接续不能显示成跨进程转移。
};

// 输入已解析的原API记录，返回原返回成功或AACR1调用前的强身份入口请求；不需要写入记录。
// 同进程仍须双方创建代次相同；已知返回失败、缺身份、非AMD64上下文或未知接口返回空，不访问目标。
std::optional<NativeExecutionRequest> ReadNativeExecutionRequest(const ArchivedGraphRecord& request);

// 输入同采样已核验原包及独立原生段；要求强进程/线程和指令起点精确一致。
// 返回请求归一值，原生坐标仍由调用方持有；不证明投递、上下文生效或执行因果。
std::optional<NativeExecutionRequest> AssociateNativeExecutionRequest(const SampleScope& scope,
    const EvidenceRef& evidence, const ArchivedGraphRecord& request, std::string_view requestSha256,
    const ArchivedNativeExecution& execution, std::uint64_t nativeSegmentOrdinal);

} // namespace Ksword::BehaviorAnalysis::Detection
