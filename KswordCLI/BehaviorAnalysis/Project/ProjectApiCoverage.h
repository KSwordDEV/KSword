#pragma once

#include "ProjectApiCheckpoint.h"
#include "../../../shared/WinApiMonitorProtocol.h"
#include <array>

namespace Ksword::BehaviorAnalysis {

// 原worker在核验管道来源后调用；独立保存覆盖、累计计数及Agent诊断原包，不从live重建。
class ProjectApiCoverageArchive final {
public:
    // 输入原项目writer及已登记sample；仅保存借用，不启动来源或申请第二租约。
    ProjectApiCoverageArchive(ProjectDocument& document, std::string sampleId);
    // 来源启动前核对独立lane为空；失败保留旧目录，不覆盖已有证据。
    ProjectResult Begin();
    // 输入原包、已核验创建代次及根冻结计划；每2048包沿原检查点机制提交。
    ProjectResult Append(const ks::winapi_monitor::ApiMonitorEventPacket& packet,
        std::uint64_t creation, std::string_view rootPlan);
    ProjectResult Append(const ks::winapi_monitor::ApiMonitorEventPacket& packet,
        std::uint64_t creation, const Evidence::JsonValue& rootPlan);
    // 输入原终态文档，替换的仅是本流validatedRows；先提交尾包，再独立提交终态。
    ProjectResult Seal(std::string_view rootPlan, std::string_view end);
    ProjectResult Seal(const Evidence::JsonValue& rootPlan, const Evidence::JsonValue& end);
    // 返回已发布水位及独立首错，不将封段成功解释为覆盖快照完整。
    Evidence::JsonValue Describe() const;

private:
    static constexpr std::size_t kBatchPackets = 2048; // 独立覆盖流无创建授权依赖；约2MiB原包的有界批次。
    // 输入普通API根计划；仅附加独立覆盖流声明，后续保持同一原文。
    ProjectResult BindPlan(const Evidence::JsonValue& rootPlan);
    // 输入可空终段；写回及检查点核验成功后才推进水位并清空积压。
    ProjectResult Flush(const Evidence::JsonValue* end = nullptr);
    struct PendingPacket {
        std::array<char, sizeof(ks::winapi_monitor::ApiMonitorEventPacket)> bytes{}; // 连同协议填充位逐字节保留。
        std::uint64_t creation = 0; // 同管道已核验的真实进程创建FILETIME。
        std::uint32_t pid = 0; // 同原包报头，仅用于归档来源元数据。
        std::uint64_t session = 0; // 同原包来源会话，不借用根会话。
    };
    ProjectDocument& document_; // 原writer只在所属worker串行调用期间借用。
    std::string sampleId_; // 当前项目已登记的固定采样身份。
    Evidence::JsonValue plan_; // 与普通API相同根身份、配置及独立流声明。
    ProjectApiCheckpoint checkpoint_; // 本流自己的段号、SHA及源序号。
    ProjectResult status_; // 首个归档错误锁存，后续不重复提交失败段。
    std::vector<PendingPacket> pending_; // 待归档原包；不按API名或覆盖状态裁剪。
    std::uint64_t received_ = 0; // 核验后交付本流的原覆盖包累计数。
};

} // namespace Ksword::BehaviorAnalysis
