#pragma once

#include "SectionViewInvalidation.h"
#include "../Project/ProjectApiCheckpoint.h"

#include <string>
#include <vector>

namespace Ksword::BehaviorAnalysis::Detection {

// 只读回放状态；旧档/未终档没有新事实，损坏或不完整正文也不产生肯定关联。
enum class SectionViewReplayStatus {
    Unavailable, AwaitingFinal, Projected, InvalidHistory, IncompleteHistory
};

struct SectionViewReplaySource {
    ApiSectionAliasMapReference map; // 同次已核验原包的强来源键与完整raw定位，不从pair投影重建。
    Evidence::JsonValue sourceDocument; // 唯一ApiSectionMapSourceDocument按该原包生成，不包含history副本。
};

struct SectionViewReplayResult {
    SectionViewReplayStatus status = SectionViewReplayStatus::Unavailable; // 本次实际读取的消费状态。
    SampleScope scope; // 仅新历史流与原Handoff身份一致时保存完整机器/启动期。
    Evidence::JsonValue history; // 原历史正文，保留未采用的状态/矛盾/Compare原返回，不授活控制权。
    std::vector<SectionViewProjection> views; // 同一实际原档的map历史投影，不推断当前仍映射。
    std::vector<SectionViewPairProjection> pairs; // 仅生产者实际保存的比较，不补全pair矩阵。
    std::vector<SectionViewReplaySource> sources; // 仅完整成功Finish发布的原map规范正文，供空包终段消费。
    std::vector<SectionViewInvalidationResult> invalidations; // 原map历史的之后资格，与历史pair独立保存。
};

// 输入本次已核验读侧结果，输出原档查询正文；原Compare历史与未知view/传播结论分别保留。
[[nodiscard]] Evidence::JsonValue SectionViewReplayDocument(const SectionViewReplayResult& result);

// 输入原规范来源文档、同次成功回放和完整map坐标，附加该map的跨强进程历史范围候选。
// 不匹配/旧档保持明确空候选；不推当前view、共享/COW、内容版本、传播或目的执行。
[[nodiscard]] Evidence::JsonValue WithSectionViewMigrationCandidates(const Evidence::JsonValue& document,
    const SectionViewReplayResult& history, const EvidenceRef& mapping);

// 复用ReadApiCheckpoint的同句柄连续核验回调，不打开目标、不创建采集渠道。
// Observe接原reader解析的整包和实际writer坐标；Finish只能在原检查点核验成功后调用。
class SectionViewContinuityReplay final {
public:
    explicit SectionViewContinuityReplay(SampleScope scope); // 输入当前项目/采样，机器/启动期不从运行环境补值。
    void Observe(const EvidenceRef& evidence, const Evidence::ArchivedApiMonitorClue& packet); // 暂存原AASM2/AAIM1，不升级信任。
    [[nodiscard]] SectionViewReplayResult Finish(const ProjectApiCheckpoint& checkpoint,
        const Evidence::JsonValue& terminal) const; // 输出历史判断；分配失败交原读侧失败路径处理。

private:
    SampleScope scope_; // 外层已打开项目和已登记采样，作为终档scope的绑定锚点。
    std::vector<SectionViewMapObservation> mappings_; // 已核验raw中的实际整包，含坏正文和同键矛盾。
    struct LifecyclePacket {
        SectionViewInvalidationApi value;
        std::uint64_t readerCreation = 0; // 原strict元数据的actor代次，不能由AAIM1自认证。
    };
    std::vector<LifecyclePacket> lifecycles_; // 随原检查点草稿复制/提交，不另扫旧前缀。
};

} // namespace Ksword::BehaviorAnalysis::Detection
