#pragma once

#include "KernelThreadSource.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include <atomic>
#include <optional>

namespace Ksword::BehaviorAnalysis {

// 只观察批次：header缺省表示终态/失败检查点，没有伪造的驱动响应。
struct KernelThreadObservationBatch {
    std::optional<KSWORD_ARK_THREAD_NOTIFY_HEADER> header; // 本次实际成功READ的完整头。
    std::vector<KSWORD_ARK_THREAD_NOTIFY_FACT> facts; // 原返回顺序，含CREATE/EXIT及弱身份。
    Evidence::JsonValue context; // 请求窗口、终态、错误及三值loss，非驱动来源字段。
    KernelThreadSourceRef evidence; // 正式段SHA及内联正文坐标。
    std::uint64_t recordOffset = 0, blockOrdinal = 0, endOffset = 0; // 实际Stored位置和已核完整端点。
    bool legacySubset = false; // 旧发现档只保存子集，不冒完整响应或生命周期覆盖。
};

// 校验v3头/全部事实；complete=false仅供旧发现子集读回，失败不授予来源资格。
bool ValidKernelThreadObservation(const KSWORD_ARK_THREAD_NOTIFY_HEADER& header,
    std::span<const KSWORD_ARK_THREAD_NOTIFY_FACT> facts, bool complete) noexcept;

// 观察context的固定形状校验；输入原JSON，输出有效性，不替代wire或跨段连续性。
bool ValidKernelThreadObservationContext(const Evidence::JsonValue& context);

// 同一正式writer写观察批次；输入原header或缺省检查点、原context，输出仅成功strict后的坐标。
ProjectResult WriteKernelThreadObservation(ProjectDocument& project, std::string_view sample,
    std::uint64_t ordinal, const std::optional<KSWORD_ARK_THREAD_NOTIFY_HEADER>& header,
    std::span<const KSWORD_ARK_THREAD_NOTIFY_FACT> facts, const Evidence::JsonValue& context,
    KernelThreadSourceRef& out);

// 从1到ordinal逐段独立strict；SHA绑定终点。selectedOrdinal非零时仅投影该前缀段，仍核完整终点。
ProjectResult ReadKernelThreadObservation(ProjectDocument& project, std::string_view sample,
    std::uint64_t ordinal, std::string_view expectedSha, KernelThreadObservationBatch& out,
    std::uint64_t selectedOrdinal = 0);

// 纯展示完整原字段及已核坐标；loss以context原三值表示，不生成live控制权。
Evidence::JsonValue KernelThreadObservationDocument(const KernelThreadObservationBatch& batch);

struct KernelThreadObservationPlan {
    std::string sampleId; // 已存在且线程lane为空的sample。
    std::uint32_t durationMs = 0; // 用户明确的有限观察窗口，正uint32毫秒；不是事件容量。
    std::uint32_t untilPid = 0; // 可选只查询退出条件，不筛除其它通知。
    std::uint64_t untilCreation = 0; // 原查询进程的强创建身份，与untilPid一起指定。
};

struct KernelThreadObservationReceipt {
    ProjectResult status; // 原首错；失败不清除已落盘前缀。
    std::string reason = "not-started"; // 正常时长/取消/进程退出/源错误分别保留。
    std::optional<bool> loss; // null尚无可比较来源，false本窗口未见报告loss，true已见缺口。
    std::optional<bool> sourcePending; // 最后有效原响应仍有未检查槽；无来源时null。
    std::uint64_t segments = 0, events = 0; // 本次实际正式段与事实数，不设事件数业务上限。
    KernelThreadSourceRef lastArchive; // 最后成功strict的原坐标。
    bool terminalArchived = false; // 失败写尾不能声称完整终态已归档。
};

// 借用项目writer/取消位，同步读取现有驱动；不启停服务、不改类别、不安装加载驱动。
KernelThreadObservationReceipt CaptureKernelThreadObservation(ProjectDocument& project,
    const KernelThreadObservationPlan& plan, const std::atomic_bool& cancelled);

} // namespace Ksword::BehaviorAnalysis
