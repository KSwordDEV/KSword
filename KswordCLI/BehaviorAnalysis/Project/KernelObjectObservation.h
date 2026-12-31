#pragma once

#include "ProjectRawEvidence.h"
#include "../../../shared/driver/KswordArkObjectHandleValidation.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include <atomic>
#include <optional>

namespace Ksword::BehaviorAnalysis {

// 只描述正式Stored坐标；不是迁移、附加或执行控制票据。
struct KernelObjectArchiveRef {
    std::uint64_t segmentOrdinal = 0; // raw-object-handle段号。
    std::uint64_t rawSequence = 0; // 原Stored序号。
    std::uint64_t inlineOffset = 0; // 原正文绝对文件偏移。
    std::string sha256; // 同次strict完整端点摘要。
};

// header缺省仅用于终态检查点，不能解释为全零驱动成功响应。
struct KernelObjectObservationBatch {
    std::optional<KSWORD_ARK_OBJECT_HANDLE_HEADER> header; // 实际READ头。
    std::vector<KSWORD_ARK_OBJECT_HANDLE_FACT> facts; // 原返回顺序的全部完成事实。
    Evidence::JsonValue context; // 请求窗口、首错和三值缺口状态。
    KernelObjectArchiveRef evidence; // 完整strict后才公开。
    std::uint64_t recordOffset = 0, blockOrdinal = 0, endOffset = 0; // 原档精确位置。
};

struct KernelObjectObservationReceipt {
    ProjectResult status; // 原首错不被后续清退覆盖。
    std::string reason = "not-started"; // 请求真实停止原因。
    std::optional<bool> loss, sourcePending; // 无有效来源时保持null。
    std::uint64_t segments = 0, events = 0; // 已成功落盘段及其完成事实数。
    KernelObjectArchiveRef lastArchive; // 最后已strict的端点。
    bool terminalArchived = false; // 原终态是否成功保存。
};

// 核验固定context，输入原JSON，输出有效性，不推导对象身份或迁移成功。
bool ValidKernelObjectContext(const Evidence::JsonValue& context);
// 输入同次wire及context，完成正式writer/flush/strict后输出坐标。
ProjectResult WriteKernelObjectObservation(ProjectDocument& project, std::string_view sample,
    std::uint64_t ordinal, const std::optional<KSWORD_ARK_OBJECT_HANDLE_HEADER>& header,
    std::span<const KSWORD_ARK_OBJECT_HANDLE_FACT> facts, const Evidence::JsonValue& context,
    KernelObjectArchiveRef& out);
// 独立离线读取从1至ordinal的完整链；selected非零只影响展示，不缩小核验终点。
ProjectResult ReadKernelObjectObservation(ProjectDocument& project, std::string_view sample,
    std::uint64_t ordinal, std::string_view sha256, KernelObjectObservationBatch& out,
    std::uint64_t selected = 0);
// 有限窗口同步读取已运行的对象类别；不加载驱动、启停monitor或操作任何目标。
KernelObjectObservationReceipt CaptureKernelObjectObservation(ProjectDocument& project,
    std::string_view sample, std::uint32_t durationMs, const std::atomic_bool& cancelled);
// 将strict批次完整投影为JSON；不生成API operationId或执行资格。
Evidence::JsonValue KernelObjectObservationDocument(const KernelObjectObservationBatch& batch);
} // namespace Ksword::BehaviorAnalysis
