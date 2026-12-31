#pragma once

#include "../Control/NativeDebugOwner.h"
#include "../../../shared/evidence/CapturedProcessImage.h"

#include <string_view>

namespace Ksword::BehaviorAnalysis {

// 仅序列化原失败队列项；缺强身份/不自洽返回null，不创造enter、完成或Continue事实。
Evidence::JsonValue NativeImageEntryFailureDocument(std::string_view projectId,
    const ks::cli::behavior_analysis::control::NativeExceptionRecord& record,
    const std::optional<Evidence::CapturedProcessImage>& image = std::nullopt);

// 原raw-native严格分流入口；可选samplingScope沿既有规则核验，不查询当前环境。
bool ValidateNativeImageEntryFailureDocument(const Evidence::JsonValue& document,
    std::string_view projectId, std::string_view sampleId);

} // namespace Ksword::BehaviorAnalysis
