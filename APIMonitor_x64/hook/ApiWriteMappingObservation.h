#pragma once

#include "../../shared/evidence/ApiInjectionFields.h"

namespace apimon {

// 在原成功写入后借用同一目标句柄；不触发交接，不修改保护，不排除自身。
Ksword::Evidence::ApiWriteMappingFieldsV1 ObserveApiWriteMapping(HANDLE process,
    const Ksword::Evidence::ApiInjectionFieldsV1& fields, bool succeeded) noexcept;

} // namespace apimon
