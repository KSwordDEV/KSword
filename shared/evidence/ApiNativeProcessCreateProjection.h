#pragma once

// ANPC1 规范来源文档接口：供后续历史消费者共用同一份无损投影。
#include "ApiNativeProcessCreateFields.h"
#include "EvidenceJson.h"

namespace Ksword::Evidence {
// 输入冻结字段，输出唯一规范来源文档；无效字段返回 null，未采事实保持 null。
// 不由创建观察推导 Ready、实际执行或 creator 因果关系。
JsonValue ApiNativeProcessCreateSourceDocument(const ApiNativeProcessCreateFieldsV1& fields);
// 输入原调用包，先严格核验包与 ANPC1 再投影；不解析摘要补值，不回退 APC1。
JsonValue ApiNativeProcessCreateSourceDocument(const ks::winapi_monitor::ApiMonitorEventPacket& packet);
} // namespace Ksword::Evidence
