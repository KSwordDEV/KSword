#pragma once

#include "../UI/StructuredFieldView.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"

namespace ks::cli::behavior_analysis::control
{
struct NativeStopStack; // 原owner已采不可变栈，UI不补采或解析符号。
struct NativeStepReceipt; // 原请求的机器指令步进回执，不由当前选中对象重建。
struct NativeControlResult; // 同一停止组冻结的写观察、事件责任和强线程身份。
}

namespace ks::behavior_analysis {
struct SegmentRow; // 既有后台行类型，展示声明不拥有或构造原行。
// 输入共享只读文档，输出同一规范字段树；不执行文件读取或重新匹配。
ks::ui::FieldDocument NativeExecutionDocument(const Ksword::Evidence::JsonValue& source);
// 输入已归档原生观察文档，输出可区分映像页写入阶段及其已记录字节的摘要。
QString NativeExecutionObservationText(const Ksword::Evidence::JsonValue& source);
// 将同停点栈规范文档追加到当前字段分区；地址、模块、已有函数名及失败/预算保持原值。
void AppendNativeStopStackFields(ks::ui::FieldDocument& document,
    const std::shared_ptr<const ks::cli::behavior_analysis::control::NativeStopStack>& stack);
// 输入实际步进回执，追加同源请求、观察地址及恢复结果；不创建分区，不修改控制状态。
void AppendNativeStepFields(ks::ui::FieldDocument& document,
    const ks::cli::behavior_analysis::control::NativeStepReceipt& step);
// 输入原owner已冻结的写事务停点，追加完整来源和字节；不依赖当前绑定模式或读取目标。
void AppendNativeImageWriteFields(ks::ui::FieldDocument& document,
    const ks::cli::behavior_analysis::control::NativeControlResult& state);
// 输入后台原生读回执，输出独立状态摘要，完整空结果与失败严格区分。
QString NativeExecutionStatus(const Ksword::Evidence::ApiNativeExecutionProjection<SegmentRow>& projection);
}
