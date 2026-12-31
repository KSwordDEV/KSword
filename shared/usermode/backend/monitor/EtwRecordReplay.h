#pragma once

#include "PassiveEtwSource.h"
#include "../../../evidence/EvidenceJson.h"

#include <functional>
#include <optional>
#include <span>

namespace ks::r3::monitor {

// 同一条已采记录的拥有型回放结果；raw保留来源代次、原描述符、标志、时钟和实际载荷字节。
// event.filterFields沿用原TDH解码器的稳定字段；没有可用布局/完整载荷时只发布确定的报头字段。
struct EtwRecordReplay {
    PassiveEtwRecord raw; // 旧档缺失元字段的零初始化值不表示已知值，须结合下方完整性标志消费。
    EtwEvent event; // 字符串及map完全自持有，不引用metadata、inlinePayload或临时EVENT_RECORD。
    bool headerMetadataComplete = false; // 描述符剩余字段、headerFlags、活动及扩展项计数组全部已保存并校验。
    bool payloadComplete = false; // 无坏载荷声明且保存字节数等于原UserDataLength，不代表属性解码成功。
    bool extensionsComplete = false; // 只在明确没有原扩展项时为true；related值不冒充未采的原扩展头/负载。
    bool layoutKnown = false; // 完整元字段且明确单一32/64位、非未保存的经典/trace-message布局。
    bool decodeAttempted = false; // 共享R3便捷入口是否调用已有decoder；Qt回调是否执行另看With返回值，不表示属性全成功。
    bool bufferContextComplete = false; // 原CPU四字节整组已保存；旧档false，不用零初始化冒充CPU0。
};

// 严格核对同条已存模板及描述符后读取ProcessID/FILETIME CreateTime；旧档或未知布局返回空。
[[nodiscard]] std::optional<EtwProcessStartIdentity> ReadCapturedEtwProcessStartIdentity(const EtwRecordReplay& replay);

// 仅离线读取同条 v3 启动记录。序列号属于新进程，父 PID 自身不带创建代次。
struct EtwReportedParent {
    std::uint32_t parentProcessId = 0;
    std::uint64_t processSequenceNumber = 0;
};
[[nodiscard]] std::optional<EtwProcessStartIdentity> ReadArchivedEtwProcessStart(
    const EtwRecordReplay& replay, std::optional<EtwReportedParent>& parent);

// 仅建立拥有型Passive桥对象及报头行，不调用TDH；供Qt选择其原有decoder，避免重复属性解码。
[[nodiscard]] EtwRecordReplay MakePassiveEtwReplayRecord(const PassiveEtwRecord& record);

// 仅严格读取已存记录并建立桥对象，不调用TDH。旧档整组缺失仍返回raw与报头行，layoutKnown=false。
[[nodiscard]] std::optional<EtwRecordReplay> ReadArchivedEtwReplayRecord(
    const Ksword::Evidence::JsonValue& metadata, std::span<const std::uint8_t> inlinePayload);

// 只在载荷完整且布局明确时同步调用callback；否则返回false且不调用，不以截短载荷喂给decoder。
// EVENT_RECORD、UserData和已保存的related扩展指针只在callback内有效，禁止缓存或修改借用对象。
// 供原Qt decoder与共享R3 decoder共用一处组装；回调异常原样传播，不报告为来源失败。
using EtwReplayRecordCallback = std::function<void(const EVENT_RECORD&)>;
[[nodiscard]] bool WithEtwReplayRecord(const EtwRecordReplay& replay, const EtwReplayRecordCallback& callback);

// 输入完整Passive记录及原Provider目录，输出独立副本和原解码器字段；不改变输入或启动采集。
// 截短/坏载荷及未知布局不送TDH；可用related项只在同步解码期间重建，未知原标志保持原值。
[[nodiscard]] EtwRecordReplay ReplayPassiveEtwRecord(
    const PassiveEtwRecord& record, const EtwFilterState& state);

// 输入已校验Stored正文的metadata和真实inlinePayload，先复用ReadArchivedEtwObservation核对基础来源。
// 当前writer元字段必须整组存在且类型/范围正确；整组缺失接受为旧档，仅提供已知报头/raw。
// 部分缺失、坏GUID、错误数值类型/范围或related与零扩展项矛盾时返回nullopt，不解码半成品。
// 返回后不依赖输入生命周期；不读目标进程、目标磁盘或其它事件，不生成新schema/身份。
[[nodiscard]] std::optional<EtwRecordReplay> ReplayArchivedEtwRecord(
    const Ksword::Evidence::JsonValue& metadata, std::span<const std::uint8_t> inlinePayload,
    const EtwFilterState& state);

} // namespace ks::r3::monitor
