#pragma once

#include "ApiCallbackEntryFields.h"
#include "EvidenceJson.h"

#include <optional>
#include <string_view>
#include <vector>

namespace Ksword::Evidence {

// 单条已严格解析的AACB1历史值；不持有packet、活owner或控制资格。
// 原归档循环仍负责SHA、项目/采样/来源绑定，包内自洽不替代来源认证。
struct ApiCallbackEntryHistory {
    ApiCallbackEntryFieldsV1 fields; // 唯一ReadApiCallbackEntryFields返回的全部18字段。
    std::uint64_t sessionIdentity = 0; // 原包会话，与registrationSessionIdentity独立保留。
    std::uint64_t packetTimestamp100ns = 0; // 原包时间，不替换注册UTC或pre-entry UTC。
};

// 输入原归档循环已核验的包，调用唯一AACB1解析器一次；不符协议返回nullopt。
// 成功只表示pre-entry observation，实际callback执行及结果始终Unknown。
std::optional<ApiCallbackEntryHistory> ReadApiCallbackEntryHistory(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet) noexcept;

// 输入上面成功返回且未改写的历史值，输出唯一结构化正文。
// 全部原64位字段使用十进制字符串；零QPC保持原零，不补时钟、不构造native关联。
JsonValue ApiCallbackEntrySourceDocument(const ApiCallbackEntryHistory& history);

// 输入原mechanism及语言选择，输出静态名称；枚举未知时显式显示Unknown。
// 名称仅描述原wrapper机制，不代表注册成功、回调执行或原生事件认证。
std::wstring_view ApiCallbackEntryMechanismText(ApiCallbackEntryMechanism mechanism,
    bool chinese) noexcept;

// 输入语言选择，返回pre-entry边界说明；供后续三端原详情入口共同使用。
std::wstring_view ApiCallbackEntryObservationText(bool chinese) noexcept;

// 展示行来自同一SourceDocument；key用于身份，label用于展示，value保留原JSON类型。
// 不携带可执行draft；中文/英文接入与语言包登记由下一批原消费者负责。
struct ApiCallbackEntryDisplayField {
    std::string_view key; // SourceDocument的稳定原键，不随显示语言变化。
    std::wstring_view label; // 静态中英文标签，不借用调用方临时字符串。
    JsonValue value; // 正文原值；null、Unknown和原数值零互不混用。
};

// 输入同一历史值和语言，输出按语义排列的全部正文展示字段；不再解析原包。
// 调用方直接将行接入已有字段视图，完整复制/导出使用SourceDocument。
std::vector<ApiCallbackEntryDisplayField> ApiCallbackEntryDisplayFields(
    const ApiCallbackEntryHistory& history, bool chinese);

} // namespace Ksword::Evidence
