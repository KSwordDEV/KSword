#include "ApiMemoryLifecycleProjection.h"
#include "../../../shared/evidence/ApiMemoryReadDocument.h"
#include "../../../shared/evidence/ApiContextReadDocument.h"
#include "../../../shared/evidence/ApiThreadSuspendDocument.h"
#include "../../../shared/evidence/ApiMemoryLifecycleDocument.h"

namespace ks::cli::behavior_analysis {
// 借用同一原包调用共享文档生成器；数字以完整十进制投影，不重解析摘要。
Json ApiThreadSuspendCliJson(const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    using namespace Ksword::Evidence;
    const auto result = ApiThreadSuspendDocument(packet); // 正式分页、monitor和图谱共用字段语义。
    if (result.isNull()) return {};
    const auto serialized = WriteJson(result); // 文档键和值只含ASCII字符。
    return {std::wstring(serialized.begin(), serialized.end()), L"AATS1"};
}
// packet为同一已保留的原包；复用唯一共享AACQ1文档生成器，不重新解析摘要。
Json ApiContextReadCliJson(const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    using namespace Ksword::Evidence;
    const auto result = ApiContextReadDocument(packet); // 三个读侧入口复用相同字段和null语义。
    if (result.isNull()) return {};
    const auto serialized = WriteJson(result); // 生成器仅含ASCII键和完整十进制值。
    return {std::wstring(serialized.begin(), serialized.end()), L"AACQ1"};
}
Json ApiMemoryReadCliJson(const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    using namespace Ksword::Evidence;
    const auto result = ApiMemoryReadDocument(packet); // 三个入口共享同一严格投影。
    if (result.isNull()) return {};
    const auto serialized = WriteJson(result);
    return {std::wstring(serialized.begin(), serialized.end()), L"AAMR1"};
}
// 唯一JSON投影：有效位决定原输出，生命周期版本及操作保留原协议语义。
Ksword::Evidence::JsonValue ApiMemoryLifecycleJson(const Ksword::Evidence::ApiMemoryLifecycleFieldsV1& f,
    std::uint64_t session)
{
    return Ksword::Evidence::ApiMemoryLifecycleDocument(f, session); // 与分页、图谱共用同一投影正文。
}

// 已知结构生成JSON后才转Unicode；不把原详情文本当作JSON或命令执行。
Json ApiMemoryLifecycleCliJson(const ks::winapi_monitor::ApiMonitorEventPacket& packet)
{
    const auto fields = Ksword::Evidence::ReadApiMemoryLifecycleFields(packet); // 同一完整包的严格解码。
    if (!fields) {
        return {};
    }
    const auto serialized = Ksword::Evidence::WriteJson(ApiMemoryLifecycleJson(*fields, packet.sessionIdentity)); // 仅ASCII键与数值。
    const wchar_t* format = fields->encodingVersion == 4 ? L"AAIM4" :
        fields->encodingVersion == 3 ? L"AAIM3" : fields->encodingVersion == 2 ? L"AAIM2" : L"AAIM1";
    return {std::wstring(serialized.begin(), serialized.end()), format};
}

Ksword::Evidence::JsonValue ApiMemoryLifecycleReceiptForArchive(const Ksword::Evidence::JsonValue& receipt,
    std::uint64_t segmentOrdinal, std::uint64_t recordSequence, std::uint64_t sourceSequence)
{
    using namespace Ksword::Evidence;
    const auto* object = receipt.asObject();
    const auto* ownersValue = receipt.find("owners");
    const auto* owners = ownersValue ? ownersValue->asArray() : nullptr;
    const auto* archiveState = receipt.find("archiveState");
    const auto* archive = receipt.find("archive");
    const auto* kind = receipt.find("kind");
    const auto* operation = receipt.find("operationId");
    std::uint64_t operationId = 0;
    std::string kindText, stateText;
    if (!object || object->size() != 11 || !owners || owners->empty() || !segmentOrdinal || !recordSequence ||
        !sourceSequence || !kind || !kind->tryGetString(kindText) || kindText != "mapping-lifecycle-owner-receipt-v1" ||
        !operation || !operation->tryGetU64(operationId) || !operationId || !archiveState ||
        !archiveState->tryGetString(stateText) || stateText != "unverified-at-receipt" || !archive || !archive->isNull())
    {
        return JsonValue::makeNull();
    }
    JsonObject fields;
    fields.reserve(object->size());
    for (const auto& [key, value] : *object)
    {
        if (key != "archiveState" && key != "archive") fields.emplace_back(key, value);
    }
    fields.emplace_back("archiveState", JsonValue::makeString("strict-readback-verified"));
    fields.emplace_back("archive", JsonValue::makeObject({
        {"segmentOrdinal", JsonValue::makeString(std::to_string(segmentOrdinal))},
        {"recordSequence", JsonValue::makeString(std::to_string(recordSequence))},
        {"sourceSequence", JsonValue::makeString(std::to_string(sourceSequence))},
        {"strictReadbackVerified", JsonValue::makeBool(true)}}));
    return JsonValue::makeObject(std::move(fields));
}
} // namespace ks::cli::behavior_analysis
