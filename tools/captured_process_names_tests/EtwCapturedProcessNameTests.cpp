#include "EtwCapturedProcessNameTests.h"
#include "../../shared/evidence/ArchivedEtwObservation.h"

#include <ostream>
#include <string>

namespace Ksword::Validation {
namespace {

using Value = Evidence::JsonValue; // 直接使用正式归档JSON类型，不引入Qt或替身解析器。

// 输入可选名称字段，输出一条最小合法原ETW observation；调用者分别覆盖旧档和新字段。
Value Observation(const Value* name)
{
    Evidence::JsonObject fields{
        {"kind", Value::makeString("etw-observation-v1")},
        {"providerId", Value::makeString("00112233-4455-6677-8899-aabbccddeeff")},
        {"sourceEpoch", Value::makeString("11112233-4455-6677-8899-aabbccddeeff")},
        {"descriptor", Value::makeObject({{"id", Value::makeUInt(1)},
            {"version", Value::makeUInt(0)}, {"opcode", Value::makeUInt(0)}})},
        {"headerPid", Value::makeUInt(42)}, {"headerTid", Value::makeUInt(43)},
        {"sourceFileTime100ns", Value::makeString("134400000000000123")},
        {"receiveQpc", Value::makeNull()}, {"qpcFrequencyHz", Value::makeNull()},
        {"originalPayloadBytes", Value::makeUInt(0)}, {"storedPayloadBytes", Value::makeString("0")},
        {"malformedPayload", Value::makeBool(false)}}; // 保持原字段类型，名称不是载荷也不增加内联字节。
    if (name)
    {
        fields.emplace_back("headerProcessName", *name);
    }
    return Value::makeObject(std::move(fields));
}

} // namespace

// 输入runner日志流，输出失败数；所有用例只做正式JSON编解码及归档字段读取，无系统采集或GUI。
int RunEtwCapturedProcessNameTests(std::ostream& output)
{
    int failures = 0; // 累计失败数，交给现有runner决定退出码。
    const auto check = [&](bool passed, const char* label)
    {
        output << (passed ? "PASS " : "FAIL ") << label << '\n';
        if (!passed)
        {
            ++failures;
        }
    };
    const std::string originalName = "\xE6\xB5\x8B\xE8\xAF\x95\\\".exe"; // UTF-8中文及JSON需转义字符。
    const Evidence::EtwCapturedProcessName original{134400000000000001ULL, originalName}; // 大于2^53的真实代次。
    const auto field = Evidence::EtwCapturedProcessNameDocument(original); // 两种正式writer共用的字段编码入口。
    const auto encoded = Evidence::WriteJson(Observation(&field)); // 必须跨过文本序列化，不能仅比较内存对象。
    const auto parsed = Evidence::ParseJson(encoded); // 正式JSON reader，不借源对象字符串生命周期。
    const auto restored = parsed.ok() ? Evidence::ReadArchivedEtwObservation(parsed.value, 0) : std::nullopt;
    check(restored && restored->headerProcessName && restored->headerProcessName->name == originalName &&
        restored->headerProcessName->creationFileTime == original.creationFileTime, "etw-name-json-roundtrip");

    // 旧档缺失和显式null必须可读且无名称，不能把上条名称带到下一条。
    const auto legacy = Evidence::ReadArchivedEtwObservation(Observation(nullptr), 0);
    const auto nullField = Evidence::EtwCapturedProcessNameDocument(std::nullopt);
    const auto explicitNull = Evidence::ReadArchivedEtwObservation(Observation(&nullField), 0);
    check(legacy && !legacy->headerProcessName && explicitNull && !explicitNull->headerProcessName,
        "etw-name-legacy-null");

    // Qt原报头格式也调用同一读取接口；验证高精度代次和名字，不创建QApplication或窗口。
    std::optional<Evidence::EtwCapturedProcessName> qtName; // 本次独立读出值，验证helper不依赖kind。
    const auto qt = Value::makeObject({{"kind", Value::makeString("qt-etw-header-v1")},
        {"headerProcessName", field}});
    check(Evidence::ReadEtwCapturedProcessName(qt, 42, 134400000000000123ULL, qtName) && qtName &&
        qtName->name == originalName && qtName->creationFileTime == original.creationFileTime,
        "qt-header-name-value-read");

    // 名称创建晚于事件、错误JSON类型和零PID均必须拒绝，不按当前PID修补。
    const auto future = Evidence::EtwCapturedProcessNameDocument(
        Evidence::EtwCapturedProcessName{134400000000000124ULL, "other.exe"});
    const auto badType = Value::makeObject({{"name", Value::makeString("other.exe")},
        {"creationFileTime", Value::makeUInt(134400000000000001ULL)}});
    check(!Evidence::ReadArchivedEtwObservation(Observation(&future), 0), "etw-name-future-rejected");
    check(!Evidence::ReadArchivedEtwObservation(Observation(&badType), 0), "etw-name-numeric-creation-rejected");
    check(!Evidence::ReadEtwCapturedProcessName(qt, 0, 134400000000000123ULL, qtName) && !qtName,
        "etw-name-zero-pid-clears-output");
    return failures;
}

} // namespace Ksword::Validation
