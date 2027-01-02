#pragma once

#include "CapturedProcessDetails.h"
#include "EvidenceJson.h"
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace Ksword::Evidence {

// 采集时冻结的映像资料；名称只是路径末段，不能代替PID及创建时间的强实例。
struct CapturedProcessImage {
    std::uint32_t pid = 0; // 资料所属的原进程编号。
    std::uint64_t creationFileTime = 0; // 与PID成对保存的原进程创建时间。
    std::string imagePath; // 采集时已查询的UTF-8映像路径，读侧禁止现场补全。
    std::string name; // 仅由已采路径提取的文件名，不参与实例合并。
    CapturedProcessDetailsPtr details; // 同次查询冻结的命令行、父进程与用户等；旧档和多数逐包资料没有。
};

// 输入已采路径，返回末段名称；不规范化路径、不访问磁盘或当前进程。
inline std::string CapturedImageName(std::string_view path)
{
    const auto separator = path.find_last_of("\\/"); // Windows与归档文本均允许的目录分隔符。
    return std::string(separator == path.npos ? path : path.substr(separator + 1));
}

// 输入冻结值，输出现有计划/原生文档可嵌入的同一资料对象；无资料时保持null。
// includeDetails 为真时附上进程详情：只用于计划和每个进程的首条记录，逐包重复写会让采样无谓变大。
inline JsonValue CapturedProcessImageDocument(const std::optional<CapturedProcessImage>& image, bool includeDetails = false)
{
    if (!image)
    {
        return JsonValue::makeNull();
    }
    JsonObject fields{{"pid", JsonValue::makeUInt(image->pid)},
        {"creationFileTime", JsonValue::makeString(std::to_string(image->creationFileTime))},
        {"imagePath", JsonValue::makeString(image->imagePath)}};
    if (includeDetails && image->details)
    {
        fields.emplace_back("details", CapturedProcessDetailsDocument(*image->details));
    }
    return JsonValue::makeObject(std::move(fields));
}

// 输入单个映像对象及要求的强实例，返回匹配资料；旧档缺失或错实例均保持未知。
inline std::optional<CapturedProcessImage> ReadCapturedProcessImage(const JsonValue& value,
    std::uint32_t pid, std::uint64_t creation)
{
    const auto* number = value.find("pid"); // 对象自身身份，禁止仅按外层PID借用路径。
    const auto* time = value.find("creationFileTime"); // 采用无损十进制字符串。
    const auto* path = value.find("imagePath"); // 只读取原文，不解析为命令行。
    std::uint64_t actualPid = 0; // JSON无符号整数暂存。
    std::string actualTime; // 与期望创建时间逐字匹配，拒绝截断和浮点身份。
    CapturedProcessImage image; // 全部检查通过后才发布。
    if (!pid || !creation || !number || number->type() != JsonType::UInt ||
        !number->tryGetU64(actualPid) || actualPid != pid || !time ||
        !time->tryGetString(actualTime) || actualTime != std::to_string(creation) || !path ||
        !path->tryGetString(image.imagePath) || image.imagePath.empty() || image.imagePath.size() > 131072 ||
        image.imagePath.find('\0') != std::string::npos)
    {
        return std::nullopt;
    }
    image.pid = pid;
    image.creationFileTime = creation;
    image.name = CapturedImageName(image.imagePath);
    image.details = ReadCapturedProcessDetails(value.find("details")); // 可选；格式不符时视为没有采集，不影响映像身份。
    return image.name.empty() ? std::nullopt : std::optional(std::move(image));
}

// 输入计划、包元数据或原生target对象，统一读取可选processImage；不进行PID兜底合并。
inline std::optional<CapturedProcessImage> ReadRecordedProcessImage(const JsonValue& document,
    std::uint32_t pid, std::uint64_t creation)
{
    const auto* image = document.find("processImage"); // 新采集值与历史缺省使用同一入口。
    if (image && image->type() != JsonType::Null)
    {
        return ReadCapturedProcessImage(*image, pid, creation);
    }
    // 兼容原EXE启动快照已有的executable字段，仍要求同一份快照的强身份完全一致。
    const auto* executable = document.find("executable"); // 已冻结启动路径，不从title或摘要猜名称。
    if (!executable)
    {
        return std::nullopt;
    }
    const auto* number = document.find("pid"); // 启动快照原PID。
    const auto* time = document.find("creationFileTime"); // 启动快照原创建时间。
    if (!number || !time)
    {
        return std::nullopt;
    }
    return ReadCapturedProcessImage(JsonValue::makeObject({{"pid", *number},
        {"creationFileTime", *time}, {"imagePath", *executable}}), pid, creation);
}
}
