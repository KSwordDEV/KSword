#pragma once

// ============================================================
// CapturedProcessDetails.h
// 作用：采集时冻结的进程详情（命令行、父进程、用户、完整性级别、是否提权、会话、位数）及其归档读写。
// 用途：行为报告的进程树与进程详情要显示“谁以什么身份、用什么命令行、从哪里启动了它”；
//       这些信息在进程退出后就查不到了，因此由采集端在首次核验进程身份时一并保存。
// 约束：
// - 全部是值，不依赖 Windows 头；查询在 KswordCLI/BehaviorAnalysis/Project/CapturedProcessDetailsQuery；
// - 没查到的字段保持空，归档时不写，读档时仍为空，不补默认值。
// ============================================================

#include "EvidenceJson.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace Ksword::Evidence
{
    // kCapturedCommandLineBytes：归档的命令行最多保留的 UTF-8 字节数；更长的截断并标记。
    inline constexpr std::size_t kCapturedCommandLineBytes = 16 * 1024;

    // CapturedProcessDetails：一个进程实例的详情。
    struct CapturedProcessDetails
    {
        std::optional<std::string> commandLine; // 完整命令行；空串表示进程确实没有命令行。
        bool commandLineTruncated = false;      // 命令行超过上限，只保留前一部分。
        std::uint32_t parentPid = 0;            // 创建者 PID，0 表示未知。
        std::uint64_t parentCreation = 0;       // 创建者创建时间；0 表示创建者已退出或身份不能确认。
        std::string parentImagePath;            // 创建者映像路径，只在身份确认时有值。
        std::string user;                       // 账户名，如 "PC\\user"。
        std::string userSid;                    // 账户 SID。
        std::string integrity;                  // 完整性级别键：untrusted / low / medium / medium-plus / high / system / protected。
        std::optional<bool> elevated;           // 是否以管理员权限运行。
        std::optional<std::uint32_t> sessionId; // 会话号。
        std::string architecture;               // 进程位数键：x86 / x64 / arm64。
    };

    // CapturedProcessDetailsPtr：同一实例的详情在多条记录间共享，复制行时不复制文本。
    using CapturedProcessDetailsPtr = std::shared_ptr<const CapturedProcessDetails>;

    // IntegrityKey：强制完整性 RID 转稳定键；数值见 winnt.h 的 SECURITY_MANDATORY_*_RID。
    inline std::string_view IntegrityKey(const std::uint32_t rid)
    {
        return rid >= 0x5000 ? "protected" : rid >= 0x4000 ? "system" : rid >= 0x3000 ? "high"
            : rid >= 0x2100 ? "medium-plus" : rid >= 0x2000 ? "medium" : rid >= 0x1000 ? "low" : "untrusted";
    }

    // CapturedProcessDetailsDocument：详情转归档对象；没查到的字段不写。
    inline JsonValue CapturedProcessDetailsDocument(const CapturedProcessDetails& details)
    {
        JsonObject fields; // 归档字段。
        const auto text = [&fields](const char* name, const std::string& value)
        {
            if (!value.empty())
            {
                fields.emplace_back(name, JsonValue::makeString(value));
            }
        }; // 非空文本才写。
        if (details.commandLine)
        {
            fields.emplace_back("commandLine", JsonValue::makeString(*details.commandLine));
            fields.emplace_back("commandLineTruncated", JsonValue::makeBool(details.commandLineTruncated));
        }
        if (details.parentPid != 0)
        {
            fields.emplace_back("parentPid", JsonValue::makeUInt(details.parentPid));
            fields.emplace_back("parentCreationFileTime", JsonValue::makeString(std::to_string(details.parentCreation)));
        }
        text("parentImagePath", details.parentImagePath);
        text("user", details.user);
        text("userSid", details.userSid);
        text("integrity", details.integrity);
        text("architecture", details.architecture);
        if (details.elevated)
        {
            fields.emplace_back("elevated", JsonValue::makeBool(*details.elevated));
        }
        if (details.sessionId)
        {
            fields.emplace_back("sessionId", JsonValue::makeUInt(*details.sessionId));
        }
        return JsonValue::makeObject(std::move(fields));
    }

    // ReadCapturedProcessDetails：从归档对象读回详情；不是对象时返回空指针，类型不符的字段当作没有采集。
    inline CapturedProcessDetailsPtr ReadCapturedProcessDetails(const JsonValue* document)
    {
        if (!document || !document->asObject())
        {
            return {};
        }
        auto details = std::make_shared<CapturedProcessDetails>(); // 读回结果。
        const auto text = [document](const char* name)
        {
            std::string value; // 字段原文。
            const auto* field = document->find(name);
            return field && field->tryGetString(value) && value.size() <= kCapturedCommandLineBytes ? std::optional(value) : std::nullopt;
        }; // 有界文本字段。
        const auto number = [document](const char* name)
        {
            std::uint64_t value = 0; // 字段数值。
            const auto* field = document->find(name);
            return field && field->tryGetU64(value) ? std::optional(value) : std::nullopt;
        }; // 无符号整数字段。
        // 1) 命令行与创建者。
        details->commandLine = text("commandLine");
        if (const auto* truncated = document->find("commandLineTruncated"))
        {
            truncated->tryGetBool(details->commandLineTruncated);
        }
        details->parentPid = static_cast<std::uint32_t>(number("parentPid").value_or(0));
        if (const auto creation = text("parentCreationFileTime"); creation && creation->size() <= 20
            && creation->find_first_not_of("0123456789") == std::string::npos && !creation->empty())
        {
            details->parentCreation = std::strtoull(creation->c_str(), nullptr, 10);
        }
        details->parentImagePath = text("parentImagePath").value_or("");
        // 2) 身份与环境。
        details->user = text("user").value_or("");
        details->userSid = text("userSid").value_or("");
        details->integrity = text("integrity").value_or("");
        details->architecture = text("architecture").value_or("");
        bool elevated = false; // 是否提权。
        if (const auto* field = document->find("elevated"); field && field->tryGetBool(elevated))
        {
            details->elevated = elevated;
        }
        if (const auto session = number("sessionId"); session && *session <= 0xffffffffull)
        {
            details->sessionId = static_cast<std::uint32_t>(*session);
        }
        return details;
    }
}
