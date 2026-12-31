#pragma once

#include "ProjectDocument.h"
#include "../../../shared/evidence/EvidenceJson.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <initializer_list>
#include <array>
#include <utility>

namespace Ksword::BehaviorAnalysis::ProjectStorage {

using Evidence::JsonArray;
using Evidence::JsonObject;
using Evidence::JsonType;
using Evidence::JsonValue;
using Parts = std::initializer_list<std::wstring_view>;

// 复用原MachineGuid/BootIdentifier实现；只观察本机环境，不启动collector或授控制权。
std::pair<std::string, DWORD> ReadObservedMachineId();
std::string ReadObservedBootId();
Evidence::JsonValue SamplingEnvironmentDocument(const SamplingEnvironment& environment);
bool ReadSamplingEnvironment(const Evidence::JsonValue& value, SamplingEnvironment& out);
// 原writer在已绑定的native文档上追加可选scope；无冻结环境或缺强进程时保持原文。
Evidence::JsonValue WithNativeSamplingScope(const Evidence::JsonValue& document,
    const SamplingEnvironment* environment);
// 仅校验原文中可选scope及完整owner/强进程绑定；缺字段返回空，不查询读档主机。
bool ReadNativeSamplingScope(const Evidence::JsonValue& document, std::optional<SamplingEnvironment>& out);
bool NativeSamplingScopeFields(const Evidence::JsonValue& document,
    std::initializer_list<std::string_view> fields);

inline constexpr std::size_t kMaxTitleBytes = 1024;
inline constexpr std::size_t kMaxNotesBytes = 64 * 1024;

class Handle final {
public:
    Handle() = default;
    explicit Handle(HANDLE value) noexcept : value_(value) {}
    ~Handle() { reset(); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept;
    Handle& operator=(Handle&& other) noexcept;
    explicit operator bool() const noexcept { return value_ != INVALID_HANDLE_VALUE; }
    HANDLE get() const noexcept { return value_; }
    void reset() noexcept;

private:
    HANDLE value_ = INVALID_HANDLE_VALUE;
};

struct Directory {
    std::wstring path;
    std::vector<Handle> pins;
};

ProjectResult Failure(ProjectError error, const char* detail, DWORD native = 0);
ProjectResult WinFailure(const char* detail, DWORD native);
ProjectResult OpenRoot(std::wstring path, bool create, bool write, Directory& out);
ProjectResult OpenDirectory(const Directory& root, Parts parts, Directory& out, bool createLast = false);
ProjectResult OpenFile(const Directory& dir, std::wstring_view name, DWORD access, DWORD share,
                       DWORD disposition, Handle& out);
// 输入已固定目录及映像文件名，输出只读且禁止写入/删除共享的句柄；允许Windows系统映像的合法硬链接。
// 仅用于解析/启动映像，项目正文及归档继续使用OpenFile的单链接约束；失败不发布句柄。
ProjectResult OpenReadOnlyImage(const Directory& dir, std::wstring_view name, Handle& out);
// 从仍持有的暂存文件句柄发布到已固定目录中的完整目标路径。
// Win32名称包含结尾NUL空间，FileNameLength仅计算实际名称字节；replace=false不覆盖。
ProjectResult RenamePinnedFile(const Handle& source, const std::wstring& target, bool replace);
ProjectResult Read(const Directory& root, Parts dirs, std::wstring_view file,
                   std::string_view expectedHash, JsonValue& out, std::string* checkedHash = nullptr);
// The caller retains the verified directory chain and a read-only, non-replaceable
// file handle throughout the strict checkpoint read.
ProjectResult ReadPinnedCheckpoint(const Directory& directory, std::wstring_view name,
                                  const Handle& file, JsonValue& out);
ProjectResult Publish(const Directory& root, Parts dirs, std::wstring_view file,
                      const JsonValue& doc, bool replace, std::string* hash = nullptr,
                      bool createMissingLeafDirectory = false);
// 在只读固定句柄上核对有限前缀，调用者仍负责检查封装与身份。
// 借用同步读句柄，按块从文件头计算64位byteCount字节的散列，
// 不受JSON文档容量限制。失败时清空hash，不发布部分散列。
ProjectResult HashArchivePrefix(HANDLE file, std::uint64_t byteCount, std::string& hash);
ProjectResult HashArchiveBytes(std::string_view bytes, std::string& hash);

bool IsUuid(std::string_view str);
// 仅接收已通过 IsUuid 校验的文本，按 A0 定义的顺序返回段头 UUID 字节。
std::array<std::uint8_t, 16> UuidBytes(std::string_view checkedUuid);
bool IsHash(std::string_view str);
bool IsText(std::string_view str, std::size_t maxBytes, bool multiline = false);
std::wstring WideAscii(std::string_view str);
ProjectResult NewId(std::string& out);
std::uint64_t UtcNow();
std::wstring NumberFile(std::uint64_t number);

JsonValue Object(JsonObject values);
JsonValue Text(std::string_view value);
JsonValue Number(std::uint64_t value);
bool Fields(const JsonValue& value, std::initializer_list<std::string_view> keys);
bool GetString(const JsonValue& object, std::string_view key, std::string& out);
bool GetUuid(const JsonValue& object, std::string_view key, std::string& out);
bool GetHash(const JsonValue& object, std::string_view key, std::string& out);
bool GetNumber(const JsonValue& object, std::string_view key, std::uint64_t& out);
bool IsString(const JsonValue& object, std::string_view key, std::string_view expected);
bool IsNull(const JsonValue& object, std::string_view key);
JsonValue Settings(const RevisionSettings& settings);
// 旧命令输入保持严格双字段，持久配置按其形状独立验证与反序列化。
bool ParseSettings(const JsonValue& config, RevisionSettings& out);
// 读取项目保存请求的完整草稿。新增项使用空 ID 和修订 0。
bool ParseSettingsDraft(const JsonValue& config, RevisionSettings& out);
bool ReadStoredSettings(const JsonValue& config, RevisionSettings& out);
// 全量草稿基于当前修订分配新项 ID 和逐项修订，返回可持久化的规范配置。
ProjectResult PrepareSettings(const RevisionSettings& draft, const RevisionSettings* base, RevisionSettings& out);
ProjectResult ConfigHash(const RevisionSettings& settings, std::string& out);

} // namespace Ksword::BehaviorAnalysis::ProjectStorage
