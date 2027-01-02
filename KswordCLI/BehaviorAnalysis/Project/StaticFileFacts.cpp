#include "StaticFileFacts.h"

#include <Windows.h>
#include <bcrypt.h>

#include "../../../Ksword5.1/Ksword5.1/ksword/file/pe_analyzer.h"
#include "../../../shared/evidence/FileType.h"
#include "../../../shared/evidence/ImportOrdinalNames.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <iterator>
#include <string_view>
#include <utility>

#pragma comment(lib, "bcrypt.lib")

namespace Ksword::BehaviorAnalysis {
namespace {

// Digest：计算摘要，返回小写十六进制；失败时返回空串。传入 algorithm：BCRYPT_MD5_ALG_HANDLE 等伪句柄；length：摘要长度。
std::string Digest(BCRYPT_ALG_HANDLE algorithm, std::size_t length, std::span<const std::uint8_t> bytes)
{
    std::array<UCHAR, 32> digest{}; // 足够放下 SHA-256。
    const auto status = BCryptHash(algorithm, nullptr, 0, const_cast<PUCHAR>(bytes.data()), static_cast<ULONG>(bytes.size()),
        digest.data(), static_cast<ULONG>(length));
    std::string hex; // 输出。
    for (std::size_t index = 0; BCRYPT_SUCCESS(status) && index < length; ++index)
    {
        hex.push_back("0123456789abcdef"[digest[index] >> 4]);
        hex.push_back("0123456789abcdef"[digest[index] & 15]);
    }
    return hex;
}

// Entropy：字节熵，0 到 8。
double Entropy(std::span<const std::uint8_t> bytes)
{
    std::array<std::uint64_t, 256> counts{}; // 每个字节值出现的次数。
    for (const auto byte : bytes)
    {
        ++counts[byte];
    }
    double bits = 0; // 累积值。
    for (const auto count : counts)
    {
        if (count != 0)
        {
            const double part = static_cast<double>(count) / static_cast<double>(bytes.size()); // 出现频率。
            bits -= part * std::log2(part);
        }
    }
    return bits;
}

// Lower：ASCII 转小写。
std::string Lower(std::string text)
{
    std::transform(text.begin(), text.end(), text.begin(), [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; });
    return text;
}

// ImportHash：导入表哈希。规则与公开情报库一致：小写 DLL 名去掉 dll、sys、ocx 后缀，
// 与小写函数名用点连接，按导入顺序用逗号拼接后取 MD5；按序号导入的换成名字，查不到时写 ord 加序号。
std::string ImportHash(const std::vector<ks::file::PeImportModuleSummary>& modules)
{
    // 导入表没有读全时不给哈希：只对一部分函数算出的值看起来正常，却与情报库里的对不上。
    constexpr std::size_t descriptorLimit = 1024; // 解析器最多读取的模块数，达到上限说明可能还有更多。
    if (modules.size() >= descriptorLimit ||
        std::any_of(modules.begin(), modules.end(), [](const auto& module) { return !module.diagnosticText.empty(); }))
    {
        return {};
    }
    std::string text; // 参与哈希的原文。
    for (const auto& module : modules)
    {
        const auto dll = Lower(module.dllName); // 小写 DLL 名。
        auto stem = dll;                        // 去掉后缀的名字。
        for (const std::string_view suffix : {".dll", ".sys", ".ocx"})
        {
            if (stem.size() == dll.size() && dll.ends_with(suffix))
            {
                stem.resize(dll.size() - suffix.size());
            }
        }
        for (const auto& item : module.imports)
        {
            auto name = Lower(item.functionName); // 小写函数名。
            if (item.importByOrdinal)
            {
                name = Lower(std::string(Evidence::ImportOrdinalName(dll, item.ordinal)));
                name = name.empty() ? "ord" + std::to_string(item.ordinal) : name;
            }
            if (!name.empty())
            {
                text += (text.empty() ? "" : ",") + stem + '.' + name;
            }
        }
    }
    return text.empty() ? std::string()
        : Digest(BCRYPT_MD5_ALG_HANDLE, 16, {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()});
}

// Capability：导入函数名开头与能力键。名字不含 A、W 后缀，按开头匹配。
struct Capability {
    std::string_view prefix; // 函数名开头。
    std::string_view key;    // 能力键。
};
constexpr Capability kCapabilities[] = {
    {"VirtualAllocEx", "process-injection"}, {"WriteProcessMemory", "process-injection"}, {"CreateRemoteThread", "process-injection"},
    {"NtUnmapViewOfSection", "process-injection"}, {"ZwUnmapViewOfSection", "process-injection"}, {"QueueUserAPC", "process-injection"},
    {"SetThreadContext", "process-injection"}, {"NtWriteVirtualMemory", "process-injection"}, {"NtCreateThreadEx", "process-injection"},
    {"VirtualProtect", "code-in-memory"}, {"NtProtectVirtualMemory", "code-in-memory"},
    {"SetWindowsHookEx", "input-capture"}, {"GetAsyncKeyState", "input-capture"}, {"GetKeyboardState", "input-capture"}, {"RegisterRawInputDevices", "input-capture"},
    {"BitBlt", "screen-capture"}, {"PrintWindow", "screen-capture"},
    {"InternetOpen", "network"}, {"HttpOpenRequest", "network"}, {"WinHttpOpen", "network"}, {"WSAStartup", "network"}, {"WSASocket", "network"},
    {"DnsQuery", "network"}, {"URLDownloadToFile", "download"}, {"URLDownloadToCacheFile", "download"}, {"InternetReadFile", "download"}, {"WinHttpReadData", "download"},
    {"CryptEncrypt", "crypto"}, {"CryptDecrypt", "crypto"}, {"BCryptEncrypt", "crypto"}, {"BCryptDecrypt", "crypto"}, {"CryptDeriveKey", "crypto"},
    {"CreateService", "service"}, {"StartService", "service"}, {"ChangeServiceConfig", "service"}, {"ControlService", "service"},
    {"AdjustTokenPrivileges", "privilege"}, {"ImpersonateLoggedOnUser", "privilege"}, {"CreateProcessAsUser", "privilege"}, {"CreateProcessWithToken", "privilege"}, {"DuplicateTokenEx", "privilege"},
    {"IsDebuggerPresent", "anti-debug"}, {"CheckRemoteDebuggerPresent", "anti-debug"}, {"NtQueryInformationProcess", "anti-debug"}, {"OutputDebugString", "anti-debug"},
    {"RegSetValue", "registry-write"}, {"RegSetKeyValue", "registry-write"}, {"RegCreateKey", "registry-write"},
    {"CreateToolhelp32Snapshot", "process-enum"}, {"EnumProcesses", "process-enum"},
    {"CryptUnprotectData", "credential"}, {"CredEnumerate", "credential"}, {"LsaRetrievePrivateData", "credential"}, {"MiniDumpWriteDump", "credential"}};

// Capabilities：导入函数体现的能力，去重并保持上表顺序。
std::vector<std::string> Capabilities(const std::vector<ks::file::PeImportModuleSummary>& modules)
{
    // 1) 全部函数名；网络函数常按序号导入，先换成名字。
    std::vector<std::string_view> names;
    for (const auto& module : modules)
    {
        const auto dll = Lower(module.dllName); // 小写 DLL 名。
        for (const auto& item : module.imports)
        {
            names.push_back(item.importByOrdinal ? Evidence::ImportOrdinalName(dll, item.ordinal) : std::string_view(item.functionName));
        }
    }
    // 2) 逐项核对能力表。
    std::vector<std::string> keys; // 输出。
    for (const auto& capability : kCapabilities)
    {
        const bool used = std::any_of(names.begin(), names.end(),
            [&capability](std::string_view name) { return name.starts_with(capability.prefix); }); // 是否导入了这一类函数。
        if (used && std::find(keys.begin(), keys.end(), capability.key) == keys.end())
        {
            keys.emplace_back(capability.key);
        }
    }
    return keys;
}

// Header：analyzer 没有给出的几个文件头字段；读取前已由 analyzer 核对过整体结构。
struct Header {
    std::uint16_t characteristics = 0;   // 文件特征。
    std::uint32_t certificateOffset = 0; // 签名数据的文件偏移。
    std::uint32_t certificateSize = 0;   // 签名数据的长度。
    std::uint32_t managedHeader = 0;     // .NET 头的 RVA。
    std::uint32_t debugRva = 0;          // 调试目录的 RVA。
    std::uint32_t debugSize = 0;         // 调试目录的长度。
};

// Little32：读取小端 32 位整数，越界返回 0。
std::uint32_t Little32(const std::vector<std::uint8_t>& bytes, std::uint64_t offset)
{
    if (offset + 4 > bytes.size())
    {
        return 0;
    }
    std::uint32_t value = 0; // 结果。
    std::memcpy(&value, bytes.data() + offset, sizeof(value));
    return value;
}

// IsReproducible：调试目录里有 REPRO 项时，时间戳位置放的是内容摘要。
bool IsReproducible(const std::vector<std::uint8_t>& bytes, const ks::file::PeAnalysisResult& pe, const Header& header)
{
    for (const auto& section : pe.sections)
    {
        if (header.debugRva < section.virtualAddress || header.debugRva - section.virtualAddress >= section.rawSize)
        {
            continue;
        }
        const auto table = std::uint64_t{section.rawOffset} + (header.debugRva - section.virtualAddress); // 调试目录的文件偏移。
        for (std::uint32_t offset = 0; offset + 28 <= header.debugSize && offset < 28 * 32; offset += 28)
        {
            if (Little32(bytes, table + offset + 12) == 16) // IMAGE_DEBUG_TYPE_REPRO。
            {
                return true;
            }
        }
    }
    return false;
}

// ReadHeader：从已核对的 PE 里读取上面几个字段；越界时保持 0。
Header ReadHeader(const std::vector<std::uint8_t>& bytes, bool pe64)
{
    const std::size_t pe = Little32(bytes, 0x3C);       // PE 标记位置。
    const auto optional = pe + 24;                      // 可选头位置。
    const auto directories = optional + (pe64 ? 112 : 96); // 数据目录位置。
    const auto count = Little32(bytes, directories - 4); // 数据目录项数。
    Header out; // 输出。
    out.characteristics = static_cast<std::uint16_t>(Little32(bytes, pe + 20) >> 16);
    if (count > 4)
    {
        out.certificateOffset = Little32(bytes, directories + 4 * 8);
        out.certificateSize = Little32(bytes, directories + 4 * 8 + 4);
    }
    if (count > 6)
    {
        out.debugRva = Little32(bytes, directories + 6 * 8);
        out.debugSize = Little32(bytes, directories + 6 * 8 + 4);
    }
    out.managedHeader = count > 14 ? Little32(bytes, directories + 14 * 8) : 0;
    return out;
}

// Anomalies：结构异常。只列出少见且对分析有用的情况，正常编译器输出不会触发。
std::vector<std::string> Anomalies(const StaticPeFacts& facts, const ks::file::PeAnalysisResult& pe)
{
    std::vector<std::string> keys; // 输出。
    const auto add = [&keys](const char* key, bool present)
    {
        if (present && std::find(keys.begin(), keys.end(), key) == keys.end())
        {
            keys.emplace_back(key);
        }
    };
    for (const auto& section : facts.sections)
    {
        add("packed-section", section.rawSize >= 4096 && section.entropy >= 7.2 && section.name != ".rsrc" && section.name != ".reloc");
        add("writable-code", section.executable && section.writable);
        add("empty-code-section", section.executable && section.rawSize == 0 && section.virtualSize >= 4096);
    }
    // 入口点所在的节：没有落在任何节里，或者落在不可执行的节里。
    const auto entry = std::find_if(pe.sections.begin(), pe.sections.end(), [&facts](const auto& section)
    {
        return facts.entryPoint >= section.virtualAddress && facts.entryPoint - section.virtualAddress < (std::max)(section.virtualSize, section.rawSize);
    });
    add("unusual-entry", facts.entryPoint != 0 && (entry == pe.sections.end() || (entry->characteristics & IMAGE_SCN_MEM_EXECUTE) == 0));
    add("few-imports", facts.kind == "exe" && !facts.dotnet && facts.importFunctions <= 5);
    add("future-timestamp", facts.timeDateStamp != 0 && facts.timeDateStamp != UINT32_MAX && !facts.dotnet && !facts.reproducible &&
        facts.timeDateStamp > static_cast<std::uint64_t>(std::time(nullptr)) + 86400);
    add("overlay", facts.overlayBytes >= 4096);
    return keys;
}

// ReadPe：把 analyzer 的结果整理成报告字段；结构不完整时返回空。
std::optional<StaticPeFacts> ReadPe(const std::vector<std::uint8_t>& bytes)
{
    const auto pe = ks::file::AnalyzePeBytes(bytes); // 共享的 PE 解析。
    if (!pe.success)
    {
        return std::nullopt;
    }
    const auto header = ReadHeader(bytes, pe.isPe64); // 补充字段。
    StaticPeFacts out; // 输出。
    const auto named = [](const char* name, unsigned value) // 不认识的数值写成 “名字-十六进制”。
    {
        char text[32]{}; // 文本。
        sprintf_s(text, "%s-%04x", name, value);
        return std::string(text);
    };
    out.architecture = pe.machine == IMAGE_FILE_MACHINE_I386 ? "x86" : pe.machine == IMAGE_FILE_MACHINE_AMD64 ? "x64"
        : pe.machine == IMAGE_FILE_MACHINE_ARM64 ? "arm64" : named("machine", pe.machine);
    out.subsystem = pe.subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI ? "gui" : pe.subsystem == IMAGE_SUBSYSTEM_WINDOWS_CUI ? "console"
        : pe.subsystem == IMAGE_SUBSYSTEM_NATIVE ? "native" : named("subsystem", pe.subsystem);
    out.kind = pe.subsystem == IMAGE_SUBSYSTEM_NATIVE ? "driver" : (header.characteristics & IMAGE_FILE_DLL) != 0 ? "dll" : "exe";
    out.dotnet = header.managedHeader != 0;
    out.timeDateStamp = pe.timeDateStamp;
    out.reproducible = IsReproducible(bytes, pe, header);
    out.entryPoint = pe.entryPointRva;
    std::uint64_t end = 0; // 最后一个节在文件里的结尾。
    for (const auto& section : pe.sections)
    {
        out.sections.push_back({section.name, section.virtualSize, section.rawSize, section.entropy,
            (section.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0, (section.characteristics & IMAGE_SCN_MEM_WRITE) != 0});
        end = section.rawSize == 0 ? end : (std::max)(end, std::uint64_t{section.rawOffset} + section.rawSize);
    }
    for (const auto& module : pe.importModules)
    {
        out.importModules += !module.dllName.empty();
        out.importFunctions += static_cast<std::uint32_t>(module.imports.size());
    }
    out.exportFunctions = static_cast<std::uint32_t>(pe.exports.symbols.size());
    out.importHash = ImportHash(pe.importModules);
    out.hasCertificateTable = header.certificateOffset != 0 && header.certificateSize != 0;
    // 附加数据：最后一个节之后的内容，只扣掉签名数据自己占的那一段；签名后面再追加的内容仍然算。
    const auto size = std::uint64_t{bytes.size()}; // 文件大小。
    out.overlayBytes = end != 0 && size > end ? size - end : 0;
    if (out.overlayBytes != 0 && out.hasCertificateTable)
    {
        const auto first = (std::max)(std::uint64_t{header.certificateOffset}, end); // 签名数据落在附加区域里的开头。
        const auto last = (std::min)(std::uint64_t{header.certificateOffset} + header.certificateSize, size); // 结尾。
        out.overlayBytes -= last > first ? last - first : 0;
    }
    out.capabilities = Capabilities(pe.importModules);
    out.anomalies = Anomalies(out, pe);
    return out;
}

} // namespace

StaticFileFacts AnalyzeStaticFile(const std::vector<std::uint8_t>& bytes)
{
    StaticFileFacts out; // 输出。
    out.size = bytes.size();
    out.md5 = Digest(BCRYPT_MD5_ALG_HANDLE, 16, bytes);
    out.sha1 = Digest(BCRYPT_SHA1_ALG_HANDLE, 20, bytes);
    out.sha256 = Digest(BCRYPT_SHA256_ALG_HANDLE, 32, bytes);
    out.entropy = bytes.empty() ? 0 : Entropy(bytes);
    out.type = Evidence::IdentifyFileType(std::span(bytes).first((std::min)(bytes.size(), std::size_t{4096})));
    if (out.type == "pe")
    {
        out.pe = ReadPe(bytes);
    }
    return out;
}

Evidence::JsonValue StaticFileFactsDocument(const StaticFileFacts& facts)
{
    using V = Evidence::JsonValue;
    const auto text = [](const std::string& value) { return value.empty() ? V::makeNull() : V::makeString(value); }; // 空文本写 null。
    const auto list = [](const std::vector<std::string>& values) // 文本数组。
    {
        Evidence::JsonArray items; // 输出。
        for (const auto& value : values)
        {
            items.push_back(V::makeString(value));
        }
        return V::makeArray(std::move(items));
    };
    const auto decimal = [](double value) // 熵保留两位小数，写成文本避免不同程序的浮点格式差异。
    {
        char buffer[16]{}; // 文本。
        sprintf_s(buffer, "%.2f", value);
        return V::makeString(buffer);
    };
    auto pe = V::makeNull(); // PE 信息。
    if (facts.pe)
    {
        const auto& item = *facts.pe; // PE 字段。
        Evidence::JsonArray sections; // 节表。
        for (const auto& section : item.sections)
        {
            sections.push_back(V::makeObject({{"name", V::makeString(section.name)}, {"virtual_size", V::makeUInt(section.virtualSize)},
                {"raw_size", V::makeUInt(section.rawSize)}, {"entropy", decimal(section.entropy)},
                {"executable", V::makeBool(section.executable)}, {"writable", V::makeBool(section.writable)}}));
        }
        pe = V::makeObject({{"architecture", text(item.architecture)}, {"kind", text(item.kind)}, {"subsystem", text(item.subsystem)},
            {"dotnet", V::makeBool(item.dotnet)}, {"time_date_stamp", V::makeUInt(item.timeDateStamp)}, {"reproducible", V::makeBool(item.reproducible)}, {"entry_point", V::makeUInt(item.entryPoint)},
            {"import_modules", V::makeUInt(item.importModules)}, {"import_functions", V::makeUInt(item.importFunctions)},
            {"export_functions", V::makeUInt(item.exportFunctions)}, {"imphash", text(item.importHash)},
            {"overlay_bytes", V::makeUInt(item.overlayBytes)}, {"has_certificate_table", V::makeBool(item.hasCertificateTable)},
            {"capabilities", list(item.capabilities)}, {"anomalies", list(item.anomalies)}, {"sections", V::makeArray(std::move(sections))}});
    }
    return V::makeObject({{"size", V::makeUInt(facts.size)}, {"type", V::makeString(facts.type)}, {"md5", text(facts.md5)},
        {"sha1", text(facts.sha1)}, {"sha256", text(facts.sha256)}, {"entropy", decimal(facts.entropy)}, {"pe", std::move(pe)}});
}

} // namespace Ksword::BehaviorAnalysis
