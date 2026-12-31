#include "ImageHeaderDifference.h"

#include <algorithm>
#include <string_view>

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
namespace E = Evidence;
using V = E::JsonValue;
using O = E::JsonObject;
using A = E::JsonArray;
V Text(std::string_view text) { return V::makeString(std::string(text)); }
V Number(std::uint64_t value) { return Text(std::to_string(value)); }
V Object(O fields) { return V::makeObject(std::move(fields)); }
V Array(A rows) { return V::makeArray(std::move(rows)); }
std::string Hex(std::string_view bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    for (const unsigned char byte : bytes) { result += digits[byte >> 4]; result += digits[byte & 15]; }
    return result;
}
std::uint64_t Little(std::string_view bytes)
{
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < bytes.size(); ++i)
        value |= std::uint64_t{static_cast<unsigned char>(bytes[i])} << (8 * i);
    return value;
}
struct Field {
    std::uint64_t rva, bytes;
    std::string name, meaning;
    std::string kind = "unsigned";
};
std::vector<Field> Layout(const E::PeImageMap& map)
{
    std::vector<Field> fields;
    const auto add = [&](std::uint64_t rva, std::uint64_t bytes, std::string name,
        std::string meaning, std::string kind = "unsigned") {
        fields.push_back({rva, bytes, std::move(name), std::move(meaning), std::move(kind)});
    };
    const char* dos[] = {"e_magic", "e_cblp", "e_cp", "e_crlc", "e_cparhdr", "e_minalloc", "e_maxalloc",
        "e_ss", "e_sp", "e_csum", "e_ip", "e_cs", "e_lfarlc", "e_ovno"};
    for (unsigned i = 0; i < 14; ++i) add(i * 2, 2, std::string("DOS.") + dos[i], "DOS-header-field");
    add(28, 8, "DOS.e_res", "reserved-DOS-words", "bytes");
    add(36, 2, "DOS.e_oemid", "OEM-identifier"); add(38, 2, "DOS.e_oeminfo", "OEM-information");
    add(40, 20, "DOS.e_res2", "reserved-DOS-words", "bytes");
    add(60, 4, "DOS.e_lfanew", "file-offset-of-NT-headers");
    const auto nt = map.header.ntHeadersFileOffset;
    if (nt > 64) add(64, nt - 64, "DOS.stub", "DOS-stub-or-pre-NT-data", "bytes");
    add(nt, 4, "NT.Signature", "PE-signature", "bytes");
    const auto coff = nt + 4, opt = nt + 24;
    add(coff, 2, "COFF.Machine", "target-machine", "machine");
    add(coff + 2, 2, "COFF.NumberOfSections", "section-table-count");
    add(coff + 4, 4, "COFF.TimeDateStamp", "file-timestamp-not-a-write-time-proof");
    add(coff + 8, 4, "COFF.PointerToSymbolTable", "file-offset-of-symbol-table");
    add(coff + 12, 4, "COFF.NumberOfSymbols", "symbol-table-count");
    add(coff + 16, 2, "COFF.SizeOfOptionalHeader", "optional-header-byte-size");
    add(coff + 18, 2, "COFF.Characteristics", "image-file-flags", "file-flags");
    const auto optional = [&](unsigned offset, unsigned bytes, const char* name, const char* meaning,
        const char* kind = "unsigned") { add(opt + offset, bytes, std::string("Optional.") + name, meaning, kind); };
    optional(0, 2, "Magic", "PE32-or-PE32-plus-format", "magic");
    optional(2, 1, "MajorLinkerVersion", "linker-version"); optional(3, 1, "MinorLinkerVersion", "linker-version");
    optional(4, 4, "SizeOfCode", "code-size"); optional(8, 4, "SizeOfInitializedData", "initialized-data-size");
    optional(12, 4, "SizeOfUninitializedData", "uninitialized-data-size");
    optional(16, 4, "AddressOfEntryPoint", "entry-point-RVA-not-execution-evidence", "rva");
    optional(20, 4, "BaseOfCode", "code-base-RVA", "rva");
    const bool pe32 = map.header.pointerWidth == 32;
    if (pe32) optional(24, 4, "BaseOfData", "data-base-RVA", "rva");
    optional(pe32 ? 28 : 24, pe32 ? 4 : 8, "ImageBase", "preferred-VA-not-proof-of-actual-load-base", "va");
    optional(32, 4, "SectionAlignment", "memory-section-alignment");
    optional(36, 4, "FileAlignment", "file-section-alignment");
    const char* versions[] = {"MajorOperatingSystemVersion", "MinorOperatingSystemVersion", "MajorImageVersion",
        "MinorImageVersion", "MajorSubsystemVersion", "MinorSubsystemVersion"};
    for (unsigned i = 0; i < 6; ++i) optional(40 + 2 * i, 2, versions[i], "image-version-field");
    optional(52, 4, "Win32VersionValue", "reserved-version-value");
    optional(56, 4, "SizeOfImage", "mapped-image-byte-size"); optional(60, 4, "SizeOfHeaders", "mapped-header-byte-size");
    optional(64, 4, "CheckSum", "PE-file-checksum-metadata-not-content-integrity-verification");
    optional(68, 2, "Subsystem", "required-subsystem", "subsystem");
    optional(70, 2, "DllCharacteristics", "image-security-and-loader-flags", "dll-flags");
    const unsigned width = pe32 ? 4 : 8;
    const char* sizes[] = {"SizeOfStackReserve", "SizeOfStackCommit", "SizeOfHeapReserve", "SizeOfHeapCommit"};
    for (unsigned i = 0; i < 4; ++i) optional(72 + i * width, width, sizes[i], "stack-or-heap-byte-size");
    optional(pe32 ? 88 : 104, 4, "LoaderFlags", "reserved-loader-flags");
    optional(pe32 ? 92 : 108, 4, "NumberOfRvaAndSizes", "declared-data-directory-count");
    const char* directories[] = {"Export", "Import", "Resource", "Exception", "Security", "BaseRelocation", "Debug",
        "Architecture", "GlobalPtr", "TLS", "LoadConfig", "BoundImport", "IAT", "DelayImport", "CLR", "Reserved"};
    for (unsigned i = 0; i < map.header.dataDirectoryCount; ++i) {
        const auto at = map.header.dataDirectoryFileOffset + i * 8;
        const auto name = std::string("Directory.") + directories[i];
        add(at, 4, name + (i == 4 ? ".FileOffset" : ".RVA"),
            i == 4 ? "certificate-table-file-offset-not-mapped-RVA" : "data-directory-RVA", i == 4 ? "unsigned" : "rva");
        add(at + 4, 4, name + ".Size", "data-directory-byte-size");
    }
    const char* members[] = {"VirtualSize", "VirtualAddress", "SizeOfRawData", "PointerToRawData",
        "PointerToRelocations", "PointerToLinenumbers"};
    for (unsigned i = 0; i < map.header.sectionCount; ++i) {
        const auto at = map.header.sectionTableFileOffset + std::uint64_t{i} * 40;
        const auto name = std::string("Section[") + std::to_string(i) + "].";
        add(at, 8, name + "Name", "section-name-bytes", "bytes");
        for (unsigned j = 0; j < 6; ++j) add(at + 8 + j * 4, 4, name + members[j],
            j == 1 ? "section-RVA" : j >= 3 ? "section-file-offset" : "section-byte-size", j == 1 ? "rva" : "unsigned");
        add(at + 32, 2, name + "NumberOfRelocations", "COFF-relocation-count");
        add(at + 34, 2, name + "NumberOfLinenumbers", "COFF-line-number-count");
        add(at + 36, 4, name + "Characteristics", "section-layout-and-permission-flags", "section-flags");
    }
    std::sort(fields.begin(), fields.end(), [](const auto& a, const auto& b) { return a.rva < b.rva; });
    return fields;
}
V Value(const Field& field, std::string_view bytes)
{
    if (field.kind == "bytes" || bytes.size() > 8) return Object({{"encoding", Text("raw-bytes")}, {"hex", Text(Hex(bytes))}});
    const auto value = Little(bytes);
    O facts{{"encoding", Text("little-endian-unsigned")}, {"hex", Text(Hex(bytes))}, {"value", Number(value)}};
    const char* label = nullptr;
    if (field.kind == "machine") label = value == 0x14c ? "I386" : value == 0x8664 ? "AMD64" : "unrecognized-machine";
    if (field.kind == "magic") label = value == 0x10b ? "PE32" : value == 0x20b ? "PE32+" : "unrecognized-optional-magic";
    if (field.kind == "subsystem") label = value == 1 ? "NATIVE" : value == 2 ? "WINDOWS_GUI" :
        value == 3 ? "WINDOWS_CUI" : value == 10 ? "EFI_APPLICATION" : "other-subsystem-value";
    if (label) facts.emplace_back("label", Text(label));
    if (field.kind == "file-flags" || field.kind == "dll-flags" || field.kind == "section-flags") {
        A set;
        std::uint64_t known = 0;
        const auto bit = [&](std::uint64_t mask, const char* name) { known |= mask; if (value & mask) set.push_back(Text(name)); };
        if (field.kind == "file-flags") {
            bit(1, "RELOCS_STRIPPED"); bit(2, "EXECUTABLE_IMAGE"); bit(0x20, "LARGE_ADDRESS_AWARE");
            bit(0x100, "32BIT_MACHINE"); bit(0x200, "DEBUG_STRIPPED"); bit(0x1000, "SYSTEM"); bit(0x2000, "DLL");
        } else if (field.kind == "dll-flags") {
            bit(0x20, "HIGH_ENTROPY_VA"); bit(0x40, "DYNAMIC_BASE"); bit(0x80, "FORCE_INTEGRITY");
            bit(0x100, "NX_COMPAT"); bit(0x200, "NO_ISOLATION"); bit(0x400, "NO_SEH");
            bit(0x800, "NO_BIND"); bit(0x1000, "APPCONTAINER"); bit(0x2000, "WDM_DRIVER");
            bit(0x4000, "GUARD_CF"); bit(0x8000, "TERMINAL_SERVER_AWARE");
        } else {
            bit(0x20, "CNT_CODE"); bit(0x40, "CNT_INITIALIZED_DATA"); bit(0x80, "CNT_UNINITIALIZED_DATA");
            bit(0x2000000, "MEM_DISCARDABLE"); bit(0x4000000, "MEM_NOT_CACHED"); bit(0x8000000, "MEM_NOT_PAGED");
            bit(0x10000000, "MEM_SHARED"); bit(0x20000000, "MEM_EXECUTE"); bit(0x40000000, "MEM_READ"); bit(0x80000000, "MEM_WRITE");
        }
        facts.emplace_back("setFlags", Array(std::move(set)));
        facts.emplace_back("remainingBits", Number(value & ~known));
    }
    return Object(std::move(facts));
}
} // namespace

Evidence::JsonValue ExplainImageHeaderDifference(const E::PeImageMap& map,
    std::uint32_t changedRva, std::uint32_t changedLength, const ImageHeaderByteReader& read)
{
    const auto& header = map.header;
    const bool pe32 = header.pointerWidth == 32 && header.optionalMagic == 0x10b && header.machine == 0x14c;
    const bool pe64 = header.pointerWidth == 64 && header.optionalMagic == 0x20b && header.machine == 0x8664;
    // This checks the public layout contract, not another DOS/NT/section parser.
    const auto end = (std::min)(std::uint64_t{changedRva} + changedLength, std::uint64_t{header.sizeOfHeaders});
    if (!map.valid() || (!pe32 && !pe64) || !changedLength || end <= changedRva ||
        header.ntHeadersFileOffset < 64 || header.ntHeadersFileOffset > header.sizeOfHeaders ||
        header.sizeOfHeaders - header.ntHeadersFileOffset < (pe32 ? 120U : 136U) ||
        header.dataDirectoryCount > 16 ||
        header.dataDirectoryFileOffset != header.ntHeadersFileOffset + 24 + (pe32 ? 96 : 112) ||
        header.sectionTableFileOffset < header.dataDirectoryFileOffset + header.dataDirectoryCount * 8 ||
        header.sectionTableFileOffset + std::uint64_t{header.sectionCount} * 40 > header.sizeOfHeaders ||
        map.image.size() < header.sizeOfHeaders)
        return Object({{"status", Text("reference-header-layout-unavailable")}, {"fields", Array({})}});
    A rows;
    auto next = std::uint64_t{changedRva};
    const auto emit = [&](const Field& field, std::uint64_t begin, std::uint64_t finish) {
        std::string observed;
        // Do not turn a short return into a full field value. The reader may
        // join several individually stable archived pages, never fill gaps.
        const bool present = read && read(static_cast<std::uint32_t>(field.rva), static_cast<std::uint32_t>(field.bytes), observed) &&
            observed.size() == field.bytes;
        const std::string_view expected(reinterpret_cast<const char*>(map.image.data()) + field.rva,
            static_cast<std::size_t>(field.bytes));
        rows.push_back(Object({{"field", Text(field.name)}, {"meaning", Text(field.meaning)},
            {"fieldRva", Number(field.rva)}, {"fieldBytes", Number(field.bytes)},
            {"changedRva", Number(begin)}, {"changedBytes", Number(finish - begin)},
            {"changedOffsetInField", Number(begin - field.rva)},
            {"expected", Value(field, expected)}, {"observed", present ? Value(field, observed) : V{}},
            {"observedStatus", Text(present ? "complete-field-from-admitted-pages" : "full-field-unavailable")}}));
    };
    for (const auto& field : Layout(map)) {
        if (field.rva >= end) break;
        const auto finish = field.rva + field.bytes;
        if (finish <= next) continue;
        if (field.rva > next) {
            const auto gapEnd = (std::min)(end, field.rva);
            emit({next, gapEnd - next, "Header.unassigned", "header-padding-or-unmodeled-extension", "bytes"}, next, gapEnd);
            next = gapEnd;
        }
        if (next == end) break;
        emit(field, next, (std::min)(end, finish));
        next = (std::min)(end, finish);
    }
    if (next < end) emit({next, end - next, "Header.unassigned", "header-padding-or-unmodeled-extension", "bytes"}, next, end);
    return Object({{"status", Text("explained-against-selected-reference-layout")},
        {"layoutSource", Text("shared-PeImageMap-validated-selected-reference")},
        {"expectedSource", Text("normalized-reference-image-bytes")},
        {"observedSource", Text("scanner-admitted-archived-pages")},
        {"rva", Number(changedRva)}, {"bytes", Number(end - changedRva)},
        {"fields", Array(std::move(rows))},
        {"interpretation", Text("field-location-and-value-only;no-benign-or-malicious-exemption;non-atomic-observations")}});
}
} // namespace Ksword::BehaviorAnalysis::Detection
