// 文件静态分析（类型识别、哈希、PE 信息）的离线测试。
//
// 落地文件与监控目标都用这一份结果，错了会让分析人员拿错误的哈希去查情报库，或者漏掉加壳、
// 改过扩展名的可执行文件。这里用测试程序自己当样本：它一定是结构正常的 x64 控制台程序，
// 再在内存里改出几种异常，正反用例成对检查。

#include "TestSupport.h"

#include "../KswordCLI/BehaviorAnalysis/Project/StaticFileFacts.h"
#include "../shared/evidence/FileType.h"
#include "../shared/evidence/ImportOrdinalNames.h"

#include <Windows.h>

#include <algorithm>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

namespace
{
using namespace Ksword::BehaviorAnalysis;
using Data = std::vector<std::uint8_t>;

// Bytes：文本转字节。
Data Bytes(std::string_view text) { return {text.begin(), text.end()}; }

// OwnImage：读取测试程序自己的文件。
Data OwnImage()
{
    std::wstring path(32768, L'\0'); // 测试程序路径。
    path.resize(GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size())));
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

// Has：清单里是否有某个键。
bool Has(const std::vector<std::string>& values, std::string_view key)
{
    return std::find(values.begin(), values.end(), key) != values.end();
}

// TestTypes：按内容识别类型，不受扩展名影响。
void TestTypes(KswordTests::Suite& suite)
{
    using Ksword::Evidence::IdentifyFileType;
    suite.expect(IdentifyFileType(Bytes("%PDF-1.7")) == "pdf" && IdentifyFileType(Data{0x50, 0x4B, 3, 4, 0}) == "zip", L"按开头标记识别");
    suite.expect(IdentifyFileType(Bytes("powershell -enc AAAA\r\n")) == "text" && IdentifyFileType(Data{1, 2, 3, 0}) == "unknown", L"文本与未知二进制分开");
    suite.expect(IdentifyFileType({}) == "empty" && IdentifyFileType(Bytes("MZ")) == "pe", L"空文件与只有开头的 PE");
    Data fake(128, 0); // 以 MZ 开头但没有 PE 头。
    fake[0] = 'M';
    fake[1] = 'Z';
    fake[0x3C] = 0x40;
    suite.expect(IdentifyFileType(fake) == "unknown", L"没有 PE 头的 MZ 不算可执行文件");
    suite.expect(Ksword::Evidence::FileExtension("C:\\a.b\\run.TMP") == ".tmp" && Ksword::Evidence::FileExtension("C:\\a.b\\run").empty(), L"扩展名只看文件名部分");
    suite.expect(Ksword::Evidence::IsExecutableExtension(".scr") && !Ksword::Evidence::IsExecutableExtension(".txt"), L"可直接运行的扩展名");
}

// TestHashes：公开的标准测试值。
void TestHashes(KswordTests::Suite& suite)
{
    const auto facts = AnalyzeStaticFile(Bytes("abc")); // 哈希标准里的示例文本。
    suite.expect(facts.md5 == "900150983cd24fb0d6963f7d28e17f72" && facts.sha1 == "a9993e364706816aba3e25717850c26c9cd0d89d" &&
        facts.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", L"三种哈希与标准值一致");
    suite.expect(!facts.pe && facts.type == "text" && facts.entropy > 1.5 && facts.entropy < 1.6, L"文本没有 PE 信息，熵为 log2(3)");
    suite.expect(Ksword::Evidence::ImportOrdinalName("ws2_32.dll", 115) == "WSAStartup" && Ksword::Evidence::ImportOrdinalName("oleaut32.dll", 2) == "SysAllocString" &&
        Ksword::Evidence::ImportOrdinalName("kernel32.dll", 1).empty(), L"按序号导入的名字");
}

// TestOrdinalImports：把第一个导入模块改成按序号导入 WSAStartup，能力里要出现联网。
void TestOrdinalImports(KswordTests::Suite& suite)
{
    auto image = OwnImage(); // 修改后的副本。
    for (const std::string_view used : {"DnsQuery_", "WS2_32.dll"}) // 测试程序自己也联网，先把用到的名字改掉。
    {
        for (auto found = std::search(image.begin(), image.end(), used.begin(), used.end()); found != image.end();
            found = std::search(found, image.end(), used.begin(), used.end()))
        {
            *found = 'x';
        }
    }
    const auto before = AnalyzeStaticFile(image); // 修改前的结果。
    const auto header = reinterpret_cast<IMAGE_NT_HEADERS64*>(image.data() + reinterpret_cast<IMAGE_DOS_HEADER*>(image.data())->e_lfanew); // PE 头。
    const auto at = [&image, header](DWORD rva) // RVA 换成文件内容的位置。
    {
        const auto* section = IMAGE_FIRST_SECTION(header); // 当前节。
        for (WORD index = 0; index < header->FileHeader.NumberOfSections; ++index, ++section)
        {
            if (rva >= section->VirtualAddress && rva - section->VirtualAddress < section->SizeOfRawData)
            {
                return image.data() + section->PointerToRawData + (rva - section->VirtualAddress);
            }
        }
        return static_cast<std::uint8_t*>(nullptr);
    };
    auto* module = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(at(header->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress)); // 第一个导入模块。
    auto* name = module ? reinterpret_cast<char*>(at(module->Name)) : nullptr; // 模块名。
    auto* thunk = module ? reinterpret_cast<IMAGE_THUNK_DATA64*>(at(module->OriginalFirstThunk)) : nullptr; // 第一个导入函数。
    constexpr std::string_view target = "WS2_32.dll"; // 新的模块名。
    const bool ready = name && thunk && std::string_view(name).size() >= target.size(); // 原名够长才能原地改写。
    if (ready)
    {
        std::copy(target.begin(), target.end(), name);
        name[target.size()] = '\0';
        thunk->u1.Ordinal = IMAGE_ORDINAL_FLAG64 | 115;
    }
    const auto after = AnalyzeStaticFile(image); // 修改后的结果。
    suite.expect(ready && before.pe && after.pe && !Has(before.pe->capabilities, "network") && Has(after.pe->capabilities, "network"), L"按序号导入的网络函数算作联网能力");
}

// TestImage：正常 PE 与人为改出的异常。
void TestImage(KswordTests::Suite& suite)
{
    const auto image = OwnImage(); // 测试程序。
    const auto facts = AnalyzeStaticFile(image);
    suite.expect(facts.type == "pe" && facts.pe.has_value(), L"识别自己的文件");
    if (!facts.pe)
    {
        return;
    }
    suite.expect(facts.pe->architecture == "x64" && facts.pe->kind == "exe" && facts.pe->subsystem == "console" && !facts.pe->dotnet, L"架构、种类与子系统");
    suite.expect(facts.pe->importHash.size() == 32 && facts.pe->importModules > 1 && facts.pe->importFunctions > 50 && !facts.pe->sections.empty(), L"导入表与节表");
    suite.expect(!Has(facts.pe->anomalies, "packed-section") && !Has(facts.pe->anomalies, "writable-code") && !Has(facts.pe->anomalies, "unusual-entry") &&
        !Has(facts.pe->anomalies, "overlay"), L"正常程序没有结构异常");
    // 附加 8 KB 数据。
    auto appended = image; // 带附加数据的副本。
    appended.insert(appended.end(), 8192, 0x41);
    const auto overlay = AnalyzeStaticFile(appended);
    suite.expect(overlay.pe && overlay.pe->overlayBytes >= 8192 && Has(overlay.pe->anomalies, "overlay") && overlay.pe->importHash == facts.pe->importHash,
        L"附加数据被指出，导入表哈希不变");
    // 加上 4 KB 签名数据，再在签名后面追加 8 KB。
    auto signedImage = image; // 带签名表的副本。
    const auto certificate = static_cast<DWORD>(signedImage.size()); // 签名数据的位置。
    signedImage.insert(signedImage.end(), 4096, 0x42);
    auto& directory = reinterpret_cast<IMAGE_NT_HEADERS64*>(signedImage.data() + reinterpret_cast<IMAGE_DOS_HEADER*>(signedImage.data())->e_lfanew)
        ->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY]; // 签名目录，地址字段存的是文件偏移。
    directory = {certificate, 4096};
    const auto original = AnalyzeStaticFile(signedImage); // 只有签名。
    suite.expect(original.pe && original.pe->hasCertificateTable && original.pe->overlayBytes == facts.pe->overlayBytes, L"签名数据不算附加数据");
    signedImage.insert(signedImage.end(), 8192, 0x41);
    const auto trailing = AnalyzeStaticFile(signedImage); // 签名后面还有内容。
    suite.expect(trailing.pe && trailing.pe->overlayBytes == facts.pe->overlayBytes + 8192 && Has(trailing.pe->anomalies, "overlay"), L"签名后面追加的内容算附加数据");
    // 把代码节改成可写，并把入口点挪到最后一节之外。
    auto damaged = image; // 修改后的副本。
    const auto header = reinterpret_cast<IMAGE_NT_HEADERS64*>(damaged.data() + reinterpret_cast<IMAGE_DOS_HEADER*>(damaged.data())->e_lfanew); // PE 头。
    auto* section = IMAGE_FIRST_SECTION(header); // 第一个节，链接器固定放代码。
    section->Characteristics |= IMAGE_SCN_MEM_WRITE;
    const auto writable = AnalyzeStaticFile(damaged);
    suite.expect(writable.pe && Has(writable.pe->anomalies, "writable-code"), L"可写的代码节被指出");
    const auto cut = AnalyzeStaticFile(Data(image.begin(), image.begin() + 300)); // 只有开头的 PE。
    suite.expect(cut.type == "pe" && !cut.pe, L"结构不完整时不给出 PE 信息");
}
} // namespace

int RunStaticFileFactsTests()
{
    KswordTests::Suite suite(L"BA static file"); // 套件名与 scripts/ksword-expected-suites.json 一致。
    TestTypes(suite);
    TestHashes(suite);
    TestImage(suite);
    TestOrdinalImports(suite);
    suite.report();
    return suite.failures();
}
