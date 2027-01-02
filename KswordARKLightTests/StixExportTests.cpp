// IOC 导出（STIX 2.1 与 CSV）的离线测试。
//
// 导出的文件会直接导入别的平台：匹配式转义错了会导入失败或匹配到别的对象，
// 时间写错会让时间线错位，CSV 里的等号开头内容在表格软件里会被当成公式执行。

#include "TestSupport.h"

#include "../shared/evidence/StixExport.h"

#include <set>
#include <string>
#include <string_view>

namespace
{
using namespace Ksword::Evidence;
using namespace Ksword::Evidence::Stix;

// Make：一条只有种类与内容的 IOC。
Indicator Make(IndicatorKind kind, std::string value)
{
    Indicator out; // 输出。
    out.kind = kind;
    out.value = std::move(value);
    return out;
}

// Text：对象的文本字段；没有时返回空串。
std::string Text(const JsonValue& object, std::string_view key)
{
    std::string value; // 结果。
    const auto* field = object.find(key);
    return field && field->tryGetString(value) ? value : std::string();
}

// TestPatterns：匹配式与转义。
void TestPatterns(KswordTests::Suite& suite)
{
    suite.expect(StixPattern(Make(IndicatorKind::Ipv4, "203.0.113.9")) == "[ipv4-addr:value = '203.0.113.9']" &&
        StixPattern(Make(IndicatorKind::Url, "http://a.test/it's")) == "[url:value = 'http://a.test/it\\'s']", L"地址与网址，单引号要转义");
    auto run = Make(IndicatorKind::Registry, "HKCU\\Software\\Run"); // 自启动键。
    run.valueName = "Updater";
    suite.expect(StixPattern(run) == "[windows-registry-key:key = 'HKEY_CURRENT_USER\\\\Software\\\\Run' AND windows-registry-key:values[*].name = 'Updater']",
        L"注册表根键写全名，反斜杠要转义");
    auto file = Make(IndicatorKind::File, "C:\\a.exe"); // 只有路径的文件。
    suite.expect(StixPattern(file).empty(), L"没有哈希的文件不生成匹配式");
    file.sha256 = "ab";
    file.md5 = "cd";
    suite.expect(StixPattern(file) == "[file:hashes.'SHA-256' = 'ab' OR file:hashes.MD5 = 'cd']", L"任一哈希相符即可命中");
}

// TestBundle：对象数量、编号与引用。
void TestBundle(KswordTests::Suite& suite)
{
    BundleInput input; // 生成包的内容。
    int next = 0;      // 编号计数，代替随机数。
    input.newUuid = [&next]
    {
        const auto digits = std::to_string(1000 + next++); // 四位序号。
        return "00000000-0000-4000-8000-00000000" + digits;
    };
    input.title = "sample";
    input.created = 133536384000000000ull; // 2024-02-29 00:00:00 UTC。
    input.malicious = true;
    input.indicators = {Make(IndicatorKind::Domain, "c2.test"), Make(IndicatorKind::File, "C:\\no-hash.exe")};
    input.indicators.front().first = 133000000000000000ull; // 2022-06-18 04:26:40 UTC。
    input.techniques = {{"T1547.001", "Registry Run Keys / Startup Folder"}};
    const auto bundle = BuildStixBundle(input); // 结果。
    const auto* objects = bundle.find("objects") ? bundle.find("objects")->asArray() : nullptr; // 全部对象。
    suite.expect(Text(bundle, "type") == "bundle" && objects && objects->size() == 4, L"身份、指标、技术、报告各一个，没有哈希的文件跳过");
    if (!objects || objects->size() != 4)
    {
        return;
    }
    std::set<std::string> ids; // 全部编号。
    bool prefixed = true;      // 编号前缀是否与类型一致。
    for (const auto& object : *objects)
    {
        const auto id = Text(object, "id"); // 编号。
        ids.insert(id);
        prefixed = prefixed && id.starts_with(Text(object, "type") + "--") && Text(object, "spec_version") == "2.1" && Text(object, "created") == "2024-02-29T00:00:00.000Z";
    }
    suite.expect(ids.size() == 4 && prefixed, L"编号唯一且带类型前缀，闰日时间正确");
    const auto& indicator = (*objects)[1]; // 域名指标。
    suite.expect(Text(indicator, "pattern") == "[domain-name:value = 'c2.test']" && Text(indicator, "valid_from") == "2022-06-18T04:26:40.000Z", L"首次出现时间写入 valid_from");
    const auto* references = objects->back().find("object_refs"); // 报告引用。
    const auto* list = references ? references->asArray() : nullptr;
    bool known = list && list->size() == 2; // 引用的对象是否都在包里。
    for (std::size_t index = 0; known && index < list->size(); ++index)
    {
        std::string id; // 被引用的编号。
        known = (*list)[index].tryGetString(id) && ids.contains(id);
    }
    suite.expect(known, L"报告引用的对象都在包里");
    const auto* links = (*objects)[2].find("external_references"); // 技术的外部引用。
    suite.expect(links && links->asArray() && Text(links->asArray()->front(), "url") == "https://attack.mitre.org/techniques/T1547/001", L"子技术的官网地址");
    input.indicators.clear();
    input.techniques.clear();
    const auto empty = BuildStixBundle(input); // 没有任何内容。
    suite.expect(empty.find("objects")->asArray()->size() == 1, L"没有内容时不生成空报告");
}

// TestCsv：引号、逗号与公式。
void TestCsv(KswordTests::Suite& suite)
{
    auto quoted = Make(IndicatorKind::Mutex, "a,\"b\""); // 需要加引号的内容。
    quoted.note = "=cmd|' /C calc'!A0"; // 公式注入。
    const auto csv = BuildIndicatorCsv({quoted}); // 结果。
    suite.expect(csv.starts_with("\xEF\xBB\xBFtype,value,") && csv.find("mutex,\"a,\"\"b\"\"\",,,,,,'=cmd|' /C calc'!A0\r\n") != csv.npos, L"按规范加引号，公式开头加单引号");
}
} // namespace

int RunStixExportTests()
{
    KswordTests::Suite suite(L"BA ioc export"); // 套件名与 scripts/ksword-expected-suites.json 一致。
    TestPatterns(suite);
    TestBundle(suite);
    TestCsv(suite);
    suite.report();
    return suite.failures();
}
