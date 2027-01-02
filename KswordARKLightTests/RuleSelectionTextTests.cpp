// 规则选择器的规则文件文本编辑（shared/evidence/RuleSelectionText.h）离线测试。
//
// 规则管理页勾选“启用”时只改根对象的 disabledRules / disabledSources 数组，
// 其余文字必须逐字节不变，否则用户整理好的规则文件会被重新排版：
//   * 键不存在时插在根对象开头，沿用文件的换行与缩进；
//   * 键存在时只替换这个数组；同名的嵌套键、字符串里的同名文字都不能误改；
//   * 文本不是有效 JSON 对象、值类型不对时一律不改。
// 断言原则：期望文本写死，不从被测函数反算。

#include "TestSupport.h"

#include "../shared/evidence/RuleSelectionText.h"

#include <string>
#include <vector>

namespace
{
using namespace Ksword::Evidence::RuleSelection;

// ------------------------------------------------------------
// 一、键不存在：插在根对象开头，其余文字不变。
// ------------------------------------------------------------
void TestInsert(KswordTests::Suite& suite)
{
    const std::string lf = "{\n  \"schemaVersion\": 4,\n  \"presetSet\": \"x\"\n}\n";
    const auto inserted = UpdateTopLevelStringList(lf, kDisabledRulesKey, {"rule.a"}, {});
    suite.expect(inserted.has_value(), L"rule selection: insert into a file without the key");
    suite.expect(inserted && *inserted == "{\n  \"disabledRules\": [\"rule.a\"],\n  \"schemaVersion\": 4,\n  \"presetSet\": \"x\"\n}\n",
        L"rule selection: the list is inserted first with the file's indentation and the rest is unchanged");

    const std::string crlf = "{\r\n    \"a\": 1\r\n}";
    const auto crlfInserted = UpdateTopLevelStringList(crlf, kDisabledSourcesKey, {"sigma"}, {});
    suite.expect(crlfInserted && *crlfInserted == "{\r\n    \"disabledSources\": [\"sigma\"],\r\n    \"a\": 1\r\n}",
        L"rule selection: CRLF and four-space indentation are kept");

    const std::string bom = "\xEF\xBB\xBF{\n  \"a\": 1\n}";
    const auto bomInserted = UpdateTopLevelStringList(bom, kDisabledRulesKey, {"r"}, {});
    suite.expect(bomInserted && *bomInserted == "\xEF\xBB\xBF{\n  \"disabledRules\": [\"r\"],\n  \"a\": 1\n}",
        L"rule selection: a UTF-8 BOM is kept in front of the root object");

    const auto empty = UpdateTopLevelStringList("{}", kDisabledRulesKey, {"r"}, {});
    suite.expect(empty && *empty == "{\n  \"disabledRules\": [\"r\"]\n}", L"rule selection: an empty object gets no trailing comma");
}

// ------------------------------------------------------------
// 二、键存在：只替换这个数组；去重、保序、移出。
// ------------------------------------------------------------
void TestReplace(KswordTests::Suite& suite)
{
    const std::string text = "{\n  \"disabledRules\": [\"a\", \"b\"],\n  \"behaviorRules\": []\n}";
    const auto added = UpdateTopLevelStringList(text, kDisabledRulesKey, {"c", "a"}, {});
    suite.expect(added && *added == "{\n  \"disabledRules\": [\"a\", \"b\", \"c\"],\n  \"behaviorRules\": []\n}",
        L"rule selection: new ids are appended once and existing order is kept");

    const auto removed = UpdateTopLevelStringList(text, kDisabledRulesKey, {}, {"a"});
    suite.expect(removed && *removed == "{\n  \"disabledRules\": [\"b\"],\n  \"behaviorRules\": []\n}",
        L"rule selection: a removed id leaves the rest of the list");

    const auto cleared = UpdateTopLevelStringList(text, kDisabledRulesKey, {}, {"a", "b"});
    suite.expect(cleared && *cleared == "{\n  \"disabledRules\": [],\n  \"behaviorRules\": []\n}",
        L"rule selection: an emptied list stays as an empty array");

    const auto both = UpdateTopLevelStringList(text, kDisabledRulesKey, {"a"}, {"a"});
    suite.expect(both && *both == "{\n  \"disabledRules\": [\"b\"],\n  \"behaviorRules\": []\n}",
        L"rule selection: remove wins when the same id is both added and removed");

    const std::string multiline = "{\n  \"disabledRules\": [\n    \"a\"\n  ],\n  \"x\": 1\n}";
    const auto rewritten = UpdateTopLevelStringList(multiline, kDisabledRulesKey, {"b"}, {});
    suite.expect(rewritten && *rewritten == "{\n  \"disabledRules\": [\"a\", \"b\"],\n  \"x\": 1\n}",
        L"rule selection: a multi-line list is rewritten on one line and the rest is unchanged");
}

// ------------------------------------------------------------
// 三、不能误改：嵌套同名键、字符串里的同名文字、转义。
// ------------------------------------------------------------
void TestNoFalseMatch(KswordTests::Suite& suite)
{
    const std::string nested = "{\n  \"profiles\": {\"disabledRules\": [\"inner\"]},\n  \"note\": \"\\\"disabledRules\\\": [x]\"\n}";
    const auto updated = UpdateTopLevelStringList(nested, kDisabledRulesKey, {"top"}, {});
    suite.expect(updated && *updated == "{\n  \"disabledRules\": [\"top\"],\n  \"profiles\": {\"disabledRules\": [\"inner\"]},\n  \"note\": \"\\\"disabledRules\\\": [x]\"\n}",
        L"rule selection: nested keys and text inside strings are left alone");

    const std::string afterNested = "{\"a\": {\"b\": [1, {\"c\": \"]\"}]}, \"disabledRules\": [\"x\"]}";
    const auto afterUpdated = UpdateTopLevelStringList(afterNested, kDisabledRulesKey, {"y"}, {});
    suite.expect(afterUpdated && *afterUpdated == "{\"a\": {\"b\": [1, {\"c\": \"]\"}]}, \"disabledRules\": [\"x\", \"y\"]}",
        L"rule selection: brackets inside earlier values do not end the scan early");

    const auto quoted = UpdateTopLevelStringList("{}", kDisabledRulesKey, {"a\"b"}, {});
    suite.expect(quoted && *quoted == "{\n  \"disabledRules\": [\"a\\\"b\"]\n}", L"rule selection: quotes in an id are escaped");
}

// ------------------------------------------------------------
// 四、拒绝修改：无效 JSON、根不是对象、值类型不对；读取结果。
// ------------------------------------------------------------
void TestRejectAndRead(KswordTests::Suite& suite)
{
    suite.expect(!UpdateTopLevelStringList("{\"a\": ", kDisabledRulesKey, {"x"}, {}).has_value(),
        L"rule selection: invalid JSON is not modified");
    suite.expect(!UpdateTopLevelStringList("[1, 2]", kDisabledRulesKey, {"x"}, {}).has_value(),
        L"rule selection: a non-object root is not modified");
    suite.expect(!UpdateTopLevelStringList("{\"disabledRules\": \"a\"}", kDisabledRulesKey, {"x"}, {}).has_value(),
        L"rule selection: a non-array value is not modified");
    suite.expect(!UpdateTopLevelStringList("{\"disabledRules\": [1]}", kDisabledRulesKey, {"x"}, {}).has_value(),
        L"rule selection: a non-string element is not modified");

    const auto read = ReadTopLevelStringList("{\"disabledSources\": [\"sigma\", \"yara-forge\"]}", kDisabledSourcesKey);
    suite.expect(read.present && read.valid && read.values == std::vector<std::string>{"sigma", "yara-forge"},
        L"rule selection: read returns the values in file order");
    const auto missing = ReadTopLevelStringList("{\"a\": 1}", kDisabledSourcesKey);
    suite.expect(!missing.present && missing.valid && missing.values.empty(), L"rule selection: a missing key reads as absent and valid");
    const auto wrong = ReadTopLevelStringList("{\"disabledSources\": {}}", kDisabledSourcesKey);
    suite.expect(wrong.present && !wrong.valid, L"rule selection: a wrong type reads as invalid");
}
}

int RunRuleSelectionTextTests()
{
    KswordTests::Suite suite(L"BA rule selection");
    TestInsert(suite);
    TestReplace(suite);
    TestNoFalseMatch(suite);
    TestRejectAndRead(suite);
    suite.report();
    return suite.failures();
}
