#include "StixExport.h"

#include <array>
#include <cstdio>
#include <string_view>
#include <utility>

namespace Ksword::Evidence::Stix
{
namespace
{
    constexpr std::uint64_t kUnixEpoch = 116444736000000000ull; // FILETIME 与 1970 年的差。

    // IsoTime：FILETIME 转 RFC 3339 文本（UTC，毫秒）；早于 1970 年或为 0 时返回空串。
    std::string IsoTime(std::uint64_t filetime)
    {
        if (filetime < kUnixEpoch)
        {
            return {};
        }
        const auto milliseconds = (filetime - kUnixEpoch) / 10000; // 从 1970 年起的毫秒数。
        const auto seconds = milliseconds / 1000;
        // 由天数推算年月日，按公历规则，以 3 月为一年的开头处理闰日。
        const auto days = static_cast<std::int64_t>(seconds / 86400) + 719468; // 从公元 0 年 3 月 1 日起的天数。
        const auto era = days / 146097;                                        // 400 年周期。
        const auto dayOfEra = days - era * 146097;
        const auto yearOfEra = (dayOfEra - dayOfEra / 1460 + dayOfEra / 36524 - dayOfEra / 146096) / 365;
        const auto dayOfYear = dayOfEra - (365 * yearOfEra + yearOfEra / 4 - yearOfEra / 100);
        const auto shifted = (5 * dayOfYear + 2) / 153; // 从 3 月起的月份序号。
        const auto day = dayOfYear - (153 * shifted + 2) / 5 + 1;
        const auto month = shifted < 10 ? shifted + 3 : shifted - 9;
        const auto year = yearOfEra + era * 400 + (month <= 2 ? 1 : 0);
        std::array<char, 40> text{}; // 输出。
        std::snprintf(text.data(), text.size(), "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", static_cast<int>(year), static_cast<int>(month),
            static_cast<int>(day), static_cast<int>(seconds / 3600 % 24), static_cast<int>(seconds / 60 % 60), static_cast<int>(seconds % 60),
            static_cast<int>(milliseconds % 1000));
        return text.data();
    }

    // Quote：匹配式里的字符串字面量：反斜杠与单引号要转义。
    std::string Quote(std::string_view text)
    {
        std::string out = "'"; // 输出。
        for (const char c : text)
        {
            if (c == '\\' || c == '\'')
            {
                out += '\\';
            }
            out += c;
        }
        return out + '\'';
    }

    // FullRegistryKey：根键缩写换成全名，其它平台按全名匹配。
    std::string FullRegistryKey(const std::string& key)
    {
        constexpr std::array<std::pair<std::string_view, std::string_view>, 5> roots{{{"HKLM", "HKEY_LOCAL_MACHINE"}, {"HKCU", "HKEY_CURRENT_USER"},
            {"HKU", "HKEY_USERS"}, {"HKCR", "HKEY_CLASSES_ROOT"}, {"HKCC", "HKEY_CURRENT_CONFIG"}}}; // 缩写与全名。
        const auto root = std::string_view(key).substr(0, key.find('\\')); // 根键。
        for (const auto& [shortName, fullName] : roots)
        {
            if (root == shortName)
            {
                return std::string(fullName) + key.substr(root.size());
            }
        }
        return key;
    }

    // KindKey：CSV 与 JSON 里使用的种类键。
    std::string_view KindKey(IndicatorKind kind)
    {
        constexpr std::array<std::string_view, 7> keys{"ipv4", "ipv6", "domain", "url", "file", "registry", "mutex"}; // 与枚举顺序一致。
        return keys[static_cast<std::size_t>(kind)];
    }

    // CsvCell：一个单元格，按 RFC 4180 加引号。
    std::string CsvCell(std::string text)
    {
        if (!text.empty() && std::string_view("=+-@\t\r").find(text.front()) != std::string_view::npos)
        {
            text.insert(text.begin(), '\'');
        }
        if (text.find_first_of(",\"\r\n") == text.npos)
        {
            return text;
        }
        std::string out = "\""; // 输出。
        for (const char c : text)
        {
            out += c == '"' ? "\"\"" : std::string(1, c);
        }
        return out + '"';
    }
}

std::string StixPattern(const Indicator& indicator)
{
    switch (indicator.kind)
    {
    case IndicatorKind::Ipv4: return "[ipv4-addr:value = " + Quote(indicator.value) + ']';
    case IndicatorKind::Ipv6: return "[ipv6-addr:value = " + Quote(indicator.value) + ']';
    case IndicatorKind::Domain: return "[domain-name:value = " + Quote(indicator.value) + ']';
    case IndicatorKind::Url: return "[url:value = " + Quote(indicator.value) + ']';
    case IndicatorKind::Mutex: return "[mutex:name = " + Quote(indicator.value) + ']';
    case IndicatorKind::Registry:
        return "[windows-registry-key:key = " + Quote(FullRegistryKey(indicator.value)) + (indicator.valueName.empty() ? std::string()
            : " AND windows-registry-key:values[*].name = " + Quote(indicator.valueName)) + ']';
    case IndicatorKind::File:
    {
        // 任何一种哈希相符即可命中；没有哈希时不生成，只凭路径容易误报。
        std::string text; // 条件。
        for (const auto& [name, value] : {std::pair<const char*, const std::string&>{"file:hashes.'SHA-256' = ", indicator.sha256},
            {"file:hashes.'SHA-1' = ", indicator.sha1}, {"file:hashes.MD5 = ", indicator.md5}})
        {
            if (!value.empty())
            {
                text += (text.empty() ? "" : " OR ") + std::string(name) + Quote(value);
            }
        }
        return text.empty() ? std::string() : '[' + text + ']';
    }
    }
    return {};
}

JsonValue BuildStixBundle(const BundleInput& input)
{
    using V = JsonValue;
    const auto created = IsoTime(input.created); // 全部对象使用同一生成时间。
    const auto text = [](const std::string& value) { return V::makeString(value); };
    const auto newId = [&input](const char* type) { return std::string(type) + "--" + input.newUuid(); }; // 对象编号。
    JsonArray objects;   // 全部对象。
    JsonArray references; // 报告引用的对象编号。
    // 1) 来源身份。
    const auto identity = newId("identity"); // 生成者编号。
    objects.push_back(V::makeObject({{"type", text("identity")}, {"spec_version", text("2.1")}, {"id", text(identity)}, {"created", text(created)},
        {"modified", text(created)}, {"name", text("KSword")}, {"identity_class", text("system")}}));
    // 2) 每条 IOC 一个 indicator。
    for (const auto& item : input.indicators)
    {
        const auto pattern = StixPattern(item); // 匹配式。
        if (pattern.empty())
        {
            continue;
        }
        const auto id = newId("indicator"); // 编号。
        const auto first = IsoTime(item.first); // 首次出现时间。
        JsonObject fields{{"type", text("indicator")}, {"spec_version", text("2.1")}, {"id", text(id)}, {"created_by_ref", text(identity)},
            {"created", text(created)}, {"modified", text(created)}, {"name", text(item.kind == IndicatorKind::File && !item.sha256.empty() ? item.sha256 : item.value)}};
        const auto description = item.kind == IndicatorKind::File && !item.value.empty() ? item.value + (item.note.empty() ? "" : " (" + item.note + ')') : item.note; // 说明。
        if (!description.empty())
        {
            fields.emplace_back("description", text(description));
        }
        fields.emplace_back("indicator_types", V::makeArray({text(input.malicious ? "malicious-activity" : "anomalous-activity")}));
        fields.emplace_back("pattern", text(pattern));
        fields.emplace_back("pattern_type", text("stix"));
        fields.emplace_back("valid_from", text(first.empty() ? created : first));
        objects.push_back(V::makeObject(std::move(fields)));
        references.push_back(text(id));
    }
    // 3) 每项技术一个 attack-pattern。
    for (const auto& item : input.techniques)
    {
        const auto id = newId("attack-pattern"); // 编号。
        auto path = item.id; // 官网地址里子技术用斜杠分隔。
        if (const auto dot = path.find('.'); dot != path.npos)
        {
            path[dot] = '/';
        }
        objects.push_back(V::makeObject({{"type", text("attack-pattern")}, {"spec_version", text("2.1")}, {"id", text(id)}, {"created_by_ref", text(identity)},
            {"created", text(created)}, {"modified", text(created)}, {"name", text(item.name)}, {"external_references", V::makeArray({V::makeObject(
                {{"source_name", text("mitre-attack")}, {"url", text("https://attack.mitre.org/techniques/" + path)}, {"external_id", text(item.id)}})})}}));
        references.push_back(text(id));
    }
    // 4) 报告；规范要求至少引用一个对象，没有内容时不生成。
    if (!references.empty())
    {
        objects.push_back(V::makeObject({{"type", text("report")}, {"spec_version", text("2.1")}, {"id", text(newId("report"))}, {"created_by_ref", text(identity)},
            {"created", text(created)}, {"modified", text(created)}, {"name", text(input.title.empty() ? "KSword behavior report" : input.title)},
            {"report_types", V::makeArray({text("indicator")})}, {"published", text(created)}, {"object_refs", V::makeArray(std::move(references))}}));
    }
    return V::makeObject({{"type", text("bundle")}, {"id", text(newId("bundle"))}, {"objects", V::makeArray(std::move(objects))}});
}

std::string BuildIndicatorCsv(const std::vector<Indicator>& indicators)
{
    std::string out = "\xEF\xBB\xBFtype,value,value_name,md5,sha1,sha256,first_seen_utc,note\r\n"; // 表头，BOM 让表格软件按 UTF-8 打开。
    for (const auto& item : indicators)
    {
        out += std::string(KindKey(item.kind)) + ',' + CsvCell(item.value) + ',' + CsvCell(item.valueName) + ',' + CsvCell(item.md5) + ',' + CsvCell(item.sha1) + ',' +
            CsvCell(item.sha256) + ',' + IsoTime(item.first) + ',' + CsvCell(item.note) + "\r\n";
    }
    return out;
}
}
