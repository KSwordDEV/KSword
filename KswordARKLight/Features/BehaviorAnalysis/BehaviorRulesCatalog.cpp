// 行为规则页的后台数据层实现：读取 / 应用 / 恢复默认 / 导出规则文件，整理规则表条目。
// 不访问窗口；规则校验全部交给正式加载器。草稿里定位条件字符串见 BehaviorRulesPredicateLocator.cpp。

#include "BehaviorRulesCatalog.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/BehaviorPresets.h"
#include "../../../shared/usermode/backend/process/ProcessControls.h"
#include "../../Ui/ExportUtil.h"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string_view>
#include <utility>

namespace Ksword::Features::BehaviorAnalysis::behavior_rules {
namespace {

namespace Rules = Ksword::BehaviorAnalysis::Rules;
using Json = Ksword::Evidence::JsonValue;

// UTF-8 转 UTF-16。调用：Wide(text)；入参为 UTF-8 文本。
std::wstring Wide(const std::string& text)
{
    return ks::r3::process::Utf8ToWide(text);
}

// 读取 JSON 对象里的字符串字段；缺失或不是字符串时返回空。
// 调用：JsonText(object, "key")。
std::string JsonText(const Json& object, std::string_view key)
{
    std::string text; // 字段原值。
    if (const auto* value = object.find(key)) {
        value->tryGetString(text);
    }
    return text;
}

// 把 JSON 值整理成可显示的文字：字符串原样、字符串数组逐行、其它值写成紧凑 JSON。
// 调用：JsonDisplay(object.find("author"))；空指针或 null 返回空。
std::wstring JsonDisplay(const Json* value)
{
    if (!value || value->isNull()) {
        return {};
    }
    std::string text; // 字符串值。
    if (value->tryGetString(text)) {
        return Wide(text);
    }
    if (const auto* array = value->asArray()) {
        std::wstring joined; // 数组逐项换行连接。
        for (const auto& item : *array) {
            const auto part = JsonDisplay(&item);
            if (part.empty()) {
                continue;
            }
            if (!joined.empty()) {
                joined += L"\n";
            }
            joined += part;
        }
        return joined;
    }
    return Wide(Ksword::Evidence::WriteJson(*value));
}

// 许可字段：可能是许可名（如 DRL-1.1），也可能是 {status, files} 对象。
// 调用：LicenseText(source.find("license"))；返回中文说明，没有时返回空。
std::wstring LicenseText(const Json* value)
{
    if (!value || value->isNull()) {
        return {};
    }
    if (!value->asObject()) {
        return JsonDisplay(value);
    }
    const std::string status = JsonText(*value, "status"); // 许可文件查找结果。
    std::wstring text = status == "not-found-in-local-source" ? std::wstring(L"来源仓库中没有找到许可文件") : Wide(status);
    const auto files = JsonDisplay(value->find("files")); // 许可文件列表。
    if (!files.empty()) {
        text += (text.empty() ? L"" : L"\n") + files;
    }
    return text;
}

// 来源 ID 转成界面名称。调用：SourceLabel(sourceId)；空 ID 表示内置规则。
std::wstring SourceLabel(const std::string& id)
{
    if (id.empty()) {
        return L"内置";
    }
    if (id == "ksword-sandbox") {
        return L"KSword 沙箱规则";
    }
    if (id == "sigma") {
        return L"SigmaHQ";
    }
    if (id == "yara-forge") {
        return L"YARA Forge";
    }
    return Wide(id);
}

// 证据级别转成统一术语。调用：EvidenceLabel(behavior.evidence)。
std::wstring EvidenceLabel(const std::string& evidence)
{
    if (evidence == "reported-api-return") {
        return L"API 返回确认";
    }
    if (evidence == "classified-api-observation") {
        return L"调用观察";
    }
    if (evidence == "sandbox-rule-signal") {
        return L"规则信号";
    }
    if (evidence == "api-caller-anomaly") {
        return L"调用方异常";
    }
    return Wide(evidence);
}

// 严重程度 / 置信度转成中文。调用：LevelLabel("high") → “高”。
std::wstring LevelLabel(const std::string& level)
{
    if (level == "critical") {
        return L"严重";
    }
    if (level == "high") {
        return L"高";
    }
    if (level == "medium") {
        return L"中";
    }
    if (level == "low") {
        return L"低";
    }
    if (level == "informational" || level == "info") {
        return L"提示";
    }
    return Wide(level);
}

// 追加一个字段；值为空时不追加。调用：AddField(fields, L"名称", value)。
void AddField(std::vector<Ui::FieldEntry>& fields, const wchar_t* name, const std::wstring& value)
{
    if (value.empty()) {
        return;
    }
    Ui::FieldEntry field; // 一行“名称 / 值”。
    field.name = name;
    field.value = value;
    fields.push_back(std::move(field));
}

// 生成一个字段分组；没有字段时返回空标题的空组，由调用方决定是否加入。
Ui::FieldGroup Group(const wchar_t* title, std::vector<Ui::FieldEntry> fields)
{
    Ui::FieldGroup group; // 详情里的一个分组。
    group.title = title;
    group.fields = std::move(fields);
    return group;
}

// 把分组加入条目；空组不加入。
void PushGroup(RuleEntry& entry, Ui::FieldGroup group)
{
    if (!group.fields.empty()) {
        entry.fields.push_back(std::move(group));
    }
}

// 追加来源规则的署名与许可字段（作者、许可、链接、参考资料），来自来源元数据原值。
void AppendAttribution(std::vector<Ui::FieldEntry>& fields, const Json& source)
{
    AddField(fields, L"作者", JsonDisplay(source.find("author")));
    AddField(fields, L"许可", LicenseText(source.find("license")));
    AddField(fields, L"许可链接", JsonDisplay(source.find("license_url")));
    std::wstring link = JsonDisplay(source.find("url")); // 原规则链接，缺失时用 source_url。
    if (link.empty()) {
        link = JsonDisplay(source.find("source_url"));
    }
    AddField(fields, L"原规则链接", link);
    std::wstring references = JsonDisplay(source.find("reference")); // 参考资料（YARA 单条或 Sigma 列表）。
    if (references.empty()) {
        references = JsonDisplay(source.find("references"));
    }
    AddField(fields, L"参考资料", references);
}

// 规则文件里一条带条件的规则（分类、行为规则、转换后的沙箱规则）转成规则表条目。
// 调用：DefinitionEntry(definition, database, list, category, keyPrefix)。
RuleEntry DefinitionEntry(const Rules::ApiPresetDefinition& definition, const Rules::ApiPresetDatabase& database,
    RuleListKind list, const wchar_t* category, const wchar_t* keyPrefix)
{
    const auto& behavior = definition.description;
    RuleEntry entry;
    entry.key = std::wstring(keyPrefix) + L"/" + Wide(behavior.sourceId + "/" + behavior.ruleId);
    entry.ruleId = behavior.ruleId;
    entry.ids.push_back(behavior.ruleId);
    if (!behavior.sourceRuleId.empty()) {
        entry.ids.push_back(behavior.sourceRuleId);
    }
    entry.list = list;
    entry.editable = true;

    // 名称：产品标题优先，其次原规则标题，最后用说明或规则 ID。
    std::string title = !behavior.titleZh.empty() ? behavior.titleZh : behavior.title;
    if (title.empty()) {
        if (const auto* original = behavior.sourceMetadata.find("originalRule")) {
            title = JsonText(*original, "titleZh");
            if (title.empty()) {
                title = JsonText(*original, "title");
            }
        }
    }
    const std::string& summary = !behavior.summaryZh.empty() ? behavior.summaryZh : behavior.summary;
    entry.name = Wide(!title.empty() ? title : !summary.empty() ? summary : behavior.ruleId);
    entry.category = category;
    entry.source = SourceLabel(behavior.sourceId);
    entry.state = L"已启用";

    // 规则分组：用户判断所需的名称、类别、来源、说明与证据级别。
    std::vector<Ui::FieldEntry> rule;
    AddField(rule, L"名称", entry.name);
    AddField(rule, L"类别", entry.category);
    AddField(rule, L"来源", entry.source);
    if (Wide(summary) != entry.name) {
        AddField(rule, L"说明", Wide(summary)); // 名称已经是说明时不重复显示。
    }
    AddField(rule, L"证据级别", EvidenceLabel(behavior.evidence));
    AddField(rule, L"规则 ID", Wide(behavior.ruleId));
    PushGroup(entry, Group(L"规则", std::move(rule)));

    // 条件分组：完整条件，双击或“编辑条件…”可修改。
    std::vector<Ui::FieldEntry> condition;
    AddField(condition, L"条件", Wide(definition.predicate));
    PushGroup(entry, Group(L"条件", std::move(condition)));

    // 来源与许可：只有导入的来源规则才有。
    if (!behavior.sourceId.empty()) {
        std::vector<Ui::FieldEntry> origin;
        AddField(origin, L"来源", entry.source);
        AddField(origin, L"来源版本", Wide(behavior.sourceVersion));
        AddField(origin, L"原规则 ID", Wide(behavior.sourceRuleId));
        AppendAttribution(origin, behavior.sourceMetadata);
        PushGroup(entry, Group(L"来源与许可", std::move(origin)));
    }

    // 技术信息：规则集版本、散列与适用事件，默认折叠。
    std::vector<Ui::FieldEntry> technical;
    AddField(technical, L"规则集版本", Wide(database.presetSet));
    AddField(technical, L"规则文件 SHA-256", Wide(database.sourceSha256));
    AddField(technical, L"适用事件", Wide(behavior.sourceScope));
    AddField(technical, L"来源文件 SHA-256", Wide(behavior.sourceFileSha256));
    AddField(technical, L"来源位置", JsonDisplay(behavior.sourceMetadata.find("jsonPointer")));
    AddField(technical, L"暂不支持的事件类型", JsonDisplay(behavior.sourceMetadata.find("unsupportedEventTypes")));
    if (!technical.empty()) {
        entry.fields.push_back(Ui::MakeTechnicalFieldGroup(std::move(technical)));
    }
    return entry;
}

// 沙箱原版规则（按原规则文本逐条检查）转成规则表条目；条件不能在此编辑。
RuleEntry SandboxOriginalEntry(const Rules::ApiPresetDatabase& database, const Rules::SandboxBehaviorRulePtr& prepared)
{
    const auto& identity = prepared->identity(); // 原规则身份与分类元数据。
    const auto text = Rules::SandboxOriginalDisplayText(database, identity); // 产品显示文案。
    const auto& source = database.sandboxOriginalSource; // 原文组来源（版本、许可）。
    std::string sourceId = JsonText(source, "sourceId");
    if (sourceId.empty()) {
        sourceId = JsonText(source, "id");
    }
    RuleEntry entry;
    entry.key = L"sandbox-original/" + Wide(identity.id);
    entry.ruleId = identity.id;
    entry.ids.push_back(identity.id);
    entry.lockedReason = L"沙箱原版规则的条件不能在这里修改";
    const std::string& title = !text.titleZh.empty() ? text.titleZh : !text.title.empty() ? text.title : identity.id;
    const std::string& summary = !text.summaryZh.empty() ? text.summaryZh : text.summary;
    const auto diagnostics = prepared->diagnostics(); // 准备阶段发现的不支持条件。
    entry.name = Wide(title);
    entry.category = L"沙箱规则";
    entry.source = SourceLabel(sourceId);
    entry.state = diagnostics.empty() ? L"已启用" : L"部分条件不支持";

    std::vector<Ui::FieldEntry> rule;
    AddField(rule, L"名称", entry.name);
    AddField(rule, L"类别", entry.category);
    AddField(rule, L"来源", entry.source);
    AddField(rule, L"状态", entry.state);
    AddField(rule, L"说明", Wide(summary));
    AddField(rule, L"严重程度", LevelLabel(identity.severity));
    AddField(rule, L"置信度", LevelLabel(identity.confidence));
    std::wstring technique = Wide(identity.mitreTechniqueId); // MITRE ATT&CK 技术编号与名称。
    if (!identity.mitreTechniqueName.empty()) {
        technique += (technique.empty() ? L"" : L" ") + Wide(identity.mitreTechniqueName);
    }
    AddField(rule, L"MITRE ATT&CK", technique);
    AddField(rule, L"规则 ID", Wide(identity.id));
    PushGroup(entry, Group(L"规则", std::move(rule)));

    // 判断范围：正面写出能判断什么，再列出不支持的条件。
    std::vector<Ui::FieldEntry> scope;
    AddField(scope, L"适用范围", L"只根据单个事件判断；规则需要的字段没有采集到时，结果为“未知”。");
    std::wstring unsupported; // 每条不支持的条件一行：条件 + 原因 + 原始码。
    for (const auto& diagnostic : diagnostics) {
        if (!unsupported.empty()) {
            unsupported += L"\n";
        }
        unsupported += Wide(diagnostic.condition);
        if (!diagnostic.detail.empty()) {
            unsupported += L"：" + Wide(diagnostic.detail);
        }
        unsupported += L"（" + Wide(diagnostic.code) + L"）";
    }
    AddField(scope, L"不支持的条件", unsupported);
    PushGroup(entry, Group(L"判断范围", std::move(scope)));

    std::vector<Ui::FieldEntry> origin;
    AddField(origin, L"来源", entry.source);
    AddField(origin, L"来源版本", Wide(JsonText(source, "version")));
    AddField(origin, L"许可", LicenseText(source.find("license")));
    AddField(origin, L"规则文件", Wide(JsonText(source, "rulePath")));
    PushGroup(entry, Group(L"来源与许可", std::move(origin)));

    std::vector<Ui::FieldEntry> technical;
    std::wstring tags; // 原规则标签。
    for (const auto& tag : identity.tags) {
        tags += (tags.empty() ? L"" : L", ") + Wide(tag);
    }
    AddField(technical, L"标签", tags);
    AddField(technical, L"来源文件 SHA-256", Wide(JsonText(source, "fileSha256")));
    AddField(technical, L"来源基线提交", Wide(JsonText(source, "baselineCommit")));
    AddField(technical, L"原始规则", Wide(Ksword::Evidence::WriteJson(prepared->originalRule(), 2)));
    entry.fields.push_back(Ui::MakeTechnicalFieldGroup(std::move(technical)));
    return entry;
}

// 旧格式支持清单里的拒绝原因码转成中文；原始码放在末尾括号里，未知码原样显示。
std::wstring SupportReasons(const Json& entry)
{
    const auto* value = entry.find("reasons");
    const auto* reasons = value ? value->asArray() : nullptr;
    if (!reasons || reasons->empty()) {
        return L"支持清单没有写明原因";
    }
    std::wstring output; // 多条原因按原顺序用分号连接。
    for (const auto& item : *reasons) {
        std::string code; // 单条原因码。
        if (!item.tryGetString(code)) {
            continue;
        }
        if (!output.empty()) {
            output += L"；";
        }
        std::wstring text; // 中文解释。
        if (code == "no-supported-event-source") {
            text = L"需要的事件来源尚未接入";
        } else if (code == "source-missing-event-type") {
            text = L"来源规则没有声明事件类型";
        } else if (code == "no-definite-match-in-current-api-domain") {
            text = L"现有 API 数据无法判断是否匹配";
        } else if (code == "target-expression-budget") {
            text = L"转换后的条件过长";
        } else if (code.starts_with("unsupported-condition:")) {
            text = L"条件写法不支持";
        } else if (code.starts_with("invalid-condition:")) {
            text = L"来源条件格式有误";
        } else if (code.starts_with("unmapped-source-field:")) {
            text = L"来源字段还没有对应的事件字段";
        } else if (code.starts_with("unsupported-pattern:")) {
            text = L"匹配模式不支持";
        }
        output += text.empty() ? Wide(code) : text + L"（" + Wide(code) + L"）";
    }
    return output.empty() ? std::wstring(L"支持清单的原因格式有误，请查看技术信息") : output;
}

// 旧格式规则文件：读取 sandbox-rule-support.json，把未支持的来源规则列入规则表。
// 调用：AppendSupportCatalog(result, database, path)；path 为空时在规则文件所在目录及上级查找。
// 返回：一行说明（未支持条数或没能读取的原因）。
std::wstring AppendSupportCatalog(RuleCatalog& result, const Rules::ApiPresetDatabase& database, std::filesystem::path path)
{
    result.usesSupportCatalog = true;
    if (path.empty()) {
        auto directory = std::filesystem::path(result.path).parent_path(); // 从 profiles 向上最多找 6 层。
        for (unsigned level = 0; level < 6 && !directory.empty() && path.empty(); ++level) {
            std::error_code error; // 探测失败不影响规则文件本身的读取结果。
            const auto candidate = directory / L"sandbox-rule-support.json";
            if (std::filesystem::is_regular_file(candidate, error)) {
                path = candidate;
                break;
            }
            const auto parent = directory.parent_path();
            if (parent == directory) {
                break;
            }
            directory = parent;
        }
    }
    std::string bytes; // 支持清单原字节。
    if (path.empty() || !ReadRuleBytes(path.wstring(), 8 * 1024 * 1024, bytes)) {
        return L"没有找到支持清单，未支持的规则数量未知";
    }
    const auto parsed = Ksword::Evidence::ParseJson(bytes); // 只读支持清单，不执行其中的条件。
    const auto* rulesValue = parsed.ok() ? parsed.value.find("rules") : nullptr;
    const auto* entries = rulesValue ? rulesValue->asArray() : nullptr;
    const auto sourceId = JsonText(parsed.value, "sourceId");
    const auto sourceVersion = JsonText(parsed.value, "sourceVersion");
    const auto sourceHash = JsonText(parsed.value, "sourceFileSha256");
    const bool matched = !database.sandboxRules.empty() &&
        std::all_of(database.sandboxRules.begin(), database.sandboxRules.end(), [&](const auto& rule) {
            return rule.description.sourceId == sourceId && rule.description.sourceVersion == sourceVersion &&
                rule.description.sourceFileSha256 == sourceHash;
        });
    if (!entries || entries->size() > 4096 || !matched) {
        return L"支持清单与当前规则文件的来源版本不一致，没有列出未支持的规则";
    }
    std::size_t unsupported = 0; // 清单逐项声明为 unsupported 的条数。
    for (const auto& item : *entries) {
        if (JsonText(item, "status") != "unsupported") {
            continue;
        }
        const auto id = JsonText(item, "sourceRuleId");
        RuleEntry entry;
        entry.key = Wide(sourceId + "/unsupported/" + id);
        entry.ruleId = id;
        entry.ids.push_back(id);
        entry.lockedReason = L"未支持的规则不会被检查，没有可修改的条件";
        entry.name = Wide(id);
        entry.category = L"沙箱规则";
        entry.source = SourceLabel(sourceId);
        entry.state = L"未支持";
        std::vector<Ui::FieldEntry> rule;
        AddField(rule, L"名称", entry.name);
        AddField(rule, L"来源", entry.source);
        AddField(rule, L"状态", entry.state);
        AddField(rule, L"原因", SupportReasons(item));
        PushGroup(entry, Group(L"规则", std::move(rule)));
        std::vector<Ui::FieldEntry> technical;
        AddField(technical, L"原始条目", Wide(Ksword::Evidence::WriteJson(item, 2)));
        entry.fields.push_back(Ui::MakeTechnicalFieldGroup(std::move(technical)));
        result.entries.push_back(std::move(entry));
        ++unsupported;
    }
    return L"未支持 " + std::to_wstring(unsupported) + L" 条";
}

// 读取同目录的来源规则包（Sigma / YARA），整理成只读条目并附上作者与许可。
// 调用：AppendSourceRules(result, profilePath)；读取失败只写说明，不影响规则文件本身。
void AppendSourceRules(RuleCatalog& result, const std::filesystem::path& profile)
{
    result.sourceLoaded = true;
    const auto path = profile.parent_path() / L"behavior_analysis_source_rules.json";
    std::error_code existsError; // 探测失败按“没有来源规则包”处理。
    if (!std::filesystem::is_regular_file(path, existsError)) {
        result.sourceNote = L"没有来源规则包";
        return;
    }
    std::shared_ptr<const Rules::SourceRuleDatabase> database; // 与监控相同的正式加载入口。
    try {
        database = Rules::LoadSourceRuleDatabase(path, {}, true);
    } catch (...) {
        database.reset();
    }
    if (!database || !database->error.empty()) {
        result.sourceNote = L"来源规则包读取失败";
        if (database) {
            result.sourceNote += L"（" + Wide(database->error) + L"）";
        }
        return;
    }
    for (const auto& rule : database->rules) {
        const std::string sourceId = JsonText(rule.source, "id");        // sigma / yara-forge。
        const std::string sourceRuleId = JsonText(rule.source, "ruleId"); // 上游规则 ID。
        RuleEntry entry;
        entry.key = L"source/" + Wide(rule.ruleId);
        entry.ruleId = rule.ruleId;
        entry.ids.push_back(rule.ruleId);
        if (!sourceRuleId.empty()) {
            entry.ids.push_back(sourceRuleId);
        }
        entry.lockedReason = L"来源规则包是只读的，不能在这里修改";
        const std::string& title = !rule.titleZh.empty() ? rule.titleZh : !rule.title.empty() ? rule.title : rule.ruleId;
        const std::string& summary = !rule.summaryZh.empty() ? rule.summaryZh : rule.summary;
        entry.name = Wide(title);
        entry.category = rule.kind == "sigma" ? std::wstring(L"Sigma 规则") :
            rule.kind == "yara-bytes" ? std::wstring(L"YARA 规则") : Wide(rule.kind);
        entry.source = SourceLabel(sourceId);
        entry.state = L"已启用";

        std::vector<Ui::FieldEntry> fields;
        AddField(fields, L"名称", entry.name);
        AddField(fields, L"类别", entry.category);
        AddField(fields, L"来源", entry.source);
        AddField(fields, L"说明", Wide(summary));
        AddField(fields, L"规则 ID", Wide(rule.ruleId));
        PushGroup(entry, Group(L"规则", std::move(fields)));

        // 来源与许可：原作者署名、许可与原规则链接，直接取自来源元数据。
        std::vector<Ui::FieldEntry> origin;
        AddField(origin, L"来源", entry.source);
        AddField(origin, L"来源版本", Wide(JsonText(rule.source, "version")));
        AddField(origin, L"原规则 ID", Wide(sourceRuleId));
        AddField(origin, L"原标题", Wide(JsonText(rule.source, "originalTitle")));
        AppendAttribution(origin, rule.source);
        PushGroup(entry, Group(L"来源与许可", std::move(origin)));

        std::vector<Ui::FieldEntry> technical;
        std::wstring declared; // Sigma 规则声明使用的字段。
        for (const auto& field : rule.fields) {
            declared += (declared.empty() ? L"" : L", ") + Wide(field);
        }
        AddField(technical, L"使用的字段", declared);
        AddField(technical, L"来源文件", Wide(JsonText(rule.source, "path")));
        AddField(technical, L"来源文件 SHA-256", Wide(JsonText(rule.source, "fileSha256")));
        AddField(technical, L"规则包 SHA-256", Wide(database->sourceSha256));
        if (!technical.empty()) {
            entry.fields.push_back(Ui::MakeTechnicalFieldGroup(std::move(technical)));
        }
        result.sourceEntries.push_back(std::move(entry));
    }
    result.sourceNote = L"来源规则 " + std::to_wstring(database->rules.size()) + L" 条";
    if (database->unsupported != 0) {
        result.sourceNote += L"（另有 " + std::to_wstring(database->unsupported) + L" 条暂不支持）";
    }
}

// 新建并写入一个文件（已存在则失败）；失败时删除写了一半的文件。
// 调用：WriteNewFile(path, bytes, failure)；成功返回 true，失败返回 false 且 failure 为系统错误码。
bool WriteNewFile(const std::wstring& path, const std::string& bytes, DWORD& failure)
{
    failure = ERROR_SUCCESS;
    const HANDLE file = ::CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        failure = ::GetLastError();
        return false;
    }
    DWORD written = 0; // 实际写入字节数。
    const bool saved = ::WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) &&
        written == bytes.size() && ::FlushFileBuffers(file);
    if (!saved) {
        failure = ::GetLastError();
        if (failure == ERROR_SUCCESS) {
            failure = ERROR_WRITE_FAULT;
        }
    }
    if (!::CloseHandle(file) && failure == ERROR_SUCCESS) {
        failure = ::GetLastError();
    }
    if (failure != ERROR_SUCCESS) {
        ::DeleteFileW(path.c_str());
        return false;
    }
    return true;
}

} // namespace

std::wstring DefaultRulesPath(const std::wstring& profilePath)
{
    std::filesystem::path path(profilePath); // 规则文件路径，替换文件名得到默认副本路径。
    path.replace_filename(L"behavior_analysis_api_rules.default.json");
    return path.wstring();
}

bool ReadRuleBytes(const std::wstring& path, std::size_t limit, std::string& bytes)
{
    bytes.clear();
    std::ifstream input(std::filesystem::path(path), std::ios::binary); // 二进制读取，不改变原内容。
    if (!input) {
        return false;
    }
    bytes.assign(limit + 1, '\0');
    input.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    if (input.bad() || !input.eof() || static_cast<std::size_t>(input.gcount()) > limit) {
        bytes.clear(); // 超限或读取不完整都不能当成完整文件。
        return false;
    }
    bytes.resize(static_cast<std::size_t>(input.gcount()));
    return true;
}

bool DraftUtf8(const std::wstring& text, std::string& bytes)
{
    if (text.empty() || text.size() > kProfileBytes) {
        return false;
    }
    const int length = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
        nullptr, 0, nullptr, nullptr); // 编码后字节数，上限与正式加载器一致。
    if (length <= 0 || static_cast<std::size_t>(length) > kProfileBytes) {
        return false;
    }
    bytes.resize(static_cast<std::size_t>(length));
    return ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
        bytes.data(), length, nullptr, nullptr) == length;
}

RuleCatalog LoadRuleCatalog(const std::wstring& path, const std::wstring& supportPath, bool includeSourceRules)
{
    RuleCatalog result;
    result.path = path;
    std::error_code defaultError; // 默认副本探测失败按“不存在”处理。
    result.defaultExists = std::filesystem::is_regular_file(DefaultRulesPath(path), defaultError);
    if (includeSourceRules) {
        AppendSourceRules(result, std::filesystem::path(path)); // 来源规则包与规则文件相互独立。
    }

    // 读取规则文件；分清“不存在 / 太大 / 读不到 / 内容有误”四种失败。
    std::error_code existsError;
    result.fileExists = std::filesystem::exists(std::filesystem::path(path), existsError);
    if (!result.fileExists) {
        result.loadProblem = L"找不到规则文件";
        result.loadAdvice = L"文件可能被移动或删除。可以选择一份规则文件，应用后会写回这个位置。";
        return result;
    }
    if (!ReadRuleBytes(path, kProfileBytes, result.bytes)) {
        std::error_code sizeError;
        const auto size = std::filesystem::file_size(std::filesystem::path(path), sizeError);
        if (!sizeError && size > kProfileBytes) {
            result.loadProblem = L"规则文件超过 4 MiB 上限";
            result.loadAdvice = L"可以选择另一份规则文件，或恢复默认规则。";
        } else {
            result.loadProblem = L"规则文件无法读取";
            result.loadAdvice = L"文件可能被其它程序占用或没有读取权限，关闭占用的程序后重新读取。";
        }
        return result;
    }
    const auto database = Rules::ParseApiPresetDatabase(result.bytes); // 规则表、草稿与覆盖基准来自同一次读取。
    result.captured = true;
    result.draft = Wide(result.bytes);
    if (!database.error.empty()) {
        result.parseError = true;
        result.loadProblem = L"规则文件内容有误";
        result.loadAdvice = L"可以在“更多 → 查看原文”中修改后应用，或恢复默认规则（" + Wide(database.error) + L"）";
        return result;
    }
    result.valid = true;

    // 规则文件里的四类带条件规则，条件可以在此编辑。
    for (const auto& definition : database.profiles[0]) {
        result.entries.push_back(DefinitionEntry(definition, database, RuleListKind::ProfileGrouped, L"API 分类（汇总）", L"grouped"));
    }
    for (const auto& definition : database.profiles[1]) {
        result.entries.push_back(DefinitionEntry(definition, database, RuleListKind::ProfileByCategory, L"API 分类（细分）", L"by-category"));
    }
    for (const auto& definition : database.behaviorRules) {
        result.entries.push_back(DefinitionEntry(definition, database, RuleListKind::BehaviorRules, L"行为规则", L"behavior"));
    }
    for (const auto& definition : database.sandboxRules) {
        result.entries.push_back(DefinitionEntry(definition, database, RuleListKind::SandboxRules, L"沙箱规则（API）", L"sandbox"));
    }

    // 沙箱原版规则（新格式）或旧格式的支持清单。
    std::wstring sandboxNote; // 摘要里关于沙箱规则的一段。
    if (database.sandboxOriginalRules) {
        for (const auto& prepared : *database.sandboxOriginalRules) {
            result.entries.push_back(SandboxOriginalEntry(database, prepared));
        }
        sandboxNote = L"沙箱原版规则 " + std::to_wstring(database.sandboxOriginalRules->size()) + L" 条";
    } else {
        sandboxNote = AppendSupportCatalog(result, database, std::filesystem::path(supportPath));
    }
    result.summary = L"版本 " + Wide(database.presetSet) + L" · 共 " + std::to_wstring(result.entries.size()) + L" 条";
    if (!sandboxNote.empty()) {
        result.summary += L" · " + sandboxNote;
    }
    return result;
}

RuleCatalog ApplyRuleDraft(const ApplyRequest& request)
{
    RuleCatalog result; // 默认是失败结果：不发布规则表、不替换草稿。
    result.operation = request.restoring ? RuleCatalog::Operation::Restore : RuleCatalog::Operation::Apply;
    result.failed = true;
    {
        // 先用正式加载器校验；校验失败不创建任何文件。
        const auto database = Rules::ParseApiPresetDatabase(request.bytes);
        if (!database.error.empty()) {
            result.message = request.restoring ?
                L"出厂默认规则文件有误，规则文件没有修改（" + Wide(database.error) + L"）" :
                L"草稿有错误，规则文件没有修改。请在原文中修改后再应用（" + Wide(database.error) + L"）";
            return result;
        }
    }
    // 规则文件夹被删除时先建好；失败由后面的创建文件报告。
    const std::filesystem::path target(request.path);
    std::error_code directoryError;
    std::filesystem::create_directories(target.parent_path(), directoryError);

    // 同目录临时文件：写完、刷盘、读回核对后再原子替换。
    const std::wstring pending = request.path + L".light-rules-pending";
    DWORD failure = ERROR_SUCCESS; // 写临时文件的系统错误码。
    if (!WriteNewFile(pending, request.bytes, failure)) {
        result.message = failure == ERROR_FILE_EXISTS ?
            L"规则文件夹里有上次没有清理的临时文件，删除后重试：" + pending :
            L"无法在规则文件夹中写入临时文件，规则文件没有修改（错误 " + std::to_wstring(failure) + L"）";
        return result;
    }
    struct PendingCleanup {
        const std::wstring& path; // 本次创建的临时文件；替换成功后它已不存在，删除失败无影响。
        ~PendingCleanup() { ::DeleteFileW(path.c_str()); }
    } cleanup{pending};

    std::string staged; // 读回的临时文件内容。
    if (!ReadRuleBytes(pending, kProfileBytes, staged) || staged != request.bytes) {
        result.message = L"临时文件与草稿不一致，规则文件没有修改，请重试。";
        return result;
    }
    // 外部修改检查：文件必须仍是最近读到的样子（或仍不存在）。
    bool unchanged = false; // 规则文件自最近一次读取后没有被其它程序改动。
    if (request.baselineExists) {
        std::string current; // 此刻的规则文件内容。
        unchanged = ReadRuleBytes(request.path, kProfileBytes, current) && current == request.baseline;
    } else {
        std::error_code existsError;
        unchanged = !std::filesystem::exists(target, existsError) && !existsError;
    }
    if (!unchanged) {
        result.message = L"规则文件已被其它程序修改，没有覆盖。请重新读取后再应用；草稿已保留。";
        return result;
    }
    // 第一次覆盖前，出厂默认副本不存在时把原文件另存为默认副本（与主程序一致）。
    if (!request.restoring && request.baselineExists && !request.defaultPath.empty()) {
        std::error_code defaultError;
        if (!std::filesystem::exists(std::filesystem::path(request.defaultPath), defaultError) && !defaultError) {
            DWORD backupFailure = ERROR_SUCCESS; // 写默认副本的系统错误码。
            if (!WriteNewFile(request.defaultPath, request.baseline, backupFailure)) {
                result.message = L"无法保存出厂默认副本，规则文件没有修改（错误 " + std::to_wstring(backupFailure) + L"）";
                return result;
            }
        }
    }
    if (!::MoveFileExW(pending.c_str(), request.path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        result.message = L"保存规则失败，规则文件没有修改（错误 " + std::to_wstring(::GetLastError()) + L"）";
        return result;
    }

    // 已替换：重新读取规则文件（不重读来源规则包，页面沿用上一次结果）。
    RuleCatalog loaded;
    try {
        loaded = LoadRuleCatalog(request.path, request.supportPath, false);
    } catch (...) {
        loaded = RuleCatalog{};
        loaded.path = request.path;
        loaded.fileExists = true;
        loaded.loadProblem = L"规则文件无法读取";
        loaded.loadAdvice = L"请点“重新读取”。";
    }
    loaded.operation = result.operation;
    loaded.applied = true;
    loaded.failed = !loaded.valid;
    if (loaded.valid) {
        loaded.message = request.restoring ? L"已恢复默认规则，之后开始的监控会使用默认规则。" :
            L"规则已应用，之后开始的监控会使用新规则。";
    } else {
        loaded.message = L"规则已写入，但重新读取失败，请点“重新读取”。";
    }
    return loaded;
}

RuleCatalog RestoreDefaultRules(ApplyRequest request)
{
    request.restoring = true;
    if (!ReadRuleBytes(request.defaultPath, kProfileBytes, request.bytes)) {
        RuleCatalog result;
        result.operation = RuleCatalog::Operation::Restore;
        result.failed = true;
        result.message = L"找不到或无法读取出厂默认规则，规则文件没有修改：" + request.defaultPath;
        return result;
    }
    return ApplyRuleDraft(request);
}

RuleCatalog ExportRuleBytes(const std::wstring& sourcePath, std::string bytes, const std::wstring& destination, bool draft)
{
    RuleCatalog result;
    result.operation = RuleCatalog::Operation::Export;
    result.failed = true;
    if (!sourcePath.empty() && !ReadRuleBytes(sourcePath, kProfileBytes, bytes)) {
        result.message = L"规则文件读取失败，没有导出。";
        return result;
    }
    Ui::TextExportDestination selected; // 共享导出器的目标路径（写原字节，不加 BOM）。
    if (destination.size() >= selected.path.size()) {
        result.message = L"所选路径太长，请换一个较短的路径。";
        return result;
    }
    std::copy(destination.begin(), destination.end(), selected.path.begin());
    std::wstring failure; // 导出失败的原因。
    const std::vector<std::uint8_t> payload(bytes.begin(), bytes.end());
    if (Ui::WriteBinaryToDestination(selected, payload, L"", L"", &failure, L"json") != Ui::SaveTextFileResult::Saved) {
        result.message = L"导出失败：" + failure;
        return result;
    }
    result.failed = false;
    result.message = std::wstring(draft ? L"已导出未应用的草稿：" : L"已导出当前规则：") + destination;
    return result;
}

// FindRulePredicate 的实现在 BehaviorRulesPredicateLocator.cpp。

} // namespace Ksword::Features::BehaviorAnalysis::behavior_rules
