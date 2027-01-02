#include "../Framework.h"
#include "ApiBehaviorRulesCatalog.h"
#include "BehaviorRuleText.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/BehaviorPresets.h"
#include "../Internationalization/LanguageManager.h"

#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QSaveFile>
#include <QStringDecoder>
#include <QStringEncoder>

#include <algorithm>

namespace ks::behavior_analysis::rules_catalog
{
namespace
{
    namespace rules = Ksword::BehaviorAnalysis::Rules;
    namespace json = Ksword::Evidence;
    using ks::i18n::sourceText;

    // Wide：把后端 UTF-8 文本转换为 QString；不把规则描述当作翻译键。
    QString Wide(std::string_view value)
    {
        return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size()));
    }

    // Text：读取 JSON 对象的字符串成员；缺失或类型不符时返回空字符串，不补造值。
    QString Text(const json::JsonValue& object, std::string_view key)
    {
        std::string value; // 成员的 UTF-8 原值。
        const auto* field = object.find(key); // 只读查找。
        return field && field->tryGetString(value) ? Wide(value) : QString();
    }

    // IsChinese：当前界面语言是否为简体中文；只在 UI 线程调用。
    bool IsChinese()
    {
        return ks::i18n::LanguageManager::instance().currentLanguageId()
            .compare(QStringLiteral("zh-CN"), Qt::CaseInsensitive) == 0;
    }

    // StringPositions：在已通过正式加载器校验的 JSON 原文中，记录每个字符串值所在的位置。
    // 只用来把条件草稿替换回原文的对应字符串，不解释条件，也不生成另一份配置。
    class StringPositions
    {
    public:
        // 借用已校验原文，构造时一次完成索引。
        explicit StringPositions(const QString& text) : m_text(text)
        {
            value(QString());
        }
        QHash<QString, Span> strings; // JSON 指针 → 字符串位置。
    private:
        // 跳过结构空白。
        void whitespace()
        {
            while (m_at < m_text.size() && m_text[m_at].isSpace())
            {
                ++m_at;
            }
        }
        // 读取一个完整字符串的位置；反斜杠只影响扫描位置。
        Span string()
        {
            const auto begin = m_at++; // 首引号位置。
            while (m_at < m_text.size())
            {
                const auto ch = m_text[m_at++]; // 当前字符。
                if (ch == QLatin1Char('\\') && m_at < m_text.size())
                {
                    ++m_at;
                }
                else if (ch == QLatin1Char('"'))
                {
                    break;
                }
            }
            return {begin, m_at - begin};
        }
        // 递归跟随对象和数组；输入已经过严格解析与深度限制。
        void value(const QString& path)
        {
            whitespace();
            if (m_at >= m_text.size())
            {
                return;
            }
            const auto ch = m_text[m_at]; // 当前值的首字符。
            if (ch == QLatin1Char('"'))
            {
                strings.insert(path, string());
                return;
            }
            if (ch == QLatin1Char('{') || ch == QLatin1Char('['))
            {
                const bool object = ch == QLatin1Char('{'); // 子路径来自键名还是序号。
                const auto close = object ? QLatin1Char('}') : QLatin1Char(']'); // 结束符。
                ++m_at;
                whitespace();
                int index = 0; // 数组元素序号。
                while (m_at < m_text.size() && m_text[m_at] != close)
                {
                    QString key = QString::number(index++); // 数组按原顺序编号。
                    if (object)
                    {
                        // 键名交给共享 JSON 解析器解码转义，再按 JSON 指针规则转义 ~ 和 /。
                        const auto token = string(); // 键名位置。
                        const auto bytes = m_text.mid(token.begin, token.length).toUtf8(); // 键名原文。
                        const auto parsed = json::ParseJson({bytes.constData(), static_cast<std::size_t>(bytes.size())});
                        std::string decoded; // 解码后的键名。
                        parsed.value.tryGetString(decoded);
                        key = Wide(decoded).replace(QStringLiteral("~"), QStringLiteral("~0"))
                            .replace(QStringLiteral("/"), QStringLiteral("~1"));
                        whitespace();
                        ++m_at; // 已校验的冒号。
                    }
                    value(path + QLatin1Char('/') + key);
                    whitespace();
                    if (m_at < m_text.size() && m_text[m_at] == QLatin1Char(','))
                    {
                        ++m_at;
                        whitespace();
                    }
                }
                ++m_at;
                return;
            }
            // 数字、布尔和 null 不是条件，只跳过。
            while (m_at < m_text.size() && !m_text[m_at].isSpace() &&
                m_text[m_at] != QLatin1Char(',') && m_text[m_at] != QLatin1Char('}') &&
                m_text[m_at] != QLatin1Char(']'))
            {
                ++m_at;
            }
        }
        const QString& m_text; // 借用的校验快照。
        qsizetype m_at = 0; // 扫描位置。
    };

    // Read：有界读取严格 UTF-8 文件；原字节用于身份核对与防覆盖。
    Result Read(const QString& path, qsizetype limit = ProfileBytes)
    {
        Result result; // 失败也返回存在状态。
        result.exists = QFileInfo::exists(path);
        QFile file(path); // 本次读取的文件。
        if (!file.open(QIODevice::ReadOnly))
        {
            result.error = result.exists ? file.errorString() : QStringLiteral("rules-profile-unavailable");
            return result;
        }
        result.bytes = file.read(limit + 1);
        if (file.error() != QFileDevice::NoError || result.bytes.size() > limit)
        {
            result.error = file.error() != QFileDevice::NoError ? file.errorString() : QStringLiteral("rules-profile-too-large");
            return result;
        }
        // 拒绝非法 UTF-8，保留原 BOM 字符。
        QStringDecoder decoder(QStringDecoder::Utf8,
            QStringConverter::Flag::Stateless | QStringConverter::Flag::ConvertInitialBom);
        result.text = decoder.decode(result.bytes);
        if (decoder.hasError())
        {
            result.error = QStringLiteral("rules-profile-invalid-utf8");
        }
        result.readable = result.error.isEmpty();
        return result;
    }

    // AppendDefinitions：把一组配置规则加入目录；条件位置来自原文索引。
    void AppendDefinitions(Result& result, const StringPositions& positions,
        const std::vector<rules::ApiPresetDefinition>& definitions, const QString& path, const QString& group)
    {
        int index = 0; // 组内原顺序。
        for (const auto& definition : definitions)
        {
            const auto& description = definition.description; // 加载器已准备成功的规则说明。
            RuleRow row; // 目录、条件草稿和详情共用的值。
            row.key = path + QLatin1Char('/') + QString::number(index++);
            row.jsonPointer = row.key;
            row.id = Wide(description.ruleId);
            row.group = group;
            row.title = Wide(description.title);
            row.titleZh = Wide(description.titleZh);
            row.summary = Wide(description.summary);
            row.summaryZh = Wide(description.summaryZh);
            row.evidence = Wide(description.evidence);
            row.sourceId = Wide(description.sourceId);
            row.sourceVersion = Wide(description.sourceVersion);
            row.predicate = Wide(definition.predicate);
            row.span = positions.strings.value(row.key + QStringLiteral("/predicate"));
            row.editable = row.span.length >= 2;
            if (description.sourceMetadata.type() == json::JsonType::Object)
            {
                row.technical = Wide(json::WriteJson(description.sourceMetadata, 2));
            }
            result.configured.append(std::move(row));
        }
    }

    // Catalog：加载器校验成功后建立目录；导入的原规则只读，条件以原规则 JSON 显示。
    void Catalog(Result& result, const rules::ApiPresetDatabase& database)
    {
        const StringPositions positions(result.text); // 条件字符串位置。
        result.hash = Wide(database.sourceSha256);
        result.valid = true;
        result.presetSet = Wide(database.presetSet);
        result.expressionProfile = Wide(database.expressionProfile);
        result.warnings.clear();
        for (const auto& warning : database.warnings)
        {
            result.warnings.append(Wide(warning));
        }
        AppendDefinitions(result, positions, database.profiles[0], QStringLiteral("/profiles/grouped"), QStringLiteral("grouped"));
        AppendDefinitions(result, positions, database.profiles[1], QStringLiteral("/profiles/by-category"), QStringLiteral("by-category"));
        AppendDefinitions(result, positions, database.behaviorRules, QStringLiteral("/behaviorRules"), QStringLiteral("behaviorRules"));
        AppendDefinitions(result, positions, database.sandboxRules, QStringLiteral("/sandboxRules"), QStringLiteral("sandboxRules"));
        // 列出全部原规则（含规则选择器停用的），停用状态由管理页按草稿里的停用列表标出。
        const auto& originals = database.sandboxOriginalCatalog ? database.sandboxOriginalCatalog : database.sandboxOriginalRules; // 完整原规则列表。
        if (!originals)
        {
            return;
        }
        int index = 0; // 原规则在规则文件中的顺序。
        for (const auto& prepared : *originals)
        {
            const auto& identity = prepared->identity(); // 原规则身份。
            const auto text = rules::SandboxOriginalDisplayText(database, identity); // 与命中结果共用的显示文字。
            RuleRow row; // 只读原规则。
            row.key = QStringLiteral("/sandboxOriginalRules/document/rules/") + QString::number(index++);
            row.jsonPointer = row.key;
            row.id = Wide(identity.id);
            row.group = QStringLiteral("sandboxOriginalRules");
            row.title = Wide(text.title);
            row.titleZh = Wide(text.titleZh);
            row.summary = Wide(text.summary);
            row.summaryZh = Wide(text.summaryZh);
            row.originalTitle = Wide(identity.title);
            row.evidence = QStringLiteral("sandbox-rule-signal");
            row.sourceId = Text(database.sandboxOriginalSource, "sourceId");
            row.sourceVersion = Text(database.sandboxOriginalSource, "version");
            row.predicate = Wide(json::WriteJson(prepared->originalRule(), 2));
            // 原引擎的逐条加载诊断与来源元数据只进技术信息。
            json::JsonArray diagnostics; // 加载诊断列表。
            for (const auto& diagnostic : prepared->diagnostics())
            {
                diagnostics.push_back(json::JsonValue::makeObject({{"code", json::JsonValue::makeString(diagnostic.code)},
                    {"condition", json::JsonValue::makeString(diagnostic.condition)},
                    {"detail", json::JsonValue::makeString(diagnostic.detail)},
                    {"byteOffset", json::JsonValue::makeUInt(diagnostic.byteOffset)}}));
            }
            row.technical = Wide(json::WriteJson(json::JsonValue::makeObject({
                {"diagnostics", json::JsonValue::makeArray(std::move(diagnostics))},
                {"source", database.sandboxOriginalSource}}), 2));
            row.editable = false;
            result.configured.append(std::move(row));
        }
    }

    // LoadSources：读取运行时实际挂载的来源规则包（与监控时使用的是同一个文件和同一个加载入口）。
    void LoadSources(Result& result)
    {
        result.sourcesLoaded = true;
        const auto database = rules::LoadSourceRuleDatabase(); // 正式发布的来源规则包。
        if (!database)
        {
            result.sourcesError = QStringLiteral("source-rules-unavailable");
            return;
        }
        if (!database->error.empty())
        {
            result.sourcesError = Wide(database->error);
            return;
        }
        result.sourcesSha256 = Wide(database->sourceSha256);
        result.sources.reserve(static_cast<qsizetype>(database->rules.size()));
        for (const auto& rule : database->rules)
        {
            const auto& source = rule.source; // 来源元数据：作者、许可、原文链接等。
            RuleRow row; // 只读来源规则。
            row.key = Wide(rule.ruleId);
            row.id = row.key;
            row.group = Wide(rule.kind);
            row.title = Wide(rule.title);
            row.titleZh = Wide(rule.titleZh);
            row.summary = Wide(rule.summary);
            row.summaryZh = Wide(rule.summaryZh);
            row.evidence = rule.kind == "sigma" ? QStringLiteral("sigma-event-match") : QString();
            row.sourceId = Text(source, "id");
            row.sourceVersion = Text(source, "release").isEmpty() ? Text(source, "version") : Text(source, "release");
            row.author = Text(source, "author");
            row.license = Text(source, "license");
            const auto licenseUrl = Text(source, "license_url"); // YARA 规则自带的许可链接。
            if (row.license.isEmpty() && licenseUrl.startsWith(QStringLiteral("http")))
            {
                row.license = licenseUrl;
            }
            // YARA 优先使用作者仓库的原文链接，Sigma 使用规则文件链接。
            const auto originalUrl = Text(source, "source_url"); // 作者原文链接。
            row.url = originalUrl.startsWith(QStringLiteral("http")) ? originalUrl : Text(source, "url");
            row.originalTitle = Text(source, "originalTitle").isEmpty() ? row.title : Text(source, "originalTitle");
            // 原规则内容：Sigma 取原条件，YARA 取字符串声明和条件结构。
            json::JsonObject original; // 组合后的原规则视图。
            if (const auto* condition = source.find("originalCondition"))
            {
                original.emplace_back("condition", *condition);
            }
            if (!rule.strings.empty())
            {
                json::JsonArray strings; // YARA 字符串声明，保持原顺序。
                for (const auto& item : rule.strings)
                {
                    strings.push_back(json::JsonValue::makeObject({{"id", json::JsonValue::makeString(item.id)},
                        {"hex", json::JsonValue::makeString(item.hex)}, {"ascii", json::JsonValue::makeBool(item.ascii)},
                        {"wide", json::JsonValue::makeBool(item.wide)}, {"nocase", json::JsonValue::makeBool(item.nocase)},
                        {"fullword", json::JsonValue::makeBool(item.fullword)}}));
                }
                original.emplace_back("strings", json::JsonValue::makeArray(std::move(strings)));
            }
            original.emplace_back("ast", rule.ast);
            row.predicate = Wide(json::WriteJson(json::JsonValue::makeObject(std::move(original)), 2));
            // 技术信息去掉已单独展示的原条件，避免同一大段内容出现两次。
            json::JsonObject metadata; // 来源元数据副本。
            if (const auto* fields = source.asObject())
            {
                for (const auto& [name, value] : *fields)
                {
                    if (name != "originalCondition")
                    {
                        metadata.emplace_back(name, value);
                    }
                }
            }
            row.technical = Wide(json::WriteJson(json::JsonValue::makeObject(std::move(metadata)), 2));
            row.editable = false;
            result.sources.append(std::move(row));
        }
    }

    // Persist：把已校验原文写入目标；Apply 会核对外部修改，并在第一次保存前生成默认规则备份。
    void Persist(const Request& request, Result& result)
    {
        const auto destination = request.action == Action::Apply ? request.profile : request.path; // 写入目标。
        QSaveFile output(destination); // 原子写入；提交前保留原文件。
        if (!output.open(QIODevice::WriteOnly) || output.write(result.bytes) != result.bytes.size())
        {
            result.error = output.errorString();
            return;
        }
        if (request.action == Action::Apply)
        {
            // 紧贴提交核对正式文件是否被其它程序改过。
            const auto current = Read(request.profile); // 此刻的正式文件。
            if (current.exists != request.baselineExists ||
                (current.exists && (!current.readable || current.bytes != request.baseline)))
            {
                result.error = QStringLiteral("rules-profile-changed-externally");
                return;
            }
            // 第一次覆盖正式文件前，把原文件保存为默认规则，供“恢复默认规则”使用。
            if (!request.defaultPath.isEmpty() && !QFileInfo::exists(request.defaultPath) && current.exists && current.readable)
            {
                QSaveFile backup(request.defaultPath); // 默认规则备份。
                if (!backup.open(QIODevice::WriteOnly) || backup.write(current.bytes) != current.bytes.size() || !backup.commit())
                {
                    result.error = QStringLiteral("rules-default-backup-failed");
                    return;
                }
            }
        }
        if (!output.commit())
        {
            result.error = output.errorString();
        }
    }
}

// 线程池事务入口：读取类动作走 Read，其余先严格编码再交给同一个加载器校验。
Result Execute(const Request& request)
{
    Result result; // 回执。
    if (request.action == Action::Reload || request.action == Action::Import)
    {
        result = Read(request.path);
        if (result.readable)
        {
            const auto database = rules::ParseApiPresetDatabase(
                {result.bytes.constData(), static_cast<std::size_t>(result.bytes.size())});
            result.error = Wide(database.error);
            if (result.error.isEmpty())
            {
                Catalog(result, database);
            }
        }
    }
    else
    {
        result.text = request.text;
        QStringEncoder encoder(QStringEncoder::Utf8, QStringConverter::Flag::Stateless); // 严格编码。
        result.bytes = encoder(request.text);
        if (result.bytes.size() > ProfileBytes || encoder.hasError())
        {
            result.error = QStringLiteral("rules-profile-size-or-encoding-invalid");
        }
        else
        {
            bool canWrite = true; // 校验失败时不写文件。
            if (request.action != Action::Export)
            {
                const auto database = rules::ParseApiPresetDatabase(
                    {result.bytes.constData(), static_cast<std::size_t>(result.bytes.size())});
                result.error = Wide(database.error);
                canWrite = result.error.isEmpty();
                if (canWrite)
                {
                    Catalog(result, database);
                }
            }
            if (canWrite && request.action != Action::Validate)
            {
                Persist(request, result);
            }
        }
    }
    if (request.loadSources)
    {
        LoadSources(result);
    }
    result.defaultExists = !request.defaultPath.isEmpty() && QFileInfo::exists(request.defaultPath);
    return result;
}

// 规则名称：中文界面优先中文名称，其次说明；都没有时用规则 ID。
QString DisplayName(const RuleRow& row)
{
    const bool chinese = IsChinese(); // 当前界面语言。
    if (chinese && !row.titleZh.isEmpty())
    {
        return row.titleZh;
    }
    if (!row.title.isEmpty())
    {
        return row.title;
    }
    if (chinese && !row.summaryZh.isEmpty())
    {
        return row.summaryZh;
    }
    return row.summary.isEmpty() ? row.id : row.summary;
}

// 规则说明：与名称相同或为空时返回空字符串，避免重复显示。
QString DisplaySummary(const RuleRow& row)
{
    const auto summary = IsChinese() && !row.summaryZh.isEmpty() ? row.summaryZh : row.summary; // 当前语言说明。
    return summary == DisplayName(row) ? QString() : summary;
}

// 来源名称：KSword 自带、沙箱规则库与已知第三方来源用固定名称，其余显示来源 ID。
QString DisplaySourceName(const QString& sourceId)
{
    if (sourceId.isEmpty())
    {
        return sourceText(QStringLiteral("KSword 自带"));
    }
    if (sourceId == QStringLiteral("ksword-sandbox"))
    {
        return sourceText(QStringLiteral("KSword 沙箱规则库"));
    }
    if (sourceId == QStringLiteral("sigma"))
    {
        return QStringLiteral("Sigma");
    }
    if (sourceId == QStringLiteral("yara-forge"))
    {
        return QStringLiteral("YARA Forge");
    }
    return sourceId;
}

// 来源列：KSword 自带规则和第三方来源分别显示，第三方附作者。
QString DisplaySource(const RuleRow& row)
{
    const auto name = DisplaySourceName(row.sourceId); // 来源名称。
    return row.sourceId.isEmpty() || row.author.isEmpty() ? name : name + QStringLiteral(" · ") + row.author;
}

// 来源全文：名称、版本、作者、许可，缺失项不显示。
QString DisplaySourceLong(const RuleRow& row)
{
    QStringList parts; // 依次拼接的片段。
    parts << (row.author.isEmpty() ? DisplaySource(row) : DisplaySource(row).section(QStringLiteral(" · "), 0, 0));
    if (!row.sourceVersion.isEmpty())
    {
        parts << sourceText(QStringLiteral("版本 %1")).arg(row.sourceVersion);
    }
    if (!row.author.isEmpty())
    {
        parts << sourceText(QStringLiteral("作者 %1")).arg(row.author);
    }
    if (!row.license.isEmpty())
    {
        parts << sourceText(QStringLiteral("许可 %1")).arg(row.license);
    }
    return parts.join(QStringLiteral(" · "));
}

// 分类规则的两个分组码。
bool IsClassificationGroup(const QString& group)
{
    return group == QStringLiteral("grouped") || group == QStringLiteral("by-category");
}

// 原规则在统一 ID 空间里带前缀，停用列表里两种写法都认；停用时写原 ID（与目录显示一致）。
QStringList SelectionIds(const RuleRow& row)
{
    QStringList ids{row.id}; // 停用时写入的 ID 在最前。
    if (row.group == QStringLiteral("sandboxOriginalRules"))
    {
        ids << QStringLiteral("ksword.sandbox.original.") + row.id;
    }
    return ids;
}

// 来源停用优先：整源停用时单条勾选没有意义。
RuleSelectionState SelectionState(const RuleRow& row, const QSet<QString>& disabledRules, const QSet<QString>& disabledSources)
{
    if (IsClassificationGroup(row.group))
    {
        return RuleSelectionState::Classification;
    }
    if (!row.sourceId.isEmpty() && disabledSources.contains(row.sourceId))
    {
        return RuleSelectionState::DisabledBySource;
    }
    for (const auto& id : SelectionIds(row))
    {
        if (disabledRules.contains(id))
        {
            return RuleSelectionState::DisabledByRule;
        }
    }
    return RuleSelectionState::Enabled;
}

// 平面目录：父项有效时没有子行。
int CatalogModel::rowCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : static_cast<int>(visible.size());
}

// 固定五列：启用、名称、分类、来源、可否编辑。
int CatalogModel::columnCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : 5;
}

// 单元格文字现场计算，语言切换后刷新表格即可。
QVariant CatalogModel::data(const QModelIndex& index, int role) const
{
    if (!index.isValid() || index.row() >= visible.size())
    {
        return {};
    }
    const auto& row = entries[visible[index.row()]]; // 原目录中的行。
    if (role == Qt::UserRole)
    {
        return visible[index.row()];
    }
    if (index.column() == 0)
    {
        // 启用列只有勾选框：勾选表示会运行，悬停说明为什么不能切换。
        const auto state = SelectionState(row, disabledRules, disabledSources); // 当前运行状态。
        if (role == Qt::CheckStateRole)
        {
            return state == RuleSelectionState::Classification || state == RuleSelectionState::Enabled ? Qt::Checked : Qt::Unchecked;
        }
        if (role == Qt::ToolTipRole)
        {
            const auto tip = stateTips.value(static_cast<int>(state)); // 当前语言的状态释义。
            return state == RuleSelectionState::DisabledBySource ? tip.arg(DisplaySourceName(row.sourceId)) : tip;
        }
        return {};
    }
    if (role == Qt::ToolTipRole && index.column() == 1)
    {
        // 名称列悬停显示说明，帮助区分名称相近的规则。
        const auto summary = DisplaySummary(row); // 当前语言说明。
        return summary.isEmpty() ? DisplayName(row) : DisplayName(row) + QLatin1Char('\n') + summary;
    }
    if (role != Qt::DisplayRole && role != Qt::ToolTipRole)
    {
        return {};
    }
    return cellText(row, index.column());
}

// 表头只返回缓存的当前语言标题。
QVariant CatalogModel::headerData(int section, Qt::Orientation orientation, int role) const
{
    return orientation == Qt::Horizontal && role == Qt::DisplayRole ? headings.value(section) : QVariant();
}

// 启用列：能切换的规则才带勾选标志；选中与可用保持默认，整行仍可选。
Qt::ItemFlags CatalogModel::flags(const QModelIndex& index) const
{
    auto result = QAbstractTableModel::flags(index); // 默认可选、可用。
    if (!index.isValid() || index.column() != 0 || index.row() >= visible.size())
    {
        return result;
    }
    const auto state = SelectionState(entries[visible[index.row()]], disabledRules, disabledSources); // 当前运行状态。
    if (state == RuleSelectionState::Enabled || state == RuleSelectionState::DisabledByRule)
    {
        result |= Qt::ItemIsUserCheckable;
    }
    return result;
}

// 勾选变化只通知页面；页面改写草稿后调用 setSelection 刷新，模型不自行保存状态。
bool CatalogModel::setData(const QModelIndex& index, const QVariant& value, int role)
{
    if (role != Qt::CheckStateRole || !index.isValid() || index.column() != 0 || index.row() >= visible.size() || !toggled)
    {
        return false;
    }
    toggled(visible[index.row()], value.toInt() == Qt::Checked);
    return true;
}

// 换停用列表：只有启用列的勾选和释义会变，发一次整列变化。
void CatalogModel::setSelection(const QSet<QString>& rules, const QSet<QString>& sources)
{
    disabledRules = rules;
    disabledSources = sources;
    if (!visible.isEmpty())
    {
        emit dataChanged(index(0, 0), index(static_cast<int>(visible.size()) - 1, 0), {Qt::CheckStateRole, Qt::ToolTipRole});
    }
}

// 各列显示文字；排序使用同一份文字，保证所见即所排。启用列按“停用在前”的状态码排序。
QString CatalogModel::cellText(const RuleRow& row, int column) const
{
    switch (column)
    {
    case 0:
    {
        const auto state = SelectionState(row, disabledRules, disabledSources); // 运行状态。
        const bool running = state == RuleSelectionState::Classification || state == RuleSelectionState::Enabled; // 是否运行。
        return running ? QStringLiteral("1") : QStringLiteral("0");
    }
    case 1: return DisplayName(row);
    case 2: return BehaviorRuleGroupText(row.group);
    case 3: return DisplaySource(row);
    default: return row.editable ? sourceText(QStringLiteral("可编辑")) : sourceText(QStringLiteral("只读"));
    }
}

// 按记录的列排序可见下标；-1 列保持文件原顺序。
void CatalogModel::applySort()
{
    if (m_sortColumn < 0)
    {
        std::sort(visible.begin(), visible.end());
        return;
    }
    const auto column = m_sortColumn; // 本次排序列。
    const auto order = m_sortOrder; // 本次排序方向。
    std::stable_sort(visible.begin(), visible.end(), [this, column, order](int left, int right)
    {
        const auto compare = QString::localeAwareCompare(cellText(entries[left], column), cellText(entries[right], column)); // 文字比较。
        return order == Qt::AscendingOrder ? compare < 0 : compare > 0;
    });
}

// 表头排序：保留选中行等持久索引，只重排显示顺序。
void CatalogModel::sort(int column, Qt::SortOrder order)
{
    m_sortColumn = column;
    m_sortOrder = order;
    emit layoutAboutToBeChanged();
    const auto persistent = persistentIndexList(); // 视图持有的持久索引（选择、当前项）。
    QVector<int> before; // 每个持久索引对应的原目录下标。
    before.reserve(persistent.size());
    for (const auto& index : persistent)
    {
        before.append(index.row() >= 0 && index.row() < visible.size() ? visible[index.row()] : -1);
    }
    applySort();
    QHash<int, int> rowOf; // 原目录下标 → 新行号。
    for (int row = 0; row < visible.size(); ++row)
    {
        rowOf.insert(visible[row], row);
    }
    QModelIndexList after; // 重排后的持久索引。
    after.reserve(persistent.size());
    for (qsizetype position = 0; position < persistent.size(); ++position)
    {
        const auto row = rowOf.value(before[position], -1); // 新位置，找不到时作废。
        after.append(row < 0 ? QModelIndex() : index(row, persistent[position].column()));
    }
    changePersistentIndexList(persistent, after);
    emit layoutChanged();
}

// 换目录或过滤词：重建可见下标并沿用当前排序。
void CatalogModel::publish(const QVector<RuleRow>& source, const QString& filter)
{
    beginResetModel();
    entries = source;
    visible.clear();
    for (int index = 0; index < entries.size(); ++index)
    {
        const auto& row = entries[index]; // 候选行。
        // 过滤只看名称、说明、ID、分组、来源和可编辑条件；只读原文太大，不参与过滤。
        const auto haystack = row.id + QLatin1Char(' ') + row.title + QLatin1Char(' ') + row.titleZh +
            QLatin1Char(' ') + row.summary + QLatin1Char(' ') + row.summaryZh + QLatin1Char(' ') +
            BehaviorRuleGroupText(row.group) + QLatin1Char(' ') + DisplaySource(row) +
            (row.editable ? QLatin1Char(' ') + row.predicate : QString()); // 搜索范围。
        if (filter.isEmpty() || haystack.contains(filter, Qt::CaseInsensitive))
        {
            visible.append(index);
        }
    }
    applySort();
    endResetModel();
}
}
