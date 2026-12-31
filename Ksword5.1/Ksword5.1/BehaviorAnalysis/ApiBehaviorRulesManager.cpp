#include "../Framework.h"
#include "ApiBehaviorRulesManager.h"
#include "RuleConditionEditor.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/BehaviorPresets.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/CodeEditorWidget.h"
#include "../UI/DetailLayoutHost.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/FlowLayout.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ResultTableHost.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/ShortcutRegistry.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/TablePresentation.h"
#include "../UI/ThemedMessageBox.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/UI_All.h"
#include "../theme.h"
#include <QComboBox>
#include <QAbstractTableModel>
#include <QCoreApplication>
#include <QDateTime>
#include <QDialog>
#include <QDir>
#include <QEvent>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QSaveFile>
#include <QShortcut>
#include <QShortcutEvent>
#include <QSignalBlocker>
#include <QSplitter>
#include <QStringDecoder>
#include <QStringEncoder>
#include <QToolButton>
#include <QVBoxLayout>
#include <algorithm>

namespace ks::behavior_analysis
{
namespace
{
    namespace rules = Ksword::BehaviorAnalysis::Rules;
    namespace json = Ksword::Evidence;
    using ks::i18n::sourceText;
    constexpr qsizetype ProfileBytes = 4 * 1024 * 1024; // 与含完整原规则文档的正式加载器保持一致。

    struct Span
    {
        qsizetype begin = 0; // 原文中包含双引号的字符串起点。
        qsizetype length = 0; // 仅当前字符串的UTF-16长度。
    };

    struct RuleRow
    {
        QString key; // 配置JSON指针或来源目录指针，不借用表格行号。
        QString id; // 文件中实际规则ID。
        QString group; // grouped/by-category/behaviorRules/sandboxRules或来源status。
        QString summary; // 原文件释义，不自动转译规则原文。
        QString predicate; // 已加载的完整条件原文。
        ks::ui::FieldDocument details; // 详情与复制导出的唯一规范文档。
        Span span; // 可配置条件在已校验JSON快照中的精确选区。
    };

    struct Result
    {
        QString error; // 原始文件或后端诊断，交UI作为纯文本显示。
        QString text; // 读取/校验时的完整原文，保留换行及空白。
        QByteArray bytes; // 与后端校验身份相同的UTF-8字节。
        bool exists = false; // 正式文件是否存在，缺失与读取失败分开。
        bool readable = false; // 严格读取成功才允许更新正式文件基线。
        bool valid = false; // 只有正式加载器成功才发布可配置目录。
        QVector<RuleRow> configured; // 实际通过加载器准备的规则目录。
        QVector<RuleRow> support; // 单独的只读来源支持目录。
        QString supportPath; // 真正找到的来源支持文件路径。
        QString supportError; // 来源目录缺失/损坏不冒充空目录成功。
        QString presetSet; // 正式规则版本。
        QString hash; // 加载器返回的原字节摘要。
    };

    enum class Action { Reload, Import, Validate, Apply, Export }; // 明确的用户文件动作。
    struct Request
    {
        Action action = Action::Reload; // 本次请求类型。
        QString path; // 读取或导出的实际文件路径。
        QString profile; // 当前进程正式profiles路径，导入不会修改它。
        QString text; // 冻结的待校验/保存原文。
        QByteArray baseline; // 上次读取或应用成功的正式文件原字节。
        bool baselineExists = false; // 防止未加载文件时覆盖现有配置。
    };

    // 将UTF-8后端值转换为拥有型文本；不使用规则描述作为翻译键。
    QString Wide(std::string_view value)
    {
        return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size()));
    }

    // 提取JSON原值用于目录显示；缺失字段保持空值而不补造来源。
    QString Text(const json::JsonValue& object, std::string_view key)
    {
        std::string value; // 当前字段的原始UTF-8值。
        const auto* field = object.find(key); // 只读查找，不插入默认字段。
        return field && field->tryGetString(value) ? Wide(value) : QString();
    }

    // 在已经由正式加载器校验的JSON中建立字符串位置索引。
    // 这里只投影JSON指针和原文位置，不解释条件，也不生成另一份规则配置。
    class StringPositions
    {
    public:
        // 借用已校验原文，构造期间立即完成位置索引，不保留编辑器指针。
        explicit StringPositions(const QString& text) : m_text(text)
        {
            value(QString());
        }
        QHash<QString, Span> strings; // 每个字符串值对应的原始JSON指针。
    private:
        // 跳过JSON结构空白，字符串内部的CRLF及转义由string保留。
        void whitespace()
        {
            while (m_at < m_text.size() && m_text[m_at].isSpace()) ++m_at;
        }
        // 返回一个完整字符串选区；反斜杠转义只影响扫描位置。
        Span string()
        {
            const auto begin = m_at++; // 字符串首双引号的位置。
            while (m_at < m_text.size())
            {
                const auto ch = m_text[m_at++]; // 当前原始字符。
                if (ch == QLatin1Char('\\') && m_at < m_text.size()) ++m_at;
                else if (ch == QLatin1Char('"')) break;
            }
            return {begin, m_at - begin};
        }
        // 递归只跟随实际对象/数组结构；输入已经通过严格JSON解析及深度预算。
        void value(const QString& path)
        {
            whitespace();
            if (m_at >= m_text.size()) return;
            const auto ch = m_text[m_at]; // 当前值的JSON类型首字符。
            if (ch == QLatin1Char('"'))
            {
                strings.insert(path, string());
                return;
            }
            if (ch == QLatin1Char('{') || ch == QLatin1Char('['))
            {
                const bool object = ch == QLatin1Char('{'); // 决定子路径来自键名还是索引。
                const auto close = object ? QLatin1Char('}') : QLatin1Char(']');
                ++m_at;
                whitespace();
                int index = 0; // 当前数组元素的真实序号。
                while (m_at < m_text.size() && m_text[m_at] != close)
                {
                    QString key = QString::number(index++); // 数组使用原始顺序，不排序。
                    if (object)
                    {
                        const auto token = string(); // 完整键名，交共享JSON解析器解码转义。
                        const auto bytes = m_text.mid(token.begin, token.length).toUtf8();
                        const auto parsed = json::ParseJson({bytes.constData(), static_cast<std::size_t>(bytes.size())});
                        std::string decoded; // 共享解析器产生的键名原值。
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
            // 数字、布尔和null不会成为条件编辑目标，只跳过原标量。
            while (m_at < m_text.size() && !m_text[m_at].isSpace() &&
                m_text[m_at] != QLatin1Char(',') && m_text[m_at] != QLatin1Char('}') &&
                m_text[m_at] != QLatin1Char(']')) ++m_at;
        }
        const QString& m_text; // 借用本次校验快照，只在构建索引期间使用。
        qsizetype m_at = 0; // 当前扫描位置。
    };

    // 有界读取严格UTF-8文件；原字节用于后端身份核对与防覆盖。
    Result Read(const QString& path, qsizetype limit = ProfileBytes)
    {
        Result result; // 失败也返回明确的存在状态。
        result.exists = QFileInfo::exists(path);
        QFile file(path); // 本次显式读取的文件。
        if (!file.open(QIODevice::ReadOnly))
        {
            result.error = file.errorString();
            return result;
        }
        result.bytes = file.read(limit + 1);
        if (file.error() != QFileDevice::NoError || result.bytes.size() > limit)
        {
            result.error = file.error() != QFileDevice::NoError ? file.errorString() : QStringLiteral("rules-profile-too-large");
            return result;
        }
        QStringDecoder decoder(QStringDecoder::Utf8,
            QStringConverter::Flag::Stateless | QStringConverter::Flag::ConvertInitialBom); // 拒绝非法UTF-8并保留原BOM字符。
        result.text = decoder.decode(result.bytes);
        if (decoder.hasError()) result.error = QStringLiteral("rules-profile-invalid-utf8");
        result.readable = result.error.isEmpty();
        return result;
    }

    // 正式数据库成功后才产生可配置目录；不从源码或支持清单推断可运行数量。
    void Catalog(Result& result, const rules::ApiPresetDatabase& database)
    {
        const StringPositions positions(result.text); // 条件字符串在原JSON中的精确位置。
        result.hash = Wide(database.sourceSha256);
        result.valid = true;
        result.presetSet = Wide(database.presetSet);
        const auto append = [&](const auto& definitions, const QString& path, const QString& group)
        {
            int index = 0; // 本组内的原顺序。
            for (const auto& definition : definitions)
            {
                const auto& description = definition.description; // 后端已经准备成功的原规则。
                RuleRow row; // 目录、条件草稿和详情共用的值对象。
                row.key = path + QLatin1Char('/') + QString::number(index++);
                row.id = Wide(description.ruleId);
                row.group = group;
                row.summary = Wide(description.summaryZh.empty() ? description.summary : description.summaryZh);
                row.predicate = Wide(definition.predicate);
                row.span = positions.strings.value(row.key + QStringLiteral("/predicate"));
                row.details.title = row.id;
                row.details.field(QStringLiteral("JSON pointer"), row.key)
                    .field(QStringLiteral("presetSet"), result.presetSet)
                    .field(QStringLiteral("expressionProfile"), Wide(database.expressionProfile))
                    .field(QStringLiteral("summary"), Wide(description.summary))
                    .field(QStringLiteral("summaryZh"), Wide(description.summaryZh))
                    .field(QStringLiteral("evidence"), Wide(description.evidence))
                    .field(QStringLiteral("predicate"), row.predicate)
                    .field(QStringLiteral("source"), Wide(json::WriteJson(description.sourceMetadata, 2)));
                result.configured.append(std::move(row));
            }
        };
        append(database.profiles[0], QStringLiteral("/profiles/grouped"), QStringLiteral("grouped"));
        append(database.profiles[1], QStringLiteral("/profiles/by-category"), QStringLiteral("by-category"));
        append(database.behaviorRules, QStringLiteral("/behaviorRules"), QStringLiteral("behaviorRules"));
        append(database.sandboxRules, QStringLiteral("/sandboxRules"), QStringLiteral("sandboxRules"));
        if (database.sandboxOriginalRules)
        {
            int index = 0; // 原规则顺序对应正式文档的JSON指针，不按名称重新排序。
            for (const auto& prepared : *database.sandboxOriginalRules)
            {
                const auto& identity = prepared->identity(); // 共享原引擎准备结果，不在UI解释条件或重编正则。
                const auto text = rules::SandboxOriginalDisplayText(database, identity); // 与CLI和命中结果共用显示文本。
                RuleRow row; // 同一原文条目同时用于实际配置和只读来源目录。
                row.key = QStringLiteral("/sandboxOriginalRules/document/rules/") + QString::number(index++);
                row.id = Wide(identity.id);
                row.group = QStringLiteral("sandboxOriginalRules");
                row.summary = Wide(text.titleZh.empty() ? text.title : text.titleZh) + QStringLiteral(" · ") +
                    Wide(text.summaryZh.empty() ? text.summary : text.summaryZh);
                row.predicate = Wide(json::WriteJson(prepared->originalRule(), 2)); // 完整条件供搜索/详情，不能按谓词字符串编辑。
                json::JsonArray diagnostics; // 保留原引擎逐条准备原因，不从UI推断可支持数量。
                for (const auto& diagnostic : prepared->diagnostics())
                {
                    diagnostics.push_back(json::JsonValue::makeObject({{"code", json::JsonValue::makeString(diagnostic.code)},
                        {"condition", json::JsonValue::makeString(diagnostic.condition)},
                        {"detail", json::JsonValue::makeString(diagnostic.detail)},
                        {"byteOffset", json::JsonValue::makeUInt(diagnostic.byteOffset)}}));
                }
                row.details.title = row.id;
                row.details.field(QStringLiteral("JSON pointer"), row.key)
                    .field(QStringLiteral("title"), Wide(text.title))
                    .field(QStringLiteral("titleZh"), Wide(text.titleZh))
                    .field(QStringLiteral("summary"), Wide(text.summary))
                    .field(QStringLiteral("summaryZh"), Wide(text.summaryZh))
                    .field(QStringLiteral("原规则名称"), Wide(identity.title))
                    .field(QStringLiteral("原规则中文名称"), Wide(identity.titleZh))
                    .field(QStringLiteral("原规则条件"), row.predicate)
                    .field(QStringLiteral("准备诊断"), Wide(json::WriteJson(json::JsonValue::makeArray(std::move(diagnostics)), 2)))
                    .field(QStringLiteral("支持范围"), QStringLiteral("单事件原字段；条件准备成功不代表所需输入已采集，缺失仍为 Unknown。"), true)
                    .field(QStringLiteral("source"), Wide(json::WriteJson(database.sandboxOriginalSource, 2)));
                result.configured.append(row);
                result.support.append(std::move(row)); // 来源目录直接反映本配置原文，避免旧转换报告冒充引擎支持状态。
            }
            result.supportPath = QStringLiteral("/sandboxOriginalRules/document/rules"); // 当前已校验全文中的真实来源组。
        }
    }

    // 在发行profiles优先查找只读来源目录，再查找仓库文档；不写入该目录。
    void Support(Result& result, const QString& profile)
    {
        if (!result.support.isEmpty())
        {
            return; // 完整原文组已提供来源目录与逐条准备诊断，不合并过期转换范围结论。
        }
        QDir directory(QFileInfo(profile).absolutePath()); // 从正式配置所在目录向上查找。
        for (int level = 0; level < 6 && result.supportPath.isEmpty(); ++level)
        {
            for (const auto& relative : {QStringLiteral("sandbox-rule-support.json"),
                QStringLiteral("docs/behavior-analysis-planning/sandbox-rule-support.json")})
            {
                const auto candidate = directory.filePath(relative); // 实际候选文件路径。
                if (QFileInfo(candidate).isFile())
                {
                    result.supportPath = candidate;
                    break;
                }
            }
            if (!directory.cdUp()) break;
        }
        if (result.supportPath.isEmpty())
        {
            result.supportError = QStringLiteral("source-support-catalog-unavailable");
            return;
        }
        const auto source = Read(result.supportPath, 8 * 1024 * 1024); // 旧支持报告沿原8MiB预算，不随正式配置放大。
        const auto parsed = json::ParseJson({source.bytes.constData(), static_cast<std::size_t>(source.bytes.size())});
        const auto* entries = parsed.value.find("rules"); // 来源清单中的规则条目。
        if (!source.error.isEmpty() || !parsed.ok() || !entries || !entries->asArray())
        {
            result.supportError = source.error.isEmpty() ? QStringLiteral("source-support-catalog-invalid") : source.error;
            return;
        }
        int index = 0; // 来源文件原始序号，不冒充正式配置行。
        for (const auto& entry : *entries->asArray())
        {
            RuleRow row; // 支持状态及原始条件仅作资料展示，不可配置。
            row.key = QStringLiteral("/rules/") + QString::number(index++);
            row.id = Text(entry, "sourceRuleId");
            row.group = Text(entry, "status");
            if (const auto* reasons = entry.find("reasons")) row.summary = Wide(json::WriteJson(*reasons));
            row.details.title = row.id;
            row.details.field(QStringLiteral("sourceId"), Text(parsed.value, "sourceId"))
                .field(QStringLiteral("sourceVersion"), Text(parsed.value, "sourceVersion"))
                .field(QStringLiteral("sourceFileSha256"), Text(parsed.value, "sourceFileSha256"))
                .field(QStringLiteral("entry"), Wide(json::WriteJson(entry, 2)));
            result.support.append(std::move(row));
        }
    }

    // 冻结请求的文件事务全部在线程池执行；加载器是唯一条件校验所有者。
    Result Execute(const Request& request)
    {
        Result result; // 含实际处理原文与后端诊断的值回执。
        if (request.action == Action::Reload || request.action == Action::Import)
        {
            result = Read(request.path);
            if (result.readable)
            {
                const auto database = rules::ParseApiPresetDatabase(
                    {result.bytes.constData(), static_cast<std::size_t>(result.bytes.size())});
                result.error = Wide(database.error);
                if (result.error.isEmpty()) Catalog(result, database);
            }
            Support(result, request.profile);
            return result;
        }

        result.text = request.text;
        QStringEncoder encoder(QStringEncoder::Utf8, QStringConverter::Flag::Stateless); // 严格编码完整原文。
        result.bytes = encoder(request.text);
        if (result.bytes.size() > ProfileBytes || encoder.hasError())
        {
            result.error = QStringLiteral("rules-profile-size-or-encoding-invalid");
            return result;
        }
        if (request.action != Action::Export)
        {
            // 路径加载和内存草稿共用同一个正式解析实现，不写临时profile。
            const auto database = rules::ParseApiPresetDatabase(
                {result.bytes.constData(), static_cast<std::size_t>(result.bytes.size())});
            result.error = Wide(database.error);
            if (!result.error.isEmpty()) return result;
            Catalog(result, database);
            Support(result, request.profile); // 校验/应用也刷新同一配置的原规则目录，旧配置沿原来源资料入口。
            if (request.action == Action::Validate) return result;
        }

        const auto destination = request.action == Action::Apply ? request.profile : request.path; // 固定正式应用目的地。
        QSaveFile output(destination); // 不启用direct-write回退，失败时保留原文件。
        if (!output.open(QIODevice::WriteOnly) || output.write(result.bytes) != result.bytes.size())
        {
            result.error = output.errorString();
            return result;
        }
        if (request.action == Action::Apply)
        {
            const auto current = Read(request.profile); // 紧贴原子提交核对正式基线。
            if (current.exists != request.baselineExists ||
                (current.exists && (!current.readable || current.bytes != request.baseline)))
            {
                result.error = QStringLiteral("rules-profile-changed-externally");
                return result;
            }
        }
        if (!output.commit()) result.error = output.errorString();
        return result;
    }

    // 目录使用已有值快照按需取单元格，避免过滤时分配数千个表格对象。
    class CatalogModel final : public QAbstractTableModel
    {
    public:
        using QAbstractTableModel::QAbstractTableModel;
        QVector<RuleRow> entries; // Qt隐式共享的已发布目录，不触发规则重载。
        QVector<int> visible; // 搜索命中的原目录索引。
        QStringList headings; // 可热切换的规则ID与释义两列标题。
        // 平面目录不产生子项；行数来自当前筛选索引，不重算业务目录。
        int rowCount(const QModelIndex& parent = {}) const override
        {
            return parent.isValid() ? 0 : static_cast<int>(visible.size());
        }
        int columnCount(const QModelIndex& parent = {}) const override
        {
            return parent.isValid() ? 0 : 2;
        }
        // 单元格按需访问同一值快照，UserRole保留原目录索引。
        QVariant data(const QModelIndex& index, int role) const override
        {
            if (!index.isValid() || index.row() >= visible.size()) return {};
            const auto& row = entries[visible[index.row()]]; // 返回原目录值，不再构造业务副本。
            if (role == Qt::UserRole) return visible[index.row()];
            if (role != Qt::DisplayRole && role != Qt::ToolTipRole) return {};
            return index.column() == 0 ? row.id : row.summary;
        }
        // 表头只返回当前语言下的已缓存标题，不翻译规则原文。
        QVariant headerData(int section, Qt::Orientation orientation, int role) const override
        {
            return orientation == Qt::Horizontal && role == Qt::DisplayRole ? headings.value(section) : QVariant();
        }
        // 过滤只重建轻量索引；业务目录和准备器结果保持共享，不重新解释条件。
        void publish(const QVector<RuleRow>& source, const QString& filter)
        {
            beginResetModel();
            entries = source;
            visible.clear();
            for (int index = 0; index < entries.size(); ++index)
            {
                if ((entries[index].id + entries[index].group + entries[index].summary + entries[index].predicate).contains(filter, Qt::CaseInsensitive))
                    visible.append(index);
            }
            endResetModel();
        }
    };

    // 正式规则目录嵌入统一规则页，草稿随页签生命周期保留。
    class ApiBehaviorRulesManager final : public QWidget
    {
    public:
        explicit ApiBehaviorRulesManager(QWidget* parent);
        // 析构先关闭投递门禁，已接受事务只持值请求，不借用页面对象。
        ~ApiBehaviorRulesManager() override
        {
            m_worker->close();
        }
    protected:
        void changeEvent(QEvent* event) override; // 只重投影界面文案，不改原文。
        bool eventFilter(QObject* watched, QEvent* event) override; // 现有编辑器文件快捷键转回本管理器。
    private:
        void labels(); // 首次创建及语言变化时刷新共享文案。
        void state(); // 更新草稿、基线与异步操作对应的真实可用状态。
        void rows(); // 只在显式目录/过滤变化时重投影目录。
        void select(); // 保存旧条件草稿，按稳定key载入当前对象。
        void captureCondition(); // 选择/提交边界即时回读专业文档，不等待合并通知。
        void mergeCondition(); // 仅替换校验快照中所选条件的JSON字符串。
        void submit(Action action, QString path = {}); // 冻结UI输入并交给单一事务槽。
        void choose(Action action); // 原生文件选择器后的存活检查与正式路径保护。
        bool replaceDraft(); // 替换全文前明确确认未保存内容。
        QString text() const { return m_json->text(); } // 共享编辑器保留未编辑原文。
        bool conditionsDirty() const; // 所有选中过的条件草稿是否仍未合入全文。
        void showJson(); // 打开独立专业视口，保留管理目录与同一草稿。
        void status(const QString& message, const QString& detail = {}); // 同一源模板在两个窗口重投影，详情不翻译。

        ks::ui::AsyncOperation* m_worker = nullptr; // 一个在途文件事务，不建立轮询。
        ks::ui::TableActionTableView* m_table = nullptr; // 两列只读目录，来源数据只留在规范详情。
        CatalogModel* m_model = nullptr; // 按需投影快照，避免UI线程重建全部单元格。
        ks::ui::StructuredFieldView* m_fields = nullptr; // 当前行规范详情源。
        ks::ui::DetailLayoutHost* m_details = nullptr; // 共享选中详情布局。
        QComboBox* m_scope = nullptr; // 实际配置与来源支持目录明确分开。
        QLineEdit* m_filter = nullptr; // 只过滤已发布目录，不重新读取磁盘。
        RuleConditionEditor* m_condition = nullptr; // ApiObservation情境条件组合控件。
        CodeEditorWidget* m_json = nullptr; // 全文草稿唯一拥有者，独立窗口复用它。
        QDialog* m_jsonWindow = nullptr; // 隐藏时保留原始全文和撤销历史。
        QLabel* m_identity = nullptr; // 正式目的地、草稿来源和未保存状态。
        QLabel* m_catalogIdentity = nullptr; // 目录快照的来源、时间和新旧关系。
        QLabel* m_status = nullptr; // 最近明确操作诊断，不用空列表冒充成功。
        QLabel* m_conditionIdentity = nullptr; // 条件草稿实际对应的JSON指针。
        QLabel* m_jsonIdentity = nullptr; // 全文窗口也显示来源及固定保存目的地。
        QLabel* m_jsonStatus = nullptr; // 全文窗口的同一文件事务状态。
        QPushButton* m_reload = nullptr; // 显式重新加载正式文件。
        QPushButton* m_import = nullptr; // 同格式外部文件只载入草稿。
        QPushButton* m_export = nullptr; // 导出当前全文，禁止借此覆盖正式profile。
        QPushButton* m_full = nullptr; // 全文原文编辑入口。
        QPushButton* m_validate = nullptr; // 明确校验并刷新实际可配置目录。
        QPushButton* m_apply = nullptr; // 重新校验后原子保存正式profile。
        QPushButton* m_merge = nullptr; // 只合入选中条件，不应用配置。
        QString m_profile; // 可执行文件同目录下正式profiles路径。
        QString m_origin; // 全文草稿实际导入来源，应用不改写导入源。
        QString m_savedText; // 正式文件最近成功读取/保存的文本基线。
        QByteArray m_baseline; // 正式文件最近成功读取/保存的字节基线。
        bool m_baselineKnown = false; // 读取失败时禁止无基线覆盖。
        bool m_baselineExists = false; // 缺失文件可显式导入后创建。
        bool m_loading = false; // 程序载入条件时不产生用户草稿。
        QString m_snapshot; // 当前可配置目录实际校验过的JSON原文。
        QString m_selected; // 当前条件稳定JSON指针。
        QHash<QString, QString> m_conditions; // 按原JSON指针保留未合入的条件草稿。
        Result m_catalog; // 最近校验成功的实际目录及独立来源清单。
        QDateTime m_catalogAt; // 明确目录采样时间。
        QString m_statusTemplate; // 最近操作回执的源语言模板，用于热切换。
        QString m_statusDetail; // 文件/后端原始诊断，不反向猜译。
    };

    // 纯文本、可换行标签不让长路径撑宽窗口，也不解析文件内容中的HTML。
    QLabel* Label(QWidget* parent)
    {
        auto* label = new QLabel(parent); // 父窗口拥有的状态/身份标签。
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        label->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        label->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        return label;
    }

    // 入口只建立管理UI和异步读请求，不加载目标、不操作实时采样。
    ApiBehaviorRulesManager::ApiBehaviorRulesManager(QWidget* parent) : QWidget(parent)
    {
        setObjectName(QStringLiteral("ks_api_behavior_rules_manager"));
        ks::ui::StyleWorkspacePage(this, 0);
        m_profile = QDir(QCoreApplication::applicationDirPath()).filePath(QString::fromWCharArray(rules::ApiPresetProfilePath));
        m_origin = m_profile;
        auto* root = new QVBoxLayout(this); // 页签框架负责外边距，本页不重复累加。
        root->setContentsMargins(0, 0, 0, 0);
        root->setSpacing(8);
        m_identity = Label(this);
        root->addWidget(m_identity);
        auto* filter = new QHBoxLayout(); // 目录范围与搜索同排，自适应宽度。
        m_scope = new QComboBox(this);
        m_scope->addItems({QString(), QString()});
        m_filter = new QLineEdit(this);
        m_filter->setClearButtonEnabled(true);
        ks::ui::StyleSearchField(m_filter);
        filter->addWidget(m_scope);
        filter->addWidget(m_filter, 1);
        ks::ui::NormalizeToolbarRow(filter);
        root->addLayout(filter);
        m_catalogIdentity = Label(this);
        root->addWidget(m_catalogIdentity);

        // 表格与字段详情是splitter的两个直接面板，交给共享详情方案管理。
        auto* splitter = new QSplitter(this); // 只读目录及规范详情的共享分隔器。
        m_table = new ks::ui::TableActionTableView(splitter);
        m_model = new CatalogModel(m_table);
        m_table->setModel(m_model);
        m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_table->setSelectionMode(QAbstractItemView::SingleSelection);
        m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_table->verticalHeader()->hide();
        m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
        m_table->horizontalHeader()->setStretchLastSection(true);
        m_table->setColumnWidth(0, 300);
        m_fields = new ks::ui::StructuredFieldView(splitter);
        splitter->addWidget(m_table);
        splitter->addWidget(m_fields);
        root->addWidget(splitter, 1);
        auto* tableHost = ks::ui::ResultTableHost::ensure(m_table); // 静态管理目录显式None，不重复快照条。
        ks::ui::ResultTableCapabilities capabilities; // 保留共享复制、搜索及表头列选择。
        capabilities.actionBar = ks::ui::TableActionBarMode::None;
        capabilities.headerClickSorting = false;
        tableHost->bindModel(m_table->model(), {{0, QStringLiteral("ruleId")},
            {1, QStringLiteral("summary")}}, capabilities);
        m_details = ks::ui::DetailLayoutRegistry::registerStructuredHost(m_table, m_fields, this, splitter, m_table, m_fields);

        // 短条件输入使用自然高度；显式展开后的专业编辑器保留内部滚动。
        m_conditionIdentity = Label(this);
        root->addWidget(m_conditionIdentity);
        m_condition = new RuleConditionEditor(this);
        m_condition->setVariableContext(rules::RuleVariableContext::ApiObservation);
        root->addWidget(m_condition);
        auto* footer = new QWidget(this); // 固定动作与状态在专业视口外，不跟随正文滚动。
        auto* footerLayout = new QVBoxLayout(footer);
        footerLayout->setContentsMargins(0, 0, 0, 0);
        auto* actions = new ks::ui::FlowLayout(nullptr, 0, 8, 6); // 窄窗换行，不挤掉动作。
        footerLayout->addLayout(actions);
        m_merge = new QPushButton(footer);
        m_full = new QPushButton(footer);
        m_reload = new QPushButton(footer);
        m_import = new QPushButton(footer);
        m_export = new QPushButton(footer);
        m_validate = new QPushButton(footer);
        m_apply = new QPushButton(footer);
        // 简单文件动作复用现有图标资源；合入、校验及应用保留明确文字。
        for (auto* button : {m_reload, m_import, m_export}) KswordTheme::ApplyStandardIconButtonMetrics(button);
        ks::ui::SetThemeButtonIcon(m_reload, QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
        ks::ui::SetThemeButtonIcon(m_import, QIcon(QStringLiteral(":/Icon/codeeditor_open.svg")));
        ks::ui::SetThemeButtonIcon(m_export, QIcon(QStringLiteral(":/Icon/codeeditor_save_as.svg")));
        for (auto* button : {m_merge, m_full, m_reload, m_import, m_export, m_validate, m_apply}) actions->addWidget(button);
        ks::ui::NormalizeToolbarLayout(actions);
        ks::ui::ApplyFlatButtonTheme(m_apply, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        m_status = Label(footer);
        footerLayout->addWidget(m_status);
        ks::ui::StyleSecondaryFooter(footer);
        root->addWidget(footer);

        // 全文编辑器始终唯一；文件动作归管理器，避免绕过正式校验/防覆盖路径。
        m_jsonWindow = new QDialog(this);
        ks::ui::StyleSecondaryManagerWindow(m_jsonWindow);
        ks::ui::applyResponsiveWindowGeometry(m_jsonWindow, this, QSize(1000, 760), QSize(640, 480));
        auto* jsonLayout = new QVBoxLayout(m_jsonWindow); // 专业视口外围统一留白。
        jsonLayout->setContentsMargins(6, 6, 6, 6);
        m_jsonIdentity = Label(m_jsonWindow);
        jsonLayout->addWidget(m_jsonIdentity);
        m_json = new CodeEditorWidget(m_jsonWindow);
        m_json->setMaximumEditableTextBytes(ProfileBytes);
        m_json->setProperty("ksword_detail_keep_layout", true);
        m_json->setMinimumSize(0, 0);
        jsonLayout->addWidget(m_json, 1);
        m_jsonStatus = Label(m_jsonWindow);
        jsonLayout->addWidget(m_jsonStatus);
        for (auto* button : m_json->findChildren<QToolButton*>())
        {
            const auto icon = button->property("ksword_editor_icon_path").toString(); // 共享编辑壳已有文件动作身份。
            if (icon == QStringLiteral(":/Icon/codeeditor_open.svg") || icon == QStringLiteral(":/Icon/codeeditor_save.svg") ||
                icon == QStringLiteral(":/Icon/codeeditor_save_as.svg") || icon == QStringLiteral(":/Icon/codeeditor_new.svg"))
            {
                // 原快捷键及更多菜单仍点击同一按钮，只替换此宿主的文件所有者。
                disconnect(button, &QToolButton::clicked, m_json, nullptr);
                connect(button, &QToolButton::clicked, this, [this, icon]()
                {
                    if (icon == QStringLiteral(":/Icon/codeeditor_open.svg")) choose(Action::Import);
                    else if (icon == QStringLiteral(":/Icon/codeeditor_save_as.svg")) choose(Action::Export);
                    else if (icon == QStringLiteral(":/Icon/codeeditor_save.svg")) submit(Action::Apply);
                    else submit(Action::Reload);
                });
            }
        }
        // 监听已有快捷键事件，保留对象、作用域与用户重绑，不建立另一份默认键。
        for (auto* shortcut : m_json->findChildren<QShortcut*>(QString(), Qt::FindDirectChildrenOnly))
        {
            shortcut->installEventFilter(this);
        }
        m_worker = new ks::ui::AsyncOperation(this);
        m_worker->setStateChangedCallback([this]() { state(); });
        connect(m_scope, &QComboBox::currentIndexChanged, this, [this]() { rows(); });
        connect(m_filter, &QLineEdit::textChanged, this, [this]() { rows(); });
        connect(m_table->selectionModel(), &QItemSelectionModel::currentChanged, this, [this]() { select(); });
        connect(m_condition, &RuleConditionEditor::textChanged, this, [this](const QString& value)
        {
            if (!m_loading && !m_selected.isEmpty())
            {
                m_conditions.insert(m_selected, value);
                for (const auto& row : m_catalog.configured)
                    if (row.id == m_selected && row.predicate == value) m_conditions.remove(m_selected);
            }
            state();
        });
        connect(m_json, &CodeEditorWidget::contentChanged, this, [this]() { state(); });
        connect(m_merge, &QPushButton::clicked, this, [this]() { mergeCondition(); });
        connect(m_full, &QPushButton::clicked, this, [this]() { showJson(); });
        connect(m_reload, &QPushButton::clicked, this, [this]() { submit(Action::Reload); });
        connect(m_import, &QPushButton::clicked, this, [this]() { choose(Action::Import); });
        connect(m_export, &QPushButton::clicked, this, [this]() { choose(Action::Export); });
        connect(m_validate, &QPushButton::clicked, this, [this]() { submit(Action::Validate); });
        connect(m_apply, &QPushButton::clicked, this, [this]() { submit(Action::Apply); });
        labels();
        submit(Action::Reload);
    }

    // 语言切换不重载配置，也不重新创建条件或全文编辑器。
    void ApiBehaviorRulesManager::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event->type() == QEvent::LanguageChange && m_worker) labels();
    }

    // 按登记源的当前绑定路由文件动作；禁用/歧义快捷键不执行写入。
    bool ApiBehaviorRulesManager::eventFilter(QObject* watched, QEvent* event)
    {
        if (event->type() == QEvent::Shortcut && qobject_cast<QShortcut*>(watched))
        {
            const auto* shortcut = static_cast<QShortcutEvent*>(event); // 已由Qt匹配当前焦点作用域的事件。
            for (const auto& id : {QStringLiteral("editor.open"), QStringLiteral("editor.save")})
            {
                const auto binding = ks::ui::ShortcutRegistry::instance().binding(id); // 实时读取用户自定义绑定。
                if (binding.isEmpty() || binding != shortcut->key()) continue;
                if (!shortcut->isAmbiguous())
                {
                    if (id == QStringLiteral("editor.open")) choose(Action::Import);
                    else submit(Action::Apply);
                }
                return true;
            }
        }
        return QWidget::eventFilter(watched, event);
    }

    // 静态界面文案走双语source_translations，规则ID和原文保持原值。
    void ApiBehaviorRulesManager::labels()
    {
        setWindowTitle(sourceText(QStringLiteral("管理行为规则")));
        m_jsonWindow->setWindowTitle(sourceText(QStringLiteral("API 行为规则 JSON 草稿")));
        m_scope->setItemText(0, sourceText(QStringLiteral("实际配置目录")));
        m_scope->setItemText(1, sourceText(QStringLiteral("原规则与准备诊断（只读）")));
        m_filter->setPlaceholderText(sourceText(QStringLiteral("搜索规则 ID、分组或释义")));
        m_model->headings = {sourceText(QStringLiteral("规则 ID")),
            sourceText(QStringLiteral("原文释义"))};
        emit m_model->headerDataChanged(Qt::Horizontal, 0, 1);
        m_merge->setText(sourceText(QStringLiteral("合入条件草稿")));
        m_full->setText(sourceText(QStringLiteral("编辑全文 JSON")));
        m_reload->setAccessibleName(sourceText(QStringLiteral("重新加载正式配置")));
        m_import->setAccessibleName(sourceText(QStringLiteral("导入配置草稿")));
        m_export->setAccessibleName(sourceText(QStringLiteral("导出全文草稿")));
        m_validate->setText(sourceText(QStringLiteral("校验并刷新目录")));
        m_apply->setText(sourceText(QStringLiteral("验证并应用正式配置")));
        m_condition->setPlaceholderText(sourceText(QStringLiteral("选中实际配置规则后编辑条件；合入草稿后再校验或应用。")));
        for (auto* button : {m_merge, m_full, m_reload, m_import, m_export, m_validate, m_apply})
            button->setToolTip(button->text().isEmpty() ? button->accessibleName() : button->text());
        m_apply->setToolTip(sourceText(QStringLiteral("用正式加载器校验全文，再原子保存当前 profile；外部变化时保留草稿并拒绝覆盖。")));
        for (auto* button : m_json->findChildren<QToolButton*>())
        {
            const auto icon = button->property("ksword_editor_icon_path").toString(); // 只调整本宿主接管的四个文件动作提示。
            if (icon == QStringLiteral(":/Icon/codeeditor_open.svg"))
                ks::ui::ShortcutRegistry::instance().setShortcutHint(QStringLiteral("editor.open"), button, QStringLiteral("导入配置草稿"));
            else if (icon == QStringLiteral(":/Icon/codeeditor_save.svg"))
                ks::ui::ShortcutRegistry::instance().setShortcutHint(QStringLiteral("editor.save"), button, QStringLiteral("验证并应用正式配置"));
            else if (icon == QStringLiteral(":/Icon/codeeditor_save_as.svg"))
                ks::ui::ShortcutRegistry::instance().setShortcutHint(QStringLiteral("editor.save_as"), button, QStringLiteral("导出全文草稿"));
            else if (icon == QStringLiteral(":/Icon/codeeditor_new.svg"))
                ks::ui::ShortcutRegistry::instance().setShortcutHint(QStringLiteral("editor.new"), button, QStringLiteral("重新加载正式配置"));
        }
        if (!m_statusTemplate.isEmpty()) status(m_statusTemplate, m_statusDetail);
        state();
    }

    // 条件草稿按后端全局唯一ruleId保留，切换列表选择不丢失未合入编辑。
    bool ApiBehaviorRulesManager::conditionsDirty() const
    {
        for (const auto& row : m_catalog.configured)
            if (m_conditions.contains(row.id) && m_conditions.value(row.id) != row.predicate) return true;
        return false;
    }

    // 身份显示与动作资格来自实际草稿/目录关系，不用旧目录冒充当前全文支持。
    void ApiBehaviorRulesManager::state()
    {
        const bool busy = m_worker->isBusy(); // 唯一文件事务状态。
        const bool pending = conditionsDirty(); // 尚未合入全文的各条件草稿。
        const auto draft = text(); // 一次回读当前全文，避免重复复制专业文档。
        const bool current = m_catalog.valid && draft == m_snapshot; // 已校验目录是否仍对应当前全文。
        const bool dirty = pending || draft != m_savedText; // 文件草稿与条件草稿分别参与未保存状态。
        const auto identity = sourceText(QStringLiteral("正式配置：%1\n草稿来源：%2 · %3"))
            .arg(m_profile, m_origin, !m_baselineKnown ? sourceText(QStringLiteral("尚未读取正式配置基线"))
                : dirty ? sourceText(QStringLiteral("有未保存的修改")) : sourceText(QStringLiteral("与正式配置一致")));
        m_identity->setText(identity);
        m_jsonIdentity->setText(identity);
        m_catalogIdentity->setText(m_scope->currentIndex() == 0
            ? !m_catalog.valid ? sourceText(QStringLiteral("尚无成功校验的配置目录。请读取、导入或修正全文后校验。"))
            : sourceText(QStringLiteral("已校验配置：%1 条 · %2 · %3\n%4"))
                .arg(m_catalog.configured.size()).arg(m_catalog.presetSet, m_catalogAt.toString(Qt::ISODateWithMs),
                    current ? m_catalog.hash : sourceText(QStringLiteral("当前全文已变化，目录仍为上次成功校验的快照。")))
            : sourceText(QStringLiteral("原规则条目：%1 · %2\n已装载不等于输入已采集；支持范围和准备诊断请查看详情。%3"))
                .arg(m_catalog.support.size()).arg(m_catalog.supportPath, m_catalog.supportError));
        m_conditionIdentity->setText(sourceText(QStringLiteral("条件草稿：%1"))
            .arg(m_selected.isEmpty() ? sourceText(QStringLiteral("未选择可配置规则")) : m_selected));
        for (auto* button : {m_reload, m_import, m_export, m_validate, m_apply, m_full}) button->setEnabled(!busy);
        m_apply->setEnabled(!busy && m_baselineKnown && !pending);
        m_validate->setEnabled(!busy && !pending);
        m_export->setEnabled(!busy && !pending);
        m_full->setEnabled(!busy && !pending);
        m_merge->setEnabled(!busy && current && pending);
        m_scope->setEnabled(!busy);
        m_condition->setEnabled(!busy && current && m_scope->currentIndex() == 0 && !m_selected.isEmpty());
        m_json->setReadOnly(busy || pending);
        for (auto* button : {m_full, m_validate, m_export})
            button->setToolTip(pending ? sourceText(QStringLiteral("先合入条件草稿；已编辑条件按规则 ID 保留，切换选择不会丢失。"))
                : button->text().isEmpty() ? button->accessibleName() : button->text());
        m_merge->setToolTip(sourceText(QStringLiteral("将所有已编辑条件合入当前全文草稿，只替换对应字符串；不应用正式配置。")));
        if (busy) status(QStringLiteral("正在处理行为规则配置…"));
    }

    // 显式筛选只操作内存快照；详情框架在业务重建前清理旧行身份。
    void ApiBehaviorRulesManager::rows()
    {
        QSignalBlocker block(m_table->selectionModel()); // 避免重置索引时触发旧选择回读。
        m_details->prepareDataRebuild();
        const auto selected = m_selected; // 重建前保留稳定ruleId。
        const auto& source = m_scope->currentIndex() == 0 ? m_catalog.configured : m_catalog.support;
        m_model->publish(source, m_filter->text());
        int restore = -1; // 当前目录中仍可见的旧对象行。
        for (int index = 0; index < m_model->visible.size(); ++index)
        {
            if (source[m_model->visible[index]].id == selected) restore = index;
        }
        if (restore >= 0) m_table->selectRow(restore);
        block.unblock();
        select();
    }

    // 选择变化只读取对应目录值，旧条件草稿已经通过textChanged按ID保留。
    void ApiBehaviorRulesManager::select()
    {
        captureCondition();
        const auto current = m_table->currentIndex(); // 当前索引保存原目录序号。
        const auto& source = m_scope->currentIndex() == 0 ? m_catalog.configured : m_catalog.support;
        const int index = current.isValid() ? current.data(Qt::UserRole).toInt() : -1;
        m_loading = true;
        m_selected.clear();
        if (index >= 0 && index < source.size())
        {
            const auto& row = source[index]; // 真实选中行，不使用首行代替。
            m_fields->setDocument(row.details, true);
            if (m_scope->currentIndex() == 0 && row.span.length >= 2)
            {
                m_selected = row.id;
                m_condition->setText(m_conditions.value(row.id, row.predicate));
            }
            else m_condition->clear();
        }
        else
        {
            m_fields->setDocument({});
            m_condition->clear();
        }
        m_loading = false;
        state();
    }

    // 展开编辑器的通知按事件循环合并；真实操作先读取最后一次键入的完整原文。
    void ApiBehaviorRulesManager::captureCondition()
    {
        if (m_loading || m_selected.isEmpty() || !m_condition->isEnabled()) return;
        const auto current = m_condition->text(); // 此刻完整文档，不能使用上一次通知值。
        m_conditions.insert(m_selected, current);
        for (const auto& row : m_catalog.configured)
            if (row.id == m_selected && row.predicate == current) m_conditions.remove(m_selected);
    }

    // 所有已编辑条件一起合入原快照，按位置倒序替换，保持其它字节及转义形式。
    void ApiBehaviorRulesManager::mergeCondition()
    {
        if (m_worker->isBusy() || text() != m_snapshot) return;
        captureCondition();
        QVector<std::pair<Span, QString>> replacements; // 不重写整份JSON，只收集变化的字符串。
        for (const auto& row : m_catalog.configured)
        {
            if (!m_conditions.contains(row.id) || m_conditions.value(row.id) == row.predicate) continue;
            if (row.span.length < 2) return;
            QStringEncoder encoder(QStringEncoder::Utf8, QStringConverter::Flag::Stateless); // 不把非法代理项替换为问号。
            const QByteArray bytes = encoder(m_conditions.value(row.id)); // 保留多行、注释及原始条件字符。
            if (encoder.hasError())
            {
                status(QStringLiteral("条件包含无效编码，原草稿保留，请修正后重试。"));
                return;
            }
            replacements.append({row.span, Wide(json::WriteJson(json::JsonValue::makeString(bytes.toStdString())))});
        }
        std::sort(replacements.begin(), replacements.end(), [](const auto& left, const auto& right)
        {
            return left.first.begin > right.first.begin; // 倒序保证尚未替换的原选区位置有效。
        });
        auto draft = m_snapshot; // 本轮唯一完整原文副本，配置文件尚未改变。
        for (const auto& replacement : replacements) draft.replace(replacement.first.begin, replacement.first.length, replacement.second);
        m_json->setRawText(draft);
        m_conditions.clear();
        status(QStringLiteral("条件已合入全文草稿；请显式校验或应用。"));
        state();
    }

    // 替换输入需要明确同意；取消、读失败和隐藏窗口都不会丢弃现有草稿。
    bool ApiBehaviorRulesManager::replaceDraft()
    {
        if (text() == m_savedText && !conditionsDirty()) return true;
        const QPointer<ApiBehaviorRulesManager> alive(this); // 确认框嵌套事件循环保护。
        const auto answer = QMessageBox::question(this, windowTitle(),
            sourceText(QStringLiteral("当前有未保存的全文或条件草稿。成功读取后替换这些草稿，是否继续？")),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel);
        return alive && answer == QMessageBox::Yes;
    }

    // 文件选择只决定导入来源/导出目标；正式配置始终使用当前exe的profiles路径。
    void ApiBehaviorRulesManager::choose(Action action)
    {
        if (m_worker->isBusy()) return;
        const QPointer<ApiBehaviorRulesManager> alive(this); // 原生文件选择器可能关闭所属页。
        const auto filter = sourceText(QStringLiteral("API 行为规则 (*.json);;所有文件 (*)"));
        const auto path = action == Action::Import
            ? QFileDialog::getOpenFileName(this, m_import->accessibleName(), m_origin, filter)
            : QFileDialog::getSaveFileName(this, m_export->accessibleName(), QStringLiteral("behavior_analysis_api_rules.draft.json"), filter);
        if (!alive || path.isEmpty()) return;
        const QFileInfo chosen(path); // 比较规范路径，避免导出绕过验证覆盖正式文件。
        const QFileInfo formal(m_profile);
        if (action == Action::Export && (chosen.absoluteFilePath().compare(formal.absoluteFilePath(), Qt::CaseInsensitive) == 0 ||
            (!chosen.canonicalFilePath().isEmpty() && chosen.canonicalFilePath().compare(formal.canonicalFilePath(), Qt::CaseInsensitive) == 0)))
        {
            status(QStringLiteral("导出不能覆盖正式配置；请使用“验证并应用正式配置”。"));
            return;
        }
        submit(action, chosen.absoluteFilePath());
    }

    // 提交前冻结原文、基线和路径；在途时锁住编辑，完成后一次性发布对应快照。
    void ApiBehaviorRulesManager::submit(Action action, QString path)
    {
        if (m_worker->isBusy()) return;
        captureCondition();
        if ((action == Action::Reload || action == Action::Import) && !replaceDraft()) return;
        if (action != Action::Reload && action != Action::Import && conditionsDirty())
        {
            status(QStringLiteral("先合入条件草稿；已编辑条件按规则 ID 保留，切换选择不会丢失。"));
            state();
            return;
        }
        if (action == Action::Apply && !m_baselineKnown) return;
        if (action == Action::Reload) path = m_profile;
        const Request request{action, path, m_profile, text(), m_baseline, m_baselineExists}; // 所有后台数据均为值。
        m_worker->submitTransaction<Request, Result>(request, Execute,
            [this, request](const Result& result, std::uint64_t)
            {
                const bool reading = request.action == Action::Reload || request.action == Action::Import;
                if (request.action == Action::Reload)
                {
                    m_baselineKnown = result.readable || !result.exists;
                    m_baselineExists = result.exists;
                    if (result.readable) m_baseline = result.bytes;
                    if (result.readable) m_savedText = result.text;
                }
                if (reading && result.readable)
                {
                    m_json->setRawText(result.text);
                    m_origin = request.path;
                    m_conditions.clear();
                }
                if (reading || (result.valid && result.error.isEmpty()))
                {
                    // 目录和逐条准备诊断必须来自同次成功校验，不能沿用上次读取的来源组。
                    m_catalog.support = result.support;
                    m_catalog.supportPath = result.supportPath;
                    m_catalog.supportError = result.supportError;
                }
                if (result.valid && result.error.isEmpty())
                {
                    m_conditions.clear(); // 旧的未变化条件记录不重新绑定到新全文。
                    m_catalog.configured = result.configured;
                    m_catalog.hash = result.hash;
                    m_catalog.presetSet = result.presetSet;
                    m_catalog.valid = true;
                    m_snapshot = result.text;
                    m_catalogAt = QDateTime::currentDateTime();
                }
                if (request.action == Action::Apply && result.error.isEmpty())
                {
                    m_baselineKnown = m_baselineExists = true;
                    m_baseline = result.bytes;
                    m_savedText = result.text;
                }
                // 成功替换全文/目录后，不再从旧条件编辑器回收草稿，否则同ID的新规则会被旧值重新覆盖。
                // rows保留稳定选择，select在新快照上载入草稿并恢复m_loading，不额外清除用户选择。
                if ((reading && result.readable) || (result.valid && result.error.isEmpty()))
                {
                    m_loading = true;
                }
                rows();
                status(result.error.isEmpty()
                    ? request.action == Action::Apply ? QStringLiteral("正式配置已验证并原子保存；已运行采样仍保留其冻结规则身份。")
                    : request.action == Action::Export ? QStringLiteral("全文草稿已导出，正式配置未改变。")
                    : QStringLiteral("文件操作完成。实际配置目录仅列出正式加载器校验通过的条目。")
                    : QStringLiteral("操作失败：%1。草稿保留，可修正后重试。"), result.error);
                return true;
            },
            [this](std::exception_ptr)
            {
                status(QStringLiteral("规则文件操作异常，草稿保留，请重试。"));
            });
    }

    // 全文窗口只负责专业编辑视口，隐藏后保留文档；保存入口仍归同一个管理器。
    void ApiBehaviorRulesManager::showJson()
    {
        captureCondition();
        if (m_worker->isBusy() || conditionsDirty()) return;
        m_jsonWindow->show();
        m_jsonWindow->raise();
        m_jsonWindow->activateWindow();
    }

    // 同一回执在两个可见入口中同时呈现，不在全文保存失败后只更新背后的管理窗。
    void ApiBehaviorRulesManager::status(const QString& message, const QString& detail)
    {
        m_statusTemplate = message;
        m_statusDetail = detail;
        const auto rendered = detail.isEmpty() ? sourceText(message) : sourceText(message).arg(detail); // 只翻译模板。
        m_status->setText(rendered);
        m_jsonStatus->setText(rendered);
    }
}

    // 输入页签宿主并返回嵌入式管理页；复用正式规则加载器，不建立新规则引擎。
    QWidget* CreateApiBehaviorRulesManager(QWidget* parent)
    {
        return new ApiBehaviorRulesManager(parent);
    }
}
