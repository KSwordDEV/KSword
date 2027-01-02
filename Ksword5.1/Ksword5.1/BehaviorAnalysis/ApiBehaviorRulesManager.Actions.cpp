#include "../Framework.h"
#include "ApiBehaviorRulesManagerView.h"
#include "BehaviorRuleText.h"
#include "RuleConditionEditor.h"
#include "../../../shared/evidence/EvidenceJson.h"
#include "../../../shared/evidence/RuleSelectionText.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/CodeEditorWidget.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/UI_All.h"
#include "../UI/VisibleTableWidget.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDesktopServices>
#include <QDialog>
#include <QFileDialog>
#include <QFileInfo>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QSignalBlocker>
#include <QStringEncoder>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>
#include <string>
#include <utility>
#include <vector>

// 本文件：规则管理页的动作——保存、放弃、新建、恢复默认、导入导出、原文查看与按 ID 定位。
// 界面搭建与状态刷新见 ApiBehaviorRulesManager.cpp。
namespace ks::behavior_analysis::rules_manager_detail
{
namespace
{
    namespace json = Ksword::Evidence;
    using ks::i18n::sourceText;

    constexpr auto kOriginalPrefix = "ksword.sandbox.original."; // 命中结果里导入原规则 ID 的前缀。
}
    // 把全部条件修改按位置倒序替换回校验快照，其它字节保持原样。
    bool ApiBehaviorRulesManager::mergeCondition()
    {
        captureCondition();
        if (!conditionsDirty())
        {
            return true;
        }
        if (text() != m_snapshot)
        {
            status(QStringLiteral("JSON 已在编辑窗口修改，条件修改无法合入。先保存或放弃 JSON 的修改。"), {}, false,
                ks::ui::StatusRole::Error);
            return false;
        }
        QVector<std::pair<Span, QString>> replacements; // 要替换的字符串及新值。
        for (const auto& row : m_catalog.configured)
        {
            if (!m_conditions.contains(row.id) || m_conditions.value(row.id) == row.predicate)
            {
                continue;
            }
            if (row.span.length < 2)
            {
                status(QStringLiteral("规则 %1 的条件不能在这里修改。"), row.id, false, ks::ui::StatusRole::Error);
                return false;
            }
            QStringEncoder encoder(QStringEncoder::Utf8, QStringConverter::Flag::Stateless); // 严格编码，不替换非法字符。
            const QByteArray bytes = encoder(m_conditions.value(row.id)); // 新条件的 UTF-8。
            if (encoder.hasError())
            {
                status(QStringLiteral("条件含有无效字符，修改已保留，请修正后重试。"), {}, false, ks::ui::StatusRole::Error);
                return false;
            }
            replacements.append({row.span, QString::fromStdString(json::WriteJson(json::JsonValue::makeString(bytes.toStdString())))});
        }
        std::sort(replacements.begin(), replacements.end(), [](const auto& left, const auto& right)
        {
            return left.first.begin > right.first.begin; // 倒序替换，前面的位置保持有效。
        });
        auto draft = m_snapshot; // 校验快照副本。
        for (const auto& replacement : replacements)
        {
            draft.replace(replacement.first.begin, replacement.first.length, replacement.second);
        }
        m_json->setRawText(draft);
        m_conditions.clear();
        return true;
    }

    // 有未保存修改时确认替换；按钮写动作本身。
    bool ApiBehaviorRulesManager::replaceDraft()
    {
        if (text() == m_savedText && !conditionsDirty())
        {
            return true;
        }
        return AskRuleChoice(this, windowTitle(),
            sourceText(QStringLiteral("当前有未保存的规则修改，继续会用读取的内容替换它们。")),
            sourceText(QStringLiteral("替换后无法撤销。需要保留时先导出规则。")),
            {sourceText(QStringLiteral("替换草稿"))}) == 0;
    }

    // 导入：只把外部文件载入草稿，保存前不影响正式规则。
    void ApiBehaviorRulesManager::chooseImport()
    {
        if (m_worker->isBusy())
        {
            return;
        }
        const QPointer<ApiBehaviorRulesManager> alive(this); // 文件选择器的嵌套事件循环保护。
        const auto path = QFileDialog::getOpenFileName(this, m_import->accessibleName(), m_origin.isEmpty() ? m_profile : m_origin,
            sourceText(QStringLiteral("行为规则 (*.json);;所有文件 (*)"))); // 用户选择的文件。
        if (!alive || path.isEmpty())
        {
            return;
        }
        submit(Action::Import, QFileInfo(path).absoluteFilePath());
    }

    // 导出：不允许覆盖正式规则文件和默认规则备份。
    void ApiBehaviorRulesManager::chooseExport(bool formalBackup)
    {
        if (m_worker->isBusy())
        {
            return;
        }
        const QPointer<ApiBehaviorRulesManager> alive(this); // 文件选择器的嵌套事件循环保护。
        const auto suggested = formalBackup ? QStringLiteral("behavior_analysis_api_rules.backup.json")
            : QStringLiteral("behavior_analysis_api_rules.draft.json"); // 建议文件名。
        const auto path = QFileDialog::getSaveFileName(this, m_export->accessibleName(), suggested,
            sourceText(QStringLiteral("行为规则 (*.json);;所有文件 (*)"))); // 导出目标。
        if (!alive || path.isEmpty())
        {
            return;
        }
        const QFileInfo chosen(path); // 规范化后比较，防止经导出覆盖正式规则。
        for (const auto& protectedPath : {m_profile, m_defaultPath})
        {
            const QFileInfo target(protectedPath); // 受保护的文件。
            if (chosen.absoluteFilePath().compare(target.absoluteFilePath(), Qt::CaseInsensitive) == 0 ||
                (!chosen.canonicalFilePath().isEmpty() &&
                    chosen.canonicalFilePath().compare(target.canonicalFilePath(), Qt::CaseInsensitive) == 0))
            {
                status(QStringLiteral("不能导出到正式规则文件或默认规则备份，请换一个位置。"), {}, false, ks::ui::StatusRole::Error);
                return;
            }
        }
        submit(Action::Export, chosen.absoluteFilePath(), true,
            formalBackup ? std::optional<QString>(m_savedText) : std::nullopt);
    }

    // 保存：合入条件 → 确认影响范围 → 校验并原子保存。
    void ApiBehaviorRulesManager::saveRules()
    {
        if (m_worker->isBusy() || !mergeCondition())
        {
            return;
        }
        if (!m_baselineKnown)
        {
            status(QStringLiteral("规则文件还没有读取成功，先点重新读取。"), {}, false, ks::ui::StatusRole::Warning);
            return;
        }
        if (text() == m_savedText)
        {
            status(QStringLiteral("没有需要保存的修改。"));
            state();
            return;
        }
        const int choice = AskRuleChoice(this, sourceText(QStringLiteral("保存行为规则")),
            sourceText(QStringLiteral("保存后，新开始的监控会使用修改后的规则；已有采样保持原样。")),
            sourceText(QStringLiteral("规则文件：%1\n保存前可以先导出当前规则作为备份。")).arg(m_profile),
            {sourceText(QStringLiteral("保存规则")), sourceText(QStringLiteral("先导出备份"))}); // 用户选择。
        if (choice == 1)
        {
            chooseExport(true);
            return;
        }
        if (choice == 0)
        {
            submit(Action::Apply, {}, true);
        }
    }

    // 放弃修改：确认后重新读取规则文件。
    void ApiBehaviorRulesManager::discardChanges()
    {
        if (m_worker->isBusy() || (text() == m_savedText && !conditionsDirty()))
        {
            return;
        }
        const int choice = AskRuleChoice(this, windowTitle(), sourceText(QStringLiteral("放弃对规则的全部修改？")),
            sourceText(QStringLiteral("会重新读取已保存的规则，未保存的条件和 JSON 修改都会丢失。")),
            {sourceText(QStringLiteral("放弃修改"))}); // 用户选择。
        if (choice == 0)
        {
            submit(Action::Reload, {}, true);
        }
    }

    // JSON 窗口的“新建”：确认后换成空白草稿，保存前不影响正式规则。
    void ApiBehaviorRulesManager::newDraft()
    {
        if (m_worker->isBusy())
        {
            return;
        }
        if ((text() != m_savedText || conditionsDirty()) &&
            AskRuleChoice(m_jsonWindow->isVisible() ? static_cast<QWidget*>(m_jsonWindow) : this, windowTitle(),
                sourceText(QStringLiteral("放弃当前修改并新建空白草稿？")),
                sourceText(QStringLiteral("未保存的修改会丢失。")), {sourceText(QStringLiteral("新建草稿"))}) != 0)
        {
            return;
        }
        m_conditions.clear();
        m_json->setRawText(QString());
        m_origin.clear();
        status(QStringLiteral("已新建空白草稿。写好规则后点“检查规则”。"));
        state();
    }

    // 恢复默认：把默认规则备份载入草稿，需要再点“保存规则”才生效。
    void ApiBehaviorRulesManager::restoreDefault()
    {
        if (m_worker->isBusy() || !m_defaultExists)
        {
            return;
        }
        const int choice = AskRuleChoice(this, windowTitle(), sourceText(QStringLiteral("用默认规则替换当前草稿？")),
            sourceText(QStringLiteral("默认规则是第一次保存修改前自动备份的原始规则。载入后点“保存规则”才会生效。")),
            {sourceText(QStringLiteral("载入默认规则"))}); // 用户选择。
        if (choice == 0)
        {
            submit(Action::Import, m_defaultPath, true);
        }
    }

    // 提交事务：冻结草稿、基线与路径；完成后一次性发布结果。
    void ApiBehaviorRulesManager::submit(Action action, QString path, bool confirmed, std::optional<QString> overrideText)
    {
        if (m_worker->isBusy())
        {
            return;
        }
        if ((action == Action::Reload || action == Action::Import) && !confirmed && !replaceDraft())
        {
            return;
        }
        if ((action == Action::Validate || action == Action::Apply || (action == Action::Export && !overrideText)) &&
            !mergeCondition())
        {
            return;
        }
        if (action == Action::Apply && !m_baselineKnown)
        {
            return;
        }
        if (action == Action::Reload)
        {
            path = m_profile;
        }
        Request request; // 全部为值的冻结请求。
        request.action = action;
        request.path = path;
        request.profile = m_profile;
        request.defaultPath = m_defaultPath;
        request.text = overrideText ? *overrideText : text();
        request.baseline = m_baseline;
        request.baselineExists = m_baselineExists;
        // 来源规则包较大：首次读取和点“重新读取”时加载，“放弃修改”触发的重读沿用已加载的列表。
        request.loadSources = action == Action::Reload && (!m_catalog.sourcesLoaded || !confirmed);
        m_worker->submitTransaction<Request, Result>(request, rules_catalog::Execute,
            [this, request](const Result& result, std::uint64_t)
            {
                const bool reading = request.action == Action::Reload || request.action == Action::Import; // 读取类动作。
                if (request.action == Action::Reload)
                {
                    m_baselineKnown = result.readable || !result.exists;
                    m_baselineExists = result.exists;
                    if (result.readable)
                    {
                        m_baseline = result.bytes;
                        m_savedText = result.text;
                    }
                }
                if (reading && result.readable)
                {
                    m_json->setRawText(result.text);
                    m_origin = request.path;
                    m_conditions.clear();
                }
                if (result.valid && result.error.isEmpty())
                {
                    m_conditions.clear();
                    m_catalog.configured = result.configured;
                    m_catalog.hash = result.hash;
                    m_catalog.presetSet = result.presetSet;
                    m_catalog.expressionProfile = result.expressionProfile;
                    m_catalog.warnings = result.warnings;
                    m_catalog.valid = true;
                    m_snapshot = result.text;
                    // 规则选择器：启用列与来源开关按刚检查通过的草稿刷新。
                    applySelection(m_snapshot);
                }
                if (result.sourcesLoaded)
                {
                    m_catalog.sourcesLoaded = true;
                    m_catalog.sources = result.sources;
                    m_catalog.sourcesError = result.sourcesError;
                    m_catalog.sourcesSha256 = result.sourcesSha256;
                }
                m_defaultExists = result.defaultExists;
                if (request.action == Action::Apply && result.error.isEmpty())
                {
                    m_baselineKnown = m_baselineExists = true;
                    m_baseline = result.bytes;
                    m_savedText = result.text;
                    m_origin = m_profile;
                }
                // 新目录发布后不从旧编辑器回收草稿，避免旧条件覆盖同 ID 的新规则。
                if ((reading && result.readable) || (result.valid && result.error.isEmpty()))
                {
                    m_loading = true;
                }
                rows();
                // 结果提示：成功的读取不再显示固定句子，只在需要用户行动时提示。
                if (!result.error.isEmpty())
                {
                    status(QStringLiteral("%1\n草稿已保留。"), result.error, true, ks::ui::StatusRole::Error);
                }
                else if (request.action == Action::Apply)
                {
                    status(QStringLiteral("规则已保存。新开始的监控会使用新规则，已有采样不变。"), {}, false, ks::ui::StatusRole::Success);
                }
                else if (request.action == Action::Export)
                {
                    status(QStringLiteral("已导出到 %1。正式规则没有改变。"), request.path, false, ks::ui::StatusRole::Success);
                }
                else if (request.action == Action::Validate)
                {
                    status(QStringLiteral("检查通过，共 %1 条规则。点“保存规则”后生效。"),
                        QString::number(result.configured.size()), false, ks::ui::StatusRole::Success);
                }
                else if (request.action == Action::Import)
                {
                    status(QStringLiteral("已载入 %1。确认无误后点“保存规则”生效。"), QFileInfo(request.path).fileName(),
                        false, ks::ui::StatusRole::Info);
                }
                else
                {
                    status(QString());
                }
                if (!m_pendingSelection.isEmpty() && reading)
                {
                    const auto pending = std::exchange(m_pendingSelection, QString()); // 目录就绪前收到的定位请求。
                    selectRule(pending);
                }
                return true;
            },
            [this](std::exception_ptr)
            {
                status(QStringLiteral("处理规则文件时出错，草稿已保留，请重试。"), {}, false, ks::ui::StatusRole::Error);
            });
    }

    // JSON 窗口：先把条件修改写回全文，再打开。
    void ApiBehaviorRulesManager::showJson()
    {
        if (m_worker->isBusy() || !mergeCondition())
        {
            return;
        }
        m_jsonWindow->show();
        m_jsonWindow->raise();
        m_jsonWindow->activateWindow();
    }

    // 只读查看所选规则的完整原文；窗口复用，内容每次替换。
    void ApiBehaviorRulesManager::showOriginal()
    {
        const auto* row = currentRow(); // 当前规则。
        if (!row)
        {
            return;
        }
        if (!m_originalWindow)
        {
            m_originalWindow = new QDialog(this);
            ks::ui::StyleSecondaryManagerWindow(m_originalWindow);
            ks::ui::applyResponsiveWindowGeometry(m_originalWindow, this, QSize(860, 640), QSize(520, 360));
            auto* layout = new QVBoxLayout(m_originalWindow); // 外围 6px 留白。
            layout->setContentsMargins(6, 6, 6, 6);
            m_originalView = new CodeEditorWidget(m_originalWindow);
            m_originalView->setReadOnly(true);
            m_originalView->setReadOnlyExportEnabled(true);
            m_originalView->setProperty("ksword_detail_keep_layout", true);
            layout->addWidget(m_originalView, 1);
        }
        m_originalWindow->setWindowTitle(sourceText(QStringLiteral("规则原文：%1")).arg(rules_catalog::DisplayName(*row)));
        m_originalView->setRawText(row->predicate);
        m_originalWindow->show();
        m_originalWindow->raise();
        m_originalWindow->activateWindow();
    }

    // 打开来源规则原文链接；链接来自规则包，只接受 http(s)。
    void ApiBehaviorRulesManager::openOriginalUrl()
    {
        const auto* row = currentRow(); // 当前规则。
        const QUrl url(row ? row->url : QString()); // 原规则页面。
        if (!url.isValid() || (url.scheme() != QStringLiteral("https") && url.scheme() != QStringLiteral("http")))
        {
            status(QStringLiteral("这条规则没有可打开的原文链接。"), {}, false, ks::ui::StatusRole::Warning);
            return;
        }
        if (!QDesktopServices::openUrl(url))
        {
            status(QStringLiteral("无法打开浏览器。可在详情里复制原规则链接。"), {}, false, ks::ui::StatusRole::Warning);
        }
    }

    // 定位规则：先查规则文件，再查来源规则；目录未就绪时记住请求。
    bool ApiBehaviorRulesManager::selectRule(const QString& ruleId)
    {
        if (ruleId.isEmpty())
        {
            return false;
        }
        const auto stripped = ruleId.startsWith(QLatin1String(kOriginalPrefix))
            ? ruleId.mid(QLatin1String(kOriginalPrefix).size()) : QString(); // 导入原规则的原 ID。
        const auto find = [](const QVector<RuleRow>& rows, const QString& id, const QString& group) -> QString
        {
            for (const auto& row : rows)
            {
                if (row.id == id && (group.isEmpty() || row.group == group))
                {
                    return row.key;
                }
            }
            return {};
        }; // 返回命中行的稳定键。
        int scope = -1; // 目标范围。
        QString key = find(m_catalog.configured, ruleId, {}); // 目标行的稳定键。
        if (!key.isEmpty())
        {
            scope = 0;
        }
        else if (!stripped.isEmpty() && !(key = find(m_catalog.configured, stripped, QStringLiteral("sandboxOriginalRules"))).isEmpty())
        {
            scope = 0;
        }
        else if (!(key = find(m_catalog.sources, ruleId, {})).isEmpty())
        {
            scope = 1;
        }
        if (scope < 0)
        {
            // 目录还在读取或来源规则尚未加载：读完后再选中。
            if (m_worker->isBusy() || !m_catalog.valid || !m_catalog.sourcesLoaded)
            {
                m_pendingSelection = ruleId;
                return true;
            }
            status(QStringLiteral("规则 %1 不在当前规则文件中，可能已被修改或删除。"), ruleId, false, ks::ui::StatusRole::Warning);
            return false;
        }
        // 切到目标范围、清空搜索后按稳定键选中。
        m_selectedKey = key;
        {
            const QSignalBlocker blockFilter(m_filter); // 一次重建即可。
            const QSignalBlocker blockScope(m_scope);
            m_filter->clear();
            m_scope->setCurrentIndex(scope);
        }
        rows();
        const auto index = m_table->currentIndex(); // 恢复后的当前项。
        if (index.isValid())
        {
            m_table->scrollTo(index, QAbstractItemView::PositionAtCenter);
        }
        return true;
    }

    // 启用列勾选：停用写入规则 ID，启用时把两种写法都移出；整源停用与分类规则由模型挡住。
    void ApiBehaviorRulesManager::toggleRule(int entry, bool enabled)
    {
        const auto& source = scopeRows(); // 当前范围目录。
        if (entry < 0 || entry >= source.size())
        {
            return;
        }
        const auto ids = rules_catalog::SelectionIds(source[entry]); // 停用列表里可能出现的写法。
        if (enabled)
        {
            rewriteSelection(Ksword::Evidence::RuleSelection::kDisabledRulesKey.data(), {}, ids);
        }
        else
        {
            rewriteSelection(Ksword::Evidence::RuleSelection::kDisabledRulesKey.data(), {ids.first()}, {});
        }
    }

    // 来源开关：整源停用写入 disabledSources；失败时把勾选框恢复成草稿里的真实状态。
    void ApiBehaviorRulesManager::toggleSource(const QString& sourceId, bool enabled)
    {
        const bool changed = enabled
            ? rewriteSelection(Ksword::Evidence::RuleSelection::kDisabledSourcesKey.data(), {}, {sourceId})
            : rewriteSelection(Ksword::Evidence::RuleSelection::kDisabledSourcesKey.data(), {sourceId}, {}); // 是否改写成功。
        if (!changed)
        {
            sourceBar();
        }
    }

    // 改写草稿里的一个停用列表：先合入条件修改，只替换这个数组的文本，再提交检查刷新目录。
    bool ApiBehaviorRulesManager::rewriteSelection(const char* key, const QStringList& add, const QStringList& remove)
    {
        if (m_worker->isBusy() || !mergeCondition())
        {
            return false;
        }
        std::vector<std::string> addList; // 要加入的 ID（UTF-8）。
        for (const auto& id : add)
        {
            addList.push_back(id.toStdString());
        }
        std::vector<std::string> removeList; // 要移出的 ID（UTF-8）。
        for (const auto& id : remove)
        {
            removeList.push_back(id.toStdString());
        }
        const auto updated = Ksword::Evidence::RuleSelection::UpdateTopLevelStringList(text().toStdString(), key, addList, removeList); // 改写后的全文。
        if (!updated)
        {
            status(QStringLiteral("JSON 草稿现在无法解析，先在“编辑 JSON（高级）”里修正，再启用或停用规则。"), {}, false,
                ks::ui::StatusRole::Error);
            return false;
        }
        const auto draft = QString::fromStdString(*updated); // 新草稿。
        m_json->setRawText(draft);
        applySelection(draft);
        // 详情里的“运行状态”立即跟着变；此时目录与表格仍对应同一份快照。
        if (const auto* row = currentRow())
        {
            m_fields->setDocument(ruleDocument(*row), true);
        }
        submit(Action::Validate);
        return true;
    }

    // 从草稿读出两个停用列表；草稿无法解析时读到空列表（全部显示为启用），检查失败会另行提示。
    void ApiBehaviorRulesManager::applySelection(const QString& text)
    {
        const auto bytes = text.toStdString(); // 草稿 UTF-8 全文。
        QSet<QString> disabledRules; // 停用的规则 ID。
        for (const auto& id : Ksword::Evidence::RuleSelection::ReadTopLevelStringList(bytes,
            Ksword::Evidence::RuleSelection::kDisabledRulesKey).values)
        {
            disabledRules.insert(QString::fromStdString(id));
        }
        QSet<QString> disabledSources; // 停用的来源 ID。
        for (const auto& id : Ksword::Evidence::RuleSelection::ReadTopLevelStringList(bytes,
            Ksword::Evidence::RuleSelection::kDisabledSourcesKey).values)
        {
            disabledSources.insert(QString::fromStdString(id));
        }
        m_model->setSelection(disabledRules, disabledSources);
        sourceBar();
    }

    // 来源开关：来源集合变化时重建勾选框，否则只同步勾选、条数与当前语言文字。
    void ApiBehaviorRulesManager::sourceBar()
    {
        QStringList ids; // 当前范围里出现的来源，按首次出现顺序（KSword 自带与分类规则不参与）。
        QHash<QString, qsizetype> counts; // 每个来源的规则条数。
        for (const auto& row : scopeRows())
        {
            if (row.sourceId.isEmpty() || rules_catalog::IsClassificationGroup(row.group))
            {
                continue;
            }
            if (!counts.contains(row.sourceId))
            {
                ids << row.sourceId;
            }
            ++counts[row.sourceId];
        }
        if (ids != m_sourceIds)
        {
            qDeleteAll(m_sourceChecks);
            m_sourceChecks.clear();
            for (const auto& id : ids)
            {
                auto* check = new QCheckBox(m_sourceBar); // 一个来源的整体开关。
                m_sourceBar->layout()->addWidget(check);
                // clicked 只在用户操作时发出，程序同步勾选不会反过来改草稿。
                connect(check, &QCheckBox::clicked, this, [this, id](bool checked) { toggleSource(id, checked); });
                m_sourceChecks.append(check);
            }
            m_sourceIds = ids;
        }
        for (qsizetype index = 0; index < m_sourceChecks.size(); ++index)
        {
            auto* check = m_sourceChecks[index]; // 当前来源的开关。
            const auto& id = m_sourceIds[index]; // 来源 ID。
            check->setText(sourceText(QStringLiteral("%1（%2 条）")).arg(rules_catalog::DisplaySourceName(id)).arg(counts.value(id)));
            check->setToolTip(sourceText(QStringLiteral("勾选表示运行这个来源的全部规则；取消勾选后整个来源停用，保存规则后生效")));
            const QSignalBlocker block(check); // 同步勾选不触发信号。
            check->setChecked(!m_model->disabledSources.contains(id));
        }
        m_sourceBar->setVisible(!m_sourceIds.isEmpty());
    }

}
