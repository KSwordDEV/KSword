#include "ShortcutRegistry.h"
#include "MemoryWorkbench/WorkbenchActions.h"
#include "../Framework/BackgroundTaskRegistry.h"
#include "../Internationalization/LanguageManager.h"

#include <QAction>
#include <QCoreApplication>
#include <QKeyEvent>
#include <QSettings>
#include <QScopedValueRollback>
#include <QShortcut>
#include <QEvent>
#include <algorithm>

namespace ks::ui
{
    namespace
    {
        ShortcutRegistry::Setter shortcutSetter(QShortcut* shortcut)
        {
            const auto originalKeys = shortcut->keys();
            const QKeySequence originalPrimary = shortcut->key();
            return [shortcut, originalKeys, originalPrimary](const QKeySequence& keys, QString*) {
                // Platform standard keys may have alternatives (for example Ctrl+Insert).
                // A default binding preserves them; a custom/empty binding is explicit.
                if (keys == originalPrimary) shortcut->setKeys(originalKeys);
                else shortcut->setKey(keys);
                return true;
            };
        }

        // ListContextOverlaps 作用：判断“列表页”作用域（list，挂在各列表页表格与详情的分隔器上）是否与另一作用域同处生效。
        // 入参 first / second：两个动作的作用域。返回：一方是 list、另一方是进程列表、文件浏览器、注册表编辑器或文本编辑器时为 true。
        // 内存工作台不在任何列表页分隔器内，且默认同样使用 Ctrl+I，不算重叠。
        bool ListContextOverlaps(const QString& first, const QString& second)
        {
            // pageContext：可能与列表页分隔器同处焦点链的页面作用域。
            const auto pageContext = [](const QString& context) {
                return context == QStringLiteral("process") || context == QStringLiteral("file")
                    || context == QStringLiteral("registry") || context == QStringLiteral("editor");
            };
            const QString listContext = QStringLiteral("list"); // listContext：列表页作用域名。
            return (first == listContext && pageContext(second)) || (second == listContext && pageContext(first));
        }
    }
    void InstallCommonShortcutCatalog()
    {
        auto& registry = ShortcutRegistry::instance();
        static QPointer<ShortcutRegistry> installed;
        if (installed == &registry) return;
        installed = &registry;
        struct Spec { const char* id; const char* title; const char* context; const char* keys; };
        static const Spec specs[] = {
            {"editor.find", "查找文本", "editor", "Ctrl+F"},
            {"editor.replace", "替换文本", "editor", "Ctrl+H"},
            {"editor.goto", "跳转到行", "editor", "Ctrl+G"},
            {"editor.next", "下一个匹配", "editor", "F3"},
            {"editor.previous", "上一个匹配", "editor", "Shift+F3"},
            {"editor.save", "保存文本", "editor", "Ctrl+S"},
            {"editor.open", "打开文本", "editor", "Ctrl+O"},
            {"editor.new", "新建文本", "editor", "Ctrl+N"},
            {"editor.save_as", "文本另存为", "editor", "Ctrl+Shift+S"},
            {"editor.copy", "复制文本", "editor", "Ctrl+C"},
            {"file.path", "编辑文件路径", "file", "Alt+D"},
            {"file.open", "打开文件", "file", "Return"},
            {"file.rename", "重命名文件", "file", "F2"},
            {"file.delete", "删除文件", "file", "Del"},
            {"file.copy", "复制文件", "file", "Ctrl+C"},
            {"file.properties", "打开文件属性", "file", "Alt+Return"},
            {"registry.path", "编辑注册表路径", "registry", "Ctrl+L"},
            {"registry.rename", "重命名注册表对象", "registry", "F2"},
            {"registry.refresh", "刷新注册表", "registry", "F5"},
            {"registry.new_tab", "新建注册表位置页", "registry", "Ctrl+T"},
            {"registry.apply", "应用注册表修改", "registry", "Ctrl+S"},
            {"process.terminate", "结束选中进程", "process", "Alt+E"},
            {"detail.toggle", "展开或收起当前行详情", "list", "Ctrl+I"},
            {"detail.focus", "在列表与详情之间切换焦点", "list", "Ctrl+Shift+I"},
            {"debug.step", "内存调试单步", "debug", "F7"},
            {"debug.continue", "内存调试继续", "debug", "F9"},
            {"debug.pause", "内存调试暂停", "debug", "F12"}
        };
        for (const Spec& spec : specs)
            registry.define({QString::fromLatin1(spec.id), QString::fromUtf8(spec.title), QString::fromLatin1(spec.context),
                {}, QKeySequence::fromString(QString::fromLatin1(spec.keys), QKeySequence::PortableText), {}});
        registry.define({QStringLiteral("file.open_keypad"), QStringLiteral("打开文件（小键盘 Enter）"), QStringLiteral("file"),
            {}, QKeySequence(Qt::Key_Enter), {}});
        const QString floatingContext = QStringLiteral("hardware.utilization.floating");
        registry.define({QStringLiteral("hardware.utilization.floating.zoom_in"), QStringLiteral("放大"),
            floatingContext, {}, QKeySequence(Qt::CTRL | Qt::Key_Equal), {}});
        registry.define({QStringLiteral("hardware.utilization.floating.zoom_out"), QStringLiteral("缩小"),
            floatingContext, {}, QKeySequence(Qt::CTRL | Qt::Key_Minus), {}});
        registry.define({QStringLiteral("hardware.utilization.floating.reset_size_opacity"), QStringLiteral("重置大小和透明度"),
            floatingContext, {}, QKeySequence(Qt::CTRL | Qt::Key_0), {}});
        registry.define({QStringLiteral("hardware.utilization.floating.more_transparent"), QStringLiteral("更透明"),
            floatingContext, {}, QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_Equal), {}});
        registry.define({QStringLiteral("hardware.utilization.floating.less_transparent"), QStringLiteral("更不透明"),
            floatingContext, {}, QKeySequence(Qt::CTRL | Qt::SHIFT | Qt::Key_Minus), {}});
        registry.define({QStringLiteral("hardware.utilization.floating.close"), QStringLiteral("关闭悬浮窗"),
            floatingContext, {}, QKeySequence(Qt::Key_Escape), {}});
        RegisterWorkbenchShortcutCatalog();
    }

    ShortcutRegistry& ShortcutRegistry::instance()
    {
        static QPointer<ShortcutRegistry> registry;
        if (!registry) registry = new ShortcutRegistry(QCoreApplication::instance());
        return *registry;
    }

    ShortcutRegistry::ShortcutRegistry(QObject* parent, QString settingsPath)
        : QObject(parent), m_settingsPath(settingsPath.isEmpty()
            ? BackgroundTaskRegistry::defaultSettingsPath() : std::move(settingsPath))
    {
    }

    bool ShortcutRegistry::define(Command command)
    {
        if (command.id.isEmpty() || command.title.isEmpty() || command.context.isEmpty()) return false;
        auto existing = m_entries.constFind(command.id);
        if (existing != m_entries.cend())
            return existing->command.context == command.context && existing->command.defaults == command.defaults;
        command.binding = command.defaults;
        // 冲突字段只由登记表裁决写入；调用方传入的旧快照值一律清掉。
        command.conflictState = ConflictState::None;
        command.blockedBinding = {};
        command.conflictIds.clear();
        QSettings settings(m_settingsPath, QSettings::IniFormat);
        const QString key = QStringLiteral("shortcuts/") + command.id;
        if (command.editable && settings.contains(key))
        {
            const QString saved = settings.value(key).toString();
            const QKeySequence keys = QKeySequence::fromString(saved, QKeySequence::PortableText);
            if ((saved.isEmpty() || !keys.isEmpty()) && (command.sequence || keys.count() <= 1))
                command.binding = keys;
        }
        const QString id = command.id;
        m_entries.insert(id, {std::move(command), {}});
        // effective：新动作的生效绑定（已保存的自定义值或默认值）。
        // 与已登记动作冲突时按统一规则裁决，结果与登记先后无关；默认键因冲突暂停时不写入设置。
        const QKeySequence effective = m_entries[id].command.binding;
        if (!effective.isEmpty())
        {
            settle(id, effective);
        }
        // 固定手势登记时可能让某个自定义绑定让位，改变其它未启用动作的占用者，统一重新裁决一次。
        settleBlockedBindings();
        ++m_revision;
        return true;
    }

    bool ShortcutRegistry::attach(const QString& id, QObject* owner, Setter setter)
    {
        auto it = m_entries.find(id);
        if (it == m_entries.end() || !owner || owner->thread() != thread() || !setter) return false;
        for (const Target& target : it->targets) if (target.owner == owner) return true;
        QString error;
        if (!setter(it->command.binding, &error)) return false;
        m_entries[id].targets.push_back({owner, std::move(setter)});
        connect(owner, &QObject::destroyed, this, [this, id]() {
            auto entry = m_entries.find(id);
            if (entry == m_entries.end()) return;
            auto& targets = entry->targets;
            targets.erase(std::remove_if(targets.begin(), targets.end(),
                [](const Target& target) { return target.owner.isNull(); }), targets.end());
            ++m_revision;
        });
        ++m_revision;
        return true;
    }

    bool ShortcutRegistry::bindAction(const QString& id, const QString& title, const QString& context, QAction* action)
    {
        if (!action || !define({id, title, context, {}, action->shortcut(), {}})) return false;
        const QString description = action->toolTip() == action->text() ? title : action->toolTip();
        const bool attached = attach(id, action, [action](const QKeySequence& keys, QString*) { action->setShortcut(keys); return true; });
        if (attached) setShortcutHint(id, action, description);
        return attached;
    }

    void ShortcutRegistry::setShortcutHint(const QString& id, QObject* owner, const QString& description)
    {
        if (!owner || !m_entries.contains(id)) return;
        const bool observed = m_hints.contains(owner);
        m_hints.insert(owner, {id, description, owner});
        if (observed) { refreshToolTips(id, owner); return; }
        owner->installEventFilter(this);
        if (owner->parent() && owner->parent()->inherits("QMenu")) owner->parent()->installEventFilter(this);
        connect(owner, &QObject::destroyed, this, [this, owner]() { m_hints.remove(owner); });
        refreshToolTips(id, owner);
    }

    void ShortcutRegistry::refreshToolTips(const QString& id, QObject* owner)
    {
        if (m_updatingHints) return;
        QScopedValueRollback<bool> updating(m_updatingHints, true);
        const auto hints = owner ? (m_hints.contains(owner) ? QList<Hint>{m_hints.value(owner)} : QList<Hint>{}) : m_hints.values();
        for (const Hint& hint : hints)
        {
            if (!hint.owner || (!id.isEmpty() && hint.id != id)) continue;
            QString text = i18n::displayText(hint.description);
            const QString keys = binding(hint.id).toString(QKeySequence::NativeText);
            if (!keys.isEmpty()) text += QLatin1Char('\n') + keys;
            if (hint.owner->property("toolTip").toString() != text) hint.owner->setProperty("toolTip", text);
        }
    }

    bool ShortcutRegistry::eventFilter(QObject* owner, QEvent* event)
    {
        if (event->type() == QEvent::LanguageChange || event->type() == QEvent::ToolTip || event->type() == QEvent::Show)
        {
            refreshToolTips({}, owner);
            if (owner->inherits("QMenu"))
                for (QObject* action : owner->children()) refreshToolTips({}, action);
        }
        return QObject::eventFilter(owner, event);
    }

    bool ShortcutRegistry::bindShortcut(const QString& id, const QString& title, const QString& context, QShortcut* shortcut)
    {
        if (!shortcut || !define({id, title, context, {}, shortcut->key(), {}})) return false;
        return attach(id, shortcut, shortcutSetter(shortcut));
    }

    bool ShortcutRegistry::bindDefaultShortcut(const QString& context, QShortcut* shortcut)
    {
        InstallCommonShortcutCatalog();
        if (!shortcut) return false;
        for (const auto& command : snapshot())
            if (command.context == context && command.defaults == shortcut->key())
                return attach(command.id, shortcut, shortcutSetter(shortcut));
        return false;
    }

    QVector<ShortcutRegistry::Command> ShortcutRegistry::snapshot() const
    {
        QVector<Command> result;
        for (const Entry& entry : m_entries)
        {
            Command command = entry.command;
            for (const Target& target : entry.targets)
                if (target.owner)
                {
                    ++command.targets;
                    if (const auto* shortcut = qobject_cast<QShortcut*>(target.owner.data()))
                        for (const QKeySequence& keys : shortcut->keys())
                            if (!keys.isEmpty() && keys != command.binding)
                                command.alternateBindings.append(keys.toString(QKeySequence::NativeText));
                }
            command.alternateBindings.removeDuplicates();
            result.push_back(std::move(command));
        }
        std::sort(result.begin(), result.end(), [](const Command& a, const Command& b) { return a.id < b.id; });
        return result;
    }

    QKeySequence ShortcutRegistry::binding(const QString& id) const
    {
        auto it = m_entries.constFind(id);
        return it == m_entries.cend() ? QKeySequence{} : it->command.binding;
    }

    bool ShortcutRegistry::matches(const QString& id, const QKeyEvent* event) const
    {
        const QKeySequence keys = binding(id);
        if (!event || keys.count() != 1) return false;
        const auto modifiers = event->modifiers() & ~Qt::KeypadModifier;
        return keys[0] == QKeyCombination(modifiers, static_cast<Qt::Key>(event->key()));
    }

    QStringList ShortcutRegistry::conflicts(const QString& id, const QKeySequence& keys) const
    {
        // 把占用者 ID 换成显示标题，供改绑失败提示使用；判定本身在 conflictingIds 里。
        QStringList result;
        for (const QString& ownerId : conflictingIds(id, keys))
        {
            const auto owner = m_entries.constFind(ownerId);   // owner：占用者条目（conflictingIds 只返回已登记 ID）。
            if (owner != m_entries.cend())
            {
                result.append(i18n::displayText(owner->command.title));
            }
        }
        return result;
    }

    QStringList ShortcutRegistry::conflictingIds(const QString& id, const QKeySequence& keys) const
    {
        QStringList result;
        const auto entry = m_entries.constFind(id);
        if (entry == m_entries.cend() || keys.isEmpty()) return result;
        for (const Entry& other : m_entries)
        {
            const Command& command = other.command;
            if (command.id == id || command.binding.isEmpty()) continue;
            if (keys == entry->command.defaults && command.binding == command.defaults && keys == command.defaults) continue;
            // A page's own refresh retains precedence over the default F5 fallback.
            if ((command.id == QStringLiteral("app.refresh") && command.binding == command.defaults
                    && entry->command.context != QStringLiteral("application") && entry->command.context != QStringLiteral("system"))
                || (id == QStringLiteral("app.refresh") && keys == entry->command.defaults
                    && command.context != QStringLiteral("application") && command.context != QStringLiteral("system")))
                continue;
            const QString& context = entry->command.context;
            const bool overlap = context == command.context || context == QStringLiteral("system")
                || command.context == QStringLiteral("system") || context == QStringLiteral("application")
                || command.context == QStringLiteral("application") || context == QStringLiteral("navigation")
                || command.context == QStringLiteral("navigation") || ListContextOverlaps(context, command.context);
            bool matches = keys.matches(command.binding) != QKeySequence::NoMatch
                || command.binding.matches(keys) != QKeySequence::NoMatch;
            if (overlap && !matches)
                for (const Target& target : other.targets)
                    if (const auto* shortcut = qobject_cast<QShortcut*>(target.owner.data()))
                        for (const QKeySequence& alternate : shortcut->keys())
                            if (!alternate.isEmpty() && (keys.matches(alternate) != QKeySequence::NoMatch
                                || alternate.matches(keys) != QKeySequence::NoMatch)) matches = true;
            if (overlap && matches) result.append(command.id);
        }
        // 按 ID 排序：提示文字与冲突裁决都不依赖哈希遍历顺序。
        result.sort();
        return result;
    }

    bool ShortcutRegistry::isCustomBinding(const Command& command)
    {
        return !command.binding.isEmpty() && command.binding != command.defaults;
    }

    bool ShortcutRegistry::applyToTargets(const QString& id, const QKeySequence& keys, const QKeySequence& previous, QString* error)
    {
        const auto entry = m_entries.constFind(id);
        if (entry == m_entries.cend()) return false;
        // targets：先复制一份；目标回调可能再登记动作，使登记表重排、原迭代器失效。
        const auto targets = entry->targets;
        for (const Target& target : targets)
        {
            if (target.owner && !target.setter(keys, error))
            {
                // 任一目标拒绝：全部目标恢复 previous，保持“要么全部生效、要么全部不变”。
                for (const Target& rollbackTarget : targets)
                {
                    if (rollbackTarget.owner) rollbackTarget.setter(previous, nullptr);
                }
                return false;
            }
        }
        return true;
    }

    bool ShortcutRegistry::commitBinding(const QString& id, const QKeySequence& keys, ConflictState state,
        const QKeySequence& blocked, const QStringList& owners, QVector<Undo>* undo)
    {
        const auto entry = m_entries.constFind(id);
        if (entry == m_entries.cend()) return false;
        // before：改动前的状态；绑定没变时不调用目标回调。
        const Command before = entry->command;
        const bool bindingChanged = keys != before.binding;
        if (bindingChanged && !applyToTargets(id, keys, before.binding, nullptr)) return false;
        // 目标回调可能使登记表重排：重新查找后再写入。
        auto current = m_entries.find(id);
        if (current == m_entries.end()) return false;
        Command& command = current->command;
        const bool changed = bindingChanged || command.conflictState != state
            || command.blockedBinding != blocked || command.conflictIds != owners;
        command.binding = keys;
        command.conflictState = state;
        command.blockedBinding = blocked;
        command.conflictIds = owners;
        if (undo) undo->push_back({id, before});
        if (bindingChanged) refreshToolTips(id);
        // 只有状态真的变化才推进版本号，避免管理窗口无谓重建列表。
        if (changed) ++m_revision;
        return true;
    }

    void ShortcutRegistry::rollback(const QVector<Undo>& undo)
    {
        // 逆序撤销：后改的先恢复，目标绑定与登记表状态一起回到裁决前。
        for (auto it = undo.crbegin(); it != undo.crend(); ++it)
        {
            const auto entry = m_entries.constFind(it->id);
            if (entry == m_entries.cend()) continue;
            const QKeySequence current = entry->command.binding;   // current：撤销前目标持有的绑定。
            if (current != it->before.binding)
            {
                applyToTargets(it->id, it->before.binding, current, nullptr);
            }
            auto restored = m_entries.find(it->id);
            if (restored == m_entries.end()) continue;
            restored->command.binding = it->before.binding;
            restored->command.conflictState = it->before.conflictState;
            restored->command.blockedBinding = it->before.blockedBinding;
            restored->command.conflictIds = it->before.conflictIds;
            refreshToolTips(it->id);
        }
        if (!undo.isEmpty()) ++m_revision;
    }

    // 冲突裁决规则（与登记先后无关；默认键因冲突暂停时不写入设置）：
    // 1. 固定手势（editable=false）始终保留，与它冲突的自定义绑定不启用。
    // 2. 用户保存的自定义绑定优先于可编辑动作的默认绑定，被占用的默认绑定暂停。
    // 3. 两个自定义绑定冲突时，已生效的一方保留，另一方暂不启用（设置中的值保留）。
    // 4. 默认键之间（含固定手势的默认键）的重叠由目录设计负责，这里不裁决，与以往行为一致。
    // 5. rebind() 正在提交的动作不会被要求让位。
    // 占用解除后，settleBlockedBindings() 按同一规则自动恢复未启用的绑定。
    bool ShortcutRegistry::settle(const QString& id, const QKeySequence& wanted)
    {
        const auto entry = m_entries.constFind(id);
        if (entry == m_entries.cend() || wanted.isEmpty()) return false;
        // fixed：本动作是否为固定手势；custom：期望绑定是否为用户自定义值。
        const bool fixed = !entry->command.editable;
        const bool custom = wanted != entry->command.defaults;
        // 第一步：把占用者分成“阻止本动作生效”和“需要让位”两组。
        QStringList blockers;   // blockers：使本动作不能生效的占用者。
        QStringList yielding;   // yielding：需要改为未启用的占用者。
        for (const QString& ownerId : conflictingIds(id, wanted))
        {
            const auto owner = m_entries.constFind(ownerId);
            if (owner == m_entries.cend()) continue;
            const bool ownerCustom = isCustomBinding(owner->command);
            const bool ownerLocked = ownerId == m_rebindingId;   // ownerLocked：用户正在提交的动作不让位。
            if (fixed)
            {
                // 规则 1/4：固定手势只让自定义绑定让位；默认键之间的重叠不裁决。
                if (ownerCustom && !ownerLocked) yielding.append(ownerId);
                continue;
            }
            if (ownerCustom)
            {
                // 规则 2/3：已生效的自定义绑定阻止默认键，也阻止后来的自定义绑定。
                blockers.append(ownerId);
                continue;
            }
            if (!owner->command.editable)
            {
                // 规则 1/4：固定手势阻止自定义绑定；与默认键的重叠不裁决。
                if (custom) blockers.append(ownerId);
                continue;
            }
            if (custom)
            {
                // 规则 2/5：自定义绑定让可编辑的默认键让位；正在提交的动作除外。
                if (ownerLocked) blockers.append(ownerId);
                else yielding.append(ownerId);
            }
        }
        // state：本动作不能生效时记录的冲突状态。
        const ConflictState state = custom ? ConflictState::SavedBindingRejected : ConflictState::DefaultSuspended;
        // 第二步：被阻止时只把本动作改为未启用（define 时没有目标；恢复时目标本来就是空绑定）。
        if (!blockers.isEmpty())
        {
            commitBinding(id, {}, state, wanted, blockers, nullptr);
            return false;
        }
        // 第三步：让位者逐个改为未启用，再让本动作生效；任一目标拒绝更新时撤销本次裁决。
        QVector<Undo> undo;   // undo：本次裁决已做的改动，失败时逆序撤销。
        bool applied = true;
        for (const QString& ownerId : yielding)
        {
            const auto owner = m_entries.constFind(ownerId);
            if (owner == m_entries.cend()) continue;
            const QKeySequence ownerKeys = owner->command.binding;
            const ConflictState ownerState = isCustomBinding(owner->command)
                ? ConflictState::SavedBindingRejected : ConflictState::DefaultSuspended;
            if (!commitBinding(ownerId, {}, ownerState, ownerKeys, {id}, &undo))
            {
                applied = false;
                break;
            }
        }
        if (applied && commitBinding(id, wanted, ConflictState::None, {}, {}, &undo)) return true;
        rollback(undo);
        // 固定手势不会被暂停：目标拒绝更新时保持原状。
        if (fixed) return true;
        commitBinding(id, {}, state, wanted, yielding, nullptr);
        return false;
    }

    void ShortcutRegistry::settleBlockedBindings()
    {
        if (m_settlingBlocked) return;
        QScopedValueRollback<bool> settling(m_settlingBlocked, true);
        // 第一步：收集未启用的动作；自定义绑定先裁决（它们可能让默认键让位），各自按 ID 排序。
        QStringList customIds;    // customIds：已保存自定义绑定暂不启用的动作。
        QStringList defaultIds;   // defaultIds：默认绑定暂停的动作。
        for (auto it = m_entries.cbegin(); it != m_entries.cend(); ++it)
        {
            if (it->command.conflictState == ConflictState::SavedBindingRejected) customIds.append(it.key());
            else if (it->command.conflictState == ConflictState::DefaultSuspended) defaultIds.append(it.key());
        }
        if (customIds.isEmpty() && defaultIds.isEmpty()) return;
        customIds.sort();
        defaultIds.sort();
        // 第二步：逐个重新裁决；占用已解除的恢复原绑定，仍被占用的更新占用者。
        for (const QString& id : customIds + defaultIds)
        {
            const auto entry = m_entries.constFind(id);
            if (entry == m_entries.cend() || entry->command.conflictState == ConflictState::None) continue;
            if (id == m_rebindingId) continue;
            const QKeySequence wanted = entry->command.blockedBinding;   // wanted：此前因冲突未启用的绑定。
            settle(id, wanted);
        }
    }

    bool ShortcutRegistry::fail(QString* error, const QString& message) const
    {
        if (error) *error = message;
        return false;
    }

    bool ShortcutRegistry::rebind(const QString& id, const QKeySequence& keys, QString* error)
    {
        if (m_applyingBinding) return fail(error, i18n::sourceText(QStringLiteral("正在更新绑定，请稍后重试。")));
        QScopedValueRollback<bool> applying(m_applyingBinding, true);
        auto it = m_entries.find(id);
        if (it == m_entries.end()) return fail(error, i18n::sourceText(QStringLiteral("快捷键不再可用。")));
        if (!it->command.editable) return fail(error, i18n::displayText(it->command.restriction));
        if (!it->command.sequence && keys.count() > 1)
            return fail(error, i18n::sourceText(QStringLiteral("此动作只支持单个组合键。")));
        // 因冲突未启用的动作即使按键相同（例如清除绑定）也继续提交：保存用户的明确选择并清掉冲突标记。
        if (keys == it->command.binding && it->command.conflictState == ConflictState::None) return true;
        const QStringList occupied = conflicts(id, keys);
        if (!occupied.isEmpty())
            return fail(error, i18n::sourceText(QStringLiteral("快捷键已被以下动作占用：%1"))
                .arg(occupied.join(QStringLiteral("、"))));
        // rebinding：提交期间（含随后的自动恢复）此动作不会被自动裁决要求让位。
        QScopedValueRollback<QString> rebinding(m_rebindingId, id);
        const QKeySequence previous = it->command.binding;
        const auto targets = it->targets;
        if (!applyToTargets(id, keys, previous, error)) return false;
        QSettings settings(m_settingsPath, QSettings::IniFormat);
        const QString settingKey = QStringLiteral("shortcuts/") + id;
        const bool hadSetting = settings.contains(settingKey);
        const QVariant previousSetting = settings.value(settingKey);
        if (keys == m_entries[id].command.defaults) settings.remove(settingKey);
        else settings.setValue(settingKey, keys.toString(QKeySequence::PortableText));
        settings.sync();
        if (settings.status() != QSettings::NoError)
        {
            if (hadSetting) settings.setValue(settingKey, previousSetting); else settings.remove(settingKey);
            for (const Target& target : targets) if (target.owner) target.setter(previous, nullptr);
            return fail(error, i18n::sourceText(QStringLiteral("无法保存设置，请检查配置目录的写入权限。")));
        }
        Command& command = m_entries[id].command;   // command：已提交动作的登记状态。
        command.binding = keys;
        command.conflictState = ConflictState::None;
        command.blockedBinding = {};
        command.conflictIds.clear();
        refreshToolTips(id);
        // 改绑可能释放了旧按键：重新裁决因冲突未启用的动作，占用已解除的自动恢复。
        settleBlockedBindings();
        ++m_revision;
        return true;
    }

    bool ShortcutRegistry::restoreDefault(const QString& id, QString* error)
    {
        auto it = m_entries.constFind(id);
        if (it == m_entries.cend()) return fail(error, i18n::sourceText(QStringLiteral("快捷键不再可用。")));
        return rebind(id, it->command.defaults, error);
    }
}
