#pragma once

#include <QObject>
#include <QKeySequence>
#include <QPointer>
#include <QHash>
#include <QVector>
#include <QStringList>
#include <functional>

class QAction;
class QShortcut;
class QKeyEvent;

namespace ks::ui
{
    void InstallCommonShortcutCatalog();
    class ShortcutRegistry final : public QObject
    {
    public:
        // ConflictState 作用：说明某个动作的绑定是否因与其它动作冲突而未启用。
        // - None：没有冲突裁决，binding 就是生效绑定；
        // - DefaultSuspended：默认绑定被其它动作的自定义绑定占用，暂停且不写入设置，占用解除后自动恢复；
        // - SavedBindingRejected：已保存的自定义绑定被固定手势或另一个已生效的自定义绑定占用，暂不启用，
        //   设置中的值保留，占用解除后自动恢复。
        // 裁决规则见 ShortcutRegistry.cpp 的 settle() 注释与 docs/运行时控制开发规范.md“冲突裁决”。
        enum class ConflictState
        {
            None,
            DefaultSuspended,
            SavedBindingRejected
        };
        struct Command
        {
            QString id, title, context, restriction;
            QKeySequence defaults, binding;
            bool editable = true;
            bool sequence = false;
            int targets = 0;
            QStringList alternateBindings;
            // conflictState：冲突裁决结果；不是 None 时 binding 为空，动作当前没有生效按键。
            ConflictState conflictState = ConflictState::None;
            // blockedBinding：因冲突未启用的那一份绑定（默认键或已保存的自定义键），供管理界面显示与自动恢复。
            QKeySequence blockedBinding;
            // conflictIds：占用 blockedBinding 的动作 ID（按 ID 排序），供管理界面换成动作标题。
            QStringList conflictIds;
        };
        using Setter = std::function<bool(const QKeySequence&, QString*)>;
        static ShortcutRegistry& instance();
        explicit ShortcutRegistry(QObject* parent = nullptr, QString settingsPath = {});
        bool define(Command command);
        bool attach(const QString& id, QObject* owner, Setter setter);
        bool bindAction(const QString& id, const QString& title, const QString& context, QAction* action);
        bool bindShortcut(const QString& id, const QString& title, const QString& context, QShortcut* shortcut);
        bool bindDefaultShortcut(const QString& context, QShortcut* shortcut);
        void setShortcutHint(const QString& id, QObject* owner, const QString& description);
        QVector<Command> snapshot() const;
        QKeySequence binding(const QString& id) const;
        bool matches(const QString& id, const QKeyEvent* event) const;
        QStringList conflicts(const QString& id, const QKeySequence& keys) const;
        bool rebind(const QString& id, const QKeySequence& keys, QString* error = nullptr);
        bool restoreDefault(const QString& id, QString* error = nullptr);
        quint64 revision() const { return m_revision; }

    protected:
        bool eventFilter(QObject* owner, QEvent* event) override;

    private:
        struct Target { QPointer<QObject> owner; Setter setter; };
        struct Entry { Command command; QVector<Target> targets; };
        // Undo 作用：冲突裁决改动某个动作前的状态快照；裁决中途有目标拒绝更新时据此撤销。
        struct Undo
        {
            QString id;      // id：被改动的动作 ID。
            Command before;  // before：改动前的完整动作状态（只用其中的绑定与冲突字段恢复）。
        };
        bool fail(QString* error, const QString& message) const;
        void refreshToolTips(const QString& id = {}, QObject* owner = nullptr);

        // conflictingIds 作用：列出在重叠作用域内与 keys 冲突的其它动作 ID（已按 ID 排序）。
        // 入参 id：准备使用 keys 的动作；keys：要检查的绑定。返回：占用者 ID；id 未登记或 keys 为空时返回空表。
        // 判定口径与 conflicts() 相同（默认键与默认键完全相同、页面刷新优先于 F5 后备等例外保持不变）。
        QStringList conflictingIds(const QString& id, const QKeySequence& keys) const;

        // isCustomBinding 作用：判断动作当前生效的绑定是否为用户保存的自定义值（非空且不同于默认值）。
        static bool isCustomBinding(const Command& command);

        // applyToTargets 作用：把 keys 应用到 id 的全部已加载目标。
        // 入参 previous：任一目标拒绝时，所有目标恢复成的绑定；error：传给目标回调的错误输出（可为空）。
        // 返回：全部目标接受时为 true；拒绝时已恢复 previous 并返回 false。不修改登记表状态。
        bool applyToTargets(const QString& id, const QKeySequence& keys, const QKeySequence& previous, QString* error);

        // commitBinding 作用：设置 id 的生效绑定与冲突字段，并同步已加载目标和悬停提示。
        // 入参 state/blocked/owners：写入 conflictState、blockedBinding、conflictIds；undo：非空时记录改动前状态。
        // 返回：目标拒绝更新时保持原状并返回 false。
        bool commitBinding(const QString& id, const QKeySequence& keys, ConflictState state,
            const QKeySequence& blocked, const QStringList& owners, QVector<Undo>* undo);

        // rollback 作用：按逆序撤销 commitBinding 记录的改动（目标恢复原绑定，冲突字段恢复原值）。
        void rollback(const QVector<Undo>& undo);

        // settle 作用：按冲突裁决规则决定 id 的期望绑定 wanted 能否生效，必要时让占用者让位。
        // 调用时机：define() 登记新动作后、settleBlockedBindings() 重新裁决未启用动作时。返回：wanted 是否已生效。
        bool settle(const QString& id, const QKeySequence& wanted);

        // settleBlockedBindings 作用：重新裁决所有因冲突未启用的动作，占用已解除的自动恢复。
        // 顺序固定为“自定义绑定在前、默认绑定在后，各自按 ID 排序”，结果与哈希顺序无关。
        void settleBlockedBindings();

        struct Hint { QString id, description; QPointer<QObject> owner; };
        QHash<QObject*, Hint> m_hints;
        bool m_updatingHints = false;
        QHash<QString, Entry> m_entries;
        QString m_settingsPath;
        quint64 m_revision = 0;
        bool m_applyingBinding = false;
        // m_rebindingId：rebind() 正在提交的动作 ID；自动裁决不会让它让位，用户刚做的选择不被自动改掉。
        QString m_rebindingId;
        // m_settlingBlocked：settleBlockedBindings() 正在执行；目标回调里再次触发时由外层这一轮统一处理。
        bool m_settlingBlocked = false;
    };
}
