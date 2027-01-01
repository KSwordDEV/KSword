#include "../Framework.h"
#include "ObjectContextMenu.h"

#include "../Internationalization/LanguageManager.h"
#include "../ProcessDock/ThreadDetailWindow.h"
#include "../ProcessDock/ThreadStackWindow.h"
#include "../UI/AsyncOperation.h"
#include "../UI/MainWindowNavigation.h"
#include "../UI/ThemedMessageBox.h"
#include "../theme.h"

#include <QApplication>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMenu>
#include <QMessageBox>
#include <QStringList>
#include <QTimer>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::LanguageManager;

    // “复制全部标识”：保留可粘贴的稳定字段名，64 位 ID 和时间以十进制字符串表示。
    // 入参 object：菜单对象；state：本次能力回读（含已核验的 PID、名称、路径，可空）。
    QString IdentifierText(const ObjectMenuRef& object, const ObjectMenuCapabilities& state)
    {
        const bool thread = object.kind == ObjectMenuKind::Thread; // 稳定引用的对象类别。
        QJsonObject ids{ // 复制仅由所选引用证实的标识。
            {QStringLiteral("project_id"), object.sample.projectId.toString(QUuid::WithoutBraces)},
            {QStringLiteral("sample_id"), object.sample.sampleId.toString(QUuid::WithoutBraces)},
            {QStringLiteral("kind"), thread ? QStringLiteral("thread") : QStringLiteral("process")},
            {QStringLiteral("object_id"), QString::number(object.objectId)}
        };
        // 已核验的强身份才写入 PID/TID 与创建时间，避免把事件头 PID 当作对象属性。
        if (state.verifiedSubject && object.matches(*state.verifiedSubject))
        {
            const auto& subject = *state.verifiedSubject;
            ids.insert(QStringLiteral("pid"), QString::number(subject.process.pid));
            ids.insert(QStringLiteral("process_create_time"), QString::number(subject.process.createTime100ns));
            if (subject.thread)
            {
                ids.insert(QStringLiteral("tid"), QString::number(subject.thread->tid));
                ids.insert(QStringLiteral("thread_create_time"), QString::number(subject.thread->createTime100ns));
            }
        }
        else if (!thread && state.recordedProcess && state.recordedProcess->pid)
        {
            // 对象字典给出的进程实例同样来自同一条记录，写入 PID 与创建时间。
            ids.insert(QStringLiteral("pid"), QString::number(state.recordedProcess->pid));
            ids.insert(QStringLiteral("process_create_time"), QString::number(state.recordedProcess->createTime100ns));
        }
        if (!state.processName.isEmpty())
        {
            ids.insert(QStringLiteral("process_name"), state.processName);
        }
        if (!state.imagePath.isEmpty())
        {
            ids.insert(QStringLiteral("image_path"), state.imagePath);
        }
        return QString::fromUtf8(QJsonDocument(ids).toJson(QJsonDocument::Indented));
    }

    // 返回已核验对象的 PID（线程对象返回所属进程 PID）；没有强身份时返回 0。
    quint32 VerifiedPid(const ObjectMenuRef& object, const ObjectMenuCapabilities& state)
    {
        return state.verifiedSubject && object.matches(*state.verifiedSubject) ? state.verifiedSubject->process.pid : 0;
    }

    // RecordedProcess：
    // - 作用：取对象字典给出的进程实例，只对进程对象生效；
    // - 返回：PID 非零时返回该实例，否则返回空。线程对象没有字典来源，始终返回空。
    std::optional<ObjectRecordedProcess> RecordedProcess(const ObjectMenuRef& object, const ObjectMenuCapabilities& state)
    {
        if (object.kind != ObjectMenuKind::Process || !state.recordedProcess || !state.recordedProcess->pid)
        {
            return std::nullopt;
        }
        return state.recordedProcess;
    }

    // KnownPid：已核验强身份优先，其次对象字典；两者都没有时返回 0，供“复制 PID”使用。
    quint32 KnownPid(const ObjectMenuRef& object, const ObjectMenuCapabilities& state)
    {
        if (const auto pid = VerifiedPid(object, state))
        {
            return pid;
        }
        const auto recorded = RecordedProcess(object, state); // 字典给出的进程实例。
        return recorded ? recorded->pid : 0;
    }

    // 未解析的对象始终显示其采样内 ID，避免把事件头 PID／TID 当作对象属性。
    QString ScopeText(const ObjectMenuRef& object)
    {
        // 没有关联 PID 的对象只显示记录编号；完整标识用“复制全部标识”取得。
        return (object.kind == ObjectMenuKind::Thread
            ? ks::i18n::sourceText(QStringLiteral("线程（记录编号 %1）"))
            : ks::i18n::sourceText(QStringLiteral("进程（记录编号 %1）"))).arg(object.objectId);
    }

    // 已核验对象显示 PID/TID；采样内编号只放进“复制全部标识”。
    QString ScopeText(const ObjectSelection& subject)
    {
        auto& language = LanguageManager::instance(); // 当前 UI 语言。
        if (subject.thread)
        {
            return language.text(QStringLiteral("behavior_analysis.object.thread_scope_pid"),
                QStringLiteral("线程 TID %1（所属进程 PID %2）"))
                .arg(subject.thread->tid).arg(subject.process.pid);
        }
        return language.text(QStringLiteral("behavior_analysis.object.process_scope_pid"), QStringLiteral("进程 PID %1"))
            .arg(subject.process.pid);
    }

    // 除实际来源原因外，区分未核验、查无证据、查询错误及当前写入占用。
    QString DiagnosticBlock(const ObjectMenuCapabilities& state, const ObjectMenuRef& object, bool busy)
    {
        auto& language = LanguageManager::instance(); // 当前 UI 语言。
        if (busy)
        {
            return language.text(QStringLiteral("behavior_analysis.dump.busy"), QStringLiteral("另一项 Dump 导出正在写入。"));
        }
        const QString detail = state.diagnosticReason.isEmpty() ? QString() : u'\n' + state.diagnosticReason; // 补充原始原因。
        switch (state.diagnostic)
        {
        case DiagnosticAvailability::Unresolved:
            return language.text(QStringLiteral("behavior_analysis.dump.unresolved"), QStringLiteral("这个对象还没有可导出的诊断记录。")) + detail;
        case DiagnosticAvailability::Absent:
            return language.text(QStringLiteral("behavior_analysis.dump.absent"), QStringLiteral("这次采样没有这个对象的诊断记录。")) + detail;
        case DiagnosticAvailability::Failed:
            return language.text(QStringLiteral("behavior_analysis.dump.lookup_failed"), QStringLiteral("读取诊断记录目录失败，可重新打开菜单再试。")) + detail;
        case DiagnosticAvailability::Ready:
            if (state.verifiedSubject && object.matches(*state.verifiedSubject) && state.archive
                && MatchesArchivedDiagnostic(*state.verifiedSubject, *state.archive))
            {
                return {};
            }
            return language.text(QStringLiteral("behavior_analysis.dump.invalid_evidence"), QStringLiteral("诊断记录的身份或格式不正确，无法导出。"));
        }
        return {};
    }

    // 只选择实际文件格式，扩展名与可见描述共用此映射。
    QString FormatText(DiagnosticFormat format)
    {
        auto& language = LanguageManager::instance(); // 当前 UI 语言。
        return format == DiagnosticFormat::ProcessMinidump
            ? language.text(QStringLiteral("behavior_analysis.dump.process_format"), QStringLiteral("Windows 用户态进程 Minidump (*.dmp)"))
            : language.text(QStringLiteral("behavior_analysis.dump.thread_format"), QStringLiteral("单线程诊断证据 (*.json)"));
    }

    // 写入结果与归档采集完整度独立显示，只有 commit 成功后才报告保存路径。
    QString ResultText(const DiagnosticExportResult& result, const ArchivedDiagnostic& archive, const QString& path)
    {
        auto& language = LanguageManager::instance(); // 当前 UI 语言。
        switch (result.status)
        {
        case DiagnosticExportStatus::Saved:
            return language.text(QStringLiteral("behavior_analysis.dump.saved"), QStringLiteral("已导出诊断记录（%1 字节）。\n%2"))
                .arg(result.bytes).arg(path);
        case DiagnosticExportStatus::SavedPartial:
            return language.text(QStringLiteral("behavior_analysis.dump.saved_partial"), QStringLiteral("已导出部分诊断记录（%1 字节）。\n%2\n缺少：%3"))
                .arg(result.bytes).arg(path, archive.limitReason);
        case DiagnosticExportStatus::InvalidEvidence:
            return language.text(QStringLiteral("behavior_analysis.dump.invalid_evidence"), QStringLiteral("诊断记录的身份或格式不正确，无法导出。"));
        case DiagnosticExportStatus::InvalidDestination:
            return language.text(QStringLiteral("behavior_analysis.dump.invalid_destination"), QStringLiteral("请把文件保存到项目文件夹以外的位置。"));
        case DiagnosticExportStatus::SourceMissing:
            return language.text(QStringLiteral("behavior_analysis.dump.source_missing"), QStringLiteral("找不到登记的诊断文件，它可能已被移动或删除。"));
        case DiagnosticExportStatus::SourceReadFailed:
            return language.text(QStringLiteral("behavior_analysis.dump.source_read_failed"), QStringLiteral("无法读取诊断文件，请检查权限后重试。"));
        case DiagnosticExportStatus::SourceMismatch:
            return language.text(QStringLiteral("behavior_analysis.dump.source_mismatch"), QStringLiteral("诊断文件的大小、格式或 SHA-256 与记录不一致，文件可能已被改动。"));
        case DiagnosticExportStatus::WriteFailed:
            return language.text(QStringLiteral("behavior_analysis.dump.write_failed"), QStringLiteral("无法保存证据到所选路径。"));
        case DiagnosticExportStatus::Canceled:
            return {};
        }
        return {};
    }
}

bool ObjectMenuRef::isValid() const
{
    return !sample.projectId.isNull() && !sample.sampleId.isNull() && objectId != 0;
}

bool ObjectMenuRef::matches(const ObjectSelection& subject) const
{
    if (!subject.isValid() || sample != subject.sample)
    {
        return false;
    }
    return kind == ObjectMenuKind::Thread ? (subject.thread && subject.thread->objectId == objectId)
        : (!subject.thread && subject.process.objectId == objectId);
}

ObjectContextMenu::ObjectContextMenu(QWidget* owner, ObjectMenuCallbacks callbacks)
    : QObject(owner), m_owner(owner), m_callbacks(std::move(callbacks)), m_export(new ks::ui::AsyncOperation(this))
{
}

ObjectContextMenu::~ObjectContextMenu()
{
    m_export->close();
    if (m_menu)
    {
        m_menu->close();
    }
}

ObjectMenuCapabilities ObjectContextMenu::capabilities(const ObjectMenuRef& object) const
{
    // 先查证据及页面能力，再复核对应消费者是否存在。
    auto state = m_callbacks.capabilities ? m_callbacks.capabilities(object) : ObjectMenuCapabilities{}; // 本次能力回读。
    state.viewEvidence.available = state.viewEvidence.available && bool(m_callbacks.viewEvidence);
    state.filterByObject.available = state.filterByObject.available && bool(m_callbacks.filterByObject);
    return state;
}

bool ObjectContextMenu::handleContextMenu(QContextMenuEvent& event, QWidget* source, const ObjectPicker& pickAt,
    std::optional<ObjectMenuRef> keyboardObject, const QPoint& keyboardAnchor)
{
    if (!source)
    {
        return false;
    }
    const bool keyboard = event.reason() == QContextMenuEvent::Keyboard; // 菜单键或 Shift+F10 从当前对象打开。
    const auto subject = keyboard ? std::move(keyboardObject) : (pickAt ? pickAt(event.pos()) : std::nullopt); // 不替换选区。
    const QPoint position = keyboard ? source->mapToGlobal(keyboardAnchor) : event.globalPos(); // 原生菜单位置。
    if (subject && popup(position, *subject))
    {
        event.accept();
        return true;
    }
    return false;
}

bool ObjectContextMenu::popup(const QPoint& globalPosition, ObjectMenuRef object)
{
    if (!m_owner || !object.isValid())
    {
        return false;
    }
    if (m_menu)
    {
        m_menu->close();
    }
    auto* menu = new QMenu(m_owner); // 采用共享不透明菜单及 Qt 原生选择行为。
    m_menu = menu;
    menu->setStyleSheet(KswordTheme::ContextMenuStyle());
    connect(menu, &QMenu::aboutToHide, menu, &QObject::deleteLater);
    if (!populate(menu, object))
    {
        menu->deleteLater();
        return false;
    }
    menu->popup(globalPosition);
    return true;
}

// 把对象动作填进菜单：标题、查看/筛选、转到详情、复制子菜单、导出 Dump。
// 禁用项直接把原因写进悬停提示（setToolTipsVisible），不再另设“查看操作状态”。
bool ObjectContextMenu::populate(QMenu* menu, const ObjectMenuRef& object)
{
    if (!menu || !object.isValid())
    {
        return false;
    }
    const auto state = capabilities(object); // 仅查已发布快照。
    const QString diagnosticBlock = DiagnosticBlock(state, object, m_export->isBusy()); // 导出不可用的原因。
    auto& language = LanguageManager::instance(); // 打开时按当前语言和主题构建。
    menu->setToolTipsVisible(true);

    // 允许原生菜单先关闭，再执行回调。动作承接本次冻结的选择和可保存文件。
    const auto addAction = [this, object, archive = state.archive](QMenu* target, Action id, const QString& text,
        bool available, const QString& reason)
    {
        auto* action = target->addAction(text); // 菜单项由 QMenu 持有。
        action->setEnabled(available);
        if (!available && !reason.isEmpty())
        {
            action->setToolTip(reason); // 禁用原因直接显示在悬停提示里。
        }
        connect(action, &QAction::triggered, this, [this, id, object, archive]() {
            QTimer::singleShot(0, this, [this, id, object, archive]() { dispatch(id, object, archive); });
        });
        return action;
    };
    const bool verified = state.verifiedSubject && object.matches(*state.verifiedSubject); // 是否有已核验的 PID/TID。
    const auto recorded = RecordedProcess(object, state); // 没有强身份时，对象字典给出的进程实例。
    const QString scope = verified ? ScopeText(*state.verifiedSubject) : recorded
        ? language.text(QStringLiteral("behavior_analysis.object.process_scope_pid"), QStringLiteral("进程 PID %1")).arg(recorded->pid)
        : ScopeText(object); // 菜单标题：能确认 PID 时显示 PID，否则显示记录编号。
    menu->addAction(scope)->setEnabled(false);
    menu->addSeparator();

    // 查看与筛选：不可用时写明原因。
    addAction(menu, Action::View, language.text(QStringLiteral("behavior_analysis.object.view"), QStringLiteral("查看对象证据")),
        state.viewEvidence.available, state.viewEvidence.reason.isEmpty()
            ? language.text(QStringLiteral("behavior_analysis.object.view_unavailable"), QStringLiteral("当前视图无法打开此对象的证据详情。"))
            : state.viewEvidence.reason);
    addAction(menu, Action::Filter, language.text(QStringLiteral("behavior_analysis.object.filter"), QStringLiteral("按此对象筛选")),
        state.filterByObject.available, state.filterByObject.reason.isEmpty()
            ? language.text(QStringLiteral("behavior_analysis.object.filter_unavailable"), QStringLiteral("当前视图无法按此对象筛选。"))
            : state.filterByObject.reason);

    // 转到进程/线程详情：历史采样同样可用，进程已退出由详情页说明；
    // 需要已核验的强身份，或（仅进程对象）对象字典给出的 PID 与创建时间。
    const bool thread = object.kind == ObjectMenuKind::Thread; // 线程对象打开线程详情。
    addAction(menu, Action::Details, thread ? ks::i18n::sourceText(QStringLiteral("转到线程详情"))
            : ks::i18n::sourceText(QStringLiteral("转到进程详情")), verified || (recorded && recorded->createTime100ns),
        ks::i18n::sourceText(QStringLiteral("这个对象没有记录 PID 与启动时间，无法打开详情。")));

    // 复制：真正的子菜单，分别复制 PID、进程名、路径和全部标识。
    auto* copyMenu = menu->addMenu(ks::i18n::sourceText(QStringLiteral("复制"))); // 子菜单继承共享样式。
    copyMenu->setStyleSheet(KswordTheme::ContextMenuStyle());
    copyMenu->setToolTipsVisible(true);
    addAction(copyMenu, Action::CopyPid, ks::i18n::sourceText(QStringLiteral("复制 PID")), KnownPid(object, state) != 0,
        ks::i18n::sourceText(QStringLiteral("这个对象没有记录 PID。")));
    addAction(copyMenu, Action::CopyName, ks::i18n::sourceText(QStringLiteral("复制进程名")), !state.processName.isEmpty(),
        ks::i18n::sourceText(QStringLiteral("这条记录没有采集到进程名。")));
    addAction(copyMenu, Action::CopyPath, ks::i18n::sourceText(QStringLiteral("复制路径")), !state.imagePath.isEmpty(),
        ks::i18n::sourceText(QStringLiteral("这条记录没有采集到映像路径。")));
    addAction(copyMenu, Action::CopyAll, ks::i18n::sourceText(QStringLiteral("复制全部标识")), true, QString());
    menu->addSeparator();

    // 导出 Dump：不可用时悬停写原因。
    addAction(menu, Action::Export, language.text(QStringLiteral("behavior_analysis.dump.export"), QStringLiteral("导出 Dump…")),
        diagnosticBlock.isEmpty(), diagnosticBlock);
    return true;
}

// 菜单关闭后执行动作；动作触发时重新查询能力，换样本或资格变化后给出说明。
void ObjectContextMenu::dispatch(Action action, const ObjectMenuRef& object, const std::optional<ArchivedDiagnostic>& offeredArchive)
{
    const auto state = capabilities(object); // 刷新、换样本后仍只查询捕获的对象。
    auto& language = LanguageManager::instance(); // 当前 UI 语言。
    const bool verified = state.verifiedSubject && object.matches(*state.verifiedSubject); // 强身份是否仍然有效。
    switch (action)
    {
    case Action::CopyAll:
        QApplication::clipboard()->setText(IdentifierText(object, state));
        return;
    case Action::CopyPid:
        if (const auto pid = KnownPid(object, state))
        {
            QApplication::clipboard()->setText(QString::number(pid));
        }
        return;
    case Action::CopyName:
        if (!state.processName.isEmpty())
        {
            QApplication::clipboard()->setText(state.processName);
        }
        return;
    case Action::CopyPath:
        if (!state.imagePath.isEmpty())
        {
            QApplication::clipboard()->setText(state.imagePath);
        }
        return;
    case Action::Details:
        if (verified)
        {
            const auto& subject = *state.verifiedSubject; // 菜单打开后仍匹配的强身份。
            if (subject.thread)
            {
                ThreadStackTarget target; // 进程与线程创建时间一起冻结，详情窗口后台再次核验。
                target.processId = subject.process.pid;
                target.threadId = subject.thread->tid;
                target.processCreationTime100ns = subject.process.createTime100ns;
                target.threadCreationTime100ns = subject.thread->createTime100ns;
                target.processName = state.processName;
                ShowThreadDetailWindow(m_owner, target);
            }
            else
            {
                ks::ui::RequestOpenProcessDetail(subject.process.pid, subject.process.createTime100ns);
            }
        }
        else if (const auto recorded = RecordedProcess(object, state); recorded && recorded->createTime100ns)
        {
            // 对象字典给出的进程实例：按 PID + 创建时间打开，进程已退出时由详情页说明。
            ks::ui::RequestOpenProcessDetail(recorded->pid, recorded->createTime100ns);
        }
        return;
    case Action::View:
        if (state.viewEvidence.available)
        {
            m_callbacks.viewEvidence(object);
        }
        return;
    case Action::Filter:
        if (state.filterByObject.available)
        {
            m_callbacks.filterByObject(object);
        }
        return;
    case Action::Export:
        break;
    }

    // 导出：资格与证据都未变化才进入保存流程，否则说明原因。
    const QString diagnosticBlock = DiagnosticBlock(state, object, m_export->isBusy()); // 以动作触发时能力为准。
    if (diagnosticBlock.isEmpty() && offeredArchive && offeredArchive == state.archive)
    {
        chooseExport(object, *offeredArchive);
        return;
    }
    ks::ui::OpenThemedTextMessage(m_owner, QMessageBox::Information,
        language.text(QStringLiteral("behavior_analysis.dump.export"), QStringLiteral("导出 Dump…")),
        ScopeText(object) + u'\n' + (!diagnosticBlock.isEmpty() ? diagnosticBlock
            : language.text(QStringLiteral("behavior_analysis.dump.changed"), QStringLiteral("诊断记录已变化，请重新打开菜单。"))));
}

void ObjectContextMenu::chooseExport(const ObjectMenuRef& object, const ArchivedDiagnostic& offeredArchive)
{
    auto& language = LanguageManager::instance(); // 当前 UI 语言。
    const QPointer<ObjectContextMenu> guard(this); // 系统文件对话框期间工作台可关闭。
    const auto& subject = offeredArchive.subject; // 上一步已核对的导出对象与所属进程。
    const bool thread = subject.thread.has_value(); // 线程资料独立使用 JSON 格式。
    const QString suffix = thread ? QStringLiteral("json") : QStringLiteral("dmp"); // 已验证真实格式。
    const QString slug = thread ? QStringLiteral("thread") : QStringLiteral("process"); // 文件名的固定对象类别。
    const auto nativeId = thread ? subject.thread->tid : subject.process.pid; // 文件名中的原生 ID。
    const QString defaultName = slug + u'-' + QString::number(nativeId) + u'.' + suffix; // 建议的文件名。
    const QString title = language.text(QStringLiteral("behavior_analysis.dump.export"), QStringLiteral("导出 Dump…")); // 保存与回执标题。
    const QString scope = ScopeText(subject) + u'\n' + subject.sample.sampleId.toString(QUuid::WithoutBraces)
        + u'\n' + FormatText(offeredArchive.format); // 回执同时包含采样、作用域和格式。
    const QString path = QFileDialog::getSaveFileName(m_owner, title + QStringLiteral(" — ") + ScopeText(subject),
        defaultName, FormatText(offeredArchive.format)); // 仅用户选择后返回实际文件路径。
    if (!guard || path.isEmpty())
    {
        return;
    }

    // 不隐式改写文件名，避免扩展名变化绕过文件选择器的覆盖确认。
    if (QFileInfo(path).suffix().compare(suffix, Qt::CaseInsensitive) != 0)
    {
        ks::ui::OpenThemedTextMessage(m_owner, QMessageBox::Warning, title, language.text(QStringLiteral("behavior_analysis.dump.extension"),
            QStringLiteral("文件名必须使用 .%1 扩展名。请再次选择保存路径。")).arg(suffix));
        return;
    }
    const auto state = capabilities(object); // 保存选择期间可能关闭或更换归档。
    const QString block = DiagnosticBlock(state, object, m_export->isBusy()); // 执行前记录真实不可用原因。
    if (!block.isEmpty() || offeredArchive != state.archive)
    {
        ks::ui::OpenThemedTextMessage(m_owner, QMessageBox::Warning, title, block.isEmpty() ? language.text(QStringLiteral("behavior_analysis.dump.changed"),
            QStringLiteral("诊断记录已变化，请重新打开菜单。")) : block);
        return;
    }

    // 文件写入使用共享异步事务，阶段切页不会把结果改挂到其他对象。
    const auto ticket = m_export->submitTransaction<ArchivedDiagnostic, DiagnosticExportResult>(offeredArchive,
        [subject, path](const ArchivedDiagnostic& archive) { return ExportArchivedDiagnostic(subject, archive, path); },
        [this, offeredArchive, title, scope, path](const DiagnosticExportResult& result, std::uint64_t) {
            const QString message = ResultText(result, offeredArchive, path); // 按真实终态展示。
            if (!message.isEmpty())
            {
                const bool saved = result.status == DiagnosticExportStatus::Saved || result.status == DiagnosticExportStatus::SavedPartial;
                ks::ui::OpenThemedTextMessage(m_owner, saved ? QMessageBox::Information : QMessageBox::Warning, title,
                    scope + u'\n' + message + (result.detail.isEmpty() ? QString() : u'\n' + result.detail));
            }
            return true;
        },
        [this, title, scope](std::exception_ptr) {
            ks::ui::OpenThemedTextMessage(m_owner, QMessageBox::Warning, title,
                scope + u'\n' + LanguageManager::instance().text(QStringLiteral("behavior_analysis.dump.write_failed"),
                    QStringLiteral("无法保存证据到所选路径。")));
        });
    if (!ticket && guard)
    {
        ks::ui::OpenThemedTextMessage(m_owner, QMessageBox::Warning, title, language.text(QStringLiteral("behavior_analysis.dump.not_started"),
            QStringLiteral("未开始导出，请重新打开对象菜单。")));
    }
}
}
