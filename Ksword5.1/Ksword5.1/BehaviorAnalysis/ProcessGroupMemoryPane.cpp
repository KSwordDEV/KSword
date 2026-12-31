#include "../Framework.h"
#include "ProcessGroupMemoryPane.h"
#include "BehaviorInputFormat.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/FlowLayout.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QComboBox>
#include <QDateTime>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPushButton>
#include <QUuid>
#include <QVBoxLayout>
#include <algorithm>
#include <limits>

namespace ks::behavior_analysis
{
    namespace native = process_group_native;
    namespace memory = ks::cli::behavior_analysis::memory;
    using ks::i18n::sourceText;

    namespace
    {
        // PageStatusText：逐页读取状态 → 中文短语；数值含义沿用采样器定义。
        QString PageStatusText(memory::PageStatus status)
        {
            switch (status)
            {
            case memory::PageStatus::NotCommitted:
                return QStringLiteral("未分配的内存");
            case memory::PageStatus::Guarded:
                return QStringLiteral("保护页，未读取");
            case memory::PageStatus::UnsafeReadAttributes:
                return QStringLiteral("页属性不允许读取");
            case memory::PageStatus::NotReadable:
                return QStringLiteral("不可读");
            case memory::PageStatus::QueryFailed:
                return QStringLiteral("查询页属性失败");
            case memory::PageStatus::ReadFailed:
                return QStringLiteral("读取失败");
            case memory::PageStatus::MappingUnstable:
                return QStringLiteral("读取期间内存发生变化");
            case memory::PageStatus::HashFailed:
                return QStringLiteral("校验失败");
            case memory::PageStatus::Sampled:
                return QStringLiteral("已读取");
            }
            return QStringLiteral("未知");
        }

        // ParseByteCount：字节数默认十进制，带 0x 前缀时按十六进制；非零才有效。
        std::optional<std::uint64_t> ParseByteCount(const QString& text)
        {
            const auto trimmed = text.trimmed(); // 只忽略首尾空白。
            if (trimmed.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
            {
                return ParseHexAddressText(trimmed);
            }
            bool valid = false; // 十进制完整转换结果。
            const auto value = trimmed.toULongLong(&valid, 10);
            return valid ? std::optional<std::uint64_t>(value) : std::nullopt;
        }
    }

    // 输入参数宿主及原有模式，构造范围草稿和显式动作；不创建项目或读取目标。
    ProcessGroupMemoryPane::ProcessGroupMemoryPane(QWidget* parent, bool nativeStop, bool sharedProject)
        : QWidget(parent), m_nativeStop(nativeStop)
    {
        auto* root = new QVBoxLayout(this); // 参数区内组合，不增加页根留白。
        root->setContentsMargins(0, 0, 0, 0);
        m_section = new QGroupBox(this); // 同类参数共享分区皮肤。
        auto* form = new QFormLayout(m_section); // 自然高度及窄栏折行。
        ks::ui::StyleSecondaryForm(form, 100);
        m_section->setTitle(sourceText(nativeStop ? QStringLiteral("停下时读取内存") : QStringLiteral("读取选中进程的内存")));
        m_directory = new QLineEdit(m_section);
        m_base = new QLineEdit(m_section);
        m_bytes = new QLineEdit(m_section);
        m_directory->setObjectName(QStringLiteral("behavior_analysis_group_memory_project"));
        m_base->setObjectName(QStringLiteral("behavior_analysis_group_memory_base"));
        m_bytes->setObjectName(QStringLiteral("behavior_analysis_group_memory_bytes"));
        m_base->setMaxLength(20);
        m_bytes->setMaxLength(20);
        m_base->setPlaceholderText(QStringLiteral("0x..."));
        m_bytes->setPlaceholderText(QStringLiteral("4096"));
        m_base->setToolTip(sourceText(QStringLiteral("十六进制，可带 0x。")));
        m_bytes->setToolTip(sourceText(QStringLiteral("要读取的字节数，默认十进制；带 0x 时按十六进制。")));
        // 输入既有控件和源标题，加入带初始正文的buddy标签，不改变输入值。
        const auto field = [&](QWidget* input, QWidget* buddy, const QString& title)
        {
            auto* label = new QLabel(m_section); // 标签绑定同一输入，语言切换不丢草稿。
            label->setBuddy(buddy);
            label->setText(sourceText(title));
            form->addRow(label, input);
        };

        // 断点页：“保存到”显示当前项目，“更改”菜单另选；原方式与目录控件只作隐藏草稿。
        if (nativeStop)
        {
            m_projectMode = new QComboBox(m_section); // 打开已有项目必须显式选择，不根据目录存在性静默切换。
            m_projectMode->setObjectName(QStringLiteral("behavior_analysis_native_project_mode"));
            m_projectMode->addItem(sourceText(QStringLiteral("新建项目")), false);
            m_projectMode->addItem(sourceText(QStringLiteral("保存到已有项目")), true);
            field(m_projectMode, m_projectMode, QStringLiteral("保存方式"));
            form->setRowVisible(m_projectMode, false);
            if (!sharedProject)
            {
                auto* saveRow = new QWidget(m_section); // 保存位置文字 + 更改按钮。
                auto* saveLayout = new QHBoxLayout(saveRow);
                saveLayout->setContentsMargins(0, 0, 0, 0);
                saveLayout->setSpacing(8);
                m_saveTarget = new QLabel(saveRow);
                m_saveTarget->setWordWrap(true);
                m_saveTarget->setTextFormat(Qt::PlainText);
                m_saveTarget->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
                m_changeProject = new QPushButton(sourceText(QStringLiteral("更改")), saveRow);
                m_changeProject->setObjectName(QStringLiteral("behavior_analysis_native_project_change"));
                m_changeProject->setToolTip(sourceText(QStringLiteral("改为保存到其它项目、新建项目或不保存；开始监控后不能更改。")));
                saveLayout->addWidget(m_saveTarget, 1);
                saveLayout->addWidget(m_changeProject);
                field(saveRow, m_changeProject, QStringLiteral("保存到"));
                connect(m_changeProject, &QPushButton::clicked, this, [this] { chooseSaveTarget(); });
            }
        }
        field(m_directory, m_directory, nativeStop ? QStringLiteral("项目位置") : QStringLiteral("新项目位置（可选）"));
        if (nativeStop)
        {
            form->setRowVisible(m_directory, false); // 断点页改由“保存到”行展示。
        }

        // 起始地址：输入 + 解析回显；断点页额外提供“命中页/栈顶”快捷填入。
        auto* baseRow = new QWidget(m_section);
        auto* baseLayout = new QHBoxLayout(baseRow);
        baseLayout->setContentsMargins(0, 0, 0, 0);
        baseLayout->setSpacing(8);
        m_baseEcho = new QLabel(baseRow);
        m_baseEcho->setTextFormat(Qt::PlainText);
        baseLayout->addWidget(m_base, 1);
        baseLayout->addWidget(m_baseEcho);
        field(baseRow, m_base, QStringLiteral("起始地址"));
        connect(m_base, &QLineEdit::textChanged, this, [this](const QString& text) {
            m_baseEcho->setText(HexAddressEchoText(text));
        });
        if (nativeStop && !sharedProject)
        {
            auto* fills = new QWidget(m_section); // 快捷填入按钮，窄栏自动换行。
            auto* fillFlow = new ks::ui::FlowLayout(fills, 0, 8, 8);
            m_fillHit = new QPushButton(sourceText(QStringLiteral("填入命中页")), fills);
            m_fillStack = new QPushButton(sourceText(QStringLiteral("填入栈顶")), fills);
            fillFlow->addWidget(m_fillHit);
            fillFlow->addWidget(m_fillStack);
            ks::ui::NormalizeToolbarLayout(fillFlow);
            form->addRow(fills);
            // 点击只改草稿，用户仍需点击“读取内存”。
            const auto fill = [this](std::optional<std::uint64_t> address) {
                if (!address)
                {
                    return;
                }
                m_base->setText(QStringLiteral("0x%1").arg(QString::number(*address & ~std::uint64_t{0xFFF}, 16)));
                if (m_bytes->text().trimmed().isEmpty())
                {
                    m_bytes->setText(QStringLiteral("4096"));
                }
            };
            connect(m_fillHit, &QPushButton::clicked, this, [this, fill] { fill(m_hitAddress); });
            connect(m_fillStack, &QPushButton::clicked, this, [this, fill] { fill(m_stackPointer); });
        }
        field(m_bytes, m_bytes, QStringLiteral("字节数"));
        m_error = new QLabel(m_section); // 输入错误与既有结果独立。
        m_error->setWordWrap(true);
        ks::ui::ApplyStatusRole(m_error, ks::ui::StatusRole::Error);
        form->addRow(m_error);
        auto* hint = new QLabel(m_section); // 简短说明：按页读取，读不到的页单独标出。
        hint->setWordWrap(true);
        hint->setText(sourceText(nativeStop
            ? QStringLiteral("目标停下时按页读取所选范围，读不到的页会单独标出；保存时只写入读到的页。")
            : QStringLiteral("只在选中进程已停下时读取，读不到的页会单独标出；保存时只写入读到的页。")));
        ks::ui::StyleParameterSecondaryText(hint);
        form->addRow(hint);
        ks::ui::StyleParameterSection(m_section);
        root->addWidget(nativeStop ? ks::ui::FoldParameterSection(m_section, false) : static_cast<QWidget*>(m_section));

        // 读取/保存动作；宿主可用 MoveExecutionActions 移到固定动作栏。
        auto* actions = new QWidget(this); // 局部显式动作自动换行。
        auto* flow = new ks::ui::FlowLayout(actions, 0, 8, 8);
        // 输入原动作正文和释义，返回可读按钮并加入原操作行，不改变回调或执行资格。
        const auto action = [&](const QString& title, const QString& tooltip)
        {
            auto* button = new QPushButton(sourceText(title), actions); // 初始正文与标准主题均在构造时就绪。
            button->setToolTip(sourceText(tooltip));
            flow->addWidget(button);
            return button;
        };
        m_browse = action(QStringLiteral("选择新项目位置"), QStringLiteral("选择一个文件夹，在其中新建项目；开始时才真正创建。"));
        if (sharedProject)
        {
            form->setRowVisible(m_directory, false); // 原执行集合已有独立项目草稿，本分区不再显示第二套目录。
            m_browse->hide();
            hint->setText(sourceText(QStringLiteral("读取选中成员停下时的内存；保存到本次集合的项目。修改参数不会改变已读结果。")));
        }
        if (nativeStop)
        {
            m_browse->hide(); // 断点页改用“保存到”行的“更改”菜单。
        }
        m_read = action(QStringLiteral("读取内存"), QStringLiteral("读取目标停下时所选范围的内存，只读。"));
        m_save = action(QStringLiteral("保存快照"), QStringLiteral("把这次读到的页写入当前采样；读不到的页只记录原因。"));
        m_read->setObjectName(QStringLiteral("behavior_analysis_group_memory_read"));
        m_save->setObjectName(QStringLiteral("behavior_analysis_group_memory_save"));
        ks::ui::NormalizeToolbarLayout(flow);
        if (m_saveTarget)
        {
            form->addRow(actions); // 断点页：读取/保存随分区一起折叠。
        }
        else
        {
            root->addWidget(actions); // 集合页：宿主会用 MoveExecutionActions 移到固定动作栏。
        }
        connect(m_browse, &QPushButton::clicked, this, [this] {
            const auto directory = chooseNewProjectDirectory(); // 取消时保持原草稿。
            if (!directory.isEmpty())
            {
                m_directory->setText(directory);
            }
        });
        connect(m_read, &QPushButton::clicked, this, [this] { if (execute) execute(false); });
        connect(m_save, &QPushButton::clicked, this, [this] { if (execute) execute(true); });
        refreshSaveTarget();
    }

    std::wstring ProcessGroupMemoryPane::ProjectDirectory() const
    {
        return m_directory->text().trimmed().toStdWString(); // 不对已经创建的项目静默换目录。
    }

    // 输入当前模式草稿，输出是否明确打开已有项目；不读取目录或取得写租约。
    bool ProcessGroupMemoryPane::OpenExistingProject() const
    {
        return m_projectMode && m_projectMode->currentData().toBool();
    }

    // 与模块/RVA草稿一起调用；控件不可编辑表示已有会话，不覆盖其冻结项目。
    bool ProcessGroupMemoryPane::SetExistingProjectDraft(const QString& path)
    {
        if (!m_projectMode || !m_projectMode->isEnabled() || !m_directory->isEnabled() || path.isEmpty())
        {
            return false;
        }
        setSaveTarget(true, path, false);
        return true; // 真正写租约及新采样仍只在Start的原worker里取得。
    }

    // 记录当前项目；用户未手动另选时把默认保存位置切到该项目。
    void ProcessGroupMemoryPane::SetCurrentProject(const QString& manifestPath, const QString& title)
    {
        m_currentManifest = manifestPath;
        m_currentTitle = title;
        if (m_saveTarget && !m_projectOverridden && !m_configured)
        {
            setSaveTarget(!manifestPath.isEmpty(), manifestPath, false);
        }
        refreshSaveTarget();
    }

    // 写入隐藏的方式与目录草稿；这两个值仍是 Start 时冻结的唯一来源。
    void ProcessGroupMemoryPane::setSaveTarget(bool openExisting, const QString& directory, bool userChoice)
    {
        if (m_projectMode)
        {
            m_projectMode->setCurrentIndex(openExisting ? 1 : 0);
        }
        m_directory->setText(directory);
        if (userChoice)
        {
            m_projectOverridden = true;
        }
        refreshSaveTarget();
    }

    // “保存到”只写结论：当前项目、其它已有项目、新项目或不保存。
    void ProcessGroupMemoryPane::refreshSaveTarget()
    {
        if (!m_saveTarget)
        {
            return;
        }
        const auto directory = m_directory->text().trimmed(); // 当前草稿目录。
        QString text; // 显示文字。
        if (directory.isEmpty())
        {
            text = sourceText(QStringLiteral("不保存（只读取查看）"));
        }
        else if (OpenExistingProject() && !m_currentManifest.isEmpty() &&
            QDir::cleanPath(directory) == QDir::cleanPath(m_currentManifest))
        {
            text = sourceText(QStringLiteral("当前项目：%1")).arg(m_currentTitle.isEmpty()
                ? QFileInfo(m_currentManifest).absolutePath() : m_currentTitle);
        }
        else if (OpenExistingProject())
        {
            text = sourceText(QStringLiteral("已有项目：%1")).arg(directory);
        }
        else
        {
            text = sourceText(QStringLiteral("新项目：%1")).arg(directory);
        }
        m_saveTarget->setText(text);
        m_saveTarget->setToolTip(directory);
    }

    // 菜单四个选项分别改为当前项目、其它已有项目、新项目或不保存。
    void ProcessGroupMemoryPane::chooseSaveTarget()
    {
        if (!m_changeProject || !m_changeProject->isEnabled())
        {
            return;
        }
        QMenu menu(this); // 菜单显式使用不透明主题样式。
        menu.setStyleSheet(KswordTheme::ContextMenuStyle());
        auto* current = menu.addAction(m_currentManifest.isEmpty()
            ? sourceText(QStringLiteral("保存到当前项目（尚未打开项目）"))
            : sourceText(QStringLiteral("保存到当前项目：%1")).arg(m_currentTitle));
        current->setEnabled(!m_currentManifest.isEmpty());
        auto* existing = menu.addAction(sourceText(QStringLiteral("选择其它已有项目…")));
        auto* created = menu.addAction(sourceText(QStringLiteral("新建项目…")));
        menu.addSeparator();
        auto* none = menu.addAction(sourceText(QStringLiteral("不保存（只读取查看）")));
        const auto* chosen = menu.exec(m_changeProject->mapToGlobal(QPoint(0, m_changeProject->height())));
        if (chosen == current)
        {
            setSaveTarget(true, m_currentManifest, true);
        }
        else if (chosen == existing)
        {
            const auto directory = QFileDialog::getExistingDirectory(this,
                sourceText(QStringLiteral("选择已有的行为分析项目文件夹")), m_directory->text()); // 取消返回空。
            if (!directory.isEmpty())
            {
                setSaveTarget(true, directory, true);
            }
        }
        else if (chosen == created)
        {
            const auto directory = chooseNewProjectDirectory(); // 父文件夹 + 自动生成的新项目文件夹。
            if (!directory.isEmpty())
            {
                setSaveTarget(false, directory, true);
            }
        }
        else if (chosen == none)
        {
            setSaveTarget(false, QString(), true);
        }
    }

    // 选择父文件夹，在其中生成尚不存在的项目文件夹名；同名时追加序号。
    QString ProcessGroupMemoryPane::chooseNewProjectDirectory()
    {
        const auto parent = QFileDialog::getExistingDirectory(this,
            sourceText(QStringLiteral("选择新项目的存放位置")), QString()); // 用户选的父文件夹。
        if (parent.isEmpty())
        {
            return QString();
        }
        const auto stamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss")); // 文件夹名时间戳。
        QString candidate = QDir(parent).filePath(QStringLiteral("KSword-memory-%1").arg(stamp)); // 首选文件夹路径。
        for (int suffix = 2; QFileInfo::exists(candidate) && suffix < 100; ++suffix)
        {
            candidate = QDir(parent).filePath(QStringLiteral("KSword-memory-%1-%2").arg(stamp).arg(suffix));
        }
        return QDir::toNativeSeparators(candidate);
    }

    // 停点变化时更新快捷填入；起始地址仍为空或为上次自动值时预填命中页。
    void ProcessGroupMemoryPane::SetQuickFill(std::optional<std::uint64_t> hitAddress, std::optional<std::uint64_t> stackPointer)
    {
        m_hitAddress = hitAddress;
        m_stackPointer = stackPointer;
        if (m_fillHit)
        {
            m_fillHit->setEnabled(hitAddress.has_value());
            m_fillHit->setToolTip(hitAddress
                ? sourceText(QStringLiteral("把起始地址设为命中地址所在页（0x%1）。")).arg(QString::number(*hitAddress & ~std::uint64_t{0xFFF}, 16))
                : sourceText(QStringLiteral("目标停下后可用。")));
        }
        if (m_fillStack)
        {
            m_fillStack->setEnabled(stackPointer.has_value());
            m_fillStack->setToolTip(stackPointer
                ? sourceText(QStringLiteral("把起始地址设为栈顶所在页（0x%1）。")).arg(QString::number(*stackPointer & ~std::uint64_t{0xFFF}, 16))
                : sourceText(QStringLiteral("目标停下且取得寄存器后可用。")));
        }
        const auto current = m_base->text().trimmed(); // 当前起始地址草稿。
        if (hitAddress && m_base->isEnabled() && (current.isEmpty() || current == m_autoFilledBase))
        {
            m_autoFilledBase = QStringLiteral("0x%1").arg(QString::number(*hitAddress & ~std::uint64_t{0xFFF}, 16));
            m_base->setText(m_autoFilledBase);
            if (m_bytes->text().trimmed().isEmpty())
            {
                m_bytes->setText(QStringLiteral("4096"));
            }
        }
    }

    // 仅折叠分区可展开/收起；集合页未折叠时调用无效果。
    void ProcessGroupMemoryPane::SetSectionExpanded(bool expanded)
    {
        ks::ui::SetFoldParameterSectionExpanded(m_section, expanded);
    }

    // 与 Prepare 使用同一套范围规则，只是不写错误提示，供工具条判断能否转储。
    QString ProcessGroupMemoryPane::RangeProblem() const
    {
        const auto base = ParseHexAddressText(m_base->text()); // 默认十六进制的起始地址。
        const auto bytes = ParseByteCount(m_bytes->text()); // 字节数。
        if (!base || *base == 0)
        {
            return sourceText(QStringLiteral("起始地址无法识别：请填写十六进制地址，可带 0x。"));
        }
        if (!bytes || *bytes == 0 || *bytes > (std::numeric_limits<std::uint64_t>::max)() - *base)
        {
            return sourceText(QStringLiteral("请填写大于 0 的字节数，且范围不能超出地址空间。"));
        }
        return QString();
    }

    void ProcessGroupMemoryPane::MoveExecutionActions(QLayout* actions)
    {
        for (auto* button : {m_read, m_save}) // 只移动显式执行动作；新目录选择仍属于参数草稿。
        {
            button->parentWidget()->layout()->removeWidget(button);
            button->setParent(actions->parentWidget());
            actions->addWidget(button);
        }
    }

    bool ProcessGroupMemoryPane::Prepare(const ProcessGroupSessionSnapshot& shown,
        const native::ProcessGroupTarget& target, ProcessGroupRequest& request)
    {
        const auto base = ParseHexAddressText(m_base->text()); // 默认十六进制的起始地址。
        const auto bytes = ParseByteCount(m_bytes->text()); // 字节数。
        const auto member = std::find_if(shown.result.members.begin(), shown.result.members.end(), [&](const auto& item) { return item.target == target; });
        if (!base || *base == 0)
        {
            m_error->setText(sourceText(QStringLiteral("起始地址无法识别：请填写十六进制地址，可带 0x。")));
            return false;
        }
        if (!bytes || *bytes == 0 || *bytes > (std::numeric_limits<std::uint64_t>::max)() - *base)
        {
            m_error->setText(sourceText(QStringLiteral("请填写大于 0 的字节数，且范围不能超出地址空间。")));
            return false;
        }
        if (member == shown.result.members.end() || !member->stop || !member->control || !member->control->group ||
            member->control->group->state != native::GroupState::HeldComplete)
        {
            m_error->setText(sourceText(QStringLiteral("目标完全停下后才能读取内存。")));
            return false;
        }
        native::ProcessMemorySnapshotRequest capture; // 全部字段来自点击时的冻结身份。
        capture.source = native::ProcessMemorySource::HeldEvent;
        capture.stop = *member->stop;
        capture.plan.sampleId = member->control->group->sampleId;
        capture.plan.trackingEpoch = QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();
        capture.plan.target = {member->control->group->sessionId, member->control->group->epoch,
            member->control->processInstanceId, target.pid, target.creationFileTime}; // machine/boot仅会话局部标签。
        capture.plan.range = {*base, *bytes};
        capture.plan.rounds = 2; // 共享Plan要求至少两轮；单次CaptureSelectedMemory只取首轮后Stop。
        capture.plan.authorizedOwnedProcess = true; // 仅配置时明确授权的精确成员可以到达此处。
        request.command = ProcessGroupCommand::ReadMemory;
        request.memory = std::move(capture);
        m_error->clear();
        return true;
    }

    bool ProcessGroupMemoryPane::PrepareNative(const native::NativeControlResult& displayed, ProcessGroupRequest& request)
    {
        ProcessGroupSessionSnapshot view; // 仅复用参数校验，不创建集合或第二个原生所有者。
        native::ProcessGroupMember member; // 身份与完整令牌均来自用户实际显示的原回执。
        member.target = {displayed.pid, displayed.processCreationTime};
        member.control = displayed;
        if (displayed.responsibility && displayed.group)
        {
            const auto& stop = *displayed.responsibility; // 后台CaptureMemory仍核对sample/session/epoch。
            member.stop = native::ProcessGroupStop{member.target, stop.groupId, stop.stopId,
                stop.event, displayed.group->stateRevision};
        }
        view.result.members.push_back(member);
        return Prepare(view, member.target, request);
    }

    // 原执行集合决定读取/保存资格；共享参数组件只展示动作，不依据本地隐藏目录猜项目状态。
    void ProcessGroupMemoryPane::SetSharedAvailable(bool read, bool save)
    {
        m_read->setEnabled(read);
        m_save->setEnabled(save);
        m_read->setToolTip(read ? sourceText(QStringLiteral("读取选中成员停下时所选范围的内存，只读。"))
            : sourceText(QStringLiteral("选中一个已完全停下的成员后才能读取。")));
        m_save->setToolTip(save ? sourceText(QStringLiteral("把这次读到的页写入本次集合的项目。"))
            : sourceText(QStringLiteral("先读取一次内存，并确认集合已保存到项目。")));
    }

    void ProcessGroupMemoryPane::Update(const ProcessGroupSessionSnapshot& shown, bool oneSelected, bool configured)
    {
        m_configured = configured;
        m_directory->setEnabled(!configured); // 项目创建前可编辑；活会话路径只读冻结。
        if (m_projectMode)
        {
            m_projectMode->setEnabled(!configured);
            m_projectMode->setItemText(0, sourceText(QStringLiteral("新建项目")));
            m_projectMode->setItemText(1, sourceText(QStringLiteral("保存到已有项目")));
        }
        if (m_changeProject)
        {
            m_changeProject->setEnabled(!configured);
        }
        m_browse->setEnabled(!configured);
        m_read->setEnabled(configured && oneSelected && !shown.busy && !shown.closing && !shown.retired);
        const bool hasPages = shown.memory && shown.memory->snapshot && shown.memory->snapshot->round &&
            !shown.memory->snapshot->round->pages.empty(); // 是否已有可保存的读取结果。
        m_save->setEnabled(configured && !shown.busy && !shown.closing && !shown.retired &&
            !shown.memoryArchiveBlocked && !shown.projectDirectory.empty() && hasPages);

        // 可用时写动作，不可用时写原因。
        const auto busyReason = shown.closing || shown.retired
            ? sourceText(QStringLiteral("监控正在收尾或已结束。"))
            : sourceText(QStringLiteral("正在执行其它操作，请稍候。")); // 忙碌类原因。
        m_read->setToolTip(m_read->isEnabled() ? sourceText(QStringLiteral("读取目标停下时所选范围的内存，只读。"))
            : !configured ? sourceText(QStringLiteral("请先开始监控。"))
            : !oneSelected ? sourceText(m_nativeStop ? QStringLiteral("目标完全停下后才能读取内存。")
                : QStringLiteral("选中一个已完全停下的进程后才能读取。"))
            : busyReason);
        m_save->setToolTip(m_save->isEnabled() ? sourceText(QStringLiteral("把这次读到的页写入当前采样；读不到的页只记录原因。"))
            : !configured ? sourceText(QStringLiteral("请先开始监控。"))
            : shown.projectDirectory.empty() ? sourceText(QStringLiteral("开始监控前在“保存到”选择项目，才能保存快照。"))
            : shown.memoryArchiveBlocked ? sourceText(QStringLiteral("之前一次保存失败，本次监控不能继续保存；结束后可换一个项目。"))
            : !hasPages ? sourceText(QStringLiteral("请先读取一次内存。"))
            : busyReason);
        refreshSaveTarget();
    }

    void ProcessGroupMemoryPane::Append(ks::ui::FieldDocument& document, const ProcessGroupSessionSnapshot& shown)
    {
        if (!shown.projectDirectory.empty() || !shown.projectResult)
        {
            document.section(QStringLiteral("内存快照保存位置"))
                .field(QStringLiteral("项目位置"), QString::fromStdWString(shown.projectDirectory))
                .field(QStringLiteral("结果"), ProjectFailureText(shown.projectResult));
        }
        if (shown.memoryArchiveBlocked)
        {
            document.note(QStringLiteral("之前一次保存失败，已保留现场并停止追加；结束监控后可换一个项目。"));
        }
        if (shown.memoryArchive)
        {
            const auto& receipt = *shown.memoryArchive; // 无新快照时也保留原失败段的坐标与来源。
            document.section(QStringLiteral("已保存的内存快照"));
            if (shown.memoryArchiveSource)
            {
                const auto& plan = shown.memoryArchiveSource->request.plan; // 原保存请求与最新读取分别保留。
                document.field(QStringLiteral("进程"), FormatProcessInstance(plan.target.pid, plan.target.creationFileTime100ns))
                    .field(QStringLiteral("起始地址"), QStringLiteral("0x%1").arg(plan.range.base, 0, 16))
                    .field(QStringLiteral("字节数"), QString::number(plan.range.length));
            }
            document.field(QStringLiteral("已保存字节数"), QString::number(receipt.capturedBytes))
                .field(QStringLiteral("读不到的页数"), QString::number(receipt.unavailablePages))
                .field(QStringLiteral("已重新读取确认"), receipt.verified ? QStringLiteral("是") : QStringLiteral("否"), true);
            // 段号、散列与写入坐标只放技术信息。
            document.section(QStringLiteral("保存的技术信息"))
                .field(QStringLiteral("采样 ID"), QString::fromStdString(shown.sampleId))
                .field(QStringLiteral("采样数据段号"), QString::number(receipt.ordinal))
                .field(QStringLiteral("SHA-256"), QString::fromStdString(receipt.sha256));
            if (shown.memoryArchiveSource)
            {
                document.field(QStringLiteral("进程 FILETIME"),
                    QString::number(shown.memoryArchiveSource->request.plan.target.creationFileTime100ns));
            }
            for (const auto* boundary : {&receipt.raw.written, &receipt.raw.flushed})
            {
                document.field(boundary == &receipt.raw.written ? QStringLiteral("写入位置") : QStringLiteral("落盘位置"),
                    *boundary ? QStringLiteral("%1 / %2 / %3").arg((*boundary)->byteOffset)
                        .arg((*boundary)->blockOrdinal).arg((*boundary)->lastSequence) : QStringLiteral("未取得"));
            }
        }
        if (shown.memory)
        {
            AppendCapture(document, *shown.memory); // 普通停止组与执行集合共享读取字段，存储回执各由原writer投影。
        }
    }

    // 输入实际读取结果，输出同源字段文档：先摘要，再逐页一行，最后技术信息；不根据当前输入重建。
    void ProcessGroupMemoryPane::AppendCapture(ks::ui::FieldDocument& document,
        const native::ProcessMemorySnapshotResult& read)
    {
        const auto& plan = read.request.plan; // 本次读取请求。
        std::uint64_t capturedBytes = 0; // 真实成功字节总和。
        if (read.snapshot)
        {
            for (const auto& page : read.snapshot->captured) capturedBytes += page.bytes.size();
        }
        // 摘要：一句话说清读了哪里、读到多少。
        document.section(QStringLiteral("内存读取结果"))
            .field(QStringLiteral("进程"), FormatProcessInstance(plan.target.pid, plan.target.creationFileTime100ns))
            .field(QStringLiteral("范围"), sourceText(QStringLiteral("0x%1 – 0x%2（%3 字节）")).arg(plan.range.base, 0, 16)
                .arg(plan.range.length ? plan.range.base + plan.range.length - 1 : plan.range.base, 0, 16).arg(plan.range.length))
            .field(QStringLiteral("读取时目标保持停下"), read.heldAtBothChecks ? QStringLiteral("是") : QStringLiteral("否"), true);
        if (!read.snapshot)
        {
            document.field(QStringLiteral("结果"), NativeFailureText(read.stage, read.win32Error));
        }
        else
        {
            const auto& snapshot = *read.snapshot; // 成功页原字节仅在此快照中存在，失败无补零。
            const auto state = snapshot.status.state; // 拒绝、失败、取消和已采样结果必须能区分。
            const auto stateText = state == memory::State::Stopped ? QStringLiteral("读取已停止")
                : state == memory::State::Rejected ? QStringLiteral("读取被拒绝")
                : state == memory::State::Failed ? QStringLiteral("读取失败")
                : state == memory::State::Canceled ? QStringLiteral("读取已取消")
                : state == memory::State::TargetExited ? QStringLiteral("目标已退出")
                : state == memory::State::Completed ? QStringLiteral("读取完成")
                : state == memory::State::Active ? QStringLiteral("正在读取") : QStringLiteral("尚未开始");
            const auto visited = snapshot.round ? snapshot.round->pages.size() : 0; // 取消前尚未访问的页不冒充读取失败。
            document.field(QStringLiteral("状态"), stateText, true)
                .field(QStringLiteral("读到的页"), QStringLiteral("%1 / %2").arg(snapshot.captured.size()).arg(snapshot.status.plannedPages))
                .field(QStringLiteral("读不到的页"), QString::number(snapshot.status.unavailablePages))
                .field(QStringLiteral("未访问的页"), QString::number(snapshot.status.plannedPages > visited
                    ? snapshot.status.plannedPages - visited : 0))
                .field(QStringLiteral("读到的字节数"), QString::number(capturedBytes))
                .field(QStringLiteral("整个范围都读到"), snapshot.completeRange ? QStringLiteral("是") : QStringLiteral("否"), true);

            // 页表：每页一行，结论在前；失败页附 Win32 码。
            if (snapshot.round && !snapshot.round->pages.empty())
            {
                document.section(QStringLiteral("逐页结果"));
                for (const auto& page : snapshot.round->pages)
                {
                    auto value = sourceText(PageStatusText(page.status)); // 本页结论。
                    if (page.issue.win32Error != 0)
                    {
                        value += QStringLiteral("（Win32 %1）").arg(page.issue.win32Error);
                    }
                    document.field(QStringLiteral("0x%1").arg(page.pageBase, 0, 16), value); // 字段名只放页地址，无需翻译。
                }
            }
            // 字节预览沿用十六进制文本，每页最多 256 字节。
            for (const auto& page : snapshot.captured)
            {
                const auto previewBytes = (std::min)(std::size_t{256}, page.bytes.size()); // 有界预览，完整原字节仍可归档。
                const QByteArray bytes(reinterpret_cast<const char*>(page.bytes.data()), static_cast<qsizetype>(previewBytes));
                document.section(sourceText(QStringLiteral("内存内容 %1"))
                        .arg(QStringLiteral("0x%1").arg(page.observation.sampledRange.base, 0, 16)))
                    .field(QStringLiteral("读到的字节数"), QString::number(page.bytes.size()))
                    .field(QStringLiteral("前 256 字节"), QString::fromLatin1(bytes.toHex(' ')));
            }
        }

        // 技术信息：停点身份、阶段码、QPC 计时等原始值，复制和导出时完整保留。
        document.section(QStringLiteral("读取的技术信息"))
            .field(QStringLiteral("采样 ID"), QString::fromStdString(plan.sampleId))
            .field(QStringLiteral("进程 FILETIME"), QString::number(plan.target.creationFileTime100ns))
            .field(QStringLiteral("读取方式"), read.request.source == native::ProcessMemorySource::HeldEvent
                ? QStringLiteral("HeldEvent") : QStringLiteral("LiveRead"))
            .field(QStringLiteral("诊断阶段"), QString::fromLatin1(read.stage))
            .field(QStringLiteral("Win32 错误"), QString::number(read.win32Error));
        // 读取前后两次停点身份分别列出；字段名用完整字面量，便于翻译。
        if (read.before)
        {
            document.field(QStringLiteral("读取前停止组 ID"), QString::fromStdString(read.before->groupId))
                .field(QStringLiteral("读取前停点 ID"), QString::fromStdString(read.before->stopId))
                .field(QStringLiteral("读取前事件序号"), QString::number(read.before->event.serial))
                .field(QStringLiteral("读取前状态修订"), QString::number(read.before->stateRevision));
        }
        else
        {
            document.field(QStringLiteral("读取前停点 ID"), QStringLiteral("未取得"), true);
        }
        if (read.after)
        {
            document.field(QStringLiteral("读取后停止组 ID"), QString::fromStdString(read.after->groupId))
                .field(QStringLiteral("读取后停点 ID"), QString::fromStdString(read.after->stopId))
                .field(QStringLiteral("读取后事件序号"), QString::number(read.after->event.serial))
                .field(QStringLiteral("读取后状态修订"), QString::number(read.after->stateRevision));
        }
        else
        {
            document.field(QStringLiteral("读取后停点 ID"), QStringLiteral("未取得"), true);
        }
        if (read.snapshot)
        {
            const auto& snapshot = *read.snapshot; // 采样器原始状态。
            document.field(QStringLiteral("采样诊断阶段码"), QString::number(static_cast<int>(snapshot.status.issue.stage)))
                .field(QStringLiteral("采样 Win32 错误"), QString::number(snapshot.status.issue.win32Error))
                .field(QStringLiteral("QPC 频率"), QString::number(snapshot.status.qpcFrequency));
            if (snapshot.status.issue.ntStatus)
            {
                document.field(QStringLiteral("NTSTATUS"), QStringLiteral("0x%1")
                    .arg(static_cast<std::uint32_t>(*snapshot.status.issue.ntStatus), 8, 16, QLatin1Char('0')));
            }
            if (snapshot.round)
            {
                document.field(QStringLiteral("采样开始 QPC"), QString::number(snapshot.round->beginQpc))
                    .field(QStringLiteral("采样结束 QPC"), snapshot.round->endQpc ? QString::number(*snapshot.round->endQpc) : QString());
            }
        }
    }
}
