#include "../UI/StructuredFieldView.h"
#include "PrivilegeAccessPage.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/ProcessSelector.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/FlagMaskEditor.h"
#include "../UI/NumericValueEdit.h"
#include "PrivilegeAccessBackend.h"
#include "../UI/CodeEditorWidget.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/InlineProgressStrip.h"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QFileDialog>
#include <QFutureWatcher>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPromise>
#include <QPushButton>
#include <QSplitter>
#include <QThreadPool>
#include <QTimer>
#include <QVBoxLayout>

#include <Sddl.h>
#include <atomic>
#include <memory>
#include <string>
#include <thread>
#include <utility>

#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Authz.lib")

// 页面、后端和报告按职责拆分，不通过包含源码或 .inc 堆叠实现。
namespace ks::privilege
{
namespace
{
    using namespace access;
    using namespace access::detail;

    // accessMaskOptions：
    // - 作用：按对象类型列出访问掩码编辑器的命名权限位（通用位、标准位与该类对象的专用位）；
    // - 调用方式：页面创建掩码编辑器及切换对象类型时调用，结果交给 FlagMaskEditor::setFlags；
    // - 传入：kind 当前对象类型（文件、注册表项或服务）；
    // - 传出：选项列表，标签为中文源文，悬停提示为 WDK 常量名；列表外的位由编辑器原样保留。
    QList<ks::ui::FlagMaskOption> accessMaskOptions(const ObjectKind kind)
    {
        // options：返回的选项列表；add 追加一项，mask 为位掩码，label 为中文标签，tip 为常量名提示。
        QList<ks::ui::FlagMaskOption> options;
        const auto add = [&options](const DWORD mask, const QString& label, const QString& tip)
        {
            ks::ui::FlagMaskOption option;
            option.mask = static_cast<quint64>(mask);
            option.label = label;
            option.toolTip = tip;
            options.push_back(option);
        };

        // 通用位：评估时按对象类型映射到具体权限。
        add(GENERIC_READ, QStringLiteral("通用读取"), QStringLiteral("GENERIC_READ"));
        add(GENERIC_WRITE, QStringLiteral("通用写入"), QStringLiteral("GENERIC_WRITE"));
        add(GENERIC_EXECUTE, QStringLiteral("通用执行"), QStringLiteral("GENERIC_EXECUTE"));
        add(GENERIC_ALL, QStringLiteral("全部访问"), QStringLiteral("GENERIC_ALL"));

        // 标准权限位：所有对象类型共用同一组含义。
        add(DELETE, QStringLiteral("删除"), QStringLiteral("DELETE"));
        add(READ_CONTROL, QStringLiteral("读取安全描述符"), QStringLiteral("READ_CONTROL"));
        add(WRITE_DAC, QStringLiteral("修改权限"), QStringLiteral("WRITE_DAC"));
        add(WRITE_OWNER, QStringLiteral("修改所有者"), QStringLiteral("WRITE_OWNER"));

        // 文件与目录：同一位在目录上表示列出、添加或遍历。
        if (kind == ObjectKind::File)
        {
            add(SYNCHRONIZE, QStringLiteral("同步"), QStringLiteral("SYNCHRONIZE"));
            add(FILE_READ_DATA, QStringLiteral("读取数据"), QStringLiteral("FILE_READ_DATA / FILE_LIST_DIRECTORY"));
            add(FILE_WRITE_DATA, QStringLiteral("写入数据"), QStringLiteral("FILE_WRITE_DATA / FILE_ADD_FILE"));
            add(FILE_APPEND_DATA, QStringLiteral("追加数据"), QStringLiteral("FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY"));
            add(FILE_READ_EA, QStringLiteral("读取扩展属性"), QStringLiteral("FILE_READ_EA"));
            add(FILE_WRITE_EA, QStringLiteral("写入扩展属性"), QStringLiteral("FILE_WRITE_EA"));
            add(FILE_EXECUTE, QStringLiteral("执行或遍历"), QStringLiteral("FILE_EXECUTE / FILE_TRAVERSE"));
            add(FILE_DELETE_CHILD, QStringLiteral("删除子项"), QStringLiteral("FILE_DELETE_CHILD"));
            add(FILE_READ_ATTRIBUTES, QStringLiteral("读取属性"), QStringLiteral("FILE_READ_ATTRIBUTES"));
            add(FILE_WRITE_ATTRIBUTES, QStringLiteral("写入属性"), QStringLiteral("FILE_WRITE_ATTRIBUTES"));
        }
        // 注册表项：视图位（KEY_WOW64_*）使用独立的“注册表视图”字段，这里不列出。
        else if (kind == ObjectKind::Registry)
        {
            add(KEY_QUERY_VALUE, QStringLiteral("查询值"), QStringLiteral("KEY_QUERY_VALUE"));
            add(KEY_SET_VALUE, QStringLiteral("设置值"), QStringLiteral("KEY_SET_VALUE"));
            add(KEY_CREATE_SUB_KEY, QStringLiteral("创建子键"), QStringLiteral("KEY_CREATE_SUB_KEY"));
            add(KEY_ENUMERATE_SUB_KEYS, QStringLiteral("枚举子键"), QStringLiteral("KEY_ENUMERATE_SUB_KEYS"));
            add(KEY_NOTIFY, QStringLiteral("通知"), QStringLiteral("KEY_NOTIFY"));
            add(KEY_CREATE_LINK, QStringLiteral("创建符号链接"), QStringLiteral("KEY_CREATE_LINK"));
        }
        // 服务：服务对象的专用控制与查询权限。
        else
        {
            add(SERVICE_QUERY_CONFIG, QStringLiteral("查询服务配置"), QStringLiteral("SERVICE_QUERY_CONFIG"));
            add(SERVICE_CHANGE_CONFIG, QStringLiteral("修改服务配置"), QStringLiteral("SERVICE_CHANGE_CONFIG"));
            add(SERVICE_QUERY_STATUS, QStringLiteral("查询状态"), QStringLiteral("SERVICE_QUERY_STATUS"));
            add(SERVICE_ENUMERATE_DEPENDENTS, QStringLiteral("枚举依赖服务"), QStringLiteral("SERVICE_ENUMERATE_DEPENDENTS"));
            add(SERVICE_START, QStringLiteral("启动服务"), QStringLiteral("SERVICE_START"));
            add(SERVICE_STOP, QStringLiteral("停止服务"), QStringLiteral("SERVICE_STOP"));
            add(SERVICE_PAUSE_CONTINUE, QStringLiteral("暂停/继续"), QStringLiteral("SERVICE_PAUSE_CONTINUE"));
            add(SERVICE_INTERROGATE, QStringLiteral("询问状态"), QStringLiteral("SERVICE_INTERROGATE"));
            add(SERVICE_USER_DEFINED_CONTROL, QStringLiteral("发送自定义控制"), QStringLiteral("SERVICE_USER_DEFINED_CONTROL"));
        }
        return options;
    }

    // 页面只收集输入、派发采集任务和展示值快照；后台不捕获窗口。
    class AccessPage final : public QWidget
    {
    public:
        explicit AccessPage(QWidget* parent) : QWidget(parent)
        {
            setObjectName(QStringLiteral("privilege_access_page"));
            auto* layout = new QVBoxLayout(this);
            layout->setContentsMargins(8, 8, 8, 8);
            layout->setSpacing(6);
            // 参数独立滚动，评估/实际打开入口固定，ACE 和报告保留右侧空间。
            auto* workspace = new ks::ui::ParameterWorkspace(this, 440);
            layout->addWidget(workspace);
            auto* explanation = new QLabel(text("privilege.workbench.access.intro",
                "选择进程主令牌与对象，分别查看描述符评估、完整性约束和实际句柄打开结果。"), this);
            explanation->setWordWrap(true);
            workspace->parameters()->addWidget(explanation);

            // 参数窄时标签移到字段上方，说明与字段一起显示或隐藏。
            auto* form = new ks::ui::ParameterForm(this);
            const QString pidHelp = text("privilege.workbench.access.pid_tooltip",
                "用这个进程的令牌检查能否访问对象；可从列表选择，也可直接输入 PID");
            // 主体进程：共享进程选择器（候选下拉 + 刷新），可按名称、PID 或路径筛选，也可直接输入 PID；
            // 默认预填当前进程 PID；候选在页面首次显示时后台载入，构造期不访问系统。
            m_processSelector = new ks::ui::ProcessSelector(this);
            m_processSelector->setObjectName(QStringLiteral("privilege_access_process"));
            m_processSelector->setPidText(static_cast<std::uint32_t>(GetCurrentProcessId()));
            if (QComboBox* const processCombo = m_processSelector->comboBox())
            {
                // processCombo：选择器内部的可编辑下拉框，只设置提示文字，不转移所有权。
                processCombo->setToolTip(pidHelp);
                if (QLineEdit* const processEdit = processCombo->lineEdit())
                {
                    // processEdit：下拉框的输入框；沿用原 PID 输入框的对象名，自动化检查仍能按原名称找到 PID 输入。
                    processEdit->setObjectName(QStringLiteral("privilege_access_pid"));
                    processEdit->setPlaceholderText(text("privilege.workbench.access.pid_hint", "选择进程或输入 PID"));
                }
            }
            auto* current = new QPushButton(text("privilege.workbench.access.current", "当前进程"), this);
            form->addField(text("privilege.workbench.access.pid", "进程 PID"),
                ks::ui::ParameterForm::combineFields({ m_processSelector, current }, 0, form), pidHelp);
            m_kind = new QComboBox(this);
            ks::ui::StylePrimaryCombo(m_kind);
            m_kind->setObjectName(QStringLiteral("privilege_access_kind"));
            m_kind->addItem(text("privilege.workbench.access.kind.file", "文件或目录"), int(ObjectKind::File));
            m_kind->addItem(text("privilege.workbench.access.kind.registry", "注册表项"), int(ObjectKind::Registry));
            m_kind->addItem(text("privilege.workbench.access.kind.service", "服务"), int(ObjectKind::Service));
            form->addField(text("privilege.workbench.access.object_kind", "对象类型"), m_kind,
                ks::i18n::sourceText(QStringLiteral("对象类型决定名称格式和权限含义。")));
            m_view = new QComboBox(this);
            ks::ui::StylePrimaryCombo(m_view);
            m_view->setObjectName(QStringLiteral("privilege_access_registry_view"));
            m_view->addItem(QStringLiteral("64-bit"), qulonglong(KEY_WOW64_64KEY));
            m_view->addItem(QStringLiteral("32-bit"), qulonglong(KEY_WOW64_32KEY));

            m_path = new QLineEdit(QCoreApplication::applicationFilePath(), this);
            // 对象路径和权限掩码是独立参数字段，保留原解析与校验，仅接入输入主题。
            ks::ui::StyleStandaloneInput(m_path);
            m_path->setObjectName(QStringLiteral("privilege_access_path"));
            m_browse = new QPushButton(text("privilege.workbench.access.browse", "选择文件"), this);
            m_pathRow = form->addField(text("privilege.workbench.access.path", "对象名称"),
                ks::ui::ParameterForm::combineFields({ m_path, m_browse }, 0, form));
            m_viewRow = form->addField(text("privilege.workbench.access.registry_view", "注册表视图"), m_view,
                ks::i18n::sourceText(QStringLiteral("同一个键在 32 位和 64 位视图中的内容可能不同。")));
            updateKind();

            // 权限预设和实际掩码各占整行，长权限名不再压缩掩码字段。
            m_preset = new QComboBox(this);
            // 请求权限预设需有完整选择器底面，不能与只读说明混为一体。
            ks::ui::StylePrimaryCombo(m_preset);
            m_preset->setObjectName(QStringLiteral("privilege_access_preset"));
            m_preset->addItem(text("privilege.workbench.access.preset.read", "读取（通用映射）"), qulonglong(GENERIC_READ));
            m_preset->addItem(text("privilege.workbench.access.preset.write", "写入（只评估）"), qulonglong(GENERIC_WRITE));
            m_preset->addItem(text("privilege.workbench.access.preset.execute", "执行或控制（只评估）"), qulonglong(GENERIC_EXECUTE));
            m_preset->addItem(text("privilege.workbench.access.preset.all", "全部访问（只评估）"), qulonglong(GENERIC_ALL));
            m_preset->addItem(text("privilege.workbench.access.preset.read_control", "读取安全描述符"), qulonglong(READ_CONTROL));
            m_preset->addItem(text("privilege.workbench.access.preset.delete", "删除权（只评估）"), qulonglong(DELETE));
            m_preset->addItem(text("privilege.workbench.access.preset.write_dac", "修改 DACL 权（只评估）"), qulonglong(WRITE_DAC));
            m_preset->addItem(text("privilege.workbench.access.preset.write_owner", "修改所有者权（只评估）"), qulonglong(WRITE_OWNER));
            m_preset->addItem(text("privilege.workbench.access.preset.custom", "自定义掩码"));
            form->addField(text("privilege.workbench.access.operation", "请求权限"), m_preset,
                ks::i18n::sourceText(QStringLiteral("选择预设会填入下方的访问掩码。选择自定义时保留当前值。")));
            // 访问掩码：按对象类型列出命名权限位，勾选与原始值双向同步，列表外的位原样保留。
            m_mask = new ks::ui::FlagMaskEditor(form);
            m_mask->setObjectName(QStringLiteral("privilege_access_mask_flags"));
            m_mask->setMaximum(0xFFFFFFFFull, 8);
            m_mask->setFlags(accessMaskOptions(ObjectKind(m_kind->currentData().toInt())));
            m_mask->setValue(GENERIC_READ);
            if (ks::ui::NumericValueEdit* const rawMask = m_mask->rawEdit())
            {
                // rawMask：编辑器内的原始值输入框；沿用原掩码输入框的对象名，自动化检查仍按原名称找到掩码输入。
                // 进制沿用掩码编辑器的统一规则（十六进制显示与输入，0x 可省略），与文件安全页的掩码框一致，
                // 勾选权限位后原始值仍显示为 0x 形式。
                rawMask->setObjectName(QStringLiteral("privilege_access_mask"));
            }
            form->addField(ks::i18n::sourceText(QStringLiteral("访问掩码")), m_mask,
                ks::i18n::sourceText(QStringLiteral("评估使用这里的掩码；勾选权限位，或直接输入十六进制数值。")));
            workspace->parameters()->addWidget(form);

            auto* actions = new QVBoxLayout;
            m_assess = new QPushButton(text("privilege.workbench.access.assess", "评估描述符"), this);
            m_assess->setObjectName(QStringLiteral("privilege_access_assess"));
            m_probe = new QPushButton(text("privilege.workbench.access.probe", "测试实际打开"), this);
            m_probe->setObjectName(QStringLiteral("privilege_access_probe"));
            m_probe->setEnabled(false);
            m_probe->setToolTip(text("privilege.workbench.access.probe_tooltip",
                "模拟所选主令牌，申请当前权限并立即关闭句柄；不执行写入、删除或服务控制。"));
            actions->addWidget(m_assess);
            actions->addWidget(m_probe);
            m_status = new QLabel(text("privilege.workbench.access.ready", "等待评估"), this);
            m_status->setWordWrap(true);
            workspace->actions()->addLayout(actions, 1);
            workspace->results()->addWidget(m_status);
            // 进度行：评估描述符或测试实际打开超过约 400ms 时显示阶段与用时；
            // 右侧取消图标沿用原“取消”按钮的做法：作废本轮结果，后台系统调用返回后释放资源。
            m_progress = new ks::ui::InlineProgressStrip(this);
            m_progress->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("取消本次评估或打开测试，结果作废")));
            m_progress->setCancelHandler([this]()
            {
                invalidate();
                m_status->setText(text("privilege.workbench.access.cancelled", "已取消；后台系统调用返回后释放资源"));
            });
            workspace->results()->addWidget(m_progress);
            ks::ui::NormalizeToolbarControl(m_assess);
            ks::ui::NormalizeToolbarControl(m_probe);

            auto* split = new QSplitter(Qt::Vertical, this);
            m_table = new ks::ui::VisibleTableWidget(split);
            // 单对象访问诊断 ACE 是评估明细，紧凑复制/导出足够。
            ks::ui::SetTableActionBarMode(m_table, ks::ui::TableActionBarMode::Compact);
            m_table->setObjectName(QStringLiteral("privilege_access_aces"));
            m_table->setColumnCount(8);
            m_table->setHorizontalHeaderLabels({
                text("privilege.workbench.access.column.order", "顺序"),
                text("privilege.workbench.access.column.type", "ACE 类型"), QStringLiteral("SID"),
                text("privilege.workbench.access.column.account", "账户"),
                text("privilege.workbench.access.column.mask", "原始掩码"),
                text("privilege.workbench.access.column.rights", "映射后权限"),
                text("privilege.workbench.access.column.flags", "继承与范围"),
                text("privilege.workbench.access.column.match", "主体匹配与证据")});
            m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
            m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
            m_table->setSelectionMode(QAbstractItemView::ExtendedSelection);
            m_table->setAlternatingRowColors(true);
            m_table->horizontalHeader()->setStretchLastSection(true);
            m_table->setContextMenuPolicy(Qt::CustomContextMenu);
            m_report = new ks::ui::StructuredFieldView(split);
            m_report->setObjectName(QStringLiteral("privilege_access_report"));

            // 标签由原生视图本地化，路径、SID 和 SDDL 保持原始证据值。
            m_report->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral(
                "先评估描述符；实际打开测试需要当前评估快照，输入变化后必须重新评估。")));
            split->setStretchFactor(0, 3);
            split->setStretchFactor(1, 2);
            workspace->results()->addWidget(split, 1);
            workspace->finish();

            // “当前进程”只预填主体进程，不自动评估；预填引起的文字变化照常让旧结果作废。
            connect(current, &QPushButton::clicked, this, [this]()
            {
                m_processSelector->setPidText(static_cast<std::uint32_t>(GetCurrentProcessId()));
            });
            connect(m_browse, &QPushButton::clicked, this, [this]()
            {
                const QString chosen = QFileDialog::getOpenFileName(this,
                    text("privilege.workbench.access.choose_file", "选择要诊断的文件"), m_path->text());
                if (!chosen.isEmpty()) m_path->setText(chosen);
            });
            // 主体进程的文字变化（打字、选中候选、预填）都让旧评估作废，与原 PID 输入框的 textChanged 行为一致；
            // 选择器刷新候选时内部屏蔽信号，刷新本身不会作废结果。
            connect(m_processSelector->comboBox(), &QComboBox::editTextChanged, this, [this]() { invalidate(); });
            connect(m_path, &QLineEdit::textChanged, this, [this]() { invalidate(); });
            // 掩码的勾选、原始值输入与预设写入都会改变数值；原始框的每次文字变化也让旧评估作废，
            // 与原掩码输入框的 textChanged 行为一致（输入到一半的非法文字同样作废旧结果）。
            connect(m_mask, &ks::ui::FlagMaskEditor::valueChanged, this, [this]() { invalidate(); });
            if (ks::ui::NumericValueEdit* const rawMask = m_mask->rawEdit())
            {
                connect(rawMask, &QLineEdit::textChanged, this, [this]() { invalidate(); });
            }
            connect(m_view, &QComboBox::currentIndexChanged, this, [this]() { invalidate(); });
            connect(m_kind, &QComboBox::currentIndexChanged, this, [this]()
            {
                updateKind();
                invalidate();
            });
            connect(m_preset, &QComboBox::currentIndexChanged, this, [this]()
            {
                // 预设项保存掩码数值；“自定义掩码”没有数据，保留当前值。
                if (m_preset->currentData().isValid())
                {
                    m_mask->setValue(static_cast<quint64>(DWORD(m_preset->currentData().toULongLong())));
                }
                invalidate();
            });
            connect(m_assess, &QPushButton::clicked, this, [this]() { assess(); });
            connect(m_probe, &QPushButton::clicked, this, [this]() { probe(); });
            connect(m_table, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& position)
            {
                const QModelIndex index = m_table->indexAt(position);
                if (!index.isValid()) return;
                auto* item = m_table->item(index.row(), 2);
                if (item == nullptr || item->text().isEmpty()) return;
                const QString sid = item->text();
                QMenu menu(this);
                auto* copy = menu.addAction(text("privilege.workbench.access.copy_sid", "复制 SID"));
                if (menu.exec(m_table->viewport()->mapToGlobal(position)) == copy && QApplication::clipboard() != nullptr)
                    QApplication::clipboard()->setText(sid);
            });
        }

        ~AccessPage() override
        {
            if (m_cancellation != nullptr) m_cancellation->store(true, std::memory_order_relaxed);
        }

    private:
        // 切换对象提示和注册表视图入口。
        void updateKind()
        {
            const auto kind = ObjectKind(m_kind->currentData().toInt());
            m_browse->setEnabled(kind == ObjectKind::File);
            m_viewRow->setVisible(kind == ObjectKind::Registry);
            // 掩码编辑器按对象类型换一组命名权限位；数值保持不变，不属于新类型的位按未列出的位保留。
            // 构造期首次调用时编辑器尚未创建，由创建处直接写入当前类型的权限位。
            if (m_mask != nullptr)
            {
                m_mask->setFlags(accessMaskOptions(kind));
            }
            if (kind == ObjectKind::File)
                m_pathRow->setHelpText(text("privilege.workbench.access.hint.file", "输入本地磁盘绝对路径；目录可直接输入。拒绝网络路径、设备路径和命名数据流。"));
            else if (kind == ObjectKind::Registry)
                m_pathRow->setHelpText(text("privilege.workbench.access.hint.registry", "支持 HKLM、HKU 和 HKCU。HKCU 按选定进程用户 SID 解析到 HKU，需已加载该用户配置单元。"));
            else m_pathRow->setHelpText(text("privilege.workbench.access.hint.service", "输入本地服务短名称（例如 Spooler），使用所选服务对象的权限映射。"));
        }

        // 递增代次并取消旧任务，输入变化后不再显示旧快照。
        void invalidate()
        {
            ++m_generation;
            if (m_cancellation != nullptr) m_cancellation->store(true, std::memory_order_relaxed);
            m_result.reset();
            m_assess->setEnabled(true);
            m_probe->setEnabled(false);
            // 旧任务的结果已作废，进度行随之收起（未在运行时调用无副作用）。
            if (m_progress != nullptr)
            {
                m_progress->finish();
            }
            m_table->setEnabled(false);
            m_table->clearContents();
            m_table->setRowCount(0);
            m_report->setDocument(ks::ui::FieldDocument{}.note(text("privilege.workbench.access.stale_report", "输入已变化；旧评估和打开结果已作废。请重新评估当前主体、对象和请求权限。")));
            m_status->setText(text("privilege.workbench.access.changed", "输入已变化；请重新评估"));
            ks::ui::ApplyStatusRole(m_status, ks::ui::StatusRole::Idle);
        }

        // 验证 PID、路径和访问掩码，输出后台使用的不可变请求。
        bool readRequest(Request& request)
        {
            // pid：选择器解析出的单个进程 PID；选中候选、纯数字或唯一同名进程时有值，
            // 其它情况为 0，沿用下方原有的“请输入有效 PID”提示。
            const std::uint32_t pid = m_processSelector->resolvedSinglePid();
            // maskValid / mask：掩码编辑器原始框是否合法，以及当前掩码数值（含未列出的位）。
            const bool maskValid = m_mask->isValid();
            const quint64 mask = m_mask->value();
            request.kind = ObjectKind(m_kind->currentData().toInt());
            request.path = m_path->text().trimmed();
            if (pid == 0 || !maskValid || mask == 0 || mask > MAXDWORD
                || request.path.isEmpty() || request.path.contains(QChar(0))
                || (request.kind == ObjectKind::Registry && (mask & (KEY_WOW64_32KEY | KEY_WOW64_64KEY)) != 0))
            {
                m_status->setText(text("privilege.workbench.access.validation", "请输入有效 PID、对象名称和非零 32 位掩码；注册表视图使用独立选项。"));
                ks::ui::ApplyStatusRole(m_status, ks::ui::StatusRole::Warning);
                return false;
            }
            request.pid = DWORD(pid);
            request.desired = DWORD(mask);
            request.registryView = DWORD(m_view->currentData().toULongLong());
            return true;
        }

        // 任务与取消标记共同存活，页面销毁自动断开完成回调。
        template<typename Worker>
        void start(Worker worker, const bool probeJob)
        {
            const quint64 generation = ++m_generation;
            m_cancellation = std::make_shared<std::atomic_bool>(false);
            const auto cancellation = m_cancellation;
            m_assess->setEnabled(false);
            m_probe->setEnabled(false);
            m_table->setEnabled(false);
            m_status->setText(probeJob ? text("privilege.workbench.access.running_probe", "正在核验快照并测试实际打开…")
                : text("privilege.workbench.access.running", "正在后台读取描述符与令牌…"));
            ks::ui::ApplyStatusRole(m_status, ks::ui::StatusRole::Info);
            // 进度行：总量未知显示忙碌滑块，超过约 400ms 才出现；取消图标作废本轮结果。
            m_progress->start(probeJob ? QStringLiteral("正在测试实际打开") : QStringLiteral("正在读取描述符与令牌"), 0);
            auto* watcher = new QFutureWatcher<Result>(this);
            auto promise = std::make_shared<QPromise<Result>>();
            promise->start();
            connect(watcher, &QFutureWatcher<Result>::finished, this, [this, watcher, generation]()
            {
                watcher->deleteLater();
                if (generation != m_generation || watcher->future().resultCount() == 0) return;
                const Result result = watcher->result();
                m_assess->setEnabled(true);
                // 本轮结果已返回：收起进度行。
                m_progress->finish();
                const bool success = result.stage == Stage::None && result.anchor != nullptr;
                m_result = success ? std::make_shared<Result>(result) : nullptr;
                m_probe->setEnabled(success);
                m_report->setDocument(buildAccessDocument(result));
                m_status->setText(success ? (result.probe
                    ? text("privilege.workbench.access.probe_done", "实际打开测试完成；详见证据报告")
                    : text("privilege.workbench.access.done", "描述符评估完成；实际打开尚未测试"))
                    : text("privilege.workbench.access.failed", "%1失败：%2").arg(stageText(result.stage), errorText(result.error)));
                ks::ui::ApplyStatusRole(m_status, success ? ks::ui::StatusRole::Info : ks::ui::StatusRole::Warning);
                fillTable(result, generation);
            });
            watcher->setFuture(promise->future());
            QThreadPool::globalInstance()->start([promise, worker = std::move(worker), cancellation]() mutable
            {
                Result result;
                try { result = worker(cancellation); }
                catch (...)
                {
                    result.stage = Stage::Internal;
                    result.error = ERROR_UNHANDLED_EXCEPTION;
                }
                promise->addResult(std::move(result));
                promise->finish();
            });
        }

        // 采集当前输入的描述符与主令牌，结果回到页面线程。
        void assess()
        {
            Request request;
            if (!readRequest(request)) return;
            m_result.reset();
            start([request](const auto& cancellation) { return diagnose(request, cancellation); }, false);
        }

        // 使用当前锚点启动一次性模拟线程，不模拟 UI 或共享线程池。
        void probe()
        {
            if (m_result == nullptr || m_result->anchor == nullptr) return;
            const Result baseline = *m_result;
            start([baseline](const auto& cancellation)
            {
                Result result;
                // 只有此一次性线程模拟目标身份；即使恢复失败也随线程退出，
                // 不改变 GUI 线程或共享线程池工作线程的身份。
                std::thread isolated([&]()
                {
                    try { result = probeOnDedicatedThread(baseline, cancellation); }
                    catch (...)
                {
                    result.stage = Stage::Internal;
                    result.error = ERROR_UNHANDLED_EXCEPTION;
                }
                });
                isolated.join();
                return result;
            }, true);
        }

        // 分批写入原始顺序 ACE，代次变化时停止旧结果落表。
        void fillTable(const Result& result, const quint64 generation)
        {
            m_table->clearContents();
            m_table->setRowCount(int(result.aces.size()));
            auto snapshot = std::make_shared<Result>(result);
            auto next = std::make_shared<size_t>(0);
            auto* timer = new QTimer(this);
            timer->setSingleShot(true);
            connect(timer, &QTimer::timeout, this, [this, timer, snapshot, next, generation]()
            {
                if (generation != m_generation)
                {
                    timer->deleteLater();
                    return;
                }
                const size_t end = std::min(*next + size_t(12), snapshot->aces.size());
                for (; *next < end; ++*next)
                {
                    const auto& evidence = snapshot->aces[*next];
                    const QStringList columns{
                        QString::number(*next + 1), aceType(evidence.ace), evidence.sid, evidence.account,
                        hex(evidence.ace.mask), maskText(snapshot->request.kind,
                            mappedAccess(snapshot->request.kind, evidence.ace.mask)),
                        aceFlags(evidence.ace), matchesText(evidence, *snapshot)};
                    for (int column = 0; column < columns.size(); ++column)
                    {
                        auto* item = new QTableWidgetItem(columns[column]);
                        item->setToolTip(columns[column]);
                        m_table->setItem(int(*next), column, item);
                    }
                }
                if (*next < snapshot->aces.size()) timer->start(0);
                else
                {
                    m_table->setEnabled(true);
                    timer->deleteLater();
                }
            });
            timer->start(0);
        }

        ks::ui::ProcessSelector* m_processSelector = nullptr; // 主体进程选择器（候选下拉 + 刷新），也可直接输入 PID。
        QComboBox* m_kind = nullptr; // 对象类别选择。
        QLineEdit* m_path = nullptr; // 对象名称输入。
        QPushButton* m_browse = nullptr; // 文件选择入口。
        ks::ui::ParameterFieldRow* m_pathRow = nullptr; // 随对象类型更新名称说明。
        QComboBox* m_view = nullptr; // 明确注册表视图选择。
        ks::ui::ParameterFieldRow* m_viewRow = nullptr; // 注册表视图整行。
        QComboBox* m_preset = nullptr; // 常用访问请求预设。
        ks::ui::FlagMaskEditor* m_mask = nullptr; // 访问掩码编辑器：命名权限位 + 原始值，构造期创建前为空。
        QPushButton* m_assess = nullptr; // 描述符采集入口。
        QPushButton* m_probe = nullptr; // 锚点一致时启用的实际打开入口。
        ks::ui::InlineProgressStrip* m_progress = nullptr; // m_progress：评估/打开测试的进度行，取消图标承担原取消按钮的作用。
        QLabel* m_status = nullptr; // 本轮查询状态。
        ks::ui::VisibleTableWidget* m_table = nullptr; // 按原始顺序分批展示的 ACE 表。
        ks::ui::StructuredFieldView* m_report = nullptr; // 内置只读原文报告编辑器。
        quint64 m_generation = 0; // 输入及任务代次，用于丢弃旧回执。
        std::shared_ptr<std::atomic_bool> m_cancellation; // 后台共用的可取消标记。
        std::shared_ptr<Result> m_result; // 当前仍可复核的诊断证据锚点。
    };
}

    QWidget* createAccessDiagnosticPage(QWidget* parent)
    {
        return new AccessPage(parent);
    }
}
