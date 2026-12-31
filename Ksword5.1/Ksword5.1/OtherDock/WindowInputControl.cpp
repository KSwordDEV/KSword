#include "WindowInputControl.h"
#include "DwmZOrderControl.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../Framework/DestructiveActionConfirmation.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ParameterForm.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ToolbarMetrics.h"
#include <QBoxLayout>
#include <QComboBox>
#include <QCoreApplication>
#include <QDir>
#include <QEvent>
#include <QFrame>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QResizeEvent>
#include <QScrollArea>
#include <QThread>
#include <QVBoxLayout>
#include <iterator>
#include <memory>
#include <vector>

namespace ks::window_input
{
    namespace
    {
        QWidget* CreateAgentPanel(QWidget* parent);
        QString Text(const char* source)
        { return ks::i18n::sourceText(QString::fromUtf8(source)); }

        void Bind(QObject* object, const char* source)
        {
            const auto value = QString::fromUtf8(source);
            ks::i18n::LanguageManager::instance().bindText(object, value, value);
            // 普通动作沿用现有释义作提示，换语言时和按钮文字同时更新。
            if (auto* button = qobject_cast<QPushButton*>(object))
            {
                ks::i18n::LanguageManager::instance().bindToolTip(button, value, value);
                ks::ui::ApplyFlatButtonTheme(button, ks::ui::FlatButtonTone::Neutral,
                    ks::ui::FlatButtonAppearance::Solid);
                ks::ui::NormalizeToolbarControl(button);
            }
        }

        // 并列分区按实际宽度切换方向；只移动原控件布局，不触发任何系统操作。
        class SectionRow final : public QWidget
        {
        public:
            explicit SectionRow(QWidget* parent, int breakpoint = 1040)
                : QWidget(parent), breakpoint_(breakpoint)
            {
                layout_ = new QBoxLayout(QBoxLayout::TopToBottom, this);
                layout_->setContentsMargins(0, 0, 0, 0);
                layout_->setSpacing(12);
                setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);
            }

            // 原分区保持自然高度，窄窗口允许说明和表单在内部换行。
            void Add(QWidget* section)
            {
                section->setMinimumWidth(0);
                section->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
                layout_->addWidget(section, 1);
            }

        protected:
            void resizeEvent(QResizeEvent* event) override
            {
                QWidget::resizeEvent(event);
                const auto direction = event->size().width() >= breakpoint_
                    ? QBoxLayout::LeftToRight : QBoxLayout::TopToBottom;
                if (layout_->direction() != direction)
                {
                    layout_->setDirection(direction);
                }
            }

        private:
            QBoxLayout* layout_ = nullptr; // 仅管理两个已有功能分区的位置。
            int breakpoint_ = 1040; // 保证并列时每区仍有可读的正文宽度。
        };

        // 外卡独占16px内距，内部分区复用统一标题，不再叠加标题边距。
        QWidget* SectionPanel(QGroupBox* group, QWidget* parent)
        {
            auto* panel = new QWidget(parent);
            auto* layout = new QVBoxLayout(panel);
            layout->setContentsMargins(16, 16, 16, 16);
            layout->setSpacing(0);
            layout->addWidget(group);
            ks::ui::StylePrimaryContentPanel(panel, false);
            ks::ui::StyleParameterSection(group);
            ks::ui::StyleParameterFields(group);
            return panel;
        }

        std::wstring AgentPath()
        {
            return QDir::toNativeSeparators(QCoreApplication::applicationDirPath()
                + QStringLiteral("/KswordDwmZOrder.dll")).toStdWString();
        }

        QLabel* Label(QWidget* parent, const char* source, QVBoxLayout* layout, bool bind = true)
        {
            auto* label = new QLabel(parent);
            label->setWordWrap(true);
            label->setTextFormat(Qt::PlainText);
            label->setTextInteractionFlags(Qt::TextSelectableByMouse);
            if (bind) Bind(label, source);
            else label->setText(Text(source));
            layout->addWidget(label);
            return label;
        }

        enum class InjectionBodyText
        {
            TargetDescription, Targets, TargetPlaceholder, Open, Refresh, TargetStatus,
            DwmGroup, DwmDescription, LoadDwm, CheckDwm, RestoreAll, DwmStatus,
            Win32kGroup, Win32kDescription, CheckWin32k, Win32kStatus
        };
        struct InjectionBodyEntry
        {
            const char* targetSuffix;
            const char* source;
            bool mnemonic;
        };
        // Initial UI and cold search use the same sources and real targets.
        constexpr InjectionBodyEntry kInjectionBody[] = {
            {"_target_description", "在这里选择目标窗口，即可使用与窗口页相同的输入、跨 UIAccess 和 DWM 排序功能。", false},
            {"_targets", "", false},
            {"_target_handle", "十六进制 0x1234 或十进制句柄", false},
            {"_open", "打开目标窗口设置", true},
            {"_refresh", "刷新窗口列表", true},
            {"_target_status", "尚未选择目标窗口。", false},
            {"_dwm_group", "DWM 排序代理", false},
            {"_dwm_description", "加载后可在本页调整窗口的画面顺序，加载本身不改变顺序。加载会把代理 DLL 注入系统进程 dwm.exe，需要管理员权限；停止保持后 DLL 仍留在 dwm.exe 中，直到注销登录。", false},
            {"_load_dwm", "加载 DWM 代理", true},
            {"_check_dwm", "检查 DWM 状态", true},
            {"_restore_all", "停止保持并恢复全部输入设置", true},
            {"_dwm_status", "尚未检查 DWM 状态。", false},
            {"_win32k_group", "Win32k 输入控制", false},
            {"_win32k_description", "可直接应用跨 UIAccess 模式，每次操作都会检查兼容性。此按钮仅查询支持状态，无需预先开启。当前适配 26100.9022。", false},
            {"_check_win32k", "检查 Win32k 兼容性", true},
            {"_win32k_status", "尚未检查 Win32k 状态。", false}
        };
        const InjectionBodyEntry& InjectionEntry(InjectionBodyText id)
        { return kInjectionBody[static_cast<int>(id)]; }

        QString InjectionSearchPrefix()
        { return QStringLiteral("ks_window_injection"); }

        QString InjectionTargetName(InjectionBodyText id, const QString& prefix)
        { return prefix + QString::fromLatin1(InjectionEntry(id).targetSuffix); }

        void NameInjectionTarget(QObject* object, InjectionBodyText id, const QString& prefix)
        {
            // Other Control hosts keep their original identities.
            if (!prefix.isEmpty()) object->setObjectName(InjectionTargetName(id, prefix));
        }

        void BindInjectionBody(QObject* object, InjectionBodyText id, const QString& prefix)
        {
            NameInjectionTarget(object, id, prefix);
            Bind(object, InjectionEntry(id).source);
        }

        QLabel* InjectionLabel(QWidget* parent, InjectionBodyText id, QVBoxLayout* layout,
            const QString& prefix, bool bind = true)
        {
            auto* label = Label(parent, InjectionEntry(id).source, layout, bind);
            NameInjectionTarget(label, id, prefix);
            return label;
        }

        QString InjectionChoiceText(const InjectionWindowChoice& choice)
        {
            const auto& id = choice.identity;
            return Text("窗口 0x%1（PID %2）：%3").arg(id.hwnd, 0, 16).arg(id.processId)
                .arg(choice.title.empty() ? Text("无标题窗口") : QString::fromStdWString(choice.title));
        }

        const char* InjectionEnumerationFailure()
        { return "无法读取窗口列表。"; }

        QString InjectionStatusText(const dwm_order::WindowIdentity& selected,
            const char* message, std::uint32_t error)
        {
            QString text = selected.hwnd ? Text("当前目标：0x%1（PID %2）。").arg(selected.hwnd, 0, 16).arg(selected.processId)
                : Text(InjectionEntry(InjectionBodyText::TargetStatus).source);
            if (message) text += QLatin1Char('\n') + Text(message);
            if (error) text += QLatin1Char('\n') + Text("Windows 错误码：%1。").arg(error);
            return text;
        }

        QString Failure(const Result& result)
        {
            QString message;
            switch (result.status)
            {
            case Status::InvalidWindow: message = Text("目标窗口已关闭或身份发生变化，请重新选择。"); break;
            case Status::SelfWindow: message = Text("不能对 KSword 自身设置输入限制，请选择其他程序的窗口。"); break;
            case Status::UnsupportedWindow: message = Text("该窗口不支持所选模式。穿透不能用于自有 DC 类；遮挡点击要求可见、已启用、未最小化且无所有者的顶层窗口。"); break;
            case Status::OrderInUse: message = Text("已有窗口正在保持 DWM 顺序。请先恢复该窗口，再启用遮挡点击。"); break;
            case Status::OrderChanged: message = Text("原生置顶或 DWM 保持已改变，请恢复后重新应用。"); break;
            case Status::LimitReached: message = Text("已达到 128 个受控窗口，请先恢复部分窗口。"); break;
            case Status::RestoreFailed: message = Text("未能完整恢复，仍保留恢复记录。请检查权限后重试。"); break;
            case Status::DwmFailure: message = Text("DWM 操作未完成，未确认遮挡点击模式已启用。"); break;
            case Status::KernelFailure:
                if (result.kernelStatus == static_cast<std::int32_t>(0xC0000059))
                    message = Text("系统版本或窗口状态不匹配。请重新读取；当前 Win32k 顺序控制仅适配 26100.9022。");
                else if (result.kernelStatus == static_cast<std::int32_t>(0xC00000BB))
                    message = Text("该窗口不支持跨 Band 调整。请选择同一桌面中、没有所有者或附属弹窗的普通顶层窗口。");
                else message = Text("Win32k 未确认顺序调整成功。请检查管理员权限，并使用配套的新版本 R0 驱动。");
                break;
            default: message = Text("Windows 未确认输入设置生效，请检查权限和窗口状态。"); break;
            }
            if (result.dwmAttempted && (result.status == Status::DwmFailure || result.status == Status::RestoreFailed))
            {
                if (result.dwm.response.status == dwm_order::Status::NotRunning)
                    message += QLatin1Char('\n') + Text("请使用本页的“加载 DWM 代理”按钮连接 DWM。");
                else if (result.dwm.response.status != dwm_order::Status::Ok)
                    message += QLatin1Char('\n') + dwm_order::ErrorDescription(result.dwm);
            }
            if (result.error) message += QLatin1Char('\n') + Text("Windows 错误码：%1。").arg(result.error);
            if (result.kernelAttempted && result.kernelStatus < 0)
                message += QLatin1Char('\n') + Text("内核状态码：0x%1。").arg(static_cast<std::uint32_t>(result.kernelStatus), 8, 16, QLatin1Char('0'));
            return message;
        }

        class Control final : public QWidget
        {
        public:
            Control(const dwm_order::WindowIdentity& identity, QWidget* parent, bool includeAgentPanel = true)
                : QWidget(parent), identity_(identity)
            {
                auto* root = new QVBoxLayout(this);
                ks::ui::StyleWorkspacePage(this, includeAgentPanel ? 16 : 0);
                auto* scroll = includeAgentPanel ? new QScrollArea(this) : nullptr;
                if (scroll)
                {
                    scroll->setWidgetResizable(true);
                    scroll->setFrameShape(QFrame::NoFrame);
                    root->addWidget(scroll);
                }
                auto* content = new QWidget(scroll ? static_cast<QWidget*>(scroll) : this);
                auto* layout = new QVBoxLayout(content);
                layout->setContentsMargins(0, 0, 0, 0);
                layout->setSpacing(12);
                if (includeAgentPanel) layout->addWidget(CreateAgentPanel(content));
                // 输入控制与画面排序是两条独立操作链，宽屏并列便于同时阅读状态。
                auto* sections = new SectionRow(content, 1160);
                auto* group = new QGroupBox(content);
                Bind(group, "鼠标与键盘输入");
                auto* input = new QVBoxLayout(group);
                // 分区说明写明“应用/恢复”的作用范围；每种模式的效果显示在下拉框下方的说明行。
                ks::ui::SetParameterSectionDescription(group,
                    QStringLiteral("选择输入方式后应用；恢复只撤销本次保存的修改"));
                // form：输入方式字段表单，另含两条常驻提醒。
                auto* form = new ks::ui::ParameterForm(group);
                input->addWidget(form);
                modes_ = new ks::ui::EnumValueCombo(form);
                // 逐页引导目标：输入模式下拉框。
                modes_->setProperty("ks_tour_target", QStringLiteral("ks_window_input_mode"));
                // 只能从列表选择，取值即 Mode 枚举（1~6），与原下拉框的条目数据一致；不显示数值。
                modes_->setRawInputAllowed(false);
                modes_->setValueDisplayRadix(0);
                modes_->addOption(static_cast<qint64>(Mode::Disabled),
                    QStringLiteral("不可点击（同时禁用键盘输入）"),
                    QStringLiteral("禁用目标窗口，鼠标和键盘都无法操作它"));
                modes_->addOption(static_cast<qint64>(Mode::ClickThrough),
                    QStringLiteral("鼠标穿透（点击落到下层窗口）"),
                    QStringLiteral("点击直接落到下层窗口，目标窗口画面不变"));
                modes_->addOption(static_cast<qint64>(Mode::Covered),
                    QStringLiteral("被盖住仍可点击（原 Band 内）"),
                    QStringLiteral("画面持续移到最后但仍接收点击，需要先加载 DWM 代理"));
                // 跨 UIAccess 三种模式会经 Win32k 调整真实窗口层级，标记为风险选项。
                modes_->addOption(static_cast<qint64>(Mode::UiAccessFront),
                    QStringLiteral("跨 UIAccess：移到最前"),
                    QStringLiteral("移入 UIAccess 层并排到最前，可盖住该层其它窗口"), true);
                modes_->addOption(static_cast<qint64>(Mode::UiAccessBack),
                    QStringLiteral("跨 UIAccess：移到层内最后"),
                    QStringLiteral("移入 UIAccess 层并排在该层其它窗口之后"), true);
                modes_->addOption(static_cast<qint64>(Mode::UiAccessCovered),
                    QStringLiteral("跨 UIAccess：被盖住仍可点击"),
                    QStringLiteral("移入 UIAccess 层前端，画面持续移到最后，需要 DWM 代理"), true);
                // 说明行跟随当前选项，不另写固定说明。
                form->addField(QStringLiteral("输入方式"), modes_);
                form->addNote(QStringLiteral("原 Band 内的模式不改变窗口层级。跨 UIAccess 调整是一次操作，其他窗口之后仍可能改变顺序。恢复会还原原 Band 和置顶状态。"));
                form->addNote(QStringLiteral("设置在关闭本页后继续保留。退出 KSword 前请恢复；本页也可恢复全部输入设置。"));
                auto* actions = new ks::ui::FlowLayout(nullptr, 0, 8, 8);
                apply_ = new QPushButton(group);
                // 逐页引导目标：应用输入设置按钮。
                apply_->setProperty("ks_tour_target", QStringLiteral("ks_window_input_apply"));
                restore_ = new QPushButton(group);
                query_ = new QPushButton(group);
                Bind(apply_, "应用输入设置");
                Bind(restore_, "恢复本次修改");
                Bind(query_, "读取当前输入状态");
                ks::ui::ApplyFlatButtonTheme(apply_, ks::ui::FlatButtonTone::Accent,
                    ks::ui::FlatButtonAppearance::Solid);
                actions->addWidget(apply_);
                actions->addWidget(restore_);
                actions->addWidget(query_);
                input->addLayout(actions);
                status_ = Label(group, "尚未读取输入状态。", input, false);
                status_->setContentsMargins(0, 8, 0, 0);
                sections->Add(SectionPanel(group, sections));
                dwmControl_ = dwm_order::CreateControl(identity, content);
                sections->Add(SectionPanel(static_cast<QGroupBox*>(dwmControl_), sections));
                layout->addWidget(sections);
                layout->addStretch();
                if (scroll) scroll->setWidget(content);
                else root->addWidget(content);
                connect(apply_, &QPushButton::clicked, this, [this] { Start(1); });
                connect(restore_, &QPushButton::clicked, this, [this] { Start(2); });
                connect(query_, &QPushButton::clicked, this, [this] { Start(0); });
                Start(0);
            }

            bool Pending() const
            { return busy_ || dwmControl_->property("ks_window_operation_pending").toBool(); }

        protected:
            void changeEvent(QEvent* event) override
            {
                QWidget::changeEvent(event);
                if (event->type() == QEvent::LanguageChange && status_) Render();
            }

        private:
            void Start(int operation)
            {
                if (busy_) return;
                busy_ = true;
                operation_ = operation;
                for (auto* button : {apply_, restore_, query_}) button->setEnabled(false);
                modes_->setEnabled(false);
                Render();
                const auto identity = identity_;
                // mode：当前选中的输入方式；下拉框只允许列表项，取值恒为 1~6 的 Mode 枚举。
                const auto mode = static_cast<Mode>(modes_->value());
                const auto path = AgentPath();
                auto result = std::make_shared<Result>();
                auto* worker = QThread::create([identity, mode, path, operation, result]
                {
                    try
                    {
                        *result = operation == 1 ? Apply(identity, mode, path)
                            : operation == 2 ? Restore(identity, path) : Query(identity, path);
                    }
                    catch (...) { result->status = Status::NativeFailure; }
                });
                connect(worker, &QThread::finished, this, [this, result]
                {
                    result_ = *result;
                    busy_ = false;
                    for (auto* button : {apply_, restore_, query_}) button->setEnabled(true);
                    modes_->setEnabled(true);
                    Render();
                });
                connect(worker, &QThread::finished, worker, &QObject::deleteLater);
                worker->start();
            }

            void Render()
            {
                if (busy_) { status_->setText(Text("正在读取或修改窗口输入状态…")); return; }
                if (result_.status != Status::Ok) { status_->setText(Failure(result_)); return; }
                QString text = operation_ == 1 ? Text("输入设置已回读确认。")
                    : operation_ == 2 ? Text("本次输入修改已恢复。") : Text("已读取目标窗口的当前输入状态。");
                if (operation_ == 2 && !result_.restored)
                    text = Text("没有本次修改的恢复记录，当前设置保持不变。");
                text += QLatin1Char('\n') + Text("窗口：0x%1；输入：%2；鼠标穿透：%3；原生置顶：%4。")
                    .arg(identity_.hwnd, 0, 16)
                    .arg(result_.enabled ? Text("已启用") : Text("已禁用"))
                    .arg(result_.clickThrough ? Text("开启") : Text("关闭"))
                    .arg(result_.topmost ? Text("开启") : Text("关闭"));
                if (result_.managed && result_.mode == Mode::Covered)
                    text += QLatin1Char('\n') + Text("正在保持视觉置底；输入优先级仍受原 Band 限制。");
                if (result_.managed && result_.band == 2)
                    text += QLatin1Char('\n') + Text("真实窗口已位于 UIAccess 层。最前模式可覆盖该层其他窗口；层内最后模式位于该层其他窗口之后。");
                if (result_.managed && result_.mode == Mode::UiAccessCovered)
                    text += QLatin1Char('\n') + Text("正在保持视觉置底，真实窗口仍位于 UIAccess 层前端。");
                status_->setText(text);
            }

            dwm_order::WindowIdentity identity_;
            Result result_;
            bool busy_ = false;
            int operation_ = 0;
            ks::ui::EnumValueCombo* modes_ = nullptr; // modes_：输入方式下拉框，每个选项带一句效果说明。
            QPushButton* apply_ = nullptr;
            QPushButton* restore_ = nullptr;
            QPushButton* query_ = nullptr;
            QLabel* status_ = nullptr;
            QWidget* dwmControl_ = nullptr;
        };

        class AgentPanel final : public QWidget
        {
        public:
            explicit AgentPanel(QWidget* parent, const QString& searchTargetPrefix = {}) : QWidget(parent)
            {
                auto* layout = new QVBoxLayout(this);
                layout->setContentsMargins(0, 0, 0, 0);
                layout->setSpacing(0);
                // 代理状态与版本兼容性分别占一块，避免所有说明沿整页拉成长行。
                auto* sections = new SectionRow(this);
                auto* dwm = new QGroupBox(this);
                BindInjectionBody(dwm, InjectionBodyText::DwmGroup, searchTargetPrefix);
                auto* dwmLayout = new QVBoxLayout(dwm);
                InjectionLabel(dwm, InjectionBodyText::DwmDescription, dwmLayout, searchTargetPrefix);
                auto* actions = new ks::ui::FlowLayout(nullptr, 0, 8, 8);
                load_ = new QPushButton(dwm);
                check_ = new QPushButton(dwm);
                stop_ = new QPushButton(dwm);
                BindInjectionBody(load_, InjectionBodyText::LoadDwm, searchTargetPrefix);
                // 按钮文字只有动作名，悬停提示写明会注入系统进程。
                const auto loadToolTip = QStringLiteral("把代理 DLL 注入系统进程 dwm.exe，首次加载前会先确认");
                ks::i18n::LanguageManager::instance().bindToolTip(load_, loadToolTip, loadToolTip);
                BindInjectionBody(check_, InjectionBodyText::CheckDwm, searchTargetPrefix);
                BindInjectionBody(stop_, InjectionBodyText::RestoreAll, searchTargetPrefix);
                ks::ui::ApplyFlatButtonTheme(load_, ks::ui::FlatButtonTone::Accent,
                    ks::ui::FlatButtonAppearance::Solid);
                for (auto* button : {load_, check_, stop_}) actions->addWidget(button);
                dwmLayout->addLayout(actions);
                dwmStatus_ = InjectionLabel(dwm, InjectionBodyText::DwmStatus, dwmLayout, searchTargetPrefix, false);
                dwmStatus_->setContentsMargins(0, 8, 0, 0);
                sections->Add(SectionPanel(dwm, sections));
                auto* win32k = new QGroupBox(this);
                BindInjectionBody(win32k, InjectionBodyText::Win32kGroup, searchTargetPrefix);
                auto* win32kLayout = new QVBoxLayout(win32k);
                InjectionLabel(win32k, InjectionBodyText::Win32kDescription, win32kLayout, searchTargetPrefix);
                kernel_ = new QPushButton(win32k);
                BindInjectionBody(kernel_, InjectionBodyText::CheckWin32k, searchTargetPrefix);
                win32kLayout->addWidget(kernel_, 0, Qt::AlignLeft);
                kernelStatus_ = InjectionLabel(win32k, InjectionBodyText::Win32kStatus, win32kLayout, searchTargetPrefix, false);
                kernelStatus_->setContentsMargins(0, 8, 0, 0);
                sections->Add(SectionPanel(win32k, sections));
                layout->addWidget(sections);
                // 加载按钮先检查 dwm.exe 中是否已有代理：已有时直接连接，没有时确认后再注入。
                connect(load_, &QPushButton::clicked, this, [this] { Start(kProbeBeforeLoad); });
                connect(check_, &QPushButton::clicked, this, [this] { Start(0); });
                connect(stop_, &QPushButton::clicked, this, [this] { Start(2); });
                connect(kernel_, &QPushButton::clicked, this, [this] { Start(3); });
            }

            bool Pending() const { return busy_; }

        protected:
            void changeEvent(QEvent* event) override
            {
                QWidget::changeEvent(event);
                if (event->type() == QEvent::LanguageChange && dwmStatus_) Render();
            }

        private:
            // 加载前的只读检查：只连接已有代理，不注入 DLL。
            static constexpr int kProbeBeforeLoad = 4;

            // ConfirmLoad：首次注入前的确认，写明目标进程、影响范围和 DLL 何时移除。
            // 返回 true 表示用户点了加载按钮。
            bool ConfirmLoad()
            {
                ks::ui::DestructiveConfirmRequest request;
                request.actionTitle = Text("加载 DWM 代理");
                request.targetDescription = Text("目标：当前登录会话的系统进程 dwm.exe");
                request.riskDescription = Text("KSword 会把代理 DLL 注入 dwm.exe，需要管理员权限。注入出错时 dwm.exe 可能重启，屏幕会短暂黑屏。\n\n加载后不能单独卸载：停止保持后 DLL 仍留在 dwm.exe 中，直到注销登录。");
                return ks::ui::confirmDestructiveAction(this, request);
            }

            void Start(int operation)
            {
                if (busy_) return;
                busy_ = true;
                operation_ = operation;
                for (auto* button : {load_, check_, stop_, kernel_}) button->setEnabled(false);
                Render();
                auto result = std::make_shared<Result>();
                const auto path = AgentPath();
                auto* worker = QThread::create([operation, path, result]
                {
                    try
                    {
                        if (operation == 3)
                        { *result = QueryBandSupport(); return; }
                        const std::lock_guard<std::recursive_mutex> lock(dwm_order::OperationMutex());
                        if (operation == 2)
                        {
                            *result = RestoreAll(path);
                            if (result->status != Status::Ok) return;
                        }
                        dwm_order::Request request;
                        request.action = operation == 2 ? dwm_order::Action::Stop : dwm_order::Action::Connect;
                        result->dwm = dwm_order::ExecuteRequest(request, path, operation == 1);
                    }
                    catch (...)
                    {
                        result->status = Status::NativeFailure;
                        result->error = ERROR_UNHANDLED_EXCEPTION;
                    }
                });
                connect(worker, &QThread::finished, this, [this, result]
                {
                    busy_ = false;
                    for (auto* button : {load_, check_, stop_, kernel_}) button->setEnabled(true);
                    if (operation_ == 3) { kernelResult_ = *result; hasKernel_ = true; }
                    else { result_ = *result; hasDwm_ = true; lastDwmOperation_ = operation_; }
                    Render();
                    // 点了加载且 dwm.exe 中还没有代理：确认后才真正注入；取消时保留“尚未加载”状态。
                    const bool needsLoad = operation_ == kProbeBeforeLoad
                        && result->status == Status::Ok
                        && result->dwm.response.status == dwm_order::Status::NotRunning;
                    if (needsLoad && ConfirmLoad())
                    {
                        Start(1);
                    }
                });
                connect(worker, &QThread::finished, worker, &QObject::deleteLater);
                worker->start();
            }

            void Render()
            {
                if (!hasDwm_) dwmStatus_->setText(Text(InjectionEntry(InjectionBodyText::DwmStatus).source));
                if (!hasKernel_) kernelStatus_->setText(Text(InjectionEntry(InjectionBodyText::Win32kStatus).source));
                if (hasDwm_)
                {
                    const auto& reply = result_.dwm;
                    QString text;
                    if (result_.status != Status::Ok) text = Failure(result_);
                    else if (reply.response.status == dwm_order::Status::NotRunning)
                        text = lastDwmOperation_ == 2 ? Text("输入设置已恢复；当前没有运行 DWM 排序代理。") : Text("当前尚未加载 DWM 排序代理。");
                    else if (reply.response.status == dwm_order::Status::Ok && (reply.response.flags & dwm_order::Verified))
                    {
                        text = lastDwmOperation_ == 2 ? Text("已恢复输入设置并停止全部 DWM 保持。代理 DLL 仍保留在 DWM 中。")
                            : Text("DWM 排序代理已就绪。进程 ID：%1。").arg(reply.response.dwmProcessId);
                        if (reply.response.flags & dwm_order::Maintaining)
                            text += QLatin1Char('\n') + Text("正在保持窗口 0x%1 的画面顺序。").arg(reply.response.maintainedWindow, 0, 16);
                    }
                    else if (reply.response.status == dwm_order::Status::UnsupportedRuntime)
                        text = Text("代理已连接，但当前系统未通过 DWM 排序兼容性校验，不能调整画面顺序。");
                    else if (reply.response.status == dwm_order::Status::AgentMismatch)
                        text = Text("DWM 中仍是旧版代理。请注销登录后使用同一套新版 EXE 和 DLL。");
                    else text = dwm_order::ErrorDescription(reply);
                    dwmStatus_->setText(text);
                }
                if (hasKernel_)
                {
                    QString text;
                    if (kernelResult_.status == Status::Ok)
                        text = Text("当前系统支持 Win32k 顺序控制，可直接在本页应用跨 UIAccess 模式。");
                    else
                        text = Failure(kernelResult_);
                    kernelStatus_->setText(text);
                }
                if (busy_)
                    (operation_ == 3 ? kernelStatus_ : dwmStatus_)->setText(Text("正在处理，请稍候…"));
            }

            Result result_;
            Result kernelResult_;
            bool busy_ = false, hasDwm_ = false, hasKernel_ = false;
            int operation_ = 0, lastDwmOperation_ = 0;
            QPushButton *load_ = nullptr, *check_ = nullptr, *stop_ = nullptr, *kernel_ = nullptr;
            QLabel *dwmStatus_ = nullptr, *kernelStatus_ = nullptr;
        };

        QWidget* CreateAgentPanel(QWidget* parent) { return new AgentPanel(parent); }

        class InjectionPage final : public QWidget
        {
        public:
            explicit InjectionPage(QWidget* parent) : QWidget(parent)
            {
                auto* root = new QVBoxLayout(this);
                ks::ui::StyleWorkspacePage(this);
                auto* scroll = new QScrollArea(this);
                scroll->setWidgetResizable(true);
                scroll->setFrameShape(QFrame::NoFrame);
                root->addWidget(scroll);
                auto* content = new QWidget(scroll);
                layout_ = new QVBoxLayout(content);
                layout_->setContentsMargins(0, 0, 0, 0);
                layout_->setSpacing(12);
                // 目标输入独立成面板；句柄/列表占一行，动作在窄窗口自然换行。
                auto* targetPanel = new QWidget(content);
                auto* targetLayout = new QVBoxLayout(targetPanel);
                targetLayout->setContentsMargins(16, 16, 16, 16);
                targetLayout->setSpacing(12);
                ks::ui::StylePrimaryContentPanel(targetPanel, false);
                const auto searchTargetPrefix = InjectionSearchPrefix();
                InjectionLabel(targetPanel, InjectionBodyText::TargetDescription, targetLayout, searchTargetPrefix);
                auto* row = new ks::ui::FlowLayout(nullptr, 0, 8, 8);
                targets_ = new QComboBox(targetPanel);
                NameInjectionTarget(targets_, InjectionBodyText::Targets, searchTargetPrefix);
                targets_->setEditable(true);
                targets_->setInsertPolicy(QComboBox::NoInsert);
                targets_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
                targets_->setMinimumContentsLength(24);
                NameInjectionTarget(targets_->lineEdit(), InjectionBodyText::TargetPlaceholder, searchTargetPrefix);
                ks::i18n::LanguageManager::instance().bindPlaceholder(targets_->lineEdit(),
                    QStringLiteral("window.dwm_order.reference_hint"),
                    QString::fromUtf8(InjectionEntry(InjectionBodyText::TargetPlaceholder).source));
                auto* open = new QPushButton(targetPanel);
                BindInjectionBody(open, InjectionBodyText::Open, searchTargetPrefix);
                ks::ui::ApplyFlatButtonTheme(open, ks::ui::FlatButtonTone::Accent,
                    ks::ui::FlatButtonAppearance::Solid);
                refresh_ = new QPushButton(targetPanel);
                BindInjectionBody(refresh_, InjectionBodyText::Refresh, searchTargetPrefix);
                targetLayout->addWidget(targets_);
                row->addWidget(refresh_);
                row->addWidget(open);
                targetLayout->addLayout(row);
                status_ = InjectionLabel(targetPanel, InjectionBodyText::TargetStatus, targetLayout, searchTargetPrefix, false);
                ks::ui::StyleParameterFields(targetPanel);
                layout_->addWidget(targetPanel);
                agents_ = new AgentPanel(content, searchTargetPrefix);
                layout_->addWidget(agents_);
                layout_->addStretch();
                scroll->setWidget(content);
                connect(refresh_, &QPushButton::clicked, this, [this] { Refresh(); });
                connect(open, &QPushButton::clicked, this, [this] { Select(); });
                connect(targets_, &QComboBox::activated, this, [this](int) { Select(); });
                connect(targets_->lineEdit(), &QLineEdit::returnPressed, this, [this] { Select(); });
                Refresh();
            }

        protected:
            void changeEvent(QEvent* event) override
            {
                QWidget::changeEvent(event);
                if (event->type() == QEvent::LanguageChange && targets_)
                {
                    const auto choice = CurrentChoice();
                    const auto text = targets_->currentText();
                    Populate(choice, text);
                    Render();
                }
            }

        private:
            dwm_order::WindowIdentity CurrentChoice() const
            {
                const int index = targets_->currentIndex();
                return index >= 0 && index < static_cast<int>(choices_.size()) &&
                    targets_->currentText() == targets_->itemText(index) ? choices_[index].identity : dwm_order::WindowIdentity{};
            }

            void Populate(const dwm_order::WindowIdentity& preferred, const QString& edit)
            {
                targets_->clear();
                int selected = -1;
                for (const auto& choice : choices_)
                {
                    const auto& id = choice.identity;
                    if (id.hwnd == preferred.hwnd && id.processId == preferred.processId &&
                        id.threadId == preferred.threadId && id.processCreated == preferred.processCreated)
                        selected = targets_->count();
                    targets_->addItem(InjectionChoiceText(choice));
                }
                targets_->setCurrentIndex(selected);
                if (selected < 0 && !preferred.hwnd) targets_->setEditText(edit);
            }

            void Refresh()
            {
                if (refreshing_) return;
                refreshing_ = true;
                refresh_->setEnabled(false);
                // Only the UI thread touches the combo; enumeration stores a
                // complete identity so an old item cannot silently retarget a reused HWND.
                auto snapshot = std::make_shared<InjectionInitialSnapshot>();
                auto* worker = QThread::create([snapshot]
                {
                    *snapshot = ReadInitialInjectionSnapshot();
                });
                connect(worker, &QThread::finished, this, [this, snapshot]
                {
                    refreshing_ = false;
                    refresh_->setEnabled(true);
                    error_ = snapshot->error;
                    message_ = error_ ? InjectionEnumerationFailure() : nullptr;
                    if (!error_)
                    {
                        const auto preferred = CurrentChoice();
                        const auto edit = targets_->currentText();
                        choices_ = std::move(snapshot->choices);
                        Populate(preferred, edit);
                    }
                    Render();
                });
                connect(worker, &QThread::finished, worker, &QObject::deleteLater);
                worker->start();
            }

            void Select()
            {
                error_ = 0;
                if (agents_->Pending() || (control_ && control_->Pending()))
                { message_ = "当前操作尚未完成，请稍后切换目标窗口。"; Render(); return; }
                auto identity = CurrentChoice();
                if (!identity.hwnd)
                {
                    const QString text = targets_->currentText().trimmed();
                    bool parsed = false;
                    const auto hwnd = text.toULongLong(&parsed, text.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive) ? 16 : 10);
                    std::uint32_t error = 0;
                    if (!parsed || !hwnd || !Capture(hwnd, identity, error))
                    { message_ = "请选择目标窗口，或输入有效的 HWND。"; error_ = error; Render(); return; }
                }
                if (identity.processId == GetCurrentProcessId())
                { message_ = "不能对 KSword 自身设置输入限制，请选择其他程序的窗口。"; Render(); return; }
                delete control_;
                selected_ = identity;
                control_ = new Control(identity, agents_->parentWidget(), false);
                layout_->insertWidget(layout_->count() - 1, control_);
                message_ = nullptr;
                Render();
            }

            void Render()
            {
                status_->setText(InjectionStatusText(selected_, message_, error_));
            }

            std::vector<InjectionWindowChoice> choices_;
            dwm_order::WindowIdentity selected_;
            bool refreshing_ = false;
            DWORD error_ = 0;
            const char* message_ = nullptr;
            QComboBox* targets_ = nullptr;
            QPushButton* refresh_ = nullptr;
            QLabel* status_ = nullptr;
            QVBoxLayout* layout_ = nullptr;
            AgentPanel* agents_ = nullptr;
            Control* control_ = nullptr;
        };
    }

    InjectionInitialSnapshot ReadInitialInjectionSnapshot()
    {
        InjectionInitialSnapshot snapshot;
        SetLastError(ERROR_SUCCESS);
        if (!EnumWindows([](HWND hwnd, LPARAM parameter) -> BOOL
        {
            DWORD pid = 0;
            GetWindowThreadProcessId(hwnd, &pid);
            if (!IsWindowVisible(hwnd) || pid == GetCurrentProcessId()) return TRUE;
            try
            {
                InjectionWindowChoice choice;
                std::uint32_t captureError = 0;
                if (!Capture(reinterpret_cast<std::uint64_t>(hwnd), choice.identity, captureError)) return TRUE;
                wchar_t title[512]{};
                GetWindowTextW(hwnd, title, static_cast<int>(std::size(title)));
                choice.title = title;
                reinterpret_cast<std::vector<InjectionWindowChoice>*>(parameter)->push_back(std::move(choice));
                return TRUE;
            }
            catch (...) { SetLastError(ERROR_OUTOFMEMORY); return FALSE; }
        }, reinterpret_cast<LPARAM>(&snapshot.choices)))
            snapshot.error = GetLastError() ? GetLastError() : ERROR_GEN_FAILURE;
        return snapshot;
    }

    QVector<ks::ui::PageSearchBodyText> coldSearchBody(const InjectionInitialSnapshot& initial)
    {
        QVector<ks::ui::PageSearchBodyText> body;
        const auto prefix = InjectionSearchPrefix();
        const auto append = [&body, &prefix](InjectionBodyText id, const QStringList& groups = {})
        {
            const auto& entry = InjectionEntry(id);
            body.append({Text(entry.source), InjectionTargetName(id, prefix), groups, entry.mnemonic});
        };
        // Match the real QObject traversal: combo items and its editable
        // placeholder precede the two buttons, including their creation order.
        append(InjectionBodyText::TargetDescription);
        if (!initial.error && initial.choices.size() <= 60)
            for (const auto& choice : initial.choices)
                body.append({ks::i18n::sourceText(InjectionChoiceText(choice)),
                    InjectionTargetName(InjectionBodyText::Targets, prefix), {}, false});
        body.append({ks::i18n::text(QStringLiteral("window.dwm_order.reference_hint"),
            QString::fromUtf8(InjectionEntry(InjectionBodyText::TargetPlaceholder).source)),
            InjectionTargetName(InjectionBodyText::TargetPlaceholder, prefix), {}, false});
        append(InjectionBodyText::Open);
        append(InjectionBodyText::Refresh);
        body.append({ks::i18n::sourceText(InjectionStatusText({},
            initial.error ? InjectionEnumerationFailure() : nullptr, initial.error)),
            InjectionTargetName(InjectionBodyText::TargetStatus, prefix), {}, false});
        append(InjectionBodyText::DwmGroup);
        const QStringList dwmGroup{Text(InjectionEntry(InjectionBodyText::DwmGroup).source)};
        for (const auto id : {InjectionBodyText::DwmDescription, InjectionBodyText::LoadDwm,
            InjectionBodyText::CheckDwm, InjectionBodyText::RestoreAll, InjectionBodyText::DwmStatus})
            append(id, dwmGroup);
        append(InjectionBodyText::Win32kGroup);
        const QStringList win32kGroup{Text(InjectionEntry(InjectionBodyText::Win32kGroup).source)};
        for (const auto id : {InjectionBodyText::Win32kDescription, InjectionBodyText::CheckWin32k,
            InjectionBodyText::Win32kStatus}) append(id, win32kGroup);
        // The initial AgentPanel has never started a query. Control is created
        // only by Select(), so none of its future text belongs to this body.
        return body;
    }

    QWidget* CreateControl(const dwm_order::WindowIdentity& identity, QWidget* parent)
    { return new Control(identity, parent); }

    QWidget* CreateInjectionPage(QWidget* parent)
    { return new InjectionPage(parent); }
}
