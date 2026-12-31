#include "DwmZOrderControl.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ParameterForm.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/NumericValueEdit.h"
#include "DwmZOrderClient.h"
#include "WindowInputClient.h"
#include "../Internationalization/LanguageManager.h"
#include <QCheckBox>
#include <QComboBox>
#include <QCoreApplication>
#include <QDir>
#include <QFormLayout>
#include <QGroupBox>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QThread>
#include <QVBoxLayout>
#include <memory>

namespace ks::dwm_order
{
    namespace
    {
        QString Text(const char* key, const char* source)
        { return ks::i18n::text(QString::fromLatin1(key), QString::fromUtf8(source)); }

        void Bind(QObject* object, const char* key, const char* source)
        { ks::i18n::LanguageManager::instance().bindText(object, QString::fromLatin1(key), QString::fromUtf8(source)); }

        QString ErrorText(Status status)
        {
            switch (status)
            {
            case Status::Ok: return Text("window.dwm_order.ok", "DWM 顺序已回读确认。");
            case Status::InvalidWindow: return Text("window.dwm_order.invalid_window", "窗口已失效或身份发生变化，请重新选择窗口。");
            case Status::DifferentDesktop: return Text("window.dwm_order.desktop", "目标与参照窗口必须位于当前会话的同一桌面。");
            case Status::UnsupportedRuntime: return Text("window.dwm_order.unsupported", "当前 DWM 未通过排序特征模型的完整校验，已拒绝修改；此版本暂不支持该系统构建。");
            case Status::HookConflict: return Text("window.dwm_order.conflict", "DWM 排序入口已有其他修改，未覆盖该入口。");
            case Status::WindowNotComposed: return Text("window.dwm_order.not_composed", "目标尚未进入 DWM 合成列表，或没有可排序的窗口节点。");
            case Status::NativeFailure: return Text("window.dwm_order.native_failure", "DWM 内部调用失败；修改可能部分生效，请读取当前顺序或恢复。");
            case Status::VerificationFailed: return Text("window.dwm_order.verify_failed", "未通过 DWM 链表或执行回执验证，请读取当前顺序。");
            case Status::NotRunning: return Text("window.dwm_order.not_running", "当前 DWM 中没有运行此排序代理。");
            case Status::AgentMismatch: return Text("window.dwm_order.agent_mismatch", "DWM 中的代理与当前 DLL 不一致；停止旧功能并注销登录后再试。");
            case Status::Timeout: return Text("window.dwm_order.timeout", "等待 DWM 超时，未取得完成回执；操作可能仍在进行，请稍后读取状态。");
            case Status::TransportFailure: return Text("window.dwm_order.transport", "无法连接 DWM。请检查管理员权限和代理 DLL。");
            case Status::InternalException: return Text("window.dwm_order.exception", "排序代理发生异常，未确认操作成功。");
            default: return Text("window.dwm_order.invalid_request", "排序请求或协议无效。");
            }
        }

        QString StageText(Stage stage)
        {
            switch (stage)
            {
            case Stage::Window: return Text("window.dwm_order.stage.window", "校验窗口身份");
            case Stage::AgentFile: return Text("window.dwm_order.stage.file", "读取排序代理");
            case Stage::DwmProcess: return Text("window.dwm_order.stage.process", "打开当前会话的 DWM");
            case Stage::PrepareAgent: return Text("window.dwm_order.stage.prepare", "准备 DWM 可读取的代理副本");
            case Stage::LoadAgent: return Text("window.dwm_order.stage.load", "加载 DWM 排序代理");
            case Stage::Request: return Text("window.dwm_order.stage.request", "执行排序请求");
            default: return Text("window.dwm_order.stage.receipt", "核对 DWM 回执");
            }
        }

        class Control final : public QGroupBox
        {
        public:
            Control(const WindowIdentity& expected, QWidget* parent) : QGroupBox(parent)
            {
                Bind(this, "window.dwm_order.title", "画面遮挡顺序");
                // 属性页和杂项页共用原控件，仅提高阅读基线，保持操作/回执语义。
                QFont body = font();
                if (body.pixelSize() > 0)
                {
                    body.setPixelSize(qMax(14, body.pixelSize()));
                }
                else
                {
                    body.setPointSizeF(qMax(10.0, body.pointSizeF()));
                }
                setFont(body);
                auto* layout = new QVBoxLayout(this);
                // 分区说明一行写明本分区改什么、不改什么；持续保持的细节写在复选框的说明行。
                ks::ui::SetParameterSectionDescription(this,
                    QStringLiteral("跨 Band 调整画面遮挡顺序，鼠标命中、焦点与原 Band 不变"));
                auto* support = new QLabel(this);
                support->setWordWrap(true);
                Bind(support, "window.dwm_order.support", "适配范围：Windows 11 24H2 x64；Windows 10 的 19041 系列 DWM x64（实验性，待实机验证）。具体组件版本须通过完整特征校验。");
                ks::ui::StyleParameterSecondaryText(support);
                layout->addWidget(support);
                // form：合成位置、参照窗口与持续保持三行；窄页按表单实际宽度改为标签在上。
                auto* form = new ks::ui::ParameterForm(this);
                order_ = new ks::ui::EnumValueCombo(form);
                // 只能从列表选择，取值即 Position 枚举（0~3），与原下拉框的条目数据一致；不显示数值。
                order_->setRawInputAllowed(false);
                order_->setValueDisplayRadix(0);
                order_->addOption(static_cast<qint64>(Position::Front),
                    QStringLiteral("移到合成最前"), QStringLiteral("画面排到所有窗口前面，点击与焦点不变"));
                order_->addOption(static_cast<qint64>(Position::Back),
                    QStringLiteral("移到合成最后"), QStringLiteral("画面排到所有窗口后面，点击与焦点不变"));
                order_->addOption(static_cast<qint64>(Position::Before),
                    QStringLiteral("紧邻参照窗口之前"), QStringLiteral("画面排在参照窗口的紧前面"));
                order_->addOption(static_cast<qint64>(Position::After),
                    QStringLiteral("紧邻参照窗口之后"), QStringLiteral("画面排在参照窗口的紧后面"));
                // 说明行跟随当前选项。
                form->addField(QStringLiteral("合成位置"), order_);
                // reference_：参照窗口句柄，十进制，0x 开头按十六进制（与原解析规则一致）；必填且不能为 0。
                reference_ = new ks::ui::NumericValueEdit(form, 10);
                reference_->setRange(1, ~quint64(0));
                // referenceRow_：只在“紧邻参照窗口之前/之后”时显示，其它位置不需要参照窗口。
                referenceRow_ = form->addField(QStringLiteral("参照窗口 HWND"), reference_,
                    QStringLiteral("同一桌面上另一个顶层窗口的句柄，十进制，0x 开头按十六进制"));
                referenceRow_->setVisible(false);
                maintain_ = new QCheckBox(form);
                Bind(maintain_, "window.dwm_order.maintain", "持续保持，直到恢复或目标窗口关闭");
                maintain_->setChecked(true);
                form->addWideField(maintain_,
                    QStringLiteral("一次只保持一个窗口，切换目标时恢复上一个窗口"));
                layout->addWidget(form);
                auto* actions = new ks::ui::FlowLayout(nullptr, 0, 8, 8);
                apply_ = MakeButton("window.dwm_order.apply", "应用 DWM 顺序");
                query_ = MakeButton("window.dwm_order.query", "读取画面顺序");
                restore_ = MakeButton("window.dwm_order.restore", "恢复系统顺序");
                actions->addWidget(apply_);
                actions->addWidget(query_);
                actions->addWidget(restore_);
                ks::ui::ApplyFlatButtonTheme(apply_, ks::ui::FlatButtonTone::Accent,
                    ks::ui::FlatButtonAppearance::Solid);
                layout->addLayout(actions);
                status_ = new QLabel(this);
                status_->setWordWrap(true);
                status_->setTextFormat(Qt::PlainText);
                status_->setTextInteractionFlags(Qt::TextSelectableByMouse);
                status_->setContentsMargins(0, 8, 0, 0);
                status_->setText(Text("window.dwm_order.disconnected", "请使用本页的“加载 DWM 代理”按钮连接 DWM。"));
                layout->addWidget(status_);
                ks::ui::StyleParameterSection(this);
                ks::ui::StyleParameterFields(this);
                identityOk_ = CaptureWindow(expected.hwnd, identity_, identityError_)
                    && identity_.processId == expected.processId && identity_.threadId == expected.threadId
                    && identity_.processCreated == expected.processCreated;
                // 位置变化时只切换参照窗口行的显隐，不触发任何系统操作。
                connect(order_, &QComboBox::currentIndexChanged, this, [this] { SyncReferenceRow(); });
                connect(apply_, &QPushButton::clicked, this, [this] { Start(Action::Apply); });
                connect(query_, &QPushButton::clicked, this, [this] { Start(Action::Query); });
                connect(restore_, &QPushButton::clicked, this, [this] { Start(Action::Restore); });
                // 按初始合成位置同步一次参照窗口行（默认“移到合成最前”，该行隐藏）。
                SyncReferenceRow();
            }

        private:
            QPushButton* MakeButton(const char* key, const char* source)
            {
                auto* button = new QPushButton(this);
                Bind(button, key, source);
                // 明确采用实心中性按钮，透明祖先不能吞掉操作底面。
                ks::i18n::LanguageManager::instance().bindToolTip(button,
                    QString::fromLatin1(key), QString::fromUtf8(source));
                ks::ui::ApplyFlatButtonTheme(button, ks::ui::FlatButtonTone::Neutral,
                    ks::ui::FlatButtonAppearance::Solid);
                ks::ui::NormalizeToolbarControl(button);
                return button;
            }

            // SyncReferenceRow：
            // - 作用：只在“紧邻参照窗口之前/之后”时显示参照窗口行，其它位置直接隐藏；
            // - 调用方式：构造末尾与合成位置变化时调用；
            // - 输入/输出：无，读取 order_ 当前取值。
            void SyncReferenceRow()
            {
                // position：当前选中的合成位置。
                const auto position = static_cast<Position>(order_->value());
                referenceRow_->setVisible(position == Position::Before || position == Position::After);
            }

            void Busy(bool busy)
            {
                busy_ = busy;
                setProperty("ks_window_operation_pending", busy);
                for (auto* button : {apply_, query_, restore_}) button->setEnabled(!busy);
                order_->setEnabled(!busy);
                maintain_->setEnabled(!busy);
                // 执行期间参照窗口框与其它参数一起暂不可编辑；是否显示仍由合成位置决定。
                reference_->setEnabled(!busy);
            }

            void Start(Action action)
            {
                if (busy_) return;
                if (!identityOk_ && action != Action::Stop)
                {
                    status_->setText(ErrorText(Status::InvalidWindow) + QStringLiteral(" (%1)").arg(identityError_));
                    return;
                }
                Request request;
                request.action = action;
                request.target = identity_;
                request.position = static_cast<Position>(order_->value());
                request.maintain = maintain_->isChecked() ? 1u : 0u;
                if (action == Action::Apply && (request.position == Position::Before || request.position == Position::After))
                {
                    // parsed / hwnd：参照窗口句柄是否合法及其数值；空、无法识别或为 0 时 parsed 为 false。
                    bool parsed = false;
                    const auto hwnd = reference_->value(&parsed);
                    std::uint32_t error = 0;
                    if (!parsed || !hwnd || hwnd == identity_.hwnd || !CaptureWindow(hwnd, request.reference, error))
                    {
                        status_->setText(Text("window.dwm_order.bad_reference", "请输入同一桌面上另一个有效顶层窗口的 HWND。"));
                        return;
                    }
                }
                const auto dll = QDir::toNativeSeparators(QCoreApplication::applicationDirPath()
                    + QStringLiteral("/KswordDwmZOrder.dll")).toStdWString();
                auto result = std::make_shared<Reply>();
                auto* worker = QThread::create([request, dll, result]
                {
                    try
                    {
                        const std::lock_guard<std::recursive_mutex> lock(OperationMutex());
                        if (request.action != Action::Query && ks::window_input::HasCoveredWindow())
                        { result->response.status = Status::HookConflict; return; }
                        *result = ExecuteRequest(request, dll);
                    }
                    catch (...) { result->response.status = Status::InternalException; }
                });
                connect(worker, &QThread::finished, this, [this, result]
                {
                    Busy(false);
                    QString text = ErrorText(result->response.status);
                    if (result->response.status == Status::NotRunning)
                        text = Text("window.dwm_order.disconnected", "请使用本页的“加载 DWM 代理”按钮连接 DWM。");
                    if (result->response.status == Status::HookConflict && result->stage == Stage::Window)
                        text = Text("window.dwm_order.input_conflict", "请先恢复正在使用的遮挡点击模式，再单独调整画面顺序。");
                    if (result->response.status == Status::TransportFailure && result->stage == Stage::PrepareAgent)
                        text = Text("window.dwm_order.prepare_failure", "DWM 已打开，但未能准备代理副本或授予读取权限。");
                    if (result->response.status == Status::TransportFailure && result->stage == Stage::LoadAgent)
                        text = result->loaderCompleted
                            ? Text("window.dwm_order.loader_failure", "DWM 已打开，但 Windows 加载器未能加载代理 DLL。")
                            : Text("window.dwm_order.loader_transport", "DWM 已打开，但代理加载未能完成，请查看详细错误。");
                    if (result->response.status == Status::Ok)
                    {
                        if (result->response.flags & Restored)
                            text = Text("window.dwm_order.restored", "已恢复 Windows 当前顺序，并停止对应的持续保持。");
                        if (result->response.windowCount)
                            text += QStringLiteral("\n") + Text("window.dwm_order.state", "画面从前到后排第 %1 位。DWM 共跟踪 %2 个窗口节点，其中包含不可见窗口；这个数字不是屏幕上的窗口数。")
                                .arg(result->response.index + 1).arg(result->response.windowCount);
                    }
                    else
                    {
                        if (result->error)
                            text += QStringLiteral("\n") + Text("window.dwm_order.error_detail", "%1；Win32 %2。")
                                .arg(StageText(result->stage)).arg(result->error);
                        if (result->response.nativeResult)
                            text += QStringLiteral("\n") + Text("window.dwm_order.error_hresult", "DWM 调用 HRESULT：0x%1。")
                                .arg(static_cast<std::uint32_t>(result->response.nativeResult), 8, 16, QLatin1Char('0'));
                        if (result->loaderThreadExitCode)
                            text += QStringLiteral("\n") + Text("window.dwm_order.loader_thread", "加载线程退出码：0x%1。")
                                .arg(result->loaderThreadExitCode, 8, 16, QLatin1Char('0'));
                        if (result->requestThreadExitCode)
                            text += QStringLiteral("\n") + Text("window.dwm_order.request_thread", "排序线程退出码：0x%1。")
                                .arg(result->requestThreadExitCode, 8, 16, QLatin1Char('0'));
                    }
                    if (result->response.flags & Maintaining)
                        text += QStringLiteral("\n") + Text("window.dwm_order.active", "正在持续保持窗口 0x%1。").arg(result->response.maintainedWindow, 0, 16);
                    if (result->response.maintenanceStatus != Status::Ok)
                        text += QStringLiteral("\n") + ErrorText(result->response.maintenanceStatus);
                    status_->setText(text);
                });
                connect(worker, &QThread::finished, worker, &QObject::deleteLater);
                Busy(true);
                status_->setText(Text("window.dwm_order.pending", "正在连接 DWM 并等待执行回执…"));
                worker->start();
            }

            WindowIdentity identity_;
            std::uint32_t identityError_ = 0;
            bool identityOk_ = false;
            bool busy_ = false;
            ks::ui::EnumValueCombo* order_ = nullptr;          // order_：合成位置，每个选项带一句说明。
            ks::ui::NumericValueEdit* reference_ = nullptr;    // reference_：参照窗口句柄输入框。
            ks::ui::ParameterFieldRow* referenceRow_ = nullptr; // referenceRow_：参照窗口行，按合成位置显隐。
            QCheckBox* maintain_ = nullptr;
            QPushButton* apply_ = nullptr;
            QPushButton* query_ = nullptr;
            QPushButton* restore_ = nullptr;
            QLabel* status_ = nullptr;
        };
    }

    QWidget* CreateControl(const WindowIdentity& identity, QWidget* parent) { return new Control(identity, parent); }

    QString ErrorDescription(const Reply& reply)
    {
        QString text = ErrorText(reply.response.status);
        if (reply.error)
            text += QLatin1Char('\n') + Text("window.dwm_order.error_detail", "%1；Win32 %2。")
                .arg(StageText(reply.stage)).arg(reply.error);
        if (reply.response.nativeResult)
            text += QLatin1Char('\n') + Text("window.dwm_order.error_hresult", "DWM 调用 HRESULT：0x%1。")
                .arg(static_cast<std::uint32_t>(reply.response.nativeResult), 8, 16, QLatin1Char('0'));
        if (reply.loaderThreadExitCode)
            text += QLatin1Char('\n') + Text("window.dwm_order.loader_thread", "加载线程退出码：0x%1。")
                .arg(reply.loaderThreadExitCode, 8, 16, QLatin1Char('0'));
        if (reply.requestThreadExitCode)
            text += QLatin1Char('\n') + Text("window.dwm_order.request_thread", "排序线程退出码：0x%1。")
                .arg(reply.requestThreadExitCode, 8, 16, QLatin1Char('0'));
        return text;
    }
}
