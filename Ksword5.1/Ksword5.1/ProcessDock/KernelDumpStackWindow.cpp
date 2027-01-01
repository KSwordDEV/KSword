#include "KernelDumpStackWindow.h"
#include "KernelDumpStackClient.h"
#include "ProcessLiveDump.h" // 生成本机实时内核转储；与深度扫描共用同一个采集函数。
#include "ThreadStackWindow.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/DetailDialogChrome.h"
#include "../UI/DetailPresentation.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/InlineProgressStrip.h" // 加载转储与符号、生成本机转储期间的页内进度行。
#include "../UI/NumericValueEdit.h"
#include "../UI/PageTour.h" // 逐页首次引导：内核转储调用栈窗口登记引导宿主。
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/TablePresentation.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/UI_All.h"
#include "../UI/VisibleTableWidget.h"

#include <QDateTime>
#include <QDialog>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QLabel>
#include <QLineEdit>
#include <QGroupBox>
#include <QHeaderView>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QTemporaryDir>
#include <QVBoxLayout>

#include <array>
#include <memory>

#include <Windows.h>

namespace
{
    using namespace ks::kernel_dump;

    // LiveDumpRequest：一次“生成本机转储”的冻结请求，只含值与临时目录所有权。
    struct LiveDumpRequest
    {
        QString destination;                      // destination：转储文件完整路径，位于本次新建的临时目录内。
        std::shared_ptr<QTemporaryDir> directory; // directory：临时目录所有权；后台采集结束前目录一直存在。
    };

    // LiveDumpHolder：窗口当前载入的本机转储；重新生成、改选其它转储或关闭窗口时释放，临时目录随之删除。
    struct LiveDumpHolder
    {
        std::shared_ptr<QTemporaryDir> directory; // directory：当前临时转储所在目录，空表示路径框里不是本窗口生成的转储。
    };

    // 只格式化 DbgEng 返回的地址与帧信息，不合成缺失的调用帧。
    QString Hex(std::uint64_t value)
    {
        return QStringLiteral("0x%1").arg(static_cast<qulonglong>(value), 0, 16);
    }

    // ReadCrashControlPath：
    // - 作用：读取“启动和故障恢复”中配置的转储位置（DumpFile 或 MinidumpDir），并展开 %SystemRoot% 等变量；
    // - 调用方式：DefaultKernelDumpLocation 内部调用；
    // - 输入 valueName：HKLM\SYSTEM\CurrentControlSet\Control\CrashControl 下的值名；
    // - 返回：展开后的路径；值不存在、不是字符串或超过缓冲区时返回空串。
    QString ReadCrashControlPath(const wchar_t* const valueName)
    {
        // raw：注册表原始字符串（可能含环境变量），最多 1024 个字符，RegGetValueW 保证以 0 结尾。
        std::array<wchar_t, 1024> raw{};
        DWORD rawBytes = static_cast<DWORD>(raw.size() * sizeof(wchar_t));
        if (::RegGetValueW(
                HKEY_LOCAL_MACHINE,
                L"SYSTEM\\CurrentControlSet\\Control\\CrashControl",
                valueName,
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
                nullptr,
                raw.data(),
                &rawBytes) != ERROR_SUCCESS)
        {
            return QString();
        }

        // expanded：展开环境变量后的路径；所需长度超过缓冲区时放弃，不使用被截断的路径。
        std::array<wchar_t, 1024> expanded{};
        const DWORD needed = ::ExpandEnvironmentStringsW(
            raw.data(),
            expanded.data(),
            static_cast<DWORD>(expanded.size()));
        if (needed == 0 || needed > expanded.size())
        {
            return QString();
        }
        return QString::fromWCharArray(expanded.data()).trimmed();
    }

    // DefaultKernelDumpLocation：
    // - 作用：给“选择转储…”文件对话框一个起始位置，只使用确实存在的路径；
    // - 调用方式：“选择转储…”按钮点击时调用；
    // - 输入 currentPath：路径框里用户上次选择的转储（本窗口生成的临时转储不传入），可为空；
    // - 返回：上次所选转储的目录 → 系统完整内存转储文件（默认 %SystemRoot%\MEMORY.DMP，能展开任意线程，
    //   对话框直接选中它）→ 系统小型转储目录（默认 %SystemRoot%\Minidump）；都不存在时返回空串，由系统决定。
    QString DefaultKernelDumpLocation(const QString& currentPath)
    {
        // 1) 用户已经选过转储：回到同一目录，方便挑同批的其它转储。
        if (!currentPath.isEmpty())
        {
            const QFileInfo currentInfo(currentPath);
            if (currentInfo.absoluteDir().exists())
            {
                return QDir::toNativeSeparators(currentInfo.absolutePath());
            }
        }

        // systemRoot：Windows 目录；注册表没有配置转储位置时按系统默认位置推算。
        const QString systemRoot = qEnvironmentVariable("SystemRoot");

        // 2) 完整/内核内存转储：包含全部线程的内核栈，存在时直接选中该文件。
        QString memoryDumpPath = ReadCrashControlPath(L"DumpFile");
        if (memoryDumpPath.isEmpty() && !systemRoot.isEmpty())
        {
            memoryDumpPath = QDir(systemRoot).filePath(QStringLiteral("MEMORY.DMP"));
        }
        if (!memoryDumpPath.isEmpty() && QFileInfo(memoryDumpPath).isFile())
        {
            return QDir::toNativeSeparators(memoryDumpPath);
        }

        // 3) 小型转储目录：蓝屏小型转储只含崩溃线程，作为最后的候选。
        QString minidumpDirectory = ReadCrashControlPath(L"MinidumpDir");
        if (minidumpDirectory.isEmpty() && !systemRoot.isEmpty())
        {
            minidumpDirectory = QDir(systemRoot).filePath(QStringLiteral("Minidump"));
        }
        if (!minidumpDirectory.isEmpty() && QFileInfo(minidumpDirectory).isDir())
        {
            return QDir::toNativeSeparators(minidumpDirectory);
        }
        return QString();
    }

    // ConfirmLiveDumpCapture：
    // - 作用：生成本机转储前征求确认，写明目标线程、磁盘占用与临时文件的去向；
    // - 调用方式：“生成本机转储并展开”按钮点击、PID/TID 校验通过后调用；
    // - 输入 owner：确认框父窗口；processId/threadId：转储生成后要展开的目标；
    // - 返回：用户点了“生成并展开”返回 true，取消或关闭返回 false。
    bool ConfirmLiveDumpCapture(QWidget* const owner, const std::uint32_t processId, const std::uint32_t threadId)
    {
        using ks::i18n::sourceText;
        // confirm：全局消息框主题自动套用不透明样式；模态等待用户选择。
        QMessageBox confirm(
            QMessageBox::Question,
            sourceText(QStringLiteral("生成本机转储")),
            sourceText(QStringLiteral("将生成本机实时内核转储，完成后展开 PID %1 / TID %2 的内核调用栈。"))
                .arg(processId)
                .arg(threadId),
            QMessageBox::NoButton,
            owner);
        confirm.setInformativeText(sourceText(QStringLiteral(
            "转储可能占用数 GB 磁盘空间，生成需要一段时间，可以随时停止。转储保存在临时目录，关闭此窗口时删除。")));
        // proceed：确认生成；取消按钮使用拒绝角色，Esc 与关闭等同取消。
        QPushButton* const proceed = confirm.addButton(
            sourceText(QStringLiteral("生成并展开")), QMessageBox::AcceptRole);
        confirm.addButton(sourceText(QStringLiteral("取消")), QMessageBox::RejectRole);
        confirm.setDefaultButton(proceed);
        confirm.exec();
        return confirm.clickedButton() == proceed;
    }

    // CreateDumpParameterSection：
    // - 作用：创建一个参数分区（标题 + 可选用途说明 + 字段表单），转储分区与线程分区共用；
    // - 调用方式：ShowKernelDumpStackWindow 中每个分区调用一次，随后向 formOut 返回的表单 addField；
    // - 输入 owner：分区父控件；title：分区标题中文源文；description：分区说明中文源文，
    //   空字符串表示不显示说明；formOut：接收分区内的字段表单；
    // - 返回：分区 QGroupBox，布局为 QVBoxLayout，表单已加入。
    QGroupBox* CreateDumpParameterSection(
        QWidget* const owner,
        const QString& title,
        const QString& description,
        ks::ui::ParameterForm** const formOut)
    {
        // 1) 分区与纵向布局：留白交给共享分区样式，布局自身不再加边距。
        auto* const group = new QGroupBox(title, owner);
        auto* const groupLayout = new QVBoxLayout(group);
        groupLayout->setContentsMargins(0, 0, 0, 0);
        groupLayout->setSpacing(8);
        ks::ui::StyleParameterSection(group);

        // 2) 分区说明插在标题下方；说明为空时不创建标签。
        ks::ui::SetParameterSectionDescription(group, description);

        // 3) 字段表单：宽栏标签在左，窄栏自动改为标签在上。
        auto* const form = new ks::ui::ParameterForm(group);
        groupLayout->addWidget(form);
        if (formOut != nullptr)
        {
            *formOut = form;
        }
        return group;
    }

    // 将同一次展开的快照来源、目标、状态和帧一起提交到结果视口。
    void Publish(QTableWidget& table, QLabel& state, const ThreadStackResult& result)
    {
        const auto reason = result.status == ThreadStackStatus::Ok ? QStringLiteral("转储栈展开完成") :
            result.status == ThreadStackStatus::Partial ? QStringLiteral("转储栈仅部分展开") : QStringLiteral("转储栈不可用");
        const auto when = result.dumpTimeUnixSeconds ?
            QDateTime::fromSecsSinceEpoch(result.dumpTimeUnixSeconds).toString(Qt::ISODate) : QStringLiteral("—");
        state.setText(QStringLiteral("%1 · PID %2 · TID %3 · %4\n%5\n%6")
            .arg(ks::i18n::displayText(reason)).arg(result.processId).arg(result.threadId)
            .arg(when, QString::fromStdWString(result.dumpPath), ks::i18n::displayText(QString::fromStdWString(result.diagnostic))));
        ks::ui::ApplyStatusRole(&state, result.frames.empty() ? ks::ui::StatusRole::Warning : ks::ui::StatusRole::Info);
        table.setRowCount(static_cast<int>(result.frames.size()));
        for (const auto& frame : result.frames)
        {
            const auto row = static_cast<int>(frame.index); // 使用与 CLI 一致的零基连续帧号。
            auto name = QString::fromStdWString(frame.symbol.empty() ? frame.module : frame.symbol);
            if (!frame.symbol.empty() && frame.displacement)
            {
                name += QLatin1Char('+') + Hex(frame.displacement);
            }
            const QStringList cells{QString::number(row), Hex(frame.instruction), Hex(frame.stack),
                frame.returnAddress ? Hex(frame.returnAddress) : QStringLiteral("—"), name};
            for (int column = 0; column < cells.size(); ++column)
            {
                auto* item = new QTableWidgetItem(cells[column]); // 结果项归表格所有。
                item->setToolTip(cells[column]);
                table.setItem(row, column, item);
            }
        }
    }
}

void ShowKernelDumpStackWindow(QWidget* parent, const ThreadStackTarget& target)
{
    auto* dialog = new QDialog(parent); // 独立参数与结果工具窗，与现场刷新隔离。
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setProperty("ksword_detail_keep_layout", true);
    dialog->setWindowTitle(QStringLiteral("内核转储调用栈"));
    ks::ui::applyResponsiveWindowGeometry(dialog, parent, QSize(1040, 650), QSize(640, 430));
    auto* outer = new QVBoxLayout(dialog); // 根布局由详情外壳负责。
    auto* workspace = new ks::ui::ParameterWorkspace(dialog, 340); // 窄窗仍由框架切换排列。
    outer->addWidget(workspace);
    // 1) 转储分区：要读的转储文件与可选符号路径；输入留在参数区，结果和动作独立。
    ks::ui::ParameterForm* dumpForm = nullptr; // dumpForm：转储文件与符号路径所在表单。
    auto* group = CreateDumpParameterSection(workspace, QStringLiteral("转储目标"), QString(), &dumpForm); // group：转储分区。
    // 逐页引导目标：“转储目标”分区。
    group->setProperty("ks_tour_target", QStringLiteral("ks_kernel_dump_stack_target"));
    auto* dump = new QLineEdit(group); // dump：只读路径框，只能经“选择转储…”或“生成本机转储并展开”写入。
    dump->setReadOnly(true);
    auto* browse = new QPushButton(QStringLiteral("选择转储…"), group);
    browse->setToolTip(QStringLiteral("选择本地 Windows 内核转储"));
    auto* symbols = new QLineEdit(group); // symbols：符号路径，不填时不自动访问网络。
    QWidget* dumpField = ks::ui::ParameterForm::combineFields({ dump, browse }, 0, group); // 路径框伸展，按钮贴右。
    dumpForm->addField(
        QStringLiteral("转储文件"),
        dumpField,
        QStringLiteral("本地 Windows 内核转储（.dmp），用右侧按钮选择"));
    dumpForm->addField(
        QStringLiteral("符号路径（可选）"),
        symbols,
        QStringLiteral("多个路径用分号分隔；留空时只用本地调试工具目录，不联网"));

    // 2) 目标线程分区：原有核验说明作为分区说明，PID/TID 各自带取值说明。
    ks::ui::ParameterForm* threadForm = nullptr; // threadForm：PID 与 TID 所在表单。
    auto* threadGroup = CreateDumpParameterSection( // threadGroup：目标线程分区。
        workspace,
        QStringLiteral("目标线程"),
        QStringLiteral("只分析转储时刻的线程。使用当前行的 PID 和 TID 时核验创建时间；更换编号后仅核验转储内的 PID 和 TID。"),
        &threadForm);
    // pid：转储中的进程 ID，默认十进制（0x 开头按十六进制），可指定旧转储中的其他进程。
    auto* pid = new ks::ui::NumericValueEdit(threadGroup, 10);
    pid->setRange(1, 0xFFFFFFFFull);
    pid->setValue(target.processId);
    // tid：转储中的 Windows 线程 ID，进制规则与 PID 相同。
    auto* tid = new ks::ui::NumericValueEdit(threadGroup, 10);
    tid->setRange(1, 0xFFFFFFFFull);
    tid->setValue(target.threadId);
    threadForm->addField(
        QStringLiteral("PID"),
        pid,
        QStringLiteral("转储中的进程 ID，十进制，0x 开头按十六进制，默认取当前行"));
    threadForm->addField(
        QStringLiteral("TID"),
        tid,
        QStringLiteral("转储中的线程 ID，十进制，0x 开头按十六进制，默认取当前行"));

    // 两个分区的标签列取同一宽度，字段左边对齐。
    ks::ui::ParameterForm::alignLabelColumns({ dumpForm, threadForm });
    workspace->parameters()->addWidget(group);
    workspace->parameters()->addWidget(threadGroup);
    workspace->parameters()->addStretch();

    // 3) 固定动作栏：先放“生成本机转储并展开”（生成转储后自动执行展开），再放主动作“展开转储栈”。
    // generate：生成本机实时内核转储并在完成后自动展开；耗时且占磁盘，点击后先确认。
    auto* generate = new QPushButton(QStringLiteral("生成本机转储并展开"), workspace);
    generate->setToolTip(QStringLiteral("生成本机实时内核转储，完成后自动展开所填 PID/TID 的内核调用栈"));
    ks::ui::ApplyFlatButtonTheme(generate, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    workspace->actions()->addWidget(generate);
    auto* run = new QPushButton(QStringLiteral("展开转储栈"), workspace);
    // 逐页引导目标：“展开转储栈”按钮。
    run->setProperty("ks_tour_target", QStringLiteral("ks_kernel_dump_stack_run"));
    run->setToolTip(QStringLiteral("从转储恢复并验证目标线程的内核帧"));
    ks::ui::ApplyFlatButtonTheme(run, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
    workspace->actions()->addWidget(run);
    ks::ui::NormalizeToolbarRow(workspace->actions());

    auto* state = new QLabel(QStringLiteral("选择转储后点“展开转储栈”，或点“生成本机转储并展开”。"), workspace);
    state->setWordWrap(true);
    state->setTextFormat(Qt::PlainText);
    state->setTextInteractionFlags(Qt::TextSelectableByMouse);
    workspace->results()->addWidget(state);
    // progress：加载转储与符号期间的页内进度行，紧随状态行；命令行工具一次返回，显示忙碌滑块且不提供取消。
    auto* progress = new ks::ui::InlineProgressStrip(workspace);
    workspace->results()->addWidget(progress);
    // captureProgress：生成本机转储期间的页内进度行；没有可靠总量，显示忙碌滑块、用时与停止按钮。
    auto* captureProgress = new ks::ui::InlineProgressStrip(workspace);
    captureProgress->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("停止生成转储，已写入的临时文件会删除")));
    workspace->results()->addWidget(captureProgress);
    auto* table = new QTableWidget(0, 5, workspace); // 调试帧表保留横向滚动。
    table->setHorizontalHeaderLabels({QStringLiteral("#"), ks::i18n::displayText(QStringLiteral("地址")),
        ks::i18n::displayText(QStringLiteral("栈指针")), ks::i18n::displayText(QStringLiteral("返回地址")),
        ks::i18n::displayText(QStringLiteral("符号"))});
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->horizontalHeader()->setStretchLastSection(true);
    ks::ui::SetTableActionBarMode(table, ks::ui::TableActionBarMode::Compact);
    ks::ui::ApplyTablePresentation(table);
    workspace->results()->addWidget(table, 1);
    workspace->finish();
    ks::ui::ApplyDetailDialogChrome(dialog);

    // liveDump：本窗口生成的临时转储；被下面的连接与回调共享，窗口销毁后最后一份引用释放即删除临时目录。
    const auto liveDump = std::make_shared<LiveDumpHolder>();

    // 原生文件选择器仅更新草稿，点击执行才打开转储；起始位置优先系统转储目录。
    QObject::connect(browse, &QPushButton::clicked, dialog, [dialog, dump, liveDump]()
    {
        // currentPath：用户上次选的转储；路径框里是本窗口生成的临时转储时不用它定位。
        const QString currentPath = liveDump->directory ? QString() : dump->text().trimmed();
        const auto path = QFileDialog::getOpenFileName(
            dialog,
            QStringLiteral("选择转储…"),
            DefaultKernelDumpLocation(currentPath),
            QStringLiteral("*.dmp"));
        if (!path.isEmpty())
        {
            dump->setText(QDir::toNativeSeparators(path));
            // 改用其它转储后不再需要本窗口生成的临时转储；正在读取它的后台任务结束后目录才会删除。
            liveDump->directory.reset();
        }
    });

    auto* operation = new ks::ui::AsyncOperation(dialog); // 共享异步生命周期；关窗不会发布旧回执。
    // startUnwind：冻结当前输入并在后台展开转储栈；“展开转储栈”按钮与生成本机转储完成后共用。
    const auto startUnwind = [operation, run, generate, dump, pid, tid, symbols, state, table, progress, target, liveDump]()
    {
        ThreadStackRequest request; // 在执行时冻结全部输入和目标身份。
        request.dumpPath = dump->text().toStdWString();
        bool pidOk = false; // pidOk：PID 文本是否合法且在 1..0xFFFFFFFF 范围内。
        bool tidOk = false; // tidOk：TID 文本是否合法且在 1..0xFFFFFFFF 范围内。
        request.processId = static_cast<std::uint32_t>(pid->value(&pidOk));
        request.threadId = static_cast<std::uint32_t>(tid->value(&tidOk));
        if (request.dumpPath.empty() || !pidOk || !tidOk || !request.processId || !request.threadId)
        {
            state->setText(QStringLiteral("请填写转储路径、PID 和 TID。"));
            ks::ui::ApplyStatusRole(state, ks::ui::StatusRole::Warning);
            return;
        }
        if (request.processId == target.processId && request.threadId == target.threadId)
        {
            request.processCreationTime100ns = target.processCreationTime100ns;
            request.threadCreationTime100ns = target.threadCreationTime100ns;
        }
        request.symbolPath = symbols->text().trimmed().toStdWString();
        run->setEnabled(false);
        // 展开期间不再生成新转储，避免路径框在读取中途被替换。
        generate->setEnabled(false);
        table->setRowCount(0); // 加载期间不把上一次帧显示在新标签下。
        state->setText(QStringLiteral("正在展开转储栈…"));
        ks::ui::ApplyStatusRole(state, ks::ui::StatusRole::Info);
        // 大转储与符号加载可能需要数十秒：约 400ms 后显示进度行与用时。
        progress->start(QStringLiteral("正在加载转储与符号"), 0);
        // keepAlive：读取本窗口生成的临时转储时持有其目录，窗口中途关闭也要等命令行工具读完才删除。
        const std::shared_ptr<QTemporaryDir> keepAlive = liveDump->directory;
        const std::uint64_t submission = operation->submit<ThreadStackRequest, ThreadStackResult>(request,
            [keepAlive](const ThreadStackRequest& frozen, const ks::ui::AsyncOperationToken& token)
            {
                Q_UNUSED(keepAlive);
                return token.isCanceled() ? ThreadStackResult{} : RunKernelDumpStackCli(frozen);
            }, [run, generate, table, state, progress](const ThreadStackResult& result, std::uint64_t)
            {
                progress->finish();
                Publish(*table, *state, result);
                run->setEnabled(true);
                generate->setEnabled(true);
                return true;
            }, [run, generate, state, progress](std::exception_ptr)
            {
                progress->finish();
                state->setText(QStringLiteral("转储栈不可用"));
                ks::ui::ApplyStatusRole(state, ks::ui::StatusRole::Error);
                run->setEnabled(true);
                generate->setEnabled(true);
            });
        if (submission == 0)
        {
            // 控制器已关闭时不会有回调：直接收起进度行并恢复执行入口。
            progress->finish();
            run->setEnabled(true);
            generate->setEnabled(true);
        }
    };
    QObject::connect(run, &QPushButton::clicked, dialog, startUnwind);

    // captureOperation：生成本机转储专用的异步控制器，与展开任务分开，互不顶替。
    auto* captureOperation = new ks::ui::AsyncOperation(dialog);
    // setCaptureBusy：生成期间禁用三个入口并锁定 PID/TID，结束、失败或停止后恢复；
    // 锁定目标线程是为了让生成完成后展开的正是确认框里写明的 PID/TID。
    const auto setCaptureBusy = [generate, run, browse, pid, tid](const bool busy)
    {
        generate->setEnabled(!busy);
        run->setEnabled(!busy);
        browse->setEnabled(!busy);
        pid->setEnabled(!busy);
        tid->setEnabled(!busy);
    };
    // 停止按钮：取消本次采集（Windows 收到取消事件后中止并删除临时文件），界面立即恢复入口。
    captureProgress->setCancelHandler([captureOperation, captureProgress, state, setCaptureBusy]()
    {
        captureOperation->cancel();
        captureProgress->finish();
        setCaptureBusy(false);
        state->setText(ks::i18n::sourceText(QStringLiteral("已停止生成转储。")));
        ks::ui::ApplyStatusRole(state, ks::ui::StatusRole::Warning);
    });

    QObject::connect(generate, &QPushButton::clicked, dialog,
        [dialog, captureOperation, captureProgress, dump, pid, tid, state, table, liveDump, setCaptureBusy, startUnwind]()
    {
        // 1) 先校验 PID/TID：生成转储代价很大，目标线程无效时不浪费一次采集。
        bool pidOk = false; // pidOk：PID 文本是否合法。
        bool tidOk = false; // tidOk：TID 文本是否合法。
        const auto processId = static_cast<std::uint32_t>(pid->value(&pidOk));
        const auto threadId = static_cast<std::uint32_t>(tid->value(&tidOk));
        if (!pidOk || !tidOk || processId == 0 || threadId == 0)
        {
            state->setText(ks::i18n::sourceText(QStringLiteral("请填写 PID 和 TID。")));
            ks::ui::ApplyStatusRole(state, ks::ui::StatusRole::Warning);
            return;
        }
        if (!ConfirmLiveDumpCapture(dialog, processId, threadId))
        {
            return;
        }

        // 2) 每次生成都新建独立临时目录；目录由请求、回调和窗口共同持有，最后一份引用释放时删除。
        const auto directory = std::make_shared<QTemporaryDir>(
            QDir::temp().absoluteFilePath(QStringLiteral("ksword-thread-stack-XXXXXX")));
        if (!directory->isValid())
        {
            state->setText(ks::i18n::sourceText(QStringLiteral("无法创建临时目录：%1")).arg(directory->errorString()));
            ks::ui::ApplyStatusRole(state, ks::ui::StatusRole::Error);
            return;
        }
        LiveDumpRequest request; // request：冻结的目标文件路径与目录所有权。
        request.destination = QDir::toNativeSeparators(directory->filePath(QStringLiteral("memory.dmp")));
        request.directory = directory;

        // 3) 界面进入生成状态：旧帧清空，三个入口禁用，进度行显示忙碌滑块与停止按钮。
        setCaptureBusy(true);
        table->setRowCount(0);
        state->setText(ks::i18n::sourceText(QStringLiteral("正在生成本机内核转储…")));
        ks::ui::ApplyStatusRole(state, ks::ui::StatusRole::Info);
        captureProgress->start(QStringLiteral("正在生成本机内核转储"), 0);

        // 4) 后台采集：只采内核页（展开内核栈不需要用户页）；停止按钮经令牌取消。
        const std::uint64_t submission = captureOperation->submit<LiveDumpRequest, ksword::detection::ProcessLiveDumpResult>(
            request,
            [](const LiveDumpRequest& frozen, const ks::ui::AsyncOperationToken& token)
            {
                return ksword::detection::CaptureProcessLiveDump(
                    frozen.destination,
                    false,
                    [&token]() { return token.isCanceled(); });
            },
            [captureProgress, dump, state, liveDump, setCaptureBusy, startUnwind, directory](
                const ksword::detection::ProcessLiveDumpResult& result, std::uint64_t)
            {
                captureProgress->finish();
                setCaptureBusy(false);
                if (!result.path.isEmpty())
                {
                    // 成功：窗口接管临时目录，路径框换成新转储并立即展开。
                    liveDump->directory = directory;
                    dump->setText(QDir::toNativeSeparators(result.path));
                    startUnwind();
                    return true;
                }
                if (result.cancelled)
                {
                    state->setText(ks::i18n::sourceText(QStringLiteral("已停止生成转储。")));
                    ks::ui::ApplyStatusRole(state, ks::ui::StatusRole::Warning);
                    return true;
                }
                // 失败原因来自采集函数（含 Win32 错误码或 NTSTATUS），原样附在末尾。
                state->setText(ks::i18n::sourceText(QStringLiteral("无法生成本机转储：%1"))
                    .arg(ks::i18n::displayText(result.detail)));
                ks::ui::ApplyStatusRole(state, ks::ui::StatusRole::Error);
                return true;
            },
            [captureProgress, state, setCaptureBusy](std::exception_ptr)
            {
                captureProgress->finish();
                setCaptureBusy(false);
                state->setText(ks::i18n::sourceText(QStringLiteral("无法生成本机转储。")));
                ks::ui::ApplyStatusRole(state, ks::ui::StatusRole::Error);
            });
        if (submission == 0)
        {
            // 控制器已关闭时不会有回调：直接收起进度行并恢复入口。
            captureProgress->finish();
            setCaptureBusy(false);
        }
    });
    // 逐页首次引导：窗口没有标签页，页 id 为空；窗口显示或激活时检查一次。
    ks::ui::InstallPageTourHost(dialog, QStringLiteral("kernel_dump_stack"), {});
    dialog->show();
}
