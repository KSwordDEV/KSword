#include "KernelDumpStackWindow.h"
#include "KernelDumpStackClient.h"
#include "ThreadStackWindow.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/DetailDialogChrome.h"
#include "../UI/DetailPresentation.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/InlineProgressStrip.h" // 加载转储与符号期间的页内进度行。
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
#include <QFileDialog>
#include <QLabel>
#include <QLineEdit>
#include <QGroupBox>
#include <QHeaderView>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

namespace
{
    using namespace ks::kernel_dump;

    // 只格式化 DbgEng 返回的地址与帧信息，不合成缺失的调用帧。
    QString Hex(std::uint64_t value)
    {
        return QStringLiteral("0x%1").arg(static_cast<qulonglong>(value), 0, 16);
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
    auto* dump = new QLineEdit(group); // dump：只读路径框，只能经“选择转储…”写入。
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
    auto* run = new QPushButton(QStringLiteral("展开转储栈"), workspace);
    // 逐页引导目标：“展开转储栈”按钮。
    run->setProperty("ks_tour_target", QStringLiteral("ks_kernel_dump_stack_run"));
    run->setToolTip(QStringLiteral("从转储恢复并验证目标线程的内核帧"));
    ks::ui::ApplyFlatButtonTheme(run, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
    workspace->actions()->addWidget(run);
    ks::ui::NormalizeToolbarRow(workspace->actions());

    auto* state = new QLabel(QStringLiteral("选择转储后运行；不读取实时内核。"), workspace);
    state->setWordWrap(true);
    state->setTextFormat(Qt::PlainText);
    state->setTextInteractionFlags(Qt::TextSelectableByMouse);
    workspace->results()->addWidget(state);
    // progress：加载转储与符号期间的页内进度行，紧随状态行；命令行工具一次返回，显示忙碌滑块且不提供取消。
    auto* progress = new ks::ui::InlineProgressStrip(workspace);
    workspace->results()->addWidget(progress);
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

    // 原生文件选择器仅更新草稿，点击执行才打开转储。
    QObject::connect(browse, &QPushButton::clicked, dialog, [dialog, dump]()
    {
        const auto path = QFileDialog::getOpenFileName(dialog, QStringLiteral("选择转储…"), {}, QStringLiteral("*.dmp"));
        if (!path.isEmpty())
        {
            dump->setText(path);
        }
    });
    auto* operation = new ks::ui::AsyncOperation(dialog); // 共享异步生命周期；关窗不会发布旧回执。
    QObject::connect(run, &QPushButton::clicked, dialog, [operation, run, dump, pid, tid, symbols, state, table, progress, target]()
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
        table->setRowCount(0); // 加载期间不把上一次帧显示在新标签下。
        state->setText(QStringLiteral("正在展开转储栈…"));
        ks::ui::ApplyStatusRole(state, ks::ui::StatusRole::Info);
        // 大转储与符号加载可能需要数十秒：约 400ms 后显示进度行与用时。
        progress->start(QStringLiteral("正在加载转储与符号"), 0);
        const std::uint64_t submission = operation->submit<ThreadStackRequest, ThreadStackResult>(request,
            [](const ThreadStackRequest& frozen, const ks::ui::AsyncOperationToken& token)
            {
                return token.isCanceled() ? ThreadStackResult{} : RunKernelDumpStackCli(frozen);
            }, [run, table, state, progress](const ThreadStackResult& result, std::uint64_t)
            {
                progress->finish();
                Publish(*table, *state, result);
                run->setEnabled(true);
                return true;
            }, [run, state, progress](std::exception_ptr)
            {
                progress->finish();
                state->setText(QStringLiteral("转储栈不可用"));
                ks::ui::ApplyStatusRole(state, ks::ui::StatusRole::Error);
                run->setEnabled(true);
            });
        if (submission == 0)
        {
            // 控制器已关闭时不会有回调：直接收起进度行并恢复执行入口。
            progress->finish();
            run->setEnabled(true);
        }
    });
    // 逐页首次引导：窗口没有标签页，页 id 为空；窗口显示或激活时检查一次。
    ks::ui::InstallPageTourHost(dialog, QStringLiteral("kernel_dump_stack"), {});
    dialog->show();
}
