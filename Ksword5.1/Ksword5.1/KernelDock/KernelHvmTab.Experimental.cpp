#include "../UI/StructuredFieldView.h"
#include "KernelHvmTab.h"

#include "KernelDock.h"
#include "../ArkDriverClient/ArkDriverClient.h"
// isNestedDispatchEnabled：嵌套派发开关的权威来源，与虚拟化菜单同一处。
#include "../UI/HvmControl.h"

// EPT 规则的输入窗口（添加 / 查询 / 移除）在 KernelHvmTab.EptRuleInput.cpp。
#include <QDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QMetaObject>
#include <QPointer>
#include <QPushButton>
#include "../UI/CodeEditorWidget.h"
#include <QStringList>
#include <QTextEdit>
#include <QVBoxLayout>

#include <algorithm>
#include <thread>
#include <utility>

using ksword::kernel_dock_internal::kernelText;

namespace
{
    QString eventTypeText(const unsigned long type)
    {
        switch (type)
        {
        case KSWORD_ARK_HVM_EVENT_TYPE_VMEXIT:
            return QStringLiteral("VM-exit");
        case KSWORD_ARK_HVM_EVENT_TYPE_EPT_VIOLATION:
            return QStringLiteral("EPT violation");
        case KSWORD_ARK_HVM_EVENT_TYPE_NESTED_VMX:
            return QStringLiteral("Nested VMX");
        case KSWORD_ARK_HVM_EVENT_TYPE_FATAL_EXIT:
            return QStringLiteral("Fatal/fail-closed");
        case KSWORD_ARK_HVM_EVENT_TYPE_LIFECYCLE:
            return QStringLiteral("Lifecycle");
        default:
            return QStringLiteral("Unknown");
        }
    }
}

void KernelHvmTab::startResident()
{
    /*
     * 嵌套派发这一位取自开关，不再由"当前在哪个功能页"决定。
     *
     * 原先它是 `m_featureArea == FeatureArea::NestedVmx`，于是这一位既没有开
     * 关也关不掉：站在嵌套页上按启动，必然暴露嵌套派发；站在别的页上按，必然
     * 不暴露——哪怕用户明确想要。而 ALLOW_NESTED 在同一条请求上已经改成读
     * ksword::hvm::isNestedAllowed() 了，两位取自两个来源，正是上一轮修掉的
     * 那类分歧的剩下一半。
     *
     * 开关关着时**不静默**：确认框里说清这次不会暴露嵌套，以及开关在哪。反过
     * 来更重要——在非嵌套页上开着开关按启动，确认框同样会说它会暴露。哪边都
     * 不靠"你在哪一页"来猜。
     */
    const bool nestedDispatch = ksword::hvm::isNestedDispatchEnabled();
    const bool onNestedPage =
        m_featureArea == FeatureArea::NestedVmx;
    /*
     * 互斥要在这里也拦一次。
     *
     * 这条路径现在会同时发出私有 EPT 和嵌套派发两位（前者刚补上，见
     * runControlAsync），于是驱动的 STATUS_INVALID_PARAMETER 变得够得着了。
     * 而那条回答只说"请求不合法"，不指是哪一位——菜单那侧已经按方向各拦了
     * 一次，这一侧不拦的话就留下一个绕过去的入口。
     */
    if (m_snapshot.backend == KSWORD_ARK_HVM_BACKEND_VMX && nestedDispatch && ksword::hvm::isLocalEptEnabled())
    {
        QMessageBox::warning(
            this,
            kernelText(
                "kernel.hvm.resident.start.nested_local_ept_title",
                QStringLiteral("嵌套派发与私有 EPT 互斥")),
            kernelText(
                "kernel.hvm.resident.start.nested_local_ept_body",
                QStringLiteral("嵌套派发与每处理器私有 EPT 不能同时开启，驱动会拒绝。请在虚拟化菜单关闭其中一项。")));
        return;
    }
    QString warning = kernelText(
        "kernel.hvm.resident.start.warning",
        QStringLiteral(
            "全 CPU 自检和生命周期保护通过后，驱动会让全部 CPU 进入常驻，任一核失败即回滚。常驻期间驱动不可卸载；AMD SVM 与嵌套 SVM 仍为实验性。硬件异常可能需要重启。"));
    if (nestedDispatch && !ksword::hvm::isWriteAccessEnabled())
    {
        QMessageBox::warning(this, QStringLiteral("HVM"), ks::i18n::sourceText(QStringLiteral("请先开启允许 R-1 写操作，再启用来宾嵌套。")));
        return;
    }
    if (nestedDispatch && m_snapshot.backend == KSWORD_ARK_HVM_BACKEND_SVM)
    {
        warning += ks::i18n::sourceText(QStringLiteral("\n\n本次使用实验性嵌套 SVM 分派、VMCB 退出反射与 NPT 合成；需要已按嵌套模式准备资源。"));
    }
    else if (nestedDispatch)
    {
        /*
         * 这段文案原先写着"仅实现 VMfail 失败语义；不会成功 VMXON、不会进入
         * L2，也没有完整 vmcs02/exit reflection/shadow EPT" —— 四条现在全是假的。
         *
         * 在一个危险操作的确认框里说错，比不说更糟：它让人以为勾上这一项只是
         * 打开一个恒定失败的桩，于是不会去想"底下真的会跑起一个我看不见的
         * 客户机"。
         */
        warning += kernelText(
            "kernel.hvm.resident.start.nested_enabled",
            QStringLiteral("\n\n本次还会开启来宾嵌套：本机任何 ring 0 代码都能在 KSword 之下启动虚拟机，其内部运行内容不可见。L1 请求 EPT A/D 位会被拒绝（Intel 错误 7）。"));
    }
    else if (onNestedPage)
    {
        /*
         * 站在嵌套页上而开关关着，是这里唯一会让人误判的组合：页面名字说的
         * 是嵌套，按下去却不暴露嵌套。所以这一句必须出现——不出现的话，用户
         * 事后只会看到状态面板报"未启用"，而没有任何东西说明那是他自己没开。
         */
        warning += kernelText(
            "kernel.hvm.resident.start.nested_disabled",
            QStringLiteral("\n\n注意：本次不开启来宾嵌套，来宾执行 VMX 指令会收到 #UD。开关在虚拟化菜单的「允许来宾嵌套（作为宿主）」。"));
    }
    if (confirmTyped(
            warning,
            kernelText("kernel.hvm.resident.start", QStringLiteral("启动驻留 VMM"))))
    {
        runControlAsync(
            KSWORD_ARK_HVM_CONTROL_START_RESIDENT,
            true,
            m_snapshot.backend != KSWORD_ARK_HVM_BACKEND_SVM,
            nestedDispatch,
            false);
    }
}

void KernelHvmTab::stopResident()
{
    const QString warning = kernelText(
        "kernel.hvm.resident.stop.warning",
        QStringLiteral(
            "在每个仍常驻的 CPU 上发出当前后端的停止请求，恢复 Windows 当前执行状态。任一核无法完成时保留 rollback-required、控制结构、宿主栈和卸载保护。"));
    if (confirmTyped(warning, kernelText("kernel.hvm.resident.stop", QStringLiteral("停止驻留 VMM"))))
    {
        runControlAsync(
            KSWORD_ARK_HVM_CONTROL_STOP_RESIDENT,
            false);
    }
}

void KernelHvmTab::validateNested()
{
    /*
     * 和 startResident 里那段一样的过期文案，同一种错法。
     *
     * 原文写着"VMXON、VMPTRLD、VMREAD/VMWRITE 等需要操作数解码的指令当前返回
     * VMfailInvalid；VMLAUNCH/VMRESUME 不会运行 L2"，三条现在都不成立——这三
     * 类指令都能成功，L2 也真的会跑。按原文的说法，用户会以为自己点的只是一次
     * 能力探测，结果点出来的是一条真能跑起客户机的路径。
     *
     * 这条命令本身的定位没变：它只探测并报告，不会让常驻带上嵌套派发。那一位
     * 由虚拟化菜单里的开关决定，与这里无关。
     */
    const QString warning = kernelText(
        "kernel.hvm.nested.validate.warning",
        QStringLiteral("该检查只探测并报告嵌套 VMX 分派能力，不会让常驻开启嵌套。要开启嵌套，请在虚拟化菜单勾选「允许来宾嵌套（作为宿主）」。L1 请求 EPT A/D 位会被拒绝（Intel 错误 7）。"));
    if (confirmTyped(warning, kernelText("kernel.hvm.nested.validate", QStringLiteral("验证 Nested VMX 分派能力"))))
    {
        runControlAsync(
            KSWORD_ARK_HVM_CONTROL_VALIDATE_NESTED,
            true,
            false,
            true,
            false);
    }
}

void KernelHvmTab::validateEvmcs()
{
    const QString warning = kernelText(
        "kernel.hvm.evmcs.validate.warning",
        QStringLiteral(
            "该检查读取 Hyper-V CPUID 与 VP-assist MSR，判断 eVMCS v1 支持情况与所有权冲突，不会启用 eVMCS。结果为 unsupported、capability-only 或 partial。"));
    if (confirmTyped(warning, kernelText("kernel.hvm.evmcs.validate", QStringLiteral("验证 Hyper-V eVMCS（partial）"))))
    {
        runControlAsync(
            KSWORD_ARK_HVM_CONTROL_VALIDATE_NESTED,
            true,
            false,
            false,
            true);
    }
}

void KernelHvmTab::showFeatureDialog(
    QWidget* const parent,
    const FeatureArea featureArea)
{
    // dialog：承载一个功能区页的非模态窗口，关闭即释放。
    auto* dialog = new QDialog(parent);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setModal(false);
    dialog->resize(1180, 760);
    switch (featureArea)
    {
    case FeatureArea::Ept:
        dialog->setWindowTitle(
            kernelText(
                "kernel.hvm.dialog.ept",
                QStringLiteral("内核虚拟化 - EPT")));
        break;
    case FeatureArea::NestedVmx:
        dialog->setWindowTitle(
            kernelText(
                "kernel.hvm.dialog.nested",
                QStringLiteral("内核虚拟化 - Nested VMX")));
        break;
    case FeatureArea::Evmcs:
        dialog->setWindowTitle(
            kernelText(
                "kernel.hvm.dialog.evmcs",
                QStringLiteral("内核虚拟化 - Hyper-V eVMCS（partial）")));
        break;
    }
    // 窗口内只放一个对应功能区的页，留白与原来一致。
    auto* layout = new QVBoxLayout(dialog);
    layout->setContentsMargins(6, 6, 6, 6);
    layout->addWidget(
        new KernelHvmTab(featureArea, dialog),
        1);
    dialog->show();
    dialog->raise();
    dialog->activateWindow();
}

void KernelHvmTab::createFeatureDialogButtons()
{
    // 只在 EPT 页（「虚拟化」页的硬件虚拟化证据页）上提供；
    // Nested VMX / eVMCS 窗口自己就是这两个检查，不再套一层。
    if (m_featureArea != FeatureArea::Ept)
    {
        return;
    }
    m_nestedDialogButton = new QPushButton(
        ks::i18n::sourceText(QStringLiteral("Nested VMX 验证...")),
        this);
    m_nestedDialogButton->setToolTip(
        ks::i18n::sourceText(QStringLiteral("打开 Nested VMX 窗口，只探测并报告嵌套 VMX 分派能力，不开启嵌套。")));
    connect(m_nestedDialogButton, &QPushButton::clicked, this, [this]() {
        showFeatureDialog(this, FeatureArea::NestedVmx);
    });
    m_evmcsDialogButton = new QPushButton(
        ks::i18n::sourceText(QStringLiteral("Hyper-V eVMCS 验证...")),
        this);
    m_evmcsDialogButton->setToolTip(
        ks::i18n::sourceText(QStringLiteral("打开 Hyper-V eVMCS 窗口，只检查能力与 VP-assist 所有权，不启用 eVMCS。")));
    connect(m_evmcsDialogButton, &QPushButton::clicked, this, [this]() {
        showFeatureDialog(this, FeatureArea::Evmcs);
    });
}

void KernelHvmTab::clearEptRules()
{
    const QString warning = kernelText(
        "kernel.hvm.ept.clear.warning",
        QStringLiteral(
            "清空会恢复所有拆分叶的基线权限并删除全部 tripwire。存在任一驻留 "
            "CPU 时驱动会返回 DEVICE_BUSY，不会边运行边修改共享规则或 EPT 叶；"
            "必须先完整停止驻留。"));
    if (confirmTyped(warning, kernelText("kernel.hvm.ept.clear", QStringLiteral("清空全部规则..."))))
    {
        runEptRuleAsync(
            KSWORD_ARK_HVM_EPT_RULE_CLEAR,
            0,
            0,
            0,
            0,
            false,
            false);
    }
}

void KernelHvmTab::queryEvents()
{
    runEventQueryAsync(false);
}

void KernelHvmTab::clearEvents()
{
    const QString warning = kernelText(
        "kernel.hvm.events.clear.warning",
        QStringLiteral(
            "事件环只能在所有驻留 CPU 停止后清空；清空不会改变 EPT 规则，"
            "但会永久丢弃当前保留的 VM-exit 取证记录。"));
    if (confirmTyped(warning, kernelText("kernel.hvm.events.clear", QStringLiteral("清空已停止的事件环..."))))
    {
        runEventQueryAsync(true);
    }
}

void KernelHvmTab::runEptRuleAsync(
    const unsigned long operation,
    const unsigned long ruleId,
    const unsigned long deniedAccess,
    const std::uint64_t physicalAddress,
    const std::uint64_t pageCount,
    const bool log,
    const bool allowOnce)
{
    if (m_operationRunning)
    {
        return;
    }
    m_operationRunning = true;
    m_statusLabel->setText(
        kernelText(
            "kernel.hvm.status.ept_operating",
            QStringLiteral("正在执行 EPT 规则操作...")));
    updateButtons();
    const unsigned long generation =
        operation == KSWORD_ARK_HVM_EPT_RULE_QUERY
            ? 0UL
            : m_snapshot.generation;
    QPointer<KernelHvmTab> safeThis(this);
    std::thread([
        safeThis,
        operation,
        generation,
        ruleId,
        deniedAccess,
        physicalAddress,
        pageCount,
        log,
        allowOnce]() {
        ksword::ark::DriverClient client;
        auto result = client.controlHvmEptRule(
            operation,
            generation,
            ruleId,
            deniedAccess,
            physicalAddress,
            pageCount,
            log,
            allowOnce,
            true);
        auto status = client.queryHvmStatus();
        if (safeThis == nullptr)
        {
            return;
        }
        QMetaObject::invokeMethod(
            safeThis,
            [
                safeThis,
                operation,
                ruleId,
                result = std::move(result),
                status = std::move(status)]() mutable {
                if (safeThis != nullptr)
                {
                    safeThis->applyEptRule(
                        operation,
                        ruleId,
                        std::move(result),
                        std::move(status));
                }
            },
            Qt::QueuedConnection);
    }).detach();
}

void KernelHvmTab::applyEptRule(
    const unsigned long operation,
    const unsigned long requestedRuleId,
    ksword::ark::HvmEptRuleResult result,
    ksword::ark::HvmStatusResult status)
{
    m_operationRunning = false;
    if (!result.io.ok ||
        (result.response.status !=
             KSWORD_ARK_HVM_EPT_RULE_STATUS_OK &&
         result.response.status !=
             KSWORD_ARK_HVM_EPT_RULE_STATUS_PARTIAL))
    {
        QMessageBox::critical(
            this,
            kernelText(
                "kernel.hvm.ept.operation.title",
                QStringLiteral("EPT 规则操作")),
            kernelText(
                "kernel.hvm.ept.operation.failed",
                QStringLiteral(
                    "EPT 操作未完成。\n协议状态：%1\nNTSTATUS：%2\n%3"))
                .arg(result.response.status)
                .arg(ntStatusText(result.response.lastStatus))
                .arg(QString::fromStdString(result.io.message)));
    }
    else
    {
        // 成功（含 partial）时更新此页记录的规则，供下一次查询/移除的选择列表使用。
        rememberEptRule(operation, requestedRuleId, result.response);
        const QString detail = kernelText(
            "kernel.hvm.ept.operation.result",
            QStringLiteral(
                "操作：%1\n结果：%2\n实现：%3\n规则 ID：%4\n规则总数：%5\n代次：%6\n物理地址：0x%7\n页数：%8\n有效权限掩码：0x%9\n行为标志：0x%10\nNTSTATUS：%11\n命中只记录并退出虚拟化，原访问仍可能成功。"))
            .arg(operation)
            .arg(result.response.status ==
                    KSWORD_ARK_HVM_EPT_RULE_STATUS_PARTIAL
                ? QStringLiteral("partial")
                : QStringLiteral("ok"))
            .arg(implementationText(
                result.response.implementation))
            .arg(result.response.ruleId)
            .arg(result.response.ruleCount)
            .arg(result.response.generation)
            .arg(QString::number(
                result.response.physicalAddress,
                16).toUpper())
            .arg(result.response.pageCount)
            .arg(QString::number(
                result.response.deniedAccess,
                16).toUpper())
            .arg(QString::number(
                result.response.flags,
                16).toUpper())
            .arg(ntStatusText(result.response.lastStatus));
        if (result.response.status ==
            KSWORD_ARK_HVM_EPT_RULE_STATUS_PARTIAL)
        {
            QMessageBox::warning(
                this,
                kernelText(
                    "kernel.hvm.ept.operation.title",
                    QStringLiteral("EPT 规则操作")),
                detail);
        }
        else
        {
            QMessageBox::information(
                this,
                kernelText(
                    "kernel.hvm.ept.operation.title",
                    QStringLiteral("EPT 规则操作")),
                detail);
        }
    }
    applyStatus(std::move(status));
}

void KernelHvmTab::runEventQueryAsync(const bool clear)
{
    if (m_operationRunning)
    {
        return;
    }
    m_operationRunning = true;
    m_statusLabel->setText(
        clear
            ? kernelText(
                "kernel.hvm.status.events_clearing",
                QStringLiteral("正在清空已停止的 HVM 事件环..."))
            : kernelText(
                "kernel.hvm.status.events_reading",
                QStringLiteral("正在读取 HVM 事件环...")));
    updateButtons();
    QPointer<KernelHvmTab> safeThis(this);
    std::thread([safeThis, clear]() {
        ksword::ark::DriverClient client;
        auto result = client.queryHvmEvents(
            0,
            KSWORD_ARK_HVM_MAX_EVENT_ROWS,
            clear);
        if (safeThis == nullptr)
        {
            return;
        }
        QMetaObject::invokeMethod(
            safeThis,
            [
                safeThis,
                clear,
                result = std::move(result)]() mutable {
                if (safeThis != nullptr)
                {
                    safeThis->applyEvents(
                        clear,
                        std::move(result));
                }
            },
            Qt::QueuedConnection);
    }).detach();
}

void KernelHvmTab::applyEvents(
    const bool clear,
    ksword::ark::HvmEventResult result)
{
    m_operationRunning = false;
    if (!result.io.ok)
    {
        QMessageBox::critical(
            this,
            kernelText(
                "kernel.hvm.events.title",
                QStringLiteral("HVM 事件")),
            kernelText(
                "kernel.hvm.events.failed",
                QStringLiteral("事件操作失败：%1"))
                .arg(QString::fromStdString(result.io.message)));
        updateButtons();
        return;
    }
    if (clear)
    {
        QMessageBox::information(
            this,
            kernelText(
                "kernel.hvm.events.title",
                QStringLiteral("HVM 事件")),
            kernelText(
                "kernel.hvm.events.cleared",
                QStringLiteral("已清空停止状态下的 HVM 事件环。")));
        refreshAsync();
        return;
    }

    ks::ui::FieldDocument lines;
    lines.field(QStringLiteral("返回"), QStringLiteral("返回 %1 / 分配序号范围内可用 %2，覆盖或本快照不可用 %3，最新序号 %4").arg(QStringLiteral("%1").arg(result.response.returnedRows)).arg(QStringLiteral("%1").arg(result.response.availableRows)).arg(QStringLiteral("%1").arg(result.response.droppedRows)).arg(QStringLiteral("%1").arg(result.response.newestSequence)));
    const unsigned long rowCount = (std::min)(
        result.response.returnedRows,
        static_cast<unsigned long>(
            KSWORD_ARK_HVM_MAX_EVENT_ROWS));
    for (unsigned long index = 0; index < rowCount; ++index)
    {
        const auto& row = result.response.rows[index];
        lines.field(QStringLiteral("#"), QStringLiteral("#%1  CPU %2:%3  %4").arg(QStringLiteral("%1").arg(row.sequence)).arg(QStringLiteral("%1").arg(row.processorGroup)).arg(QStringLiteral("%1").arg(row.processorNumber)).arg(QStringLiteral("%1").arg(eventTypeText(row.type))));
        lines.field(QStringLiteral("reason"), QStringLiteral("%1").arg(row.exitReason));
        lines.field(QStringLiteral("RIP"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(QString::number(row.guestRip, 16).toUpper())));
        lines.field(QStringLiteral("GPA"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(QString::number(
                row.guestPhysicalAddress,
                16).toUpper())));
        lines.field(QStringLiteral("access"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(QString::number(row.access, 16).toUpper())));
        lines.field(QStringLiteral("rule"), QStringLiteral("%1").arg(row.ruleId));
        lines.field(QStringLiteral("status"), QStringLiteral("%1").arg(ntStatusText(row.status)));
    }
    m_detailEdit->setDocument(lines);
    m_statusLabel->setText(
        kernelText(
            "kernel.hvm.status.events_ready",
            QStringLiteral("状态：事件已读取")));
    updateButtons();
}
