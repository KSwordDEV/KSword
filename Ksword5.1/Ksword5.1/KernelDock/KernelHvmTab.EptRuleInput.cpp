#include "../UI/StructuredFieldView.h"
#include "KernelHvmTab.h"

// KernelHvmTab.EptRuleInput.cpp
//
// 硬件虚拟化证据页「EPT 规则与事件」菜单里三个需要输入的动作：
// - 添加物理页规则：一个窗口同时收集物理地址、页数、要移除的权限和命中行为，
//   校验与原来四个连续输入框逐条相同，确认框与发出的请求也不变；
// - 查询 / 移除规则：一个窗口列出此页添加或查询过的规则供选择，也可以直接输入规则 ID。
// 请求的发送与结果呈现仍在 KernelHvmTab.Experimental.cpp 的 runEptRuleAsync / applyEptRule。

#include "KernelDock.h"
#include "../../../shared/evidence/MemoryAddressInput.h"
// SecondaryPageLayout：两个输入窗口按二级工具窗接入共享主题与布局。
#include "../UI/SecondaryPageLayout.h"

#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLineEdit>
#include <QListWidget>
#include <QListWidgetItem>
#include <QMessageBox>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>
#include <QVariant>

#include <algorithm>
#include <cstdint>
#include <string_view>
#include <vector>

using ksword::kernel_dock_internal::kernelText;

namespace
{
    // kMaxMappedPhysical：EPT 规则能覆盖的物理地址上界（64 TiB），与原来的校验一致。
    constexpr std::uint64_t kMaxMappedPhysical = 0x400000000000ULL;
    // kMaxEptPageCount：一条规则最多覆盖的 4 KiB 页数，与原来的整数输入框上限一致。
    constexpr int kMaxEptPageCount = 1048576;
    // kMaxEptRuleId：规则 ID 输入框的上限，与原来的整数输入框一致。
    constexpr int kMaxEptRuleId = 2147483647;

    // parsePhysicalAddress：解析可带 0x 前缀的十六进制物理地址。
    // - 传入 text：用户输入；value：输出解析结果；返回：解析成功为 true。
    bool parsePhysicalAddress(
        const QString& text,
        std::uint64_t& value)
    {
        const QByteArray normalized = text.trimmed().toLatin1();
        return Ksword::Evidence::ParseHexAddress(
            std::string_view(normalized.constData(), static_cast<std::size_t>(normalized.size())), value);
    }

    // EptRuleDraft：添加规则窗口收集到的四项输入，校验通过后才会发请求。
    struct EptRuleDraft
    {
        std::uint64_t requestedAddress = 0; // 用户输入的原始物理地址，确认框里原样显示。
        std::uint64_t physicalAddress = 0;  // 向下取整到 4 KiB 页后的起始地址，实际发给驱动。
        int pageCount = 1;                  // 从起始页开始的连续 4 KiB 页数。
        unsigned long deniedAccess = KSWORD_ARK_HVM_EPT_ACCESS_WRITE; // 要从 EPT 叶移除的权限。
        bool allowOnce = false;             // 命中后是否单 VCPU 临时放行一次。
    };

    // collectEptRuleDraft：用一个窗口同时收集物理地址、页数、权限与命中行为。
    // - 调用方式：KernelHvmTab::addEptRule 调用，在 UI 线程模态执行；
    // - 传入 parent：窗口父控件；draft：输出，四项都通过校验后写入；
    // - 返回：true 表示用户确认且校验通过；取消返回 false。
    // 校验与原来四个连续输入框逐条相同，失败时窗口保持打开、已填内容保留。
    bool collectEptRuleDraft(QWidget* const parent, EptRuleDraft& draft)
    {
        // title：窗口与校验失败提示共用的标题。
        const QString title = kernelText(
            "kernel.hvm.ept.add.title",
            QStringLiteral("添加 EPT 物理页规则"));
        // dialog：添加规则的参数窗口，按二级工具窗接入主题与布局。
        QDialog dialog(parent);
        dialog.setWindowTitle(title);
        ks::ui::StyleSecondaryWindow(&dialog);
        auto* const rootLayout = new QVBoxLayout(&dialog);
        ks::ui::StyleSecondaryContentLayout(rootLayout);

        // 四个字段放在同一张表单里，标签沿用原来四个输入框的提示文字。
        auto* const form = new QFormLayout();
        // addressEdit：物理起始地址，十六进制，可带 0x 前缀。
        auto* const addressEdit = new QLineEdit(QStringLiteral("0x0"), &dialog);
        form->addRow(
            kernelText(
                "kernel.hvm.ept.address.prompt",
                QStringLiteral("物理起始地址（十六进制，自动取所在 4 KiB 页）：")),
            addressEdit);
        // pageSpin：连续页数，范围与原来的整数输入框一致。
        auto* const pageSpin = new QSpinBox(&dialog);
        pageSpin->setRange(1, kMaxEptPageCount);
        pageSpin->setValue(1);
        form->addRow(
            kernelText(
                "kernel.hvm.ept.pages.prompt",
                QStringLiteral("从地址所在页开始的连续 4 KiB 页数：")),
            pageSpin);

        // accessCombo：要移除的权限，条目数据就是发给驱动的权限掩码，顺序与原来的选项一致。
        auto* const accessCombo = new QComboBox(&dialog);
        accessCombo->addItem(
            kernelText(
                "kernel.hvm.ept.access.write",
                QStringLiteral("移除写权限（写访问触发 tripwire）")),
            QVariant::fromValue<qulonglong>(KSWORD_ARK_HVM_EPT_ACCESS_WRITE));
        accessCombo->addItem(
            kernelText(
                "kernel.hvm.ept.access.execute",
                QStringLiteral("移除执行权限（取指触发 tripwire）")),
            QVariant::fromValue<qulonglong>(KSWORD_ARK_HVM_EPT_ACCESS_EXECUTE));
        accessCombo->addItem(
            kernelText(
                "kernel.hvm.ept.access.read",
                QStringLiteral(
                    "移除读权限（同时移除写；必要时也移除执行）")),
            QVariant::fromValue<qulonglong>(KSWORD_ARK_HVM_EPT_ACCESS_READ));
        accessCombo->addItem(
            kernelText(
                "kernel.hvm.ept.access.write_execute",
                QStringLiteral("移除写和执行权限（访问触发 tripwire）")),
            QVariant::fromValue<qulonglong>(
                KSWORD_ARK_HVM_EPT_ACCESS_WRITE |
                KSWORD_ARK_HVM_EPT_ACCESS_EXECUTE));
        accessCombo->addItem(
            kernelText(
                "kernel.hvm.ept.access.all",
                QStringLiteral("移除读、写和执行权限（访问触发 tripwire）")),
            QVariant::fromValue<qulonglong>(
                KSWORD_ARK_HVM_EPT_ACCESS_READ |
                KSWORD_ARK_HVM_EPT_ACCESS_WRITE |
                KSWORD_ARK_HVM_EPT_ACCESS_EXECUTE));
        form->addRow(
            kernelText(
                "kernel.hvm.ept.access.prompt",
                QStringLiteral("选择要从 EPT 叶中移除的权限：")),
            accessCombo);

        // behaviorCombo：命中后的处理方式，条目数据表示是否单 VCPU 临时放行一次。
        auto* const behaviorCombo = new QComboBox(&dialog);
        behaviorCombo->addItem(
            kernelText(
                "kernel.hvm.ept.behavior.fail_closed",
                QStringLiteral(
                    "严格 tripwire：记录并去虚拟化（原访问可能重试）")),
            false);
        behaviorCombo->addItem(
            kernelText(
                "kernel.hvm.ept.behavior.allow_once",
                QStringLiteral(
                    "单 VCPU 临时放行一次，并用 MTF + INVEPT 还原")),
            true);
        form->addRow(
            kernelText(
                "kernel.hvm.ept.behavior.prompt",
                QStringLiteral("选择命中规则后的处理方式：")),
            behaviorCombo);
        ks::ui::StyleSecondaryForm(form, 240);
        rootLayout->addLayout(form);

        // 底部按钮：确认后先校验，通过才关闭窗口。
        auto* const buttons = new QDialogButtonBox(
            QDialogButtonBox::Ok | QDialogButtonBox::Cancel,
            &dialog);
        buttons->button(QDialogButtonBox::Ok)->setText(
            ks::i18n::sourceText(QStringLiteral("添加规则")));
        buttons->button(QDialogButtonBox::Cancel)->setText(
            ks::i18n::sourceText(QStringLiteral("取消")));
        ks::ui::StyleSecondaryButtonBox(buttons);
        rootLayout->addWidget(buttons);
        QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, [&]() {
            // 地址必须是小于 64 TiB 的有效十六进制数。
            std::uint64_t physicalAddress = 0;
            if (!parsePhysicalAddress(addressEdit->text(), physicalAddress) ||
                physicalAddress >= kMaxMappedPhysical)
            {
                QMessageBox::critical(
                    &dialog,
                    title,
                    kernelText(
                        "kernel.hvm.ept.address.invalid",
                        QStringLiteral("地址必须是小于 64 TiB 的有效十六进制数。")));
                addressEdit->setFocus();
                return;
            }
            // requestedAddress：保留用户原始输入，起始地址取所在 4 KiB 页。
            const std::uint64_t requestedAddress = physicalAddress;
            physicalAddress &= ~0xFFFULL;

            // 范围不能越过 64 TiB 映射上界。
            const int pageCount = pageSpin->value();
            if (static_cast<std::uint64_t>(pageCount) > (kMaxMappedPhysical - physicalAddress) / 0x1000ULL)
            {
                QMessageBox::critical(
                    &dialog,
                    title,
                    ks::i18n::sourceText(QStringLiteral("规则范围超出 64 TiB 映射上界。")));
                pageSpin->setFocus();
                return;
            }

            // 四项都通过后写入输出并关闭窗口。
            draft.requestedAddress = requestedAddress;
            draft.physicalAddress = physicalAddress;
            draft.pageCount = pageCount;
            draft.deniedAccess = static_cast<unsigned long>(
                accessCombo->currentData().toULongLong());
            draft.allowOnce = behaviorCombo->currentData().toBool();
            dialog.accept();
        });
        dialog.resize(640, 300);
        return dialog.exec() == QDialog::Accepted;
    }

    // accessLetters：把权限掩码写成 R/W/X 字母，供已知规则列表显示。
    // - 传入 access：KSWORD_ARK_HVM_EPT_ACCESS_* 的组合；返回：如 "WX"，为空时返回 "-"。
    QString accessLetters(const unsigned long access)
    {
        QString letters;
        if ((access & KSWORD_ARK_HVM_EPT_ACCESS_READ) != 0UL)
        {
            letters += QLatin1Char('R');
        }
        if ((access & KSWORD_ARK_HVM_EPT_ACCESS_WRITE) != 0UL)
        {
            letters += QLatin1Char('W');
        }
        if ((access & KSWORD_ARK_HVM_EPT_ACCESS_EXECUTE) != 0UL)
        {
            letters += QLatin1Char('X');
        }
        return letters.isEmpty() ? QStringLiteral("-") : letters;
    }
}

void KernelHvmTab::addEptRule()
{
    // 四项输入在一个窗口里收齐，校验与原来逐条相同。
    EptRuleDraft draft;
    if (!collectEptRuleDraft(this, draft))
    {
        return;
    }

    // 确认框与发出的请求和原来完全相同。
    const QString warning = ks::i18n::sourceText(QStringLiteral(
        "输入地址 0x%1，规则将覆盖物理页范围 [0x%2, 0x%3)，共 %4 页。\n\n"))
        .arg(draft.requestedAddress, 0, 16).arg(draft.physicalAddress, 0, 16)
        .arg(draft.physicalAddress + static_cast<std::uint64_t>(draft.pageCount) * 0x1000ULL, 0, 16)
        .arg(draft.pageCount) + kernelText(
        "kernel.hvm.ept.add.warning",
        QStringLiteral(
            "将把目标物理页所在的 2 MiB EPT 大页拆成 4 KiB 页并移除所选权限。此规则仅用于取证：命中后记录事件并退出虚拟化，原访问仍可能成功。不能只移除读而保留写；临时放行仅限单 CPU 常驻。"));
    if (confirmTyped(warning, kernelText("kernel.hvm.ept.add", QStringLiteral("添加物理页规则..."))))
    {
        runEptRuleAsync(
            KSWORD_ARK_HVM_EPT_RULE_ADD,
            0,
            draft.deniedAccess,
            draft.physicalAddress,
            static_cast<std::uint64_t>(draft.pageCount),
            true,
            draft.allowOnce);
    }
}

bool KernelHvmTab::pickEptRuleId(
    const QString& title,
    const QString& idLabel,
    const int minimumId,
    const int defaultId,
    const QString& acceptText,
    int& ruleIdOut)
{
    // dialog：规则选择窗口，按二级工具窗接入主题与布局。
    QDialog dialog(this);
    dialog.setWindowTitle(title);
    ks::ui::StyleSecondaryWindow(&dialog);
    auto* const rootLayout = new QVBoxLayout(&dialog);
    ks::ui::StyleSecondaryContentLayout(rootLayout);
    auto* const form = new QFormLayout();

    // ruleList：此页添加或查询过的规则，按 ID 排序；选中一项就把 ID 填进下面的输入框。
    auto* const ruleList = new QListWidget(&dialog);
    // sortedRules：已知规则的副本，排序后显示，不改动成员本身的顺序。
    std::vector<KnownEptRule> sortedRules = m_knownEptRules;
    std::sort(sortedRules.begin(), sortedRules.end(),
        [](const KnownEptRule& left, const KnownEptRule& right) {
            return left.ruleId < right.ruleId;
        });
    for (const KnownEptRule& rule : sortedRules)
    {
        auto* const item = new QListWidgetItem(
            ks::i18n::sourceText(QStringLiteral("规则 %1：0x%2 起 %3 页，移除权限 %4"))
                .arg(rule.ruleId)
                .arg(QString::number(rule.physicalAddress, 16).toUpper())
                .arg(rule.pageCount)
                .arg(accessLetters(rule.deniedAccess)),
            ruleList);
        item->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(rule.ruleId));
    }
    // 空态：放一条不可选的说明，与"列表加载失败"区分开，并提示可以直接输入。
    if (sortedRules.empty())
    {
        auto* const placeholder = new QListWidgetItem(
            ks::i18n::sourceText(QStringLiteral("此页还没有添加或查询过规则，可直接输入 ID。")),
            ruleList);
        placeholder->setFlags(Qt::NoItemFlags);
    }
    form->addRow(ks::i18n::sourceText(QStringLiteral("此页记录的规则")), ruleList);

    // idSpin：实际发出的规则 ID，范围与原来的整数输入框一致，可以直接输入。
    auto* const idSpin = new QSpinBox(&dialog);
    idSpin->setRange(minimumId, kMaxEptRuleId);
    idSpin->setValue(defaultId);
    form->addRow(idLabel, idSpin);
    ks::ui::StyleSecondaryForm(form, 160);
    rootLayout->addLayout(form);

    // itemRuleId：取列表项上的规则 ID，超出输入框上限时按上限处理。
    const auto itemRuleId = [](const QListWidgetItem* const item) -> int {
        const qulonglong ruleId = item->data(Qt::UserRole).toULongLong();
        return static_cast<int>(std::min<qulonglong>(ruleId, static_cast<qulonglong>(kMaxEptRuleId)));
    };
    QObject::connect(ruleList, &QListWidget::currentItemChanged, &dialog,
        [idSpin, itemRuleId](QListWidgetItem* const current, QListWidgetItem*) {
            if (current == nullptr || !current->flags().testFlag(Qt::ItemIsEnabled))
            {
                return;
            }
            idSpin->setValue(itemRuleId(current));
        });
    // 双击一项等于选中后直接确认。
    QObject::connect(ruleList, &QListWidget::itemDoubleClicked, &dialog,
        [&dialog, idSpin, itemRuleId](QListWidgetItem* const item) {
            if (item == nullptr || !item->flags().testFlag(Qt::ItemIsEnabled))
            {
                return;
            }
            idSpin->setValue(itemRuleId(item));
            dialog.accept();
        });

    // 底部按钮：确认按钮写动作本身。
    auto* const buttons = new QDialogButtonBox(
        QDialogButtonBox::Ok | QDialogButtonBox::Cancel,
        &dialog);
    buttons->button(QDialogButtonBox::Ok)->setText(acceptText);
    buttons->button(QDialogButtonBox::Cancel)->setText(
        ks::i18n::sourceText(QStringLiteral("取消")));
    ks::ui::StyleSecondaryButtonBox(buttons);
    rootLayout->addWidget(buttons);
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    dialog.resize(520, 360);
    if (dialog.exec() != QDialog::Accepted)
    {
        return false;
    }
    ruleIdOut = idSpin->value();
    return true;
}

void KernelHvmTab::rememberEptRule(
    const unsigned long operation,
    const unsigned long requestedRuleId,
    const KSWORD_ARK_HVM_EPT_RULE_RESPONSE& response)
{
    // 清空成功：此页记录的规则全部作废。
    if (operation == KSWORD_ARK_HVM_EPT_RULE_CLEAR)
    {
        m_knownEptRules.clear();
        return;
    }
    // 移除或查询后驱动报告规则数为 0：同样全部作废。
    if ((operation == KSWORD_ARK_HVM_EPT_RULE_REMOVE || operation == KSWORD_ARK_HVM_EPT_RULE_QUERY) &&
        response.ruleCount == 0)
    {
        m_knownEptRules.clear();
        return;
    }
    // 移除成功：删掉请求里的 ID 以及驱动回报的 ID。
    if (operation == KSWORD_ARK_HVM_EPT_RULE_REMOVE)
    {
        m_knownEptRules.erase(
            std::remove_if(m_knownEptRules.begin(), m_knownEptRules.end(),
                [requestedRuleId, &response](const KnownEptRule& rule) {
                    return rule.ruleId == requestedRuleId ||
                        (response.ruleId != 0 && rule.ruleId == response.ruleId);
                }),
            m_knownEptRules.end());
        return;
    }
    // 添加或查询成功：按驱动回报的那一条更新或追加。
    if ((operation == KSWORD_ARK_HVM_EPT_RULE_ADD || operation == KSWORD_ARK_HVM_EPT_RULE_QUERY) &&
        response.ruleId != 0)
    {
        // known：回报里的那条规则，覆盖同 ID 的旧记录。
        const KnownEptRule known{
            response.ruleId,
            response.physicalAddress,
            response.pageCount,
            response.deniedAccess };
        for (KnownEptRule& rule : m_knownEptRules)
        {
            if (rule.ruleId == known.ruleId)
            {
                rule = known;
                return;
            }
        }
        m_knownEptRules.push_back(known);
    }
}

void KernelHvmTab::queryEptRule()
{
    // ruleId：用户在选择窗口里选定或输入的规则 ID，0 表示第一条活动规则。
    int ruleId = 0;
    if (!pickEptRuleId(
            kernelText(
                "kernel.hvm.ept.query.title",
                QStringLiteral("查询 EPT 规则")),
            kernelText(
                "kernel.hvm.ept.rule_id.query",
                QStringLiteral("规则 ID（0 表示第一条活动规则）：")),
            0,
            0,
            ks::i18n::sourceText(QStringLiteral("查询")),
            ruleId))
    {
        return;
    }
    runEptRuleAsync(
        KSWORD_ARK_HVM_EPT_RULE_QUERY,
        static_cast<unsigned long>(ruleId),
        0,
        0,
        0,
        false,
        false);
}

void KernelHvmTab::removeEptRule()
{
    // ruleId：要移除的规则 ID，范围与原来的输入框一致（从 1 开始）。
    int ruleId = 1;
    if (!pickEptRuleId(
            kernelText(
                "kernel.hvm.ept.remove.title",
                QStringLiteral("移除 EPT 规则")),
            kernelText(
                "kernel.hvm.ept.rule_id.remove",
                QStringLiteral("要移除的规则 ID：")),
            1,
            1,
            ks::i18n::sourceText(QStringLiteral("移除")),
            ruleId))
    {
        return;
    }
    const QString warning = kernelText(
        "kernel.hvm.ept.remove.warning",
        QStringLiteral(
            "移除会重算该物理范围上的所有重叠 tripwire。为避免 VM-exit 与规则"
            "表/EPT 叶并发，存在任一驻留 CPU 时驱动会返回 DEVICE_BUSY；必须"
            "先完整停止驻留，再修改规则。"));
    if (confirmTyped(warning, kernelText("kernel.hvm.ept.remove", QStringLiteral("移除规则..."))))
    {
        runEptRuleAsync(
            KSWORD_ARK_HVM_EPT_RULE_REMOVE,
            static_cast<unsigned long>(ruleId),
            0,
            0,
            0,
            false,
            false);
    }
}
