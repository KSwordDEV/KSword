#include "CallbackInterceptProcessProtectPage.h"

// ============================================================
// CallbackInterceptProcessProtectPage.cpp
// 作用：实现进程保护页参数区的分区、字段行、取值控件与字段显隐联动。
// 约定：
// - 已有控件文字继续使用原 kernelText 语境键，保持既有中英文；
// - 字段标签、字段说明、分区说明与命名取值传中文源文，由共享控件按当前语言显示；
// - 本文件不访问驱动，也不读取规则表，提交时由控制器读取这里创建的控件。
// ============================================================

#include "KernelDock.h"
#include "../ArkDriverClient/ArkDriverTypes.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/FlagMaskEditor.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ToolbarMetrics.h"

#include <QCheckBox>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QList>
#include <QPointer>
#include <QPushButton>
#include <QSpinBox>
#include <QTimer>
#include <QVBoxLayout>

#include <memory>

using ksword::kernel_dock_internal::kernelText;

namespace
{
    // kCustomAccessPresetValue：权限预设里“自定义”选项的取值；勾选不属于任何预设时自动选中它。
    constexpr qint64 kCustomAccessPresetValue = -1;

    // kMinimumParameterColumnWidth：宽屏两列排布时每列正文的最小宽度（逻辑像素）。
    constexpr int kMinimumParameterColumnWidth = 300;

    // kWideParameterPercent：宽屏时参数区占页面宽度的初始百分比，其余留给规则表与信任表。
    constexpr int kWideParameterPercent = 52;

    // createParameterSection：创建一个参数分区（标题 + 一行用途说明 + 字段表单）。
    // 调用方式：每个分区调用一次，随后向返回的表单 addField。
    // 输入：owner 父控件；title 已翻译的分区标题；description 分区说明中文源文；
    //       formOut 接收分区内的字段表单。
    // 输出：分区 QGroupBox；布局为 QVBoxLayout，表单已加入。
    QGroupBox* createParameterSection(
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

        // 2) 分区说明插在标题下方，写明这个分区用来做什么。
        ks::ui::SetParameterSectionDescription(group, description);

        // 3) 字段表单：标签列宽在页面内对齐，窄栏自动改为标签在上。
        auto* const form = new ks::ui::ParameterForm(group);
        groupLayout->addWidget(form);
        if (formOut != nullptr)
        {
            *formOut = form;
        }
        return group;
    }

    // addTargetKindOptions：为“匹配方式”下拉框写入三种目标匹配方式。
    // 调用方式：保护目标与信任发起方各调用一次，两处选项保持一致。
    // 输入：combo 目标下拉框（空指针直接返回）；输出：无。默认选中映像名，与改版前一致。
    void addTargetKindOptions(ks::ui::EnumValueCombo* const combo)
    {
        if (combo == nullptr)
        {
            return;
        }

        // 匹配方式只能三选一，不接受原始数字。
        combo->setRawInputAllowed(false);
        combo->setValueDisplayRadix(0);
        combo->addOption(
            static_cast<qint64>(KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_IMAGE_NAME),
            QStringLiteral("映像名"),
            QStringLiteral("按映像文件名匹配，忽略大小写，如 notepad.exe"));
        combo->addOption(
            static_cast<qint64>(KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_PID),
            QStringLiteral("PID"),
            QStringLiteral("只匹配一个进程，进程退出后规则失效"));
        combo->addOption(
            static_cast<qint64>(KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_IMAGE_PATH),
            QStringLiteral("完整路径"),
            QStringLiteral("按映像完整路径匹配，Win32 与 NT 路径都可"));
    }

    // configureAccessMaskEditor：为“拦截的权限”写入七个保护位，并设为默认档。
    // 调用方式：创建 FlagMaskEditor 后调用一次。
    // 输入：editor 位编辑器（空指针直接返回）；输出：无。
    // 说明：悬停说明写出驱动实际削掉的 Windows 访问位，便于专家核对。
    void configureAccessMaskEditor(ks::ui::FlagMaskEditor* const editor)
    {
        if (editor == nullptr)
        {
            return;
        }

        // 1) 原始框上限就是七个已登记位的并集，不会出现未登记的位。
        editor->setMaximum(static_cast<quint64>(KSWORD_ARK_PROCESS_PROTECT_ACCESS_ALL), 2);

        // 2) 七个保护位：名称沿用规则表“拦截的权限”列的短标签。
        const QList<ks::ui::FlagMaskOption> accessOptions{
            { static_cast<quint64>(KSWORD_ARK_PROCESS_PROTECT_ACCESS_TERMINATE),
              QStringLiteral("结束进程"),
              QStringLiteral("PROCESS_TERMINATE，线程侧为 THREAD_TERMINATE") },
            { static_cast<quint64>(KSWORD_ARK_PROCESS_PROTECT_ACCESS_VM_READ),
              QStringLiteral("读内存"),
              QStringLiteral("PROCESS_VM_READ，线程侧为 THREAD_GET_CONTEXT") },
            { static_cast<quint64>(KSWORD_ARK_PROCESS_PROTECT_ACCESS_VM_WRITE),
              QStringLiteral("写内存"),
              QStringLiteral("PROCESS_VM_WRITE 与 PROCESS_VM_OPERATION") },
            { static_cast<quint64>(KSWORD_ARK_PROCESS_PROTECT_ACCESS_CREATE_THREAD),
              QStringLiteral("远程建线程"),
              QStringLiteral("PROCESS_CREATE_THREAD") },
            { static_cast<quint64>(KSWORD_ARK_PROCESS_PROTECT_ACCESS_SUSPEND_RESUME),
              QStringLiteral("挂起恢复"),
              QStringLiteral("PROCESS_SUSPEND_RESUME") },
            { static_cast<quint64>(KSWORD_ARK_PROCESS_PROTECT_ACCESS_SET_INFORMATION),
              QStringLiteral("改属性"),
              QStringLiteral("PROCESS_SET_INFORMATION、WRITE_DAC 等") },
            { static_cast<quint64>(KSWORD_ARK_PROCESS_PROTECT_ACCESS_DUP_HANDLE),
              QStringLiteral("复制句柄"),
              QStringLiteral("PROCESS_DUP_HANDLE") }
        };
        editor->setFlags(accessOptions);

        // 3) 初始值等于改版前预设下拉框的第一项“标准”。
        editor->setValue(static_cast<quint64>(KSWORD_ARK_PROCESS_PROTECT_ACCESS_DEFAULT));
    }

    // configureAccessPresetCombo：为“权限预设”写入三个预设与“自定义”占位项。
    // 调用方式：创建 EnumValueCombo 后调用一次。
    // 输入：combo 预设下拉框（空指针直接返回）；输出：无。默认选中“标准”。
    void configureAccessPresetCombo(ks::ui::EnumValueCombo* const combo)
    {
        if (combo == nullptr)
        {
            return;
        }

        // 预设只能从列表选择；数值直接由下方的位编辑器表达。
        combo->setRawInputAllowed(false);
        combo->setValueDisplayRadix(0);
        combo->addOption(
            static_cast<qint64>(KSWORD_ARK_PROCESS_PROTECT_ACCESS_DEFAULT),
            QStringLiteral("标准：结束/写内存/建线程/挂起"));
        combo->addOption(
            static_cast<qint64>(KSWORD_ARK_PROCESS_PROTECT_ACCESS_ALL),
            QStringLiteral("严格：全部危险权限"));
        combo->addOption(
            static_cast<qint64>(KSWORD_ARK_PROCESS_PROTECT_ACCESS_TERMINATE),
            QStringLiteral("仅防结束进程"));
        combo->addOption(kCustomAccessPresetValue, QStringLiteral("自定义"));
        combo->setValue(static_cast<qint64>(KSWORD_ARK_PROCESS_PROTECT_ACCESS_DEFAULT));
    }

    // configureKernelProtectionCombo：为“内核保护档位”写入“不施加”与 14 个 PP/PPL 档位。
    // 调用方式：创建 EnumValueCombo 后调用一次。
    // 输入：combo 档位下拉框；hooks 提供档位展示文字。输出：无。默认选中“不施加”。
    // 说明：档位集合与改版前完全一致（签名者 1~7 × PPL/PP），不接受列表之外的原始字节。
    void configureKernelProtectionCombo(
        ks::ui::EnumValueCombo* const combo,
        const ksword::callback_intercept::ProcessProtectParameterHooks& hooks)
    {
        if (combo == nullptr)
        {
            return;
        }

        // 1) 只允许列表内的合法 PS_PROTECTION 字节，避免驱动按非法档位拒绝整份配置。
        combo->setRawInputAllowed(false);
        combo->setValueDisplayRadix(0);
        combo->addOption(
            0,
            QStringLiteral("不施加"),
            QStringLiteral("只削减句柄权限，不改动进程保护标记"));

        // 2) 先 PPL 后 PP，签名者从 Authenticode(1) 到 WinSystem(7)，与原下拉顺序一致。
        constexpr unsigned int kSignerCount = 7U;
        const unsigned int typeValues[] = {
            static_cast<unsigned int>(KSWORD_PS_PROTECTED_TYPE_LIGHT),
            static_cast<unsigned int>(KSWORD_PS_PROTECTED_TYPE_FULL)
        };
        for (const unsigned int typeValue : typeValues)
        {
            for (unsigned int signerIndex = 0U; signerIndex < kSignerCount; ++signerIndex)
            {
                // protectionByte：高 4 位签名者、低 3 位类型，与驱动校验规则一致。
                const unsigned int protectionByte = ((signerIndex + 1U) << 4U) | typeValue;
                const QString labelText = hooks.kernelProtectionText
                    ? hooks.kernelProtectionText(static_cast<quint32>(protectionByte))
                    : QStringLiteral("0x%1").arg(protectionByte, 2, 16, QChar('0'));
                const QString descriptionText =
                    (typeValue == static_cast<unsigned int>(KSWORD_PS_PROTECTED_TYPE_FULL))
                    ? QStringLiteral("设为 PP，限制比 PPL 更严")
                    : QStringLiteral("设为 PPL，签名级别较低的进程无法完整访问");
                combo->addOption(static_cast<qint64>(protectionByte), labelText, descriptionText);
            }
        }
        combo->setValue(0);
    }

    // createPageButton：创建参数区或动作栏按钮，统一工具行高度与业务语气。
    // 调用方式：创建每个动作按钮时调用。
    // 输入：owner 父控件；text 已翻译文字；toolTip 已翻译悬停说明；tone 业务语气。
    // 输出：按钮指针。
    QPushButton* createPageButton(
        QWidget* const owner,
        const QString& text,
        const QString& toolTip,
        const ks::ui::FlatButtonTone tone)
    {
        auto* const button = new QPushButton(text, owner);
        button->setToolTip(toolTip);
        ks::ui::ApplyFlatButtonTheme(button, tone, ks::ui::FlatButtonAppearance::Solid);
        ks::ui::NormalizeToolbarControl(button);
        return button;
    }

    // addProcessPickerField：在表单里追加一行“选择进程”（进程选择器 + 填入按钮）。
    // 调用方式：保护目标与信任发起方各调用一次，紧跟在目标输入框之后；该行始终可见。
    // 输入：owner 父控件；hooks 提供选择器行的创建回调（为空时不追加）；form 目标表单；
    //       placeholderText 选择器占位文字；buttonToolTip 填入按钮的悬停释义（均已翻译）；
    //       selectorOut / buttonOut 接收新建的选择器与按钮。
    // 输出：无；回调为空或创建失败时两个出参保持原值（nullptr）。
    // 说明：按钮的点击动作（填入 PID 并把匹配方式切到 PID）由控制器连接，本模块只负责摆放。
    void addProcessPickerField(
        QWidget* const owner,
        const ksword::callback_intercept::ProcessProtectParameterHooks& hooks,
        ks::ui::ParameterForm* const form,
        const QString& placeholderText,
        const QString& buttonToolTip,
        ks::ui::ProcessSelector** const selectorOut,
        QPushButton** const buttonOut)
    {
        if (!hooks.createProcessPickerRow || form == nullptr)
        {
            return;
        }

        // 1) 选择器行由控制器创建，与 Minifilter 白名单的选择器行外观一致。
        QHBoxLayout* const pickerLayout = hooks.createProcessPickerRow(
            owner, placeholderText, buttonToolTip, selectorOut, buttonOut);
        if (pickerLayout == nullptr)
        {
            return;
        }

        // 2) 行布局装进容器后作为一个字段加入表单，标签沿用已有的“选择进程”。
        auto* const pickerField = new QWidget(owner); // pickerField：承载选择器行的字段容器。
        pickerField->setLayout(pickerLayout);
        form->addField(QStringLiteral("选择进程"), pickerField);
    }

    // buildSwitchSection：创建“全局开关”分区。
    // 输入：owner 父控件；widgets 输出句柄。输出：无（句柄写入 widgets）。
    void buildSwitchSection(QWidget* const owner, ksword::callback_intercept::ProcessProtectParameterWidgets& widgets)
    {
        // 1) 分区本体：这些开关随“应用到驱动”一次下发，对全部规则生效。
        ks::ui::ParameterForm* form = nullptr;
        widgets.switchGroup = createParameterSection(
            owner,
            kernelText("kernel.callback.intercept.process_protect.ux.section_switches", QStringLiteral("全局开关")),
            QStringLiteral("应用到驱动后对全部保护规则生效"),
            &form);

        // 2) 总开关与日志：沿用原有文字与语境键。
        widgets.enabledCheck = new QCheckBox(
            kernelText("kernel.callback.intercept.process_protect.switch.enabled", QStringLiteral("启用进程保护")), owner);
        form->addWideField(widgets.enabledCheck, QStringLiteral("关闭后保留规则，但不削减任何权限"));
        widgets.logCheck = new QCheckBox(
            kernelText("kernel.callback.intercept.process_protect.switch.log", QStringLiteral("命中写驱动日志")), owner);
        form->addWideField(widgets.logCheck, QStringLiteral("每次削权都写一条驱动日志"));

        // 3) 信任 System 与互信：System 默认信任，关闭会影响进程退出清理。
        widgets.trustSystemCheck = new QCheckBox(
            kernelText("kernel.callback.intercept.process_protect.switch.trust_system", QStringLiteral("信任 System 进程")), owner);
        widgets.trustSystemCheck->setChecked(true);
        widgets.trustSystemCheck->setToolTip(
            kernelText("kernel.callback.intercept.process_protect.switch.trust_system_tip",
                QStringLiteral("System(4) 负责进程创建与退出清理。关闭后这些系统路径也会被削权，可能导致进程无法正常结束。")));
        form->addWideField(widgets.trustSystemCheck, QStringLiteral("关闭可能导致进程无法正常结束"));
        widgets.trustPeersCheck = new QCheckBox(
            kernelText("kernel.callback.intercept.process_protect.switch.trust_peers", QStringLiteral("受保护进程互信")), owner);
        form->addWideField(widgets.trustPeersCheck, QStringLiteral("受保护进程之间互相打开时不削权"));

        // 4) 内核 PP 层总开关：开启后才显示“内核 PP 层”分区。
        widgets.kernelCheck = new QCheckBox(
            kernelText("kernel.callback.intercept.process_protect.switch.kernel", QStringLiteral("启用内核 PP 层")), owner);
        widgets.kernelCheck->setToolTip(
            kernelText("kernel.callback.intercept.process_protect.switch.kernel_tip",
                QStringLiteral("把目标进程打成 PP/PPL，交给 Windows 内核在所有句柄路径上强制执行；绕过本驱动回调也依然生效。")));
        form->addWideField(widgets.kernelCheck, QStringLiteral("开启后可为规则设置内核保护档位"));

        // 5) 自愈巡检与巡检间隔：间隔只在开启巡检时显示。
        widgets.selfHealCheck = new QCheckBox(
            kernelText("kernel.callback.intercept.process_protect.switch.self_heal", QStringLiteral("自愈巡检")), owner);
        widgets.selfHealCheck->setToolTip(
            kernelText("kernel.callback.intercept.process_protect.switch.self_heal_tip",
                QStringLiteral("周期性回读受保护进程的 Protection 字节，被外部改回时自动恢复并记一次篡改。")));
        form->addWideField(widgets.selfHealCheck, QStringLiteral("定期检查保护是否被改动并自动恢复"));
        widgets.scanIntervalSpin = new QSpinBox(owner);
        widgets.scanIntervalSpin->setRange(
            static_cast<int>(KSWORD_ARK_PROCESS_PROTECT_SCAN_INTERVAL_MIN_MS),
            static_cast<int>(KSWORD_ARK_PROCESS_PROTECT_SCAN_INTERVAL_MAX_MS));
        widgets.scanIntervalSpin->setSingleStep(500);
        widgets.scanIntervalSpin->setValue(
            static_cast<int>(KSWORD_ARK_PROCESS_PROTECT_SCAN_INTERVAL_DEFAULT_MS));
        widgets.scanIntervalSpin->setSuffix(
            kernelText("kernel.callback.intercept.process_protect.scan_interval_suffix", QStringLiteral(" ms")));
        widgets.scanIntervalSpin->setToolTip(
            kernelText("kernel.callback.intercept.process_protect.scan_interval_tip", QStringLiteral("自愈巡检周期")));
        widgets.scanIntervalRow = form->addField(
            QStringLiteral("巡检间隔"),
            widgets.scanIntervalSpin,
            QStringLiteral("两次巡检之间的毫秒数，1000 到 300000"));
    }

    // buildRuleSection：创建“受保护目标”分区（添加规则用的草稿参数）。
    // 输入：owner 父控件；hooks 样式回调；widgets 输出句柄。输出：无。
    void buildRuleSection(
        QWidget* const owner,
        const ksword::callback_intercept::ProcessProtectParameterHooks& hooks,
        ksword::callback_intercept::ProcessProtectParameterWidgets& widgets)
    {
        // 1) 分区本体：这里只编辑草稿，点击“添加规则”后才写入规则表。
        ks::ui::ParameterForm* form = nullptr;
        widgets.ruleGroup = createParameterSection(
            owner,
            kernelText("kernel.callback.intercept.process_protect.header.target", QStringLiteral("受保护目标")),
            QStringLiteral("添加一条规则：命中目标的句柄会被削减权限"),
            &form);

        // 2) 匹配方式、目标与进程选择器：匹配方式的说明行随当前选项变化；
        //    选择器紧跟目标，点“+”把选中进程的 PID 填入目标并把匹配方式切到 PID。
        //    选择器始终可见：默认匹配方式是映像名，只在 PID 方式下显示会让人找不到它。
        widgets.kindCombo = new ks::ui::EnumValueCombo(owner);
        addTargetKindOptions(widgets.kindCombo);
        form->addField(QStringLiteral("匹配方式"), widgets.kindCombo);
        widgets.targetEdit = new QLineEdit(owner);
        // 逐页引导目标：进程保护目标输入框。
        widgets.targetEdit->setProperty("ks_tour_target", QStringLiteral("ks_callback_intercept_protect_target"));
        widgets.targetEdit->setPlaceholderText(
            kernelText("kernel.callback.intercept.process_protect.target_placeholder",
                QStringLiteral("受保护目标：映像名 notepad.exe / PID 1234 / 完整路径 C:\\Windows\\notepad.exe")));
        if (hooks.styleLineEdit)
        {
            hooks.styleLineEdit(widgets.targetEdit);
        }
        form->addField(QStringLiteral("目标"), widgets.targetEdit, QStringLiteral("按所选匹配方式填写映像名、PID 或路径"));
        addProcessPickerField(
            owner,
            hooks,
            form,
            kernelText("kernel.callback.intercept.process_protect.picker_placeholder", QStringLiteral("选择进程或输入 PID")),
            kernelText("kernel.callback.intercept.process_protect.picker_fill_tooltip",
                QStringLiteral("按当前匹配方式填入选中进程的 PID、名称或路径")),
            &widgets.targetSelector,
            &widgets.targetFillButton);

        // 3) 权限预设与拦截的权限：预设只是快捷填写，提交读取位编辑器的值。
        widgets.presetCombo = new ks::ui::EnumValueCombo(owner);
        configureAccessPresetCombo(widgets.presetCombo);
        form->addField(QStringLiteral("权限预设"), widgets.presetCombo, QStringLiteral("选择后会改写下方勾选"));
        widgets.accessMaskEditor = new ks::ui::FlagMaskEditor(owner);
        configureAccessMaskEditor(widgets.accessMaskEditor);
        form->addField(QStringLiteral("拦截的权限"), widgets.accessMaskEditor, QStringLiteral("命中时从句柄中去掉这些权限"));

        // 4) 线程句柄与规则名：线程默认一并保护，规则名可留空。
        widgets.threadsCheck = new QCheckBox(
            kernelText("kernel.callback.intercept.process_protect.protect_threads", QStringLiteral("含线程句柄")), owner);
        widgets.threadsCheck->setChecked(true);
        form->addWideField(widgets.threadsCheck, QStringLiteral("同时削减该进程线程句柄的对应权限"));
        widgets.ruleNameEdit = new QLineEdit(owner);
        widgets.ruleNameEdit->setPlaceholderText(
            kernelText("kernel.callback.intercept.process_protect.rule_name_placeholder", QStringLiteral("规则名（可选）")));
        if (hooks.styleLineEdit)
        {
            hooks.styleLineEdit(widgets.ruleNameEdit);
        }
        form->addField(QStringLiteral("规则名"), widgets.ruleNameEdit);

        // 5) 分区内动作：添加规则只改规则表草稿，不下发驱动。
        widgets.addRuleButton = createPageButton(
            owner,
            kernelText("kernel.callback.intercept.process_protect.add_rule", QStringLiteral("添加规则")),
            kernelText("kernel.callback.intercept.process_protect.ux.add_rule_tip",
                QStringLiteral("按当前参数在规则表末尾添加一条规则")),
            ks::ui::FlatButtonTone::Neutral);
        widgets.ruleGroup->layout()->addWidget(widgets.addRuleButton);
        widgets.ruleGroup->layout()->setAlignment(widgets.addRuleButton, Qt::AlignLeft);

        // 6) 预设与位编辑器双向同步：选预设改写勾选，勾选不属于任何预设时显示“自定义”。
        const auto syncing = std::make_shared<bool>(false);
        ks::ui::EnumValueCombo* const presetCombo = widgets.presetCombo;
        ks::ui::FlagMaskEditor* const accessMaskEditor = widgets.accessMaskEditor;
        QObject::connect(presetCombo, &ks::ui::EnumValueCombo::valueChanged, accessMaskEditor,
            [syncing, accessMaskEditor](const qint64 presetValue)
            {
                // “自定义”项与同步回写期间不改动勾选。
                if (*syncing || presetValue < 0)
                {
                    return;
                }
                *syncing = true;
                accessMaskEditor->setValue(static_cast<quint64>(presetValue));
                *syncing = false;
            });
        QObject::connect(accessMaskEditor, &ks::ui::FlagMaskEditor::valueChanged, presetCombo,
            [syncing, presetCombo](const quint64 maskValue)
            {
                // 勾选恰好等于某个预设时选中它，否则选中“自定义”。
                if (*syncing)
                {
                    return;
                }
                *syncing = true;
                if (!presetCombo->setValue(static_cast<qint64>(maskValue)))
                {
                    presetCombo->setValue(kCustomAccessPresetValue);
                }
                *syncing = false;
            });
    }

    // buildKernelSection：创建“内核 PP 层”分区（添加规则或套用到选中规则时使用）。
    // 输入：owner 父控件；hooks 档位文字回调；widgets 输出句柄。输出：无。
    void buildKernelSection(
        QWidget* const owner,
        const ksword::callback_intercept::ProcessProtectParameterHooks& hooks,
        ksword::callback_intercept::ProcessProtectParameterWidgets& widgets)
    {
        // 1) 分区本体：与句柄削权分开，决定是否让 Windows 内核自己执行保护。
        ks::ui::ParameterForm* form = nullptr;
        widgets.kernelGroup = createParameterSection(
            owner,
            kernelText("kernel.callback.intercept.process_protect.ux.section_kernel", QStringLiteral("内核 PP 层")),
            QStringLiteral("让 Windows 内核强制保护目标，绕过本驱动也生效"),
            &form);

        // 2) 保护档位：说明行跟随当前档位。
        widgets.kernelCombo = new ks::ui::EnumValueCombo(owner);
        configureKernelProtectionCombo(widgets.kernelCombo, hooks);
        form->addField(QStringLiteral("内核保护档位"), widgets.kernelCombo);

        // 3) 守护选项：只在选择了 PP/PPL 档位时显示，沿用原默认勾选。
        widgets.applyOnCreateCheck = new QCheckBox(
            kernelText("kernel.callback.intercept.process_protect.guard.on_create", QStringLiteral("创建即用")), owner);
        widgets.applyOnCreateCheck->setChecked(true);
        widgets.applyOnCreateCheck->setToolTip(
            kernelText("kernel.callback.intercept.process_protect.guard.on_create_tip",
                QStringLiteral("目标进程重启后，在它开始执行之前重新打上保护。")));
        widgets.applyOnCreateRow = form->addWideField(
            widgets.applyOnCreateCheck, QStringLiteral("进程重启后在开始执行前重新保护"));
        widgets.selfHealRuleCheck = new QCheckBox(
            kernelText("kernel.callback.intercept.process_protect.guard.self_heal", QStringLiteral("自愈")), owner);
        widgets.selfHealRuleCheck->setChecked(true);
        widgets.selfHealRuleRow = form->addWideField(
            widgets.selfHealRuleCheck, QStringLiteral("保护被改回时自动恢复，需开启自愈巡检"));
        widgets.clearDebugPortCheck = new QCheckBox(
            kernelText("kernel.callback.intercept.process_protect.guard.clear_debug_port", QStringLiteral("清调试端口")), owner);
        widgets.clearDebugPortCheck->setToolTip(
            kernelText("kernel.callback.intercept.process_protect.guard.clear_debug_port_tip",
                QStringLiteral("清空 EPROCESS.DebugPort，让已附加的用户态调试器失去调试对象。")));
        widgets.clearDebugPortRow = form->addWideField(
            widgets.clearDebugPortCheck, QStringLiteral("已附加的调试器会失去调试对象"));

        // 4) 分区内动作：把档位与守护选项写入规则表当前选中行。
        widgets.applyKernelButton = createPageButton(
            owner,
            kernelText("kernel.callback.intercept.process_protect.apply_kernel", QStringLiteral("套用内核档位到选中")),
            kernelText("kernel.callback.intercept.process_protect.ux.apply_kernel_tip",
                QStringLiteral("把内核档位和守护选项写入选中规则")),
            ks::ui::FlatButtonTone::Neutral);
        widgets.kernelGroup->layout()->addWidget(widgets.applyKernelButton);
        widgets.kernelGroup->layout()->setAlignment(widgets.applyKernelButton, Qt::AlignLeft);
    }

    // buildTrustedSection：创建“信任白名单”分区。
    // 输入：owner 父控件；hooks 样式回调；widgets 输出句柄。输出：无。
    void buildTrustedSection(
        QWidget* const owner,
        const ksword::callback_intercept::ProcessProtectParameterHooks& hooks,
        ksword::callback_intercept::ProcessProtectParameterWidgets& widgets)
    {
        // 1) 分区本体：信任项优先于保护规则。
        ks::ui::ParameterForm* form = nullptr;
        widgets.trustedGroup = createParameterSection(
            owner,
            kernelText("kernel.callback.intercept.process_protect.ux.section_trusted", QStringLiteral("信任白名单")),
            QStringLiteral("这些发起方打开受保护进程时保留全部权限"),
            &form);

        // 2) 匹配方式、发起方与进程选择器：与保护目标使用同一组匹配方式；
        //    选择器的处理与保护目标一致：填入 PID 并把匹配方式切到 PID。
        widgets.trustedKindCombo = new ks::ui::EnumValueCombo(owner);
        addTargetKindOptions(widgets.trustedKindCombo);
        form->addField(QStringLiteral("匹配方式"), widgets.trustedKindCombo);
        widgets.trustedTargetEdit = new QLineEdit(owner);
        widgets.trustedTargetEdit->setPlaceholderText(
            kernelText("kernel.callback.intercept.process_protect.trusted_placeholder",
                QStringLiteral("信任的发起方：映像名 / PID / 完整路径")));
        if (hooks.styleLineEdit)
        {
            hooks.styleLineEdit(widgets.trustedTargetEdit);
        }
        form->addField(QStringLiteral("发起方"), widgets.trustedTargetEdit, QStringLiteral("按所选匹配方式填写映像名、PID 或路径"));
        addProcessPickerField(
            owner,
            hooks,
            form,
            kernelText("kernel.callback.intercept.process_protect.trusted_picker_placeholder", QStringLiteral("选择进程或输入 PID")),
            kernelText("kernel.callback.intercept.process_protect.trusted_picker_fill_tooltip",
                QStringLiteral("按当前匹配方式填入选中进程的 PID、名称或路径")),
            &widgets.trustedSelector,
            &widgets.trustedFillButton);

        // 3) 分区内动作：添加到信任表草稿，不下发驱动。
        widgets.trustedAddButton = createPageButton(
            owner,
            kernelText("kernel.callback.intercept.process_protect.trusted_add", QStringLiteral("添加信任")),
            kernelText("kernel.callback.intercept.process_protect.ux.trusted_add_tip",
                QStringLiteral("把发起方加入信任白名单")),
            ks::ui::FlatButtonTone::Neutral);
        widgets.trustedGroup->layout()->addWidget(widgets.trustedAddButton);
        widgets.trustedGroup->layout()->setAlignment(widgets.trustedAddButton, Qt::AlignLeft);
    }

    // buildActionButtons：在固定动作栏创建“应用/刷新/清空”三个页面级动作。
    // 输入：workspace 参数工作区；owner 父控件；widgets 输出句柄。输出：无。
    void buildActionButtons(
        ks::ui::ParameterWorkspace* const workspace,
        QWidget* const owner,
        ksword::callback_intercept::ProcessProtectParameterWidgets& widgets)
    {
        // 1) 主动作：一次性下发开关、规则与信任项。
        widgets.applyButton = createPageButton(
            owner,
            kernelText("kernel.callback.intercept.process_protect.apply", QStringLiteral("应用到驱动")),
            kernelText("kernel.callback.intercept.process_protect.ux.apply_tip",
                QStringLiteral("把开关、规则和信任项一次下发到驱动")),
            ks::ui::FlatButtonTone::Accent);
        // 逐页引导目标：进程保护应用到驱动按钮。
        widgets.applyButton->setProperty("ks_tour_target", QStringLiteral("ks_callback_intercept_protect_apply"));

        // 2) 刷新：只读取驱动当前配置与计数。
        widgets.refreshButton = createPageButton(
            owner,
            kernelText("kernel.callback.intercept.process_protect.refresh", QStringLiteral("从驱动刷新")),
            kernelText("kernel.callback.intercept.process_protect.ux.refresh_tip",
                QStringLiteral("从驱动重新读取配置和计数")),
            ks::ui::FlatButtonTone::Neutral);

        // 3) 清空：清空全部规则并关闭保护，立即生效；与刷新同为普通动作。
        widgets.clearButton = createPageButton(
            owner,
            kernelText("kernel.callback.intercept.process_protect.clear_apply", QStringLiteral("清空并应用")),
            kernelText("kernel.callback.intercept.process_protect.ux.clear_tip",
                QStringLiteral("清空全部规则和信任项，关闭保护并立即下发")),
            ks::ui::FlatButtonTone::Neutral);

        // 4) 动作栏横向排列，右侧留白。
        workspace->actions()->addWidget(widgets.applyButton);
        workspace->actions()->addWidget(widgets.refreshButton);
        workspace->actions()->addWidget(widgets.clearButton);
        workspace->actions()->addStretch(1);
    }
}

namespace ksword::callback_intercept
{
    ProcessProtectParameterWidgets BuildProcessProtectParameters(
        ks::ui::ParameterWorkspace* const workspace,
        QWidget* const owner,
        const ProcessProtectParameterHooks& hooks)
    {
        ProcessProtectParameterWidgets widgets;
        if (workspace == nullptr || owner == nullptr)
        {
            return widgets;
        }

        // 1) 页面说明：保留原说明文字，颜色交给共享次级文字。
        widgets.hintLabel = new QLabel(
            kernelText("kernel.callback.intercept.process_protect.hint",
                QStringLiteral("命中保护规则的进程/线程句柄会在对象管理器前置回调里被削权：OpenProcess 仍然成功，但拿到的句柄不再带有被禁用的权限位。目标进程打开自己始终放行；信任项优先于保护规则。")),
            owner);
        widgets.hintLabel->setWordWrap(true);
        ks::ui::StyleParameterSecondaryText(widgets.hintLabel);
        workspace->parameters()->addWidget(widgets.hintLabel);

        // 2) 四个分区按阅读顺序加入：开关 → 目标 → 内核 PP 层 → 信任。
        buildSwitchSection(owner, widgets);
        workspace->parameters()->addWidget(widgets.switchGroup);
        buildRuleSection(owner, hooks, widgets);
        workspace->parameters()->addWidget(widgets.ruleGroup);
        buildKernelSection(owner, hooks, widgets);
        workspace->parameters()->addWidget(widgets.kernelGroup);
        buildTrustedSection(owner, hooks, widgets);
        workspace->parameters()->addWidget(widgets.trustedGroup);

        // 3) 固定动作栏：页面级动作不随参数滚动。
        buildActionButtons(workspace, owner, widgets);

        // 4) 字段显隐联动：开关与档位变化时刷新，用户亲手开启内核 PP 层时滚动到该分区。
        const ProcessProtectParameterWidgets snapshot = widgets;
        const auto refresh = [snapshot]()
        {
            RefreshProcessProtectApplicability(snapshot);
        };
        QObject::connect(widgets.selfHealCheck, &QCheckBox::toggled, widgets.switchGroup, refresh);
        QObject::connect(widgets.kernelCheck, &QCheckBox::toggled, widgets.switchGroup, refresh);
        QObject::connect(widgets.kernelCombo, &ks::ui::EnumValueCombo::valueChanged, widgets.kernelGroup, refresh);
        const QPointer<ks::ui::ParameterWorkspace> workspaceGuard(workspace);
        QGroupBox* const kernelGroup = widgets.kernelGroup;
        QObject::connect(widgets.kernelCheck, &QCheckBox::clicked, kernelGroup,
            [workspaceGuard, kernelGroup](const bool checked)
            {
                // 分区刚显示时几何尚未更新，排到下一轮事件循环再滚动。
                if (!checked)
                {
                    return;
                }
                QTimer::singleShot(0, kernelGroup, [workspaceGuard, kernelGroup]()
                {
                    if (workspaceGuard != nullptr)
                    {
                        workspaceGuard->revealParameter(kernelGroup);
                    }
                });
            });
        return widgets;
    }

    void FinishProcessProtectParameters(
        ks::ui::ParameterWorkspace* const workspace,
        const ProcessProtectParameterWidgets& widgets)
    {
        if (workspace == nullptr || widgets.switchGroup == nullptr)
        {
            return;
        }

        // 1) 宽屏按比例分配参数区；窄屏仍按原阅读顺序单列。
        workspace->useWideParameterLayout(kWideParameterPercent);

        // 2) 两列：开关与信任在左，规则草稿与它的内核档位在右。
        ks::ui::ArrangeParameterColumns(
            workspace->parameters(),
            { widgets.switchGroup, widgets.trustedGroup },
            { widgets.ruleGroup, widgets.kernelGroup },
            kMinimumParameterColumnWidth);

        // 3) 按默认开关隐藏当前不适用的字段。
        RefreshProcessProtectApplicability(widgets);
    }

    void RefreshProcessProtectApplicability(const ProcessProtectParameterWidgets& widgets)
    {
        // 1) 巡检间隔只在开启自愈巡检时有意义。
        const bool selfHealScanOn = widgets.selfHealCheck != nullptr && widgets.selfHealCheck->isChecked();
        if (widgets.scanIntervalRow != nullptr)
        {
            widgets.scanIntervalRow->setVisible(selfHealScanOn);
        }

        // 2) 内核 PP 层分区只在开启“启用内核 PP 层”时显示。
        const bool kernelLayerOn = widgets.kernelCheck != nullptr && widgets.kernelCheck->isChecked();
        if (widgets.kernelGroup != nullptr)
        {
            widgets.kernelGroup->setVisible(kernelLayerOn);
        }

        // 3) 守护选项只在选择了 PP/PPL 档位时生效，“不施加”时隐藏。
        bool protectionValid = false;
        const qint64 protectionValue = widgets.kernelCombo != nullptr
            ? widgets.kernelCombo->value(&protectionValid)
            : 0;
        const bool guardsApply = kernelLayerOn && protectionValid && protectionValue != 0;
        for (ks::ui::ParameterFieldRow* const row :
            { widgets.applyOnCreateRow, widgets.selfHealRuleRow, widgets.clearDebugPortRow })
        {
            if (row != nullptr)
            {
                row->setVisible(guardsApply);
            }
        }
    }
}
