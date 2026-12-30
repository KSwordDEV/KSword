#include "ApplicationControlRuleDialogs.h"

// ============================================================
// ApplicationControlRuleDialogs.cpp
// 作用：
// 1) 实现“新增 ASR 规则”“新增/编辑 AppLocker 路径规则”两个二级参数对话框；
// 2) 对话框使用 SecondaryPageLayout 的窗口/分区/底栏，正文按用途分区，每个分区用
//    ParameterForm 排字段并给出说明行；
// 3) ASR 规则与操作、AppLocker 操作使用 EnumValueCombo（带风险标记与选项说明）；
// 4) 只负责收集与校验参数，写入脚本、二次确认仍由 ApplicationControlPage 完成。
// ============================================================

#include "../UI/EnumValueCombo.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/SecondaryPageLayout.h"

#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QGroupBox>
#include <QLabel>
#include <QLineEdit>
#include <QList>
#include <QPushButton>
#include <QRegularExpression>
#include <QSet>
#include <QSignalBlocker>
#include <QUuid>
#include <QVBoxLayout>

namespace
{
    // kCustomAsrRuleValue：ASR 规则下拉框中“其他规则（手动输入 GUID）”选项的取值。
    // 已知规则使用 0..N-1 的列表下标，该值不会与任何下标冲突。
    constexpr qint64 kCustomAsrRuleValue = -1;

    // kAllowActionValue / kDenyActionValue：AppLocker 操作下拉框的两个取值，提交时换回 Allow/Deny。
    constexpr qint64 kAllowActionValue = 0;
    constexpr qint64 kDenyActionValue = 1;

    // KnownAsrRule：一条 Microsoft 公开的 ASR 规则。
    struct KnownAsrRule
    {
        QString guid;   // guid：规则 GUID，小写、不带花括号。
        QString label;  // label：规则名称中文源文，显示时按当前语言翻译。
    };

    // knownAsrRules：
    // - 作用：返回 Microsoft “攻击面减少规则参考”中列出的全部规则；
    // - 调用方式：构建 ASR 规则下拉框时调用一次；
    // - 传入：无；
    // - 传出：规则列表，顺序即下拉框顺序（取值为列表下标）。
    QList<KnownAsrRule> knownAsrRules()
    {
        // 名称按“阻止 + 对象”的短语写法，GUID 作为选项说明显示在字段下方。
        return {
            { QStringLiteral("56a863a9-875e-4185-98a7-b882c64b5ce5"), QStringLiteral("阻止滥用有漏洞的已签名驱动") },
            { QStringLiteral("7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c"), QStringLiteral("阻止 Adobe Reader 创建子进程") },
            { QStringLiteral("d4f940ab-401b-4efc-aadc-ad5f3c50688a"), QStringLiteral("阻止所有 Office 应用创建子进程") },
            { QStringLiteral("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2"), QStringLiteral("阻止从 LSASS 窃取凭据") },
            { QStringLiteral("be9ba2d9-53ea-4cdc-84e5-9b1eeee46550"), QStringLiteral("阻止邮件客户端中的可执行内容") },
            { QStringLiteral("01443614-cd74-433a-b99e-2ecdc07bfc25"), QStringLiteral("阻止不满足流行度或信任条件的程序") },
            { QStringLiteral("5beb7efe-fd9a-4556-801d-275e5ffc04cc"), QStringLiteral("阻止可能经过混淆的脚本") },
            { QStringLiteral("d3e037e1-3eb8-44c8-a917-57927947596d"), QStringLiteral("阻止脚本启动下载的可执行内容") },
            { QStringLiteral("3b576869-a4ec-4529-8536-b80a7769e899"), QStringLiteral("阻止 Office 应用创建可执行内容") },
            { QStringLiteral("75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84"), QStringLiteral("阻止 Office 应用向其他进程注入代码") },
            { QStringLiteral("26190899-1602-49e8-8b27-eb1d0a1ce869"), QStringLiteral("阻止 Office 通信应用创建子进程") },
            { QStringLiteral("e6db77e5-3df2-4cf1-b95a-636979351e5b"), QStringLiteral("阻止通过 WMI 事件订阅持久化") },
            { QStringLiteral("d1e49aac-8f56-4280-b9ba-993a6d77406c"), QStringLiteral("阻止 PSExec 和 WMI 命令创建进程") },
            { QStringLiteral("33ddedf1-c6e0-47cb-833e-de6133960387"), QStringLiteral("阻止重启到安全模式") },
            { QStringLiteral("b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4"), QStringLiteral("阻止从 USB 运行不受信任的程序") },
            { QStringLiteral("c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb"), QStringLiteral("阻止使用复制或伪装的系统工具") },
            { QStringLiteral("a8f5898e-1dc8-49a9-9878-85004b8a61e6"), QStringLiteral("阻止在服务器上创建 Webshell") },
            { QStringLiteral("92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b"), QStringLiteral("阻止 Office 宏调用 Win32 API") },
            { QStringLiteral("c1db55ab-c21a-4637-bb3f-a12568109d35"), QStringLiteral("启用高级勒索软件防护") }
        };
    }

    // WellKnownSid：AppLocker 常用的用户或组。
    struct WellKnownSid
    {
        QString sid;    // sid：SID 文本。
        QString label;  // label：显示名称中文源文。
    };

    // wellKnownSids：
    // - 作用：返回 AppLocker 规则常用的内置用户或组；
    // - 调用方式：构建“常用组”下拉框时调用；
    // - 传入：无；
    // - 传出：SID 列表，顺序即下拉框顺序（下拉框第 0 项为“自定义 SID”）。
    QList<WellKnownSid> wellKnownSids()
    {
        return {
            { QStringLiteral("S-1-1-0"), QStringLiteral("所有人（Everyone）") },
            { QStringLiteral("S-1-5-32-545"), QStringLiteral("本地用户组（Users）") },
            { QStringLiteral("S-1-5-32-544"), QStringLiteral("管理员组（Administrators）") },
            { QStringLiteral("S-1-5-11"), QStringLiteral("已验证用户（Authenticated Users）") },
            { QStringLiteral("S-1-5-4"), QStringLiteral("交互式登录用户（Interactive）") }
        };
    }

    // normalizedGuidText：
    // - 作用：把 GUID 文本规范为小写、不带花括号的形式，便于比较与提交；
    // - 传入：text 为任意 GUID 文本（可带花括号、任意大小写）；
    // - 传出：合法时返回规范文本，不合法返回空字符串。
    QString normalizedGuidText(const QString& text)
    {
        const QUuid uuid(text.trimmed());
        if (uuid.isNull())
        {
            return QString();
        }
        return uuid.toString(QUuid::WithoutBraces).toLower();
    }

    // createSection：
    // - 作用：创建一个二级窗口分区（标题 + 说明行 + ParameterForm）；
    // - 调用方式：对话框正文按用途依次调用；
    // - 传入：title 分区标题中文源文；description 分区说明中文源文；parent 父控件；
    //         sectionOut 输出分区控件指针（加入正文布局用）；
    // - 传出：分区内的字段表单。
    ks::ui::ParameterForm* createSection(
        const QString& title,
        const QString& description,
        QWidget* parent,
        QGroupBox** sectionOut)
    {
        // 分区使用二级窗口的细线标题样式，说明行写明该分区的用途。
        auto* section = new QGroupBox(title, parent);
        auto* sectionLayout = new QVBoxLayout(section);
        ks::ui::StyleSecondarySection(section);
        ks::ui::SetParameterSectionDescription(section, description);

        // 字段表单只取自然高度，窄窗口自动改为“标签在上”。
        auto* form = new ks::ui::ParameterForm(section);
        sectionLayout->addWidget(form);
        if (sectionOut != nullptr)
        {
            *sectionOut = section;
        }
        return form;
    }

    // createFooterNote：
    // - 作用：创建对话框正文底部的一行次级说明（权限、写入范围等前提）；
    // - 传入：text 中文源文；parent 父控件；
    // - 传出：说明标签。
    QLabel* createFooterNote(const QString& text, QWidget* parent)
    {
        auto* note = new QLabel(text, parent);
        note->setWordWrap(true);
        note->setTextInteractionFlags(Qt::TextSelectableByMouse);
        ks::ui::StyleParameterSecondaryText(note);
        return note;
    }

    // createButtonBox：
    // - 作用：创建对话框固定底栏（确认 + 取消）并接好 accept/reject；
    // - 传入：dialog 所属对话框；okText 确认按钮文字中文源文；
    // - 传出：按钮栏，调用方加入根布局。
    QDialogButtonBox* createButtonBox(QDialog* dialog, const QString& okText)
    {
        auto* buttonBox = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, dialog);
        buttonBox->button(QDialogButtonBox::Ok)->setText(okText);
        buttonBox->button(QDialogButtonBox::Cancel)->setText(QStringLiteral("取消"));
        ks::ui::StyleSecondaryButtonBox(buttonBox);
        ks::ui::StyleSecondaryFooter(buttonBox);
        QObject::connect(buttonBox, &QDialogButtonBox::accepted, dialog, &QDialog::accept);
        QObject::connect(buttonBox, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
        return buttonBox;
    }

    // createContentHost：
    // - 作用：创建对话框正文容器，分区之间留 24px，区内行距由 ParameterForm 负责；
    // - 传入：parent 父控件；layoutOut 输出正文布局；
    // - 传出：正文容器（随后交给 CreateSecondaryFormScroll 承担窄窗滚动）。
    QWidget* createContentHost(QWidget* parent, QVBoxLayout** layoutOut)
    {
        auto* content = new QWidget(parent);
        auto* contentLayout = new QVBoxLayout(content);
        contentLayout->setContentsMargins(0, 0, 0, 0);
        contentLayout->setSpacing(24);
        if (layoutOut != nullptr)
        {
            *layoutOut = contentLayout;
        }
        return content;
    }
}

namespace ks::misc::application_control
{
    bool ExecAddAsrRuleDialog(QWidget* parent, const QStringList& existingRuleIds, AsrRuleDialogResult* result)
    {
        if (result == nullptr)
        {
            return false;
        }

        // 1) 已存在规则集合：统一规范化，比较时不受大小写和花括号影响。
        QSet<QString> existingIds;
        for (const QString& existingId : existingRuleIds)
        {
            const QString normalized = normalizedGuidText(existingId);
            if (!normalized.isEmpty())
            {
                existingIds.insert(normalized);
            }
        }
        const QList<KnownAsrRule> rules = knownAsrRules();

        // 2) 对话框外壳：二级窗口主题 + 内容布局，正文放入可滚动容器。
        QDialog dialog(parent);
        dialog.setWindowTitle(QStringLiteral("新增 ASR 规则"));
        ks::ui::StyleSecondaryWindow(&dialog);
        dialog.resize(680, 460);
        auto* rootLayout = new QVBoxLayout(&dialog);
        ks::ui::StyleSecondaryContentLayout(rootLayout);
        QVBoxLayout* contentLayout = nullptr;
        QWidget* content = createContentHost(&dialog, &contentLayout);

        // 3) “规则”分区：从已知规则中选择，列表外的新规则切换为手动输入 GUID。
        QGroupBox* ruleSection = nullptr;
        ks::ui::ParameterForm* ruleForm = createSection(
            QStringLiteral("规则"),
            QStringLiteral("选择要加入的攻击面减少规则"),
            content,
            &ruleSection);
        auto* ruleCombo = new ks::ui::EnumValueCombo(ruleForm);
        ruleCombo->setRawInputAllowed(false);
        ruleCombo->setValueDisplayRadix(0);
        for (int index = 0; index < rules.size(); ++index)
        {
            // 选项说明就是规则 GUID，选中后显示在字段下方，便于与文档核对。
            ruleCombo->addOption(index, rules.at(index).label, rules.at(index).guid);
        }
        ruleCombo->addOption(
            kCustomAsrRuleValue,
            QStringLiteral("其他规则（手动输入 GUID）"),
            QStringLiteral("用于列表未收录的新规则"));
        ks::ui::ParameterFieldRow* ruleRow = ruleForm->addField(QStringLiteral("规则"), ruleCombo);

        // 手动 GUID 行只在选择“其他规则”时显示。
        auto* guidEdit = new QLineEdit(ruleForm);
        guidEdit->setPlaceholderText(QStringLiteral("例如 d4f940ab-401b-4efc-aadc-ad5f3c50688a"));
        ks::ui::ParameterFieldRow* guidRow = ruleForm->addField(
            QStringLiteral("ASR 规则 GUID"),
            guidEdit,
            QStringLiteral("从 Microsoft 文档复制规则 GUID"));
        contentLayout->addWidget(ruleSection);

        // 4) “处理方式”分区：命中规则时 Defender 的动作，阻止带风险标记。
        QGroupBox* actionSection = nullptr;
        ks::ui::ParameterForm* actionForm = createSection(
            QStringLiteral("处理方式"),
            QStringLiteral("规则命中时 Defender 采取的动作"),
            content,
            &actionSection);
        auto* actionCombo = new ks::ui::EnumValueCombo(actionForm);
        actionCombo->setRawInputAllowed(false);
        actionCombo->setValueDisplayRadix(10);
        actionCombo->addOption(0, QStringLiteral("禁用"), QStringLiteral("不检查，也不记录"));
        actionCombo->addOption(1, QStringLiteral("阻止"), QStringLiteral("命中即阻止，可能影响正常软件"), true);
        actionCombo->addOption(2, QStringLiteral("审核"), QStringLiteral("只写入事件日志，不阻止"));
        actionCombo->addOption(6, QStringLiteral("警告"), QStringLiteral("提示用户，用户可选择放行"));
        actionForm->addField(QStringLiteral("操作"), actionCombo);
        contentLayout->addWidget(actionSection);

        // 5) 写入范围与权限前提放在正文末尾，底栏只保留确认/取消。
        contentLayout->addWidget(createFooterNote(
            QStringLiteral("保留现有 ASR 规则并追加此项，需要管理员权限。"), content));
        contentLayout->addStretch(1);
        ks::ui::ParameterForm::alignLabelColumns({ ruleForm, actionForm });
        rootLayout->addWidget(ks::ui::CreateSecondaryFormScroll(content, &dialog), 1);
        QDialogButtonBox* buttonBox = createButtonBox(&dialog, QStringLiteral("新增"));
        rootLayout->addWidget(buttonBox);
        QPushButton* okButton = buttonBox->button(QDialogButtonBox::Ok);

        // 6) 状态同步：按当前选择显隐 GUID 行、给出校验说明，并决定“新增”是否可用。
        QString acceptedRuleId; // acceptedRuleId：最近一次同步得到的合法规范 GUID，空表示不可提交。
        const auto refreshState = [&]()
        {
            bool optionValid = false;
            const qint64 selected = ruleCombo->value(&optionValid);
            const bool custom = optionValid && selected == kCustomAsrRuleValue;
            guidRow->setVisible(custom);

            // 候选 GUID：手动模式取输入框，否则取所选已知规则。
            QString candidate;
            if (custom)
            {
                candidate = guidEdit->text().trimmed();
            }
            else if (optionValid && selected >= 0 && selected < rules.size())
            {
                candidate = rules.at(static_cast<int>(selected)).guid;
            }
            const QString normalized = normalizedGuidText(candidate);
            const bool exists = !normalized.isEmpty() && existingIds.contains(normalized);

            // 校验说明：格式错误只在手动模式出现；已存在的规则提示改用编辑。
            const QString existsMessage = QStringLiteral("该规则已存在，请在表格中改用编辑");
            QString guidMessage;
            if (custom && !candidate.isEmpty() && normalized.isEmpty())
            {
                guidMessage = QStringLiteral("GUID 格式无效");
            }
            else if (custom && exists)
            {
                guidMessage = existsMessage;
            }
            guidRow->setValidationMessage(guidMessage);
            ruleRow->setValidationMessage(!custom && exists ? existsMessage : QString());

            // 只有合法且尚未配置的规则才能提交。
            acceptedRuleId = exists ? QString() : normalized;
            if (okButton != nullptr)
            {
                okButton->setEnabled(!acceptedRuleId.isEmpty());
            }
        };
        QObject::connect(ruleCombo, &ks::ui::EnumValueCombo::valueChanged, &dialog, [&refreshState]()
        {
            refreshState();
        });
        QObject::connect(guidEdit, &QLineEdit::textChanged, &dialog, [&refreshState]()
        {
            refreshState();
        });
        refreshState();

        // 7) 模态执行；结束后先断开引用局部 lambda 的连接，避免对话框析构期间回调已销毁的局部对象。
        const int dialogResult = dialog.exec();
        QObject::disconnect(ruleCombo, nullptr, &dialog, nullptr);
        QObject::disconnect(guidEdit, nullptr, &dialog, nullptr);
        // 确认后输出规范 GUID 与操作数值（与旧对话框取值一致）。
        if (dialogResult != QDialog::Accepted || acceptedRuleId.isEmpty())
        {
            return false;
        }
        bool actionValid = false;
        const qint64 actionValue = actionCombo->value(&actionValid);
        if (!actionValid)
        {
            return false;
        }
        result->ruleId = acceptedRuleId;
        result->action = static_cast<int>(actionValue);
        return true;
    }

    bool ExecAppLockerPathRuleDialog(
        QWidget* parent,
        const AppLockerPathRuleFields& initial,
        AppLockerPathRuleFields* result)
    {
        if (result == nullptr)
        {
            return false;
        }

        // 1) 对话框外壳：标题区分新增/编辑，正文放入可滚动容器。
        QDialog dialog(parent);
        dialog.setWindowTitle(initial.isNewRule
            ? QStringLiteral("新增 AppLocker 路径规则")
            : QStringLiteral("编辑 AppLocker 路径规则"));
        ks::ui::StyleSecondaryWindow(&dialog);
        dialog.resize(700, 600);
        auto* rootLayout = new QVBoxLayout(&dialog);
        ks::ui::StyleSecondaryContentLayout(rootLayout);
        QVBoxLayout* contentLayout = nullptr;
        QWidget* content = createContentHost(&dialog, &contentLayout);

        // 2) “规则范围”分区：规则集合（文件类型）与放行方式。
        QGroupBox* scopeSection = nullptr;
        ks::ui::ParameterForm* scopeForm = createSection(
            QStringLiteral("规则范围"),
            QStringLiteral("规则作用的文件类型与放行方式"),
            content,
            &scopeSection);
        auto* collectionCombo = new QComboBox(scopeForm);
        collectionCombo->addItem(QStringLiteral("可执行文件（EXE）"), QStringLiteral("Exe"));
        collectionCombo->addItem(QStringLiteral("动态库（DLL）"), QStringLiteral("Dll"));
        collectionCombo->addItem(QStringLiteral("安装包（MSI）"), QStringLiteral("Msi"));
        collectionCombo->addItem(QStringLiteral("脚本（Script）"), QStringLiteral("Script"));
        for (int index = 0; index < collectionCombo->count(); ++index)
        {
            // 表格里的 EXE/DLL/MSI/Script 与集合类型只差大小写，按类型匹配初始项。
            if (collectionCombo->itemData(index).toString().compare(initial.collectionText, Qt::CaseInsensitive) == 0)
            {
                collectionCombo->setCurrentIndex(index);
                break;
            }
        }
        collectionCombo->setEnabled(initial.isNewRule);
        scopeForm->addField(
            QStringLiteral("规则集合"),
            collectionCombo,
            initial.isNewRule
                ? QStringLiteral("规则作用的文件类型")
                : QStringLiteral("编辑已有规则时不可更改"));

        // 操作：拒绝优先于允许，带风险标记。
        auto* actionCombo = new ks::ui::EnumValueCombo(scopeForm);
        actionCombo->setRawInputAllowed(false);
        actionCombo->setValueDisplayRadix(0);
        actionCombo->addOption(
            kAllowActionValue,
            QStringLiteral("允许（Allow）"),
            QStringLiteral("放行匹配的文件；集合内未放行的文件会被阻止"));
        actionCombo->addOption(
            kDenyActionValue,
            QStringLiteral("拒绝（Deny）"),
            QStringLiteral("阻止匹配的文件，优先于允许规则"),
            true);
        actionCombo->setValue(initial.actionText.compare(QStringLiteral("Deny"), Qt::CaseInsensitive) == 0
            ? kDenyActionValue
            : kAllowActionValue);
        scopeForm->addField(QStringLiteral("操作"), actionCombo);
        contentLayout->addWidget(scopeSection);

        // 3) “适用对象”分区：SID 文本可直接编辑，右侧下拉框填入常用组。
        QGroupBox* targetSection = nullptr;
        ks::ui::ParameterForm* targetForm = createSection(
            QStringLiteral("适用对象"),
            QStringLiteral("规则只对这些用户或组生效"),
            content,
            &targetSection);
        auto* sidEdit = new QLineEdit(initial.sidText, targetForm);
        sidEdit->setPlaceholderText(QStringLiteral("例如 S-1-5-32-545"));
        auto* sidPresetCombo = new QComboBox(targetForm);
        sidPresetCombo->setToolTip(QStringLiteral("选择常用组后自动填入对应 SID"));
        sidPresetCombo->addItem(QStringLiteral("自定义 SID"), QString());
        const QList<WellKnownSid> presets = wellKnownSids();
        for (const WellKnownSid& preset : presets)
        {
            sidPresetCombo->addItem(preset.label, preset.sid);
        }
        QWidget* sidField = ks::ui::ParameterForm::combineFields({ sidEdit, sidPresetCombo }, 0, targetForm);
        ks::ui::ParameterFieldRow* sidRow = targetForm->addField(
            QStringLiteral("用户或组 SID"),
            sidField,
            QStringLiteral("填写 SID，或从右侧选择常用组"));
        contentLayout->addWidget(targetSection);

        // 4) “规则内容”分区：名称、路径条件与说明。
        QGroupBox* contentSection = nullptr;
        ks::ui::ParameterForm* ruleForm = createSection(
            QStringLiteral("规则内容"),
            QStringLiteral("写入后可在规则列表中按名称查看"),
            content,
            &contentSection);
        auto* nameEdit = new QLineEdit(initial.nameText, ruleForm);
        auto* pathEdit = new QLineEdit(initial.pathText, ruleForm);
        auto* descriptionEdit = new QLineEdit(initial.descriptionText, ruleForm);
        pathEdit->setPlaceholderText(QStringLiteral("例如 %WINDIR%\\* 或 C:\\Program Files\\App\\*"));
        ruleForm->addField(QStringLiteral("规则名称"), nameEdit, QStringLiteral("显示在规则列表中的名称"));
        ruleForm->addField(
            QStringLiteral("路径"),
            pathEdit,
            QStringLiteral("可用 * 通配，或 %WINDIR%、%PROGRAMFILES% 等变量"));
        ruleForm->addField(QStringLiteral("说明"), descriptionEdit, QStringLiteral("可选，便于日后识别"));
        contentLayout->addWidget(contentSection);

        // 5) 写入范围与权限前提沿用原说明，底栏只保留确认/取消。
        contentLayout->addWidget(createFooterNote(
            QStringLiteral("新增和编辑仅写入本地 AppLocker 路径规则。规则 ID、XML 转义和策略写回由程序处理，需要管理员权限。"),
            content));
        contentLayout->addStretch(1);
        ks::ui::ParameterForm::alignLabelColumns({ scopeForm, targetForm, ruleForm });
        rootLayout->addWidget(ks::ui::CreateSecondaryFormScroll(content, &dialog), 1);
        QDialogButtonBox* buttonBox = createButtonBox(
            &dialog,
            initial.isNewRule ? QStringLiteral("新增") : QStringLiteral("应用"));
        rootLayout->addWidget(buttonBox);
        QPushButton* okButton = buttonBox->button(QDialogButtonBox::Ok);

        // 6) SID 与常用组双向同步：输入命中常用 SID 时选中对应项，否则回到“自定义 SID”。
        const auto syncPresetFromSid = [sidEdit, sidPresetCombo]()
        {
            const QString sidText = sidEdit->text().trimmed();
            int matchedIndex = 0;
            for (int index = 1; index < sidPresetCombo->count(); ++index)
            {
                if (sidPresetCombo->itemData(index).toString().compare(sidText, Qt::CaseInsensitive) == 0)
                {
                    matchedIndex = index;
                    break;
                }
            }
            const QSignalBlocker blocker(sidPresetCombo);
            sidPresetCombo->setCurrentIndex(matchedIndex);
        };
        QObject::connect(sidPresetCombo, qOverload<int>(&QComboBox::currentIndexChanged), &dialog,
            [sidEdit, sidPresetCombo](const int index)
            {
                // 选择常用组时写入 SID；选回“自定义 SID”不改动已输入内容。
                const QString presetSid = sidPresetCombo->itemData(index).toString();
                if (!presetSid.isEmpty())
                {
                    sidEdit->setText(presetSid);
                }
            });

        // 7) 提交条件：名称、路径、SID 不为空，且 SID 形如 S-1-…；不满足时禁用确认按钮。
        const QRegularExpression sidPattern(
            QStringLiteral("^S-1-\\d+(-\\d+)+$"),
            QRegularExpression::CaseInsensitiveOption);
        const auto refreshState = [&]()
        {
            syncPresetFromSid();
            const QString sidText = sidEdit->text().trimmed();
            const bool sidValid = sidPattern.match(sidText).hasMatch();
            sidRow->setValidationMessage(!sidText.isEmpty() && !sidValid
                ? QStringLiteral("SID 格式应类似 S-1-5-32-545")
                : QString());
            const bool ready = sidValid
                && !nameEdit->text().trimmed().isEmpty()
                && !pathEdit->text().trimmed().isEmpty();
            if (okButton != nullptr)
            {
                okButton->setEnabled(ready);
            }
        };
        for (QLineEdit* edit : { sidEdit, nameEdit, pathEdit })
        {
            QObject::connect(edit, &QLineEdit::textChanged, &dialog, [&refreshState]()
            {
                refreshState();
            });
        }
        refreshState();

        // 8) 模态执行；结束后先断开引用局部 lambda 的连接，避免对话框析构期间回调已销毁的局部对象。
        const int dialogResult = dialog.exec();
        for (QLineEdit* edit : { sidEdit, nameEdit, pathEdit })
        {
            QObject::disconnect(edit, nullptr, &dialog, nullptr);
        }
        QObject::disconnect(sidPresetCombo, nullptr, &dialog, nullptr);
        // 确认后按旧对话框的取值规则输出（说明保留原文，其余去首尾空白）。
        if (dialogResult != QDialog::Accepted)
        {
            return false;
        }
        bool actionValid = false;
        const qint64 actionValue = actionCombo->value(&actionValid);
        AppLockerPathRuleFields output = initial;
        output.collectionType = collectionCombo->currentData().toString();
        output.actionText = actionValid && actionValue == kDenyActionValue
            ? QStringLiteral("Deny")
            : QStringLiteral("Allow");
        output.sidText = sidEdit->text().trimmed();
        output.nameText = nameEdit->text().trimmed();
        output.pathText = pathEdit->text().trimmed();
        output.descriptionText = descriptionEdit->text();
        *result = output;
        return true;
    }
}
