#include "IrpBuilderPage.h"

// ============================================================
// IrpBuilderPage.Mode.cpp
// 作用：IRP 构造页随选择变化的逻辑。
// - 请求类型切换：替换子操作选项、填常用默认值、解除预设、决定“打开方式”是否展开；
// - 预设：先切请求类型，再写基线，最后写预设字段，保证与原页面预设逐项一致；
// - 显隐：所有随请求变化的字段都经 IrpBuilderCatalog::fieldApplies 判定，提交读取同一张表；
// - 确认项：只在需要时显示，不再需要时同时取消勾选，避免隐藏的勾选被带进下一次请求；
// - 摘要：两个折叠分区收起时显示当前取值的简短描述。
// ============================================================

#include "IrpBuilderFormat.h"

#include "../ArkDriverClient/ArkDriverClient.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/FlagMaskEditor.h"
#include "../UI/NumericValueEdit.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"

#include <QCheckBox>
#include <QGroupBox>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QSpinBox>
#include <QStringList>

namespace
{
    // kSummaryFlagLimit：折叠摘要里最多列出的权限/共享名称个数，超出部分以省略号表示。
    constexpr int kSummaryFlagLimit = 3;

    // kParameterSectionFields：属于“请求参数”分区的字段；全部不适用时显示“此请求没有额外参数”。
    const ks::file::irp::IrpField kParameterSectionFields[] = {
        ks::file::irp::IrpField::QueryFileClass,
        ks::file::irp::IrpField::SetFileClass,
        ks::file::irp::IrpField::QueryFsClass,
        ks::file::irp::IrpField::SetFsClass,
        ks::file::irp::IrpField::DirectoryClass,
        ks::file::irp::IrpField::CompletionFilter,
        ks::file::irp::IrpField::PowerState,
        ks::file::irp::IrpField::ControlCode,
        ks::file::irp::IrpField::SecurityInformation,
        ks::file::irp::IrpField::ByteOffset,
        ks::file::irp::IrpField::LockLength,
        ks::file::irp::IrpField::Pattern,
        ks::file::irp::IrpField::RestartScan,
        ks::file::irp::IrpField::SingleEntry,
        ks::file::irp::IrpField::WatchTree,
        ks::file::irp::IrpField::OutputBytes
    };

    // flagSummary：把位标志值概括为“名称 / 名称 …”，名称按当前语言显示。
    // 输入：flags 选项表；value 当前值。输出：没有任何已登记位匹配时返回十六进制原值。
    QString flagSummary(const QList<ks::ui::FlagMaskOption>& flags, const quint64 value)
    {
        // 1) 依登记顺序收集完整匹配的选项名称。
        QStringList names;
        int matched = 0;
        for (const ks::ui::FlagMaskOption& option : flags)
        {
            if (option.mask == 0 || (value & option.mask) != option.mask)
            {
                continue;
            }
            ++matched;
            if (names.size() < kSummaryFlagLimit)
            {
                names.append(ks::i18n::sourceText(option.label));
            }
        }

        // 2) 没有匹配时直接给原值；超过上限时用省略号提示还有更多。
        if (names.isEmpty())
        {
            return ks::ui::NumericValueEdit::formatValue(value, 16, 8);
        }
        QString text = names.join(QStringLiteral(" / "));
        if (matched > kSummaryFlagLimit)
        {
            text += QStringLiteral(" …");
        }
        return text;
    }

    // clearOrSetNumber：0 时清空（显示进制占位提示，留空等于 0），非 0 时写入数值。
    void clearOrSetNumber(ks::ui::NumericValueEdit* edit, const quint64 value)
    {
        if (edit == nullptr)
        {
            return;
        }
        if (value == 0)
        {
            edit->clear();
            return;
        }
        edit->setValue(value);
    }
}

namespace ks::file
{
    int IrpBuilderPage::currentMajor() const
    {
        if (m_majorCombo == nullptr)
        {
            return irp::kMajorCreate;
        }
        bool ok = false;
        const qint64 major = m_majorCombo->value(&ok);
        return ok ? static_cast<int>(major) : irp::kMajorCreate;
    }

    quint32 IrpBuilderPage::currentCreateOptions() const
    {
        return m_optionsEditor != nullptr ? static_cast<quint32>(m_optionsEditor->value()) : 0u;
    }

    irp::IrpFieldContext IrpBuilderPage::currentContext() const
    {
        irp::IrpFieldContext context;
        context.major = currentMajor();

        // 1) 子操作只对定义了 IRP_MN_* 的请求有意义；不适用时按 0 参与判定，不合法时按 -1。
        irp::IrpFieldContext majorOnly;
        majorOnly.major = context.major;
        if (m_minorCombo != nullptr && irp::fieldApplies(irp::IrpField::MinorFunction, majorOnly))
        {
            bool minorOk = false;
            const qint64 minor = m_minorCombo->value(&minorOk);
            context.minor = minorOk ? minor : -1;
        }

        // 2) 处理方式不合法时按 -1，使“新建属性”显示；确认项另行按不合法处理。
        if (m_dispositionCombo != nullptr)
        {
            bool dispositionOk = false;
            const qint64 disposition = m_dispositionCombo->value(&dispositionOk);
            context.disposition = dispositionOk ? disposition : -1;
        }
        return context;
    }

    void IrpBuilderPage::handleMajorChanged(const int major)
    {
        // 1) 只有请求类型真的变化时才替换子操作选项与填默认值。
        const bool changed = (major != m_lastMajor);
        m_lastMajor = major;
        if (changed)
        {
            rebuildMinorOptions(major);
        }

        // 2) 用户手动切换：填常用默认值、预设恢复为“自定义”、打开类请求展开“打开方式”。
        if (!m_applyingPreset)
        {
            if (changed)
            {
                applyMajorDefaults(major);
            }
            resetPresetToCustom();
            ks::ui::SetFoldParameterSectionExpanded(m_openGroup, irp::majorIsCreateLike(major));
        }

        // 3) 统一刷新显隐、确认项与摘要。
        refreshApplicability();
    }

    void IrpBuilderPage::rebuildMinorOptions(const int major)
    {
        if (m_minorCombo == nullptr)
        {
            return;
        }
        // 各请求的子操作含义不同，切换后直接选该请求的默认子操作，不沿用上一个请求的数值。
        m_minorCombo->setOptions(irp::minorOptions(major));
        m_minorCombo->setValue(irp::defaultMinor(major));
    }

    void IrpBuilderPage::applyMajorDefaults(const int major)
    {
        // 1) 输出缓冲为 0 或留空时填入该请求的常用大小（读取长度为 0 没有意义）。
        const quint32 defaultOutput = irp::defaultOutputBytes(major);
        if (defaultOutput > 0u && m_outputBytesEdit != nullptr)
        {
            bool outputOk = false;
            const quint64 currentOutput = m_outputBytesEdit->value(&outputOk);
            if (!m_outputBytesEdit->hasInput() || (outputOk && currentOutput == 0u))
            {
                m_outputBytesEdit->setValue(defaultOutput);
            }
        }

        // 2) 目录请求要求按目录打开（原页面自动勾选 FILE_DIRECTORY_FILE），
        //    同时去掉互斥的“必须是文件”，否则打开阶段会返回参数错误。
        if (major == irp::kMajorDirectoryControl && m_optionsEditor != nullptr)
        {
            quint64 options = m_optionsEditor->value();
            options |= irp::kCreateOptionDirectoryFile;
            options &= ~static_cast<quint64>(irp::kCreateOptionNonDirectoryFile);
            m_optionsEditor->setValue(options);
        }
    }

    void IrpBuilderPage::resetPresetToCustom()
    {
        if (m_presetCombo == nullptr)
        {
            return;
        }
        bool presetOk = false;
        const qint64 presetId = m_presetCombo->value(&presetOk);
        if (presetOk && presetId == irp::IrpPresetCustom)
        {
            return;
        }
        // 程序恢复“自定义”时不触发预设填充；不屏蔽信号，说明行仍随选项更新。
        m_syncingPreset = true;
        m_presetCombo->setValue(irp::IrpPresetCustom);
        m_syncingPreset = false;
    }

    void IrpBuilderPage::applyPreset(const int presetId)
    {
        // “自定义”只解除预设标记，不清空用户当前正在编辑的参数。
        const irp::IrpPreset* preset = irp::findPreset(presetId);
        if (preset == nullptr || preset->id == irp::IrpPresetCustom)
        {
            return;
        }
        m_applyingPreset = true;

        // 1) 先切请求类型：替换子操作选项（预设期间不填请求默认值、不解除预设）。
        m_majorCombo->setValue(preset->major);

        // 2) 打开阶段基线与预设值：权限、共享、处理方式、选项位、新建属性。
        m_minorCombo->setValue(preset->minor);
        m_accessEditor->setValue(preset->desiredAccess);
        m_shareEditor->setValue(0x00000007u);
        m_dispositionCombo->setValue(preset->disposition);
        m_optionsEditor->setValue(preset->createOptions);
        m_attributesEditor->setValue(0x00000080u);
        m_createOnlyCheck->setChecked(false);

        // 3) 信息类别：各下拉框回到默认值，再把预设的类别写入当前请求对应的那一个。
        m_queryFileClassCombo->setValue(irp::kDefaultQueryFileClass);
        m_setFileClassCombo->setValue(irp::kDefaultSetFileClass);
        m_queryFsClassCombo->setValue(irp::kDefaultQueryFsClass);
        m_setFsClassCombo->setValue(irp::kDefaultSetFsClass);
        m_directoryClassCombo->setValue(irp::kDefaultDirectoryClass);
        m_completionFilterEditor->setValue(irp::kDefaultCompletionFilter);
        m_powerStateCombo->setValue(irp::kDefaultPowerState);
        if (preset->informationClass >= 0)
        {
            switch (preset->major)
            {
            case irp::kMajorQueryInformation:
                m_queryFileClassCombo->setValue(preset->informationClass);
                break;
            case irp::kMajorSetInformation:
                m_setFileClassCombo->setValue(preset->informationClass);
                break;
            case irp::kMajorQueryVolume:
                m_queryFsClassCombo->setValue(preset->informationClass);
                break;
            case irp::kMajorSetVolume:
                m_setFsClassCombo->setValue(preset->informationClass);
                break;
            case irp::kMajorDirectoryControl:
                m_directoryClassCombo->setValue(preset->informationClass);
                break;
            default:
                break;
            }
        }

        // 4) 其余请求参数：控制码、安全信息、偏移、长度、键值、输出缓冲、目录筛选与标志。
        clearOrSetNumber(m_controlCodeEdit, 0);
        m_securityEditor->setValue(preset->securityInformation);
        clearOrSetNumber(m_byteOffsetEdit, 0);
        clearOrSetNumber(m_lockLengthEdit, 0);
        clearOrSetNumber(m_lockKeyEdit, 0);
        clearOrSetNumber(m_outputBytesEdit, preset->outputBytes);
        m_patternEdit->setText(preset->pattern);
        m_restartScanCheck->setChecked(preset->restartScan);
        m_singleEntryCheck->setChecked(false);
        m_watchTreeCheck->setChecked(false);
        m_inputHexEdit->setPlainText(preset->inputHex);

        // 5) 超时、栈层与确认项：预设一律从栈顶进入，确认项必须由用户亲自勾选。
        m_timeoutSpin->setValue(irp::kDefaultTimeoutMs);
        m_layerCombo->setValue(static_cast<qint64>(KSWORD_ARK_FILE_IRP_LAYER_RELATED));
        m_confirmCheck->setChecked(false);
        m_allowDangerousCheck->setChecked(false);
        m_applyingPreset = false;

        // 6) 打开类预设展开“打开方式”，其余折叠；最后统一刷新显隐与摘要。
        ks::ui::SetFoldParameterSectionExpanded(m_openGroup, irp::majorIsCreateLike(preset->major));
        refreshApplicability();
        refreshAdvancedSummary();
    }

    void IrpBuilderPage::refreshApplicability()
    {
        if (!m_constructed)
        {
            return;
        }
        const irp::IrpFieldContext context = currentContext();

        // 1) 逐行按适用性表显示或隐藏（隐藏不占位，提交时也不读取）。
        for (const auto& entry : m_applicableRows)
        {
            entry.second->setVisible(irp::fieldApplies(entry.first, context));
        }

        // 2) “请求参数”没有任何适用字段时显示说明行；不发送数据的请求整块隐藏“输入数据”。
        bool anyParameter = false;
        for (const irp::IrpField field : kParameterSectionFields)
        {
            anyParameter = anyParameter || irp::fieldApplies(field, context);
        }
        if (m_noParameterNote != nullptr)
        {
            m_noParameterNote->setVisible(!anyParameter);
        }
        if (m_inputGroup != nullptr)
        {
            m_inputGroup->setVisible(irp::fieldApplies(irp::IrpField::InputData, context));
        }

        // 3) 依赖显隐结果的文字与确认项。
        refreshOutputLabel();
        refreshControlCodeDecode();
        refreshInputByteCount();
        refreshConfirmationControls();
        refreshOpenSummary();
    }

    void IrpBuilderPage::refreshConfirmationControls()
    {
        if (m_confirmCheck == nullptr || m_allowDangerousCheck == nullptr || m_dispositionCombo == nullptr)
        {
            return;
        }
        const int major = currentMajor();

        // 1) 处理方式不合法时按“可能修改磁盘”处理，确认项保持可见。
        bool dispositionOk = false;
        const qint64 disposition = m_dispositionCombo->value(&dispositionOk);
        const bool confirmationRequired = !dispositionOk ||
            irp::requiresConfirmation(major, disposition, currentCreateOptions());
        const bool dangerous = irp::majorIsDangerous(major);

        // 2) 不再需要时先取消勾选再隐藏，隐藏的勾选不会被带进下一次请求。
        if (!confirmationRequired && m_confirmCheck->isChecked())
        {
            m_confirmCheck->setChecked(false);
        }
        m_confirmCheck->setVisible(confirmationRequired);
        if (!dangerous && m_allowDangerousCheck->isChecked())
        {
            m_allowDangerousCheck->setChecked(false);
        }
        m_allowDangerousCheck->setVisible(dangerous);
    }

    void IrpBuilderPage::refreshOpenSummary()
    {
        if (!m_constructed || m_openGroup == nullptr)
        {
            return;
        }
        QStringList parts;

        // 1) 处理方式：已知取值用简短名称，原始数值直接显示数字。
        bool dispositionOk = false;
        const qint64 disposition = m_dispositionCombo->value(&dispositionOk);
        const QString dispositionName = dispositionOk ? irp::dispositionShortName(disposition) : QString();
        if (!dispositionName.isEmpty())
        {
            parts.append(ks::i18n::sourceText(dispositionName));
        }
        else
        {
            parts.append(ks::i18n::sourceText(QStringLiteral("处理方式 %1"))
                .arg(dispositionOk ? QString::number(disposition) : QStringLiteral("?")));
        }

        // 2) 权限：全不勾选时为驱动默认值。
        const quint64 access = m_accessEditor->value();
        if (access == 0)
        {
            parts.append(ks::i18n::sourceText(QStringLiteral("默认权限")));
        }
        else
        {
            parts.append(ks::i18n::sourceText(QStringLiteral("权限：%1"))
                .arg(flagSummary(irp::desiredAccessFlags(), access)));
        }

        // 3) 共享：全不勾选与全部勾选效果相同。
        const quint64 share = m_shareEditor->value();
        if (share == 0 || share == 0x7)
        {
            parts.append(ks::i18n::sourceText(QStringLiteral("全部共享")));
        }
        else
        {
            parts.append(ks::i18n::sourceText(QStringLiteral("共享：%1"))
                .arg(flagSummary(irp::shareAccessFlags(), share)));
        }

        // 4) 只执行打开阶段时追加提示。
        const irp::IrpFieldContext context = currentContext();
        if (irp::fieldApplies(irp::IrpField::CreateOnly, context) && m_createOnlyCheck->isChecked())
        {
            parts.append(ks::i18n::sourceText(QStringLiteral("只执行 CREATE")));
        }
        ks::ui::SetFoldParameterSectionSummary(m_openGroup, parts.join(QStringLiteral(" · ")));
    }

    void IrpBuilderPage::refreshAdvancedSummary()
    {
        if (!m_constructed || m_advancedGroup == nullptr || m_timeoutSpin == nullptr)
        {
            return;
        }
        ks::ui::SetFoldParameterSectionSummary(m_advancedGroup,
            ks::i18n::sourceText(QStringLiteral("超时 %1 ms")).arg(m_timeoutSpin->value()));
    }

    void IrpBuilderPage::refreshControlCodeDecode()
    {
        if (m_controlCodeRow == nullptr || m_controlCodeEdit == nullptr)
        {
            return;
        }
        // 已填写且合法时显示 CTL_CODE 拆解；留空或不合法时显示进制规则（不合法时共享控件
        // 会在同一位置先显示校验说明）。
        bool codeOk = false;
        const quint64 controlCode = m_controlCodeEdit->value(&codeOk);
        if (!codeOk || !m_controlCodeEdit->hasInput())
        {
            m_controlCodeRow->setHelpText(QStringLiteral("设备或文件系统控制码，按十六进制输入，0x 可省略"));
            return;
        }
        m_controlCodeRow->setHelpText(irp::controlCodeSummaryText(static_cast<quint32>(controlCode)));
    }

    void IrpBuilderPage::refreshOutputLabel()
    {
        if (m_outputRow == nullptr)
        {
            return;
        }
        // 读取请求的输出缓冲就是读取长度；其它请求是接收返回数据的缓冲。说明行同时写明进制规则。
        if (currentMajor() == irp::kMajorRead)
        {
            m_outputRow->setLabelText(QStringLiteral("读取长度"));
            m_outputRow->setHelpText(QStringLiteral("要读取的字节数，十进制，0x 开头按十六进制，最大 256 KiB"));
            return;
        }
        m_outputRow->setLabelText(QStringLiteral("输出缓冲大小"));
        m_outputRow->setHelpText(QStringLiteral("接收返回数据的缓冲大小，十进制，0x 开头按十六进制，最大 256 KiB"));
    }

    void IrpBuilderPage::refreshInputByteCount()
    {
        if (m_inputRow == nullptr || m_inputHexEdit == nullptr)
        {
            return;
        }
        // 1) 解析失败：说明行让位给原因。
        std::vector<std::uint8_t> bytes;
        QString errorText;
        if (!irp::parseHexPayload(m_inputHexEdit->toPlainText(), bytes, errorText))
        {
            m_inputRow->setValidationMessage(errorText);
            return;
        }

        // 2) 超出协议上限同样提示；正常时显示已输入字节数。
        if (bytes.size() > KSWORD_ARK_FILE_IRP_MAX_INPUT_BYTES)
        {
            m_inputRow->setValidationMessage(ks::i18n::sourceText(QStringLiteral("输入数据超出上限 %1 字节。"))
                .arg(static_cast<qulonglong>(KSWORD_ARK_FILE_IRP_MAX_INPUT_BYTES)));
            return;
        }
        m_inputRow->setValidationMessage(QString());
        m_inputRow->setHelpText(ks::i18n::sourceText(QStringLiteral("已输入 %1 字节，上限 64 KiB"))
            .arg(static_cast<qulonglong>(bytes.size())));
    }
}
