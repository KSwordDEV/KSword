#include "IrpBuilderPage.h"

// ============================================================
// IrpBuilderPage.Submit.cpp
// 作用：IRP 构造页的提交与结果呈现。
// - collectRequest 只读取 IrpBuilderCatalog::fieldApplies 判定为适用的字段，
//   不适用的字段按 0/空发送，界面隐藏的残留值不会进入请求；
// - 写入与 SET_* 不发送输出缓冲大小：R0 的数据段长度取“输入与输出较大者”，
//   原页面给写入自动填 4096 会把短数据补零后整段写入；
// - “按目录打开”“打开链接本身”两位按原复选框的方式通过标志位发送，R0 打开效果不变；
// - 提交在后台线程执行，完成后经投递门回到界面线程；页面已销毁时只结束进度任务。
// ============================================================

#include "IrpBuilderFormat.h"

#include "../ArkDriverClient/ArkDriverClient.h"
#include "../Framework.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncUiDispatcher.h"
#include "../UI/CodeEditorWidget.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/FlagMaskEditor.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/NumericValueEdit.h"
#include "../UI/ParameterWorkspace.h"
#include "IrpFileSystemParser.h"

#include <QCheckBox>
#include <QDateTime>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSpinBox>
#include <QTableWidget>
#include <QTableWidgetItem>

#include <thread>
#include <utility>

namespace ks::file
{
    bool IrpBuilderPage::collectRequest(ksword::ark::FileIrpSubmitRequestParams& params, QString& ntPathOut)
    {
        // 1) 目标路径必填。
        const QString rawPath = m_pathEdit->text().trimmed();
        if (rawPath.isEmpty())
        {
            QMessageBox::warning(this, ks::i18n::sourceText(QStringLiteral("IRP 构造")),
                ks::i18n::sourceText(QStringLiteral("请先填写目标路径。")));
            return false;
        }

        // 2) 适用性与字段读取工具：任何字段不合法都直接中止，不按 0 代替——打错的控制码当成 0 发下去更危险。
        const irp::IrpFieldContext context = currentContext();
        const auto applies = [&context](const irp::IrpField field)
        {
            return irp::fieldApplies(field, context);
        };
        const auto reportInvalid = [this](const QString& labelSource, const QString& messageText)
        {
            QMessageBox::warning(this, ks::i18n::sourceText(QStringLiteral("IRP 构造")),
                ks::i18n::sourceText(QStringLiteral("字段 %1 解析失败：%2"))
                    .arg(ks::i18n::displayText(labelSource), ks::i18n::displayText(messageText)));
        };
        const auto readNumber = [&reportInvalid](ks::ui::NumericValueEdit* edit, const QString& labelSource,
            quint64& valueOut)
        {
            bool ok = false;
            valueOut = edit->value(&ok);
            if (!ok)
            {
                const QString message = edit->validationMessage().isEmpty()
                    ? ks::i18n::sourceText(QStringLiteral("无法解析数值: %1")).arg(edit->text().trimmed())
                    : edit->validationMessage();
                reportInvalid(labelSource, message);
            }
            return ok;
        };
        const auto readEnum = [&reportInvalid](ks::ui::EnumValueCombo* combo, const QString& labelSource,
            qint64& valueOut)
        {
            bool ok = false;
            valueOut = combo->value(&ok);
            if (!ok)
            {
                const QString message = combo->validationMessage().isEmpty()
                    ? ks::i18n::sourceText(QStringLiteral("无法解析数值: %1")).arg(combo->currentText().trimmed())
                    : combo->validationMessage();
                reportInvalid(labelSource, message);
            }
            return ok;
        };
        const auto readFlags = [&reportInvalid](ks::ui::FlagMaskEditor* editor, const QString& labelSource,
            quint64& valueOut)
        {
            valueOut = editor->value();
            if (!editor->isValid())
            {
                reportInvalid(labelSource, editor->validationMessage());
                return false;
            }
            return true;
        };

        // 3) 子操作与打开阶段参数（打开阶段每次都会执行）。
        qint64 minor = 0;
        quint64 desiredAccess = 0;
        quint64 shareAccess = 0;
        qint64 disposition = irp::kDispositionOpen;
        quint64 createOptions = 0;
        quint64 fileAttributes = 0;
        if (applies(irp::IrpField::MinorFunction) && !readEnum(m_minorCombo, QStringLiteral("子操作"), minor))
        {
            return false;
        }
        if (!readFlags(m_accessEditor, QStringLiteral("申请的权限"), desiredAccess) ||
            !readFlags(m_shareEditor, QStringLiteral("共享方式"), shareAccess) ||
            !readEnum(m_dispositionCombo, QStringLiteral("存在时的处理"), disposition) ||
            !readFlags(m_optionsEditor, QStringLiteral("打开选项"), createOptions))
        {
            return false;
        }
        if (applies(irp::IrpField::FileAttributes) &&
            !readFlags(m_attributesEditor, QStringLiteral("新建属性"), fileAttributes))
        {
            return false;
        }

        // 4) 信息类别：同一协议字段按请求类型取自不同控件（目录监视时为 CompletionFilter 位）。
        qint64 informationClass = 0;
        quint64 completionFilter = 0;
        bool classOk = true;
        if (applies(irp::IrpField::QueryFileClass))
        {
            classOk = readEnum(m_queryFileClassCombo, QStringLiteral("信息类别"), informationClass);
        }
        else if (applies(irp::IrpField::SetFileClass))
        {
            classOk = readEnum(m_setFileClassCombo, QStringLiteral("信息类别"), informationClass);
        }
        else if (applies(irp::IrpField::QueryFsClass))
        {
            classOk = readEnum(m_queryFsClassCombo, QStringLiteral("卷信息类别"), informationClass);
        }
        else if (applies(irp::IrpField::SetFsClass))
        {
            classOk = readEnum(m_setFsClassCombo, QStringLiteral("卷信息类别"), informationClass);
        }
        else if (applies(irp::IrpField::DirectoryClass))
        {
            classOk = readEnum(m_directoryClassCombo, QStringLiteral("目录信息类别"), informationClass);
        }
        else if (applies(irp::IrpField::CompletionFilter))
        {
            classOk = readFlags(m_completionFilterEditor, QStringLiteral("监视的变化"), completionFilter);
            informationClass = static_cast<qint64>(completionFilter);
        }
        else if (applies(irp::IrpField::PowerState))
        {
            classOk = readEnum(m_powerStateCombo, QStringLiteral("目标电源状态"), informationClass);
        }
        if (!classOk)
        {
            return false;
        }

        // 5) 其余数值参数：只读取当前请求适用的字段。
        quint64 controlCode = 0;
        quint64 securityInformation = 0;
        quint64 byteOffset = 0;
        quint64 lockLength = 0;
        quint64 lockKey = 0;
        quint64 outputBytes = 0;
        const QString outputLabel = (context.major == irp::kMajorRead)
            ? QStringLiteral("读取长度")
            : QStringLiteral("输出缓冲大小");
        if ((applies(irp::IrpField::ControlCode) && !readNumber(m_controlCodeEdit, QStringLiteral("控制码"), controlCode)) ||
            (applies(irp::IrpField::SecurityInformation) &&
                !readFlags(m_securityEditor, QStringLiteral("安全信息"), securityInformation)) ||
            (applies(irp::IrpField::ByteOffset) && !readNumber(m_byteOffsetEdit, QStringLiteral("起始偏移"), byteOffset)) ||
            (applies(irp::IrpField::LockLength) && !readNumber(m_lockLengthEdit, QStringLiteral("加锁长度"), lockLength)) ||
            (applies(irp::IrpField::LockKey) && !readNumber(m_lockKeyEdit, QStringLiteral("锁键值"), lockKey)) ||
            (applies(irp::IrpField::OutputBytes) && !readNumber(m_outputBytesEdit, outputLabel, outputBytes)))
        {
            return false;
        }
        if (outputBytes > KSWORD_ARK_FILE_IRP_MAX_OUTPUT_BYTES)
        {
            QMessageBox::warning(this, ks::i18n::sourceText(QStringLiteral("IRP 构造")),
                ks::i18n::sourceText(QStringLiteral("输出缓冲超出上限 %1 字节。"))
                    .arg(static_cast<qulonglong>(KSWORD_ARK_FILE_IRP_MAX_OUTPUT_BYTES)));
            return false;
        }

        // 6) 输入数据：只有发送数据的请求才读取。
        std::vector<std::uint8_t> inputBytes;
        if (applies(irp::IrpField::InputData))
        {
            QString payloadErrorText;
            if (!irp::parseHexPayload(m_inputHexEdit->toPlainText(), inputBytes, payloadErrorText))
            {
                QMessageBox::warning(this, ks::i18n::sourceText(QStringLiteral("IRP 构造")),
                    ks::i18n::sourceText(QStringLiteral("输入数据解析失败：%1")).arg(payloadErrorText));
                return false;
            }
            if (inputBytes.size() > KSWORD_ARK_FILE_IRP_MAX_INPUT_BYTES)
            {
                QMessageBox::warning(this, ks::i18n::sourceText(QStringLiteral("IRP 构造")),
                    ks::i18n::sourceText(QStringLiteral("输入数据超出上限 %1 字节。"))
                        .arg(static_cast<qulonglong>(KSWORD_ARK_FILE_IRP_MAX_INPUT_BYTES)));
                return false;
            }
        }

        // 7) 组装请求。打开选项中的两位改由标志位发送，其余位原样发送。
        const quint32 rawCreateOptions = static_cast<quint32>(createOptions);
        const quint32 flagMappedOptions = irp::kCreateOptionDirectoryFile | irp::kCreateOptionOpenReparsePoint;
        ntPathOut = irp::toNtPath(rawPath);
        params.ntPath = ntPathOut.toStdWString();
        params.pattern = applies(irp::IrpField::Pattern)
            ? m_patternEdit->text().trimmed().toStdWString()
            : std::wstring();
        params.majorFunction = static_cast<std::uint32_t>(context.major);
        params.minorFunction = static_cast<std::uint32_t>(minor);
        params.targetLayer = static_cast<std::uint32_t>(m_layerCombo->value());
        params.timeoutMs = static_cast<std::uint32_t>(m_timeoutSpin->value());
        params.desiredAccess = static_cast<std::uint32_t>(desiredAccess);
        params.shareAccess = static_cast<std::uint32_t>(shareAccess);
        params.createDisposition = static_cast<std::uint32_t>(disposition);
        params.createOptions = rawCreateOptions & ~flagMappedOptions;
        params.fileAttributes = static_cast<std::uint32_t>(fileAttributes);
        params.informationClass = static_cast<std::uint32_t>(informationClass);
        params.controlCode = static_cast<std::uint32_t>(controlCode);
        params.securityInformation = static_cast<std::uint32_t>(securityInformation);
        params.lockKey = static_cast<std::uint32_t>(lockKey);
        params.outputBytes = static_cast<std::uint32_t>(outputBytes);
        params.byteOffset = byteOffset;
        params.lockLength = lockLength;
        params.inputData = std::move(inputBytes);

        // 8) 标志位：只读取适用的复选框；目录监视时“同时监视子目录”占用 SL_RESTART_SCAN 同一位。
        params.flags = 0;
        if (applies(irp::IrpField::CreateOnly) && m_createOnlyCheck->isChecked())
        {
            params.flags |= KSWORD_ARK_FILE_IRP_FLAG_CREATE_ONLY;
        }
        if ((applies(irp::IrpField::RestartScan) && m_restartScanCheck->isChecked()) ||
            (applies(irp::IrpField::WatchTree) && m_watchTreeCheck->isChecked()))
        {
            params.flags |= KSWORD_ARK_FILE_IRP_FLAG_RESTART_SCAN;
        }
        if (applies(irp::IrpField::SingleEntry) && m_singleEntryCheck->isChecked())
        {
            params.flags |= KSWORD_ARK_FILE_IRP_FLAG_RETURN_SINGLE_ENTRY;
        }
        if ((rawCreateOptions & irp::kCreateOptionOpenReparsePoint) != 0u)
        {
            params.flags |= KSWORD_ARK_FILE_IRP_FLAG_OPEN_REPARSE_POINT;
        }
        if ((rawCreateOptions & irp::kCreateOptionDirectoryFile) != 0u)
        {
            params.flags |= KSWORD_ARK_FILE_IRP_FLAG_DIRECTORY_INTENT;
        }
        return true;
    }

    bool IrpBuilderPage::confirmBeforeSubmit(const int major, const qint64 disposition, const quint32 createOptions)
    {
        // 1) 写入类请求、会新建/覆盖/关闭后删除的打开阶段，都必须勾选确认项。
        const bool confirmationRequired = irp::requiresConfirmation(major, disposition, createOptions);
        const bool dangerous = irp::majorIsDangerous(major);
        if (confirmationRequired && !m_confirmCheck->isChecked())
        {
            QMessageBox::warning(this, ks::i18n::sourceText(QStringLiteral("IRP 构造")),
                ks::i18n::sourceText(QStringLiteral("%1 会改变磁盘或设备状态，请先勾选“确认修改磁盘或设备”。"))
                    .arg(irp::majorDisplayText(major)));
            return false;
        }

        // 2) 电源/PnP 类请求还要勾选允许项。
        if (dangerous && !m_allowDangerousCheck->isChecked())
        {
            QMessageBox::warning(this, ks::i18n::sourceText(QStringLiteral("IRP 构造")),
                ks::i18n::sourceText(QStringLiteral("%1 需要同时勾选“允许电源/PnP 请求”。"))
                    .arg(irp::majorDisplayText(major)));
            return false;
        }

        // 3) 保留原有的二次确认：这类请求可能让目标驱动进入非法状态甚至触发系统崩溃。
        if (dangerous)
        {
            const auto answer = QMessageBox::question(
                this,
                ks::i18n::sourceText(QStringLiteral("IRP 构造")),
                ks::i18n::sourceText(QStringLiteral(
                    "即将向文件系统栈手工投递 %1。\n\n"
                    "这类请求正常只由 PnP/电源管理器按状态机下发，"
                    "手工构造可能让目标驱动进入非法状态甚至触发系统崩溃。\n\n"
                    "确认继续？"))
                    .arg(irp::majorDisplayText(major)),
                QMessageBox::Yes | QMessageBox::No,
                QMessageBox::No);
            if (answer != QMessageBox::Yes)
            {
                return false;
            }
        }
        return true;
    }

    void IrpBuilderPage::submitRequest()
    {
        if (m_submitting)
        {
            return;
        }

        // 1) 收集参数并做提交前确认；任何一步取消都不发送。
        ksword::ark::FileIrpSubmitRequestParams params;
        QString ntPath;
        if (!collectRequest(params, ntPath))
        {
            return;
        }
        const int major = static_cast<int>(params.majorFunction);
        const quint32 createOptions = currentCreateOptions();
        if (!confirmBeforeSubmit(major, static_cast<qint64>(params.createDisposition), createOptions))
        {
            return;
        }
        const bool confirmationRequired = irp::requiresConfirmation(
            major, static_cast<qint64>(params.createDisposition), createOptions);
        params.uiConfirmed = confirmationRequired && m_confirmCheck->isChecked();
        params.allowDangerous = irp::majorIsDangerous(major) && m_allowDangerousCheck->isChecked();

        // 2) 同一次提交的提交日志与完成日志共用一个事件，便于按调用链追踪。
        const kLogEvent submitEvent;
        info << submitEvent
            << "[FileDock] 提交自建 IRP, major="
            << major
            << ", minor="
            << static_cast<qulonglong>(params.minorFunction)
            << ", layer="
            << params.targetLayer
            << ", inputBytes="
            << static_cast<qulonglong>(params.inputData.size())
            << ", outputBytes="
            << static_cast<qulonglong>(params.outputBytes)
            << ", path="
            << ntPath.toStdString()
            << eol;

        // 3) 记录发送时间，切换为发送中状态并登记进度任务。
        const QString sentAtText = QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz"));
        setSubmitting(true);
        const int progressPid = kPro.add(this, "文件", "IRP 构造提交");
        kPro.set(progressPid, "提交内核请求", 0, 20.0f);

        // 4) 后台线程提交；完成消息经投递门回到界面线程，页面已销毁时只结束进度任务。
        const QPointer<IrpBuilderPage> safeThis(this);
        const auto dispatcher = m_dispatcher;
        std::thread([safeThis, dispatcher, params, progressPid, major, ntPath, sentAtText, submitEvent]()
        {
            const ksword::ark::FileIrpSubmitResult result = ksword::ark::DriverClient().submitFileIrp(params);
            const QString outputText = irp::formatHexDump(
                result.io.ok ? result.outputData : std::vector<std::uint8_t>{});
            kPro.set(progressPid, "整理结果", 0, 80.0f);
            dispatcher->post(
                [safeThis, result, outputText, progressPid, major, ntPath, sentAtText, submitEvent]()
                {
                    if (safeThis.isNull())
                    {
                        kPro.set(progressPid, "界面已关闭", 0, 100.0f);
                        return;
                    }
                    safeThis->setSubmitting(false);
                    safeThis->showSubmitResult(result, outputText, ntPath, sentAtText);

                    // 完成日志：成功写 info，协议或目标请求失败写 warn。
                    const bool requestOk = result.io.ok &&
                        result.status == KSWORD_ARK_FILE_IRP_STATUS_OK &&
                        result.operationStatus >= 0;
                    if (requestOk)
                    {
                        info << submitEvent
                            << "[FileDock] 自建 IRP 完成, major="
                            << major
                            << ", layer="
                            << result.resolvedLayer
                            << ", op="
                            << irp::statusHex(result.operationStatus).toStdString()
                            << ", outputBytes="
                            << result.outputData.size()
                            << ", path="
                            << ntPath.toStdString()
                            << eol;
                    }
                    else
                    {
                        warn << submitEvent
                            << "[FileDock] 自建 IRP 未成功, major="
                            << major
                            << ", protocol="
                            << result.status
                            << ", create="
                            << irp::statusHex(result.createStatus).toStdString()
                            << ", op="
                            << irp::statusHex(result.operationStatus).toStdString()
                            << ", path="
                            << ntPath.toStdString()
                            << eol;
                    }
                    if (!result.io.ok)
                    {
                        kPro.set(progressPid, "提交失败", 0, 100.0f);
                        return;
                    }
                    kPro.set(progressPid, requestOk ? "提交完成" : "提交返回失败状态", 0, 100.0f);
                },
                [progressPid]()
                {
                    kPro.set(progressPid, "界面已关闭", 0, 100.0f);
                });
        }).detach();
    }

    void IrpBuilderPage::setSubmitting(const bool submitting)
    {
        m_submitting = submitting;

        // 1) 发送按钮：发送中禁用并改文字。
        m_sendButton->setEnabled(!submitting);
        m_sendButton->setText(submitting
            ? QStringLiteral("正在发送...")
            : QStringLiteral("构造并发送 IRP"));

        // 2) 与原页面相同，发送期间锁定预设、请求类型、栈层与目标路径。
        for (QWidget* widget : std::initializer_list<QWidget*>{ m_presetCombo, m_majorCombo, m_layerCombo,
                 m_pathEdit, m_browseFileButton, m_browseFolderButton })
        {
            if (widget != nullptr)
            {
                widget->setEnabled(!submitting);
            }
        }

        // 3) 忙碌条：请求最长可等 60 秒，等待期间给出持续反馈。
        if (submitting)
        {
            m_progressStrip->start(QStringLiteral("正在等待驱动完成请求"));
        }
        else
        {
            m_progressStrip->finish();
        }
    }

    void IrpBuilderPage::appendResultRow(const QString& name, const QString& value)
    {
        const int row = m_resultTable->rowCount();
        m_resultTable->insertRow(row);
        m_resultTable->setItem(row, 0, new QTableWidgetItem(ks::i18n::sourceText(name)));
        m_resultTable->setItem(row, 1, new QTableWidgetItem(value));
    }

    void IrpBuilderPage::showSubmitResult(const ksword::ark::FileIrpSubmitResult& result,
        const QString& outputDump, const QString& ntPath, const QString& sentAtText)
    {
        // 1) 结果身份：每次都先写发送时间与目标路径，参数改动后仍能看出这份结果属于哪次请求。
        m_resultTable->setRowCount(0);
        appendResultRow(QStringLiteral("发送时间"), sentAtText);
        appendResultRow(QStringLiteral("目标路径"), ntPath);
        const QString emptyOutputText = ks::i18n::sourceText(QStringLiteral("(无输出数据)"));

        // 2) 通信失败：只有通信结果、Win32 错误与诊断。
        if (!result.io.ok)
        {
            const QString failureText = result.unsupported
                ? ks::i18n::sourceText(QStringLiteral(
                    "当前 KswordARK 驱动不支持自建 IRP 提交，请重新部署本次构建的驱动。"))
                : ks::i18n::sourceText(QStringLiteral("R0 通信失败：Win32=%1；%2"))
                    .arg(result.io.win32Error)
                    .arg(QString::fromStdString(result.io.message));
            m_statusLabel->setText(failureText);
            appendResultRow(QStringLiteral("通信结果"), ks::i18n::sourceText(QStringLiteral("失败")));
            appendResultRow(QStringLiteral("Win32 错误"), QString::number(result.io.win32Error));
            appendResultRow(QStringLiteral("诊断"), QString::fromStdString(result.io.message));
            m_resultTable->resizeColumnToContents(0);
            // setRawText 会先停止上一次尚未载入完的大段转储，旧输出不会接在提示文字后面。
            m_outputEditor->setRawText(emptyOutputText);
            m_workspace->setResultsReady(true);
            return;
        }

        // 3) 协议、阶段与栈层；目标层不可用时 R0 回退到栈顶并如实标出。
        appendResultRow(QStringLiteral("协议状态"), irp::protocolStatusText(result.status));
        appendResultRow(QStringLiteral("执行阶段"), irp::stageText(result.stageFlags));
        appendResultRow(QStringLiteral("MajorFunction"), irp::majorDisplayText(static_cast<int>(result.majorFunction)));
        appendResultRow(QStringLiteral("MinorFunction"),
            QStringLiteral("0x%1").arg(result.minorFunction, 2, 16, QChar('0')));
        appendResultRow(QStringLiteral("请求栈层"),
            ks::i18n::sourceText(IrpFileSystemParser::layerDisplayText(result.requestedLayer)));
        appendResultRow(QStringLiteral("实际栈层"),
            ks::i18n::sourceText(IrpFileSystemParser::layerDisplayText(result.resolvedLayer)));
        if (result.requestedLayer != result.resolvedLayer)
        {
            appendResultRow(QStringLiteral("栈层提示"),
                ks::i18n::sourceText(QStringLiteral("目标层不可用，R0 已回退到栈顶，本次未绕过过滤层")));
        }

        // 4) 各阶段 NTSTATUS：已收录的返回码附带符号名。
        appendResultRow(QStringLiteral("CREATE 状态"), irp::ntStatusDisplay(result.createStatus));
        appendResultRow(QStringLiteral("目标请求状态"), irp::ntStatusDisplay(result.operationStatus));
        appendResultRow(QStringLiteral("CLEANUP 状态"), irp::ntStatusDisplay(result.cleanupStatus));
        appendResultRow(QStringLiteral("CLOSE 状态"), irp::ntStatusDisplay(result.closeStatus));
        appendResultRow(QStringLiteral("Information"),
            QStringLiteral("%1 (0x%2)")
                .arg(static_cast<qulonglong>(result.information))
                .arg(static_cast<qulonglong>(result.information), 0, 16));
        appendResultRow(QStringLiteral("输出字节数"), QString::number(result.outputData.size()));

        // 5) 接收方与设备栈对象。
        appendResultRow(QStringLiteral("接收驱动"),
            result.driverName.empty() ? QStringLiteral("-") : QString::fromStdWString(result.driverName));
        appendResultRow(QStringLiteral("接收设备"),
            result.deviceName.empty() ? QStringLiteral("-") : QString::fromStdWString(result.deviceName));
        appendResultRow(QStringLiteral("FILE_OBJECT"), irp::pointerHex(result.fileObjectAddress));
        appendResultRow(QStringLiteral("目标 DEVICE_OBJECT"), irp::pointerHex(result.targetDeviceAddress));
        appendResultRow(QStringLiteral("栈顶 DEVICE_OBJECT"), irp::pointerHex(result.relatedDeviceAddress));
        appendResultRow(QStringLiteral("基础 FS DEVICE_OBJECT"), irp::pointerHex(result.baseFsDeviceAddress));
        appendResultRow(QStringLiteral("VPB DEVICE_OBJECT"), irp::pointerHex(result.vpbDeviceAddress));
        appendResultRow(QStringLiteral("分发入口"), irp::pointerHex(result.dispatchAddress));
        appendResultRow(QStringLiteral("目标 StackSize"), QString::number(result.targetStackSize));
        appendResultRow(QStringLiteral("目标 DeviceFlags"),
            QStringLiteral("0x%1").arg(result.targetDeviceFlags, 8, 16, QChar('0')).toUpper());
        m_resultTable->resizeColumnToContents(0);

        // 6) 输出数据转储与一行摘要。输出最多 256 KiB，转储约 1.3 MB 文本：
        //    大段转储由编辑器按时间片分段载入，界面不因一次性写入而卡顿；短文本仍同步写入。
        m_outputEditor->setRawTextInSlices(outputDump.isEmpty() ? emptyOutputText : outputDump);
        m_statusLabel->setText(
            ks::i18n::sourceText(QStringLiteral("%1：协议=%2；目标请求=%3；Information=%4；输出 %5 字节"))
                .arg(irp::majorDisplayText(static_cast<int>(result.majorFunction)))
                .arg(irp::protocolStatusText(result.status))
                .arg(irp::ntStatusDisplay(result.operationStatus))
                .arg(static_cast<qulonglong>(result.information))
                .arg(static_cast<qulonglong>(result.outputData.size())));
        m_workspace->setResultsReady(true);
    }
}
