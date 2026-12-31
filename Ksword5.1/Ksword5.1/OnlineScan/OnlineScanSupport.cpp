#include "OnlineScanSupport.h"
#include "../UI/DetailDialogChrome.h"
#include "../UI/UI_All.h"

#include "../UI/CodeEditorWidget.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QApplication>
#include <QCheckBox>
#include <QCryptographicHash>
#include <QClipboard>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QGuiApplication>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QLabel>
#include <QMessageBox>
#include <QMetaObject>
#include <QNetworkReply>
#include <QPointer>
#include <QPushButton>
#include <QSettings>
#include <QVBoxLayout>

namespace
{
    // formatByteCount 作用：
    // - 把字节数格式化为人类可读文本；
    // - 文件大小错误提示会调用该函数。
    // 入参 byteCount：原始字节数。
    // 返回：带单位的大小字符串。
    QString formatByteCount(const qint64 byteCount)
    {
        const double mibValue = static_cast<double>(byteCount) / 1024.0 / 1024.0;
        return QStringLiteral("%1 MB").arg(mibValue, 0, 'f', 2);
    }

    // compactBodyPreview 作用：
    // - 将 HTTP 响应体压缩为有限长度预览；
    // - 避免错误弹窗因服务端返回大 JSON 而撑爆窗口。
    // 入参 bodyBytes：原始响应体。
    // 返回：最多约 4096 字符的预览文本。
    QString compactBodyPreview(const QByteArray& bodyBytes)
    {
        QString previewText = QString::fromUtf8(bodyBytes).trimmed();
        previewText.replace(QChar('\r'), QChar(' '));
        previewText.replace(QChar('\n'), QChar(' '));
        if (previewText.size() > 4096)
        {
            previewText = previewText.left(4096) + QStringLiteral(" ...");
        }
        return previewText;
    }

    // kOpenOnlineScanSettingsSlot 作用：
    // - 主窗口公开槽的名字，按名字排队调用，不需要包含 MainWindow.h；
    // - kOpenOnlineScanSettingsSignature 是同一个槽的完整签名，用于先确认主窗口确实提供这个入口。
    constexpr const char* kOpenOnlineScanSettingsSlot = "showOnlineScanSettings";
    constexpr const char* kOpenOnlineScanSettingsSignature = "showOnlineScanSettings()";

    // findOnlineScanSettingsHost 作用：
    // - 找到能打开“设置 -> 在线扫描”页的主窗口；
    // - 先看调用控件所在的顶层窗口（Dock 停靠时就是主窗口），
    //   再遍历全部顶层窗口（Dock 浮动或从独立结果窗口发起时走这里）；
    // - 按类名识别主窗口，并核对它确实有 showOnlineScanSettings() 槽，没有就当作找不到。
    // 调用方式：弹出“API Key 未配置”提示前调用一次，决定是否显示“打开设置”按钮。
    // 入参 contextWidget：发起扫描的控件或弹窗父窗口，可为空。
    // 返回：可接收跳转的主窗口；找不到时返回 nullptr。
    QWidget* findOnlineScanSettingsHost(QWidget* contextWidget)
    {
        // hasSettingsSlot：判断候选窗口是否是主窗口且提供打开在线扫描设置的槽。
        const auto hasSettingsSlot = [](QWidget* candidate) -> bool
            {
                if (candidate == nullptr || !candidate->inherits("MainWindow"))
                {
                    return false;
                }
                return candidate->metaObject()->indexOfMethod(kOpenOnlineScanSettingsSignature) >= 0;
            };

        // 1) 调用控件所在的顶层窗口本身就是主窗口。
        if (contextWidget != nullptr)
        {
            // contextTopLevel：调用控件所在的顶层窗口。
            QWidget* const contextTopLevel = contextWidget->window();
            if (hasSettingsSlot(contextTopLevel))
            {
                return contextTopLevel;
            }
        }

        // 2) 遍历全部顶层窗口，取第一个符合条件的主窗口。
        for (QWidget* topLevelWidget : QApplication::topLevelWidgets())
        {
            if (hasSettingsSlot(topLevelWidget))
            {
                return topLevelWidget;
            }
        }
        return nullptr;
    }
}

bool ks::online_scan::validateReadableFile(
    const QString& filePath,
    const qint64 maxBytes,
    QString* errorTextOut)
{
    const QString normalizedPath = filePath.trimmed();
    if (normalizedPath.isEmpty())
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = QStringLiteral("文件路径为空。");
        }
        return false;
    }

    // fileInfo 作用：承载输入路径的文件属性，后续用于存在性、类型和大小检查。
    const QFileInfo fileInfo(normalizedPath);
    if (!fileInfo.exists())
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = QStringLiteral("文件不存在：%1").arg(normalizedPath);
        }
        return false;
    }
    if (!fileInfo.isFile())
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = QStringLiteral("目标不是普通文件：%1").arg(normalizedPath);
        }
        return false;
    }
    if (!fileInfo.isReadable())
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = QStringLiteral("文件不可读：%1").arg(normalizedPath);
        }
        return false;
    }

    // fileSizeBytes 作用：检查在线扫描服务对上传样本大小的硬性限制。
    const qint64 fileSizeBytes = fileInfo.size();
    if (maxBytes > 0 && fileSizeBytes > maxBytes)
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = QStringLiteral("文件大小 %1 超过当前服务允许的 %2。")
                .arg(formatByteCount(fileSizeBytes), formatByteCount(maxBytes));
        }
        return false;
    }
    return true;
}

QString ks::online_scan::sanitizeFileNameForContentDisposition(const QString& fileName)
{
    QString safeFileName = fileName.trimmed();
    if (safeFileName.isEmpty())
    {
        safeFileName = QStringLiteral("sample.bin");
    }

    // Content-Disposition 的 filename 不能直接接受引号或路径分隔符。
    safeFileName.replace(QChar('"'), QChar('_'));
    safeFileName.replace(QChar('/'), QChar('_'));
    safeFileName.replace(QChar('\\'), QChar('_'));
    return safeFileName;
}

QJsonObject ks::online_scan::parseJsonObjectFromBytes(const QByteArray& bodyBytes, QString* errorTextOut)
{
    QJsonParseError parseError;
    const QJsonDocument jsonDocument = QJsonDocument::fromJson(bodyBytes, &parseError);
    if (parseError.error != QJsonParseError::NoError)
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = QStringLiteral("JSON 解析失败：%1").arg(parseError.errorString());
        }
        return QJsonObject();
    }
    if (!jsonDocument.isObject())
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = QStringLiteral("响应不是 JSON 对象。");
        }
        return QJsonObject();
    }
    return jsonDocument.object();
}

QString ks::online_scan::formatJsonObject(const QJsonObject& jsonObject)
{
    const QJsonDocument jsonDocument(jsonObject);
    return QString::fromUtf8(jsonDocument.toJson(QJsonDocument::Indented));
}

QString ks::online_scan::networkReplyErrorText(QNetworkReply* reply, const QByteArray& bodyBytes)
{
    if (reply == nullptr)
    {
        return QStringLiteral("网络响应对象为空。");
    }

    // statusCode 作用：记录 HTTP 层状态码，Qt 网络错误之外仍需展示。
    const QVariant statusCodeVariant = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute);
    const int statusCode = statusCodeVariant.isValid() ? statusCodeVariant.toInt() : 0;
    const QString bodyPreviewText = compactBodyPreview(bodyBytes);

    QStringList messageLines;
    messageLines << QStringLiteral("HTTP 状态码：%1").arg(statusCode == 0 ? QStringLiteral("未知") : QString::number(statusCode));
    messageLines << QStringLiteral("Qt 网络错误：%1 (%2)")
        .arg(static_cast<int>(reply->error()))
        .arg(reply->errorString());
    if (!bodyPreviewText.isEmpty())
    {
        messageLines << QStringLiteral("响应摘要：%1").arg(bodyPreviewText);
    }
    return messageLines.join(QChar('\n'));
}

QString ks::online_scan::calculateSha256Hex(const QString& filePath, QString* errorTextOut)
{
    QFile inputFile(filePath);
    if (!inputFile.open(QIODevice::ReadOnly))
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = QStringLiteral("打开文件失败：%1").arg(inputFile.errorString());
        }
        return QString();
    }

    // sha256Hasher 作用：以流式方式累计文件内容，避免读取大文件时占用过多内存。
    QCryptographicHash sha256Hasher(QCryptographicHash::Sha256);
    while (!inputFile.atEnd())
    {
        const QByteArray chunkBytes = inputFile.read(1024 * 1024);
        if (chunkBytes.isEmpty() && inputFile.error() != QFile::NoError)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("读取文件失败：%1").arg(inputFile.errorString());
            }
            return QString();
        }
        sha256Hasher.addData(chunkBytes);
    }
    return QString::fromLatin1(sha256Hasher.result().toHex());
}

void ks::online_scan::showMissingApiKeyDialog(
    QWidget* parentWidget,
    const QString& serviceName,
    const QString& settingsPathText)
{
    // settingsHost：能打开在线扫描设置页的主窗口；找不到时提示框只保留文字说明。
    QWidget* const settingsHost = findOnlineScanSettingsHost(parentWidget);
    // settingsHostGuard：弹窗期间主窗口被销毁时自动置空，点击后不会访问已释放的窗口。
    const QPointer<QWidget> settingsHostGuard(settingsHost);

    // settingsPathLine：可选的设置文件路径行，便于确认 KSword 读的是哪一份设置。
    const QString trimmedSettingsPath = settingsPathText.trimmed();
    const QString settingsPathLine = trimmedSettingsPath.isEmpty()
        ? QString()
        : ks::i18n::sourceText(QStringLiteral("设置文件：%1"))
            .arg(QDir::toNativeSeparators(trimmedSettingsPath));

    // dialog：在线扫描统一的提示框，主题由全局消息框主题器接管。
    QMessageBox dialog(parentWidget);
    dialog.setIcon(QMessageBox::Information);
    dialog.setWindowTitle(ks::i18n::sourceText(QStringLiteral("在线扫描 API Key 未配置")));

    // 找不到主窗口：保留原来的文字说明，让用户自己去设置里填写。
    if (settingsHost == nullptr)
    {
        QString fallbackText = ks::i18n::sourceText(QStringLiteral(
            "%1 API Key 为空。\n\n请在“设置 -> 在线扫描”中填写 API Key，保存后重新上传文件。"))
            .arg(serviceName);
        if (!settingsPathLine.isEmpty())
        {
            fallbackText += QStringLiteral("\n\n") + settingsPathLine;
        }
        dialog.setText(fallbackText);
        dialog.setStandardButtons(QMessageBox::Ok);
        dialog.exec();
        return;
    }

    // 找到主窗口：先说明发生了什么，再给出“打开设置”这一步。
    dialog.setText(
        ks::i18n::sourceText(QStringLiteral("还没有填写 %1 API Key，无法上传文件。")).arg(serviceName));
    QString guideText = ks::i18n::sourceText(QStringLiteral(
        "点“打开设置”填写 API Key 并保存，然后重新上传文件。"));
    if (!settingsPathLine.isEmpty())
    {
        guideText += QStringLiteral("\n\n") + settingsPathLine;
    }
    dialog.setInformativeText(guideText);

    // openSettingsButton/closeButton 作用：主动作是“打开设置”，Esc 只关闭提示。
    QPushButton* const openSettingsButton = dialog.addButton(
        ks::i18n::sourceText(QStringLiteral("打开设置")),
        QMessageBox::AcceptRole);
    QPushButton* const closeButton = dialog.addButton(
        ks::i18n::sourceText(QStringLiteral("关闭")),
        QMessageBox::RejectRole);
    openSettingsButton->setToolTip(
        ks::i18n::sourceText(QStringLiteral("打开设置窗口并切到“在线扫描”页")));
    closeButton->setToolTip(
        ks::i18n::sourceText(QStringLiteral("关闭提示，本次不上传文件")));
    dialog.setDefaultButton(openSettingsButton);
    dialog.setEscapeButton(closeButton);
    dialog.exec();

    // 用户选择打开设置：提示框关闭后再排队调用主窗口的槽，避免在模态循环里切换窗口。
    if (dialog.clickedButton() != openSettingsButton)
    {
        return;
    }
    // invokeQueued：排队调用是否成功；主窗口在弹窗期间被销毁时 settingsHostGuard 已置空。
    const bool invokeQueued = !settingsHostGuard.isNull()
        && QMetaObject::invokeMethod(
            settingsHostGuard.data(),
            kOpenOnlineScanSettingsSlot,
            Qt::QueuedConnection);
    if (!invokeQueued)
    {
        // 排队失败时退回文字说明，用户仍能按原路径自己打开设置。
        QMessageBox::information(
            parentWidget,
            ks::i18n::sourceText(QStringLiteral("在线扫描 API Key 未配置")),
            ks::i18n::sourceText(QStringLiteral(
                "%1 API Key 为空。\n\n请在“设置 -> 在线扫描”中填写 API Key，保存后重新上传文件。"))
                .arg(serviceName));
    }
}

bool ks::online_scan::confirmSampleUpload(
    QWidget* parentWidget,
    const QString& serviceName,
    const QString& filePath,
    const QString& sharingNotice)
{
    // settingKey 作用：按服务分别记住“不再询问”，换一个服务仍会重新征求同意。
    QSettings settings;
    const QString settingKey =
        QStringLiteral("Privacy/OnlineScanUploadConsent/%1/Granted").arg(serviceName);
    if (settings.value(settingKey, false).toBool())
    {
        return true;
    }

    const QFileInfo fileInfo(filePath);
    QMessageBox dialog(parentWidget);
    dialog.setIcon(QMessageBox::Question);
    dialog.setWindowTitle(
        ks::i18n::sourceText(QStringLiteral("上传文件到 %1")).arg(serviceName));
    dialog.setText(
        ks::i18n::sourceText(QStringLiteral("即将把完整文件上传到 %1。")).arg(serviceName));
    dialog.setInformativeText(
        ks::i18n::sourceText(QStringLiteral(
            "文件：%1\n大小：%2\n路径：%3\n\n%4\n\n请不要上传含有个人信息、密码、密钥或公司机密的文件。"))
            .arg(
                fileInfo.fileName(),
                formatByteCount(fileInfo.size()),
                QDir::toNativeSeparators(fileInfo.absoluteFilePath()),
                sharingNotice));

    // uploadButton/cancelButton 作用：默认落在“取消”，回车或 Esc 都不会误上传。
    QPushButton* const uploadButton = dialog.addButton(
        ks::i18n::sourceText(QStringLiteral("上传")),
        QMessageBox::AcceptRole);
    QPushButton* const cancelButton = dialog.addButton(
        ks::i18n::sourceText(QStringLiteral("取消")),
        QMessageBox::RejectRole);
    dialog.setDefaultButton(cancelButton);
    dialog.setEscapeButton(cancelButton);

    auto* const rememberCheck = new QCheckBox(
        ks::i18n::sourceText(QStringLiteral("以后上传到 %1 时不再询问")).arg(serviceName),
        &dialog);
    dialog.setCheckBox(rememberCheck);

    dialog.exec();
    const bool accepted = dialog.clickedButton() == uploadButton;
    if (accepted && rememberCheck->isChecked())
    {
        settings.setValue(settingKey, true);
    }
    return accepted;
}

void ks::online_scan::showErrorDialog(
    QWidget* parentWidget,
    const QString& titleText,
    const QString& detailText)
{
    QMessageBox::warning(parentWidget, titleText, detailText);
}

void ks::online_scan::showResultDialog(
    QWidget* parentWidget,
    const QString& titleText,
    const QString& summaryText,
    const QString& detailJsonText)
{
    QDialog resultDialog(parentWidget);
    resultDialog.setObjectName(QStringLiteral("onlineScanResultDialog"));
    resultDialog.setWindowTitle(titleText);
    ks::ui::applyResponsiveWindowGeometry(&resultDialog, parentWidget, QSize(880, 640), QSize(480, 360));
    resultDialog.setStyleSheet(KswordTheme::OpaqueDialogStyle(resultDialog.objectName()));

    // dialogLayout 作用：上方放摘要，下方放 CodeEditorWidget，底部放复制与关闭按钮。
    QVBoxLayout* dialogLayout = new QVBoxLayout(&resultDialog);
    dialogLayout->setContentsMargins(10, 10, 10, 10);
    dialogLayout->setSpacing(8);

    // 云端报告摘要固定在顶部，原始 JSON 保留内置编辑器的单一滚动。
    dialogLayout->addWidget(ks::ui::CreateDetailSummaryHeader(
        &resultDialog, titleText, summaryText));

    CodeEditorWidget* resultEditor = new CodeEditorWidget(&resultDialog);
    resultEditor->setReadOnly(true);
    resultEditor->setRawText(detailJsonText);
    auto* reportCard = ks::ui::CreateDetailCard(QString(), &resultDialog);
    reportCard->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    qobject_cast<QVBoxLayout*>(reportCard->layout())->addWidget(resultEditor, 1);
    dialogLayout->addWidget(reportCard, 1);

    QDialogButtonBox* buttonBox = new QDialogButtonBox(QDialogButtonBox::Close, &resultDialog);
    QPushButton* copyButton = buttonBox->addButton(QStringLiteral("复制结果"), QDialogButtonBox::ActionRole);
    QObject::connect(copyButton, &QPushButton::clicked, &resultDialog, [resultEditor]()
        {
            if (resultEditor != nullptr && QGuiApplication::clipboard() != nullptr)
            {
                QGuiApplication::clipboard()->setText(resultEditor->text());
            }
        });
    QObject::connect(buttonBox, &QDialogButtonBox::rejected, &resultDialog, &QDialog::reject);
    dialogLayout->addWidget(buttonBox, 0);

    ks::ui::ApplyDetailDialogChrome(&resultDialog);
    resultDialog.exec();
}
