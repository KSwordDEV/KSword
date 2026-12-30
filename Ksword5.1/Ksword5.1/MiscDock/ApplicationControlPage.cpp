#include "../UI/StructuredFieldView.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ParameterForm.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/ToolbarMetrics.h"
#include "ApplicationControlPage.h"
#include "ApplicationControlProgress.h"
#include "ApplicationControlRuleDialogs.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/TableRowFilterSupport.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/AsyncOperation.h"
#include "../UI/BudgetedPlainTextTransfer.h"

#include "../UI/CodeEditorWidget.h"

#include "../ksword/startup/startup.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../theme.h"

#include <QApplication>
#include <QAbstractItemView>
#include <QAbstractTableModel>
#include <QSortFilterProxyModel>
#include <QShowEvent>
#include <QEvent>
#include <QTimer>
#include "../Internationalization/LanguageManager.h"
#include <QComboBox>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QGroupBox>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QItemSelectionModel>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPointer>
#include <QPlainTextEdit>
#include "../UI/CodeTextEdit.h"
#include <QMetaObject>
#include <QMetaType>
#include <QProcess>
#include <QProgressDialog>
#include <QProcessEnvironment>
#include <QPushButton>
#include <QRegularExpression>
#include <QSaveFile>
#include <QTabWidget>
#include <QTableWidget>
#include <QUuid>
#include <QVariant>
#include <QVBoxLayout>
#include <QXmlStreamReader>

#include <algorithm>
#include <atomic>
#include <exception>
#include <functional>
#include <memory>
#include <thread>
#include <utility>
#include "../../../shared/usermode/KswordSystemExecutable.h"

namespace {
const ks::ui::PageNavigationTabDefinition kApplicationControlPageNavigation[] = {
    {"applocker", "", "", "AppLocker", true},
    {"wdac", "", "", "WDAC / Code Integrity", false},
    {"defender", "", "", "Defender / ASR", false},
    {"platform", "", "", "平台安全", false},
    {"events", "", "", "事件日志", false},
    {"file", "", "", "文件诊断", false}
};
}

namespace
{
    // The model retains an immutable typed snapshot, never one item per cell.
    // EditRole and UserRole remain canonical so translated text cannot become a mutation key.
    class ControlValueTableModel final : public QAbstractTableModel
    {
    public:
        ControlValueTableModel(QStringList headers, ks::i18n::SourceTextSnapshot translator, QObject* parent)
            : QAbstractTableModel(parent), m_headers(std::move(headers)), m_translator(std::move(translator))
        {
            setProperty("ks_i18n_preserve_model_data", true);
        }
        int rowCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : m_count; }
        int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : static_cast<int>(m_headers.size()); }
        QVariant headerData(int section, Qt::Orientation orientation, int role) const override
        {
            if (orientation == Qt::Horizontal && section >= 0 && section < m_headers.size() && role == Qt::DisplayRole)
                return m_translator.sourceText(m_headers.at(section));
            return QAbstractTableModel::headerData(section, orientation, role);
        }
        QVariant data(const QModelIndex& index, int role) const override
        {
            if (!index.isValid() || index.row() >= m_count || index.column() >= m_headers.size() || !m_cell)
                return {};
            if (role == Qt::UserRole && index.column() == 0 && m_identity) return m_identity(index.row());
            if (role == Qt::EditRole) return m_cell(index.row(), index.column());
            if (role == Qt::DisplayRole) return m_translator.sourceText(m_cell(index.row(), index.column()));
            return {};
        }
        void replaceSnapshot(int count, std::function<QString(int,int)> cell,
            std::function<QVariant(int)> identity = {})
        {
            beginResetModel();
            m_count = count;
            m_cell = std::move(cell);
            m_identity = std::move(identity);
            endResetModel();
        }
        void retranslate(ks::i18n::SourceTextSnapshot translator)
        {
            m_translator = std::move(translator);
            if (!m_headers.isEmpty()) emit headerDataChanged(Qt::Horizontal, 0, static_cast<int>(m_headers.size()) - 1);
            if (m_count > 0) emit dataChanged(index(0,0), index(m_count - 1, columnCount() - 1), {Qt::DisplayRole});
        }
    private:
        QStringList m_headers;
        ks::i18n::SourceTextSnapshot m_translator;
        int m_count = 0;
        std::function<QString(int,int)> m_cell;
        std::function<QVariant(int)> m_identity;
    };

    class ControlEventProxy final : public QSortFilterProxyModel
    {
    public:
        using QSortFilterProxyModel::QSortFilterProxyModel;
        void setVerdict(QString verdict)
        {
            if (m_verdict == verdict) return;
            m_verdict = std::move(verdict);
            invalidateFilter();
        }
    protected:
        bool filterAcceptsRow(int row, const QModelIndex& parent) const override
        {
            return m_verdict.isEmpty() || sourceModel()->index(row, 3, parent).data(Qt::EditRole).toString()
                .compare(m_verdict, Qt::CaseInsensitive) == 0;
        }
    private:
        QString m_verdict;
    };

    QSortFilterProxyModel* attachControlModel(QTableView* table, QAbstractItemModel* source, bool eventFilter = false)
    {
        QSortFilterProxyModel* proxy = eventFilter
            ? static_cast<QSortFilterProxyModel*>(new ControlEventProxy(table))
            : new QSortFilterProxyModel(table);
        proxy->setDynamicSortFilter(false);
        proxy->setSourceModel(source);
        table->setProperty("ks_i18n_preserve_model_data", true);
        table->setModel(proxy);
        return proxy;
    }

    struct WdacXmlReadResult
    {
        bool ok = false;
        QString xml;
    };
    struct WdacXmlSaveRequest
    {
        QString sourcePath;
        QStringList xmlParts;
    };
    struct WdacXmlSaveResult
    {
        enum class Status { Saved, InvalidXml, WriteFailed } status = Status::WriteFailed;
        QString parserError;
    };

    WdacXmlReadResult readWdacXmlValue(const QString& sourcePath, const ks::ui::AsyncOperationToken& token)
    {
        if (token.isCanceled()) return {};
        QFile sourceFile(sourcePath);
        if (!sourceFile.open(QIODevice::ReadOnly | QIODevice::Text)) return {};
        const QByteArray bytes = sourceFile.readAll();
        if (sourceFile.error() != QFileDevice::NoError || token.isCanceled()) return {};
        return {true, QString::fromUtf8(bytes)};
    }

    WdacXmlSaveResult saveWdacXmlValue(const WdacXmlSaveRequest& request)
    {
        const QString xml = request.xmlParts.join(QString()).trimmed();
        QXmlStreamReader reader(xml);
        QString root;
        while (!reader.atEnd())
        {
            reader.readNext();
            if (root.isEmpty() && reader.isStartElement()) root = reader.name().toString();
        }
        if (reader.hasError() || root.compare(QStringLiteral("SiPolicy"), Qt::CaseInsensitive) != 0)
            return {WdacXmlSaveResult::Status::InvalidXml, reader.hasError() ? reader.errorString() : QString()};

        const QByteArray bytes = xml.toUtf8(); // Exactly one encoding of the complete validated document.
        QSaveFile output(request.sourcePath);
        output.setDirectWriteFallback(false); // Failure must leave the old source intact.
        if (!output.open(QIODevice::WriteOnly | QIODevice::Text)) return {};
        qint64 written = 0;
        while (written < bytes.size())
        {
            const qint64 count = output.write(bytes.constData() + written, bytes.size() - written);
            if (count <= 0) { output.cancelWriting(); return {}; }
            written += count;
        }
        if (!output.commit()) return {};
        return {WdacXmlSaveResult::Status::Saved, {}};
    }

    // makeReadOnlyItem：
    // - 创建只读表格项；
    // - text 为单元格文本；
    // - 返回一个可直接塞进 QTableWidget 的 item。
    QTableWidgetItem* makeReadOnlyItem(const QString& text)
    {
        auto* item = new QTableWidgetItem(text);
        item->setFlags(Qt::ItemIsSelectable | Qt::ItemIsEnabled);
        return item;
    }

    // sizeTextFromBytes：
    // - 把字节数格式化为人类可读文本；
    // - bytes 小于 0 时返回破折号。
    QString sizeTextFromBytes(const qint64 bytes)
    {
        if (bytes < 0)
        {
            return QStringLiteral("—");
        }

        const double value = static_cast<double>(bytes);
        if (value < 1024.0)
        {
            return QStringLiteral("%1 B").arg(bytes);
        }
        if (value < 1024.0 * 1024.0)
        {
            return QStringLiteral("%1 KB").arg(value / 1024.0, 0, 'f', 2);
        }
        if (value < 1024.0 * 1024.0 * 1024.0)
        {
            return QStringLiteral("%1 MB").arg(value / (1024.0 * 1024.0), 0, 'f', 2);
        }
        return QStringLiteral("%1 GB").arg(value / (1024.0 * 1024.0 * 1024.0), 0, 'f', 2);
    }

    // dateTimeText：
    // - 把本地时间转成展示字符串；
    // - 无效时间返回破折号。
    QString dateTimeText(const QDateTime& dateTime)
    {
        return dateTime.isValid()
            ? dateTime.toLocalTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"))
            : QStringLiteral("—");
    }

    // sidToFriendlyText：
    // - 把常见 SID 映射为更容易读的文本；
    // - 未知 SID 原样回退。
    QString sidToFriendlyText(const QString& sidText)
    {
        const QString trimmedSid = sidText.trimmed();
        if (trimmedSid == QStringLiteral("S-1-1-0")) return QStringLiteral("Everyone");
        if (trimmedSid == QStringLiteral("S-1-5-32-545")) return QStringLiteral("Users");
        if (trimmedSid == QStringLiteral("S-1-5-32-544")) return QStringLiteral("Administrators");
        if (trimmedSid == QStringLiteral("S-1-5-18")) return QStringLiteral("SYSTEM");
        if (trimmedSid == QStringLiteral("S-1-5-19")) return QStringLiteral("LOCAL SERVICE");
        if (trimmedSid == QStringLiteral("S-1-5-20")) return QStringLiteral("NETWORK SERVICE");
        return trimmedSid;
    }

    // pathLikeTextToRegex：
    // - 把带 * 和 ? 的路径通配转换为正则表达式；
    // - 用于 AppLocker 路径规则的可能命中判断。
    QRegularExpression pathLikeTextToRegex(QString text)
    {
        text = text.trimmed();
        text.replace(QStringLiteral("/"), QStringLiteral("\\"));
        text.replace(QStringLiteral("\\"), QStringLiteral("\\\\"));
        text.replace(QStringLiteral("."), QStringLiteral("\\."));
        text.replace(QStringLiteral("+"), QStringLiteral("\\+"));
        text.replace(QStringLiteral("("), QStringLiteral("\\("));
        text.replace(QStringLiteral(")"), QStringLiteral("\\)"));
        text.replace(QStringLiteral("$"), QStringLiteral("\\$"));
        text.replace(QStringLiteral("^"), QStringLiteral("\\^"));
        text.replace(QStringLiteral("{"), QStringLiteral("\\{"));
        text.replace(QStringLiteral("}"), QStringLiteral("\\}"));
        text.replace(QStringLiteral("|"), QStringLiteral("\\|"));
        text.replace(QStringLiteral("*"), QStringLiteral(".*"));
        text.replace(QStringLiteral("?"), QStringLiteral("."));
        return QRegularExpression(QStringLiteral("^%1$").arg(text), QRegularExpression::CaseInsensitiveOption);
    }

    // expandCommonEnvironmentTokens：
    // - 展开 AppLocker 路径规则里常见的环境变量；
    // - 先做一轮常见变量替换，再留给正则通配匹配。
    QString expandCommonEnvironmentTokens(QString text)
    {
        const QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
        const auto replaceToken = [&text, &env](const QString& token, const QString& envName) {
            const QString value = env.value(envName);
            if (!value.isEmpty())
            {
                text.replace(token, QDir::toNativeSeparators(value), Qt::CaseInsensitive);
            }
        };

        replaceToken(QStringLiteral("%WINDIR%"), QStringLiteral("WINDIR"));
        replaceToken(QStringLiteral("%SYSTEMROOT%"), QStringLiteral("SystemRoot"));
        replaceToken(QStringLiteral("%OSDRIVE%"), QStringLiteral("SystemDrive"));
        replaceToken(QStringLiteral("%PROGRAMFILES%"), QStringLiteral("ProgramFiles"));
        replaceToken(QStringLiteral("%PROGRAMFILES(X86)%"), QStringLiteral("ProgramFiles(x86)"));
        replaceToken(QStringLiteral("%USERPROFILE%"), QStringLiteral("USERPROFILE"));
        replaceToken(QStringLiteral("%LOCALAPPDATA%"), QStringLiteral("LOCALAPPDATA"));
        replaceToken(QStringLiteral("%APPDATA%"), QStringLiteral("APPDATA"));
        replaceToken(QStringLiteral("%TEMP%"), QStringLiteral("TEMP"));
        replaceToken(QStringLiteral("%TMP%"), QStringLiteral("TMP"));
        return text;
    }

    // isBroadPathRuleText：
    // - 判断路径规则是否过宽；
    // - 用于在 AppLocker 表格中标记风险。
    bool isBroadPathRuleText(const QString& conditionText)
    {
        const QString lower = conditionText.toLower();
        return conditionText.trimmed() == QStringLiteral("*")
            || lower.contains(QStringLiteral("\\users\\"))
            || lower.contains(QStringLiteral("\\downloads\\"))
            || lower.contains(QStringLiteral("\\desktop\\"))
            || lower.contains(QStringLiteral("\\temp\\"))
            || lower.contains(QStringLiteral("\\appdata\\local\\temp"))
            || lower.contains(QStringLiteral("\\programdata\\"))
            || lower.contains(QStringLiteral("%temp%"))
            || lower.contains(QStringLiteral("%userprofile%"))
            || lower.contains(QStringLiteral("%localappdata%"))
            || lower.contains(QStringLiteral("%appdata%"));
    }


    // auditStateText：
    // - 输入：R0 安全审计协议里的状态枚举值；
    // - 处理：把 UNKNOWN/PRESENT/ENABLED 等数字转换为 UI 可读文本；
    // - 返回：中文状态文本，未知枚举保留原始数字。
    QString auditStateText(const unsigned long stateValue)
    {
        switch (stateValue)
        {
        case KSWORD_ARK_SECURITY_AUDIT_STATE_UNKNOWN:
            return QStringLiteral("Unknown");
        case KSWORD_ARK_SECURITY_AUDIT_STATE_PRESENT:
            return QStringLiteral("Present");
        case KSWORD_ARK_SECURITY_AUDIT_STATE_ABSENT:
            return QStringLiteral("Absent");
        case KSWORD_ARK_SECURITY_AUDIT_STATE_ENABLED:
            return QStringLiteral("Enabled");
        case KSWORD_ARK_SECURITY_AUDIT_STATE_DISABLED:
            return QStringLiteral("Disabled");
        case KSWORD_ARK_SECURITY_AUDIT_STATE_UNAVAILABLE:
            return QStringLiteral("Unavailable");
        case KSWORD_ARK_SECURITY_AUDIT_STATE_DEGRADED:
            return QStringLiteral("Degraded");
        default:
            return QStringLiteral("Unknown(%1)").arg(stateValue);
        }
    }

    // boolFlagText：
    // - 输入：R0 返回的 0/1 布尔型标志；
    // - 处理：把 0/1 转成 No/Yes，异常值保留原始数字；
    // - 返回：适合摘要行展示的短文本。
    QString boolFlagText(const unsigned long flagValue)
    {
        if (flagValue == 0UL)
        {
            return QStringLiteral("No");
        }
        if (flagValue == 1UL)
        {
            return QStringLiteral("Yes");
        }
        return QStringLiteral("Value(%1)").arg(flagValue);
    }

    // ntStatusText：
    // - 输入：R0 或 wrapper 传播出的 NTSTATUS/状态码；
    // - 处理：按 8 位十六进制保留原始诊断值；
    // - 返回：0xXXXXXXXX 文本。
    QString ntStatusText(const long statusValue)
    {
        return QStringLiteral("0x%1")
            .arg(static_cast<quint32>(statusValue), 8, 16, QLatin1Char('0'))
            .toUpper();
    }

    // hexMaskText：
    // - 输入：fieldFlags/sourceMask 等无符号位图；
    // - 处理：统一格式化为十六进制，避免十进制位图难以审计；
    // - 返回：0xXXXXXXXX 文本。
    QString hexMaskText(const unsigned long maskValue)
    {
        return QStringLiteral("0x%1")
            .arg(static_cast<quint32>(maskValue), 8, 16, QLatin1Char('0'))
            .toUpper();
    }

    // fixedWideText：
    // - 输入：R0 固定长度 wchar_t 缓冲区和最大字符数；
    // - 处理：只读取第一个 NUL 之前的内容，避免把尾部填充带入 UI；
    // - 返回：trim 后的 QString，空值返回破折号。
    QString fixedWideText(const wchar_t* bufferText, const int maxCharacters)
    {
        if (bufferText == nullptr || maxCharacters <= 0)
        {
            return QStringLiteral("—");
        }

        int textLength = 0;
        while (textLength < maxCharacters && bufferText[textLength] != L'\0')
        {
            ++textLength;
        }

        const QString convertedText = QString::fromWCharArray(bufferText, textLength).trimmed();
        return convertedText.isEmpty() ? QStringLiteral("—") : convertedText;
    }

    // r0IoMessageText：
    // - 输入：ArkDriverClient 返回的原始 io.message；
    // - 处理：把 DeviceIoControl/version/空消息等底层字符串归一成人可读说明；
    // - 返回：适合放入平台安全表格“说明”列的中文文本。
    QString r0IoMessageText(const std::string& messageText)
    {
        if (messageText.empty())
        {
            return QStringLiteral("无额外驱动消息");
        }

        const QString rawText = QString::fromStdString(messageText).trimmed();
        if (rawText.contains(QStringLiteral("DeviceIoControl"), Qt::CaseInsensitive))
        {
            return QStringLiteral("驱动接口调用失败或当前驱动版本不支持该安全审计入口");
        }
        if (rawText.contains(QStringLiteral("unsupported"), Qt::CaseInsensitive) ||
            rawText.contains(QStringLiteral("not implemented"), Qt::CaseInsensitive))
        {
            return QStringLiteral("当前驱动版本尚未提供该安全审计入口");
        }
        if (rawText.startsWith(QStringLiteral("version="), Qt::CaseInsensitive))
        {
            return QStringLiteral("驱动已返回结构化安全审计数据");
        }
        return rawText.isEmpty() ? QStringLiteral("无额外驱动消息") : rawText;
    }

    // ioSummaryText：
    // - 输入：ArkDriverClient 标准 IoResult；
    // - 处理：合并传输状态、Win32 错误、NTSTATUS、返回字节数和友好说明；
    // - 返回：单行诊断文本，便于平台安全表格展示。
    QString ioSummaryText(const ksword::ark::IoResult& ioResult)
    {
        QStringList parts;
        parts << QStringLiteral("ok=%1").arg(ioResult.ok ? QStringLiteral("true") : QStringLiteral("false"));
        parts << QStringLiteral("win32=%1").arg(ioResult.win32Error);
        parts << QStringLiteral("nt=%1").arg(ntStatusText(ioResult.ntStatus));
        parts << QStringLiteral("bytes=%1").arg(ioResult.bytesReturned);
        parts << QStringLiteral("说明=%1").arg(r0IoMessageText(ioResult.message));
        return parts.join(QStringLiteral(" | "));
    }

    // collapseSpaces：
    // - 压缩文本中的多余空白；
    // - 便于表格展示。
    QString collapseSpaces(QString text)
    {
        text = text.simplified();
        return text;
    }

    // appLockerPowerShellPrelude：显式定位和加载模块，避免自动加载和 PSModulePath 差异。
    QString appLockerPowerShellPrelude()
    {
        return QStringLiteral(
            "$module=Get-Module -ListAvailable -Name AppLocker | Select-Object -First 1;"
            "if($null -eq $module){throw 'AppLocker PowerShell 模块不可用'};"
            "Import-Module -Name $module.Path -ErrorAction Stop;"
            "foreach($commandName in @('Get-AppLockerPolicy','Set-AppLockerPolicy','Test-AppLockerPolicy')){"
            "if($null -eq (Get-Command $commandName -ErrorAction SilentlyContinue)){throw ('AppLocker 模块未提供必需命令: '+$commandName)}};");
    }

    // jsonValueToText：
    // - 将 JSON 值转换为展示文本；
    // - 对数组和对象做紧凑化回退，避免丢信息。
    QString jsonValueToText(const QJsonValue& value)
    {
        switch (value.type())
        {
        case QJsonValue::String:
            return value.toString();
        case QJsonValue::Double:
            return QString::number(value.toDouble());
        case QJsonValue::Bool:
            return value.toBool() ? QStringLiteral("True") : QStringLiteral("False");
        case QJsonValue::Array:
            return QString::fromUtf8(QJsonDocument(value.toArray()).toJson(QJsonDocument::Compact));
        case QJsonValue::Object:
            return QString::fromUtf8(QJsonDocument(value.toObject()).toJson(QJsonDocument::Compact));
        case QJsonValue::Null:
        case QJsonValue::Undefined:
        default:
            return QString();
        }
    }

    // classifyCodeIntegrityVerdict：
    // - 根据事件消息和级别做允许/阻止/审计粗分类；
    // - 仅做展示用途，不作为系统判定。
    QString classifyCodeIntegrityVerdict(const QString& messageText, const QString& levelText)
    {
        const QString lower = messageText.toLower();
        if (lower.contains(QStringLiteral("audit")) || lower.contains(QStringLiteral("审计")) || lower.contains(QStringLiteral("would have been blocked")))
        {
            return QStringLiteral("审计");
        }
        if (lower.contains(QStringLiteral("block")) || lower.contains(QStringLiteral("deny")) || lower.contains(QStringLiteral("阻止")) || lower.contains(QStringLiteral("not allowed")))
        {
            return QStringLiteral("阻止");
        }
        if (lower.contains(QStringLiteral("allow")) || lower.contains(QStringLiteral("loaded")) || lower.contains(QStringLiteral("允许")))
        {
            return QStringLiteral("允许");
        }
        if (levelText.contains(QStringLiteral("warning"), Qt::CaseInsensitive))
        {
            return QStringLiteral("审计");
        }
        return QStringLiteral("事件");
    }

    struct AppLockerXmlReadResult
    {
        bool ok = false;
        QString xml;
        QString diagnostic;
    };
    struct AppLockerXmlPrepared
    {
        bool valid = false;
        QString parserError;
        QString script;
    };

    AppLockerXmlPrepared prepareAppLockerXmlValue(const QStringList& original, const ks::ui::AsyncOperationToken& token)
    {
        if (token.isCanceled()) return {};
        const QString xml = original.join(QString()).trimmed();
        QXmlStreamReader reader(xml);
        QString root;
        while (!reader.atEnd())
        {
            reader.readNext();
            if (root.isEmpty() && reader.isStartElement()) root = reader.name().toString();
            if (token.isCanceled()) return {};
        }
        if (reader.hasError() || root.compare(QStringLiteral("AppLockerPolicy"), Qt::CaseInsensitive) != 0)
            return {false, reader.hasError() ? reader.errorString() : QString(), {}};
        const QString encoded = QString::fromLatin1(xml.toUtf8().toBase64());
        if (token.isCanceled()) return {};
        const QString script = appLockerPowerShellPrelude() + QStringLiteral(
            "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);"
            "try {"
            "  $xml=[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('%1'));"
            "  Set-AppLockerPolicy -XmlPolicy $xml -ErrorAction Stop;"
            "  Write-Output '__OK__'"
            "} catch { Write-Output '__ERROR__'; Write-Output $_.Exception.Message; exit 1 }")
            .arg(encoded);
        return {true, {}, script};
    }

    // collectElementSummary：
    // - 递归收集 XML 元素名称与属性摘要；
    // - reader 必须位于 StartElement 上；
    // - 返回格式类似 "FilePathCondition Path=C:\\*"。
    QString collectElementSummary(QXmlStreamReader& reader)
    {
        const QString elementName = reader.name().toString();
        QStringList fragments;
        const auto attributes = reader.attributes();
        for (const QXmlStreamAttribute& attribute : attributes)
        {
            fragments.push_back(QStringLiteral("%1=%2")
                .arg(attribute.name().toString(), attribute.value().toString()));
        }

        while (reader.readNextStartElement())
        {
            fragments.push_back(collectElementSummary(reader));
        }

        if (fragments.isEmpty())
        {
            return elementName;
        }
        return QStringLiteral("%1 %2").arg(elementName, fragments.join(QStringLiteral(" | ")));
    }

    // fillTable：
    // - 以纯文本二维数组重建 QTableWidget；
    // - headers 为列标题。
    void fillTable(
        QTableWidget* table,
        const QStringList& headers,
        const QVector<QStringList>& rows,
        const QVector<QVariant>& firstColumnUserData = {})
    {
        if (table == nullptr)
        {
            return;
        }

        const bool sortingEnabled = table->isSortingEnabled();
        table->setSortingEnabled(false);
        table->clear();
        table->setColumnCount(headers.size());
        table->setRowCount(rows.size());
        table->setHorizontalHeaderLabels(headers);

        for (int row = 0; row < rows.size(); ++row)
        {
            const QStringList& values = rows.at(row);
            for (int column = 0; column < headers.size(); ++column)
            {
                const QString cellText = column < values.size() ? values.at(column) : QString();
                QTableWidgetItem* item = makeReadOnlyItem(cellText);
                if (column == 0 && row < firstColumnUserData.size())
                {
                    item->setData(Qt::UserRole, firstColumnUserData.at(row));
                }
                table->setItem(row, column, item);
            }
        }

        table->setSortingEnabled(sortingEnabled);
        if (table->horizontalHeader() != nullptr)
        {
            table->horizontalHeader()->setStretchLastSection(true);
        }
    }

    // selectTableContextRow：同步右键命中的行，空白区域返回 -1。
    int selectTableContextRow(QTableView* table, const QPoint& localPosition)
    {
        if (table == nullptr)
        {
            return -1;
        }

        const QModelIndex index = table->indexAt(localPosition);
        if (!index.isValid())
        {
            return -1;
        }

        table->setCurrentIndex(index);
        if (table->selectionModel() != nullptr && !table->selectionModel()->isRowSelected(index.row(), QModelIndex()))
        {
            table->selectRow(index.row());
        }
        return index.row();
    }

    // tableCellText：安全读取表格单元格的显示文本。
    QString tableCellText(const QTableView* table, const int row, const int column)
    {
        if (table == nullptr || row < 0 || column < 0)
        {
            return QString();
        }
        if (table->model() == nullptr) return {};
        const QModelIndex index = table->model()->index(row, column);
        const QVariant raw = index.data(Qt::EditRole);
        return (raw.isValid() ? raw : index.data(Qt::DisplayRole)).toString().trimmed();
    }

    // singleSelectedRow：
    // - 作用：判断表格是否“恰好选中一行，且这一行就是当前行”；
    // - 调用：动作行按钮在点击时和刷新可用状态时调用，传入目标表格；
    // - 返回：满足条件时返回该行在视图模型中的行号，否则返回 -1。
    // 编辑、删除处理函数读取的是当前行，多选时只会作用于其中一行，因此按钮只在单选时可用。
    int singleSelectedRow(const QTableView* table)
    {
        if (table == nullptr || table->model() == nullptr || table->selectionModel() == nullptr)
        {
            return -1;
        }

        // selectedRows：整行被选中的行列表；ExtendedSelection 下可能有多行。
        const QModelIndexList selectedRows = table->selectionModel()->selectedRows();
        // currentIndex：处理函数实际读取的当前行。
        const QModelIndex currentIndex = table->selectionModel()->currentIndex();
        if (selectedRows.size() != 1 || !currentIndex.isValid())
        {
            return -1;
        }

        // 唯一选中行必须与当前行一致，避免按钮作用到一个没有高亮的行。
        const int selectedRow = selectedRows.first().row();
        return currentIndex.row() == selectedRow ? selectedRow : -1;
    }

    // createTableActionIconButton：
    // - 作用：创建表格动作行里的纯图标按钮，统一使用 theme.h 的紧凑图标尺寸并写入悬停释义；
    // - 调用：createTableActionIconButton(父控件, ":/Icon/xxx.svg", 释义文本)；
    // - 传入：parent 为父控件，iconPath 为 qrc 图标路径，toolTipText 为悬停释义；
    // - 返回：以 parent 为父对象的新按钮；配色由 initializeUi 统一登记。
    QPushButton* createTableActionIconButton(QWidget* parent, const QString& iconPath, const QString& toolTipText)
    {
        auto* button = new QPushButton(QIcon(iconPath), QString(), parent);
        button->setToolTip(toolTipText);
        // 纯图标按钮只使用共享的 28/16 紧凑尺寸，工具行归一化会据此保持方形。
        KswordTheme::ApplyCompactIconButtonMetrics(button);
        return button;
    }

    // AsrRuleCatalogEntry：ASR 规则目录中的一项。
    struct AsrRuleCatalogEntry
    {
        const char* guidText;          // guidText：规则 GUID，小写、不带花括号。
        const char16_t* chineseName;   // chineseName：中文规则名（语言包源文本），显示前经 ks::i18n::sourceText 翻译。
    };

    // kAsrRuleCatalog：攻击面减少（ASR）规则 GUID 与名称对照表，共 19 条。
    // 来源：https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
    // 日期：2026-12-14 版；只收录该页列出的 GUID，不得凭记忆增删改。
    // 每行上方注释为官方英文原名，即语言包 en-US 中对应中文名的值。
    // 官方备注：LSASS 凭据窃取规则与 Office 代码注入规则不支持警告（Warn）模式。
    constexpr AsrRuleCatalogEntry kAsrRuleCatalog[] = {
        // Block abuse of exploited vulnerable signed drivers (Device)
        { "56a863a9-875e-4185-98a7-b882c64b5ce5", u"阻止滥用被利用的有漏洞签名驱动（设备）" },
        // Block credential stealing from the Windows local security authority subsystem
        { "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", u"阻止从 Windows 本地安全机构子系统窃取凭据" },
        // Block persistence through WMI event subscription
        { "e6db77e5-3df2-4cf1-b95a-636979351e5b", u"阻止通过 WMI 事件订阅实现持久化" },
        // Block Adobe Reader from creating child processes
        { "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c", u"阻止 Adobe Reader 创建子进程" },
        // Block all Office applications from creating child processes
        { "d4f940ab-401b-4efc-aadc-ad5f3c50688a", u"阻止所有 Office 应用创建子进程" },
        // Block executable content from email client and webmail
        { "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", u"阻止来自邮件客户端和网页邮箱的可执行内容" },
        // Block executable files from running unless they meet a prevalence, age, or trusted list criterion
        { "01443614-cd74-433a-b99e-2ecdc07bfc25", u"阻止运行不满足普及度、存在时长或受信任列表条件的可执行文件" },
        // Block execution of potentially obfuscated scripts
        { "5beb7efe-fd9a-4556-801d-275e5ffc04cc", u"阻止执行可能经过混淆的脚本" },
        // Block JavaScript or VBScript from launching downloaded executable content
        { "d3e037e1-3eb8-44c8-a917-57927947596d", u"阻止 JavaScript 或 VBScript 启动已下载的可执行内容" },
        // Block Office applications from creating executable content
        { "3b576869-a4ec-4529-8536-b80a7769e899", u"阻止 Office 应用创建可执行内容" },
        // Block Office applications from injecting code into other processes
        { "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", u"阻止 Office 应用向其他进程注入代码" },
        // Block Office communication application from creating child processes
        { "26190899-1602-49e8-8b27-eb1d0a1ce869", u"阻止 Office 通信应用创建子进程" },
        // Block process creations originating from PSExec and WMI commands
        { "d1e49aac-8f56-4280-b9ba-993a6d77406c", u"阻止源自 PSExec 和 WMI 命令的进程创建" },
        // Block rebooting machine in Safe Mode
        { "33ddedf1-c6e0-47cb-833e-de6133960387", u"阻止将计算机重启到安全模式" },
        // Block untrusted and unsigned processes that run from USB
        { "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", u"阻止从 USB 运行的不受信任和未签名进程" },
        // Block use of copied or impersonated system tools
        { "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb", u"阻止使用复制或仿冒的系统工具" },
        // Block Webshell creation for Servers
        { "a8f5898e-1dc8-49a9-9878-85004b8a61e6", u"阻止在服务器上创建 Webshell" },
        // Block Win32 API calls from Office macros
        { "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b", u"阻止 Office 宏调用 Win32 API" },
        // Use advanced protection against ransomware
        { "c1db55ab-c21a-4637-bb3f-a12568109d35", u"使用高级勒索软件防护" }
    };

    // asrRuleChineseName：
    // - 作用：按 GUID 在 kAsrRuleCatalog 中查找中文规则名；
    // - 传入：guidText 为规则 GUID，大小写不限，可带花括号和首尾空白；
    // - 返回：找到时返回中文名源文本（调用方显示前再翻译），找不到返回空串。
    QString asrRuleChineseName(const QString& guidText)
    {
        // normalizedGuid：去掉花括号和空白并转小写，便于与目录逐项比较。
        QString normalizedGuid = guidText.trimmed().toLower();
        normalizedGuid.remove(QLatin1Char('{'));
        normalizedGuid.remove(QLatin1Char('}'));
        for (const AsrRuleCatalogEntry& entry : kAsrRuleCatalog)
        {
            if (normalizedGuid == QLatin1String(entry.guidText))
            {
                return QString::fromUtf16(entry.chineseName);
            }
        }
        return QString();
    }

    // asrRuleIdFromSettingName：
    // - 作用：从 Defender 表“字段”列的 “ASR <GUID>” 文本中取出 GUID；
    // - 传入：settingName 为字段列原文；
    // - 返回：匹配时返回 GUID 原文，不是 ASR 行时返回空串。
    QString asrRuleIdFromSettingName(const QString& settingName)
    {
        // asrPattern：与 editDefenderSetting / deleteDefenderSetting 使用的格式一致。
        static const QRegularExpression asrPattern(QStringLiteral("^ASR\\s+([0-9A-Fa-f-]{36})$"));
        const QRegularExpressionMatch asrMatch = asrPattern.match(settingName.trimmed());
        return asrMatch.hasMatch() ? asrMatch.captured(1) : QString();
    }

    // defenderDetailDisplayText：
    // - 作用：生成 Defender 表“说明”列的展示文本；已收录的 ASR 规则显示中文规则名；
    // - 传入：nameText 为字段列原文（含 GUID），detailText 为采集到的原始说明；
    // - 返回：已收录的 ASR 规则返回中文名源文本，表格模型显示时经语言包翻译；其余行返回原说明。
    // 字段列仍保留 “ASR <GUID>”，复制和导出的数据里 GUID 不会丢失。
    QString defenderDetailDisplayText(const QString& nameText, const QString& detailText)
    {
        const QString ruleId = asrRuleIdFromSettingName(nameText);
        if (ruleId.isEmpty())
        {
            return detailText;
        }
        const QString ruleName = asrRuleChineseName(ruleId);
        return ruleName.isEmpty() ? detailText : ruleName;
    }
}

namespace ks::misc
{
    ApplicationControlPage::ApplicationControlPage(QWidget* parent)
        : QWidget(parent)
    {
        m_appLockerXmlRead = new ks::ui::AsyncOperation(this);
        m_appLockerXmlPrepare = new ks::ui::AsyncOperation(this);
        m_wdacXmlRead = new ks::ui::AsyncOperation(this);
        m_wdacXmlSave = new ks::ui::AsyncOperation(this);
        const QPointer<ApplicationControlPage> guard(this);
        m_appLockerXmlRead->setStateChangedCallback([guard]() {
            if (!guard || !guard->m_appLockerReadPending || guard->m_appLockerXmlRead->isBusy()) return;
            guard->m_appLockerReadPending = false;
            guard->setPolicyEditorBusy(false);
            if (guard) QMessageBox::warning(guard, QStringLiteral("编辑 AppLocker 策略"),
                QStringLiteral("无法读取本地 AppLocker 策略。\n%1").arg(QStringLiteral("未返回额外错误信息。")));
        });
        m_appLockerXmlPrepare->setStateChangedCallback([guard]() {
            if (!guard || !guard->m_appLockerPreparePending || guard->m_appLockerXmlPrepare->isBusy()) return;
            guard->m_appLockerPreparePending = false;
            guard->setPolicyEditorBusy(false);
            if (guard) QMessageBox::warning(guard, QStringLiteral("编辑 AppLocker 策略"),
                QStringLiteral("策略验证未能完成，未提交更改。请重试。"));
        });
        m_wdacXmlRead->setStateChangedCallback([guard]() {
            if (!guard || !guard->m_wdacReadPending || guard->m_wdacXmlRead->isBusy()) return;
            guard->m_wdacReadPending = false;
            const QString path = guard->m_wdacIoPath;
            guard->finishWdacLoadingDialog();
            if (!guard) return;
            guard->setPolicyEditorBusy(false);
            if (guard) QMessageBox::warning(guard, QStringLiteral("编辑 WDAC 策略"), QStringLiteral("无法读取：%1").arg(path));
        });
        m_wdacXmlSave->setStateChangedCallback([guard]() {
            if (!guard || !guard->m_wdacSavePending || guard->m_wdacXmlSave->isBusy()) return;
            guard->m_wdacSavePending = false;
            const QString path = guard->m_wdacIoPath;
            guard->setPolicyEditorBusy(false);
            if (guard) QMessageBox::warning(guard, QStringLiteral("编辑 WDAC 策略"),
                QStringLiteral("保存结果未能回传，请重新读取源 XML 核对实际结果：%1").arg(path));
        });
        initializeUi();
        refreshAsync();
    }

    ApplicationControlPage::~ApplicationControlPage()
    {
        // 页面关闭时让后台只读刷新在下一个阶段边界停止，不再启动剩余 PowerShell；
        // 回投仍由 QPointer 守卫丢弃，配置写入不受此标记影响。
        if (m_refreshRunFlag)
        {
            m_refreshRunFlag->cancelRequested.store(true);
        }
        // Closing the GUI gate does not cancel an already accepted atomic save.
        if (m_appLockerXmlRead) m_appLockerXmlRead->close();
        if (m_appLockerXmlPrepare) m_appLockerXmlPrepare->close();
        if (m_wdacXmlRead) m_wdacXmlRead->close();
        if (m_wdacXmlSave) m_wdacXmlSave->close();

        // 子控件随后由 QWidget 析构逐个删除，动作行按钮可能先于表格被删除；
        // 先断开表格选中/模型信号到本页的连接，避免析构途中再回调按钮状态计算。
        for (QTableView* table : { m_appLockerTable, m_defenderTable })
        {
            if (table == nullptr)
            {
                continue;
            }
            if (table->selectionModel() != nullptr)
            {
                QObject::disconnect(table->selectionModel(), nullptr, this, nullptr);
            }
            if (table->model() != nullptr)
            {
                QObject::disconnect(table->model(), nullptr, this, nullptr);
            }
        }
    }

    void ApplicationControlPage::finishWdacLoadingDialog()
    {
        const auto dialog = m_wdacLoadingDialog;
        m_wdacLoadingDialog.clear();
        if (!dialog) return;
        QObject::disconnect(dialog.data(), nullptr, this, nullptr);
        dialog->close();
        if (dialog) dialog->deleteLater();
    }

    void ApplicationControlPage::setPolicyEditorBusy(bool busy)
    {
        if (m_policyEditorBusy == busy) return;
        m_policyEditorBusy = busy;
        m_pendingMutationCount = std::max(0, m_pendingMutationCount + (busy ? 1 : -1));
        const bool idle = m_pendingMutationCount == 0;
        const QPointer<ApplicationControlPage> guard(this);
        if (m_refreshButton) m_refreshButton->setEnabled(idle && !m_refreshInFlight);
        if (!guard) return;
        if (m_exportButton) m_exportButton->setEnabled(idle && !m_refreshInFlight);
        if (!guard) return;
        if (m_appLockerEditButton) m_appLockerEditButton->setEnabled(idle && m_appLockerModuleAvailable);
        if (!guard) return;
        if (m_wdacEditButton) m_wdacEditButton->setEnabled(idle);
        if (!guard) return;
        // Defender 编辑按钮与三张表的新增/编辑/删除按钮还取决于选中行，统一由该函数计算。
        updateTableActionButtons();
    }

    void ApplicationControlPage::updateTableActionButtons()
    {
        // idle：没有配置写入或策略编辑流程在进行；各处理函数入口也会做同样的检查。
        const bool idle = m_pendingMutationCount == 0;
        // canModifyAppLocker：与 AppLocker 右键菜单的 canModify 条件相同。
        const bool canModifyAppLocker = m_appLockerModuleAvailable && idle;
        // appLockerRowSelected / defenderRowSelected：对应右键菜单“命中一行”的条件，按钮要求恰好选中一行。
        const bool appLockerRowSelected = singleSelectedRow(m_appLockerTable) >= 0;
        const bool defenderRowSelected = singleSelectedRow(m_defenderTable) >= 0;

        // buttonStates：每个按钮与它应有的可用状态；按钮尚未创建时跳过。
        const std::pair<QPushButton*, bool> buttonStates[] = {
            { m_appLockerAddRuleButton, canModifyAppLocker },
            { m_appLockerEditRuleButton, canModifyAppLocker && appLockerRowSelected },
            { m_appLockerDeleteRuleButton, canModifyAppLocker && appLockerRowSelected },
            { m_wdacAddPolicyButton, idle },
            { m_wdacDeletePolicyButton, idle },
            { m_defenderAddAsrButton, idle },
            { m_defenderEditButton, idle && defenderRowSelected },
            { m_defenderDeleteButton, idle && defenderRowSelected }
        };

        // 逐个写入可用状态；与本文件其他状态更新一样，每步后确认页面仍然存在。
        const QPointer<ApplicationControlPage> guard(this);
        for (const auto& [button, enabled] : buttonStates)
        {
            if (button != nullptr && button->isEnabled() != enabled)
            {
                button->setEnabled(enabled);
            }
            if (!guard) return;
        }
    }

    void ApplicationControlPage::bindTableActionState(QTableView* table)
    {
        if (table == nullptr || table->model() == nullptr || table->selectionModel() == nullptr)
        {
            return;
        }

        // 选中集合或当前行变化时重新计算按钮状态，保证按钮与右键菜单看到的选中行一致。
        connect(table->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this]() {
            updateTableActionButtons();
        });
        connect(table->selectionModel(), &QItemSelectionModel::currentChanged, this, [this]() {
            updateTableActionButtons();
        });

        // 刷新结果整表替换时 Qt 会静默清空选中，不发 selectionChanged，这里补一次计算。
        connect(table->model(), &QAbstractItemModel::modelReset, this, [this]() {
            updateTableActionButtons();
        });
    }

    void ApplicationControlPage::initializeUi()
    {
        m_rootLayout = new QVBoxLayout(this);
        ks::ui::StyleWorkspacePage(this);
        m_rootLayout->setSpacing(0); // 公共操作带直接连接策略结果Tab，内部章节间距仍由子页负责。

        m_toolbarWidget = new QWidget(this);
        // 页面公共动作采用单条工具带，子页的策略与结果区域不再重复铺背景。
        ks::ui::StylePrimaryToolbar(m_toolbarWidget);
        // 工具带分两层：上层是动作与状态行，下层是刷新/写入进度行（空闲时隐藏、不占位）。
        auto* toolbarColumn = new QVBoxLayout(m_toolbarWidget);
        toolbarColumn->setContentsMargins(16, 12, 16, 12);
        toolbarColumn->setSpacing(8);
        auto* toolbarLayout = new QHBoxLayout();
        toolbarLayout->setContentsMargins(0, 0, 0, 0);
        toolbarLayout->setSpacing(8);
        toolbarColumn->addLayout(toolbarLayout);

        m_refreshButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_refresh.svg")), QStringLiteral("刷新"), m_toolbarWidget);
        m_refreshButton->setToolTip(QStringLiteral("重新采集 AppLocker / WDAC / Defender / 事件日志"));
        m_exportButton = new QPushButton(QIcon(QStringLiteral(":/Icon/log_export.svg")), QStringLiteral("导出 TSV"), m_toolbarWidget);
        m_exportButton->setToolTip(QStringLiteral("导出当前页主表格为 TSV"));
        m_statusLabel = new QLabel(QStringLiteral("状态: 正在加载…"), m_toolbarWidget);
        m_statusLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        m_statusLabel->setWordWrap(true);
        m_statusLabel->setMinimumWidth(0);

        toolbarLayout->addWidget(m_refreshButton);
        toolbarLayout->addWidget(m_exportButton);
        toolbarLayout->addStretch(1);
        toolbarLayout->addWidget(m_statusLabel);
        ks::ui::NormalizeToolbarRow(toolbarLayout);

        // 进度行：刷新时显示“第几步 / 共几步”并可取消，配置写入时显示忙碌状态；
        // 同一行在多次刷新、写入之间复用，显示决策由 ToolbarProgressPresenter 负责。
        m_toolbarProgressStrip = new ks::ui::InlineProgressStrip(m_toolbarWidget);
        m_toolbarProgressStrip->setCancelToolTip(ks::i18n::displayText(
            QStringLiteral("停止刷新，当前步骤结束后保留上次结果")));
        toolbarColumn->addWidget(m_toolbarProgressStrip);
        m_toolbarProgress = std::make_unique<application_control::ToolbarProgressPresenter>(m_toolbarProgressStrip);
        m_rootLayout->addWidget(m_toolbarWidget, 0);

        m_tabWidget = new QTabWidget(this);
        ks::ui::StyleJoinedResultTabs(m_tabWidget, m_toolbarWidget);
        m_rootLayout->addWidget(m_tabWidget, 1);

        const auto translator = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
        m_appLockerModel = new ControlValueTableModel({QStringLiteral("规则集合"), QStringLiteral("Action"),
            QStringLiteral("User"), QStringLiteral("SID"), QStringLiteral("条件类型"),
            QStringLiteral("路径 / 发布者 / Hash"), QStringLiteral("描述"), QStringLiteral("风险")}, translator, this);
        m_policyFileModel = new ControlValueTableModel({QStringLiteral("文件路径"), QStringLiteral("存在"),
            QStringLiteral("大小"), QStringLiteral("修改时间"), QStringLiteral("策略数量"), QStringLiteral("说明")}, translator, this);
        m_eventModel = new ControlValueTableModel({QStringLiteral("时间"), QStringLiteral("事件 ID"),
            QStringLiteral("级别"), QStringLiteral("判定"), QStringLiteral("消息")}, translator, this);
        m_defenderModel = new ControlValueTableModel({QStringLiteral("字段"), QStringLiteral("值"), QStringLiteral("说明")}, translator, this);
        m_platformModel = new ControlValueTableModel({QStringLiteral("字段"), QStringLiteral("值"), QStringLiteral("说明")}, translator, this);

        m_appLockerPage = buildAppLockerPage();
        m_wdacPage = buildWdacPage();
        m_defenderPage = buildDefenderPage();
        m_platformPage = buildPlatformPage();
        m_eventPage = buildEventLogPage();
        m_fileDiagnosisPage = buildFileDiagnosisPage();

        m_navigationTabs.add(kApplicationControlPageNavigation[0], m_tabWidget, m_appLockerPage, QIcon(QStringLiteral(":/Icon/process_details.svg")));
        m_navigationTabs.add(kApplicationControlPageNavigation[1], m_tabWidget, m_wdacPage, QIcon(QStringLiteral(":/Icon/disk_storage.svg")));
        m_navigationTabs.add(kApplicationControlPageNavigation[2], m_tabWidget, m_defenderPage, QIcon(QStringLiteral(":/Icon/process_details.svg")));
        m_navigationTabs.add(kApplicationControlPageNavigation[3], m_tabWidget, m_platformPage, QIcon(QStringLiteral(":/Icon/process_details.svg")));
        m_navigationTabs.add(kApplicationControlPageNavigation[4], m_tabWidget, m_eventPage, QIcon(QStringLiteral(":/Icon/process_details.svg")));
        m_navigationTabs.add(kApplicationControlPageNavigation[5], m_tabWidget, m_fileDiagnosisPage, QIcon(QStringLiteral(":/Icon/process_details.svg")));

        // 明确登记本页的普通操作，不改策略权限、启用状态与写入确认。
        for (QPushButton* button : { m_refreshButton, m_exportButton, m_appLockerEditButton,
            m_wdacEditButton, m_defenderEditButton, m_fileBrowseButton, m_fileDiagnoseButton,
            m_appLockerAddRuleButton, m_appLockerEditRuleButton, m_wdacAddPolicyButton, m_defenderAddAsrButton })
        {
            ks::ui::ApplyFlatButtonTheme(button, ks::ui::FlatButtonTone::Neutral,
                ks::ui::FlatButtonAppearance::Solid);
        }

        // 删除类动作使用共享危险语义，与普通动作在外观上区分。
        for (QPushButton* button : { m_appLockerDeleteRuleButton, m_wdacDeletePolicyButton, m_defenderDeleteButton })
        {
            ks::ui::ApplyFlatButtonTheme(button, ks::ui::FlatButtonTone::Danger,
                ks::ui::FlatButtonAppearance::Solid);
        }

        // 首次按当前状态计算动作行按钮：AppLocker 模块状态未知前保持禁用，单行动作等待选中。
        updateTableActionButtons();

        connect(m_tabWidget, &QTabWidget::currentChanged, this, [this]() { presentVisibleSnapshot(); });
        connect(m_refreshButton, &QPushButton::clicked, this, [this]() { refreshAsync(); });
        connect(m_exportButton, &QPushButton::clicked, this, [this]() { exportCurrentTableTsv(); });
    }

    QWidget* ApplicationControlPage::buildAppLockerPage()
    {
        auto* page = new QWidget(this);
        auto* layout = new QVBoxLayout(page);
        // 策略摘要和原表格共用无描边工作面，保留各页的列表高度分配。
        layout->setContentsMargins(16, 16, 16, 16);
        layout->setSpacing(12);
        ks::ui::StylePrimaryContentPanel(page, false);

        m_appLockerSummary = new ks::ui::StructuredFieldView(page);

        m_appLockerSummary->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("AppLocker 摘要会在后台刷新后显示。")));
        m_appLockerSummary->setMaximumHeight(160);

        auto* actionRow = new QWidget(page);
        auto* actionLayout = new QHBoxLayout(actionRow);
        actionLayout->setContentsMargins(0, 0, 0, 0);
        m_appLockerEditButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_details.svg")), QStringLiteral("编辑策略…"), actionRow);
        m_appLockerEditButton->setToolTip(QStringLiteral("读取本地 AppLocker XML 策略并在确认后写回。需要管理员权限。"));
        m_appLockerEditButton->setEnabled(false);
        // 规则级动作与表格右键菜单一一对应，避免用户只能靠右键发现新增、编辑、删除。
        m_appLockerAddRuleButton = createTableActionIconButton(actionRow,
            QStringLiteral(":/Icon/plus.svg"),
            QStringLiteral("新增一条本地 AppLocker 路径规则，需要管理员权限"));
        m_appLockerEditRuleButton = createTableActionIconButton(actionRow,
            QStringLiteral(":/Icon/rxpf_write.svg"),
            QStringLiteral("编辑表格中选中的一条规则，需先选中一行"));
        m_appLockerDeleteRuleButton = createTableActionIconButton(actionRow,
            QStringLiteral(":/Icon/log_clear.svg"),
            QStringLiteral("从本地策略删除选中的一条规则，删除前会确认"));
        actionLayout->addWidget(m_appLockerEditButton);
        actionLayout->addWidget(m_appLockerAddRuleButton);
        actionLayout->addWidget(m_appLockerEditRuleButton);
        actionLayout->addWidget(m_appLockerDeleteRuleButton);
        actionLayout->addStretch(1);
        ks::ui::NormalizeToolbarRow(actionLayout);

        m_appLockerTable = new ks::ui::TableActionTableView(page);
        attachControlModel(m_appLockerTable, m_appLockerModel);
        // 执行规则增删值得保存前后策略，保留快照对比。
        ks::ui::SetTableActionBarMode(m_appLockerTable, ks::ui::TableActionBarMode::Full);
        initializeTable(m_appLockerTable, true);
        m_appLockerTable->setContextMenuPolicy(Qt::CustomContextMenu);
        // 选中行变化时同步编辑、删除按钮的可用状态。
        bindTableActionState(m_appLockerTable);

        layout->addWidget(m_appLockerSummary, 0);
        layout->addWidget(actionRow, 0);
        layout->addWidget(m_appLockerTable, 1);
        connect(m_appLockerEditButton, &QPushButton::clicked, this, [this]() { editAppLockerPolicy(); });
        // 三个规则按钮直接调用右键菜单使用的同一组处理函数。
        connect(m_appLockerAddRuleButton, &QPushButton::clicked, this, [this]() { addAppLockerRule(); });
        connect(m_appLockerEditRuleButton, &QPushButton::clicked, this, [this]() {
            // row：点击时冻结的唯一选中行，传给编辑函数作为目标规则。
            const int row = singleSelectedRow(m_appLockerTable);
            if (row >= 0)
            {
                editAppLockerRule(row);
            }
        });
        connect(m_appLockerDeleteRuleButton, &QPushButton::clicked, this, [this]() {
            // 删除函数读取当前行；这里先确认当前行就是唯一选中行。
            if (singleSelectedRow(m_appLockerTable) >= 0)
            {
                deleteAppLockerRule();
            }
        });
        connect(m_appLockerTable, &QTableView::customContextMenuRequested, this, [this](const QPoint& localPosition) {
            showAppLockerContextMenu(localPosition);
        });
        return page;
    }

    QWidget* ApplicationControlPage::buildWdacPage()
    {
        auto* page = new QWidget(this);
        auto* layout = new QVBoxLayout(page);
        layout->setContentsMargins(16, 16, 16, 16);
        layout->setSpacing(12);
        ks::ui::StylePrimaryContentPanel(page, false);

        m_wdacSummary = new ks::ui::StructuredFieldView(page);

        m_wdacSummary->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("WDAC / Code Integrity 摘要会在后台刷新后显示。")));
        m_wdacSummary->setMaximumHeight(160);

        auto* actionRow = new QWidget(page);
        auto* actionLayout = new QHBoxLayout(actionRow);
        actionLayout->setContentsMargins(0, 0, 0, 0);
        m_wdacEditButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_details.svg")), QStringLiteral("编辑策略 XML…"), actionRow);
        m_wdacEditButton->setToolTip(QStringLiteral("编辑 WDAC 源 XML；可选择编译并通过 CiTool 部署。部署前请确认策略经过验证。"));
        // 新增、删除与表格右键菜单对应；编辑沿用左侧已有的“编辑策略 XML…”。
        m_wdacAddPolicyButton = createTableActionIconButton(actionRow,
            QStringLiteral(":/Icon/plus.svg"),
            QStringLiteral("新建一个 WDAC 源策略 XML 草稿并打开编辑"));
        m_wdacDeletePolicyButton = createTableActionIconButton(actionRow,
            QStringLiteral(":/Icon/log_clear.svg"),
            QStringLiteral("选择并删除一个 WDAC 源策略 XML，已部署的策略不会随之卸载"));
        actionLayout->addWidget(m_wdacEditButton);
        actionLayout->addWidget(m_wdacAddPolicyButton);
        actionLayout->addWidget(m_wdacDeletePolicyButton);
        actionLayout->addStretch(1);
        ks::ui::NormalizeToolbarRow(actionLayout);

        m_policyFileTable = new ks::ui::TableActionTableView(page);
        attachControlModel(m_policyFileTable, m_policyFileModel);
        // 活动 WDAC 策略列表需要对比部署前后状态。
        ks::ui::SetTableActionBarMode(m_policyFileTable, ks::ui::TableActionBarMode::Full);
        initializeTable(m_policyFileTable, true);
        m_policyFileTable->setContextMenuPolicy(Qt::CustomContextMenu);

        m_codeIntegrityEventTable = new ks::ui::TableActionTableView(page);
        attachControlModel(m_codeIntegrityEventTable, m_eventModel);
        // WDAC 页的附属事件流水保留复制导出，避免两条完整操作栏。
        ks::ui::SetTableActionBarMode(m_codeIntegrityEventTable, ks::ui::TableActionBarMode::Compact);
        initializeTable(m_codeIntegrityEventTable, true);

        layout->addWidget(m_wdacSummary, 0);
        layout->addWidget(actionRow, 0);
        layout->addWidget(m_policyFileTable, 1);
        layout->addWidget(m_codeIntegrityEventTable, 1);
        connect(m_wdacEditButton, &QPushButton::clicked, this, [this]() { editWdacPolicy(); });
        // 新增、删除按钮直接调用右键菜单使用的同一处理函数；两者都通过文件对话框选择目标，与选中行无关。
        connect(m_wdacAddPolicyButton, &QPushButton::clicked, this, [this]() { addWdacPolicy(); });
        connect(m_wdacDeletePolicyButton, &QPushButton::clicked, this, [this]() { deleteWdacPolicy(); });
        connect(m_policyFileTable, &QTableView::customContextMenuRequested, this, [this](const QPoint& localPosition) {
            showWdacContextMenu(localPosition);
        });
        return page;
    }

    QWidget* ApplicationControlPage::buildDefenderPage()
    {
        auto* page = new QWidget(this);
        auto* layout = new QVBoxLayout(page);
        layout->setContentsMargins(16, 16, 16, 16);
        layout->setSpacing(12);
        ks::ui::StylePrimaryContentPanel(page, false);

        m_defenderSummary = new ks::ui::StructuredFieldView(page);

        m_defenderSummary->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("Defender 状态会在后台刷新后显示。")));
        m_defenderSummary->setMaximumHeight(160);

        auto* actionRow = new QWidget(page);
        auto* actionLayout = new QHBoxLayout(actionRow);
        actionLayout->setContentsMargins(0, 0, 0, 0);
        m_defenderEditButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_details.svg")), QStringLiteral("编辑选中项…"), actionRow);
        m_defenderEditButton->setToolTip(QStringLiteral("编辑表格当前选中的 Defender / ASR 配置。需要管理员权限，受篡改防护限制时系统会拒绝写入。"));
        // 新增、删除与表格右键菜单对应；编辑沿用左侧已有的“编辑选中项…”。
        m_defenderAddAsrButton = createTableActionIconButton(actionRow,
            QStringLiteral(":/Icon/plus.svg"),
            QStringLiteral("新增一条 ASR 规则，需要管理员权限"));
        m_defenderDeleteButton = createTableActionIconButton(actionRow,
            QStringLiteral(":/Icon/log_clear.svg"),
            QStringLiteral("删除选中的 ASR 规则，或重置选中的配置项，执行前会确认"));
        actionLayout->addWidget(m_defenderEditButton);
        actionLayout->addWidget(m_defenderAddAsrButton);
        actionLayout->addWidget(m_defenderDeleteButton);
        actionLayout->addStretch(1);
        ks::ui::NormalizeToolbarRow(actionLayout);

        m_defenderTable = new ks::ui::TableActionTableView(page);
        attachControlModel(m_defenderTable, m_defenderModel);
        // Defender 配置摘要已有编辑入口，收拢快照动作。
        ks::ui::SetTableActionBarMode(m_defenderTable, ks::ui::TableActionBarMode::Compact);
        initializeTable(m_defenderTable, true);
        m_defenderTable->setContextMenuPolicy(Qt::CustomContextMenu);
        // 选中行变化时同步编辑、删除按钮的可用状态。
        bindTableActionState(m_defenderTable);

        layout->addWidget(m_defenderSummary, 0);
        layout->addWidget(actionRow, 0);
        layout->addWidget(m_defenderTable, 1);
        connect(m_defenderEditButton, &QPushButton::clicked, this, [this]() { editDefenderSetting(); });
        // 新增、删除按钮直接调用右键菜单使用的同一处理函数。
        connect(m_defenderAddAsrButton, &QPushButton::clicked, this, [this]() { addDefenderAsrRule(); });
        connect(m_defenderDeleteButton, &QPushButton::clicked, this, [this]() {
            // 删除函数读取当前行；这里先确认当前行就是唯一选中行。
            if (singleSelectedRow(m_defenderTable) >= 0)
            {
                deleteDefenderSetting();
            }
        });
        connect(m_defenderTable, &QTableView::customContextMenuRequested, this, [this](const QPoint& localPosition) {
            showDefenderContextMenu(localPosition);
        });
        return page;
    }

    QWidget* ApplicationControlPage::buildPlatformPage()
    {
        auto* page = new QWidget(this);
        auto* layout = new QVBoxLayout(page);
        layout->setContentsMargins(16, 16, 16, 16);
        layout->setSpacing(12);
        ks::ui::StylePrimaryContentPanel(page, false);

        m_platformSummary = new ks::ui::StructuredFieldView(page);

        m_platformSummary->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("CI / VBS / Hyper-V / Driver Trust / BAM 摘要会在后台刷新后显示。")));
        m_platformSummary->setMaximumHeight(160);

        m_platformTable = new ks::ui::TableActionTableView(page);
        attachControlModel(m_platformTable, m_platformModel);
        // 平台安全键值摘要已有统一导出，不需要独立快照栏。
        ks::ui::SetTableActionBarMode(m_platformTable, ks::ui::TableActionBarMode::None);
        initializeTable(m_platformTable, true);

        layout->addWidget(m_platformSummary, 0);
        layout->addWidget(m_platformTable, 1);
        return page;
    }

    QWidget* ApplicationControlPage::buildEventLogPage()
    {
        auto* page = new QWidget(this);
        auto* layout = new QVBoxLayout(page);
        layout->setContentsMargins(16, 16, 16, 16);
        layout->setSpacing(12);
        ks::ui::StylePrimaryContentPanel(page, false);

        auto* filterRow = new QWidget(page);
        auto* filterLayout = new QHBoxLayout(filterRow);
        filterLayout->setContentsMargins(0, 0, 0, 0);
        filterLayout->setSpacing(8);

        m_eventVerdictFilterCombo = new QComboBox(filterRow);
        // 日志筛选条件保留完整输入底面，区别于下方只读事件摘要。
        ks::ui::StylePrimaryCombo(m_eventVerdictFilterCombo);
        m_eventVerdictFilterCombo->addItems({
            QStringLiteral("全部分类"),
            QStringLiteral("阻止"),
            QStringLiteral("审计"),
            QStringLiteral("允许"),
            QStringLiteral("事件"),
            QStringLiteral("读取失败")
            });
        for (int item = 0; item < m_eventVerdictFilterCombo->count(); ++item)
            m_eventVerdictFilterCombo->setItemData(item, item == 0 ? QString() : m_eventVerdictFilterCombo->itemText(item));
        m_eventVerdictFilterCombo->setToolTip(QStringLiteral("按 Code Integrity 判定分类筛选事件。"));

        m_eventLimitCombo = new QComboBox(filterRow);
        ks::ui::StylePrimaryCombo(m_eventLimitCombo);
        m_eventLimitCombo->addItems({
            QStringLiteral("最近 100 条"),
            QStringLiteral("最近 200 条"),
            QStringLiteral("最近 500 条"),
            QStringLiteral("最近 1000 条")
            });
        m_eventLimitCombo->setCurrentIndex(1);
        m_eventLimitCombo->setToolTip(QStringLiteral("控制本页从 Code Integrity 事件日志读取的最大事件数。"));

        filterLayout->addWidget(new QLabel(QStringLiteral("分类"), filterRow), 0);
        filterLayout->addWidget(m_eventVerdictFilterCombo, 0);
        filterLayout->addWidget(new QLabel(QStringLiteral("数量"), filterRow), 0);
        filterLayout->addWidget(m_eventLimitCombo, 0);
        filterLayout->addStretch(1);

        m_eventSummary = new ks::ui::StructuredFieldView(page);

        m_eventSummaryDocument = ks::ui::FieldDocument{}.note(QStringLiteral("等待 Code Integrity 事件采集。"));
        m_eventSummary->setDocument(m_eventSummaryDocument);
        m_eventSummary->setMaximumHeight(150);

        m_eventTable = new ks::ui::TableActionTableView(page);
        m_eventProxy = attachControlModel(m_eventTable, m_eventModel, true);
        // 事件本身是时间序列，保留复制导出并收拢重复快照。
        ks::ui::SetTableActionBarMode(m_eventTable, ks::ui::TableActionBarMode::Compact);
        initializeTable(m_eventTable, true);
        m_eventTable->setMinimumHeight(220);

        ks::ui::NormalizeToolbarRow(filterLayout);
        layout->addWidget(filterRow, 0);
        layout->addWidget(m_eventSummary, 0);
        layout->addWidget(m_eventTable, 1);

        connect(m_eventVerdictFilterCombo, &QComboBox::currentIndexChanged, this, [this]() {
            rebuildEventTable();
        });
        connect(m_eventLimitCombo, &QComboBox::currentTextChanged, this, [this]() {
            refreshAsync();
        });
        return page;
    }

    QWidget* ApplicationControlPage::buildFileDiagnosisPage()
    {
        auto* page = new QWidget(this);
        auto* layout = new QVBoxLayout(page);
        layout->setContentsMargins(16, 16, 16, 16);
        layout->setSpacing(12);
        ks::ui::StylePrimaryContentPanel(page, false);

        auto* inputRow = new QWidget(page);
        auto* inputLayout = new QHBoxLayout(inputRow);
        inputLayout->setContentsMargins(0, 0, 0, 0);
        inputLayout->setSpacing(8);

        m_filePathEdit = new QLineEdit(inputRow);
        m_filePathEdit->setPlaceholderText(QStringLiteral("输入 exe / dll / script 文件路径"));
        m_fileBrowseButton = new QPushButton(QStringLiteral("浏览…"), inputRow);
        m_fileDiagnoseButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_details.svg")), QStringLiteral("诊断"), inputRow);
        m_fileDiagnoseButton->setToolTip(QStringLiteral("诊断所选文件是否会被 AppLocker / WDAC / Defender 拦截"));

        inputLayout->addWidget(m_filePathEdit, 1);
        inputLayout->addWidget(m_fileBrowseButton);
        inputLayout->addWidget(m_fileDiagnoseButton);
        // 文件路径是明确输入区，搜索/表格内置编辑器不在此登记范围。
        ks::ui::StyleParameterFields(inputRow);

        m_fileDiagnosisSummary = new ks::ui::StructuredFieldView(page);

        m_fileDiagnosisSummary->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("文件诊断结果会在运行后显示。")));
        m_fileDiagnosisSummary->setMaximumHeight(180);

        m_fileDiagnosisTable = new ks::ui::VisibleTableWidget(page);
        // 单文件诊断的少量检查项不需要冻结或跨表快照。
        ks::ui::SetTableActionBarMode(m_fileDiagnosisTable, ks::ui::TableActionBarMode::None);
        initializeTable(m_fileDiagnosisTable, true);

        ks::ui::NormalizeToolbarRow(inputLayout);
        layout->addWidget(inputRow, 0);
        // 诊断进度行紧贴输入行：显示当前检查步骤与步骤序号，诊断结束后隐藏、不占位。
        m_fileDiagnosisStrip = new ks::ui::InlineProgressStrip(page);
        layout->addWidget(m_fileDiagnosisStrip, 0);
        layout->addWidget(m_fileDiagnosisSummary, 0);
        layout->addWidget(m_fileDiagnosisTable, 1);

        connect(m_fileBrowseButton, &QPushButton::clicked, this, [this]() {
            const QString filePath = QFileDialog::getOpenFileName(
                this,
                QStringLiteral("选择待诊断文件"),
                QString(),
                QStringLiteral("可执行文件 (*.exe *.dll *.sys *.scr *.cpl *.ocx *.msi *.ps1 *.vbs *.js *.cmd *.bat);;所有文件 (*.*)"));
            if (!filePath.isEmpty())
            {
                m_filePathEdit->setText(filePath);
            }
        });

        connect(m_fileDiagnoseButton, &QPushButton::clicked, this, [this]() { runFileDiagnosisAsync(); });
        return page;
    }

    void ApplicationControlPage::initializeTable(QTableView* table, const bool stretchLastColumn)
    {
        if (table == nullptr)
        {
            return;
        }

        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::ExtendedSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        // 全局表格支持会为 DefaultContextMenu 注册复制选中行和导出 TSV。
        // 此处不得再手动追加同类动作，避免菜单出现两组复制入口。
        table->setContextMenuPolicy(Qt::DefaultContextMenu);
        table->setAlternatingRowColors(true);
        table->setSortingEnabled(true);
        table->horizontalHeader()->setStretchLastSection(stretchLastColumn);
        table->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);

    }

    QTableView* ApplicationControlPage::currentExportTable() const
    {
        if (m_tabWidget == nullptr)
        {
            return nullptr;
        }

        switch (m_tabWidget->currentIndex())
        {
        case 0: return m_appLockerTable;
        case 1:
            if (m_codeIntegrityEventTable != nullptr
                && (m_codeIntegrityEventTable->hasFocus()
                    || (m_codeIntegrityEventTable->selectionModel() != nullptr
                        && !m_codeIntegrityEventTable->selectionModel()->selectedRows().isEmpty())))
            {
                return m_codeIntegrityEventTable;
            }
            return m_policyFileTable;
        case 2: return m_defenderTable;
        case 3: return m_platformTable;
        case 4: return m_eventTable;
        case 5: return m_fileDiagnosisTable;
        default: return nullptr;
        }
    }

    void ApplicationControlPage::showAppLockerContextMenu(const QPoint& localPosition)
    {
        const int selectedRow = selectTableContextRow(m_appLockerTable, localPosition);
        QMenu menu(this);
        menu.setStyleSheet(KswordTheme::ContextMenuStyle());
        QAction* addAction = menu.addAction(QIcon(QStringLiteral(":/Icon/process_details.svg")), QStringLiteral("新增路径规则…"));
        QAction* editAction = menu.addAction(QIcon(QStringLiteral(":/Icon/process_details.svg")), QStringLiteral("编辑选中规则…"));
        QAction* deleteAction = menu.addAction(QIcon(QStringLiteral(":/Icon/process_details.svg")), QStringLiteral("删除选中规则"));
        const bool canModify = m_appLockerModuleAvailable && m_pendingMutationCount == 0;
        addAction->setEnabled(canModify);
        editAction->setEnabled(canModify && selectedRow >= 0);
        deleteAction->setEnabled(canModify && selectedRow >= 0);

        QAction* selectedAction = menu.exec(m_appLockerTable->viewport()->mapToGlobal(localPosition));
        if (selectedAction == addAction)
        {
            addAppLockerRule();
        }
        else if (selectedAction == editAction)
        {
            editAppLockerRule(selectedRow);
        }
        else if (selectedAction == deleteAction)
        {
            deleteAppLockerRule();
        }
    }

    void ApplicationControlPage::showWdacContextMenu(const QPoint& localPosition)
    {
        const int selectedRow = selectTableContextRow(m_policyFileTable, localPosition);
        QMenu menu(this);
        menu.setStyleSheet(KswordTheme::ContextMenuStyle());
        QAction* addAction = menu.addAction(QIcon(QStringLiteral(":/Icon/process_details.svg")), QStringLiteral("新增源策略 XML…"));
        QAction* editAction = menu.addAction(QIcon(QStringLiteral(":/Icon/process_details.svg")), QStringLiteral("编辑源策略 XML…"));
        QAction* deleteAction = menu.addAction(QIcon(QStringLiteral(":/Icon/process_details.svg")), QStringLiteral("删除源策略 XML…"));

        QAction* selectedAction = menu.exec(m_policyFileTable->viewport()->mapToGlobal(localPosition));
        if (selectedAction == addAction)
        {
            addWdacPolicy();
        }
        else if (selectedAction == editAction)
        {
            const QString selectedPath = tableCellText(m_policyFileTable, selectedRow, 0);
            editWdacPolicy(selectedPath.endsWith(QStringLiteral(".xml"), Qt::CaseInsensitive) ? selectedPath : QString());
        }
        else if (selectedAction == deleteAction)
        {
            deleteWdacPolicy();
        }
    }

    void ApplicationControlPage::showDefenderContextMenu(const QPoint& localPosition)
    {
        const int selectedRow = selectTableContextRow(m_defenderTable, localPosition);
        QMenu menu(this);
        menu.setStyleSheet(KswordTheme::ContextMenuStyle());
        QAction* addAction = menu.addAction(QIcon(QStringLiteral(":/Icon/process_details.svg")), QStringLiteral("新增 ASR 规则…"));
        QAction* editAction = menu.addAction(QIcon(QStringLiteral(":/Icon/process_details.svg")), QStringLiteral("编辑选中配置…"));
        QAction* deleteAction = menu.addAction(QIcon(QStringLiteral(":/Icon/process_details.svg")), QStringLiteral("删除/重置选中配置"));
        editAction->setEnabled(selectedRow >= 0);
        deleteAction->setEnabled(selectedRow >= 0);

        QAction* selectedAction = menu.exec(m_defenderTable->viewport()->mapToGlobal(localPosition));
        if (selectedAction == addAction)
        {
            addDefenderAsrRule();
        }
        else if (selectedAction == editAction)
        {
            editDefenderSetting();
        }
        else if (selectedAction == deleteAction)
        {
            deleteDefenderSetting();
        }
    }

    void ApplicationControlPage::runPowerShellMutationAsync(
        const QString& operationName,
        const QString& scriptText)
    {
        ++m_pendingMutationCount;
        if (m_refreshButton != nullptr) m_refreshButton->setEnabled(false);
        if (m_exportButton != nullptr) m_exportButton->setEnabled(false);
        if (m_appLockerEditButton != nullptr) m_appLockerEditButton->setEnabled(false);
        if (m_wdacEditButton != nullptr) m_wdacEditButton->setEnabled(false);
        // 写入计数已加一，动作行按钮（含 Defender 编辑）在这里统一禁用。
        updateTableActionButtons();
        if (m_statusLabel != nullptr)
        {
            m_statusLabel->setText(QStringLiteral("状态: 正在%1…").arg(operationName));
        }
        // 顶部进度行显示“正在应用：操作名”；写入不可中途取消，不给取消按钮。
        if (m_toolbarProgress)
        {
            m_toolbarProgress->beginMutation(operationName);
        }

        const QPointer<ApplicationControlPage> guardThis(this);
        std::thread([guardThis, operationName, scriptText]() {
            QString errorText;
            const QString outputText = runPowerShellCaptureText(scriptText, 30000, &errorText);
            const bool succeeded = outputText.contains(QStringLiteral("__OK__")) && errorText.trimmed().isEmpty();
            QString diagnosticText = outputText;
            diagnosticText.remove(QStringLiteral("__OK__"));
            diagnosticText.remove(QStringLiteral("__ERROR__"));
            diagnosticText = diagnosticText.trimmed();
            if (!errorText.trimmed().isEmpty())
            {
                diagnosticText = diagnosticText.isEmpty()
                    ? errorText.trimmed()
                    : QStringLiteral("%1\n%2").arg(diagnosticText, errorText.trimmed());
            }

            QMetaObject::invokeMethod(qApp, [guardThis, operationName, succeeded, diagnosticText]() {
                if (guardThis.isNull())
                {
                    return;
                }

                guardThis->m_pendingMutationCount = std::max(0, guardThis->m_pendingMutationCount - 1);
                const bool hasPendingMutation = guardThis->m_pendingMutationCount > 0;
                if (guardThis->m_refreshButton != nullptr) guardThis->m_refreshButton->setEnabled(!hasPendingMutation);
                if (guardThis->m_exportButton != nullptr) guardThis->m_exportButton->setEnabled(!hasPendingMutation);
                if (guardThis->m_appLockerEditButton != nullptr) guardThis->m_appLockerEditButton->setEnabled(!hasPendingMutation && guardThis->m_appLockerModuleAvailable);
                if (guardThis->m_wdacEditButton != nullptr) guardThis->m_wdacEditButton->setEnabled(!hasPendingMutation);
                // 动作行按钮（含 Defender 编辑）按写入计数和当前选中行恢复。
                guardThis->updateTableActionButtons();
                if (guardThis.isNull())
                {
                    return;
                }

                if (!succeeded)
                {
                    // 写入失败：结束写入进度（若有刷新仍在进行，进度行切回刷新阶段）。
                    if (guardThis->m_toolbarProgress)
                    {
                        guardThis->m_toolbarProgress->endMutation();
                    }
                    if (guardThis->m_statusLabel != nullptr)
                    {
                        guardThis->m_statusLabel->setText(QStringLiteral("状态: %1失败").arg(operationName));
                    }
                    QMessageBox::warning(
                        guardThis.data(),
                        operationName,
                        QStringLiteral("操作失败。\n%1")
                            .arg(diagnosticText.isEmpty() ? QStringLiteral("未返回额外错误信息。") : diagnosticText));
                    return;
                }

                // 写入成功：先发起重新读取，再结束写入进度，进度行直接切到刷新阶段、不闪烁；
                // 重新读取先于提示框发起，提示框打开期间后台已经开始采集。
                guardThis->refreshAsync();
                if (guardThis->m_toolbarProgress)
                {
                    guardThis->m_toolbarProgress->endMutation();
                }
                if (guardThis->m_statusLabel != nullptr)
                {
                    guardThis->m_statusLabel->setText(QStringLiteral("状态: %1完成，正在刷新…").arg(operationName));
                }
                QMessageBox::information(guardThis.data(), operationName, QStringLiteral("操作已完成，正在重新读取配置。"));
            }, Qt::QueuedConnection);
        }).detach();
    }

    void ApplicationControlPage::editAppLockerPolicy()
    {
        if (!m_appLockerModuleAvailable || m_pendingMutationCount > 0 || m_policyEditorBusy) return;
        const QPointer<ApplicationControlPage> guard(this);
        setPolicyEditorBusy(true);
        if (!guard) return;
        m_appLockerReadPending = true;
        const auto failed = [guard](std::exception_ptr) {
            if (!guard) return;
            guard->m_appLockerReadPending = false;
            guard->setPolicyEditorBusy(false);
            if (guard) QMessageBox::warning(guard, QStringLiteral("编辑 AppLocker 策略"),
                QStringLiteral("无法读取本地 AppLocker 策略。\n%1").arg(QStringLiteral("未返回额外错误信息。")));
        };
        const auto ticket = m_appLockerXmlRead->submit<int, AppLockerXmlReadResult>(0,
            [](const int&, const ks::ui::AsyncOperationToken& token) -> AppLockerXmlReadResult {
                if (token.isCanceled()) return {};
                const QString queryScript = appLockerPowerShellPrelude() + QStringLiteral(
                    "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);"
                    "try {"
                    "  $xml=[string](Get-AppLockerPolicy -Local -Xml -ErrorAction Stop);"
                    "  if([string]::IsNullOrWhiteSpace($xml)){Write-Output '__NO_POLICY__'} else {Write-Output '__OK__'; Write-Output $xml}"
                    "} catch { Write-Output '__ERROR__'; Write-Output $_.Exception.Message; exit 1 }");
                QString errorText;
                const QString outputText = runPowerShellCaptureText(queryScript, 15000, &errorText);


                if (token.isCanceled()) return {};
                if (outputText.contains(QStringLiteral("__OK__")))
                    return {true, outputText.section(QChar::LineFeed, 1), {}};
                if (outputText.contains(QStringLiteral("__NO_POLICY__")))
                    return {true, QStringLiteral("<AppLockerPolicy Version=\"1\">\n</AppLockerPolicy>\n"), {}};
                QString diagnostic = outputText;
                diagnostic.remove(QStringLiteral("__ERROR__"));
                diagnostic = diagnostic.trimmed();
                if (!errorText.trimmed().isEmpty())
                    diagnostic = diagnostic.isEmpty() ? errorText.trimmed() : QStringLiteral("%1\n%2").arg(diagnostic, errorText.trimmed());
                return {false, {}, diagnostic};
            },
            [guard](const AppLockerXmlReadResult& result, std::uint64_t) {
                if (!guard) return true;
                guard->m_appLockerReadPending = false;
                if (!result.ok)
                {
                    guard->setPolicyEditorBusy(false);
                    if (guard) QMessageBox::warning(guard, QStringLiteral("编辑 AppLocker 策略"),
                        QStringLiteral("无法读取本地 AppLocker 策略。\n%1")
                            .arg(result.diagnostic.isEmpty() ? QStringLiteral("未返回额外错误信息。") : result.diagnostic));
                    return true;
                }
                guard->showAppLockerPolicyEditor(result.xml);
                return true;
            }, failed);
        if (ticket == 0) failed({});
    }

    void ApplicationControlPage::showAppLockerPolicyEditor(const QString& originalXml)
    {
        auto* dialog = new QDialog(this);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setWindowTitle(QStringLiteral("编辑 AppLocker 策略 XML"));
        ks::ui::StyleSecondaryWindow(dialog);
        dialog->resize(960, 680);
        auto* layout = new QVBoxLayout(dialog);
        ks::ui::StyleSecondaryContentLayout(layout);
        auto* hint = new QLabel(QStringLiteral("仅编辑本地策略。保存将以 Replace 模式写回并覆盖当前本地 AppLocker 策略，组策略下发的规则仍由组策略管理。"), dialog);
        hint->setWordWrap(true);
        hint->setTextInteractionFlags(Qt::TextSelectableByMouse);
        auto* editor = new CodeTextEdit(dialog);
        editor->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::Xml);
        editor->setLineWrapMode(QPlainTextEdit::NoWrap);
        auto* transfer = new ks::ui::BudgetedPlainTextTransfer(editor);
        auto* transferStatus = new QLabel(QStringLiteral("正在加载…"), dialog);
        auto* buttons = new QDialogButtonBox(dialog);
        auto* apply = buttons->addButton(QStringLiteral("保存并应用"), QDialogButtonBox::AcceptRole);
        buttons->addButton(QStringLiteral("取消"), QDialogButtonBox::RejectRole);
        layout->addWidget(hint);
        layout->addWidget(transferStatus);
        layout->addWidget(editor, 1);
        ks::ui::StyleSecondaryButtonBox(buttons);
        ks::ui::StyleSecondaryFooter(buttons);
        layout->addWidget(buttons);

        connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
        const QPointer<ApplicationControlPage> guard(this);
        const QPointer<QDialog> safeDialog(dialog);
        const QPointer<ks::ui::BudgetedPlainTextTransfer> safeTransfer(transfer);
        const QPointer<QLabel> safeTransferStatus(transferStatus);
        auto acceptedParts = std::make_shared<QStringList>();
        auto snapshotReady = std::make_shared<bool>(false);
        connect(dialog, &QDialog::finished, this, [guard, safeTransfer, acceptedParts, snapshotReady](int code) {
            if (!guard) return;
            if (code != QDialog::Accepted || !*snapshotReady)
            {
                if (safeTransfer) safeTransfer->cancel();
                if (!guard) return;
                guard->setPolicyEditorBusy(false);
                return;
            }
            const QStringList xml = std::move(*acceptedParts); // Worker joins all complete frozen parts.
            guard->m_appLockerPreparePending = true;
            const auto failed = [guard](std::exception_ptr) {
                if (!guard) return;
                guard->m_appLockerPreparePending = false;
                guard->setPolicyEditorBusy(false);
                if (guard) QMessageBox::warning(guard, QStringLiteral("编辑 AppLocker 策略"),
                    QStringLiteral("策略验证未能完成，未提交更改。请重试。"));
            };
            const auto ticket = guard->m_appLockerXmlPrepare->submit<QStringList, AppLockerXmlPrepared>(xml, prepareAppLockerXmlValue,
                [guard](const AppLockerXmlPrepared& result, std::uint64_t) {
                    if (!guard) return true;
                    guard->m_appLockerPreparePending = false;
                    if (!result.valid)
                    {
                        guard->setPolicyEditorBusy(false);
                        if (guard) QMessageBox::warning(guard, QStringLiteral("编辑 AppLocker 策略"),
                            QStringLiteral("策略 XML 无效。根元素必须为 AppLockerPolicy。%1")
                                .arg(result.parserError.isEmpty() ? QString() : QStringLiteral("\n%1").arg(result.parserError)));
                        return true;
                    }
                    if (QMessageBox::warning(guard, QStringLiteral("确认应用 AppLocker 策略"),
                        QStringLiteral("将覆盖当前本地 AppLocker 策略。错误策略可能导致应用或脚本无法启动。是否继续？"),
                        QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes)
                    {
                        if (guard) guard->setPolicyEditorBusy(false);
                        return true;
                    }
                    if (!guard) return true;
                    // Existing accepted mutation is not latest-only. The script contains the exact validated XML.
                    guard->runPowerShellMutationAsync(QStringLiteral("应用 AppLocker 策略"), result.script);
                    if (guard) guard->setPolicyEditorBusy(false);
                    return true;
                }, failed);
            if (ticket == 0) failed({});
        });

        const auto setActionsEnabled = [safeDialog, apply](bool enabled) {
            if (!safeDialog) return;
            for (QPushButton* button : {apply})
            {
                if (!safeDialog) return;
                button->setEnabled(enabled);
            }
        };
        const auto documentFailed = [guard, safeDialog]() {
            if (safeDialog) safeDialog->reject();
            if (guard) QMessageBox::warning(guard, QStringLiteral("编辑 AppLocker 策略"),
                QStringLiteral("文档处理未完成，未提交更改。请重试。"));
        };
        const auto startSnapshot = [safeDialog, safeTransfer, safeTransferStatus, acceptedParts, snapshotReady,
            setActionsEnabled, documentFailed](bool deploy) {
            if (!safeDialog || !safeTransfer || safeTransfer->isBusy()) return;
            Q_UNUSED(deploy);
            *snapshotReady = false;
            setActionsEnabled(false);
            if (!safeDialog || !safeTransfer) return;
            if (safeTransferStatus) { safeTransferStatus->setText(QStringLiteral("正在处理…")); safeTransferStatus->show(); }
            if (!safeDialog || !safeTransfer) return;
            if (!safeTransfer->snapshot([safeDialog, acceptedParts, snapshotReady, documentFailed](bool ok, QStringList parts) {
                if (!safeDialog) return;
                if (!ok) { documentFailed(); return; }
                *acceptedParts = std::move(parts);
                *snapshotReady = true;
                safeDialog->accept();
            })) documentFailed();
        };
        connect(apply, &QPushButton::clicked, dialog, [startSnapshot]() { startSnapshot(false); });
        setActionsEnabled(false);
        dialog->open();
        if (!safeDialog || !safeTransfer) return;
        if (!safeTransfer->load(originalXml,
            [safeDialog, safeTransferStatus, setActionsEnabled, documentFailed](bool ok, QStringList) {
                if (!safeDialog) return;
                if (!ok) { documentFailed(); return; }
                if (safeTransferStatus) safeTransferStatus->hide();
                if (safeDialog) setActionsEnabled(true);
            })) documentFailed();
    }

    void ApplicationControlPage::addAppLockerRule()
    {
        editAppLockerRule(-1);
    }

    void ApplicationControlPage::editAppLockerRule(const int row)
    {
        const bool isNewRule = row < 0;
        if (!m_appLockerModuleAvailable || m_pendingMutationCount > 0 || m_appLockerTable == nullptr)
        {
            return;
        }

        QString ruleId;
        QString initialCollectionText = QStringLiteral("EXE");
        QString initialActionText = QStringLiteral("Allow");
        QString initialSidText = QStringLiteral("S-1-1-0");
        QString initialNameText = QStringLiteral("Ksword Path Rule");
        QString initialDescriptionText;
        QString initialPathText;
        if (!isNewRule)
        {
            if (row >= m_appLockerTable->model()->rowCount())
            {
                return;
            }
            ruleId = m_appLockerTable->model()->index(row, 0).data(Qt::UserRole).toString().trimmed();
            if (ruleId.isEmpty())
            {
                QMessageBox::information(this, QStringLiteral("编辑 AppLocker 规则"), QStringLiteral("当前规则没有可写入的本地规则 ID，可能由组策略下发。"));
                return;
            }
            if (!tableCellText(m_appLockerTable, row, 4).contains(QStringLiteral("Path"), Qt::CaseInsensitive))
            {
                QMessageBox::information(
                    this,
                    QStringLiteral("编辑 AppLocker 规则"),
                    QStringLiteral("这里只能编辑路径规则。发布者和哈希规则请使用“编辑策略…”中的 XML 编辑器。"));
                editAppLockerPolicy();
                return;
            }

            initialCollectionText = tableCellText(m_appLockerTable, row, 0);
            initialActionText = tableCellText(m_appLockerTable, row, 1);
            initialSidText = tableCellText(m_appLockerTable, row, 3);
            initialNameText = tableCellText(m_appLockerTable, row, 6);
            initialDescriptionText = initialNameText;
            const QRegularExpression pathPattern(QStringLiteral("Path=([^;|]+)"), QRegularExpression::CaseInsensitiveOption);
            const QRegularExpressionMatch pathMatch = pathPattern.match(tableCellText(m_appLockerTable, row, 5));
            initialPathText = pathMatch.hasMatch() ? pathMatch.captured(1).trimmed() : QString();
        }

        // 参数对话框按“规则范围 / 适用对象 / 规则内容”分区并给出字段说明；
        // 它只收集参数，下面的空值检查、确认框与写入脚本保持原流程。
        application_control::AppLockerPathRuleFields ruleFields;
        ruleFields.isNewRule = isNewRule;
        ruleFields.collectionText = initialCollectionText;
        ruleFields.actionText = initialActionText;
        ruleFields.sidText = initialSidText;
        ruleFields.nameText = initialNameText;
        ruleFields.pathText = initialPathText;
        ruleFields.descriptionText = initialDescriptionText;
        if (!application_control::ExecAppLockerPathRuleDialog(this, ruleFields, &ruleFields))
        {
            return;
        }

        // 对话框输出与旧表单取值一致：路径/SID/名称去首尾空白，说明保留原文。
        const QString pathText = ruleFields.pathText;
        const QString sidText = ruleFields.sidText;
        const QString nameText = ruleFields.nameText;
        const QString collectionTypeText = ruleFields.collectionType;
        const QString actionText = ruleFields.actionText;
        const QString descriptionText = ruleFields.descriptionText;
        if (pathText.isEmpty() || sidText.isEmpty() || nameText.isEmpty())
        {
            QMessageBox::warning(this, QStringLiteral("AppLocker 路径规则"), QStringLiteral("路径、用户或组 SID 和规则名称不能为空。"));
            return;
        }
        if (QMessageBox::warning(
            this,
            isNewRule ? QStringLiteral("确认新增 AppLocker 规则") : QStringLiteral("确认修改 AppLocker 规则"),
            QStringLiteral("将写入本地 AppLocker 策略。错误规则可能阻止应用或脚本启动。是否继续？"),
            QMessageBox::Yes | QMessageBox::Cancel,
            QMessageBox::Cancel) != QMessageBox::Yes)
        {
            return;
        }

        const auto encoded = [](const QString& text) {
            return QString::fromLatin1(text.toUtf8().toBase64());
        };
        const QString effectiveRuleId = isNewRule ? QUuid::createUuid().toString() : ruleId;
        QString mutationScript;
        if (isNewRule)
        {
            mutationScript = QStringLiteral(
                "$ruleId=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%1'));"
                "$collectionType=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%2'));"
                "$action=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%3'));"
                "$sid=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%4'));"
                "$name=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%5'));"
                "$description=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%6'));"
                "$path=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%7'));"
                "$xml=[string](Get-AppLockerPolicy -Local -Xml -ErrorAction Stop);"
                "$doc=New-Object System.Xml.XmlDocument;"
                "if([string]::IsNullOrWhiteSpace($xml)){$doc.LoadXml('<AppLockerPolicy Version=\"1\"></AppLockerPolicy>')}else{$doc.LoadXml($xml)};"
                "$collection=$null;foreach($candidate in $doc.DocumentElement.SelectNodes('RuleCollection')){if($candidate.GetAttribute('Type') -eq $collectionType){$collection=$candidate;break}};"
                "if($null -eq $collection){$collection=$doc.CreateElement('RuleCollection');$collection.SetAttribute('Type',$collectionType);$collection.SetAttribute('EnforcementMode','Enabled');[void]$doc.DocumentElement.AppendChild($collection)};"
                "$rule=$doc.CreateElement('FilePathRule');$rule.SetAttribute('Id',$ruleId);$rule.SetAttribute('Name',$name);$rule.SetAttribute('Description',$description);$rule.SetAttribute('UserOrGroupSid',$sid);$rule.SetAttribute('Action',$action);"
                "$conditions=$doc.CreateElement('Conditions');$condition=$doc.CreateElement('FilePathCondition');$condition.SetAttribute('Path',$path);[void]$conditions.AppendChild($condition);[void]$rule.AppendChild($conditions);[void]$collection.AppendChild($rule);"
                "Set-AppLockerPolicy -XmlPolicy $doc.OuterXml -ErrorAction Stop")
                .arg(encoded(effectiveRuleId))
                .arg(encoded(collectionTypeText))
                .arg(encoded(actionText))
                .arg(encoded(sidText))
                .arg(encoded(nameText))
                .arg(encoded(descriptionText))
                .arg(encoded(pathText));
        }
        else
        {
            mutationScript = QStringLiteral(
                "$ruleId=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%1'));"
                "$action=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%2'));"
                "$sid=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%3'));"
                "$name=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%4'));"
                "$description=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%5'));"
                "$path=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%6'));"
                "$xml=[string](Get-AppLockerPolicy -Local -Xml -ErrorAction Stop);if([string]::IsNullOrWhiteSpace($xml)){throw '未配置本地 AppLocker 策略'};"
                "$doc=New-Object System.Xml.XmlDocument;$doc.LoadXml($xml);$rule=$null;foreach($candidate in $doc.SelectNodes('//*')){if($candidate.HasAttribute('Id') -and $candidate.GetAttribute('Id') -ieq $ruleId){$rule=$candidate;break}};"
                "if($null -eq $rule){throw '所选规则不在本地策略中，可能由组策略下发'};if($rule.LocalName -ne 'FilePathRule'){throw '所选规则不是路径规则'};"
                "$rule.SetAttribute('Name',$name);$rule.SetAttribute('Description',$description);$rule.SetAttribute('UserOrGroupSid',$sid);$rule.SetAttribute('Action',$action);$condition=$rule.SelectSingleNode('Conditions/FilePathCondition');if($null -eq $condition){throw '未找到路径条件'};$condition.SetAttribute('Path',$path);"
                "Set-AppLockerPolicy -XmlPolicy $doc.OuterXml -ErrorAction Stop")
                .arg(encoded(effectiveRuleId))
                .arg(encoded(actionText))
                .arg(encoded(sidText))
                .arg(encoded(nameText))
                .arg(encoded(descriptionText))
                .arg(encoded(pathText));
        }
        mutationScript = appLockerPowerShellPrelude() + QStringLiteral(
            "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
            "try{%1;Write-Output '__OK__'}catch{Write-Output '__ERROR__';Write-Output $_.Exception.Message;exit 1}")
            .arg(mutationScript);
        runPowerShellMutationAsync(isNewRule ? QStringLiteral("新增 AppLocker 路径规则") : QStringLiteral("修改 AppLocker 路径规则"), mutationScript);
    }

    void ApplicationControlPage::deleteAppLockerRule()
    {
        if (!m_appLockerModuleAvailable || m_pendingMutationCount > 0 || m_appLockerTable == nullptr || m_appLockerTable->currentIndex().row() < 0)
        {
            return;
        }
        const int row = m_appLockerTable->currentIndex().row();
        const QString ruleId = m_appLockerTable->model()->index(row, 0).data(Qt::UserRole).toString().trimmed();
        if (ruleId.isEmpty())
        {
            QMessageBox::information(this, QStringLiteral("删除 AppLocker 规则"), QStringLiteral("当前规则没有可写入的本地规则 ID，可能由组策略下发。"));
            return;
        }
        if (QMessageBox::warning(
            this,
            QStringLiteral("确认删除 AppLocker 规则"),
            QStringLiteral("将从本地 AppLocker 策略删除“%1”。是否继续？").arg(tableCellText(m_appLockerTable, row, 6)),
            QMessageBox::Yes | QMessageBox::Cancel,
            QMessageBox::Cancel) != QMessageBox::Yes)
        {
            return;
        }

        const QString encodedRuleId = QString::fromLatin1(ruleId.toUtf8().toBase64());
        const QString mutationScript = appLockerPowerShellPrelude() + QStringLiteral(
            "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
            "try{"
            "$ruleId=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%1'));$xml=[string](Get-AppLockerPolicy -Local -Xml -ErrorAction Stop);if([string]::IsNullOrWhiteSpace($xml)){throw '未配置本地 AppLocker 策略'};"
            "$doc=New-Object System.Xml.XmlDocument;$doc.LoadXml($xml);$rule=$null;foreach($candidate in $doc.SelectNodes('//*')){if($candidate.HasAttribute('Id') -and $candidate.GetAttribute('Id') -ieq $ruleId){$rule=$candidate;break}};"
            "if($null -eq $rule){throw '所选规则不在本地策略中，可能由组策略下发'};$collection=$rule.ParentNode;[void]$collection.RemoveChild($rule);if($collection.SelectNodes('*[contains(local-name(),\"Rule\")]').Count -eq 0){[void]$collection.ParentNode.RemoveChild($collection)};"
            "Set-AppLockerPolicy -XmlPolicy $doc.OuterXml -ErrorAction Stop;Write-Output '__OK__'"
            "}catch{Write-Output '__ERROR__';Write-Output $_.Exception.Message;exit 1}")
            .arg(encodedRuleId);
        runPowerShellMutationAsync(QStringLiteral("删除 AppLocker 规则"), mutationScript);
    }

    void ApplicationControlPage::editWdacPolicy(const QString& requestedSourcePath)
    {
        if (m_pendingMutationCount > 0 || m_policyEditorBusy) return;
        const QPointer<ApplicationControlPage> guard(this);
        QString sourcePath = requestedSourcePath;
        if (sourcePath.isEmpty())
            sourcePath = QFileDialog::getOpenFileName(this, QStringLiteral("选择 WDAC 源策略 XML"), QString(),
                QStringLiteral("WDAC 策略 XML (*.xml);;所有文件 (*.*)"));
        if (!guard || sourcePath.isEmpty() || m_pendingMutationCount > 0 || m_policyEditorBusy) return;
        // Freeze path resolution on the GUI thread before the asynchronous IO.
        sourcePath = QDir::current().absoluteFilePath(sourcePath);
        m_wdacIoPath = sourcePath;
        setPolicyEditorBusy(true);
        if (!guard) return;
        m_wdacReadPending = true;
        auto* progress = new QProgressDialog(QStringLiteral("正在加载…"), QStringLiteral("取消"), 0, 0, this);
        progress->setWindowTitle(QStringLiteral("编辑 WDAC 策略"));
        progress->setAutoClose(false);
        progress->setAutoReset(false);
        progress->setMinimumDuration(0);
        progress->setWindowModality(Qt::NonModal);
        m_wdacLoadingDialog = progress;
        const QPointer<QProgressDialog> loading(progress);
        connect(progress, &QProgressDialog::canceled, this, [guard, loading]() {
            if (!guard || !guard->m_wdacReadPending || guard->m_wdacLoadingDialog != loading) return;
            guard->m_wdacReadPending = false;
            guard->m_wdacXmlRead->cancel();
            if (!guard) return;
            guard->finishWdacLoadingDialog();
            if (guard) guard->setPolicyEditorBusy(false);
        });
        progress->show();
        if (!guard) return;
        const auto failed = [guard, sourcePath](std::exception_ptr) {
            if (!guard) return;
            guard->m_wdacReadPending = false;
            guard->finishWdacLoadingDialog();
            if (!guard) return;
            guard->setPolicyEditorBusy(false);
            if (guard) QMessageBox::warning(guard, QStringLiteral("编辑 WDAC 策略"), QStringLiteral("无法读取：%1").arg(sourcePath));
        };
        const auto ticket = m_wdacXmlRead->submit<QString, WdacXmlReadResult>(sourcePath, readWdacXmlValue,
            [guard, sourcePath](const WdacXmlReadResult& result, std::uint64_t) {
                if (!guard) return true;
                guard->m_wdacReadPending = false;
                guard->finishWdacLoadingDialog();
                if (!guard) return true;
                if (!result.ok)
                {
                    guard->setPolicyEditorBusy(false);
                    if (guard) QMessageBox::warning(guard, QStringLiteral("编辑 WDAC 策略"), QStringLiteral("无法读取：%1").arg(sourcePath));
                    return true;
                }
                guard->showWdacPolicyEditor(sourcePath, result.xml);
                return true;
            }, failed);
        if (ticket == 0) failed({});
    }

    void ApplicationControlPage::showWdacPolicyEditor(const QString& sourcePath, const QString& originalXml)
    {
        auto* dialog = new QDialog(this);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setWindowTitle(QStringLiteral("编辑 WDAC 源策略 XML"));
        ks::ui::StyleSecondaryWindow(dialog);
        dialog->resize(960, 680);
        auto* layout = new QVBoxLayout(dialog);
        ks::ui::StyleSecondaryContentLayout(layout);
        auto* hint = new QLabel(QStringLiteral("保存仅更新所选 XML 源文件。选择“保存并部署”会调用 ConfigCI 编译为 CIP，再由 CiTool 更新系统策略。部署前请在测试环境验证策略。"), dialog);
        hint->setWordWrap(true);
        hint->setTextInteractionFlags(Qt::TextSelectableByMouse);
        auto* editor = new CodeTextEdit(dialog);
        editor->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::Xml);
        editor->setLineWrapMode(QPlainTextEdit::NoWrap);
        auto* transfer = new ks::ui::BudgetedPlainTextTransfer(editor);
        auto* transferStatus = new QLabel(QStringLiteral("正在加载…"), dialog);
        auto* buttons = new QDialogButtonBox(dialog);
        auto* save = buttons->addButton(QStringLiteral("保存源 XML"), QDialogButtonBox::AcceptRole);
        auto* deploy = buttons->addButton(QStringLiteral("保存并部署"), QDialogButtonBox::ActionRole);
        buttons->addButton(QStringLiteral("取消"), QDialogButtonBox::RejectRole);
        layout->addWidget(hint);
        layout->addWidget(transferStatus);
        layout->addWidget(editor, 1);
        ks::ui::StyleSecondaryButtonBox(buttons);
        ks::ui::StyleSecondaryFooter(buttons);
        layout->addWidget(buttons);
        auto deployRequested = std::make_shared<bool>(false); // GUI callbacks only.

        connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
        const QPointer<ApplicationControlPage> guard(this);
        const QPointer<QDialog> safeDialog(dialog);
        const QPointer<ks::ui::BudgetedPlainTextTransfer> safeTransfer(transfer);
        const QPointer<QLabel> safeTransferStatus(transferStatus);
        auto acceptedParts = std::make_shared<QStringList>();
        auto snapshotReady = std::make_shared<bool>(false);
        connect(dialog, &QDialog::finished, this, [guard, safeTransfer, acceptedParts, snapshotReady, deployRequested, sourcePath](int code) {
            if (!guard) return;
            if (code != QDialog::Accepted || !*snapshotReady)
            {
                if (safeTransfer) safeTransfer->cancel();
                if (!guard) return;
                guard->setPolicyEditorBusy(false);
                return;
            }
            // Only a completed immutable document snapshot can be accepted for atomic save.
            WdacXmlSaveRequest request{sourcePath, std::move(*acceptedParts)};
            const bool shouldDeploy = *deployRequested;
            guard->m_wdacSavePending = true;
            const auto failed = [guard, sourcePath](std::exception_ptr) {
                if (!guard) return;
                guard->m_wdacSavePending = false;
                guard->setPolicyEditorBusy(false);
                if (guard) QMessageBox::warning(guard, QStringLiteral("编辑 WDAC 策略"),
                    QStringLiteral("保存结果未能回传，请重新读取源 XML 核对实际结果：%1").arg(sourcePath));
            };
            const auto ticket = guard->m_wdacXmlSave->submitTransaction<WdacXmlSaveRequest, WdacXmlSaveResult>(
                std::move(request), saveWdacXmlValue,
                [guard, sourcePath, shouldDeploy](const WdacXmlSaveResult& result, std::uint64_t) {
                    if (!guard) return true;
                    guard->m_wdacSavePending = false;
                    if (result.status == WdacXmlSaveResult::Status::Saved && shouldDeploy)
                    {
                        guard->deploySavedWdacPolicy(sourcePath); // Second confirmation only after successful atomic save.
                        return true;
                    }
                    guard->setPolicyEditorBusy(false);
                    if (!guard) return true;
                    if (result.status == WdacXmlSaveResult::Status::InvalidXml)
                        QMessageBox::warning(guard, QStringLiteral("编辑 WDAC 策略"),
                            QStringLiteral("策略 XML 无效。根元素必须为 SiPolicy。%1")
                                .arg(result.parserError.isEmpty() ? QString() : QStringLiteral("\n%1").arg(result.parserError)));
                    else if (result.status == WdacXmlSaveResult::Status::WriteFailed)
                        QMessageBox::warning(guard, QStringLiteral("编辑 WDAC 策略"), QStringLiteral("无法保存：%1").arg(sourcePath));
                    else QMessageBox::information(guard, QStringLiteral("编辑 WDAC 策略"), QStringLiteral("已保存源 XML：%1").arg(sourcePath));
                    return true;
                }, failed);
            if (ticket == 0) failed({});
        });

        const auto setActionsEnabled = [safeDialog, save, deploy](bool enabled) {
            if (!safeDialog) return;
            for (QPushButton* button : {save, deploy})
            {
                if (!safeDialog) return;
                button->setEnabled(enabled);
            }
        };
        const auto documentFailed = [guard, safeDialog]() {
            if (safeDialog) safeDialog->reject();
            if (guard) QMessageBox::warning(guard, QStringLiteral("编辑 WDAC 策略"),
                QStringLiteral("文档处理未完成，未提交更改。请重试。"));
        };
        const auto startSnapshot = [safeDialog, safeTransfer, safeTransferStatus, acceptedParts, snapshotReady,
            setActionsEnabled, documentFailed, deployRequested](bool deploy) {
            if (!safeDialog || !safeTransfer || safeTransfer->isBusy()) return;
            *deployRequested = deploy;
            *snapshotReady = false;
            setActionsEnabled(false);
            if (!safeDialog || !safeTransfer) return;
            if (safeTransferStatus) { safeTransferStatus->setText(QStringLiteral("正在处理…")); safeTransferStatus->show(); }
            if (!safeDialog || !safeTransfer) return;
            if (!safeTransfer->snapshot([safeDialog, acceptedParts, snapshotReady, documentFailed](bool ok, QStringList parts) {
                if (!safeDialog) return;
                if (!ok) { documentFailed(); return; }
                *acceptedParts = std::move(parts);
                *snapshotReady = true;
                safeDialog->accept();
            })) documentFailed();
        };
        connect(save, &QPushButton::clicked, dialog, [startSnapshot]() { startSnapshot(false); });
        connect(deploy, &QPushButton::clicked, dialog, [startSnapshot]() { startSnapshot(true); });
        setActionsEnabled(false);
        dialog->open();
        if (!safeDialog || !safeTransfer) return;
        if (!safeTransfer->load(originalXml,
            [safeDialog, safeTransferStatus, setActionsEnabled, documentFailed](bool ok, QStringList) {
                if (!safeDialog) return;
                if (!ok) { documentFailed(); return; }
                if (safeTransferStatus) safeTransferStatus->hide();
                if (safeDialog) setActionsEnabled(true);
            })) documentFailed();
    }

    void ApplicationControlPage::deploySavedWdacPolicy(const QString& sourcePath)
    {
        const QFileInfo sourceInfo(sourcePath);
        const QString binaryPath = sourceInfo.dir().absoluteFilePath(sourceInfo.completeBaseName() + QStringLiteral(".cip"));
        const QPointer<ApplicationControlPage> guard(this);
        if (QMessageBox::warning(
            this,
            QStringLiteral("确认部署 WDAC 策略"),
            QStringLiteral("将编译并部署：\n%1\n\n错误的 WDAC 策略可能阻止应用、驱动或系统组件加载。是否继续？").arg(sourcePath),
            QMessageBox::Yes | QMessageBox::Cancel,
            QMessageBox::Cancel) != QMessageBox::Yes)
        {
            if (guard) setPolicyEditorBusy(false);
            return;
        }
        if (!guard) return;

        const QString encodedSourcePath = QString::fromLatin1(sourcePath.toUtf8().toBase64());
        const QString encodedBinaryPath = QString::fromLatin1(binaryPath.toUtf8().toBase64());
        const QString deployScript = QStringLiteral(
            "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);"
            "try {"
            "  $xmlPath=[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('%1'));"
            "  $binaryPath=[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('%2'));"
            "  Import-Module ConfigCI -ErrorAction Stop;"
            "  ConvertFrom-CIPolicy -XmlFilePath $xmlPath -BinaryFilePath $binaryPath -ErrorAction Stop;"
            "  $ciTool=Join-Path $env:WINDIR 'System32\\CiTool.exe';"
            "  if(-not (Test-Path -LiteralPath $ciTool)){throw '未找到 CiTool.exe；CIP 已生成但未部署。'};"
            "  & $ciTool --update-policy $binaryPath;"
            "  if($LASTEXITCODE -ne 0){throw ('CiTool 退出码 '+$LASTEXITCODE)};"
            "  Write-Output '__OK__'"
            "} catch { Write-Output '__ERROR__'; Write-Output $_.Exception.Message; exit 1 }")
            .arg(encodedSourcePath, encodedBinaryPath);
        runPowerShellMutationAsync(QStringLiteral("部署 WDAC 策略"), deployScript);
        if (guard) setPolicyEditorBusy(false);
    }

    void ApplicationControlPage::addWdacPolicy()
    {
        if (m_pendingMutationCount > 0)
        {
            return;
        }

        const QString sourcePath = QFileDialog::getSaveFileName(
            this,
            QStringLiteral("新增 WDAC 源策略 XML"),
            QStringLiteral("wdac-policy.xml"),
            QStringLiteral("WDAC 策略 XML (*.xml)"));
        if (sourcePath.isEmpty())
        {
            return;
        }
        if (QFileInfo::exists(sourcePath) && QMessageBox::warning(
            this,
            QStringLiteral("新增 WDAC 源策略"),
            QStringLiteral("文件已存在，继续将覆盖该源 XML。是否继续？"),
            QMessageBox::Yes | QMessageBox::Cancel,
            QMessageBox::Cancel) != QMessageBox::Yes)
        {
            return;
        }

        const QString policyTemplate = QStringLiteral(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
            "<SiPolicy xmlns=\"urn:schemas-microsoft-com:sipolicy\">\n"
            "</SiPolicy>\n");
        QSaveFile outputFile(sourcePath);
        if (!outputFile.open(QIODevice::WriteOnly | QIODevice::Text) ||
            outputFile.write(policyTemplate.toUtf8()) != policyTemplate.toUtf8().size() ||
            !outputFile.commit())
        {
            QMessageBox::warning(this, QStringLiteral("新增 WDAC 源策略"), QStringLiteral("无法创建：%1").arg(sourcePath));
            return;
        }
        QMessageBox::information(
            this,
            QStringLiteral("新增 WDAC 源策略"),
            QStringLiteral("已创建 XML 草稿。请在编辑器中补充有效策略内容后再编译部署。"));
        editWdacPolicy(sourcePath);
    }

    void ApplicationControlPage::deleteWdacPolicy()
    {
        if (m_pendingMutationCount > 0)
        {
            return;
        }

        const QString sourcePath = QFileDialog::getOpenFileName(
            this,
            QStringLiteral("选择要删除的 WDAC 源策略 XML"),
            QString(),
            QStringLiteral("WDAC 策略 XML (*.xml);;所有文件 (*.*)"));
        if (sourcePath.isEmpty())
        {
            return;
        }
        if (QMessageBox::warning(
            this,
            QStringLiteral("确认删除 WDAC 源策略"),
            QStringLiteral("将删除源 XML：\n%1\n\n已部署的 CIP 策略不会随文件删除自动卸载。是否继续？").arg(sourcePath),
            QMessageBox::Yes | QMessageBox::Cancel,
            QMessageBox::Cancel) != QMessageBox::Yes)
        {
            return;
        }
        if (!QFile::remove(sourcePath))
        {
            QMessageBox::warning(this, QStringLiteral("删除 WDAC 源策略"), QStringLiteral("无法删除：%1").arg(sourcePath));
            return;
        }
        QMessageBox::information(this, QStringLiteral("删除 WDAC 源策略"), QStringLiteral("已删除源 XML：%1").arg(sourcePath));
    }

    void ApplicationControlPage::editDefenderSetting()
    {
        if (m_pendingMutationCount > 0 || m_defenderTable == nullptr || m_defenderTable->currentIndex().row() < 0)
        {
            QMessageBox::information(this, QStringLiteral("编辑 Defender 配置"), QStringLiteral("请先在表格中选中要编辑的配置项。"));
            return;
        }

        const int selectedRow = m_defenderTable->currentIndex().row();
        const QString settingName = tableCellText(m_defenderTable, selectedRow, 0);
        const QString currentValue = tableCellText(m_defenderTable, selectedRow, 1);

        enum class DefenderSettingKind { ControlledFolderAccess, PuaProtection, NetworkProtection, AsrRule, RealTimeProtection };
        DefenderSettingKind settingKind{};
        QString asrRuleId;
        if (settingName.compare(QStringLiteral("Controlled Folder Access"), Qt::CaseInsensitive) == 0)
        {
            settingKind = DefenderSettingKind::ControlledFolderAccess;
        }
        else if (settingName.compare(QStringLiteral("PUA Protection"), Qt::CaseInsensitive) == 0)
        {
            settingKind = DefenderSettingKind::PuaProtection;
        }
        else if (settingName.compare(QStringLiteral("Network Protection"), Qt::CaseInsensitive) == 0)
        {
            settingKind = DefenderSettingKind::NetworkProtection;
        }
        else if (settingName.compare(QStringLiteral("Real Time Protection"), Qt::CaseInsensitive) == 0)
        {
            settingKind = DefenderSettingKind::RealTimeProtection;
        }
        else
        {
            const QRegularExpression asrPattern(QStringLiteral("^ASR\\s+([0-9A-Fa-f-]{36})$"));
            const QRegularExpressionMatch asrMatch = asrPattern.match(settingName);
            if (!asrMatch.hasMatch())
            {
                QMessageBox::information(
                    this,
                    QStringLiteral("编辑 Defender 配置"),
                    QStringLiteral("当前项不支持在此编辑。支持受控文件夹访问、PUA、防网络保护、ASR 规则和实时保护。"));
                return;
            }
            settingKind = DefenderSettingKind::AsrRule;
            asrRuleId = asrMatch.captured(1);
        }

        // 字段说明：按配置项种类写明这一项管什么、各取值的含义；只影响说明文字，不影响写入。
        QString settingHelp; // settingHelp：“配置项”字段下方的说明。
        QString valueHelp;   // valueHelp：“新值”字段下方的说明。
        switch (settingKind)
        {
        case DefenderSettingKind::ControlledFolderAccess:
            settingHelp = QStringLiteral("阻止不受信任的程序改写受保护文件夹");
            valueHelp = QStringLiteral("1 启用并阻止，2 只记录不阻止，0 关闭");
            break;
        case DefenderSettingKind::PuaProtection:
            settingHelp = QStringLiteral("拦截可能不需要的应用的下载与安装");
            valueHelp = QStringLiteral("1 启用并阻止，2 只记录不阻止，0 关闭");
            break;
        case DefenderSettingKind::NetworkProtection:
            settingHelp = QStringLiteral("阻止程序访问低信誉的域名和网址");
            valueHelp = QStringLiteral("1 启用并阻止，2 只记录不阻止，0 关闭");
            break;
        case DefenderSettingKind::RealTimeProtection:
            settingHelp = QStringLiteral("实时扫描打开、下载和运行的文件");
            valueHelp = QStringLiteral("选择关闭后，Defender 不再实时扫描文件");
            break;
        case DefenderSettingKind::AsrRule:
            settingHelp = QStringLiteral("攻击面减少（ASR）规则，后面是规则 GUID");
            valueHelp = QStringLiteral("1 阻止，2 只写事件日志，6 提示用户可放行，0 禁用");
            break;
        }

        QDialog dialog(this);
        dialog.setWindowTitle(QStringLiteral("编辑 Defender 配置"));
        ks::ui::StyleSecondaryWindow(&dialog);
        dialog.resize(620, 420);
        // 正文按“当前配置 → 修改为”分区，说明与提交操作不挤在最后一行表单中。
        auto* rootLayout = new QVBoxLayout(&dialog);
        ks::ui::StyleSecondaryContentLayout(rootLayout);
        auto* content = new QWidget(&dialog); // content：可滚动的正文容器。
        auto* contentLayout = new QVBoxLayout(content); // contentLayout：分区之间留 24px。
        contentLayout->setContentsMargins(0, 0, 0, 0);
        contentLayout->setSpacing(24);

        // 1) “当前配置”分区：只读显示要修改的配置项与刷新时读到的值。
        auto* currentSection = new QGroupBox(QStringLiteral("当前配置"), content); // currentSection：只读信息分区。
        auto* currentSectionLayout = new QVBoxLayout(currentSection);
        ks::ui::StyleSecondarySection(currentSection);
        ks::ui::SetParameterSectionDescription(currentSection, QStringLiteral("只修改这一项 Defender 配置"));
        auto* currentForm = new ks::ui::ParameterForm(currentSection); // currentForm：配置项与当前值字段。
        currentSectionLayout->addWidget(currentForm);
        currentForm->addField(QStringLiteral("配置项"), new QLabel(settingName, currentForm), settingHelp);
        currentForm->addField(
            QStringLiteral("当前值"),
            new QLabel(currentValue, currentForm),
            QStringLiteral("最近一次刷新时读到的值"));
        contentLayout->addWidget(currentSection);

        // 2) “修改为”分区：选项与取值沿用原列表，并预先选中当前值。
        auto* valueSection = new QGroupBox(QStringLiteral("修改为"), content); // valueSection：新值分区。
        auto* valueSectionLayout = new QVBoxLayout(valueSection);
        ks::ui::StyleSecondarySection(valueSection);
        ks::ui::SetParameterSectionDescription(valueSection, QStringLiteral("点击“应用”并确认后写入"));
        auto* valueForm = new ks::ui::ParameterForm(valueSection); // valueForm：新值字段。
        valueSectionLayout->addWidget(valueForm);
        auto* valueCombo = new QComboBox(valueForm);
        if (settingKind == DefenderSettingKind::RealTimeProtection)
        {
            valueCombo->addItem(QStringLiteral("启用"), true);
            valueCombo->addItem(QStringLiteral("关闭"), false);
        }
        else if (settingKind == DefenderSettingKind::AsrRule)
        {
            valueCombo->addItem(QStringLiteral("禁用 (0)"), 0);
            valueCombo->addItem(QStringLiteral("阻止 (1)"), 1);
            valueCombo->addItem(QStringLiteral("审核 (2)"), 2);
            valueCombo->addItem(QStringLiteral("警告 (6)"), 6);
        }
        else
        {
            valueCombo->addItem(QStringLiteral("关闭 (0)"), 0);
            valueCombo->addItem(QStringLiteral("阻止/启用 (1)"), 1);
            valueCombo->addItem(QStringLiteral("审核 (2)"), 2);
        }
        for (int index = 0; index < valueCombo->count(); ++index)
        {
            const QString valueText = valueCombo->itemData(index).typeId() == QMetaType::Bool
                ? (valueCombo->itemData(index).toBool() ? QStringLiteral("True") : QStringLiteral("False"))
                : valueCombo->itemData(index).toString();
            if (valueText.compare(currentValue, Qt::CaseInsensitive) == 0)
            {
                valueCombo->setCurrentIndex(index);
                break;
            }
        }
        valueForm->addField(QStringLiteral("新值"), valueCombo, valueHelp);
        contentLayout->addWidget(valueSection);

        // 3) 写入方式与可能被拒绝的原因放在正文末尾，底栏只保留应用/取消。
        auto* hintLabel = new QLabel(
            QStringLiteral("写入使用 Set-MpPreference。篡改防护、组织策略或 Defender 服务不可用时，Windows 会拒绝该操作并显示详细错误。"),
            content);
        hintLabel->setWordWrap(true);
        hintLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        ks::ui::StyleParameterSecondaryText(hintLabel);
        contentLayout->addWidget(hintLabel);
        contentLayout->addStretch(1);
        ks::ui::ParameterForm::alignLabelColumns({ currentForm, valueForm });
        rootLayout->addWidget(ks::ui::CreateSecondaryFormScroll(content, &dialog), 1);
        auto* buttonBox = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
        buttonBox->button(QDialogButtonBox::Ok)->setText(QStringLiteral("应用"));
        buttonBox->button(QDialogButtonBox::Cancel)->setText(QStringLiteral("取消"));
        ks::ui::StyleSecondaryButtonBox(buttonBox);
        ks::ui::StyleSecondaryFooter(buttonBox);
        rootLayout->addWidget(buttonBox);
        QObject::connect(buttonBox, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        QObject::connect(buttonBox, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        if (dialog.exec() != QDialog::Accepted)
        {
            return;
        }

        if (QMessageBox::warning(
            this,
            QStringLiteral("确认修改 Defender 配置"),
            QStringLiteral("将修改“%1”。是否继续？").arg(settingName),
            QMessageBox::Yes | QMessageBox::Cancel,
            QMessageBox::Cancel) != QMessageBox::Yes)
        {
            return;
        }

        QString mutationScript;
        if (settingKind == DefenderSettingKind::ControlledFolderAccess)
        {
            mutationScript = QStringLiteral("Set-MpPreference -EnableControlledFolderAccess %1 -ErrorAction Stop").arg(valueCombo->currentData().toInt());
        }
        else if (settingKind == DefenderSettingKind::PuaProtection)
        {
            mutationScript = QStringLiteral("Set-MpPreference -PUAProtection %1 -ErrorAction Stop").arg(valueCombo->currentData().toInt());
        }
        else if (settingKind == DefenderSettingKind::NetworkProtection)
        {
            mutationScript = QStringLiteral("Set-MpPreference -EnableNetworkProtection %1 -ErrorAction Stop").arg(valueCombo->currentData().toInt());
        }
        else if (settingKind == DefenderSettingKind::RealTimeProtection)
        {
            mutationScript = QStringLiteral("Set-MpPreference -DisableRealtimeMonitoring $%1 -ErrorAction Stop")
                .arg(valueCombo->currentData().toBool() ? QStringLiteral("false") : QStringLiteral("true"));
        }
        else
        {
            const QString encodedRuleId = QString::fromLatin1(asrRuleId.toUtf8().toBase64());
            mutationScript = QStringLiteral(
                "$ruleId=[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('%1'));"
                "$pref=Get-MpPreference -ErrorAction Stop;"
                "$ids=@($pref.AttackSurfaceReductionRules_Ids);"
                "$actions=@($pref.AttackSurfaceReductionRules_Actions);"
                "$found=$false;"
                "for($i=0;$i -lt $ids.Count;$i++){if([string]$ids[$i] -ieq $ruleId){$actions[$i]=%2;$found=$true;break}};"
                "if(-not $found){$ids+=@($ruleId);$actions+=@(%2)};"
                "Set-MpPreference -AttackSurfaceReductionRules_Ids $ids -AttackSurfaceReductionRules_Actions $actions -ErrorAction Stop")
                .arg(encodedRuleId)
                .arg(valueCombo->currentData().toInt());
        }
        mutationScript = QStringLiteral(
            "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);"
            "try { %1; Write-Output '__OK__' }"
            "catch { Write-Output '__ERROR__'; Write-Output $_.Exception.Message; exit 1 }")
            .arg(mutationScript);
        runPowerShellMutationAsync(QStringLiteral("修改 Defender 配置"), mutationScript);
    }


    void ApplicationControlPage::addDefenderAsrRule()
    {
        if (m_pendingMutationCount > 0)
        {
            return;
        }

        // 规则从已知 ASR 规则中按名称选择（列表外的新规则仍可手动输入 GUID），
        // 已配置的规则在对话框内直接提示；确认框与写入脚本保持原流程。
        // 确认框里的规则名仍由下方 asrRuleChineseName 按 kAsrRuleCatalog 查得。
        application_control::AsrRuleDialogResult asrResult;
        if (!application_control::ExecAddAsrRuleDialog(this, existingAsrRuleIds(), &asrResult))
        {
            return;
        }

        // ruleUuid：对话框输出的规范 GUID；对话框已校验格式，这里保留空值检查作为最后防线。
        const QUuid ruleUuid(asrResult.ruleId);
        if (ruleUuid.isNull())
        {
            QMessageBox::warning(this, QStringLiteral("新增 ASR 规则"),
                QStringLiteral("无法识别输入的规则 GUID。请从列表选择规则，或检查 GUID 是否完整。"));
            return;
        }
        // ruleGuidText：最终写入策略的 GUID 文本；ruleNameText：已收录时的中文规则名，用于确认框。
        const QString ruleGuidText = ruleUuid.toString(QUuid::WithoutBraces);
        const QString ruleNameText = asrRuleChineseName(ruleGuidText);
        // ruleDisplayText：确认框里的规则描述，已收录时显示“规则名 (GUID)”。
        const QString ruleDisplayText = ruleNameText.isEmpty()
            ? ruleGuidText
            : QStringLiteral("%1 (%2)").arg(ks::i18n::sourceText(ruleNameText), ruleGuidText);
        if (QMessageBox::warning(
            this,
            QStringLiteral("确认新增 ASR 规则"),
            QStringLiteral("将新增 ASR 规则 %1。是否继续？").arg(ruleDisplayText),
            QMessageBox::Yes | QMessageBox::Cancel,
            QMessageBox::Cancel) != QMessageBox::Yes)
        {
            return;
        }

        const QString encodedRuleId = QString::fromLatin1(ruleUuid.toString(QUuid::WithoutBraces).toUtf8().toBase64());
        QString mutationScript = QStringLiteral(
            "$ruleId=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%1'));"
            "$pref=Get-MpPreference -ErrorAction Stop;$ids=@($pref.AttackSurfaceReductionRules_Ids);$actions=@($pref.AttackSurfaceReductionRules_Actions);"
            "foreach($id in $ids){if([string]$id -ieq $ruleId){throw '该 ASR 规则已存在，请使用编辑操作'}};"
            "$ids+=@($ruleId);$actions+=@(%2);"
            "Set-MpPreference -AttackSurfaceReductionRules_Ids $ids -AttackSurfaceReductionRules_Actions $actions -ErrorAction Stop")
            .arg(encodedRuleId)
            .arg(asrResult.action);
        mutationScript = QStringLiteral(
            "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
            "try{%1;Write-Output '__OK__'}catch{Write-Output '__ERROR__';Write-Output $_.Exception.Message;exit 1}")
            .arg(mutationScript);
        runPowerShellMutationAsync(QStringLiteral("新增 ASR 规则"), mutationScript);
    }

    QStringList ApplicationControlPage::existingAsrRuleIds() const
    {
        // 读取最近一次被接受的刷新快照；尚未刷新完成时返回空列表（对话框不做重复提示）。
        QStringList ruleIds;
        if (!m_snapshot)
        {
            return ruleIds;
        }

        // Defender 行名称形如“ASR <GUID>”，与编辑/删除入口使用同一匹配规则。
        const QRegularExpression asrPattern(QStringLiteral("^ASR\\s+([0-9A-Fa-f-]{36})$"));
        for (const KeyValueRecord& record : m_snapshot->defenderRows)
        {
            const QRegularExpressionMatch match = asrPattern.match(record.nameText);
            if (match.hasMatch())
            {
                ruleIds.push_back(match.captured(1));
            }
        }
        return ruleIds;
    }

    void ApplicationControlPage::deleteDefenderSetting()
    {
        if (m_pendingMutationCount > 0 || m_defenderTable == nullptr || m_defenderTable->currentIndex().row() < 0)
        {
            return;
        }

        const int row = m_defenderTable->currentIndex().row();
        const QString settingName = tableCellText(m_defenderTable, row, 0);
        QString mutationScript;
        QString operationName;
        const QRegularExpression asrPattern(QStringLiteral("^ASR\\s+([0-9A-Fa-f-]{36})$"));
        const QRegularExpressionMatch asrMatch = asrPattern.match(settingName);
        if (asrMatch.hasMatch())
        {
            const QString encodedRuleId = QString::fromLatin1(asrMatch.captured(1).toUtf8().toBase64());
            operationName = QStringLiteral("删除 ASR 规则");
            mutationScript = QStringLiteral(
                "$ruleId=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%1'));"
                "$pref=Get-MpPreference -ErrorAction Stop;$ids=@($pref.AttackSurfaceReductionRules_Ids);$actions=@($pref.AttackSurfaceReductionRules_Actions);$newIds=@();$newActions=@();$found=$false;"
                "for($i=0;$i -lt $ids.Count;$i++){if([string]$ids[$i] -ieq $ruleId){$found=$true;continue};$newIds+=@($ids[$i]);if($i -lt $actions.Count){$newActions+=@($actions[$i])}};"
                "if(-not $found){throw '未找到 ASR 规则'};Set-MpPreference -AttackSurfaceReductionRules_Ids $newIds -AttackSurfaceReductionRules_Actions $newActions -ErrorAction Stop")
                .arg(encodedRuleId);
        }
        else if (settingName.compare(QStringLiteral("Controlled Folder Access"), Qt::CaseInsensitive) == 0)
        {
            operationName = QStringLiteral("重置受控文件夹访问");
            mutationScript = QStringLiteral("Set-MpPreference -EnableControlledFolderAccess 0 -ErrorAction Stop");
        }
        else if (settingName.compare(QStringLiteral("PUA Protection"), Qt::CaseInsensitive) == 0)
        {
            operationName = QStringLiteral("重置 PUA 保护");
            mutationScript = QStringLiteral("Set-MpPreference -PUAProtection 0 -ErrorAction Stop");
        }
        else if (settingName.compare(QStringLiteral("Network Protection"), Qt::CaseInsensitive) == 0)
        {
            operationName = QStringLiteral("重置网络保护");
            mutationScript = QStringLiteral("Set-MpPreference -EnableNetworkProtection 0 -ErrorAction Stop");
        }
        else if (settingName.compare(QStringLiteral("Real Time Protection"), Qt::CaseInsensitive) == 0)
        {
            operationName = QStringLiteral("重置实时保护");
            mutationScript = QStringLiteral("Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop");
        }
        else
        {
            QMessageBox::information(
                this,
                QStringLiteral("删除/重置 Defender 配置"),
                QStringLiteral("当前项没有可由 Defender 命令行删除或重置的接口。"));
            return;
        }

        if (QMessageBox::warning(
            this,
            QStringLiteral("确认%1").arg(operationName),
            asrMatch.hasMatch()
                ? QStringLiteral("将删除 ASR 规则“%1”。是否继续？").arg(settingName)
                : QStringLiteral("将把“%1”重置为默认关闭状态。是否继续？").arg(settingName),
            QMessageBox::Yes | QMessageBox::Cancel,
            QMessageBox::Cancel) != QMessageBox::Yes)
        {
            return;
        }
        mutationScript = QStringLiteral(
            "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
            "try{%1;Write-Output '__OK__'}catch{Write-Output '__ERROR__';Write-Output $_.Exception.Message;exit 1}")
            .arg(mutationScript);
        runPowerShellMutationAsync(operationName, mutationScript);
    }

    QString ApplicationControlPage::tableToTsv(QTableView* table, const bool selectedOnly) const
    {
        if (table == nullptr || table->model() == nullptr) return {};
        const QAbstractItemModel* model = table->model();
        QStringList lines, headers;
        for (int column = 0; column < model->columnCount(); ++column)
            headers.push_back(model->headerData(column, Qt::Horizontal, Qt::DisplayRole).toString());
        lines.push_back(headers.join(QStringLiteral("\t")));
        QVector<int> rowIndexes;
        if (selectedOnly && table->selectionModel() != nullptr)
        {
            const QModelIndexList rows = table->selectionModel()->selectedRows();
            rowIndexes.reserve(rows.size());
            for (const QModelIndex& index : rows) rowIndexes.push_back(index.row());
        }
        else
        {
            rowIndexes.reserve(model->rowCount());
            for (int row = 0; row < model->rowCount(); ++row) rowIndexes.push_back(row);
        }
        for (int row : rowIndexes)
        {
            if (ks::ui::IsTableRowExcludedByFilter(table, row)) continue;
            QStringList values;
            values.reserve(model->columnCount());
            for (int column = 0; column < model->columnCount(); ++column)
                values.push_back(model->index(row, column).data(Qt::DisplayRole).toString());
            lines.push_back(values.join(QStringLiteral("\t")));
        }
        return lines.join(QStringLiteral("\n"));
    }

    void ApplicationControlPage::exportCurrentTableTsv()
    {
        QTableView* const table = currentExportTable();
        if (table == nullptr)
        {
            QMessageBox::information(this, QStringLiteral("导出 TSV"), QStringLiteral("当前页没有可导出的表格。"));
            return;
        }

        const QString outputPath = QFileDialog::getSaveFileName(
            this,
            QStringLiteral("导出 TSV"),
            QStringLiteral("application_control.tsv"),
            QStringLiteral("TSV 文件 (*.tsv)"));
        if (outputPath.isEmpty())
        {
            return;
        }

        QFile outputFile(outputPath);
        if (!outputFile.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text))
        {
            QMessageBox::warning(this, QStringLiteral("导出 TSV"), QStringLiteral("无法写入：%1").arg(outputPath));
            return;
        }

        outputFile.write(tableToTsv(table, false).toUtf8());
        outputFile.close();
        QMessageBox::information(this, QStringLiteral("导出 TSV"), QStringLiteral("已导出：%1").arg(outputPath));
    }

    QString ApplicationControlPage::buildAppLockerRiskText(
        const QString& actionText,
        const QString& sidText,
        const QString& conditionTypeText,
        const QString& conditionText)
    {
        QStringList riskList;
        const QString loweredSid = sidText.trimmed();
        if (actionText.compare(QStringLiteral("Allow"), Qt::CaseInsensitive) == 0
            && (loweredSid == QStringLiteral("S-1-1-0") || sidToFriendlyText(loweredSid) == QStringLiteral("Everyone")))
        {
            riskList.push_back(QStringLiteral("Everyone Allow"));
        }

        if (conditionTypeText.compare(QStringLiteral("Path"), Qt::CaseInsensitive) == 0)
        {
            if (isBroadPathRuleText(conditionText))
            {
                riskList.push_back(QStringLiteral("Users writable path"));
            }
            const QString lower = conditionText.toLower();
            if (conditionText.trimmed() == QStringLiteral("*")
                || lower == QStringLiteral("*")
                || lower.contains(QStringLiteral("\\*"))
                || lower.contains(QStringLiteral("*\\"))
                || lower.contains(QStringLiteral("*.*")))
            {
                riskList.push_back(QStringLiteral("宽泛 * 规则"));
            }
        }
        else if (conditionText.trimmed().contains(QStringLiteral("*")))
        {
            riskList.push_back(QStringLiteral("宽泛 * 规则"));
        }

        return riskList.isEmpty() ? QString() : riskList.join(QStringLiteral("; "));
    }

    QString ApplicationControlPage::runPowerShellCaptureText(
        const QString& scriptText,
        const int timeoutMs,
        QString* errorTextOut)
    {
        if (errorTextOut != nullptr)
        {
            errorTextOut->clear();
        }

        QProcess process;
        // 按绝对路径启动 Windows 自带 PowerShell，不按 PATH 查找（原因见 KswordSystemExecutable.h）。
        process.setProgram(QString::fromStdWString(ks::system_executable::WindowsPowerShellPath()));
        process.setArguments(QStringList{
            QStringLiteral("-NoLogo"),
            QStringLiteral("-NoProfile"),
            QStringLiteral("-ExecutionPolicy"),
            QStringLiteral("Bypass"),
            QStringLiteral("-Command"),
            // 脚本前先把模块搜索路径限定为 PowerShell 自身目录（原因见 KswordSystemExecutable.h）。
            QString::fromWCharArray(ks::system_executable::kPowerShellTrustedModulePathStatement) + scriptText
        });
        process.start();
        if (!process.waitForStarted(5000))
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("无法启动 powershell.exe。");
            }
            return QString();
        }

        if (!process.waitForFinished(timeoutMs))
        {
            process.kill();
            process.waitForFinished(2000);
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("PowerShell 查询超时。");
            }
            return QString();
        }

        const QString stdOutText = QString::fromUtf8(process.readAllStandardOutput()).trimmed();
        const QString stdErrText = QString::fromUtf8(process.readAllStandardError()).trimmed();
        if (errorTextOut != nullptr)
        {
            *errorTextOut = stdErrText;
            if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0)
            {
                const QString exitHint = QStringLiteral("PowerShell 退出码 %1。").arg(process.exitCode());
                if (errorTextOut->isEmpty())
                {
                    *errorTextOut = exitHint;
                }
                else
                {
                    *errorTextOut += QStringLiteral("\n");
                    *errorTextOut += exitHint;
                }
            }
        }

        return stdOutText;
    }

    std::pair<QVector<ApplicationControlPage::AppLockerRuleRecord>, ks::ui::FieldDocument> ApplicationControlPage::parseAppLockerPolicyXml(
        const QString& xmlText)
    {
        QVector<AppLockerRuleRecord> records;
        if (xmlText.trimmed().isEmpty())
        {
            return { records, ks::ui::FieldDocument{}.note(QStringLiteral("AppLocker: 未配置")) };
        }

        QXmlStreamReader reader(xmlText);
        QStringList summaryParts;
        int collectionCount = 0;

        const auto collectionToText = [](const QString& typeText) {
            if (typeText.compare(QStringLiteral("Exe"), Qt::CaseInsensitive) == 0) return QStringLiteral("EXE");
            if (typeText.compare(QStringLiteral("Dll"), Qt::CaseInsensitive) == 0) return QStringLiteral("DLL");
            if (typeText.compare(QStringLiteral("Msi"), Qt::CaseInsensitive) == 0) return QStringLiteral("MSI");
            if (typeText.compare(QStringLiteral("Script"), Qt::CaseInsensitive) == 0) return QStringLiteral("Script");
            if (typeText.compare(QStringLiteral("Appx"), Qt::CaseInsensitive) == 0 || typeText.contains(QStringLiteral("Packaged"), Qt::CaseInsensitive))
            {
                return QStringLiteral("Packaged app");
            }
            return typeText.isEmpty() ? QStringLiteral("Unknown") : typeText;
        };

        const auto conditionTypeFromSummary = [](const QString& summaryText) {
            const QString lower = summaryText.toLower();
            if (lower.contains(QStringLiteral("publisher"))) return QStringLiteral("Publisher");
            if (lower.contains(QStringLiteral("path"))) return QStringLiteral("Path");
            if (lower.contains(QStringLiteral("hash"))) return QStringLiteral("Hash");
            return QStringLiteral("Unknown");
        };

        while (!reader.atEnd())
        {
            reader.readNext();
            if (!reader.isStartElement())
            {
                continue;
            }

            if (reader.name().toString().compare(QStringLiteral("RuleCollection"), Qt::CaseInsensitive) != 0)
            {
                reader.skipCurrentElement();
                continue;
            }

            ++collectionCount;
            const QString collectionTypeText = collectionToText(reader.attributes().value(QStringLiteral("Type")).toString());
            int collectionRuleCount = 0;

            auto parseRuleElement = [&](const QString& ruleElementName) {
                AppLockerRuleRecord record;
                record.collectionText = collectionTypeText;
                const QXmlStreamAttributes attributes = reader.attributes();
                record.idText = attributes.value(QStringLiteral("Id")).toString();
                record.actionText = attributes.value(QStringLiteral("Action")).toString();
                record.sidText = attributes.value(QStringLiteral("UserOrGroupSid")).toString();
                record.userText = sidToFriendlyText(record.sidText);
                record.descriptionText = attributes.value(QStringLiteral("Description")).toString();
                if (record.descriptionText.trimmed().isEmpty())
                {
                    record.descriptionText = attributes.value(QStringLiteral("Name")).toString();
                }
                if (record.actionText.trimmed().isEmpty())
                {
                    record.actionText = QStringLiteral("—");
                }
                if (record.sidText.trimmed().isEmpty())
                {
                    record.sidText = QStringLiteral("—");
                }
                if (record.userText.trimmed().isEmpty())
                {
                    record.userText = QStringLiteral("—");
                }
                if (record.descriptionText.trimmed().isEmpty())
                {
                    record.descriptionText = QStringLiteral("—");
                }

                QStringList conditionSummaries;
                while (reader.readNextStartElement())
                {
                    const QString childName = reader.name().toString();
                    if (childName.compare(QStringLiteral("Conditions"), Qt::CaseInsensitive) == 0)
                    {
                        while (reader.readNextStartElement())
                        {
                            conditionSummaries.push_back(collectElementSummary(reader));
                        }
                    }
                    else
                    {
                        conditionSummaries.push_back(collectElementSummary(reader));
                    }
                }

                if (!conditionSummaries.isEmpty())
                {
                    record.conditionText = collapseSpaces(conditionSummaries.join(QStringLiteral(" ; ")));
                    record.conditionTypeText = conditionTypeFromSummary(conditionSummaries.front());
                }
                else
                {
                    record.conditionTypeText = QStringLiteral("Unknown");
                    record.conditionText = QStringLiteral("—");
                }

                record.riskText = buildAppLockerRiskText(
                    record.actionText,
                    record.sidText,
                    record.conditionTypeText,
                    record.conditionText);
                records.push_back(record);
                ++collectionRuleCount;
                Q_UNUSED(ruleElementName);
            };

            while (reader.readNextStartElement())
            {
                const QString childName = reader.name().toString();
                if (childName.endsWith(QStringLiteral("Rule"), Qt::CaseInsensitive))
                {
                    parseRuleElement(childName);
                }
                else
                {
                    reader.skipCurrentElement();
                }
            }

            summaryParts.push_back(QStringLiteral("%1: %2 条规则").arg(collectionTypeText).arg(collectionRuleCount));
        }

        if (reader.hasError())
        {
            return { records, ks::ui::FieldDocument{}.note(QStringLiteral("AppLocker XML 解析失败：%1").arg(reader.errorString())) };
        }

        if (records.isEmpty())
        {
            return { records, ks::ui::FieldDocument{}.note(QStringLiteral("AppLocker: 未配置")) };
        }

        ks::ui::FieldDocument summaryText;
        summaryText.field(QStringLiteral("AppLocker 规则集共"), QStringLiteral("AppLocker 规则集共 %1 个，规则共 %2 条。").arg(QStringLiteral("%1").arg(collectionCount)).arg(QStringLiteral("%1").arg(records.size())));
        if (!summaryParts.isEmpty())
        {

            for (const auto& part : summaryParts) summaryText.note(part);
        }
        return { records, summaryText };
    }

    std::pair<QVector<ApplicationControlPage::EventRecord>, ks::ui::FieldDocument> ApplicationControlPage::parseEventsJson(
        const QString& jsonText)
    {
        QVector<EventRecord> records;
        const QString trimmedText = jsonText.trimmed();
        if (trimmedText.isEmpty())
        {
            return { records, ks::ui::FieldDocument{}.note(QStringLiteral("未获取到 Code Integrity 事件。")) };
        }

        QJsonParseError parseError{};
        const QJsonDocument document = QJsonDocument::fromJson(trimmedText.toUtf8(), &parseError);
        if (parseError.error != QJsonParseError::NoError)
        {
            return { records, ks::ui::FieldDocument{}.note(QStringLiteral("事件 JSON 解析失败：%1").arg(parseError.errorString())) };
        }

        QJsonArray array;
        if (document.isArray())
        {
            array = document.array();
        }
        else if (document.isObject())
        {
            array.push_back(document.object());
        }

        int allowCount = 0;
        int blockCount = 0;
        int auditCount = 0;

        for (const QJsonValue& value : array)
        {
            const QJsonObject object = value.toObject();
            EventRecord record;
            QString timeText = jsonValueToText(object.value(QStringLiteral("TimeText")));
            if (timeText.isEmpty())
            {
                timeText = jsonValueToText(object.value(QStringLiteral("TimeCreated")));
            }
            record.timeText = collapseSpaces(timeText);

            record.idText = jsonValueToText(object.value(QStringLiteral("IdText")));
            if (record.idText.isEmpty())
            {
                record.idText = jsonValueToText(object.value(QStringLiteral("Id")));
            }

            record.levelText = jsonValueToText(object.value(QStringLiteral("LevelText")));
            if (record.levelText.isEmpty())
            {
                record.levelText = jsonValueToText(object.value(QStringLiteral("LevelDisplayName")));
            }

            record.messageText = jsonValueToText(object.value(QStringLiteral("MessageText")));
            if (record.messageText.isEmpty())
            {
                record.messageText = jsonValueToText(object.value(QStringLiteral("Message")));
            }
            record.messageText = collapseSpaces(record.messageText);
            {
                QStringList errorParts;
                const QString errorText = jsonValueToText(object.value(QStringLiteral("ErrorText"))).trimmed();
                const QString errorCategory = jsonValueToText(object.value(QStringLiteral("ErrorCategory"))).trimmed();
                const QString errorType = jsonValueToText(object.value(QStringLiteral("ErrorType"))).trimmed();
                const QString hresultText = jsonValueToText(object.value(QStringLiteral("HResult"))).trimmed();
                if (!errorText.isEmpty()) errorParts << QStringLiteral("ErrorId=%1").arg(errorText);
                if (!errorCategory.isEmpty()) errorParts << QStringLiteral("Category=%1").arg(errorCategory);
                if (!errorType.isEmpty()) errorParts << QStringLiteral("Type=%1").arg(errorType);
                if (!hresultText.isEmpty()) errorParts << QStringLiteral("HResult=%1").arg(hresultText);
                if (!errorParts.isEmpty())
                {
                    record.messageText = QStringLiteral("%1 | %2")
                        .arg(record.messageText)
                        .arg(errorParts.join(QStringLiteral(" | "))).trimmed();
                }
            }

            record.verdictText = jsonValueToText(object.value(QStringLiteral("VerdictText")));
            if (record.verdictText.isEmpty())
            {
                record.verdictText = jsonValueToText(object.value(QStringLiteral("Verdict")));
            }
            if (record.verdictText.trimmed().isEmpty())
            {
                record.verdictText = classifyCodeIntegrityVerdict(record.messageText, record.levelText);
            }

            if (record.verdictText == QStringLiteral("允许")) ++allowCount;
            else if (record.verdictText == QStringLiteral("阻止")) ++blockCount;
            else if (record.verdictText == QStringLiteral("审计")) ++auditCount;

            if (record.messageText.isEmpty())
            {
                record.messageText = QStringLiteral("—");
            }
            if (record.idText.isEmpty())
            {
                record.idText = QStringLiteral("—");
            }
            if (record.levelText.isEmpty())
            {
                record.levelText = QStringLiteral("—");
            }
            if (record.timeText.isEmpty())
            {
                record.timeText = QStringLiteral("—");
            }
            records.push_back(record);
        }

        if (records.size() == 1)
        {
            const EventRecord& onlyRecord = records.front();
            if (onlyRecord.timeText == QStringLiteral("—")
                && onlyRecord.idText == QStringLiteral("—")
                && onlyRecord.messageText.contains(QStringLiteral("error"), Qt::CaseInsensitive))
            {
                return { records, ks::ui::FieldDocument{}.note(QStringLiteral("Code Integrity 事件读取失败：%1").arg(onlyRecord.messageText)) };
            }
        }

        ks::ui::FieldDocument summaryText;
        summaryText.field(QStringLiteral("最近"), QStringLiteral("最近 %1 条事件：允许 %2，阻止 %3，审计 %4。").arg(QStringLiteral("%1").arg(records.size())).arg(QStringLiteral("%1").arg(allowCount)).arg(QStringLiteral("%1").arg(blockCount)).arg(QStringLiteral("%1").arg(auditCount)));
        return { records, summaryText };
    }

    std::pair<QVector<ApplicationControlPage::KeyValueRecord>, ks::ui::FieldDocument> ApplicationControlPage::parseDefenderJson(
        const QString& jsonText)
    {
        QVector<KeyValueRecord> records;
        const QString trimmedText = jsonText.trimmed();
        if (trimmedText.isEmpty())
        {
            return { records, ks::ui::FieldDocument{}.note(QStringLiteral("未获取到 Defender 数据。")) };
        }

        QJsonParseError parseError{};
        const QJsonDocument document = QJsonDocument::fromJson(trimmedText.toUtf8(), &parseError);
        if (parseError.error != QJsonParseError::NoError)
        {
            return { records, ks::ui::FieldDocument{}.note(QStringLiteral("Defender JSON 解析失败：%1").arg(parseError.errorString())) };
        }

        QJsonArray array;
        if (document.isArray())
        {
            array = document.array();
        }
        else if (document.isObject())
        {
            const QJsonObject rootObject = document.object();
            if (rootObject.value(QStringLiteral("Rows")).isArray())
            {
                array = rootObject.value(QStringLiteral("Rows")).toArray();
            }
            else
            {
                array.push_back(rootObject);
            }
        }

        for (const QJsonValue& value : array)
        {
            const QJsonObject object = value.toObject();
            KeyValueRecord record;
            record.nameText = jsonValueToText(object.value(QStringLiteral("Name")));
            record.valueText = jsonValueToText(object.value(QStringLiteral("Value")));
            record.detailText = jsonValueToText(object.value(QStringLiteral("Detail")));
            if (record.nameText.isEmpty())
            {
                record.nameText = jsonValueToText(object.value(QStringLiteral("Key")));
            }
            if (record.valueText.isEmpty())
            {
                record.valueText = QStringLiteral("—");
            }
            if (record.detailText.isEmpty())
            {
                record.detailText = QStringLiteral("—");
            }
            records.push_back(record);
        }

        QStringList queryFailureSummaries;
        for (const KeyValueRecord& record : records)
        {
            const bool isDefenderFailure = record.nameText.contains(QStringLiteral("Defender"), Qt::CaseInsensitive)
                && (record.valueText.contains(QStringLiteral("Failed"), Qt::CaseInsensitive)
                    || record.valueText.contains(QStringLiteral("Unavailable"), Qt::CaseInsensitive));
            if (!isDefenderFailure)
            {
                continue;
            }

            const QString detailText = record.detailText.trimmed();
            if (detailText.contains(QStringLiteral("0x800106BA"), Qt::CaseInsensitive))
            {
                queryFailureSummaries.push_back(
                    QStringLiteral("%1：HRESULT 0x800106BA，Microsoft Defender Antivirus Service (WinDefend) 未启动、已禁用或已由其他安全产品接管。")
                        .arg(record.nameText));
            }
            else
            {
                queryFailureSummaries.push_back(
                    QStringLiteral("%1：%2")
                        .arg(record.nameText, detailText.isEmpty() ? QStringLiteral("未返回错误代码。") : detailText));
            }
        }
        if (!queryFailureSummaries.isEmpty())
        {
            ks::ui::FieldDocument diagnostics;
            for (const auto& failure : queryFailureSummaries) diagnostics.note(failure);
            return { records, diagnostics };
        }

        ks::ui::FieldDocument summaryText;
        summaryText.field(QStringLiteral("Defender 状态共"), QStringLiteral("Defender 状态共 %1 条。").arg(QStringLiteral("%1").arg(records.size())));
        return { records, summaryText };
    }

    void ApplicationControlPage::refreshAsync()
    {
        // Read-only refresh is replaceable state: one running collection and one latest request.
        if (m_refreshInFlight)
        {
            m_refreshPending = true;
            return;
        }
        m_refreshInFlight = true;
        if (m_refreshButton != nullptr)
        {
            m_refreshButton->setEnabled(false);
        }
        if (m_exportButton != nullptr)
        {
            m_exportButton->setEnabled(false);
        }
        if (m_appLockerEditButton != nullptr)
        {
            m_appLockerEditButton->setEnabled(false);
        }
        if (m_statusLabel != nullptr)
        {
            m_statusLabel->setText(QStringLiteral("状态: 正在刷新…"));
        }
        if (m_appLockerSummary != nullptr) m_appLockerSummary->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("正在采集 AppLocker…")));
        if (m_wdacSummary != nullptr) m_wdacSummary->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("正在采集 WDAC / Code Integrity…")));
        if (m_defenderSummary != nullptr) m_defenderSummary->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("正在采集 Defender…")));
        if (m_platformSummary != nullptr) m_platformSummary->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("正在采集平台安全…")));
        m_eventSummaryDocument = ks::ui::FieldDocument{}.note(QStringLiteral("正在采集 Code Integrity 事件…"));
        if (m_eventSummary != nullptr) m_eventSummary->setDocument(m_eventSummaryDocument);

        const std::uint64_t refreshGeneration = ++m_refreshGeneration;
        const int requestedEventLimit = selectedEventLimit();
        const QPointer<ApplicationControlPage> guardThis(this);

        // 本轮刷新的取消标记：UI 线程置位，后台线程只在两个阶段之间读取。
        auto runFlag = std::make_shared<application_control::RefreshRunFlag>();
        m_refreshRunFlag = runFlag;
        // 顶部进度行从第 1 步开始显示“第几步 / 共几步”，取消在当前步骤结束后生效。
        if (m_toolbarProgress)
        {
            m_toolbarProgress->beginRefresh([guardThis]()
            {
                if (!guardThis.isNull())
                {
                    guardThis->requestRefreshCancel();
                }
            });
        }

        std::thread([guardThis, requestedEventLimit, refreshGeneration, runFlag]() {
            // postStage：
            // - 作用：把即将开始的阶段序号排队投递到 UI 线程，由 applyRefreshStage 校验代次后显示；
            // - 传入：stageIndex 为 0..kRefreshStageCount-1；不读取任何控件。
            const auto postStage = [guardThis, refreshGeneration](const int stageIndex)
            {
                QMetaObject::invokeMethod(qApp, [guardThis, refreshGeneration, stageIndex]()
                {
                    if (!guardThis.isNull())
                    {
                        guardThis->applyRefreshStage(refreshGeneration, stageIndex);
                    }
                }, Qt::QueuedConnection);
            };
            // stopIfCanceled：
            // - 作用：阶段边界检查取消标记；已取消时投递取消回执，调用方随即结束线程；
            // - 传出：true 表示已取消，剩余阶段不再执行。
            const auto stopIfCanceled = [guardThis, refreshGeneration, runFlag]()
            {
                if (!runFlag->cancelRequested.load())
                {
                    return false;
                }
                QMetaObject::invokeMethod(qApp, [guardThis, refreshGeneration]()
                {
                    if (!guardThis.isNull())
                    {
                        guardThis->applyRefreshCanceled(refreshGeneration);
                    }
                }, Qt::QueuedConnection);
                return true;
            };

            QVector<AppLockerRuleRecord> appLockerRules;
            QVector<PolicyFileRecord> policyFiles;
            QVector<EventRecord> events;
            QVector<KeyValueRecord> defenderRows;
            QVector<KeyValueRecord> platformRows;
            bool appLockerModuleAvailable = true;
            ks::ui::FieldDocument appLockerSummary;
            appLockerSummary.field(QStringLiteral("AppLocker"), QStringLiteral("未配置"), true);
            ks::ui::FieldDocument wdacSummary;
            wdacSummary.field(QStringLiteral("WDAC / Code Integrity"), QStringLiteral("未发现常见策略文件。"), true);
            ks::ui::FieldDocument defenderSummary;
            defenderSummary.field(QStringLiteral("Defender"), QStringLiteral("未获取到状态。"), true);
            ks::ui::FieldDocument platformSummary;
            platformSummary.field(QStringLiteral("平台安全"), QStringLiteral("未获取到状态。"), true);
            ks::ui::FieldDocument eventSummary;
            eventSummary.note(QStringLiteral("未获取到 Code Integrity 事件。"));
            QString statusText = QStringLiteral("刷新完成");

            // appendPlatformRow：
            // - 输入：平台安全表格的一行名称、值和说明；
            // - 处理：追加到后台线程本地 platformRows 缓存；
            // - 返回：无返回值，最终由 UI 线程统一刷新表格。
            const auto appendPlatformRow = [&platformRows, &platformSummary](
                const QString& nameText,
                const QString& valueText,
                const QString& detailText) {
                KeyValueRecord record;
                record.nameText = nameText;
                record.valueText = valueText;
                record.detailText = detailText;
                platformRows.push_back(record);
                platformSummary.field(nameText, valueText);
                if (!detailText.isEmpty()) platformSummary.note(detailText);
            };

            // 1) WDAC / Code Integrity 文件扫描由 C++ 直接完成，避免额外脚本依赖。
            const QFileInfo sipolicyFile(QStringLiteral("C:/Windows/System32/CodeIntegrity/SIPolicy.p7b"));
            const QFileInfo activeDir(QStringLiteral("C:/Windows/System32/CodeIntegrity/CiPolicies/Active"));
            const auto appendPolicyFile = [&policyFiles](const QString& pathText, const QFileInfo& fileInfo, const QString& detailText, const QString& countText) {
                PolicyFileRecord record;
                record.pathText = pathText;
                record.existsText = fileInfo.exists() ? QStringLiteral("Yes") : QStringLiteral("No");
                record.sizeText = fileInfo.exists() ? sizeTextFromBytes(fileInfo.size()) : QStringLiteral("—");
                record.modifiedText = fileInfo.exists() ? dateTimeText(fileInfo.lastModified()) : QStringLiteral("—");
                record.countText = countText;
                record.detailText = detailText;
                policyFiles.push_back(record);
            };

            appendPolicyFile(
                QStringLiteral("C:\\Windows\\System32\\CodeIntegrity\\SIPolicy.p7b"),
                sipolicyFile,
                QStringLiteral("主 SIPolicy 文件"),
                sipolicyFile.exists() ? QStringLiteral("1") : QStringLiteral("0"));

            int activeCount = 0;
            if (activeDir.exists())
            {
                const QFileInfoList activeFiles = QDir(activeDir.absoluteFilePath()).entryInfoList(
                    QStringList{ QStringLiteral("*.cip") },
                    QDir::Files | QDir::Readable,
                    QDir::Name);
                activeCount = activeFiles.size();
                for (const QFileInfo& fileInfo : activeFiles)
                {
                    appendPolicyFile(
                        fileInfo.absoluteFilePath(),
                        fileInfo,
                        QStringLiteral("Active 目录下的 CIP 策略"),
                        QStringLiteral("1"));
                }
            }
            else
            {
                appendPolicyFile(
                    QStringLiteral("C:\\Windows\\System32\\CodeIntegrity\\CiPolicies\\Active\\*.cip"),
                    QFileInfo(),
                    QStringLiteral("Active 目录不存在"),
                    QStringLiteral("0"));
            }

            const int policyFileCount = (sipolicyFile.exists() ? 1 : 0) + activeCount;
            wdacSummary = {};
            wdacSummary.field(QStringLiteral("WDAC / Code Integrity 常见策略文件数"), QStringLiteral("%1").arg(QStringLiteral("%1").arg(policyFileCount)));
            wdacSummary.field(QStringLiteral("- SIPolicy.p7b"), QStringLiteral("%1").arg(QStringLiteral("%1").arg(sipolicyFile.exists() ? QStringLiteral("存在") : QStringLiteral("未找到"))));
            wdacSummary.field(QStringLiteral("- Active/*.cip"), QStringLiteral("%1").arg(QStringLiteral("%1").arg(activeCount)));

            // 阶段边界：已取消则不再启动 AppLocker 脚本；否则显示第 2 步。
            if (stopIfCanceled())
            {
                return;
            }
            postStage(1);

            // 2) AppLocker：先探测模块。Windows 家庭版等不提供该模块时，不把能力缺失误报为权限或服务故障。
            const QString appLockerScript = QStringLiteral(
                "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);"
                "$module=Get-Module -ListAvailable -Name AppLocker | Select-Object -First 1;"
                "if($null -eq $module){Write-Output '__APPLOCKER_MODULE_UNAVAILABLE__';exit 0};"
                "try {"
                "  Import-Module -Name $module.Path -ErrorAction Stop;"
                "  $xml=[string](Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop);"
                "  if([string]::IsNullOrWhiteSpace($xml)){Write-Output '__NO_POLICY__'; exit 0};"
                "  Write-Output '__OK__';"
                "  Write-Output $xml;"
                "} catch {"
                "  $msg=$_.Exception.Message;"
                "  if($msg -match 'No AppLocker policy|not configured|未配置'){Write-Output '__NO_POLICY__'}"
                "  else { Write-Output '__ERROR__'; Write-Output $msg }"
                "}");
            QString appLockerErrorText;
            const QString appLockerOutput = runPowerShellCaptureText(appLockerScript, 15000, &appLockerErrorText);
            QString appLockerXmlText;
            if (appLockerOutput.startsWith(QStringLiteral("__OK__")))
            {
                appLockerXmlText = appLockerOutput.section(QChar::LineFeed, 1);
            }
            else if (appLockerOutput.contains(QStringLiteral("__APPLOCKER_MODULE_UNAVAILABLE__")))
            {
                appLockerModuleAvailable = false;
                appLockerSummary = {};
                appLockerSummary.note(QStringLiteral("AppLocker 模块不可用。"));
                appLockerSummary.note(QStringLiteral("当前 Windows 未提供 AppLocker PowerShell 管理组件，无法读取、创建或修改 AppLocker 策略。"));
                appLockerSummary.note(QStringLiteral("Windows 家庭版通常不支持 AppLocker。"));
                appLockerSummary.note(QStringLiteral("WDAC、Defender、平台安全、事件日志和文件诊断仍可使用。"));
            }
            else if (appLockerOutput.contains(QStringLiteral("__NO_POLICY__")))
            {
                appLockerSummary = {};
                appLockerSummary.field(QStringLiteral("AppLocker"), QStringLiteral("未配置"), true);
            }
            else
            {
                const QString parseHint = appLockerErrorText.isEmpty() ? appLockerOutput : appLockerErrorText;
                appLockerSummary = {};
                appLockerSummary.note(QStringLiteral("AppLocker 读取失败。"));
                appLockerSummary.field(QStringLiteral("建议"), QStringLiteral("以管理员身份运行，并确认 Application Identity (AppIDSvc) 服务可用。"), true);
                appLockerSummary.note(QStringLiteral("%1").arg(QStringLiteral("%1").arg(parseHint.isEmpty() ? QStringLiteral("未返回额外错误信息。") : parseHint)));
            }

            if (!appLockerXmlText.trimmed().isEmpty())
            {
                const auto parsedAppLocker = parseAppLockerPolicyXml(appLockerXmlText);
                appLockerRules = parsedAppLocker.first;
                if (!parsedAppLocker.second.isEmpty())
                {
                    appLockerSummary = parsedAppLocker.second;
                }
                if (appLockerRules.isEmpty())
                {
                    appLockerSummary = {};
                    appLockerSummary.field(QStringLiteral("AppLocker"), QStringLiteral("未配置"), true);
                }
            }

            // 阶段边界：已取消则不再启动 Defender 脚本；否则显示第 3 步。
            if (stopIfCanceled())
            {
                return;
            }
            postStage(2);

            // 3) Defender / ASR 通过 PowerShell 输出为 JSON 数组，便于 UI 直读。
            const QString defenderScript = QStringLiteral(
                "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);"
                "function Get-DefenderErrorDetail($errorRecord){"
                "  $parts=@();$exception=$errorRecord.Exception;"
                "  while($null -ne $exception){"
                "    $parts+=('ErrorType='+$exception.GetType().FullName);"
                "    if($exception.HResult -ne 0){$parts+=('HRESULT=0x{0:X8}' -f ($exception.HResult -band 0xFFFFFFFF))};"
                "    foreach($propertyName in @('NativeErrorCode','ErrorCode','StatusCode')){"
                "      $property=$exception.PSObject.Properties[$propertyName];"
                "      if($null -ne $property -and $null -ne $property.Value){$parts+=($propertyName+'='+$property.Value)}"
                "    };"
                "    $exception=$exception.InnerException"
                "  };"
                "  foreach($match in [regex]::Matches([string]$errorRecord.Exception.Message,'(?i)0x[0-9a-f]{8}')){$parts+=('UnderlyingHRESULT='+$match.Value.ToUpper())};"
                "  if(-not [string]::IsNullOrWhiteSpace($errorRecord.FullyQualifiedErrorId)){$parts+=('FullyQualifiedErrorId='+$errorRecord.FullyQualifiedErrorId)};"
                "  if($null -ne $errorRecord.CategoryInfo){$parts+=('Category='+$errorRecord.CategoryInfo.Category)};"
                "  ($parts | Select-Object -Unique) -join ' | '"
                "};"
                "$rows=@();$pref=$null;"
                "try {"
                "  $pref=Get-MpPreference -ErrorAction Stop;"
                "  $rows += [pscustomobject]@{Name='Controlled Folder Access'; Value=($pref.EnableControlledFolderAccess); Detail='0=Off,1=Block,2=Audit'};"
                "  $rows += [pscustomobject]@{Name='PUA Protection'; Value=($pref.PUAProtection); Detail='0=Disabled,1=Enabled,2=Audit'};"
                "  $rows += [pscustomobject]@{Name='Network Protection'; Value=($pref.EnableNetworkProtection); Detail='0=Disabled,1=Block,2=Audit'};"
                "  $asrIds=$pref.AttackSurfaceReductionRules_Ids;$asrActions=$pref.AttackSurfaceReductionRules_Actions;"
                "  $count=[Math]::Min(@($asrIds).Count,@($asrActions).Count);"
                "  for($i=0; $i -lt $count; $i++){ $rows += [pscustomobject]@{Name=('ASR '+$asrIds[$i]); Value=($asrActions[$i]); Detail='AttackSurfaceReduction rule'} }"
                "} catch { $rows += [pscustomobject]@{Name='Defender preferences'; Value='Unavailable'; Detail=(Get-DefenderErrorDetail $_)} };"
                "try {"
                "  $status=Get-MpComputerStatus -ErrorAction Stop;"
                "  if($status.PSObject.Properties['SmartScreenEnabled']) { $rows += [pscustomobject]@{Name='SmartScreen'; Value=($status.SmartScreenEnabled); Detail='Available from Get-MpComputerStatus'} };"
                "  $rows += [pscustomobject]@{Name='Real Time Protection'; Value=($status.RealTimeProtectionEnabled); Detail='Get-MpComputerStatus'};"
                "  $rows += [pscustomobject]@{Name='Tamper Protection'; Value=($status.IsTamperProtected); Detail='Get-MpComputerStatus'}"
                "} catch {"
                "  $detail=Get-DefenderErrorDetail $_;"
                "  if($detail -match '(?i)0x800106ba'){$detail='HRESULT=0x800106BA | WinDefend service is not active | '+$detail};"
                "  $rows += [pscustomobject]@{Name='Defender service status'; Value='Unavailable'; Detail=$detail}"
                "};"
                "$rows | ConvertTo-Json -Depth 4");
            QString defenderErrorText;
            const QString defenderJsonText = runPowerShellCaptureText(defenderScript, 15000, &defenderErrorText);
            if (!defenderJsonText.trimmed().isEmpty())
            {
                const auto parsedDefender = parseDefenderJson(defenderJsonText);
                defenderRows = parsedDefender.first;
                defenderSummary = parsedDefender.second;
                if (!defenderErrorText.trimmed().isEmpty())
                {
                    defenderSummary.note(QStringLiteral("%1").arg(QStringLiteral("%1").arg(defenderErrorText)));
                }
            }
            else if (!defenderErrorText.trimmed().isEmpty())
            {
                defenderSummary = {};
                defenderSummary.field(QStringLiteral("Defender 模块不可用或读取失败"), QStringLiteral("%1").arg(QStringLiteral("%1").arg(defenderErrorText)));
            }

            // 阶段边界：已取消则不再读取平台安全；否则显示第 4 步（含 R0 安全态势审计）。
            if (stopIfCanceled())
            {
                return;
            }
            postStage(3);

            // 4) 平台安全 / CI / VBS / Hyper-V / Driver Trust / BAM 全部只读采集。
            const QString platformScript = QStringLiteral(
                "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);"
                "try {"
                "  $rows=@();"
                "  $dg=Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop;"
                "  $rows += [pscustomobject]@{Name='CI SecurityServicesConfigured'; Value=([string]::Join(',', @($dg.SecurityServicesConfigured))); Detail='DeviceGuard'};"
                "  $rows += [pscustomobject]@{Name='CI SecurityServicesRunning'; Value=([string]::Join(',', @($dg.SecurityServicesRunning))); Detail='DeviceGuard'};"
                "  $rows += [pscustomobject]@{Name='VirtualizationBasedSecurityStatus'; Value=$dg.VirtualizationBasedSecurityStatus; Detail='0=Off,1=Enabled,2=Running'};"
                "  $rows += [pscustomobject]@{Name='RequiresPlatformSecurityFeatures'; Value=$dg.RequiredSecurityProperties; Detail='DeviceGuard'};"
                "  $rows += [pscustomobject]@{Name='Hyper-V Service'; Value=((Get-Service vmms -ErrorAction SilentlyContinue).Status); Detail='Virtual Machine Management Service'};"
                "  $rows += [pscustomobject]@{Name='VMBus Service'; Value=((Get-Service vmbus -ErrorAction SilentlyContinue).Status); Detail='Virtual Machine Bus'};"
                "  $rows += [pscustomobject]@{Name='vSwitch Service'; Value=((Get-Service vswitch -ErrorAction SilentlyContinue).Status); Detail='Hyper-V Virtual Switch'};"
                "  $rows += [pscustomobject]@{Name='vPCI Service'; Value=((Get-Service vpci -ErrorAction SilentlyContinue).Status); Detail='Virtual PCI'};"
                "  $rows += [pscustomobject]@{Name='HvSocket Service'; Value=((Get-Service hvsocket -ErrorAction SilentlyContinue).Status); Detail='Hyper-V Socket'};"
                "  $bam=@(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\*' -ErrorAction SilentlyContinue | Measure-Object).Count;"
                "  $rows += [pscustomobject]@{Name='BAM Keys'; Value=$bam; Detail='HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings'};"
                "  $ah=@(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\amcache' -ErrorAction SilentlyContinue | Measure-Object).Count;"
                "  $rows += [pscustomobject]@{Name='ahcache Keys'; Value=$ah; Detail='HKLM\\SYSTEM\\CurrentControlSet\\Services\\amcache'};"
                "  $rows | ConvertTo-Json -Depth 4"
                "} catch {"
                "  [pscustomobject]@{Name='Platform query'; Value='Failed'; Detail=$_.Exception.Message} | ConvertTo-Json -Depth 3"
                "}");
            QString platformErrorText;
            const QString platformJsonText = runPowerShellCaptureText(platformScript, 15000, &platformErrorText);
            if (!platformJsonText.trimmed().isEmpty())
            {
                const auto parsedPlatform = parseDefenderJson(platformJsonText);
                platformRows = parsedPlatform.first;
                platformSummary = parsedPlatform.second;
                if (!platformErrorText.trimmed().isEmpty())
                {
                    platformSummary.note(QStringLiteral("%1").arg(QStringLiteral("%1").arg(platformErrorText)));
                }
            }
            else if (!platformErrorText.trimmed().isEmpty())
            {
                platformSummary = {};
                platformSummary.field(QStringLiteral("平台安全读取失败"), QStringLiteral("%1").arg(QStringLiteral("%1").arg(platformErrorText)));
            }


            // 5) R0 安全态势审计通过 ArkDriverClient wrapper 查询，只追加摘要行，不替换 WMI/PowerShell baseline。
            try
            {
                const ksword::ark::DriverClient arkClient;
                const ksword::ark::SecurityStatusAuditResult securityStatus = arkClient.querySecurityStatus();
                const ksword::ark::DriverTrustViewAuditResult driverTrust = arkClient.queryDriverTrustView();
                const ksword::ark::HyperVSummaryAuditResult hyperVSummary = arkClient.queryHyperVSummary();
                const ksword::ark::AppControlStatusAuditResult appControlStatus = arkClient.queryAppControlStatus();

                const auto& securityResponse = securityStatus.response;
                appendPlatformRow(
                    QStringLiteral("R0 Security / CI"),
                    QStringLiteral("CI=%1, UMCI=%2, Options=%3")
                        .arg(boolFlagText(securityResponse.ciEnabled))
                        .arg(boolFlagText(securityResponse.umciEnabled))
                        .arg(hexMaskText(securityResponse.codeIntegrityOptions)),
                    QStringLiteral("fieldFlags=%1, sourceMask=%2, query=%3, ciStatus=%4, io=%5")
                        .arg(hexMaskText(securityResponse.fieldFlags))
                        .arg(hexMaskText(securityResponse.sourceMask))
                        .arg(ntStatusText(securityResponse.queryStatus))
                        .arg(ntStatusText(securityResponse.codeIntegrityStatus))
                        .arg(ioSummaryText(securityStatus.io)));

                appendPlatformRow(
                    QStringLiteral("R0 Security / VBS-HVCI-SKCI"),
                    QStringLiteral("VBS=%1, HVCI=%2, SKCI=%3")
                        .arg(boolFlagText(securityResponse.vbsPresent))
                        .arg(boolFlagText(securityResponse.hvciKmciEnabled))
                        .arg(boolFlagText(securityResponse.skciModuleLoaded)),
                    QStringLiteral("secureKernel=%1, hvciAudit=%2, hvciStrict=%3, hvciIum=%4, moduleStatus=%5")
                        .arg(boolFlagText(securityResponse.secureKernelModuleLoaded))
                        .arg(boolFlagText(securityResponse.hvciAuditMode))
                        .arg(boolFlagText(securityResponse.hvciStrictMode))
                        .arg(boolFlagText(securityResponse.hvciIumEnabled))
                        .arg(ntStatusText(securityResponse.moduleQueryStatus)));

                appendPlatformRow(
                    QStringLiteral("R0 Security / Test signing"),
                    QStringLiteral("testSigning=%1, testBuild=%2")
                        .arg(boolFlagText(securityResponse.testSigningEnabled))
                        .arg(boolFlagText(securityResponse.testBuild)),
                    QStringLiteral("flightBuild=%1, flighting=%2, secureBoot=%3, secureBootCapable=%4, secureBootStatus=%5")
                        .arg(boolFlagText(securityResponse.flightBuild))
                        .arg(boolFlagText(securityResponse.flightingEnabled))
                        .arg(boolFlagText(securityResponse.secureBootEnabled))
                        .arg(boolFlagText(securityResponse.secureBootCapable))
                        .arg(ntStatusText(securityResponse.secureBootStatus)));

                appendPlatformRow(
                    QStringLiteral("R0 Security / Debug posture"),
                    QStringLiteral("kdEnabled=%1, kdNotPresent=%2, ciDebug=%3")
                        .arg(boolFlagText(securityResponse.kernelDebuggerEnabled))
                        .arg(boolFlagText(securityResponse.kernelDebuggerNotPresent))
                        .arg(boolFlagText(securityResponse.ciDebugModeEnabled)),
                    QStringLiteral("debuggerStatus=%1, ciModuleLoaded=%2, io=%3")
                        .arg(ntStatusText(securityResponse.debuggerStatus))
                        .arg(boolFlagText(securityResponse.ciModuleLoaded))
                        .arg(r0IoMessageText(securityStatus.io.message)));

                const auto& hyperVResponse = hyperVSummary.response;
                appendPlatformRow(
                    QStringLiteral("R0 Hyper-V / Present"),
                    QStringLiteral("present=%1, vendor=%2")
                        .arg(boolFlagText(hyperVResponse.hypervisorPresent))
                        .arg(fixedWideText(hyperVResponse.hypervisorVendor, KSWORD_ARK_SECURITY_AUDIT_VENDOR_CHARS)),
                    QStringLiteral("fieldFlags=%1, sourceMask=%2, query=%3, root=%4, io=%5")
                        .arg(hexMaskText(hyperVResponse.fieldFlags))
                        .arg(hexMaskText(hyperVResponse.sourceMask))
                        .arg(ntStatusText(hyperVResponse.queryStatus))
                        .arg(auditStateText(hyperVResponse.rootPartitionStatus))
                        .arg(ioSummaryText(hyperVSummary.io)));

                appendPlatformRow(
                    QStringLiteral("R0 Hyper-V / Modules"),
                    QStringLiteral("vmbus=%1, vswitch=%2, vpci=%3, hvsocket=%4")
                        .arg(auditStateText(hyperVResponse.vmbusStatus))
                        .arg(auditStateText(hyperVResponse.vSwitchStatus))
                        .arg(auditStateText(hyperVResponse.vPciStatus))
                        .arg(auditStateText(hyperVResponse.hvSocketStatus)),
                    QStringLiteral("winhv=%1, winhvruntime=%2, hvloader=%3, moduleStatus=%4")
                        .arg(auditStateText(hyperVResponse.winHvStatus))
                        .arg(auditStateText(hyperVResponse.winHvRuntimeStatus))
                        .arg(auditStateText(hyperVResponse.hvLoaderStatus))
                        .arg(ntStatusText(hyperVResponse.moduleQueryStatus)));

                const auto& appControlResponse = appControlStatus.response;
                appendPlatformRow(
                    QStringLiteral("R0 AppControl / Summary"),
                    QStringLiteral("AppID=%1, policy=%2, AppLocker=%3")
                        .arg(auditStateText(appControlResponse.appidStatus))
                        .arg(auditStateText(appControlResponse.appidPolicyStatus))
                        .arg(auditStateText(appControlResponse.appLockerFilterStatus)),
                    QStringLiteral("fieldFlags=%1, sourceMask=%2, query=%3, moduleStatus=%4, io=%5")
                        .arg(hexMaskText(appControlResponse.fieldFlags))
                        .arg(hexMaskText(appControlResponse.sourceMask))
                        .arg(ntStatusText(appControlResponse.queryStatus))
                        .arg(ntStatusText(appControlResponse.moduleQueryStatus))
                        .arg(ioSummaryText(appControlStatus.io)));

                appendPlatformRow(
                    QStringLiteral("R0 AppControl / Filters"),
                    QStringLiteral("mssecflt=%1, BAM=%2, ahcache=%3")
                        .arg(auditStateText(appControlResponse.mssecfltStatus))
                        .arg(auditStateText(appControlResponse.bamStatus))
                        .arg(auditStateText(appControlResponse.ahcacheStatus)),
                    QStringLiteral("AppLockerOwner=%1, AppLockerOwnerStatus=%2, mssecfltOwner=%3, mssecfltOwnerStatus=%4")
                        .arg(fixedWideText(appControlResponse.appLockerOwnerModule, KSWORD_ARK_SECURITY_AUDIT_NAME_CHARS))
                        .arg(auditStateText(appControlResponse.appLockerCallbackOwnerStatus))
                        .arg(fixedWideText(appControlResponse.mssecfltOwnerModule, KSWORD_ARK_SECURITY_AUDIT_NAME_CHARS))
                        .arg(auditStateText(appControlResponse.mssecfltCallbackOwnerStatus)));

                appendPlatformRow(
                    QStringLiteral("R0 DriverTrust / Counts"),
                    QStringLiteral("returned=%1, total=%2, truncated=%3")
                        .arg(driverTrust.returnedCount)
                        .arg(driverTrust.totalCount)
                        .arg(driverTrust.truncated),
                    QStringLiteral("fieldFlags=%1, sourceMask=%2, maxAccepted=%3, moduleStatus=%4, signingStatus=%5")
                        .arg(hexMaskText(driverTrust.fieldFlags))
                        .arg(hexMaskText(driverTrust.sourceMask))
                        .arg(driverTrust.maxEntriesAccepted)
                        .arg(ntStatusText(driverTrust.moduleQueryStatus))
                        .arg(ntStatusText(driverTrust.signingResolverStatus)));

                appendPlatformRow(
                    QStringLiteral("R0 DriverTrust / IO"),
                    r0IoMessageText(driverTrust.io.message),
                    ioSummaryText(driverTrust.io));

                platformSummary.section(QStringLiteral("R0 安全态势"));
                platformSummary.field(QStringLiteral("SecurityStatus"), securityStatus.io.ok ? QStringLiteral("OK") : QStringLiteral("Fail"));
                platformSummary.field(QStringLiteral("SecurityStatus NTSTATUS"), ntStatusText(securityStatus.io.ntStatus));
                platformSummary.field(QStringLiteral("DriverTrust returned"), QString::number(driverTrust.returnedCount));
                platformSummary.field(QStringLiteral("DriverTrust total"), QString::number(driverTrust.totalCount));
                platformSummary.field(QStringLiteral("DriverTrust truncated"), QString::number(driverTrust.truncated));
                platformSummary.field(QStringLiteral("HyperV present"), boolFlagText(hyperVResponse.hypervisorPresent));
                platformSummary.field(QStringLiteral("HyperV vendor"), fixedWideText(hyperVResponse.hypervisorVendor, KSWORD_ARK_SECURITY_AUDIT_VENDOR_CHARS));
                platformSummary.field(QStringLiteral("HyperV flags"), hexMaskText(hyperVResponse.fieldFlags));
                platformSummary.field(QStringLiteral("AppControl AppID"), auditStateText(appControlResponse.appidStatus));
                platformSummary.field(QStringLiteral("AppControl AppLocker"), auditStateText(appControlResponse.appLockerFilterStatus));
                platformSummary.field(QStringLiteral("AppControl mssecflt"), auditStateText(appControlResponse.mssecfltStatus));
                platformSummary.field(QStringLiteral("AppControl BAM"), auditStateText(appControlResponse.bamStatus));
            }
            catch (const std::exception& exception)
            {
                appendPlatformRow(
                    QStringLiteral("内核安全审计"),
                    QStringLiteral("Exception"),
                    QString::fromLocal8Bit(exception.what()));
                platformSummary.field(QStringLiteral("R0 安全态势读取异常"), QString::fromLocal8Bit(exception.what()));
            }
            catch (...)
            {
                appendPlatformRow(
                    QStringLiteral("内核安全审计"),
                    QStringLiteral("Exception"),
                    QStringLiteral("未知异常"));
                platformSummary.field(QStringLiteral("R0 安全态势读取异常"), QStringLiteral("未知异常"), true);
            }

            // 阶段边界：已取消则不再读取事件日志；否则显示第 5 步。
            if (stopIfCanceled())
            {
                return;
            }
            postStage(4);

            // 5) Code Integrity 事件同样通过 PowerShell 输出为 JSON 数组。
            const QString eventScript = QStringLiteral(
                "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);"
                "try {"
                "  $events = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CodeIntegrity/Operational'} -MaxEvents %1 -ErrorAction Stop;"
                "  $events | ForEach-Object {"
                "    $message = $_.Message;"
                "    $level = $_.LevelDisplayName;"
                "    $lower = if($message){ $message.ToLower() } else { '' };"
                "    $verdict = if($lower -match 'audit|审计|would have been blocked'){ '审计' } elseif($lower -match 'block|deny|阻止|not allowed'){ '阻止' } elseif($lower -match 'allow|loaded|允许'){ '允许' } else { '事件' };"
                "    [pscustomobject]@{TimeText=$_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'); IdText=$_.Id; LevelText=$level; VerdictText=$verdict; MessageText=$message}"
                "  } | ConvertTo-Json -Depth 4"
                "} catch {"
                "  [pscustomobject]@{TimeText=''; IdText=''; LevelText=''; VerdictText='读取失败'; MessageText=$_.Exception.Message; ErrorText=$_.FullyQualifiedErrorId; ErrorCategory=$_.CategoryInfo.Category; ErrorType=$_.Exception.GetType().FullName; HResult=('0x{0:X8}' -f ($_.Exception.HResult -band 0xFFFFFFFF))} | ConvertTo-Json -Depth 3"
                "}").arg(requestedEventLimit);
            QString eventErrorText;
            const QString eventJsonText = runPowerShellCaptureText(eventScript, 15000, &eventErrorText);
            if (!eventJsonText.trimmed().isEmpty())
            {
                const auto parsedEvents = parseEventsJson(eventJsonText);
                events = parsedEvents.first;
                eventSummary = parsedEvents.second;
                if (!eventErrorText.trimmed().isEmpty())
                {
                    eventSummary.note(QStringLiteral("%1").arg(QStringLiteral("%1").arg(eventErrorText)));
                }
            }
            else if (!eventErrorText.trimmed().isEmpty())
            {
                eventSummary = {};
                eventSummary.field(QStringLiteral("Code Integrity 事件读取失败"), QStringLiteral("%1").arg(QStringLiteral("%1").arg(eventErrorText)));
            }

            if (appLockerSummary.isEmpty())
            {
                appLockerSummary = {};
                appLockerSummary.field(QStringLiteral("AppLocker"), QStringLiteral("未配置"), true);
            }

            if (guardThis == nullptr)
            {
                return;
            }

            QMetaObject::invokeMethod(qApp, [guardThis,
                                             refreshGeneration,
                                             statusText,
                                             appLockerSummary,
                                              wdacSummary,
                                              defenderSummary,
                                              platformSummary,
                                              eventSummary,
                                              appLockerModuleAvailable,
                                              appLockerRules = std::move(appLockerRules),
                                              policyFiles = std::move(policyFiles),
                                              events = std::move(events),
                                              defenderRows = std::move(defenderRows),
                                              platformRows = std::move(platformRows)]() mutable {
                if (guardThis == nullptr)
                {
                    return;
                }
                guardThis->applyRefreshResult(
                    refreshGeneration,
                    statusText,
                    appLockerSummary,
                    wdacSummary,
                    defenderSummary,
                    platformSummary,
                    eventSummary,
                    appLockerModuleAvailable,
                    std::move(appLockerRules),
                    std::move(policyFiles),
                    std::move(events),
                    std::move(defenderRows),
                    std::move(platformRows));
            }, Qt::QueuedConnection);
        }).detach();
    }

    void ApplicationControlPage::applyRefreshResult(
        const std::uint64_t refreshGeneration,
        QString statusText,
        ks::ui::FieldDocument appLockerSummary,
        ks::ui::FieldDocument wdacSummary,
        ks::ui::FieldDocument defenderSummary,
        ks::ui::FieldDocument platformSummary,
        ks::ui::FieldDocument eventSummary,
        bool appLockerModuleAvailable,
        QVector<AppLockerRuleRecord> appLockerRules,
        QVector<PolicyFileRecord> policyFiles,
        QVector<EventRecord> events,
        QVector<KeyValueRecord> defenderRows,
        QVector<KeyValueRecord> platformRows)
    {
        // 只允许最后发起的任务写回；该检查也覆盖右键菜单延迟后再次进入的提交。
        if (refreshGeneration != m_refreshGeneration)
        {
            return;
        }
        m_refreshInFlight = false;
        if (m_refreshPending)
        {
            // 合并的新请求直接接上：refreshAsync 内重新开始进度行，不先隐藏再显示。
            m_refreshPending = false;
            refreshAsync();
            return;
        }
        // 本轮刷新完整结束：释放取消标记并结束刷新进度（写入仍在进行时进度行继续显示写入）。
        m_refreshRunFlag.reset();
        if (m_toolbarProgress)
        {
            m_toolbarProgress->endRefresh();
        }

        auto snapshot = std::make_shared<RefreshSnapshot>();
        snapshot->appLockerSummary = std::move(appLockerSummary);
        snapshot->wdacSummary = std::move(wdacSummary);
        snapshot->defenderSummary = std::move(defenderSummary);
        snapshot->platformSummary = std::move(platformSummary);
        snapshot->eventSummary = std::move(eventSummary);
        snapshot->appLockerRules = std::move(appLockerRules);
        snapshot->policyFiles = std::move(policyFiles);
        snapshot->events = std::move(events);
        snapshot->defenderRows = std::move(defenderRows);
        snapshot->platformRows = std::move(platformRows);
        m_appLockerRules = snapshot->appLockerRules; // Implicit shared value for file diagnosis.
        m_snapshot = std::move(snapshot);
        m_projectionDirty.fill(true);
        m_appLockerModuleAvailable = appLockerModuleAvailable;
        const QPointer<ApplicationControlPage> guard(this);
        if (m_statusLabel) m_statusLabel->setText(QStringLiteral("状态: %1").arg(statusText));
        if (!guard) return;
        if (m_appLockerEditButton) m_appLockerEditButton->setEnabled(m_appLockerModuleAvailable && m_pendingMutationCount == 0);
        if (!guard) return;
        if (m_refreshButton) m_refreshButton->setEnabled(m_pendingMutationCount == 0);
        if (!guard) return;
        if (m_exportButton) m_exportButton->setEnabled(m_pendingMutationCount == 0);
        if (!guard) return;
        // AppLocker 模块可用状态可能刚更新，动作行按钮随之重新计算。
        updateTableActionButtons();
        if (!guard) return;
        presentVisibleSnapshot();
    }

    // applyRefreshStage / requestRefreshCancel / applyRefreshCanceled / applyFileDiagnosisStage
    // 的实现位于 ApplicationControlPageProgress.cpp，避免本文件继续膨胀。

    void ApplicationControlPage::showEvent(QShowEvent* event)
    {
        QWidget::showEvent(event);
        presentVisibleSnapshot();
    }

    void ApplicationControlPage::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event->type() != QEvent::LanguageChange) return;
        // 进度行的自定义取消说明是已翻译文字，语言切换时重新取当前语言。
        if (m_toolbarProgressStrip != nullptr)
        {
            m_toolbarProgressStrip->setCancelToolTip(ks::i18n::displayText(
                QStringLiteral("停止刷新，当前步骤结束后保留上次结果")));
        }
        const QPointer<ApplicationControlPage> guard(this);
        const auto translator = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
        for (QAbstractTableModel* model : {m_appLockerModel, m_policyFileModel, m_eventModel, m_defenderModel, m_platformModel})
        {
            static_cast<ControlValueTableModel*>(model)->retranslate(translator);
            if (!guard) return;
        }
        m_projectionDirty[4] = true;
        presentVisibleSnapshot();
    }

    void ApplicationControlPage::presentVisibleSnapshot()
    {
        if (!isVisible() || !m_snapshot || !m_tabWidget) return;
        const int branch = m_tabWidget->currentIndex();
        if (branch < 0 || branch >= 5 || !m_projectionDirty[branch]) return;
        if (m_projectionBusy) { m_projectionRequested = true; return; }
        const QPointer<ApplicationControlPage> guard(this);
        if (ks::ui::DeferTableUiCommitIfContextMenuOpen(this,
            QStringLiteral("application-control-visible-snapshot"),
            {m_appLockerTable, m_policyFileTable, m_codeIntegrityEventTable, m_defenderTable, m_platformTable, m_eventTable},
            [guard]() { if (guard) guard->presentVisibleSnapshot(); })) return;

        m_projectionBusy = true;
        m_projectionRequested = false;
        m_projectionDirty[branch] = false; // A nested acceptance marks it dirty again.
        const auto snapshot = m_snapshot; // Pin the exact accepted values through synchronous model/view callbacks.
        const auto current = [guard, snapshot, branch]() {
            return guard && guard->m_snapshot == snapshot && guard->m_tabWidget->currentIndex() == branch;
        };
        const auto finish = [guard, snapshot, branch]() {
            if (!guard) return;
            if (guard->m_snapshot != snapshot || guard->m_tabWidget->currentIndex() != branch)
                guard->m_projectionDirty[branch] = true;
            guard->m_projectionBusy = false;
            if (guard->m_projectionRequested)
                QTimer::singleShot(0, guard, [guard]() { if (guard) guard->presentVisibleSnapshot(); });
        };
        const auto events = [this, snapshot]() {
            if (m_eventModelSnapshot.lock() == snapshot) return;
            m_eventModelSnapshot = snapshot;
            const auto rows = snapshot->events;
            static_cast<ControlValueTableModel*>(m_eventModel)->replaceSnapshot(static_cast<int>(snapshot->events.size()),
                [rows](int row, int column) {
                    const auto& item = rows.at(row);
                    switch (column) { case 0: return item.timeText; case 1: return item.idText;
                    case 2: return item.levelText; case 3: return item.verdictText; default: return item.messageText; }
                });
        };
        if (branch == 0)
        {
            const auto rows = snapshot->appLockerRules;
            static_cast<ControlValueTableModel*>(m_appLockerModel)->replaceSnapshot(static_cast<int>(snapshot->appLockerRules.size()),
                [rows](int row, int column) {
                    const auto& item = rows.at(row);
                    switch (column) { case 0: return item.collectionText; case 1: return item.actionText;
                    case 2: return item.userText; case 3: return item.sidText; case 4: return item.conditionTypeText;
                    case 5: return item.conditionText; case 6: return item.descriptionText; default: return item.riskText; }
                }, [rows](int row) { return QVariant(rows.at(row).idText); });
            if (!current()) { finish(); return; }
            m_appLockerSummary->setDocument(snapshot->appLockerSummary);
        }
        else if (branch == 1)
        {
            const auto rows = snapshot->policyFiles;
            static_cast<ControlValueTableModel*>(m_policyFileModel)->replaceSnapshot(static_cast<int>(snapshot->policyFiles.size()),
                [rows](int row, int column) {
                    const auto& item = rows.at(row);
                    switch (column) { case 0: return item.pathText; case 1: return item.existsText;
                    case 2: return item.sizeText; case 3: return item.modifiedText; case 4: return item.countText; default: return item.detailText; }
                });
            if (!current()) { finish(); return; }
            events();
            if (!current()) { finish(); return; }
            m_wdacSummary->setDocument(snapshot->wdacSummary);
        }
        else if (branch == 2 || branch == 3)
        {
            const bool defender = branch == 2;
            const auto rows = defender ? snapshot->defenderRows : snapshot->platformRows;
            // detailTexts：说明列的展示文本；Defender 页把已收录 ASR 规则的说明换成规则名，字段列仍保留 GUID。
            QStringList detailTexts;
            detailTexts.reserve(rows.size());
            for (const KeyValueRecord& item : rows)
            {
                detailTexts.push_back(defender ? defenderDetailDisplayText(item.nameText, item.detailText) : item.detailText);
            }
            static_cast<ControlValueTableModel*>(defender ? m_defenderModel : m_platformModel)->replaceSnapshot(static_cast<int>(rows.size()),
                [rows, detailTexts](int row, int column) {
                    const auto& item = rows.at(row);
                    return column == 0 ? item.nameText : column == 1 ? item.valueText : detailTexts.at(row);
                });
            if (!current()) { finish(); return; }
            (defender ? m_defenderSummary : m_platformSummary)->setDocument(defender ? snapshot->defenderSummary : snapshot->platformSummary);
        }
        else
        {
            events();
            if (!current()) { finish(); return; }
            const QString verdict = m_eventVerdictFilterCombo->currentData().toString();
            static_cast<ControlEventProxy*>(m_eventProxy)->setVerdict(verdict);
            if (!current()) { finish(); return; }
            auto summary = snapshot->eventSummary;
            if (!verdict.isEmpty())
            {
                summary.field(QStringLiteral("筛选"), m_eventVerdictFilterCombo->currentText());
                summary.field(QStringLiteral("显示 / 总数"), QStringLiteral("%1 / %2").arg(m_eventProxy->rowCount()).arg(snapshot->events.size()));
            }
            m_eventSummary->setDocument(summary);
        }
        finish();
    }

    int ApplicationControlPage::selectedEventLimit() const
    {
        const QString text = m_eventLimitCombo != nullptr
            ? m_eventLimitCombo->currentText()
            : QStringLiteral("最近 200 条");
        const QRegularExpression numberPattern(QStringLiteral("(\\d+)"));
        const QRegularExpressionMatch match = numberPattern.match(text);
        if (!match.hasMatch())
        {
            return 200;
        }
        return std::clamp(match.captured(1).toInt(), 50, 2000);
    }

    void ApplicationControlPage::rebuildEventTable()
    {
        m_projectionDirty[4] = true;
        presentVisibleSnapshot();
    }

    QString ApplicationControlPage::buildPathMatchHint(
        const QString& filePathText,
        const QVector<AppLockerRuleRecord>& appLockerRules)
    {
        if (appLockerRules.isEmpty())
        {
            return QStringLiteral("当前没有 AppLocker 规则缓存，无法判断路径命中。");
        }

        QString sanitizedPathText = filePathText.trimmed();
        sanitizedPathText.remove(QChar('"'));
        const QFileInfo fileInfo(sanitizedPathText);
        const QString normalizedPath = QDir::toNativeSeparators(fileInfo.exists() ? fileInfo.absoluteFilePath() : sanitizedPathText);
        QStringList matches;

        for (const AppLockerRuleRecord& record : appLockerRules)
        {
            if (!record.conditionTypeText.contains(QStringLiteral("Path"), Qt::CaseInsensitive))
            {
                continue;
            }

            QString conditionText = record.conditionText;
            const QRegularExpression pathExtractor(QStringLiteral("Path=([^;|]+)"), QRegularExpression::CaseInsensitiveOption);
            const QRegularExpressionMatch match = pathExtractor.match(conditionText);
            if (match.hasMatch())
            {
                conditionText = match.captured(1).trimmed();
            }

            conditionText = expandCommonEnvironmentTokens(conditionText);
            const QRegularExpression regex = pathLikeTextToRegex(conditionText);
            const bool matched = regex.isValid()
                ? regex.match(normalizedPath).hasMatch()
                : normalizedPath.compare(conditionText, Qt::CaseInsensitive) == 0;
            if (!matched)
            {
                continue;
            }

            matches.push_back(QStringLiteral("%1 | %2 | %3 | %4")
                .arg(record.collectionText, record.actionText, record.userText, conditionText));
        }

        if (matches.isEmpty())
        {
            return QStringLiteral("未发现明显的 AppLocker 路径规则命中。");
        }

        return QStringLiteral("可能命中 %1 条 AppLocker 路径规则：\n%2")
            .arg(matches.size())
            .arg(matches.join(QStringLiteral("\n")));
    }

    void ApplicationControlPage::runFileDiagnosisAsync()
    {
        QString filePath = m_filePathEdit != nullptr ? m_filePathEdit->text().trimmed() : QString();
        filePath.remove(QChar('"'));
        if (filePath.isEmpty())
        {
            QMessageBox::information(this, QStringLiteral("文件诊断"), QStringLiteral("请输入文件路径。"));
            return;
        }

        if (m_fileDiagnoseButton != nullptr)
        {
            m_fileDiagnoseButton->setEnabled(false);
        }
        if (m_fileDiagnosisSummary != nullptr)
        {
            m_fileDiagnosisSummary->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("正在诊断：%1").arg(filePath)));
        }

        // 诊断进度行：从第 1 步“检查签名与发布者”开始，按步骤序号显示比例；诊断很短，不提供取消。
        const std::uint64_t diagnosisGeneration = ++m_fileDiagnosisGeneration;
        if (m_fileDiagnosisStrip != nullptr)
        {
            ks::ui::AsyncProgress firstStage;
            firstStage.stageSource = application_control::fileDiagnosisStageSource(0);
            firstStage.stageIndex = 0;
            firstStage.stageCount = application_control::kFileDiagnosisStageCount;
            m_fileDiagnosisStrip->start(firstStage.stageSource, 0);
            m_fileDiagnosisStrip->setProgress(firstStage);
        }

        // 在 UI 线程取得隐式共享快照，后台线程不再读取 QWidget 所属缓存。
        QVector<AppLockerRuleRecord> appLockerRulesSnapshot = m_appLockerRules;
        const QPointer<ApplicationControlPage> guardThis(this);
        std::thread([guardThis,
                     filePath,
                     diagnosisGeneration,
                     appLockerRulesSnapshot = std::move(appLockerRulesSnapshot)]() {
            // postStage：把即将开始的诊断步骤排队投递到 UI 线程；不读取任何控件。
            const auto postStage = [guardThis, diagnosisGeneration](const int stageIndex)
            {
                QMetaObject::invokeMethod(qApp, [guardThis, diagnosisGeneration, stageIndex]()
                {
                    if (!guardThis.isNull())
                    {
                        guardThis->applyFileDiagnosisStage(diagnosisGeneration, stageIndex);
                    }
                }, Qt::QueuedConnection);
            };

            QVector<KeyValueRecord> rows;
            ks::ui::FieldDocument summaryText;

            const QFileInfo fileInfo(filePath);
            const bool exists = fileInfo.exists() && fileInfo.isFile();
            const QString normalizedPath = QDir::toNativeSeparators(fileInfo.exists() ? fileInfo.absoluteFilePath() : filePath);
            const QString suffixText = fileInfo.suffix().toLower();
            const QString publisherText = exists
                ? QString::fromStdString(ks::startup::QueryPublisherTextByPath(filePath.toStdString()))
                : QString();
            // 第 2 步：用刷新快照里的 AppLocker 路径规则做只读匹配。
            postStage(1);
            const QString pathMatchHint = ApplicationControlPage::buildPathMatchHint(
                filePath,
                appLockerRulesSnapshot);

            const auto pushRow = [&rows](const QString& nameText, const QString& valueText, const QString& detailText) {
                KeyValueRecord record;
                record.nameText = nameText;
                record.valueText = valueText;
                record.detailText = detailText;
                rows.push_back(record);
            };

            pushRow(QStringLiteral("文件存在"), exists ? QStringLiteral("Yes") : QStringLiteral("No"), normalizedPath);
            pushRow(QStringLiteral("文件类型"), suffixText.isEmpty() ? QStringLiteral("—") : suffixText.toUpper(), QStringLiteral("输入文件扩展名"));

            // 第 3 步：计算文件 SHA256（大文件按 1 MiB 分块读取）。
            postStage(2);
            if (exists)
            {
                QFile file(fileInfo.absoluteFilePath());
                if (file.open(QIODevice::ReadOnly))
                {
                    QCryptographicHash sha256(QCryptographicHash::Sha256);
                    while (!file.atEnd())
                    {
                        const QByteArray chunk = file.read(1024 * 1024);
                        if (!chunk.isEmpty())
                        {
                            sha256.addData(chunk);
                        }
                    }
                    pushRow(QStringLiteral("SHA256"), QString::fromLatin1(sha256.result().toHex()), QStringLiteral("QCryptographicHash"));
                }
                else
                {
                    pushRow(QStringLiteral("SHA256"), QStringLiteral("读取失败"), file.errorString());
                }
            }
            else
            {
                pushRow(QStringLiteral("SHA256"), QStringLiteral("—"), QStringLiteral("文件不存在"));
            }

            pushRow(
                QStringLiteral("签名/发布者"),
                publisherText.isEmpty() ? QStringLiteral("未获取到") : publisherText,
                QStringLiteral("复用 ks::startup::QueryPublisherTextByPath / WinVerifyTrust"));

            pushRow(
                QStringLiteral("AppLocker 路径命中"),
                pathMatchHint,
                QStringLiteral("只读推测，不修改策略"));

            pushRow(
                QStringLiteral("WDAC 提示"),
                QStringLiteral("若系统存在 WDAC / Code Integrity 策略，请结合事件日志判断最终结果。"),
                QStringLiteral("第一版仅做存在性和事件诊断"));

            QString testAppLockerText;
            if (exists)
            {
                // 第 4 步：通过 PowerShell 运行 Test-AppLockerPolicy（最长约 12 秒）。
                postStage(3);
                QString escapedFilePath = filePath;
                escapedFilePath.replace(QStringLiteral("'"), QStringLiteral("''"));
                const QString testScript = appLockerPowerShellPrelude() + QStringLiteral(
                    "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false);"
                    "try {"
                    "  $path='%1';"
                    "  $result = Test-AppLockerPolicy -Path $path -ErrorAction Stop;"
                    "  if($null -eq $result){ Write-Output '__NO_RESULT__' } else { $result | Out-String -Width 65535 }"
                    "} catch {"
                    "  Write-Output '__ERROR__';"
                    "  Write-Output $_.Exception.Message"
                    "}")
                    .arg(escapedFilePath);
                QString testErrorText;
                testAppLockerText = runPowerShellCaptureText(testScript, 12000, &testErrorText);
                if (!testAppLockerText.trimmed().isEmpty())
                {
                    pushRow(QStringLiteral("Test-AppLockerPolicy"), collapseSpaces(testAppLockerText), QStringLiteral("PowerShell 结构化测试"));
                }
                else if (!testErrorText.trimmed().isEmpty())
                {
                    pushRow(QStringLiteral("Test-AppLockerPolicy"), QStringLiteral("不可用"), testErrorText);
                }
            }

            summaryText = {};
            summaryText.field(QStringLiteral("文件"), QStringLiteral("%1").arg(QStringLiteral("%1").arg(normalizedPath)));
            summaryText.field(QStringLiteral("存在"), QStringLiteral("%1").arg(QStringLiteral("%1").arg(exists ? QStringLiteral("Yes") : QStringLiteral("No"))));
            summaryText.field(QStringLiteral("发布者"), QStringLiteral("%1").arg(QStringLiteral("%1").arg(publisherText.isEmpty() ? QStringLiteral("未获取到") : publisherText)));
            summaryText.field(QStringLiteral("路径命中"), QStringLiteral("%1").arg(QStringLiteral("%1").arg(pathMatchHint)));

            if (guardThis == nullptr)
            {
                return;
            }

            QMetaObject::invokeMethod(qApp, [guardThis, summaryText, rows = std::move(rows)]() mutable {
                if (guardThis == nullptr)
                {
                    return;
                }
                guardThis->applyFileDiagnosisResult(summaryText, std::move(rows));
            }, Qt::QueuedConnection);
        }).detach();
    }

    void ApplicationControlPage::applyFileDiagnosisResult(ks::ui::FieldDocument summaryText, QVector<KeyValueRecord> rows)
    {
        if (ks::ui::IsTableUiCommitBlockedByContextMenu({m_fileDiagnosisTable}))
        {
            const QPointer<ApplicationControlPage> safeThis(this);
            ks::ui::DeferTableUiCommitIfContextMenuOpen(
                this,
                QStringLiteral("application-control-file-diagnosis-apply"),
                {m_fileDiagnosisTable},
                [safeThis,
                    summaryText = std::move(summaryText),
                    rows = std::move(rows)]() mutable
                {
                    if (!safeThis.isNull())
                    {
                        safeThis->applyFileDiagnosisResult(
                            std::move(summaryText),
                            std::move(rows));
                    }
                });
            return;
        }

        // 结果真正落表时结束诊断进度行（右键菜单延期期间进度行保持显示）。
        if (m_fileDiagnosisStrip != nullptr)
        {
            m_fileDiagnosisStrip->finish();
        }
        if (m_fileDiagnosisSummary != nullptr)
        {
            m_fileDiagnosisSummary->setDocument(summaryText);
        }

        QVector<QStringList> tableRows;
        tableRows.reserve(rows.size());
        for (const KeyValueRecord& record : rows)
        {
            tableRows.push_back(QStringList{ record.nameText, record.valueText, record.detailText });
        }
        fillTable(
            m_fileDiagnosisTable,
            QStringList{ QStringLiteral("检查项"), QStringLiteral("结果"), QStringLiteral("说明") },
            tableRows);

        if (m_fileDiagnoseButton != nullptr)
        {
            m_fileDiagnoseButton->setEnabled(true);
        }
    }
}

ks::ui::PageNavigationCatalog ks::misc::ApplicationControlPage::navigationCatalog(const ApplicationControlPage* existing)
{
    ks::ui::PageNavigationCatalog schema;
    for (const auto& definition : kApplicationControlPageNavigation)
        schema.append(ks::ui::PageNavigationTabDescriptor(definition));
    return existing ? existing->m_navigationTabs.describe(std::move(schema)) : schema;
}
QWidget* ks::misc::ApplicationControlPage::activateNavigationDescriptor(const QString& id)
{
    return m_navigationTabs.activate(id, navigationCatalog(this));
}
namespace { const bool kApplicationControlPageNavigationRegistered =
    ks::ui::RegisterTypedPageNavigationCatalog<ks::misc::ApplicationControlPage>(QStringLiteral("misc.app_control")); }
