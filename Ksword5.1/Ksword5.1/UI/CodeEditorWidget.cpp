#include "CodeEditorWidget.h"
#include "ShortcutRegistry.h"
#include "./PageControlStyle.h"
#include "./ToolbarMetrics.h"
#include "./FlatButtonTheme.h"
#include "ThemeAccentIcon.h"
#include "CodeTextEdit.h"
#include "CodeEditorFileSession.h"
#include "AsyncOperation.h"
#include "BudgetedPlainTextTransfer.h"
#include "InlineProgressStrip.h"
#include "ProgressStripSlot.h"

// ============================================================
// CodeEditorWidget.cpp
// 作用：
// - 实现“即时窗口”可复用代码编辑器；
// - 提供行号、括号高亮、查找替换、跳转行、文本文件读写。
// ============================================================

#include "../theme.h"
#include "../Internationalization/LanguageManager.h"

#include <QBuffer>
#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QSignalBlocker>
#include <QEvent>
#include <QFile>
#include <QFileInfo>
#include <QSaveFile>
#include <QMenu>
#include <QMetaMethod>
#include <QAction>
#include <QGridLayout>
#include <QPointer>
#include <QFileDialog>
#include <QFontDatabase>
#include <QFrame>
#include <QHBoxLayout>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QLabel>
#include <QLineEdit>
#include <QMimeData>
#include <QPaintEvent>
#include <QPalette>
#include <QPlainTextEdit>
#include <QResizeEvent>
#include <QScrollBar>
#include <QShortcut>
#include <QSize>
#include <QSyntaxHighlighter>
#include <QTextBlock>
#include <QTextDocument>
#include <QTextStream>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>
#include <QXmlStreamReader>
#include <QXmlStreamWriter>
#include <QStringConverter>
#include <limits>

#include <algorithm>

namespace
{

    // buildToolButtonStyle：
    // - 统一工具按钮样式，去掉边框让图标本体更突出；
    // - 常态透明，hover/focus/pressed 与 checked 使用共享强调底，避免页面复制旧配方。
    QString buildToolButtonStyle()
    {
        // 工具按钮保持原图标点击区，透明常态与各状态色由公共按钮规则提供。
        return ks::ui::BuildFlatButtonStyle(
            ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Flat)
            + QStringLiteral("QToolButton{border-radius:4px;padding:1px;}");
    }

    // buildFloatingSwitchStyle：
    // - 内容区右上角悬浮切换下拉框的样式；
    // - 它压在正文之上，必须自带不透明底色和边框，否则叠在属性表行或报告文字上会看不清；
    // - 下拉列表同样要显式给底色：弹出面板是独立窗口，不会继承这里的背景；
    // - 颜色全部走 palette(...) 形式的 token，主题切换时跟着变，不做快照。
    QString buildFloatingSwitchStyle()
    {
        return QStringLiteral(
            "QComboBox{"
            "  border:1px solid %1;"
            "  border-radius:6px;"
            "  padding:4px 8px;"
            "  background:%2;"
            "  color:%3;"
            "}"
            "QComboBox:hover{"
            "  border:1px solid %4;"
            "}"
            "QComboBox QAbstractItemView{"
            "  border:1px solid %1;"
            "  background:%2;"
            "  color:%3;"
            "  selection-background-color:%4;"
            "  selection-color:%5;"
            "}")
            .arg(KswordTheme::BorderHex())
            .arg(KswordTheme::SurfaceHex())
            .arg(KswordTheme::TextPrimaryHex())
            .arg(KswordTheme::PrimaryBlueHex)
            .arg(KswordTheme::OnAccentDynamicHex());
    }

    // buildInputStyle：
    // - 统一输入框样式，适配深浅色。
    QString buildInputStyle()
    {
        return QStringLiteral(
            "QLineEdit{border:1px solid %1;border-radius:3px;padding:2px 6px;background:transparent;/* %2 */color:%3;}"
            "QLineEdit:focus{border:1px solid %4;}")
            .arg(KswordTheme::BorderHex())
            .arg(KswordTheme::SurfaceHex())
            .arg(KswordTheme::TextPrimaryHex())
            .arg(KswordTheme::PrimaryBlueHex);
    }

    // buildToolbarSvgIcon：
    // - 保留原始单色 SVG 引擎的矢量缩放、alpha 与 DPR，绘制时查询共享按钮真实底色；
    // - 普通透明、悬停、按下、焦点、禁用和选中均由同一动态引擎处理，不缓存旧状态色。
    QIcon buildToolbarSvgIcon(const QString& resourcePath, QToolButton* button)
    {
        const QIcon sourceIcon(resourcePath); // 未着色资源轮廓，后续主题切换不累计覆盖像素。
        if (button == nullptr)
        {
            return sourceIcon;
        }
        return ks::ui::MakeThemeButtonAccentIcon(sourceIcon, QColor(), button);
    }

    // 排队读取最终调色板：Qt 的按下/释放和 QSS polish 可能先经过瞬时背景。
    void queueToolbarGlyphRefresh(QToolButton* button)
    {
        const QPointer<QToolButton> guardedButton(button); // 动态属性通知也可同步销毁按钮。
        if (guardedButton.isNull() || guardedButton->property("ksword_editor_glyph_refresh_pending").toBool())
        {
            return;
        }
        guardedButton->setProperty("ksword_editor_glyph_refresh_pending", true);
        if (guardedButton.isNull())
        {
            return;
        }
        QTimer::singleShot(0, guardedButton.data(), [guardedButton]()
        {
            if (guardedButton.isNull())
            {
                return;
            }
            guardedButton->setProperty("ksword_editor_glyph_refresh_pending", false);
            if (guardedButton.isNull())
            {
                return;
            }
            const QString path = guardedButton->property("ksword_editor_icon_path").toString();
            if (!path.isEmpty())
            {
                guardedButton->setProperty("ksword_editor_glyph_down", guardedButton->isDown());
                guardedButton->setProperty("ksword_editor_glyph_focus", guardedButton->hasFocus());
                if (guardedButton.isNull())
                {
                    return;
                }
                guardedButton->setIcon(buildToolbarSvgIcon(path, guardedButton.data()));
            }
        });
    }

    // FileDecodeResult：
    // - 承载文本文件解码结果和会话元数据。
    struct FileDecodeResult
    {
        QString text;
        QStringConverter::Encoding encoding = QStringConverter::Utf8;
        bool hasBom = false;
        QString lineEndingText = QStringLiteral("\n");
        bool success = false;
    };

    // readAllTextWithEncoding：
    // - 按指定编码读取完整文本。
    QString readAllTextWithEncoding(const QByteArray& rawBytes, const QStringConverter::Encoding encoding)
    {
        QBuffer byteBuffer;
        byteBuffer.setData(rawBytes);
        if (!byteBuffer.open(QIODevice::ReadOnly))
        {
            return QString();
        }

        QTextStream textStream(&byteBuffer);
        textStream.setEncoding(encoding);
        return textStream.readAll();
    }

    // detectDominantLineEnding：
    // - 统计文本主导换行风格。
    QString detectDominantLineEnding(const QString& textValue)
    {
        int crlfCount = 0;
        int lfCount = 0;
        int crCount = 0;

        for (int index = 0; index < textValue.size(); ++index)
        {
            const QChar currentChar = textValue.at(index);
            if (currentChar == QChar('\r'))
            {
                if ((index + 1) < textValue.size() && textValue.at(index + 1) == QChar('\n'))
                {
                    ++crlfCount;
                    ++index;
                }
                else
                {
                    ++crCount;
                }
            }
            else if (currentChar == QChar('\n'))
            {
                ++lfCount;
            }
        }

        if (crlfCount >= lfCount && crlfCount >= crCount)
        {
            return QStringLiteral("\r\n");
        }
        if (lfCount >= crCount)
        {
            return QStringLiteral("\n");
        }
        return QStringLiteral("\r");
    }

    // normalizeLineEndingForSaving：
    // - 写回文件前统一换行风格，避免混合换行持续扩散。
    QString normalizeLineEndingForSaving(const QString& textValue, const QString& lineEndingText)
    {
        QString normalizedText = textValue;
        normalizedText.replace(QStringLiteral("\r\n"), QStringLiteral("\n"));
        normalizedText.replace(QChar('\r'), QChar('\n'));

        if (lineEndingText == QStringLiteral("\r\n"))
        {
            return normalizedText.replace(QStringLiteral("\n"), QStringLiteral("\r\n"));
        }
        if (lineEndingText == QStringLiteral("\r"))
        {
            return normalizedText.replace(QChar('\n'), QChar('\r'));
        }
        return normalizedText;
    }

    // buildEncodingDisplayText：
    // - 转换编码展示文案（含 BOM 标记）。
    QString buildEncodingDisplayText(const QStringConverter::Encoding encoding, const bool hasBom)
    {
        QString encodingName = QStringLiteral("UTF-8");
        switch (encoding)
        {
        case QStringConverter::Utf8:
            encodingName = QStringLiteral("UTF-8");
            break;
        case QStringConverter::Utf16LE:
            encodingName = QStringLiteral("UTF-16 LE");
            break;
        case QStringConverter::Utf16BE:
            encodingName = QStringLiteral("UTF-16 BE");
            break;
        case QStringConverter::System:
            encodingName = QStringLiteral("本地编码");
            break;
        default:
            encodingName = QStringLiteral("UTF-8");
            break;
        }

        if (hasBom)
        {
            encodingName += QStringLiteral(" BOM");
        }
        return encodingName;
    }

    // stripKnownBom：
    // - 移除常见 BOM 头并返回是否命中。
    QByteArray stripKnownBom(const QByteArray& fileBytes, bool* hadBomOut)
    {
        QByteArray payload = fileBytes;
        bool hadBom = false;
        if (payload.startsWith("\xEF\xBB\xBF"))
        {
            payload.remove(0, 3);
            hadBom = true;
        }
        else if (payload.size() >= 2
            && static_cast<unsigned char>(payload.at(0)) == 0xFF
            && static_cast<unsigned char>(payload.at(1)) == 0xFE)
        {
            payload.remove(0, 2);
            hadBom = true;
        }
        else if (payload.size() >= 2
            && static_cast<unsigned char>(payload.at(0)) == 0xFE
            && static_cast<unsigned char>(payload.at(1)) == 0xFF)
        {
            payload.remove(0, 2);
            hadBom = true;
        }

        if (hadBomOut != nullptr)
        {
            *hadBomOut = hadBom;
        }
        return payload;
    }

    // decodeTextFileBytesAuto：
    // - 自动识别 BOM / UTF-8 / 本地编码。
    FileDecodeResult decodeTextFileBytesAuto(const QByteArray& fileBytes)
    {
        code_editor_file_session::FileSessionMetadata metadata;
        FileDecodeResult result;
        result.text = code_editor_file_session::decodeTextFileBytes(fileBytes, &metadata);
        result.success = metadata.validFromFile;
        result.encoding = metadata.encoding;
        result.hasBom = metadata.hasBom;
        result.lineEndingText = metadata.lineEndingText;
        return result;
    }

    // decodeTextFileBytesForced：
    // - 以调用方指定编码读取文本。
    FileDecodeResult decodeTextFileBytesForced(const QByteArray& fileBytes, QStringConverter::Encoding forcedEncoding)
    {
        FileDecodeResult result;
        result.success = true;
        result.encoding = forcedEncoding;

        bool hadBom = false;
        const QByteArray payload = stripKnownBom(fileBytes, &hadBom);
        result.hasBom = hadBom;

        switch (forcedEncoding)
        {
        case QStringConverter::Utf8:
            result.text = QString::fromUtf8(payload);
            break;
        case QStringConverter::Utf16LE:
            result.text = readAllTextWithEncoding(payload, QStringConverter::Utf16LE);
            break;
        case QStringConverter::Utf16BE:
            result.text = readAllTextWithEncoding(payload, QStringConverter::Utf16BE);
            break;
        case QStringConverter::System:
            result.text = QString::fromLocal8Bit(payload);
            break;
        default:
            result.encoding = QStringConverter::Utf8;
            result.text = QString::fromUtf8(payload);
            break;
        }

        result.lineEndingText = detectDominantLineEnding(result.text);
        return result;
    }

    // kAsyncOpenThresholdBytes：工具栏打开达到该大小的文件时改为后台读取并显示进度；更小的文件保持原同步流程。
    constexpr qint64 kAsyncOpenThresholdBytes = 2LL * 1024LL * 1024LL;
    // kAsyncReadChunkBytes：后台分块读取的块大小；每块之间检查取消并报告已读字节数。
    constexpr qint64 kAsyncReadChunkBytes = 1024LL * 1024LL;
    // kOpenProgressPollMs：分段载入编辑器期间刷新进度的间隔。
    constexpr int kOpenProgressPollMs = 100;
    // kOpenStageCount：后台打开的阶段数（读取文件、解码文本、载入编辑器）。
    constexpr int kOpenStageCount = 3;
    // kEditorOpenProgressSlot：底部状态栏进度行的槽位标识（首次后台打开时创建）。
    constexpr char kEditorOpenProgressSlot[] = "code_editor_open";
    // kSlicedRawTextThresholdChars：setRawTextInSlices 改为分段载入的最小字符数；更短的文本同步写入。
    constexpr qsizetype kSlicedRawTextThresholdChars = 64 * 1024;

    // normalizeRawTextForDocument：
    // - 作用：把原文的换行写法换成 QPlainTextEdit 文档中的样子（CRLF、CR、段落分隔符统一为 LF）；
    // - 调用方式：写入正文后与 m_editor->toPlainText() 比较，判断文档是否完整保留了原文；
    // - 传入：rawText 原文；传出：规范化后的文本。
    QString normalizeRawTextForDocument(const QString& rawText)
    {
        QString normalized = rawText;
        normalized.replace(QStringLiteral("\r\n"), QStringLiteral("\n"));
        normalized.replace(QLatin1Char('\r'), QLatin1Char('\n'));
        normalized.replace(QChar::ParagraphSeparator, QLatin1Char('\n'));
        return normalized;
    }

    // readFileBytesWithProgress：
    // - 作用：在后台线程分块读取整个文件，逐块报告已读字节数并检查取消；
    // - 调用方式：只在 AsyncOperation 的 worker 中调用，不访问任何控件或语言管理器；
    // - 传入：path 为文件路径，token 为本次请求的取消/进度令牌，bytesOut 接收文件内容；
    // - 传出：true 表示完整读取；打开失败、读取出错或已取消返回 false。
    bool readFileBytesWithProgress(const QString& path, const ks::ui::AsyncOperationToken& token, QByteArray& bytesOut)
    {
        // 打开文件：已取消或无法打开时直接失败，与同步流程的“无法读取文件”一致。
        QFile file(path);
        if (token.isCanceled() || !file.open(QIODevice::ReadOnly))
        {
            return false;
        }

        // 预留容量并报告第一阶段开始；总量取文件大小，读取过程中按实际字节数推进。
        const qint64 total = std::max<qint64>(0, file.size());
        bytesOut.clear();
        if (total > 0)
        {
            bytesOut.reserve(static_cast<qsizetype>(total));
        }
        token.reportProgress(0, total, QStringLiteral("正在读取文件"), 0, kOpenStageCount);

        // 分块读取到文件末尾：结果与一次性 readAll 相同，每块之间可以响应取消。
        while (!file.atEnd())
        {
            if (token.isCanceled())
            {
                return false;
            }
            const QByteArray chunk = file.read(kAsyncReadChunkBytes);
            if (file.error() != QFileDevice::NoError)
            {
                return false;
            }
            if (chunk.isEmpty())
            {
                break;
            }
            bytesOut.append(chunk);
            const qint64 readBytes = static_cast<qint64>(bytesOut.size());
            token.reportProgress(readBytes, std::max(total, readBytes));
        }
        return file.error() == QFileDevice::NoError && !token.isCanceled();
    }

    // tryFormatJsonText：
    // - 尝试识别并格式化 JSON。
    bool tryFormatJsonText(const QString& inputText, QString* formattedTextOut)
    {
        const QString trimmedText = inputText.trimmed();
        if (trimmedText.size() < 2)
        {
            return false;
        }

        const QChar firstChar = trimmedText.front();
        const QChar lastChar = trimmedText.back();
        const bool looksLikeJson =
            (firstChar == QChar('{') && lastChar == QChar('}'))
            || (firstChar == QChar('[') && lastChar == QChar(']'));
        if (!looksLikeJson)
        {
            return false;
        }

        QJsonParseError parseError;
        const QJsonDocument jsonDocument = QJsonDocument::fromJson(trimmedText.toUtf8(), &parseError);
        if (parseError.error != QJsonParseError::NoError || jsonDocument.isNull())
        {
            return false;
        }

        QString formattedText = QString::fromUtf8(jsonDocument.toJson(QJsonDocument::Indented));
        if (formattedText.endsWith(QChar('\n')))
        {
            formattedText.chop(1);
        }

        if (formattedTextOut != nullptr)
        {
            *formattedTextOut = formattedText;
        }
        return true;
    }

    // tryFormatXmlText：
    // - 尝试识别并格式化 XML。
    bool tryFormatXmlText(const QString& inputText, QString* formattedTextOut)
    {
        const QString trimmedText = inputText.trimmed();
        if (trimmedText.size() < 3 || !trimmedText.startsWith(QChar('<')) || !trimmedText.endsWith(QChar('>')))
        {
            return false;
        }
        if (!trimmedText.contains(QStringLiteral("</"))
            && !trimmedText.contains(QStringLiteral("/>"))
            && !trimmedText.startsWith(QStringLiteral("<?xml")))
        {
            return false;
        }

        QXmlStreamReader xmlReader(trimmedText);
        QString formattedXmlText;
        QXmlStreamWriter xmlWriter(&formattedXmlText);
        xmlWriter.setAutoFormatting(true);
        xmlWriter.setAutoFormattingIndent(2);

        while (!xmlReader.atEnd())
        {
            xmlReader.readNext();
            if (xmlReader.tokenType() == QXmlStreamReader::Invalid)
            {
                break;
            }
            xmlWriter.writeCurrentToken(xmlReader);
        }

        if (xmlReader.hasError())
        {
            return false;
        }

        if (formattedTextOut != nullptr)
        {
            *formattedTextOut = formattedXmlText;
        }
        return true;
    }

    // autoFormatStructuredText：
    // - 默认自动格式化 JSON / XML。
    QString autoFormatStructuredText(const QString& inputText, QString* detectedKindOut)
    {
        if (detectedKindOut != nullptr)
        {
            detectedKindOut->clear();
        }

        // 超大文本跳过结构化格式化，优先保证编辑器交互流畅。
        constexpr int kAutoFormatMaxChars = 2 * 1024 * 1024;
        if (inputText.size() > kAutoFormatMaxChars)
        {
            return inputText;
        }

        QString formattedText;
        if (tryFormatJsonText(inputText, &formattedText))
        {
            if (detectedKindOut != nullptr)
            {
                *detectedKindOut = QStringLiteral("JSON");
            }
            return formattedText;
        }

        if (tryFormatXmlText(inputText, &formattedText))
        {
            if (detectedKindOut != nullptr)
            {
                *detectedKindOut = QStringLiteral("XML");
            }
            return formattedText;
        }

        return inputText;
    }
}

// CodeEditorOpenRestoreState：
// - 分段载入用独立文档。成功时释放旧文档，失败时换回原文档及其编辑历史。
struct CodeEditorOpenRestoreState
{
    CodeTextEdit::InactiveDocument inactive; // 载入时持有旧文档，恢复后接收未载完的文档。
    // originalRawText：旧的未编辑原文缓存（保留 CRLF），复制与 text() 依赖它。
    QString originalRawText;
    // originalRawTextActive：旧原文缓存是否有效。
    bool originalRawTextActive = false;
    // filePath：旧文件路径，恢复后保存仍写回该文件。
    QString filePath;
    // encoding：旧文件编码。
    QStringConverter::Encoding encoding = QStringConverter::Utf8;
    // hasBom：旧文件是否带 BOM。
    bool hasBom = false;
    // lineEnding：旧文件主导换行风格。
    QString lineEnding = QStringLiteral("\n");
    // sessionAvailable：旧编码元数据是否有效。
    bool sessionAvailable = false;
    // modified：旧文档是否有未保存的修改。
    bool modified = false;

    // cursorAnchor / cursorPosition：旧光标的锚点与位置（含选区）。
    int cursorAnchor = 0;
    int cursorPosition = 0;
    // verticalScroll / horizontalScroll：旧的垂直与水平滚动位置。
    int verticalScroll = 0;
    int horizontalScroll = 0;
};

CodeEditorWidget::CodeEditorWidget(QWidget* parent)
    : QWidget(parent)
{
    initializeUi();
    initializeConnections();
    refreshUiText();
    applyThemeStyle();
    refreshReadOnlyUiState();
    updateStatusText();
    // All ordinary editor UI below is produced explicitly. The professional
    // text core owns its native context menu and never translates raw content.
    ks::i18n::LanguageManager::instance().setRuntimeTranslationManaged(this);
    ks::i18n::LanguageManager::instance().setRuntimeTranslationManaged(m_moreButton->menu());
}

CodeEditorWidget::~CodeEditorWidget()
{
    // 析构防护：
    // - 输入：Qt 父子销毁链触发析构；
    // - 处理：先标记销毁中，再断开编辑器发往本组件的状态刷新信号；
    // - 返回：无返回值，子控件仍由 Qt 父子机制回收。
    m_destroying = true;
    if (m_initialFileRead) m_initialFileRead->close();
    if (m_initialFileTransfer) m_initialFileTransfer->cancel();
    if (m_editor != nullptr)
    {
        QObject::disconnect(m_editor, nullptr, this, nullptr);
    }
}

QString CodeEditorWidget::text() const
{
    if (m_originalRawTextActive) return m_originalRawText;
    return (m_editor == nullptr) ? QString() : m_editor->toPlainText();
}

void CodeEditorWidget::setText(const QString& plainText)
{
    setRawText(plainText);
}

void CodeEditorWidget::setRawText(const QString& plainText)
{
    if (m_editor == nullptr) return;
    // 工具栏大文件打开正在载入时先停止它并恢复旧文档，新内容随后整体覆盖，半载入内容不会残留。
    const QPointer<CodeEditorWidget> self(this);
    stopLargeFileOpenBeforeWrite();
    if (!self || m_editor == nullptr) return;
    // 上一轮分段原文载入尚未结束时先停止，避免它在后续轮次继续往新内容后面插入旧文本。
    cancelRawTextTransfer();
    m_originalRawText = plainText;
    m_settingRawText = true;
    m_editor->setPlainText(plainText);
    if (!self) return;
    m_settingRawText = false;
    const QString normalized = normalizeRawTextForDocument(plainText);
    m_originalRawTextActive = normalized == m_editor->toPlainText();
    if (!m_originalRawTextActive) m_originalRawText.clear(); // A bounded log may clip blocks.
    resetFileSessionMetadata();
    updateStatusText();
}

void CodeEditorWidget::setRawTextInSlices(const QString& plainText)
{
    // 1) 新内容总是替换旧内容：工具栏大文件打开正在载入时先停止它并恢复旧文档，再停止上一轮尚未完成的原文载入。
    const QPointer<CodeEditorWidget> entryGuard(this);
    stopLargeFileOpenBeforeWrite();
    if (!entryGuard)
    {
        return;
    }
    cancelRawTextTransfer();
    if (m_editor == nullptr || m_destroying)
    {
        return;
    }

    // 2) 短文本、带行数上限的日志（分段载入器不接受）、文件后台打开占用载入器时，沿用同步写入。
    const bool fileOpenBusy = (m_initialFileRead != nullptr && m_initialFileRead->isBusy())
        || (m_initialFileTransfer != nullptr && m_initialFileTransfer->isBusy());
    if (plainText.size() < kSlicedRawTextThresholdChars
        || m_editor->maximumBlockCount() != 0
        || fileOpenBusy)
    {
        setRawText(plainText);
        return;
    }

    // 3) 载入器要求从空文档开始：清空旧正文；清空产生的文本变化不丢弃即将写入的原文缓存。
    if (m_initialFileTransfer == nullptr)
    {
        m_initialFileTransfer = new ks::ui::BudgetedPlainTextTransfer(m_editor);
    }
    const QPointer<CodeEditorWidget> self(this);
    m_settingRawText = true;
    m_editor->clear();
    if (!self)
    {
        return;
    }

    // 4) 原文缓存立即指向完整文本：载入期间 text() 已得到完整内容；文件会话与 setRawText 一样重置。
    m_originalRawText = plainText;
    m_originalRawTextActive = true;
    resetFileSessionMetadata();

    // 5) 交给共享载入器按时间片写入；完成回调只处理本轮（轮次号一致）。
    const quint64 generation = ++m_rawTextTransferGeneration;
    m_rawTextTransferActive = true;
    const bool accepted = m_initialFileTransfer->load(plainText,
        [self, generation](const bool success, QStringList)
        {
            if (!self || self->m_destroying || generation != self->m_rawTextTransferGeneration)
            {
                return;
            }
            self->m_rawTextTransferActive = false;
            self->m_settingRawText = false;

            // 5.1) 与 setRawText 相同：正文与规范化原文一致时才保留原文缓存；中途失败则放弃缓存。
            if (success)
            {
                const QString normalized = normalizeRawTextForDocument(self->m_originalRawText);
                self->m_originalRawTextActive = normalized == self->m_editor->toPlainText();
            }
            else
            {
                self->m_originalRawTextActive = false;
            }
            if (!self->m_originalRawTextActive)
            {
                self->m_originalRawText.clear();
            }

            // 5.2) 载入器按开始时的状态恢复只读；期间若调用方改过只读设置，这里按外壳当前设置重新同步。
            self->m_editor->setReadOnly(self->m_readOnlyMode);
            if (!self)
            {
                return;
            }
            self->updateStatusText();
            if (!self)
            {
                return;
            }

            // 5.3) 载入期间内容变化通知被暂停，结束后合并补发一次。
            self->queueContentNotification();
        });
    if (!self)
    {
        return;
    }

    // 6) 载入器没有接受（文档状态不符）：作废本轮并改用同步写入，结果与 setRawText 一致。
    if (!accepted)
    {
        m_rawTextTransferActive = false;
        ++m_rawTextTransferGeneration;
        m_settingRawText = false;
        setRawText(plainText);
        return;
    }
    updateStatusText();
}

void CodeEditorWidget::cancelRawTextTransfer()
{
    // 1) 没有进行中的原文载入时不做任何事，文件后台打开由它自己的入口管理。
    if (!m_rawTextTransferActive)
    {
        return;
    }

    // 2) 先作废本轮完成回调，再静默停止载入器（不触发完成回调）。
    m_rawTextTransferActive = false;
    ++m_rawTextTransferGeneration;
    m_settingRawText = false;
    m_originalRawTextActive = false;
    m_originalRawText.clear();
    if (m_initialFileTransfer != nullptr && m_initialFileTransfer->isBusy())
    {
        m_initialFileTransfer->cancel(false);
    }

    // 3) 载入器按开始时的状态恢复只读，这里再按外壳当前的只读设置同步一次。
    if (m_editor != nullptr && !m_destroying)
    {
        m_editor->setReadOnly(m_readOnlyMode);
    }
}

std::shared_ptr<CodeEditorOpenRestoreState> CodeEditorWidget::captureDocumentBeforeOpen() const
{
    // 1) 编辑器不存在时没有可保存的文档。
    if (m_editor == nullptr || m_editor->document() == nullptr)
    {
        return {};
    }

    // 2) 原文缓存独立于 Qt 文档，保留换行和原始字符。
    const QTextDocument* const document = m_editor->document();
    auto state = std::make_shared<CodeEditorOpenRestoreState>();
    state->originalRawText = m_originalRawText;
    state->originalRawTextActive = m_originalRawTextActive;

    // 3) 文件会话元数据：恢复后保存仍写回旧文件，编码、BOM 与换行保持不变。
    state->filePath = m_currentFilePath;
    state->encoding = m_fileEncoding;
    state->hasBom = m_fileHasBom;
    state->lineEnding = m_fileLineEnding;
    state->sessionAvailable = m_fileSessionAvailable;

    // 4) 编辑器换入文档后要恢复原来的修改标记。
    state->modified = document->isModified();

    // 5) 光标选区与滚动位置。
    const QTextCursor cursor = m_editor->textCursor();
    state->cursorAnchor = cursor.anchor();
    state->cursorPosition = cursor.position();
    state->verticalScroll = m_editor->verticalScrollBar()->value();
    state->horizontalScroll = m_editor->horizontalScrollBar()->value();
    return state;
}

void CodeEditorWidget::restoreDocumentBeforeOpen(CodeEditorOpenRestoreState& state)
{
    if (m_destroying || m_editor == nullptr)
    {
        return;
    }
    const QPointer<CodeEditorWidget> self(this);

    // 1) 换回原来的文档。重新写入纯文本会清空撤销和重做记录。
    m_editor->exchangeLoadDocument(state.inactive);
    if (!self) return;

    // 2) 恢复原文缓存与文件会话：之后保存仍按旧路径、旧编码、旧 BOM 与旧换行写回旧文件。
    m_originalRawText = state.originalRawText;
    m_originalRawTextActive = state.originalRawTextActive;
    m_currentFilePath = state.filePath;
    m_fileEncoding = state.encoding;
    m_fileHasBom = state.hasBom;
    m_fileLineEnding = state.lineEnding;
    m_fileSessionAvailable = state.sessionAvailable;

    // 3) 恢复修改标记：未保存的修改仍显示为未保存；只读按外壳当前设置同步（载入器按开始时的状态恢复过）。
    m_editor->document()->setModified(state.modified);
    if (!self)
    {
        return;
    }
    m_editor->setReadOnly(m_readOnlyMode);

    // 4) 先恢复光标与选区（设置光标会把视图滚到光标处），再恢复滚动位置；位置按当前文档长度钳制。
    const int lastPosition = std::max(0, m_editor->document()->characterCount() - 1); // lastPosition：文档末尾位置。
    QTextCursor cursor(m_editor->document());
    cursor.setPosition(std::clamp(state.cursorAnchor, 0, lastPosition));
    cursor.setPosition(std::clamp(state.cursorPosition, 0, lastPosition), QTextCursor::KeepAnchor);
    m_editor->setTextCursor(cursor);
    if (!self)
    {
        return;
    }
    m_editor->verticalScrollBar()->setValue(state.verticalScroll);
    m_editor->horizontalScrollBar()->setValue(state.horizontalScroll);

    // 5) 切换文档时屏蔽了正文变化通知，手动同步工具栏和查找结果。
    updateFindHighlights();
    refreshActionButtonState();
    updateStatusText();
}

void CodeEditorWidget::stopLargeFileOpenBeforeWrite()
{
    // 1) 只处理工具栏大文件打开的“载入编辑器”阶段；读取阶段旧文档仍完整，无需处理。
    if (!m_largeFileOpenLoading || m_destroying)
    {
        return;
    }

    // 2) 载入器已空闲（完成回调已执行或从未开始）：只清除阶段标记。
    if (m_initialFileTransfer == nullptr || !m_initialFileTransfer->isBusy())
    {
        m_largeFileOpenLoading = false;
        return;
    }

    // 3) 带通知停止：该打开的完成回调按失败处理，同步恢复旧文档并收起进度行；之后调用方再写入。
    const QPointer<CodeEditorWidget> self(this);
    m_initialFileTransfer->cancel(true);
    if (self)
    {
        m_largeFileOpenLoading = false;
    }
}

void CodeEditorWidget::queueContentNotification()
{
    // 同一轮事件循环内的多次变化合并为一次通知。
    if (m_contentNotificationPending)
    {
        return;
    }
    m_contentNotificationPending = true;
    QTimer::singleShot(0, this, [this]() {
        m_contentNotificationPending = false;
        if (m_initialFileTransfer && m_initialFileTransfer->isBusy()) return;
        // Logs normally have no detail mirror. Keep the queued
        // lifetime boundary, but only serialize for live consumers.
        if (!isSignalConnected(QMetaMethod::fromSignal(&CodeEditorWidget::contentChanged))) return;
        const QString contents = text();
        emit contentChanged(contents);
    });
}

void CodeEditorWidget::setPlaceholderText(const QString& placeholder)
{
    const QString canonical = ks::i18n::LanguageManager::instance().sourceForRenderedText(placeholder);
    m_placeholderSource = canonical.isEmpty() ? placeholder : canonical;
    m_editor->setPlaceholderText(ks::i18n::sourceText(m_placeholderSource));
}

// 外层传入拥有型目录并订阅两个名称信号；不需要findChild或直接操作CodeTextEdit。
void CodeEditorWidget::setAssistanceSymbols(const QList<CodeEditorSymbol>& symbols)
{
    const QPointer<CodeEditorWidget> guard(this); // 辅助通知是排队触发，窗口关闭后禁止访问外壳。
    m_editor->assistance().setCallbacks([guard](const QString& name) {
        if (guard && !guard->m_destroying) emit guard->symbolContextChanged(name);
    }, [guard](const QString& name) {
        if (guard && !guard->m_destroying) emit guard->definitionRequested(name);
    });
    m_editor->setAssistanceSymbols(symbols);
}

void CodeEditorWidget::insertTextAtCursor(const QString& text)
{
    if (m_readOnlyMode) return;
    const QPointer<CodeEditorWidget> guard(this); // 变量按钮可临时取得焦点，插入前恢复真实编辑器光标位置。
    m_editor->setFocus(Qt::OtherFocusReason);
    if (guard) m_editor->insertTextAtCursor(text);
}

QString CodeEditorWidget::currentSymbol() const
{
    return m_editor->currentSymbol(); // 定义展示与光标通知从同一份拥有型目录查询，不复制另一套词法逻辑。
}

// 外壳只转交预算并拥有提示；控件生命周期结束后排队回调由QPointer拒绝。
void CodeEditorWidget::setMaximumEditableTextBytes(const qsizetype bytes)
{
    m_editor->setMaximumEditableTextBytes(bytes);
    const QPointer<CodeEditorWidget> guard(this); // 不让核心文本控件回调保活整个业务页面。
    m_editor->m_textLimitCallback = [guard](const qsizetype maximum)
    {
        if (guard && !guard->m_destroying)
        {
            guard->setOperationStatus(QStringLiteral("输入未应用：文本最多允许 %1 个 UTF-8 字节，原文已保留。"), {QString::number(maximum)});
        }
    };
}

void CodeEditorWidget::setCSharpEditingEnabled(const bool enabled)
{
    if (enabled)
    {
        if (!m_csharpEditingEnabled) m_syntaxBeforeCSharp = m_languageCombo->currentIndex();
        m_csharpEditingEnabled = true;
        m_languageCombo->setCurrentIndex(static_cast<int>(CodeTextEdit::SyntaxLanguage::CSharp));
    }
    else if (m_csharpEditingEnabled)
    {
        m_csharpEditingEnabled = false; // 用户手动选了另一语言时保留该选择，否则恢复原先展示语言。
        if (m_languageCombo->currentIndex() == static_cast<int>(CodeTextEdit::SyntaxLanguage::CSharp))
            m_languageCombo->setCurrentIndex(m_syntaxBeforeCSharp);
    }
}

void CodeEditorWidget::appendRawText(const QString& rawText, const bool autoScroll)
{
    // 增量追加文档，避免逐行 setPlainText 丢失选择和撤销历史。
    // 工具栏大文件打开正在载入时先停止它并恢复旧文档，追加内容接在旧文档之后，不接在半载入内容之后。
    const QPointer<CodeEditorWidget> guard(this);
    stopLargeFileOpenBeforeWrite();
    if (!guard) return;
    // 分段原文载入尚未结束时先停止，追加内容接在已载入部分之后，原文缓存随之失效。
    cancelRawTextTransfer();

    const int vertical = m_editor->verticalScrollBar()->value();
    const int horizontal = m_editor->horizontalScrollBar()->value();
    const bool atBottom = vertical >= m_editor->verticalScrollBar()->maximum();
    m_editor->appendPlainText(rawText);
    if (!guard) return;
    resetFileSessionMetadata();

    m_editor->verticalScrollBar()->setValue(autoScroll && atBottom
        ? m_editor->verticalScrollBar()->maximum() : vertical);
    m_editor->horizontalScrollBar()->setValue(horizontal);
}

void CodeEditorWidget::setMaximumBlockCount(const int count)
{
    // 工具栏大文件打开正在载入时先停止它并恢复旧文档，容量限制作用在旧文档上，不裁剪半载入内容。
    const QPointer<CodeEditorWidget> guard(this);
    stopLargeFileOpenBeforeWrite();
    if (!guard) return;

    // 容量限制可能裁剪正文，不能继续使用设置时的完整原文。
    m_originalRawTextActive = false;
    m_originalRawText.clear();

    m_editor->document()->setMaximumBlockCount(std::max(0, count));

    resetFileSessionMetadata();
}

void CodeEditorWidget::replaceRawText(const QString& rawText, const bool followTailIfAtBottom)
{
    // 主题/语言触发整批日志重建时只维护 viewport，不重翻译后端返回内容。
    const int vertical = m_editor->verticalScrollBar()->value();
    const int horizontal = m_editor->horizontalScrollBar()->value();
    const bool atBottom = vertical >= m_editor->verticalScrollBar()->maximum();
    const QPointer<CodeEditorWidget> guard(this);
    setRawText(rawText);
    if (!guard) return;
    m_editor->verticalScrollBar()->setValue(followTailIfAtBottom && atBottom
        ? m_editor->verticalScrollBar()->maximum() : vertical);
    m_editor->horizontalScrollBar()->setValue(horizontal);
}

int CodeEditorWidget::maximumBlockCount() const
{
    return m_editor->document()->maximumBlockCount();
}

void CodeEditorWidget::clear()
{
    setRawText(QString());
}

void CodeEditorWidget::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (!m_destroying && m_editor != nullptr && event != nullptr &&
        (event->type() == QEvent::PaletteChange || event->type() == QEvent::ApplicationPaletteChange))
    {
        if (!m_themeRefreshPending)
        {
            m_themeRefreshPending = true;
            QTimer::singleShot(0, this, [this]()
            {
                if (!m_destroying) applyThemeStyle();
                m_themeRefreshPending = false;
            });
        }
    }
    if (!m_destroying && event != nullptr && event->type() == QEvent::LanguageChange)
    {
        refreshUiText();
        updateStatusText(); // Source content and document revision stay unchanged.
    }
}

QString CodeEditorWidget::currentFilePath() const
{
    return m_currentFilePath;
}

void CodeEditorWidget::setCurrentFilePath(const QString& filePath)
{
    m_currentFilePath = filePath;
    updateStatusText();
}

void CodeEditorWidget::setReadOnly(const bool readOnly)
{
    if (m_readOnlyMode == readOnly)
    {
        return;
    }

    m_readOnlyMode = readOnly;
    refreshReadOnlyUiState();
    updateStatusText();
}

bool CodeEditorWidget::isReadOnly() const
{
    return m_readOnlyMode;
}

void CodeEditorWidget::setWordWrapEnabled(const bool enabled)
{
    m_editor->setLineWrapMode(enabled ? QPlainTextEdit::WidgetWidth : QPlainTextEdit::NoWrap);
    refreshActionButtonState();
}

bool CodeEditorWidget::wordWrapEnabled() const
{
    return m_editor->lineWrapMode() != QPlainTextEdit::NoWrap;
}

QString CodeEditorWidget::currentEncodingDisplayText() const
{
    return m_fileSessionAvailable
        ? buildEncodingDisplayText(m_fileEncoding, m_fileHasBom)
        : QStringLiteral("未知");
}

bool CodeEditorWidget::openLocalFile(const QString& filePath)
{
    return loadLocalFile(filePath, false, QStringConverter::Utf8);
}

bool CodeEditorWidget::openLocalFileWithEncoding(const QString& filePath, const QStringConverter::Encoding encoding)
{
    return loadLocalFile(filePath, true, encoding);
}

bool CodeEditorWidget::reopenCurrentFileWithEncoding(const QStringConverter::Encoding encoding)
{
    if (m_currentFilePath.trimmed().isEmpty())
    {
        setOperationStatus(QStringLiteral("重开失败：当前无文件路径。"));
        return false;
    }

    return loadLocalFile(m_currentFilePath, true, encoding);
}

void CodeEditorWidget::initializeUi()
{
    setObjectName(QStringLiteral("code_editor"));
    m_rootLayout = new QVBoxLayout(this);
    m_rootLayout->setContentsMargins(0, 0, 0, 0);
    m_rootLayout->setSizeConstraint(QLayout::SetNoConstraint);
    m_rootLayout->setSpacing(0);
    m_toolbarWidget = new QWidget(this);
    m_toolbarWidget->setObjectName(QStringLiteral("code_editor_toolbar"));
    m_toolbarWidget->setMinimumWidth(0);
    m_toolbarWidget->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    m_toolbarWidget->installEventFilter(this);
    m_toolbarLayout = new QHBoxLayout(m_toolbarWidget);
    m_toolbarLayout->setContentsMargins(8, 5, 8, 5);
    m_toolbarLayout->setSpacing(3);
    auto buildButton = [this](const QString& iconPath, const QString& tip) {
        auto* button = new QToolButton(m_toolbarWidget);
        button->setObjectName(QFileInfo(iconPath).baseName().replace(QStringLiteral("codeeditor_"), QStringLiteral("code_editor_")));
        button->setProperty("ksword_editor_icon_path", iconPath);
        button->setProperty("ksword_theme_icon_managed", true);
        const auto refreshIcon = [button, iconPath]() {
            button->setProperty("ksword_editor_glyph_down", button->isDown());
            button->setProperty("ksword_editor_glyph_focus", button->hasFocus());
            button->setIcon(buildToolbarSvgIcon(iconPath, button));
        };
        connect(button, &QToolButton::pressed, button, refreshIcon);
        connect(button, &QToolButton::released, button, refreshIcon);
        connect(button, &QToolButton::toggled, button, refreshIcon);
        button->installEventFilter(this);
        refreshIcon();
        KswordTheme::ApplyCompactIconButtonMetrics(button);
        bindUiToolTip(button, tip);
        button->setAutoRaise(true);
        button->setFocusPolicy(Qt::NoFocus);
        return button;
    };
    m_newButton = buildButton(QStringLiteral(":/Icon/codeeditor_new.svg"), QStringLiteral("新建 Ctrl+N"));
    m_openButton = buildButton(QStringLiteral(":/Icon/codeeditor_open.svg"), QStringLiteral("打开 Ctrl+O"));
    m_saveButton = buildButton(QStringLiteral(":/Icon/codeeditor_save.svg"), QStringLiteral("保存 Ctrl+S"));
    m_saveAsButton = buildButton(QStringLiteral(":/Icon/codeeditor_save_as.svg"), QStringLiteral("另存为 Ctrl+Shift+S"));
    m_undoButton = buildButton(QStringLiteral(":/Icon/codeeditor_undo.svg"), QStringLiteral("撤销 Ctrl+Z"));
    m_redoButton = buildButton(QStringLiteral(":/Icon/codeeditor_redo.svg"), QStringLiteral("重做 Ctrl+Y"));
    m_cutButton = buildButton(QStringLiteral(":/Icon/codeeditor_cut.svg"), QStringLiteral("剪切 Ctrl+X"));
    m_copyButton = buildButton(QStringLiteral(":/Icon/codeeditor_copy.svg"), QStringLiteral("复制 Ctrl+C"));
    m_pasteButton = buildButton(QStringLiteral(":/Icon/codeeditor_paste.svg"), QStringLiteral("粘贴 Ctrl+V"));
    m_findButton = buildButton(QStringLiteral(":/Icon/codeeditor_find.svg"), QStringLiteral("查找 Ctrl+F"));
    m_replaceButton = buildButton(QStringLiteral(":/Icon/codeeditor_replace.svg"), QStringLiteral("替换 Ctrl+H"));
    m_gotoButton = buildButton(QStringLiteral(":/Icon/codeeditor_goto.svg"), QStringLiteral("跳转行 Ctrl+G"));
    m_wrapButton = buildButton(QStringLiteral(":/Icon/codeeditor_wrap.svg"), QStringLiteral("切换自动换行"));
    m_wrapButton->setCheckable(true);
    m_fileLabel = new QLabel(this);
    m_fileLabel->setObjectName(QStringLiteral("code_editor_file"));
    m_fileLabel->installEventFilter(this);
    m_fileLabel->setTextFormat(Qt::PlainText);
    m_fileLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    m_toolbarLayout->addWidget(m_fileLabel, 1);
    for (auto* button : {m_openButton, m_saveButton, m_saveAsButton, m_undoButton, m_redoButton, m_copyButton, m_findButton, m_replaceButton, m_wrapButton})
        m_toolbarLayout->addWidget(button);
    for (auto* button : {m_newButton, m_saveAsButton, m_cutButton, m_pasteButton, m_gotoButton}) button->hide();
    m_languageCombo = new QComboBox(m_toolbarWidget);
    m_languageCombo->setObjectName(QStringLiteral("code_editor_language"));
    m_languageCombo->addItems({QStringLiteral("自动"), QStringLiteral("纯文本"), QStringLiteral("JSON"),
        QStringLiteral("XML"), QStringLiteral("C/C++"), QStringLiteral("INI"), QStringLiteral("Shell"), QStringLiteral("C#")});
    bindUiToolTip(m_languageCombo, QStringLiteral("语法高亮语言；切换不会改写正文。"));
    m_languageCombo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_languageCombo->setMinimumContentsLength(5);
    m_toolbarLayout->addWidget(m_languageCombo);
    m_moreButton = new QToolButton(m_toolbarWidget);
    m_moreButton->setObjectName(QStringLiteral("code_editor_more"));
    m_moreButton->setText(QStringLiteral("⋯"));
    bindUiToolTip(m_moreButton, QStringLiteral("更多编辑操作"));
    KswordTheme::ApplyCompactIconButtonMetrics(m_moreButton);
    m_moreButton->setPopupMode(QToolButton::InstantPopup);
    auto* menu = new QMenu(m_moreButton);
    m_whitespaceAction = new QAction(QStringLiteral("显示空白字符"), menu);
    m_whitespaceAction->setCheckable(true);
    connect(m_whitespaceAction, &QAction::toggled, this, [this](bool visible) { m_editor->setWhitespaceVisible(visible); });
    connect(menu, &QMenu::aboutToShow, this, &CodeEditorWidget::populateMoreMenu);
    m_moreButton->setMenu(menu);
    m_toolbarLayout->addWidget(m_moreButton);
    ks::ui::NormalizeToolbarRow(m_toolbarLayout);
    m_rootLayout->addWidget(m_toolbarWidget);

    m_findPanel = new QWidget(this);
    m_findPanel->setObjectName(QStringLiteral("code_editor_find_panel"));
    m_findPanel->setMinimumWidth(0);
    m_findPanel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    auto* findRows = new QVBoxLayout(m_findPanel);
    findRows->setContentsMargins(8, 5, 8, 5);
    findRows->setSpacing(4);
    m_findLayout = new QHBoxLayout;
    m_findLayout->setSpacing(3);
    findRows->addLayout(m_findLayout);
    m_findEdit = new QLineEdit(m_findPanel);
    m_findEdit->setObjectName(QStringLiteral("code_editor_find"));
    m_findEdit->setPlaceholderText(QStringLiteral("查找"));
    ks::ui::StyleSearchField(m_findEdit);
    m_findEdit->setMinimumWidth(30);
    m_matchCaseButton = new QToolButton(m_findPanel);
    m_matchCaseButton->setObjectName(QStringLiteral("code_editor_match_case"));
    m_matchCaseButton->setText(QStringLiteral("Aa"));
    bindUiToolTip(m_matchCaseButton, QStringLiteral("区分大小写"));
    m_matchCaseButton->setCheckable(true);
    m_wholeWordButton = new QToolButton(m_findPanel);
    m_wholeWordButton->setObjectName(QStringLiteral("code_editor_whole_word"));
    m_wholeWordButton->setText(QStringLiteral("W"));
    bindUiToolTip(m_wholeWordButton, QStringLiteral("全词匹配"));
    m_wholeWordButton->setCheckable(true);
    m_findPrevButton = new QToolButton(m_findPanel);
    m_findPrevButton->setText(QStringLiteral("↑"));
    bindUiToolTip(m_findPrevButton, QStringLiteral("向上查找上一个匹配项"));
    m_findNextButton = new QToolButton(m_findPanel);
    m_findNextButton->setText(QStringLiteral("↓"));
    bindUiToolTip(m_findNextButton, QStringLiteral("向下查找下一个匹配项"));
    m_findCloseButton = new QToolButton(m_findPanel);
    m_findCloseButton->setText(QStringLiteral("×"));
    bindUiToolTip(m_findCloseButton, QStringLiteral("关闭查找替换栏"));
    m_findResultLabel = new QLabel(m_findPanel);
    m_findResultLabel->setObjectName(QStringLiteral("code_editor_find_result"));
    m_findResultLabel->setTextFormat(Qt::PlainText);
    m_findResultLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    m_findLayout->addWidget(m_findEdit, 1);
    for (auto* button : {m_matchCaseButton, m_wholeWordButton, m_findPrevButton, m_findNextButton, m_findCloseButton}) m_findLayout->addWidget(button);
    m_findLayout->addWidget(m_findResultLabel);
    ks::ui::NormalizeToolbarRow(m_findLayout);
    m_replaceRow = new QWidget(m_findPanel);
    auto* replaceLayout = new QHBoxLayout(m_replaceRow);
    replaceLayout->setContentsMargins(0, 0, 0, 0);
    replaceLayout->setSpacing(3);
    m_replaceEdit = new QLineEdit(m_replaceRow);
    m_replaceEdit->setObjectName(QStringLiteral("code_editor_replace"));
    m_replaceEdit->setPlaceholderText(QStringLiteral("替换为"));
    m_replaceEdit->setMinimumWidth(30);
    m_replaceOneButton = new QToolButton(m_replaceRow);
    m_replaceOneButton->setText(QStringLiteral("替换"));
    bindUiToolTip(m_replaceOneButton, QStringLiteral("替换当前这一处匹配，并跳到下一处"));
    m_replaceAllButton = new QToolButton(m_replaceRow);
    m_replaceAllButton->setObjectName(QStringLiteral("code_editor_replace_all"));
    m_replaceAllButton->setText(QStringLiteral("全部替换"));
    bindUiToolTip(m_replaceAllButton, QStringLiteral("一次性替换文中所有匹配项"));
    replaceLayout->addWidget(m_replaceEdit, 1);
    replaceLayout->addWidget(m_replaceOneButton);
    replaceLayout->addWidget(m_replaceAllButton);
    ks::ui::NormalizeToolbarRow(replaceLayout);
    findRows->addWidget(m_replaceRow);
    m_replaceRow->hide();
    m_findPanel->hide();
    m_rootLayout->addWidget(m_findPanel);
    m_gotoPanel = new QWidget(this);
    m_gotoLayout = new QHBoxLayout(m_gotoPanel);
    m_gotoLayout->setContentsMargins(8, 5, 8, 5);
    m_gotoLayout->setSpacing(4);
    m_gotoLineEdit = new QLineEdit(m_gotoPanel);
    m_gotoLineEdit->setObjectName(QStringLiteral("code_editor_goto_input"));
    m_gotoLineEdit->setPlaceholderText(QStringLiteral("行号(从1开始)"));
    m_gotoApplyButton = new QToolButton(m_gotoPanel);
    m_gotoApplyButton->setText(QStringLiteral("执行"));
    m_gotoCloseButton = new QToolButton(m_gotoPanel);
    m_gotoCloseButton->setText(QStringLiteral("×"));
    bindUiToolTip(m_gotoCloseButton, QStringLiteral("关闭跳转行栏"));
    m_gotoLabel = new QLabel(m_gotoPanel);
    m_gotoLayout->addWidget(m_gotoLabel);
    m_gotoLayout->addWidget(m_gotoLineEdit, 1);
    m_gotoLayout->addWidget(m_gotoApplyButton);
    m_gotoLayout->addWidget(m_gotoCloseButton);
    ks::ui::NormalizeToolbarRow(m_gotoLayout);
    m_gotoPanel->hide();
    m_rootLayout->addWidget(m_gotoPanel);
    m_editor = new CodeTextEdit(this);
    m_editor->setObjectName(QStringLiteral("code_editor_text"));
    m_editor->setLineWrapMode(QPlainTextEdit::WidgetWidth);
    setPlaceholderText(QStringLiteral("输入文本或打开文件，支持语法高亮、查找替换与行跳转。"));
    m_editor->setMinimumSize(0, 0);
    m_editor->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Ignored);
    m_rootLayout->addWidget(m_editor, 1);
    m_statusWidget = new QWidget(this);
    m_statusWidget->setObjectName(QStringLiteral("code_editor_footer"));
    m_statusWidget->setMinimumWidth(0);
    m_statusWidget->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    auto* statusLayout = new QHBoxLayout(m_statusWidget);
    statusLayout->setContentsMargins(10, 4, 10, 4);
    statusLayout->setSpacing(12);
    const auto label = [this](const QString& name) {
        auto* value = new QLabel(m_statusWidget);
        value->setObjectName(name);
        value->setTextFormat(Qt::PlainText);
        value->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
        return value;
    };
    m_positionLabel = label(QStringLiteral("code_editor_position"));
    m_documentLabel = label(QStringLiteral("code_editor_length"));
    m_modeLabel = label(QStringLiteral("code_editor_mode"));
    m_encodingLabel = label(QStringLiteral("code_editor_encoding"));
    m_statusLabel = label(QStringLiteral("code_editor_status"));
    m_statusLabel->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    for (auto* item : {m_positionLabel, m_documentLabel, m_modeLabel, m_encodingLabel}) statusLayout->addWidget(item);
    statusLayout->addWidget(m_statusLabel, 1);
    m_rootLayout->addWidget(m_statusWidget);
}

// 保留一个空的原菜单；仅首次展开才创建动作/语法子菜单。
// 空白显示动作仍提前存在，原视图状态保存/恢复不依赖菜单是否打开。
void CodeEditorWidget::populateMoreMenu()
{
    if (m_destroying || !m_moreButton || !m_toolActions.isEmpty()) return;
    auto* menu = m_moreButton->menu();
    if (!menu) return;
    for (auto* button : {m_newButton, m_openButton, m_saveButton, m_saveAsButton, m_undoButton, m_redoButton,
        m_cutButton, m_copyButton, m_pasteButton, m_findButton, m_replaceButton, m_gotoButton, m_wrapButton}) {
        auto* action = menu->addAction(button->toolTip());
        m_toolActions.append(qMakePair(QPointer<QAction>(action), QPointer<QToolButton>(button)));
        action->setCheckable(button->isCheckable());
        connect(action, &QAction::triggered, button, &QToolButton::click);
        const auto updateAction = [this, action, button]() {
            action->setText(button->toolTip());
            action->setIcon(button->icon());
            action->setEnabled(button->isEnabled());
            action->setChecked(button->isChecked());
            action->setVisible(!m_readOnlyMode || button == m_copyButton || button == m_findButton
                || button == m_gotoButton || button == m_wrapButton
                || (button == m_saveAsButton && m_readOnlyExportEnabled));
        };
        updateAction();
        connect(menu, &QMenu::aboutToShow, action, updateAction);
    }
    menu->addSeparator();
    m_syntaxMenu = menu->addMenu(ks::i18n::sourceText(QStringLiteral("语法高亮")));
    ks::i18n::LanguageManager::instance().setRuntimeTranslationManaged(m_syntaxMenu);
    auto* syntaxMenu = m_syntaxMenu;
    for (int index = 0; index < m_languageCombo->count(); ++index)
    {
        auto* action = syntaxMenu->addAction(m_languageCombo->itemText(index));
        m_syntaxActions.append(QPointer<QAction>(action));
        action->setCheckable(true);
        connect(action, &QAction::triggered, this, [this, index]() { m_languageCombo->setCurrentIndex(index); });
        connect(syntaxMenu, &QMenu::aboutToShow, action, [this, action, index]() {
            action->setText(m_languageCombo->itemText(index));
            action->setChecked(m_languageCombo->currentIndex() == index);
        });
    }
    m_formatAction = menu->addAction(ks::i18n::sourceText(QStringLiteral("格式化 JSON / XML")));
    m_formatAction->setEnabled(!m_readOnlyMode);
    m_formatAction->setVisible(!m_readOnlyMode);
    connect(menu, &QMenu::aboutToShow, m_formatAction, [this]() { m_formatAction->setVisible(!m_readOnlyMode); });
    connect(m_formatAction, &QAction::triggered, this, &CodeEditorWidget::formatDocument);
    menu->addAction(m_whitespaceAction);
}

void CodeEditorWidget::bindUiToolTip(QWidget* widget, const QString& source)
{
    m_uiToolTips.append(qMakePair(QPointer<QWidget>(widget), source));
    widget->setToolTip(ks::i18n::sourceText(source));
}

void CodeEditorWidget::refreshUiText()
{
    for (const auto& binding : m_uiToolTips)
        if (binding.first) binding.first->setToolTip(ks::i18n::sourceText(binding.second));
    const QStringList languages{QStringLiteral("自动"), QStringLiteral("纯文本"), QStringLiteral("JSON"),
        QStringLiteral("XML"), QStringLiteral("C/C++"), QStringLiteral("INI"), QStringLiteral("Shell"), QStringLiteral("C#")};
    for (int index = 0; index != languages.size(); ++index)
        m_languageCombo->setItemText(index, ks::i18n::sourceText(languages[index]));
    if (m_syntaxMenu) m_syntaxMenu->setTitle(ks::i18n::sourceText(QStringLiteral("语法高亮")));
    if (m_formatAction) m_formatAction->setText(ks::i18n::sourceText(QStringLiteral("格式化 JSON / XML")));
    m_whitespaceAction->setText(ks::i18n::sourceText(QStringLiteral("显示空白字符")));
    m_findEdit->setPlaceholderText(ks::i18n::sourceText(QStringLiteral("查找")));
    m_replaceEdit->setPlaceholderText(ks::i18n::sourceText(QStringLiteral("替换为")));
    m_gotoLineEdit->setPlaceholderText(ks::i18n::sourceText(QStringLiteral("行号(从1开始)")));
    m_replaceOneButton->setText(ks::i18n::sourceText(QStringLiteral("替换")));
    m_replaceAllButton->setText(ks::i18n::sourceText(QStringLiteral("全部替换")));
    m_gotoApplyButton->setText(ks::i18n::sourceText(QStringLiteral("执行")));
    m_gotoLabel->setText(ks::i18n::sourceText(QStringLiteral("跳转行:")));
    m_editor->setPlaceholderText(ks::i18n::sourceText(m_placeholderSource));
    if (!m_findEdit->text().isEmpty() && m_editor->document()->characterCount() > 2 * 1024 * 1024)
        m_findResultLabel->setText(ks::i18n::sourceText(QStringLiteral("按需查找")));
    // The save-as tooltip is a semantic export/save binding, including its
    // read-only eligibility; refresh it after the generic static tooltips.
    refreshReadOnlyUiState();
    for (const auto& binding : m_toolActions)
        if (binding.first && binding.second) binding.first->setText(binding.second->toolTip());
    for (qsizetype index = 0; index != m_syntaxActions.size(); ++index)
        if (m_syntaxActions[index]) m_syntaxActions[index]->setText(m_languageCombo->itemText(static_cast<int>(index)));
    refreshOperationStatus();
}

void CodeEditorWidget::setOperationStatus(const QString& sourceTemplate, const QStringList& arguments,
    const quint32 translatedArgumentMask, const QString& semanticKey)
{
    m_statusSourceTemplate = sourceTemplate;
    m_statusArguments = arguments;
    m_statusTranslatedArgumentMask = translatedArgumentMask;
    m_statusSemanticKey = semanticKey;
    refreshOperationStatus();
}

void CodeEditorWidget::refreshOperationStatus()
{
    QString rendered = m_statusSemanticKey.isEmpty() ? ks::i18n::sourceText(m_statusSourceTemplate)
        : ks::i18n::text(m_statusSemanticKey, m_statusSourceTemplate);
    QStringList arguments = m_statusArguments;
    for (qsizetype index = 0; index != arguments.size(); ++index)
    {
        const bool translate = index < 32 && (m_statusTranslatedArgumentMask & (1U << index)) != 0;
        if (translate) arguments[index] = ks::i18n::sourceText(arguments[index]);
    }
    // Substitute together so a raw path/query containing %1 or %2 is never
    // interpreted again as a placeholder for a later argument.
    switch (arguments.size())
    {
    case 0: break;
    case 1: rendered = rendered.arg(arguments[0]); break;
    case 2: rendered = rendered.arg(arguments[0], arguments[1]); break;
    case 3: rendered = rendered.arg(arguments[0], arguments[1], arguments[2]); break;
    default: Q_UNREACHABLE(); // All editor status producers declare at most three arguments.
    }
    m_statusLabel->setText(rendered);
}

void CodeEditorWidget::initializeConnections()
{
    connect(m_languageCombo, &QComboBox::currentIndexChanged, this, [this](int index) {
        m_editor->setSyntaxLanguage(static_cast<CodeTextEdit::SyntaxLanguage>(index));
    });
    connect(m_findEdit, &QLineEdit::textChanged, this, &CodeEditorWidget::updateFindHighlights);
    connect(m_matchCaseButton, &QToolButton::toggled, this, &CodeEditorWidget::updateFindHighlights);
    connect(m_wholeWordButton, &QToolButton::toggled, this, &CodeEditorWidget::updateFindHighlights);
    connect(m_editor, &QPlainTextEdit::modificationChanged, this, [this]() { updateStatusText(); });
    connect(m_newButton, &QToolButton::clicked, this, [this]()
        {
            if (m_readOnlyMode)
            {
                return;
            }

            const QPointer<CodeEditorWidget> self(this);
            m_editor->clear();
            if (!self) return;
            m_currentFilePath.clear();
            resetFileSessionMetadata();
            updateStatusText();
        });

    connect(m_openButton, &QToolButton::clicked, this, [this]()
        {
            openTextFile();
        });

    connect(m_saveButton, &QToolButton::clicked, this, [this]()
        {
            saveTextFile(false);
        });

    connect(m_saveAsButton, &QToolButton::clicked, this, [this]()
        {
            saveTextFile(true);
        });

    connect(m_undoButton, &QToolButton::clicked, m_editor, &QPlainTextEdit::undo);
    connect(m_redoButton, &QToolButton::clicked, m_editor, &QPlainTextEdit::redo);
    connect(m_cutButton, &QToolButton::clicked, m_editor, &QPlainTextEdit::cut);
    connect(m_copyButton, &QToolButton::clicked, this, [this]()
        {
            copyCurrentView();
        });
    connect(m_pasteButton, &QToolButton::clicked, m_editor, &QPlainTextEdit::paste);

    connect(m_findButton, &QToolButton::clicked, this, [this]()
        {
            openFindReplacePanel(false);
        });

    connect(m_replaceButton, &QToolButton::clicked, this, [this]()
        {
            openFindReplacePanel(true);
        });

    connect(m_gotoButton, &QToolButton::clicked, this, [this]()
        {
            openGotoPanel();
        });

    connect(m_wrapButton, &QToolButton::clicked, this, [this]()
        {

            const bool enableWrap = (m_editor->lineWrapMode() == QPlainTextEdit::NoWrap);
            m_editor->setLineWrapMode(enableWrap ? QPlainTextEdit::WidgetWidth : QPlainTextEdit::NoWrap);
            refreshActionButtonState();
        });

    connect(m_findPrevButton, &QToolButton::clicked, this, [this]()
        {
            findByDirection(false);
        });

    connect(m_findNextButton, &QToolButton::clicked, this, [this]()
        {
            findByDirection(true);
        });

    connect(m_replaceOneButton, &QToolButton::clicked, this, [this]()
        {
            replaceCurrentSelection();
        });

    connect(m_replaceAllButton, &QToolButton::clicked, this, [this]()
        {
            const int replacedCount = replaceAllMatches();
            setOperationStatus(QStringLiteral("替换完成：%1 处。"), {QString::number(replacedCount)});
        });

    connect(m_findCloseButton, &QToolButton::clicked, this, [this]()
        {
            m_findPanel->setVisible(false);
            m_editor->setExternalExtraSelections({});
        });

    connect(m_findEdit, &QLineEdit::returnPressed, this, [this]()
        {
            findByDirection(true);
        });

    connect(m_gotoApplyButton, &QToolButton::clicked, this, [this]()
        {
            jumpToInputLine();
        });

    connect(m_gotoCloseButton, &QToolButton::clicked, this, [this]()
        {
            m_gotoPanel->setVisible(false);
        });

    connect(m_gotoLineEdit, &QLineEdit::returnPressed, this, [this]()
        {
            jumpToInputLine();
        });

    connect(m_editor, &QPlainTextEdit::cursorPositionChanged, this, [this]()
        {
            updateStatusText();
        });

    connect(m_editor, &QPlainTextEdit::textChanged, this, [this]()
        {
            if (!m_settingRawText)
            {
                m_originalRawTextActive = false;
                m_originalRawText.clear();
            }
            updateStatusText();

            updateFindHighlights();
            // A consumer may close the owner. Notify after Qt's native document
            // update has returned, coalescing bursts into the latest contents.
            queueContentNotification();
        });

    connect(m_editor, &QPlainTextEdit::undoAvailable, this, [this](bool) { refreshActionButtonState(); });
    connect(m_editor, &QPlainTextEdit::redoAvailable, this, [this](bool) { refreshActionButtonState(); });
    connect(m_editor, &QPlainTextEdit::copyAvailable, this, [this](bool) { refreshActionButtonState(); });
    connect(QApplication::clipboard(), &QClipboard::dataChanged, this, [this]() { refreshActionButtonState(); });

    new QShortcut(QKeySequence::Find, this, [this]()
        {
            openFindReplacePanel(false);
        });

    new QShortcut(QKeySequence::Replace, this, [this]()
        {
            openFindReplacePanel(true);
        });

    new QShortcut(QKeySequence(QStringLiteral("Ctrl+G")), this, [this]()
        {
            openGotoPanel();
        });

    new QShortcut(QKeySequence::FindNext, this, [this]()
        {
            findByDirection(true);
        });

    new QShortcut(QKeySequence::FindPrevious, this, [this]()
        {
            findByDirection(false);
        });

    new QShortcut(QKeySequence::Save, this, [this]()
        {
            saveTextFile(false);
        });

    new QShortcut(QKeySequence::Open, this, [this]()
        {
            openTextFile();
        });

    new QShortcut(QKeySequence::New, this, [this]()
        {
            m_newButton->click();
        });

    new QShortcut(QKeySequence::SaveAs, this, [this]() { m_saveAsButton->click(); });
    new QShortcut(QKeySequence::Copy, this, [this]() { m_copyButton->click(); });
    // 每个 Dock 可能有多个编辑器；窗口级快捷键会冲突，必须限定到当前编辑器。
    ks::ui::InstallCommonShortcutCatalog();
    const auto definitions = ks::ui::ShortcutRegistry::instance().snapshot();
    for (QShortcut* shortcut : findChildren<QShortcut*>(QString(), Qt::FindDirectChildrenOnly))
    {
        shortcut->setContext(Qt::WidgetWithChildrenShortcut);
        for (const auto& command : definitions)
            if (command.context == QStringLiteral("editor") && command.defaults == shortcut->key())
            {
                ks::ui::ShortcutRegistry::instance().bindShortcut(command.id, command.title, command.context, shortcut);
                QToolButton* button = nullptr;
                if (command.id == QStringLiteral("editor.find")) button = m_findButton;
                else if (command.id == QStringLiteral("editor.replace")) button = m_replaceButton;
                else if (command.id == QStringLiteral("editor.goto")) button = m_gotoButton;
                else if (command.id == QStringLiteral("editor.new")) button = m_newButton;
                else if (command.id == QStringLiteral("editor.open")) button = m_openButton;
                else if (command.id == QStringLiteral("editor.save")) button = m_saveButton;
                else if (command.id == QStringLiteral("editor.save_as")) button = m_saveAsButton;
                else if (command.id == QStringLiteral("editor.copy")) button = m_copyButton;
                if (button) ks::ui::ShortcutRegistry::instance().setShortcutHint(command.id, button, command.title);
                break;
            }
    }
}

void CodeEditorWidget::applyThemeStyle()
{
    const QString toolStyle = buildToolButtonStyle();
    const QString inputStyle = buildInputStyle();

    const QList<QToolButton*> buttonList{
        m_newButton,m_openButton,m_saveButton,m_saveAsButton,m_undoButton,m_redoButton,m_cutButton,m_copyButton,m_pasteButton,
        m_findButton,m_replaceButton,m_gotoButton,m_wrapButton,m_findPrevButton,m_findNextButton,m_replaceOneButton,m_replaceAllButton,
        m_findCloseButton,m_gotoApplyButton,m_gotoCloseButton,m_matchCaseButton,m_wholeWordButton,m_moreButton
    };
    for (QToolButton* button : buttonList)
    {
        if (button != nullptr)
        {
            if (button->styleSheet() != toolStyle) button->setStyleSheet(toolStyle);
        }
    }

    for (QLineEdit* input : { m_findEdit, m_replaceEdit, m_gotoLineEdit })
    {
        if (input->styleSheet() != inputStyle) input->setStyleSheet(inputStyle);
    }
    m_toolbarWidget->setStyleSheet(QStringLiteral(
        "QWidget#code_editor_toolbar { background:palette(base); border-bottom:1px solid palette(mid); }"));
    m_statusWidget->setStyleSheet(QStringLiteral(
        "QWidget#code_editor_footer { background:palette(alternate-base); border-top:1px solid palette(mid); }"
        "QWidget#code_editor_footer QLabel { color:palette(text); }"));
    m_findPanel->setStyleSheet(QStringLiteral(
        "QWidget#code_editor_find_panel { background:palette(alternate-base); border-bottom:1px solid palette(mid); }"));
    // 本函数已由 changeEvent 零延迟合并刷新；查找条实际绘制 AlternateBase。
    // 只将该条自身 Base 同步到实际底色，替换行的透明子按钮继承它，toolbar 的 Base 原样保留。
    QPalette findPalette = m_findPanel->palette(); // 保留独立编辑器当前局部主题及其它颜色角色。
    for (const QPalette::ColorGroup group : { QPalette::Active, QPalette::Inactive, QPalette::Disabled })
    {
        findPalette.setColor(group, QPalette::Base, findPalette.color(group, QPalette::AlternateBase));
    }
    if (findPalette != m_findPanel->palette())
    {
        const QPointer<CodeEditorWidget> guardedEditor(this); // palette 事件可同步关闭宿主。
        m_findPanel->setPalette(findPalette);
        if (guardedEditor.isNull())
        {
            return;
        }
    }
    m_languageCombo->setStyleSheet(buildFloatingSwitchStyle());
    // 父/子样式全部安装后再读按钮背景，避免缓存上一阶段的对比色。
    for (QToolButton* button : buttonList)
    {
        if (button == nullptr)
        {
            continue;
        }
        button->ensurePolished();
        const QString iconPath = button->property("ksword_editor_icon_path").toString();
        if (!iconPath.isEmpty())
        {
            button->setProperty("ksword_editor_glyph_down", button->isDown());
            button->setIcon(buildToolbarSvgIcon(iconPath, button));
        }
    }
    updateFindHighlights();
}

void CodeEditorWidget::refreshReadOnlyUiState()
{
    if (m_editor != nullptr)
    {
        m_editor->setReadOnly(m_readOnlyMode);
    }

    // 编辑类按钮在只读模式下禁用；明确允许的完整导出复用另存为按钮。
    const bool readOnlyExport = m_readOnlyMode && m_readOnlyExportEnabled; // readOnlyExport：只读资料的导出资格。
    if (m_newButton != nullptr) m_newButton->setEnabled(!m_readOnlyMode);
    if (m_openButton != nullptr) m_openButton->setEnabled(!m_readOnlyMode);
    if (m_saveButton != nullptr) m_saveButton->setEnabled(!m_readOnlyMode);
    if (m_saveAsButton != nullptr)
    {
        m_saveAsButton->setEnabled(!m_readOnlyMode || readOnlyExport);
        ks::i18n::LanguageManager::instance().bindToolTip(m_saveAsButton,
            readOnlyExport ? QStringLiteral("ui.code_editor.export.tip") : QStringLiteral("ui.code_editor.save_as.tip"),
            readOnlyExport ? QStringLiteral("导出完整文本（UTF-8） Ctrl+Shift+S") : QStringLiteral("另存为 Ctrl+Shift+S"));
    }
    if (m_replaceButton != nullptr) m_replaceButton->setEnabled(!m_readOnlyMode);
    if (m_replaceOneButton != nullptr) m_replaceOneButton->setEnabled(!m_readOnlyMode);
    if (m_replaceAllButton != nullptr) m_replaceAllButton->setEnabled(!m_readOnlyMode);

    // 只读模式下隐藏替换输入，保留查找与跳转能力。
    if (m_readOnlyMode)
    {
        m_replaceEdit->setVisible(false);
        m_replaceOneButton->setVisible(false);
        m_replaceAllButton->setVisible(false);
    }

    // 只读页仍保留查找、选区复制和换行控制。

    updateToolbarLayout();
    if (m_formatAction) m_formatAction->setEnabled(!m_readOnlyMode);
    refreshActionButtonState();
}

void CodeEditorWidget::refreshActionButtonState()
{
    if (m_destroying || m_editor == nullptr) return;
    const bool editable = !m_readOnlyMode;
    const bool selected = m_editor->textCursor().hasSelection();
    m_undoButton->setEnabled(editable && m_editor->document()->isUndoAvailable());
    m_redoButton->setEnabled(editable && m_editor->document()->isRedoAvailable());
    m_cutButton->setEnabled(editable && selected);
    m_copyButton->setEnabled(selected);
    const QMimeData* clipboardData = QApplication::clipboard()->mimeData();
    m_pasteButton->setEnabled(editable && clipboardData != nullptr && clipboardData->hasText());
    m_wrapButton->setChecked(m_editor->lineWrapMode() != QPlainTextEdit::NoWrap);
}

void CodeEditorWidget::copyCurrentView()
{
    QApplication::clipboard()->setText(copyTextForCurrentView());
}

QString CodeEditorWidget::copyTextForCurrentView() const
{
    const QTextCursor cursor = m_editor->textCursor();
    if (!cursor.hasSelection()) return QString();
    if (m_originalRawTextActive)
    {
        // Qt counts CRLF as one document separator. Map positions to the untouched source.
        const auto sourcePosition = [this](const int documentPosition)
        {
            qsizetype source = 0;
            int document = 0;
            while (source < m_originalRawText.size() && document < documentPosition)
            {
                if (m_originalRawText.at(source) == QLatin1Char('\r') && source + 1 < m_originalRawText.size()
                    && m_originalRawText.at(source + 1) == QLatin1Char('\n')) ++source;
                ++source;
                ++document;
            }
            return source;
        };
        const qsizetype first = sourcePosition(cursor.selectionStart());
        return m_originalRawText.mid(first, sourcePosition(cursor.selectionEnd()) - first);
    }
    const QString selected = cursor.selectedText().replace(QChar::ParagraphSeparator, QLatin1Char('\n'));
    return m_fileSessionAvailable
        ? code_editor_file_session::normalizeLineEndingForSaving(selected, m_fileLineEnding) : selected;
}

bool CodeEditorWidget::eventFilter(QObject* watchedObject, QEvent* eventObject)
{
    const QPointer<CodeEditorWidget> self(this); // 新的属性刷新步骤可能同步关闭宿主。
    // 释放/失焦取消按下后即使按钮隐藏也补刷，不能只等可见控件的 Paint。
    if (!m_destroying && eventObject != nullptr
        && (eventObject->type() == QEvent::PaletteChange || eventObject->type() == QEvent::StyleChange
            || eventObject->type() == QEvent::MouseButtonRelease
            || eventObject->type() == QEvent::FocusIn || eventObject->type() == QEvent::FocusOut))
    {
        if (auto* button = qobject_cast<QToolButton*>(watchedObject))
        {
            if (!button->property("ksword_editor_icon_path").toString().isEmpty())
            {
                queueToolbarGlyphRefresh(button);
                if (self.isNull())
                {
                    return true;
                }
            }
        }
        else if (watchedObject == m_toolbarWidget
            && (eventObject->type() == QEvent::PaletteChange || eventObject->type() == QEvent::StyleChange))
        {
            // 透明按钮读取父级真实 Base/Highlight；父调色板变化仍补刷资源，几何保持原样。
            for (QToolButton* toolbarButton : m_toolbarWidget->findChildren<QToolButton*>(QString(), Qt::FindDirectChildrenOnly))
            {
                if (!toolbarButton->property("ksword_editor_icon_path").toString().isEmpty())
                {
                    queueToolbarGlyphRefresh(toolbarButton);
                    if (self.isNull())
                    {
                        return true;
                    }
                }
            }
        }
    }
    // setDown(false)、键盘聚焦等路径未必发 released；绘制前同步实际 down/focus 状态。
    if (!m_destroying && eventObject != nullptr && eventObject->type() == QEvent::Paint)
    {
        if (auto* button = qobject_cast<QToolButton*>(watchedObject))
        {
            const QString path = button->property("ksword_editor_icon_path").toString();
            if (!path.isEmpty()
                && (button->property("ksword_editor_glyph_down").toBool() != button->isDown()
                    || button->property("ksword_editor_glyph_focus").toBool() != button->hasFocus()))
            {
                button->setProperty("ksword_editor_glyph_down", button->isDown());
                button->setProperty("ksword_editor_glyph_focus", button->hasFocus());
                button->setIcon(buildToolbarSvgIcon(path, button));
            }
        }
    }
    if (!m_destroying &&
        (watchedObject == m_editor || watchedObject == m_toolbarWidget || watchedObject == m_fileLabel) &&
        eventObject != nullptr &&
        (eventObject->type() == QEvent::Resize || eventObject->type() == QEvent::Show))
    {
        updateToolbarLayout();
    }
    return QWidget::eventFilter(watchedObject, eventObject);
}

void CodeEditorWidget::updateToolbarLayout()
{
    if (m_destroying || !m_toolbarWidget || !m_editor || !m_fileLabel
        || !m_documentLabel || !m_encodingLabel || !m_replaceRow || !m_languageCombo) return;
    const int width = m_toolbarWidget->width();
    const bool compact = width < 620;
    const bool tiny = width < 420;
    for (auto* button : {m_openButton, m_saveButton, m_undoButton, m_redoButton})
        button->setVisible(!m_readOnlyMode && !compact);
    // 只读导出宽窗直接显示，窄窗由原“更多”菜单保留入口；编辑模式沿用隐藏的另存为。
    m_saveAsButton->setVisible(m_readOnlyMode && m_readOnlyExportEnabled && !compact);
    m_replaceButton->setVisible(!m_readOnlyMode && !tiny);
    m_languageCombo->setVisible(!tiny);
    m_documentLabel->setVisible(!tiny);
    m_encodingLabel->setVisible(!compact);
    m_replaceRow->setVisible(m_replaceEnabled && !m_readOnlyMode);
    const QString title = m_currentFilePath.isEmpty()
        ? ks::i18n::sourceText(m_readOnlyMode ? QStringLiteral("文本查看") : QStringLiteral("未命名"))
        : QFileInfo(m_currentFilePath).fileName();
    const QString dirtyTitle = title + (m_editor->document()->isModified() && !m_readOnlyMode ? QStringLiteral(" *") : QString());
    m_fileLabel->setText(m_fileLabel->fontMetrics().elidedText(dirtyTitle, Qt::ElideMiddle, std::max(0, m_fileLabel->width())));
    m_fileLabel->setToolTip(m_currentFilePath.isEmpty() ? title : m_currentFilePath);
}

void CodeEditorWidget::formatDocument()
{
    if (m_readOnlyMode) return;
    const QString before = m_editor->toPlainText();
    const QString formatted = applyStructuredAutoFormatIfNeeded(before);
    if (before == formatted) return;
    QTextCursor cursor(m_editor->document());
    cursor.select(QTextCursor::Document);
    if (!m_editor->acceptsTextReplacement(cursor, formatted))
    {
        return; // 格式化可能增加空格；先确认完整结果可以容纳，再建立一次撤销事务。
    }
    cursor.beginEditBlock();
    cursor.insertText(formatted);
    cursor.endEditBlock();
}

void CodeEditorWidget::openFindReplacePanel(const bool replaceEnabled)
{

    const bool effectiveReplaceEnabled = replaceEnabled && !m_readOnlyMode;
    m_replaceEnabled = effectiveReplaceEnabled;
    m_findPanel->setVisible(true);
    m_gotoPanel->setVisible(false);
    m_replaceRow->setVisible(effectiveReplaceEnabled);
    m_replaceEdit->setVisible(effectiveReplaceEnabled);
    m_replaceOneButton->setVisible(effectiveReplaceEnabled);
    m_replaceAllButton->setVisible(effectiveReplaceEnabled);
    m_findEdit->setFocus(Qt::ShortcutFocusReason);
    m_findEdit->selectAll();
    updateFindHighlights();
}

void CodeEditorWidget::openGotoPanel()
{

    m_findPanel->setVisible(false);
    m_gotoPanel->setVisible(true);
    m_gotoLineEdit->setFocus(Qt::ShortcutFocusReason);
    m_gotoLineEdit->selectAll();
}

void CodeEditorWidget::closeInlinePanels()
{
    m_findPanel->setVisible(false);
    m_gotoPanel->setVisible(false);
    m_editor->setExternalExtraSelections({});
}

void CodeEditorWidget::updateFindHighlights()
{
    if (m_destroying || !m_editor || !m_findResultLabel) return;
    QList<QTextEdit::ExtraSelection> selections;
    const QString key = m_findEdit->text();
    const bool bounded = m_editor->document()->characterCount() <= 2 * 1024 * 1024;
    if (!key.isEmpty() && m_findPanel->isVisible() && bounded)
    {
        QTextDocument::FindFlags flags;
        if (m_matchCaseButton->isChecked()) flags |= QTextDocument::FindCaseSensitively;
        if (m_wholeWordButton->isChecked()) flags |= QTextDocument::FindWholeWords;
        QTextCursor cursor(m_editor->document());
        for (int count = 0; count < 500; ++count)
        {
            cursor = m_editor->document()->find(key, cursor, flags);
            if (cursor.isNull()) break;
            QTextEdit::ExtraSelection selection;
            selection.cursor = cursor;
            const QColor background = KswordTheme::BlendColors(m_editor->palette().color(QPalette::Base),
                m_editor->palette().color(QPalette::Highlight), 28);
            selection.format.setBackground(background);
            selection.format.setForeground(KswordTheme::EnsureTextContrast(
                m_editor->palette().color(QPalette::Text), background));
            selections.push_back(selection);
        }
    }
    m_editor->setExternalExtraSelections(selections);
    m_findResultLabel->setText(key.isEmpty() ? QString()
        : !bounded ? ks::i18n::sourceText(QStringLiteral("按需查找"))
        : selections.size() >= 500 ? QStringLiteral("500+") : QString::number(selections.size()));
}

void CodeEditorWidget::updateStatusText()
{
    if (m_destroying || !m_editor || !m_statusLabel) return;
    const QTextCursor cursor = m_editor->textCursor();
    m_positionLabel->setText(ks::i18n::sourceText(QStringLiteral("行 %1  |  列 %2"))
        .arg(cursor.blockNumber() + 1).arg(cursor.positionInBlock() + 1));
    const int chars = std::max(0, m_editor->document()->characterCount() - 1);
    m_documentLabel->setText(cursor.hasSelection()
        ? ks::i18n::sourceText(QStringLiteral("选中 %1 / %2 字符")).arg(cursor.selectionEnd() - cursor.selectionStart()).arg(chars)
        : ks::i18n::sourceText(QStringLiteral("%1 字符")).arg(chars));
    m_modeLabel->setText(ks::i18n::sourceText(m_readOnlyMode ? QStringLiteral("只读") : QStringLiteral("可编辑")));
    m_encodingLabel->setText(m_fileSessionAvailable
        ? ks::i18n::sourceText(currentEncodingDisplayText()) + QStringLiteral(" · ") + (m_fileLineEnding == QStringLiteral("\r\n") ? QStringLiteral("CRLF")
            : m_fileLineEnding == QStringLiteral("\r") ? QStringLiteral("CR") : QStringLiteral("LF"))
        : QStringLiteral("Unicode"));
    updateToolbarLayout();
}

bool CodeEditorWidget::findByDirection(const bool forward)
{

    const QString keyText = m_findEdit->text();
    if (keyText.isEmpty())
    {
        setOperationStatus(QStringLiteral("查找失败：请输入查找内容。"));
        return false;
    }

    QTextDocument::FindFlags flags;
    if (!forward) flags |= QTextDocument::FindBackward;
    if (m_matchCaseButton->isChecked()) flags |= QTextDocument::FindCaseSensitively;
    if (m_wholeWordButton->isChecked()) flags |= QTextDocument::FindWholeWords;

    bool found = m_editor->find(keyText, flags);
    if (!found)
    {
        QTextCursor cursor = m_editor->textCursor();
        cursor.movePosition(forward ? QTextCursor::Start : QTextCursor::End);
        m_editor->setTextCursor(cursor);
        found = m_editor->find(keyText, flags);
    }

    setOperationStatus(found ? QStringLiteral("查找成功：%1") : QStringLiteral("查找结束：未找到 %1"), {keyText});
    return found;
}

void CodeEditorWidget::replaceCurrentSelection()
{
    if (m_readOnlyMode)
    {
        return;
    }

    const QString findText = m_findEdit->text();
    if (findText.isEmpty())
    {
        setOperationStatus(QStringLiteral("替换失败：查找文本为空。"));
        return;
    }

    QTextCursor cursor = m_editor->textCursor();
    QTextDocument::FindFlags flags;
    if (m_matchCaseButton->isChecked()) flags |= QTextDocument::FindCaseSensitively;
    if (m_wholeWordButton->isChecked()) flags |= QTextDocument::FindWholeWords;
    QTextCursor query(m_editor->document());
    query.setPosition(cursor.selectionStart());
    const QTextCursor verified = m_editor->document()->find(findText, query, flags);
    if (!cursor.hasSelection() || verified.isNull() || verified.selectionStart() != cursor.selectionStart()
        || verified.selectionEnd() != cursor.selectionEnd())
    {
        if (!findByDirection(true))
        {
            return;
        }
        cursor = m_editor->textCursor();
    }

    if (!m_editor->acceptsTextReplacement(cursor, m_replaceEdit->text()))
    {
        return; // 不移动当前选区、不破坏原来的撤销记录。
    }
    cursor.insertText(m_replaceEdit->text());
    m_editor->setTextCursor(cursor);
    setOperationStatus(QStringLiteral("已替换当前命中。"));
    findByDirection(true);
}

int CodeEditorWidget::replaceAllMatches()
{
    if (m_readOnlyMode)
    {
        return 0;
    }

    const QString findText = m_findEdit->text();
    if (findText.isEmpty())
    {
        return 0;
    }

    const QString replaceText = m_replaceEdit->text();
    QTextDocument::FindFlags flags; // 预计算与实际替换使用同一查找选项。
    if (m_matchCaseButton->isChecked()) flags |= QTextDocument::FindCaseSensitively;
    if (m_wholeWordButton->isChecked()) flags |= QTextDocument::FindWholeWords;
    if (m_editor->maximumEditableTextBytes())
    {
        QTextCursor probe(m_editor->document()); // 只读遍历命中；拒绝不能留下前半部分已替换的文档。
        qsizetype removedBytes = 0; // 全部命中合计移除的规范化字节数。
        qsizetype matches = 0; // 原文不重叠命中数量，替换文本不再次加入查找。
        while (!(probe = m_editor->document()->find(findText, probe, flags)).isNull())
        {
            removedBytes += CodeTextEdit::editableTextBytes(probe.selectedText(), std::numeric_limits<qsizetype>::max() - 1);
            ++matches;
        }
        const auto replacementBytes = CodeTextEdit::editableTextBytes(replaceText, std::numeric_limits<qsizetype>::max() - 1);
        if (!matches)
        {
            return 0;
        }
        if (matches && replacementBytes > std::numeric_limits<qsizetype>::max() / matches)
        {
            m_editor->reportTextLimit();
            return 0;
        }
        if (!m_editor->acceptsTextGrowth(removedBytes, matches * replacementBytes))
        {
            return 0;
        }
    }
    QTextCursor backupCursor = m_editor->textCursor();
    QTextCursor headCursor = m_editor->textCursor();
    headCursor.movePosition(QTextCursor::Start);
    m_editor->setTextCursor(headCursor);

    int hitCount = 0;
    headCursor.beginEditBlock();
    while (m_editor->find(findText, flags))
    {
        QTextCursor hitCursor = m_editor->textCursor();
        hitCursor.insertText(replaceText);
        ++hitCount;
    }
    headCursor.endEditBlock();

    m_editor->setTextCursor(backupCursor);
    return hitCount;
}

void CodeEditorWidget::jumpToInputLine()
{
    bool parseOk = false;
    const int lineNumber = m_gotoLineEdit->text().trimmed().toInt(&parseOk, 10);
    if (!parseOk)
    {
        setOperationStatus(QStringLiteral("跳转失败：行号格式无效。"));
        return;
    }

    if (!m_editor->gotoLine(lineNumber))
    {
        setOperationStatus(QStringLiteral("跳转失败：行号越界。"));
        return;
    }

    m_gotoPanel->setVisible(false);
    setOperationStatus(QStringLiteral("已跳转到第 %1 行。"), {QString::number(lineNumber)});
}

// openTextFile：
// - 作用：工具栏“打开”与 Ctrl+O 入口；选择文件后载入编辑器。
// - 处理：小于 2 MiB 的文件沿用原同步流程；更大的文件在后台分块读取与解码，
//   再分段载入编辑器，底部状态栏显示阶段、百分比与用时，并可取消。
// - 取消或失败：读取阶段不改动正文。分段载入被打断时换回旧文档，恢复撤销、重做、文件会话和选区。
// - 传入/传出：无；结果写入状态栏与文件会话元数据。
void CodeEditorWidget::openTextFile()
{
    if (m_readOnlyMode)
    {
        return;
    }
    // 后台打开尚未结束时不接受新的打开请求，避免两份文件交错载入。
    const auto backgroundOpenBusy = [this]()
    {
        return (m_initialFileRead && m_initialFileRead->isBusy())
            || (m_initialFileTransfer && m_initialFileTransfer->isBusy());
    };
    if (backgroundOpenBusy())
    {
        return;
    }

    const QPointer<CodeEditorWidget> self(this);
    const QString filePath = QFileDialog::getOpenFileName(
        this,
        ks::i18n::sourceText(QStringLiteral("打开文本")),
        QString(),
        QStringLiteral("Text Files (*.txt *.log *.ini *.json *.xml *.cpp *.h *.py);;All Files (*.*)"));

    if (!self || m_readOnlyMode || filePath.trimmed().isEmpty() || backgroundOpenBusy())
    {
        return;
    }

    // 小文件（或无法读取大小的路径）保持原同步流程，结果与原来逐项相同。
    const QString normalizedPath = filePath.trimmed();
    const QFileInfo fileInfo(normalizedPath);
    if (!fileInfo.isFile() || fileInfo.size() < kAsyncOpenThresholdBytes || m_statusWidget == nullptr)
    {
        openLocalFile(filePath);
        return;
    }

    // ---------------- 大文件后台打开 ----------------
    if (!m_initialFileRead) m_initialFileRead = new ks::ui::AsyncOperation(this);
    if (!m_initialFileTransfer) m_initialFileTransfer = new ks::ui::BudgetedPlainTextTransfer(m_editor);

    // 进度行放在底部状态栏的状态文字之前（首次使用时创建），读取阶段按百分比显示。
    auto* const statusLayout = qobject_cast<QBoxLayout*>(m_statusWidget->layout());
    ks::ui::InlineProgressStrip* const strip = ks::ui::EnsureProgressStripSlot(m_statusWidget, statusLayout,
        statusLayout != nullptr ? statusLayout->indexOf(m_statusLabel) : -1, kEditorOpenProgressSlot);
    const QPointer<ks::ui::InlineProgressStrip> stripGuard(strip);

    // 打开期间锁住工具栏、查找/跳转栏与正文，只保留状态栏（含取消按钮）可用；保存入口另有拦截。
    const auto setInteractionEnabled = [self](const bool enabled)
    {
        if (!self) return;
        const QList<QWidget*> widgets{self->m_toolbarWidget, self->m_findPanel, self->m_gotoPanel, self->m_editor};
        for (QWidget* const widget : widgets)
        {
            if (widget != nullptr) widget->setEnabled(enabled);
        }
    };

    // 本次打开的共享状态：是否已收尾、是否由用户取消、载入阶段的进度计时器。
    const auto settled = std::make_shared<bool>(false);
    const auto canceled = std::make_shared<bool>(false);
    const auto pollTimer = std::make_shared<QPointer<QTimer>>();

    // settle：本次打开的唯一收尾入口；收起进度行、恢复交互，失败或取消时写状态文字。
    const auto settle = [self, settled, stripGuard, pollTimer, setInteractionEnabled](const QString& statusSource)
    {
        if (*settled || !self || self->m_destroying) return;
        *settled = true;
        if (!pollTimer->isNull())
        {
            (*pollTimer)->stop();
            (*pollTimer)->deleteLater();
        }
        if (stripGuard) stripGuard->finish();
        setInteractionEnabled(true);
        if (self && !statusSource.isEmpty()) self->setOperationStatus(statusSource);
    };

    // 取消：读取阶段取消后台请求（由状态回调收尾）；载入阶段停止分段载入（由完成回调收尾）。
    if (strip != nullptr)
    {
        // 字节与字符数很大，右侧数值按百分比显示更易读。
        strip->setValueFormat(ks::ui::InlineProgressStrip::ValueFormat::Percent);
        strip->setCancelHandler([self, canceled]()
        {
            if (!self) return;
            *canceled = true;
            if (self->m_initialFileRead && self->m_initialFileRead->isBusy()) self->m_initialFileRead->cancel();
            if (self->m_initialFileTransfer && self->m_initialFileTransfer->isBusy()) self->m_initialFileTransfer->cancel(true);
        });
        strip->start(QStringLiteral("正在读取文件"), 0);
    }
    setInteractionEnabled(false);
    if (!self) return;

    // 后台进度回调与状态回调：状态回调兜住取消和回执丢失，保证一定收尾。
    m_initialFileRead->setProgressCallback([stripGuard](const ks::ui::AsyncProgress& progress)
    {
        if (stripGuard) stripGuard->setProgress(progress);
    });
    m_initialFileRead->setStateChangedCallback([self, settle, canceled]()
    {
        if (!self || self->m_destroying) return;
        if (self->m_initialFileRead->isBusy() || self->m_initialFileTransfer->isBusy()) return;
        settle(*canceled ? QStringLiteral("打开已取消。") : QStringLiteral("打开失败：无法读取文件。"));
    });

    struct OpenedFile { bool read = false; FileDecodeResult decoded; };
    try
    {
        m_initialFileRead->submit<QString, OpenedFile>(normalizedPath,
            [](const QString& path, const ks::ui::AsyncOperationToken& token)
            {
                // 第一阶段：分块读取并报告字节进度。
                OpenedFile result;
                QByteArray bytes;
                if (!readFileBytesWithProgress(path, token, bytes)) return result;
                result.read = true;
                // 第二阶段：解码沿用原有编码、BOM 与换行规则；总量未知，按阶段比例显示。
                token.reportProgress(0, 0, QStringLiteral("正在解码文本"), 1, kOpenStageCount);
                result.decoded = decodeTextFileBytesAuto(bytes);
                return result;
            },
            [self, normalizedPath, settle, stripGuard, pollTimer, canceled](const OpenedFile& result, std::uint64_t)
            {
                if (!self || self->m_destroying) return true;
                if (!result.read) { settle(QStringLiteral("打开失败：无法读取文件。")); return true; }
                if (!result.decoded.success) { settle(QStringLiteral("打开失败：解码失败。")); return true; }
                const FileDecodeResult decoded = result.decoded;

                // commitSession：载入成功后写入与同步流程相同的文件会话元数据和状态文字。
                const auto commitSession = [self, normalizedPath, decoded]()
                {
                    if (!self) return;
                    self->m_currentFilePath = normalizedPath;
                    self->m_fileEncoding = decoded.encoding;
                    self->m_fileHasBom = decoded.hasBom;
                    self->m_fileLineEnding = decoded.lineEndingText;
                    self->m_fileSessionAvailable = true;
                    self->m_editor->document()->setModified(false);
                    self->updateStatusText();
                    if (!self) return;
                    self->setOperationStatus(QStringLiteral("打开成功：%1（%2%3）"),
                        {normalizedPath, self->currentEncodingDisplayText(), QString()}, 1U << 1);
                };

                // 有行数上限的编辑器不能分段载入：沿用原同步写入。
                if (self->m_editor->maximumBlockCount() != 0)
                {
                    self->m_editor->setPlainText(decoded.text);
                    if (!self) return true;
                    commitSession();
                    settle(QString());
                    return true;
                }

                // 第三阶段：保留旧文档，在空白文档中分段载入。取消时可换回原来的编辑历史。
                const auto restoreState = self->captureDocumentBeforeOpen();
                if (!restoreState)
                {
                    settle(QStringLiteral("打开失败：无法读取文件。"));
                    return true;
                }
                self->m_editor->exchangeLoadDocument(restoreState->inactive);
                if (!self) return true;
                self->m_originalRawTextActive = false;
                self->m_originalRawText.clear();
                const qint64 totalCharacters = static_cast<qint64>(decoded.text.size());
                if (stripGuard)
                {
                    ks::ui::AsyncProgress loading;
                    loading.total = totalCharacters;
                    loading.stageSource = QStringLiteral("正在载入编辑器");
                    loading.stageIndex = 2;
                    loading.stageCount = kOpenStageCount;
                    stripGuard->setProgress(loading);
                }
                auto* const timer = new QTimer(self.data());
                timer->setInterval(kOpenProgressPollMs);
                *pollTimer = timer;
                QObject::connect(timer, &QTimer::timeout, self.data(), [self, stripGuard, totalCharacters]()
                {
                    if (!self || !stripGuard) return;
                    const qint64 loaded = std::max(0, self->m_editor->document()->characterCount() - 1);
                    stripGuard->setProgress(std::min(loaded, totalCharacters), totalCharacters);
                });
                timer->start();

                const bool accepted = self->m_initialFileTransfer->load(decoded.text,
                    [self, settle, canceled, commitSession, restoreState](bool success, QStringList)
                    {
                        if (!self || self->m_destroying) return;
                        // 载入阶段到此结束：程序写入入口不再需要先停止本次打开。
                        self->m_largeFileOpenLoading = false;
                        if (success)
                        {
                            commitSession();
                            if (!self) return;
                            settle(QString());
                            // 分段载入期间内容通知被暂停，完成后补发一次（与原同步流程的通知一致）。
                            if (self && self->isSignalConnected(QMetaMethod::fromSignal(&CodeEditorWidget::contentChanged)))
                            {
                                emit self->contentChanged(self->text());
                            }
                            return;
                        }

                        self->restoreDocumentBeforeOpen(*restoreState);
                        if (!self) return;
                        settle(*canceled
                            ? QStringLiteral("打开已取消，已恢复原内容。")
                            : QStringLiteral("打开失败：载入中断，已恢复原内容。"));
                    });
                if (!self) return true;
                if (accepted)
                {
                    // 分段载入已开始：程序写入入口需要先停止本次打开并恢复旧文档。
                    self->m_largeFileOpenLoading = true;
                }
                else
                {
                    // 分段载入未被接受（文档状态不符）：改用原同步写入。
                    self->m_editor->setPlainText(decoded.text);
                    if (!self) return true;
                    commitSession();
                    settle(QString());
                }
                return true;
            },
            [settle](std::exception_ptr) { settle(QStringLiteral("打开失败：无法读取文件。")); });
    }
    catch (...)
    {
        settle(QStringLiteral("打开失败：无法读取文件。"));
    }
}

bool CodeEditorWidget::openInitialLocalFileAsync(const QString& filePath, std::function<void(bool)> completed)
{
    if (m_destroying || !m_editor || m_editor->document()->characterCount() != 1
        || m_editor->document()->isModified() || filePath.trimmed().isEmpty()
        || (m_initialFileRead && m_initialFileRead->isBusy())
        || (m_initialFileTransfer && m_initialFileTransfer->isBusy())) return false;
    if (!m_initialFileRead) m_initialFileRead = new ks::ui::AsyncOperation(this);
    if (!m_initialFileTransfer) m_initialFileTransfer = new ks::ui::BudgetedPlainTextTransfer(m_editor);
    const QPointer<CodeEditorWidget> self(this);
    const auto settled = std::make_shared<bool>(false); // UI-only completion, including dropped read receipt.
    const auto finish = [self, settled, completed = std::move(completed)](bool success)
    {
        if (*settled || !self || self->m_destroying) return;
        *settled = true;
        self->m_settingRawText = false;
        self->setEnabled(true);
        if (!self) return;
        if (!success) self->setOperationStatus(QStringLiteral("打开失败：无法读取文件。"));
        if (self && completed) completed(success);
    };
    setEnabled(false); // No save/open/replace can accept a partial initial document.
    if (!self) return false;
    m_initialFileRead->setStateChangedCallback([self, finish]()
    {
        if (self && !self->m_initialFileRead->isBusy()
            && !self->m_initialFileTransfer->isBusy()) finish(false);
    });
    struct Prepared { bool read = false; bool tooLarge = false; FileDecodeResult decoded; };
    const qint64 maximumFileBytes = m_editor->maximumEditableTextBytes()
        ? m_editor->maximumEditableTextBytes() * 4 + 4 : 0; // UTF-32及BOM也能容纳；普通文件编辑仍沿既有不限读入。
    try
    {
        m_initialFileRead->submit<QString, Prepared>(filePath.trimmed(),
            [maximumFileBytes](const QString& path, const ks::ui::AsyncOperationToken& token)
            {
                Prepared result;
                QFile file(path);
                if (token.isCanceled() || !file.open(QIODevice::ReadOnly)) return result;
                const auto bytes = maximumFileBytes ? file.read(maximumFileBytes + 1) : file.readAll();
                if (file.error() != QFileDevice::NoError || token.isCanceled()) return result;
                if (maximumFileBytes && bytes.size() > maximumFileBytes)
                {
                    result.tooLarge = true;
                    return result;
                }
                result.read = true;
                result.decoded = decodeTextFileBytesAuto(bytes); // Existing codec/BOM/newline policy.
                return result;
            },
            [self, path = filePath.trimmed(), finish](const Prepared& result, std::uint64_t)
            {
                if (!self) return true;
                if (result.tooLarge || (result.read && result.decoded.success && !self->m_editor->acceptsLoadedText(result.decoded.text)))
                {
                    self->m_editor->reportTextLimit(); // 排队提示在finish的通用读失败状态之后更新。
                    finish(false);
                    return true;
                }
                if (!result.read || !result.decoded.success) { finish(false); return true; }
                const auto decoded = result.decoded;
                self->m_settingRawText = true;
                const bool accepted = self->m_initialFileTransfer->load(decoded.text,
                    [self, path, decoded, finish](bool success, QStringList)
                    {
                        if (!self) return;
                        if (success)
                        {
                            self->m_currentFilePath = path;
                            self->m_fileEncoding = decoded.encoding;
                            self->m_fileHasBom = decoded.hasBom;
                            self->m_fileLineEnding = decoded.lineEndingText;
                            self->m_fileSessionAvailable = true;
                            self->m_originalRawText = decoded.text;
                            self->m_originalRawTextActive = true; // Transfer has no block cap/truncation.
                            self->m_editor->document()->setModified(false);
                            if (!self) return;
                            self->updateStatusText();
                            if (!self) return;
                            self->setOperationStatus(QStringLiteral("打开成功：%1（%2%3）"),
                                {path, self->currentEncodingDisplayText(), QString()}, 1U << 1);
                        }
                        finish(success);
                        if (self && success) emit self->contentChanged(self->text());
                    });
                if (!accepted) finish(false);
                return true;
            },
            [finish](std::exception_ptr) { finish(false); });
    }
    catch (...) { finish(false); }
    return true;
}

bool CodeEditorWidget::loadLocalFile(
    const QString& filePath,
    const bool forceEncoding,
    const QStringConverter::Encoding forcedEncoding)
{
    const QString normalizedPath = filePath.trimmed();
    if (normalizedPath.isEmpty())
    {
        setOperationStatus(QStringLiteral("打开失败：文件路径为空。"));
        return false;
    }

    QFile inputFile(normalizedPath);
    if (!inputFile.open(QIODevice::ReadOnly))
    {
        setOperationStatus(QStringLiteral("打开失败：无法读取文件。"));
        return false;
    }

    const qint64 maximumFileBytes = m_editor->maximumEditableTextBytes()
        ? m_editor->maximumEditableTextBytes() * 4 + 4 : 0; // 显式短文本预算才限制读入，避免先分配大文件再拒绝。
    const QByteArray fileBytes = maximumFileBytes ? inputFile.read(maximumFileBytes + 1) : inputFile.readAll();
    if (inputFile.error() != QFileDevice::NoError)
    {
        setOperationStatus(QStringLiteral("打开失败：无法读取文件。"));
        return false;
    }
    inputFile.close();
    if (maximumFileBytes && fileBytes.size() > maximumFileBytes)
    {
        m_editor->reportTextLimit();
        return false;
    }

    const FileDecodeResult decodeResult = forceEncoding
        ? decodeTextFileBytesForced(fileBytes, forcedEncoding)
        : decodeTextFileBytesAuto(fileBytes);

    if (!decodeResult.success)
    {
        setOperationStatus(QStringLiteral("打开失败：解码失败。"));
        return false;
    }

    const QString displayText = decodeResult.text;
    if (!m_editor->acceptsLoadedText(displayText))
    {
        return false; // 所有校验在替换前完成，失败保留正文、路径、选区及undo。
    }

    // 文件内容即将整体替换正文：工具栏大文件打开正在载入时先停止它并恢复旧文档，
    // 再停止尚未完成的分段原文载入，避免它们继续插入旧文本。
    const QPointer<CodeEditorWidget> self(this);
    stopLargeFileOpenBeforeWrite();
    if (!self) return false;
    cancelRawTextTransfer();
    m_editor->setPlainText(displayText);
    if (!self) return false;

    m_currentFilePath = normalizedPath;
    m_fileEncoding = decodeResult.encoding;
    m_fileHasBom = decodeResult.hasBom;
    m_fileLineEnding = decodeResult.lineEndingText;
    m_fileSessionAvailable = true;

    const QString autoFormatHint;
    m_editor->document()->setModified(false);
    updateStatusText();
    setOperationStatus(QStringLiteral("打开成功：%1（%2%3）"),
        {normalizedPath, currentEncodingDisplayText(), autoFormatHint}, 1U << 1);
    return true;
}

void CodeEditorWidget::saveTextFile(const bool forceSaveAs)
{
    // 文件仍在分段载入时编辑器里只有部分内容，保存会用残缺内容覆盖文件，直接拦截并提示。
    if (m_initialFileTransfer && m_initialFileTransfer->isBusy())
    {
        setOperationStatus(QStringLiteral("文件仍在载入，暂不能保存。"));
        return;
    }
    if (m_readOnlyMode)
    {
        // Ctrl+S 仍不能写只读文档；只有显式另存为动作进入完整文本导出。
        if (forceSaveAs && m_readOnlyExportEnabled)
        {
            exportReadOnlyText();
        }
        return;
    }

    QString targetPath = m_currentFilePath;
    if (forceSaveAs || targetPath.trimmed().isEmpty())
    {
        const QPointer<CodeEditorWidget> self(this);
        targetPath = QFileDialog::getSaveFileName(
            this,
            ks::i18n::sourceText(QStringLiteral("保存文本")),
            targetPath.trimmed().isEmpty() ? QStringLiteral("immediate.txt") : targetPath,
            QStringLiteral("Text Files (*.txt *.log *.ini *.json *.xml *.cpp *.h *.py);;All Files (*.*)"));
        if (!self || m_readOnlyMode) return;

        // 保存对话框的模态循环里，文件后台打开可能读完并开始分段载入：此时正文只有部分内容，
        // 保存会把残缺内容写进所选文件，与入口处一样拦截并提示。
        if (m_initialFileTransfer && m_initialFileTransfer->isBusy())
        {
            setOperationStatus(QStringLiteral("文件仍在载入，暂不能保存。"));
            return;
        }
    }

    if (targetPath.trimmed().isEmpty())
    {
        return;
    }

    QSaveFile outputFile(targetPath);
    if (!outputFile.open(QIODevice::WriteOnly))
    {
        setOperationStatus(QStringLiteral("保存失败：无法写入文件。"));
        return;
    }

    const QStringConverter::Encoding targetEncoding = m_fileSessionAvailable
        ? m_fileEncoding
        : QStringConverter::Utf8;
    const bool targetHasBom = m_fileSessionAvailable ? m_fileHasBom : false;
    const QString targetLineEnding = m_fileLineEnding.isEmpty()
        ? detectDominantLineEnding(m_editor->toPlainText())
        : m_fileLineEnding;
    const QString normalizedText = normalizeLineEndingForSaving(m_editor->toPlainText(), targetLineEnding);

    QTextStream outputStream(&outputFile);
    outputStream.setEncoding(targetEncoding);
    outputStream.setGenerateByteOrderMark(targetHasBom);
    outputStream << normalizedText;
    outputStream.flush();
    if (outputStream.status() != QTextStream::Ok || !outputFile.commit())
    {
        setOperationStatus(QStringLiteral("保存失败：无法写入文件。"));
        return;
    }
    m_editor->document()->setModified(false);

    m_currentFilePath = targetPath;
    m_fileEncoding = targetEncoding;
    m_fileHasBom = targetHasBom;
    m_fileLineEnding = targetLineEnding;
    m_fileSessionAvailable = true;
    updateStatusText();
    setOperationStatus(QStringLiteral("保存成功：%1（%2）"), {targetPath, currentEncodingDisplayText()}, 1U << 1);
}

void CodeEditorWidget::resetFileSessionMetadata()
{
    m_fileEncoding = QStringConverter::Utf8;
    m_fileHasBom = false;
    m_fileLineEnding = QStringLiteral("\n");
    m_fileSessionAvailable = false;
}

QString CodeEditorWidget::applyStructuredAutoFormatIfNeeded(const QString& inputText, QString* detectedKindOut) const
{
    return autoFormatStructuredText(inputText, detectedKindOut);
}
