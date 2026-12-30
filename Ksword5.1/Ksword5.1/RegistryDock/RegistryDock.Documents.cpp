#include "../Internationalization/LanguageManager.h"
#include "RegistryDock.h"
#include "../UI/AsyncOperation.h"
#include "../UI/ToolbarMetrics.h"
#include "RegistryDocument.h"
#include "RegistryDocumentApply.h"
#include "RegistryWorkbenchAccess.h"
#include "RegistryAdvancedDialogs.h"
#include "RegistryValueEditorWidget.h"
#include "../UI/UI_All.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/InlineProgressRun.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/MainWindowNavigation.h"
#include "../OnlineScan/SandboxUploadActions.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include "../UI/SecondaryPageLayout.h"
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QTableWidget>
#include <QThreadPool>
#include <QTimer>
#include <QUuid>
#include <QVBoxLayout>

#include <vector>

namespace
{
    QString operationLabel(const RegistryApplyOperation& operation)
    {
        switch (operation.kind)
        {
        case RegistryApplyOperation::Kind::CreateKey:
            return operation.keyExistedBefore ? ks::i18n::sourceText(QStringLiteral("保留已有键")) : ks::i18n::sourceText(QStringLiteral("新建键"));
        case RegistryApplyOperation::Kind::DeleteTree: return ks::i18n::sourceText(QStringLiteral("删除子树"));
        case RegistryApplyOperation::Kind::SetValue:
            return operation.beforeValue.exists ? ks::i18n::sourceText(QStringLiteral("修改值")) : ks::i18n::sourceText(QStringLiteral("新建值"));
        case RegistryApplyOperation::Kind::DeleteValue: return ks::i18n::sourceText(QStringLiteral("删除值"));
        }
        return QString();
    }

    QString documentViewLabel(const int view, const bool useR0 = false)
    {
        return useR0 ? ks::i18n::sourceText(QStringLiteral("R0 / 本机视图")) : view == 32 ? ks::i18n::sourceText(QStringLiteral("Win32 / 32 位视图"))
            : view == 64 ? ks::i18n::sourceText(QStringLiteral("Win32 / 64 位视图")) : ks::i18n::sourceText(QStringLiteral("Win32 / 本机视图"));
    }

    // ===================== 文档操作进度行 =====================
    // kDocumentProgressSlot：注册表编辑页“文档操作”进度行的槽位标识（备份/导出/导入/恢复/预览共用）。
    constexpr const char* kDocumentProgressSlot = "registry_document";
    // kDocumentSaveOwner：完整备份与完整导出这一类“读取子树并写文件”操作的所有者标签。
    const QString kDocumentSaveOwner = QStringLiteral("registry_document_save");
    // kDocumentLoadOwner：导入 .reg、恢复备份及预览前读取原状态这一类操作的所有者标签。
    const QString kDocumentLoadOwner = QStringLiteral("registry_document_load");

    // ensureDocumentProgressStrip 作用：取回（必要时创建）编辑页的文档操作进度行。
    // 调用方式：RegistryDock 成员函数传入编辑页、编辑页布局和命令行中的任一按钮。
    // 传入：page 为编辑页；layout 为编辑页根布局；commandButton 为命令行按钮，进度行插在命令行下方。
    // 传出：进度行指针；页面尚未构建完成时返回 nullptr，调用方跳过进度显示。
    ks::ui::InlineProgressStrip* ensureDocumentProgressStrip(QWidget* page, QVBoxLayout* layout, QWidget* commandButton)
    {
        // 命令行容器即按钮的父控件，它是编辑页布局的直接项。
        QWidget* const commandRow = commandButton != nullptr ? commandButton->parentWidget() : nullptr;
        return ks::ui::EnsureInlineProgressSlot(page, layout, commandRow, kDocumentProgressSlot);
    }

    // applyDocumentStage 作用：把阶段文字与“第几/共几阶段”写入进度行。
    // 调用方式：只在 UI 线程调用；总量未知时进度条按已完成阶段比例显示。
    // 传入：strip 为进度行；stageSource 为阶段中文源文；stageIndex/stageCount 为阶段序号与总数，-1 表示不分阶段。
    void applyDocumentStage(ks::ui::InlineProgressStrip* strip, const QString& stageSource,
        const int stageIndex, const int stageCount)
    {
        if (strip == nullptr)
        {
            return;
        }
        // 组装一份只含阶段信息的进度快照，交给进度行统一翻译与排版。
        ks::ui::AsyncProgress progress;
        progress.stageSource = stageSource;
        progress.stageIndex = stageIndex;
        progress.stageCount = stageCount;
        strip->setProgress(progress);
    }

    // beginDocumentRun 作用：以指定所有者开始文档操作进度行的新一轮，并写入首个阶段。
    // 传入：strip 为进度行；owner 为所有者标签；其余参数同 applyDocumentStage。
    // 传出：本轮轮次号；strip 为空时返回 0。
    quint64 beginDocumentRun(ks::ui::InlineProgressStrip* strip, const QString& owner,
        const QString& stageSource, const int stageIndex, const int stageCount)
    {
        const quint64 run = ks::ui::BeginInlineProgressRun(strip, owner, stageSource, 0);
        if (run != 0)
        {
            applyDocumentStage(strip, stageSource, stageIndex, stageCount);
        }
        return run;
    }

    // postDocumentStage 作用：后台线程通过页面投递门禁通知 UI 线程切换阶段。
    // 调用方式：worker 内调用；只携带 QPointer、轮次号和固定中文源文，不触碰控件。
    // 传入：dispatcher 为页面投递门禁；strip 为进度行弱引用；run 为提交时的轮次号；其余同 applyDocumentStage。
    void postDocumentStage(const std::shared_ptr<ks::ui::AsyncUiDispatcher>& dispatcher,
        const QPointer<ks::ui::InlineProgressStrip>& strip, const quint64 run,
        const QString& stageSource, const int stageIndex, const int stageCount)
    {
        if (!dispatcher || run == 0)
        {
            return;
        }
        // 回到 UI 线程后再核对轮次，旧操作的阶段更新不会改写新操作的显示。
        dispatcher->post([strip, run, stageSource, stageIndex, stageCount]()
        {
            if (!strip.isNull() && ks::ui::IsInlineProgressRunCurrent(strip.data(), run))
            {
                applyDocumentStage(strip.data(), stageSource, stageIndex, stageCount);
            }
        });
    }

    // finishDocumentRun 作用：在 UI 线程结束给定轮次的文档操作进度行；轮次已过期时不动。
    // 传入：strip 为进度行弱引用；run 为该轮轮次号。
    void finishDocumentRun(const QPointer<ks::ui::InlineProgressStrip>& strip, const quint64 run)
    {
        if (!strip.isNull())
        {
            ks::ui::FinishInlineProgressRun(strip.data(), run);
        }
    }

    // RelatedValueLookup：
    // - 作用：承载“查看值中文件属性 / 定位关联键”在后台读取并解析后的结果；
    // - 调用方式：工作线程填写，按值拷贝回界面线程后决定打开目标或提示文字。
    struct RelatedValueLookup
    {
        // Outcome：本次读取与解析的总体结果。
        enum class Outcome
        {
            ReadFailed,  // 读取失败，error 保存原始错误文本。
            Unavailable, // 值已不存在，或数据没有完整读取。
            NotText,     // 值不是 REG_SZ / REG_EXPAND_SZ。
            Resolved     // 已取得文本，并完成文件路径查找。
        };

        Outcome outcome = Outcome::ReadFailed; // outcome：总体结果，默认按读取失败处理。
        QString error;                          // error：读取失败时的原始错误文本。
        quint32 valueType = 0;                  // valueType：实际读到的值类型，用于类型不符提示。
        QString text;                           // text：解码并展开环境变量后的值文本，用于识别注册表路径。
        QString existingPath;                   // existingPath：值中找到的已存在文件或目录；空表示没找到。
        QString missingPath;                    // missingPath：看起来是完整路径但不存在时的候选路径。
    };

    // decodeRelatedValueText：
    // - 作用：把 REG_SZ / REG_EXPAND_SZ 的原始字节解码成文本，REG_EXPAND_SZ 同时展开环境变量；
    // - 调用方式：工作线程读取完整值后调用；
    // - 入参 valueType：值类型；valueData：完整原始字节；
    // - 返回：去掉空字符后的文本。
    QString decodeRelatedValueText(const quint32 valueType, const QByteArray& valueData)
    {
        // text：按 UTF-16 解码的值文本；结尾空字符一并去掉。
        QString text = QString::fromUtf16(
            reinterpret_cast<const char16_t*>(valueData.constData()),
            valueData.size() / 2);
        text.remove(QChar::Null);
        if (valueType != REG_EXPAND_SZ)
        {
            return text;
        }

        // REG_EXPAND_SZ：先询问展开后所需长度，再在上限内展开环境变量。
        const DWORD bytes = ::ExpandEnvironmentStringsW(reinterpret_cast<const wchar_t*>(text.utf16()), nullptr, 0);
        if (bytes > 0 && bytes < 32768)
        {
            // expanded：展开结果缓冲区，长度由上一次调用给出。
            std::vector<wchar_t> expanded(bytes);
            if (::ExpandEnvironmentStringsW(reinterpret_cast<const wchar_t*>(text.utf16()), expanded.data(), bytes) <= bytes)
            {
                text = QString::fromWCharArray(expanded.data());
            }
        }
        return text;
    }

    // expandRelativeSystemPath：
    // - 作用：把服务 ImagePath 常见的 “System32\...” 相对写法补成 Windows 目录下的完整路径；
    // - 调用方式：在共用路径规范化之后调用；其它写法原样返回；
    // - 入参 normalizedText：已经过 normalizeKernelImagePathForUpload 的文本；
    // - 返回：补全后的文本。
    QString expandRelativeSystemPath(const QString& normalizedText)
    {
        if (!normalizedText.startsWith(QStringLiteral("System32\\"), Qt::CaseInsensitive))
        {
            return normalizedText;
        }

        // windowsBuffer：系统 Windows 目录，例如 C:\Windows。
        wchar_t windowsBuffer[MAX_PATH] = {};
        const UINT length = ::GetSystemWindowsDirectoryW(windowsBuffer, MAX_PATH);
        if (length == 0 || length >= MAX_PATH)
        {
            return normalizedText;
        }
        return QString::fromWCharArray(windowsBuffer, static_cast<int>(length))
            + QLatin1Char('\\') + normalizedText;
    }

    // guessFullPathCandidate：
    // - 作用：共用解析没找到已存在文件时，从文本里取出第一段“完整路径”，用于再次检查和“文件不存在”提示；
    // - 规则：从第一个盘符路径（C:\）或网络路径（\\）开始；前面紧挨引号时取到下一个引号，
    //   否则截到第一个常见可执行扩展名（后接空白、逗号、分号、引号或结尾），都不符合时取到结尾；
    // - 入参 normalizedText：已规范化的值文本；
    // - 返回：候选完整路径；文本里没有完整路径时返回空字符串。
    QString guessFullPathCandidate(const QString& normalizedText)
    {
        // fullPathStart：盘符路径或网络路径的起点。
        const QRegularExpression fullPathStart(QStringLiteral("(?:[A-Za-z]:\\\\|\\\\\\\\)"));
        const QRegularExpressionMatch startMatch = fullPathStart.match(normalizedText);
        if (!startMatch.hasMatch())
        {
            return QString();
        }

        // startIndex / quoted：完整路径的起点，以及起点前是否紧挨引号。
        const qsizetype startIndex = startMatch.capturedStart();
        const bool quoted = startIndex > 0 && normalizedText.at(startIndex - 1) == QLatin1Char('"');
        QString candidate = normalizedText.mid(startIndex);
        if (quoted)
        {
            // 引号包裹的路径：只取到下一个引号，去掉后面的参数。
            const qsizetype quote = candidate.indexOf(QLatin1Char('"'));
            if (quote > 0)
            {
                candidate = candidate.left(quote);
            }
        }
        else
        {
            // 未加引号：截到第一个常见可执行扩展名，去掉后面的参数或逗号。
            const QRegularExpression extensionPattern(
                QStringLiteral("^(.+?\\.(?:exe|dll|sys|ocx|cpl|scr|com|bat|cmd|drv|efi))(?=[\\s,;\"]|$)"),
                QRegularExpression::CaseInsensitiveOption);
            const QRegularExpressionMatch extensionMatch = extensionPattern.match(candidate);
            if (extensionMatch.hasMatch())
            {
                candidate = extensionMatch.captured(1);
            }
        }
        return candidate.trimmed();
    }

    // resolveRelatedFile：
    // - 作用：在工作线程里从值文本中找出已存在的文件或目录；找不到时记下看起来完整的缺失路径；
    // - 调用方式：openRelatedItemForValue 的工作线程在读取成功后调用；只检查文件是否存在，不打开、不运行；
    // - 入参 text：解码后的值文本；
    // - 入参 lookup：输出 existingPath 或 missingPath，两者都为空表示没有找到完整路径。
    void resolveRelatedFile(const QString& text, RelatedValueLookup& lookup)
    {
        // normalized：转换 \SystemRoot、\??\、环境变量与 System32\ 相对写法后的文本。
        const QString normalized = expandRelativeSystemPath(
            ks::online_scan::normalizeKernelImagePathForUpload(text.trimmed()));
        if (normalized.isEmpty())
        {
            return;
        }

        // 文本以完整路径开头时，先用共用解析处理带空格、带参数的命令行。
        const QRegularExpression leadingFullPath(QStringLiteral("^\"?(?:[A-Za-z]:\\\\|\\\\\\\\)"));
        if (leadingFullPath.match(normalized).hasMatch())
        {
            const QString extracted = ks::online_scan::extractExistingFilePathForUpload(normalized);
            if (!extracted.isEmpty() && QFileInfo::exists(extracted))
            {
                lookup.existingPath = QDir::toNativeSeparators(QFileInfo(extracted).absoluteFilePath());
                return;
            }
        }

        // 共用解析没找到时，再截取第一段完整路径检查一次（例如结尾带逗号的 Userinit，或 rundll32 后面的 DLL）。
        const QString candidate = guessFullPathCandidate(normalized);
        if (candidate.isEmpty())
        {
            return;
        }
        if (QFileInfo::exists(candidate))
        {
            lookup.existingPath = QDir::toNativeSeparators(QFileInfo(candidate).absoluteFilePath());
            return;
        }
        lookup.missingPath = QDir::toNativeSeparators(candidate);
    }
}

void RegistryDock::backupCurrentKey()
{
    const QPointer<RegistryDock> guarded(this);
    const QString path = m_currentPath;
    const int view = m_viewBits;
    const QString output = QFileDialog::getSaveFileName(this,
        QStringLiteral("备份完整子树（Win32）"),
        QStringLiteral("registry_backup_%1.ksreg").arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd_HHmmss"))),
        QStringLiteral("注册表原始备份 (*.ksreg)"));
    if (output.isEmpty() || !guarded) return;
    const auto dispatcher = m_uiDispatcher;
    const auto closed = m_operationsClosed;
    updateStatusBar(QStringLiteral("正在完整备份：%1").arg(documentViewLabel(view)));
    // 命令行下方的进度行分两阶段显示：读取子树 → 写入文件；读取阶段没有逐键回调，按阶段比例显示。
    const QPointer<ks::ui::InlineProgressStrip> strip(
        ensureDocumentProgressStrip(m_registryEditorPage, m_registryEditorLayout, m_importButton));
    const quint64 run = beginDocumentRun(strip.data(), kDocumentSaveOwner,
        QStringLiteral("正在读取注册表子树"), 0, 2);
    QThreadPool::globalInstance()->start([guarded, dispatcher, closed, path, view, output, strip, run]() {
        RegistryDocument document;
        QString error;
        bool ok = RegistryDocumentService::captureWin32(path, view, document, error);
        if (closed->load()) return;
        if (ok)
        {
            // 子树已读完，通知 UI 切到第二阶段后再写文件。
            postDocumentStage(dispatcher, strip, run, QStringLiteral("正在写入备份文件"), 1, 2);
            ok = RegistryDocumentService::saveBackup(output, document, error);
        }
        dispatcher->post([guarded, ok, output, error, strip, run]() {
            // 无论成功失败都先收起本轮进度行，再给出结果提示。
            finishDocumentRun(strip, run);
            if (!guarded) return;
            guarded->updateStatusBar(ok ? QStringLiteral("完整原始备份已保存：%1").arg(output) : error);
            if (!ok) QMessageBox::warning(guarded, QStringLiteral("备份失败"), ks::i18n::packedSourceText(error));
        });
    });
}

void RegistryDock::exportCurrentKeyAsync()
{
    const QPointer<RegistryDock> guarded(this);
    const QString path = m_currentPath;
    const int view = m_viewBits;
    const QString output = QFileDialog::getSaveFileName(this, QStringLiteral("导出完整 .reg（Win32）"),
        QStringLiteral("registry_%1.reg").arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd_HHmmss"))),
        QStringLiteral("REG 文件 (*.reg)"));
    if (output.isEmpty() || !guarded) return;
    const auto dispatcher = m_uiDispatcher;
    const auto closed = m_operationsClosed;
    updateStatusBar(QStringLiteral("正在完整导出：%1").arg(documentViewLabel(view)));
    // 与完整备份共用命令行下方的进度行：读取子树 → 写入 .reg 文件两阶段。
    const QPointer<ks::ui::InlineProgressStrip> strip(
        ensureDocumentProgressStrip(m_registryEditorPage, m_registryEditorLayout, m_importButton));
    const quint64 run = beginDocumentRun(strip.data(), kDocumentSaveOwner,
        QStringLiteral("正在读取注册表子树"), 0, 2);
    QThreadPool::globalInstance()->start([guarded, dispatcher, closed, path, view, output, strip, run]() {
        RegistryDocument document;
        QString error;
        bool ok = RegistryDocumentService::captureWin32(path, view, document, error);
        if (closed->load()) return;
        if (ok)
        {
            // 子树已读完，通知 UI 切到写文件阶段。
            postDocumentStage(dispatcher, strip, run, QStringLiteral("正在写入 .reg 文件"), 1, 2);
            ok = RegistryDocumentService::saveRegFile(output, document, error);
        }
        dispatcher->post([guarded, ok, output, error, strip, run]() {
            // 先收起本轮进度行，再更新状态栏与失败提示。
            finishDocumentRun(strip, run);
            if (!guarded) return;
            guarded->updateStatusBar(ok ? QStringLiteral("完整导出已保存：%1").arg(output) : error);
            if (!ok) QMessageBox::warning(guarded, QStringLiteral("导出失败"), ks::i18n::packedSourceText(error));
        });
    });
}

void RegistryDock::importRegFileAsync()
{
    const QPointer<RegistryDock> guarded(this);
    if (m_applyingChanges || !preserveEditorDraft()) return;
    const RegistryAccessContext context = accessContext(); // 文件选择前冻结真实通道和视图。
    const QString input = QFileDialog::getOpenFileName(this, QStringLiteral("导入并预览 .reg"), QString(), QStringLiteral("REG 文件 (*.reg)"));
    if (input.isEmpty() || !guarded) return;
    const int view = context.viewBits;
    const auto dispatcher = m_uiDispatcher;
    // 导入分两阶段：解析文件 → 读取修改前状态（后者由 previewRegistryDocument 接续同一轮）。
    const QPointer<ks::ui::InlineProgressStrip> strip(
        ensureDocumentProgressStrip(m_registryEditorPage, m_registryEditorLayout, m_importButton));
    const quint64 run = beginDocumentRun(strip.data(), kDocumentLoadOwner,
        QStringLiteral("正在解析 .reg 文件"), 0, 2);
    QThreadPool::globalInstance()->start([guarded, dispatcher, input, view, context, strip, run]() {
        RegistryDocument document;
        QString error;
        const bool ok = RegistryDocumentService::parseRegFile(input, document, error);
        document.viewBits = view;
        dispatcher->post([guarded, ok, document, error, context, strip, run]() {
            // 解析失败或页面已关闭时直接收起本轮；成功时进度行留给预览阶段接续。
            if (!ok || !guarded) finishDocumentRun(strip, run);
            if (!guarded) return;
            if (ok) guarded->previewRegistryDocument(document, QStringLiteral("导入预览"), context.useR0);
            else QMessageBox::warning(guarded, QStringLiteral("导入失败"), ks::i18n::packedSourceText(error));
        });
    });
}

void RegistryDock::restoreBackup()
{
    const QPointer<RegistryDock> guarded(this);
    if (m_applyingChanges || !preserveEditorDraft()) return;
    const RegistryAccessContext context = accessContext(); // 恢复入口不能在文件选择后隐式换源。
    const QString input = QFileDialog::getOpenFileName(this, QStringLiteral("恢复原始备份（合并）"), QString(),
        QStringLiteral("注册表原始备份 (*.ksreg *.json)"));
    if (input.isEmpty() || !guarded) return;
    const auto dispatcher = m_uiDispatcher;
    // 恢复分两阶段：读取备份文件 → 读取修改前状态（由 previewRegistryDocument 接续同一轮）。
    const QPointer<ks::ui::InlineProgressStrip> strip(
        ensureDocumentProgressStrip(m_registryEditorPage, m_registryEditorLayout, m_importButton));
    const quint64 run = beginDocumentRun(strip.data(), kDocumentLoadOwner,
        QStringLiteral("正在读取备份文件"), 0, 2);
    QThreadPool::globalInstance()->start([guarded, dispatcher, input, context, strip, run]() {
        RegistryDocument document;
        QString error;
        bool ok = RegistryDocumentService::loadBackup(input, document, error);
        if (!ok) ok = RegistryDocumentApplyService::loadOriginalBackup(input, document, error);
        dispatcher->post([guarded, ok, document, error, context, strip, run]() {
            // 读取失败或页面已关闭时收起本轮；成功时交给预览阶段接续。
            if (!ok || !guarded) finishDocumentRun(strip, run);
            if (!guarded) return;
            if (ok) guarded->previewRegistryDocument(document, QStringLiteral("合并恢复预览"), context.useR0);
            else QMessageBox::warning(guarded, QStringLiteral("恢复失败"), ks::i18n::packedSourceText(error));
        });
    });
}

void RegistryDock::previewRegistryDocument(const RegistryDocument& document, const QString& title, const bool useR0)
{
    // strip：命令行下方的文档操作进度行；导入/恢复的读取轮次在这里接续第二阶段。
    const QPointer<ks::ui::InlineProgressStrip> strip(
        ensureDocumentProgressStrip(m_registryEditorPage, m_registryEditorLayout, m_importButton));
    if (m_applyingChanges || !preserveEditorDraft())
    {
        // 未进入预览时收起导入/恢复留下的读取轮次，避免进度行一直显示。
        if (!strip.isNull()) ks::ui::FinishInlineProgressOwner(strip.data(), kDocumentLoadOwner);
        return;
    }
    // preparingStage：读取修改前完整状态的阶段文字，与状态栏提示使用同一句源文。
    const QString preparingStage = QStringLiteral("正在读取修改前的完整状态…");
    quint64 run = 0; // run：本次预览读取对应的进度轮次号，收尾时据此结束进度行。
    if (!strip.isNull() && ks::ui::InlineProgressRunOwner(strip.data()) == kDocumentLoadOwner)
    {
        // 导入/恢复刚读完文件：沿用同一轮，切到第 2/2 阶段。
        run = ks::ui::CurrentInlineProgressRun(strip.data());
        applyDocumentStage(strip.data(), preparingStage, 1, 2);
    }
    else
    {
        // 新建子键、删除子树等直接预览：单独开始一轮，不分阶段。
        run = beginDocumentRun(strip.data(), kDocumentLoadOwner, preparingStage, -1, -1);
    }
    auto& operation = applyOperation();
    m_applyingChanges = true;
    m_applyReceipt = false;
    m_valueEditor->setEnabled(false);
    m_viewCombo->setEnabled(false);
    m_applyChangesButton->setEnabled(false);
    const QPointer<RegistryDock> guarded(this);
    updateStatusBar(preparingStage);
    struct Request { RegistryDocument document; bool useR0 = false; };
    struct Result { std::shared_ptr<RegistryApplyPlan> plan; QString error; bool ok = false; };
    operation.submit<Request, Result>({document, useR0}, [](const Request& request, const ks::ui::AsyncOperationToken&) {
        Result result;
        result.plan = std::make_shared<RegistryApplyPlan>();
        result.ok = RegistryDocumentApplyService::prepareAccess(request.document, request.useR0, *result.plan, result.error);
        return result;
    }, [guarded, title, strip, run](const Result& prepared, std::uint64_t) {
        // 原状态已读完（或失败），先收起读取进度行，再弹出预览或错误提示。
        finishDocumentRun(strip, run);
        if (!guarded) return true;
        guarded->m_applyReceipt = true;
        QTimer::singleShot(0, guarded.data(), [guarded, plan = prepared.plan, error = prepared.error, ok = prepared.ok, title] {
            if (!guarded) return;
            if (!ok)
            {
                guarded->m_applyingChanges = false;
                guarded->m_valueEditor->setEnabled(true);
                guarded->m_viewCombo->setEnabled(true);
                guarded->updatePendingChanges();
                QMessageBox::warning(guarded, title, ks::i18n::packedSourceText(error));
                return;
            }
            const QPointer<QDialog> dialog = new QDialog(guarded);
            dialog->setWindowTitle(title);
            ks::ui::StyleSecondaryWindow(dialog.data());
            auto* layout = new QVBoxLayout(dialog.data());
            ks::ui::StyleSecondaryContentLayout(layout);
            auto* source = new QLabel(QStringLiteral("%1 · %2 项操作。恢复采用合并方式，保留备份外新增数据；ACL 仅作备份元数据。")
                .arg(documentViewLabel(plan->viewBits, plan->useR0)).arg(plan->operations.size()), dialog.data());
            source->setWordWrap(true);
            source->setTextFormat(Qt::PlainText);
            layout->addWidget(source);
            auto* table = new ks::ui::VisibleTableWidget(dialog.data());
            table->setColumnCount(6);
            table->setHorizontalHeaderLabels({QStringLiteral("操作"), QStringLiteral("键路径"), QStringLiteral("值名"),
                QStringLiteral("原值 / 原子树"), QStringLiteral("新值"), QStringLiteral("结果")});
            table->setEditTriggers(QAbstractItemView::NoEditTriggers);
            table->setProperty("ks_i18n_preserve_model_data", true);
            table->setShowGrid(false);
            table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
            table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
            ks::ui::SetTableActionBarMode(table, ks::ui::TableActionBarMode::Compact);
            layout->addWidget(table, 1);
            auto result = std::make_shared<RegistryApplyResult>();
            auto page = std::make_shared<int>(0);
            auto render = [table, plan, result, page]() {
                const qsizetype first = *page * 200;
                const qsizetype end = qMin(first + 200, plan->operations.size());
                table->setRowCount(static_cast<int>(end - first));
                for (qsizetype index = first; index < end; ++index)
                {
                    const auto& op = plan->operations.at(index);
                    QString before = op.beforeValue.exists ? RegistryDock::formatValueData(op.beforeValue.type, op.beforeValue.data) : ks::i18n::sourceText(QStringLiteral("不存在"));
                    if (op.kind == RegistryApplyOperation::Kind::DeleteTree)
                        before = ks::i18n::sourceText(QStringLiteral("%1 个键 / %2 个值")).arg(op.beforeTree.keys.size()).arg(op.beforeTree.values.size());
                    QString status = ks::i18n::sourceText(QStringLiteral("待应用"));
                    if (index < result->receipts.size())
                    {
                        const auto& receipt = result->receipts.at(index);
                        status = receipt.state == RegistryApplyReceipt::State::Success ? ks::i18n::sourceText(QStringLiteral("已回读验证"))
                            : receipt.state == RegistryApplyReceipt::State::NotRun ? ks::i18n::sourceText(QStringLiteral("未执行"))
                            : receipt.state == RegistryApplyReceipt::State::Canceled ? ks::i18n::sourceText(QStringLiteral("已停止"))
                            : (receipt.mutated ? ks::i18n::sourceText(QStringLiteral("可能部分修改：%1")) : ks::i18n::sourceText(QStringLiteral("失败：%1"))).arg(ks::i18n::packedSourceText(receipt.error));
                    }
                    const QStringList cells{operationLabel(op), op.keyPath, op.valueName.isEmpty() ? ks::i18n::sourceText(QStringLiteral("(默认)")) : op.valueName,
                        before, op.afterValue.exists ? RegistryDock::formatValueData(op.afterValue.type, op.afterValue.data) : QString(), status};
                    for (int column = 0; column < cells.size(); ++column)
                        table->setItem(static_cast<int>(index - first), column, new QTableWidgetItem(cells.at(column)));
                }
            };
            auto* paging = new QHBoxLayout;
            auto* previous = new QPushButton(QStringLiteral("上一页"), dialog.data());
            auto* next = new QPushButton(QStringLiteral("下一页"), dialog.data());
            auto* pageLabel = new QLabel(dialog.data());
            paging->addWidget(previous); paging->addWidget(pageLabel); paging->addWidget(next); paging->addStretch();
            ks::ui::NormalizeToolbarRow(paging);
            layout->addLayout(paging);
            auto updatePage = [page, plan, render, previous, next, pageLabel]() {
                const int pages = qMax(1, static_cast<int>((plan->operations.size() + 199) / 200));
                *page = qBound(0, *page, pages - 1);
                previous->setEnabled(*page > 0); next->setEnabled(*page + 1 < pages);
                pageLabel->setText(QStringLiteral("%1 / %2").arg(*page + 1).arg(pages)); render();
            };
            QObject::connect(previous, &QPushButton::clicked, dialog.data(), [page, updatePage]() { --*page; updatePage(); });
            QObject::connect(next, &QPushButton::clicked, dialog.data(), [page, updatePage]() { ++*page; updatePage(); });
            const QString backupDirectory = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation)
                + QStringLiteral("/registry-backups");
            const QString backupPath = backupDirectory + QStringLiteral("/before-%1-%2.ksreg")
                .arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss")), QUuid::createUuid().toString(QUuid::WithoutBraces));
            auto* backupLabel = new QLabel(QStringLiteral("应用前将保存原状态备份：%1").arg(backupPath), dialog.data());
            backupLabel->setWordWrap(true);
            backupLabel->setTextFormat(Qt::PlainText);
            layout->addWidget(backupLabel);
            // applyProgress：对话框内的应用进度行，位于备份说明下方、底部按钮上方；默认隐藏，应用开始后显示。
            auto* applyProgress = new ks::ui::InlineProgressStrip(dialog.data());
            layout->addWidget(applyProgress);
            // applyStrip：应用进度行的弱引用；对话框关闭后被删除，迟到的回调据此跳过。
            const QPointer<ks::ui::InlineProgressStrip> applyStrip(applyProgress);
            auto* buttons = new QDialogButtonBox(QDialogButtonBox::Apply | QDialogButtonBox::Close, dialog.data());
            auto* apply = buttons->button(QDialogButtonBox::Apply);
            apply->setText(QStringLiteral("应用并验证"));
            apply->setEnabled(!plan->operations.isEmpty());
            // 导入预览的分页与备份说明留在内容区，提交独占底部操作区。
            ks::ui::StyleSecondaryButtonBox(buttons);
            ks::ui::StyleSecondaryFooter(buttons);
            layout->addWidget(buttons);
            auto started = std::make_shared<bool>(false);
            auto completed = std::make_shared<bool>(false);
            guarded->m_documentCancel = std::make_shared<std::atomic_bool>(false);
            const auto cancel = guarded->m_documentCancel;
            const QPointer<QDialog> guardedDialog(dialog.data());
            QObject::connect(buttons, &QDialogButtonBox::rejected, dialog.data(), [cancel, dialog]() { cancel->store(true); if (dialog) dialog->reject(); });
            QObject::connect(dialog.data(), &QDialog::rejected, dialog.data(), [cancel]() { cancel->store(true); });
            QObject::connect(apply, &QPushButton::clicked, dialog.data(),
                [guarded, plan, result, started, completed, cancel, guardedDialog, apply, backupDirectory, backupPath, render, backupLabel, applyStrip]() {
                    if (*started) return;
                    *started = true;
                    apply->setEnabled(false);
                    // 应用进度分两阶段：保存修改前备份 → 逐项应用并重新读取确认。
                    // 取消只置位已有的取消令牌，后台在两项操作之间停止，已写入的修改保留。
                    if (applyStrip)
                    {
                        const QString backupStage = QStringLiteral("正在保存修改前备份");
                        applyStrip->start(backupStage, 0);
                        applyDocumentStage(applyStrip.data(), backupStage, 0, 2);
                        applyStrip->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("停止应用剩余修改，已写入的修改保留")));
                        applyStrip->setCancelHandler([cancel]() { cancel->store(true); });
                    }
                    struct Request
                    {
                        std::shared_ptr<const RegistryApplyPlan> plan;
                        std::shared_ptr<std::atomic_bool> cancel;
                        QString backupDirectory;
                        QString backupPath;
                        std::shared_ptr<ks::ui::AsyncUiDispatcher> dispatcher; // 页面投递门禁，只用于切换进度阶段。
                        QPointer<ks::ui::InlineProgressStrip> progress;          // 对话框进度行弱引用，只在 UI 线程解引用。
                    };
                    guarded->m_applyReceipt = false;
                    const auto ticket = guarded->applyOperation().submitTransaction<Request, std::shared_ptr<RegistryApplyResult>>(
                        {plan, cancel, backupDirectory, backupPath, guarded->m_uiDispatcher, applyStrip}, [](const Request& request) {
                        auto workerResult = std::make_shared<RegistryApplyResult>();
                        workerResult->viewBits = request.plan->viewBits; // 备份失败也保留计划的准确来源。
                        workerResult->useR0 = request.plan->useR0;
                        QString failure;
                        bool saved = !request.cancel->load() && QDir().mkpath(request.backupDirectory)
                            && RegistryDocumentApplyService::saveOriginalBackup(*request.plan, request.backupPath, failure);
                        if (saved)
                        {
                            // 备份已保存：通知对话框切到第 2/2 阶段，再按原逻辑执行应用。
                            if (request.dispatcher)
                            {
                                const QPointer<ks::ui::InlineProgressStrip> progress = request.progress;
                                request.dispatcher->post([progress]() {
                                    if (!progress.isNull() && progress->isActive())
                                        applyDocumentStage(progress.data(), QStringLiteral("正在应用并验证"), 1, 2);
                                });
                            }
                            RegistryDocumentApplyService::applyAccess(*request.plan, *workerResult, request.cancel.get());
                        }
                        else workerResult->error = failure.isEmpty() ? QStringLiteral("备份未保存，未应用任何操作。") : failure;
                        return workerResult;
                    }, [guarded, guardedDialog, result, completed, backupPath, render, backupLabel, applyStrip](
                        const std::shared_ptr<RegistryApplyResult>& workerResult, std::uint64_t) {
                            // 回执到达：先收起对话框进度行（对话框已关闭时弱引用为空）。
                            if (applyStrip) applyStrip->finish();
                            if (!guarded) return true;
                            guarded->m_applyReceipt = true;
                            *result = std::move(*workerResult);
                            *completed = true;
                            guarded->m_applyingChanges = false;
                            guarded->m_valueEditor->setEnabled(true);
                            guarded->m_viewCombo->setEnabled(true);
                            guarded->m_lastDocumentResult = result;
                            guarded->m_editorReady = false;
                            guarded->m_valueEditor->hide();
                            guarded->updatePendingChanges();
                            // 完成回执只能刷新同一真实视图/通道；用户已换来源时保留当前页面。
                            const RegistryAccessContext currentContext = guarded->accessContext();
                            if (currentContext.viewBits == result->viewBits && currentContext.useR0 == result->useR0)
                            {
                                QString navigation; // 只根据已实际核验成功的键回执调整导航。
                                for (const auto& receipt : result->receipts)
                                {
                                    if (receipt.state != RegistryApplyReceipt::State::Success || !receipt.mutated) continue;
                                    const auto& operation = receipt.operation;
                                    const qsizetype separator = operation.keyPath.lastIndexOf(QLatin1Char('\\'));
                                    const QString parent = separator < 0 ? QString() : operation.keyPath.left(separator);
                                    if (operation.kind == RegistryApplyOperation::Kind::DeleteTree
                                        && (guarded->m_currentPath.compare(operation.keyPath, Qt::CaseInsensitive) == 0
                                            || guarded->m_currentPath.startsWith(operation.keyPath + QLatin1Char('\\'), Qt::CaseInsensitive)))
                                    {
                                        navigation = parent;
                                        break; // 当前键已不存在，先回到被删除子树的父键。
                                    }
                                    if (result->receipts.size() == 1 && operation.kind == RegistryApplyOperation::Kind::CreateKey
                                        && parent.compare(guarded->m_currentPath, Qt::CaseInsensitive) == 0)
                                        navigation = operation.keyPath; // 恢复新建键后进入新键的原有行为。
                                }
                                if (!navigation.isEmpty()) guarded->navigateToPath(navigation, true);
                                else guarded->refreshCurrentKey(true); // 刷新树和完整值列表，不遗留已加载子节点。
                            }
                            guarded->updateStatusBar(result->completed ? QStringLiteral("导入 / 恢复已完成并回读验证。")
                                : QStringLiteral("未全部完成：%1；修改前备份：%2").arg(result->error, backupPath));
                            if (guardedDialog)
                            {
                                backupLabel->setText(result->completed ? QStringLiteral("已完成。修改前备份：%1").arg(backupPath)
                                    : QStringLiteral("未全部完成：%1\n修改前备份：%2").arg(result->error, backupPath));
                                render();
                            }
                            return true;
                    }, [guarded, guardedDialog, completed, backupLabel, applyStrip](std::exception_ptr) {
                        // 应用异常结束：收起进度行后沿用原有的无回执提示。
                        if (applyStrip) applyStrip->finish();
                        *completed = true;
                        if (guarded) { guarded->m_applyReceipt = true; guarded->finishApplyWithoutReceipt(); }
                        if (guardedDialog) backupLabel->setText(ks::i18n::sourceText(QStringLiteral("注册表操作未取得完整回执；请刷新后核对。")));
                    });
                    if (!ticket)
                    {
                        // 事务未被接受：没有后台任务，立即收起进度行。
                        if (applyStrip) applyStrip->finish();
                        *completed = true;
                        guarded->finishApplyWithoutReceipt();
                        if (guardedDialog) backupLabel->setText(ks::i18n::sourceText(QStringLiteral("注册表操作未取得完整回执；请刷新后核对。")));
                    }
                });
            updatePage();
            ks::ui::applyResponsiveWindowGeometry(dialog.data(), guarded, QSize(1100, 720), QSize(480, 360));
            dialog->exec();
            if (dialog) delete dialog.data();
            if (!guarded) return;
            if (!*started || *completed)
            {
                guarded->m_applyingChanges = false;
                guarded->m_valueEditor->setEnabled(true);
                guarded->m_viewCombo->setEnabled(true);
                guarded->updatePendingChanges();
            }
        });
        return true;
    }, [this, strip, run](std::exception_ptr) {
        // 读取原状态异常结束：收起进度行并沿用原有的无回执收尾。
        finishDocumentRun(strip, run);
        m_applyReceipt = true;
        finishApplyWithoutReceipt();
    });
}

void RegistryDock::showKeyPermissions()
{
    // “更多”菜单作用于当前浏览的键与视图，统一走带参数的入口。
    showKeyPermissionsForPath(m_currentPath, m_viewBits);
}

void RegistryDock::showKeyPermissionsForPath(const QString& keyPath, const int viewBits)
{
    // 正在提交修改时不打开权限窗口；在状态栏说明原因，避免点击后没有反应。
    if (m_applyingChanges)
    {
        updateStatusBar(QStringLiteral("正在应用注册表修改，完成后再打开键权限。"));
        return;
    }
    ShowRegistryKeyPermissions(this, keyPath, viewBits);
}

void RegistryDock::openOfflineHive()
{
    if (!m_applyingChanges) ShowRegistryOfflineHive(this);
}

void RegistryDock::openRelatedItem()
{
    // 冻结值列表当前行的值身份；没有选中值时给出提示，而不是静默返回。
    const int row = m_valueTable->currentRow();
    const QTableWidgetItem* nameItem = row >= 0 ? m_valueTable->item(row, 0) : nullptr;
    if (nameItem == nullptr)
    {
        QMessageBox::information(this, QStringLiteral("关联定位"),
            ks::i18n::sourceText(QStringLiteral("没有选中值。请先在值列表中选择一个值，再查看其中的文件或关联键。")));
        return;
    }

    // 值名保存在首列 UserRole；默认值为空字符串。
    openRelatedItemForValue(m_currentPath, nameItem->data(Qt::UserRole).toString(), accessContext());
}

void RegistryDock::openRelatedItemForValue(const QString& keyPath, const QString& valueName,
    const RegistryAccessContext& context)
{
    const QPointer<RegistryDock> guarded(this); // guarded：页面关闭后丢弃晚到的结果。
    const auto dispatcher = m_uiDispatcher;      // dispatcher：受页面关闭保护的界面线程投递器。
    QThreadPool::globalInstance()->start([guarded, dispatcher, keyPath, valueName, context]() {
        // 工作线程：按冻结身份重新读取完整值，表格里的预览可能只是摘要。
        RelatedValueLookup lookup;  // lookup：读取与解析结果，按值拷贝回界面线程。
        RegistryValueState value;   // value：本次读取到的完整值。
        const bool ok = RegistryWorkbenchAccess::read(keyPath, valueName, context, &value, &lookup.error);
        lookup.valueType = value.type;

        // 按读取结果分类；只有完整的字符串值才继续查找路径。
        if (!ok)
        {
            lookup.outcome = lookup.error.isEmpty()
                ? RelatedValueLookup::Outcome::Unavailable
                : RelatedValueLookup::Outcome::ReadFailed;
        }
        else if (!value.exists || !value.complete)
        {
            lookup.outcome = RelatedValueLookup::Outcome::Unavailable;
        }
        else if (value.type != REG_SZ && value.type != REG_EXPAND_SZ)
        {
            lookup.outcome = RelatedValueLookup::Outcome::NotText;
        }
        else
        {
            // 文件是否存在也在工作线程检查，网络路径不会卡住界面。
            lookup.outcome = RelatedValueLookup::Outcome::Resolved;
            lookup.text = decodeRelatedValueText(value.type, value.data);
            resolveRelatedFile(lookup.text, lookup);
        }

        dispatcher->post([guarded, lookup]() {
            if (!guarded)
            {
                return;
            }

            // 界面线程：读取或类型问题先说明发生了什么，再说明可以怎么做。
            const QString title = QStringLiteral("关联定位"); // title：提示框标题，沿用原有词条。
            if (lookup.outcome == RelatedValueLookup::Outcome::ReadFailed)
            {
                QMessageBox::information(guarded, title,
                    ks::i18n::sourceText(QStringLiteral("无法读取这个值：%1\n请刷新后重试。"))
                        .arg(ks::i18n::packedSourceText(lookup.error)));
                return;
            }
            if (lookup.outcome == RelatedValueLookup::Outcome::Unavailable)
            {
                QMessageBox::information(guarded, title,
                    ks::i18n::sourceText(QStringLiteral("这个值不存在或数据不完整。请刷新后重试。")));
                return;
            }
            if (lookup.outcome == RelatedValueLookup::Outcome::NotText)
            {
                QMessageBox::information(guarded, title,
                    ks::i18n::sourceText(QStringLiteral("这个值是 %1 类型，只能从字符串值中查找路径。请选择 REG_SZ 或 REG_EXPAND_SZ 类型的值。"))
                        .arg(RegistryDock::valueTypeToText(static_cast<DWORD>(lookup.valueType))));
                return;
            }

            // 注册表路径优先：在新标签定位关联键，保持原有行为。
            const QString registry = RegistryDock::normalizeRegistryPath(lookup.text.trimmed());
            if (!registry.isEmpty())
            {
                guarded->addLocationTab(registry);
                return;
            }

            // 文件或目录：只在 KSword 文件页打开属性窗口，不用默认程序打开或运行可疑文件。
            if (!lookup.existingPath.isEmpty())
            {
                if (!ks::ui::RequestOpenFileDetailByPath(lookup.existingPath))
                {
                    QMessageBox::information(guarded, title,
                        ks::i18n::sourceText(QStringLiteral("无法打开文件属性：%1\n请到文件页手动打开这个文件。"))
                            .arg(lookup.existingPath));
                }
                return;
            }

            // 看起来是完整路径但文件不存在：给出路径，提示可能是残留项。
            if (!lookup.missingPath.isEmpty())
            {
                QMessageBox::information(guarded, title,
                    ks::i18n::sourceText(QStringLiteral("文件不存在：%1\n这个值指向的文件可能已被删除或移动。可以核对这个值，确认是否为残留项。"))
                        .arg(lookup.missingPath));
                return;
            }

            // 文本里既没有注册表路径，也没有完整文件路径。
            QMessageBox::information(guarded, title,
                ks::i18n::sourceText(QStringLiteral("这个值里没有找到完整的文件路径或注册表路径。可以在详情中查看完整数据，手动复制需要的路径。")));
        });
    });
}
