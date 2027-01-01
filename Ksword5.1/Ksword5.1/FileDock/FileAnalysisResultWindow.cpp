#include "FileAnalysisResultWindow.h"
#include "FilePropertyTableModel.h"

// ============================================================
// FileAnalysisResultWindow.cpp
// 作用：
// - 实现右键“计算哈希值 / 计算熵值”的结果窗口；
// - 结果表使用文件页共享的快照模型（排序在后台完成，大批量文件不阻塞界面），
//   并接入共享结果表宿主：紧凑操作条提供“复制全部 / 导出”，右键提供复制单元格、复制选中行与导出；
// - 中途停止时只列出已算完的文件，并在摘要里说明已停止。
// ============================================================

#include "../UI/DetailDialogChrome.h"
#include "../UI/ResultTableHost.h"
#include "../UI/TableColumnAutoFit.h"
#include "../UI/TablePresentation.h"
#include "../UI/UI_All.h"
#include "../UI/VisibleTableWidget.h"
#include "../Internationalization/LanguageManager.h"

#include <QAbstractItemView>
#include <QDialog>
#include <QDialogButtonBox>
#include <QHeaderView>
#include <QLabel>
#include <QList>
#include <QPointer>
#include <QPushButton>
#include <QSet>
#include <QSize>
#include <QTableView>
#include <QVBoxLayout>

#include <Windows.h>

#include <memory>
#include <utility>

namespace
{
    // analysisFailureReason 作用：把读取失败的错误码写成“发生了什么，怎么办”的短句，不含错误码。
    // 调用方式：analysisFailureText 内部调用。
    // 传入 record：失败的单文件结果。
    // 传出：可翻译的中文短句；常见错误用固定说法，其余用系统说明。
    QString analysisFailureReason(const ks::fileui::FileAnalysisRecord& record)
    {
        // 第一步：常见的占用、权限、计算中被改动三类，给出明确的处理办法。
        switch (record.errorCode)
        {
        case ERROR_SHARING_VIOLATION:
        case ERROR_LOCK_VIOLATION:
        case ERROR_USER_MAPPED_FILE:
            return QStringLiteral("文件正被其他程序独占，关闭占用它的程序后重新计算");
        case ERROR_ACCESS_DENIED:
            return QStringLiteral("没有读取这个文件的权限，以管理员身份运行后重新计算");
        case ERROR_FILE_INVALID:
            return QStringLiteral("文件在计算过程中被改动或替换，请重新计算");
        default:
            break;
        }

        // 第二步：其余错误使用系统说明（计算线程已去掉末尾句号）；没有说明时用通用说法。
        const QString messageText = record.systemMessage.trimmed(); // messageText：去掉首尾空白的系统说明。
        return messageText.isEmpty() ? QStringLiteral("读取文件失败") : messageText;
    }

    // analysisFailureText 作用：生成“说明”列文字：原因在前，错误码放在末尾括号里。
    // 调用方式：构建失败行时调用。
    // 传入 record：失败的单文件结果。
    // 传出：例如“文件正被其他程序独占，关闭占用它的程序后重新计算（错误 32）”。
    QString analysisFailureText(const ks::fileui::FileAnalysisRecord& record)
    {
        return QStringLiteral("%1（错误 %2）")
            .arg(analysisFailureReason(record), QString::number(record.errorCode));
    }

    // buildAnalysisSnapshot 作用：把逐文件结果转换成结果表快照，并统计成功/失败数量。
    // 调用方式：ShowFileAnalysisResultWindow 内部调用一次。
    // 传入 outcome：本轮结果；valueColumnCount：哈希为 3 列、熵值为 1 列。
    // 传出 succeededCountOut / failedCountOut：成功与失败的文件数；返回值：结果表快照。
    std::shared_ptr<ks::fileui::PropertyTableSnapshot> buildAnalysisSnapshot(
        const ks::fileui::FileAnalysisOutcome& outcome,
        const int valueColumnCount,
        int* const succeededCountOut,
        int* const failedCountOut)
    {
        // snapshot：结果表的不可变快照，释放时交给线程池，避免大批量结果在界面线程析构。
        auto snapshot = ks::fileui::makePropertyTableSnapshot();
        snapshot->rows.reserve(static_cast<qsizetype>(outcome.records.size()));

        // noteColumn：“说明”列的列号，位于路径、状态与各个数值列之后。
        const int noteColumn = 2 + valueColumnCount;
        int succeededCount = 0; // succeededCount：已算完的文件数。
        int failedCount = 0;    // failedCount：读取失败的文件数。

        // 逐文件生成一行：路径、状态、各数值列、说明；路径与数值原样展示，只翻译状态与说明。
        for (std::size_t index = 0; index < outcome.records.size(); ++index)
        {
            const ks::fileui::FileAnalysisRecord& record = outcome.records[index];
            ks::fileui::PropertyTableRow row;
            row.key = ks::fileui::propertyRowKey(
                QStringList{ QString::number(static_cast<qulonglong>(index)), record.path });
            row.columns.push_back(record.path);
            row.columns.push_back(record.succeeded ? QStringLiteral("完成") : QStringLiteral("失败"));
            for (int valueIndex = 0; valueIndex < valueColumnCount; ++valueIndex)
            {
                row.columns.push_back(record.succeeded ? record.values.value(valueIndex) : QString());
            }
            row.columns.push_back(record.succeeded ? QString() : analysisFailureText(record));
            row.translatedColumns = record.succeeded ? QSet<int>{ 1 } : QSet<int>{ 1, noteColumn };
            snapshot->append(std::move(row));

            if (record.succeeded)
            {
                ++succeededCount;
            }
            else
            {
                ++failedCount;
            }
        }

        if (succeededCountOut != nullptr)
        {
            *succeededCountOut = succeededCount;
        }
        if (failedCountOut != nullptr)
        {
            *failedCountOut = failedCount;
        }
        return snapshot;
    }

    // buildAnalysisSummary 作用：生成窗口顶部的摘要，说明完成或已停止以及各类数量。
    // 调用方式：ShowFileAnalysisResultWindow 内部调用一次。
    // 传入 outcome：本轮结果；succeededCount / failedCount：成功与失败的文件数。
    // 传出：中文摘要原文，由运行时翻译层按模板翻译。
    QString buildAnalysisSummary(
        const ks::fileui::FileAnalysisOutcome& outcome,
        const int succeededCount,
        const int failedCount)
    {
        if (outcome.canceled)
        {
            // notComputedCount：停止时还没轮到（或正在计算被中断）的文件数。
            int notComputedCount = outcome.requestedCount - outcome.skippedCount - succeededCount - failedCount;
            if (notComputedCount < 0)
            {
                notComputedCount = 0;
            }
            return QStringLiteral("已停止，下面是已算完的文件：成功 %1 个，失败 %2 个；跳过文件夹 %3 个，未计算 %4 个。")
                .arg(succeededCount)
                .arg(failedCount)
                .arg(outcome.skippedCount)
                .arg(notComputedCount);
        }
        return QStringLiteral("计算完成：成功 %1 个，失败 %2 个；跳过文件夹 %3 个。")
            .arg(succeededCount)
            .arg(failedCount)
            .arg(outcome.skippedCount);
    }
}

namespace ks::fileui
{
    void ShowFileAnalysisResultWindow(QWidget* owner, const FileAnalysisOutcome& outcome)
    {
        // 第一步：按模式确定列。哈希一行给出三种算法，熵值一行给出一个数；稳定列键不随语言变化。
        const QStringList headers = outcome.hash
            ? QStringList{ QStringLiteral("文件路径"), QStringLiteral("状态"), QStringLiteral("MD5"),
                QStringLiteral("SHA-1"), QStringLiteral("SHA-256"), QStringLiteral("说明") }
            : QStringList{ QStringLiteral("文件路径"), QStringLiteral("状态"),
                QStringLiteral("熵值（位/字节）"), QStringLiteral("说明") };
        const QStringList columnIds = outcome.hash
            ? QStringList{ QStringLiteral("path"), QStringLiteral("status"), QStringLiteral("md5"),
                QStringLiteral("sha1"), QStringLiteral("sha256"), QStringLiteral("note") }
            : QStringList{ QStringLiteral("path"), QStringLiteral("status"),
                QStringLiteral("entropy"), QStringLiteral("note") };
        const int valueColumnCount = outcome.hash ? 3 : 1; // valueColumnCount：数值列个数。

        // 第二步：生成结果快照与摘要。
        int succeededCount = 0; // succeededCount：已算完的文件数。
        int failedCount = 0;    // failedCount：读取失败的文件数。
        const std::shared_ptr<ks::fileui::PropertyTableSnapshot> snapshot =
            buildAnalysisSnapshot(outcome, valueColumnCount, &succeededCount, &failedCount);
        const QString summaryText = buildAnalysisSummary(outcome, succeededCount, failedCount);

        // 第三步：创建非模态窗口；关闭即释放，父窗口销毁时一并销毁。
        auto* dialog = new QDialog(owner);
        dialog->setObjectName(QStringLiteral("FileAnalysisResultWindowRoot"));
        dialog->setAttribute(Qt::WA_DeleteOnClose, true);
        dialog->setAttribute(Qt::WA_StyledBackground, true);
        dialog->setAutoFillBackground(true);
        dialog->setWindowTitle(outcome.hash
            ? QStringLiteral("哈希值计算结果")
            : QStringLiteral("熵值计算结果"));
        ks::ui::applyResponsiveWindowGeometry(dialog, owner, QSize(1120, 600), QSize(640, 360));

        // rootLayout：摘要在上、结果表占主要空间、关闭按钮在底部。
        auto* rootLayout = new QVBoxLayout(dialog);
        rootLayout->setContentsMargins(8, 8, 8, 8);
        rootLayout->setSpacing(6);

        // summaryLabel：本轮摘要，可选中复制。
        auto* summaryLabel = new QLabel(summaryText, dialog);
        summaryLabel->setWordWrap(true);
        summaryLabel->setMinimumWidth(0);
        summaryLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        rootLayout->addWidget(summaryLabel);

        // 第四步：结果表。紧凑操作条提供复制全部/导出；保持默认右键策略，由共享层提供复制与导出菜单。
        auto* table = new ks::ui::TableActionTableView(dialog);
        ks::ui::SetTableActionBarMode(table, ks::ui::TableActionBarMode::Compact);
        // model：文件页共享快照模型；只翻译声明过的状态/说明列，路径与哈希值保持原样。
        auto* model = new ks::fileui::PropertyTableModel(headers, table,
            [](const QString& value)
            {
                return ks::i18n::displayText(value);
            });
        // columns：逻辑列到稳定键的映射，交给共享结果表宿主。
        QList<ks::ui::ResultTableColumn> columns;
        for (int column = 0; column < headers.size(); ++column)
        {
            columns.append({ column, columnIds.at(column) });
        }
        ks::ui::ResultTableCapabilities capabilities;
        capabilities.actionBar = ks::ui::TableActionBarMode::Compact;
        ks::ui::ResultTableHost::ensure(table)->bindModel(model, columns, capabilities);
        new ks::fileui::PropertyTableCommitHost(table, model, dialog, QStringLiteral("file-analysis-result"));
        table->setProperty("ksword_detail_preserve_model_data", true);
        table->setProperty("ks_i18n_preserve_model_data", true);
        table->verticalHeader()->hide();
        table->setWordWrap(false);
        table->setAlternatingRowColors(true);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::ExtendedSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        if (table->horizontalHeader() != nullptr)
        {
            table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
            table->horizontalHeader()->setStretchLastSection(true);
            // 默认保持计算顺序；用户点击表头后再按列排序。
            table->horizontalHeader()->setSortIndicator(-1, Qt::AscendingOrder);
        }
        table->setSortingEnabled(true);
        ks::ui::ApplyTablePresentation(table);
        rootLayout->addWidget(table, 1);

        // 第五步：底部关闭按钮。
        auto* buttonBox = new QDialogButtonBox(QDialogButtonBox::Close, dialog);
        if (QPushButton* closeButton = buttonBox->button(QDialogButtonBox::Close))
        {
            closeButton->setToolTip(QStringLiteral("关闭结果窗口"));
        }
        QObject::connect(buttonBox, &QDialogButtonBox::rejected, dialog, &QDialog::close);
        rootLayout->addWidget(buttonBox);

        // 第六步：接入共享详情窗口外观（不透明底色、页脚），再装入数据并显示。
        ks::ui::ApplyDetailDialogChrome(dialog);
        // tableGuard：数据装入完成后按内容调整列宽；窗口已关闭时不再访问表格。
        const QPointer<QTableView> tableGuard(table);
        model->setSnapshot(snapshot, [tableGuard]()
            {
                if (!tableGuard.isNull())
                {
                    ks::ui::RequestTableColumnAutoFit(tableGuard.data());
                }
            });
        dialog->show();
        dialog->raise();
        dialog->activateWindow();
    }
}
