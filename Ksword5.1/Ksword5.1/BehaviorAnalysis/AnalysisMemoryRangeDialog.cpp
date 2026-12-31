#include "../Framework.h"
#include "AnalysisMemoryRangeDialog.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/ThemeAccentIcon.h"
#include "../theme.h"

#include <QDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>
#include <limits>

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;

    namespace
    {
        // 输入单个地址/长度文本，十进制或显式0x十六进制；不将前导零解释为八进制。
        std::optional<quint64> RangeNumber(const QString& text)
        {
            const auto trimmed = text.trimmed(); // 只忽略首尾空白，不拼接不完整字节或表达式。
            const bool hex = trimmed.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive);
            const auto digits = hex ? trimmed.mid(2) : trimmed; // 实际数字正文。
            if (digits.isEmpty())
            {
                return std::nullopt;
            }
            for (const auto digit : digits)
            {
                const bool decimalDigit = digit >= QLatin1Char('0') && digit <= QLatin1Char('9');
                const auto lower = digit.toLower(); // 十六进制只接受ASCII的a至f。
                if (!decimalDigit && !(hex && lower >= QLatin1Char('a') && lower <= QLatin1Char('f')))
                {
                    return std::nullopt;
                }
            }
            bool ok = false; // Qt负责无损64位转换及溢出检测。
            const auto number = digits.toULongLong(&ok, hex ? 16 : 10);
            return ok && number ? std::optional<quint64>(number) : std::nullopt;
        }
    }

    // 导航：行为分析→对象Dump；参数执行弹窗复用ParameterWorkspace，结果是范围草稿而非读取成功。
    std::optional<AnalysisMemoryRange> RequestAnalysisMemoryRange(QWidget* parent, quint32 pid,
        quint64 creationTime, bool kernel, std::optional<AnalysisMemoryRange> initial)
    {
        QDialog dialog(parent); // 唯一局部弹窗，取消不修改采样或监控状态。
        dialog.setWindowTitle(sourceText(kernel ? QStringLiteral("R0 内存 Dump…") : QStringLiteral("R3 内存 Dump…")));
        dialog.setObjectName(QStringLiteral("behavior_analysis_memory_range"));
        dialog.resize(620, 340);
        auto* root = new QVBoxLayout(&dialog); // 四边留白由共享页根负责。
        root->setContentsMargins(0, 0, 0, 0);
        auto* workspace = new ks::ui::ParameterWorkspace(&dialog); // 参数滚动、动作固定、摘要结果独立。
        workspace->useStackedLayout();
        root->addWidget(workspace);
        ks::ui::StylePrimaryContentPanel(&dialog, false); // 显式不透明底色，避免继承工作台透明背景。

        auto* form = new QFormLayout(); // 两个自然高度字段，长标签与窄窗由表单换行。
        form->setRowWrapPolicy(QFormLayout::WrapLongRows);
        auto* addressInput = new QLineEdit(workspace); // 用户范围起点，支持粘贴原范围地址。
        auto* bytesInput = new QLineEdit(workspace); // 用户范围长度，不自动扩为整个分配。
        addressInput->setObjectName(QStringLiteral("behavior_analysis_dump_address"));
        bytesInput->setObjectName(QStringLiteral("behavior_analysis_dump_bytes"));
        addressInput->setMaxLength(20);
        bytesInput->setMaxLength(20);
        addressInput->setToolTip(sourceText(QStringLiteral("起始地址支持十进制或 0x 十六进制。")));
        bytesInput->setToolTip(sourceText(QStringLiteral("长度支持十进制或 0x 十六进制，单位为字节。")));
        form->addRow(sourceText(QStringLiteral("起始地址")), addressInput);
        form->addRow(sourceText(QStringLiteral("范围字节数")), bytesInput);
        workspace->parameters()->addLayout(form);
        if (initial)
        {
            addressInput->setText(QStringLiteral("0x%1").arg(initial->address, 0, 16));
            bytesInput->setText(QString::number(initial->bytes));
        }
        auto* summary = new QLabel(workspace); // 摘要始终标明本次冻结对象，不跟随后台选区。
        summary->setWordWrap(true);
        summary->setTextInteractionFlags(Qt::TextSelectableByMouse);
        summary->setText(QStringLiteral("PID %1 · FILETIME %2 · %3").arg(pid).arg(creationTime)
            .arg(kernel ? QStringLiteral("R0") : QStringLiteral("R3")));
        workspace->results()->addWidget(summary);
        auto* status = new QLabel(workspace); // 编辑只产生范围预览，不读取现场、不写输出文件。
        status->setWordWrap(true);
        workspace->results()->addWidget(status);
        workspace->results()->addStretch();

        auto* accept = new QPushButton(workspace); // 确认后交回既有导出器选择文件并执行读取。
        accept->setToolTip(sourceText(QStringLiteral("确认范围并选择内存转储文件。")));
        accept->setAccessibleName(accept->toolTip());
        ks::ui::SetThemeButtonIcon(accept, QIcon(QStringLiteral(":/Icon/behavior_analysis_memory_dump.svg")));
        KswordTheme::ApplyStandardIconButtonMetrics(accept);
        ks::ui::ApplyFlatButtonTheme(accept, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        auto* cancel = new QPushButton(sourceText(QStringLiteral("取消")), workspace); // 放弃本次范围，保留原分析对象。
        cancel->setToolTip(sourceText(QStringLiteral("取消")));
        workspace->actions()->addStretch();
        workspace->actions()->addWidget(accept);
        workspace->actions()->addWidget(cancel);

        std::optional<AnalysisMemoryRange> draft; // 当前有效草稿，只在全部数字与范围均有效时产生。
        const auto updateDraft = [&]()
        {
            const auto address = RangeNumber(addressInput->text()); // 与显示预览共用同一输入转换。
            const auto bytes = RangeNumber(bytesInput->text());
            draft.reset();
            if (address && bytes && *bytes <= std::numeric_limits<quint64>::max() - *address &&
                *bytes <= static_cast<quint64>(std::numeric_limits<qint64>::max()))
            {
                draft = AnalysisMemoryRange{*address, *bytes};
            }
            accept->setEnabled(draft.has_value());
            status->setText(draft
                ? sourceText(QStringLiteral("导出范围：0x%1 — 0x%2（%3 字节）"))
                    .arg(draft->address, 0, 16).arg(draft->address + draft->bytes - 1, 0, 16).arg(draft->bytes)
                : sourceText(QStringLiteral("请输入有效起始地址和长度，范围须位于同一已提交内存区域。")));
        };
        QObject::connect(addressInput, &QLineEdit::textChanged, &dialog, updateDraft);
        QObject::connect(bytesInput, &QLineEdit::textChanged, &dialog, updateDraft);
        QObject::connect(accept, &QPushButton::clicked, &dialog, &QDialog::accept);
        QObject::connect(cancel, &QPushButton::clicked, &dialog, &QDialog::reject);
        workspace->finish(); // 同类参数页共用输入、滚动和窄窗准备，不另写控件皮肤。
        updateDraft();
        addressInput->setFocus();
        return dialog.exec() == QDialog::Accepted ? draft : std::nullopt;
    }
}
